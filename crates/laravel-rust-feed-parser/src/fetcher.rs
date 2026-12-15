//! SSRF-safe HTTP fetcher built on `laravel::http::client::Client`.
//!
//! Enforces scheme/host validation, DNS-resolution IP validation inside the transport
//! (preventing DNS rebinding), explicit hop-by-hop redirect checking, response size
//! streaming limits, and total fetch deadlines.

use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use laravel::http::client::Client;
use laravel::http::client::reqwest;
use laravel::http::client::reqwest::dns::{Addrs, Name, Resolve, Resolving};
use laravel::stream::StreamExt;
use laravel_rust_feed_parser_core::constants::DEFAULT_HTTP_ACCEPT_HEADER;
use laravel_rust_feed_parser_core::{FeedError, FetchPolicy};
use url::Url;

/// Conditional HTTP headers for cache revalidation (`If-None-Match`, `If-Modified-Since`).
#[derive(Debug, Clone, Default)]
pub(crate) struct ConditionalHeaders {
    pub etag: Option<String>,
    pub last_modified: Option<String>,
}

/// Outcome of a safe HTTP fetch.
#[derive(Debug, Clone)]
pub(crate) enum FetchOutcome {
    /// Server returned `304 Not Modified`.
    NotModified,
    /// Server returned a full response body within configured limits.
    Body(FetchedResponse),
}

/// A fetched HTTP response with final and permanent URLs and lowercase headers.
#[derive(Debug, Clone)]
pub(crate) struct FetchedResponse {
    pub final_url: String,
    pub permanent_url: String,
    pub status_code: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

/// DNS resolver plugged into `reqwest::ClientBuilder::dns_resolver` so every resolved IP is
/// validated against [`FetchPolicy`] immediately before connecting (no DNS-rebinding TOCTOU).
#[derive(Debug, Clone)]
struct SafeDnsResolver {
    policy: FetchPolicy,
}

impl SafeDnsResolver {
    fn new(policy: FetchPolicy) -> Self {
        Self { policy }
    }
}

impl Resolve for SafeDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let policy = self.policy.clone();
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|err| -> Box<dyn std::error::Error + Send + Sync> { Box::new(err) })?
                .collect();

            policy.validate_resolved_addrs(&addrs).map_err(|err| {
                let io_err = io::Error::new(io::ErrorKind::PermissionDenied, err.to_string());
                Box::new(io_err) as Box<dyn std::error::Error + Send + Sync>
            })?;

            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// HTTP fetcher using Laravel for Rust's [`Client`] with SSRF, redirect, size, and time bounds.
#[derive(Clone)]
pub(crate) struct SafeHttpFetcher {
    policy: FetchPolicy,
    client: Client,
}

impl std::fmt::Debug for SafeHttpFetcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SafeHttpFetcher")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl SafeHttpFetcher {
    pub(crate) fn new(policy: FetchPolicy) -> Self {
        let resolver = Arc::new(SafeDnsResolver::new(policy.clone()));
        let timeout = policy.timeout;
        let connect_timeout = timeout.min(Duration::from_secs(10));

        let client = Client::new()
            .timeout(timeout)
            .connect_timeout(connect_timeout)
            .user_agent(&policy.user_agent)
            .configure_transport(move |builder| {
                builder
                    .redirect(reqwest::redirect::Policy::none())
                    .retry(reqwest::retry::never())
                    .no_proxy()
                    .dns_resolver(Arc::clone(&resolver))
            });

        Self { policy, client }
    }

    pub(crate) async fn get(
        &self,
        initial_url: &str,
        conditional: &ConditionalHeaders,
    ) -> Result<FetchOutcome, FeedError> {
        let total_deadline = tokio::time::Instant::now() + self.policy.total_timeout;
        let mut current = self.policy.validate_url(initial_url)?;
        let mut permanent_url = current.as_str().to_owned();
        let mut recorded_permanent = false;

        for hop in 0..=self.policy.max_redirects {
            let now = tokio::time::Instant::now();
            if now >= total_deadline {
                return Err(FeedError::Timeout(format!(
                    "fetch exceeded total timeout of {:?}",
                    self.policy.total_timeout
                )));
            }
            let hop_deadline = (now + self.policy.timeout).min(total_deadline);
            let hop_timeout = hop_deadline.saturating_duration_since(now);

            let mut req = self
                .client
                .get(current.as_str())
                .header("accept", DEFAULT_HTTP_ACCEPT_HEADER)
                .timeout(hop_timeout);

            // Send conditional headers only on the initial URL hop.
            if hop == 0 {
                if let Some(ref etag) = conditional.etag {
                    req = req.header("if-none-match", etag);
                }
                if let Some(ref last_mod) = conditional.last_modified {
                    req = req.header("if-modified-since", last_mod);
                }
            }

            let streamed = tokio::time::timeout_at(hop_deadline, req.stream())
                .await
                .map_err(|_| {
                    FeedError::Timeout(format!(
                        "fetch hop exceeded timeout of {:?} (total {:?})",
                        self.policy.timeout, self.policy.total_timeout
                    ))
                })?
                .map_err(map_client_error)?;

            let status = streamed.status().as_u16();

            if status == 304 {
                return Ok(FetchOutcome::NotModified);
            }

            if is_redirect_status(status) {
                if hop == self.policy.max_redirects {
                    return Err(FeedError::TooManyRedirects {
                        max_redirects: self.policy.max_redirects,
                    });
                }
                let location = streamed
                    .header("location")
                    .ok_or_else(|| {
                        FeedError::Http(format!("redirect response {status} missing Location header"))
                    })?
                    .trim();

                let next_url = resolve_redirect(&current, location)?;
                let validated_next = self.policy.validate_url(next_url.as_str())?;

                if status == 301 && !recorded_permanent {
                    permanent_url = validated_next.as_str().to_owned();
                    recorded_permanent = true;
                }
                current = validated_next;
                continue;
            }

            // SimplePie accepts HTTP 200 or 207..=299
            if !(status == 200 || (207..300).contains(&status)) {
                return Err(FeedError::Http(format!(
                    "retrieved unsupported HTTP status code {status}"
                )));
            }

            // Pre-check Content-Length against max_response_bytes
            if let Some(cl_raw) = streamed.header("content-length")
                && let Ok(cl) = cl_raw.trim().parse::<usize>()
                && cl > self.policy.max_response_bytes
            {
                return Err(FeedError::LimitExceeded {
                    limit: "max_response_bytes",
                    detail: format!(
                        "Content-Length {cl} exceeds limit {}",
                        self.policy.max_response_bytes
                    ),
                });
            }

            let mut headers = BTreeMap::new();
            for (name, value) in streamed.headers() {
                if let Ok(val_str) = value.to_str() {
                    let key = name.as_str().to_ascii_lowercase();
                    headers
                        .entry(key)
                        .and_modify(|existing: &mut String| {
                            existing.push_str(", ");
                            existing.push_str(val_str);
                        })
                        .or_insert_with(|| val_str.to_owned());
                }
            }

            let mut body = Vec::new();
            let mut chunks = streamed.chunks();
            while let Some(chunk_res) = tokio::time::timeout_at(hop_deadline, chunks.next())
                .await
                .map_err(|_| {
                    FeedError::Timeout(format!(
                        "response body read exceeded hop timeout of {:?} (total {:?})",
                        self.policy.timeout, self.policy.total_timeout
                    ))
                })?
            {
                let chunk = chunk_res.map_err(map_client_error)?;
                if body.len().saturating_add(chunk.len()) > self.policy.max_response_bytes {
                    return Err(FeedError::LimitExceeded {
                        limit: "max_response_bytes",
                        detail: format!("response body exceeded limit {}", self.policy.max_response_bytes),
                    });
                }
                body.extend_from_slice(&chunk);
            }

            return Ok(FetchOutcome::Body(FetchedResponse {
                final_url: current.as_str().to_owned(),
                permanent_url,
                status_code: status,
                headers,
                body,
            }));
        }

        Err(FeedError::TooManyRedirects {
            max_redirects: self.policy.max_redirects,
        })
    }
}

fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

fn resolve_redirect(base: &Url, location: &str) -> Result<Url, FeedError> {
    base.join(location)
        .map_err(|err| FeedError::BlockedUrl(format!("invalid redirect Location: {err}")))
}

fn map_client_error(err: laravel::http::client::Error) -> FeedError {
    let msg = err.to_string();
    if msg.contains("blocked") || msg.contains("DNS resolved to blocked") {
        FeedError::BlockedUrl(msg)
    } else if msg.contains("timed out") || msg.contains("timeout") {
        FeedError::Timeout(msg)
    } else {
        FeedError::Http(msg)
    }
}
