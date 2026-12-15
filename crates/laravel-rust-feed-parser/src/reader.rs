//! High-level Laravel feed reader combining HTTP fetching, autodiscovery, caching, and parsing.

use std::collections::HashSet;
use std::time::Duration;

use laravel::cache;
use laravel_rust_feed_parser_core::cache::now_unix_secs;
use laravel_rust_feed_parser_core::constants::{
    LOCATOR_AUTODISCOVERY, LOCATOR_LOCAL_BODY, LOCATOR_LOCAL_EXTENSION, LOCATOR_NONE, LOCATOR_REMOTE_BODY,
    LOCATOR_REMOTE_EXTENSION,
};
use laravel_rust_feed_parser_core::{
    CachedDiscovery, CachedFeed, DiscoveredLinks, Feed, FeedError, FeedMetadata, FeedParser, Item, cache_key,
    extract_html_links, is_feed_response, sniff_content_type,
};

use crate::config::{ConfigError, FeedParserConfig};
use crate::fetcher::{ConditionalHeaders, FetchOutcome, FetchedResponse, SafeHttpFetcher};

/// High-level feed reader registered in Laravel for Rust applications.
///
/// Mirrors `SimplePie\SimplePie` in PHP: fetches feeds through the framework HTTP client
/// with SSRF and resource protections, discovers feeds from HTML pages, caches parsed feeds
/// and autodiscovered URLs in the framework cache store, and parses RSS/Atom feeds with
/// [`FeedParser`].
#[derive(Debug, Clone)]
pub struct FeedReader {
    config: FeedParserConfig,
    fetcher: SafeHttpFetcher,
    parser: FeedParser,
}

impl FeedReader {
    /// Create a new [`FeedReader`] from a validated [`FeedParserConfig`].
    pub fn new(config: FeedParserConfig) -> Result<Self, ConfigError> {
        config.validate()?;
        let fetcher = SafeHttpFetcher::new(config.fetch_policy());
        let parser = FeedParser::with_config(config.parser_config());
        Ok(Self {
            config,
            fetcher,
            parser,
        })
    }

    /// Return the active [`FeedParserConfig`].
    #[must_use]
    pub fn config(&self) -> &FeedParserConfig {
        &self.config
    }

    /// Parse raw XML feed bytes directly without network or cache access (`SimplePie::set_raw_data()`).
    pub fn parse_bytes(&self, raw: &[u8]) -> Result<Feed, FeedError> {
        self.parser.parse_bytes(raw)
    }

    /// Parse a UTF-8 XML feed string directly without network or cache access.
    pub fn parse_str(&self, xml: &str) -> Result<Feed, FeedError> {
        self.parser.parse_str(xml)
    }

    /// Fetch, autodiscover (if needed), cache, and parse a remote feed URL (`SimplePie::set_feed_url()` + `init()`).
    pub async fn fetch(&self, url: &str) -> Result<Feed, FeedError> {
        let policy = self.config.fetch_policy();
        let validated = policy.validate_url(url)?;
        let requested_url = validated.as_str().to_owned();

        let now = now_unix_secs();
        let mut target_url = requested_url.clone();
        let mut used_cached_discovery = false;

        // 1. Check cached autodiscovery mapping if caching is enabled.
        if self.config.cache_enabled
            && let Some(cached_disc) = self.load_cached_discovery(&requested_url).await
            && cached_disc.is_fresh(now)
            && policy.validate_url(&cached_disc.feed_url).is_ok()
        {
            target_url = cached_disc.feed_url;
            used_cached_discovery = target_url != requested_url;
        }

        match self.fetch_target(&requested_url, &target_url, &policy, now).await {
            Ok(feed) => Ok(feed),
            Err(err) if used_cached_discovery => {
                // Cached discovery target failed (including timeout, limit, redirect, HTTP, or parse
                // errors); retry once from the original page URL under the same fetch policy and limits.
                tracing::debug!(
                    error = %err,
                    cached_target = %target_url,
                    "cached discovery target failed; retrying from requested URL"
                );
                self.fetch_target(&requested_url, &requested_url, &policy, now)
                    .await
            }
            Err(err) => Err(err),
        }
    }

    async fn fetch_target(
        &self,
        requested_url: &str,
        target_url: &str,
        policy: &laravel_rust_feed_parser_core::FetchPolicy,
        now: u64,
    ) -> Result<Feed, FeedError> {
        // 2. Check cached feed entry (re-validating stored final destinations against policy).
        let mut stale_cached: Option<CachedFeed> = None;
        let mut conditional = ConditionalHeaders::default();
        if self.config.cache_enabled
            && let Some(entry) = self.load_cached_feed(target_url).await
            && cached_feed_matches_policy(&entry.feed, policy)
        {
            if entry.is_fresh(now) {
                return Ok(entry.feed);
            }
            conditional.etag = entry.etag.clone();
            conditional.last_modified = entry.last_modified.clone();
            stale_cached = Some(entry);
        }

        // 3. Fetch remote URL (handling 304 Not Modified and force_cache_fallback).
        let response = match self.fetcher.get(target_url, &conditional).await {
            Ok(FetchOutcome::NotModified) => {
                if let Some(mut entry) = stale_cached {
                    let ttl = Duration::from(self.config.cache_duration);
                    entry.expires_at = now_unix_secs().saturating_add(ttl.as_secs());
                    entry.feed.status_code = 304;
                    self.store_cached_feed(target_url, &entry).await;
                    return Ok(entry.feed);
                }
                return Err(FeedError::Http(
                    "received HTTP 304 Not Modified without cached feed".to_owned(),
                ));
            }
            Ok(FetchOutcome::Body(resp)) => resp,
            Err(err) => {
                if self.config.force_cache_fallback
                    && let Some(mut entry) = stale_cached
                {
                    let ttl = Duration::from(self.config.cache_duration);
                    entry.expires_at = now_unix_secs().saturating_add(ttl.as_secs());
                    self.store_cached_feed(target_url, &entry).await;
                    return Ok(entry.feed);
                }
                return Err(err);
            }
        };

        // 4. Autodiscover if `!force_feed` and the fetched response is not already a feed.
        let mut discovered_from_html = false;
        let (feed_response, discovered_urls) = if self.config.force_feed {
            (response, Vec::new())
        } else {
            let ct = response.headers.get("content-type").map(String::as_str);
            let ce = response.headers.get("content-encoding").map(String::as_str);
            if is_feed_response(ct, ce, &response.body, false) {
                (response, Vec::new())
            } else {
                let sniffed = sniff_content_type(ct, ce, &response.body);
                if sniffed != "text/html" || self.config.autodiscovery_level == LOCATOR_NONE {
                    return Err(FeedError::FeedNotFound);
                }
                let (discovered_resp, all_urls) = self.discover_feed_from_html(&response).await?;
                discovered_from_html = true;
                (discovered_resp, all_urls)
            }
        };

        // 5. Parse feed bytes with HTTP metadata BEFORE persisting any discovery or feed cache.
        let mut meta = FeedMetadata::default();
        meta.feed_url = Some(feed_response.final_url.clone());
        meta.permanent_url = Some(feed_response.permanent_url.clone());
        meta.status_code = feed_response.status_code;
        meta.headers = feed_response.headers.clone();
        meta.discovered_feeds = discovered_urls;

        let feed = self.parser.parse_with_metadata(&feed_response.body, meta)?;

        // 6. Persist autodiscovery mapping and parsed feed only after parsing succeeded.
        if self.config.cache_enabled {
            if discovered_from_html {
                let disc_ttl = Duration::from(self.config.autodiscovery_cache_duration);
                let disc_entry = CachedDiscovery::new(
                    requested_url.to_owned(),
                    feed_response.final_url.clone(),
                    now_unix_secs(),
                    disc_ttl,
                );
                self.store_cached_discovery(requested_url, &disc_entry).await;
            }
            let ttl = Duration::from(self.config.cache_duration);
            let entry = CachedFeed::new(
                feed.clone(),
                feed_response.headers.get("etag").cloned(),
                feed_response.headers.get("last-modified").cloned(),
                now_unix_secs(),
                ttl,
            );
            self.store_cached_feed(&feed_response.final_url, &entry).await;
            if target_url != feed_response.final_url {
                self.store_cached_feed(target_url, &entry).await;
            }
        }

        Ok(feed)
    }

    /// Fetch multiple feed URLs and merge their items sorted by date (`SimplePie::merge_items()`).
    pub async fn fetch_many(&self, urls: &[&str], limit_per_feed: usize) -> Result<Vec<Item>, FeedError> {
        let mut feeds = Vec::with_capacity(urls.len());
        for url in urls {
            feeds.push(self.fetch(url).await?);
        }
        Ok(Feed::merge_items(&feeds, 0, 0, limit_per_feed))
    }

    async fn discover_feed_from_html(
        &self,
        page: &FetchedResponse,
    ) -> Result<(FetchedResponse, Vec<String>), FeedError> {
        let html = String::from_utf8_lossy(&page.body);
        let links = extract_html_links(&page.final_url, &html, &self.config.limits);
        let level = self.config.autodiscovery_level;
        let max_checked = self.config.max_checked_feeds;
        let mut checked: usize = 0;
        let mut visited: HashSet<String> = HashSet::new();

        // Stage 1: LOCATOR_AUTODISCOVERY (<link>, <a>, <area> with rel=alternate/feed)
        if (level & LOCATOR_AUTODISCOVERY) != 0 {
            let mut found = Vec::new();
            for candidate in &links.autodiscovery_candidates {
                if checked >= max_checked {
                    break;
                }
                if !visited.insert(candidate.clone()) {
                    continue;
                }
                checked += 1;
                if let Ok(FetchOutcome::Body(resp)) =
                    self.fetcher.get(candidate, &ConditionalHeaders::default()).await
                {
                    let ct = resp.headers.get("content-type").map(String::as_str);
                    let ce = resp.headers.get("content-encoding").map(String::as_str);
                    if is_feed_response(ct, ce, &resp.body, true) {
                        found.push(resp);
                    }
                }
            }
            if !found.is_empty() {
                let urls = found.iter().map(|r| r.final_url.clone()).collect();
                let first = found.remove(0);
                return Ok((first, urls));
            }
        }

        // Stages 2..5: local extension, local body, remote extension, remote body
        let stages: [(u32, Vec<String>); 4] = [
            (
                LOCATOR_LOCAL_EXTENSION,
                DiscoveredLinks::extension_candidates(&links.local_links),
            ),
            (
                LOCATOR_LOCAL_BODY,
                DiscoveredLinks::body_candidates(&links.local_links),
            ),
            (
                LOCATOR_REMOTE_EXTENSION,
                DiscoveredLinks::extension_candidates(&links.remote_links),
            ),
            (
                LOCATOR_REMOTE_BODY,
                DiscoveredLinks::body_candidates(&links.remote_links),
            ),
        ];

        for (flag, candidates) in stages {
            if (level & flag) == 0 {
                continue;
            }
            for candidate in candidates {
                if checked >= max_checked {
                    break;
                }
                if !visited.insert(candidate.clone()) {
                    continue;
                }
                checked += 1;
                if let Ok(FetchOutcome::Body(resp)) =
                    self.fetcher.get(&candidate, &ConditionalHeaders::default()).await
                {
                    let ct = resp.headers.get("content-type").map(String::as_str);
                    let ce = resp.headers.get("content-encoding").map(String::as_str);
                    if is_feed_response(ct, ce, &resp.body, false) {
                        let urls = vec![resp.final_url.clone()];
                        return Ok((resp, urls));
                    }
                }
            }
        }

        Err(FeedError::FeedNotFound)
    }

    /// Build a policy-scoped, schema-versioned cache key prefix so readers with different
    /// SSRF, parsing, or sanitisation policies never share cached entries.
    #[must_use]
    pub fn feed_cache_key(&self, url: &str) -> String {
        cache_key(&format!("{}:feed", self.cache_scope_prefix()), url)
    }

    fn discovery_cache_key(&self, url: &str) -> String {
        cache_key(&format!("{}:discovery", self.cache_scope_prefix()), url)
    }

    fn cache_scope_prefix(&self) -> String {
        // Fingerprint the complete effective fetch, discovery, limits, and sanitisation policies
        // so readers with any differing security or parsing option never share cached entries.
        let policy_spec = format!(
            "v1|priv={}|http={}|redir={}|resp={}|ff={}|ord={}|lim={}|disc={}|max_chk={}|limits={:?}|sanitizer={:?}",
            self.config.block_private_ips,
            self.config.allow_http,
            self.config.max_redirects,
            self.config.max_response_bytes,
            self.config.force_feed,
            self.config.order_by_date,
            self.config.item_limit,
            self.config.autodiscovery_level,
            self.config.max_checked_feeds,
            self.config.limits,
            self.config.sanitizer,
        );
        let fp = cache_key("p", &policy_spec);
        let short_fp = fp.get(2..18).unwrap_or(&fp);
        format!("{}:{short_fp}", self.config.cache_prefix)
    }

    async fn load_cached_feed(&self, url: &str) -> Option<CachedFeed> {
        let key = self.feed_cache_key(url);
        let res = match self.config.cache_store.as_deref() {
            Some(name) => match cache::store(name) {
                Ok(repo) => repo.get::<CachedFeed>(&key).await,
                Err(_) => return None,
            },
            None => cache::get::<CachedFeed>(&key).await,
        };
        match res {
            Ok(v) => v,
            Err(err) => {
                tracing::debug!(error = %err, "feed cache lookup failed");
                None
            }
        }
    }

    async fn store_cached_feed(&self, url: &str, entry: &CachedFeed) {
        let key = self.feed_cache_key(url);
        // Retain cached entry for 2x cache_duration (at least 1 hour) when conditional headers or
        // force_cache_fallback are used so stale entries remain available for 304 / fallback.
        let base_ttl = Duration::from(self.config.cache_duration);
        let store_ttl =
            if self.config.force_cache_fallback || entry.etag.is_some() || entry.last_modified.is_some() {
                base_ttl.saturating_mul(2).max(Duration::from_secs(3600))
            } else {
                base_ttl
            };
        let res = match self.config.cache_store.as_deref() {
            Some(name) => match cache::store(name) {
                Ok(repo) => repo.put(&key, entry, store_ttl).await,
                Err(_) => return,
            },
            None => cache::put(&key, entry, store_ttl).await,
        };
        if let Err(err) = res {
            tracing::debug!(error = %err, "feed cache write failed");
        }
    }

    async fn load_cached_discovery(&self, url: &str) -> Option<CachedDiscovery> {
        let key = self.discovery_cache_key(url);
        let res = match self.config.cache_store.as_deref() {
            Some(name) => match cache::store(name) {
                Ok(repo) => repo.get::<CachedDiscovery>(&key).await,
                Err(_) => return None,
            },
            None => cache::get::<CachedDiscovery>(&key).await,
        };
        match res {
            Ok(v) => v,
            Err(err) => {
                tracing::debug!(error = %err, "feed discovery cache lookup failed");
                None
            }
        }
    }

    async fn store_cached_discovery(&self, url: &str, entry: &CachedDiscovery) {
        let key = self.discovery_cache_key(url);
        let ttl = Duration::from(self.config.autodiscovery_cache_duration);
        let res = match self.config.cache_store.as_deref() {
            Some(name) => match cache::store(name) {
                Ok(repo) => repo.put(&key, entry, ttl).await,
                Err(_) => return,
            },
            None => cache::put(&key, entry, ttl).await,
        };
        if let Err(err) = res {
            tracing::debug!(error = %err, "feed discovery cache write failed");
        }
    }
}

fn cached_feed_matches_policy(feed: &Feed, policy: &laravel_rust_feed_parser_core::FetchPolicy) -> bool {
    if let Some(ref feed_url) = feed.feed_url
        && policy.validate_url(feed_url).is_err()
    {
        return false;
    }
    if let Some(ref permanent_url) = feed.permanent_url
        && policy.validate_url(permanent_url).is_err()
    {
        return false;
    }
    true
}
