//! SSRF URL and IP address validation policies for untrusted feed fetching.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use url::{Host, Url};

use crate::error::FeedError;

/// Policy governing safe HTTP fetching and feed autodiscovery.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FetchPolicy {
    /// Maximum HTTP redirects followed per fetch (default: 5).
    pub max_redirects: usize,
    /// Maximum response body size in bytes (default: 5 MiB).
    pub max_response_bytes: usize,
    /// Per-request timeout (default: 10 seconds, matching SimplePie's `set_timeout(10)`).
    pub timeout: Duration,
    /// Total deadline across redirects and body reads (default: 15 seconds).
    pub total_timeout: Duration,
    /// Whether to block private, loopback, link-local, multicast, and reserved IPs (default: `true`).
    pub block_private_ips: bool,
    /// Whether to allow plain `http://` URLs in addition to `https://` (default: `true`).
    pub allow_http: bool,
    /// Maximum candidate feed URLs probed during autodiscovery (default: 10, matching `set_max_checked_feeds(10)`).
    pub max_checked_feeds: usize,
    /// `User-Agent` header sent on outgoing feed requests.
    pub user_agent: String,
}

impl Default for FetchPolicy {
    fn default() -> Self {
        Self {
            max_redirects: 5,
            max_response_bytes: 5 * 1024 * 1024,
            timeout: Duration::from_secs(10),
            total_timeout: Duration::from_secs(15),
            block_private_ips: true,
            allow_http: true,
            max_checked_feeds: 10,
            user_agent: concat!("laravel-rust-feed-parser/", env!("CARGO_PKG_VERSION")).to_owned(),
        }
    }
}

impl FetchPolicy {
    /// Create a [`FetchPolicy`] with secure defaults.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the maximum redirect hops per fetch.
    #[must_use]
    pub fn max_redirects(mut self, max: usize) -> Self {
        self.max_redirects = max;
        self
    }

    /// Set the maximum response body size in bytes.
    #[must_use]
    pub fn max_response_bytes(mut self, bytes: usize) -> Self {
        self.max_response_bytes = bytes;
        self
    }

    /// Set the per-request timeout.
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Set the total fetch deadline across redirects and streaming reads.
    #[must_use]
    pub fn total_timeout(mut self, timeout: Duration) -> Self {
        self.total_timeout = timeout;
        self
    }

    /// Configure whether private and link-local IP addresses are blocked.
    ///
    /// Defaults to `true`. Disable only in controlled test environments.
    #[must_use]
    pub fn block_private_ips(mut self, block: bool) -> Self {
        self.block_private_ips = block;
        self
    }

    /// Configure whether plain `http://` URLs are permitted alongside `https://`.
    #[must_use]
    pub fn allow_http(mut self, allow: bool) -> Self {
        self.allow_http = allow;
        self
    }

    /// Set the maximum candidate feeds probed during autodiscovery.
    #[must_use]
    pub fn max_checked_feeds(mut self, max: usize) -> Self {
        self.max_checked_feeds = max;
        self
    }

    /// Set the `User-Agent` header value.
    #[must_use]
    pub fn user_agent(mut self, ua: impl Into<String>) -> Self {
        self.user_agent = ua.into();
        self
    }

    /// Validate a candidate URL before sending an HTTP request or following a redirect.
    ///
    /// Checks scheme (`http`/`https`), rejects embedded credentials, and when
    /// `block_private_ips` is enabled, rejects `localhost`, internal hostnames,
    /// and literal non-public IP addresses.
    pub fn validate_url(&self, raw_url: &str) -> Result<Url, FeedError> {
        let parsed =
            Url::parse(raw_url.trim()).map_err(|err| FeedError::BlockedUrl(format!("invalid URL: {err}")))?;

        match parsed.scheme() {
            "https" => {}
            "http" if self.allow_http => {}
            other => {
                return Err(FeedError::BlockedUrl(format!("disallowed URL scheme: {other}")));
            }
        }

        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(FeedError::BlockedUrl(
                "URLs with embedded credentials are not allowed".to_owned(),
            ));
        }

        let host = parsed
            .host()
            .ok_or_else(|| FeedError::BlockedUrl("URL is missing a host".to_owned()))?;

        if self.block_private_ips {
            match host {
                Host::Ipv4(v4) => {
                    if is_blocked_ipv4(v4) {
                        return Err(FeedError::BlockedUrl(format!(
                            "blocked non-public IPv4 address: {v4}"
                        )));
                    }
                }
                Host::Ipv6(v6) => {
                    if is_blocked_ipv6(v6) {
                        return Err(FeedError::BlockedUrl(format!(
                            "blocked non-public IPv6 address: {v6}"
                        )));
                    }
                }
                Host::Domain(domain) => {
                    if is_blocked_hostname(domain) {
                        return Err(FeedError::BlockedUrl(format!(
                            "blocked local or internal hostname: {domain}"
                        )));
                    }
                }
            }
        }

        Ok(parsed)
    }

    /// Validate every resolved socket address returned by DNS before connecting.
    ///
    /// Fails closed if the address list is empty or if any resolved IP is non-public
    /// when `block_private_ips` is enabled.
    pub fn validate_resolved_addrs(&self, addrs: &[SocketAddr]) -> Result<(), FeedError> {
        if addrs.is_empty() {
            return Err(FeedError::BlockedUrl(
                "DNS resolution returned no addresses".to_owned(),
            ));
        }
        if self.block_private_ips {
            for addr in addrs {
                if is_blocked_ip(addr.ip()) {
                    return Err(FeedError::BlockedUrl(format!(
                        "DNS resolved to blocked address: {}",
                        addr.ip()
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Returns `true` if the hostname refers to localhost or a reserved local/internal domain.
#[must_use]
pub fn is_blocked_hostname(host: &str) -> bool {
    let normalized = host.trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        return true;
    }
    if normalized == "localhost"
        || normalized.ends_with(".localhost")
        || normalized.ends_with(".local")
        || normalized.ends_with(".internal")
        || normalized.ends_with(".localdomain")
    {
        return true;
    }
    // Reject non-canonical numeric IPv4 forms such as single-integer or octal/hex literals.
    if let Ok(ip) = normalized.parse::<IpAddr>() {
        return is_blocked_ip(ip);
    }
    false
}

/// Returns `true` if `ip` is private, loopback, link-local, multicast, unspecified,
/// CGNAT, ULA, documentation, benchmarking, or otherwise non-globally-routable.
#[must_use]
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

/// Returns `true` if an IPv4 address is non-public.
#[must_use]
pub fn is_blocked_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        // 0.0.0.0/8 ("this network")
        || a == 0
        // 100.64.0.0/10 (RFC 6598 Shared Address Space / CGNAT)
        || (a == 100 && (64..=127).contains(&b))
        // 192.0.0.0/24 (IETF Protocol Assignments)
        || (a == 192 && b == 0 && c == 0)
        // 198.18.0.0/15 (Benchmarking)
        || (a == 198 && (b == 18 || b == 19))
        // 240.0.0.0/4 (Reserved for future use)
        || a >= 240
}

/// Returns `true` if an IPv6 address is non-public, including IPv4-mapped,
/// deprecated IPv4-compatible, NAT64, 6to4, and Teredo embedded non-public IPv4 addresses.
#[must_use]
pub fn is_blocked_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    let segments = ip.segments();

    // IPv4-mapped (::ffff:0:0/96) and deprecated IPv4-compatible (::/96)
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_blocked_ipv4(v4);
    }
    if segments[0] == 0
        && segments[1] == 0
        && segments[2] == 0
        && segments[3] == 0
        && segments[4] == 0
        && segments[5] == 0
    {
        let v4 = Ipv4Addr::from(((u32::from(segments[6])) << 16) | u32::from(segments[7]));
        return is_blocked_ipv4(v4);
    }

    // NAT64 well-known prefix 64:ff9b::/96 and local-use 64:ff9b:1::/48
    if segments[0] == 0x0064 && segments[1] == 0xff9b {
        if segments[2] == 0 && segments[3] == 0 && segments[4] == 0 && segments[5] == 0 {
            let v4 = Ipv4Addr::from(((u32::from(segments[6])) << 16) | u32::from(segments[7]));
            return is_blocked_ipv4(v4);
        }
        if segments[2] == 0x0001 {
            return true;
        }
    }

    // 6to4 (2002::/16): embedded IPv4 in segments[1..=2]
    if segments[0] == 0x2002 {
        let v4 = Ipv4Addr::from(((u32::from(segments[1])) << 16) | u32::from(segments[2]));
        if is_blocked_ipv4(v4) {
            return true;
        }
    }

    // Teredo (2001:0000::/32): obfuscated client IPv4 in !segments[6..=7]
    if segments[0] == 0x2001 && segments[1] == 0x0000 {
        let v4 = Ipv4Addr::from(!(((u32::from(segments[6])) << 16) | u32::from(segments[7])));
        if is_blocked_ipv4(v4) {
            return true;
        }
    }

    // Unique Local Address (fc00::/7)
    if (segments[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // Link-local unicast (fe80::/10)
    if (segments[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // Deprecated site-local (fec0::/10)
    if (segments[0] & 0xffc0) == 0xfec0 {
        return true;
    }
    // Discard-only prefix (100::/64)
    if segments[0] == 0x0100 && segments[1] == 0 && segments[2] == 0 && segments[3] == 0 {
        return true;
    }
    // Documentation prefix (2001:db8::/32)
    if segments[0] == 0x2001 && segments[1] == 0x0db8 {
        return true;
    }
    // Benchmarking (2001:2::/48)
    if segments[0] == 0x2001 && segments[1] == 0x0002 && segments[2] == 0x0000 {
        return true;
    }

    false
}
