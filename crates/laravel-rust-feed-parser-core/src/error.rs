//! Error types for feed parsing, sanitisation, discovery, fetching, and caching.

use thiserror::Error;

/// Errors returned by feed parsing, discovery, fetching, and caching operations.
///
/// Mirrors `SimplePie\Exception` and `SimplePie::error()` in PHP with typed variants.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum FeedError {
    /// The input exceeded a configured size, depth, node, item, or attribute limit.
    #[error("resource limit exceeded ({limit}): {detail}")]
    LimitExceeded {
        /// The name of the limit that was exceeded.
        limit: &'static str,
        /// Human-readable detail about the exceeded bound.
        detail: String,
    },

    /// The XML input was malformed or could not be parsed.
    #[error("invalid XML: {0}")]
    InvalidXml(String),

    /// The document parsed as XML but did not contain a recognised RSS or Atom feed.
    #[error("document is not a valid RSS or Atom feed")]
    NotAFeed,

    /// The input character encoding could not be decoded.
    #[error("unsupported or invalid character encoding: {0}")]
    Encoding(String),

    /// A URL was invalid or rejected by the SSRF security policy.
    #[error("blocked or invalid URL: {0}")]
    BlockedUrl(String),

    /// A remote HTTP fetch exceeded the configured redirect limit.
    #[error("too many redirects (limit {max_redirects})")]
    TooManyRedirects {
        /// Configured redirect ceiling.
        max_redirects: usize,
    },

    /// A remote HTTP fetch returned an error or unsupported status code.
    #[error("HTTP fetch failed: {0}")]
    Http(String),

    /// A remote HTTP fetch timed out.
    #[error("HTTP fetch timed out: {0}")]
    Timeout(String),

    /// Feed autodiscovery could not find a feed at the target URL.
    #[error("no feed could be discovered at the requested URL")]
    FeedNotFound,

    /// The configured cache backend returned an error.
    #[error("cache error: {0}")]
    Cache(String),
}
