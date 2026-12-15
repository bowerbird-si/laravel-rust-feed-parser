//! The `feed_parser` configuration section for Laravel for Rust.

use std::time::Duration;

use laravel::config::{Env, Section};
use laravel::time::ExactDuration;
use laravel_rust_feed_parser_core::constants::LOCATOR_ALL;
use laravel_rust_feed_parser_core::{
    DEFAULT_AUTODISCOVERY_CACHE_DURATION_SECS, DEFAULT_CACHE_DURATION_SECS, FetchPolicy, ParseLimits,
    ParserConfig, SanitizerConfig,
};

/// Default `User-Agent` header sent by [`crate::FeedReader`].
pub const DEFAULT_USER_AGENT: &str = concat!("laravel-rust-feed-parser/", env!("CARGO_PKG_VERSION"));

/// Invalid `feed_parser` configuration setting.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
#[error("{message}")]
pub struct ConfigError {
    message: String,
}

impl ConfigError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

fn read_bool_env(env: &Env, name: &str) -> Option<bool> {
    let raw: String = env.get(name)?;
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "on" | "yes" => Some(true),
        "0" | "false" | "off" | "no" | "" => Some(false),
        _ => None,
    }
}

fn read_block_private_ips(env: &Env) -> Option<bool> {
    read_bool_env(env, "FEED_PARSER_BLOCK_PRIVATE_IPS")
}

fn read_allow_http(env: &Env) -> Option<bool> {
    read_bool_env(env, "FEED_PARSER_ALLOW_HTTP")
}

fn read_cache_enabled(env: &Env) -> Option<bool> {
    read_bool_env(env, "FEED_PARSER_CACHE_ENABLED")
}

fn read_force_cache_fallback(env: &Env) -> Option<bool> {
    read_bool_env(env, "FEED_PARSER_FORCE_CACHE_FALLBACK")
}

fn read_force_feed(env: &Env) -> Option<bool> {
    read_bool_env(env, "FEED_PARSER_FORCE_FEED")
}

fn read_order_by_date(env: &Env) -> Option<bool> {
    read_bool_env(env, "FEED_PARSER_ORDER_BY_DATE")
}

/// Application settings for RSS/Atom feed fetching, autodiscovery, caching, and parsing.
///
/// Read from `FEED_PARSER_*` environment variables when registered with
/// [`crate::FeedParserServiceProvider`].
///
/// ```
/// use std::time::Duration;
/// use laravel::Application;
/// use laravel_rust_feed_parser::FeedParserConfig;
///
/// let _builder = Application::configure().with_config(|config, _env| {
///     config.section_mut::<FeedParserConfig>().timeout = Duration::from_secs(15).into();
/// });
/// ```
#[derive(Debug, Clone, Section)]
#[non_exhaustive]
pub struct FeedParserConfig {
    /// Per-request HTTP timeout in seconds (`FEED_PARSER_TIMEOUT`, default: 10s).
    ///
    /// PHP equivalent: `SimplePie::set_timeout(10)`.
    #[env("FEED_PARSER_TIMEOUT", seconds, default = 10)]
    pub timeout: ExactDuration,

    /// Total deadline across redirects and body streaming (`FEED_PARSER_TOTAL_TIMEOUT`, default: 15s).
    #[env("FEED_PARSER_TOTAL_TIMEOUT", seconds, default = 15)]
    pub total_timeout: ExactDuration,

    /// Maximum HTTP redirects followed per request (`FEED_PARSER_MAX_REDIRECTS`, default: 5).
    #[env("FEED_PARSER_MAX_REDIRECTS", default = 5)]
    pub max_redirects: usize,

    /// Maximum HTTP response body size in bytes (`FEED_PARSER_MAX_RESPONSE_BYTES`, default: 5 MiB).
    #[env("FEED_PARSER_MAX_RESPONSE_BYTES", default = 5 * 1024 * 1024)]
    pub max_response_bytes: usize,

    /// Block private, loopback, link-local, multicast, and reserved IPs after DNS resolution
    /// and on every redirect (`FEED_PARSER_BLOCK_PRIVATE_IPS`, default: `true`).
    #[env(with = read_block_private_ips, default = true)]
    pub block_private_ips: bool,

    /// Allow plain `http://` URLs in addition to `https://` (`FEED_PARSER_ALLOW_HTTP`, default: `true`).
    #[env(with = read_allow_http, default = true)]
    pub allow_http: bool,

    /// `User-Agent` header sent on outgoing feed requests (`FEED_PARSER_USER_AGENT`).
    ///
    /// PHP equivalent: `SimplePie::set_useragent()`.
    #[env("FEED_PARSER_USER_AGENT", default = DEFAULT_USER_AGENT.to_owned())]
    pub user_agent: String,

    /// Enable caching of fetched feeds and autodiscovered URLs (`FEED_PARSER_CACHE_ENABLED`, default: `true`).
    ///
    /// PHP equivalent: `SimplePie::enable_cache(true)`.
    #[env(with = read_cache_enabled, default = true)]
    pub cache_enabled: bool,

    /// Named Laravel cache store to use, or `None` for the application's default store
    /// (`FEED_PARSER_CACHE_STORE`).
    #[env("FEED_PARSER_CACHE_STORE")]
    pub cache_store: Option<String>,

    /// Prefix applied to cache keys (`FEED_PARSER_CACHE_PREFIX`, default: `"feed_parser"`).
    #[env("FEED_PARSER_CACHE_PREFIX", default = "feed_parser".to_owned())]
    pub cache_prefix: String,

    /// Feed cache duration in seconds (`FEED_PARSER_CACHE_DURATION`, default: 3600s).
    ///
    /// PHP equivalent: `SimplePie::set_cache_duration(3600)`.
    #[env("FEED_PARSER_CACHE_DURATION", seconds, default = DEFAULT_CACHE_DURATION_SECS)]
    pub cache_duration: ExactDuration,

    /// Autodiscovery cache duration in seconds (`FEED_PARSER_AUTODISCOVERY_CACHE_DURATION`, default: 604800s).
    ///
    /// PHP equivalent: `SimplePie::set_autodiscovery_cache_duration(604800)`.
    #[env("FEED_PARSER_AUTODISCOVERY_CACHE_DURATION", seconds, default = DEFAULT_AUTODISCOVERY_CACHE_DURATION_SECS)]
    pub autodiscovery_cache_duration: ExactDuration,

    /// Return stale cached feed data when a remote revalidation fetch fails
    /// (`FEED_PARSER_FORCE_CACHE_FALLBACK`, default: `false`).
    ///
    /// PHP equivalent: `SimplePie::force_cache_fallback(false)`.
    #[env(with = read_force_cache_fallback, default = false)]
    pub force_cache_fallback: bool,

    /// Bitmask of SimplePie autodiscovery strategies (`FEED_PARSER_AUTODISCOVERY_LEVEL`, default: `LOCATOR_ALL`).
    ///
    /// PHP equivalent: `SimplePie::set_autodiscovery_level(SimplePie::LOCATOR_ALL)`.
    #[env("FEED_PARSER_AUTODISCOVERY_LEVEL", default = LOCATOR_ALL)]
    pub autodiscovery_level: u32,

    /// Maximum candidate URLs checked during autodiscovery (`FEED_PARSER_MAX_CHECKED_FEEDS`, default: 10).
    ///
    /// PHP equivalent: `SimplePie::set_max_checked_feeds(10)`.
    #[env("FEED_PARSER_MAX_CHECKED_FEEDS", default = 10)]
    pub max_checked_feeds: usize,

    /// Bypass MIME sniffing and autodiscovery and parse the response directly as a feed
    /// (`FEED_PARSER_FORCE_FEED`, default: `false`).
    ///
    /// PHP equivalent: `SimplePie::force_feed(false)`.
    #[env(with = read_force_feed, default = false)]
    pub force_feed: bool,

    /// Order parsed items by date descending, with dateless items first
    /// (`FEED_PARSER_ORDER_BY_DATE`, default: `true`).
    ///
    /// PHP equivalent: `SimplePie::enable_order_by_date(true)`.
    #[env(with = read_order_by_date, default = true)]
    pub order_by_date: bool,

    /// Optional per-feed item limit; 0 retains all items up to `limits.max_items`
    /// (`FEED_PARSER_ITEM_LIMIT`, default: 0).
    ///
    /// PHP equivalent: `SimplePie::set_item_limit(0)`.
    #[env("FEED_PARSER_ITEM_LIMIT", default = 0)]
    pub item_limit: usize,

    /// XML and HTML resource bounds.
    pub limits: ParseLimits,

    /// SimplePie HTML sanitisation settings.
    pub sanitizer: SanitizerConfig,
}

impl FeedParserConfig {
    /// Validate configuration bounds before booting or building a [`crate::FeedReader`].
    pub fn validate(&self) -> Result<(), ConfigError> {
        let timeout = Duration::from(self.timeout);
        let total_timeout = Duration::from(self.total_timeout);
        if timeout.is_zero() {
            return Err(ConfigError::new("feed_parser.timeout must be greater than zero"));
        }
        if total_timeout < timeout {
            return Err(ConfigError::new(
                "feed_parser.total_timeout must be greater than or equal to feed_parser.timeout",
            ));
        }
        if self.max_response_bytes == 0 {
            return Err(ConfigError::new(
                "feed_parser.max_response_bytes must be greater than zero",
            ));
        }
        if self.user_agent.trim().is_empty() {
            return Err(ConfigError::new("feed_parser.user_agent must not be empty"));
        }
        if self.limits.max_document_bytes == 0 {
            return Err(ConfigError::new(
                "feed_parser.limits.max_document_bytes must be greater than zero",
            ));
        }
        Ok(())
    }

    /// Build the core [`FetchPolicy`] derived from this configuration.
    #[must_use]
    pub fn fetch_policy(&self) -> FetchPolicy {
        FetchPolicy::new()
            .max_redirects(self.max_redirects)
            .max_response_bytes(self.max_response_bytes)
            .timeout(Duration::from(self.timeout))
            .total_timeout(Duration::from(self.total_timeout))
            .block_private_ips(self.block_private_ips)
            .allow_http(self.allow_http)
            .max_checked_feeds(self.max_checked_feeds)
            .user_agent(self.user_agent.clone())
    }

    /// Build the core [`ParserConfig`] derived from this configuration.
    #[must_use]
    pub fn parser_config(&self) -> ParserConfig {
        ParserConfig::new()
            .order_by_date(self.order_by_date)
            .item_limit(self.item_limit)
            .limits(self.limits.clone())
            .sanitizer(self.sanitizer.clone())
    }
}
