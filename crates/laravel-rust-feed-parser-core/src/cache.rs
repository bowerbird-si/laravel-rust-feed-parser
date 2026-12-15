// Ported from simplepie/simplepie 1.9.0 (BSD-3-Clause)
// Source: src/Cache/DataCache.php, src/Cache/NameFilter.php

//! Framework-free feed and autodiscovery cache traits and in-memory store.
//!
//! Mirrors `SimplePie\Cache\DataCache` and `SimplePie\Cache\NameFilter` in PHP.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::FeedError;
use crate::model::Feed;

/// Default feed cache duration (3,600 seconds / 1 hour; `SimplePie::set_cache_duration()`).
pub const DEFAULT_CACHE_DURATION_SECS: u64 = 3_600;

/// Default autodiscovery cache duration (604,800 seconds / 7 days; `SimplePie::set_autodiscovery_cache_duration()`).
pub const DEFAULT_AUTODISCOVERY_CACHE_DURATION_SECS: u64 = 604_800;

/// A cached feed or autodiscovery record with conditional HTTP revalidation metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CachedFeed {
    /// Parsed feed payload.
    pub feed: Feed,
    /// HTTP `ETag` header returned when the feed was fetched.
    pub etag: Option<String>,
    /// HTTP `Last-Modified` header returned when the feed was fetched.
    pub last_modified: Option<String>,
    /// Unix timestamp (seconds) when the cached entry becomes stale and should be revalidated.
    pub expires_at: u64,
}

impl CachedFeed {
    /// Create a new [`CachedFeed`] expiring after `ttl` from `now_secs`.
    #[must_use]
    pub fn new(
        feed: Feed,
        etag: Option<String>,
        last_modified: Option<String>,
        now_secs: u64,
        ttl: Duration,
    ) -> Self {
        Self {
            feed,
            etag,
            last_modified,
            expires_at: now_secs.saturating_add(ttl.as_secs()),
        }
    }

    /// Returns `true` if this entry is still fresh at `now_secs`.
    #[must_use]
    pub fn is_fresh(&self, now_secs: u64) -> bool {
        self.expires_at > now_secs
    }
}

/// A cached autodiscovery mapping from a page URL to its discovered feed URL.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CachedDiscovery {
    /// Original page URL requested by the caller.
    pub page_url: String,
    /// Discovered feed URL.
    pub feed_url: String,
    /// Unix timestamp (seconds) when this mapping expires.
    pub expires_at: u64,
}

impl CachedDiscovery {
    /// Create a new [`CachedDiscovery`] expiring after `ttl` from `now_secs`.
    #[must_use]
    pub fn new(page_url: String, feed_url: String, now_secs: u64, ttl: Duration) -> Self {
        Self {
            page_url,
            feed_url,
            expires_at: now_secs.saturating_add(ttl.as_secs()),
        }
    }

    /// Returns `true` if this discovery entry is still fresh at `now_secs`.
    #[must_use]
    pub fn is_fresh(&self, now_secs: u64) -> bool {
        self.expires_at > now_secs
    }
}

/// Compute a safe, fixed-length ASCII cache key for a feed URL (`SimplePie::get_cache_filename()`).
#[must_use]
pub fn cache_key(prefix: &str, url: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(url.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(prefix.len() + 1 + 64);
    hex.push_str(prefix);
    if !prefix.is_empty() && !prefix.ends_with(':') {
        hex.push(':');
    }
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

/// Current Unix timestamp in seconds.
#[must_use]
pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Synchronous cache backend for framework-free usage (`SimplePie\Cache\DataCache` in PHP).
pub trait FeedCache: Send + Sync {
    /// Retrieve cached bytes by key, returning `Ok(None)` on a cache miss.
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, FeedError>;

    /// Store bytes under `key` with a time-to-live duration.
    fn set(&self, key: &str, value: &[u8], ttl: Duration) -> Result<(), FeedError>;

    /// Delete a cached entry by key.
    fn delete(&self, key: &str) -> Result<(), FeedError>;
}

/// Simple in-memory [`FeedCache`] implementation useful for standalone tools and tests.
#[derive(Debug, Default)]
pub struct MemoryFeedCache {
    entries: Mutex<HashMap<String, (Vec<u8>, u64)>>,
}

impl MemoryFeedCache {
    /// Create an empty [`MemoryFeedCache`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl FeedCache for MemoryFeedCache {
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, FeedError> {
        let now = now_unix_secs();
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| FeedError::Cache("memory cache lock poisoned".to_owned()))?;
        if let Some((bytes, expires_at)) = guard.get(key) {
            if *expires_at == 0 || *expires_at > now {
                return Ok(Some(bytes.clone()));
            }
            guard.remove(key);
        }
        Ok(None)
    }

    fn set(&self, key: &str, value: &[u8], ttl: Duration) -> Result<(), FeedError> {
        let expires_at = if ttl.is_zero() {
            0
        } else {
            now_unix_secs().saturating_add(ttl.as_secs().max(1))
        };
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| FeedError::Cache("memory cache lock poisoned".to_owned()))?;
        guard.insert(key.to_owned(), (value.to_vec(), expires_at));
        Ok(())
    }

    fn delete(&self, key: &str) -> Result<(), FeedError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| FeedError::Cache("memory cache lock poisoned".to_owned()))?;
        guard.remove(key);
        Ok(())
    }
}
