// Ported from simplepie/simplepie 1.9.0 (BSD-3-Clause)
// Source: https://github.com/simplepie/simplepie

//! Rust port of [`simplepie/simplepie`](https://github.com/simplepie/simplepie):
//! fault-tolerant RSS and Atom feed parser with HTML sanitisation, autodiscovery,
//! SSRF-safe HTTP fetching through Laravel for Rust's HTTP client, and framework caching.
//!
//! Community package, not affiliated with Laravel.
//!
//! ```
//! use laravel_rust_feed_parser::FeedParser;
//!
//! let xml = r#"<rss version="2.0"><channel><title>Example Feed</title><item><title>Hello</title></item></channel></rss>"#;
//! let feed = FeedParser::new().parse_str(xml).unwrap();
//! assert_eq!(feed.title(), Some("Example Feed"));
//! assert_eq!(feed.item_quantity(0), 1);
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod config;
mod fetcher;
pub mod provider;
pub mod reader;

pub use crate::config::{ConfigError, DEFAULT_USER_AGENT, FeedParserConfig};
pub use crate::provider::FeedParserServiceProvider;
pub use crate::reader::FeedReader;
pub use laravel_rust_feed_parser_core::{
    Author, CachedDiscovery, CachedFeed, Caption, Category, Copyright, Credit,
    DEFAULT_AUTODISCOVERY_CACHE_DURATION_SECS, DEFAULT_CACHE_DURATION_SECS, DiscoveredLinks, Enclosure, Feed,
    FeedCache, FeedError, FeedImage, FeedMetadata, FeedParser, FetchPolicy, Item, MemoryFeedCache,
    ParseLimits, ParserConfig, Rating, Restriction, Sanitizer, SanitizerConfig, Source, Thumbnail, XmlNode,
    absolutize_url, cache_key, constants, decode_to_utf8, detect_xml_encodings, extract_html_links,
    format_gmdate, is_blocked_hostname, is_blocked_ip, is_feed_response, parse_date, sniff_content_type,
};
