// Ported from simplepie/simplepie 1.9.0 (BSD-3-Clause)
// Source: https://github.com/simplepie/simplepie

//! Framework-free core for the Rust port of [`simplepie/simplepie`](https://github.com/simplepie/simplepie).
//!
//! Provides fault-tolerant RSS (0.90, 0.91, 0.92, 0.93, 0.94, 1.0, 2.0) and Atom (0.3, 1.0)
//! parsing with Dublin Core, iTunes, Media RSS, GeoRSS, and `content:encoded` support,
//! character-set detection and transcoding, date parsing with timezone normalisation,
//! SimplePie HTML sanitisation, HTML feed autodiscovery, SSRF URL/IP validation policies,
//! and a framework-free cache interface.
//!
//! ```
//! use laravel_rust_feed_parser_core::FeedParser;
//!
//! let xml = r#"<rss version="2.0"><channel><title>Example Feed</title><item><title>Hello</title></item></channel></rss>"#;
//! let feed = FeedParser::new().parse_str(xml).unwrap();
//! assert_eq!(feed.title(), Some("Example Feed"));
//! assert_eq!(feed.item_quantity(0), 1);
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod cache;
pub mod constants;
pub mod date;
pub mod discovery;
pub mod encoding;
pub mod entities;
pub mod error;
pub(crate) mod html;
pub mod iri;
pub mod limits;
pub mod model;
pub mod parser;
pub mod sanitize;
pub mod security;
pub mod xml_tree;

pub use crate::cache::{
    CachedDiscovery, CachedFeed, DEFAULT_AUTODISCOVERY_CACHE_DURATION_SECS, DEFAULT_CACHE_DURATION_SECS,
    FeedCache, MemoryFeedCache, cache_key,
};
pub use crate::date::{format_gmdate, parse_date};
pub use crate::discovery::{DiscoveredLinks, extract_html_links, is_feed_response, sniff_content_type};
pub use crate::encoding::{decode_to_utf8, detect_xml_encodings};
pub use crate::error::FeedError;
pub use crate::iri::absolutize_url;
pub use crate::limits::ParseLimits;
pub use crate::model::{
    Author, Caption, Category, Copyright, Credit, Enclosure, Feed, FeedImage, Item, Rating, Restriction,
    Source, Thumbnail,
};
pub use crate::parser::{FeedMetadata, FeedParser, ParserConfig};
pub use crate::sanitize::{Sanitizer, SanitizerConfig};
pub use crate::security::{FetchPolicy, is_blocked_hostname, is_blocked_ip};
pub use crate::xml_tree::XmlNode;
