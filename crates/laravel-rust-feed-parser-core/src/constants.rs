// Ported from simplepie/simplepie 1.9.0 (BSD-3-Clause)
// Source: src/SimplePie.php

//! Feed type bitflags, XML namespace URIs, construct flags, and locator bitflags.
//!
//! Mirrors the class constants of `SimplePie\SimplePie` in PHP.

/// Default HTTP `Accept` header sent when fetching or discovering feeds
/// (`SimplePie::DEFAULT_HTTP_ACCEPT_HEADER` in PHP).
pub const DEFAULT_HTTP_ACCEPT_HEADER: &str = "application/atom+xml, application/rss+xml, application/rdf+xml;q=0.9, application/xml;q=0.8, text/xml;q=0.8, text/html;q=0.7, unknown/unknown;q=0.1, application/unknown;q=0.1, */*;q=0.1";

/// No autodiscovery (`SimplePie::LOCATOR_NONE` in PHP).
pub const LOCATOR_NONE: u32 = 0;
/// Feed `<link>`, `<a>`, and `<area>` autodiscovery (`SimplePie::LOCATOR_AUTODISCOVERY` in PHP).
pub const LOCATOR_AUTODISCOVERY: u32 = 1;
/// Local feed file extension autodiscovery (`SimplePie::LOCATOR_LOCAL_EXTENSION` in PHP).
pub const LOCATOR_LOCAL_EXTENSION: u32 = 2;
/// Local feed URL keyword autodiscovery (`SimplePie::LOCATOR_LOCAL_BODY` in PHP).
pub const LOCATOR_LOCAL_BODY: u32 = 4;
/// Remote feed file extension autodiscovery (`SimplePie::LOCATOR_REMOTE_EXTENSION` in PHP).
pub const LOCATOR_REMOTE_EXTENSION: u32 = 8;
/// Remote feed URL keyword autodiscovery (`SimplePie::LOCATOR_REMOTE_BODY` in PHP).
pub const LOCATOR_REMOTE_BODY: u32 = 16;
/// All autodiscovery strategies (`SimplePie::LOCATOR_ALL` in PHP).
pub const LOCATOR_ALL: u32 = 31;

/// No known feed type (`SimplePie::TYPE_NONE` in PHP).
pub const TYPE_NONE: u32 = 0;
/// RSS 0.90 (`SimplePie::TYPE_RSS_090` in PHP).
pub const TYPE_RSS_090: u32 = 1;
/// RSS 0.91 Netscape (`SimplePie::TYPE_RSS_091_NETSCAPE` in PHP).
pub const TYPE_RSS_091_NETSCAPE: u32 = 2;
/// RSS 0.91 Userland (`SimplePie::TYPE_RSS_091_USERLAND` in PHP).
pub const TYPE_RSS_091_USERLAND: u32 = 4;
/// RSS 0.91 both Netscape and Userland (`SimplePie::TYPE_RSS_091` in PHP).
pub const TYPE_RSS_091: u32 = 6;
/// RSS 0.92 (`SimplePie::TYPE_RSS_092` in PHP).
pub const TYPE_RSS_092: u32 = 8;
/// RSS 0.93 (`SimplePie::TYPE_RSS_093` in PHP).
pub const TYPE_RSS_093: u32 = 16;
/// RSS 0.94 (`SimplePie::TYPE_RSS_094` in PHP).
pub const TYPE_RSS_094: u32 = 32;
/// RSS 1.0 (`SimplePie::TYPE_RSS_10` in PHP).
pub const TYPE_RSS_10: u32 = 64;
/// RSS 2.0 (`SimplePie::TYPE_RSS_20` in PHP).
pub const TYPE_RSS_20: u32 = 128;
/// RDF-based RSS: RSS 0.90 and RSS 1.0 (`SimplePie::TYPE_RSS_RDF` in PHP).
pub const TYPE_RSS_RDF: u32 = 65;
/// Non-RDF syndication RSS: RSS 0.91..0.94 and RSS 2.0 (`SimplePie::TYPE_RSS_SYNDICATION` in PHP).
pub const TYPE_RSS_SYNDICATION: u32 = 190;
/// All RSS versions (`SimplePie::TYPE_RSS_ALL` in PHP).
pub const TYPE_RSS_ALL: u32 = 255;
/// Atom 0.3 (`SimplePie::TYPE_ATOM_03` in PHP).
pub const TYPE_ATOM_03: u32 = 256;
/// Atom 1.0 (`SimplePie::TYPE_ATOM_10` in PHP).
pub const TYPE_ATOM_10: u32 = 512;
/// All Atom versions (`SimplePie::TYPE_ATOM_ALL` in PHP).
pub const TYPE_ATOM_ALL: u32 = 768;
/// All supported feed types (`SimplePie::TYPE_ALL` in PHP).
pub const TYPE_ALL: u32 = 1023;

/// No construct (`SimplePie::CONSTRUCT_NONE` in PHP).
pub const CONSTRUCT_NONE: u32 = 0;
/// Plain text construct (`SimplePie::CONSTRUCT_TEXT` in PHP).
pub const CONSTRUCT_TEXT: u32 = 1;
/// HTML construct (`SimplePie::CONSTRUCT_HTML` in PHP).
pub const CONSTRUCT_HTML: u32 = 2;
/// XHTML construct (`SimplePie::CONSTRUCT_XHTML` in PHP).
pub const CONSTRUCT_XHTML: u32 = 4;
/// Base64-encoded construct (`SimplePie::CONSTRUCT_BASE64` in PHP).
pub const CONSTRUCT_BASE64: u32 = 8;
/// IRI construct (`SimplePie::CONSTRUCT_IRI` in PHP).
pub const CONSTRUCT_IRI: u32 = 16;
/// Construct that may contain HTML (`SimplePie::CONSTRUCT_MAYBE_HTML` in PHP).
pub const CONSTRUCT_MAYBE_HTML: u32 = 32;
/// All construct flags (`SimplePie::CONSTRUCT_ALL` in PHP).
pub const CONSTRUCT_ALL: u32 = 63;

/// XML namespace (`SimplePie::NAMESPACE_XML` in PHP).
pub const NAMESPACE_XML: &str = "http://www.w3.org/XML/1998/namespace";
/// Atom 1.0 namespace (`SimplePie::NAMESPACE_ATOM_10` in PHP).
pub const NAMESPACE_ATOM_10: &str = "http://www.w3.org/2005/Atom";
/// Atom 0.3 namespace (`SimplePie::NAMESPACE_ATOM_03` in PHP).
pub const NAMESPACE_ATOM_03: &str = "http://purl.org/atom/ns#";
/// RDF namespace (`SimplePie::NAMESPACE_RDF` in PHP).
pub const NAMESPACE_RDF: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#";
/// RSS 0.90 namespace (`SimplePie::NAMESPACE_RSS_090` in PHP).
pub const NAMESPACE_RSS_090: &str = "http://my.netscape.com/rdf/simple/0.9/";
/// RSS 1.0 namespace (`SimplePie::NAMESPACE_RSS_10` in PHP).
pub const NAMESPACE_RSS_10: &str = "http://purl.org/rss/1.0/";
/// RSS 1.0 Content Module namespace (`SimplePie::NAMESPACE_RSS_10_MODULES_CONTENT` in PHP).
pub const NAMESPACE_RSS_10_MODULES_CONTENT: &str = "http://purl.org/rss/1.0/modules/content/";
/// RSS 2.0 namespace (`SimplePie::NAMESPACE_RSS_20` in PHP).
pub const NAMESPACE_RSS_20: &str = "";
/// Dublin Core 1.0 namespace (`SimplePie::NAMESPACE_DC_10` in PHP).
pub const NAMESPACE_DC_10: &str = "http://purl.org/dc/elements/1.0/";
/// Dublin Core 1.1 namespace (`SimplePie::NAMESPACE_DC_11` in PHP).
pub const NAMESPACE_DC_11: &str = "http://purl.org/dc/elements/1.1/";
/// W3C Basic Geo WGS84 namespace (`SimplePie::NAMESPACE_W3C_BASIC_GEO` in PHP).
pub const NAMESPACE_W3C_BASIC_GEO: &str = "http://www.w3.org/2003/01/geo/wgs84_pos#";
/// GeoRSS namespace (`SimplePie::NAMESPACE_GEORSS` in PHP).
pub const NAMESPACE_GEORSS: &str = "http://www.georss.org/georss";
/// Media RSS namespace (`SimplePie::NAMESPACE_MEDIARSS` in PHP).
pub const NAMESPACE_MEDIARSS: &str = "http://search.yahoo.com/mrss/";
/// Wrong Media RSS namespace #1 (`SimplePie::NAMESPACE_MEDIARSS_WRONG` in PHP).
pub const NAMESPACE_MEDIARSS_WRONG: &str = "http://search.yahoo.com/mrss";
/// Wrong Media RSS namespace #2 (`SimplePie::NAMESPACE_MEDIARSS_WRONG2` in PHP).
pub const NAMESPACE_MEDIARSS_WRONG2: &str = "http://video.search.yahoo.com/mrss";
/// Wrong Media RSS namespace #3 (`SimplePie::NAMESPACE_MEDIARSS_WRONG3` in PHP).
pub const NAMESPACE_MEDIARSS_WRONG3: &str = "http://video.search.yahoo.com/mrss/";
/// Wrong Media RSS namespace #4 (`SimplePie::NAMESPACE_MEDIARSS_WRONG4` in PHP).
pub const NAMESPACE_MEDIARSS_WRONG4: &str = "http://www.rssboard.org/media-rss";
/// Wrong Media RSS namespace #5 (`SimplePie::NAMESPACE_MEDIARSS_WRONG5` in PHP).
pub const NAMESPACE_MEDIARSS_WRONG5: &str = "http://www.rssboard.org/media-rss/";
/// iTunes podcast namespace (`SimplePie::NAMESPACE_ITUNES` in PHP).
pub const NAMESPACE_ITUNES: &str = "http://www.itunes.com/dtds/podcast-1.0.dtd";
/// XHTML namespace (`SimplePie::NAMESPACE_XHTML` in PHP).
pub const NAMESPACE_XHTML: &str = "http://www.w3.org/1999/xhtml";
/// IANA link relations registry prefix (`SimplePie::IANA_LINK_RELATIONS_REGISTRY` in PHP).
pub const IANA_LINK_RELATIONS_REGISTRY: &str = "http://www.iana.org/assignments/relation/";
