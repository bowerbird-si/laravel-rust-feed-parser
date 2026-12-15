// Ported from simplepie/simplepie 1.9.0 (BSD-3-Clause)
// Source: src/SimplePie.php, src/Item.php, src/Source.php, src/Misc.php

//! High-level feed parser extracting typed [`Feed`] and [`Item`] values from XML bytes.

use std::collections::BTreeMap;

use md5::{Digest, Md5};

use crate::constants::{
    CONSTRUCT_BASE64, CONSTRUCT_HTML, CONSTRUCT_IRI, CONSTRUCT_MAYBE_HTML, CONSTRUCT_TEXT, CONSTRUCT_XHTML,
    IANA_LINK_RELATIONS_REGISTRY, NAMESPACE_ATOM_03, NAMESPACE_ATOM_10, NAMESPACE_DC_10, NAMESPACE_DC_11,
    NAMESPACE_GEORSS, NAMESPACE_ITUNES, NAMESPACE_MEDIARSS, NAMESPACE_RDF, NAMESPACE_RSS_10,
    NAMESPACE_RSS_10_MODULES_CONTENT, NAMESPACE_RSS_20, NAMESPACE_RSS_090, NAMESPACE_W3C_BASIC_GEO, TYPE_ALL,
    TYPE_ATOM_03, TYPE_ATOM_10, TYPE_NONE, TYPE_RSS_10, TYPE_RSS_20, TYPE_RSS_090, TYPE_RSS_091,
    TYPE_RSS_091_NETSCAPE, TYPE_RSS_091_USERLAND, TYPE_RSS_092, TYPE_RSS_093, TYPE_RSS_094, TYPE_RSS_ALL,
    TYPE_RSS_SYNDICATION,
};
use crate::date::parse_date;
use crate::encoding::decode_to_utf8_with_http_charset;
use crate::error::FeedError;
use crate::iri::is_isegment_nz_nc;
use crate::limits::ParseLimits;
use crate::model::{
    Author, Caption, Category, Copyright, Credit, Enclosure, Feed, FeedImage, Item, Rating, Restriction,
    Source, Thumbnail, sort_items_by_date, unique_vec,
};
use crate::sanitize::{Sanitizer, SanitizerConfig};
use crate::xml_tree::{XmlNode, parse_xml};

/// Configuration for [`FeedParser`], mirroring `SimplePie\SimplePie` parser options.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ParserConfig {
    /// Order items by date descending, with dateless items first (default: `true`; `SimplePie::enable_order_by_date()`).
    pub order_by_date: bool,
    /// Optional explicit input character encoding override (`SimplePie::set_input_encoding()`).
    pub input_encoding: Option<String>,
    /// Optional per-feed item limit (0 means use `limits.max_items`; `SimplePie::set_item_limit()`).
    pub item_limit: usize,
    /// Resource bounds for untrusted XML and HTML input.
    pub limits: ParseLimits,
    /// HTML and text construct sanitisation rules.
    pub sanitizer: SanitizerConfig,
}

impl Default for ParserConfig {
    fn default() -> Self {
        Self {
            order_by_date: true,
            input_encoding: None,
            item_limit: 0,
            limits: ParseLimits::default(),
            sanitizer: SanitizerConfig::default(),
        }
    }
}

impl ParserConfig {
    /// Create a [`ParserConfig`] with SimplePie defaults and conservative resource bounds.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Enable or disable date-based item ordering (`SimplePie::enable_order_by_date()`).
    #[must_use]
    pub fn order_by_date(mut self, enable: bool) -> Self {
        self.order_by_date = enable;
        self
    }

    /// Override input character encoding detection (`SimplePie::set_input_encoding()`).
    #[must_use]
    pub fn input_encoding(mut self, encoding: impl Into<String>) -> Self {
        self.input_encoding = Some(encoding.into());
        self
    }

    /// Limit the number of items retained from a parsed feed (`SimplePie::set_item_limit()`).
    #[must_use]
    pub fn item_limit(mut self, limit: usize) -> Self {
        self.item_limit = limit;
        self
    }

    /// Set XML/HTML resource limits.
    #[must_use]
    pub fn limits(mut self, limits: ParseLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Set HTML sanitiser configuration.
    #[must_use]
    pub fn sanitizer(mut self, sanitizer: SanitizerConfig) -> Self {
        self.sanitizer = sanitizer;
        self
    }
}

/// Optional HTTP response metadata passed alongside raw XML bytes when parsing a fetched feed.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct FeedMetadata {
    /// Final feed URL after redirects and autodiscovery.
    pub feed_url: Option<String>,
    /// Permanent URL (original URL or first HTTP 301 destination).
    pub permanent_url: Option<String>,
    /// HTTP status code (0 for local/raw parsing).
    pub status_code: u16,
    /// Lowercase response headers (e.g. `link`, `content-language`).
    pub headers: BTreeMap<String, String>,
    /// Candidate feed URLs discovered during autodiscovery.
    pub discovered_feeds: Vec<String>,
}

/// Framework-free RSS and Atom feed parser (`SimplePie\SimplePie` in PHP).
#[derive(Debug, Clone, Default)]
pub struct FeedParser {
    config: ParserConfig,
}

impl FeedParser {
    /// Create a [`FeedParser`] with default settings.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a [`FeedParser`] with explicit [`ParserConfig`].
    #[must_use]
    pub fn with_config(config: ParserConfig) -> Self {
        Self { config }
    }

    /// Return the parser configuration.
    #[must_use]
    pub fn config(&self) -> &ParserConfig {
        &self.config
    }

    /// Parse a feed from raw XML bytes (handling BOM, XML declaration encoding, and transcoding).
    pub fn parse_bytes(&self, raw: &[u8]) -> Result<Feed, FeedError> {
        self.parse_with_metadata(raw, FeedMetadata::default())
    }

    /// Parse a feed from a UTF-8 XML string.
    pub fn parse_str(&self, xml: &str) -> Result<Feed, FeedError> {
        self.parse_bytes(xml.as_bytes())
    }

    /// Parse a feed from raw XML bytes with optional HTTP metadata (base URL, headers, status code).
    pub fn parse_with_metadata(&self, raw: &[u8], metadata: FeedMetadata) -> Result<Feed, FeedError> {
        let http_content_type = metadata.headers.get("content-type").map(String::as_str);
        let (utf8_xml, detected_encoding) = decode_to_utf8_with_http_charset(
            raw,
            self.config.input_encoding.as_deref(),
            http_content_type,
            &self.config.limits,
        )?;
        let root = parse_xml(&utf8_xml, &self.config.limits)?;
        let feed_type = detect_feed_type(&root);
        if feed_type == TYPE_NONE {
            return Err(FeedError::NotAFeed);
        }

        let sanitizer = Sanitizer::new(self.config.sanitizer.clone(), self.config.limits.clone());
        let mut feed = Feed {
            feed_type,
            feed_url: metadata.feed_url.clone(),
            permanent_url: metadata.permanent_url.clone(),
            status_code: metadata.status_code,
            detected_encoding,
            discovered_feeds: metadata.discovered_feeds,
            raw_root: root,
            ..Feed::default()
        };

        // Compute initial feed base (from feed_url) before resolving links, then recompute
        // base after extracting links (matching SimplePie::get_base()).
        let fallback_subscribe = feed
            .feed_url
            .as_deref()
            .map(|u| sanitizer.sanitize(u, CONSTRUCT_IRI, "").replace("&amp;", "&"))
            .unwrap_or_default();

        // Parse HTTP Link header if present (RFC 8288), applying the same IRI scheme policy.
        if let Some(link_hdr) = metadata.headers.get("link") {
            feed.header_links = parse_http_link_header(link_hdr, &sanitizer, &fallback_subscribe);
        }

        let mut budget_left = self.config.limits.max_total_text_bytes;
        feed.links = extract_feed_links(
            &feed,
            &sanitizer,
            &fallback_subscribe,
            &mut budget_left,
            self.config.limits.max_total_text_bytes,
        )?;
        feed.base = compute_feed_base(&feed, &fallback_subscribe);

        feed.title = extract_feed_title(&feed, &sanitizer);
        feed.description = extract_feed_description(&feed, &sanitizer);
        feed.authors = extract_feed_authors(&feed, &sanitizer);
        feed.contributors = extract_feed_contributors(&feed, &sanitizer);
        feed.categories = extract_feed_categories(&feed, &sanitizer);
        feed.copyright = extract_feed_copyright(&feed, &sanitizer);
        feed.language = extract_feed_language(&feed, &sanitizer, metadata.headers.get("content-language"));
        feed.latitude = extract_geo_lat(
            feed.channel_tags(NAMESPACE_W3C_BASIC_GEO, "lat"),
            feed.channel_tags(NAMESPACE_GEORSS, "point"),
        );
        feed.longitude = extract_geo_lon(
            feed.channel_tags(NAMESPACE_W3C_BASIC_GEO, "long"),
            feed.channel_tags(NAMESPACE_W3C_BASIC_GEO, "lon"),
            feed.channel_tags(NAMESPACE_GEORSS, "point"),
        );
        feed.image = extract_feed_image(&feed, &sanitizer);

        // Extract raw item nodes
        let mut raw_items: Vec<&XmlNode> = Vec::new();
        for tags in [
            feed.feed_tags(NAMESPACE_ATOM_10, "entry"),
            feed.feed_tags(NAMESPACE_ATOM_03, "entry"),
            feed.feed_tags(NAMESPACE_RSS_10, "item"),
            feed.feed_tags(NAMESPACE_RSS_090, "item"),
            feed.channel_tags(NAMESPACE_RSS_20, "item"),
        ]
        .into_iter()
        .flatten()
        {
            for node in tags {
                raw_items.push(node);
            }
        }

        if raw_items.len() > self.config.limits.max_items {
            return Err(FeedError::LimitExceeded {
                limit: "max_items",
                detail: format!(
                    "feed contains {} items, exceeding limit {}",
                    raw_items.len(),
                    self.config.limits.max_items
                ),
            });
        }

        let parent_media = ParentMediaDefaults::from_channel(&feed, &sanitizer);
        debit_model_budget(
            &mut budget_left,
            estimate_feed_header_bytes(&feed),
            self.config.limits.max_total_text_bytes,
        )?;
        let mut items = Vec::with_capacity(raw_items.len());
        for node in raw_items {
            let item = extract_item(
                node,
                &feed,
                &parent_media,
                &sanitizer,
                &self.config.limits,
                &mut budget_left,
            )?;
            items.push(item);
        }

        if self.config.order_by_date {
            sort_items_by_date(&mut items);
        }

        if self.config.item_limit > 0 && items.len() > self.config.item_limit {
            items.truncate(self.config.item_limit);
        }

        feed.items = items;
        Ok(feed)
    }
}

fn detect_feed_type(root: &XmlNode) -> u32 {
    let mut ty = TYPE_ALL;

    if root.child_tags(NAMESPACE_ATOM_10, "feed").is_some() {
        ty &= TYPE_ATOM_10;
    } else if root.child_tags(NAMESPACE_ATOM_03, "feed").is_some() {
        ty &= TYPE_ATOM_03;
    } else if let Some(rdf_list) = root.child_tags(NAMESPACE_RDF, "RDF") {
        let rdf = &rdf_list[0];
        let is_10 = rdf.child_tags(NAMESPACE_RSS_10, "channel").is_some()
            || rdf.child_tags(NAMESPACE_RSS_10, "image").is_some()
            || rdf.child_tags(NAMESPACE_RSS_10, "item").is_some()
            || rdf.child_tags(NAMESPACE_RSS_10, "textinput").is_some();
        let is_090 = rdf.child_tags(NAMESPACE_RSS_090, "channel").is_some()
            || rdf.child_tags(NAMESPACE_RSS_090, "image").is_some()
            || rdf.child_tags(NAMESPACE_RSS_090, "item").is_some()
            || rdf.child_tags(NAMESPACE_RSS_090, "textinput").is_some();
        if is_10 {
            ty &= TYPE_RSS_10;
        }
        if is_090 {
            ty &= TYPE_RSS_090;
        }
        if !is_10 && !is_090 {
            ty = TYPE_NONE;
        }
    } else if let Some(rss_list) = root.child_tags(NAMESPACE_RSS_20, "rss") {
        ty &= TYPE_RSS_ALL;
        if let Some(version) = rss_list[0].attr("version") {
            match version.trim() {
                "0.91" => {
                    ty &= TYPE_RSS_091;
                    if let Some(hour) = rss_list[0]
                        .child_tags(NAMESPACE_RSS_20, "skiphours")
                        .and_then(|v| v.first())
                        .and_then(|n| n.child_tags(NAMESPACE_RSS_20, "hour"))
                        .and_then(|v| v.first())
                    {
                        match hour.data.trim() {
                            "0" => ty &= TYPE_RSS_091_NETSCAPE,
                            "24" => ty &= TYPE_RSS_091_USERLAND,
                            _ => {}
                        }
                    }
                }
                "0.92" => ty &= TYPE_RSS_092,
                "0.93" => ty &= TYPE_RSS_093,
                "0.94" => ty &= TYPE_RSS_094,
                "2.0" => ty &= TYPE_RSS_20,
                _ => {}
            }
        }
    } else {
        ty = TYPE_NONE;
    }

    ty
}

fn atom_10_construct_type(node: &XmlNode) -> u32 {
    match node.attr("type").map(str::trim) {
        None | Some("text") => CONSTRUCT_TEXT,
        Some("html") => CONSTRUCT_HTML,
        Some("xhtml") => CONSTRUCT_XHTML,
        // Never fall back to raw unsanitised output on unknown Atom construct types.
        Some(_) => CONSTRUCT_TEXT,
    }
}

fn atom_10_content_construct_type(node: &XmlNode) -> Option<u32> {
    match node.attr("type") {
        None => Some(CONSTRUCT_TEXT),
        Some(ty) => {
            let mime = crate::discovery::parse_mime(ty);
            if mime == "text" || (mime.starts_with("text/") && mime != "text/html" && mime != "text/xhtml") {
                Some(CONSTRUCT_TEXT)
            } else if mime == "html" || mime == "text/html" {
                Some(CONSTRUCT_HTML)
            } else if mime == "xhtml"
                || mime == "application/xhtml+xml"
                || mime == "text/xhtml"
                || (mime.ends_with("+xml")
                    && !mime.starts_with("image/")
                    && !mime.starts_with("audio/")
                    && !mime.starts_with("video/"))
                || mime == "application/xml"
            {
                Some(CONSTRUCT_XHTML)
            } else {
                // Non-text binary payloads (e.g. image/png, application/octet-stream) are
                // omitted from HTML display getters rather than returned raw.
                None
            }
        }
    }
}

fn atom_03_construct_type(node: &XmlNode) -> u32 {
    let raw_type = node.attr("type").map(str::trim);
    let mut ty = match raw_type {
        None | Some("text/plain") => CONSTRUCT_TEXT,
        Some("text/html") => CONSTRUCT_HTML,
        Some("application/xhtml+xml") => CONSTRUCT_XHTML,
        Some(_) => CONSTRUCT_TEXT,
    };
    let explicit_known = matches!(
        raw_type,
        None | Some("text/plain") | Some("text/html") | Some("application/xhtml+xml")
    );
    if let Some(mode) = node.attr("mode") {
        match mode {
            "escaped" => {
                if !explicit_known {
                    ty = CONSTRUCT_HTML;
                }
            }
            "xml" => {
                if !explicit_known || ty == CONSTRUCT_TEXT {
                    ty = CONSTRUCT_XHTML;
                }
            }
            "base64" => {
                ty |= CONSTRUCT_BASE64;
            }
            _ => {}
        }
    }
    ty
}

fn node_base<'a>(node: &'a XmlNode, fallback: &'a str) -> &'a str {
    if node.xml_base_explicit && !node.xml_base.is_empty() {
        &node.xml_base
    } else {
        fallback
    }
}

fn compute_feed_base(feed: &Feed, fallback_subscribe: &str) -> String {
    if let Some(alt) = feed.link(0, "alternate") {
        return alt.to_owned();
    }
    if let Some(self_link) = feed.link(0, "self") {
        return self_link.to_owned();
    }
    fallback_subscribe.to_owned()
}

fn normalize_link_map(mut raw: BTreeMap<String, Vec<String>>) -> BTreeMap<String, Vec<String>> {
    // Merge short IANA relation names with full IANA URIs, deduplicating each list.
    let keys: Vec<String> = raw.keys().cloned().collect();
    let mut merged: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for key in &keys {
        if is_isegment_nz_nc(key) {
            let full = format!("{IANA_LINK_RELATIONS_REGISTRY}{key}");
            let mut combined = raw.get(key).cloned().unwrap_or_default();
            if let Some(full_list) = raw.get(&full) {
                combined.extend(full_list.iter().cloned());
            }
            combined = unique_vec(combined);
            merged.insert(key.clone(), combined.clone());
            merged.insert(full, combined);
        } else if let Some(short) = key.strip_prefix(IANA_LINK_RELATIONS_REGISTRY) {
            if !merged.contains_key(key) {
                let mut combined = raw.get(short).cloned().unwrap_or_default();
                if let Some(full_list) = raw.get(key) {
                    combined.extend(full_list.iter().cloned());
                }
                combined = unique_vec(combined);
                merged.insert(short.to_owned(), combined.clone());
                merged.insert(key.clone(), combined);
            }
        } else {
            let list = unique_vec(raw.remove(key).unwrap_or_default());
            merged.insert(key.clone(), list);
        }
    }

    merged
}

fn parse_http_link_header(header: &str, sanitizer: &Sanitizer, base: &str) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for part in header.split(',') {
        let trimmed = part.trim();
        let Some(start) = trimmed.find('<') else {
            continue;
        };
        let Some(end) = trimmed[start + 1..].find('>') else {
            continue;
        };
        let uri = trimmed[start + 1..start + 1 + end].trim();
        let sanitized = sanitizer.sanitize(uri, CONSTRUCT_IRI, base);
        if sanitized.is_empty() {
            continue;
        }
        let params = &trimmed[start + 1 + end + 1..];
        for param in params.split(';') {
            let p = param.trim();
            if let Some((k, v)) = p.split_once('=')
                && k.trim().eq_ignore_ascii_case("rel")
            {
                let rel = v.trim().trim_matches('"').to_ascii_lowercase();
                if !rel.is_empty() {
                    out.entry(rel).or_default().push(sanitized.clone());
                }
            }
        }
    }
    out
}

fn extract_feed_links(
    feed: &Feed,
    sanitizer: &Sanitizer,
    fallback_base: &str,
    budget_left: &mut usize,
    max_total_text_bytes: usize,
) -> Result<BTreeMap<String, Vec<String>>, FeedError> {
    let mut links: BTreeMap<String, Vec<String>> = BTreeMap::new();

    if let Some(tags) = feed.channel_tags(NAMESPACE_ATOM_10, "link") {
        for tag in tags {
            if let Some(href) = tag.attr("href") {
                let rel = tag.attr("rel").unwrap_or("alternate").to_owned();
                let url = sanitizer.sanitize(href, CONSTRUCT_IRI, node_base(tag, fallback_base));
                if !url.is_empty() {
                    debit_model_budget(
                        budget_left,
                        rel.len()
                            .saturating_add(url.len())
                            .saturating_mul(2)
                            .saturating_add(IANA_LINK_RELATIONS_REGISTRY.len()),
                        max_total_text_bytes,
                    )?;
                    links.entry(rel).or_default().push(url);
                }
            }
        }
    }
    if let Some(tags) = feed.channel_tags(NAMESPACE_ATOM_03, "link") {
        for tag in tags {
            if let Some(href) = tag.attr("href") {
                let rel = tag.attr("rel").unwrap_or("alternate").to_owned();
                let url = sanitizer.sanitize(href, CONSTRUCT_IRI, node_base(tag, fallback_base));
                if !url.is_empty() {
                    debit_model_budget(
                        budget_left,
                        rel.len()
                            .saturating_add(url.len())
                            .saturating_mul(2)
                            .saturating_add(IANA_LINK_RELATIONS_REGISTRY.len()),
                        max_total_text_bytes,
                    )?;
                    links.entry(rel).or_default().push(url);
                }
            }
        }
    }
    for ns in [NAMESPACE_RSS_10, NAMESPACE_RSS_090, NAMESPACE_RSS_20] {
        if let Some(tags) = feed.channel_tags(ns, "link")
            && let Some(first) = tags.first()
        {
            let url = sanitizer.sanitize(&first.data, CONSTRUCT_IRI, node_base(first, fallback_base));
            if !url.is_empty() {
                debit_model_budget(
                    budget_left,
                    url.len()
                        .saturating_mul(2)
                        .saturating_add(IANA_LINK_RELATIONS_REGISTRY.len()),
                    max_total_text_bytes,
                )?;
                links.entry("alternate".to_owned()).or_default().push(url);
            }
        }
    }

    Ok(normalize_link_map(links))
}

fn extract_feed_title(feed: &Feed, sanitizer: &Sanitizer) -> Option<String> {
    if let Some(tags) = feed.channel_tags(NAMESPACE_ATOM_10, "title") {
        return Some(sanitizer.sanitize(
            &tags[0].data,
            atom_10_construct_type(&tags[0]),
            node_base(&tags[0], &feed.base),
        ));
    }
    if let Some(tags) = feed.channel_tags(NAMESPACE_ATOM_03, "title") {
        return Some(sanitizer.sanitize(
            &tags[0].data,
            atom_03_construct_type(&tags[0]),
            node_base(&tags[0], &feed.base),
        ));
    }
    for ns in [NAMESPACE_RSS_10, NAMESPACE_RSS_090, NAMESPACE_RSS_20] {
        if let Some(tags) = feed.channel_tags(ns, "title") {
            return Some(sanitizer.sanitize(
                &tags[0].data,
                CONSTRUCT_MAYBE_HTML,
                node_base(&tags[0], &feed.base),
            ));
        }
    }
    for ns in [NAMESPACE_DC_11, NAMESPACE_DC_10] {
        if let Some(tags) = feed.channel_tags(ns, "title") {
            return Some(sanitizer.sanitize(&tags[0].data, CONSTRUCT_TEXT, ""));
        }
    }
    None
}

fn extract_feed_description(feed: &Feed, sanitizer: &Sanitizer) -> Option<String> {
    if let Some(tags) = feed.channel_tags(NAMESPACE_ATOM_10, "subtitle") {
        return Some(sanitizer.sanitize(
            &tags[0].data,
            atom_10_construct_type(&tags[0]),
            node_base(&tags[0], &feed.base),
        ));
    }
    if let Some(tags) = feed.channel_tags(NAMESPACE_ATOM_03, "tagline") {
        return Some(sanitizer.sanitize(
            &tags[0].data,
            atom_03_construct_type(&tags[0]),
            node_base(&tags[0], &feed.base),
        ));
    }
    for ns in [NAMESPACE_RSS_10, NAMESPACE_RSS_090] {
        if let Some(tags) = feed.channel_tags(ns, "description") {
            return Some(sanitizer.sanitize(
                &tags[0].data,
                CONSTRUCT_MAYBE_HTML,
                node_base(&tags[0], &feed.base),
            ));
        }
    }
    if let Some(tags) = feed.channel_tags(NAMESPACE_RSS_20, "description") {
        return Some(sanitizer.sanitize(&tags[0].data, CONSTRUCT_HTML, node_base(&tags[0], &feed.base)));
    }
    for ns in [NAMESPACE_DC_11, NAMESPACE_DC_10] {
        if let Some(tags) = feed.channel_tags(ns, "description") {
            return Some(sanitizer.sanitize(&tags[0].data, CONSTRUCT_TEXT, ""));
        }
    }
    for tag in ["summary", "subtitle"] {
        if let Some(tags) = feed.channel_tags(NAMESPACE_ITUNES, tag) {
            return Some(sanitizer.sanitize(&tags[0].data, CONSTRUCT_HTML, node_base(&tags[0], &feed.base)));
        }
    }
    None
}

fn extract_atom_people(
    tags: Option<&[XmlNode]>,
    ns: &str,
    uri_tag: &str,
    base: &str,
    sanitizer: &Sanitizer,
    single_only: bool,
) -> Vec<Author> {
    let mut out = Vec::new();
    let Some(list) = tags else {
        return out;
    };
    let iter_len = if single_only {
        list.len().min(1)
    } else {
        list.len()
    };
    for person in &list[..iter_len] {
        let name = person
            .child_tags(ns, "name")
            .and_then(|v| v.first())
            .map(|n| sanitizer.sanitize(&n.data, CONSTRUCT_TEXT, ""));
        let link = person
            .child_tags(ns, uri_tag)
            .and_then(|v| v.first())
            .and_then(|n| non_empty(sanitizer.sanitize(&n.data, CONSTRUCT_IRI, node_base(n, base))));
        let email = person
            .child_tags(ns, "email")
            .and_then(|v| v.first())
            .map(|n| sanitizer.sanitize(&n.data, CONSTRUCT_TEXT, ""));
        if name.is_some() || link.is_some() || email.is_some() {
            out.push(Author { name, link, email });
        }
    }
    out
}

fn extract_feed_authors(feed: &Feed, sanitizer: &Sanitizer) -> Vec<Author> {
    let mut authors = Vec::new();
    authors.extend(extract_atom_people(
        feed.channel_tags(NAMESPACE_ATOM_10, "author"),
        NAMESPACE_ATOM_10,
        "uri",
        &feed.base,
        sanitizer,
        false,
    ));
    authors.extend(extract_atom_people(
        feed.channel_tags(NAMESPACE_ATOM_03, "author"),
        NAMESPACE_ATOM_03,
        "url",
        &feed.base,
        sanitizer,
        true,
    ));
    for (ns, tag) in [
        (NAMESPACE_DC_11, "creator"),
        (NAMESPACE_DC_10, "creator"),
        (NAMESPACE_ITUNES, "author"),
    ] {
        if let Some(list) = feed.channel_tags(ns, tag) {
            for node in list {
                authors.push(Author {
                    name: Some(sanitizer.sanitize(&node.data, CONSTRUCT_TEXT, "")),
                    link: None,
                    email: None,
                });
            }
        }
    }
    unique_vec(authors)
}

fn extract_feed_contributors(feed: &Feed, sanitizer: &Sanitizer) -> Vec<Author> {
    let mut contributors = Vec::new();
    contributors.extend(extract_atom_people(
        feed.channel_tags(NAMESPACE_ATOM_10, "contributor"),
        NAMESPACE_ATOM_10,
        "uri",
        &feed.base,
        sanitizer,
        false,
    ));
    contributors.extend(extract_atom_people(
        feed.channel_tags(NAMESPACE_ATOM_03, "contributor"),
        NAMESPACE_ATOM_03,
        "url",
        &feed.base,
        sanitizer,
        false,
    ));
    unique_vec(contributors)
}

fn extract_feed_categories(feed: &Feed, sanitizer: &Sanitizer) -> Vec<Category> {
    let mut categories = Vec::new();
    if let Some(list) = feed.channel_tags(NAMESPACE_ATOM_10, "category") {
        for c in list {
            categories.push(Category {
                term: c.attr("term").map(|s| sanitizer.sanitize(s, CONSTRUCT_TEXT, "")),
                scheme: c
                    .attr("scheme")
                    .map(|s| sanitizer.sanitize(s, CONSTRUCT_TEXT, "")),
                label: c.attr("label").map(|s| sanitizer.sanitize(s, CONSTRUCT_TEXT, "")),
                kind: None,
            });
        }
    }
    if let Some(list) = feed.channel_tags(NAMESPACE_RSS_20, "category") {
        for c in list {
            categories.push(Category {
                term: Some(sanitizer.sanitize(&c.data, CONSTRUCT_TEXT, "")),
                scheme: c
                    .attr("domain")
                    .map(|s| sanitizer.sanitize(s, CONSTRUCT_TEXT, "")),
                label: None,
                kind: None,
            });
        }
    }
    for ns in [NAMESPACE_DC_11, NAMESPACE_DC_10] {
        if let Some(list) = feed.channel_tags(ns, "subject") {
            for c in list {
                categories.push(Category {
                    term: Some(sanitizer.sanitize(&c.data, CONSTRUCT_TEXT, "")),
                    scheme: None,
                    label: None,
                    kind: None,
                });
            }
        }
    }
    unique_vec(categories)
}

fn extract_feed_copyright(feed: &Feed, sanitizer: &Sanitizer) -> Option<String> {
    if let Some(tags) = feed.channel_tags(NAMESPACE_ATOM_10, "rights") {
        return Some(sanitizer.sanitize(
            &tags[0].data,
            atom_10_construct_type(&tags[0]),
            node_base(&tags[0], &feed.base),
        ));
    }
    if let Some(tags) = feed.channel_tags(NAMESPACE_ATOM_03, "copyright") {
        return Some(sanitizer.sanitize(
            &tags[0].data,
            atom_03_construct_type(&tags[0]),
            node_base(&tags[0], &feed.base),
        ));
    }
    for (ns, tag) in [
        (NAMESPACE_RSS_20, "copyright"),
        (NAMESPACE_DC_11, "rights"),
        (NAMESPACE_DC_10, "rights"),
    ] {
        if let Some(tags) = feed.channel_tags(ns, tag) {
            return Some(sanitizer.sanitize(&tags[0].data, CONSTRUCT_TEXT, ""));
        }
    }
    None
}

fn extract_feed_language(feed: &Feed, sanitizer: &Sanitizer, header_lang: Option<&String>) -> Option<String> {
    for (ns, tag) in [
        (NAMESPACE_RSS_20, "language"),
        (NAMESPACE_DC_11, "language"),
        (NAMESPACE_DC_10, "language"),
    ] {
        if let Some(tags) = feed.channel_tags(ns, tag) {
            return Some(sanitizer.sanitize(&tags[0].data, CONSTRUCT_TEXT, ""));
        }
    }
    for (ns, root_tag) in [
        (NAMESPACE_ATOM_10, "feed"),
        (NAMESPACE_ATOM_03, "feed"),
        (NAMESPACE_RDF, "RDF"),
    ] {
        if let Some(nodes) = feed.raw_root.child_tags(ns, root_tag)
            && let Some(first) = nodes.first()
        {
            // Match SimplePie: returns sanitized xml_lang (even empty string if Atom/RDF root exists without xml:lang?
            // Wait: in PHP `isset($node['xml_lang'])` is always true on parsed elements and returns ''!).
            return Some(sanitizer.sanitize(&first.xml_lang, CONSTRUCT_TEXT, ""));
        }
    }
    if let Some(lang) = header_lang {
        return Some(sanitizer.sanitize(lang, CONSTRUCT_TEXT, ""));
    }
    None
}

fn extract_feed_image(feed: &Feed, sanitizer: &Sanitizer) -> FeedImage {
    let title = [
        NAMESPACE_RSS_10,
        NAMESPACE_RSS_090,
        NAMESPACE_RSS_20,
        NAMESPACE_DC_11,
        NAMESPACE_DC_10,
    ]
    .into_iter()
    .find_map(|ns| feed.image_tags(ns, "title"))
    .map(|tags| sanitizer.sanitize(&tags[0].data, CONSTRUCT_TEXT, ""));

    let url = if let Some(tags) = feed.channel_tags(NAMESPACE_ITUNES, "image") {
        tags[0]
            .attr("href")
            .and_then(|h| non_empty(sanitizer.sanitize(h, CONSTRUCT_IRI, "")))
    } else if let Some(tags) = feed.channel_tags(NAMESPACE_ATOM_10, "logo") {
        non_empty(sanitizer.sanitize(&tags[0].data, CONSTRUCT_IRI, node_base(&tags[0], &feed.base)))
    } else if let Some(tags) = feed.channel_tags(NAMESPACE_ATOM_10, "icon") {
        non_empty(sanitizer.sanitize(&tags[0].data, CONSTRUCT_IRI, node_base(&tags[0], &feed.base)))
    } else {
        [NAMESPACE_RSS_10, NAMESPACE_RSS_090, NAMESPACE_RSS_20]
            .into_iter()
            .find_map(|ns| feed.image_tags(ns, "url"))
            .and_then(|tags| {
                non_empty(sanitizer.sanitize(&tags[0].data, CONSTRUCT_IRI, node_base(&tags[0], &feed.base)))
            })
    };

    let link = [NAMESPACE_RSS_10, NAMESPACE_RSS_090, NAMESPACE_RSS_20]
        .into_iter()
        .find_map(|ns| feed.image_tags(ns, "link"))
        .and_then(|tags| {
            non_empty(sanitizer.sanitize(&tags[0].data, CONSTRUCT_IRI, node_base(&tags[0], &feed.base)))
        });

    let has_rss20_img_url = feed.image_tags(NAMESPACE_RSS_20, "url").is_some();
    let is_syndication = (feed.feed_type & TYPE_RSS_SYNDICATION) != 0;

    let width = if let Some(tags) = feed.image_tags(NAMESPACE_RSS_20, "width") {
        Some(parse_php_int(&tags[0].data))
    } else if is_syndication && has_rss20_img_url {
        Some(88)
    } else {
        None
    };

    let height = if let Some(tags) = feed.image_tags(NAMESPACE_RSS_20, "height") {
        Some(parse_php_int(&tags[0].data))
    } else if is_syndication && has_rss20_img_url {
        Some(31)
    } else {
        None
    };

    FeedImage {
        title,
        url,
        link,
        width,
        height,
    }
}

fn extract_geo_lat(geo_lat: Option<&[XmlNode]>, georss_point: Option<&[XmlNode]>) -> Option<f64> {
    if let Some(tags) = geo_lat {
        return tags[0].data.trim().parse::<f64>().ok();
    }
    if let Some(tags) = georss_point {
        let parts: Vec<&str> = tags[0].data.trim().split(' ').collect();
        if parts.len() == 2 {
            let lat = parts[0].parse::<f64>().ok()?;
            let _lon = parts[1].parse::<f64>().ok()?;
            return Some(lat);
        }
    }
    None
}

fn extract_geo_lon(
    geo_long: Option<&[XmlNode]>,
    geo_lon: Option<&[XmlNode]>,
    georss_point: Option<&[XmlNode]>,
) -> Option<f64> {
    if let Some(tags) = geo_long {
        return tags[0].data.trim().parse::<f64>().ok();
    }
    if let Some(tags) = geo_lon {
        return tags[0].data.trim().parse::<f64>().ok();
    }
    if let Some(tags) = georss_point {
        let parts: Vec<&str> = tags[0].data.trim().split(' ').collect();
        if parts.len() == 2 {
            let _lat = parts[0].parse::<f64>().ok()?;
            let lon = parts[1].parse::<f64>().ok()?;
            return Some(lon);
        }
    }
    None
}

fn parse_php_int(s: &str) -> i32 {
    let trimmed = s.trim_start();
    let mut end = 0;
    let bytes = trimmed.as_bytes();
    if bytes.first().is_some_and(|&b| b == b'+' || b == b'-') {
        end = 1;
    }
    while end < bytes.len() && bytes[end].is_ascii_digit() {
        end += 1;
    }
    trimmed[..end].parse::<i32>().unwrap_or(0)
}

fn parse_php_i64(s: &str) -> i64 {
    let trimmed = s.trim_start();
    let mut end = 0;
    let bytes = trimmed.as_bytes();
    if bytes.first().is_some_and(|&b| b == b'+' || b == b'-') {
        end = 1;
    }
    while end < bytes.len() && bytes[end].is_ascii_digit() {
        end += 1;
    }
    trimmed[..end].parse::<i64>().unwrap_or(0)
}

fn parse_itunes_duration(raw: &str) -> i64 {
    let parts: Vec<&str> = raw.trim().split(':').collect();
    let mut total: i64 = 0;
    let mut mult: i64 = 1;
    for part in parts.iter().rev() {
        total = total.saturating_add(parse_php_i64(part).saturating_mul(mult));
        mult = mult.saturating_mul(60);
    }
    total
}

#[derive(Default, Clone)]
struct ParentMediaDefaults {
    captions: Vec<Caption>,
    categories: Vec<Category>,
    copyright: Option<Copyright>,
    credits: Vec<Credit>,
    description: Option<String>,
    hashes: Vec<String>,
    keywords: Vec<String>,
    player: Option<String>,
    ratings: Vec<Rating>,
    restrictions: Vec<Restriction>,
    thumbnails: Vec<String>,
    title: Option<String>,
}

impl ParentMediaDefaults {
    fn from_channel(feed: &Feed, sanitizer: &Sanitizer) -> Self {
        let mut d = Self::default();
        if let Some(tags) = feed.channel_tags(NAMESPACE_MEDIARSS, "text") {
            d.captions = unique_vec(extract_captions(tags, sanitizer));
        }
        let mut cats = Vec::new();
        if let Some(tags) = feed.channel_tags(NAMESPACE_MEDIARSS, "category") {
            cats.extend(extract_mrss_categories(tags, sanitizer));
        }
        if let Some(tags) = feed.channel_tags(NAMESPACE_ITUNES, "category") {
            cats.extend(extract_itunes_categories(tags, sanitizer));
        }
        d.categories = unique_vec(cats);

        if let Some(tags) = feed.channel_tags(NAMESPACE_MEDIARSS, "copyright") {
            d.copyright = Some(extract_mrss_copyright(&tags[0], sanitizer));
        }
        if let Some(tags) = feed.channel_tags(NAMESPACE_MEDIARSS, "credit") {
            d.credits = unique_vec(extract_credits(tags, sanitizer));
        }
        if let Some(tags) = feed.channel_tags(NAMESPACE_MEDIARSS, "description") {
            d.description = Some(sanitizer.sanitize(&tags[0].data, CONSTRUCT_TEXT, ""));
        }
        if let Some(tags) = feed.channel_tags(NAMESPACE_MEDIARSS, "hash") {
            d.hashes = unique_vec(extract_hashes(tags, sanitizer));
        }
        if let Some(tags) = feed.channel_tags(NAMESPACE_MEDIARSS, "keywords") {
            d.keywords = unique_vec(extract_keywords(&tags[0].data, sanitizer));
        } else if let Some(tags) = feed.channel_tags(NAMESPACE_ITUNES, "keywords") {
            d.keywords = unique_vec(extract_keywords(&tags[0].data, sanitizer));
        }
        if let Some(tags) = feed.channel_tags(NAMESPACE_MEDIARSS, "player")
            && let Some(url) = tags[0].attr("url")
        {
            d.player = non_empty(sanitizer.sanitize(url, CONSTRUCT_IRI, node_base(&tags[0], &feed.base)));
        }
        if let Some(tags) = feed.channel_tags(NAMESPACE_MEDIARSS, "rating") {
            d.ratings = unique_vec(extract_mrss_ratings(tags, sanitizer));
        } else if let Some(tags) = feed.channel_tags(NAMESPACE_ITUNES, "explicit") {
            d.ratings = unique_vec(extract_itunes_ratings(tags, sanitizer));
        }
        if let Some(tags) = feed.channel_tags(NAMESPACE_MEDIARSS, "restriction") {
            d.restrictions = unique_vec(extract_mrss_restrictions(tags, sanitizer));
        } else if let Some(tags) = feed.channel_tags(NAMESPACE_ITUNES, "block") {
            d.restrictions = unique_vec(extract_itunes_restrictions(tags));
        }
        if let Some(tags) = feed.channel_tags(NAMESPACE_MEDIARSS, "thumbnail") {
            d.thumbnails = tags
                .iter()
                .filter_map(|t| {
                    t.attr("url").and_then(|u| {
                        non_empty(sanitizer.sanitize(u, CONSTRUCT_IRI, node_base(t, &feed.base)))
                    })
                })
                .collect();
        }
        if let Some(tags) = feed.channel_tags(NAMESPACE_MEDIARSS, "title") {
            d.title = Some(sanitizer.sanitize(&tags[0].data, CONSTRUCT_TEXT, ""));
        }
        d
    }
}

fn extract_item(
    node: &XmlNode,
    feed: &Feed,
    channel_media: &ParentMediaDefaults,
    sanitizer: &Sanitizer,
    limits: &ParseLimits,
    budget_left: &mut usize,
) -> Result<Item, FeedError> {
    let links = extract_item_links(node, &feed.base, sanitizer);
    let enclosures = extract_item_enclosures(node, feed, channel_media, sanitizer, limits, budget_left)?;

    // Item::get_base() uses xml_base_explicit, else item permalink (first alternate link or first enclosure link), else feed base
    let permalink = links
        .get("alternate")
        .and_then(|v| v.first())
        .cloned()
        .or_else(|| enclosures.first().and_then(|e| e.link.clone()));
    let item_base = permalink.clone().unwrap_or_else(|| feed.base.clone());

    let explicit_id = extract_item_explicit_id(node, sanitizer);
    let title = extract_item_title(node, &item_base, sanitizer);
    let description_only = extract_item_description_only(node, &item_base, sanitizer);
    let content_only = extract_item_content_only(node, &item_base, sanitizer);
    let source = extract_item_source(node, &item_base, sanitizer);

    let mut authors = extract_item_authors_direct(node, &item_base, sanitizer);
    if authors.is_empty() {
        if let Some(ref src) = source
            && !src.authors.is_empty()
        {
            debit_model_budget(
                budget_left,
                estimate_authors_bytes(&src.authors),
                limits.max_total_text_bytes,
            )?;
            authors = src.authors.clone();
        } else if !feed.authors.is_empty() {
            debit_model_budget(
                budget_left,
                estimate_authors_bytes(&feed.authors),
                limits.max_total_text_bytes,
            )?;
            authors = feed.authors.clone();
        }
    }

    let contributors = extract_item_contributors(node, &item_base, sanitizer);
    let categories = extract_item_categories(node, sanitizer);
    let copyright = extract_item_copyright(node, &item_base, sanitizer);

    let (date_raw, date_timestamp) = extract_item_date(node, sanitizer);
    let (updated_raw, updated_timestamp) = extract_item_updated_date(node, sanitizer);

    let latitude = extract_geo_lat(
        node.child_tags(NAMESPACE_W3C_BASIC_GEO, "lat"),
        node.child_tags(NAMESPACE_GEORSS, "point"),
    );
    let longitude = extract_geo_lon(
        node.child_tags(NAMESPACE_W3C_BASIC_GEO, "long"),
        node.child_tags(NAMESPACE_W3C_BASIC_GEO, "lon"),
        node.child_tags(NAMESPACE_GEORSS, "point"),
    );

    let thumbnail = extract_item_thumbnail(node, &item_base, sanitizer);

    // Compute SimplePie MD5 fallback hash: md5(permalink . title . content)
    let effective_content = content_only
        .as_deref()
        .or(description_only.as_deref())
        .unwrap_or("");
    let mut md5_input = String::new();
    if let Some(ref p) = permalink {
        md5_input.push_str(p);
    }
    if let Some(ref t) = title {
        md5_input.push_str(t);
    }
    md5_input.push_str(effective_content);
    let id_hash = md5_hex(md5_input.as_bytes());

    let item = Item {
        explicit_id,
        id_hash,
        title,
        description_only,
        content_only,
        links,
        date_raw,
        date_timestamp,
        updated_raw,
        updated_timestamp,
        authors,
        contributors,
        categories,
        copyright,
        latitude,
        longitude,
        thumbnail,
        enclosures,
        source,
        base: item_base,
        raw_node: node.clone(),
    };
    // Charge non-enclosure item bytes (enclosures were already charged pre-clone).
    debit_model_budget(
        budget_left,
        estimate_item_non_enclosure_bytes(&item),
        limits.max_total_text_bytes,
    )?;
    Ok(item)
}

fn md5_hex(bytes: &[u8]) -> String {
    let mut hasher = Md5::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(32);
    for b in digest {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

fn extract_item_explicit_id(node: &XmlNode, sanitizer: &Sanitizer) -> Option<String> {
    for (ns, tag) in [
        (NAMESPACE_ATOM_10, "id"),
        (NAMESPACE_ATOM_03, "id"),
        (NAMESPACE_RSS_20, "guid"),
        (NAMESPACE_DC_11, "identifier"),
        (NAMESPACE_DC_10, "identifier"),
    ] {
        if let Some(tags) = node.child_tags(ns, tag) {
            return Some(sanitizer.sanitize(&tags[0].data, CONSTRUCT_TEXT, ""));
        }
    }
    if let Some(about) = node.attr_ns(NAMESPACE_RDF, "about") {
        return Some(sanitizer.sanitize(about, CONSTRUCT_TEXT, ""));
    }
    None
}

fn extract_item_title(node: &XmlNode, item_base: &str, sanitizer: &Sanitizer) -> Option<String> {
    if let Some(tags) = node.child_tags(NAMESPACE_ATOM_10, "title") {
        return Some(sanitizer.sanitize(
            &tags[0].data,
            atom_10_construct_type(&tags[0]),
            node_base(&tags[0], item_base),
        ));
    }
    if let Some(tags) = node.child_tags(NAMESPACE_ATOM_03, "title") {
        return Some(sanitizer.sanitize(
            &tags[0].data,
            atom_03_construct_type(&tags[0]),
            node_base(&tags[0], item_base),
        ));
    }
    for ns in [NAMESPACE_RSS_10, NAMESPACE_RSS_090, NAMESPACE_RSS_20] {
        if let Some(tags) = node.child_tags(ns, "title") {
            return Some(sanitizer.sanitize(
                &tags[0].data,
                CONSTRUCT_MAYBE_HTML,
                node_base(&tags[0], item_base),
            ));
        }
    }
    for ns in [NAMESPACE_DC_11, NAMESPACE_DC_10] {
        if let Some(tags) = node.child_tags(ns, "title") {
            return Some(sanitizer.sanitize(&tags[0].data, CONSTRUCT_TEXT, ""));
        }
    }
    None
}

fn non_empty(s: String) -> Option<String> {
    if s.is_empty() { None } else { Some(s) }
}

fn extract_item_description_only(node: &XmlNode, item_base: &str, sanitizer: &Sanitizer) -> Option<String> {
    if let Some(tags) = node.child_tags(NAMESPACE_ATOM_10, "summary")
        && let Some(val) = non_empty(sanitizer.sanitize(
            &tags[0].data,
            atom_10_construct_type(&tags[0]),
            node_base(&tags[0], item_base),
        ))
    {
        return Some(val);
    }
    if let Some(tags) = node.child_tags(NAMESPACE_ATOM_03, "summary")
        && let Some(val) = non_empty(sanitizer.sanitize(
            &tags[0].data,
            atom_03_construct_type(&tags[0]),
            node_base(&tags[0], item_base),
        ))
    {
        return Some(val);
    }
    if let Some(tags) = node.child_tags(NAMESPACE_RSS_10, "description")
        && let Some(val) = non_empty(sanitizer.sanitize(
            &tags[0].data,
            CONSTRUCT_MAYBE_HTML,
            node_base(&tags[0], item_base),
        ))
    {
        return Some(val);
    }
    if let Some(tags) = node.child_tags(NAMESPACE_RSS_20, "description")
        && let Some(val) =
            non_empty(sanitizer.sanitize(&tags[0].data, CONSTRUCT_HTML, node_base(&tags[0], item_base)))
    {
        return Some(val);
    }
    for ns in [NAMESPACE_DC_11, NAMESPACE_DC_10] {
        if let Some(tags) = node.child_tags(ns, "description")
            && let Some(val) = non_empty(sanitizer.sanitize(&tags[0].data, CONSTRUCT_TEXT, ""))
        {
            return Some(val);
        }
    }
    if let Some(tags) = node.child_tags(NAMESPACE_ITUNES, "summary")
        && let Some(val) =
            non_empty(sanitizer.sanitize(&tags[0].data, CONSTRUCT_HTML, node_base(&tags[0], item_base)))
    {
        return Some(val);
    }
    if let Some(tags) = node.child_tags(NAMESPACE_ITUNES, "subtitle")
        && let Some(val) = non_empty(sanitizer.sanitize(&tags[0].data, CONSTRUCT_TEXT, ""))
    {
        return Some(val);
    }
    if let Some(tags) = node.child_tags(NAMESPACE_RSS_090, "description")
        && let Some(val) = non_empty(sanitizer.sanitize(&tags[0].data, CONSTRUCT_HTML, ""))
    {
        return Some(val);
    }
    None
}

fn extract_item_content_only(node: &XmlNode, item_base: &str, sanitizer: &Sanitizer) -> Option<String> {
    if let Some(tags) = node.child_tags(NAMESPACE_ATOM_10, "content") {
        if let Some(construct) = atom_10_content_construct_type(&tags[0])
            && let Some(val) =
                non_empty(sanitizer.sanitize(&tags[0].data, construct, node_base(&tags[0], item_base)))
        {
            return Some(val);
        }
        return None;
    }
    if let Some(tags) = node.child_tags(NAMESPACE_ATOM_03, "content")
        && let Some(val) = non_empty(sanitizer.sanitize(
            &tags[0].data,
            atom_03_construct_type(&tags[0]),
            node_base(&tags[0], item_base),
        ))
    {
        return Some(val);
    }
    if let Some(tags) = node.child_tags(NAMESPACE_RSS_10_MODULES_CONTENT, "encoded")
        && let Some(val) =
            non_empty(sanitizer.sanitize(&tags[0].data, CONSTRUCT_HTML, node_base(&tags[0], item_base)))
    {
        return Some(val);
    }
    None
}

fn extract_item_links(
    node: &XmlNode,
    feed_base: &str,
    sanitizer: &Sanitizer,
) -> BTreeMap<String, Vec<String>> {
    let mut links: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for ns in [NAMESPACE_ATOM_10, NAMESPACE_ATOM_03] {
        if let Some(tags) = node.child_tags(ns, "link") {
            for tag in tags {
                if let Some(href) = tag.attr("href") {
                    let rel = tag.attr("rel").unwrap_or("alternate").to_owned();
                    let url = sanitizer.sanitize(href, CONSTRUCT_IRI, node_base(tag, feed_base));
                    if !url.is_empty() {
                        links.entry(rel).or_default().push(url);
                    }
                }
            }
        }
    }
    for ns in [NAMESPACE_RSS_10, NAMESPACE_RSS_090, NAMESPACE_RSS_20] {
        if let Some(tags) = node.child_tags(ns, "link") {
            let url = sanitizer.sanitize(&tags[0].data, CONSTRUCT_IRI, node_base(&tags[0], feed_base));
            if !url.is_empty() {
                links.entry("alternate".to_owned()).or_default().push(url);
            }
        }
    }
    if let Some(tags) = node.child_tags(NAMESPACE_RSS_20, "guid") {
        let is_permalink = tags[0]
            .attr("isPermaLink")
            .is_none_or(|v| v.trim().eq_ignore_ascii_case("true"));
        if is_permalink {
            let url = sanitizer.sanitize(&tags[0].data, CONSTRUCT_IRI, node_base(&tags[0], feed_base));
            if !url.is_empty() {
                links.entry("alternate".to_owned()).or_default().push(url);
            }
        }
    }

    normalize_link_map(links)
}

fn extract_item_authors_direct(node: &XmlNode, item_base: &str, sanitizer: &Sanitizer) -> Vec<Author> {
    let mut authors = Vec::new();
    authors.extend(extract_atom_people(
        node.child_tags(NAMESPACE_ATOM_10, "author"),
        NAMESPACE_ATOM_10,
        "uri",
        item_base,
        sanitizer,
        false,
    ));
    authors.extend(extract_atom_people(
        node.child_tags(NAMESPACE_ATOM_03, "author"),
        NAMESPACE_ATOM_03,
        "url",
        item_base,
        sanitizer,
        true,
    ));
    if let Some(tags) = node.child_tags(NAMESPACE_RSS_20, "author") {
        authors.push(Author {
            name: None,
            link: None,
            email: Some(sanitizer.sanitize(&tags[0].data, CONSTRUCT_TEXT, "")),
        });
    }
    for (ns, tag) in [
        (NAMESPACE_DC_11, "creator"),
        (NAMESPACE_DC_10, "creator"),
        (NAMESPACE_ITUNES, "author"),
    ] {
        if let Some(list) = node.child_tags(ns, tag) {
            for n in list {
                authors.push(Author {
                    name: Some(sanitizer.sanitize(&n.data, CONSTRUCT_TEXT, "")),
                    link: None,
                    email: None,
                });
            }
        }
    }
    unique_vec(authors)
}

fn extract_item_contributors(node: &XmlNode, item_base: &str, sanitizer: &Sanitizer) -> Vec<Author> {
    let mut contributors = Vec::new();
    contributors.extend(extract_atom_people(
        node.child_tags(NAMESPACE_ATOM_10, "contributor"),
        NAMESPACE_ATOM_10,
        "uri",
        item_base,
        sanitizer,
        false,
    ));
    contributors.extend(extract_atom_people(
        node.child_tags(NAMESPACE_ATOM_03, "contributor"),
        NAMESPACE_ATOM_03,
        "url",
        item_base,
        sanitizer,
        false,
    ));
    unique_vec(contributors)
}

fn extract_item_categories(node: &XmlNode, sanitizer: &Sanitizer) -> Vec<Category> {
    let mut categories = Vec::new();
    if let Some(list) = node.child_tags(NAMESPACE_ATOM_10, "category") {
        for c in list {
            categories.push(Category {
                term: c.attr("term").map(|s| sanitizer.sanitize(s, CONSTRUCT_TEXT, "")),
                scheme: c
                    .attr("scheme")
                    .map(|s| sanitizer.sanitize(s, CONSTRUCT_TEXT, "")),
                label: c.attr("label").map(|s| sanitizer.sanitize(s, CONSTRUCT_TEXT, "")),
                kind: Some("category".to_owned()),
            });
        }
    }
    if let Some(list) = node.child_tags(NAMESPACE_RSS_20, "category") {
        for c in list {
            categories.push(Category {
                term: Some(sanitizer.sanitize(&c.data, CONSTRUCT_TEXT, "")),
                scheme: c
                    .attr("domain")
                    .map(|s| sanitizer.sanitize(s, CONSTRUCT_TEXT, "")),
                label: None,
                kind: Some("category".to_owned()),
            });
        }
    }
    for ns in [NAMESPACE_DC_11, NAMESPACE_DC_10] {
        if let Some(list) = node.child_tags(ns, "subject") {
            for c in list {
                categories.push(Category {
                    term: Some(sanitizer.sanitize(&c.data, CONSTRUCT_TEXT, "")),
                    scheme: None,
                    label: None,
                    kind: Some("subject".to_owned()),
                });
            }
        }
    }
    unique_vec(categories)
}

fn extract_item_copyright(node: &XmlNode, item_base: &str, sanitizer: &Sanitizer) -> Option<String> {
    if let Some(tags) = node.child_tags(NAMESPACE_ATOM_10, "rights") {
        return Some(sanitizer.sanitize(
            &tags[0].data,
            atom_10_construct_type(&tags[0]),
            node_base(&tags[0], item_base),
        ));
    }
    for ns in [NAMESPACE_DC_11, NAMESPACE_DC_10] {
        if let Some(tags) = node.child_tags(ns, "rights") {
            return Some(sanitizer.sanitize(&tags[0].data, CONSTRUCT_TEXT, ""));
        }
    }
    None
}

fn extract_item_date(node: &XmlNode, sanitizer: &Sanitizer) -> (Option<String>, Option<i64>) {
    let raw = [
        (NAMESPACE_ATOM_10, "published"),
        (NAMESPACE_RSS_20, "pubDate"),
        (NAMESPACE_DC_11, "date"),
        (NAMESPACE_DC_10, "date"),
        (NAMESPACE_ATOM_10, "updated"),
        (NAMESPACE_ATOM_03, "issued"),
        (NAMESPACE_ATOM_03, "created"),
        (NAMESPACE_ATOM_03, "modified"),
    ]
    .into_iter()
    .find_map(|(ns, tag)| {
        node.child_tags(ns, tag)
            .and_then(|v| v.first())
            .map(|n| n.data.clone())
    });

    let Some(raw_str) = raw else {
        return (None, None);
    };
    if raw_str.trim().is_empty() {
        return (None, None);
    }
    let parsed = parse_date(&raw_str);
    let sanitized_raw = sanitizer.sanitize(&raw_str, CONSTRUCT_TEXT, "");
    (Some(sanitized_raw), parsed)
}

fn extract_item_updated_date(node: &XmlNode, sanitizer: &Sanitizer) -> (Option<String>, Option<i64>) {
    let Some(tags) = node.child_tags(NAMESPACE_ATOM_10, "updated") else {
        return (None, None);
    };
    let raw_str = &tags[0].data;
    if raw_str.trim().is_empty() {
        return (None, None);
    }
    let parsed = parse_date(raw_str);
    let sanitized_raw = sanitizer.sanitize(raw_str, CONSTRUCT_TEXT, "");
    (Some(sanitized_raw), parsed)
}

fn extract_item_thumbnail(node: &XmlNode, item_base: &str, sanitizer: &Sanitizer) -> Option<Thumbnail> {
    let tags = node.child_tags(NAMESPACE_MEDIARSS, "thumbnail")?;
    let raw_url = tags[0].attr("url")?;
    if raw_url.is_empty() {
        return None;
    }
    let url = sanitizer.sanitize(raw_url, CONSTRUCT_IRI, node_base(&tags[0], item_base));
    if url.is_empty() {
        return None;
    }
    Some(Thumbnail {
        url,
        width: tags[0].attr("width").map(ToOwned::to_owned),
        height: tags[0].attr("height").map(ToOwned::to_owned),
        time: tags[0].attr("time").map(ToOwned::to_owned),
    })
}

fn extract_item_source(node: &XmlNode, item_base: &str, sanitizer: &Sanitizer) -> Option<Source> {
    let src_node = node.child_tags(NAMESPACE_ATOM_10, "source")?.first()?;
    let src_base = node_base(src_node, item_base);

    let mut links: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if let Some(tags) = src_node.child_tags(NAMESPACE_ATOM_10, "link") {
        for tag in tags {
            if let Some(href) = tag.attr("href") {
                let rel = tag.attr("rel").unwrap_or("alternate").to_owned();
                let url = sanitizer.sanitize(href, CONSTRUCT_IRI, node_base(tag, src_base));
                if !url.is_empty() {
                    links.entry(rel).or_default().push(url);
                }
            }
        }
    }
    let links = normalize_link_map(links);
    let effective_base = links
        .get("alternate")
        .and_then(|v| v.first())
        .map(String::as_str)
        .unwrap_or(src_base);

    let title = src_node.child_tags(NAMESPACE_ATOM_10, "title").map(|t| {
        sanitizer.sanitize(
            &t[0].data,
            atom_10_construct_type(&t[0]),
            node_base(&t[0], effective_base),
        )
    });
    let description = src_node.child_tags(NAMESPACE_ATOM_10, "subtitle").map(|t| {
        sanitizer.sanitize(
            &t[0].data,
            atom_10_construct_type(&t[0]),
            node_base(&t[0], effective_base),
        )
    });
    let authors = unique_vec(extract_atom_people(
        src_node.child_tags(NAMESPACE_ATOM_10, "author"),
        NAMESPACE_ATOM_10,
        "uri",
        effective_base,
        sanitizer,
        false,
    ));
    let contributors = unique_vec(extract_atom_people(
        src_node.child_tags(NAMESPACE_ATOM_10, "contributor"),
        NAMESPACE_ATOM_10,
        "uri",
        effective_base,
        sanitizer,
        false,
    ));
    let mut categories = Vec::new();
    if let Some(list) = src_node.child_tags(NAMESPACE_ATOM_10, "category") {
        for c in list {
            categories.push(Category {
                term: c.attr("term").map(|s| sanitizer.sanitize(s, CONSTRUCT_TEXT, "")),
                scheme: c
                    .attr("scheme")
                    .map(|s| sanitizer.sanitize(s, CONSTRUCT_TEXT, "")),
                label: c.attr("label").map(|s| sanitizer.sanitize(s, CONSTRUCT_TEXT, "")),
                kind: None,
            });
        }
    }
    let copyright = src_node.child_tags(NAMESPACE_ATOM_10, "rights").map(|t| {
        sanitizer.sanitize(
            &t[0].data,
            atom_10_construct_type(&t[0]),
            node_base(&t[0], effective_base),
        )
    });
    let language = src_node
        .child_tags(NAMESPACE_DC_11, "language")
        .or_else(|| src_node.child_tags(NAMESPACE_DC_10, "language"))
        .map(|t| sanitizer.sanitize(&t[0].data, CONSTRUCT_TEXT, ""))
        .or_else(|| {
            if src_node.xml_lang.is_empty() {
                None
            } else {
                Some(sanitizer.sanitize(&src_node.xml_lang, CONSTRUCT_TEXT, ""))
            }
        });
    let latitude = extract_geo_lat(
        src_node.child_tags(NAMESPACE_W3C_BASIC_GEO, "lat"),
        src_node.child_tags(NAMESPACE_GEORSS, "point"),
    );
    let longitude = extract_geo_lon(
        src_node.child_tags(NAMESPACE_W3C_BASIC_GEO, "long"),
        src_node.child_tags(NAMESPACE_W3C_BASIC_GEO, "lon"),
        src_node.child_tags(NAMESPACE_GEORSS, "point"),
    );
    let image_url = src_node
        .child_tags(NAMESPACE_ATOM_10, "logo")
        .or_else(|| src_node.child_tags(NAMESPACE_ATOM_10, "icon"))
        .and_then(|t| {
            non_empty(sanitizer.sanitize(&t[0].data, CONSTRUCT_IRI, node_base(&t[0], effective_base)))
        });

    Some(Source {
        title,
        description,
        links,
        authors,
        contributors,
        categories: unique_vec(categories),
        copyright,
        language,
        latitude,
        longitude,
        image_url,
        raw_node: src_node.clone(),
    })
}

fn extract_item_enclosures(
    node: &XmlNode,
    feed: &Feed,
    channel_media: &ParentMediaDefaults,
    sanitizer: &Sanitizer,
    limits: &ParseLimits,
    budget_left: &mut usize,
) -> Result<Vec<Enclosure>, FeedError> {
    let feed_base = &feed.base;

    // Build item+channel parent defaults (priority: item -> channel)
    let captions_parent = node
        .child_tags(NAMESPACE_MEDIARSS, "text")
        .map(|t| unique_vec(extract_captions(t, sanitizer)))
        .unwrap_or_else(|| channel_media.captions.clone());

    let mut categories_parent = Vec::new();
    if let Some(t) = node.child_tags(NAMESPACE_MEDIARSS, "category") {
        categories_parent.extend(extract_mrss_categories(t, sanitizer));
    }
    categories_parent.extend(channel_media.categories.iter().cloned());
    let categories_parent = unique_vec(categories_parent);

    let copyright_parent = node
        .child_tags(NAMESPACE_MEDIARSS, "copyright")
        .map(|t| extract_mrss_copyright(&t[0], sanitizer))
        .or_else(|| channel_media.copyright.clone());

    let credits_parent = node
        .child_tags(NAMESPACE_MEDIARSS, "credit")
        .map(|t| unique_vec(extract_credits(t, sanitizer)))
        .unwrap_or_else(|| channel_media.credits.clone());

    let description_parent = node
        .child_tags(NAMESPACE_MEDIARSS, "description")
        .map(|t| sanitizer.sanitize(&t[0].data, CONSTRUCT_TEXT, ""))
        .or_else(|| channel_media.description.clone());

    let duration_parent = node
        .child_tags(NAMESPACE_ITUNES, "duration")
        .map(|t| parse_itunes_duration(&sanitizer.sanitize(&t[0].data, CONSTRUCT_TEXT, "")));

    let hashes_parent = node
        .child_tags(NAMESPACE_MEDIARSS, "hash")
        .map(|t| unique_vec(extract_hashes(t, sanitizer)))
        .unwrap_or_else(|| channel_media.hashes.clone());

    let keywords_parent = if let Some(t) = node.child_tags(NAMESPACE_MEDIARSS, "keywords") {
        unique_vec(extract_keywords(&t[0].data, sanitizer))
    } else if let Some(t) = node.child_tags(NAMESPACE_ITUNES, "keywords") {
        unique_vec(extract_keywords(&t[0].data, sanitizer))
    } else {
        channel_media.keywords.clone()
    };

    let player_parent = node
        .child_tags(NAMESPACE_MEDIARSS, "player")
        .and_then(|t| {
            t[0].attr("url")
                .and_then(|u| non_empty(sanitizer.sanitize(u, CONSTRUCT_IRI, node_base(&t[0], feed_base))))
        })
        .or_else(|| channel_media.player.clone());

    let ratings_parent = if let Some(t) = node.child_tags(NAMESPACE_MEDIARSS, "rating") {
        unique_vec(extract_mrss_ratings(t, sanitizer))
    } else if let Some(t) = node.child_tags(NAMESPACE_ITUNES, "explicit") {
        unique_vec(extract_itunes_ratings(t, sanitizer))
    } else {
        channel_media.ratings.clone()
    };

    let mut restrictions_parent = if let Some(t) = node.child_tags(NAMESPACE_MEDIARSS, "restriction") {
        unique_vec(extract_mrss_restrictions(t, sanitizer))
    } else if let Some(t) = node.child_tags(NAMESPACE_ITUNES, "block") {
        unique_vec(extract_itunes_restrictions(t))
    } else {
        channel_media.restrictions.clone()
    };
    if restrictions_parent.is_empty() {
        restrictions_parent.push(Restriction {
            relationship: Some("allow".to_owned()),
            kind: None,
            value: Some("default".to_owned()),
        });
    }

    let thumbnails_parent = node
        .child_tags(NAMESPACE_MEDIARSS, "thumbnail")
        .map(|t| {
            t.iter()
                .filter_map(|th| {
                    th.attr("url").and_then(|u| {
                        non_empty(sanitizer.sanitize(u, CONSTRUCT_IRI, node_base(th, feed_base)))
                    })
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_else(|| channel_media.thumbnails.clone());

    let title_parent = node
        .child_tags(NAMESPACE_MEDIARSS, "title")
        .map(|t| sanitizer.sanitize(&t[0].data, CONSTRUCT_TEXT, ""))
        .or_else(|| channel_media.title.clone());

    let parent_bundle = MediaBundle {
        captions: captions_parent,
        categories: categories_parent,
        copyright: copyright_parent,
        credits: credits_parent,
        description: description_parent,
        duration: duration_parent,
        hashes: hashes_parent,
        keywords: keywords_parent,
        player: player_parent,
        ratings: ratings_parent,
        restrictions: restrictions_parent,
        thumbnails: thumbnails_parent,
        title: title_parent,
    };
    let parent_bundle_bytes = estimate_bundle_bytes(&parent_bundle);

    let mut enclosures: Vec<Enclosure> = Vec::new();

    // 1. <media:group><media:content>
    if let Some(groups) = node.child_tags(NAMESPACE_MEDIARSS, "group") {
        for group in groups {
            if let Some(contents) = group.child_tags(NAMESPACE_MEDIARSS, "content") {
                for content in contents {
                    if enclosures.len() >= limits.max_enclosures_per_item {
                        break;
                    }
                    debit_model_budget(budget_left, parent_bundle_bytes, limits.max_total_text_bytes)?;
                    if let Some(enc) =
                        build_mrss_enclosure(content, Some(group), &parent_bundle, feed_base, sanitizer)
                    {
                        let extra = estimate_enclosure_bytes(&enc).saturating_sub(parent_bundle_bytes);
                        debit_model_budget(budget_left, extra, limits.max_total_text_bytes)?;
                        enclosures.push(enc);
                    }
                }
            }
        }
    }

    // 2. Direct <media:content>
    if let Some(contents) = node.child_tags(NAMESPACE_MEDIARSS, "content") {
        for content in contents {
            if enclosures.len() >= limits.max_enclosures_per_item {
                break;
            }
            debit_model_budget(budget_left, parent_bundle_bytes, limits.max_total_text_bytes)?;
            if let Some(enc) = build_mrss_enclosure(content, None, &parent_bundle, feed_base, sanitizer) {
                let extra = estimate_enclosure_bytes(&enc).saturating_sub(parent_bundle_bytes);
                debit_model_budget(budget_left, extra, limits.max_total_text_bytes)?;
                enclosures.push(enc);
            }
        }
    }

    // 3. Atom 1.0 <link rel="enclosure">
    if let Some(links) = node.child_tags(NAMESPACE_ATOM_10, "link") {
        for link in links {
            if enclosures.len() >= limits.max_enclosures_per_item {
                break;
            }
            if let Some(href) = link.attr("href")
                && link.attr("rel") == Some("enclosure")
            {
                let url = sanitizer.sanitize(href, CONSTRUCT_IRI, node_base(link, feed_base));
                if url.is_empty() {
                    continue;
                }
                debit_model_budget(
                    budget_left,
                    parent_bundle_bytes.saturating_add(url.len()),
                    limits.max_total_text_bytes,
                )?;
                let title = link
                    .attr("title")
                    .map(|t| sanitizer.sanitize(t, CONSTRUCT_TEXT, ""))
                    .or_else(|| parent_bundle.title.clone());
                enclosures.push(Enclosure {
                    link: Some(url),
                    media_type: link
                        .attr("type")
                        .map(|t| sanitizer.sanitize(t, CONSTRUCT_TEXT, "")),
                    length: link.attr("length").map(parse_php_i64),
                    title,
                    ..enclosure_from_bundle(&parent_bundle)
                });
            }
        }
    }

    // 4. Atom 0.3 <link rel="enclosure">
    if let Some(links) = node.child_tags(NAMESPACE_ATOM_03, "link") {
        for link in links {
            if enclosures.len() >= limits.max_enclosures_per_item {
                break;
            }
            if let Some(href) = link.attr("href")
                && link.attr("rel") == Some("enclosure")
            {
                let url = sanitizer.sanitize(href, CONSTRUCT_IRI, node_base(link, feed_base));
                if url.is_empty() {
                    continue;
                }
                debit_model_budget(
                    budget_left,
                    parent_bundle_bytes.saturating_add(url.len()),
                    limits.max_total_text_bytes,
                )?;
                enclosures.push(Enclosure {
                    link: Some(url),
                    media_type: link
                        .attr("type")
                        .map(|t| sanitizer.sanitize(t, CONSTRUCT_TEXT, "")),
                    length: link.attr("length").map(parse_php_i64),
                    ..enclosure_from_bundle(&parent_bundle)
                });
            }
        }
    }

    // 5. RSS 2.0 <enclosure>
    if let Some(rss_encs) = node.child_tags(NAMESPACE_RSS_20, "enclosure") {
        for enc in rss_encs {
            if enclosures.len() >= limits.max_enclosures_per_item {
                break;
            }
            if let Some(raw_url) = enc.attr("url") {
                let abs = sanitizer.sanitize(raw_url, CONSTRUCT_IRI, node_base(enc, feed_base));
                if abs.is_empty() {
                    continue;
                }
                let url = sanitizer.https_url(&abs);
                debit_model_budget(
                    budget_left,
                    parent_bundle_bytes.saturating_add(url.len()),
                    limits.max_total_text_bytes,
                )?;
                enclosures.push(Enclosure {
                    link: Some(url),
                    media_type: enc
                        .attr("type")
                        .map(|t| sanitizer.sanitize(t, CONSTRUCT_TEXT, "")),
                    length: enc.attr("length").map(parse_php_i64),
                    ..enclosure_from_bundle(&parent_bundle)
                });
            }
        }
    }

    // 6. Synthetic parent-only enclosure when item has media metadata without an explicit media URL
    if enclosures.is_empty() && limits.max_enclosures_per_item > 0 && parent_bundle.has_any_metadata() {
        debit_model_budget(budget_left, parent_bundle_bytes, limits.max_total_text_bytes)?;
        enclosures.push(enclosure_from_bundle(&parent_bundle));
    }

    // Deduplicate identical enclosures preserving order
    let mut unique = Vec::with_capacity(enclosures.len());
    for enc in enclosures {
        if !unique.contains(&enc) {
            unique.push(enc);
        }
    }
    Ok(unique)
}

struct MediaBundle {
    captions: Vec<Caption>,
    categories: Vec<Category>,
    copyright: Option<Copyright>,
    credits: Vec<Credit>,
    description: Option<String>,
    duration: Option<i64>,
    hashes: Vec<String>,
    keywords: Vec<String>,
    player: Option<String>,
    ratings: Vec<Rating>,
    restrictions: Vec<Restriction>,
    thumbnails: Vec<String>,
    title: Option<String>,
}

impl MediaBundle {
    fn has_any_metadata(&self) -> bool {
        !self.captions.is_empty()
            || !self.categories.is_empty()
            || self.copyright.is_some()
            || !self.credits.is_empty()
            || self.description.is_some()
            || self.duration.is_some()
            || !self.hashes.is_empty()
            || !self.keywords.is_empty()
            || self.player.is_some()
            || !self.ratings.is_empty()
            || !self.thumbnails.is_empty()
            || self.title.is_some()
    }
}

fn enclosure_from_bundle(b: &MediaBundle) -> Enclosure {
    Enclosure {
        captions: b.captions.clone(),
        categories: b.categories.clone(),
        copyright: b.copyright.clone(),
        credits: b.credits.clone(),
        description: b.description.clone(),
        duration: b.duration,
        hashes: b.hashes.clone(),
        keywords: b.keywords.clone(),
        player: b.player.clone(),
        ratings: b.ratings.clone(),
        restrictions: b.restrictions.clone(),
        thumbnails: b.thumbnails.clone(),
        title: b.title.clone(),
        ..Enclosure::default()
    }
}

fn build_mrss_enclosure(
    content: &XmlNode,
    group: Option<&XmlNode>,
    parent: &MediaBundle,
    feed_base: &str,
    sanitizer: &Sanitizer,
) -> Option<Enclosure> {
    let raw_url = content.attr("url")?;
    let url = non_empty(sanitizer.sanitize(raw_url, CONSTRUCT_IRI, node_base(content, feed_base)))?;

    let duration = content
        .attr("duration")
        .map(|s| parse_php_i64(&sanitizer.sanitize(s, CONSTRUCT_TEXT, "")))
        .or(parent.duration);

    let captions = content
        .child_tags(NAMESPACE_MEDIARSS, "text")
        .or_else(|| group.and_then(|g| g.child_tags(NAMESPACE_MEDIARSS, "text")))
        .map(|t| unique_vec(extract_captions(t, sanitizer)))
        .unwrap_or_else(|| parent.captions.clone());

    let mut categories = Vec::new();
    if let Some(t) = content.child_tags(NAMESPACE_MEDIARSS, "category") {
        categories.extend(extract_mrss_categories(t, sanitizer));
    }
    if let Some(t) = group.and_then(|g| g.child_tags(NAMESPACE_MEDIARSS, "category")) {
        categories.extend(extract_mrss_categories(t, sanitizer));
    }
    categories.extend(parent.categories.iter().cloned());
    let categories = unique_vec(categories);

    let copyright = content
        .child_tags(NAMESPACE_MEDIARSS, "copyright")
        .or_else(|| group.and_then(|g| g.child_tags(NAMESPACE_MEDIARSS, "copyright")))
        .map(|t| extract_mrss_copyright(&t[0], sanitizer))
        .or_else(|| parent.copyright.clone());

    let credits = content
        .child_tags(NAMESPACE_MEDIARSS, "credit")
        .or_else(|| group.and_then(|g| g.child_tags(NAMESPACE_MEDIARSS, "credit")))
        .map(|t| unique_vec(extract_credits(t, sanitizer)))
        .unwrap_or_else(|| parent.credits.clone());

    let description = content
        .child_tags(NAMESPACE_MEDIARSS, "description")
        .or_else(|| group.and_then(|g| g.child_tags(NAMESPACE_MEDIARSS, "description")))
        .map(|t| sanitizer.sanitize(&t[0].data, CONSTRUCT_TEXT, ""))
        .or_else(|| parent.description.clone());

    let hashes = content
        .child_tags(NAMESPACE_MEDIARSS, "hash")
        .or_else(|| group.and_then(|g| g.child_tags(NAMESPACE_MEDIARSS, "hash")))
        .map(|t| unique_vec(extract_hashes(t, sanitizer)))
        .unwrap_or_else(|| parent.hashes.clone());

    let keywords = content
        .child_tags(NAMESPACE_MEDIARSS, "keywords")
        .or_else(|| group.and_then(|g| g.child_tags(NAMESPACE_MEDIARSS, "keywords")))
        .map(|t| unique_vec(extract_keywords(&t[0].data, sanitizer)))
        .unwrap_or_else(|| parent.keywords.clone());

    let player = content
        .child_tags(NAMESPACE_MEDIARSS, "player")
        .or_else(|| group.and_then(|g| g.child_tags(NAMESPACE_MEDIARSS, "player")))
        .and_then(|t| {
            t[0].attr("url")
                .and_then(|u| non_empty(sanitizer.sanitize(u, CONSTRUCT_IRI, node_base(&t[0], feed_base))))
        })
        .or_else(|| parent.player.clone());

    let ratings = content
        .child_tags(NAMESPACE_MEDIARSS, "rating")
        .or_else(|| group.and_then(|g| g.child_tags(NAMESPACE_MEDIARSS, "rating")))
        .map(|t| unique_vec(extract_mrss_ratings(t, sanitizer)))
        .unwrap_or_else(|| parent.ratings.clone());

    let restrictions = content
        .child_tags(NAMESPACE_MEDIARSS, "restriction")
        .or_else(|| group.and_then(|g| g.child_tags(NAMESPACE_MEDIARSS, "restriction")))
        .map(|t| unique_vec(extract_mrss_restrictions(t, sanitizer)))
        .unwrap_or_else(|| parent.restrictions.clone());

    let thumbnails = content
        .child_tags(NAMESPACE_MEDIARSS, "thumbnail")
        .or_else(|| group.and_then(|g| g.child_tags(NAMESPACE_MEDIARSS, "thumbnail")))
        .map(|t| {
            unique_vec(
                t.iter()
                    .filter_map(|th| {
                        th.attr("url").and_then(|u| {
                            non_empty(sanitizer.sanitize(u, CONSTRUCT_IRI, node_base(th, feed_base)))
                        })
                    })
                    .collect(),
            )
        })
        .unwrap_or_else(|| parent.thumbnails.clone());

    let title = content
        .child_tags(NAMESPACE_MEDIARSS, "title")
        .or_else(|| group.and_then(|g| g.child_tags(NAMESPACE_MEDIARSS, "title")))
        .map(|t| sanitizer.sanitize(&t[0].data, CONSTRUCT_TEXT, ""))
        .or_else(|| parent.title.clone());

    Some(Enclosure {
        link: Some(url),
        media_type: content
            .attr("type")
            .map(|s| sanitizer.sanitize(s, CONSTRUCT_TEXT, "")),
        length: content.attr("fileSize").map(parse_php_i64),
        bitrate: content
            .attr("bitrate")
            .map(|s| sanitizer.sanitize(s, CONSTRUCT_TEXT, "")),
        channels: content
            .attr("channels")
            .map(|s| parse_php_int(&sanitizer.sanitize(s, CONSTRUCT_TEXT, ""))),
        duration,
        expression: content
            .attr("expression")
            .map(|s| sanitizer.sanitize(s, CONSTRUCT_TEXT, "")),
        framerate: content
            .attr("framerate")
            .map(|s| sanitizer.sanitize(s, CONSTRUCT_TEXT, "")),
        height: content
            .attr("height")
            .map(|s| sanitizer.sanitize(s, CONSTRUCT_TEXT, "")),
        width: content
            .attr("width")
            .map(|s| sanitizer.sanitize(s, CONSTRUCT_TEXT, "")),
        language: content
            .attr("lang")
            .map(|s| sanitizer.sanitize(s, CONSTRUCT_TEXT, "")),
        medium: content
            .attr("medium")
            .map(|s| sanitizer.sanitize(s, CONSTRUCT_TEXT, "")),
        player,
        sampling_rate: content
            .attr("samplingrate")
            .map(|s| sanitizer.sanitize(s, CONSTRUCT_TEXT, "")),
        title,
        description,
        hashes,
        keywords,
        thumbnails,
        captions,
        categories,
        copyright,
        credits,
        ratings,
        restrictions,
    })
}

fn extract_captions(tags: &[XmlNode], sanitizer: &Sanitizer) -> Vec<Caption> {
    tags.iter()
        .map(|c| Caption {
            kind: c.attr("type").map(|s| sanitizer.sanitize(s, CONSTRUCT_TEXT, "")),
            language: c.attr("lang").map(|s| sanitizer.sanitize(s, CONSTRUCT_TEXT, "")),
            start_time: c.attr("start").map(|s| sanitizer.sanitize(s, CONSTRUCT_TEXT, "")),
            end_time: c.attr("end").map(|s| sanitizer.sanitize(s, CONSTRUCT_TEXT, "")),
            text: Some(sanitizer.sanitize(&c.data, CONSTRUCT_TEXT, "")),
        })
        .collect()
}

fn extract_mrss_categories(tags: &[XmlNode], sanitizer: &Sanitizer) -> Vec<Category> {
    tags.iter()
        .map(|c| Category {
            term: Some(sanitizer.sanitize(&c.data, CONSTRUCT_TEXT, "")),
            scheme: Some(
                c.attr("scheme")
                    .map(|s| sanitizer.sanitize(s, CONSTRUCT_TEXT, ""))
                    .unwrap_or_else(|| "http://search.yahoo.com/mrss/category_schema".to_owned()),
            ),
            label: c.attr("label").map(|s| sanitizer.sanitize(s, CONSTRUCT_TEXT, "")),
            kind: None,
        })
        .collect()
}

fn extract_itunes_categories(tags: &[XmlNode], sanitizer: &Sanitizer) -> Vec<Category> {
    let mut out = Vec::new();
    for c in tags {
        let label = c.attr("text").map(|s| sanitizer.sanitize(s, CONSTRUCT_TEXT, ""));
        out.push(Category {
            term: None,
            scheme: Some(NAMESPACE_ITUNES.to_owned()),
            label: label.clone(),
            kind: None,
        });
        if let Some(subs) = c.child_tags(NAMESPACE_ITUNES, "category") {
            let mut sub_label = label;
            for sub in subs {
                if let Some(txt) = sub.attr("text") {
                    sub_label = Some(sanitizer.sanitize(txt, CONSTRUCT_TEXT, ""));
                }
                out.push(Category {
                    term: None,
                    scheme: Some(NAMESPACE_ITUNES.to_owned()),
                    label: sub_label.clone(),
                    kind: None,
                });
            }
        }
    }
    out
}

fn extract_mrss_copyright(node: &XmlNode, sanitizer: &Sanitizer) -> Copyright {
    Copyright {
        url: node
            .attr("url")
            .map(|s| sanitizer.sanitize(s, CONSTRUCT_TEXT, "")),
        attribution: Some(sanitizer.sanitize(&node.data, CONSTRUCT_TEXT, "")),
    }
}

fn extract_credits(tags: &[XmlNode], sanitizer: &Sanitizer) -> Vec<Credit> {
    tags.iter()
        .map(|c| Credit {
            role: c.attr("role").map(|s| sanitizer.sanitize(s, CONSTRUCT_TEXT, "")),
            scheme: Some(
                c.attr("scheme")
                    .map(|s| sanitizer.sanitize(s, CONSTRUCT_TEXT, ""))
                    .unwrap_or_else(|| "urn:ebu".to_owned()),
            ),
            name: Some(sanitizer.sanitize(&c.data, CONSTRUCT_TEXT, "")),
        })
        .collect()
}

fn extract_hashes(tags: &[XmlNode], sanitizer: &Sanitizer) -> Vec<String> {
    tags.iter()
        .map(|h| {
            let algo = h
                .attr("algo")
                .map(|s| sanitizer.sanitize(s, CONSTRUCT_TEXT, ""))
                .unwrap_or_else(|| "md5".to_owned());
            let val = sanitizer.sanitize(&h.data, CONSTRUCT_TEXT, "");
            format!("{algo}:{val}")
        })
        .collect()
}

fn extract_keywords(raw: &str, sanitizer: &Sanitizer) -> Vec<String> {
    sanitizer
        .sanitize(raw, CONSTRUCT_TEXT, "")
        .split(',')
        .map(|w| w.trim().to_owned())
        .collect()
}

fn extract_mrss_ratings(tags: &[XmlNode], sanitizer: &Sanitizer) -> Vec<Rating> {
    tags.iter()
        .map(|r| Rating {
            scheme: Some(
                r.attr("scheme")
                    .map(|s| sanitizer.sanitize(s, CONSTRUCT_TEXT, ""))
                    .unwrap_or_else(|| "urn:simple".to_owned()),
            ),
            value: Some(sanitizer.sanitize(&r.data, CONSTRUCT_TEXT, "")),
        })
        .collect()
}

fn extract_itunes_ratings(tags: &[XmlNode], sanitizer: &Sanitizer) -> Vec<Rating> {
    tags.iter()
        .map(|r| Rating {
            scheme: Some("urn:itunes".to_owned()),
            value: Some(sanitizer.sanitize(&r.data, CONSTRUCT_TEXT, "")),
        })
        .collect()
}

fn extract_mrss_restrictions(tags: &[XmlNode], sanitizer: &Sanitizer) -> Vec<Restriction> {
    tags.iter()
        .map(|r| Restriction {
            relationship: r
                .attr("relationship")
                .map(|s| sanitizer.sanitize(s, CONSTRUCT_TEXT, "")),
            kind: r.attr("type").map(|s| sanitizer.sanitize(s, CONSTRUCT_TEXT, "")),
            value: Some(sanitizer.sanitize(&r.data, CONSTRUCT_TEXT, "")),
        })
        .collect()
}

fn extract_itunes_restrictions(tags: &[XmlNode]) -> Vec<Restriction> {
    tags.iter()
        .map(|r| {
            let rel = if r.data.trim().eq_ignore_ascii_case("yes") {
                "deny"
            } else {
                "allow"
            };
            Restriction {
                relationship: Some(rel.to_owned()),
                kind: None,
                value: Some("itunes".to_owned()),
            }
        })
        .collect()
}

fn opt_str_len(s: &Option<String>) -> usize {
    s.as_ref().map_or(0, String::len)
}

fn estimate_authors_bytes(authors: &[Author]) -> usize {
    authors.iter().fold(0usize, |acc, a| {
        acc.saturating_add(opt_str_len(&a.name))
            .saturating_add(opt_str_len(&a.link))
            .saturating_add(opt_str_len(&a.email))
    })
}

fn estimate_categories_bytes(categories: &[Category]) -> usize {
    categories.iter().fold(0usize, |acc, c| {
        acc.saturating_add(opt_str_len(&c.term))
            .saturating_add(opt_str_len(&c.scheme))
            .saturating_add(opt_str_len(&c.label))
            .saturating_add(opt_str_len(&c.kind))
    })
}

fn estimate_links_bytes(links: &BTreeMap<String, Vec<String>>) -> usize {
    links.iter().fold(0usize, |acc, (k, vals)| {
        vals.iter()
            .fold(acc.saturating_add(k.len()), |a, v| a.saturating_add(v.len()))
    })
}

fn estimate_enclosure_bytes(enc: &Enclosure) -> usize {
    let mut total = opt_str_len(&enc.link)
        .saturating_add(opt_str_len(&enc.media_type))
        .saturating_add(opt_str_len(&enc.bitrate))
        .saturating_add(opt_str_len(&enc.expression))
        .saturating_add(opt_str_len(&enc.framerate))
        .saturating_add(opt_str_len(&enc.height))
        .saturating_add(opt_str_len(&enc.width))
        .saturating_add(opt_str_len(&enc.language))
        .saturating_add(opt_str_len(&enc.medium))
        .saturating_add(opt_str_len(&enc.player))
        .saturating_add(opt_str_len(&enc.sampling_rate))
        .saturating_add(opt_str_len(&enc.title))
        .saturating_add(opt_str_len(&enc.description))
        .saturating_add(estimate_categories_bytes(&enc.categories));
    for h in &enc.hashes {
        total = total.saturating_add(h.len());
    }
    for k in &enc.keywords {
        total = total.saturating_add(k.len());
    }
    for t in &enc.thumbnails {
        total = total.saturating_add(t.len());
    }
    for c in &enc.captions {
        total = total
            .saturating_add(opt_str_len(&c.kind))
            .saturating_add(opt_str_len(&c.language))
            .saturating_add(opt_str_len(&c.start_time))
            .saturating_add(opt_str_len(&c.end_time))
            .saturating_add(opt_str_len(&c.text));
    }
    if let Some(ref cp) = enc.copyright {
        total = total
            .saturating_add(opt_str_len(&cp.url))
            .saturating_add(opt_str_len(&cp.attribution));
    }
    for cr in &enc.credits {
        total = total
            .saturating_add(opt_str_len(&cr.role))
            .saturating_add(opt_str_len(&cr.scheme))
            .saturating_add(opt_str_len(&cr.name));
    }
    for r in &enc.ratings {
        total = total
            .saturating_add(opt_str_len(&r.scheme))
            .saturating_add(opt_str_len(&r.value));
    }
    for r in &enc.restrictions {
        total = total
            .saturating_add(opt_str_len(&r.relationship))
            .saturating_add(opt_str_len(&r.kind))
            .saturating_add(opt_str_len(&r.value));
    }
    total
}

fn estimate_feed_header_bytes(feed: &Feed) -> usize {
    opt_str_len(&feed.title)
        .saturating_add(opt_str_len(&feed.description))
        .saturating_add(opt_str_len(&feed.copyright))
        .saturating_add(opt_str_len(&feed.language))
        .saturating_add(feed.base.len())
        .saturating_add(estimate_links_bytes(&feed.links))
        .saturating_add(estimate_links_bytes(&feed.header_links))
        .saturating_add(estimate_authors_bytes(&feed.authors))
        .saturating_add(estimate_authors_bytes(&feed.contributors))
        .saturating_add(estimate_categories_bytes(&feed.categories))
}

fn debit_model_budget(budget_left: &mut usize, bytes: usize, limit: usize) -> Result<(), FeedError> {
    if bytes > *budget_left {
        return Err(FeedError::LimitExceeded {
            limit: "max_total_text_bytes",
            detail: format!("materialized feed size exceeds limit {limit}"),
        });
    }
    *budget_left -= bytes;
    Ok(())
}

fn estimate_bundle_bytes(b: &MediaBundle) -> usize {
    let mut total = opt_str_len(&b.description)
        .saturating_add(opt_str_len(&b.player))
        .saturating_add(opt_str_len(&b.title))
        .saturating_add(estimate_categories_bytes(&b.categories));
    for h in &b.hashes {
        total = total.saturating_add(h.len());
    }
    for k in &b.keywords {
        total = total.saturating_add(k.len());
    }
    for t in &b.thumbnails {
        total = total.saturating_add(t.len());
    }
    for c in &b.captions {
        total = total
            .saturating_add(opt_str_len(&c.kind))
            .saturating_add(opt_str_len(&c.language))
            .saturating_add(opt_str_len(&c.start_time))
            .saturating_add(opt_str_len(&c.end_time))
            .saturating_add(opt_str_len(&c.text));
    }
    if let Some(ref cp) = b.copyright {
        total = total
            .saturating_add(opt_str_len(&cp.url))
            .saturating_add(opt_str_len(&cp.attribution));
    }
    for cr in &b.credits {
        total = total
            .saturating_add(opt_str_len(&cr.role))
            .saturating_add(opt_str_len(&cr.scheme))
            .saturating_add(opt_str_len(&cr.name));
    }
    for r in &b.ratings {
        total = total
            .saturating_add(opt_str_len(&r.scheme))
            .saturating_add(opt_str_len(&r.value));
    }
    for r in &b.restrictions {
        total = total
            .saturating_add(opt_str_len(&r.relationship))
            .saturating_add(opt_str_len(&r.kind))
            .saturating_add(opt_str_len(&r.value));
    }
    total
}

fn estimate_item_non_enclosure_bytes(item: &Item) -> usize {
    let mut total = opt_str_len(&item.explicit_id)
        .saturating_add(item.id_hash.len())
        .saturating_add(opt_str_len(&item.title))
        .saturating_add(opt_str_len(&item.description_only))
        .saturating_add(opt_str_len(&item.content_only))
        .saturating_add(opt_str_len(&item.date_raw))
        .saturating_add(opt_str_len(&item.updated_raw))
        .saturating_add(opt_str_len(&item.copyright))
        .saturating_add(item.base.len())
        .saturating_add(estimate_links_bytes(&item.links))
        .saturating_add(estimate_authors_bytes(&item.contributors))
        .saturating_add(estimate_categories_bytes(&item.categories));
    if let Some(ref src) = item.source {
        total = total
            .saturating_add(opt_str_len(&src.title))
            .saturating_add(opt_str_len(&src.description))
            .saturating_add(estimate_links_bytes(&src.links))
            .saturating_add(estimate_authors_bytes(&src.authors))
            .saturating_add(estimate_authors_bytes(&src.contributors))
            .saturating_add(estimate_categories_bytes(&src.categories));
    }
    total
}
