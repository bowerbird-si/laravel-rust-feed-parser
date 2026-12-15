// Ported from simplepie/simplepie 1.9.0 (BSD-3-Clause)
// Source: src/Content/Type/Sniffer.php, src/Locator.php

//! Content-type sniffing and HTML feed autodiscovery.
//!
//! Mirrors `SimplePie\Content\Type\Sniffer` and `SimplePie\Locator` in PHP.

use std::collections::{BTreeMap, HashSet};

use url::Url;

use crate::html::{HtmlNode, parse_html};
use crate::iri::{absolutize_url, url_scheme};
use crate::limits::ParseLimits;

/// Feed MIME types recognised by `SimplePie\Locator::is_feed()`.
const FEED_MIME_TYPES: &[&str] = &[
    "application/rss+xml",
    "application/rdf+xml",
    "text/rdf",
    "application/atom+xml",
    "text/xml",
    "application/xml",
    "application/x-rss+xml",
];

/// Feed link `type` MIME types recognised by `SimplePie\Locator::autodiscovery()`.
const AUTODISCOVERY_LINK_MIMES: &[&str] = &["text/html", "application/rss+xml", "application/atom+xml"];

/// Sniff the effective content type of an HTTP response (`SimplePie\Content\Type\Sniffer::get_type()`).
#[must_use]
pub fn sniff_content_type(content_type: Option<&str>, content_encoding: Option<&str>, body: &[u8]) -> String {
    if let Some(ct) = content_type {
        if content_encoding.is_none()
            && matches!(
                ct,
                "text/plain"
                    | "text/plain; charset=ISO-8859-1"
                    | "text/plain; charset=iso-8859-1"
                    | "text/plain; charset=UTF-8"
            )
        {
            return text_or_binary(body).to_owned();
        }

        let official = parse_mime(ct);
        if official == "unknown/unknown" || official == "application/unknown" {
            return sniff_unknown(body).to_owned();
        }
        if official.ends_with("+xml") || official == "text/xml" || official == "application/xml" {
            return official;
        }
        if official.starts_with("image/") {
            if let Some(img) = sniff_image(body) {
                return img.to_owned();
            }
            return official;
        }
        if official == "text/html" {
            return sniff_feed_or_html(body).to_owned();
        }
        return official;
    }

    sniff_unknown(body).to_owned()
}

/// Returns `true` if a response looks like a feed (`SimplePie\Locator::is_feed()`).
#[must_use]
pub fn is_feed_response(
    content_type: Option<&str>,
    content_encoding: Option<&str>,
    body: &[u8],
    check_html: bool,
) -> bool {
    let sniffed = sniff_content_type(content_type, content_encoding, body);
    if FEED_MIME_TYPES.contains(&sniffed.as_str()) {
        return true;
    }
    check_html && sniffed == "text/html"
}

/// Parse the MIME type portion before `;` (`SimplePie\Misc::parse_mime()`).
#[must_use]
pub fn parse_mime(raw: &str) -> String {
    let base = raw.split(';').next().unwrap_or(raw);
    base.trim().to_ascii_lowercase()
}

fn text_or_binary(body: &[u8]) -> &'static str {
    if body.starts_with(&[0xFE, 0xFF])
        || body.starts_with(&[0xFF, 0xFE])
        || body.starts_with(&[0x00, 0x00, 0xFE, 0xFF])
        || body.starts_with(&[0xEF, 0xBB, 0xBF])
    {
        return "text/plain";
    }
    if body
        .iter()
        .any(|&b| matches!(b, 0x00..=0x08 | 0x0E..=0x1A | 0x1C..=0x1F))
    {
        return "application/octet-stream";
    }
    "text/plain"
}

fn sniff_unknown(body: &[u8]) -> &'static str {
    let ws = body
        .iter()
        .take_while(|&&b| matches!(b, 0x09 | 0x0A | 0x0B | 0x0C | 0x0D | 0x20))
        .count();
    let trimmed = &body[ws..];
    if starts_with_ignore_ascii_case(trimmed, b"<!doctype html")
        || starts_with_ignore_ascii_case(trimmed, b"<html")
        || starts_with_ignore_ascii_case(trimmed, b"<script")
    {
        return "text/html";
    }
    if body.starts_with(b"%PDF-") {
        return "application/pdf";
    }
    if body.starts_with(b"%!PS-Adobe-") {
        return "application/postscript";
    }
    if let Some(img) = sniff_image(body) {
        return img;
    }
    text_or_binary(body)
}

fn sniff_image(body: &[u8]) -> Option<&'static str> {
    if body.starts_with(b"GIF87a") || body.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if body.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) {
        Some("image/png")
    } else if body.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if body.starts_with(&[0x42, 0x4D]) {
        Some("image/bmp")
    } else if body.starts_with(&[0x00, 0x00, 0x01, 0x00]) {
        Some("image/vnd.microsoft.icon")
    } else {
        None
    }
}

fn sniff_feed_or_html(body: &[u8]) -> &'static str {
    let len = body.len();
    let mut pos = 0;
    if body.starts_with(&[0xEF, 0xBB, 0xBF]) {
        pos = 3;
    }

    while pos < len {
        while pos < len && matches!(body[pos], 0x09 | 0x0A | 0x0D | 0x20) {
            pos += 1;
        }
        if pos >= len {
            return "text/html";
        }
        if body[pos] != b'<' {
            return "text/html";
        }
        pos += 1;
        if pos >= len {
            return "text/html";
        }

        if body[pos..].starts_with(b"!--") {
            pos += 3;
            if let Some(rel) = find_bytes(&body[pos..], b"-->") {
                pos += rel + 3;
            } else {
                return "text/html";
            }
        } else if body[pos] == b'!' {
            if let Some(rel) = body[pos..].iter().position(|&b| b == b'>') {
                pos += rel + 1;
            } else {
                return "text/html";
            }
        } else if body[pos] == b'?' {
            if let Some(rel) = find_bytes(&body[pos..], b"?>") {
                pos += rel + 2;
            } else {
                return "text/html";
            }
        } else if body[pos..].starts_with(b"rss") || body[pos..].starts_with(b"rdf:RDF") {
            return "application/rss+xml";
        } else if body[pos..].starts_with(b"feed") {
            return "application/atom+xml";
        } else {
            return "text/html";
        }
    }

    "text/html"
}

fn starts_with_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len() && haystack[..needle.len()].eq_ignore_ascii_case(needle)
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Candidate feed links extracted from an HTML document (`SimplePie\Locator` in PHP).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiscoveredLinks {
    /// Resolved base URL from `<base href>` (or the document's HTTP URL).
    pub base: String,
    /// Candidate feed URLs from `<link>`, `<a>`, and `<area>` elements with `rel="alternate"` or `rel="feed"`.
    pub autodiscovery_candidates: Vec<String>,
    /// Unique `<a>` URLs on the same authority as the page (for `LOCATOR_LOCAL_EXTENSION` / `LOCATOR_LOCAL_BODY`).
    pub local_links: Vec<String>,
    /// Unique `<a>` URLs on remote authorities (for `LOCATOR_REMOTE_EXTENSION` / `LOCATOR_REMOTE_BODY`).
    pub remote_links: Vec<String>,
    /// First `<head><link rel="..." href="...">` URL per link relation token (`Locator::get_rel_link()`).
    pub head_rel_links: BTreeMap<String, String>,
}

impl DiscoveredLinks {
    /// Return the first `<head><link>` URL matching `rel` (`SimplePie\Locator::get_rel_link()`).
    #[must_use]
    pub fn rel_link(&self, rel: &str) -> Option<&str> {
        self.head_rel_links
            .get(&rel.to_ascii_lowercase())
            .map(String::as_str)
    }

    /// Filter a link slice for URLs ending with `.rss`, `.rdf`, `.atom`, or `.xml`
    /// (`SimplePie\Locator::extension()`).
    #[must_use]
    pub fn extension_candidates(links: &[String]) -> Vec<String> {
        links
            .iter()
            .filter(|url| {
                url.rfind('.').is_some_and(|dot| {
                    matches!(
                        url[dot..].to_ascii_lowercase().as_str(),
                        ".rss" | ".rdf" | ".atom" | ".xml"
                    )
                })
            })
            .cloned()
            .collect()
    }

    /// Filter a link slice for URLs containing `feed`, `rss`, `rdf`, `atom`, or `xml`
    /// (`SimplePie\Locator::body()`).
    #[must_use]
    pub fn body_candidates(links: &[String]) -> Vec<String> {
        links
            .iter()
            .filter(|url| {
                let lower = url.to_ascii_lowercase();
                lower.contains("feed")
                    || lower.contains("rss")
                    || lower.contains("rdf")
                    || lower.contains("atom")
                    || lower.contains("xml")
            })
            .cloned()
            .collect()
    }
}

/// Maximum resolved URL length retained during HTML feed autodiscovery.
const MAX_DISCOVERED_URL_BYTES: usize = 4_096;
/// Maximum `rel` tokens indexed per `<head><link>` element.
const MAX_REL_TOKENS_PER_LINK: usize = 16;

struct DiscoveryBudget {
    bytes_left: usize,
    links_left: usize,
}

impl DiscoveryBudget {
    fn new(limits: &ParseLimits) -> Self {
        Self {
            bytes_left: limits.max_total_text_bytes,
            links_left: limits.max_html_nodes,
        }
    }

    fn take(&mut self, bytes: usize) -> bool {
        if self.links_left == 0 || bytes > self.bytes_left {
            return false;
        }
        self.links_left -= 1;
        self.bytes_left -= bytes;
        true
    }
}

/// Extract autodiscovery candidates, local/remote `<a>` links, and `<head><link rel>` targets
/// from an HTML page (`SimplePie\Locator::get_base()`, `autodiscovery()`, `get_links()`, `get_rel_link()`).
///
/// Enforces `limits.max_document_bytes` on the input, caps resolved URL lengths and `rel` tokens,
/// bounds aggregate extracted output bytes, and classifies local vs remote anchors by comparing
/// each resolved URL's authority against `http_base`.
#[must_use]
pub fn extract_html_links(http_base: &str, html: &str, limits: &ParseLimits) -> DiscoveredLinks {
    if html.len() > limits.max_document_bytes {
        return DiscoveredLinks {
            base: http_base.to_owned(),
            ..DiscoveredLinks::default()
        };
    }

    let nodes = parse_html(html, limits);
    let mut budget = DiscoveryBudget::new(limits);

    // 1. Find first <base href="..."> and its line number.
    let mut base = http_base.to_owned();
    let mut base_location: usize = 0;
    find_first_base(&nodes, http_base, &mut base, &mut base_location);

    // 2. Collect autodiscovery candidates in order: <link>, <a>, <area>
    let mut autodiscovery_candidates = Vec::new();
    let mut seen_candidates = HashSet::new();
    let mut seen_done = HashSet::new();

    for target_tag in ["link", "a", "area"] {
        collect_autodiscovery_tag(
            &nodes,
            target_tag,
            http_base,
            &base,
            base_location,
            &mut seen_done,
            &mut seen_candidates,
            &mut autodiscovery_candidates,
            &mut budget,
        );
    }

    // 3. Collect local & remote <a> links using resolved URL authority vs page authority.
    let page_authority = Url::parse(http_base)
        .ok()
        .map(|u| authority_key(&u))
        .unwrap_or_default();
    let mut local_links = Vec::new();
    let mut local_seen = HashSet::new();
    let mut remote_links = Vec::new();
    let mut remote_seen = HashSet::new();

    collect_anchor_links(
        &nodes,
        http_base,
        &base,
        base_location,
        &page_authority,
        &mut local_seen,
        &mut local_links,
        &mut remote_seen,
        &mut remote_links,
        &mut budget,
    );

    // 4. Collect first <head><link rel="..." href="..."> per rel token
    let mut head_rel_links = BTreeMap::new();
    collect_head_rel_links(
        &nodes,
        http_base,
        &base,
        base_location,
        &mut head_rel_links,
        &mut budget,
    );

    DiscoveredLinks {
        base,
        autodiscovery_candidates,
        local_links,
        remote_links,
        head_rel_links,
    }
}

fn find_first_base(
    nodes: &[HtmlNode],
    http_base: &str,
    base_out: &mut String,
    base_line_out: &mut usize,
) -> bool {
    for node in nodes {
        if let HtmlNode::Element {
            tag,
            attrs,
            children,
            line,
            ..
        } = node
        {
            if tag == "base"
                && let Some((_, href)) = attrs.iter().find(|(k, _)| k == "href")
                && let Some(abs) = absolutize_url(href.trim(), http_base)
                && abs.len() <= MAX_DISCOVERED_URL_BYTES
            {
                *base_out = abs;
                *base_line_out = *line;
                return true;
            }
            if find_first_base(children, http_base, base_out, base_line_out) {
                return true;
            }
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn collect_autodiscovery_tag(
    nodes: &[HtmlNode],
    target_tag: &str,
    http_base: &str,
    base: &str,
    base_location: usize,
    done: &mut HashSet<String>,
    seen_candidates: &mut HashSet<String>,
    out: &mut Vec<String>,
    budget: &mut DiscoveryBudget,
) {
    for node in nodes {
        if budget.links_left == 0 {
            return;
        }
        if let HtmlNode::Element {
            tag,
            attrs,
            children,
            line,
            ..
        } = node
        {
            if tag == target_tag {
                let href_attr = attrs.iter().find(|(k, _)| k == "href").map(|(_, v)| v.as_str());
                let rel_attr = attrs.iter().find(|(k, _)| k == "rel").map(|(_, v)| v.as_str());
                let type_attr = attrs.iter().find(|(k, _)| k == "type").map(|(_, v)| v.as_str());

                if let (Some(href_raw), Some(rel_raw)) = (href_attr, rel_attr) {
                    let rel_tokens: Vec<String> = rel_raw
                        .split_ascii_whitespace()
                        .take(MAX_REL_TOKENS_PER_LINK)
                        .map(str::to_ascii_lowercase)
                        .collect();
                    let active_base = if base_location < *line { base } else { http_base };
                    if let Some(href) = absolutize_url(href_raw.trim(), active_base)
                        && href.len() <= MAX_DISCOVERED_URL_BYTES
                    {
                        let has_feed = rel_tokens.iter().any(|r| r == "feed");
                        let has_alt = rel_tokens.iter().any(|r| r == "alternate")
                            && !rel_tokens.iter().any(|r| r == "stylesheet");
                        let has_feed_type = type_attr
                            .is_some_and(|t| AUTODISCOVERY_LINK_MIMES.contains(&parse_mime(t).as_str()));

                        if ((!done.contains(&href) && has_feed) || (has_alt && has_feed_type))
                            && !seen_candidates.contains(&href)
                            && budget.take(href.len())
                        {
                            seen_candidates.insert(href.clone());
                            out.push(href.clone());
                        }
                        if done.len() < 4_096 {
                            done.insert(href);
                        }
                    }
                }
            }
            collect_autodiscovery_tag(
                children,
                target_tag,
                http_base,
                base,
                base_location,
                done,
                seen_candidates,
                out,
                budget,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_anchor_links(
    nodes: &[HtmlNode],
    http_base: &str,
    base: &str,
    base_location: usize,
    page_authority: &str,
    local_seen: &mut HashSet<String>,
    local_out: &mut Vec<String>,
    remote_seen: &mut HashSet<String>,
    remote_out: &mut Vec<String>,
    budget: &mut DiscoveryBudget,
) {
    for node in nodes {
        if budget.links_left == 0 {
            return;
        }
        if let HtmlNode::Element {
            tag,
            attrs,
            children,
            line,
            ..
        } = node
        {
            if tag == "a"
                && let Some((_, href_raw)) = attrs.iter().find(|(k, _)| k == "href")
            {
                let trimmed = href_raw.trim();
                let scheme = url_scheme(trimmed);
                if scheme.is_none() || matches!(scheme.as_deref(), Some("http" | "https" | "feed")) {
                    let active_base = if base_location < *line { base } else { http_base };
                    if let Some(abs) = absolutize_url(trimmed, active_base)
                        && abs.len() <= MAX_DISCOVERED_URL_BYTES
                    {
                        // Classify local vs remote by comparing the resolved URL's authority
                        // against the page authority so cross-origin <base href> cannot bypass
                        // local-only discovery policies.
                        let is_local = Url::parse(&abs)
                            .ok()
                            .is_some_and(|u| authority_key(&u) == page_authority);

                        if is_local {
                            if !local_seen.contains(&abs) && budget.take(abs.len()) {
                                local_seen.insert(abs.clone());
                                local_out.push(abs);
                            }
                        } else if !remote_seen.contains(&abs) && budget.take(abs.len()) {
                            remote_seen.insert(abs.clone());
                            remote_out.push(abs);
                        }
                    }
                }
            }
            collect_anchor_links(
                children,
                http_base,
                base,
                base_location,
                page_authority,
                local_seen,
                local_out,
                remote_seen,
                remote_out,
                budget,
            );
        }
    }
}

fn collect_head_rel_links(
    nodes: &[HtmlNode],
    http_base: &str,
    base: &str,
    base_location: usize,
    out: &mut BTreeMap<String, String>,
    budget: &mut DiscoveryBudget,
) -> bool {
    for node in nodes {
        if budget.links_left == 0 {
            return true;
        }
        if let HtmlNode::Element { tag, children, .. } = node {
            if tag == "head" {
                for child in children {
                    if budget.links_left == 0 {
                        break;
                    }
                    if let HtmlNode::Element {
                        tag: ctag,
                        attrs,
                        line,
                        ..
                    } = child
                        && ctag == "link"
                    {
                        let href_attr = attrs.iter().find(|(k, _)| k == "href").map(|(_, v)| v.as_str());
                        let rel_attr = attrs.iter().find(|(k, _)| k == "rel").map(|(_, v)| v.as_str());
                        if let (Some(href_raw), Some(rel_raw)) = (href_attr, rel_attr) {
                            let trimmed = href_raw.trim();
                            let scheme = url_scheme(trimmed);
                            if scheme.is_none() || matches!(scheme.as_deref(), Some("http" | "https")) {
                                let active_base = if base_location < *line { base } else { http_base };
                                if let Some(abs) = absolutize_url(trimmed, active_base)
                                    && abs.len() <= MAX_DISCOVERED_URL_BYTES
                                {
                                    for token in
                                        rel_raw.split_ascii_whitespace().take(MAX_REL_TOKENS_PER_LINK)
                                    {
                                        let lower = token.to_ascii_lowercase();
                                        if !lower.is_empty()
                                            && !out.contains_key(&lower)
                                            && budget.take(lower.len().saturating_add(abs.len()))
                                        {
                                            out.insert(lower, abs.clone());
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                return true;
            }
            if collect_head_rel_links(children, http_base, base, base_location, out, budget) {
                return true;
            }
        }
    }
    false
}

fn authority_key(u: &Url) -> String {
    let scheme = u.scheme().to_ascii_lowercase();
    let host = u.host_str().unwrap_or("").to_ascii_lowercase();
    match u.port_or_known_default() {
        Some(p) => format!("{scheme}://{host}:{p}"),
        None => format!("{scheme}://{host}"),
    }
}
