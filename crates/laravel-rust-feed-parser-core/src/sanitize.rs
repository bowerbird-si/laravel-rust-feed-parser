// Ported from simplepie/simplepie 1.9.0 (BSD-3-Clause)
// Source: src/Sanitize.php

//! HTML5 allowlist and SimplePie text-construct sanitiser.
//!
//! Mirrors `SimplePie\Sanitize` options while parsing HTML with `html5ever` (WHATWG HTML5),
//! enforcing an HTML element and per-element attribute allowlist, dropping foreign namespaces
//! (`svg`, `math`), templates, and comments by default, stripping inline `on*` event handlers,
//! and blocking unsafe URL schemes across both HTML attributes and `CONSTRUCT_IRI` links.

use std::collections::{BTreeMap, HashSet};

use base64::Engine as _;

use crate::constants::{
    CONSTRUCT_BASE64, CONSTRUCT_HTML, CONSTRUCT_IRI, CONSTRUCT_MAYBE_HTML, CONSTRUCT_TEXT, CONSTRUCT_XHTML,
};
use crate::entities::escape_html_compat;
use crate::html::{HtmlNode, parse_html5_fragment, serialize_html_bounded};
use crate::iri::{absolutize_url, url_scheme};
use crate::limits::ParseLimits;

/// Maximum resolved URL length retained during HTML sanitisation.
const MAX_SANITIZED_URL_BYTES: usize = 4_096;

/// Default HTML tags stripped by SimplePie (`SimplePie\Sanitize::$strip_htmltags` in PHP).
pub const DEFAULT_STRIP_HTMLTAGS: &[&str] = &[
    "base", "blink", "body", "doctype", "embed", "font", "form", "frame", "frameset", "html", "iframe",
    "input", "link", "marquee", "math", "meta", "noscript", "object", "param", "script", "style", "svg",
    "template",
];

/// Default HTML attributes stripped by SimplePie (`SimplePie\Sanitize::$strip_attributes` in PHP).
pub const DEFAULT_STRIP_ATTRIBUTES: &[&str] = &[
    "bgsound",
    "expr",
    "id",
    "style",
    "onclick",
    "onerror",
    "onfinish",
    "onmouseover",
    "onmouseout",
    "onfocus",
    "onblur",
    "lowsrc",
    "dynsrc",
];

/// Configuration for [`Sanitizer`], mirroring `SimplePie\Sanitize` options in PHP with
/// HTML5 allowlist hardening.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SanitizerConfig {
    /// Strip outer `<div>...</div>` wrapper (default: `true`; `Sanitize::remove_div()`).
    pub remove_div: bool,
    /// HTML tags to strip (default: [`DEFAULT_STRIP_HTMLTAGS`]; `Sanitize::strip_htmltags()`).
    pub strip_htmltags: Vec<String>,
    /// Encode stripped tags as text instead of removing them (default: `false`; `Sanitize::encode_instead_of_strip()`).
    pub encode_instead_of_strip: bool,
    /// HTML attributes to strip (default: [`DEFAULT_STRIP_ATTRIBUTES`]; `Sanitize::strip_attributes()`).
    pub strip_attributes: Vec<String>,
    /// HTML attributes to rename to `data-sanitized-<name>` (default: empty; `Sanitize::rename_attributes()`).
    pub rename_attributes: Vec<String>,
    /// Attributes added to matching elements (default: `audio[preload=none]`, `video[preload=none]`, `iframe[sandbox=...]`; `Sanitize::add_attributes()`).
    pub add_attributes: BTreeMap<String, BTreeMap<String, String>>,
    /// Strip HTML comments (default: `true` for browser-reparse safety; `Sanitize::strip_comments()`).
    pub strip_comments: bool,
    /// Element -> attributes whose URLs are absolutised relative to the item/feed base (`Sanitize::set_url_replacements()`).
    pub replace_url_attributes: BTreeMap<String, Vec<String>>,
    /// Domains (and their subdomains) upgraded from `http://` to `https://` (`Sanitize::set_https_domains()`).
    pub https_domains: Vec<String>,
    /// Strip every HTML `on*` inline event-handler attribute in addition to `strip_attributes` (default: `true`).
    pub strip_all_event_handlers: bool,
    /// Remove URL attributes and reject `CONSTRUCT_IRI` links whose scheme is outside the safe allowlist (default: `true`).
    pub block_dangerous_url_schemes: bool,
}

impl Default for SanitizerConfig {
    fn default() -> Self {
        let mut add_attributes = BTreeMap::new();
        add_attributes.insert(
            "audio".to_owned(),
            BTreeMap::from([("preload".to_owned(), "none".to_owned())]),
        );
        add_attributes.insert(
            "iframe".to_owned(),
            BTreeMap::from([("sandbox".to_owned(), "allow-scripts allow-same-origin".to_owned())]),
        );
        add_attributes.insert(
            "video".to_owned(),
            BTreeMap::from([("preload".to_owned(), "none".to_owned())]),
        );

        let replace_url_attributes = BTreeMap::from([
            ("a".to_owned(), vec!["href".to_owned()]),
            ("area".to_owned(), vec!["href".to_owned()]),
            ("audio".to_owned(), vec!["src".to_owned()]),
            ("blockquote".to_owned(), vec!["cite".to_owned()]),
            ("del".to_owned(), vec!["cite".to_owned()]),
            ("form".to_owned(), vec!["action".to_owned()]),
            ("img".to_owned(), vec!["longdesc".to_owned(), "src".to_owned()]),
            ("input".to_owned(), vec!["src".to_owned()]),
            ("ins".to_owned(), vec!["cite".to_owned()]),
            ("q".to_owned(), vec!["cite".to_owned()]),
            ("source".to_owned(), vec!["src".to_owned()]),
            ("video".to_owned(), vec!["poster".to_owned(), "src".to_owned()]),
        ]);

        Self {
            remove_div: true,
            strip_htmltags: DEFAULT_STRIP_HTMLTAGS.iter().map(|s| (*s).to_owned()).collect(),
            encode_instead_of_strip: false,
            strip_attributes: DEFAULT_STRIP_ATTRIBUTES.iter().map(|s| (*s).to_owned()).collect(),
            rename_attributes: Vec::new(),
            add_attributes,
            strip_comments: true,
            replace_url_attributes,
            https_domains: Vec::new(),
            strip_all_event_handlers: true,
            block_dangerous_url_schemes: true,
        }
    }
}

impl SanitizerConfig {
    /// Create a [`SanitizerConfig`] with hardened HTML5 allowlist defaults.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Configure whether to remove outer `<div>` wrappers (`Sanitize::remove_div()`).
    #[must_use]
    pub fn remove_div(mut self, enable: bool) -> Self {
        self.remove_div = enable;
        self
    }

    /// Set the list of HTML tags to strip (`Sanitize::strip_htmltags()`).
    #[must_use]
    pub fn strip_htmltags<I, S>(mut self, tags: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.strip_htmltags = tags
            .into_iter()
            .map(|s| s.into().trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        self
    }

    /// Configure whether stripped tags are HTML-encoded instead of removed (`Sanitize::encode_instead_of_strip()`).
    #[must_use]
    pub fn encode_instead_of_strip(mut self, enable: bool) -> Self {
        self.encode_instead_of_strip = enable;
        self
    }

    /// Set the list of HTML attributes to strip (`Sanitize::strip_attributes()`).
    #[must_use]
    pub fn strip_attributes<I, S>(mut self, attrs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.strip_attributes = attrs
            .into_iter()
            .map(|s| s.into().trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        self
    }

    /// Set HTML attributes to rename to `data-sanitized-<name>` (`Sanitize::rename_attributes()`).
    #[must_use]
    pub fn rename_attributes<I, S>(mut self, attrs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.rename_attributes = attrs
            .into_iter()
            .map(|s| s.into().trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        self
    }

    /// Set attributes to add to matching tags (`Sanitize::add_attributes()`).
    #[must_use]
    pub fn add_attributes(mut self, attrs: BTreeMap<String, BTreeMap<String, String>>) -> Self {
        self.add_attributes = attrs;
        self
    }

    /// Configure whether HTML comments are stripped (`Sanitize::strip_comments()`).
    #[must_use]
    pub fn strip_comments(mut self, strip: bool) -> Self {
        self.strip_comments = strip;
        self
    }

    /// Set the domains upgraded from `http://` to `https://` (`Sanitize::set_https_domains()`).
    #[must_use]
    pub fn https_domains<I, S>(mut self, domains: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.https_domains = domains
            .into_iter()
            .map(|s| {
                s.into()
                    .trim_matches(|c: char| c == '.' || c.is_ascii_whitespace())
                    .to_ascii_lowercase()
            })
            .filter(|s| !s.is_empty())
            .collect();
        self
    }
}

/// SimplePie content sanitiser (`SimplePie\Sanitize` in PHP) backed by WHATWG HTML5 parsing.
#[derive(Debug, Clone)]
pub struct Sanitizer {
    config: SanitizerConfig,
    limits: ParseLimits,
}

impl Default for Sanitizer {
    fn default() -> Self {
        Self::new(SanitizerConfig::default(), ParseLimits::default())
    }
}

impl Sanitizer {
    /// Create a new [`Sanitizer`] with the given configuration and resource limits.
    #[must_use]
    pub fn new(config: SanitizerConfig, limits: ParseLimits) -> Self {
        Self { config, limits }
    }

    /// Return a reference to the sanitiser configuration.
    #[must_use]
    pub fn config(&self) -> &SanitizerConfig {
        &self.config
    }

    /// Upgrade an `http://` URL to `https://` if its host matches `https_domains`
    /// (`SimplePie\Sanitize::https_url()` in PHP).
    #[must_use]
    pub fn https_url(&self, url: &str) -> String {
        if self.config.https_domains.is_empty() {
            return url.to_owned();
        }
        let lower_prefix = url.get(..7).map(str::to_ascii_lowercase);
        if lower_prefix.as_deref() != Some("http://") {
            return url.to_owned();
        }
        let Ok(parsed) = url::Url::parse(url) else {
            return url.to_owned();
        };
        let Some(host) = parsed.host_str() else {
            return url.to_owned();
        };
        if self.is_https_domain(host) {
            format!("https://{}", &url[7..])
        } else {
            url.to_owned()
        }
    }

    fn is_https_domain(&self, host: &str) -> bool {
        let normalized = host
            .trim_matches(|c: char| c == '.' || c == ' ')
            .to_ascii_lowercase();
        for domain in &self.config.https_domains {
            if normalized == *domain
                || normalized
                    .strip_suffix(domain.as_str())
                    .is_some_and(|prefix| prefix.ends_with('.'))
            {
                return true;
            }
        }
        false
    }

    /// Resolve and validate an IRI/URL for feed metadata (links, permalinks, HTTP `Link` headers).
    ///
    /// Returns `None` when the URL is empty or uses a disallowed scheme while
    /// `block_dangerous_url_schemes` is enabled.
    #[must_use]
    pub(crate) fn sanitize_iri_raw(&self, raw: &str, base: &str) -> Option<String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_SANITIZED_URL_BYTES {
            return None;
        }
        if self.config.block_dangerous_url_schemes && is_dangerous_url(trimmed) {
            return None;
        }
        let resolved = absolutize_url(trimmed, base).unwrap_or_else(|| trimmed.to_owned());
        if resolved.is_empty() || resolved.len() > MAX_SANITIZED_URL_BYTES {
            return None;
        }
        if self.config.block_dangerous_url_schemes && is_dangerous_url(&resolved) {
            return None;
        }
        Some(resolved)
    }

    /// Sanitise `data` according to SimplePie `CONSTRUCT_*` bitflags and `base` URL
    /// (`SimplePie\Sanitize::sanitize()` in PHP).
    ///
    /// Inputs exceeding `limits.max_document_bytes` return an empty string. Every displayable
    /// construct terminates in either HTML escaping or HTML5 allowlist sanitisation.
    #[must_use]
    pub fn sanitize(&self, data: &str, mut construct: u32, base: &str) -> String {
        if data.len() > self.limits.max_document_bytes {
            return String::new();
        }

        let mut text = data.trim().to_owned();
        if text.is_empty() && (construct & CONSTRUCT_IRI) == 0 {
            return text;
        }

        if (construct & CONSTRUCT_BASE64) != 0 {
            let compact: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(compact.as_bytes()) else {
                return String::new();
            };
            if decoded.len() > self.limits.max_total_text_bytes {
                return String::new();
            }
            let Ok(s) = String::from_utf8(decoded) else {
                return String::new();
            };
            text = s;
        }

        if (construct & CONSTRUCT_MAYBE_HTML) != 0 {
            if looks_like_html(&text) {
                construct |= CONSTRUCT_HTML;
            } else {
                construct |= CONSTRUCT_TEXT;
            }
        }

        // Guarantee every construct terminates in escaping, IRI validation, or HTML sanitisation.
        if (construct & (CONSTRUCT_HTML | CONSTRUCT_XHTML | CONSTRUCT_TEXT | CONSTRUCT_IRI)) == 0 {
            construct |= CONSTRUCT_TEXT;
        }

        if (construct & (CONSTRUCT_HTML | CONSTRUCT_XHTML)) != 0 {
            text = self.sanitize_html(&text, construct, base);
        }

        if (construct & CONSTRUCT_IRI) != 0 {
            if let Some(safe) = self.sanitize_iri_raw(&text, base) {
                text = safe;
            } else {
                return String::new();
            }
        }

        if (construct & (CONSTRUCT_TEXT | CONSTRUCT_IRI)) != 0 {
            text = escape_html_compat(&text);
        }

        text
    }

    fn sanitize_html(&self, input: &str, construct: u32, base: &str) -> String {
        if input.len() > self.limits.max_document_bytes {
            return String::new();
        }
        // Strip outer <html> / <body> tags in O(n) as SimplePie\Sanitize::preprocess() does.
        let cleaned = strip_html_body_wrappers(input);
        let wrapped = if (construct & CONSTRUCT_XHTML) == 0 {
            format!("<div>{cleaned}</div>")
        } else {
            cleaned
        };

        let mut nodes = parse_html5_fragment(&wrapped, &self.limits);

        let strip_tags: HashSet<&str> = self.config.strip_htmltags.iter().map(String::as_str).collect();
        let strip_attrs: HashSet<&str> = self.config.strip_attributes.iter().map(String::as_str).collect();
        let rename_attrs: HashSet<&str> = self.config.rename_attributes.iter().map(String::as_str).collect();
        let mut budget_left = self.limits.max_total_text_bytes;

        nodes = self.transform_nodes(
            nodes,
            construct,
            base,
            &strip_tags,
            &strip_attrs,
            &rename_attrs,
            &mut budget_left,
        );

        let mut rendered = serialize_html_bounded(&nodes, self.limits.max_total_text_bytes)
            .trim()
            .to_owned();

        if self.config.remove_div {
            rendered = strip_outer_div(&rendered).trim().to_owned();
        } else {
            rendered = normalize_outer_div(&rendered).trim().to_owned();
        }

        rendered
    }

    #[allow(clippy::too_many_arguments)]
    fn transform_nodes(
        &self,
        nodes: Vec<HtmlNode>,
        construct: u32,
        base: &str,
        strip_tags: &HashSet<&str>,
        strip_attrs: &HashSet<&str>,
        rename_attrs: &HashSet<&str>,
        budget_left: &mut usize,
    ) -> Vec<HtmlNode> {
        let mut out = Vec::with_capacity(nodes.len());

        for node in nodes {
            if *budget_left == 0 {
                break;
            }
            match node {
                HtmlNode::Comment(c) => {
                    if !self.config.strip_comments {
                        *budget_left = budget_left.saturating_sub(c.len());
                        out.push(HtmlNode::Comment(c));
                    }
                }
                HtmlNode::Text(t) => {
                    *budget_left = budget_left.saturating_sub(t.len());
                    out.push(HtmlNode::Text(t));
                }
                HtmlNode::Element {
                    tag,
                    is_html_ns,
                    mut attrs,
                    children,
                    line,
                } => {
                    // Always drop foreign-namespace elements (SVG, MathML) and their entire subtrees.
                    if !is_html_ns {
                        continue;
                    }

                    // Always drop dangerous active/rawtext/metadata/template subtrees unconditionally.
                    let is_active_subtree = matches!(
                        tag.as_str(),
                        "script"
                            | "style"
                            | "svg"
                            | "math"
                            | "template"
                            | "object"
                            | "embed"
                            | "applet"
                            | "link"
                            | "meta"
                            | "base"
                            | "title"
                            | "textarea"
                            | "xmp"
                            | "plaintext"
                            | "noembed"
                            | "noframes"
                            | "noscript"
                            | "head"
                            | "param"
                            | "frame"
                            | "frameset"
                            | "portal"
                            | "slot"
                    ) || (tag == "iframe" && strip_tags.contains("iframe"));

                    let is_allowed_tag =
                        is_allowed_html_element(&tag) || (tag == "iframe" && !strip_tags.contains("iframe"));

                    if strip_tags.contains(tag.as_str()) || !is_allowed_tag {
                        if self.config.encode_instead_of_strip && strip_tags.contains(tag.as_str()) {
                            if tag != "script" && tag != "style" && !is_active_subtree {
                                let mut open_text = format!("<{tag}");
                                for (k, v) in &attrs {
                                    if v.is_empty() && (construct & CONSTRUCT_XHTML) != 0 {
                                        open_text.push_str(&format!(" {k}=\"{k}\""));
                                    } else if v.is_empty() && (construct & CONSTRUCT_HTML) != 0 {
                                        open_text.push_str(&format!(" {k}"));
                                    } else {
                                        open_text.push_str(&format!(" {k}=\"{v}\""));
                                    }
                                }
                                open_text.push('>');
                                *budget_left = budget_left.saturating_sub(open_text.len());
                                out.push(HtmlNode::Text(open_text));
                            }
                            if !is_active_subtree || tag == "script" || tag == "style" {
                                let transformed_children = self.transform_nodes(
                                    children,
                                    construct,
                                    base,
                                    strip_tags,
                                    strip_attrs,
                                    rename_attrs,
                                    budget_left,
                                );
                                out.extend(transformed_children);
                            }
                            if tag != "script" && tag != "style" && !is_active_subtree {
                                let close_text = format!("</{tag}>");
                                *budget_left = budget_left.saturating_sub(close_text.len());
                                out.push(HtmlNode::Text(close_text));
                            }
                        } else if is_active_subtree {
                            // Drop active/rawtext/foreign/template element along with its entire subtree.
                        } else {
                            // Unwrap safe text/inline children of stripped formatting/layout elements
                            // (e.g. <font>, <form>, <blink>, <marquee>, unknown HTML tags).
                            let transformed_children = self.transform_nodes(
                                children,
                                construct,
                                base,
                                strip_tags,
                                strip_attrs,
                                rename_attrs,
                                budget_left,
                            );
                            out.extend(transformed_children);
                        }
                        continue;
                    }

                    // 1. Rename configured attributes -> data-sanitized-<name>
                    if !rename_attrs.is_empty() {
                        for (k, _) in &mut attrs {
                            if rename_attrs.contains(k.as_str()) {
                                *k = format!("data-sanitized-{k}");
                            }
                        }
                    }

                    // 2. Enforce strict per-element attribute allowlist, configured strips, and on* removal
                    let added_keys_for_tag = self.config.add_attributes.get(tag.as_str());
                    attrs.retain(|(k, _)| {
                        if strip_attrs.contains(k.as_str()) {
                            return false;
                        }
                        if self.config.strip_all_event_handlers
                            && k.starts_with("on")
                            && k.len() > 2
                            && k.as_bytes()[2].is_ascii_alphabetic()
                        {
                            return false;
                        }
                        let is_renamed = k.starts_with("data-sanitized-");
                        let is_explicitly_added =
                            added_keys_for_tag.is_some_and(|m| m.contains_key(k.as_str()));
                        is_renamed || is_explicitly_added || is_allowed_attr_for_tag(&tag, k)
                    });

                    // 3. Add configured attributes for this tag
                    if let Some(to_add) = added_keys_for_tag {
                        for (add_k, add_v) in to_add {
                            if let Some((_, existing_v)) = attrs.iter_mut().find(|(k, _)| k == add_k) {
                                *existing_v = add_v.clone();
                            } else {
                                attrs.push((add_k.clone(), add_v.clone()));
                            }
                        }
                    }

                    // 4. Resolve relative URLs, apply HTTPS upgrades, and block dangerous schemes
                    let url_attrs_for_tag = self.config.replace_url_attributes.get(tag.as_str());
                    let mut final_attrs = Vec::with_capacity(attrs.len());
                    for (k, mut v) in attrs {
                        let is_url_attr = url_attrs_for_tag
                            .is_some_and(|list| list.iter().any(|name| name == &k))
                            || matches!(
                                k.as_str(),
                                "href"
                                    | "src"
                                    | "action"
                                    | "cite"
                                    | "poster"
                                    | "longdesc"
                                    | "formaction"
                                    | "xlink:href"
                                    | "data"
                                    | "background"
                            );

                        if is_url_attr {
                            if self.config.block_dangerous_url_schemes && is_dangerous_url(&v) {
                                continue;
                            }
                            if url_attrs_for_tag.is_some_and(|list| list.iter().any(|name| name == &k))
                                && let Some(abs) = absolutize_url(&v, base)
                            {
                                v = self.https_url(&abs);
                            }
                            if v.len() > MAX_SANITIZED_URL_BYTES {
                                continue;
                            }
                            if self.config.block_dangerous_url_schemes && is_dangerous_url(&v) {
                                continue;
                            }
                        }
                        let cost = k.len().saturating_add(v.len());
                        if cost > *budget_left {
                            *budget_left = 0;
                            break;
                        }
                        *budget_left -= cost;
                        final_attrs.push((k, v));
                    }

                    let transformed_children = self.transform_nodes(
                        children,
                        construct,
                        base,
                        strip_tags,
                        strip_attrs,
                        rename_attrs,
                        budget_left,
                    );

                    out.push(HtmlNode::Element {
                        tag,
                        is_html_ns: true,
                        attrs: final_attrs,
                        children: transformed_children,
                        line,
                    });
                }
            }
        }

        out
    }
}

fn is_allowed_html_element(tag: &str) -> bool {
    matches!(
        tag,
        "a" | "abbr"
            | "address"
            | "area"
            | "article"
            | "aside"
            | "audio"
            | "b"
            | "bdi"
            | "bdo"
            | "blockquote"
            | "br"
            | "caption"
            | "center"
            | "cite"
            | "code"
            | "col"
            | "colgroup"
            | "data"
            | "dd"
            | "del"
            | "details"
            | "dfn"
            | "div"
            | "dl"
            | "dt"
            | "em"
            | "figcaption"
            | "figure"
            | "footer"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "header"
            | "hgroup"
            | "hr"
            | "i"
            | "img"
            | "ins"
            | "kbd"
            | "li"
            | "main"
            | "map"
            | "mark"
            | "nav"
            | "ol"
            | "p"
            | "picture"
            | "pre"
            | "q"
            | "rp"
            | "rt"
            | "ruby"
            | "s"
            | "samp"
            | "section"
            | "small"
            | "source"
            | "span"
            | "strike"
            | "strong"
            | "sub"
            | "summary"
            | "sup"
            | "table"
            | "tbody"
            | "td"
            | "tfoot"
            | "th"
            | "thead"
            | "time"
            | "tr"
            | "tt"
            | "u"
            | "ul"
            | "var"
            | "video"
            | "wbr"
    )
}

fn is_allowed_attr_for_tag(tag: &str, attr: &str) -> bool {
    // Safe global presentation/semantic attributes (note: no `style`, `id`, `on*`, `srcset`, `ping`).
    if matches!(attr, "title" | "lang" | "dir" | "class") {
        return true;
    }
    match tag {
        "a" => matches!(attr, "href" | "rel" | "target" | "hreflang" | "type"),
        "area" => matches!(attr, "href" | "alt" | "coords" | "shape" | "rel" | "target"),
        "img" => matches!(
            attr,
            "src" | "alt" | "width" | "height" | "loading" | "decoding" | "longdesc" | "align"
        ),
        "audio" => matches!(attr, "src" | "controls" | "preload" | "loop" | "muted"),
        "video" => matches!(
            attr,
            "src" | "poster" | "controls" | "preload" | "loop" | "muted" | "width" | "height"
        ),
        "source" => matches!(attr, "src" | "type" | "media"),
        "blockquote" | "q" => matches!(attr, "cite"),
        "del" | "ins" => matches!(attr, "cite" | "datetime"),
        "time" => matches!(attr, "datetime"),
        "data" => matches!(attr, "value"),
        "td" => matches!(attr, "colspan" | "rowspan" | "headers" | "align" | "valign"),
        "th" => matches!(
            attr,
            "colspan" | "rowspan" | "headers" | "scope" | "abbr" | "align" | "valign"
        ),
        "col" | "colgroup" => matches!(attr, "span"),
        "ol" => matches!(attr, "start" | "type" | "reversed"),
        "li" => matches!(attr, "value"),
        "details" => matches!(attr, "open"),
        "map" => matches!(attr, "name"),
        "iframe" => matches!(
            attr,
            "src" | "width" | "height" | "sandbox" | "allowfullscreen" | "loading" | "referrerpolicy"
        ),
        _ => false,
    }
}

/// Returns `true` if `raw` declares a URL scheme outside the safe allowlist.
pub(crate) fn is_dangerous_url(raw: &str) -> bool {
    // Strip ASCII control chars and whitespace before checking scheme (browsers ignore them in schemes).
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_ascii_control() && !c.is_ascii_whitespace())
        .collect();
    let Some(scheme) = url_scheme(&cleaned) else {
        return false;
    };
    !matches!(
        scheme.as_str(),
        "http" | "https" | "mailto" | "ftp" | "irc" | "news" | "nntp" | "feed" | "tel"
    )
}

fn looks_like_html(data: &str) -> bool {
    let bytes = data.as_bytes();
    let last_gt = bytes.iter().rposition(|&b| b == b'>');
    for i in 0..bytes.len() {
        if bytes[i] == b'&' {
            let rest = &bytes[i + 1..];
            if rest.starts_with(b"#x") || rest.starts_with(b"#X") {
                if rest.get(2).is_some_and(u8::is_ascii_hexdigit) {
                    return true;
                }
            } else if rest.starts_with(b"#") {
                if rest.get(1).is_some_and(u8::is_ascii_digit) {
                    return true;
                }
            } else if rest.first().is_some_and(u8::is_ascii_alphanumeric) {
                return true;
            }
        } else if bytes[i] == b'<'
            && bytes.get(i + 1) == Some(&b'/')
            && bytes.get(i + 2).is_some_and(u8::is_ascii_alphabetic)
            && last_gt.is_some_and(|gt| gt > i + 2)
        {
            return true;
        }
    }
    false
}

fn strip_html_body_wrappers(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let last_gt = bytes.iter().rposition(|&b| b == b'>');
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<' && last_gt.is_some_and(|gt| gt > i) {
            let mut j = i + 1;
            if j < bytes.len() && bytes[j] == b'/' {
                j += 1;
            }
            let name_start = j;
            while j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                j += 1;
            }
            let name = &input[name_start..j];
            if (name.eq_ignore_ascii_case("html") || name.eq_ignore_ascii_case("body"))
                && j < bytes.len()
                && (bytes[j] == b'>' || bytes[j].is_ascii_whitespace() || bytes[j] == b'/')
                && let Some(rel_gt) = bytes[j..].iter().position(|&b| b == b'>')
            {
                i = j + rel_gt + 1;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn strip_outer_div(s: &str) -> String {
    let mut out = s;
    if out.starts_with("<div")
        && let Some(gt) = out.find('>')
        && (gt == 4 || out.as_bytes()[4].is_ascii_whitespace())
    {
        out = &out[gt + 1..];
    }
    if let Some(stripped) = out.strip_suffix("</div>") {
        out = stripped;
    }
    out.to_owned()
}

fn normalize_outer_div(s: &str) -> String {
    if s.starts_with("<div")
        && let Some(gt) = s.find('>')
        && (gt == 4 || s.as_bytes()[4].is_ascii_whitespace())
    {
        return format!("<div>{}", &s[gt + 1..]);
    }
    s.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_dom_safe(nodes: &[HtmlNode]) {
        for node in nodes {
            match node {
                HtmlNode::Text(_) => {}
                HtmlNode::Comment(c) => {
                    panic!("unexpected HTML comment in default sanitized DOM: {c:?}");
                }
                HtmlNode::Element {
                    tag,
                    is_html_ns,
                    attrs,
                    children,
                    ..
                } => {
                    assert!(is_html_ns, "foreign namespace element survived: <{tag}>");
                    assert!(
                        is_allowed_html_element(tag),
                        "disallowed HTML element survived reparse: <{tag}>"
                    );
                    for (k, v) in attrs {
                        assert!(
                            !(k.starts_with("on") && k.len() > 2),
                            "event handler survived reparse: {k}={v}"
                        );
                        assert!(
                            !matches!(
                                k.as_str(),
                                "srcset"
                                    | "imagesrcset"
                                    | "ping"
                                    | "data"
                                    | "background"
                                    | "formaction"
                                    | "xlink:href"
                                    | "style"
                                    | "id"
                            ),
                            "disallowed attribute survived reparse: {k}={v}"
                        );
                        if matches!(k.as_str(), "href" | "src" | "cite" | "poster" | "longdesc") {
                            assert!(!is_dangerous_url(v), "dangerous URL survived reparse on {k}: {v}");
                        }
                    }
                    assert_dom_safe(children);
                }
            }
        }
    }

    #[test]
    fn reparsed_html5_dom_contains_no_active_nodes_or_unsafe_attrs() {
        let san = Sanitizer::default();
        let payloads = [
            "<!-- --!><img src=x onerror=alert(1)> -->",
            "<!--><script>alert(1)</script>-->",
            "<svg><desc><![CDATA[</desc><script>alert(1)</script>]]></svg>",
            "<math><mtext><table><mglyph><style><!--</style><img src=x onerror=alert(1)>",
            "<template><img src=x onerror=alert(1)></template>",
            "<link rel=\"stylesheet\" href=\"https://evil.example/a.css\">",
            "<p><a href=\"\tJaVaScRiPt:alert(1)\" onclick=\"x()\" ping=\"https://evil.example/\">go</a></p>",
            "<img src=\"https://example.com/a.png\" srcset=\"javascript:alert(1) 1x\">",
            "<form action=\"javascript:alert(1)\"><button formaction=\"javascript:alert(2)\">ok</button></form>",
        ];

        for payload in payloads {
            let out = san.sanitize(payload, CONSTRUCT_HTML, "https://example.com/");
            let reparsed = parse_html5_fragment(&out, &ParseLimits::default());
            assert_dom_safe(&reparsed);
            let out2 = san.sanitize(&out, CONSTRUCT_HTML, "https://example.com/");
            assert_eq!(out, out2, "non-idempotent sanitization for {payload}");
        }

        // Also verify reparsed HTML5 DOM when strip_comments(false) is opted into:
        // comment contents must stay inside Comment nodes and never become active Element nodes.
        let keep_comments = Sanitizer::new(
            SanitizerConfig::new().strip_comments(false),
            ParseLimits::default(),
        );
        let tricky = "<p>hi<!-- -</source>-> <img src=x onerror=alert(1)> --></p>";
        let out = keep_comments.sanitize(tricky, CONSTRUCT_HTML, "https://example.com/");
        let reparsed = parse_html5_fragment(&out, &ParseLimits::default());
        assert_eq!(reparsed.len(), 1);
        if let HtmlNode::Element { tag, children, .. } = &reparsed[0] {
            assert_eq!(tag, "p");
            assert!(
                children
                    .iter()
                    .all(|c| matches!(c, HtmlNode::Text(_) | HtmlNode::Comment(_))),
                "no element may escape comment on HTML5 reparse: {children:?}"
            );
        } else {
            panic!("expected <p> wrapper");
        }
    }
}
