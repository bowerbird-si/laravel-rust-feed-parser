// Ported from simplepie/simplepie 1.9.0 (BSD-3-Clause)
// Source: src/Sanitize.php

//! SimplePie HTML and text construct sanitiser.
//!
//! Mirrors `SimplePie\Sanitize` in PHP: stripping or encoding configured HTML tags,
//! stripping/renaming/adding attributes, resolving relative URLs, upgrading configured
//! domains to HTTPS, and handling `CONSTRUCT_*` flags.

use std::collections::{BTreeMap, HashSet};

use base64::Engine as _;

use crate::constants::{
    CONSTRUCT_BASE64, CONSTRUCT_HTML, CONSTRUCT_IRI, CONSTRUCT_MAYBE_HTML, CONSTRUCT_TEXT, CONSTRUCT_XHTML,
};
use crate::entities::escape_html_compat;
use crate::html::{HtmlNode, parse_html, serialize_html};
use crate::iri::{absolutize_url, url_scheme};
use crate::limits::ParseLimits;

/// Default HTML tags stripped by SimplePie (`SimplePie\Sanitize::$strip_htmltags` in PHP).
pub const DEFAULT_STRIP_HTMLTAGS: &[&str] = &[
    "base", "blink", "body", "doctype", "embed", "font", "form", "frame", "frameset", "html", "iframe",
    "input", "marquee", "meta", "noscript", "object", "param", "script", "style",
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

/// Configuration for [`Sanitizer`], mirroring `SimplePie\Sanitize` options in PHP.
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
    /// Strip HTML comments (default: `false`; `Sanitize::strip_comments()`).
    pub strip_comments: bool,
    /// Element -> attributes whose URLs are absolutised relative to the item/feed base (`Sanitize::set_url_replacements()`).
    pub replace_url_attributes: BTreeMap<String, Vec<String>>,
    /// Domains (and their subdomains) upgraded from `http://` to `https://` (`Sanitize::set_https_domains()`).
    pub https_domains: Vec<String>,
    /// Strip every HTML `on*` inline event-handler attribute in addition to `strip_attributes` (default: `true`).
    pub strip_all_event_handlers: bool,
    /// Remove URL attributes whose scheme is not in the safe allowlist (`http`, `https`, `mailto`, `ftp`, `irc`, `news`, `nntp`, `feed`) (default: `true`).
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
            strip_comments: false,
            replace_url_attributes,
            https_domains: Vec::new(),
            strip_all_event_handlers: true,
            block_dangerous_url_schemes: true,
        }
    }
}

impl SanitizerConfig {
    /// Create a [`SanitizerConfig`] with SimplePie defaults and hardened XSS protection.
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

/// SimplePie content sanitiser (`SimplePie\Sanitize` in PHP).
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

    /// Sanitise `data` according to SimplePie `CONSTRUCT_*` bitflags and `base` URL
    /// (`SimplePie\Sanitize::sanitize()` in PHP).
    #[must_use]
    pub fn sanitize(&self, data: &str, mut construct: u32, base: &str) -> String {
        let mut text = data.trim().to_owned();
        if text.is_empty() && (construct & CONSTRUCT_IRI) == 0 {
            return text;
        }

        if (construct & CONSTRUCT_MAYBE_HTML) != 0 {
            if looks_like_html(&text) {
                construct |= CONSTRUCT_HTML;
            } else {
                construct |= CONSTRUCT_TEXT;
            }
        }

        if (construct & CONSTRUCT_BASE64) != 0 {
            let compact: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(compact.as_bytes())
                && let Ok(s) = String::from_utf8(decoded)
            {
                text = s;
            }
        }

        if (construct & (CONSTRUCT_HTML | CONSTRUCT_XHTML)) != 0 {
            text = self.sanitize_html(&text, construct, base);
        }

        if (construct & CONSTRUCT_IRI) != 0
            && let Some(abs) = absolutize_url(&text, base)
        {
            text = abs;
        }

        if (construct & (CONSTRUCT_TEXT | CONSTRUCT_IRI)) != 0 {
            text = escape_html_compat(&text);
        }

        text
    }

    fn sanitize_html(&self, input: &str, construct: u32, base: &str) -> String {
        // Strip outer <html> / <body> tags as SimplePie\Sanitize::preprocess() does.
        let cleaned = strip_html_body_wrappers(input);
        let wrapped = if (construct & CONSTRUCT_XHTML) == 0 {
            format!("<div>{cleaned}</div>")
        } else {
            cleaned
        };

        let mut nodes = parse_html(&wrapped, &self.limits);

        let strip_tags: HashSet<&str> = self.config.strip_htmltags.iter().map(String::as_str).collect();
        let strip_attrs: HashSet<&str> = self.config.strip_attributes.iter().map(String::as_str).collect();
        let rename_attrs: HashSet<&str> = self.config.rename_attributes.iter().map(String::as_str).collect();

        nodes = self.transform_nodes(nodes, construct, base, &strip_tags, &strip_attrs, &rename_attrs);

        let mut rendered = serialize_html(&nodes).trim().to_owned();

        if self.config.remove_div {
            rendered = strip_outer_div(&rendered);
        } else {
            rendered = normalize_outer_div(&rendered);
        }

        rendered.replace("</source>", "")
    }

    fn transform_nodes(
        &self,
        nodes: Vec<HtmlNode>,
        construct: u32,
        base: &str,
        strip_tags: &HashSet<&str>,
        strip_attrs: &HashSet<&str>,
        rename_attrs: &HashSet<&str>,
    ) -> Vec<HtmlNode> {
        let mut out = Vec::with_capacity(nodes.len());

        for node in nodes {
            match node {
                HtmlNode::Comment(c) => {
                    if !self.config.strip_comments {
                        out.push(HtmlNode::Comment(c));
                    }
                }
                HtmlNode::Text(t) => {
                    out.push(HtmlNode::Text(t));
                }
                HtmlNode::Element {
                    tag,
                    mut attrs,
                    children,
                    line,
                } => {
                    if strip_tags.contains(tag.as_str()) {
                        if self.config.encode_instead_of_strip {
                            if tag != "script" && tag != "style" {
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
                                out.push(HtmlNode::Text(open_text));
                            }
                            let transformed_children = self.transform_nodes(
                                children,
                                construct,
                                base,
                                strip_tags,
                                strip_attrs,
                                rename_attrs,
                            );
                            out.extend(transformed_children);
                            if tag != "script" && tag != "style" {
                                out.push(HtmlNode::Text(format!("</{tag}>")));
                            }
                        } else if tag == "script" || tag == "style" {
                            // Remove script/style along with their content.
                        } else {
                            // Unwrap children of stripped non-script/non-style tags.
                            let transformed_children = self.transform_nodes(
                                children,
                                construct,
                                base,
                                strip_tags,
                                strip_attrs,
                                rename_attrs,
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

                    // 2. Strip configured attributes + hardened on* event handlers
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
                        true
                    });

                    // 3. Add configured attributes for this tag
                    if let Some(to_add) = self.config.add_attributes.get(tag.as_str()) {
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
                            if self.config.block_dangerous_url_schemes && is_dangerous_url(&v) {
                                continue;
                            }
                        }
                        final_attrs.push((k, v));
                    }

                    let transformed_children = self.transform_nodes(
                        children,
                        construct,
                        base,
                        strip_tags,
                        strip_attrs,
                        rename_attrs,
                    );

                    out.push(HtmlNode::Element {
                        tag,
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

fn is_dangerous_url(raw: &str) -> bool {
    // Strip ASCII control chars and whitespace before checking scheme (browsers ignore them in schemes)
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
    for i in 0..bytes.len() {
        if bytes[i] == b'&' {
            // Check for &name; or &#digits; or &#xhex; (note: SimplePie regex doesn't even require `;`)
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
            && bytes[i + 2..].contains(&b'>')
        {
            return true;
        }
    }
    false
}

fn strip_html_body_wrappers(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<' {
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
