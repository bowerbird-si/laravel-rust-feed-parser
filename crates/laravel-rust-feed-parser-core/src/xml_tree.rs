// Ported from simplepie/simplepie 1.9.0 (BSD-3-Clause)
// Source: src/Parser.php

//! Bounded, DTD-free XML namespace parser producing SimplePie's raw element tree.
//!
//! Uses `quick-xml` without external entity loading or DTD expansion, enforcing
//! configured limits on nesting depth, total elements, attributes per element, and text size.

use std::collections::BTreeMap;

use quick_xml::NsReader;
use quick_xml::events::{BytesStart, Event};
use quick_xml::name::ResolveResult;
use serde::{Deserialize, Serialize};

use crate::constants::{
    NAMESPACE_ATOM_03, NAMESPACE_ATOM_10, NAMESPACE_ITUNES, NAMESPACE_MEDIARSS, NAMESPACE_MEDIARSS_WRONG,
    NAMESPACE_MEDIARSS_WRONG2, NAMESPACE_MEDIARSS_WRONG3, NAMESPACE_MEDIARSS_WRONG4,
    NAMESPACE_MEDIARSS_WRONG5, NAMESPACE_RSS_10, NAMESPACE_RSS_20, NAMESPACE_RSS_090, NAMESPACE_XHTML,
    NAMESPACE_XML,
};
use crate::entities::{decode_entities, escape_html_compat, escape_html_quotes};
use crate::error::FeedError;
use crate::html::is_void_element;
use crate::iri::absolutize_url;
use crate::limits::ParseLimits;

/// A raw parsed XML element node, mirroring SimplePie's `get_*_tags()` array shape.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct XmlNode {
    /// Character data collected inside the element.
    pub data: String,
    /// Attributes grouped by namespace URI, then local attribute name.
    pub attribs: BTreeMap<String, BTreeMap<String, String>>,
    /// Child elements grouped by namespace URI, then local tag name.
    pub children: BTreeMap<String, BTreeMap<String, Vec<XmlNode>>>,
    /// Effective `xml:base` inherited or declared on this element.
    pub xml_base: String,
    /// Whether `xml:base` was explicitly declared on this element or an ancestor.
    pub xml_base_explicit: bool,
    /// Effective `xml:lang` inherited or declared on this element.
    pub xml_lang: String,
}

impl XmlNode {
    /// Look up child elements by namespace URI and local tag name.
    #[must_use]
    pub fn child_tags(&self, namespace: &str, tag: &str) -> Option<&[XmlNode]> {
        self.children
            .get(namespace)
            .and_then(|ns_map| ns_map.get(tag))
            .map(Vec::as_slice)
    }

    /// Look up an attribute in the default (empty) namespace.
    #[must_use]
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attr_ns("", name)
    }

    /// Look up an attribute in a specific namespace URI.
    #[must_use]
    pub fn attr_ns(&self, namespace: &str, name: &str) -> Option<&str> {
        self.attribs
            .get(namespace)
            .and_then(|ns_map| ns_map.get(name))
            .map(String::as_str)
    }
}

/// Normalize Media RSS typo namespaces and iTunes namespace casing (`SimplePie\Parser::split_ns()`).
pub(crate) fn normalize_namespace(ns: &str) -> String {
    if ns.eq_ignore_ascii_case(NAMESPACE_ITUNES) {
        return NAMESPACE_ITUNES.to_owned();
    }
    if matches!(
        ns,
        NAMESPACE_MEDIARSS_WRONG
            | NAMESPACE_MEDIARSS_WRONG2
            | NAMESPACE_MEDIARSS_WRONG3
            | NAMESPACE_MEDIARSS_WRONG4
            | NAMESPACE_MEDIARSS_WRONG5
    ) {
        return NAMESPACE_MEDIARSS.to_owned();
    }
    ns.to_owned()
}

struct OpenFrame {
    namespace: String,
    local_name: String,
    node: XmlNode,
}

/// Parse a UTF-8 XML string into a bounded [`XmlNode`] root without DTD or external entity expansion.
pub(crate) fn parse_xml(xml: &str, limits: &ParseLimits) -> Result<XmlNode, FeedError> {
    let mut reader = NsReader::from_str(xml);
    reader.config_mut().trim_text(false);
    reader.config_mut().check_end_names = true;

    let mut root = XmlNode::default();
    let mut stack: Vec<OpenFrame> = Vec::new();
    let mut xml_base_stack: Vec<String> = vec![String::new()];
    let mut xml_base_explicit_stack: Vec<bool> = vec![false];
    let mut xml_lang_stack: Vec<String> = vec![String::new()];

    let mut xhtml_depth: i32 = -1;
    let mut total_elements: usize = 0;
    let mut total_text_bytes: usize = 0;

    loop {
        let (ns_res, event) = reader
            .read_resolved_event()
            .map_err(|err| FeedError::InvalidXml(err.to_string()))?;
        let raw_ns = resolve_ns(ns_res);

        match event {
            Event::Eof => break,
            Event::Decl(_) | Event::Comment(_) | Event::PI(_) | Event::DocType(_) => {
                // Intentionally ignore DOCTYPE declarations: never expand DTDs or external entities.
            }
            Event::Start(ref e) => {
                handle_start(
                    &reader,
                    &raw_ns,
                    e,
                    false,
                    limits,
                    &mut root,
                    &mut stack,
                    &mut xml_base_stack,
                    &mut xml_base_explicit_stack,
                    &mut xml_lang_stack,
                    &mut xhtml_depth,
                    &mut total_elements,
                    &mut total_text_bytes,
                )?;
            }
            Event::Empty(ref e) => {
                handle_start(
                    &reader,
                    &raw_ns,
                    e,
                    true,
                    limits,
                    &mut root,
                    &mut stack,
                    &mut xml_base_stack,
                    &mut xml_base_explicit_stack,
                    &mut xml_lang_stack,
                    &mut xhtml_depth,
                    &mut total_elements,
                    &mut total_text_bytes,
                )?;
            }
            Event::End(ref e) => {
                let ns = normalize_namespace(&raw_ns);
                let local = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                handle_end(
                    &ns,
                    &local,
                    &mut root,
                    &mut stack,
                    &mut xml_base_stack,
                    &mut xml_base_explicit_stack,
                    &mut xml_lang_stack,
                    &mut xhtml_depth,
                    &mut total_text_bytes,
                    limits,
                )?;
            }
            Event::Text(ref e) => {
                let raw =
                    std::str::from_utf8(e.as_ref()).map_err(|err| FeedError::InvalidXml(err.to_string()))?;
                let decoded = decode_entities(raw);
                append_text(&decoded, &mut stack, xhtml_depth, &mut total_text_bytes, limits)?;
            }
            Event::GeneralRef(ref e) => {
                let ref_name =
                    std::str::from_utf8(e.as_ref()).map_err(|err| FeedError::InvalidXml(err.to_string()))?;
                let wrapped = format!("&{ref_name};");
                let decoded = decode_entities(&wrapped);
                append_text(&decoded, &mut stack, xhtml_depth, &mut total_text_bytes, limits)?;
            }
            Event::CData(ref e) => {
                let raw =
                    std::str::from_utf8(e.as_ref()).map_err(|err| FeedError::InvalidXml(err.to_string()))?;
                append_text(raw, &mut stack, xhtml_depth, &mut total_text_bytes, limits)?;
            }
        }
    }

    if !stack.is_empty() {
        return Err(FeedError::InvalidXml(
            "unexpected end of XML document: unclosed element".to_owned(),
        ));
    }

    Ok(root)
}

#[allow(clippy::too_many_arguments)]
fn handle_start(
    reader: &NsReader<&[u8]>,
    raw_ns: &str,
    e: &BytesStart<'_>,
    is_empty: bool,
    limits: &ParseLimits,
    root: &mut XmlNode,
    stack: &mut Vec<OpenFrame>,
    xml_base_stack: &mut Vec<String>,
    xml_base_explicit_stack: &mut Vec<bool>,
    xml_lang_stack: &mut Vec<String>,
    xhtml_depth: &mut i32,
    total_elements: &mut usize,
    total_text_bytes: &mut usize,
) -> Result<(), FeedError> {
    *total_elements += 1;
    if *total_elements > limits.max_elements {
        return Err(FeedError::LimitExceeded {
            limit: "max_elements",
            detail: format!("element count exceeds limit {}", limits.max_elements),
        });
    }

    let current_depth = stack.len()
        + if *xhtml_depth >= 0 {
            (*xhtml_depth + 1) as usize
        } else {
            0
        };
    if current_depth >= limits.max_nesting_depth {
        return Err(FeedError::LimitExceeded {
            limit: "max_nesting_depth",
            detail: format!("XML nesting depth exceeds limit {}", limits.max_nesting_depth),
        });
    }

    let namespace = normalize_namespace(raw_ns);
    let local_name = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();

    let mut attribs: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut attr_count: usize = 0;

    for attr_res in e.attributes() {
        let attr = attr_res.map_err(|err| FeedError::InvalidXml(err.to_string()))?;
        // Count every attribute (including xmlns declarations) against the per-element ceiling.
        attr_count += 1;
        if attr_count > limits.max_attributes_per_element {
            return Err(FeedError::LimitExceeded {
                limit: "max_attributes_per_element",
                detail: format!(
                    "attribute count exceeds limit {}",
                    limits.max_attributes_per_element
                ),
            });
        }
        let key_bytes = attr.key.as_ref();
        // Skip storing namespace declaration attributes (xmlns / xmlns:*)
        if key_bytes == b"xmlns" || key_bytes.starts_with(b"xmlns:") {
            continue;
        }

        let (attr_ns, attr_local) = resolve_attr_name(reader, attr.key.as_ref());
        let raw_val =
            std::str::from_utf8(attr.value.as_ref()).map_err(|err| FeedError::InvalidXml(err.to_string()))?;
        let decoded_val = decode_entities(raw_val);
        *total_text_bytes = total_text_bytes
            .saturating_add(attr_ns.len())
            .saturating_add(attr_local.len())
            .saturating_add(decoded_val.len());
        if *total_text_bytes > limits.max_total_text_bytes {
            return Err(FeedError::LimitExceeded {
                limit: "max_total_text_bytes",
                detail: format!("total text size exceeds limit {}", limits.max_total_text_bytes),
            });
        }
        attribs
            .entry(attr_ns)
            .or_default()
            .insert(attr_local, decoded_val);
    }

    // Track xml:base (capped to prevent multiplicative memory expansion across descendants)
    const MAX_XML_BASE_BYTES: usize = 4_096;
    const MAX_XML_LANG_BYTES: usize = 128;

    let parent_base = xml_base_stack.last().cloned().unwrap_or_default();
    let parent_base_explicit = xml_base_explicit_stack.last().copied().unwrap_or(false);
    if let Some(base_val) = attribs.get(NAMESPACE_XML).and_then(|m| m.get("base")) {
        if let Some(resolved) = absolutize_url(base_val, &parent_base)
            && resolved.len() <= MAX_XML_BASE_BYTES
        {
            xml_base_stack.push(resolved);
            xml_base_explicit_stack.push(true);
        } else {
            xml_base_stack.push(parent_base);
            xml_base_explicit_stack.push(parent_base_explicit);
        }
    } else {
        xml_base_stack.push(parent_base);
        xml_base_explicit_stack.push(parent_base_explicit);
    }

    // Track xml:lang (capped to prevent multiplicative memory expansion across descendants)
    let parent_lang = xml_lang_stack.last().cloned().unwrap_or_default();
    if let Some(lang_val) = attribs.get(NAMESPACE_XML).and_then(|m| m.get("lang"))
        && lang_val.len() <= MAX_XML_LANG_BYTES
    {
        xml_lang_stack.push(lang_val.clone());
    } else {
        xml_lang_stack.push(parent_lang);
    }

    if *xhtml_depth >= 0 {
        *xhtml_depth += 1;
        if namespace == NAMESPACE_XHTML
            && let Some(frame) = stack.last_mut()
        {
            let mut snippet = format!("<{local_name}");
            if let Some(default_attrs) = attribs.get("") {
                for (k, v) in default_attrs {
                    snippet.push_str(&format!(" {k}=\"{}\"", escape_html_compat(v)));
                }
            }
            snippet.push('>');
            *total_text_bytes = total_text_bytes.saturating_add(snippet.len());
            if *total_text_bytes > limits.max_total_text_bytes {
                return Err(FeedError::LimitExceeded {
                    limit: "max_total_text_bytes",
                    detail: format!("total text size exceeds limit {}", limits.max_total_text_bytes),
                });
            }
            frame.node.data.push_str(&snippet);
        }
    } else {
        let enters_xhtml = should_enter_xhtml_construct(&namespace, &local_name, &attribs);
        let inherited_base = xml_base_stack.last().cloned().unwrap_or_default();
        let inherited_lang = xml_lang_stack.last().cloned().unwrap_or_default();
        *total_text_bytes = total_text_bytes
            .saturating_add(namespace.len())
            .saturating_add(local_name.len())
            .saturating_add(inherited_base.len())
            .saturating_add(inherited_lang.len());
        if *total_text_bytes > limits.max_total_text_bytes {
            return Err(FeedError::LimitExceeded {
                limit: "max_total_text_bytes",
                detail: format!("total text size exceeds limit {}", limits.max_total_text_bytes),
            });
        }
        let node = XmlNode {
            data: String::new(),
            attribs,
            children: BTreeMap::new(),
            xml_base: inherited_base,
            xml_base_explicit: xml_base_explicit_stack.last().copied().unwrap_or(false),
            xml_lang: inherited_lang,
        };
        stack.push(OpenFrame {
            namespace: namespace.clone(),
            local_name: local_name.clone(),
            node,
        });
        if enters_xhtml {
            *xhtml_depth = 0;
        }
    }

    if is_empty {
        handle_end(
            &namespace,
            &local_name,
            root,
            stack,
            xml_base_stack,
            xml_base_explicit_stack,
            xml_lang_stack,
            xhtml_depth,
            total_text_bytes,
            limits,
        )?;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn handle_end(
    namespace: &str,
    local_name: &str,
    root: &mut XmlNode,
    stack: &mut Vec<OpenFrame>,
    xml_base_stack: &mut Vec<String>,
    xml_base_explicit_stack: &mut Vec<bool>,
    xml_lang_stack: &mut Vec<String>,
    xhtml_depth: &mut i32,
    total_text_bytes: &mut usize,
    limits: &ParseLimits,
) -> Result<(), FeedError> {
    if *xhtml_depth >= 0 {
        *xhtml_depth -= 1;
        if namespace == NAMESPACE_XHTML
            && !is_void_element(local_name)
            && let Some(frame) = stack.last_mut()
        {
            let close_tag = format!("</{local_name}>");
            *total_text_bytes += close_tag.len();
            if *total_text_bytes > limits.max_total_text_bytes {
                return Err(FeedError::LimitExceeded {
                    limit: "max_total_text_bytes",
                    detail: format!("total text size exceeds limit {}", limits.max_total_text_bytes),
                });
            }
            frame.node.data.push_str(&close_tag);
        }
    }

    if *xhtml_depth == -1
        && let Some(finished) = stack.pop()
    {
        let parent = stack.last_mut().map_or(root, |frame| &mut frame.node);
        parent
            .children
            .entry(finished.namespace)
            .or_default()
            .entry(finished.local_name)
            .or_default()
            .push(finished.node);
    }

    if xml_base_stack.len() > 1 {
        xml_base_stack.pop();
    }
    if xml_base_explicit_stack.len() > 1 {
        xml_base_explicit_stack.pop();
    }
    if xml_lang_stack.len() > 1 {
        xml_lang_stack.pop();
    }

    Ok(())
}

fn append_text(
    text: &str,
    stack: &mut [OpenFrame],
    xhtml_depth: i32,
    total_text_bytes: &mut usize,
    limits: &ParseLimits,
) -> Result<(), FeedError> {
    if text.is_empty() {
        return Ok(());
    }
    if let Some(frame) = stack.last_mut() {
        let to_push = if xhtml_depth >= 0 {
            escape_html_quotes(text)
        } else {
            text.to_owned()
        };
        *total_text_bytes += to_push.len();
        if *total_text_bytes > limits.max_total_text_bytes {
            return Err(FeedError::LimitExceeded {
                limit: "max_total_text_bytes",
                detail: format!("total text size exceeds limit {}", limits.max_total_text_bytes),
            });
        }
        frame.node.data.push_str(&to_push);
    }
    Ok(())
}

fn resolve_ns(ns_res: ResolveResult<'_>) -> String {
    match ns_res {
        ResolveResult::Bound(ns) => String::from_utf8_lossy(ns.as_ref()).into_owned(),
        ResolveResult::Unbound | ResolveResult::Unknown(_) => String::new(),
    }
}

fn resolve_attr_name(reader: &NsReader<&[u8]>, raw_key: &[u8]) -> (String, String) {
    if let Some(colon) = raw_key.iter().position(|&b| b == b':') {
        let prefix = &raw_key[..colon];
        let local = String::from_utf8_lossy(&raw_key[colon + 1..]).into_owned();
        if prefix == b"xml" {
            return (NAMESPACE_XML.to_owned(), local);
        }
        let (ns_res, _) = reader
            .resolver()
            .resolve_attribute(quick_xml::name::QName(raw_key));
        let ns = normalize_namespace(&resolve_ns(ns_res));
        (ns, local)
    } else {
        (String::new(), String::from_utf8_lossy(raw_key).into_owned())
    }
}

fn should_enter_xhtml_construct(
    namespace: &str,
    local_name: &str,
    attribs: &BTreeMap<String, BTreeMap<String, String>>,
) -> bool {
    let default_attrs = attribs.get("");
    (namespace == NAMESPACE_ATOM_03
        && matches!(
            local_name,
            "title" | "tagline" | "copyright" | "info" | "summary" | "content"
        )
        && default_attrs
            .and_then(|m| m.get("mode"))
            .is_some_and(|v| v == "xml"))
        || (namespace == NAMESPACE_ATOM_10
            && matches!(
                local_name,
                "rights" | "subtitle" | "summary" | "info" | "title" | "content"
            )
            && default_attrs
                .and_then(|m| m.get("type"))
                .is_some_and(|v| v == "xhtml"))
        || (matches!(namespace, NAMESPACE_RSS_20 | NAMESPACE_RSS_090 | NAMESPACE_RSS_10)
            && local_name == "title")
}
