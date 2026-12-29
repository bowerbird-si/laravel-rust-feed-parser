// Ported from simplepie/simplepie 1.9.0 (BSD-3-Clause)
// Source: src/Parser.php

//! Bounded, DTD-free XML namespace parser producing SimplePie's raw element tree.
//!
//! Uses `quick-xml` without external entity loading or DTD expansion, enforcing
//! configured limits on nesting depth, total elements, attributes per element, and text size.

use std::borrow::Cow;
use std::collections::BTreeMap;

use quick_xml::Reader as Tokenizer;
use quick_xml::events::attributes::Attribute;
use quick_xml::events::{BytesStart, Event};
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

/// The namespace of the `xmlns` prefix, which no declaration may bind a prefix to.
const XMLNS_NAMESPACE: &str = "http://www.w3.org/2000/xmlns/";

/// The most namespace declarations in scope at one time.
///
/// A lookup of a namespace walks the declarations in scope, the latest first. The declarations of
/// an element are among its attributes, so `max_attributes_per_element` bounds them there; this
/// bounds them over all the open elements together.
const MAX_NAMESPACE_DECLARATIONS: usize = 256;

const RESERVED_PREFIX: &str = "a namespace declaration binds a prefix that XML reserves";
const EMPTY_NAMESPACE: &str = "a namespace prefix is declared with an empty namespace name";
const UNDECLARED_PREFIX: &str = "an element or an attribute uses a namespace prefix that is not declared";
const DUPLICATE_ATTRIBUTE: &str = "an element has the same attribute more than once";
const INVALID_QNAME: &str = "an element or an attribute has an invalid qualified name";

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
///
/// Borrows the name when it is a namespace as it is.
pub(crate) fn normalize_namespace(ns: &str) -> Cow<'_, str> {
    if ns.eq_ignore_ascii_case(NAMESPACE_ITUNES) {
        return Cow::Borrowed(NAMESPACE_ITUNES);
    }
    if matches!(
        ns,
        NAMESPACE_MEDIARSS_WRONG
            | NAMESPACE_MEDIARSS_WRONG2
            | NAMESPACE_MEDIARSS_WRONG3
            | NAMESPACE_MEDIARSS_WRONG4
            | NAMESPACE_MEDIARSS_WRONG5
    ) {
        return Cow::Borrowed(NAMESPACE_MEDIARSS);
    }
    Cow::Borrowed(ns)
}

/// A prefix and the namespace name a declaration bound it to.
///
/// The name is read once, where it is declared: its references decoded and a whitespace character
/// written in it a space. An element or an attribute in that namespace refers to this binding and
/// never reads the bytes of the name again.
struct Binding {
    prefix: Box<str>,
    namespace: Box<str>,
}

/// The namespace declarations in scope: those of the open elements, the latest last.
struct Namespaces {
    bindings: Vec<Binding>,
    /// How many declarations the open elements made: the bindings a lookup walks.
    in_scope: usize,
    /// Where the bindings of the element being read start.
    mark: usize,
    /// The declarations of each open element, to take out of the scope when it closes.
    open: Vec<usize>,
}

impl Namespaces {
    /// The `xml` prefix is bound in every document.
    fn new() -> Self {
        Self {
            bindings: vec![Binding {
                prefix: "xml".into(),
                namespace: NAMESPACE_XML.into(),
            }],
            in_scope: 0,
            mark: 1,
            open: Vec::new(),
        }
    }

    /// The namespace a prefix is bound to: that of its latest declaration in scope.
    fn lookup(&self, prefix: &str) -> Option<&str> {
        self.bindings
            .iter()
            .rev()
            .find(|binding| binding.prefix.as_ref() == prefix)
            .map(|binding| binding.namespace.as_ref())
    }

    /// Starts reading an element: the declarations it makes come after the ones in scope.
    fn start_element(&mut self) {
        self.mark = self.bindings.len();
    }

    /// The element that was read stays open: its declarations stay in scope.
    fn element_opened(&mut self) {
        let declared = self.bindings.len() - self.mark;
        self.in_scope += declared;
        self.open.push(declared);
    }

    /// The element that was read closes at once: its declarations were for itself only.
    fn element_closed_at_once(&mut self) {
        self.bindings.truncate(self.mark);
    }

    /// An open element closes: its declarations go out of scope.
    fn element_closed(&mut self) {
        let declared = self.open.pop().unwrap_or_default();
        self.in_scope = self.in_scope.saturating_sub(declared);
        self.bindings.truncate(self.bindings.len() - declared);
    }

    /// Binds the prefix of a namespace declaration to the namespace it declares. The name is read
    /// as an attribute value: its references decoded, a whitespace character written in it a
    /// space. It is resolved here, once per declaration, whatever its length.
    fn bind(&mut self, attr: &Attribute<'_>, key: &str) -> Result<(), FeedError> {
        // `xmlns` declares the default namespace, `xmlns:p` the prefix `p`.
        let prefix = if let Some(prefix) = key.strip_prefix("xmlns:") {
            if prefix.is_empty() || prefix.contains(':') {
                return Err(FeedError::InvalidXml(INVALID_QNAME.to_owned()));
            }
            prefix
        } else {
            ""
        };
        let namespace = attr
            .normalized_value(quick_xml::XmlVersion::Implicit1_0)
            .map_err(|err| FeedError::InvalidXml(err.to_string()))?;
        let namespace = namespace.as_ref();
        let reserved = match prefix {
            "xml" => namespace != NAMESPACE_XML,
            "xmlns" => true,
            _ => namespace == NAMESPACE_XML || namespace == XMLNS_NAMESPACE,
        };
        if reserved {
            return Err(FeedError::InvalidXml(RESERVED_PREFIX.to_owned()));
        }
        if !prefix.is_empty() && namespace.is_empty() {
            return Err(FeedError::InvalidXml(EMPTY_NAMESPACE.to_owned()));
        }
        // The `xml` prefix is bound from the start: a declaration of it adds nothing.
        if prefix == "xml" {
            return Ok(());
        }
        if self.in_scope + (self.bindings.len() - self.mark) >= MAX_NAMESPACE_DECLARATIONS {
            return Err(FeedError::LimitExceeded {
                limit: "max_namespace_declarations",
                detail: format!("namespace declarations in scope exceed limit {MAX_NAMESPACE_DECLARATIONS}"),
            });
        }
        self.bindings.push(Binding {
            prefix: prefix.into(),
            namespace: namespace.into(),
        });
        Ok(())
    }
}

/// The namespace a name with a prefix is in, as a prefixless name is in the default namespace.
/// A name without a prefix and without a default namespace is in none.
fn namespace_of<'a>(namespaces: &'a Namespaces, prefix: &str) -> Result<Cow<'a, str>, FeedError> {
    match namespaces.lookup(prefix) {
        Some(namespace) => Ok(normalize_namespace(namespace)),
        None if prefix.is_empty() => Ok(Cow::Borrowed("")),
        None => Err(FeedError::InvalidXml(UNDECLARED_PREFIX.to_owned())),
    }
}

struct OpenFrame {
    namespace: String,
    local_name: String,
    node: XmlNode,
}

/// Parse a UTF-8 XML string into a bounded [`XmlNode`] root without DTD or external entity expansion.
pub(crate) fn parse_xml(xml: &str, limits: &ParseLimits) -> Result<XmlNode, FeedError> {
    // The parser under this function only splits the document: the namespaces are kept here.
    let mut reader = Tokenizer::from_str(xml);
    reader.config_mut().trim_text(false);
    reader.config_mut().check_end_names = true;

    let mut namespaces = Namespaces::new();
    let mut root = XmlNode::default();
    let mut stack: Vec<OpenFrame> = Vec::new();
    let mut xml_base_stack: Vec<String> = vec![String::new()];
    let mut xml_base_explicit_stack: Vec<bool> = vec![false];
    let mut xml_lang_stack: Vec<String> = vec![String::new()];

    let mut xhtml_depth: i32 = -1;
    let mut total_elements: usize = 0;
    let mut total_text_bytes: usize = 0;

    loop {
        let event = reader
            .read_event()
            .map_err(|err| FeedError::InvalidXml(err.to_string()))?;

        match event {
            Event::Eof => break,
            Event::Decl(_) | Event::Comment(_) | Event::PI(_) | Event::DocType(_) => {
                // Intentionally ignore DOCTYPE declarations: never expand DTDs or external entities.
            }
            Event::Start(e) => {
                namespaces.start_element();
                handle_start(
                    &e,
                    false,
                    &mut namespaces,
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
                namespaces.element_opened();
            }
            Event::Empty(e) => {
                namespaces.start_element();
                handle_start(
                    &e,
                    true,
                    &mut namespaces,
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
                namespaces.element_closed_at_once();
            }
            Event::End(e) => {
                // The declarations of the closing element are in scope until it is closed.
                let raw_name = e.name();
                let (prefix, local) = split_name(raw_name.as_ref())?;
                let namespace = namespace_of(&namespaces, prefix)?;
                let local_name = local.to_owned();
                handle_end(
                    namespace.as_ref(),
                    &local_name,
                    &mut root,
                    &mut stack,
                    &mut xml_base_stack,
                    &mut xml_base_explicit_stack,
                    &mut xml_lang_stack,
                    &mut xhtml_depth,
                    &mut total_text_bytes,
                    limits,
                )?;
                namespaces.element_closed();
            }
            Event::Text(e) => {
                let raw =
                    std::str::from_utf8(e.as_ref()).map_err(|err| FeedError::InvalidXml(err.to_string()))?;
                let decoded = decode_entities(raw);
                append_text(&decoded, &mut stack, xhtml_depth, &mut total_text_bytes, limits)?;
            }
            Event::GeneralRef(e) => {
                let ref_name =
                    std::str::from_utf8(e.as_ref()).map_err(|err| FeedError::InvalidXml(err.to_string()))?;
                let wrapped = format!("&{ref_name};");
                let decoded = decode_entities(&wrapped);
                append_text(&decoded, &mut stack, xhtml_depth, &mut total_text_bytes, limits)?;
            }
            Event::CData(e) => {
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

/// The prefix and the local name of an element's or attribute's qualified name.
fn split_qname(name: &str) -> Result<(&str, &str), FeedError> {
    match name.split_once(':') {
        Some((prefix, local)) => {
            if prefix.is_empty() || local.is_empty() || local.contains(':') {
                return Err(FeedError::InvalidXml(INVALID_QNAME.to_owned()));
            }
            Ok((prefix, local))
        }
        None => {
            if name.is_empty() {
                return Err(FeedError::InvalidXml(INVALID_QNAME.to_owned()));
            }
            Ok(("", name))
        }
    }
}

/// The prefix and the local name of an element's name.
fn split_name(raw: &[u8]) -> Result<(&str, &str), FeedError> {
    let name = std::str::from_utf8(raw).map_err(|err| FeedError::InvalidXml(err.to_string()))?;
    split_qname(name)
}

#[allow(clippy::too_many_arguments)]
fn handle_start(
    e: &BytesStart<'_>,
    is_empty: bool,
    namespaces: &mut Namespaces,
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

    let mut attribs: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut attr_count: usize = 0;

    // First the namespace declarations (xmlns / xmlns:*). They bind a prefix, are not stored, and
    // are in scope over the whole start tag: for the name of the element and for an attribute that
    // comes before them. Every attribute, declarations included, counts against the ceiling.
    for attr_res in e.attributes() {
        let attr = attr_res.map_err(|err| FeedError::InvalidXml(err.to_string()))?;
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
        let key =
            std::str::from_utf8(attr.key.as_ref()).map_err(|err| FeedError::InvalidXml(err.to_string()))?;
        if key == "xmlns" || key.starts_with("xmlns:") {
            namespaces.bind(&attr, key)?;
        }
    }

    // Then the attributes.
    for attr_res in e.attributes() {
        let attr = attr_res.map_err(|err| FeedError::InvalidXml(err.to_string()))?;
        let key =
            std::str::from_utf8(attr.key.as_ref()).map_err(|err| FeedError::InvalidXml(err.to_string()))?;
        if key == "xmlns" || key.starts_with("xmlns:") {
            continue;
        }

        let (attr_ns, attr_local) = resolve_attr_name(namespaces, key)?;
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
        // The name of the namespace is copied into the tree once per element, not per attribute.
        match attribs.get_mut(attr_ns.as_ref()) {
            Some(in_namespace) => {
                if in_namespace.insert(attr_local, decoded_val).is_some() {
                    return Err(FeedError::InvalidXml(DUPLICATE_ATTRIBUTE.to_owned()));
                }
            }
            None => {
                attribs.insert(attr_ns.into_owned(), BTreeMap::from([(attr_local, decoded_val)]));
            }
        }
    }

    // The name of the element is resolved after its own declarations, which are in scope over its
    // whole start tag.
    let raw_name = e.name();
    let (prefix, local) = split_name(raw_name.as_ref())?;
    let namespace = namespace_of(namespaces, prefix)?;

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
        if namespace.as_ref() == NAMESPACE_XHTML
            && let Some(frame) = stack.last_mut()
        {
            let mut snippet = format!("<{local}");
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
        let enters_xhtml = should_enter_xhtml_construct(namespace.as_ref(), local, &attribs);
        let inherited_base = xml_base_stack.last().cloned().unwrap_or_default();
        let inherited_lang = xml_lang_stack.last().cloned().unwrap_or_default();
        // The name of the namespace counts towards the text budget, so it is copied into the tree
        // only for an element that passes it.
        *total_text_bytes = total_text_bytes
            .saturating_add(namespace.len())
            .saturating_add(local.len())
            .saturating_add(inherited_base.len())
            .saturating_add(inherited_lang.len());
        if *total_text_bytes > limits.max_total_text_bytes {
            return Err(FeedError::LimitExceeded {
                limit: "max_total_text_bytes",
                detail: format!("total text size exceeds limit {}", limits.max_total_text_bytes),
            });
        }
        let local_name = local.to_owned();
        let node = XmlNode {
            data: String::new(),
            attribs,
            children: BTreeMap::new(),
            xml_base: inherited_base,
            xml_base_explicit: xml_base_explicit_stack.last().copied().unwrap_or(false),
            xml_lang: inherited_lang,
        };
        stack.push(OpenFrame {
            namespace: namespace.to_string(),
            local_name,
            node,
        });
        if enters_xhtml {
            *xhtml_depth = 0;
        }
    }

    if is_empty {
        let local_name = local.to_owned();
        handle_end(
            namespace.as_ref(),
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
        // The name of the namespace is a key of the parent's children once, however many children
        // are in it.
        match parent.children.get_mut(&finished.namespace) {
            Some(in_namespace) => {
                in_namespace
                    .entry(finished.local_name)
                    .or_default()
                    .push(finished.node);
            }
            None => {
                parent.children.insert(
                    finished.namespace,
                    BTreeMap::from([(finished.local_name, vec![finished.node])]),
                );
            }
        }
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

/// The namespace and the local name of an attribute. An attribute without a prefix is in no
/// namespace, whatever the default namespace is.
fn resolve_attr_name<'a>(namespaces: &'a Namespaces, key: &str) -> Result<(Cow<'a, str>, String), FeedError> {
    let (prefix, local) = split_qname(key)?;
    if prefix.is_empty() {
        Ok((Cow::Borrowed(""), local.to_owned()))
    } else {
        Ok((namespace_of(namespaces, prefix)?, local.to_owned()))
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
