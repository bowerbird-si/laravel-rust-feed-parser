//! Bounded HTML5 fragment parser (for sanitisation) and line-tracking HTML scanner (for discovery).
//!
//! Uses `html5ever` (WHATWG HTML5 spec-compliant tree builder) for HTML sanitisation so
//! browser reparsing cannot diverge on comments, rawtext elements, or foreign namespaces
//! (`<svg>`, `<math>`, `<template>`). Uses a bounded line-tracking scanner for HTML feed
//! autodiscovery where `<base href>` source line order matters.

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::rc::Rc;

use html5ever::buffer_queue::BufferQueue;
use html5ever::tendril::StrTendril;
use html5ever::tokenizer::{TagKind, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts};
use html5ever::tree_builder::{ElementFlags, NodeOrText, QuirksMode, TreeBuilder, TreeBuilderOpts, TreeSink};
use html5ever::{Attribute, LocalName, QualName, TokenizerResult, ns};

use crate::entities::{decode_entities, escape_html_compat};
use crate::limits::ParseLimits;

/// A node in a parsed HTML tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HtmlNode {
    Element {
        tag: String,
        /// `true` for standard HTML namespace elements; `false` for foreign namespaces (`svg`, `math`, etc.).
        is_html_ns: bool,
        attrs: Vec<(String, String)>,
        children: Vec<HtmlNode>,
        line: usize,
    },
    Text(String),
    Comment(String),
}

// ---------------------------------------------------------------------------
// WHATWG HTML5 fragment parser (`html5ever`) for sanitisation
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct ArenaHandle {
    index: usize,
    name: QualName,
}

type ArenaId = Rc<ArenaHandle>;

enum ArenaKind {
    Document,
    Comment(StrTendril),
    Text(StrTendril),
    Element {
        attrs: Vec<Attribute>,
        explicit: bool,
        template: Option<ArenaId>,
        math_integration: bool,
    },
    Ignored,
}

struct ArenaNode {
    kind: ArenaKind,
    children: Vec<usize>,
    parent: Option<usize>,
    name: QualName,
}

struct BoundedHtmlArena {
    nodes: RefCell<Vec<ArenaNode>>,
    current_start_tag: RefCell<Option<LocalName>>,
    document: ArenaId,
    max_nodes: usize,
    max_attrs: usize,
    payload_left: Cell<usize>,
    exceeded: Cell<bool>,
}

fn html_qual_name(local: &str) -> QualName {
    QualName::new(None, ns!(html), LocalName::from(local))
}

fn attr_byte_cost(attr: &Attribute) -> usize {
    attr.name.local.len() + attr.name.prefix.as_ref().map_or(0, |p| p.len()) + attr.value.len()
}

impl BoundedHtmlArena {
    fn new(limits: &ParseLimits) -> Self {
        let doc_name = html_qual_name("");
        let document = Rc::new(ArenaHandle {
            index: 0,
            name: doc_name.clone(),
        });
        let root = ArenaNode {
            kind: ArenaKind::Document,
            children: Vec::new(),
            parent: None,
            name: doc_name,
        };
        Self {
            nodes: RefCell::new(vec![root]),
            current_start_tag: RefCell::new(None),
            document,
            max_nodes: limits.max_html_nodes.max(16),
            max_attrs: limits.max_attributes_per_element,
            payload_left: Cell::new(limits.max_total_text_bytes),
            exceeded: Cell::new(false),
        }
    }

    fn debit(&self, bytes: usize) -> bool {
        if self.exceeded.get() {
            return false;
        }
        match self.payload_left.get().checked_sub(bytes) {
            Some(left) => {
                self.payload_left.set(left);
                true
            }
            None => {
                self.exceeded.set(true);
                false
            }
        }
    }

    fn discarded(name: QualName) -> ArenaId {
        Rc::new(ArenaHandle {
            index: usize::MAX,
            name,
        })
    }

    fn add(&self, nodes: &mut Vec<ArenaNode>, name: QualName, kind: ArenaKind) -> ArenaId {
        if self.exceeded.get() || nodes.len() >= self.max_nodes {
            self.exceeded.set(true);
            return Self::discarded(name);
        }
        let index = nodes.len();
        let id = Rc::new(ArenaHandle {
            index,
            name: name.clone(),
        });
        nodes.push(ArenaNode {
            kind,
            children: Vec::new(),
            parent: None,
            name,
        });
        id
    }

    fn insert(&self, parent: usize, before: Option<usize>, child: NodeOrText<ArenaId>) {
        if self.exceeded.get() || parent == usize::MAX {
            return;
        }
        if let NodeOrText::AppendNode(ref c) = child {
            if c.index == usize::MAX {
                return;
            }
            self.remove_from_parent(c);
        }
        let mut nodes = self.nodes.borrow_mut();
        if parent >= nodes.len() {
            return;
        }
        let pos = before
            .and_then(|b| nodes[parent].children.iter().position(|&n| n == b))
            .unwrap_or(nodes[parent].children.len());
        let child_idx = match child {
            NodeOrText::AppendNode(id) => {
                if id.index >= nodes.len() {
                    return;
                }
                id.index
            }
            NodeOrText::AppendText(text) => {
                if !self.debit(text.len()) {
                    return;
                }
                if let Some(&prev) = pos.checked_sub(1).and_then(|i| nodes[parent].children.get(i))
                    && let ArenaKind::Text(prev_text) = &mut nodes[prev].kind
                {
                    prev_text.push_tendril(&text);
                    return;
                }
                let id = self.add(&mut nodes, html_qual_name(""), ArenaKind::Text(text));
                if id.index == usize::MAX {
                    return;
                }
                id.index
            }
        };
        nodes[child_idx].parent = Some(parent);
        nodes[parent].children.insert(pos, child_idx);
    }
}

impl TreeSink for BoundedHtmlArena {
    type Handle = ArenaId;
    type Output = Vec<ArenaNode>;
    type ElemName<'a> = &'a QualName;

    fn finish(self) -> Self::Output {
        self.nodes.into_inner()
    }

    fn parse_error(&self, _: Cow<'static, str>) {}

    fn get_document(&self) -> ArenaId {
        self.document.clone()
    }

    fn elem_name<'a>(&'a self, target: &'a ArenaId) -> Self::ElemName<'a> {
        &target.name
    }

    fn create_element(&self, name: QualName, mut attrs: Vec<Attribute>, flags: ElementFlags) -> ArenaId {
        if attrs.len() > self.max_attrs {
            attrs.truncate(self.max_attrs);
        }
        let cost: usize = attrs.iter().map(attr_byte_cost).sum();
        if !self.debit(cost) {
            return Self::discarded(name);
        }
        let mut nodes = self.nodes.borrow_mut();
        // Template contents go into an isolated Ignored node that is never traversed during serialization.
        let template = flags
            .template
            .then(|| self.add(&mut nodes, html_qual_name(""), ArenaKind::Ignored));
        let explicit = {
            let mut cur = self.current_start_tag.borrow_mut();
            if cur.as_ref() == Some(&name.local) {
                cur.take();
                true
            } else {
                false
            }
        };
        self.add(
            &mut nodes,
            name,
            ArenaKind::Element {
                attrs,
                explicit,
                template,
                math_integration: flags.mathml_annotation_xml_integration_point,
            },
        )
    }

    fn create_comment(&self, text: StrTendril) -> ArenaId {
        if !self.debit(text.len()) {
            return Self::discarded(html_qual_name(""));
        }
        self.add(
            &mut self.nodes.borrow_mut(),
            html_qual_name(""),
            ArenaKind::Comment(text),
        )
    }

    fn create_pi(&self, _: StrTendril, _: StrTendril) -> ArenaId {
        self.add(
            &mut self.nodes.borrow_mut(),
            html_qual_name(""),
            ArenaKind::Ignored,
        )
    }

    fn append(&self, parent: &ArenaId, child: NodeOrText<ArenaId>) {
        self.insert(parent.index, None, child);
    }

    fn append_based_on_parent_node(&self, element: &ArenaId, previous: &ArenaId, child: NodeOrText<ArenaId>) {
        if self.exceeded.get() || element.index == usize::MAX {
            return;
        }
        let has_parent = self
            .nodes
            .borrow()
            .get(element.index)
            .and_then(|n| n.parent)
            .is_some();
        if has_parent {
            self.append_before_sibling(element, child);
        } else {
            self.append(previous, child);
        }
    }

    fn append_doctype_to_document(&self, _: StrTendril, _: StrTendril, _: StrTendril) {}

    fn get_template_contents(&self, target: &ArenaId) -> ArenaId {
        if self.exceeded.get() || target.index == usize::MAX {
            return target.clone();
        }
        if let Some(node) = self.nodes.borrow().get(target.index)
            && let ArenaKind::Element {
                template: Some(tpl), ..
            } = &node.kind
        {
            return tpl.clone();
        }
        target.clone()
    }

    fn same_node(&self, a: &ArenaId, b: &ArenaId) -> bool {
        Rc::ptr_eq(a, b)
    }

    fn set_quirks_mode(&self, _: QuirksMode) {}

    fn append_before_sibling(&self, sibling: &ArenaId, child: NodeOrText<ArenaId>) {
        if self.exceeded.get() || sibling.index == usize::MAX {
            return;
        }
        let parent = self.nodes.borrow().get(sibling.index).and_then(|n| n.parent);
        if let Some(p) = parent {
            self.insert(p, Some(sibling.index), child);
        }
    }

    fn add_attrs_if_missing(&self, target: &ArenaId, new_attrs: Vec<Attribute>) {
        if self.exceeded.get() || target.index == usize::MAX {
            return;
        }
        let mut nodes = self.nodes.borrow_mut();
        if let Some(node) = nodes.get_mut(target.index)
            && let ArenaKind::Element { attrs, .. } = &mut node.kind
        {
            for attr in new_attrs {
                if attrs.len() >= self.max_attrs {
                    break;
                }
                if !attrs.iter().any(|a| a.name == attr.name) {
                    if !self.debit(attr_byte_cost(&attr)) {
                        return;
                    }
                    attrs.push(attr);
                }
            }
        }
    }

    fn remove_from_parent(&self, target: &ArenaId) {
        if self.exceeded.get() || target.index == usize::MAX {
            return;
        }
        let mut nodes = self.nodes.borrow_mut();
        if let Some(node) = nodes.get_mut(target.index)
            && let Some(parent) = node.parent.take()
            && let Some(parent_node) = nodes.get_mut(parent)
        {
            parent_node.children.retain(|&c| c != target.index);
        }
    }

    fn reparent_children(&self, target: &ArenaId, parent: &ArenaId) {
        if self.exceeded.get() || target.index == usize::MAX || parent.index == usize::MAX {
            return;
        }
        let mut nodes = self.nodes.borrow_mut();
        if target.index >= nodes.len() || parent.index >= nodes.len() {
            return;
        }
        let children = std::mem::take(&mut nodes[target.index].children);
        for &child in &children {
            if let Some(cn) = nodes.get_mut(child) {
                cn.parent = Some(parent.index);
            }
        }
        nodes[parent.index].children.extend(children);
    }

    fn is_mathml_annotation_xml_integration_point(&self, handle: &ArenaId) -> bool {
        if self.exceeded.get() || handle.index == usize::MAX {
            return false;
        }
        self.nodes.borrow().get(handle.index).is_some_and(|n| {
            matches!(
                n.kind,
                ArenaKind::Element {
                    math_integration: true,
                    ..
                }
            )
        })
    }

    fn allow_declarative_shadow_roots(&self, _: &ArenaId) -> bool {
        false
    }
}

struct GuardedTreeBuilder(TreeBuilder<ArenaId, BoundedHtmlArena>);

impl TokenSink for GuardedTreeBuilder {
    type Handle = ArenaId;

    fn process_token(&self, token: Token, line: u64) -> TokenSinkResult<ArenaId> {
        if self.0.sink.exceeded.get() {
            return TokenSinkResult::Continue;
        }
        *self.0.sink.current_start_tag.borrow_mut() = match &token {
            Token::TagToken(tag) if tag.kind == TagKind::StartTag => Some(tag.name.clone()),
            _ => None,
        };
        self.0.process_token(token, line)
    }

    fn end(&self) {
        if !self.0.sink.exceeded.get() {
            self.0.end();
        }
    }

    fn adjusted_current_node_present_but_not_in_html_namespace(&self) -> bool {
        !self.0.sink.exceeded.get() && self.0.adjusted_current_node_present_but_not_in_html_namespace()
    }
}

/// Parse an HTML fragment using WHATWG HTML5 parsing (`html5ever`) under `limits`.
pub(crate) fn parse_html5_fragment(input: &str, limits: &ParseLimits) -> Vec<HtmlNode> {
    let sink = BoundedHtmlArena::new(limits);
    let context = html5ever::tree_builder::create_element(&sink, html_qual_name("body"), Vec::new());
    let tree = TreeBuilder::new_for_fragment(sink, context, None, TreeBuilderOpts::default());
    let tokenizer = Tokenizer::new(GuardedTreeBuilder(tree), TokenizerOpts::default());
    let buffer = BufferQueue::default();
    buffer.push_back(input.into());
    while !matches!(tokenizer.feed(&buffer), TokenizerResult::Done) {}
    tokenizer.end();

    let arena = tokenizer.sink.0.sink.finish();
    let Some(doc) = arena.first() else {
        return Vec::new();
    };

    // `TreeBuilder::new_for_fragment` places parsed nodes under an implied root `<html>`.
    let mut out = Vec::new();
    for &child_idx in &doc.children {
        if let Some(child) = arena.get(child_idx)
            && matches!(child.kind, ArenaKind::Element { .. })
            && child.name.ns == ns!(html)
            && &*child.name.local == "html"
        {
            for &grand_idx in &child.children {
                if let Some(node) = convert_arena_node(&arena, grand_idx, 0, limits.max_html_depth) {
                    out.push(node);
                }
            }
        } else if let Some(node) = convert_arena_node(&arena, child_idx, 0, limits.max_html_depth) {
            out.push(node);
        }
    }
    out
}

fn convert_arena_node(arena: &[ArenaNode], idx: usize, depth: usize, max_depth: usize) -> Option<HtmlNode> {
    if depth > max_depth {
        return None;
    }
    let node = arena.get(idx)?;
    match &node.kind {
        ArenaKind::Document | ArenaKind::Ignored => None,
        ArenaKind::Text(t) => Some(HtmlNode::Text(t.to_string())),
        ArenaKind::Comment(c) => Some(HtmlNode::Comment(c.to_string())),
        ArenaKind::Element { attrs, explicit, .. } => {
            let tag = node.name.local.to_string().to_ascii_lowercase();
            let is_html_ns = node.name.ns == ns!(html);
            let mut converted_attrs = Vec::with_capacity(attrs.len());
            for attr in attrs {
                let key = if let Some(prefix) = &attr.name.prefix {
                    format!(
                        "{}:{}",
                        prefix.to_ascii_lowercase(),
                        attr.name.local.to_ascii_lowercase()
                    )
                } else {
                    attr.name.local.to_string().to_ascii_lowercase()
                };
                converted_attrs.push((key, attr.value.to_string()));
            }
            let mut children = Vec::with_capacity(node.children.len());
            if depth < max_depth {
                for &child_idx in &node.children {
                    if let Some(c) = convert_arena_node(arena, child_idx, depth + 1, max_depth) {
                        children.push(c);
                    }
                }
            }
            // Drop empty implied `<p>` synthesized by HTML5 for an unmatched `</p>`.
            if !explicit && tag == "p" && converted_attrs.is_empty() && children.is_empty() {
                return None;
            }
            Some(HtmlNode::Element {
                tag,
                is_html_ns,
                attrs: converted_attrs,
                children,
                line: 1,
            })
        }
    }
}

// ---------------------------------------------------------------------------
// Line-tracking HTML scanner for feed autodiscovery (`<base href>` line order)
// ---------------------------------------------------------------------------

struct OpenHtmlElement {
    tag: String,
    attrs: Vec<(String, String)>,
    children: Vec<HtmlNode>,
    line: usize,
}

/// Parse an HTML document with 1-based source line numbers for feed autodiscovery.
pub(crate) fn parse_html(input: &str, limits: &ParseLimits) -> Vec<HtmlNode> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut line: usize = 1;
    let mut node_count: usize = 0;

    let mut stack: Vec<OpenHtmlElement> = Vec::new();
    let mut root_children: Vec<HtmlNode> = Vec::new();

    let push_node = |stack: &mut Vec<OpenHtmlElement>, root: &mut Vec<HtmlNode>, node: HtmlNode| {
        if let Some(top) = stack.last_mut() {
            top.children.push(node);
        } else {
            root.push(node);
        }
    };

    let close_top = |stack: &mut Vec<OpenHtmlElement>, root: &mut Vec<HtmlNode>| {
        if let Some(frame) = stack.pop() {
            let elem = HtmlNode::Element {
                tag: frame.tag,
                is_html_ns: true,
                attrs: frame.attrs,
                children: frame.children,
                line: frame.line,
            };
            if let Some(parent) = stack.last_mut() {
                parent.children.push(elem);
            } else {
                root.push(elem);
            }
        }
    };

    while i < len && node_count < limits.max_html_nodes {
        if bytes[i] == b'<' {
            // Comment <!-- ... --> or <!-- ... --!> in a single forward pass
            if input[i..].starts_with("<!--") {
                let comment_start = i + 4;
                if let Some((rel_end, term_len)) = find_comment_terminator(&bytes[comment_start..]) {
                    let body = &input[comment_start..comment_start + rel_end];
                    line += count_newlines(&input[i..comment_start + rel_end + term_len]);
                    i = comment_start + rel_end + term_len;
                    node_count += 1;
                    push_node(&mut stack, &mut root_children, HtmlNode::Comment(body.to_owned()));
                    continue;
                } else {
                    let body = &input[comment_start..];
                    push_node(&mut stack, &mut root_children, HtmlNode::Comment(body.to_owned()));
                    break;
                }
            }

            // DOCTYPE or bogus declaration <! ... >
            if input[i..].starts_with("<!") || input[i..].starts_with("<?") {
                if let Some(rel_gt) = bytes[i + 2..].iter().position(|&b| b == b'>') {
                    line += count_newlines(&input[i..i + 2 + rel_gt + 1]);
                    i = i + 2 + rel_gt + 1;
                    continue;
                } else {
                    break;
                }
            }

            // Closing tag </name>
            if i + 1 < len && bytes[i + 1] == b'/' {
                let name_start = i + 2;
                let mut j = name_start;
                while j < len && is_tag_name_char(bytes[j]) {
                    j += 1;
                }
                let close_name = input[name_start..j].to_ascii_lowercase();
                while j < len && bytes[j] != b'>' {
                    if bytes[j] == b'\n' {
                        line += 1;
                    }
                    j += 1;
                }
                if j < len && bytes[j] == b'>' {
                    j += 1;
                }
                i = j;

                if !close_name.is_empty()
                    && let Some(pos) = stack.iter().rposition(|el| el.tag == close_name)
                {
                    while stack.len() > pos {
                        close_top(&mut stack, &mut root_children);
                    }
                }
                continue;
            }

            // Opening tag <name ...>
            if i + 1 < len && bytes[i + 1].is_ascii_alphabetic() {
                let elem_line = line;
                let name_start = i + 1;
                let mut j = name_start;
                while j < len && is_tag_name_char(bytes[j]) {
                    j += 1;
                }
                let tag = input[name_start..j].to_ascii_lowercase();
                let mut attrs = Vec::new();
                let mut self_closing = false;

                while j < len {
                    while j < len && bytes[j].is_ascii_whitespace() {
                        if bytes[j] == b'\n' {
                            line += 1;
                        }
                        j += 1;
                    }
                    if j >= len {
                        break;
                    }
                    if bytes[j] == b'>' {
                        j += 1;
                        break;
                    }
                    if bytes[j] == b'/' {
                        j += 1;
                        if j < len && bytes[j] == b'>' {
                            self_closing = true;
                            j += 1;
                            break;
                        }
                        continue;
                    }

                    let attr_start = j;
                    while j < len
                        && !bytes[j].is_ascii_whitespace()
                        && !matches!(bytes[j], b'=' | b'>' | b'/')
                    {
                        j += 1;
                    }
                    let attr_name = input[attr_start..j].to_ascii_lowercase();
                    if attr_name.is_empty() {
                        j += 1;
                        continue;
                    }

                    while j < len && bytes[j].is_ascii_whitespace() {
                        if bytes[j] == b'\n' {
                            line += 1;
                        }
                        j += 1;
                    }

                    let attr_value = if j < len && bytes[j] == b'=' {
                        j += 1;
                        while j < len && bytes[j].is_ascii_whitespace() {
                            if bytes[j] == b'\n' {
                                line += 1;
                            }
                            j += 1;
                        }
                        if j < len && (bytes[j] == b'"' || bytes[j] == b'\'') {
                            let quote = bytes[j];
                            j += 1;
                            let val_start = j;
                            while j < len && bytes[j] != quote {
                                if bytes[j] == b'\n' {
                                    line += 1;
                                }
                                j += 1;
                            }
                            let raw_val = &input[val_start..j];
                            if j < len && bytes[j] == quote {
                                j += 1;
                            }
                            decode_entities(raw_val)
                        } else {
                            let val_start = j;
                            while j < len && !bytes[j].is_ascii_whitespace() && bytes[j] != b'>' {
                                j += 1;
                            }
                            decode_entities(&input[val_start..j])
                        }
                    } else {
                        String::new()
                    };

                    if attrs.len() < limits.max_attributes_per_element
                        && !attrs.iter().any(|(k, _)| k == &attr_name)
                    {
                        attrs.push((attr_name, attr_value));
                    }
                }

                i = j;

                if is_p_closing_block(&tag)
                    && let Some(top) = stack.last()
                    && top.tag == "p"
                {
                    close_top(&mut stack, &mut root_children);
                }

                if (tag == "script" || tag == "style") && !self_closing {
                    let close_pat = format!("</{tag}");
                    let raw_start = i;
                    let mut raw_end = len;
                    let mut search_pos = i;
                    while let Some(rel) = input[search_pos..].find('<') {
                        let abs = search_pos + rel;
                        if abs + close_pat.len() <= len
                            && bytes[abs..abs + close_pat.len()].eq_ignore_ascii_case(close_pat.as_bytes())
                        {
                            let after = abs + close_pat.len();
                            if after < len && (bytes[after] == b'>' || bytes[after].is_ascii_whitespace()) {
                                raw_end = abs;
                                let mut k = after;
                                while k < len && bytes[k] != b'>' {
                                    k += 1;
                                }
                                i = if k < len { k + 1 } else { len };
                                break;
                            }
                        }
                        search_pos = abs + 1;
                    }
                    if raw_end == len {
                        i = len;
                    }
                    let raw_content = &input[raw_start..raw_end];
                    line += count_newlines(&input[raw_start..i]);
                    node_count += 1;
                    let mut children = Vec::new();
                    if !raw_content.is_empty() {
                        children.push(HtmlNode::Text(raw_content.to_owned()));
                    }
                    push_node(
                        &mut stack,
                        &mut root_children,
                        HtmlNode::Element {
                            tag,
                            is_html_ns: true,
                            attrs,
                            children,
                            line: elem_line,
                        },
                    );
                    continue;
                }

                node_count += 1;
                if self_closing || is_void_element(&tag) {
                    push_node(
                        &mut stack,
                        &mut root_children,
                        HtmlNode::Element {
                            tag,
                            is_html_ns: true,
                            attrs,
                            children: Vec::new(),
                            line: elem_line,
                        },
                    );
                } else if stack.len() < limits.max_html_depth {
                    stack.push(OpenHtmlElement {
                        tag,
                        attrs,
                        children: Vec::new(),
                        line: elem_line,
                    });
                }
                continue;
            }
        }

        let text_start = i;
        if bytes[i] == b'<' {
            i += 1;
        }
        while i < len && bytes[i] != b'<' {
            if bytes[i] == b'\n' {
                line += 1;
            }
            i += 1;
        }
        let decoded = decode_entities(&input[text_start..i]);
        if !decoded.is_empty() {
            node_count += 1;
            push_node(&mut stack, &mut root_children, HtmlNode::Text(decoded));
        }
    }

    while !stack.is_empty() {
        close_top(&mut stack, &mut root_children);
    }

    root_children
}

// ---------------------------------------------------------------------------
// Bounded safe HTML serializer
// ---------------------------------------------------------------------------

/// Serialize a forest of [`HtmlNode`]s back to HTML with a byte budget and safe comment escaping.
pub(crate) fn serialize_html_bounded(nodes: &[HtmlNode], max_bytes: usize) -> String {
    let mut out = String::new();
    for node in nodes {
        if out.len() >= max_bytes {
            break;
        }
        write_node(node, &mut out, max_bytes);
    }
    out
}

fn sanitize_comment_body(raw: &str) -> String {
    // Prevent HTML5 comment breakout sequences (`-->`, `--!>`, `--`, leading `>`/`->`, trailing `-`).
    let mut cleaned = raw.replace("--", "");
    while cleaned.starts_with('>') || cleaned.starts_with("->") {
        cleaned = cleaned
            .trim_start_matches('>')
            .trim_start_matches("->")
            .to_owned();
    }
    while cleaned.ends_with('-') {
        cleaned.pop();
    }
    cleaned
}

fn write_node(node: &HtmlNode, out: &mut String, max_bytes: usize) {
    if out.len() >= max_bytes {
        return;
    }
    match node {
        HtmlNode::Text(text) => {
            for ch in text.chars() {
                if out.len() >= max_bytes {
                    break;
                }
                match ch {
                    '&' => out.push_str("&amp;"),
                    '<' => out.push_str("&lt;"),
                    '>' => out.push_str("&gt;"),
                    _ => out.push(ch),
                }
            }
        }
        HtmlNode::Comment(comment) => {
            let safe = sanitize_comment_body(comment);
            if out.len().saturating_add(safe.len()).saturating_add(7) <= max_bytes {
                out.push_str("<!--");
                out.push_str(&safe);
                out.push_str("-->");
            }
        }
        HtmlNode::Element {
            tag, attrs, children, ..
        } => {
            out.push('<');
            out.push_str(tag);
            for (name, value) in attrs {
                if out.len() >= max_bytes {
                    break;
                }
                out.push(' ');
                out.push_str(name);
                if !value.is_empty() || !is_boolean_attr(name) {
                    out.push_str("=\"");
                    out.push_str(&escape_html_compat(value));
                    out.push('"');
                }
            }
            out.push('>');
            if !is_void_element(tag) {
                for child in children {
                    if out.len() >= max_bytes {
                        break;
                    }
                    write_node(child, out, max_bytes);
                }
                if tag != "source" {
                    out.push_str("</");
                    out.push_str(tag);
                    out.push('>');
                }
            }
        }
    }
}

pub(crate) fn is_void_element(tag: &str) -> bool {
    matches!(
        tag,
        "area"
            | "base"
            | "basefont"
            | "br"
            | "col"
            | "embed"
            | "frame"
            | "hr"
            | "img"
            | "input"
            | "isindex"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

fn is_p_closing_block(tag: &str) -> bool {
    matches!(
        tag,
        "address"
            | "article"
            | "aside"
            | "blockquote"
            | "details"
            | "div"
            | "dl"
            | "fieldset"
            | "figcaption"
            | "figure"
            | "footer"
            | "form"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "header"
            | "hr"
            | "main"
            | "nav"
            | "ol"
            | "p"
            | "pre"
            | "section"
            | "table"
            | "ul"
            | "video"
    )
}

fn is_boolean_attr(name: &str) -> bool {
    matches!(
        name,
        "allowfullscreen"
            | "async"
            | "autofocus"
            | "autoplay"
            | "checked"
            | "controls"
            | "default"
            | "defer"
            | "disabled"
            | "hidden"
            | "ismap"
            | "loop"
            | "multiple"
            | "muted"
            | "novalidate"
            | "open"
            | "readonly"
            | "required"
            | "reversed"
            | "selected"
    )
}

fn is_tag_name_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':')
}

fn find_comment_terminator(bytes: &[u8]) -> Option<(usize, usize)> {
    let mut k = 0;
    while k + 2 < bytes.len() {
        if bytes[k] == b'-' && bytes[k + 1] == b'-' {
            if bytes[k + 2] == b'>' {
                return Some((k, 3));
            }
            if k + 3 < bytes.len() && bytes[k + 2] == b'!' && bytes[k + 3] == b'>' {
                return Some((k, 4));
            }
        }
        k += 1;
    }
    None
}

fn count_newlines(s: &str) -> usize {
    s.bytes().filter(|&b| b == b'\n').count()
}
