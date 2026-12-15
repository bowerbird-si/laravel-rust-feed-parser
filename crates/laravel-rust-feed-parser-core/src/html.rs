//! Bounded, fault-tolerant HTML tokenizer and tree builder for sanitisation and discovery.

use crate::entities::{decode_entities, escape_html_compat};
use crate::limits::ParseLimits;

/// An HTML DOM node produced by the bounded parser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HtmlNode {
    /// An HTML element with lowercase tag name, ordered attributes, children, and 1-based line number.
    Element {
        tag: String,
        attrs: Vec<(String, String)>,
        children: Vec<HtmlNode>,
        line: usize,
    },
    /// Plain decoded text content.
    Text(String),
    /// An HTML comment (`<!-- ... -->`).
    Comment(String),
}

struct OpenHtmlElement {
    tag: String,
    attrs: Vec<(String, String)>,
    children: Vec<HtmlNode>,
    line: usize,
}

/// Parse an HTML fragment into a bounded forest of [`HtmlNode`]s.
///
/// Tracks 1-based line numbers for every element, handles `<script>` / `<style>` rawtext,
/// HTML void elements, and implicit `<p>` closing before block elements.
/// Stops creating new nodes once `limits.max_html_nodes` or `limits.max_html_depth` is reached.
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
            // Comment <!-- ... -->
            if input[i..].starts_with("<!--") {
                let comment_start = i + 4;
                if let Some(rel_end) = input[comment_start..].find("-->") {
                    let body = &input[comment_start..comment_start + rel_end];
                    line += count_newlines(&input[i..comment_start + rel_end + 3]);
                    i = comment_start + rel_end + 3;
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

                    // Parse attribute name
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

                // Auto-close open `<p>` when encountering a block-level element (matches libxml/HTML5)
                if is_p_closing_block(&tag)
                    && let Some(top) = stack.last()
                    && top.tag == "p"
                {
                    close_top(&mut stack, &mut root_children);
                }

                // Rawtext elements (<script>, <style>): consume until matching closing tag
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

        // Plain text until next `<`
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

/// Serialize a forest of [`HtmlNode`]s back to HTML matching `DOMDocument::saveHTML()`.
pub(crate) fn serialize_html(nodes: &[HtmlNode]) -> String {
    let mut out = String::new();
    for node in nodes {
        write_node(node, &mut out);
    }
    out
}

fn write_node(node: &HtmlNode, out: &mut String) {
    match node {
        HtmlNode::Text(text) => {
            for ch in text.chars() {
                match ch {
                    '&' => out.push_str("&amp;"),
                    '<' => out.push_str("&lt;"),
                    '>' => out.push_str("&gt;"),
                    _ => out.push(ch),
                }
            }
        }
        HtmlNode::Comment(comment) => {
            out.push_str("<!--");
            out.push_str(comment);
            out.push_str("-->");
        }
        HtmlNode::Element {
            tag, attrs, children, ..
        } => {
            out.push('<');
            out.push_str(tag);
            for (name, value) in attrs {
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
                    write_node(child, out);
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

fn count_newlines(s: &str) -> usize {
    s.bytes().filter(|&b| b == b'\n').count()
}
