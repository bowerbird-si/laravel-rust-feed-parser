//! Resource limits for untrusted XML feeds and HTML content.

/// Resource ceilings enforced while parsing untrusted feeds and HTML pages.
///
/// Every bound has a conservative default designed to protect servers from
/// oversized documents, deeply nested trees, attribute floods, and excessive item counts.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ParseLimits {
    /// Maximum raw input size in bytes (default: 5 MiB).
    pub max_document_bytes: usize,
    /// Maximum XML element nesting depth (default: 64).
    pub max_nesting_depth: usize,
    /// Maximum total XML elements in one document (default: 100,000).
    pub max_elements: usize,
    /// Maximum attributes on a single XML or HTML element (default: 128).
    pub max_attributes_per_element: usize,
    /// Maximum decoded text bytes stored in a single XML document (default: 10 MiB).
    pub max_total_text_bytes: usize,
    /// Maximum items/entries extracted from one feed (default: 1,000).
    pub max_items: usize,
    /// Maximum enclosures extracted for a single item (default: 64).
    pub max_enclosures_per_item: usize,
    /// Maximum HTML element nesting depth in the sanitiser and locator (default: 64).
    pub max_html_depth: usize,
    /// Maximum HTML nodes processed in one sanitisation or discovery pass (default: 20,000).
    pub max_html_nodes: usize,
}

impl Default for ParseLimits {
    fn default() -> Self {
        Self {
            max_document_bytes: 5 * 1024 * 1024,
            max_nesting_depth: 64,
            max_elements: 100_000,
            max_attributes_per_element: 128,
            max_total_text_bytes: 10 * 1024 * 1024,
            max_items: 1_000,
            max_enclosures_per_item: 64,
            max_html_depth: 64,
            max_html_nodes: 20_000,
        }
    }
}

impl ParseLimits {
    /// Create a new [`ParseLimits`] with default bounds.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the maximum raw input document size in bytes.
    #[must_use]
    pub fn max_document_bytes(mut self, bytes: usize) -> Self {
        self.max_document_bytes = bytes;
        self
    }

    /// Set the maximum XML element nesting depth.
    #[must_use]
    pub fn max_nesting_depth(mut self, depth: usize) -> Self {
        self.max_nesting_depth = depth;
        self
    }

    /// Set the maximum total XML element count.
    #[must_use]
    pub fn max_elements(mut self, elements: usize) -> Self {
        self.max_elements = elements;
        self
    }

    /// Set the maximum attributes allowed per element.
    #[must_use]
    pub fn max_attributes_per_element(mut self, attrs: usize) -> Self {
        self.max_attributes_per_element = attrs;
        self
    }

    /// Set the maximum items extracted per feed.
    #[must_use]
    pub fn max_items(mut self, items: usize) -> Self {
        self.max_items = items;
        self
    }
}
