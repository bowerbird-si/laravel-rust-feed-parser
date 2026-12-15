//! Rust port of simplepie/simplepie: fault-tolerant RSS and Atom feed parser with HTML sanitisation and autodiscovery.
//!
//! Upstream: <https://github.com/simplepie/simplepie>
//!
//! ```
//! assert_eq!(laravel_rust_feed_parser::version(), env!("CARGO_PKG_VERSION"));
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_feed_parser::version().is_empty());
/// ```
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert_eq!(super::version(), env!("CARGO_PKG_VERSION"));
    }
}
