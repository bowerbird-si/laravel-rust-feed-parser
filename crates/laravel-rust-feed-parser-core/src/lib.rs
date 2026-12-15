//! Framework-free core for the Rust port of `simplepie/simplepie`.
//!
//! Upstream: <https://github.com/simplepie/simplepie> (1.9.0, BSD-3-Clause)
#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_feed_parser_core::version().is_empty());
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
