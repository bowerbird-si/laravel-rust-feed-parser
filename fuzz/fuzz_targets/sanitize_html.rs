#![no_main]

use laravel_rust_feed_parser_core::constants::{
    CONSTRUCT_BASE64, CONSTRUCT_HTML, CONSTRUCT_IRI, CONSTRUCT_MAYBE_HTML, CONSTRUCT_NONE,
};
use laravel_rust_feed_parser_core::{ParseLimits, Sanitizer, SanitizerConfig};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(input) = std::str::from_utf8(data) {
        let sanitizer = Sanitizer::new(SanitizerConfig::new(), ParseLimits::default());
        let base = "https://example.com/feed/";

        let html_once = sanitizer.sanitize(input, CONSTRUCT_HTML, base);
        let html_twice = sanitizer.sanitize(&html_once, CONSTRUCT_HTML, base);
        assert_eq!(html_once, html_twice, "HTML sanitization must be idempotent");
        let lower = html_once.to_ascii_lowercase();
        assert!(!lower.contains("<script"));
        assert!(!lower.contains("<svg"));
        assert!(!lower.contains("<math"));
        assert!(!lower.contains("<template"));
        assert!(!lower.contains("<link"));

        let _ = sanitizer.sanitize(input, CONSTRUCT_MAYBE_HTML, base);
        let _ = sanitizer.sanitize(input, CONSTRUCT_BASE64, base);
        let _ = sanitizer.sanitize(input, CONSTRUCT_NONE, base);

        let iri = sanitizer.sanitize(input, CONSTRUCT_IRI, base);
        let iri_lower = iri.to_ascii_lowercase();
        assert!(!iri_lower.starts_with("javascript:"));
        assert!(!iri_lower.starts_with("vbscript:"));
    }
});
