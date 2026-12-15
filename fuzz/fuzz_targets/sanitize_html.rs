#![no_main]

use laravel_rust_feed_parser_core::constants::{CONSTRUCT_HTML, CONSTRUCT_MAYBE_HTML};
use laravel_rust_feed_parser_core::{ParseLimits, Sanitizer, SanitizerConfig};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(input) = std::str::from_utf8(data) {
        let sanitizer = Sanitizer::new(SanitizerConfig::new(), ParseLimits::default());
        let _ = sanitizer.sanitize(input, CONSTRUCT_HTML, "https://example.com/feed/");
        let _ = sanitizer.sanitize(input, CONSTRUCT_MAYBE_HTML, "https://example.com/feed/");
    }
});
