#![no_main]

use laravel_rust_feed_parser_core::{ParseLimits, extract_html_links, sniff_content_type};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = sniff_content_type(Some("text/html"), None, data);
    let _ = sniff_content_type(None, None, data);
    if let Ok(html) = std::str::from_utf8(data) {
        let _ = extract_html_links("https://example.com/blog/", html, &ParseLimits::default());
    }
});
