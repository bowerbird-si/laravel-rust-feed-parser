#![no_main]

use laravel_rust_feed_parser_core::{FeedParser, ParseLimits, ParserConfig};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let parser = FeedParser::with_config(
        ParserConfig::new().limits(
            ParseLimits::new()
                .max_document_bytes(256 * 1024)
                .max_elements(4_096)
                .max_items(256),
        ),
    );
    let _ = parser.parse_bytes(data);
});
