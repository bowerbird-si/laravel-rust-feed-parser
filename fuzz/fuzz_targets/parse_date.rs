#![no_main]

use laravel_rust_feed_parser_core::parse_date;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(input) = std::str::from_utf8(data) {
        let _ = parse_date(input);
    }
});
