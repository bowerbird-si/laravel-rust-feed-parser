# laravel-rust-feed-parser guide

Rust port of [`simplepie/simplepie`](https://github.com/simplepie/simplepie) for parsing RSS and Atom feeds with HTML sanitisation, feed autodiscovery, SSRF-safe HTTP fetching, and Laravel cache integration.

Use `laravel-rust-feed-parser` in a Laravel for Rust application for `FeedParserServiceProvider`, `FEED_PARSER_*` configuration, SSRF-safe HTTP fetching, and framework caching, or depend on `laravel-rust-feed-parser-core` directly when you want offline parsing without a web framework.

| If you want to… | Read |
| --- | --- |
| Install the crate, parse a feed, and register the Laravel provider | [Getting started](getting-started.md) |
| Tune timeouts, SSRF rules, cache TTLs, limits, and HTML sanitisation | [Configuration](configuration.md) |
| Follow end-to-end recipes for fetching, podcasts, merging, and tests | [Cookbook](cookbook.md) |
| Map PHP `SimplePie` methods to Rust and review deliberate differences | [Migrating from PHP](migrating-from-php.md) |
| Diagnose `BlockedUrl`, `LimitExceeded`, `FeedNotFound`, and parse errors | [Troubleshooting](troubleshooting.md) |
| Review trust boundaries, SSRF controls, XML limits, and XSS rules | [Security](security.md) |

Community package, not affiliated with Laravel.
