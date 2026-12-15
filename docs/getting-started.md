# Getting started

Install `laravel-rust-feed-parser`, parse your first RSS or Atom feed with sanitised HTML content, and register `FeedParserServiceProvider` in a Laravel for Rust application.

## Prerequisites

- Rust 1.88 or newer (Edition 2024).
- A Laravel for Rust 0.3 application if you use the `laravel-rust-feed-parser` adapter crate. If you only parse XML bytes or HTML fragments offline, depend on `laravel-rust-feed-parser-core` instead.

## Installation

Add the adapter crate from Git while the package is pre-release:

```shellscript
cargo add --git https://github.com/bowerbird-si/laravel-rust-feed-parser laravel-rust-feed-parser
```

For offline parsing without Laravel for Rust or an HTTP client:

```shellscript
cargo add --git https://github.com/bowerbird-si/laravel-rust-feed-parser laravel-rust-feed-parser-core
```

## Parse a feed offline

`FeedParser` parses RSS 0.9x, 1.0, and 2.0 as well as Atom 0.3 and 1.0, normalises dates to UTC, resolves relative links, and sanitises item HTML by default:

```rust
use laravel_rust_feed_parser::FeedParser;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:content="http://purl.org/rss/1.0/modules/content/">
  <channel>
    <title>Example News</title>
    <link>https://example.com/</link>
    <description>Synthetic feed example</description>
    <item>
      <title>First Post</title>
      <link>https://example.com/posts/first</link>
      <pubDate>Tue, 15 Dec 2026 10:00:00 +0000</pubDate>
      <content:encoded><![CDATA[<p>Hello from <a href="/about">Example</a><script>alert(1)</script></p>]]></content:encoded>
    </item>
  </channel>
</rss>"#;

    let feed = FeedParser::new().parse_str(xml)?;
    println!("Feed: {}", feed.title().unwrap_or("(untitled)"));
    for item in feed.items() {
        println!(
            "- {} ({}) -> {}",
            item.title().unwrap_or("(untitled)"),
            item.gmdate("Y-m-d").unwrap_or_default(),
            item.content().unwrap_or_default()
        );
    }

    Ok(())
}
```

Running this prints:

```text
Feed: Example News
- First Post (2026-12-15) -> <p>Hello from <a href="https://example.com/about">Example</a></p>
```

Notice that `<script>alert(1)</script>` is stripped and the relative `/about` link is resolved against the channel link `https://example.com/`.

## Register in Laravel for Rust

Register `FeedParserServiceProvider` in your application bootstrap. The provider loads `FeedParserConfig` from `FEED_PARSER_*` environment variables, validates the configuration at boot, and binds a singleton `FeedReader`:

```rust
use std::time::Duration;
use laravel::Application;
use laravel_rust_feed_parser::{FeedParserConfig, FeedParserServiceProvider};

let app = Application::configure()
    .with_providers(|providers| {
        providers.add(FeedParserServiceProvider::new());
    })
    .with_config(|config, _env| {
        config.section_mut::<FeedParserConfig>().timeout = Duration::from_secs(15).into();
    });
```

Inside a handler or job, resolve `FeedReader` from the container (or construct it with `FeedReader::new(config)?`) and call `reader.fetch("https://example.com/").await?`.

## Next

- Read [Configuration](configuration.md) to adjust timeouts, SSRF rules, cache TTLs, resource ceilings, and sanitiser options.
- See [Cookbook](cookbook.md) for complete recipes covering autodiscovery, podcast enclosures, multi-feed aggregation, and HTTP fakes in tests.
- Read [Security](security.md) before accepting feed URLs from untrusted users.
