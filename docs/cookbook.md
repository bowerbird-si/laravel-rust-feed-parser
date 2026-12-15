# Cookbook

Complete, test-backed recipes for fetching cached feeds, discovering feeds from websites, reading podcast enclosures, merging multiple feeds, customising HTML sanitisation, and testing with HTTP fakes.

## Fetch a website URL with autodiscovery and cache fallback

**Goal:** Pass a site homepage URL to `FeedReader::fetch`, let it autodiscover the RSS or Atom feed from `<link rel="alternate">`, revalidate with `ETag` / `Last-Modified`, and fall back to stale cache if the remote host is temporarily down.

**Setup:** Register `FeedParserServiceProvider` in your Laravel for Rust application (see [Getting started](getting-started.md)).

```rust
use std::time::Duration;
use laravel_rust_feed_parser::{Feed, FeedError, FeedParserConfig, FeedReader};

pub async fn fetch_site_feed(homepage_url: &str) -> Result<Feed, FeedError> {
    let mut cfg = FeedParserConfig::default();
    cfg.cache_enabled = true;
    cfg.cache_duration = Duration::from_secs(1800).into();
    cfg.force_cache_fallback = true;

    let reader = FeedReader::new(cfg).map_err(|e| FeedError::Http(e.to_string()))?;
    reader.fetch(homepage_url).await
}
```

**How it works and pitfalls:**

- On the first call, `FeedReader` fetches the HTML page, locates the feed link, stores the homepage-to-feed mapping in the cache for `autodiscovery_cache_duration` (7 days by default), fetches the feed, and caches the parsed `Feed` alongside its `ETag` and `Last-Modified` headers.
- After `cache_duration` expires, `FeedReader` sends `If-None-Match` and `If-Modified-Since`. A `304 Not Modified` refreshes the cache TTL without re-parsing XML.
- If the remote server fails during revalidation and `force_cache_fallback` is `true`, the stale cached `Feed` is returned. If the feed was never cached before, the underlying `FeedError` is returned.

## Extract podcast episodes, iTunes metadata, and Media RSS enclosures

**Goal:** Parse a podcast RSS 2.0 feed with `itunes:*` and `media:*` tags and inspect audio URLs, durations, thumbnails, and channel-level iTunes metadata.

**Setup:** Works with either `laravel-rust-feed-parser` or `laravel-rust-feed-parser-core`.

```rust
use laravel_rust_feed_parser::FeedParser;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"
     xmlns:itunes="http://www.itunes.com/dtds/podcast-1.0.dtd"
     xmlns:media="http://search.yahoo.com/mrss/">
  <channel>
    <title>Field Notes Podcast</title>
    <link>https://example.com/podcast</link>
    <itunes:author>Editorial Team</itunes:author>
    <item>
      <title>Episode 12: Feed Parsing</title>
      <link>https://example.com/podcast/12</link>
      <pubDate>Tue, 15 Dec 2026 09:30:00 +0000</pubDate>
      <enclosure url="https://cdn.example.com/ep12.mp3" length="12345678" type="audio/mpeg"/>
      <itunes:duration>42:15</itunes:duration>
      <media:thumbnail url="https://cdn.example.com/ep12.jpg"/>
    </item>
  </channel>
</rss>"#;

    let feed = FeedParser::new().parse_str(xml)?;
    let episode = &feed.items()[0];
    let enclosure = episode.enclosure(0).expect("podcast episode has enclosure");

    assert_eq!(enclosure.link.as_deref(), Some("https://cdn.example.com/ep12.mp3"));
    assert_eq!(enclosure.media_type.as_deref(), Some("audio/mpeg"));
    assert_eq!(enclosure.length, Some(12_345_678));
    assert_eq!(enclosure.duration, Some(2535));
    assert_eq!(enclosure.expression(), "full");
    assert_eq!(enclosure.thumbnails, vec!["https://cdn.example.com/ep12.jpg"]);
    Ok(())
}
```

**How it works and pitfalls:**

- `itunes:duration` values in `HH:MM:SS`, `MM:SS`, or plain seconds are normalised to `Option<i64>` seconds on the enclosure.
- Media RSS typo namespaces (such as `http://search.yahoo.com/mrss` without a trailing slash) are normalised automatically before tag lookup.
- Remember that `enclosure.link` comes from an untrusted feed; validate it before fetching or proxying audio bytes from your backend.

## Merge multiple feeds into a single timeline

**Goal:** Combine items from several feeds, cap items per feed, and sort the merged timeline newest-first with dateless items at the top (matching `SimplePie::merge_items()`).

```rust
use laravel_rust_feed_parser::{Feed, FeedParser};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let parser = FeedParser::new();
    let feed_a = parser.parse_str(
        r#"<rss version="2.0"><channel><title>A</title>
        <item><title>Older</title><pubDate>Mon, 14 Dec 2026 08:00:00 +0000</pubDate></item>
        </channel></rss>"#,
    )?;
    let feed_b = parser.parse_str(
        r#"<rss version="2.0"><channel><title>B</title>
        <item><title>Newer</title><pubDate>Tue, 15 Dec 2026 08:00:00 +0000</pubDate></item>
        </channel></rss>"#,
    )?;

    // start = 0, end = 10 (0 means no end cap), limit_per_feed = 5
    let timeline = Feed::merge_items(&[feed_a, feed_b], 0, 10, 5);
    let titles: Vec<_> = timeline.iter().filter_map(|i| i.title()).collect();
    assert_eq!(titles, vec!["Newer", "Older"]);
    Ok(())
}
```

In Laravel for Rust, `FeedReader::fetch_many(&["https://a.example.com/rss", "https://b.example.com/atom"], 5).await?` fetches each feed sequentially and calls `Feed::merge_items` for you.

## Customise HTML sanitisation and upgrade domains to HTTPS

**Goal:** Strip HTML comments, rename `class` attributes to `data-sanitized-class`, and rewrite `http://cdn.example.com` asset links to `https://`.

```rust
use laravel_rust_feed_parser::{FeedParser, ParserConfig, SanitizerConfig};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let sanitizer = SanitizerConfig::new()
        .strip_comments(true)
        .rename_attributes(["class"])
        .https_domains(["cdn.example.com"]);

    let parser = FeedParser::with_config(ParserConfig::new().sanitizer(sanitizer));
    let xml = r#"<rss version="2.0"><channel><title>Blog</title>
        <item>
          <title>Post</title>
          <description><![CDATA[<!-- note --><p class="lead"><img src="http://cdn.example.com/pic.png" alt="Photo"></p>]]></description>
        </item>
    </channel></rss>"#;

    let feed = parser.parse_str(xml)?;
    let html = feed.items()[0].description().unwrap_or_default();
    assert!(!html.contains("<!--"));
    assert!(html.contains(r#"data-sanitized-class="lead""#));
    assert!(html.contains(r#"https://cdn.example.com/pic.png"#));
    Ok(())
}
```

**How it works and pitfalls:**

- `strip_all_event_handlers` and `block_dangerous_url_schemes` stay `true` unless you explicitly opt out.
- Sanitised markup is safe for an HTML body context only; see [Security](security.md).

## Test feed handlers with `laravel::http::client::fake()`

**Goal:** Exercise `FeedReader::fetch` end-to-end in integration tests without touching the network or disabling SSRF checks.

```rust
use laravel::Application;
use laravel::http::client;
use laravel_rust_feed_parser::{FeedParserConfig, FeedParserServiceProvider, FeedReader};

#[tokio::test]
async fn fetches_feed_with_http_fake() {
    let app = Application::configure()
        .with_providers(|providers| {
            providers.add(FeedParserServiceProvider::new());
        })
        .create();

    app.scope(async || {
        let rss = r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>Fake Feed</title>
<item><title>Item One</title></item></channel></rss>"#;

        let _guard = client::fake().with(
            "https://example.com/feed.xml",
            client::response()
                .status(200)
                .header("content-type", "application/rss+xml")
                .body(rss),
        );

        let reader = FeedReader::new(FeedParserConfig::default()).expect("valid config");
        let feed = reader.fetch("https://example.com/feed.xml").await.expect("parsed");
        assert_eq!(feed.title(), Some("Fake Feed"));
        assert_eq!(feed.items().len(), 1);
    })
    .await;
}
```

**How it works and pitfalls:**

- `SafeHttpFetcher` runs through `laravel::http::client::Client`, so `client::fake()` intercepts requests inside `app.scope(...)` without making real DNS or TCP calls.
- Because `FetchPolicy::validate_url` still runs before the HTTP client is called, use synthetic public-looking hostnames like `example.com` or `example.test` in fakes unless you are specifically testing `FeedError::BlockedUrl`.
