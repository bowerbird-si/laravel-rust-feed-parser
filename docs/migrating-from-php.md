# Migrating from PHP

Map `simplepie/simplepie` 1.9.0 classes, methods, and configuration setters to `laravel-rust-feed-parser` and review every deliberate difference.

## Side-by-side example

In PHP with SimplePie:

```php
$feed = new \SimplePie\SimplePie();
$feed->set_feed_url('https://example.com/');
$feed->set_timeout(15);
$feed->set_cache_duration(1800);
$feed->init();

echo $feed->get_title();
foreach ($feed->get_items() as $item) {
    echo $item->get_title(), ' ', $item->get_gmdate('Y-m-d'), "\n";
}
```

In Rust with `laravel-rust-feed-parser`:

```rust
use std::time::Duration;
use laravel_rust_feed_parser::{FeedError, FeedParserConfig, FeedReader};

async fn read_feed() -> Result<(), FeedError> {
    let mut cfg = FeedParserConfig::default();
    cfg.timeout = Duration::from_secs(15).into();
    cfg.cache_duration = Duration::from_secs(1800).into();

    let reader = FeedReader::new(cfg).map_err(|e| FeedError::Http(e.to_string()))?;
    let feed = reader.fetch("https://example.com/").await?;

    println!("{}", feed.title().unwrap_or_default());
    for item in feed.items() {
        println!(
            "{} {}",
            item.title().unwrap_or_default(),
            item.gmdate("Y-m-d").unwrap_or_default()
        );
    }
    Ok(())
}
```

## API mapping

| PHP (`SimplePie\SimplePie` / `Item` / `Enclosure`) | Rust (`laravel-rust-feed-parser`) |
| --- | --- |
| `$sp->set_raw_data($xml); $sp->init();` | `FeedParser::new().parse_str(xml)?` or `parse_bytes(bytes)?` |
| `$sp->set_feed_url($url); $sp->init();` | `FeedReader::new(cfg)?.fetch(url).await?` |
| `$sp->set_feed_url($urls); $sp->init();` | `reader.fetch_many(&urls, limit_per_feed).await?` |
| `SimplePie::merge_items($feeds, $start, $end, $limit)` | `Feed::merge_items(&feeds, start, end, limit)` |
| `$sp->get_title()` / `get_description()` / `get_permalink()` | `feed.title()` / `feed.description()` / `feed.permalink()` |
| `$sp->get_type()` / `get_encoding()` / `get_language()` | `feed.feed_type()` / `feed.encoding()` / `feed.language()` |
| `$sp->get_image_url()` / `get_image_width()` / `get_image_height()` | `feed.image_url()` / `feed.image_width()` / `feed.image_height()` |
| `$sp->get_feed_tags($ns, $tag)` / `get_channel_tags($ns, $tag)` | `feed.feed_tags(ns, tag)` / `feed.channel_tags(ns, tag)` |
| `$sp->get_items($start, $end)` / `get_item_quantity($max)` | `feed.items_slice(start, end)` / `feed.item_quantity(max)` |
| `$item->get_title()` / `get_description()` / `get_content()` | `item.title()` / `item.description()` / `item.content()` |
| `$item->get_id($hash)` / `get_permalink()` / `get_links($rel)` | `item.id(hash)` / `item.permalink()` / `item.links(rel)` |
| `$item->get_date('U')` / `get_gmdate($fmt)` / `get_updated_gmdate($fmt)` | `item.date_timestamp()` / `item.gmdate(fmt)` / `item.updated_gmdate(fmt)` |
| `$item->get_authors()` / `get_categories()` / `get_enclosures()` | `item.authors()` / `item.categories()` / `item.enclosures()` |
| `$item->get_source()` / `get_latitude()` / `get_longitude()` | `item.source()` / `item.latitude()` / `item.longitude()` |
| `$item->get_item_tags($ns, $tag)` | `item.item_tags(ns, tag)` |
| `$enc->get_link()` / `get_type()` / `get_length()` / `get_duration()` | `enc.link` / `enc.media_type` / `enc.length` / `enc.duration` |
| `$sp->force_feed(true)` | `cfg.force_feed = true` |
| `$sp->enable_order_by_date(false)` | `cfg.order_by_date = false` or `ParserConfig::new().order_by_date(false)` |
| `$sp->set_autodiscovery_level(...)` | `cfg.autodiscovery_level = ...` |
| `$sp->set_input_encoding($enc)` | `ParserConfig::new().input_encoding(enc)` |
| `$sp->strip_htmltags(...)` / `strip_attributes(...)` | `SanitizerConfig::new().strip_htmltags(...)` / `strip_attributes(...)` |

## Deliberate differences from PHP

Four PHP-specific areas intentionally diverge from `simplepie/simplepie` 1.9.0 (recorded as `diverged` in `parity.toml`):

1. **Output encoding (`encoding.output_encoding`):** Rust strings are always UTF-8. Input feeds in UTF-16, UTF-32, ISO-8859-1, Windows-1252, and other encodings are decoded to UTF-8 automatically, so there is no `set_output_encoding()` setter. If you need another output charset, transcode the UTF-8 string explicitly with `encoding_rs`.
2. **Legacy media embeds (`enclosure.legacy_embed`):** SimplePie's `Enclosure::embed()`, `native_embed()`, and `get_handler()` generated legacy `<object>` / Flash / QuickTime / Windows Media Player HTML. Use the structured fields on `Enclosure` (`link`, `media_type`, `width`, `height`, `duration`, `thumbnails`, `captions`, `player`) to render native HTML5 `<audio>`, `<video>`, or `<img>` elements in your templates.
3. **Legacy cache drivers (`cache.legacy_drivers`):** SimplePie bundled custom MySQL PDO, Memcached, Redis, and filesystem cache drivers. `laravel-rust-feed-parser` uses Laravel's cache layer (`FEED_PARSER_CACHE_STORE`), and `laravel-rust-feed-parser-core` defines a `FeedCache` trait with an in-memory `MemoryFeedCache` implementation.
4. **Legacy PHP APIs (`misc.legacy_php_apis`):** PHP-specific helpers (`SimplePie\Registry` class swapping, `Misc::output_javascript()`, `gzdecode` polyfills, `get_curl_options()`, `get_raw_data()`, `SimplePie::error()` string state) are replaced by idiomatic Rust traits, `FeedParserConfig`, and typed `Result<Feed, FeedError>` returns.

## Migration traps

- **Dateless item ordering:** Like SimplePie, `order_by_date = true` puts items with no parseable date at the top of the list, followed by dated items newest-first. Set `order_by_date = false` if you want document order.
- **No `null` vs `false` ambiguity:** SimplePie returned `null` or `false` on missing metadata or errors. In Rust, missing optional metadata is `Option<T>` (`None`) and parse/network failures are `Result<T, FeedError>`.
- **SSRF blocking is on by default:** Fetching `http://127.0.0.1:...` or internal hostnames returns `FeedError::BlockedUrl` unless `block_private_ips` is explicitly set to `false` (for local development or mock servers only).
