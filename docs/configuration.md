# Configuration

Configure timeouts, SSRF protections, cache stores, autodiscovery strategies, XML/HTML resource limits, and HTML sanitisation through environment variables or Rust structs.

## Environment variables

When `FeedParserServiceProvider` is registered, `FeedParserConfig` loads these `FEED_PARSER_*` settings automatically:

| Variable | Field | Default | Purpose |
| --- | --- | --- | --- |
| `FEED_PARSER_TIMEOUT` | `timeout` | `10` (seconds) | Per-request HTTP timeout |
| `FEED_PARSER_TOTAL_TIMEOUT` | `total_timeout` | `15` (seconds) | Overall deadline across redirects and streaming |
| `FEED_PARSER_MAX_REDIRECTS` | `max_redirects` | `5` | Maximum HTTP redirect hops followed |
| `FEED_PARSER_MAX_RESPONSE_BYTES` | `max_response_bytes` | `5242880` (5 MiB) | Maximum response body size in bytes |
| `FEED_PARSER_BLOCK_PRIVATE_IPS` | `block_private_ips` | `true` | Block private, loopback, link-local, and reserved IPs |
| `FEED_PARSER_ALLOW_HTTP` | `allow_http` | `true` | Permit plain `http://` URLs alongside `https://` |
| `FEED_PARSER_USER_AGENT` | `user_agent` | `laravel-rust-feed-parser/<version>` | `User-Agent` header on outgoing requests |
| `FEED_PARSER_CACHE_ENABLED` | `cache_enabled` | `true` | Cache parsed feeds and autodiscovered URLs |
| `FEED_PARSER_CACHE_STORE` | `cache_store` | Default Laravel store | Named Laravel cache store |
| `FEED_PARSER_CACHE_PREFIX` | `cache_prefix` | `feed_parser` | Prefix prepended to SHA-256 cache keys |
| `FEED_PARSER_CACHE_DURATION` | `cache_duration` | `3600` (seconds) | Feed cache TTL |
| `FEED_PARSER_AUTODISCOVERY_CACHE_DURATION` | `autodiscovery_cache_duration` | `604800` (seconds) | Autodiscovery URL cache TTL (7 days) |
| `FEED_PARSER_FORCE_CACHE_FALLBACK` | `force_cache_fallback` | `false` | Return stale cached feed when remote revalidation fails |
| `FEED_PARSER_AUTODISCOVERY_LEVEL` | `autodiscovery_level` | `31` (`LOCATOR_ALL`) | Bitmask of SimplePie autodiscovery strategies |
| `FEED_PARSER_MAX_CHECKED_FEEDS` | `max_checked_feeds` | `10` | Maximum candidate URLs fetched during autodiscovery |
| `FEED_PARSER_FORCE_FEED` | `force_feed` | `false` | Skip MIME sniffing and autodiscovery |
| `FEED_PARSER_ORDER_BY_DATE` | `order_by_date` | `true` | Sort items newest-first (dateless items first) |
| `FEED_PARSER_ITEM_LIMIT` | `item_limit` | `0` | Per-feed item cap (`0` keeps all up to `limits.max_items`) |

`FeedParserConfig::validate()` runs at boot and inside `FeedReader::new()`. It rejects zero `timeout`, `total_timeout < timeout`, zero `max_response_bytes`, an empty `user_agent`, or zero `limits.max_document_bytes`.

## Code configuration in Laravel for Rust

Override any field programmatically inside `Application::configure().with_config(...)`:

```rust
use std::time::Duration;
use laravel::Application;
use laravel_rust_feed_parser::{FeedParserConfig, FeedParserServiceProvider, ParseLimits};

let app = Application::configure()
    .with_providers(|providers| {
        providers.add(FeedParserServiceProvider::new());
    })
    .with_config(|config, _env| {
        let cfg = config.section_mut::<FeedParserConfig>();
        cfg.timeout = Duration::from_secs(8).into();
        cfg.total_timeout = Duration::from_secs(12).into();
        cfg.allow_http = false;
        cfg.force_cache_fallback = true;
        cfg.limits = ParseLimits::new().max_items(200);
    });
```

## Resource limits (`ParseLimits`)

`ParseLimits` caps memory and CPU spent on untrusted XML and HTML payloads. Every field has a conservative default:

| Field | Default | What it caps |
| --- | --- | --- |
| `max_document_bytes` | 5 MiB (`5_242_880`) | Raw input bytes before encoding conversion |
| `max_total_text_bytes` | 10 MiB (`10_485_760`) | Decoded text bytes collected across an XML document |
| `max_nesting_depth` | `64` | Maximum XML element nesting depth |
| `max_elements` | `100_000` | Maximum XML elements in a single feed |
| `max_attributes_per_element` | `128` | Maximum attributes on any XML or HTML element |
| `max_items` | `1_000` | Maximum items or entries parsed from one feed |
| `max_enclosures_per_item` | `64` | Maximum enclosures extracted for one item |
| `max_html_depth` | `64` | Maximum HTML nesting depth during sanitisation or discovery |
| `max_html_nodes` | `20_000` | Maximum HTML nodes processed in one pass |

When a feed exceeds an XML bound, `FeedParser::parse_bytes` returns `Err(FeedError::LimitExceeded { limit, detail })`.

One bound of XML is not a field of `ParseLimits`: at most 256 namespace declarations may be in scope at one time while a document is read. A feed with more is refused with the limit `max_namespace_declarations`. Declare namespaces on the outer elements instead of again on each element inside. The declarations of an element count towards `max_attributes_per_element`, and the name of an element's namespace and of an attribute's namespace count towards `max_total_text_bytes` with that element or attribute.

## HTML sanitiser (`SanitizerConfig`)

`SanitizerConfig` follows SimplePie's HTML sanitisation options while enforcing safe defaults for inline event handlers and URL schemes:

- `remove_div` (`true`): strips a wrapping `<div>...</div>` from HTML constructs.
- `strip_htmltags`: removes active, foreign, and document-level tags (`script`, `style`, `svg`, `math`, `template`, `link`, `iframe`, `object`, `embed`, `form`, `input`, `frame`, `frameset`, `base`, `meta`, `noscript`, `body`, `html`, `doctype`, `param`, `blink`, `font`, `marquee`). Combined with an HTML5 element and per-element attribute allowlist backed by `html5ever`.
- `encode_instead_of_strip` (`false`): HTML-escapes stripped non-active tags instead of dropping them.
- `strip_attributes`: removes `style`, `id`, `bgsound`, `expr`, `lowsrc`, `dynsrc`, and listed `on*` attributes (in addition to the per-element attribute allowlist, which drops unhandled attributes such as `srcset`, `ping`, `data`, `background`, `formaction`, and `xlink:href`).
- `strip_all_event_handlers` (`true`): removes every HTML attribute starting with `on` followed by an ASCII letter.
- `block_dangerous_url_schemes` (`true`): removes URL attributes and rejects `CONSTRUCT_IRI` / HTTP `Link` header URLs whose scheme is not in `http`, `https`, `mailto`, `ftp`, `irc`, `news`, `nntp`, `feed`, or `tel`.
- `rename_attributes`: renames listed attributes to `data-sanitized-<name>`.
- `add_attributes`: adds `preload="none"` to `<audio>` and `<video>` and `sandbox="allow-scripts allow-same-origin"` to `<iframe>` when allowed.
- `strip_comments` (`true`): strips HTML comments by default; when set to `false`, comment bodies are sanitised against HTML5 comment breakout sequences (`--`, `-->`, `--!>`).
- `https_domains`: upgrades matching `http://` domains and subdomains to `https://` in rewritten URLs.

## Autodiscovery bitmask

Combine `constants::LOCATOR_*` flags in `autodiscovery_level` to control how `FeedReader::fetch` discovers feeds from HTML pages:

- `LOCATOR_NONE` (`0`): disable autodiscovery; non-feed pages return `FeedError::FeedNotFound`.
- `LOCATOR_AUTODISCOVERY` (`1`): inspect `<link>`, `<a>`, and `<area>` elements with `rel="alternate"` or `rel="feed"`.
- `LOCATOR_LOCAL_EXTENSION` (`2`): probe same-host links ending in feed extensions (`.rss`, `.rdf`, `.atom`, `.xml`).
- `LOCATOR_LOCAL_BODY` (`4`): probe same-host links containing feed keywords in the path or query.
- `LOCATOR_REMOTE_EXTENSION` (`8`): probe external-host links with feed extensions.
- `LOCATOR_REMOTE_BODY` (`16`): probe external-host links containing feed keywords.
- `LOCATOR_ALL` (`31`): run all stages in order up to `max_checked_feeds`.
