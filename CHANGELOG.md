# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.4.1] - 2026-12-29

### Changed

- XML feed parsing now refuses elements with two attributes sharing the same local name in the same namespace via different prefixes (`xmlns:p="u" xmlns:q="u" p:a="1" q:a="2"`) and refuses malformed colon-delimited element or attribute names (such as `<:entry>`) with `FeedError::InvalidXml`, matching SimplePie 1.9.0; feeds that were previously read are now refused (#11).

## [0.4.0] - 2026-12-27

Requires `laravel-rust` 0.7 (was 0.5).

### Changed

- **Breaking:** requires `laravel-rust` 0.7 (was 0.5).

### Migration from 0.3
Update both dependencies if you use the Laravel adapter.

```toml
[dependencies]
laravel-rust = "0.7"
laravel-rust-feed-parser = "0.4"
```

If you use only `laravel-rust-feed-parser-core`, update it to `"0.4"`. The core crate remains independent of Laravel.

## [0.3.1] - 2026-12-26

### Fixed

- A namespace name written with character references, such as `2005&#47;Atom`, is decoded before it is compared, as SimplePie's parser reads it. The port refused such a feed, or read the elements of that namespace as if they were in another one.
- An element or an attribute whose namespace prefix is not declared, a prefix declared with an empty namespace name, and a declaration that XML forbids (such as `xml` bound to another namespace) are refused with `FeedError::InvalidXml`. SimplePie's parser refuses them; the port read the feed and treated those elements as being in no namespace.
- The getting-started guide names Rust 1.99 as the minimum version, as the manifest does (it said 1.88).

### Changed

- At most 256 namespace declarations may be in scope at one time while a document is read. A feed with more is refused with `FeedError::LimitExceeded` and the limit `max_namespace_declarations`; before, any number was read. See [Security](docs/security.md).
- The message of `FeedError::InvalidXml` for a declaration that XML forbids is fixed and no longer repeats the feed's text.
- Namespace names are resolved once per declaration.

## [0.3.0] - 2026-12-23

**Yanked.** For the adapter or the core crate, upgrade to 0.3.1 for stricter XML namespace handling.

Requires `laravel-rust` 0.5 (was 0.4).

### Changed

- **Breaking:** requires `laravel-rust` 0.5 (was 0.4).

### Added

- A Discord community badge, a "Questions and help" contact in the issue chooser and `SUPPORT.md`.

### Fixed

- The install commands and requirement lines in the README and the guides name the current versions.

### Migration from 0.2

Update both dependencies if you use the Laravel adapter.

Before:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-feed-parser = "0.2"
```

After:

```toml
[dependencies]
laravel-rust = "0.5"
laravel-rust-feed-parser = "0.3"
```

If you use only `laravel-rust-feed-parser-core`, update it to `"0.3"`. The core crate remains independent of Laravel.

## [0.2.1] - 2026-12-30

### Fixed

- Handle XML namespace declarations more strictly.

## [0.2.0] - 2026-12-17

**Yanked.** For the adapter or the core crate, upgrade to 0.2.1 for stricter XML namespace handling.

Requires `laravel-rust` 0.4 (was 0.3).

### Changed

- **Breaking:** requires `laravel-rust` 0.4 (was 0.3).

### Migration from 0.1

Update both dependencies if you use the Laravel adapter.

Before:

```toml
[dependencies]
laravel-rust = "0.3"
laravel-rust-feed-parser = "0.1"
```

After:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-feed-parser = "0.2"
```

If you use only `laravel-rust-feed-parser-core`, update it to `"0.2"`. The core crate remains independent of Laravel.

## [0.1.1] - 2026-12-30

### Fixed

- Handle XML namespace declarations more strictly.

## [0.1.0] - 2026-12-15

**Yanked.** For the adapter or the core crate, upgrade to 0.1.1 for stricter XML namespace handling.

### Added

- `laravel-rust-feed-parser-core`: framework-free Rust port of `simplepie/simplepie` 1.9.0 supporting RSS 0.9x/1.0/2.0 and Atom 0.3/1.0, Dublin Core, iTunes, Media RSS, GeoRSS, and `content:encoded`, with character-set detection (BOM, XML declaration, HTTP `Content-Type` RFC 3023), UTC date normalisation, WHATWG/RFC 3986 IRI resolution, HTML5 allowlist sanitisation (`html5ever`), HTML feed autodiscovery, bounded XML/HTML resource limits, and four `cargo-fuzz` targets.
- `laravel-rust-feed-parser`: Laravel for Rust 0.3 adapter with `FeedParserConfig` (`FEED_PARSER_*`), `FeedParserServiceProvider`, `SafeHttpFetcher` (DNS-level SSRF IP blocking, explicit validated redirects, absolute per-hop and total timeouts, streaming response size caps), and `FeedReader` (autodiscovery, conditional 304 revalidation, `force_cache_fallback`, and policy-scoped Laravel cache store integration).
- PHP 8.5 / SimplePie 1.9.0 conformance oracle generating 94 synthetic fixtures across 54 ability IDs (`parity.toml`), security threat model (`design/threat-model.md`), and full user documentation (`docs/`).
