# Security

Review the trust boundaries, XML and HTML5 hardening, SSRF protections, cache isolation, and application responsibilities for `laravel-rust-feed-parser`.

Feeds and remote web pages are untrusted input. `laravel-rust-feed-parser` enforces defence-in-depth protections by default across network fetching, XML parsing, HTML5 sanitisation, and caching. For the full threat analysis, see the [threat model](../design/threat-model.md). To report a security issue privately, see the [security policy](../SECURITY.md).

## What the package enforces

### XML parsing without DTD or external entities

- `laravel-rust-feed-parser-core` uses `quick-xml` without DTD loading or external entity expansion. `<!DOCTYPE>` declarations are ignored and never trigger filesystem reads, network requests, or recursive entity expansion (Billion Laughs).
- Standard XML and HTML4/XHTML named and numeric character references are decoded from a static in-memory lookup table in a single non-recursive pass.
- `ParseLimits` bounds raw document bytes (5 MiB), aggregate decoded and materialised model bytes (10 MiB), XML nesting depth (64), total elements (100,000), attributes per element including `xmlns` declarations (128), items per feed (1,000), enclosures per item (64), HTML depth (64), and HTML nodes (20,000).
- A namespace name is resolved once, at its declaration, after its character references are decoded; an element or an attribute refers to that declaration and never reads the name again.
- At most 256 namespace declarations are in scope at one time. A feed with more is refused with `FeedError::LimitExceeded` and the limit `max_namespace_declarations`. This bound is fixed; it is not a field of `ParseLimits`.
- An element or an attribute whose namespace prefix is not declared, a prefix declared with an empty namespace name, and a declaration that XML forbids (`xml` bound to another namespace, `xmlns` bound, or a prefix or the default namespace bound to the namespace of `xml` or `xmlns`) are refused with `FeedError::InvalidXml`, as SimplePie's parser refuses them.

### HTML5 allowlist sanitisation and link validation

- `Sanitizer` parses untrusted HTML with `html5ever` (WHATWG HTML5), enforces an explicit safe HTML element allowlist and per-element attribute allowlist, and drops foreign-namespace subtrees (`<svg>`, `<math>`) and `<template>` contents unconditionally.
- HTML comments are stripped by default (`strip_comments = true`). When a caller explicitly opts into retaining comments, breakout sequences (`--`, `-->`, `--!>`, leading `>`, trailing `-`) are removed from comment bodies.
- Inline event handlers (`on*`) are stripped by default (`strip_all_event_handlers = true`), and unhandled URL-list or active attributes (`srcset`, `imagesrcset`, `ping`, `data`, `background`, `formaction`, `xlink:href`, `style`, `id`) are dropped by the attribute allowlist.
- URL attributes, `CONSTRUCT_IRI` feed/item links, and HTTP `Link` headers are validated against the safe scheme allowlist (`http`, `https`, `mailto`, `ftp`, `irc`, `news`, `nntp`, `feed`, `tel`) by default (`block_dangerous_url_schemes = true`); rejected links are omitted.
- Unrecognised Atom text construct types default to HTML-escaped text, binary Atom 1.0 `<content>` payloads are omitted from HTML display getters, unknown or binary Atom 0.3 constructs are HTML-escaped, and invalid Base64 constructs fail closed.

### SSRF, DNS rebinding, redirect, and size controls

- `FetchPolicy` allows only `https` (and `http` when `allow_http = true`), rejects credentials in URLs, and rejects blocked hostnames (`localhost`, `*.localhost`, `*.local`, `*.internal`).
- `SafeHttpFetcher` disables ambient HTTP proxies and validates every resolved IP address atomically inside a custom DNS resolver (`reqwest::dns::Resolve`) before opening a socket, preventing DNS-rebinding time-of-check/time-of-use bypasses.
- Blocked ranges cover IPv4 loopback, RFC 1918 private networks, link-local (`169.254.0.0/16`), CGNAT (`100.64.0.0/10`), multicast, broadcast, unspecified, documentation, benchmarking, and reserved ranges, plus IPv6 loopback (`::1`), unspecified (`::`), multicast (`ff00::/8`), ULA (`fc00::/7`), link-local (`fe80::/10`), site-local (`fec0::/10`), discard-only (`100::/64`), documentation (`2001:db8::/32`, `3fff::/20`), IETF protocol assignments (`2001::/23`, including Teredo and benchmarking), IPv4-mapped (`::ffff:0:0/96`), IPv4-compatible (`::/96`), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), and 6to4 (`2002::/16`) unconditionally.
- Automatic redirects are disabled. Every `301`/`302`/`303`/`307`/`308` hop is resolved and checked against `FetchPolicy`, capped at `max_redirects` (default 5).
- An absolute per-hop deadline (`timeout`, default 10s) and an overall deadline (`total_timeout`, default 15s) apply across both response headers and streamed body chunks, paired with a streaming byte cap (`max_response_bytes`, default 5 MiB).
- Autodiscovery bounds input size, resolved URL length, `rel` tokens per link, and aggregate extracted bytes, caps probed candidate URLs at `max_checked_feeds` (default 10), and classifies local vs remote anchors by comparing the resolved URL authority against the page authority.

### Cache isolation and memory safety

- Cache keys are schema-versioned and policy-scoped (hashing active SSRF, parsing, and sanitisation flags into the key prefix), cached final URLs are re-validated against `FetchPolicy` on reuse, and autodiscovery mappings are persisted only after the target feed parses cleanly.
- Both crates enforce `#![forbid(unsafe_code)]`, `clippy::unwrap_used = "deny"`, and `clippy::expect_used = "deny"`.
- Four `cargo-fuzz` targets under `fuzz/` (`parse_feed`, `sanitize_html`, `discover_html`, `parse_date`) with synthetic seed corpora are maintained in the repository and run during security verification (not on every pull-request CI job).

## What your application must still do

- **Insert sanitised HTML into an HTML body context only.** Never interpolate `item.content()` or `item.description()` unescaped into `<script>`, `<style>`, URL attributes, or unquoted HTML attributes.
- **Deploy a Content-Security-Policy (CSP).** Use a strict CSP header alongside sanitised feed markup as defence in depth.
- **Isolate the Laravel cache backend.** `FeedReader` treats the configured Laravel cache store as a trusted writer; do not allow untrusted users to write arbitrary cache entries under `FEED_PARSER_CACHE_PREFIX`.
- **Keep `block_private_ips = true` in production.** Set `allow_http = false` (`FEED_PARSER_ALLOW_HTTP=false`) if your application only fetches `https://` feeds.
- **Validate enclosure and media URLs before server-side fetching.** If your backend downloads enclosure files, thumbnails, or feed images, run those URLs through `FetchPolicy` as well.
- **Rate-limit user-submitted URLs.** Fetch untrusted feeds from rate-limited background jobs rather than synchronous web request handlers.
