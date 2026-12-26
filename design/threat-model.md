# Threat model

This document describes the security boundaries, threats, and controls for `laravel-rust-feed-parser` (`security_sensitive = true`). A feed parser fetches arbitrary remote URLs, parses untrusted XML and HTML documents, caches parsed metadata, and returns HTML item content that applications render to end users.

## 1. Assets and security goals

- **Network isolation:** Remote feed fetching and HTML autodiscovery must not reach loopback, RFC 1918 private networks, link-local metadata endpoints (`169.254.169.254`, `fe80::/10`), CGNAT, multicast, or special-purpose/tunnelled IPv6 ranges, even across HTTP redirects or DNS rebinding.
- **Parser integrity and availability:** Malformed, deeply nested, entity-laden, multiplicative, or oversized XML and HTML inputs must never panic, trigger DTD/external entity expansion, overflow the stack, trigger quadratic CPU work, or allocate unbounded memory or time.
- **Browser execution integrity:** Sanitised item HTML must remain free of active markup, foreign namespaces (`svg`, `math`), `<template>` payloads, comment breakouts, inline `on*` event handlers, and unsafe URL schemes (`javascript:`, `vbscript:`, `data:`) even after browser HTML5 reparsing.
- **Link and cache safety:** Feed/item permalinks (from XML or HTTP `Link` headers) must reject executable URL schemes by default, and cached feeds/discovery targets must stay isolated by policy and never bypass active URL security policies on reuse.

## 2. Trust boundaries and entry points

1. **Untrusted XML feed payloads** passed to `FeedParser::parse_bytes`, `FeedParser::parse_str`, `FeedParser::parse_with_metadata`, or received from remote HTTP servers. Payloads may contain invalid encodings, NUL bytes, malformed XML declarations, `<!DOCTYPE>` declarations, custom entities, deeply nested tags, huge attribute lists (including `xmlns:*`), large inherited `xml:base`/`xml:lang` values, or thousands of items.
2. **Untrusted HTML documents** passed to `Sanitizer::sanitize`, `extract_html_links`, or fetched during feed autodiscovery.
3. **Untrusted URLs and HTTP servers** passed to `FeedReader::fetch` and `FeedReader::fetch_many`. Attackers can control hostnames, DNS responses (including short-TTL rebinding records), HTTP redirect chains (`301`/`302`/`303`/`307`/`308`), response headers (`Content-Length`, `Content-Type`, `Link`, `ETag`, `Last-Modified`), and slow trickling or unbounded response streams.
4. **Trusted Laravel cache backend** accessed via `laravel::cache` (or `FeedCache` in the core crate). Cache writers are trusted application components, while cached URLs and policy scopes are still validated on read so permissive and strict readers never cross-contaminate one another.
5. **Trusted application configuration** supplied through `FeedParserConfig`, `ParseLimits`, `FetchPolicy`, and `SanitizerConfig`. Configuration values are developer-controlled and validated before use.

## 3. Threats and mitigations

### T1. XML External Entities (XXE) and DTD entity expansion (Billion Laughs)

- **Risk:** XML parsers that load external DTDs or expand custom internal entity declarations allow local file disclosure, SSRF, or exponential memory amplification.
- **Mitigation:**
  - `laravel-rust-feed-parser-core` parses XML with `quick-xml` in a mode that ignores `<!DOCTYPE>` declarations completely and never loads external DTDs, network resources, or local files.
  - Standard XML and HTML4/XHTML named and numeric character references are resolved through a static, constant-time in-memory lookup table (`entities.rs`) in a single non-recursive pass.

### T2. Resource exhaustion, multiplicative growth, and parser denial of service

- **Risk:** Adversarially crafted XML or HTML with extreme size, deep nesting, massive `xmlns:*` or regular attribute lists, multiplicative inheritance (long `xml:base`/`xml:lang`, channel authors cloned across many items, parent media defaults cloned across many enclosures), huge HTML discovery link sets, or quadratic scanning patterns can exhaust CPU, stack, or heap memory.
- **Mitigation:**
  - `ParseLimits` enforces conservative defaults on every untrusted input:
    - `max_document_bytes`: 5 MiB (enforced before XML decoding, HTML sanitisation, and HTML discovery)
    - `max_total_text_bytes`: 10 MiB (enforced on XML tree text/attributes/inherited values, aggregate materialised `Feed`/`Item`/`Enclosure` bytes, sanitised HTML output, and extracted discovery URLs)
    - `max_nesting_depth`: 64 XML levels
    - `max_elements`: 100,000 XML elements per document
    - `max_attributes_per_element`: 128 attributes per XML or HTML element (including `xmlns` / `xmlns:*` declarations)
    - namespace declarations: at most 256 in scope at one time (a fixed bound, `max_namespace_declarations`); a namespace name is resolved once, at its declaration, and an element or an attribute refers to that declaration; a prefix that is not declared is refused
    - `max_items`: 1,000 items per feed
    - `max_enclosures_per_item`: 64 enclosures per item (honoured even when configured to `0`)
    - `max_html_depth`: 64 HTML nesting levels
    - `max_html_nodes`: 20,000 HTML nodes per sanitisation or discovery pass
  - HTML heuristic (`looks_like_html`) and wrapper stripping (`strip_html_body_wrappers`) run in strictly O(n) linear time.
  - Discovery caps resolved URLs to 4,096 bytes and `<head><link>` `rel` tokens to 16 per element.
  - Core and adapter library crates enforce `#![forbid(unsafe_code)]`, `clippy::unwrap_used = "deny"`, and `clippy::expect_used = "deny"`.
  - Four `cargo-fuzz` targets under `fuzz/` (`parse_feed`, `sanitize_html`, `discover_html`, `parse_date`) with synthetic seed corpora are maintained in the repo and executed during security verification (including semantic assertions and idempotence checks in `sanitize_html`; fuzz runs are performed offline/on-demand rather than on every PR CI job).

### T3. Cross-site scripting (XSS), mXSS, and unsafe links

- **Risk:** Untrusted RSS/Atom descriptions, titles, Atom unknown/binary constructs, `content:encoded` bodies, or feed permalinks can embed `<script>`, `<svg>`, `<math>`, `<template>`, `<link>`, `<iframe>`, `<object>`, `<embed>`, comment breakout sequences (`--!>`), inline `on*` event handlers, unhandled URL-list attributes (`srcset`), or `javascript:` / `vbscript:` / `data:` URLs.
- **Mitigation:**
  - `Sanitizer` parses untrusted HTML with `html5ever` (WHATWG HTML5 spec-compliant fragment parser) under an explicit safe HTML element allowlist and per-element attribute allowlist.
  - Foreign-namespace elements (`svg`, `math`), `<template>` contents, and active/rawtext/metadata subtrees are dropped completely.
  - HTML comments are stripped by default (`strip_comments = true`); when explicitly retained, comment bodies are stripped of `--`, leading `>`/`->`, and trailing `-` so browser reparsing cannot close comments early.
  - Every inline `on*` event-handler attribute is stripped (`strip_all_event_handlers = true`), and unhandled attributes (`srcset`, `imagesrcset`, `ping`, `data`, `background`, `formaction`, `xlink:href`, `style`, `id`) are excluded by the per-element allowlist.
  - URL attributes, `CONSTRUCT_IRI` XML links, and HTTP `Link` headers are validated against the safe scheme allowlist (`http`, `https`, `mailto`, `ftp`, `irc`, `news`, `nntp`, `feed`, `tel`) after stripping leading ASCII whitespace and control characters; rejected links are omitted.
  - Every displayable construct terminates in either HTML escaping or HTML5 sanitisation. Unrecognised Atom construct types default to HTML-escaped text, binary Atom 1.0 `<content>` payloads are omitted from HTML display getters, unknown or binary Atom 0.3 constructs are HTML-escaped, and invalid Base64 constructs fail closed.

### T4. Server-Side Request Forgery (SSRF), DNS rebinding, redirect bypasses, and local-only discovery

- **Risk:** An attacker submits a feed URL pointing to `http://127.0.0.1/`, `http://169.254.169.254/latest/meta-data/`, an IPv6 special-purpose or tunnelled address (`::ffff:0:0/96`, `64:ff9b::/96`, `2002::/16`, `2001::/23`, `3fff::/20`), a redirect to an internal service, a DNS-rebinding domain, or an HTML page with a cross-origin `<base href>` trying to escape local-only autodiscovery.
- **Mitigation:**
  - `FetchPolicy::validate_url` permits only `https` (and `http` when `allow_http = true`), rejects embedded userinfo credentials, rejects blocked hostnames (`localhost`, `*.localhost`, `*.local`, `*.internal`), and validates literal IP addresses.
  - `SafeHttpFetcher` disables ambient HTTP proxies (`.no_proxy()`) and installs `SafeDnsResolver` implementing `reqwest::dns::Resolve`. Every resolved IP address is checked atomically inside the transport resolver before a socket connects, eliminating DNS-rebinding TOCTOU windows. If any resolved address in the answer set is blocked, the connection fails closed.
  - Blocked IP ranges include IPv4 loopback, private (RFC 1918), link-local (`169.254.0.0/16`), CGNAT (`100.64.0.0/10`), broadcast, unspecified, multicast, documentation, benchmarking, and reserved ranges, plus IPv6 loopback (`::1`), unspecified (`::`), multicast (`ff00::/8`), ULA (`fc00::/7`), link-local (`fe80::/10`), site-local (`fec0::/10`), discard-only (`100::/64`), documentation (`2001:db8::/32`, `3fff::/20`), IETF protocol assignments (`2001::/23`, including Teredo and benchmarking), IPv4-mapped (`::ffff:0:0/96`), IPv4-compatible (`::/96`), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), and 6to4 (`2002::/16`) unconditionally.
  - Automatic redirects are disabled (`Policy::none()`). `SafeHttpFetcher` resolves and validates each redirect target against `FetchPolicy` before issuing the next request and caps hops at `max_redirects` (default: 5).
  - HTML autodiscovery classifies local vs remote anchors by comparing the resolved URL authority against the page authority, preventing cross-origin `<base href>` elements from escaping `LOCATOR_LOCAL_*` policies.

### T5. Slow responses, response bombs, and autodiscovery amplification

- **Risk:** A malicious server can trickle bytes slowly to bypass per-read timeouts, omit `Content-Length` while streaming gigabytes, or return an HTML page linking hundreds of bogus feed candidates.
- **Mitigation:**
  - `SafeHttpFetcher` enforces an absolute per-hop deadline (`timeout`, default: 10s) and an overall deadline (`total_timeout`, default: 15s) across both response headers and every streamed body chunk using `tokio::time::timeout_at`.
  - Response size is checked against `max_response_bytes` (default: 5 MiB) both via `Content-Length` before reading and cumulatively on every streamed chunk, aborting immediately on overflow.
  - Autodiscovery caps probed candidate URLs at `max_checked_feeds` (default: 10) and validates every candidate URL through `FetchPolicy` before fetching.

### T6. Cache policy isolation and discovery pinning

- **Risk:** A permissive reader can cache a feed whose destination violates a stricter reader's policy, or an invalid feed candidate can be pinned in the autodiscovery cache for days.
- **Mitigation:**
  - Cache keys include a schema version (`v1`) and a SHA-256 fingerprint of active SSRF, parsing, and sanitisation policy flags (`<prefix>:<policy_fp>:feed:<sha256>`), preventing cross-policy sharing.
  - Cached `feed_url` and `permanent_url` destinations are re-validated against `FetchPolicy` before reuse.
  - Autodiscovery mappings are persisted only after the discovered feed parses cleanly; if a previously cached discovery target later fails fetch or parse, the reader retries discovery from the original page URL.

### T7. Supply chain and memory safety

- **Mitigation:**
  - Pure-Rust dependencies only (no C XML or HTML parser bindings).
  - `cargo-deny` checks advisories, licences, bans, and crate sources on every pull request.

## 4. Residual risks and application responsibilities

- **HTML output context:** Sanitised feed HTML is safe for insertion into an HTML element body only. Never interpolate sanitised markup unescaped into `<script>`, `<style>`, URL attributes, or unquoted HTML attributes. Deploy a strict Content-Security-Policy (CSP) header as defence in depth.
- **Trusted cache backend:** `FeedReader` trusts entries stored in the configured Laravel cache store; applications must isolate untrusted writers from the cache prefix.
- **Opt-in configuration relaxations:** Setting `block_private_ips = false` (for example in local testing against mock servers) disables SSRF IP blocking; keep `block_private_ips = true` in production. Set `allow_http = false` if your application only fetches `https://` feeds.
- **Application-level rate limiting:** `FeedReader` bounds single-request cost, redirects, and candidate probes, but applications accepting user-supplied URLs should still enforce per-user rate limits and background job queues.
- **Downstream compression features:** The locked dependency graph does not enable automatic HTTP decompression codecs; downstream applications that enable `reqwest` gzip/brotli/deflate Cargo features in their own workspace should be aware that streaming caps apply to decoded bytes received from the transport.
