# Threat model

This document describes the security boundaries, threats, and controls for `laravel-rust-feed-parser` (`security_sensitive = true`). A feed parser fetches arbitrary remote URLs, parses untrusted XML and HTML documents, caches parsed metadata, and returns HTML item content that applications render to end users.

## 1. Assets and security goals

- **Network isolation:** Remote feed fetching and HTML autodiscovery must not reach loopback, RFC 1918 private networks, link-local metadata endpoints (`169.254.169.254`, `fe80::/10`), CGNAT, multicast, or reserved address ranges, even across HTTP redirects or DNS rebinding.
- **Parser integrity and availability:** Malformed, deeply nested, entity-laden, or oversized XML and HTML inputs must never panic, trigger DTD/external entity expansion, overflow the stack, or allocate unbounded memory or time.
- **Browser execution integrity:** Sanitised item HTML must strip dangerous active markup, inline `on*` event handlers, and unsafe URL schemes (`javascript:`, `vbscript:`, `data:`) by default before the application inserts it into an HTML body context.
- **Cache safety:** Cached feeds and autodiscovery targets must stay isolated by hashed keys and never bypass active URL security policies when reloaded.

## 2. Trust boundaries and entry points

1. **Untrusted XML feed payloads** passed to `FeedParser::parse_bytes`, `FeedParser::parse_str`, or `FeedReader::parse_bytes` / `parse_str`, or received from remote HTTP servers. Payloads may contain invalid encodings, NUL bytes, malformed XML declarations, `<!DOCTYPE>` declarations, custom entities, deeply nested tags, huge attribute lists, or thousands of items.
2. **Untrusted HTML documents** passed to `Sanitizer::sanitize`, `discover_html_links`, or fetched during feed autodiscovery.
3. **Untrusted URLs and HTTP servers** passed to `FeedReader::fetch` and `FeedReader::fetch_many`. Attackers can control hostnames, DNS responses (including short-TTL rebinding records), HTTP redirect chains (`301`/`302`/`303`/`307`/`308`), response headers (`Content-Length`, `Content-Type`, `ETag`, `Last-Modified`), and slow or unbounded response streams.
4. **Cache backend entries** loaded via `laravel::cache` (or `FeedCache` implementations in the core crate), which hold serialised `CachedFeed` and `CachedDiscovery` payloads.
5. **Trusted application configuration** supplied through `FeedParserConfig`, `ParseLimits`, `FetchPolicy`, and `SanitizerConfig`. Configuration values are developer-controlled and validated before use.

## 3. Threats and mitigations

### T1. XML External Entities (XXE) and DTD entity expansion (Billion Laughs)

- **Risk:** XML parsers that load external DTDs or expand custom internal entity declarations allow local file disclosure, SSRF, or exponential memory amplification.
- **Mitigation:**
  - `laravel-rust-feed-parser-core` parses XML with `quick-xml` in a mode that ignores `<!DOCTYPE>` declarations completely and never loads external DTDs, network resources, or local files.
  - Standard XML and HTML4/XHTML named and numeric character references are resolved through a static, constant-time in-memory lookup table (`entities.rs`) with a single non-recursive pass. Unknown or custom entity declarations are never expanded.

### T2. Resource exhaustion and parser denial of service

- **Risk:** Adversarially crafted XML or HTML with extreme size, deep nesting, massive attribute counts, malformed multi-byte UTF-8 sequences, or huge item/enclosure lists can exhaust CPU, stack, or heap memory.
- **Mitigation:**
  - `ParseLimits` enforces conservative defaults on every untrusted input:
    - `max_document_bytes`: 5 MiB (raw input bytes before decoding)
    - `max_total_text_bytes`: 10 MiB (decoded text bytes)
    - `max_nesting_depth`: 64 XML levels
    - `max_elements`: 100,000 XML elements per document
    - `max_attributes_per_element`: 128 attributes per XML or HTML element
    - `max_items`: 1,000 items per feed
    - `max_enclosures_per_item`: 64 enclosures per item
    - `max_html_depth`: 64 HTML nesting levels
    - `max_html_nodes`: 20,000 HTML nodes per sanitisation or discovery pass
  - Core and adapter library crates enforce `#![forbid(unsafe_code)]`, `clippy::unwrap_used = "deny"`, and `clippy::expect_used = "deny"`.
  - Four `cargo-fuzz` targets under `fuzz/` (`parse_feed`, `sanitize_html`, `discover_html`, `parse_date`) with synthetic seed corpora verify panic-freedom across arbitrary byte streams (1.48M+ cumulative runs with zero crashes).

### T3. Cross-site scripting (XSS) via feed HTML content

- **Risk:** Untrusted RSS/Atom descriptions, titles, and `content:encoded` bodies can embed `<script>`, `<iframe>`, `<object>`, `<embed>`, `<form>`, `<style>`, inline `on*` event handlers, or `javascript:` / `vbscript:` / `data:` URLs.
- **Mitigation:**
  - `Sanitizer` parses HTML into a bounded DOM tree, strips configured dangerous tags (`script`, `style`, `iframe`, `object`, `embed`, `form`, `input`, `frame`, `frameset`, `base`, `meta`, `noscript`, `body`, `html`, `doctype`, `param`, `blink`, `font`, `marquee`), and discards subtree content for raw-text and embedded active elements.
  - By default (`strip_all_event_handlers = true`), every HTML attribute starting with `on` followed by an ASCII letter is stripped regardless of the base attribute list.
  - By default (`block_dangerous_url_schemes = true`), URL attributes (`href`, `src`, `action`, `cite`, `poster`, `longdesc`, `formaction`, `xlink:href`, `data`, `background`) are validated after stripping leading whitespace/control characters; schemes outside the safe allowlist (`http`, `https`, `mailto`, `ftp`, `irc`, `news`, `nntp`, `feed`, `tel`) are removed.
  - Plain-text constructs (`CONSTRUCT_TEXT`) are HTML-escaped; IRI constructs (`CONSTRUCT_IRI`) reject unsafe schemes and encode reserved characters.

### T4. Server-Side Request Forgery (SSRF), DNS rebinding, and redirect bypasses

- **Risk:** An attacker submits a feed URL pointing to `http://127.0.0.1/`, `http://169.254.169.254/latest/meta-data/`, an IPv6-mapped IPv4 address (`::ffff:127.0.0.1`), a NAT64/6to4/Teredo tunnel address, a public URL that redirects (`302`) to an internal service, or a domain whose DNS switches from a public IP to a private IP between validation and connection (DNS rebinding TOCTOU).
- **Mitigation:**
  - `FetchPolicy::validate_url` permits only `https` (and `http` when `allow_http = true`), rejects embedded userinfo credentials, rejects blocked hostnames (`localhost`, `*.localhost`, `*.local`, `*.internal`), and validates literal IP addresses.
  - `SafeHttpFetcher` disables ambient HTTP proxies (`.no_proxy()`) and installs `SafeDnsResolver` implementing `reqwest::dns::Resolve`. Every resolved IP address is checked atomically inside the transport resolver before a socket connects, eliminating DNS-rebinding TOCTOU windows. If any resolved address in the answer set is blocked, the connection fails closed.
  - Blocked IP ranges include IPv4 loopback, private (RFC 1918), link-local (`169.254.0.0/16`), CGNAT (`100.64.0.0/10`), broadcast, unspecified, multicast, documentation, benchmarking, and reserved ranges, plus IPv6 loopback, unspecified, ULA (`fc00::/7`), link-local (`fe80::/10`), multicast, IPv4-mapped (`::ffff:0:0/96`), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`), and Teredo (`2001::/32`).
  - Automatic redirects are disabled (`Policy::none()`). `SafeHttpFetcher` resolves and validates each redirect target against `FetchPolicy` before issuing the next request and caps hops at `max_redirects` (default: 5).

### T5. Slow responses, response bombs, and autodiscovery amplification

- **Risk:** A malicious server can trickle bytes indefinitely, advertise a small `Content-Length` while streaming gigabytes, or return an HTML page linking hundreds of bogus feed candidates.
- **Mitigation:**
  - `SafeHttpFetcher` enforces both a per-hop timeout (`timeout`, default: 10s) and an overall deadline across all redirects and body streaming (`total_timeout`, default: 15s).
  - Response size is checked against `max_response_bytes` (default: 5 MiB) both via the `Content-Length` header before reading and cumulatively on every streamed chunk, aborting immediately on overflow.
  - Autodiscovery caps probed candidate URLs at `max_checked_feeds` (default: 10) and validates every candidate URL through `FetchPolicy` before fetching.

### T6. Cache key collisions and cached redirect/discovery abuse

- **Risk:** Predictable or unescaped cache keys can collide across URLs, or a previously cached autodiscovery URL might violate a tightened `FetchPolicy`.
- **Mitigation:**
  - Cache keys hash the target URL with SHA-256 under a configured prefix (`<prefix>:feed:<sha256>`, `<prefix>:discovery:<sha256>`).
  - Cached autodiscovery target URLs are re-validated through `FetchPolicy::validate_url` before fetching.

### T7. Supply chain and memory safety

- **Mitigation:**
  - Pure-Rust dependencies only (no C XML or HTML parser bindings).
  - `cargo-deny` checks advisories, licences, bans, and crate sources on every pull request.

## 4. Residual risks and application responsibilities

- **HTML output context:** Sanitised feed HTML is safe for insertion into an HTML element body only. Never interpolate sanitised markup unescaped into `<script>`, `<style>`, URL attributes, or unquoted HTML attributes. Deploy a strict Content-Security-Policy (CSP) header as defence in depth.
- **Opt-in configuration relaxations:** Setting `block_private_ips = false` (for example in local testing against mock servers) disables SSRF IP blocking; keep `block_private_ips = true` in production. Set `allow_http = false` if your application only fetches `https://` feeds.
- **Application-level rate limiting:** `FeedReader` bounds single-request cost, redirects, and candidate probes, but applications accepting user-supplied URLs should still enforce per-user rate limits and background job queues.
- **Multi-feed concurrency:** `FeedReader::fetch_many` fetches feeds sequentially to stay predictable on memory and network sockets; callers fanning out across many feeds concurrently should bound concurrency explicitly.
