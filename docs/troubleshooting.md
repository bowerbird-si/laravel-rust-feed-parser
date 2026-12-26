# Troubleshooting

Diagnose and fix common `FeedError` variants, autodiscovery failures, SSRF blocks, encoding issues, and test setup errors.

## `FeedError::BlockedUrl` when fetching a local or test server

- **Symptom:** `reader.fetch("http://127.0.0.1:8080/feed.xml")` or `reader.fetch("http://localhost/rss")` returns `Err(FeedError::BlockedUrl(...))`.
- **Cause:** `block_private_ips` is `true` by default and blocks `localhost`, `*.localhost`, `*.local`, `*.internal`, loopback (`127.0.0.0/8`, `::1`), private RFC 1918 networks, link-local ranges, and tunnelled IPv6 equivalents—both before DNS and after DNS resolution.
- **Fix:** In tests, prefer `laravel::http::client::fake()` with a synthetic hostname such as `https://example.com/feed.xml` (see [Cookbook](cookbook.md#test-feed-handlers-with-laravelhttpclientfake)). If you intentionally run against a local TCP fixture server, set `cfg.block_private_ips = false` only in that test. Never disable `block_private_ips` in production when accepting untrusted URLs.

## `FeedError::TooManyRedirects` or unexpected `BlockedUrl` after redirect

- **Symptom:** A public feed URL fails with `FeedError::TooManyRedirects { max_redirects: 5 }` or `FeedError::BlockedUrl` pointing at a different host than you passed in.
- **Cause:** `SafeHttpFetcher` disables automatic redirects and validates every `Location` hop against `FetchPolicy`. A redirect loop, chain longer than `max_redirects`, or redirect to a private IP or unsupported scheme (`file://`, `ftp://`, or `http://` when `allow_http = false`) is rejected.
- **Fix:** Inspect the remote server's redirect chain. If a legitimate feed needs more than 5 hops, increase `FEED_PARSER_MAX_REDIRECTS` slightly (for example to `8`), keeping it bounded.

## `FeedError::LimitExceeded` on a large feed

- **Symptom:** Parsing or fetching returns `Err(FeedError::LimitExceeded { limit, detail })` with `limit` equal to `max_response_bytes`, `max_document_bytes`, `max_total_text_bytes`, `max_nesting_depth`, `max_elements`, `max_attributes_per_element`, `max_items`, or `max_namespace_declarations` (more than 256 namespace declarations in scope at one time; a fixed bound that is not a field of `ParseLimits`).
- **Cause:** The feed exceeded one of the default safety ceilings in `FeedParserConfig` or `ParseLimits`.
- **Fix:** Check `limit` and `detail` in the error. If you trust the specific source and legitimately need a larger ceiling (for example a 10 MiB archive feed), raise both `max_response_bytes` and `limits.max_document_bytes` for that reader rather than globally.

## `FeedError::FeedNotFound` on a valid feed URL

- **Symptom:** `reader.fetch(url)` returns `Err(FeedError::FeedNotFound)` even though the URL serves RSS or Atom XML.
- **Cause:** The server sent a non-feed `Content-Type` (such as `text/plain` or `application/octet-stream`) and the body did not match XML/RSS/Atom sniffing signatures, or the URL returned HTML with no discoverable feed links within `max_checked_feeds`.
- **Fix:** If you know the URL is a feed and not an HTML page, set `cfg.force_feed = true` (`FEED_PARSER_FORCE_FEED=true`) to bypass content-type sniffing and autodiscovery. If autodiscovery stopped early on a page with many links, inspect the page's `<link rel="alternate">` tags or raise `FEED_PARSER_MAX_CHECKED_FEEDS`.

## `FeedError::NotAFeed` or `FeedError::InvalidXml`

- **Symptom:** `FeedParser::parse_bytes` returns `Err(FeedError::NotAFeed)` or `Err(FeedError::InvalidXml(...))`.
- **Cause:** `NotAFeed` means the bytes parsed as well-formed XML, but the root element is not an RSS (`<rss>`, `<rdf:RDF>`) or Atom (`<feed>`) document (for example an XHTML error page). `InvalidXml` means the XML had unclosed tags, invalid syntax, mismatched end tags, an element or an attribute with a namespace prefix that is not declared, a prefix declared with an empty namespace name, or a declaration that XML forbids (such as `xml` bound to another namespace). SimplePie's parser refuses these documents too. A namespace name may be written with character references: `http://www.w3.org/2005&#47;Atom` is the namespace of Atom.
- **Fix:** Log the HTTP status code and first bytes of the response to verify the upstream host did not return an HTML error page or rate-limit banner.

## `FeedError::Encoding` on legacy character sets

- **Symptom:** `FeedParser::parse_bytes` returns `Err(FeedError::Encoding(...))`.
- **Cause:** The feed declared an unknown encoding name or contained invalid byte sequences for its declared charset.
- **Fix:** If you know the actual encoding of a mislabelled feed, override detection with `ParserConfig::new().input_encoding("windows-1252")` (matching `SimplePie::set_input_encoding()`).

## `FeedError::Timeout` during remote fetch

- **Symptom:** `reader.fetch(url)` returns `Err(FeedError::Timeout(...))`.
- **Cause:** Either a single HTTP hop exceeded `FEED_PARSER_TIMEOUT` (default 10s) or the combined redirect chain and body stream exceeded `FEED_PARSER_TOTAL_TIMEOUT` (default 15s).
- **Fix:** Ensure `FEED_PARSER_TOTAL_TIMEOUT` is greater than or equal to `FEED_PARSER_TIMEOUT`, and fetch feeds from a background job queue rather than inside an interactive HTTP request handler.

## Stale results during development

- **Symptom:** Editing a local fixture or upstream feed does not show changes immediately in `FeedReader::fetch`.
- **Cause:** Caching is enabled by default for 3600 seconds (`FEED_PARSER_CACHE_DURATION`) and autodiscovery mappings are cached for 7 days (`FEED_PARSER_AUTODISCOVERY_CACHE_DURATION`).
- **Fix:** Set `FEED_PARSER_CACHE_ENABLED=false` during local testing or shorten `FEED_PARSER_CACHE_DURATION`.
