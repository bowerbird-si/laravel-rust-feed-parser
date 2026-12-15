//! Security, resource-limit, XSS-hardening, SSRF, and cache tests for the core crate.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use laravel_rust_feed_parser_core::constants::CONSTRUCT_HTML;
use laravel_rust_feed_parser_core::{
    FeedCache, FeedError, FeedParser, FetchPolicy, MemoryFeedCache, ParseLimits, ParserConfig, Sanitizer,
    SanitizerConfig, cache_key, is_blocked_hostname, is_blocked_ip,
};

#[test]
fn rejects_xml_doctype_xxe_and_billion_laughs_without_expanding() {
    let xxe = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE rss [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
  <!ENTITY lol "lol">
  <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;">
]>
<rss version="2.0"><channel><title>&xxe; &lol2;</title><item><title>Safe</title></item></channel></rss>"#;

    let feed = FeedParser::new()
        .parse_str(xxe)
        .expect("parses safely without expanding");
    let title = feed.title().expect("title");
    assert!(!title.contains("root:"), "external entity must never expand");
    assert!(!title.contains("lollol"), "DTD entity must never expand");
}

#[test]
fn enforces_document_size_nesting_attributes_and_item_limits() {
    let limits = ParseLimits::new().max_document_bytes(64);
    let parser = FeedParser::with_config(ParserConfig::new().limits(limits));
    let big = format!(
        "<rss version=\"2.0\"><channel><title>{}</title></channel></rss>",
        "a".repeat(200)
    );
    assert!(matches!(
        parser.parse_str(&big),
        Err(FeedError::LimitExceeded {
            limit: "max_document_bytes",
            ..
        })
    ));

    // Nesting depth
    let limits = ParseLimits::new().max_nesting_depth(6);
    let parser = FeedParser::with_config(ParserConfig::new().limits(limits));
    let deep = "<rss version=\"2.0\"><a><b><c><d><e><f><g/></f></e></d></c></b></a></rss>";
    assert!(matches!(
        parser.parse_str(deep),
        Err(FeedError::LimitExceeded {
            limit: "max_nesting_depth",
            ..
        })
    ));

    // Attribute count
    let limits = ParseLimits::new().max_attributes_per_element(3);
    let parser = FeedParser::with_config(ParserConfig::new().limits(limits));
    let many_attrs = r#"<rss version="2.0" a="1" b="2" c="3" d="4"><channel/></rss>"#;
    assert!(matches!(
        parser.parse_str(many_attrs),
        Err(FeedError::LimitExceeded {
            limit: "max_attributes_per_element",
            ..
        })
    ));

    // Item count
    let limits = ParseLimits::new().max_items(2);
    let parser = FeedParser::with_config(ParserConfig::new().limits(limits));
    let many_items = "<rss version=\"2.0\"><channel><item><title>1</title></item><item><title>2</title></item><item><title>3</title></item></channel></rss>";
    assert!(matches!(
        parser.parse_str(many_items),
        Err(FeedError::LimitExceeded {
            limit: "max_items",
            ..
        })
    ));
}

#[test]
fn sanitizer_strips_all_event_handlers_and_dangerous_url_schemes() {
    let san = Sanitizer::new(SanitizerConfig::new(), ParseLimits::default());
    let dirty = r#"<a href="javascript:alert(1)" onload="evil()" onfocusin="x()">Click</a><img src="vbscript:msgbox(1)" onanimationstart="y()"><a href="data:text/html,<script>alert(1)</script>">Data</a>"#;
    let clean = san.sanitize(dirty, CONSTRUCT_HTML, "https://example.com/");
    assert!(!clean.contains("javascript:"), "cleaned: {clean}");
    assert!(!clean.contains("vbscript:"), "cleaned: {clean}");
    assert!(!clean.contains("data:"), "cleaned: {clean}");
    assert!(!clean.contains("onload"), "cleaned: {clean}");
    assert!(!clean.contains("onfocusin"), "cleaned: {clean}");
    assert!(!clean.contains("onanimationstart"), "cleaned: {clean}");
    assert!(clean.contains("Click"));
}

#[test]
fn ssrf_policy_blocks_private_loopback_link_local_and_mapped_ips() {
    let policy = FetchPolicy::new();

    // Disallowed URLs
    for bad in [
        "file:///etc/passwd",
        "ftp://example.com/feed.xml",
        "http://user:pass@example.com/feed.xml",
        "http://localhost/feed.xml",
        "http://sub.localhost/feed.xml",
        "http://printer.local/feed.xml",
        "http://service.internal/feed.xml",
        "http://127.0.0.1/feed.xml",
        "http://10.0.0.1/feed.xml",
        "http://172.16.0.1/feed.xml",
        "http://192.168.1.1/feed.xml",
        "http://169.254.169.254/latest/meta-data/",
        "http://100.64.0.1/feed.xml",
        "http://0.0.0.0/feed.xml",
        "http://[::1]/feed.xml",
        "http://[fe80::1]/feed.xml",
        "http://[fc00::1]/feed.xml",
        "http://[::ffff:127.0.0.1]/feed.xml",
        "http://[::ffff:169.254.169.254]/feed.xml",
    ] {
        assert!(
            matches!(policy.validate_url(bad), Err(FeedError::BlockedUrl(_))),
            "expected {bad} to be blocked"
        );
    }

    // Allowed public URLs
    assert!(policy.validate_url("https://example.com/feed.xml").is_ok());
    assert!(policy.validate_url("http://93.184.216.34/feed.xml").is_ok());

    // Resolved IP checks including NAT64, 6to4, Teredo, documentation
    assert!(is_blocked_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))));
    assert!(is_blocked_ip(IpAddr::V6(
        "64:ff9b::127.0.0.1".parse::<Ipv6Addr>().unwrap()
    )));
    assert!(is_blocked_ip(IpAddr::V6(
        "2002:0a00:0001::1".parse::<Ipv6Addr>().unwrap()
    )));
    assert!(is_blocked_ip(IpAddr::V6(
        "2001:db8::1".parse::<Ipv6Addr>().unwrap()
    )));
    assert!(!is_blocked_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))));
    assert!(!is_blocked_ip(IpAddr::V6(
        "2606:2800:220:1:248:1893:25c8:1946".parse::<Ipv6Addr>().unwrap()
    )));

    // Resolved slice check fails closed if empty or contains any blocked IP
    assert!(policy.validate_resolved_addrs(&[]).is_err());
    let mixed = [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), 443),
    ];
    assert!(policy.validate_resolved_addrs(&mixed).is_err());
    assert!(is_blocked_hostname("localhost."));
    assert!(!is_blocked_hostname("example.com"));
}

#[test]
fn memory_feed_cache_round_trips_and_deletes() {
    let cache = MemoryFeedCache::new();
    let key = cache_key("feed", "https://example.com/rss.xml");
    assert!(key.starts_with("feed:"));
    assert_eq!(key.len(), "feed:".len() + 64);

    assert_eq!(cache.get(&key).unwrap(), None);
    cache.set(&key, b"payload", Duration::from_secs(60)).unwrap();
    assert_eq!(cache.get(&key).unwrap(), Some(b"payload".to_vec()));
    cache.delete(&key).unwrap();
    assert_eq!(cache.get(&key).unwrap(), None);
}

#[test]
fn fuzz_regression_inputs_do_not_panic() {
    let parser = FeedParser::new();

    // Non-ASCII bytes inside a malformed XML declaration must not slice mid-character.
    let xml_decl_crash = b"<?xml\"0ia/teDF xmlns:rRDF<ee*><\xef\xbb\xbff/chanem></rdf:RDF>D?>w";
    let _ = parser.parse_bytes(xml_decl_crash);

    // Escaped multi-byte UTF-8 character in RFC 2822 date input must not slice mid-character.
    assert_eq!(
        laravel_rust_feed_parser_core::parse_date("Tu0\\\u{03c4}0:30\\03 30\\03 0"),
        None
    );

    // Multi-byte UTF-8 right after '<' inside <script> rawtext must not slice mid-character.
    let san = Sanitizer::default();
    let cleaned = san.sanitize("<script><\u{1f680}</script><p>ok</p>", CONSTRUCT_HTML, "");
    assert_eq!(cleaned, "<p>ok</p>");

    // Deeply colon-delimited iTunes duration must saturate instead of overflowing.
    let duration_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:itunes="http://www.itunes.com/dtds/podcast-1.0.dtd">
  <channel>
    <title>Podcast</title>
    <item>
      <title>Long</title>
      <enclosure url="https://example.com/a.mp3" type="audio/mpeg" length="12"/>
      <itunes:duration>1:1:1:1:1:1:1:1:1:1:1:1:1:1</itunes:duration>
    </item>
  </channel>
</rss>"#;
    let feed = parser.parse_str(duration_xml).unwrap();
    assert_eq!(feed.items.len(), 1);
}

#[test]
fn atom_unknown_and_binary_constructs_never_expose_raw_markup() {
    let parser = FeedParser::new();

    // Atom 1.0 unrecognized type and binary image/png base64 payload
    let atom10 = r#"<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title type="custom-unknown">&lt;img src=x onerror=alert(1)&gt;</title>
  <entry>
    <id>urn:example:atom10-unknown</id>
    <title type="weird">&lt;script&gt;alert(1)&lt;/script&gt;</title>
    <summary type="bogus">&lt;img src=x onerror=alert(1)&gt;</summary>
    <content type="image/png">PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==</content>
  </entry>
  <entry>
    <id>urn:example:atom10-invalid-b64</id>
    <title>Binary Bad</title>
    <content type="application/octet-stream">&lt;script&gt;alert(2)&lt;/script&gt;</content>
  </entry>
</feed>"#;

    let feed = parser.parse_str(atom10).unwrap();
    let e0 = &feed.items()[0];
    assert!(
        !e0.title().unwrap_or_default().contains("<script"),
        "title must be escaped: {:?}",
        e0.title()
    );
    assert!(
        !e0.description().unwrap_or_default().contains("<img"),
        "summary must be escaped: {:?}",
        e0.description()
    );
    assert!(
        !e0.content().unwrap_or_default().contains("<script"),
        "binary Atom content must never leak raw script: {:?}",
        e0.content()
    );
    let e1 = &feed.items()[1];
    assert!(e1.content().is_none(), "binary Atom content must be omitted");
    assert!(e1.description().is_none());

    // Atom 0.3 mode="base64" with unknown type and invalid base64
    let atom03 = r#"<?xml version="1.0" encoding="UTF-8"?>
<feed version="0.3" xmlns="http://purl.org/atom/ns#">
  <title>Atom 0.3</title>
  <entry>
    <id>urn:example:atom03-b64</id>
    <title>Test</title>
    <content type="application/x-unknown" mode="base64">PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==</content>
  </entry>
  <entry>
    <id>urn:example:atom03-bad-b64</id>
    <title>Bad B64</title>
    <content type="text/html" mode="base64">&lt;script&gt;alert(1)&lt;/script&gt;</content>
  </entry>
</feed>"#;
    let feed03 = parser.parse_str(atom03).unwrap();
    assert!(
        !feed03.items()[0]
            .content()
            .unwrap_or_default()
            .contains("<script"),
        "Atom 0.3 unknown base64 type must escape output"
    );
    assert!(
        feed03.items()[1].content().is_none(),
        "invalid base64 must fail closed instead of returning raw payload"
    );

    // Direct Sanitizer call with CONSTRUCT_NONE or CONSTRUCT_BASE64 alone
    let san = Sanitizer::default();
    let none_out = san.sanitize(
        "<script>alert(1)</script>",
        laravel_rust_feed_parser_core::constants::CONSTRUCT_NONE,
        "",
    );
    assert!(!none_out.contains("<script"));
    let b64_only = san.sanitize(
        "PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==",
        laravel_rust_feed_parser_core::constants::CONSTRUCT_BASE64,
        "",
    );
    assert!(!b64_only.contains("<script"));
    let bad_b64 = san.sanitize(
        "<script>not-base64</script>",
        laravel_rust_feed_parser_core::constants::CONSTRUCT_BASE64 | CONSTRUCT_HTML,
        "",
    );
    assert!(bad_b64.is_empty());
}

#[test]
fn sanitizer_blocks_mxss_comments_foreign_namespaces_and_is_idempotent() {
    let san = Sanitizer::default();
    let payloads = [
        "<!-- --!><img src=x onerror=alert(1)> -->",
        "<!--><script>alert(1)</script>-->",
        "<svg><script>alert(1)</script><a xlink:href=\"javascript:alert(1)\">x</a></svg>",
        "<math><mtext><table><mglyph><style><!--</style><img src=x onerror=alert(1)>",
        "<template><script>alert(1)</script></template>",
        "<link rel=\"stylesheet\" href=\"https://evil.example/a.css\">",
        "<img src=\"https://example.com/a.png\" srcset=\"javascript:alert(1) 1x\" data=\"javascript:alert(1)\" background=\"javascript:alert(1)\">",
        "<p><a href=\"javascript:alert(1)\" ping=\"https://evil.example/p\">click</a></p>",
    ];

    for payload in payloads {
        let once = san.sanitize(payload, CONSTRUCT_HTML, "https://example.com/");
        let twice = san.sanitize(&once, CONSTRUCT_HTML, "https://example.com/");
        assert_eq!(once, twice, "sanitizer must be idempotent for: {payload}");
        let lower = once.to_ascii_lowercase();
        assert!(!lower.contains("<script"), "script survived in {once}");
        assert!(!lower.contains("<svg"), "svg survived in {once}");
        assert!(!lower.contains("<math"), "math survived in {once}");
        assert!(!lower.contains("<template"), "template survived in {once}");
        assert!(!lower.contains("<link"), "link survived in {once}");
        assert!(!lower.contains("onerror"), "onerror survived in {once}");
        assert!(!lower.contains("javascript:"), "javascript: survived in {once}");
        assert!(!lower.contains("srcset"), "srcset survived in {once}");
        assert!(!lower.contains("ping="), "ping survived in {once}");
        assert!(
            !lower.contains("<!--"),
            "comments must be stripped by default in {once}"
        );
    }

    // Even when strip_comments(false) is opted into, comment breakout sequences (including
    // post-serialization patterns like `<!-- -</source>->`) cannot close comments early.
    let allow_comments = Sanitizer::new(
        SanitizerConfig::new().strip_comments(false),
        ParseLimits::default(),
    );
    let breakout = allow_comments.sanitize(
        "<p>hi<!-- --!><img src=x onerror=alert(1)>--></p>",
        CONSTRUCT_HTML,
        "https://example.com/",
    );
    assert!(!breakout.to_ascii_lowercase().contains("onerror"));

    let intact_comment = allow_comments.sanitize(
        "<p>hi<!-- -</source>-> <img src=x onerror=alert(1)> --></p>",
        CONSTRUCT_HTML,
        "https://example.com/",
    );
    assert_eq!(intact_comment.matches("<!--").count(), 1);
    assert_eq!(intact_comment.matches("-->").count(), 1);
    assert_eq!(
        allow_comments.sanitize(&intact_comment, CONSTRUCT_HTML, "https://example.com/"),
        intact_comment
    );
}

#[test]
fn permalinks_and_http_link_headers_reject_executable_schemes() {
    let san = Sanitizer::default();
    assert_eq!(
        san.sanitize(
            "javascript:alert(1)",
            laravel_rust_feed_parser_core::constants::CONSTRUCT_IRI,
            "https://example.com/"
        ),
        ""
    );
    assert_eq!(
        san.sanitize(
            "vbscript:msgbox(1)",
            laravel_rust_feed_parser_core::constants::CONSTRUCT_IRI,
            "https://example.com/"
        ),
        ""
    );

    let rss = r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:media="http://search.yahoo.com/mrss/">
  <channel>
    <title>Links</title>
    <link>javascript:alert(1)</link>
    <image>
      <url>javascript:alert(9)</url>
      <link>javascript:alert(10)</link>
    </image>
    <item>
      <title>Post</title>
      <link>javascript:alert(2)</link>
      <enclosure url="javascript:alert(4)" type="audio/mpeg" length="10"/>
      <media:content url="javascript:alert(5)" type="video/mp4"/>
    </item>
  </channel>
</rss>"#;

    let mut meta = laravel_rust_feed_parser_core::FeedMetadata::default();
    meta.feed_url = Some("https://example.com/feed.xml".to_owned());
    meta.headers.insert(
        "link".to_owned(),
        "<javascript:alert(3)>; rel=\"alternate\", <https://example.com/safe>; rel=\"self\"".to_owned(),
    );

    let feed = FeedParser::new()
        .parse_with_metadata(rss.as_bytes(), meta)
        .unwrap();
    assert_eq!(feed.permalink(), None);
    assert_eq!(feed.image_url(), None);
    assert_eq!(feed.image_link(), None);
    assert_eq!(feed.link(0, "self"), Some("https://example.com/safe"));
    assert_eq!(feed.items()[0].permalink(), None);
    assert!(
        feed.items()[0].enclosures().is_empty(),
        "rejected enclosure URLs must be omitted, not kept as Some(\"\")"
    );
}

#[test]
fn multiplicative_model_growth_xmlns_attrs_zero_enclosures_and_discovery_bounds() {
    // 1. Multiplicative author cloning across many items exceeds a small max_total_text_bytes budget
    let big_author = "A".repeat(400);
    let mut items_xml = String::new();
    for i in 0..20 {
        items_xml.push_str(&format!("<entry><id>u:{i}</id><title>t{i}</title></entry>"));
    }
    let atom = format!(
        r#"<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><title>T</title><author><name>{big_author}</name></author>{items_xml}</feed>"#
    );
    let mut limits = ParseLimits::default();
    limits.max_total_text_bytes = 4_000;
    let parser = FeedParser::with_config(ParserConfig::new().limits(limits));
    let err = parser.parse_str(&atom).unwrap_err();
    assert!(matches!(
        err,
        FeedError::LimitExceeded {
            limit: "max_total_text_bytes",
            ..
        }
    ));

    // 2. xmlns:* declarations are counted against max_attributes_per_element
    let mut xmlns_attrs = String::new();
    for i in 0..10 {
        xmlns_attrs.push_str(&format!(" xmlns:n{i}=\"https://example.com/ns/{i}\""));
    }
    let xmlns_xml = format!(
        r#"<?xml version="1.0"?><rss version="2.0"{xmlns_attrs}><channel><title>T</title></channel></rss>"#
    );
    let small_attr_parser =
        FeedParser::with_config(ParserConfig::new().limits(ParseLimits::new().max_attributes_per_element(5)));
    let err = small_attr_parser.parse_str(&xmlns_xml).unwrap_err();
    assert!(matches!(
        err,
        FeedError::LimitExceeded {
            limit: "max_attributes_per_element",
            ..
        }
    ));

    // 3. max_enclosures_per_item = 0 suppresses synthetic parent-only enclosures
    let media_xml = r#"<?xml version="1.0"?>
<rss version="2.0" xmlns:media="http://search.yahoo.com/mrss/">
  <channel>
    <title>Media</title>
    <item>
      <title>Ep</title>
      <media:title>Clip</media:title>
    </item>
  </channel>
</rss>"#;
    let mut zero_enc_limits = ParseLimits::default();
    zero_enc_limits.max_enclosures_per_item = 0;
    let feed = FeedParser::with_config(ParserConfig::new().limits(zero_enc_limits))
        .parse_str(media_xml)
        .unwrap();
    assert!(feed.items()[0].enclosures().is_empty());

    // 4. HTML discovery bounds rel tokens, URL lengths, and total bytes
    let many_rels = (0..100).map(|i| format!("r{i}")).collect::<Vec<_>>().join(" ");
    let html = format!(r#"<html><head><link rel="{many_rels}" href="/feed.xml"></head><body></body></html>"#);
    let disc = laravel_rust_feed_parser_core::extract_html_links(
        "https://example.com/",
        &html,
        &ParseLimits::default(),
    );
    assert!(disc.head_rel_links.len() <= 16);

    // 5. Quadratic-pattern malformed HTML completes swiftly in linear time
    let san = Sanitizer::default();
    let malformed = "</a".repeat(20_000) + &"<html ".repeat(20_000);
    let _ = san.sanitize(
        &malformed,
        laravel_rust_feed_parser_core::constants::CONSTRUCT_MAYBE_HTML,
        "https://example.com/",
    );
}

#[test]
fn ssrf_ipv6_special_purpose_prefixes_blocked_unconditionally() {
    let policy = FetchPolicy::new();
    let blocked_v6 = [
        "::1",
        "::",
        "::ffff:93.184.216.34",
        "::93.184.216.34",
        "64:ff9b::93.184.216.34",
        "64:ff9b:1::1",
        "2002:5db8:d822::1",
        "2001:0000:4136:e378:8000:63bf:a247:27dd",
        "2001:2::1",
        "2001:10::1",
        "2001:db8::1",
        "3fff::1",
        "100::1",
        "fc00::1",
        "fd12:3456::1",
        "fe80::1",
        "fec0::1",
        "ff02::1",
    ];
    for ip_str in blocked_v6 {
        let ip: IpAddr = ip_str.parse().expect("valid ipv6");
        assert!(
            policy
                .validate_resolved_addrs(&[SocketAddr::new(ip, 443)])
                .is_err(),
            "expected IPv6 {ip_str} to be blocked"
        );
        let url = format!("https://[{ip_str}]/feed.xml");
        assert!(
            policy.validate_url(&url).is_err(),
            "expected URL {url} to be blocked"
        );
    }

    let public_v6: IpAddr = "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap();
    assert!(
        policy
            .validate_resolved_addrs(&[SocketAddr::new(public_v6, 443)])
            .is_ok()
    );
}

#[test]
fn parse_with_metadata_uses_http_content_type_charset_for_xml() {
    // KOI8-R bytes for "Привет" (differs completely from ISO-8859-1 fallback):
    let mut raw = b"<?xml version=\"1.0\"?><rss version=\"2.0\"><channel><title>".to_vec();
    raw.extend_from_slice(&[0xF0, 0xD2, 0xC9, 0xD7, 0xC5, 0xD4]);
    raw.extend_from_slice(b"</title></channel></rss>");

    // 1. Without HTTP charset header, falls back to ISO-8859-1 (not Russian Cyrillic)
    let without_header = FeedParser::new().parse_bytes(&raw).unwrap();
    assert_ne!(without_header.title(), Some("Привет"));

    // 2. With HTTP Content-Type charset=KOI8-R (including a quoted parameter containing a decoy `; charset=`),
    // decodes accurately as KOI8-R
    let mut meta = laravel_rust_feed_parser_core::FeedMetadata::default();
    meta.headers.insert(
        "content-type".to_owned(),
        "application/rss+xml; note=\"decoy; charset=ISO-8859-1\"; charset=\"KOI8-R\"".to_owned(),
    );
    let feed = FeedParser::new()
        .parse_with_metadata(&raw, meta)
        .expect("parses using HTTP KOI8-R charset");
    assert_eq!(feed.title(), Some("Привет"));
    assert_eq!(feed.encoding(), "KOI8-R");
}

#[test]
fn single_item_enclosure_expansion_is_rejected_before_cloning_and_unicode_iri_normalizes() {
    // Single item with large inherited media metadata + many enclosures exceeds small budget before cloning
    let big_desc = "M".repeat(600);
    let mut encs = String::new();
    for i in 0..20 {
        encs.push_str(&format!(
            "<enclosure url=\"https://example.com/f{i}.mp3\" type=\"audio/mpeg\" length=\"1\"/>"
        ));
    }
    let rss = format!(
        r#"<?xml version="1.0"?><rss version="2.0" xmlns:media="http://search.yahoo.com/mrss/">
        <channel><title>T</title><media:description>{big_desc}</media:description>
        <item><title>Single</title>{encs}</item></channel></rss>"#
    );
    let mut limits = ParseLimits::default();
    limits.max_total_text_bytes = 3_000;
    let err = FeedParser::with_config(ParserConfig::new().limits(limits))
        .parse_str(&rss)
        .unwrap_err();
    assert!(matches!(
        err,
        FeedError::LimitExceeded {
            limit: "max_total_text_bytes",
            ..
        }
    ));

    // Unicode IRI host + path normalizes via RFC 3986 / WHATWG ASCII encoding
    let resolved = laravel_rust_feed_parser_core::absolutize_url(
        "caf\u{00e9}/post",
        "https://b\u{00fc}cher.example/blog/",
    )
    .expect("valid unicode IRI");
    assert_eq!(resolved, "https://xn--bcher-kva.example/blog/caf%C3%A9/post");
}
