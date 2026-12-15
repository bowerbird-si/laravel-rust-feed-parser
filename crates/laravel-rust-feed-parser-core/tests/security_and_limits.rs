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
