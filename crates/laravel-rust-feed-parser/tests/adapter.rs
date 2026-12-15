//! Integration tests for the Laravel for Rust feed parser adapter.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use laravel::Application;
use laravel::config::Env;
use laravel::http::client::{self, Request};
use laravel_rust_feed_parser::constants::{LOCATOR_LOCAL_BODY, LOCATOR_LOCAL_EXTENSION, TYPE_RSS_20};
use laravel_rust_feed_parser::{
    CachedFeed, FeedError, FeedParserConfig, FeedParserServiceProvider, FeedReader,
};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

const SAMPLE_RSS: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <title>Example Remote Feed</title>
    <link>https://example.com/</link>
    <description>Synthetic RSS feed</description>
    <item>
      <title>Remote Post</title>
      <link>https://example.com/posts/1</link>
      <guid>urn:example:1</guid>
      <pubDate>Tue, 15 Dec 2026 10:00:00 +0000</pubDate>
    </item>
  </channel>
</rss>"#;

fn boot_app_with_config(mutate: impl FnOnce(&mut FeedParserConfig) + Send + Sync + 'static) -> Application {
    let mut_cell = std::sync::Mutex::new(Some(mutate));
    Application::configure()
        .replace_env(Env::default())
        .with_providers(|providers| {
            providers.add(FeedParserServiceProvider::new());
        })
        .with_config(move |config, _env| {
            if let Some(f) = mut_cell.lock().expect("lock").take() {
                f(config.section_mut::<FeedParserConfig>());
            }
        })
        .create()
}

#[tokio::test]
async fn provider_registers_reader_and_rejects_invalid_config() {
    let app = boot_app_with_config(|cfg| {
        cfg.timeout = Duration::from_secs(12).into();
        cfg.total_timeout = Duration::from_secs(20).into();
    });
    app.scope(async || {
        let reader = laravel::resolve::<FeedReader>()
            .await
            .expect("resolve FeedReader");
        assert_eq!(Duration::from(reader.config().timeout), Duration::from_secs(12));
        let feed = reader.parse_str(SAMPLE_RSS).expect("parse");
        assert_eq!(feed.title(), Some("Example Remote Feed"));
    })
    .await;

    let mut bad = FeedParserConfig::default();
    bad.timeout = Duration::from_secs(20).into();
    bad.total_timeout = Duration::from_secs(5).into();
    assert!(FeedReader::new(bad).is_err());
}

#[tokio::test]
async fn fetches_feed_with_headers_and_caches_with_conditional_304_and_fallback() {
    let app = boot_app_with_config(|cfg| {
        cfg.cache_enabled = true;
        cfg.cache_duration = Duration::from_secs(60).into();
        cfg.force_cache_fallback = true;
    });

    app.scope(async || {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&calls);

        let _fake = client::fake().with("example.com/feed.xml", move |req: &Request| {
            let n = calls_clone.fetch_add(1, Ordering::SeqCst) + 1;
            assert!(
                req.header("accept").unwrap_or("").contains("application/rss+xml"),
                "expected SimplePie Accept header"
            );
            match n {
                1 => client::response()
                    .status(200)
                    .header("content-type", "application/rss+xml; charset=utf-8")
                    .header("etag", "\"v1\"")
                    .header("last-modified", "Tue, 15 Dec 2026 10:00:00 GMT")
                    .body(SAMPLE_RSS),
                2 => {
                    assert_eq!(req.header("if-none-match"), Some("\"v1\""));
                    assert_eq!(
                        req.header("if-modified-since"),
                        Some("Tue, 15 Dec 2026 10:00:00 GMT")
                    );
                    client::response().status(304)
                }
                _ => client::response().status(503).body("upstream down"),
            }
        });

        let reader = laravel::resolve::<FeedReader>().await.expect("reader");
        let url = "https://example.com/feed.xml";

        // 1. Cold fetch hits HTTP and stores in cache
        let feed1 = reader.fetch(url).await.expect("first fetch");
        assert_eq!(feed1.feed_type(), TYPE_RSS_20);
        assert_eq!(feed1.status_code(), 200);
        assert_eq!(feed1.subscribe_url(false), Some(url));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // 2. Warm cache hit makes zero HTTP calls
        let feed2 = reader.fetch(url).await.expect("cached fetch");
        assert_eq!(feed2.title(), Some("Example Remote Feed"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // 3. Expire the cached entry so reader sends conditional GET -> 304 Not Modified
        let key = reader.feed_cache_key(url);
        let mut entry: CachedFeed = laravel::cache::get(&key).await.unwrap().unwrap();
        entry.expires_at = 1;
        laravel::cache::put(&key, &entry, Duration::from_secs(3600))
            .await
            .unwrap();

        let feed3 = reader.fetch(url).await.expect("304 revalidation");
        assert_eq!(feed3.status_code(), 304);
        assert_eq!(feed3.title(), Some("Example Remote Feed"));
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // 4. Expire again and fail remote -> force_cache_fallback serves stale entry
        let mut entry: CachedFeed = laravel::cache::get(&key).await.unwrap().unwrap();
        entry.expires_at = 1;
        laravel::cache::put(&key, &entry, Duration::from_secs(3600))
            .await
            .unwrap();

        let feed4 = reader.fetch(url).await.expect("fallback on 503");
        assert_eq!(feed4.title(), Some("Example Remote Feed"));
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    })
    .await;
}

#[tokio::test]
async fn tracks_301_permanent_redirect_blocks_ssrf_redirects_and_caps_redirect_count() {
    let app = boot_app_with_config(|cfg| {
        cfg.cache_enabled = false;
        cfg.max_redirects = 2;
    });

    app.scope(async || {
        let _fake = client::fake()
            .with(
                "https://example.com/old.xml",
                client::response()
                    .status(301)
                    .header("location", "https://example.com/moved.xml"),
            )
            .with(
                "https://example.com/moved.xml",
                client::response()
                    .status(302)
                    .header("location", "https://example.com/final.xml"),
            )
            .with(
                "https://example.com/final.xml",
                client::response()
                    .status(200)
                    .header("content-type", "application/rss+xml")
                    .body(SAMPLE_RSS),
            )
            .with(
                "https://example.com/ssrf-redirect",
                client::response()
                    .status(302)
                    .header("location", "http://169.254.169.254/latest/meta-data/"),
            )
            .with(
                "https://example.com/loop-1",
                client::response()
                    .status(302)
                    .header("location", "https://example.com/loop-2"),
            )
            .with(
                "https://example.com/loop-2",
                client::response()
                    .status(302)
                    .header("location", "https://example.com/loop-3"),
            )
            .with(
                "https://example.com/loop-3",
                client::response()
                    .status(302)
                    .header("location", "https://example.com/loop-4"),
            );

        let reader = laravel::resolve::<FeedReader>().await.expect("reader");

        // 301 updates permanent_url; subsequent 302 updates final_url only
        let feed = reader
            .fetch("https://example.com/old.xml")
            .await
            .expect("redirected fetch");
        assert_eq!(feed.subscribe_url(true), Some("https://example.com/moved.xml"));
        assert_eq!(feed.subscribe_url(false), Some("https://example.com/final.xml"));

        // Redirect to link-local metadata IP is blocked
        let err = reader
            .fetch("https://example.com/ssrf-redirect")
            .await
            .unwrap_err();
        assert!(matches!(err, FeedError::BlockedUrl(_)), "got: {err:?}");

        // Exceeding max_redirects fails with TooManyRedirects
        let err = reader.fetch("https://example.com/loop-1").await.unwrap_err();
        assert!(
            matches!(err, FeedError::TooManyRedirects { max_redirects: 2 }),
            "got: {err:?}"
        );
    })
    .await;
}

#[tokio::test]
async fn autodiscovery_finds_feed_from_html_and_force_feed_bypasses_sniffing() {
    let app = boot_app_with_config(|cfg| {
        cfg.cache_enabled = true;
    });

    app.scope(async || {
        let html_calls = Arc::new(AtomicUsize::new(0));
        let html_calls_clone = Arc::clone(&html_calls);

        let _fake = client::fake()
            .with("https://example.com/blog/rss.xml", {
                client::response()
                    .status(200)
                    .header("content-type", "application/rss+xml")
                    .body(SAMPLE_RSS)
            })
            .with("https://example.com/blog", move |_req: &Request| {
                html_calls_clone.fetch_add(1, Ordering::SeqCst);
                client::response()
                    .status(200)
                    .header("content-type", "text/html; charset=utf-8")
                    .body(r#"<!doctype html><html><head><link rel="alternate" type="application/rss+xml" href="/blog/rss.xml"></head><body>Hello</body></html>"#)
            })
            .with(
                "https://example.com/ext-page",
                client::response()
                    .status(200)
                    .header("content-type", "text/html")
                    .body(r#"<html><body><a href="/local-news.rss">RSS</a></body></html>"#),
            )
            .with(
                "https://example.com/local-news.rss",
                client::response()
                    .status(200)
                    .header("content-type", "application/rss+xml")
                    .body(SAMPLE_RSS),
            )
            .with(
                "https://example.com/mislabeled-feed",
                client::response()
                    .status(200)
                    .header("content-type", "application/octet-stream")
                    .body(SAMPLE_RSS),
            );

        let reader = laravel::resolve::<FeedReader>().await.expect("reader");
        let feed = reader
            .fetch("https://example.com/blog")
            .await
            .expect("autodiscovered");
        assert_eq!(feed.title(), Some("Example Remote Feed"));
        assert_eq!(
            feed.subscribe_url(false),
            Some("https://example.com/blog/rss.xml")
        );
        assert_eq!(feed.discovered_feeds(), &["https://example.com/blog/rss.xml"]);
        assert_eq!(html_calls.load(Ordering::SeqCst), 1);

        // Extension-based fallback discovery
        let mut ext_cfg = FeedParserConfig::default();
        ext_cfg.cache_enabled = false;
        ext_cfg.autodiscovery_level = LOCATOR_LOCAL_EXTENSION;
        let ext_reader = FeedReader::new(ext_cfg).unwrap();
        let ext_feed = ext_reader
            .fetch("https://example.com/ext-page")
            .await
            .expect("extension discovery");
        assert_eq!(
            ext_feed.subscribe_url(false),
            Some("https://example.com/local-news.rss")
        );

        // Without force_feed, application/octet-stream is rejected
        let mut no_force = FeedParserConfig::default();
        no_force.cache_enabled = false;
        let no_force_reader = FeedReader::new(no_force).unwrap();
        assert!(matches!(
            no_force_reader
                .fetch("https://example.com/mislabeled-feed")
                .await,
            Err(FeedError::FeedNotFound)
        ));

        // With force_feed, parsing succeeds despite octet-stream Content-Type
        let mut forced = FeedParserConfig::default();
        forced.cache_enabled = false;
        forced.force_feed = true;
        let forced_reader = FeedReader::new(forced).unwrap();
        let forced_feed = forced_reader
            .fetch("https://example.com/mislabeled-feed")
            .await
            .expect("force_feed parse");
        assert_eq!(forced_feed.title(), Some("Example Remote Feed"));
    })
    .await;
}

#[tokio::test]
async fn real_tcp_enforces_ssrf_block_and_streaming_response_size_limit() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    let server = tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let body = format!(
                "<rss version=\"2.0\"><channel><title>{}</title></channel></rss>",
                "x".repeat(4096)
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/rss+xml\r\nConnection: close\r\n\r\n{body}"
            );
            let _ = socket.write_all(resp.as_bytes()).await;
        }
    });

    let app = boot_app_with_config(|cfg| {
        cfg.cache_enabled = false;
    });

    app.scope(async || {
        let local_url = format!("http://{addr}/feed.xml");

        // 1. Default config blocks 127.0.0.1 before connecting
        let reader = laravel::resolve::<FeedReader>().await.expect("reader");
        let err = reader.fetch(&local_url).await.unwrap_err();
        assert!(matches!(err, FeedError::BlockedUrl(_)), "got: {err:?}");

        // 2. With block_private_ips disabled (test only) and max_response_bytes = 512,
        // streaming reader aborts when body exceeds limit (no Content-Length header sent)
        let mut small_cfg = FeedParserConfig::default();
        small_cfg.cache_enabled = false;
        small_cfg.block_private_ips = false;
        small_cfg.max_response_bytes = 512;
        let small_reader = FeedReader::new(small_cfg).unwrap();
        let err = small_reader.fetch(&local_url).await.unwrap_err();
        assert!(
            matches!(
                err,
                FeedError::LimitExceeded {
                    limit: "max_response_bytes",
                    ..
                }
            ),
            "got: {err:?}"
        );
    })
    .await;

    let _ = server.await;
}

#[tokio::test]
async fn cache_isolates_policies_and_discovery_does_not_pin_invalid_feeds() {
    let app = boot_app_with_config(|cfg| {
        cfg.cache_enabled = true;
    });

    app.scope(async || {
        // 1. Permissive reader (allow_http = true) caches http:// feed; strict reader (allow_http = false)
        // sharing the same cache prefix must not receive the permissive reader's entry.
        let _fake = client::fake()
            .with(
                "https://example.com/policy-alias.xml",
                client::response()
                    .status(302)
                    .header("location", "http://example.com/plain.xml"),
            )
            .with(
                "http://example.com/plain.xml",
                client::response()
                    .status(200)
                    .header("content-type", "application/rss+xml")
                    .body(SAMPLE_RSS),
            );

        let permissive = FeedReader::new(FeedParserConfig::default()).unwrap();
        let feed = permissive
            .fetch("https://example.com/policy-alias.xml")
            .await
            .expect("permissive reader succeeds");
        assert_eq!(feed.title(), Some("Example Remote Feed"));

        let mut strict_cfg = FeedParserConfig::default();
        strict_cfg.allow_http = false;
        let strict = FeedReader::new(strict_cfg).unwrap();
        assert_ne!(
            permissive.feed_cache_key("https://example.com/policy-alias.xml"),
            strict.feed_cache_key("https://example.com/policy-alias.xml")
        );
        let err = strict
            .fetch("https://example.com/policy-alias.xml")
            .await
            .unwrap_err();
        assert!(matches!(err, FeedError::BlockedUrl(_)), "got: {err:?}");

        // 1b. Two readers differing only in SanitizerConfig (e.g. strip_htmltags) get distinct cache keys
        let mut iframe_allowed = FeedParserConfig::default();
        iframe_allowed.sanitizer.strip_htmltags.retain(|t| t != "iframe");
        let iframe_reader = FeedReader::new(iframe_allowed).unwrap();
        assert_ne!(
            permissive.feed_cache_key("https://example.com/policy-alias.xml"),
            iframe_reader.feed_cache_key("https://example.com/policy-alias.xml")
        );

        // 2. Discovery candidate with feed MIME type but broken XML must NOT be pinned in discovery cache.
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_cb = Arc::clone(&attempts);
        let broken_html =
            r#"<html><head><link rel="alternate" type="application/rss+xml" href="/cand.xml"></head></html>"#;
        let _fake2 = client::fake()
            .with(
                "https://example.com/repairable",
                client::response()
                    .status(200)
                    .header("content-type", "text/html")
                    .body(broken_html),
            )
            .with("https://example.com/cand.xml", move |_req: &Request| {
                let n = attempts_cb.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    client::response()
                        .status(200)
                        .header("content-type", "application/rss+xml")
                        .body("<not-a-feed/>")
                } else {
                    client::response()
                        .status(200)
                        .header("content-type", "application/rss+xml")
                        .body(SAMPLE_RSS)
                }
            });

        let err = permissive
            .fetch("https://example.com/repairable")
            .await
            .unwrap_err();
        assert!(matches!(err, FeedError::NotAFeed), "got: {err:?}");

        let repaired = permissive
            .fetch("https://example.com/repairable")
            .await
            .expect("second attempt succeeds after feed is fixed");
        assert_eq!(repaired.title(), Some("Example Remote Feed"));
    })
    .await;
}

#[tokio::test]
async fn autodiscovery_enforces_max_checked_feeds_and_local_authority_boundary() {
    let app = boot_app_with_config(|cfg| {
        cfg.cache_enabled = false;
    });

    app.scope(async || {
        // 1. max_checked_feeds = 2 stops before probing the 3rd link
        let probes = Arc::new(AtomicUsize::new(0));
        let probes_cb = Arc::clone(&probes);
        let many_links_html = r#"<html><head>
          <link rel="alternate" type="application/rss+xml" href="/bad1.xml">
          <link rel="alternate" type="application/rss+xml" href="/bad2.xml">
          <link rel="alternate" type="application/rss+xml" href="/good3.xml">
        </head></html>"#;

        let _fake = client::fake()
            .with(
                "https://example.com/many",
                client::response()
                    .status(200)
                    .header("content-type", "text/html")
                    .body(many_links_html),
            )
            .with("https://example.com/bad*.xml", move |_req: &Request| {
                probes_cb.fetch_add(1, Ordering::SeqCst);
                client::response().status(404).body("missing")
            })
            .with(
                "https://example.com/good3.xml",
                client::response()
                    .status(200)
                    .header("content-type", "application/rss+xml")
                    .body(SAMPLE_RSS),
            );

        let mut capped_cfg = FeedParserConfig::default();
        capped_cfg.cache_enabled = false;
        capped_cfg.max_checked_feeds = 2;
        let capped_reader = FeedReader::new(capped_cfg).unwrap();
        let err = capped_reader.fetch("https://example.com/many").await.unwrap_err();
        assert!(matches!(err, FeedError::FeedNotFound), "got: {err:?}");
        assert_eq!(probes.load(Ordering::SeqCst), 2);

        // 2. Local-only discovery does NOT follow a relative anchor resolved via a cross-origin <base href>
        let cross_base_html = r#"<html><head><base href="https://other.example.test/"></head>
        <body><a href="feed.rss">Feed</a></body></html>"#;
        let _fake2 = client::fake()
            .with(
                "https://example.com/cross-base",
                client::response()
                    .status(200)
                    .header("content-type", "text/html")
                    .body(cross_base_html),
            )
            .with(
                "https://other.example.test/feed.rss",
                client::response()
                    .status(200)
                    .header("content-type", "application/rss+xml")
                    .body(SAMPLE_RSS),
            );

        let mut local_only = FeedParserConfig::default();
        local_only.cache_enabled = false;
        local_only.autodiscovery_level = LOCATOR_LOCAL_EXTENSION | LOCATOR_LOCAL_BODY;
        let local_reader = FeedReader::new(local_only).unwrap();
        let err = local_reader
            .fetch("https://example.com/cross-base")
            .await
            .unwrap_err();
        assert!(matches!(err, FeedError::FeedNotFound), "got: {err:?}");
    })
    .await;
}

#[tokio::test]
async fn real_tcp_enforces_absolute_hop_timeout_on_trickling_body() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    let server = tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/rss+xml\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await;
            // Trickle tiny chunks every 150ms for ~1.5s to exceed a 1s per-hop timeout even while
            // individual chunk waits are shorter than the timeout.
            for _ in 0..12 {
                let _ = socket.write_all(b"1\r\n \r\n").await;
                let _ = socket.flush().await;
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
        }
    });

    let app = boot_app_with_config(|cfg| {
        cfg.cache_enabled = false;
    });

    app.scope(async || {
        let mut cfg = FeedParserConfig::default();
        cfg.cache_enabled = false;
        cfg.block_private_ips = false;
        cfg.timeout = Duration::from_secs(1).into();
        cfg.total_timeout = Duration::from_secs(5).into();
        let reader = FeedReader::new(cfg).unwrap();

        let url = format!("http://{addr}/slow.xml");
        let err = reader.fetch(&url).await.unwrap_err();
        assert!(matches!(err, FeedError::Timeout(_)), "got: {err:?}");
    })
    .await;

    server.abort();
}
