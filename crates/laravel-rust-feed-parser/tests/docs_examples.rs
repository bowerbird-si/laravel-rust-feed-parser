//! Compiled, test-backed verification of examples in `docs/cookbook.md` and `docs/home.toml`.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use laravel::Application;
use laravel::http::client;
use laravel_rust_feed_parser::{
    Feed, FeedParser, FeedParserConfig, FeedParserServiceProvider, FeedReader, ParserConfig, SanitizerConfig,
};

#[test]
fn cookbook_podcast_enclosure_and_merge_items() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"
     xmlns:itunes="http://www.itunes.com/dtds/podcast-1.0.dtd"
     xmlns:media="http://search.yahoo.com/mrss/">
  <channel>
    <title>Field Notes Podcast</title>
    <link>https://example.com/podcast</link>
    <itunes:author>Editorial Team</itunes:author>
    <item>
      <title>Episode 12: Feed Parsing</title>
      <link>https://example.com/podcast/12</link>
      <pubDate>Tue, 15 Dec 2026 09:30:00 +0000</pubDate>
      <enclosure url="https://cdn.example.com/ep12.mp3" length="12345678" type="audio/mpeg"/>
      <itunes:duration>42:15</itunes:duration>
      <media:thumbnail url="https://cdn.example.com/ep12.jpg"/>
    </item>
  </channel>
</rss>"#;

    let feed = FeedParser::new().parse_str(xml).unwrap();
    let episode = &feed.items()[0];
    let enclosure = episode.enclosure(0).expect("podcast episode has enclosure");

    assert_eq!(
        enclosure.link.as_deref(),
        Some("https://cdn.example.com/ep12.mp3")
    );
    assert_eq!(enclosure.media_type.as_deref(), Some("audio/mpeg"));
    assert_eq!(enclosure.length, Some(12_345_678));
    assert_eq!(enclosure.duration, Some(2535));
    assert_eq!(enclosure.expression(), "full");
    assert_eq!(enclosure.thumbnails, vec!["https://cdn.example.com/ep12.jpg"]);

    let parser = FeedParser::new();
    let feed_a = parser
        .parse_str(
            r#"<rss version="2.0"><channel><title>A</title>
        <item><title>Older</title><pubDate>Mon, 14 Dec 2026 08:00:00 +0000</pubDate></item>
        </channel></rss>"#,
        )
        .unwrap();
    let feed_b = parser
        .parse_str(
            r#"<rss version="2.0"><channel><title>B</title>
        <item><title>Newer</title><pubDate>Tue, 15 Dec 2026 08:00:00 +0000</pubDate></item>
        </channel></rss>"#,
        )
        .unwrap();

    let timeline = Feed::merge_items(&[feed_a, feed_b], 0, 10, 5);
    let titles: Vec<_> = timeline.iter().filter_map(|i| i.title()).collect();
    assert_eq!(titles, vec!["Newer", "Older"]);
}

#[test]
fn cookbook_custom_sanitizer_and_https_upgrade() {
    let sanitizer = SanitizerConfig::new()
        .strip_comments(true)
        .rename_attributes(["class"])
        .https_domains(["cdn.example.com"]);

    let parser = FeedParser::with_config(ParserConfig::new().sanitizer(sanitizer));
    let xml = r#"<rss version="2.0"><channel><title>Blog</title>
        <item>
          <title>Post</title>
          <description><![CDATA[<!-- note --><p class="lead"><img src="http://cdn.example.com/pic.png" alt="Photo"></p>]]></description>
        </item>
    </channel></rss>"#;

    let feed = parser.parse_str(xml).unwrap();
    let html = feed.items()[0].description().unwrap_or_default();
    assert!(!html.contains("<!--"));
    assert!(html.contains(r#"data-sanitized-class="lead""#));
    assert!(html.contains(r#"https://cdn.example.com/pic.png"#));
}

#[tokio::test]
async fn cookbook_http_fake_example() {
    let app = Application::configure()
        .with_providers(|providers| {
            providers.add(FeedParserServiceProvider::new());
        })
        .create();

    app.scope(async || {
        let rss = r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>Fake Feed</title>
<item><title>Item One</title></item></channel></rss>"#;

        let _guard = client::fake().with(
            "https://example.com/feed.xml",
            client::response()
                .status(200)
                .header("content-type", "application/rss+xml")
                .body(rss),
        );

        let reader = FeedReader::new(FeedParserConfig::default()).expect("valid config");
        let feed = reader
            .fetch("https://example.com/feed.xml")
            .await
            .expect("parsed");
        assert_eq!(feed.title(), Some("Fake Feed"));
        assert_eq!(feed.items().len(), 1);
    })
    .await;
}
