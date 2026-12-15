//! Quick start: the README shows this program, and CI builds and runs it.

use laravel_rust_feed_parser::FeedParser;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:content="http://purl.org/rss/1.0/modules/content/">
  <channel>
    <title>Example News</title>
    <link>https://example.com/</link>
    <description>Synthetic feed example</description>
    <item>
      <title>First Post</title>
      <link>https://example.com/posts/first</link>
      <pubDate>Tue, 15 Dec 2026 10:00:00 +0000</pubDate>
      <content:encoded><![CDATA[<p>Hello from <a href="/about">Example</a><script>alert(1)</script></p>]]></content:encoded>
    </item>
  </channel>
</rss>"#;

    let feed = FeedParser::new().parse_str(xml)?;
    println!("Feed: {}", feed.title().unwrap_or("(untitled)"));
    for item in feed.items() {
        println!(
            "- {} ({}) -> {}",
            item.title().unwrap_or("(untitled)"),
            item.gmdate("Y-m-d").unwrap_or_default(),
            item.content().unwrap_or_default()
        );
    }

    Ok(())
}
