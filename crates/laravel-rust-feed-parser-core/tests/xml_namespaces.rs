//! Namespace declarations in feeds: how a namespace name is read, what is refused, and that the
//! time to read grows with the size of the document.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::{Duration, Instant};

use laravel_rust_feed_parser_core::constants::{NAMESPACE_ATOM_10, NAMESPACE_ITUNES};
use laravel_rust_feed_parser_core::{Feed, FeedError, FeedParser};

const ATOM: &str = "http://www.w3.org/2005/Atom";
const UNDECLARED: &str = "an element or an attribute uses a namespace prefix that is not declared";
const RESERVED: &str = "a namespace declaration binds a prefix that XML reserves";

fn parse(xml: &str) -> Result<Feed, FeedError> {
    FeedParser::new().parse_str(xml)
}

/// The message of the error a refused document gives.
fn invalid_xml(xml: &str) -> String {
    match parse(xml).expect_err("the document is refused") {
        FeedError::InvalidXml(message) => message,
        other => panic!("not an XML error: {other}"),
    }
}

/// A namespace name of `len` bytes.
fn long_name(len: usize) -> String {
    let mut name = String::from("urn:x-test:");
    while name.len() < len {
        name.push_str("abcdefghijklmnopqrstuvwxyz0123456789");
    }
    name.truncate(len);
    name
}

/// The shortest of three readings of `read`.
fn best_of_three(mut read: impl FnMut()) -> Duration {
    let mut best = Duration::MAX;
    for _ in 0..3 {
        let start = Instant::now();
        read();
        best = start.elapsed().min(best);
    }
    best
}

#[test]
fn a_namespace_name_written_with_references_is_that_name() {
    // The default namespace and a prefix, each written with a reference for one character.
    for name in [
        "http://www.w3.org/2005&#47;Atom",
        "http:&#x2F;&#x2F;www.w3.org&#x2f;2005&#x2F;Atom",
    ] {
        let feed = parse(&format!(
            "<feed xmlns=\"{name}\"><title>T</title><entry><title>E1</title></entry></feed>"
        ))
        .unwrap_or_else(|err| panic!("{name}: {err}"));
        assert_eq!(feed.title(), Some("T"), "{name}");
        assert_eq!(feed.items().len(), 1, "{name}");
        assert_eq!(feed.items()[0].title(), Some("E1"), "{name}");

        let feed = parse(&format!(
            "<a:feed xmlns:a=\"{name}\"><a:title>T</a:title><a:entry><a:title>E1</a:title></a:entry></a:feed>"
        ))
        .unwrap_or_else(|err| panic!("{name}: {err}"));
        assert_eq!(feed.title(), Some("T"), "{name}");
        assert_eq!(feed.items()[0].title(), Some("E1"), "{name}");

        // A second prefix for the namespace the root already declares.
        let feed = parse(&format!(
            "<feed xmlns=\"{ATOM}\" xmlns:a=\"{name}\"><title>T</title><a:entry><a:title>E1</a:title></a:entry></feed>"
        ))
        .unwrap_or_else(|err| panic!("{name}: {err}"));
        assert_eq!(feed.items()[0].title(), Some("E1"), "{name}");
    }
    // Other namespaces of a feed, and the namespace of XHTML content.
    let feed = parse(
        "<feed xmlns=\"http://www.w3.org/2005&#47;Atom\"\
         xmlns:itunes=\"http://www.itunes.com/dtds/podcast&#45;1.0.dtd\"\
         xmlns:media=\"http://search.yahoo.com/mrss&#47;\"><title>T</title>\
         <entry><title type=\"xhtml\"><div xmlns=\"http://www.w3.org/1999/&#120;html\">Hello <b>world</b></div></title>\
         <itunes:author>Jane</itunes:author><media:content url=\"https://e.test/v.mp4\" type=\"video/mp4\"/>\
         </entry></feed>",
    )
    .unwrap();
    let item = &feed.items()[0];
    assert_eq!(item.title(), Some("Hello <b>world</b>"));
    assert!(
        item.item_tags(NAMESPACE_ITUNES, "author")
            .is_some_and(|tags| tags[0].data == "Jane"),
        "the iTunes namespace is read through a reference"
    );
    assert_eq!(
        item.enclosures().len(),
        1,
        "the Media RSS namespace is read through a reference"
    );
}

#[test]
fn an_element_or_an_attribute_with_a_prefix_that_is_not_declared_is_refused() {
    for xml in [
        format!("<feed xmlns=\"{ATOM}\"><title>T</title><x:entry><x:title>E1</x:title></x:entry></feed>"),
        format!(
            "<feed xmlns=\"{ATOM}\"><title>T</title><entry x:kind=\"a\"><title>E1</title></entry></feed>"
        ),
        // Declared on an element that closed already.
        format!("<feed xmlns=\"{ATOM}\"><title>T</title><entry xmlns:x=\"urn:x\"/><x:entry/></feed>"),
    ] {
        assert_eq!(invalid_xml(&xml), UNDECLARED, "{xml}");
    }
    // Declared with an empty namespace name: PHP's parser refuses that too.
    assert_eq!(
        invalid_xml(&format!(
            "<feed xmlns=\"{ATOM}\" xmlns:p=\"{ATOM}\"><p:entry xmlns:p=\"\"><p:title>E1</p:title></p:entry></feed>"
        )),
        "a namespace prefix is declared with an empty namespace name"
    );
    // The declarations of an element are in scope over its whole start tag: one that comes after
    // an attribute binds the prefix of that attribute. The `xml` prefix needs no declaration.
    let feed = parse(&format!(
        "<feed xmlns=\"{ATOM}\" a:kind=\"x\" xmlns:a=\"urn:x\" xml:lang=\"nl\"><title>T</title></feed>"
    ))
    .unwrap();
    assert_eq!(feed.title(), Some("T"));
    assert_eq!(feed.language(), Some("nl"));
}

#[test]
fn a_declaration_that_xml_forbids_is_refused() {
    for declaration in [
        "xmlns:xml=\"urn:x\"",
        "xmlns:xmlns=\"urn:x\"",
        "xmlns:a=\"http://www.w3.org/XML/1998/namespace\"",
        "xmlns:a=\"http://www.w3.org/2000/xmlns/\"",
    ] {
        let xml = format!("<feed xmlns=\"{ATOM}\" {declaration}><title>T</title></feed>");
        assert_eq!(invalid_xml(&xml), RESERVED, "{declaration}");
    }
    // The default namespace bound to the namespace of `xml`.
    assert_eq!(
        invalid_xml("<feed xmlns=\"http://www.w3.org/XML/1998/namespace\"><title>T</title></feed>"),
        RESERVED
    );
    // Binding the `xml` prefix to its own namespace says nothing new.
    let feed = parse(&format!(
        "<feed xmlns=\"{ATOM}\" xmlns:xml=\"http://www.w3.org/XML/1998/namespac&#101;\"><title>T</title></feed>"
    ))
    .unwrap();
    assert_eq!(feed.title(), Some("T"));
}

#[test]
fn at_most_256_namespace_declarations_are_in_scope() {
    let declared = |from: usize, count: usize| {
        (from..from + count)
            .map(|i| format!(" xmlns:p{i}=\"urn:x:{i}\""))
            .collect::<String>()
    };
    let verdict = |xml: &str| match parse(xml) {
        Ok(_) => "read".to_owned(),
        Err(FeedError::LimitExceeded { limit, detail }) => format!("{limit}: {detail}"),
        Err(other) => format!("another error: {other}"),
    };
    const EXCEEDED: &str = "max_namespace_declarations: namespace declarations in scope exceed limit 256";
    // The declarations of an element are among its attributes, 128 at most here. The root holds
    // that many with its default namespace, and the element inside as many again: 256 are in scope.
    let root = format!("<feed xmlns=\"{ATOM}\"{}><title>T</title>", declared(1, 127));
    let entry = |count: usize| format!("<entry{}>", declared(128, count));
    assert_eq!(
        verdict(&format!("{root}{}<title>E</title></entry></feed>", entry(128))),
        "read"
    );
    // One more inside is over the cap.
    assert_eq!(
        verdict(&format!(
            "{root}{}<title xmlns:p0=\"urn:x\">E</title></entry></feed>",
            entry(128)
        )),
        EXCEEDED
    );
    // With 255 in scope, an element that closes at once may add one, and no more.
    assert_eq!(
        verdict(&format!(
            "{root}{}<x xmlns:p0=\"urn:x\"/><title>E</title></entry></feed>",
            entry(127)
        )),
        "read"
    );
    assert_eq!(
        verdict(&format!(
            "{root}{}<x xmlns:p0=\"urn:x\"/><title>E</title></entry></feed>",
            entry(128)
        )),
        EXCEEDED
    );
    // A declaration of the `xml` prefix adds none.
    assert_eq!(
        verdict(&format!(
            "{root}{}<x xmlns:xml=\"http://www.w3.org/XML/1998/namespace\"/><title>E</title></entry></feed>",
            entry(128)
        )),
        "read"
    );
    // Declarations of an element that closed are out of the way.
    assert_eq!(
        verdict(&format!(
            "{root}{}<title>E</title></entry>{}<title>E</title></entry></feed>",
            entry(128),
            entry(128)
        )),
        "read"
    );
    // 129 on the root is past the attribute limit of an element.
    assert_eq!(
        verdict(&format!(
            "<feed xmlns=\"{ATOM}\"{}><title>T</title></feed>",
            declared(1, 128)
        )),
        "max_attributes_per_element: attribute count exceeds limit 128"
    );
}

/// XHTML content with 50,000 elements in a namespace whose name is 4 MB. The name is read once,
/// where it is declared; the elements cost the same as in a short namespace, and the feed is
/// read in under ten seconds.
#[test]
fn reading_time_does_not_depend_on_the_length_of_a_namespace_name() {
    let name = long_name(4 * 1024 * 1024);
    let xml = format!(
        "<feed xmlns=\"{ATOM}\"><title>T</title><entry><title>E</title>\
         <content type=\"xhtml\"><div xmlns=\"http://www.w3.org/1999/xhtml\" xmlns:p=\"{name}\">{}</div>\
         </content></entry></feed>",
        "<p:x/>".repeat(50_000)
    );
    assert!(xml.len() < 5 * 1024 * 1024, "{} bytes", xml.len());
    let start = Instant::now();
    let feed = parse(&xml).expect("the feed is read");
    let elapsed = start.elapsed();
    assert_eq!(feed.items()[0].title(), Some("E"));
    assert!(elapsed < Duration::from_secs(10), "the document took {elapsed:?}");
}

/// The time to read grows with the number of elements when each looks its namespace up through the
/// most declarations that may be in scope: four times the elements take less than sixteen times as
/// long.
#[test]
fn reading_time_grows_through_the_declarations_in_scope() {
    let declared = |from: usize| {
        (from..from + 127)
            .map(|i| format!(" xmlns:p{i}=\"urn:x:{i}\""))
            .collect::<String>()
    };
    let head = format!(
        "<feed xmlns=\"{ATOM}\"{}><title>T</title><entry{}>",
        declared(1),
        declared(128)
    );
    let timed = |elements: usize| {
        let xml = format!("{head}{}</entry></feed>", "<p1:x/>".repeat(elements));
        assert!(parse(&xml).is_ok(), "the feed is read");
    };
    timed(1_000);
    let small = best_of_three(|| timed(10_000));
    let large = best_of_three(|| timed(40_000));
    assert!(
        large.as_secs_f64() < 16.0 * small.as_secs_f64(),
        "four times the elements took {large:?} against {small:?}"
    );
}

/// A comment, an instruction or a CDATA section that never ends is refused in under ten seconds:
/// 1,000,000 openings of a comment or of an instruction (4 MB), 500,000 of a CDATA section (4.5 MB).
#[test]
fn reading_time_when_a_construct_never_ends() {
    for (opening, openings) in [("<!--", 1_000_000), ("<?p ", 1_000_000), ("<![CDATA[", 500_000)] {
        let xml = format!("<feed xmlns=\"{ATOM}\"><title>{}", opening.repeat(openings));
        let start = Instant::now();
        assert!(parse(&xml).is_err(), "{opening:?}: the document is refused");
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(10),
            "{opening:?}: the document took {elapsed:?}"
        );
    }
}

/// Elements with the most attributes the limit allows each, half of them with a prefix: four times
/// the elements take less than sixteen times as long.
#[test]
fn reading_time_grows_with_the_attributes_of_the_elements() {
    let attributes = (0..128)
        .map(|i| {
            if i % 2 == 0 {
                format!(" a{i}=\"v{i}\"")
            } else {
                format!(" p:b{i}=\"v{i}\"")
            }
        })
        .collect::<String>();
    let timed = |elements: usize| {
        let xml = format!(
            "<feed xmlns=\"{ATOM}\" xmlns:p=\"urn:x\"><title>T</title>{}</feed>",
            format!("<e{attributes}/>").repeat(elements)
        );
        assert!(parse(&xml).is_ok(), "the feed is read");
    };
    timed(100);
    let small = best_of_three(|| timed(500));
    let large = best_of_three(|| timed(2_000));
    assert!(
        large.as_secs_f64() < 16.0 * small.as_secs_f64(),
        "four times the elements took {large:?} against {small:?}"
    );
}

/// One element with 10,000 attributes, under a limit that allows them and with half of them with
/// a prefix: read in under ten seconds.
#[test]
fn reading_time_with_many_attributes_on_an_element() {
    let parser = FeedParser::with_config(
        laravel_rust_feed_parser_core::ParserConfig::new()
            .limits(laravel_rust_feed_parser_core::ParseLimits::new().max_attributes_per_element(10_000)),
    );
    let tag = (0..10_000)
        .map(|i| {
            if i % 2 == 0 {
                format!(" a{i}=\"v{i}\"")
            } else {
                format!(" p:b{i}=\"v{i}\"")
            }
        })
        .collect::<String>();
    let xml =
        format!("<rss version=\"2.0\"><channel xmlns:p=\"urn:x\"><title>T</title><e{tag}/></channel></rss>");
    let start = Instant::now();
    assert!(parser.parse_str(&xml).is_ok(), "the feed is read");
    let elapsed = start.elapsed();
    assert!(elapsed < Duration::from_secs(10), "the feed took {elapsed:?}");
}

/// The feed type is found through a namespace name written with a reference: the constants of the
/// port are what it is compared with.
#[test]
fn the_feed_type_of_a_feed_with_a_referenced_namespace() {
    let feed = parse("<feed xmlns=\"http://www.w3.org/2005&#47;Atom\"><title>T</title></feed>").unwrap();
    assert_eq!(
        feed.feed_type(),
        laravel_rust_feed_parser_core::constants::TYPE_ATOM_10
    );
    assert_eq!(NAMESPACE_ATOM_10, ATOM);
}

#[test]
fn duplicate_namespaced_attributes_across_prefixes_are_refused() {
    let xml = format!(
        "<feed xmlns=\"{ATOM}\"><title>T</title>\
         <entry xmlns:p=\"urn:u\" xmlns:q=\"urn:u\" p:a=\"1\" q:a=\"2\"><title>E1</title></entry>\
         </feed>"
    );
    assert_eq!(
        invalid_xml(&xml),
        "an element has the same attribute more than once"
    );
    // Same local attribute name in two distinct namespaces is valid XML.
    let valid = format!(
        "<feed xmlns=\"{ATOM}\"><title>T</title>\
         <entry xmlns:p=\"urn:u1\" xmlns:q=\"urn:u2\" p:a=\"1\" q:a=\"2\"><title>E1</title></entry>\
         </feed>"
    );
    let feed = parse(&valid).unwrap();
    assert_eq!(feed.items().len(), 1);
    assert_eq!(feed.items()[0].title(), Some("E1"));
}

#[test]
fn malformed_colon_names_are_refused() {
    for xml in [
        format!("<feed xmlns=\"{ATOM}\"><title>T</title><:entry><title>E1</title></:entry></feed>"),
        format!("<feed xmlns=\"{ATOM}\"><title>T</title><entry:><title>E1</title></entry:></feed>"),
        format!(
            "<feed xmlns=\"{ATOM}\" xmlns:p=\"{ATOM}\"><title>T</title>\
             <p:a:entry><title>E1</title></p:a:entry></feed>"
        ),
        format!("<feed xmlns=\"{ATOM}\"><title>T</title><entry :a=\"1\"><title>E1</title></entry></feed>"),
        format!("<feed xmlns=\"{ATOM}\"><title>T</title><entry a:=\"1\"><title>E1</title></entry></feed>"),
        format!(
            "<feed xmlns=\"{ATOM}\" xmlns:p=\"urn:u\"><title>T</title>\
             <entry p:a:b=\"1\"><title>E1</title></entry></feed>"
        ),
        format!("<feed xmlns=\"{ATOM}\" xmlns:=\"urn:u\"><title>T</title></feed>"),
    ] {
        assert_eq!(
            invalid_xml(&xml),
            "an element or an attribute has an invalid qualified name",
            "{xml}"
        );
    }
}
