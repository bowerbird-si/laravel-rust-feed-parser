//! PHP parity conformance tests comparing core output against SimplePie 1.9.0 fixtures.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use base64::Engine as _;
use laravel_rust_feed_parser_core::constants::{
    CONSTRUCT_BASE64, CONSTRUCT_HTML, CONSTRUCT_IRI, CONSTRUCT_MAYBE_HTML, CONSTRUCT_TEXT, CONSTRUCT_XHTML,
    IANA_LINK_RELATIONS_REGISTRY,
};
use laravel_rust_feed_parser_core::{
    Feed, FeedParser, Item, ParseLimits, ParserConfig, Sanitizer, SanitizerConfig, absolutize_url,
    detect_xml_encodings, extract_html_links, format_gmdate, parse_date, sniff_content_type,
};
use serde_json::Value;

fn conformance_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("conformance")
}

fn load_json(rel: &str) -> Value {
    let path = conformance_dir().join(rel);
    let text = fs::read_to_string(&path).expect("failed to read conformance file");
    serde_json::from_str(&text).expect("invalid conformance JSON")
}

fn decode_case_bytes(case: &Value) -> Vec<u8> {
    if let Some(b64) = case.get("xml_base64").and_then(Value::as_str) {
        base64::engine::general_purpose::STANDARD
            .decode(b64)
            .expect("valid base64")
    } else if let Some(b64) = case.get("body_base64").and_then(Value::as_str) {
        base64::engine::general_purpose::STANDARD
            .decode(b64)
            .expect("valid base64")
    } else if let Some(xml) = case.get("xml").and_then(Value::as_str) {
        xml.as_bytes().to_vec()
    } else if let Some(body) = case.get("body").and_then(Value::as_str) {
        body.as_bytes().to_vec()
    } else {
        Vec::new()
    }
}

fn assert_item_matches_fixture(case_id: &str, idx: usize, item: &Item, expected: &Value) {
    assert_eq!(
        Some(item.id()),
        expected["id"].as_str(),
        "{case_id}[{idx}] id mismatch"
    );
    assert_eq!(
        Some(item.id_hashed()),
        expected["id_hash"].as_str(),
        "{case_id}[{idx}] id_hash mismatch"
    );
    assert_eq!(
        item.title(),
        expected["title"].as_str(),
        "{case_id}[{idx}] title mismatch"
    );
    assert_eq!(
        item.description(),
        expected["description"].as_str(),
        "{case_id}[{idx}] description mismatch"
    );
    assert_eq!(
        item.description_only(),
        expected["description_only"].as_str(),
        "{case_id}[{idx}] description_only mismatch"
    );
    assert_eq!(
        item.content(),
        expected["content"].as_str(),
        "{case_id}[{idx}] content mismatch"
    );
    assert_eq!(
        item.content_only(),
        expected["content_only"].as_str(),
        "{case_id}[{idx}] content_only mismatch"
    );
    assert_eq!(
        item.permalink(),
        expected["permalink"].as_str(),
        "{case_id}[{idx}] permalink mismatch"
    );

    let expected_alt: Vec<&str> = expected["links_alternate"]
        .as_array()
        .expect("array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let actual_alt: Vec<&str> = item
        .links("alternate")
        .unwrap_or(&[])
        .iter()
        .map(String::as_str)
        .collect();
    assert_eq!(actual_alt, expected_alt, "{case_id}[{idx}] links_alternate");

    let expected_enc_links: Vec<&str> = expected["links_enclosure"]
        .as_array()
        .expect("array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let actual_enc_links: Vec<&str> = item
        .links("enclosure")
        .unwrap_or(&[])
        .iter()
        .map(String::as_str)
        .collect();
    assert_eq!(
        actual_enc_links, expected_enc_links,
        "{case_id}[{idx}] links_enclosure"
    );

    let expected_rel_links: Vec<&str> = expected["links_related"]
        .as_array()
        .expect("array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let actual_rel_links: Vec<&str> = item
        .links("related")
        .unwrap_or(&[])
        .iter()
        .map(String::as_str)
        .collect();
    assert_eq!(
        actual_rel_links, expected_rel_links,
        "{case_id}[{idx}] links_related"
    );

    assert_eq!(
        item.date_timestamp(),
        expected["date_timestamp"].as_i64(),
        "{case_id}[{idx}] date_timestamp"
    );
    assert_eq!(
        item.gmdate("Y-m-d H:i:s").as_deref(),
        expected["date_gmdate"].as_str(),
        "{case_id}[{idx}] date_gmdate"
    );
    assert_eq!(
        item.updated_timestamp(),
        expected["updated_timestamp"].as_i64(),
        "{case_id}[{idx}] updated_timestamp"
    );
    assert_eq!(
        item.updated_gmdate("Y-m-d H:i:s").as_deref(),
        expected["updated_gmdate"].as_str(),
        "{case_id}[{idx}] updated_gmdate"
    );

    assert_authors_match(
        &format!("{case_id}[{idx}].authors"),
        item.authors(),
        &expected["authors"],
    );
    assert_authors_match(
        &format!("{case_id}[{idx}].contributors"),
        item.contributors(),
        &expected["contributors"],
    );
    assert_categories_match(
        &format!("{case_id}[{idx}].categories"),
        item.categories(),
        &expected["categories"],
    );

    assert_eq!(
        item.copyright(),
        expected["copyright"].as_str(),
        "{case_id}[{idx}] copyright"
    );
    assert_eq!(
        item.latitude(),
        expected["latitude"].as_f64(),
        "{case_id}[{idx}] latitude"
    );
    assert_eq!(
        item.longitude(),
        expected["longitude"].as_f64(),
        "{case_id}[{idx}] longitude"
    );

    if expected["thumbnail"].is_null() {
        assert!(item.thumbnail().is_none(), "{case_id}[{idx}] thumbnail");
    } else {
        let th = item.thumbnail().expect("thumbnail");
        assert_eq!(
            Some(th.url.as_str()),
            expected["thumbnail"]["url"].as_str(),
            "{case_id}[{idx}] thumbnail.url"
        );
        assert_eq!(
            th.width.as_deref(),
            expected["thumbnail"]["width"].as_str(),
            "{case_id}[{idx}] thumbnail.width"
        );
        assert_eq!(
            th.height.as_deref(),
            expected["thumbnail"]["height"].as_str(),
            "{case_id}[{idx}] thumbnail.height"
        );
    }

    let expected_encs = expected["enclosures"].as_array().expect("enclosures array");
    assert_eq!(
        item.enclosures().len(),
        expected_encs.len(),
        "{case_id}[{idx}] enclosure count"
    );
    for (ei, (enc, exp)) in item.enclosures().iter().zip(expected_encs).enumerate() {
        let p = format!("{case_id}[{idx}].enc[{ei}]");
        assert_eq!(enc.link.as_deref(), exp["link"].as_str(), "{p} link");
        assert_eq!(enc.media_type.as_deref(), exp["type"].as_str(), "{p} type");
        assert_eq!(
            enc.real_type().as_deref(),
            exp["real_type"].as_str(),
            "{p} real_type"
        );
        assert_eq!(enc.length, exp["length"].as_i64(), "{p} length");
        assert_eq!(enc.size(), exp["size"].as_f64(), "{p} size");
        assert_eq!(
            enc.extension().as_deref(),
            exp["extension"].as_str(),
            "{p} extension"
        );
        assert_eq!(enc.handler().as_deref(), exp["handler"].as_str(), "{p} handler");
        assert_eq!(enc.bitrate.as_deref(), exp["bitrate"].as_str(), "{p} bitrate");
        assert_eq!(
            enc.channels.map(i64::from),
            exp["channels"].as_i64(),
            "{p} channels"
        );
        assert_eq!(enc.duration, exp["duration"].as_i64(), "{p} duration");
        assert_eq!(
            enc.duration_formatted().as_deref(),
            exp["duration_formatted"].as_str(),
            "{p} duration_formatted"
        );
        assert_eq!(
            Some(enc.expression()),
            exp["expression"].as_str(),
            "{p} expression"
        );
        assert_eq!(
            enc.framerate.as_deref(),
            exp["framerate"].as_str(),
            "{p} framerate"
        );
        assert_eq!(enc.height.as_deref(), exp["height"].as_str(), "{p} height");
        assert_eq!(enc.width.as_deref(), exp["width"].as_str(), "{p} width");
        assert_eq!(enc.language.as_deref(), exp["language"].as_str(), "{p} language");
        assert_eq!(enc.medium.as_deref(), exp["medium"].as_str(), "{p} medium");
        assert_eq!(enc.player.as_deref(), exp["player"].as_str(), "{p} player");
        assert_eq!(
            enc.sampling_rate.as_deref(),
            exp["sampling_rate"].as_str(),
            "{p} sampling_rate"
        );
        assert_eq!(enc.title.as_deref(), exp["title"].as_str(), "{p} title");
        assert_eq!(
            enc.description.as_deref(),
            exp["description"].as_str(),
            "{p} description"
        );
        let exp_hashes: Vec<&str> = exp["hashes"]
            .as_array()
            .expect("arr")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        let act_hashes: Vec<&str> = enc.hashes.iter().map(String::as_str).collect();
        assert_eq!(act_hashes, exp_hashes, "{p} hashes");

        let exp_kw: Vec<&str> = exp["keywords"]
            .as_array()
            .expect("arr")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        let act_kw: Vec<&str> = enc.keywords.iter().map(String::as_str).collect();
        assert_eq!(act_kw, exp_kw, "{p} keywords");

        let exp_th: Vec<&str> = exp["thumbnails"]
            .as_array()
            .expect("arr")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        let act_th: Vec<&str> = enc.thumbnails.iter().map(String::as_str).collect();
        assert_eq!(act_th, exp_th, "{p} thumbnails");

        assert_categories_match(&format!("{p}.categories"), &enc.categories, &exp["categories"]);

        let exp_caps = exp["captions"].as_array().expect("arr");
        assert_eq!(enc.captions.len(), exp_caps.len(), "{p} captions len");
        for (c, ec) in enc.captions.iter().zip(exp_caps) {
            assert_eq!(c.kind.as_deref(), ec["type"].as_str(), "{p} cap.type");
            assert_eq!(c.language.as_deref(), ec["language"].as_str(), "{p} cap.lang");
            assert_eq!(
                c.start_time.as_deref(),
                ec["start_time"].as_str(),
                "{p} cap.start"
            );
            assert_eq!(c.end_time.as_deref(), ec["end_time"].as_str(), "{p} cap.end");
            assert_eq!(c.text.as_deref(), ec["text"].as_str(), "{p} cap.text");
        }

        if exp["copyright"].is_null() {
            assert!(enc.copyright.is_none(), "{p} copyright");
        } else {
            let cp = enc.copyright.as_ref().expect("copyright");
            assert_eq!(cp.url.as_deref(), exp["copyright"]["url"].as_str(), "{p} cp.url");
            assert_eq!(
                cp.attribution.as_deref(),
                exp["copyright"]["attribution"].as_str(),
                "{p} cp.attr"
            );
        }

        let exp_credits = exp["credits"].as_array().expect("arr");
        assert_eq!(enc.credits.len(), exp_credits.len(), "{p} credits len");
        for (cr, ecr) in enc.credits.iter().zip(exp_credits) {
            assert_eq!(cr.role.as_deref(), ecr["role"].as_str(), "{p} cr.role");
            assert_eq!(cr.scheme.as_deref(), ecr["scheme"].as_str(), "{p} cr.scheme");
            assert_eq!(cr.name.as_deref(), ecr["name"].as_str(), "{p} cr.name");
        }

        let exp_ratings = exp["ratings"].as_array().expect("arr");
        assert_eq!(enc.ratings.len(), exp_ratings.len(), "{p} ratings len");
        for (r, er) in enc.ratings.iter().zip(exp_ratings) {
            assert_eq!(r.scheme.as_deref(), er["scheme"].as_str(), "{p} r.scheme");
            assert_eq!(r.value.as_deref(), er["value"].as_str(), "{p} r.value");
        }

        let exp_res = exp["restrictions"].as_array().expect("arr");
        assert_eq!(enc.restrictions.len(), exp_res.len(), "{p} restrictions len");
        for (r, er) in enc.restrictions.iter().zip(exp_res) {
            assert_eq!(
                r.relationship.as_deref(),
                er["relationship"].as_str(),
                "{p} res.rel"
            );
            assert_eq!(r.kind.as_deref(), er["type"].as_str(), "{p} res.type");
            assert_eq!(r.value.as_deref(), er["value"].as_str(), "{p} res.val");
        }
    }

    if expected["source"].is_null() {
        assert!(item.source().is_none(), "{case_id}[{idx}] source");
    } else {
        let src = item.source().expect("source");
        let exp = &expected["source"];
        assert_eq!(src.title.as_deref(), exp["title"].as_str(), "{case_id} src.title");
        assert_eq!(
            src.description.as_deref(),
            exp["description"].as_str(),
            "{case_id} src.desc"
        );
        assert_eq!(
            src.permalink(),
            exp["permalink"].as_str(),
            "{case_id} src.permalink"
        );
        assert_eq!(
            src.copyright.as_deref(),
            exp["copyright"].as_str(),
            "{case_id} src.copyright"
        );
        assert_eq!(
            src.image_url.as_deref(),
            exp["image_url"].as_str(),
            "{case_id} src.image_url"
        );
        assert_authors_match(&format!("{case_id} src.authors"), &src.authors, &exp["authors"]);
    }
}

fn assert_authors_match(ctx: &str, actual: &[laravel_rust_feed_parser_core::Author], expected: &Value) {
    let arr = expected.as_array().expect("authors array");
    assert_eq!(actual.len(), arr.len(), "{ctx} count mismatch");
    for (i, (a, e)) in actual.iter().zip(arr).enumerate() {
        assert_eq!(a.name(), e["name"].as_str(), "{ctx}[{i}] name");
        assert_eq!(a.link(), e["link"].as_str(), "{ctx}[{i}] link");
        assert_eq!(a.email(), e["email"].as_str(), "{ctx}[{i}] email");
    }
}

fn assert_categories_match(ctx: &str, actual: &[laravel_rust_feed_parser_core::Category], expected: &Value) {
    let arr = expected.as_array().expect("categories array");
    assert_eq!(actual.len(), arr.len(), "{ctx} count mismatch");
    for (i, (c, e)) in actual.iter().zip(arr).enumerate() {
        assert_eq!(c.term(), e["term"].as_str(), "{ctx}[{i}] term");
        assert_eq!(c.scheme(), e["scheme"].as_str(), "{ctx}[{i}] scheme");
        assert_eq!(c.label(false), e["label"].as_str(), "{ctx}[{i}] label");
        assert_eq!(
            c.label(true),
            e["label_strict"].as_str(),
            "{ctx}[{i}] label_strict"
        );
        assert_eq!(c.kind(), e["type"].as_str(), "{ctx}[{i}] type");
    }
}

#[test]
fn feeds_match_php_fixtures() {
    let cases = load_json("cases/feeds.json");
    let fixtures = load_json("fixtures/feeds.json");
    let case_list = cases["cases"].as_array().expect("cases");
    let fix_list = fixtures["cases"].as_array().expect("fixtures");
    assert_eq!(case_list.len(), fix_list.len());

    for (case, exp) in case_list.iter().zip(fix_list) {
        let id = case["id"].as_str().expect("id");
        assert_eq!(id, exp["id"].as_str().expect("exp id"));

        if case.get("kind").and_then(Value::as_str) == Some("merge") {
            let feeds: Vec<Feed> = case["feeds"]
                .as_array()
                .expect("feeds")
                .iter()
                .map(|v| {
                    FeedParser::new()
                        .parse_str(v.as_str().expect("xml"))
                        .expect("parse")
                })
                .collect();
            let merged = Feed::merge_items(
                &feeds,
                case.get("start").and_then(Value::as_u64).unwrap_or(0) as usize,
                case.get("end").and_then(Value::as_u64).unwrap_or(0) as usize,
                case.get("limit").and_then(Value::as_u64).unwrap_or(0) as usize,
            );
            let exp_items = exp["items"].as_array().expect("items");
            assert_eq!(merged.len(), exp_items.len(), "{id} merged len");
            for (idx, (item, exp_item)) in merged.iter().zip(exp_items).enumerate() {
                assert_item_matches_fixture(id, idx, item, exp_item);
            }
            continue;
        }

        let mut cfg = ParserConfig::new();
        if let Some(order) = case.get("order_by_date").and_then(Value::as_bool) {
            cfg = cfg.order_by_date(order);
        }
        let parser = FeedParser::with_config(cfg);
        let raw = decode_case_bytes(case);
        let parsed = parser.parse_bytes(&raw);

        let exp_ok = exp["ok"].as_bool().expect("ok");
        assert_eq!(parsed.is_ok(), exp_ok, "{id} ok mismatch: {parsed:?}");
        if !exp_ok {
            continue;
        }

        let feed = parsed.expect("feed");
        assert_eq!(
            feed.feed_type() as u64,
            exp["type"].as_u64().expect("type"),
            "{id} type"
        );
        assert_eq!(feed.title(), exp["title"].as_str(), "{id} title");
        assert_eq!(
            feed.description(),
            exp["description"].as_str(),
            "{id} description"
        );
        assert_eq!(feed.permalink(), exp["permalink"].as_str(), "{id} permalink");

        let exp_alt: Vec<&str> = exp["links_alternate"]
            .as_array()
            .expect("arr")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        let act_alt: Vec<&str> = feed
            .links("alternate")
            .unwrap_or(&[])
            .iter()
            .map(String::as_str)
            .collect();
        assert_eq!(act_alt, exp_alt, "{id} links_alternate");

        let exp_iana: Vec<&str> = exp["links_iana_alternate"]
            .as_array()
            .expect("arr")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        let act_iana: Vec<&str> = feed
            .links(&format!("{IANA_LINK_RELATIONS_REGISTRY}alternate"))
            .unwrap_or(&[])
            .iter()
            .map(String::as_str)
            .collect();
        assert_eq!(act_iana, exp_iana, "{id} links_iana_alternate");

        let exp_self: Vec<&str> = exp["links_self"]
            .as_array()
            .expect("arr")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        let act_self: Vec<&str> = feed
            .links("self")
            .unwrap_or(&[])
            .iter()
            .map(String::as_str)
            .collect();
        assert_eq!(act_self, exp_self, "{id} links_self");

        assert_eq!(feed.language(), exp["language"].as_str(), "{id} language");
        assert_eq!(feed.copyright(), exp["copyright"].as_str(), "{id} copyright");
        assert_eq!(feed.latitude(), exp["latitude"].as_f64(), "{id} latitude");
        assert_eq!(feed.longitude(), exp["longitude"].as_f64(), "{id} longitude");
        assert_eq!(feed.base(), exp["base"].as_str().unwrap_or(""), "{id} base");

        let exp_img = &exp["image"];
        assert_eq!(
            feed.image().title.as_deref(),
            exp_img["title"].as_str(),
            "{id} image.title"
        );
        assert_eq!(
            feed.image().url.as_deref(),
            exp_img["url"].as_str(),
            "{id} image.url"
        );
        assert_eq!(
            feed.image().link.as_deref(),
            exp_img["link"].as_str(),
            "{id} image.link"
        );
        assert_eq!(
            feed.image().width.map(i64::from),
            exp_img["width"].as_i64(),
            "{id} image.width"
        );
        assert_eq!(
            feed.image().height.map(i64::from),
            exp_img["height"].as_i64(),
            "{id} image.height"
        );

        assert_authors_match(&format!("{id}.authors"), feed.authors(), &exp["authors"]);
        assert_authors_match(
            &format!("{id}.contributors"),
            feed.contributors(),
            &exp["contributors"],
        );
        assert_categories_match(&format!("{id}.categories"), feed.categories(), &exp["categories"]);

        assert_eq!(
            feed.item_quantity(0) as u64,
            exp["item_quantity"].as_u64().expect("qty"),
            "{id} item_quantity"
        );

        let start = case.get("start").and_then(Value::as_u64).unwrap_or(0) as usize;
        let end = case.get("end").and_then(Value::as_u64).unwrap_or(0) as usize;
        let items = feed.items_slice(start, end);
        let exp_items = exp["items"].as_array().expect("items");
        assert_eq!(items.len(), exp_items.len(), "{id} items len");
        for (idx, (item, exp_item)) in items.iter().zip(exp_items).enumerate() {
            assert_item_matches_fixture(id, idx, item, exp_item);
        }

        for raw_check in exp["raw_tags"].as_array().expect("raw_tags") {
            let scope = raw_check["scope"].as_str().expect("scope");
            let ns = raw_check["namespace"].as_str().expect("ns");
            let tag = raw_check["tag"].as_str().expect("tag");
            let nodes = match scope {
                "feed" => feed.feed_tags(ns, tag),
                "channel" => feed.channel_tags(ns, tag),
                "image" => feed.image_tags(ns, tag),
                "item0" => items.first().and_then(|it| it.item_tags(ns, tag)),
                _ => panic!("unknown scope {scope}"),
            };
            assert_eq!(
                nodes.map_or(0, |n| n.len()) as u64,
                raw_check["count"].as_u64().expect("count"),
                "{id} raw_tags {scope}:{tag} count"
            );
            assert_eq!(
                nodes.and_then(|n| n.first()).map(|n| n.data.as_str()),
                raw_check["first_data"].as_str(),
                "{id} raw_tags {scope}:{tag} data"
            );
        }
    }
}

#[test]
fn encodings_match_php_fixtures() {
    let cases = load_json("cases/encodings.json");
    let fixtures = load_json("fixtures/encodings.json");
    let case_list = cases["cases"].as_array().expect("cases");
    let fix_list = fixtures["cases"].as_array().expect("fixtures");
    assert_eq!(case_list.len(), fix_list.len());

    for (case, exp) in case_list.iter().zip(fix_list) {
        let id = case["id"].as_str().expect("id");
        let raw = decode_case_bytes(case);
        let detected = detect_xml_encodings(&raw);
        let exp_detected: Vec<String> = exp["detected_encodings"]
            .as_array()
            .expect("arr")
            .iter()
            .map(|v| v.as_str().expect("str").to_owned())
            .collect();
        assert_eq!(detected, exp_detected, "{id} detected_encodings");

        let mut cfg = ParserConfig::new();
        if let Some(enc) = case.get("input_encoding").and_then(Value::as_str) {
            cfg = cfg.input_encoding(enc);
        }
        let feed = FeedParser::with_config(cfg)
            .parse_bytes(&raw)
            .unwrap_or_else(|e| panic!("{id} failed to parse: {e}"));
        assert_eq!(feed.title(), exp["title"].as_str(), "{id} title");
        assert_eq!(
            feed.item(0).and_then(Item::title),
            exp["item_title"].as_str(),
            "{id} item_title"
        );
        assert_eq!(
            feed.item(0).and_then(Item::description),
            exp["item_description"].as_str(),
            "{id} item_description"
        );
    }
}

#[test]
fn dates_match_php_fixtures() {
    let cases = load_json("cases/dates.json");
    let fixtures = load_json("fixtures/dates.json");
    let case_list = cases["cases"].as_array().expect("cases");
    let fix_list = fixtures["cases"].as_array().expect("fixtures");
    assert_eq!(case_list.len(), fix_list.len());

    for (case, exp) in case_list.iter().zip(fix_list) {
        let id = case["id"].as_str().expect("id");
        let input = case["input"].as_str().expect("input");
        let parsed = parse_date(input);
        assert_eq!(parsed, exp["timestamp"].as_i64(), "{id} timestamp");
        if let Some(ts) = parsed {
            let utc = format_gmdate("Y-m-d\\TH:i:s\\Z", ts);
            assert_eq!(Some(utc.as_str()), exp["utc"].as_str(), "{id} utc");
        }
    }
}

#[test]
fn sanitize_matches_php_fixtures() {
    let cases = load_json("cases/sanitize.json");
    let fixtures = load_json("fixtures/sanitize.json");
    let case_list = cases["cases"].as_array().expect("cases");
    let fix_list = fixtures["cases"].as_array().expect("fixtures");
    assert_eq!(case_list.len(), fix_list.len());

    for (case, exp) in case_list.iter().zip(fix_list) {
        let id = case["id"].as_str().expect("id");
        let mut cfg = SanitizerConfig::new();
        if let Some(tags) = case.get("strip_htmltags").and_then(Value::as_array) {
            cfg = cfg.strip_htmltags(tags.iter().filter_map(Value::as_str));
        }
        if let Some(enc) = case.get("encode_instead_of_strip").and_then(Value::as_bool) {
            cfg = cfg.encode_instead_of_strip(enc);
        }
        if let Some(attrs) = case.get("strip_attributes").and_then(Value::as_array) {
            cfg = cfg.strip_attributes(attrs.iter().filter_map(Value::as_str));
        }
        if let Some(attrs) = case.get("rename_attributes").and_then(Value::as_array) {
            cfg = cfg.rename_attributes(attrs.iter().filter_map(Value::as_str));
        }
        if let Some(add_map) = case.get("add_attributes").and_then(Value::as_object) {
            let mut m = BTreeMap::new();
            for (tag, pairs) in add_map {
                let mut inner = BTreeMap::new();
                for (k, v) in pairs.as_object().expect("obj") {
                    inner.insert(k.clone(), v.as_str().expect("str").to_owned());
                }
                m.insert(tag.clone(), inner);
            }
            cfg = cfg.add_attributes(m);
        }
        if let Some(strip) = case.get("strip_comments").and_then(Value::as_bool) {
            cfg = cfg.strip_comments(strip);
        }
        if let Some(rm) = case.get("remove_div").and_then(Value::as_bool) {
            cfg = cfg.remove_div(rm);
        }
        if let Some(domains) = case.get("https_domains").and_then(Value::as_array) {
            cfg = cfg.https_domains(domains.iter().filter_map(Value::as_str));
        }

        let construct = match case["construct"].as_str().expect("construct") {
            "text" => CONSTRUCT_TEXT,
            "html" => CONSTRUCT_HTML,
            "xhtml" => CONSTRUCT_XHTML,
            "base64_html" => CONSTRUCT_BASE64 | CONSTRUCT_HTML,
            "base64_text" => CONSTRUCT_BASE64 | CONSTRUCT_TEXT,
            "iri" => CONSTRUCT_IRI,
            "maybe_html" => CONSTRUCT_MAYBE_HTML,
            other => panic!("unknown construct {other}"),
        };

        let san = Sanitizer::new(cfg, ParseLimits::default());
        let out = san.sanitize(
            case["input"].as_str().expect("input"),
            construct,
            case.get("base").and_then(Value::as_str).unwrap_or(""),
        );
        assert_eq!(out, exp["output"].as_str().expect("output"), "{id} output");
    }
}

#[test]
fn discovery_matches_php_fixtures() {
    let cases = load_json("cases/discovery.json");
    let fixtures = load_json("fixtures/discovery.json");
    let case_list = cases["cases"].as_array().expect("cases");
    let fix_list = fixtures["cases"].as_array().expect("fixtures");
    assert_eq!(case_list.len(), fix_list.len());

    for (case, exp) in case_list.iter().zip(fix_list) {
        let id = case["id"].as_str().expect("id");
        match case["kind"].as_str().expect("kind") {
            "sniffer" => {
                let headers = case.get("headers").and_then(Value::as_object);
                let ct = headers
                    .and_then(|h| h.get("content-type"))
                    .and_then(Value::as_str);
                let ce = headers
                    .and_then(|h| h.get("content-encoding"))
                    .and_then(Value::as_str);
                let body = decode_case_bytes(case);
                let sniffed = sniff_content_type(ct, ce, &body);
                assert_eq!(
                    sniffed,
                    exp["sniffed_type"].as_str().expect("sniffed_type"),
                    "{id} sniffed_type"
                );
            }
            "html_links" => {
                let discovered = extract_html_links(
                    case["url"].as_str().expect("url"),
                    case["html"].as_str().expect("html"),
                    &ParseLimits::default(),
                );
                assert_eq!(discovered.base, exp["base"].as_str().expect("base"), "{id} base");

                let exp_cands: Vec<&str> = exp["autodiscovery_candidates"]
                    .as_array()
                    .expect("arr")
                    .iter()
                    .filter_map(Value::as_str)
                    .collect();
                let act_cands: Vec<&str> = discovered
                    .autodiscovery_candidates
                    .iter()
                    .map(String::as_str)
                    .collect();
                assert_eq!(act_cands, exp_cands, "{id} autodiscovery_candidates");

                let exp_local: Vec<&str> = exp["local_links"]
                    .as_array()
                    .expect("arr")
                    .iter()
                    .filter_map(Value::as_str)
                    .collect();
                let act_local: Vec<&str> = discovered.local_links.iter().map(String::as_str).collect();

                let exp_remote: Vec<&str> = exp["remote_links"]
                    .as_array()
                    .expect("arr")
                    .iter()
                    .filter_map(Value::as_str)
                    .collect();
                let act_remote: Vec<&str> = discovered.remote_links.iter().map(String::as_str).collect();

                if id == "discovery-html-base-href" {
                    // Security hardening: a relative anchor resolved through a cross-origin `<base href>`
                    // has a different authority than the page and must be classified as remote so
                    // local-only autodiscovery (`LOCATOR_LOCAL_*`) cannot cross authorities.
                    assert!(act_local.is_empty(), "{id} local_links must stay same-authority");
                    assert_eq!(
                        act_remote, exp_local,
                        "{id} cross-origin base href classified remote"
                    );
                } else {
                    assert_eq!(act_local, exp_local, "{id} local_links");
                    assert_eq!(act_remote, exp_remote, "{id} remote_links");
                }

                for (rel, exp_val) in exp["rel_links"].as_object().expect("obj") {
                    assert_eq!(discovered.rel_link(rel), exp_val.as_str(), "{id} rel_link({rel})");
                }
            }
            other => panic!("unknown discovery kind {other}"),
        }
    }
}

#[test]
fn iri_matches_php_fixtures() {
    let cases = load_json("cases/iri.json");
    let fixtures = load_json("fixtures/iri.json");
    let case_list = cases["cases"].as_array().expect("cases");
    let fix_list = fixtures["cases"].as_array().expect("fixtures");
    assert_eq!(case_list.len(), fix_list.len());

    for (case, exp) in case_list.iter().zip(fix_list) {
        let id = case["id"].as_str().expect("id");
        let res = absolutize_url(
            case["relative"].as_str().expect("relative"),
            case["base"].as_str().expect("base"),
        );
        assert_eq!(res.as_deref(), exp["result"].as_str(), "{id} result");
    }
}
