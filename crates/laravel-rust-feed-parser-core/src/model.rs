// Ported from simplepie/simplepie 1.9.0 (BSD-3-Clause)
// Source: src/SimplePie.php, src/Item.php, src/Author.php, src/Category.php,
//         src/Enclosure.php, src/Caption.php, src/Copyright.php, src/Credit.php,
//         src/Rating.php, src/Restriction.php, src/Source.php

//! Feed, item, author, category, enclosure, and media metadata types.
//!
//! Mirrors `SimplePie\SimplePie`, `SimplePie\Item`, `SimplePie\Author`, `SimplePie\Category`,
//! `SimplePie\Enclosure`, `SimplePie\Source`, and the Media RSS value types in PHP.

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::constants::IANA_LINK_RELATIONS_REGISTRY;
use crate::date::format_gmdate;
use crate::xml_tree::XmlNode;

/// A feed or item author or contributor (`SimplePie\Author` in PHP).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Author {
    /// Author display name (`Author::get_name()`).
    pub name: Option<String>,
    /// Author URI or homepage (`Author::get_link()`).
    pub link: Option<String>,
    /// Author email address (`Author::get_email()`).
    pub email: Option<String>,
}

impl Author {
    /// Return the author's name (`Author::get_name()`).
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// Return the author's link (`Author::get_link()`).
    #[must_use]
    pub fn link(&self) -> Option<&str> {
        self.link.as_deref()
    }

    /// Return the author's email (`Author::get_email()`).
    #[must_use]
    pub fn email(&self) -> Option<&str> {
        self.email.as_deref()
    }
}

/// A feed, item, or enclosure category (`SimplePie\Category` in PHP).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Category {
    /// Category term (`Category::get_term()`).
    pub term: Option<String>,
    /// Categorization scheme or RSS domain (`Category::get_scheme()`).
    pub scheme: Option<String>,
    /// Human-readable label (`Category::get_label(true)`).
    pub label: Option<String>,
    /// Source tag type (`"category"` or `"subject"`; `Category::get_type()`).
    pub kind: Option<String>,
}

impl Category {
    /// Return the category term (`Category::get_term()`).
    #[must_use]
    pub fn term(&self) -> Option<&str> {
        self.term.as_deref()
    }

    /// Return the category scheme or domain (`Category::get_scheme()`).
    #[must_use]
    pub fn scheme(&self) -> Option<&str> {
        self.scheme.as_deref()
    }

    /// Return the human-readable label, falling back to `term` unless `strict` is `true`
    /// (`Category::get_label($strict)` in PHP).
    #[must_use]
    pub fn label(&self, strict: bool) -> Option<&str> {
        if let Some(ref lbl) = self.label {
            return Some(lbl.as_str());
        }
        if strict { None } else { self.term.as_deref() }
    }

    /// Return the category type (`Category::get_type()`).
    #[must_use]
    pub fn kind(&self) -> Option<&str> {
        self.kind.as_deref()
    }
}

/// Feed logo or icon metadata (`SimplePie::get_image_*()` in PHP).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedImage {
    /// Image title (`SimplePie::get_image_title()`).
    pub title: Option<String>,
    /// Image URL (`SimplePie::get_image_url()`).
    pub url: Option<String>,
    /// Image target link (`SimplePie::get_image_link()`).
    pub link: Option<String>,
    /// Image width in pixels; defaults to `88` for RSS syndication feeds with an image URL (`SimplePie::get_image_width()`).
    pub width: Option<i32>,
    /// Image height in pixels; defaults to `31` for RSS syndication feeds with an image URL (`SimplePie::get_image_height()`).
    pub height: Option<i32>,
}

/// Item-level `media:thumbnail` attributes (`Item::get_thumbnail()` in PHP).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Thumbnail {
    /// Resolved thumbnail URL.
    pub url: String,
    /// Optional width attribute string.
    pub width: Option<String>,
    /// Optional height attribute string.
    pub height: Option<String>,
    /// Optional timecode attribute string.
    pub time: Option<String>,
}

/// Media RSS caption (`SimplePie\Caption` in PHP).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Caption {
    /// Caption content type (`Caption::get_type()`).
    pub kind: Option<String>,
    /// Caption language (`Caption::get_language()`).
    pub language: Option<String>,
    /// Start timestamp (`Caption::get_starttime()`).
    pub start_time: Option<String>,
    /// End timestamp (`Caption::get_endtime()`).
    pub end_time: Option<String>,
    /// Caption text (`Caption::get_text()`).
    pub text: Option<String>,
}

/// Media RSS copyright (`SimplePie\Copyright` in PHP).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Copyright {
    /// Copyright info URL (`Copyright::get_url()`).
    pub url: Option<String>,
    /// Copyright attribution text (`Copyright::get_attribution()`).
    pub attribution: Option<String>,
}

/// Media RSS credit (`SimplePie\Credit` in PHP).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Credit {
    /// Credit role (`Credit::get_role()`).
    pub role: Option<String>,
    /// Credit scheme, defaulting to `urn:ebu` (`Credit::get_scheme()`).
    pub scheme: Option<String>,
    /// Credited entity name (`Credit::get_name()`).
    pub name: Option<String>,
}

/// Media RSS or iTunes rating (`SimplePie\Rating` in PHP).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Rating {
    /// Rating scheme, e.g. `urn:simple`, `urn:itunes`, `urn:mpaa` (`Rating::get_scheme()`).
    pub scheme: Option<String>,
    /// Rating value (`Rating::get_value()`).
    pub value: Option<String>,
}

/// Media RSS or iTunes restriction (`SimplePie\Restriction` in PHP).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Restriction {
    /// `"allow"` or `"deny"` (`Restriction::get_relationship()`).
    pub relationship: Option<String>,
    /// Restriction type, e.g. `"country"` or `"uri"` (`Restriction::get_type()`).
    pub kind: Option<String>,
    /// Restriction value (`Restriction::get_value()`).
    pub value: Option<String>,
}

/// Atom `<source>` metadata embedded in an item (`SimplePie\Source` in PHP).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Source {
    /// Source feed title (`Source::get_title()`).
    pub title: Option<String>,
    /// Source feed description (`Source::get_description()`).
    pub description: Option<String>,
    /// Source links grouped by relation (`Source::get_links()`).
    pub links: BTreeMap<String, Vec<String>>,
    /// Source authors (`Source::get_authors()`).
    pub authors: Vec<Author>,
    /// Source contributors (`Source::get_contributors()`).
    pub contributors: Vec<Author>,
    /// Source categories (`Source::get_categories()`).
    pub categories: Vec<Category>,
    /// Source copyright (`Source::get_copyright()`).
    pub copyright: Option<String>,
    /// Source language (`Source::get_language()`).
    pub language: Option<String>,
    /// Source latitude (`Source::get_latitude()`).
    pub latitude: Option<f64>,
    /// Source longitude (`Source::get_longitude()`).
    pub longitude: Option<f64>,
    /// Source logo or icon URL (`Source::get_image_url()`).
    pub image_url: Option<String>,
    /// Raw XML node for `Source::get_source_tags()`.
    pub raw_node: XmlNode,
}

impl Source {
    /// Return the source's first `"alternate"` link (`Source::get_permalink()`).
    #[must_use]
    pub fn permalink(&self) -> Option<&str> {
        self.link(0, "alternate")
    }

    /// Return a single link by index and relation (`Source::get_link()`).
    #[must_use]
    pub fn link(&self, key: usize, rel: &str) -> Option<&str> {
        self.links(rel).and_then(|v| v.get(key)).map(String::as_str)
    }

    /// Return all links matching `rel` (`Source::get_links()`).
    #[must_use]
    pub fn links(&self, rel: &str) -> Option<&[String]> {
        lookup_links(&self.links, rel)
    }

    /// Return raw XML tags inside `<atom:source>` (`Source::get_source_tags()`).
    #[must_use]
    pub fn source_tags(&self, namespace: &str, tag: &str) -> Option<&[XmlNode]> {
        self.raw_node.child_tags(namespace, tag)
    }
}

/// Media enclosure attached to an item (`SimplePie\Enclosure` in PHP).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Enclosure {
    /// Resolved media URL (`Enclosure::get_link()`).
    pub link: Option<String>,
    /// Declared MIME type (`Enclosure::get_type()`).
    pub media_type: Option<String>,
    /// Byte length (`Enclosure::get_length()`).
    pub length: Option<i64>,
    /// Bitrate (`Enclosure::get_bitrate()`).
    pub bitrate: Option<String>,
    /// Audio channels (`Enclosure::get_channels()`).
    pub channels: Option<i32>,
    /// Duration in seconds (`Enclosure::get_duration()`).
    pub duration: Option<i64>,
    /// Media RSS expression (`full`, `sample`, `nonstop`; `Enclosure::get_expression()`).
    pub expression: Option<String>,
    /// Video framerate (`Enclosure::get_framerate()`).
    pub framerate: Option<String>,
    /// Video/image height (`Enclosure::get_height()`).
    pub height: Option<String>,
    /// Video/image width (`Enclosure::get_width()`).
    pub width: Option<String>,
    /// Language (`Enclosure::get_language()`).
    pub language: Option<String>,
    /// Medium (`image`, `audio`, `video`, `document`, `executable`; `Enclosure::get_medium()`).
    pub medium: Option<String>,
    /// Player URL (`Enclosure::get_player()`).
    pub player: Option<String>,
    /// Audio sampling rate (`Enclosure::get_sampling_rate()`).
    pub sampling_rate: Option<String>,
    /// Enclosure title (`Enclosure::get_title()`).
    pub title: Option<String>,
    /// Enclosure description (`Enclosure::get_description()`).
    pub description: Option<String>,
    /// Media hashes formatted as `<algo>:<value>` (`Enclosure::get_hashes()`).
    pub hashes: Vec<String>,
    /// Keywords (`Enclosure::get_keywords()`).
    pub keywords: Vec<String>,
    /// Thumbnail URLs (`Enclosure::get_thumbnails()`).
    pub thumbnails: Vec<String>,
    /// Captions (`Enclosure::get_captions()`).
    pub captions: Vec<Caption>,
    /// Categories (`Enclosure::get_categories()`).
    pub categories: Vec<Category>,
    /// Copyright (`Enclosure::get_copyright()`).
    pub copyright: Option<Copyright>,
    /// Credits (`Enclosure::get_credits()`).
    pub credits: Vec<Credit>,
    /// Ratings (`Enclosure::get_ratings()`).
    pub ratings: Vec<Rating>,
    /// Restrictions (`Enclosure::get_restrictions()`).
    pub restrictions: Vec<Restriction>,
}

impl Enclosure {
    /// Return the Media RSS expression, defaulting to `"full"` (`Enclosure::get_expression()`).
    #[must_use]
    pub fn expression(&self) -> &str {
        self.expression.as_deref().unwrap_or("full")
    }

    /// Return the file extension from the enclosure URL path (`Enclosure::get_extension()`).
    #[must_use]
    pub fn extension(&self) -> Option<String> {
        let link = self.link.as_deref()?;
        let parsed = url::Url::parse(link).ok()?;
        let path = parsed.path();
        if path.is_empty() {
            return None;
        }
        let filename = path.rsplit('/').next()?;
        let dot = filename.rfind('.')?;
        if dot == 0 && filename.len() == 1 {
            return None;
        }
        Some(filename[dot + 1..].to_owned())
    }

    /// Return the enclosure size in MiB rounded to 2 decimal places (`Enclosure::get_size()`).
    #[must_use]
    pub fn size(&self) -> Option<f64> {
        let len = self.length?;
        Some(((len as f64 / 1_048_576.0) * 100.0).round() / 100.0)
    }

    /// Format duration as `H:MM:SS` or `M:SS` (`Enclosure::get_duration(true)` / `Misc::time_hms()`).
    #[must_use]
    pub fn duration_formatted(&self) -> Option<String> {
        let secs = self.duration?;
        Some(time_hms(secs))
    }

    /// Return the resolved MIME type, falling back to URL extension sniffing (`Enclosure::get_real_type(false)`).
    #[must_use]
    pub fn real_type(&self) -> Option<String> {
        self.resolve_real_type(false)
    }

    /// Return SimplePie's legacy media handler group (`flash`, `fmedia`, `quicktime`, `wmedia`, `mp3`; `Enclosure::get_handler()`).
    #[must_use]
    pub fn handler(&self) -> Option<String> {
        self.resolve_real_type(true)
    }

    fn resolve_real_type(&self, find_handler: bool) -> Option<String> {
        const TYPES_FLASH: &[&str] = &["application/x-shockwave-flash", "application/futuresplash"];
        const TYPES_FMEDIA: &[&str] = &["video/flv", "video/x-flv", "flv-application/octet-stream"];
        const TYPES_QUICKTIME: &[&str] = &[
            "audio/3gpp",
            "audio/3gpp2",
            "audio/aac",
            "audio/x-aac",
            "audio/aiff",
            "audio/x-aiff",
            "audio/mid",
            "audio/midi",
            "audio/x-midi",
            "audio/mp4",
            "audio/m4a",
            "audio/x-m4a",
            "audio/wav",
            "audio/x-wav",
            "video/3gpp",
            "video/3gpp2",
            "video/m4v",
            "video/x-m4v",
            "video/mp4",
            "video/mpeg",
            "video/x-mpeg",
            "video/quicktime",
            "video/sd-video",
        ];
        const TYPES_WMEDIA: &[&str] = &[
            "application/asx",
            "application/x-mplayer2",
            "audio/x-ms-wma",
            "audio/x-ms-wax",
            "video/x-ms-asf-plugin",
            "video/x-ms-asf",
            "video/x-ms-wm",
            "video/x-ms-wmv",
            "video/x-ms-wvx",
        ];
        const TYPES_MP3: &[&str] = &["audio/mp3", "audio/x-mp3", "audio/mpeg", "audio/x-mpeg"];

        let mut ty = self.media_type.as_deref().map(str::to_ascii_lowercase);
        let is_known = ty.as_deref().is_some_and(|t| {
            TYPES_FLASH.contains(&t)
                || TYPES_FMEDIA.contains(&t)
                || TYPES_QUICKTIME.contains(&t)
                || TYPES_WMEDIA.contains(&t)
                || TYPES_MP3.contains(&t)
        });

        if !is_known {
            let ext = self.extension()?.to_ascii_lowercase();
            ty = match ext.as_str() {
                "aac" | "adts" => Some("audio/acc".to_owned()),
                "aif" | "aifc" | "aiff" | "cdda" => Some("audio/aiff".to_owned()),
                "bwf" | "wav" => Some("audio/wav".to_owned()),
                "kar" | "mid" | "midi" | "smf" => Some("audio/midi".to_owned()),
                "m4a" => Some("audio/x-m4a".to_owned()),
                "mp3" | "swa" => Some("audio/mp3".to_owned()),
                "wax" => Some("audio/x-ms-wax".to_owned()),
                "wma" => Some("audio/x-ms-wma".to_owned()),
                "3gp" | "3gpp" => Some("video/3gpp".to_owned()),
                "3g2" | "3gp2" => Some("video/3gpp2".to_owned()),
                "asf" => Some("video/x-ms-asf".to_owned()),
                "flv" => Some("video/x-flv".to_owned()),
                "m1a" | "m1s" | "m1v" | "m15" | "m75" | "mp2" | "mpa" | "mpeg" | "mpg" | "mpm" | "mpv" => {
                    Some("video/mpeg".to_owned())
                }
                "m4v" => Some("video/x-m4v".to_owned()),
                "mov" | "qt" => Some("video/quicktime".to_owned()),
                "mp4" | "mpg4" => Some("video/mp4".to_owned()),
                "sdv" => Some("video/sd-video".to_owned()),
                "wm" => Some("video/x-ms-wm".to_owned()),
                "wmv" => Some("video/x-ms-wmv".to_owned()),
                "wvx" => Some("video/x-ms-wvx".to_owned()),
                "spl" => Some("application/futuresplash".to_owned()),
                "swf" => Some("application/x-shockwave-flash".to_owned()),
                _ => ty,
            };
        }

        let resolved = ty?;
        if !find_handler {
            return Some(resolved);
        }

        if TYPES_FLASH.contains(&resolved.as_str()) {
            Some("flash".to_owned())
        } else if TYPES_FMEDIA.contains(&resolved.as_str()) {
            Some("fmedia".to_owned())
        } else if TYPES_QUICKTIME.contains(&resolved.as_str()) {
            Some("quicktime".to_owned())
        } else if TYPES_WMEDIA.contains(&resolved.as_str()) {
            Some("wmedia".to_owned())
        } else if TYPES_MP3.contains(&resolved.as_str()) {
            Some("mp3".to_owned())
        } else {
            None
        }
    }
}

/// Format seconds as `H:MM:SS` or `M:SS` (`SimplePie\Misc::time_hms()` in PHP).
#[must_use]
pub fn time_hms(total_seconds: i64) -> String {
    let hours = total_seconds / 3600;
    let remainder = total_seconds % 3600;
    let minutes = remainder / 60;
    let seconds = remainder % 60;
    if hours > 0 {
        format!("{hours}:{minutes:02}:{seconds:02}")
    } else {
        format!("{minutes}:{seconds:02}")
    }
}

/// A parsed feed item or Atom entry (`SimplePie\Item` in PHP).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Item {
    /// Explicit item ID (`atom:id`, `guid`, `dc:identifier`, or `rdf:about`).
    pub explicit_id: Option<String>,
    /// MD5 hash of `permalink + title + content` (`Item::get_id(true)`).
    pub id_hash: String,
    /// Item title (`Item::get_title()`).
    pub title: Option<String>,
    /// Item summary/description without falling back to full content (`Item::get_description(true)`).
    pub description_only: Option<String>,
    /// Item full content without falling back to description (`Item::get_content(true)`).
    pub content_only: Option<String>,
    /// Item links grouped by relation (`Item::get_links()`).
    pub links: BTreeMap<String, Vec<String>>,
    /// Posting date raw string (`Item::get_date("")`).
    pub date_raw: Option<String>,
    /// Posting date UTC Unix timestamp (`Item::get_date("U")`).
    pub date_timestamp: Option<i64>,
    /// Updated date raw string (`Item::get_updated_date("")`).
    pub updated_raw: Option<String>,
    /// Updated date UTC Unix timestamp (`Item::get_updated_date("U")`).
    pub updated_timestamp: Option<i64>,
    /// Item authors including `<source>` and feed fallback (`Item::get_authors()`).
    pub authors: Vec<Author>,
    /// Item contributors (`Item::get_contributors()`).
    pub contributors: Vec<Author>,
    /// Item categories (`Item::get_categories()`).
    pub categories: Vec<Category>,
    /// Item copyright (`Item::get_copyright()`).
    pub copyright: Option<String>,
    /// Item latitude (`Item::get_latitude()`).
    pub latitude: Option<f64>,
    /// Item longitude (`Item::get_longitude()`).
    pub longitude: Option<f64>,
    /// Item `media:thumbnail` (`Item::get_thumbnail()`).
    pub thumbnail: Option<Thumbnail>,
    /// Item enclosures (`Item::get_enclosures()`).
    pub enclosures: Vec<Enclosure>,
    /// Item `<atom:source>` (`Item::get_source()`).
    pub source: Option<Source>,
    /// Effective base URL for this item (`Item::get_base()`).
    pub base: String,
    /// Raw XML node for `Item::get_item_tags()`.
    pub raw_node: XmlNode,
}

impl Item {
    /// Return the item's unique identifier (`Item::get_id(false)` in PHP).
    ///
    /// Falls back to the MD5 hash of `permalink + title + content` when no explicit ID exists.
    #[must_use]
    pub fn id(&self) -> &str {
        self.explicit_id.as_deref().unwrap_or(&self.id_hash)
    }

    /// Return the forced MD5 hash identifier (`Item::get_id(true)` in PHP).
    #[must_use]
    pub fn id_hashed(&self) -> &str {
        &self.id_hash
    }

    /// Return the item title (`Item::get_title()`).
    #[must_use]
    pub fn title(&self) -> Option<&str> {
        self.title.as_deref()
    }

    /// Return the item description, falling back to full content if none exists
    /// (`Item::get_description(false)` in PHP).
    #[must_use]
    pub fn description(&self) -> Option<&str> {
        self.description_only.as_deref().or(self.content_only.as_deref())
    }

    /// Return only the item summary/description without falling back to content
    /// (`Item::get_description(true)` in PHP).
    #[must_use]
    pub fn description_only(&self) -> Option<&str> {
        self.description_only.as_deref()
    }

    /// Return the item full content, falling back to description if none exists
    /// (`Item::get_content(false)` in PHP).
    #[must_use]
    pub fn content(&self) -> Option<&str> {
        self.content_only.as_deref().or(self.description_only.as_deref())
    }

    /// Return only the item full content without falling back to description
    /// (`Item::get_content(true)` in PHP).
    #[must_use]
    pub fn content_only(&self) -> Option<&str> {
        self.content_only.as_deref()
    }

    /// Return the item permalink: first `"alternate"` link, or first enclosure link
    /// (`Item::get_permalink()` in PHP).
    #[must_use]
    pub fn permalink(&self) -> Option<&str> {
        if let Some(link) = self.link(0, "alternate") {
            return Some(link);
        }
        self.enclosures.first().and_then(|e| e.link.as_deref())
    }

    /// Return a single item link by index and relation (`Item::get_link()`).
    #[must_use]
    pub fn link(&self, key: usize, rel: &str) -> Option<&str> {
        self.links(rel).and_then(|v| v.get(key)).map(String::as_str)
    }

    /// Return all item links matching `rel` (`Item::get_links()`).
    #[must_use]
    pub fn links(&self, rel: &str) -> Option<&[String]> {
        lookup_links(&self.links, rel)
    }

    /// Return the posting date as a UTC Unix timestamp (`Item::get_date("U")`).
    #[must_use]
    pub fn date_timestamp(&self) -> Option<i64> {
        self.date_timestamp
    }

    /// Format the posting date in UTC using PHP `gmdate()` format tokens (`Item::get_gmdate()`).
    #[must_use]
    pub fn gmdate(&self, format: &str) -> Option<String> {
        self.date_timestamp.map(|ts| format_gmdate(format, ts))
    }

    /// Return the updated date as a UTC Unix timestamp (`Item::get_updated_date("U")`).
    #[must_use]
    pub fn updated_timestamp(&self) -> Option<i64> {
        self.updated_timestamp
    }

    /// Format the updated date in UTC using PHP `gmdate()` format tokens (`Item::get_updated_gmdate()`).
    #[must_use]
    pub fn updated_gmdate(&self, format: &str) -> Option<String> {
        self.updated_timestamp.map(|ts| format_gmdate(format, ts))
    }

    /// Return a single author by index (`Item::get_author()`).
    #[must_use]
    pub fn author(&self, key: usize) -> Option<&Author> {
        self.authors.get(key)
    }

    /// Return all authors (`Item::get_authors()`).
    #[must_use]
    pub fn authors(&self) -> &[Author] {
        &self.authors
    }

    /// Return a single contributor by index (`Item::get_contributor()`).
    #[must_use]
    pub fn contributor(&self, key: usize) -> Option<&Author> {
        self.contributors.get(key)
    }

    /// Return all contributors (`Item::get_contributors()`).
    #[must_use]
    pub fn contributors(&self) -> &[Author] {
        &self.contributors
    }

    /// Return a single category by index (`Item::get_category()`).
    #[must_use]
    pub fn category(&self, key: usize) -> Option<&Category> {
        self.categories.get(key)
    }

    /// Return all categories (`Item::get_categories()`).
    #[must_use]
    pub fn categories(&self) -> &[Category] {
        &self.categories
    }

    /// Return the item copyright (`Item::get_copyright()`).
    #[must_use]
    pub fn copyright(&self) -> Option<&str> {
        self.copyright.as_deref()
    }

    /// Return the item latitude (`Item::get_latitude()`).
    #[must_use]
    pub fn latitude(&self) -> Option<f64> {
        self.latitude
    }

    /// Return the item longitude (`Item::get_longitude()`).
    #[must_use]
    pub fn longitude(&self) -> Option<f64> {
        self.longitude
    }

    /// Return the item `media:thumbnail` (`Item::get_thumbnail()`).
    #[must_use]
    pub fn thumbnail(&self) -> Option<&Thumbnail> {
        self.thumbnail.as_ref()
    }

    /// Return a single enclosure by index (`Item::get_enclosure()`).
    #[must_use]
    pub fn enclosure(&self, key: usize) -> Option<&Enclosure> {
        self.enclosures.get(key)
    }

    /// Return all enclosures (`Item::get_enclosures()`).
    #[must_use]
    pub fn enclosures(&self) -> &[Enclosure] {
        &self.enclosures
    }

    /// Return the `<atom:source>` metadata (`Item::get_source()`).
    #[must_use]
    pub fn source(&self) -> Option<&Source> {
        self.source.as_ref()
    }

    /// Return raw XML tags inside this item (`Item::get_item_tags()`).
    #[must_use]
    pub fn item_tags(&self, namespace: &str, tag: &str) -> Option<&[XmlNode]> {
        self.raw_node.child_tags(namespace, tag)
    }
}

/// A parsed RSS or Atom feed (`SimplePie\SimplePie` in PHP).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Feed {
    /// Feed format bitflag (`TYPE_RSS_20`, `TYPE_ATOM_10`, etc.; `SimplePie::get_type()`).
    pub feed_type: u32,
    /// Feed title (`SimplePie::get_title()`).
    pub title: Option<String>,
    /// Feed description or subtitle (`SimplePie::get_description()`).
    pub description: Option<String>,
    /// Feed links grouped by relation (`SimplePie::get_links()`).
    pub links: BTreeMap<String, Vec<String>>,
    /// HTTP `Link` header overrides parsed per RFC 8288.
    pub header_links: BTreeMap<String, Vec<String>>,
    /// Feed authors (`SimplePie::get_authors()`).
    pub authors: Vec<Author>,
    /// Feed contributors (`SimplePie::get_contributors()`).
    pub contributors: Vec<Author>,
    /// Feed categories (`SimplePie::get_categories()`).
    pub categories: Vec<Category>,
    /// Feed copyright (`SimplePie::get_copyright()`).
    pub copyright: Option<String>,
    /// Feed language (`SimplePie::get_language()`).
    pub language: Option<String>,
    /// Feed latitude (`SimplePie::get_latitude()`).
    pub latitude: Option<f64>,
    /// Feed longitude (`SimplePie::get_longitude()`).
    pub longitude: Option<f64>,
    /// Effective feed base URL (`SimplePie::get_base()`).
    pub base: String,
    /// Feed logo/image metadata (`SimplePie::get_image_*()`).
    pub image: FeedImage,
    /// Feed items (already ordered according to `ParserConfig::order_by_date`).
    pub items: Vec<Item>,
    /// Final feed URL after redirects/autodiscovery (`SimplePie::subscribe_url(false)`).
    pub feed_url: Option<String>,
    /// Permanent URL (original URL or first HTTP 301 target; `SimplePie::subscribe_url(true)`).
    pub permanent_url: Option<String>,
    /// Last HTTP status code (`SimplePie::status_code()`).
    pub status_code: u16,
    /// Detected input character encoding.
    pub detected_encoding: String,
    /// All candidate feed URLs discovered during autodiscovery (`SimplePie::get_all_discovered_feeds()`).
    pub discovered_feeds: Vec<String>,
    /// Raw parsed XML root for `get_feed_tags()`, `get_channel_tags()`, and `get_image_tags()`.
    pub raw_root: XmlNode,
}

impl Feed {
    /// Return the feed format bitflag (`SimplePie::get_type()`).
    #[must_use]
    pub fn feed_type(&self) -> u32 {
        self.feed_type
    }

    /// Return the feed title (`SimplePie::get_title()`).
    #[must_use]
    pub fn title(&self) -> Option<&str> {
        self.title.as_deref()
    }

    /// Return the feed description (`SimplePie::get_description()`).
    #[must_use]
    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    /// Return the feed's first `"alternate"` link (`SimplePie::get_permalink()`).
    #[must_use]
    pub fn permalink(&self) -> Option<&str> {
        self.link(0, "alternate")
    }

    /// Return a single feed link by index and relation (`SimplePie::get_link()`).
    #[must_use]
    pub fn link(&self, key: usize, rel: &str) -> Option<&str> {
        self.links(rel).and_then(|v| v.get(key)).map(String::as_str)
    }

    /// Return all feed links matching `rel`, preferring HTTP `Link` header matches
    /// (`SimplePie::get_links()`).
    #[must_use]
    pub fn links(&self, rel: &str) -> Option<&[String]> {
        if let Some(hdr) = self.header_links.get(&rel.to_ascii_lowercase())
            && !hdr.is_empty()
        {
            return Some(hdr.as_slice());
        }
        lookup_links(&self.links, rel)
    }

    /// Return the feed subscription URL (`SimplePie::subscribe_url($permanent)`).
    #[must_use]
    pub fn subscribe_url(&self, permanent: bool) -> Option<&str> {
        if permanent {
            self.permanent_url.as_deref()
        } else {
            self.feed_url.as_deref()
        }
    }

    /// Return a single feed author by index (`SimplePie::get_author()`).
    #[must_use]
    pub fn author(&self, key: usize) -> Option<&Author> {
        self.authors.get(key)
    }

    /// Return all feed authors (`SimplePie::get_authors()`).
    #[must_use]
    pub fn authors(&self) -> &[Author] {
        &self.authors
    }

    /// Return a single feed contributor by index (`SimplePie::get_contributor()`).
    #[must_use]
    pub fn contributor(&self, key: usize) -> Option<&Author> {
        self.contributors.get(key)
    }

    /// Return all feed contributors (`SimplePie::get_contributors()`).
    #[must_use]
    pub fn contributors(&self) -> &[Author] {
        &self.contributors
    }

    /// Return a single feed category by index (`SimplePie::get_category()`).
    #[must_use]
    pub fn category(&self, key: usize) -> Option<&Category> {
        self.categories.get(key)
    }

    /// Return all feed categories (`SimplePie::get_categories()`).
    #[must_use]
    pub fn categories(&self) -> &[Category] {
        &self.categories
    }

    /// Return the feed copyright (`SimplePie::get_copyright()`).
    #[must_use]
    pub fn copyright(&self) -> Option<&str> {
        self.copyright.as_deref()
    }

    /// Return the feed language (`SimplePie::get_language()`).
    #[must_use]
    pub fn language(&self) -> Option<&str> {
        self.language.as_deref()
    }

    /// Return the feed latitude (`SimplePie::get_latitude()`).
    #[must_use]
    pub fn latitude(&self) -> Option<f64> {
        self.latitude
    }

    /// Return the feed longitude (`SimplePie::get_longitude()`).
    #[must_use]
    pub fn longitude(&self) -> Option<f64> {
        self.longitude
    }

    /// Return the effective feed base URL (`SimplePie::get_base()`).
    #[must_use]
    pub fn base(&self) -> &str {
        &self.base
    }

    /// Return the detected input encoding name (`SimplePie::get_encoding()`).
    #[must_use]
    pub fn encoding(&self) -> &str {
        &self.detected_encoding
    }

    /// Return the feed logo/image metadata (`SimplePie::get_image_*()`).
    #[must_use]
    pub fn image(&self) -> &FeedImage {
        &self.image
    }

    /// Return the feed image URL (`SimplePie::get_image_url()`).
    #[must_use]
    pub fn image_url(&self) -> Option<&str> {
        self.image.url.as_deref()
    }

    /// Return the feed image title (`SimplePie::get_image_title()`).
    #[must_use]
    pub fn image_title(&self) -> Option<&str> {
        self.image.title.as_deref()
    }

    /// Return the feed image link (`SimplePie::get_image_link()`).
    #[must_use]
    pub fn image_link(&self) -> Option<&str> {
        self.image.link.as_deref()
    }

    /// Return the feed image width (`SimplePie::get_image_width()`).
    #[must_use]
    pub fn image_width(&self) -> Option<i32> {
        self.image.width
    }

    /// Return the feed image height (`SimplePie::get_image_height()`).
    #[must_use]
    pub fn image_height(&self) -> Option<i32> {
        self.image.height
    }

    /// Return the number of items, optionally capped at `max` (`SimplePie::get_item_quantity()`).
    #[must_use]
    pub fn item_quantity(&self, max: usize) -> usize {
        if max == 0 {
            self.items.len()
        } else {
            self.items.len().min(max)
        }
    }

    /// Return a single item by index (`SimplePie::get_item()`).
    #[must_use]
    pub fn item(&self, key: usize) -> Option<&Item> {
        self.items.get(key)
    }

    /// Return all items (`SimplePie::get_items(0, 0)`).
    #[must_use]
    pub fn items(&self) -> &[Item] {
        &self.items
    }

    /// Return a slice of items matching `SimplePie::get_items($start, $end)` semantics
    /// (`end == 0` means all remaining items from `start`).
    #[must_use]
    pub fn items_slice(&self, start: usize, end: usize) -> &[Item] {
        if start >= self.items.len() {
            return &[];
        }
        if end == 0 {
            &self.items[start..]
        } else {
            let stop = start.saturating_add(end).min(self.items.len());
            &self.items[start..stop]
        }
    }

    /// Return the HTTP status code from fetching this feed (`SimplePie::status_code()`).
    #[must_use]
    pub fn status_code(&self) -> u16 {
        self.status_code
    }

    /// Return all candidate feed URLs found by autodiscovery (`SimplePie::get_all_discovered_feeds()`).
    #[must_use]
    pub fn discovered_feeds(&self) -> &[String] {
        &self.discovered_feeds
    }

    /// Return raw feed-level XML tags (`SimplePie::get_feed_tags()`).
    #[must_use]
    pub fn feed_tags(&self, namespace: &str, tag: &str) -> Option<&[XmlNode]> {
        use crate::constants::{
            NAMESPACE_ATOM_03, NAMESPACE_ATOM_10, NAMESPACE_RDF, NAMESPACE_RSS_20, TYPE_ATOM_03,
            TYPE_ATOM_10, TYPE_RSS_RDF, TYPE_RSS_SYNDICATION,
        };
        if (self.feed_type & TYPE_ATOM_10) != 0 {
            return self
                .raw_root
                .child_tags(NAMESPACE_ATOM_10, "feed")
                .and_then(|v| v.first())
                .and_then(|n| n.child_tags(namespace, tag));
        }
        if (self.feed_type & TYPE_ATOM_03) != 0 {
            return self
                .raw_root
                .child_tags(NAMESPACE_ATOM_03, "feed")
                .and_then(|v| v.first())
                .and_then(|n| n.child_tags(namespace, tag));
        }
        if (self.feed_type & TYPE_RSS_RDF) != 0 {
            return self
                .raw_root
                .child_tags(NAMESPACE_RDF, "RDF")
                .and_then(|v| v.first())
                .and_then(|n| n.child_tags(namespace, tag));
        }
        if (self.feed_type & TYPE_RSS_SYNDICATION) != 0 {
            return self
                .raw_root
                .child_tags(NAMESPACE_RSS_20, "rss")
                .and_then(|v| v.first())
                .and_then(|n| n.child_tags(namespace, tag));
        }
        None
    }

    /// Return raw channel-level XML tags (`SimplePie::get_channel_tags()`).
    #[must_use]
    pub fn channel_tags(&self, namespace: &str, tag: &str) -> Option<&[XmlNode]> {
        use crate::constants::{
            NAMESPACE_RSS_10, NAMESPACE_RSS_20, NAMESPACE_RSS_090, TYPE_ATOM_ALL, TYPE_RSS_10, TYPE_RSS_090,
            TYPE_RSS_SYNDICATION,
        };
        if (self.feed_type & TYPE_ATOM_ALL) != 0 {
            return self.feed_tags(namespace, tag);
        }
        if (self.feed_type & TYPE_RSS_10) != 0 {
            return self
                .feed_tags(NAMESPACE_RSS_10, "channel")
                .and_then(|v| v.first())
                .and_then(|n| n.child_tags(namespace, tag));
        }
        if (self.feed_type & TYPE_RSS_090) != 0 {
            return self
                .feed_tags(NAMESPACE_RSS_090, "channel")
                .and_then(|v| v.first())
                .and_then(|n| n.child_tags(namespace, tag));
        }
        if (self.feed_type & TYPE_RSS_SYNDICATION) != 0 {
            return self
                .feed_tags(NAMESPACE_RSS_20, "channel")
                .and_then(|v| v.first())
                .and_then(|n| n.child_tags(namespace, tag));
        }
        None
    }

    /// Return raw image-level XML tags (`SimplePie::get_image_tags()`).
    #[must_use]
    pub fn image_tags(&self, namespace: &str, tag: &str) -> Option<&[XmlNode]> {
        use crate::constants::{
            NAMESPACE_RSS_10, NAMESPACE_RSS_20, NAMESPACE_RSS_090, TYPE_RSS_10, TYPE_RSS_090,
            TYPE_RSS_SYNDICATION,
        };
        if (self.feed_type & TYPE_RSS_10) != 0 {
            return self
                .feed_tags(NAMESPACE_RSS_10, "image")
                .and_then(|v| v.first())
                .and_then(|n| n.child_tags(namespace, tag));
        }
        if (self.feed_type & TYPE_RSS_090) != 0 {
            return self
                .feed_tags(NAMESPACE_RSS_090, "image")
                .and_then(|v| v.first())
                .and_then(|n| n.child_tags(namespace, tag));
        }
        if (self.feed_type & TYPE_RSS_SYNDICATION) != 0 {
            return self
                .channel_tags(NAMESPACE_RSS_20, "image")
                .and_then(|v| v.first())
                .and_then(|n| n.child_tags(namespace, tag));
        }
        None
    }

    /// Merge items from multiple feeds, sorted by date descending (dateless items first),
    /// with optional per-feed limit and slice (`SimplePie::merge_items()` in PHP).
    #[must_use]
    pub fn merge_items(feeds: &[Feed], start: usize, end: usize, limit_per_feed: usize) -> Vec<Item> {
        let mut merged = Vec::new();
        for feed in feeds {
            let take_count = if limit_per_feed == 0 {
                feed.items.len()
            } else {
                feed.items.len().min(limit_per_feed)
            };
            merged.extend(feed.items.iter().take(take_count).cloned());
        }
        sort_items_by_date(&mut merged);

        if start >= merged.len() {
            return Vec::new();
        }
        if end == 0 {
            merged.into_iter().skip(start).collect()
        } else {
            merged.into_iter().skip(start).take(end).collect()
        }
    }
}

/// Sort items matching `SimplePie::sort_items()` in PHP: items without dates sort to the top,
/// and dated items sort newest-first.
pub(crate) fn sort_items_by_date(items: &mut [Item]) {
    items.sort_by(|a, b| match (a.date_timestamp, b.date_timestamp) {
        (Some(ta), Some(tb)) => tb.cmp(&ta),
        (Some(_), None) => std::cmp::Ordering::Greater,
        (None, Some(_)) => std::cmp::Ordering::Less,
        (None, None) => std::cmp::Ordering::Equal,
    });
}

fn lookup_links<'a>(map: &'a BTreeMap<String, Vec<String>>, rel: &str) -> Option<&'a [String]> {
    if let Some(list) = map.get(rel) {
        return Some(list.as_slice());
    }
    if let Some(short) = rel.strip_prefix(IANA_LINK_RELATIONS_REGISTRY)
        && let Some(list) = map.get(short)
    {
        return Some(list.as_slice());
    }
    let full = format!("{IANA_LINK_RELATIONS_REGISTRY}{rel}");
    map.get(&full).map(Vec::as_slice)
}

/// Deduplicate a cloneable vector preserving first-seen order.
pub(crate) fn unique_vec<T: Clone + Eq + std::hash::Hash>(items: Vec<T>) -> Vec<T> {
    let mut seen = HashSet::with_capacity(items.len());
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        if seen.insert(item.clone()) {
            out.push(item);
        }
    }
    out
}
