// Ported from simplepie/simplepie 1.9.0 (BSD-3-Clause)
// Source: src/Misc.php (xml_encoding, change_encoding), src/XML/Declaration/Parser.php

//! XML character-set detection and transcoding to UTF-8.
//!
//! Mirrors `SimplePie\Misc::xml_encoding()` and `SimplePie\Misc::change_encoding()` in PHP.

use encoding_rs::Encoding;

use crate::error::FeedError;
use crate::limits::ParseLimits;

/// Detect candidate XML character encodings from BOM and XML declaration.
///
/// Mirrors `SimplePie\Misc::xml_encoding()` in PHP.
#[must_use]
pub fn detect_xml_encodings(data: &[u8]) -> Vec<String> {
    let mut encodings = Vec::new();

    if data.starts_with(&[0x00, 0x00, 0xFE, 0xFF]) {
        encodings.push("UTF-32BE".to_owned());
    } else if data.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) {
        encodings.push("UTF-32LE".to_owned());
    } else if data.starts_with(&[0xFE, 0xFF]) {
        encodings.push("UTF-16BE".to_owned());
    } else if data.starts_with(&[0xFF, 0xFE]) {
        encodings.push("UTF-16LE".to_owned());
    } else if data.starts_with(&[0xEF, 0xBB, 0xBF]) {
        encodings.push("UTF-8".to_owned());
    } else if data.starts_with(&[
        0x00, 0x00, 0x00, b'<', 0x00, 0x00, 0x00, b'?', 0x00, 0x00, 0x00, b'x', 0x00, 0x00, 0x00, b'm', 0x00,
        0x00, 0x00, b'l',
    ]) {
        if let Some(pos) = find_subslice(data, &[0x00, 0x00, 0x00, b'?', 0x00, 0x00, 0x00, b'>'])
            && pos >= 20
            && let Ok(decl) = decode_utf32(&data[20..pos], true)
            && let Some(enc) = parse_xml_declaration_encoding(&decl)
        {
            encodings.push(enc);
        }
        encodings.push("UTF-32BE".to_owned());
    } else if data.starts_with(&[
        b'<', 0x00, 0x00, 0x00, b'?', 0x00, 0x00, 0x00, b'x', 0x00, 0x00, 0x00, b'm', 0x00, 0x00, 0x00, b'l',
        0x00, 0x00, 0x00,
    ]) {
        if let Some(pos) = find_subslice(data, &[b'?', 0x00, 0x00, 0x00, b'>', 0x00, 0x00, 0x00])
            && pos >= 20
            && let Ok(decl) = decode_utf32(&data[20..pos], false)
            && let Some(enc) = parse_xml_declaration_encoding(&decl)
        {
            encodings.push(enc);
        }
        encodings.push("UTF-32LE".to_owned());
    } else if data.starts_with(&[0x00, b'<', 0x00, b'?', 0x00, b'x', 0x00, b'm', 0x00, b'l']) {
        if let Some(pos) = find_subslice(data, &[0x00, b'?', 0x00, b'>'])
            && pos >= 10
        {
            let (decl, _, _) = encoding_rs::UTF_16BE.decode(&data[10..pos]);
            if let Some(enc) = parse_xml_declaration_encoding(&decl) {
                encodings.push(enc);
            }
        }
        encodings.push("UTF-16BE".to_owned());
    } else if data.starts_with(&[b'<', 0x00, b'?', 0x00, b'x', 0x00, b'm', 0x00, b'l', 0x00]) {
        if let Some(pos) = find_subslice(data, &[b'?', 0x00, b'>', 0x00])
            && pos >= 10
        {
            let (decl, _, _) = encoding_rs::UTF_16LE.decode(&data[10..pos]);
            if let Some(enc) = parse_xml_declaration_encoding(&decl) {
                encodings.push(enc);
            }
        }
        encodings.push("UTF-16LE".to_owned());
    } else if data.starts_with(b"<?xml") {
        if let Some(pos) = find_subslice(data, b"?>")
            && pos >= 5
            && let Ok(decl) = std::str::from_utf8(&data[5..pos])
            && let Some(enc) = parse_xml_declaration_encoding(decl)
        {
            encodings.push(enc);
        }
        encodings.push("UTF-8".to_owned());
    } else {
        encodings.push("UTF-8".to_owned());
    }

    encodings
}

/// Decode raw feed bytes to a UTF-8 string, enforcing `limits.max_document_bytes`.
///
/// If `input_encoding` is provided, it takes precedence over BOM / XML declaration detection
/// (matching `SimplePie::set_input_encoding()` in PHP).
pub fn decode_to_utf8(
    raw: &[u8],
    input_encoding: Option<&str>,
    limits: &ParseLimits,
) -> Result<(String, String), FeedError> {
    decode_to_utf8_with_http_charset(raw, input_encoding, None, limits)
}

/// Decode raw feed bytes to a UTF-8 string, incorporating an optional HTTP `Content-Type`
/// header charset for XML MIME types (matching `SimplePie::init()` RFC 3023 precedence).
pub(crate) fn decode_to_utf8_with_http_charset(
    raw: &[u8],
    input_encoding: Option<&str>,
    content_type: Option<&str>,
    limits: &ParseLimits,
) -> Result<(String, String), FeedError> {
    if raw.len() > limits.max_document_bytes {
        return Err(FeedError::LimitExceeded {
            limit: "max_document_bytes",
            detail: format!(
                "input length {} exceeds limit {}",
                raw.len(),
                limits.max_document_bytes
            ),
        });
    }

    let mut candidates = Vec::new();
    let mut push_unique = |enc: String| {
        let trimmed = enc.trim();
        if !trimmed.is_empty()
            && !candidates
                .iter()
                .any(|c: &String| c.eq_ignore_ascii_case(trimmed))
        {
            candidates.push(trimmed.to_owned());
        }
    };

    if let Some(override_enc) = input_encoding {
        push_unique(override_enc.to_owned());
    }

    if let Some(ct) = content_type
        && let Some(http_charset) = extract_xml_http_charset(ct)
    {
        push_unique(http_charset);
    }

    for enc in detect_xml_encodings(raw) {
        push_unique(enc);
    }

    push_unique("UTF-8".to_owned());
    push_unique("ISO-8859-1".to_owned());

    for enc_name in &candidates {
        if let Ok(decoded) = transcode_bytes(raw, enc_name) {
            let cleaned = strip_leading_bom_and_normalize_decl(&decoded);
            if cleaned.len() > limits.max_total_text_bytes {
                return Err(FeedError::LimitExceeded {
                    limit: "max_total_text_bytes",
                    detail: format!(
                        "decoded document size {} exceeds limit {}",
                        cleaned.len(),
                        limits.max_total_text_bytes
                    ),
                });
            }
            return Ok((cleaned, enc_name.clone()));
        }
    }

    Err(FeedError::Encoding(format!(
        "could not decode input using candidates: {}",
        candidates.join(", ")
    )))
}

fn extract_xml_http_charset(content_type: &str) -> Option<String> {
    let mime = crate::discovery::parse_mime(content_type);
    let is_xml_mime = matches!(
        mime.as_str(),
        "application/xml"
            | "application/xml-dtd"
            | "application/xml-external-parsed-entity"
            | "text/xml"
            | "text/xml-external-parsed-entity"
    ) || ((mime.starts_with("application/") || mime.starts_with("text/"))
        && mime.ends_with("+xml"));

    if !is_xml_mime {
        return None;
    }

    // Parse RFC 9110 media-type parameters respecting quoted-string values so `;` inside
    // quoted parameters cannot be mistaken for a `charset` parameter.
    let bytes = content_type.as_bytes();
    let first_semi = bytes.iter().position(|&b| b == b';')?;
    let mut i = first_semi + 1;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b';') {
            i += 1;
        }
        let name_start = i;
        while i < bytes.len() && bytes[i] != b'=' && bytes[i] != b';' {
            i += 1;
        }
        let name = content_type[name_start..i].trim();
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1; // skip '='
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let value = if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let mut unescaped = String::new();
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    if let Some(ch) = content_type[i + 1..].chars().next() {
                        unescaped.push(ch);
                        i += 1 + ch.len_utf8();
                    } else {
                        i += 1;
                    }
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    let ch = content_type[i..].chars().next().unwrap_or('\0');
                    unescaped.push(ch);
                    i += ch.len_utf8();
                }
            }
            // Advance to next ';' if trailing chars exist after closing quote
            while i < bytes.len() && bytes[i] != b';' {
                i += 1;
            }
            unescaped
        } else {
            let val_start = i;
            while i < bytes.len() && bytes[i] != b';' {
                i += 1;
            }
            content_type[val_start..i].trim().to_owned()
        };

        if name.eq_ignore_ascii_case("charset") {
            let cleaned = value.trim();
            if !cleaned.is_empty() {
                return Some(cleaned.to_ascii_uppercase());
            }
        }
    }
    None
}

fn transcode_bytes(raw: &[u8], label: &str) -> Result<String, FeedError> {
    let upper = label.trim().to_ascii_uppercase();
    match upper.as_str() {
        "UTF-32BE" | "UTF32BE" => {
            let body = raw.strip_prefix(&[0x00, 0x00, 0xFE, 0xFF]).unwrap_or(raw);
            decode_utf32(body, true)
        }
        "UTF-32LE" | "UTF32LE" => {
            let body = raw.strip_prefix(&[0xFF, 0xFE, 0x00, 0x00]).unwrap_or(raw);
            decode_utf32(body, false)
        }
        "UTF-32" | "UTF32" => {
            if let Some(body) = raw.strip_prefix(&[0x00, 0x00, 0xFE, 0xFF]) {
                decode_utf32(body, true)
            } else if let Some(body) = raw.strip_prefix(&[0xFF, 0xFE, 0x00, 0x00]) {
                decode_utf32(body, false)
            } else {
                decode_utf32(raw, true)
            }
        }
        "UTF-16BE" | "UTF16BE" => {
            let body = raw.strip_prefix(&[0xFE, 0xFF]).unwrap_or(raw);
            let (cow, had_errors) = encoding_rs::UTF_16BE.decode_without_bom_handling(body);
            if had_errors {
                return Err(FeedError::Encoding(format!("invalid {label} byte sequence")));
            }
            Ok(cow.into_owned())
        }
        "UTF-16LE" | "UTF16LE" => {
            let body = raw.strip_prefix(&[0xFF, 0xFE]).unwrap_or(raw);
            let (cow, had_errors) = encoding_rs::UTF_16LE.decode_without_bom_handling(body);
            if had_errors {
                return Err(FeedError::Encoding(format!("invalid {label} byte sequence")));
            }
            Ok(cow.into_owned())
        }
        "UTF-8" | "UTF8" | "US-ASCII" | "ASCII" => {
            let body = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw);
            std::str::from_utf8(body)
                .map(ToOwned::to_owned)
                .map_err(|err| FeedError::Encoding(format!("invalid UTF-8: {err}")))
        }
        _ => {
            // Note: ISO-8859-1 is mapped to windows-1252 in WHATWG Encoding Standard,
            // which matches SimplePie / browser handling of Latin-1 feeds.
            let encoding = Encoding::for_label(label.trim().as_bytes())
                .ok_or_else(|| FeedError::Encoding(format!("unknown encoding: {label}")))?;
            let (cow, _, had_errors) = encoding.decode(raw);
            if had_errors {
                return Err(FeedError::Encoding(format!(
                    "decoding error for encoding: {label}"
                )));
            }
            Ok(cow.into_owned())
        }
    }
}

fn decode_utf32(bytes: &[u8], big_endian: bool) -> Result<String, FeedError> {
    if !bytes.len().is_multiple_of(4) {
        return Err(FeedError::Encoding(
            "UTF-32 input length is not a multiple of 4".to_owned(),
        ));
    }
    let mut out = String::with_capacity(bytes.len() / 4);
    let (chunks, _) = bytes.as_chunks::<4>();
    for &arr in chunks {
        let code = if big_endian {
            u32::from_be_bytes(arr)
        } else {
            u32::from_le_bytes(arr)
        };
        let ch = char::from_u32(code)
            .ok_or_else(|| FeedError::Encoding(format!("invalid UTF-32 code point: U+{code:X}")))?;
        out.push(ch);
    }
    Ok(out)
}

fn strip_leading_bom_and_normalize_decl(s: &str) -> String {
    let stripped = s.strip_prefix('\u{FEFF}').unwrap_or(s);
    // Strip the XML declaration encoding attribute mismatch once already transcoded to UTF-8
    // by keeping the XML content directly after any BOM.
    stripped.to_owned()
}

/// Extract the `encoding="..."` attribute from the body of an `<?xml ... ?>` declaration.
pub(crate) fn parse_xml_declaration_encoding(decl_body: &str) -> Option<String> {
    let bytes = decl_body.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // Skip whitespace
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let key_start = i;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'-') {
            i += 1;
        }
        let key = &bytes[key_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            i += 1;
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let quote = bytes[i];
        if quote != b'"' && quote != b'\'' {
            break;
        }
        i += 1;
        let val_start = i;
        while i < bytes.len() && bytes[i] != quote {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let val = std::str::from_utf8(&bytes[val_start..i]).ok();
        i += 1;
        if key == b"encoding"
            && let Some(val) = val
            && !val.is_empty()
        {
            return Some(val.to_owned());
        }
    }
    None
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}
