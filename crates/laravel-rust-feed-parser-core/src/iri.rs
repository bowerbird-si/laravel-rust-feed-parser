// Ported from simplepie/simplepie 1.9.0 (BSD-3-Clause)
// Source: src/IRI.php, src/Misc.php (absolutize_url)

//! IRI / URL absolutization and normalization.
//!
//! Mirrors `SimplePie\IRI::absolutize()` and `SimplePie\Misc::absolutize_url()` in PHP.

use url::Url;

/// Resolve a relative URL or IRI against a base URL using RFC 3986 rules,
/// matching `SimplePie\IRI::absolutize()` and `SimplePie\Misc::absolutize_url()` in PHP.
///
/// Returns `None` if neither `relative` nor `base` produces a valid absolute URL.
#[must_use]
pub fn absolutize_url(relative: &str, base: &str) -> Option<String> {
    let rel = relative.trim();
    let base_trimmed = base.trim();

    if rel.is_empty() {
        if base_trimmed.is_empty() {
            return None;
        }
        // RFC 3986 / SimplePie: empty relative reference strips any fragment from base
        let mut parsed = Url::parse(base_trimmed).ok()?;
        parsed.set_fragment(None);
        return Some(normalize_url_output(&parsed));
    }

    if base_trimmed.is_empty() {
        let parsed = Url::parse(rel).ok()?;
        return Some(normalize_url_output(&parsed));
    }

    let base_url = Url::parse(base_trimmed).ok()?;
    let joined = base_url.join(rel).ok()?;
    Some(normalize_url_output(&joined))
}

fn normalize_url_output(url: &Url) -> String {
    // `url::Url` already lowercases scheme and host, removes dot segments, strips default
    // ports (80 for http, 443 for https), and normalizes empty path with authority to `/`.
    url.as_str().to_owned()
}

/// Extract the lowercase scheme from a URL string if present.
#[must_use]
pub fn url_scheme(url: &str) -> Option<String> {
    let trimmed = url.trim();
    let colon = trimmed.find(':')?;
    let scheme = &trimmed[..colon];
    if scheme.is_empty() {
        return None;
    }
    let mut chars = scheme.chars();
    let first = chars.next()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) {
        return None;
    }
    Some(scheme.to_ascii_lowercase())
}

/// Returns `true` if `s` is a valid non-colon IANA link relation segment
/// (`SimplePie\Misc::is_isegment_nz_nc()` in PHP).
#[must_use]
pub fn is_isegment_nz_nc(s: &str) -> bool {
    !s.is_empty() && !s.contains(':') && !s.contains('/') && !s.contains(' ')
}
