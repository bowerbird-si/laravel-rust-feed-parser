// Ported from simplepie/simplepie 1.9.0 (BSD-3-Clause)
// Source: src/Parse/Date.php

//! Feed date parser and UTC formatter.
//!
//! Mirrors `SimplePie\Parse\Date` in PHP: W3C-DTF / ISO-8601, RFC 2822 / RFC 822
//! (with comments, named timezones, and 2-digit years), RFC 850, C99 `asctime()`,
//! and multilingual day and month names.

/// Parse a feed date string into a UTC Unix timestamp in seconds.
///
/// Mirrors `SimplePie\Parse\Date::parse()` in PHP.
#[must_use]
pub fn parse_date(input: &str) -> Option<i64> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }

    parse_w3cdtf(trimmed)
        .or_else(|| parse_rfc2822(trimmed))
        .or_else(|| parse_rfc850(trimmed))
        .or_else(|| parse_asctime(trimmed))
}

/// Remove nested RFC 2822 parenthesized comments (`SimplePie\Parse\Date::remove_rfc2822_comments()`).
#[must_use]
pub fn remove_rfc2822_comments(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut depth: usize = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            if depth == 0 {
                out.push(bytes[i + 1] as char);
            }
            i += 2;
            continue;
        }
        if b == b'(' {
            depth += 1;
            i += 1;
            continue;
        }
        if b == b')' && depth > 0 {
            depth -= 1;
            i += 1;
            continue;
        }
        if depth == 0 {
            let ch = input[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        } else {
            i += 1;
        }
    }

    out
}

/// Parse W3C-DTF / ISO-8601 date strings (`SimplePie\Parse\Date::date_w3cdtf()`).
#[must_use]
pub fn parse_w3cdtf(date: &str) -> Option<i64> {
    let bytes = date.as_bytes();
    if bytes.len() < 4 || !bytes[..4].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let year: i32 = date[..4].parse().ok()?;
    let mut i = 4;

    let mut month: u32 = 1;
    let mut day: u32 = 1;
    let mut hour: i64 = 0;
    let mut minute: i64 = 0;
    let mut second: i64 = 0;
    let mut tz_offset: i64 = 0;

    if i < bytes.len() {
        if bytes[i] == b'-' {
            i += 1;
        }
        if i + 2 > bytes.len() || !bytes[i..i + 2].iter().all(u8::is_ascii_digit) {
            return None;
        }
        month = date[i..i + 2].parse().ok()?;
        i += 2;
    }

    if i < bytes.len() {
        if bytes[i] == b'-' {
            i += 1;
        }
        if i + 2 > bytes.len() || !bytes[i..i + 2].iter().all(u8::is_ascii_digit) {
            return None;
        }
        day = date[i..i + 2].parse().ok()?;
        i += 2;
    }

    if i < bytes.len() {
        // Time separator: T, t, tab, or space (one or more)
        let sep_start = i;
        while i < bytes.len() && matches!(bytes[i], b'T' | b't' | b'\t' | b' ') {
            i += 1;
        }
        if i == sep_start {
            return None;
        }
        if i + 2 > bytes.len() || !bytes[i..i + 2].iter().all(u8::is_ascii_digit) {
            return None;
        }
        hour = date[i..i + 2].parse().ok()?;
        i += 2;

        // Optional minute
        if i < bytes.len() && (bytes[i] == b':' || bytes[i].is_ascii_digit()) {
            if bytes[i] == b':' {
                i += 1;
            }
            if i + 2 > bytes.len() || !bytes[i..i + 2].iter().all(u8::is_ascii_digit) {
                return None;
            }
            minute = date[i..i + 2].parse().ok()?;
            i += 2;

            // Optional second
            if i < bytes.len() && (bytes[i] == b':' || bytes[i].is_ascii_digit()) {
                if bytes[i] == b':' {
                    i += 1;
                }
                if i + 2 > bytes.len() || !bytes[i..i + 2].iter().all(u8::is_ascii_digit) {
                    return None;
                }
                second = date[i..i + 2].parse().ok()?;
                i += 2;

                // Optional fractional seconds (`.` or `,` in PHP regex `.` matched any char)
                if i < bytes.len() && bytes[i] == b'.' {
                    i += 1;
                    let frac_start = i;
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                    if i > frac_start {
                        // Round half away from zero to match PHP's round()
                        let first_digit = bytes[frac_start] - b'0';
                        if first_digit >= 5 {
                            second += 1;
                        }
                    }
                }
            }
        }

        // Timezone is required when time is present in SimplePie's W3C-DTF parser
        if i >= bytes.len() {
            return None;
        }
        if bytes[i] == b'Z' {
            i += 1;
        } else if bytes[i] == b'+' || bytes[i] == b'-' {
            let sign: i64 = if bytes[i] == b'-' { -1 } else { 1 };
            i += 1;
            let tz_h_start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() && i - tz_h_start < 2 {
                i += 1;
            }
            if i == tz_h_start {
                return None;
            }
            let tz_hour: i64 = date[tz_h_start..i].parse().ok()?;
            if i < bytes.len() && bytes[i] == b':' {
                i += 1;
            }
            let tz_m_start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() && i - tz_m_start < 2 {
                i += 1;
            }
            if i == tz_m_start {
                return None;
            }
            let tz_min: i64 = date[tz_m_start..i].parse().ok()?;
            tz_offset = sign * (tz_hour * 3600 + tz_min * 60);
        } else {
            return None;
        }
    }

    if i != bytes.len() {
        return None;
    }

    let base = gmmktime(year, month, day, hour, minute, second)?;
    Some(base - tz_offset)
}

/// Parse RFC 2822 / RFC 822 dates (`SimplePie\Parse\Date::date_rfc2822()`).
#[must_use]
pub fn parse_rfc2822(date: &str) -> Option<i64> {
    let cleaned = remove_rfc2822_comments(date);
    let mut s = cleaned.trim();

    // Optional day name followed by comma
    if let Some(comma) = s.find(',') {
        let day_token = s[..comma].trim();
        if lookup_day(day_token).is_some() {
            s = s[comma + 1..].trim_start();
        }
    }

    let tokens: Vec<&str> = s.split_whitespace().collect();
    if tokens.len() < 5 {
        return None;
    }

    let day: u32 = tokens[0].parse().ok()?;
    let month = lookup_month(tokens[1])?;
    let mut year: i32 = tokens[2].parse().ok()?;
    if !(1..=31).contains(&day) || tokens[2].len() < 2 || tokens[2].len() > 4 {
        return None;
    }

    let (hour, minute, second) = parse_hms(tokens[3], true)?;
    let tz_offset = parse_timezone(tokens[4])?;

    if year < 50 {
        year += 2000;
    } else if year < 1000 {
        year += 1900;
    }

    let base = gmmktime(year, month, day, hour, minute, second)?;
    Some(base - tz_offset)
}

/// Parse RFC 850 dates (`Sunday, 06-Nov-94 08:49:37 GMT`).
#[must_use]
pub fn parse_rfc850(date: &str) -> Option<i64> {
    let comma = date.find(',')?;
    let day_name = date[..comma].trim();
    lookup_day(day_name)?;

    let rest = date[comma + 1..].trim();
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.len() != 3 {
        return None;
    }

    let dmy: Vec<&str> = tokens[0].split('-').collect();
    if dmy.len() != 3 {
        return None;
    }
    let day: u32 = dmy[0].parse().ok()?;
    let month = lookup_month(dmy[1])?;
    if dmy[2].len() != 2 {
        return None;
    }
    let mut year: i32 = dmy[2].parse().ok()?;
    if year < 50 {
        year += 2000;
    } else {
        year += 1900;
    }

    let (hour, minute, second) = parse_hms(tokens[1], false)?;
    let tz_offset = parse_alpha_timezone(tokens[2])?;

    let base = gmmktime(year, month, day, hour, minute, second)?;
    Some(base - tz_offset)
}

/// Parse C99 `asctime()` dates (`Sun Nov  6 08:49:37 1994`).
#[must_use]
pub fn parse_asctime(date: &str) -> Option<i64> {
    let trimmed = date.trim_end_matches(['\n', '\0']);
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    if tokens.len() != 5 {
        return None;
    }
    lookup_day(tokens[0])?;
    let month = lookup_month(tokens[1])?;
    let day: u32 = tokens[2].parse().ok()?;
    let (hour, minute, second) = parse_hms(tokens[3], false)?;
    if tokens[4].len() != 4 {
        return None;
    }
    let year: i32 = tokens[4].parse().ok()?;
    gmmktime(year, month, day, hour, minute, second)
}

fn parse_hms(token: &str, optional_seconds: bool) -> Option<(i64, i64, i64)> {
    let parts: Vec<&str> = token.split(':').collect();
    match parts.len() {
        2 if optional_seconds => {
            if parts[0].len() != 2 || parts[1].len() != 2 {
                return None;
            }
            Some((parts[0].parse().ok()?, parts[1].parse().ok()?, 0))
        }
        3 => {
            if parts[0].len() != 2 || parts[1].len() != 2 || parts[2].len() != 2 {
                return None;
            }
            Some((
                parts[0].parse().ok()?,
                parts[1].parse().ok()?,
                parts[2].parse().ok()?,
            ))
        }
        _ => None,
    }
}

fn parse_timezone(token: &str) -> Option<i64> {
    let bytes = token.as_bytes();
    if bytes.len() == 5 && (bytes[0] == b'+' || bytes[0] == b'-') && bytes[1..].iter().all(u8::is_ascii_digit)
    {
        let sign: i64 = if bytes[0] == b'-' { -1 } else { 1 };
        let hh: i64 = token[1..3].parse().ok()?;
        let mm: i64 = token[3..5].parse().ok()?;
        return Some(sign * (hh * 3600 + mm * 60));
    }
    parse_alpha_timezone(token)
}

fn parse_alpha_timezone(token: &str) -> Option<i64> {
    if token.is_empty() || token.len() > 5 || !token.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    let upper = token.to_ascii_uppercase();
    // Unknown alphabetic timezones default to 0 (-0000), matching SimplePie\Parse\Date.
    Some(lookup_timezone(&upper).unwrap_or(0))
}

/// Convert civil UTC date/time to Unix timestamp seconds (like PHP `gmmktime`).
#[must_use]
pub fn gmmktime(year: i32, month: u32, day: u32, hour: i64, minute: i64, second: i64) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let days = days_from_civil(i64::from(year), month, day);
    days.checked_mul(86_400)?
        .checked_add(hour.checked_mul(3_600)?)?
        .checked_add(minute.checked_mul(60)?)?
        .checked_add(second)
}

/// Howard Hinnant's civil-from-days / days-from-civil algorithm (UTC epoch 1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Convert a UTC Unix timestamp to `(year, month, day, hour, minute, second, weekday_sun0)`.
#[must_use]
pub fn civil_from_timestamp(ts: i64) -> (i64, u32, u32, u32, u32, u32, u32) {
    let days = ts.div_euclid(86_400);
    let secs_of_day = ts.rem_euclid(86_400);
    let hour = (secs_of_day / 3_600) as u32;
    let minute = ((secs_of_day % 3_600) / 60) as u32;
    let second = (secs_of_day % 60) as u32;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = if m <= 2 { y + 1 } else { y };
    let weekday = ((days + 4).rem_euclid(7)) as u32; // 0 = Sunday

    (year, m, d, hour, minute, second, weekday)
}

/// Format a UTC Unix timestamp using PHP `gmdate()` format tokens.
///
/// Supports the common tokens used by SimplePie (`Y`, `y`, `m`, `n`, `d`, `j`,
/// `H`, `G`, `h`, `g`, `i`, `s`, `a`, `A`, `F`, `M`, `D`, `l`, `U`, `c`, `r`, and `\` escapes).
#[must_use]
pub fn format_gmdate(format: &str, timestamp: i64) -> String {
    let (year, month, day, hour, minute, second, weekday) = civil_from_timestamp(timestamp);
    let mut out = String::with_capacity(format.len() + 16);
    let mut chars = format.chars();

    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
            continue;
        }
        match ch {
            'Y' => out.push_str(&format!("{year:04}")),
            'y' => out.push_str(&format!("{:02}", year.rem_euclid(100))),
            'm' => out.push_str(&format!("{month:02}")),
            'n' => out.push_str(&month.to_string()),
            'd' => out.push_str(&format!("{day:02}")),
            'j' => out.push_str(&day.to_string()),
            'H' => out.push_str(&format!("{hour:02}")),
            'G' => out.push_str(&hour.to_string()),
            'h' => {
                let h12 = match hour % 12 {
                    0 => 12,
                    v => v,
                };
                out.push_str(&format!("{h12:02}"));
            }
            'g' => {
                let h12 = match hour % 12 {
                    0 => 12,
                    v => v,
                };
                out.push_str(&h12.to_string());
            }
            'i' => out.push_str(&format!("{minute:02}")),
            's' => out.push_str(&format!("{second:02}")),
            'a' => out.push_str(if hour < 12 { "am" } else { "pm" }),
            'A' => out.push_str(if hour < 12 { "AM" } else { "PM" }),
            'F' => out.push_str(english_month_full(month)),
            'M' => out.push_str(english_month_short(month)),
            'D' => out.push_str(english_weekday_short(weekday)),
            'l' => out.push_str(english_weekday_full(weekday)),
            'U' => out.push_str(&timestamp.to_string()),
            'c' => out.push_str(&format!(
                "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}+00:00"
            )),
            'r' => out.push_str(&format!(
                "{}, {:02} {} {:04} {:02}:{:02}:{:02} +0000",
                english_weekday_short(weekday),
                day,
                english_month_short(month),
                year,
                hour,
                minute,
                second
            )),
            other => out.push(other),
        }
    }

    out
}

fn english_month_full(m: u32) -> &'static str {
    match m {
        1 => "January",
        2 => "February",
        3 => "March",
        4 => "April",
        5 => "May",
        6 => "June",
        7 => "July",
        8 => "August",
        9 => "September",
        10 => "October",
        11 => "November",
        12 => "December",
        _ => "",
    }
}

fn english_month_short(m: u32) -> &'static str {
    match m {
        1 => "Jan",
        2 => "Feb",
        3 => "Mar",
        4 => "Apr",
        5 => "May",
        6 => "Jun",
        7 => "Jul",
        8 => "Aug",
        9 => "Sep",
        10 => "Oct",
        11 => "Nov",
        12 => "Dec",
        _ => "",
    }
}

fn english_weekday_short(w: u32) -> &'static str {
    match w {
        0 => "Sun",
        1 => "Mon",
        2 => "Tue",
        3 => "Wed",
        4 => "Thu",
        5 => "Fri",
        6 => "Sat",
        _ => "",
    }
}

fn english_weekday_full(w: u32) -> &'static str {
    match w {
        0 => "Sunday",
        1 => "Monday",
        2 => "Tuesday",
        3 => "Wednesday",
        4 => "Thursday",
        5 => "Friday",
        6 => "Saturday",
        _ => "",
    }
}

fn lookup_day(token: &str) -> Option<u8> {
    let lower = token.to_lowercase();
    let d = match lower.as_str() {
        // English
        "mon" | "monday" => 1,
        "tue" | "tuesday" => 2,
        "wed" | "wednesday" => 3,
        "thu" | "thursday" => 4,
        "fri" | "friday" => 5,
        "sat" | "saturday" => 6,
        "sun" | "sunday" => 7,
        // Dutch
        "maandag" => 1,
        "dinsdag" => 2,
        "woensdag" => 3,
        "donderdag" => 4,
        "vrijdag" => 5,
        "zaterdag" => 6,
        "zondag" => 7,
        // French
        "lundi" => 1,
        "mardi" => 2,
        "mercredi" => 3,
        "jeudi" => 4,
        "vendredi" => 5,
        "samedi" => 6,
        "dimanche" => 7,
        // German
        "montag" | "mo" => 1,
        "dienstag" | "di" => 2,
        "mittwoch" | "mi" => 3,
        "donnerstag" | "do" => 4,
        "freitag" | "fr" => 5,
        "samstag" | "sa" | "sonnabend" => 6,
        "so" | "sonntag" => 7,
        // Italian
        "lunedì" => 1,
        "martedì" => 2,
        "mercoledì" => 3,
        "giovedì" => 4,
        "venerdì" => 5,
        "sabato" => 6,
        "domenica" => 7,
        // Spanish
        "lunes" => 1,
        "martes" => 2,
        "miércoles" => 3,
        "jueves" => 4,
        "viernes" => 5,
        "sábado" => 6,
        "domingo" => 7,
        // Finnish
        "maanantai" => 1,
        "tiistai" => 2,
        "keskiviikko" => 3,
        "torstai" => 4,
        "perjantai" => 5,
        "lauantai" => 6,
        "sunnuntai" => 7,
        // Hungarian
        "hétfő" => 1,
        "kedd" => 2,
        "szerda" => 3,
        "csütörtok" => 4,
        "péntek" => 5,
        "szombat" => 6,
        "vasárnap" => 7,
        // Greek & Russian
        "δευ" | "пн." => 1,
        "τρι" | "вт." => 2,
        "τετ" | "ср." => 3,
        "πεμ" | "чт." => 4,
        "παρ" | "пт." => 5,
        "σαβ" | "сб." => 6,
        "κυρ" | "вс." => 7,
        _ => return None,
    };
    Some(d)
}

fn lookup_month(token: &str) -> Option<u32> {
    let lower = token.to_lowercase();
    let m = match lower.as_str() {
        // English & shared
        "jan" | "january" | "januari" | "janvier" | "januar" | "gennaio" | "enero" | "tammikuu"
        | "január" | "ιαν" | "янв" | "января" => 1,
        "feb" | "february" | "februari" | "février" | "februar" | "febbraio" | "febrero" | "helmikuu"
        | "február" | "φεβ" | "фев" | "февраля" => 2,
        "mar" | "march" | "maart" | "mars" | "märz" | "mär" | "marzo" | "maaliskuu" | "március" | "μάώ"
        | "μαώ" | "мар" | "марта" => 3,
        "apr" | "april" | "avril" | "aprile" | "abril" | "huhtikuu" | "április" | "απρ" | "апр"
        | "апреля" => 4,
        "may" | "mei" | "mai" | "maggio" | "mayo" | "toukokuu" | "május" | "μάι" | "μαϊ" | "μαι" | "май"
        | "мая" => 5,
        "jun" | "june" | "juni" | "juin" | "giugno" | "junio" | "kesäkuu" | "június" | "ιούν" | "ιον"
        | "июн" | "июня" => 6,
        "jul" | "july" | "juli" | "juillet" | "luglio" | "julio" | "heinäkuu" | "július" | "ιούλ" | "ιολ"
        | "июл" | "июля" => 7,
        "aug" | "august" | "augustus" | "août" | "agosto" | "elokuu" | "augusztus" | "αύγ" | "αυγ"
        | "авг" | "августа" => 8,
        "sep" | "september" | "septembre" | "settembre" | "septiembre" | "setiembre" | "suuskuu"
        | "szeptember" | "σεπ" | "сен" | "сентября" => 9,
        "oct" | "october" | "oktober" | "octobre" | "okt" | "ottobre" | "octubre" | "lokakuu" | "október"
        | "οκτ" | "окт" | "октября" => 10,
        "nov" | "november" | "novembre" | "noviembre" | "marras" | "νοέ" | "ноя" | "ноября" => 11,
        "dec" | "december" | "décembre" | "dezember" | "dez" | "dicembre" | "diciembre" | "joulukuu"
        | "δεκ" | "дек" | "декабря" => 12,
        _ => return None,
    };
    Some(m)
}

fn lookup_timezone(code: &str) -> Option<i64> {
    let offset = match code {
        "ACDT" => 37800,
        "ACIT" => 28800,
        "ACST" => 34200,
        "ACT" => -18000,
        "ACWDT" => 35100,
        "ACWST" => 31500,
        "AEDT" => 39600,
        "AEST" => 36000,
        "AFT" => 16200,
        "AKDT" => -28800,
        "AKST" => -32400,
        "AMDT" => 18000,
        "AMT" => -14400,
        "ANAST" => 46800,
        "ANAT" => 43200,
        "ART" => -10800,
        "AZOST" => -3600,
        "AZST" => 18000,
        "AZT" => 14400,
        "BIOT" => 21600,
        "BIT" => -43200,
        "BOT" => -14400,
        "BRST" => -7200,
        "BRT" => -10800,
        "BST" => 3600,
        "BTT" => 21600,
        "CAST" => 18000,
        "CAT" => 7200,
        "CCT" => 23400,
        "CDT" => -18000,
        "CEDT" | "CEST" => 7200,
        "CET" => 3600,
        "CGST" => -7200,
        "CGT" => -10800,
        "CHADT" => 49500,
        "CHAST" => 45900,
        "CIST" => -28800,
        "CKT" => -36000,
        "CLDT" => -10800,
        "CLST" => -14400,
        "COT" => -18000,
        "CST" => -21600,
        "CVT" => -3600,
        "CXT" => 25200,
        "DAVT" => 25200,
        "DTAT" => 36000,
        "EADT" => -18000,
        "EAST" => -21600,
        "EAT" => 10800,
        "ECT" => -18000,
        "EDT" => -14400,
        "EEST" => 10800,
        "EET" => 7200,
        "EGT" => -3600,
        "EKST" => 21600,
        "EST" => -18000,
        "FJT" => 43200,
        "FKDT" => -10800,
        "FKST" => -14400,
        "FNT" => -7200,
        "GALT" => -21600,
        "GEDT" => 14400,
        "GEST" => 10800,
        "GFT" => -10800,
        "GILT" => 43200,
        "GIT" => -32400,
        "GMT" | "UTC" | "UT" | "Z" => 0,
        "GST" => 14400,
        "GYT" => -14400,
        "HAA" => -10800,
        "HAC" => -18000,
        "HADT" => -32400,
        "HAE" => -14400,
        "HAP" => -25200,
        "HAR" => -21600,
        "HAST" => -36000,
        "HAT" => -9000,
        "HAY" => -28800,
        "HKST" => 28800,
        "HMT" => 18000,
        "HNA" => -14400,
        "HNC" => -21600,
        "HNE" => -18000,
        "HNP" => -28800,
        "HNR" => -25200,
        "HNT" => -12600,
        "HNY" => -32400,
        "IRDT" => 16200,
        "IRKST" => 32400,
        "IRKT" => 28800,
        "IRST" => 12600,
        "JFDT" => -10800,
        "JFST" => -14400,
        "JST" => 32400,
        "KGST" => 21600,
        "KGT" => 18000,
        "KOST" => 39600,
        "KOVST" => 28800,
        "KOVT" => 25200,
        "KRAST" => 28800,
        "KRAT" => 25200,
        "KST" => 32400,
        "LHDT" => 39600,
        "LHST" => 37800,
        "LINT" => 50400,
        "LKT" => 21600,
        "MAGST" => 43200,
        "MAGT" => 39600,
        "MAWT" => 21600,
        "MDT" => -21600,
        "MESZ" => 7200,
        "MEZ" => 3600,
        "MHT" => 43200,
        "MIT" => -34200,
        "MNST" => 32400,
        "MSDT" => 14400,
        "MSST" => 10800,
        "MST" => -25200,
        "MUT" => 14400,
        "MVT" => 18000,
        "MYT" => 28800,
        "NCT" => 39600,
        "NDT" => -9000,
        "NFT" => 41400,
        "NMIT" => 36000,
        "NOVST" => 25200,
        "NOVT" => 21600,
        "NPT" => 20700,
        "NRT" => 43200,
        "NST" => -12600,
        "NUT" => -39600,
        "NZDT" => 46800,
        "NZST" => 43200,
        "OMSST" => 25200,
        "OMST" => 21600,
        "PDT" => -25200,
        "PET" => -18000,
        "PETST" => 46800,
        "PETT" => 43200,
        "PGT" => 36000,
        "PHOT" => 46800,
        "PHT" => 28800,
        "PKT" => 18000,
        "PMDT" => -7200,
        "PMST" => -10800,
        "PONT" => 39600,
        "PST" => -28800,
        "PWT" => 32400,
        "PYST" => -10800,
        "PYT" => -14400,
        "RET" => 14400,
        "ROTT" => -10800,
        "SAMST" => 18000,
        "SAMT" => 14400,
        "SAST" => 7200,
        "SBT" => 39600,
        "SCDT" => 46800,
        "SCST" => 43200,
        "SCT" => 14400,
        "SEST" => 3600,
        "SGT" => 28800,
        "SIT" => 28800,
        "SRT" => -10800,
        "SST" => -39600,
        "SYST" => 10800,
        "SYT" => 7200,
        "TFT" => 18000,
        "THAT" => -36000,
        "TJT" => 18000,
        "TKT" => -36000,
        "TMT" => 18000,
        "TOT" => 46800,
        "TPT" => 32400,
        "TRUT" => 36000,
        "TVT" => 43200,
        "TWT" => 28800,
        "UYST" => -7200,
        "UYT" => -10800,
        "UZT" => 18000,
        "VET" => -14400,
        "VLAST" => 39600,
        "VLAT" => 36000,
        "VOST" => 21600,
        "VUT" => 39600,
        "WAST" => 7200,
        "WAT" => 3600,
        "WDT" => 32400,
        "WEST" => 3600,
        "WFT" => 43200,
        "WIB" => 25200,
        "WIT" => 32400,
        "WITA" => 28800,
        "WKST" => 18000,
        "WST" => 28800,
        "YAKST" => 36000,
        "YAKT" => 32400,
        "YAPT" => 36000,
        "YEKST" => 21600,
        "YEKT" => 18000,
        _ => return None,
    };
    Some(offset)
}
