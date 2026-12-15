use std::collections::HashSet;

use crate::types::FileKind;

const CRC32_POLY: u32 = 0xEDB8_8320;
const BASE64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const MAX_CARVED_STRING_LEN: usize = 240;

pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (CRC32_POLY & mask);
        }
    }
    !crc
}

pub fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65_521;
    let mut a = 1u32;
    let mut b = 0u32;
    for &byte in data {
        a = (a + u32::from(byte)) % MOD_ADLER;
        b = (b + a) % MOD_ADLER;
    }
    (b << 16) | a
}

pub fn base64_encode(data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(BASE64_TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(BASE64_TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(BASE64_TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(BASE64_TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0C' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

pub fn sanitize_ascii(s: &str, max_len: usize) -> String {
    if max_len == 0 {
        return String::new();
    }
    let mut cleaned = String::with_capacity(s.len().min(max_len));
    let mut truncated = false;
    for ch in s.chars() {
        let mapped = match ch {
            ' '..='~' => ch,
            '\t' | '\n' | '\r' => ' ',
            _ => '.',
        };
        if cleaned.len() >= max_len {
            truncated = true;
            break;
        }
        cleaned.push(mapped);
    }
    if truncated && max_len >= 4 {
        cleaned.truncate(max_len - 3);
        cleaned.push_str("...");
    }
    cleaned
}

pub fn hex_preview(data: &[u8], max_bytes: usize) -> String {
    if data.is_empty() || max_bytes == 0 {
        return String::new();
    }
    use std::fmt::Write;
    let take = data.len().min(max_bytes);
    let mut out = String::with_capacity(take * 3 + 4);
    for (idx, &byte) in data[..take].iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        let _ = write!(out, "{byte:02X}");
    }
    if data.len() > max_bytes {
        out.push_str(" ...");
    }
    out
}

pub fn carve_printable_strings(data: &[u8], min_len: usize, max_items: usize) -> Vec<String> {
    if max_items == 0 {
        return Vec::new();
    }
    let min_len = min_len.max(1);
    let mut results = Vec::new();
    let mut seen = HashSet::new();
    let mut start: Option<usize> = None;

    let mut flush = |slice: &[u8]| -> bool {
        if results.len() >= max_items {
            return true;
        }
        let trimmed = trim_ascii_spaces(slice);
        if trimmed.len() < min_len {
            return false;
        }
        let end = trimmed.len().min(MAX_CARVED_STRING_LEN);
        if let Ok(s) = std::str::from_utf8(&trimmed[..end]) {
            let owned = s.to_string();
            if seen.insert(owned.clone()) {
                results.push(owned);
            }
        }
        results.len() >= max_items
    };

    for (i, &b) in data.iter().enumerate() {
        if (0x20..=0x7E).contains(&b) {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take() {
            if flush(&data[s..i]) {
                return results;
            }
        }
    }
    if let Some(s) = start {
        flush(&data[s..]);
    }
    results
}

fn trim_ascii_spaces(mut slice: &[u8]) -> &[u8] {
    while let Some((&b' ', rest)) = slice.split_first() {
        slice = rest;
    }
    while let Some((&b' ', rest)) = slice.split_last() {
        slice = rest;
    }
    slice
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

pub fn detect_kind(data: &[u8]) -> FileKind {
    if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return FileKind::Jpeg;
    }
    if data.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return FileKind::Png;
    }
    if data.starts_with(b"SQLite format 3\0") {
        return FileKind::Sqlite;
    }
    let pdf_window = &data[..data.len().min(1024)];
    if contains_bytes(pdf_window, b"%PDF-") {
        return FileKind::Pdf;
    }
    let zip_window = &data[..data.len().min(4096)];
    if contains_bytes(zip_window, b"PK\x03\x04") || contains_bytes(zip_window, b"PK\x05\x06") {
        return FileKind::Zip;
    }
    FileKind::Unknown
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_standard_vector() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_ieee(b""), 0x0000_0000);
    }

    #[test]
    fn adler32_standard_vector() {
        assert_eq!(adler32(b"Wikipedia"), 0x11E6_0398);
        assert_eq!(adler32(b""), 1);
    }

    #[test]
    fn base64_rfc4648_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foob"), "Zm9vYg==");
        assert_eq!(base64_encode(b"fooba"), "Zm9vYmE=");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn escaping_and_sanitizing() {
        assert_eq!(
            html_escape("<script>\"a&b'c\"</script>"),
            "&lt;script&gt;&quot;a&amp;b&#39;c&quot;&lt;/script&gt;"
        );
        assert_eq!(
            json_escape("a\"b\\c\nd\te\x01"),
            "a\\\"b\\\\c\\nd\\te\\u0001"
        );
        assert_eq!(sanitize_ascii("hi\n\t\x00world", 20), "hi  .world");
        assert_eq!(sanitize_ascii("abcdefghij", 7), "abcd...");
        assert_eq!(sanitize_ascii("abcdef", 3), "abc");
        assert_eq!(sanitize_ascii("abcdef", 0), "");
    }

    #[test]
    fn hex_preview_formatting() {
        assert_eq!(hex_preview(&[], 4), "");
        assert_eq!(hex_preview(&[0xFF, 0x0A, 0x1B], 4), "FF 0A 1B");
        assert_eq!(hex_preview(&[0xFF, 0x0A, 0x1B], 2), "FF 0A ...");
    }

    #[test]
    fn carve_strings_dedup_and_bounds() {
        let blob = b"\x00\x01   \x00hello world\x00hi\x00hello world\x00secret_42\x00extra";
        assert_eq!(
            carve_printable_strings(blob, 4, 2),
            vec!["hello world".to_string(), "secret_42".to_string()]
        );
        assert!(carve_printable_strings(blob, 4, 0).is_empty());
    }

    #[test]
    fn detect_kind_magic_bytes() {
        assert_eq!(detect_kind(&[0xFF, 0xD8, 0xFF, 0xE0]), FileKind::Jpeg);
        assert_eq!(
            detect_kind(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0]),
            FileKind::Png
        );
        assert_eq!(detect_kind(b"SQLite format 3\0extra"), FileKind::Sqlite);
        let mut pdf = vec![b' '; 512];
        pdf.extend_from_slice(b"%PDF-1.7");
        assert_eq!(detect_kind(&pdf), FileKind::Pdf);
        let mut zip_poly = vec![0u8; 2000];
        zip_poly.extend_from_slice(b"PK\x03\x04");
        assert_eq!(detect_kind(&zip_poly), FileKind::Zip);
        assert_eq!(detect_kind(b"PK\x05\x06"), FileKind::Zip);
        assert_eq!(detect_kind(b"plain text"), FileKind::Unknown);
    }
}
