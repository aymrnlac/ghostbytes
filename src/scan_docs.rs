use std::collections::{HashMap, HashSet};

use crate::types::{Evidence, Finding, Severity};
use crate::util::{carve_printable_strings, hex_preview, sanitize_ascii};

const MAX_SNIPPETS: usize = 24;
const PDF_STARTXREF_WINDOW: usize = 160;
const PDF_DICT_LOOKBACK: usize = 512;
const PDF_ANNOT_WINDOW: usize = 1024;
const ZIP_LFH_SIG: &[u8; 4] = b"PK\x03\x04";
const ZIP_CD_SIG: &[u8; 4] = b"PK\x01\x02";
const ZIP_EOCD_SIG: &[u8; 4] = b"PK\x05\x06";
const ZIP_MAX_EOCD_WINDOW: usize = 65_557;
const ZIP_MAX_CD_ENTRIES: usize = 100_000;
const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const SQLITE_MAX_FREELIST_PAGES: usize = 4_096;
const SQLITE_MAX_BTREE_PAGES: usize = 16_384;
const SQLITE_MAX_FREEBLOCKS_PER_PAGE: usize = 1_024;

pub fn scan_pdf(data: &[u8]) -> Vec<Finding> {
    let header_window = &data[..data.len().min(1024)];
    if find_subslice(header_window, b"%PDF-", 0).is_none() {
        return Vec::new();
    }

    let mut findings = Vec::new();
    let revisions = split_pdf_revisions(data);

    if revisions.len() >= 2 {
        let earlier = &revisions[..revisions.len() - 1];
        let final_rev = revisions[revisions.len() - 1];
        let final_content = extract_pdf_rev_content(final_rev);
        let final_set: HashSet<&str> = final_content.tokens.iter().map(String::as_str).collect();

        let mut deleted = Vec::new();
        let mut seen_deleted = HashSet::new();
        let mut flate_streams = 0usize;
        let mut flate_bytes = 0usize;
        let mut earlier_bytes = 0usize;

        for rev in earlier {
            earlier_bytes = earlier_bytes.saturating_add(rev.len());
            let content = extract_pdf_rev_content(rev);
            flate_streams = flate_streams.saturating_add(content.flate_streams);
            flate_bytes = flate_bytes.saturating_add(content.flate_bytes);
            for tok in content.tokens {
                if !final_set.contains(tok.as_str())
                    && seen_deleted.insert(tok.clone())
                    && deleted.len() < MAX_SNIPPETS
                {
                    deleted.push(tok);
                }
            }
        }

        let (severity, summary, mut snippets) = if !deleted.is_empty() {
            let mut s = deleted;
            if flate_streams > 0 && s.len() < MAX_SNIPPETS {
                s.push(format!(
                    "Compressed incremental streams: {flate_streams} /FlateDecode stream(s) ({flate_bytes} bytes)"
                ));
            }
            (
                Severity::High,
                format!(
                    "{} PDF incremental revisions; {} text token(s) from earlier revision(s) absent from final revision",
                    revisions.len(),
                    seen_deleted.len()
                ),
                s,
            )
        } else if flate_streams > 0 {
            (
                Severity::Med,
                format!(
                    "{} PDF incremental revisions; {flate_streams} /FlateDecode stream(s) ({flate_bytes} bytes) retained in earlier revision(s)",
                    revisions.len()
                ),
                vec![format!(
                    "Compressed incremental stream(s): {flate_streams} /FlateDecode stream(s) totaling {flate_bytes} bytes (not inflated; flatten via qpdf --linearize or Ghostscript)"
                )],
            )
        } else {
            (
                Severity::Low,
                format!(
                    "{} PDF incremental revisions detected ({earlier_bytes} bytes in earlier revision(s))",
                    revisions.len()
                ),
                vec![format!(
                    "{} revisions found; earlier revision(s) occupy {earlier_bytes} bytes",
                    revisions.len()
                )],
            )
        };
        snippets.truncate(MAX_SNIPPETS);

        findings.push(Finding {
            code: "PDF_INC_REV",
            severity,
            summary,
            ghost_bytes: earlier_bytes,
            remediation: "Flatten incremental revisions with: qpdf --linearize <in.pdf> <out.pdf> (or Ghostscript -sDEVICE=pdfwrite)".to_string(),
            scrubbable: false,
            evidence: Some(Evidence::Snippets(snippets)),
        });
    }

    let compressed_ranges = find_pdf_compressed_ranges(data);
    if let Some(f) = scan_pdf_annotations(data, &compressed_ranges) {
        findings.push(f);
    }
    if let Some(f) = scan_pdf_metadata(data, &compressed_ranges) {
        findings.push(f);
    }

    findings
}

struct PdfRevContent {
    tokens: Vec<String>,
    flate_streams: usize,
    flate_bytes: usize,
}

fn split_pdf_revisions(data: &[u8]) -> Vec<&[u8]> {
    let mut revs = Vec::new();
    let mut prev_end = 0usize;
    let mut search = 0usize;

    while let Some(pos) = find_subslice(data, b"%%EOF", search) {
        let win_start = pos.saturating_sub(PDF_STARTXREF_WINDOW);
        let has_startxref = find_subslice(&data[win_start..pos], b"startxref", 0).is_some();
        let mut end = pos + 5;
        if data.get(end) == Some(&b'\r') {
            end += 1;
        }
        if data.get(end) == Some(&b'\n') {
            end += 1;
        }
        if has_startxref && end > prev_end {
            revs.push(&data[prev_end..end]);
            prev_end = end;
        }
        search = pos + 5;
    }

    revs
}

fn find_pdf_streams(data: &[u8]) -> Vec<(usize, usize, bool)> {
    let mut streams = Vec::new();
    let mut pos = 0usize;

    while let Some(idx) = find_subslice(data, b"stream", pos) {
        let prev_ok = idx == 0 || is_pdf_delim_or_ws(data[idx - 1]);
        let after = idx + 6;
        let body_start = if data.get(after) == Some(&b'\r') && data.get(after + 1) == Some(&b'\n') {
            Some(after + 2)
        } else if matches!(data.get(after), Some(b'\n' | b'\r')) {
            Some(after + 1)
        } else {
            None
        };

        if let (true, Some(start)) = (prev_ok, body_start) {
            if let Some(end) = find_subslice(data, b"endstream", start) {
                let look_start = idx.saturating_sub(PDF_DICT_LOOKBACK);
                let dict_slice = &data[look_start..idx];
                let dict_tail = find_last_subslice(dict_slice, b"endobj")
                    .map(|o| &dict_slice[o..])
                    .unwrap_or(dict_slice);
                let is_flate = find_subslice(dict_tail, b"/FlateDecode", 0).is_some();
                streams.push((start, end, is_flate));
                pos = end + 9;
                continue;
            }
        }
        pos = idx + 6;
    }

    streams
}

fn find_pdf_compressed_ranges(data: &[u8]) -> Vec<(usize, usize)> {
    find_pdf_streams(data)
        .into_iter()
        .filter_map(|(s, e, flate)| flate.then_some((s, e)))
        .collect()
}

fn in_ranges(pos: usize, ranges: &[(usize, usize)]) -> bool {
    ranges.iter().any(|&(s, e)| pos >= s && pos < e)
}

fn extract_pdf_rev_content(rev: &[u8]) -> PdfRevContent {
    let streams = find_pdf_streams(rev);
    let mut tokens = Vec::new();
    let mut seen = HashSet::new();
    let mut flate_streams = 0usize;
    let mut flate_bytes = 0usize;
    let mut cursor = 0usize;

    for (start, end, is_flate) in streams {
        if start > cursor {
            extract_bt_et_tokens(&rev[cursor..start], &mut tokens, &mut seen);
        }
        if is_flate {
            flate_streams += 1;
            flate_bytes = flate_bytes.saturating_add(end.saturating_sub(start));
        } else {
            let before = tokens.len();
            extract_bt_et_tokens(&rev[start..end], &mut tokens, &mut seen);
            if tokens.len() == before {
                extract_pdf_text_tokens(&rev[start..end], &mut tokens, &mut seen);
            }
        }
        cursor = end.saturating_add(9).min(rev.len());
    }
    if cursor < rev.len() {
        extract_bt_et_tokens(&rev[cursor..], &mut tokens, &mut seen);
    }

    PdfRevContent {
        tokens,
        flate_streams,
        flate_bytes,
    }
}

fn extract_bt_et_tokens(slice: &[u8], out: &mut Vec<String>, seen: &mut HashSet<String>) {
    let mut pos = 0usize;
    while let Some(bt) = find_pdf_keyword(slice, b"BT", pos) {
        let block_start = bt + 2;
        let block_end = find_pdf_keyword(slice, b"ET", block_start).unwrap_or(slice.len());
        extract_pdf_text_tokens(&slice[block_start..block_end], out, seen);
        pos = (block_end + 2).min(slice.len());
    }
}

fn extract_pdf_text_tokens(block: &[u8], out: &mut Vec<String>, seen: &mut HashSet<String>) {
    let mut i = 0usize;
    while i < block.len() {
        match block[i] {
            b'[' => {
                let mut joined = String::new();
                i += 1;
                while i < block.len() && block[i] != b']' {
                    if block[i] == b'(' {
                        if let Some((s, next)) = parse_pdf_literal(block, i) {
                            joined.push_str(&s);
                            i = next;
                            continue;
                        }
                    } else if block[i] == b'<' && block.get(i + 1) != Some(&b'<') {
                        if let Some((s, next)) = parse_pdf_hex(block, i) {
                            joined.push_str(&s);
                            i = next;
                            continue;
                        }
                    }
                    i += 1;
                }
                push_pdf_token(&joined, out, seen);
                i = (i + 1).min(block.len());
            }
            b'(' => {
                if let Some((s, next)) = parse_pdf_literal(block, i) {
                    push_pdf_token(&s, out, seen);
                    i = next;
                } else {
                    i += 1;
                }
            }
            b'<' if block.get(i + 1) != Some(&b'<') => {
                if let Some((s, next)) = parse_pdf_hex(block, i) {
                    push_pdf_token(&s, out, seen);
                    i = next;
                } else {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
}

fn push_pdf_token(raw: &str, out: &mut Vec<String>, seen: &mut HashSet<String>) {
    let clean = sanitize_ascii(raw, 200);
    let trimmed = clean.trim();
    if trimmed.len() >= 2
        && trimmed.bytes().any(|b| b.is_ascii_alphanumeric())
        && seen.insert(trimmed.to_string())
    {
        out.push(trimmed.to_string());
    }
}

fn scan_pdf_annotations(data: &[u8], compressed: &[(usize, usize)]) -> Option<Finding> {
    const SUBTYPES: &[&[u8]] = &[b"/Highlight", b"/Text", b"/FreeText", b"/Redact", b"/Popup"];
    let mut snippets = Vec::new();
    let mut seen = HashSet::new();
    let mut ghost_bytes = 0usize;
    let mut count = 0usize;
    let mut pos = 0usize;

    while let Some(idx) = find_subslice(data, b"/Subtype", pos) {
        pos = idx + 8;
        if in_ranges(idx, compressed) {
            continue;
        }
        let mut val_pos = pos;
        while val_pos < data.len() && is_pdf_ws(data[val_pos]) {
            val_pos += 1;
        }
        let matched = SUBTYPES.iter().find(|&&st| {
            data[val_pos..].starts_with(st)
                && data
                    .get(val_pos + st.len())
                    .is_none_or(|&b| is_pdf_delim_or_ws(b))
        });
        let Some(&subtype) = matched else {
            continue;
        };

        count += 1;
        let dict_start =
            find_last_subslice(&data[idx.saturating_sub(PDF_ANNOT_WINDOW)..idx], b"<<")
                .map(|o| idx.saturating_sub(PDF_ANNOT_WINDOW) + o)
                .unwrap_or(idx);
        let dict_end = find_subslice(
            &data[val_pos..data.len().min(val_pos + PDF_ANNOT_WINDOW)],
            b">>",
            0,
        )
        .map(|o| val_pos + o + 2)
        .unwrap_or(val_pos + subtype.len());
        ghost_bytes = ghost_bytes.saturating_add(dict_end.saturating_sub(dict_start));

        let dict = &data[dict_start..dict_end];
        let st_name = std::str::from_utf8(subtype).unwrap_or("/Annot");
        let content_val = extract_pdf_dict_string(dict, b"/Contents");
        let author_val = extract_pdf_dict_string(dict, b"/T");
        let snippet = match (author_val, content_val) {
            (Some(a), Some(c)) => format!("{st_name} ({a}): {c}"),
            (None, Some(c)) => format!("{st_name}: {c}"),
            (Some(a), None) => format!("{st_name} ({a})"),
            (None, None) => format!("{st_name} annotation"),
        };
        if seen.insert(snippet.clone()) && snippets.len() < MAX_SNIPPETS {
            snippets.push(snippet);
        }
    }

    if count == 0 {
        return None;
    }

    Some(Finding {
        code: "PDF_UNFLATTENED_ANNOT",
        severity: Severity::Med,
        summary: format!("{count} unflattened PDF annotation(s) found"),
        ghost_bytes,
        remediation:
            "Flatten annotations before sharing (e.g. Ghostscript -sDEVICE=pdfwrite or print to PDF)"
                .to_string(),
        scrubbable: false,
        evidence: Some(Evidence::Snippets(snippets)),
    })
}

fn scan_pdf_metadata(data: &[u8], compressed: &[(usize, usize)]) -> Option<Finding> {
    const KEYS: &[(&[u8], &str)] = &[
        (b"/Author", "/Author"),
        (b"/Creator", "/Creator"),
        (b"/Producer", "/Producer"),
        (b"/Title", "/Title"),
    ];
    let mut snippets = Vec::new();
    let mut seen = HashSet::new();
    let mut ghost_bytes = 0usize;

    for &(key_bytes, key_label) in KEYS {
        let mut pos = 0usize;
        while let Some(idx) = find_subslice(data, key_bytes, pos) {
            pos = idx + key_bytes.len();
            if in_ranges(idx, compressed) {
                continue;
            }
            if data
                .get(pos)
                .is_some_and(|&b| !is_pdf_ws(b) && b != b'(' && b != b'<')
            {
                continue;
            }
            let mut val_pos = pos;
            while val_pos < data.len() && is_pdf_ws(data[val_pos]) {
                val_pos += 1;
            }
            let parsed = match data.get(val_pos) {
                Some(&b'(') => parse_pdf_literal(data, val_pos),
                Some(&b'<') if data.get(val_pos + 1) != Some(&b'<') => parse_pdf_hex(data, val_pos),
                _ => None,
            };
            if let Some((raw, end)) = parsed {
                let clean = sanitize_ascii(&raw, 160);
                let trimmed = clean.trim();
                if !trimmed.is_empty() {
                    let entry = format!("{key_label}: {trimmed}");
                    if seen.insert(entry.clone()) {
                        ghost_bytes = ghost_bytes.saturating_add(end.saturating_sub(idx));
                        if snippets.len() < MAX_SNIPPETS {
                            snippets.push(entry);
                        }
                    }
                }
                pos = end;
            }
        }
    }

    if snippets.is_empty() {
        return None;
    }

    Some(Finding {
        code: "PDF_METADATA",
        severity: Severity::Low,
        summary: format!("{} PDF /Info metadata field(s) populated", snippets.len()),
        ghost_bytes,
        remediation:
            "Strip PDF metadata with: exiftool -all= <in.pdf> && qpdf --linearize <in.pdf> <out.pdf>"
                .to_string(),
        scrubbable: false,
        evidence: Some(Evidence::Snippets(snippets)),
    })
}

fn extract_pdf_dict_string(dict: &[u8], key: &[u8]) -> Option<String> {
    let idx = find_subslice(dict, key, 0)?;
    let mut pos = idx + key.len();
    if dict
        .get(pos)
        .is_some_and(|&b| !is_pdf_ws(b) && b != b'(' && b != b'<')
    {
        return None;
    }
    while pos < dict.len() && is_pdf_ws(dict[pos]) {
        pos += 1;
    }
    let (raw, _) = match dict.get(pos) {
        Some(&b'(') => parse_pdf_literal(dict, pos)?,
        Some(&b'<') if dict.get(pos + 1) != Some(&b'<') => parse_pdf_hex(dict, pos)?,
        _ => return None,
    };
    let clean = sanitize_ascii(&raw, 140);
    let trimmed = clean.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn parse_pdf_literal(data: &[u8], start: usize) -> Option<(String, usize)> {
    if data.get(start) != Some(&b'(') {
        return None;
    }
    let mut bytes = Vec::new();
    let mut i = start + 1;
    let mut depth = 1usize;

    while i < data.len() {
        match data[i] {
            b'\\' => {
                i += 1;
                if i >= data.len() {
                    return None;
                }
                match data[i] {
                    b'n' => bytes.push(b'\n'),
                    b'r' => bytes.push(b'\r'),
                    b't' => bytes.push(b'\t'),
                    b'b' => bytes.push(0x08),
                    b'f' => bytes.push(0x0C),
                    b'\r' => {
                        if data.get(i + 1) == Some(&b'\n') {
                            i += 1;
                        }
                    }
                    b'\n' => {}
                    b'0'..=b'7' => {
                        let mut val = u32::from(data[i] - b'0');
                        for _ in 0..2 {
                            if let Some(&d) = data.get(i + 1) {
                                if (b'0'..=b'7').contains(&d) {
                                    i += 1;
                                    val = (val << 3) | u32::from(d - b'0');
                                } else {
                                    break;
                                }
                            }
                        }
                        bytes.push((val & 0xFF) as u8);
                    }
                    other => bytes.push(other),
                }
                i += 1;
            }
            b'(' => {
                depth += 1;
                bytes.push(b'(');
                i += 1;
            }
            b')' => {
                depth -= 1;
                i += 1;
                if depth == 0 {
                    return Some((decode_pdf_bytes(&bytes), i));
                }
                bytes.push(b')');
            }
            b => {
                bytes.push(b);
                i += 1;
            }
        }
    }
    None
}

fn parse_pdf_hex(data: &[u8], start: usize) -> Option<(String, usize)> {
    if data.get(start) != Some(&b'<') || data.get(start + 1) == Some(&b'<') {
        return None;
    }
    let mut nibbles = Vec::new();
    let mut i = start + 1;
    while i < data.len() {
        let b = data[i];
        if b == b'>' {
            if nibbles.len() % 2 == 1 {
                nibbles.push(0);
            }
            let bytes: Vec<u8> = nibbles
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&[hi, lo]| (hi << 4) | lo)
                .collect();
            return Some((decode_pdf_bytes(&bytes), i + 1));
        }
        if is_pdf_ws(b) {
            i += 1;
            continue;
        }
        let nib = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return None,
        };
        nibbles.push(nib);
        i += 1;
    }
    None
}

fn decode_pdf_bytes(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&[hi, lo]| u16::from_be_bytes([hi, lo]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    String::from_utf8_lossy(bytes).into_owned()
}

fn find_pdf_keyword(data: &[u8], kw: &[u8], from: usize) -> Option<usize> {
    let mut pos = from;
    while let Some(idx) = find_subslice(data, kw, pos) {
        let before_ok = idx == 0 || is_pdf_delim_or_ws(data[idx - 1]);
        let after_ok = data
            .get(idx + kw.len())
            .is_none_or(|&b| is_pdf_delim_or_ws(b));
        if before_ok && after_ok {
            return Some(idx);
        }
        pos = idx + kw.len();
    }
    None
}

fn is_pdf_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0C | 0x00)
}

fn is_pdf_delim_or_ws(b: u8) -> bool {
    is_pdf_ws(b)
        || matches!(
            b,
            b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
        )
}

struct ZipEocd {
    pos: usize,
    end: usize,
    cd_offset: usize,
    cd_size: usize,
    base_delta: usize,
}

struct ZipCdEntry {
    name: String,
    lfh_offset: usize,
    comp_size: usize,
    record_len: usize,
}

pub fn scan_zip(data: &[u8]) -> Vec<Finding> {
    let mut findings = Vec::new();
    let eocd = find_zip_eocd(data);
    let cd_entries = eocd
        .as_ref()
        .map(|e| parse_zip_cd(data, e))
        .unwrap_or_default();

    let first_lfh = find_first_valid_lfh(data, eocd.as_ref().map_or(data.len(), |e| e.cd_offset));
    let prefix_len = match (first_lfh, eocd.as_ref()) {
        (Some(off), _) => off,
        (None, Some(e)) => e.pos,
        (None, None) => 0,
    };

    if prefix_len > 0 {
        let sev = if prefix_len >= 16 {
            Severity::High
        } else {
            Severity::Med
        };
        findings.push(Finding {
            code: "ZIP_POLYGLOT_PREFIX",
            severity: sev,
            summary: format!("{prefix_len} polyglot prefix byte(s) before first ZIP header"),
            ghost_bytes: prefix_len,
            remediation: "Re-pack clean archive from extracted files".to_string(),
            scrubbable: false,
            evidence: Some(make_byte_tail(0, &data[..prefix_len])),
        });
    }

    if let Some(ref e) = eocd {
        if e.end < data.len() {
            let tail = &data[e.end..];
            let sev = if tail.len() >= 32 {
                Severity::High
            } else {
                Severity::Med
            };
            findings.push(Finding {
                code: "ZIP_TRAILING_BYTES",
                severity: sev,
                summary: format!(
                    "{} trailing byte(s) after ZIP End of Central Directory",
                    tail.len()
                ),
                ghost_bytes: tail.len(),
                remediation: "Re-pack clean archive from extracted files".to_string(),
                scrubbable: false,
                evidence: Some(make_byte_tail(e.end, tail)),
            });
        }
    }

    if let Some(dup_finding) = check_zip_duplicates(&cd_entries) {
        findings.push(dup_finding);
    }

    if let Some(ref e) = eocd {
        if let Some(ghost_finding) = scan_zip_ghost_lfhs(data, e.cd_offset, &cd_entries) {
            findings.push(ghost_finding);
        }
    }

    findings
}

fn find_zip_eocd(data: &[u8]) -> Option<ZipEocd> {
    if data.len() < 22 {
        return None;
    }
    let min_pos = data.len().saturating_sub(ZIP_MAX_EOCD_WINDOW);
    let mut fallback: Option<ZipEocd> = None;

    for pos in (min_pos..=data.len() - 22).rev() {
        if &data[pos..pos + 4] != ZIP_EOCD_SIG {
            continue;
        }
        let cd_size = usize::try_from(read_u32_le(data, pos + 12)?).ok()?;
        let raw_cd_offset = usize::try_from(read_u32_le(data, pos + 16)?).ok()?;
        let comment_len = usize::from(read_u16_le(data, pos + 20)?);
        let Some(end) = pos.checked_add(22).and_then(|v| v.checked_add(comment_len)) else {
            continue;
        };
        if end > data.len() {
            continue;
        }

        let resolved = if raw_cd_offset.checked_add(cd_size).is_some_and(|e| e <= pos)
            && (cd_size == 0 || data.get(raw_cd_offset..raw_cd_offset + 4) == Some(ZIP_CD_SIG))
        {
            Some((raw_cd_offset, 0usize))
        } else if cd_size <= pos {
            let adj = pos - cd_size;
            if cd_size == 0 || data.get(adj..adj + 4) == Some(ZIP_CD_SIG) {
                Some((adj, adj.saturating_sub(raw_cd_offset)))
            } else {
                None
            }
        } else {
            None
        };

        let Some((cd_offset, base_delta)) = resolved else {
            continue;
        };

        let cand = ZipEocd {
            pos,
            end,
            cd_offset,
            cd_size,
            base_delta,
        };
        if end == data.len() {
            return Some(cand);
        }
        if fallback.is_none() {
            fallback = Some(cand);
        }
    }

    fallback
}

fn parse_zip_cd(data: &[u8], eocd: &ZipEocd) -> Vec<ZipCdEntry> {
    let mut entries = Vec::new();
    let limit = eocd
        .cd_offset
        .saturating_add(eocd.cd_size)
        .min(eocd.pos)
        .min(data.len());
    let mut pos = eocd.cd_offset;

    while pos + 46 <= limit && entries.len() < ZIP_MAX_CD_ENTRIES {
        if &data[pos..pos + 4] != ZIP_CD_SIG {
            break;
        }
        let Some(comp_size) = read_u32_le(data, pos + 20).and_then(|v| usize::try_from(v).ok())
        else {
            break;
        };
        let Some(name_len) = read_u16_le(data, pos + 28).map(usize::from) else {
            break;
        };
        let Some(extra_len) = read_u16_le(data, pos + 30).map(usize::from) else {
            break;
        };
        let Some(comment_len) = read_u16_le(data, pos + 32).map(usize::from) else {
            break;
        };
        let Some(raw_lfh_off) = read_u32_le(data, pos + 42).and_then(|v| usize::try_from(v).ok())
        else {
            break;
        };
        let Some(rec_len) = 46usize
            .checked_add(name_len)
            .and_then(|v| v.checked_add(extra_len))
            .and_then(|v| v.checked_add(comment_len))
        else {
            break;
        };
        let Some(next) = pos.checked_add(rec_len) else {
            break;
        };
        if next > limit {
            break;
        }
        let name = sanitize_ascii(
            &String::from_utf8_lossy(&data[pos + 46..pos + 46 + name_len]),
            200,
        );
        entries.push(ZipCdEntry {
            name,
            lfh_offset: raw_lfh_off.saturating_add(eocd.base_delta),
            comp_size,
            record_len: rec_len,
        });
        pos = next;
    }

    entries
}

fn check_zip_duplicates(entries: &[ZipCdEntry]) -> Option<Finding> {
    let mut exact_counts: HashMap<&str, usize> = HashMap::new();
    let mut lower_groups: HashMap<String, Vec<&str>> = HashMap::new();
    let mut ghost_bytes = 0usize;

    for e in entries {
        let count = exact_counts.entry(e.name.as_str()).or_insert(0);
        *count += 1;
        if *count > 1 {
            ghost_bytes = ghost_bytes.saturating_add(e.comp_size.max(e.record_len));
        }
        let lower = e.name.to_ascii_lowercase();
        let group = lower_groups.entry(lower).or_default();
        if !group.contains(&e.name.as_str()) {
            if !group.is_empty() {
                ghost_bytes = ghost_bytes.saturating_add(e.comp_size.max(e.record_len));
            }
            group.push(e.name.as_str());
        }
    }

    let mut snippets = Vec::new();
    let mut exact_keys: Vec<(&str, usize)> =
        exact_counts.into_iter().filter(|&(_, c)| c > 1).collect();
    exact_keys.sort_by_key(|&(name, _)| name);
    for (name, count) in exact_keys {
        if snippets.len() < MAX_SNIPPETS {
            snippets.push(format!("exact duplicate: {name} (x{count})"));
        }
    }

    let mut case_groups: Vec<(String, Vec<&str>)> = lower_groups
        .into_iter()
        .filter(|(_, names)| names.len() > 1)
        .collect();
    case_groups.sort_by(|a, b| a.0.cmp(&b.0));
    for (_, mut names) in case_groups {
        names.sort_unstable();
        if snippets.len() < MAX_SNIPPETS {
            snippets.push(format!(
                "case-insensitive collision: {}",
                names.join(" vs ")
            ));
        }
    }

    if snippets.is_empty() {
        return None;
    }

    Some(Finding {
        code: "ZIP_DUPLICATE_ENTRY",
        severity: Severity::High,
        summary: format!(
            "{} duplicate or case-colliding ZIP Central Directory entry name(s)",
            snippets.len()
        ),
        ghost_bytes,
        remediation: "Re-pack clean archive from extracted files".to_string(),
        scrubbable: false,
        evidence: Some(Evidence::Snippets(snippets)),
    })
}

fn find_first_valid_lfh(data: &[u8], limit: usize) -> Option<usize> {
    let limit = limit.min(data.len());
    let mut pos = 0usize;
    while let Some(idx) = find_subslice(&data[..limit], ZIP_LFH_SIG, pos) {
        if parse_lfh_header(data, idx, limit).is_some() {
            return Some(idx);
        }
        pos = idx + 4;
    }
    None
}

struct ZipLfh<'a> {
    method: u16,
    comp_size: usize,
    name: &'a [u8],
    data_start: usize,
}

fn parse_lfh_header(data: &[u8], pos: usize, limit: usize) -> Option<ZipLfh<'_>> {
    if pos.checked_add(30)? > limit || &data[pos..pos + 4] != ZIP_LFH_SIG {
        return None;
    }
    let method = read_u16_le(data, pos + 8)?;
    let comp_size = usize::try_from(read_u32_le(data, pos + 18)?).ok()?;
    let name_len = usize::from(read_u16_le(data, pos + 26)?);
    let extra_len = usize::from(read_u16_le(data, pos + 28)?);
    if name_len == 0 || name_len > 4096 || method > 99 {
        return None;
    }
    let name_end = pos.checked_add(30)?.checked_add(name_len)?;
    let data_start = name_end.checked_add(extra_len)?;
    if data_start > limit {
        return None;
    }
    let name = &data[pos + 30..name_end];
    if name.contains(&0) {
        return None;
    }
    Some(ZipLfh {
        method,
        comp_size,
        name,
        data_start,
    })
}

fn scan_zip_ghost_lfhs(
    data: &[u8],
    scan_limit: usize,
    cd_entries: &[ZipCdEntry],
) -> Option<Finding> {
    let mut cd_map: HashMap<usize, (&str, usize)> = HashMap::new();
    for e in cd_entries {
        cd_map
            .entry(e.lfh_offset)
            .or_insert((e.name.as_str(), e.comp_size));
    }

    let limit = scan_limit.min(data.len());
    let mut snippets = Vec::new();
    let mut ghost_bytes = 0usize;
    let mut ghost_count = 0usize;
    let mut pos = 0usize;

    while let Some(idx) = find_subslice(&data[..limit], ZIP_LFH_SIG, pos) {
        let Some(lfh) = parse_lfh_header(data, idx, limit) else {
            pos = idx + 4;
            continue;
        };
        let lfh_name = sanitize_ascii(&String::from_utf8_lossy(lfh.name), 160);

        if let Some(&(cd_name, cd_comp_size)) = cd_map.get(&idx) {
            let payload_len = lfh.comp_size.max(cd_comp_size);
            if lfh_name != cd_name {
                ghost_count += 1;
                let entry_end = lfh.data_start.saturating_add(payload_len).min(limit);
                ghost_bytes = ghost_bytes.saturating_add(entry_end.saturating_sub(idx));
                if snippets.len() < MAX_SNIPPETS {
                    snippets.push(format!(
                        "LFH/CD name mismatch @0x{idx:X}: local '{lfh_name}' vs central '{cd_name}'"
                    ));
                }
            }
            let next = lfh.data_start.saturating_add(payload_len).min(limit);
            pos = next.max(idx + 4);
            continue;
        }

        let Some(data_end) = lfh.data_start.checked_add(lfh.comp_size) else {
            pos = idx + 4;
            continue;
        };
        if data_end > limit {
            pos = idx + 4;
            continue;
        }

        ghost_count += 1;
        ghost_bytes = ghost_bytes.saturating_add(data_end.saturating_sub(idx));
        if snippets.len() < MAX_SNIPPETS {
            let preview = if lfh.method == 0 && lfh.comp_size > 0 {
                let carved = carve_printable_strings(&data[lfh.data_start..data_end], 4, 2);
                if carved.is_empty() {
                    ascii_preview_bytes(&data[lfh.data_start..data_end], 80)
                } else {
                    carved.join(" | ")
                }
            } else {
                String::new()
            };
            let entry_desc = if preview.is_empty() {
                format!(
                    "{lfh_name} @0x{idx:X} ({}B, method {})",
                    lfh.comp_size, lfh.method
                )
            } else {
                format!("{lfh_name} @0x{idx:X} ({}B): {preview}", lfh.comp_size)
            };
            snippets.push(entry_desc);
        }
        pos = data_end.max(idx + 4);
    }

    if ghost_count == 0 {
        return None;
    }

    Some(Finding {
        code: "ZIP_GHOST_LFH",
        severity: Severity::High,
        summary: format!(
            "{ghost_count} unindexed Local File Header(s) absent from ZIP Central Directory"
        ),
        ghost_bytes,
        remediation: "Re-pack clean archive from extracted files".to_string(),
        scrubbable: false,
        evidence: Some(Evidence::Snippets(snippets)),
    })
}

pub fn scan_sqlite(data: &[u8]) -> Vec<Finding> {
    if data.len() < 100 || !data.starts_with(SQLITE_MAGIC) {
        return Vec::new();
    }
    let Some(raw_page_size) = read_u16_be(data, 16) else {
        return Vec::new();
    };
    let page_size = if raw_page_size == 1 {
        65_536usize
    } else {
        usize::from(raw_page_size)
    };
    if !(512..=65_536).contains(&page_size) || !page_size.is_power_of_two() {
        return Vec::new();
    }
    let reserved = usize::from(data[20]);
    if reserved >= page_size {
        return Vec::new();
    }
    let usable_size = page_size - reserved;
    let total_pages = data.len() / page_size;
    if total_pages == 0 {
        return Vec::new();
    }

    let mut findings = Vec::new();
    let first_trunk = read_u32_be(data, 32).unwrap_or(0);
    let declared_freelist = read_u32_be(data, 36).unwrap_or(0);

    let mut freelist_pages = HashSet::new();
    let mut freelist_strings = Vec::new();
    let mut freelist_seen = HashSet::new();
    let mut trunk = first_trunk;

    while trunk != 0 && freelist_pages.len() < SQLITE_MAX_FREELIST_PAGES {
        let Some(page) = sqlite_page(data, trunk, page_size, total_pages) else {
            break;
        };
        if !freelist_pages.insert(trunk) {
            break;
        }
        let next_trunk = read_u32_be(page, 0).unwrap_or(0);
        let max_leaves = usable_size.saturating_sub(8) / 4;
        let leaf_count = read_u32_be(page, 4)
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(0)
            .min(max_leaves);

        let trunk_tail_start = (8 + leaf_count * 4).min(usable_size);
        collect_carved_strings(
            &page[trunk_tail_start..usable_size],
            &mut freelist_strings,
            &mut freelist_seen,
        );

        for i in 0..leaf_count {
            if freelist_pages.len() >= SQLITE_MAX_FREELIST_PAGES {
                break;
            }
            let Some(leaf_no) = read_u32_be(page, 8 + i * 4) else {
                break;
            };
            let Some(leaf_page) = sqlite_page(data, leaf_no, page_size, total_pages) else {
                continue;
            };
            if freelist_pages.insert(leaf_no) {
                collect_carved_strings(
                    &leaf_page[..usable_size],
                    &mut freelist_strings,
                    &mut freelist_seen,
                );
            }
        }
        trunk = next_trunk;
    }

    if !freelist_pages.is_empty() {
        let ghost_bytes = freelist_pages.len().saturating_mul(page_size);
        let (severity, snippets) = if !freelist_strings.is_empty() {
            (Severity::High, freelist_strings)
        } else {
            (
                Severity::Med,
                vec![format!(
                    "{} freelist page(s) walked (header count: {declared_freelist}, {ghost_bytes} bytes); no printable ASCII strings carved",
                    freelist_pages.len()
                )],
            )
        };
        findings.push(Finding {
            code: "SQLITE_FREELIST",
            severity,
            summary: format!(
                "{} SQLite freelist page(s) ({ghost_bytes} bytes) retained in database",
                freelist_pages.len()
            ),
            ghost_bytes,
            remediation: "Compact database to purge freed pages: sqlite3 <file> \"VACUUM;\""
                .to_string(),
            scrubbable: false,
            evidence: Some(Evidence::Snippets(snippets)),
        });
    }

    let mut fb_strings = Vec::new();
    let mut fb_seen = HashSet::new();
    let mut fb_ghost_bytes = 0usize;
    let mut fb_pages_hit = 0usize;

    for page_idx in 1..=total_pages.min(SQLITE_MAX_BTREE_PAGES) {
        let Ok(page_no) = u32::try_from(page_idx) else {
            break;
        };
        if freelist_pages.contains(&page_no) {
            continue;
        }
        let Some(page) = sqlite_page(data, page_no, page_size, total_pages) else {
            break;
        };
        let hdr_off = if page_no == 1 { 100usize } else { 0usize };
        if hdr_off + 8 > usable_size || page[hdr_off] != 0x0D {
            continue;
        }

        let Some(first_fb) = read_u16_be(page, hdr_off + 1).map(usize::from) else {
            continue;
        };
        let Some(cell_count) = read_u16_be(page, hdr_off + 3).map(usize::from) else {
            continue;
        };
        let Some(raw_cell_start) = read_u16_be(page, hdr_off + 5) else {
            continue;
        };
        let cell_start = if raw_cell_start == 0 {
            65_536usize
        } else {
            usize::from(raw_cell_start)
        };

        let ptr_start = hdr_off + 8;
        let Some(ptr_end) = ptr_start.checked_add(cell_count.saturating_mul(2)) else {
            continue;
        };
        if cell_start > usable_size || ptr_end > cell_start {
            continue;
        }

        let mut ptrs_valid = true;
        for c in 0..cell_count {
            let Some(ptr) = read_u16_be(page, ptr_start + c * 2).map(usize::from) else {
                ptrs_valid = false;
                break;
            };
            if ptr < cell_start || ptr >= usable_size {
                ptrs_valid = false;
                break;
            }
        }
        if !ptrs_valid {
            continue;
        }

        let before_count = fb_strings.len();
        let mut visited_fb = HashSet::new();
        let mut fb = first_fb;
        while fb != 0 && visited_fb.len() < SQLITE_MAX_FREEBLOCKS_PER_PAGE {
            if fb < cell_start || fb + 4 > usable_size || !visited_fb.insert(fb) {
                break;
            }
            let Some(next_fb) = read_u16_be(page, fb).map(usize::from) else {
                break;
            };
            let Some(fb_size) = read_u16_be(page, fb + 2).map(usize::from) else {
                break;
            };
            let Some(fb_end) = fb.checked_add(fb_size) else {
                break;
            };
            if fb_size < 4 || fb_end > usable_size {
                break;
            }
            fb_ghost_bytes = fb_ghost_bytes.saturating_add(fb_size);
            collect_carved_strings(&page[fb + 4..fb_end], &mut fb_strings, &mut fb_seen);
            fb = next_fb;
        }

        if cell_start > ptr_end {
            let gap = &page[ptr_end..cell_start];
            let gap_before = fb_strings.len();
            collect_carved_strings(gap, &mut fb_strings, &mut fb_seen);
            if fb_strings.len() > gap_before {
                let nonzero = gap.iter().filter(|&&b| b != 0).count();
                fb_ghost_bytes = fb_ghost_bytes.saturating_add(nonzero);
            }
        }

        if fb_strings.len() > before_count {
            fb_pages_hit += 1;
        }
    }

    if !fb_strings.is_empty() {
        findings.push(Finding {
            code: "SQLITE_FREEBLOCK_CARVE",
            severity: Severity::High,
            summary: format!(
                "Carved {} deleted string(s) from SQLite B-tree leaf freeblocks/unallocated space across {fb_pages_hit} page(s)",
                fb_strings.len()
            ),
            ghost_bytes: fb_ghost_bytes,
            remediation: "Compact database to purge deleted cell fragments: sqlite3 <file> \"VACUUM;\""
                .to_string(),
            scrubbable: false,
            evidence: Some(Evidence::Snippets(fb_strings)),
        });
    }

    findings
}

fn sqlite_page(data: &[u8], page_no: u32, page_size: usize, total_pages: usize) -> Option<&[u8]> {
    let idx = usize::try_from(page_no).ok()?;
    if idx == 0 || idx > total_pages {
        return None;
    }
    let start = (idx - 1).checked_mul(page_size)?;
    let end = start.checked_add(page_size)?;
    data.get(start..end)
}

fn collect_carved_strings(slice: &[u8], out: &mut Vec<String>, seen: &mut HashSet<String>) {
    if out.len() >= MAX_SNIPPETS {
        return;
    }
    for s in carve_printable_strings(slice, 4, MAX_SNIPPETS) {
        if out.len() >= MAX_SNIPPETS {
            break;
        }
        if s.bytes().any(|b| b.is_ascii_alphanumeric()) && seen.insert(s.clone()) {
            out.push(s);
        }
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from >= haystack.len() || haystack.len() - from < needle.len() {
        return None;
    }
    haystack[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|off| from + off)
}

fn find_last_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).rposition(|w| w == needle)
}

fn read_u16_le(data: &[u8], offset: usize) -> Option<u16> {
    let bytes: [u8; 2] = data.get(offset..offset + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

fn read_u32_le(data: &[u8], offset: usize) -> Option<u32> {
    let bytes: [u8; 4] = data.get(offset..offset + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn read_u16_be(data: &[u8], offset: usize) -> Option<u16> {
    let bytes: [u8; 2] = data.get(offset..offset + 2)?.try_into().ok()?;
    Some(u16::from_be_bytes(bytes))
}

fn read_u32_be(data: &[u8], offset: usize) -> Option<u32> {
    let bytes: [u8; 4] = data.get(offset..offset + 4)?.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}

fn ascii_preview_bytes(data: &[u8], max_len: usize) -> String {
    if data.is_empty() || max_len == 0 {
        return String::new();
    }
    let truncated = data.len() > max_len;
    let take = if truncated && max_len >= 4 {
        max_len - 3
    } else {
        data.len().min(max_len)
    };
    let mut out = String::with_capacity(take + 3);
    for &b in &data[..take] {
        out.push(if (0x20..=0x7E).contains(&b) {
            b as char
        } else {
            '.'
        });
    }
    if truncated && max_len >= 4 {
        out.push_str("...");
    }
    out
}

fn make_byte_tail(offset: usize, slice: &[u8]) -> Evidence {
    Evidence::ByteTail {
        offset,
        length: slice.len(),
        ascii_preview: ascii_preview_bytes(slice, 80),
        hex_preview: hex_preview(slice, 32),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_minimal_zip_entry(name: &[u8], payload: &[u8], method: u16) -> Vec<u8> {
        let mut lfh = Vec::new();
        lfh.extend_from_slice(ZIP_LFH_SIG);
        lfh.extend_from_slice(&20u16.to_le_bytes()); // version
        lfh.extend_from_slice(&0u16.to_le_bytes()); // flags
        lfh.extend_from_slice(&method.to_le_bytes());
        lfh.extend_from_slice(&0u32.to_le_bytes()); // mod time/date
        lfh.extend_from_slice(&0u32.to_le_bytes()); // crc32
        lfh.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        lfh.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        lfh.extend_from_slice(&(name.len() as u16).to_le_bytes());
        lfh.extend_from_slice(&0u16.to_le_bytes()); // extra len
        lfh.extend_from_slice(name);
        lfh.extend_from_slice(payload);
        lfh
    }

    fn build_cd_entry(name: &[u8], payload_len: u32, lfh_offset: u32) -> Vec<u8> {
        let mut cd = Vec::new();
        cd.extend_from_slice(ZIP_CD_SIG);
        cd.extend_from_slice(&20u16.to_le_bytes()); // version made by
        cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
        cd.extend_from_slice(&0u16.to_le_bytes()); // flags
        cd.extend_from_slice(&0u16.to_le_bytes()); // method
        cd.extend_from_slice(&0u32.to_le_bytes()); // mod time/date
        cd.extend_from_slice(&0u32.to_le_bytes()); // crc32
        cd.extend_from_slice(&payload_len.to_le_bytes());
        cd.extend_from_slice(&payload_len.to_le_bytes());
        cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes()); // extra
        cd.extend_from_slice(&0u16.to_le_bytes()); // comment
        cd.extend_from_slice(&0u16.to_le_bytes()); // disk
        cd.extend_from_slice(&0u16.to_le_bytes()); // internal attr
        cd.extend_from_slice(&0u32.to_le_bytes()); // external attr
        cd.extend_from_slice(&lfh_offset.to_le_bytes());
        cd.extend_from_slice(name);
        cd
    }

    fn build_eocd(count: u16, cd_size: u32, cd_offset: u32, comment: &[u8]) -> Vec<u8> {
        let mut eocd = Vec::new();
        eocd.extend_from_slice(ZIP_EOCD_SIG);
        eocd.extend_from_slice(&0u16.to_le_bytes());
        eocd.extend_from_slice(&0u16.to_le_bytes());
        eocd.extend_from_slice(&count.to_le_bytes());
        eocd.extend_from_slice(&count.to_le_bytes());
        eocd.extend_from_slice(&cd_size.to_le_bytes());
        eocd.extend_from_slice(&cd_offset.to_le_bytes());
        eocd.extend_from_slice(&(comment.len() as u16).to_le_bytes());
        eocd.extend_from_slice(comment);
        eocd
    }

    fn build_sqlite_header(page_size: u16, first_trunk: u32, freelist_count: u32) -> [u8; 100] {
        let mut hdr = [0u8; 100];
        hdr[..16].copy_from_slice(SQLITE_MAGIC);
        hdr[16..18].copy_from_slice(&page_size.to_be_bytes());
        hdr[18] = 1;
        hdr[19] = 1;
        hdr[20] = 0; // reserved
        hdr[21] = 64;
        hdr[22] = 32;
        hdr[23] = 32;
        hdr[32..36].copy_from_slice(&first_trunk.to_be_bytes());
        hdr[36..40].copy_from_slice(&freelist_count.to_be_bytes());
        hdr
    }

    #[test]
    fn pdf_two_revisions_deleted_text_annot_and_metadata() {
        let pdf = concat!(
            "%PDF-1.7\n",
            "1 0 obj\n<< /Author (Alice Example) /Creator (DocEditor 2.0) /Title () >>\nendobj\n",
            "2 0 obj\n<< /Length 96 >>\nstream\n",
            "BT /F1 12 Tf (CONFIDENTIAL BID: \\$48,500) Tj <5345435245545F484558> Tj ET\n",
            "endstream\nendobj\n",
            "xref\n0 3\nstartxref\n120\n%%EOF\n",
            "2 0 obj\n<< /Length 42 >>\nstream\n",
            "BT /F1 12 Tf (PUBLIC SUMMARY) Tj ET\n",
            "endstream\nendobj\n",
            "3 0 obj\n<< /Type /Annot /Subtype /Text /T (Bob) /Contents (Remove before sending!) >>\nendobj\n",
            "xref\n2 2\nstartxref\n260\n%%EOF\n"
        )
        .as_bytes();

        let findings = scan_pdf(pdf);
        let inc = findings
            .iter()
            .find(|f| f.code == "PDF_INC_REV")
            .expect("expected PDF_INC_REV");
        assert_eq!(inc.severity, Severity::High);
        assert!(!inc.scrubbable);
        let Some(Evidence::Snippets(snips)) = &inc.evidence else {
            panic!("expected snippets");
        };
        assert!(snips
            .iter()
            .any(|s| s.contains("CONFIDENTIAL BID: $48,500")));
        assert!(snips.iter().any(|s| s.contains("SECRET_HEX")));

        let annot = findings
            .iter()
            .find(|f| f.code == "PDF_UNFLATTENED_ANNOT")
            .expect("expected PDF_UNFLATTENED_ANNOT");
        assert_eq!(annot.severity, Severity::Med);
        let Some(Evidence::Snippets(annot_snips)) = &annot.evidence else {
            panic!("expected annot snippets");
        };
        assert!(annot_snips
            .iter()
            .any(|s| s.contains("/Text") && s.contains("Remove before sending!")));

        let meta = findings
            .iter()
            .find(|f| f.code == "PDF_METADATA")
            .expect("expected PDF_METADATA");
        assert_eq!(meta.severity, Severity::Low);
        let Some(Evidence::Snippets(meta_snips)) = &meta.evidence else {
            panic!("expected metadata snippets");
        };
        assert!(meta_snips
            .iter()
            .any(|s| s.contains("/Author: Alice Example")));
        assert!(meta_snips
            .iter()
            .any(|s| s.contains("/Creator: DocEditor 2.0")));
        assert!(!meta_snips.iter().any(|s| s.starts_with("/Title")));
    }

    #[test]
    fn pdf_flatedecode_earlier_revision_and_false_eof_in_stream() {
        let mut pdf = Vec::new();
        pdf.extend_from_slice(
            b"%PDF-1.7\n1 0 obj\n<< /Filter /FlateDecode /Length 40 >>\nstream\n",
        );
        // Binary stream containing a decoy %%EOF without startxref
        pdf.extend_from_slice(b"\x78\x9C\x01\x02%%EOF\x03\x04\x05\x06compressed_bytes");
        pdf.extend_from_slice(b"\nendstream\nendobj\nstartxref\n100\n%%EOF\n");
        pdf.extend_from_slice(
            b"2 0 obj\n<< /Length 30 >>\nstream\nBT (Clean Final) Tj ET\nendstream\nendobj\nstartxref\n220\n%%EOF\n",
        );

        let revs = split_pdf_revisions(&pdf);
        assert_eq!(revs.len(), 2, "decoy %%EOF inside stream must be ignored");

        let findings = scan_pdf(&pdf);
        let inc = findings
            .iter()
            .find(|f| f.code == "PDF_INC_REV")
            .expect("expected PDF_INC_REV");
        assert_eq!(inc.severity, Severity::Med);
        assert!(inc.summary.contains("/FlateDecode"));
        assert!(inc.remediation.contains("qpdf --linearize"));
    }

    #[test]
    fn zip_polyglot_ghost_duplicate_and_trailing() {
        let mut zip = Vec::new();
        // 24-byte polyglot prefix
        zip.extend_from_slice(b"#!/bin/sh\necho polyglot\n");
        let off_doc = zip.len() as u32;
        zip.extend_from_slice(&build_minimal_zip_entry(
            b"doc.xml",
            b"<doc>public</doc>",
            0,
        ));
        // Ghost LFH absent from CD
        zip.extend_from_slice(&build_minimal_zip_entry(
            b"notes_internal_exec.xml",
            b"<secret>Q4 layoffs draft</secret>",
            0,
        ));
        let off_dup = zip.len() as u32;
        zip.extend_from_slice(&build_minimal_zip_entry(
            b"DOC.XML",
            b"<doc>shadow</doc>",
            0,
        ));

        let cd_offset = zip.len() as u32;
        let mut cd = Vec::new();
        cd.extend_from_slice(&build_cd_entry(b"doc.xml", 17, off_doc));
        cd.extend_from_slice(&build_cd_entry(b"doc.xml", 17, off_doc));
        cd.extend_from_slice(&build_cd_entry(b"DOC.XML", 17, off_dup));
        zip.extend_from_slice(&cd);
        zip.extend_from_slice(&build_eocd(3, cd.len() as u32, cd_offset, b""));
        // 40 trailing bytes after EOCD
        zip.extend_from_slice(b"TRAILING_SECRET_PAYLOAD_AFTER_ZIP_EOCD!!");

        let findings = scan_zip(&zip);
        let prefix = findings
            .iter()
            .find(|f| f.code == "ZIP_POLYGLOT_PREFIX")
            .expect("expected ZIP_POLYGLOT_PREFIX");
        assert_eq!(prefix.severity, Severity::High);
        assert_eq!(prefix.ghost_bytes, 24);
        assert!(!prefix.scrubbable);

        let trailing = findings
            .iter()
            .find(|f| f.code == "ZIP_TRAILING_BYTES")
            .expect("expected ZIP_TRAILING_BYTES");
        assert_eq!(trailing.severity, Severity::High);
        assert_eq!(trailing.ghost_bytes, 40);

        let dup = findings
            .iter()
            .find(|f| f.code == "ZIP_DUPLICATE_ENTRY")
            .expect("expected ZIP_DUPLICATE_ENTRY");
        assert_eq!(dup.severity, Severity::High);
        let Some(Evidence::Snippets(dup_snips)) = &dup.evidence else {
            panic!("expected dup snippets");
        };
        assert!(dup_snips
            .iter()
            .any(|s| s.contains("exact duplicate: doc.xml")));
        assert!(dup_snips
            .iter()
            .any(|s| s.contains("case-insensitive collision")));

        let ghost = findings
            .iter()
            .find(|f| f.code == "ZIP_GHOST_LFH")
            .expect("expected ZIP_GHOST_LFH");
        assert_eq!(ghost.severity, Severity::High);
        let Some(Evidence::Snippets(ghost_snips)) = &ghost.evidence else {
            panic!("expected ghost snippets");
        };
        assert!(ghost_snips
            .iter()
            .any(|s| s.contains("notes_internal_exec.xml") && s.contains("Q4 layoffs draft")));
    }

    #[test]
    fn sqlite_freelist_and_freeblock_never_carves_live_rows() {
        let page_size = 4096usize;
        let mut db = vec![0u8; page_size * 3];

        // Header: 4096B pages, first freelist trunk = page 2, freelist count = 2
        let hdr = build_sqlite_header(page_size as u16, 2, 2);
        db[..100].copy_from_slice(&hdr);

        // Page 1: B-tree table leaf page (0x0D) at offset 100
        // Live cell at 4000..4096, freeblock at 3900..3964, cell_content_start = 3900
        db[100] = 0x0D;
        db[101..103].copy_from_slice(&3900u16.to_be_bytes()); // first_freeblock
        db[103..105].copy_from_slice(&1u16.to_be_bytes()); // cell_count = 1
        db[105..107].copy_from_slice(&3900u16.to_be_bytes()); // cell_content_start
        db[107] = 0;
        db[108..110].copy_from_slice(&4000u16.to_be_bytes()); // cell 0 pointer -> 4000

        // Freeblock at 3900: next = 0, size = 64, payload has deleted secret
        db[3900..3902].copy_from_slice(&0u16.to_be_bytes());
        db[3902..3904].copy_from_slice(&64u16.to_be_bytes());
        let fb_secret = b"DELETED_FREEBLOCK_TOKEN_9981";
        db[3904..3904 + fb_secret.len()].copy_from_slice(fb_secret);

        // Live row at 4000: MUST NOT be carved!
        let live_row = b"LIVE_ACTIVE_CUSTOMER_RECORD_DO_NOT_CARVE";
        db[4000..4000 + live_row.len()].copy_from_slice(live_row);

        // Page 2: freelist trunk -> next_trunk = 0, leaf_count = 1, leaf[0] = 3
        let p2 = page_size;
        db[p2..p2 + 4].copy_from_slice(&0u32.to_be_bytes());
        db[p2 + 4..p2 + 8].copy_from_slice(&1u32.to_be_bytes());
        db[p2 + 8..p2 + 12].copy_from_slice(&3u32.to_be_bytes());

        // Page 3: freelist leaf containing deleted email
        let p3 = page_size * 2;
        let freelist_secret = b"former.ceo@example.invalid";
        db[p3 + 64..p3 + 64 + freelist_secret.len()].copy_from_slice(freelist_secret);

        let findings = scan_sqlite(&db);
        let fl = findings
            .iter()
            .find(|f| f.code == "SQLITE_FREELIST")
            .expect("expected SQLITE_FREELIST");
        assert_eq!(fl.severity, Severity::High);
        assert!(!fl.scrubbable);
        let Some(Evidence::Snippets(fl_snips)) = &fl.evidence else {
            panic!("expected freelist snippets");
        };
        assert!(fl_snips
            .iter()
            .any(|s| s.contains("former.ceo@example.invalid")));

        let fb = findings
            .iter()
            .find(|f| f.code == "SQLITE_FREEBLOCK_CARVE")
            .expect("expected SQLITE_FREEBLOCK_CARVE");
        assert_eq!(fb.severity, Severity::High);
        let Some(Evidence::Snippets(fb_snips)) = &fb.evidence else {
            panic!("expected freeblock snippets");
        };
        assert!(fb_snips
            .iter()
            .any(|s| s.contains("DELETED_FREEBLOCK_TOKEN_9981")));
        assert!(
            !fb_snips
                .iter()
                .any(|s| s.contains("LIVE_ACTIVE_CUSTOMER_RECORD")),
            "live row payload must NEVER be carved"
        );
    }

    #[test]
    fn sqlite_cycle_guards_prevent_infinite_loops() {
        let page_size = 512usize;
        let mut db = vec![0u8; page_size * 2];
        let hdr = build_sqlite_header(page_size as u16, 2, 100);
        db[..100].copy_from_slice(&hdr);

        // Self-looping freeblock on page 1 (0x0D)
        db[100] = 0x0D;
        db[101..103].copy_from_slice(&300u16.to_be_bytes());
        db[103..105].copy_from_slice(&0u16.to_be_bytes());
        db[105..107].copy_from_slice(&300u16.to_be_bytes());
        db[300..302].copy_from_slice(&300u16.to_be_bytes()); // points to itself!
        db[302..304].copy_from_slice(&32u16.to_be_bytes());
        db[304..317].copy_from_slice(b"CYCLE_SECRET!");

        // Self-looping freelist trunk on page 2
        let p2 = page_size;
        db[p2..p2 + 4].copy_from_slice(&2u32.to_be_bytes()); // points to page 2!
        db[p2 + 4..p2 + 8].copy_from_slice(&1u32.to_be_bytes());
        db[p2 + 8..p2 + 12].copy_from_slice(&2u32.to_be_bytes());

        let findings = scan_sqlite(&db);
        assert!(findings.iter().any(|f| f.code == "SQLITE_FREELIST"));
        assert!(findings.iter().any(|f| f.code == "SQLITE_FREEBLOCK_CARVE"));
    }

    #[test]
    fn malformed_and_truncated_inputs_never_panic() {
        let cases: &[&[u8]] = &[
            b"",
            b"%PDF-1.7\n(unclosed\\escape",
            b"%PDF-1.7\n<DEAD_NOT_HEX",
            b"%PDF-1.7\nstream\n%%EOF\nstartxref",
            b"PK\x03\x04\x00\x00",
            b"PK\x05\x06\x00\x00\x00\x00\x00\x00\x00\x00\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF",
            b"SQLite format 3\0\x00\x00",
            b"SQLite format 3\0\x03\x00", // non-power-of-two page size (768)
        ];
        for &case in cases {
            let _ = scan_pdf(case);
            let _ = scan_zip(case);
            let _ = scan_sqlite(case);
        }

        // Valid SQLite header with page_size == 1 (65536) but truncated below 65536 bytes
        let trunc_64k = build_sqlite_header(1, 0, 0);
        assert!(scan_sqlite(&trunc_64k).is_empty());
    }

    #[test]
    fn pdf_clean_single_revision_and_tj_escapes() {
        let clean = b"%PDF-1.7\n1 0 obj\n<< /Length 28 >>\nstream\nBT (Clean Doc) Tj ET\nendstream\nendobj\nstartxref\n70\n%%EOF\n";
        assert!(scan_pdf(clean).is_empty());

        // 2 revisions using TJ array, nested parens, octal \101 ('A'), and UTF-16BE /Producer
        let rev_pdf = concat!(
            "%PDF-1.7\n",
            "1 0 obj\n<< /Producer <FEFF005000440046> >>\nendobj\n",
            "2 0 obj\n<< /Length 64 >>\nstream\n",
            "BT [(\\101lpha ) -10 ((beta))] TJ ET\n",
            "endstream\nendobj\nstartxref\n80\n%%EOF\n",
            "2 0 obj\n<< /Length 30 >>\nstream\nBT (Final) Tj ET\nendstream\nendobj\nstartxref\n180\n%%EOF\n"
        )
        .as_bytes();
        let findings = scan_pdf(rev_pdf);
        let inc = findings
            .iter()
            .find(|f| f.code == "PDF_INC_REV")
            .expect("expected PDF_INC_REV");
        assert_eq!(inc.severity, Severity::High);
        let Some(Evidence::Snippets(snips)) = &inc.evidence else {
            panic!("expected snippets");
        };
        assert!(snips.iter().any(|s| s.contains("Alpha (beta)")));
        let meta = findings
            .iter()
            .find(|f| f.code == "PDF_METADATA")
            .expect("expected PDF_METADATA");
        let Some(Evidence::Snippets(meta_snips)) = &meta.evidence else {
            panic!("expected metadata snippets");
        };
        assert!(meta_snips.iter().any(|s| s.contains("/Producer: PDF")));
    }

    #[test]
    fn zip_clean_and_unadjusted_polyglot_no_false_ghost() {
        let mut clean = Vec::new();
        clean.extend_from_slice(&build_minimal_zip_entry(b"readme.txt", b"hello world", 0));
        let cd_off = clean.len() as u32;
        let cd = build_cd_entry(b"readme.txt", 11, 0);
        clean.extend_from_slice(&cd);
        clean.extend_from_slice(&build_eocd(1, cd.len() as u32, cd_off, b""));
        assert!(scan_zip(&clean).is_empty());

        // Prepend 8-byte polyglot prefix WITHOUT adjusting CD offsets
        let mut poly = b"GIF89a\x00\x00".to_vec();
        poly.extend_from_slice(&clean);
        let findings = scan_zip(&poly);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "ZIP_POLYGLOT_PREFIX");
        assert_eq!(findings[0].severity, Severity::Med);
        assert_eq!(findings[0].ghost_bytes, 8);
    }

    #[test]
    fn sqlite_clean_64k_page_unallocated_gap_and_empty_freelist() {
        // Clean 1-page DB with live row only -> zero findings
        let mut clean = vec![0u8; 4096];
        clean[..100].copy_from_slice(&build_sqlite_header(4096, 0, 0));
        clean[100] = 0x0D;
        clean[103..105].copy_from_slice(&1u16.to_be_bytes());
        clean[105..107].copy_from_slice(&4000u16.to_be_bytes());
        clean[108..110].copy_from_slice(&4000u16.to_be_bytes());
        clean[4000..4018].copy_from_slice(b"ONLY_LIVE_ROW_DATA");
        assert!(scan_sqlite(&clean).is_empty());

        // 65536B page_size (header raw=1), cell_content_start raw=0 (=> 65536),
        // deleted string in unallocated gap + empty freelist page 2 (Med)
        let mut big = vec![0u8; 65_536 * 2];
        big[..100].copy_from_slice(&build_sqlite_header(1, 2, 1));
        big[100] = 0x0D;
        big[103..105].copy_from_slice(&0u16.to_be_bytes()); // cell_count = 0
        big[105..107].copy_from_slice(&0u16.to_be_bytes()); // 0 => 65536
        big[200..222].copy_from_slice(b"GAP_RESIDUAL_SECRET_42");

        let findings = scan_sqlite(&big);
        let fl = findings
            .iter()
            .find(|f| f.code == "SQLITE_FREELIST")
            .expect("expected SQLITE_FREELIST");
        assert_eq!(fl.severity, Severity::Med);
        let fb = findings
            .iter()
            .find(|f| f.code == "SQLITE_FREEBLOCK_CARVE")
            .expect("expected SQLITE_FREEBLOCK_CARVE");
        assert_eq!(fb.severity, Severity::High);
        let Some(Evidence::Snippets(snips)) = &fb.evidence else {
            panic!("expected snippets");
        };
        assert!(snips.iter().any(|s| s.contains("GAP_RESIDUAL_SECRET_42")));
    }
}
