use crate::types::{Evidence, Finding, Severity};
use crate::util::{crc32_ieee, hex_preview, sanitize_ascii};

const MAX_MAIN_JPEG_EMBED: usize = 512 * 1024;
const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

struct JpegSegment<'a> {
    marker: u8,
    raw: &'a [u8],
    payload: &'a [u8],
}

struct JpegLayout<'a> {
    segments: Vec<JpegSegment<'a>>,
    eoi_end: Option<usize>,
    truncated: bool,
}

struct ExtractedThumb {
    dims: Option<(u16, u16)>,
    bytes: Vec<u8>,
}

struct ExifScan {
    gps_bytes: Option<usize>,
    thumbnail: Option<ExtractedThumb>,
}

pub fn scan_jpeg(data: &[u8]) -> Vec<Finding> {
    let Some(layout) = parse_jpeg_layout(data) else {
        return Vec::new();
    };

    let mut main_dims: Option<(u16, u16)> = None;
    let mut findings = Vec::new();
    let mut thumbnails: Vec<ExtractedThumb> = Vec::new();
    let mut reported_gps = false;

    for seg in &layout.segments {
        match seg.marker {
            0xC0..=0xC3 if main_dims.is_none() => {
                main_dims = parse_sof_dims(seg.payload);
            }
            0xE1 => {
                if let Some(exif) = parse_exif_app1(seg.payload) {
                    if let Some(gps_bytes) = exif.gps_bytes {
                        if !reported_gps {
                            reported_gps = true;
                            findings.push(Finding {
                                code: "JPG_EXIF_GPS",
                                severity: Severity::High,
                                summary: "EXIF GPS location metadata pointer (0x8825) present"
                                    .to_string(),
                                ghost_bytes: gps_bytes,
                                remediation:
                                    "Strip EXIF metadata losslessly: ghostbytes --scrub --out <dir>"
                                        .to_string(),
                                scrubbable: true,
                                evidence: None,
                            });
                        }
                    }
                    if let Some(thumb) = exif.thumbnail {
                        thumbnails.push(thumb);
                    }
                }
            }
            0xFE => {
                let text = String::from_utf8_lossy(seg.payload);
                let preview = sanitize_ascii(&text, 200);
                let snippet = if preview.is_empty() {
                    "(empty comment)".to_string()
                } else {
                    preview
                };
                findings.push(Finding {
                    code: "JPG_COMMENT",
                    severity: Severity::Med,
                    summary: format!("JPEG COM comment segment ({} bytes)", seg.payload.len()),
                    ghost_bytes: seg.raw.len(),
                    remediation: "Strip JPEG comments losslessly: ghostbytes --scrub --out <dir>"
                        .to_string(),
                    scrubbable: true,
                    evidence: Some(Evidence::Snippets(vec![snippet])),
                });
            }
            _ => {}
        }
    }

    let main_slice = &data[..layout.eoi_end.unwrap_or(data.len())];
    for thumb in thumbnails {
        let mismatch = is_thumb_mismatch(main_dims, thumb.dims);
        let severity = if mismatch {
            Severity::High
        } else {
            Severity::Med
        };
        let summary = format_thumb_summary(main_dims, thumb.dims, thumb.bytes.len(), mismatch);
        // shortcut: omit main_jpeg bytes above 512 KiB so HTML reports stay compact; raise cap or stream if needed
        let main_jpeg = if main_slice.len() <= MAX_MAIN_JPEG_EMBED {
            main_slice.to_vec()
        } else {
            Vec::new()
        };
        let ghost_bytes = thumb.bytes.len();
        findings.push(Finding {
            code: "JPG_EXIF_THUMB",
            severity,
            summary,
            ghost_bytes,
            remediation: "Strip EXIF thumbnails losslessly: ghostbytes --scrub --out <dir>"
                .to_string(),
            scrubbable: true,
            evidence: Some(Evidence::JpegThumbnail {
                main_dims,
                thumb_dims: thumb.dims,
                main_jpeg,
                thumb_jpeg: thumb.bytes,
            }),
        });
    }

    if let Some(eoi_end) = layout.eoi_end {
        let tail = &data[eoi_end..];
        if !tail.is_empty() {
            let severity = if tail.len() >= 16 {
                Severity::High
            } else {
                Severity::Med
            };
            let ascii_preview = sanitize_ascii(&String::from_utf8_lossy(tail), 120);
            findings.push(Finding {
                code: "JPG_POST_EOI",
                severity,
                summary: format!(
                    "{} trailing bytes appended after JPEG EOI (offset 0x{:X})",
                    tail.len(),
                    eoi_end
                ),
                ghost_bytes: tail.len(),
                remediation: "Truncate post-EOI tail losslessly: ghostbytes --scrub --out <dir>"
                    .to_string(),
                scrubbable: true,
                evidence: Some(Evidence::ByteTail {
                    offset: eoi_end,
                    length: tail.len(),
                    ascii_preview,
                    hex_preview: hex_preview(tail, 32),
                }),
            });
        }
    }

    findings
}

pub fn scrub_jpeg(data: &[u8]) -> Result<(Vec<u8>, usize), String> {
    let Some(layout) = parse_jpeg_layout(data) else {
        return Err("not a valid JPEG (missing SOI marker)".to_string());
    };
    if layout.truncated || layout.eoi_end.is_none() {
        return Err("truncated or malformed JPEG (missing valid EOI marker)".to_string());
    }

    let mut out = Vec::with_capacity(data.len());
    out.extend_from_slice(&[0xFF, 0xD8]);
    for seg in &layout.segments {
        if matches!(seg.marker, 0xE1 | 0xED | 0xFE) {
            continue;
        }
        out.extend_from_slice(seg.raw);
    }

    let removed = data.len().saturating_sub(out.len());
    Ok((out, removed))
}

pub fn scan_png(data: &[u8]) -> Vec<Finding> {
    if !data.starts_with(&PNG_SIGNATURE) {
        return Vec::new();
    }

    let mut findings = Vec::new();
    let mut pos = PNG_SIGNATURE.len();

    while pos < data.len() {
        let Some((chunk_type, chunk_data, expected_crc, chunk_end)) = parse_png_chunk(data, pos)
        else {
            break;
        };

        let computed_crc = crc32_ieee(&data[pos + 4..chunk_end - 4]);
        if computed_crc != expected_crc {
            findings.push(Finding {
                code: "PNG_BAD_CRC",
                severity: Severity::Med,
                summary: format!(
                    "PNG chunk '{}' at offset 0x{:X} has invalid CRC32 (stored 0x{:08X}, computed 0x{:08X})",
                    format_chunk_type(chunk_type),
                    pos,
                    expected_crc,
                    computed_crc
                ),
                ghost_bytes: 0,
                remediation: "Inspect PNG integrity; CRC mismatch indicates corruption or tampering"
                    .to_string(),
                scrubbable: false,
                evidence: None,
            });
        }

        if is_png_meta_chunk(chunk_type) {
            let preview = format_png_meta_preview(chunk_type, chunk_data);
            findings.push(Finding {
                code: "PNG_META_CHUNK",
                severity: Severity::Med,
                summary: format!(
                    "PNG metadata chunk '{}' ({} bytes payload)",
                    format_chunk_type(chunk_type),
                    chunk_data.len()
                ),
                ghost_bytes: chunk_end - pos,
                remediation: "Strip PNG metadata chunks losslessly: ghostbytes --scrub --out <dir>"
                    .to_string(),
                scrubbable: true,
                evidence: Some(Evidence::Snippets(vec![preview])),
            });
        }

        pos = chunk_end;

        if &chunk_type == b"IEND" {
            let tail = &data[pos..];
            if !tail.is_empty() {
                let ascii_preview = sanitize_ascii(&String::from_utf8_lossy(tail), 120);
                findings.push(Finding {
                    code: "PNG_POST_IEND",
                    severity: Severity::High,
                    summary: format!(
                        "{} trailing bytes after PNG IEND at offset 0x{:X} (Acropalypse / appended payload signature)",
                        tail.len(),
                        pos
                    ),
                    ghost_bytes: tail.len(),
                    remediation:
                        "Truncate post-IEND trailing bytes losslessly: ghostbytes --scrub --out <dir>"
                            .to_string(),
                    scrubbable: true,
                    evidence: Some(Evidence::ByteTail {
                        offset: pos,
                        length: tail.len(),
                        ascii_preview,
                        hex_preview: hex_preview(tail, 32),
                    }),
                });
            }
            break;
        }
    }

    findings
}

pub fn scrub_png(data: &[u8]) -> Result<(Vec<u8>, usize), String> {
    if !data.starts_with(&PNG_SIGNATURE) {
        return Err("not a valid PNG (invalid signature)".to_string());
    }

    let mut out = Vec::with_capacity(data.len());
    out.extend_from_slice(&PNG_SIGNATURE);

    let mut pos = PNG_SIGNATURE.len();
    let mut saw_iend = false;

    while pos < data.len() {
        let Some((chunk_type, _, _, chunk_end)) = parse_png_chunk(data, pos) else {
            return Err(format!(
                "truncated or malformed PNG chunk at offset 0x{pos:X}"
            ));
        };

        if !is_png_meta_chunk(chunk_type) {
            out.extend_from_slice(&data[pos..chunk_end]);
        }

        pos = chunk_end;
        if &chunk_type == b"IEND" {
            saw_iend = true;
            break;
        }
    }

    if !saw_iend {
        return Err("malformed PNG: missing IEND chunk".to_string());
    }

    let removed = data.len().saturating_sub(out.len());
    Ok((out, removed))
}

fn parse_jpeg_layout(data: &[u8]) -> Option<JpegLayout<'_>> {
    if data.len() < 2 || data[0] != 0xFF || data[1] != 0xD8 {
        return None;
    }

    let mut pos = 2usize;
    let mut segments = Vec::new();
    let mut eoi_end = None;
    let mut truncated = false;

    while pos < data.len() {
        if data[pos] != 0xFF {
            truncated = true;
            break;
        }
        let seg_start = pos;
        while pos < data.len() && data[pos] == 0xFF {
            pos += 1;
        }
        if pos >= data.len() {
            truncated = true;
            break;
        }
        let marker = data[pos];
        pos += 1;

        match marker {
            0xD9 => {
                segments.push(JpegSegment {
                    marker,
                    raw: &data[seg_start..pos],
                    payload: &[],
                });
                eoi_end = Some(pos);
                break;
            }
            0x00 | 0x01 | 0xD0..=0xD8 => {
                segments.push(JpegSegment {
                    marker,
                    raw: &data[seg_start..pos],
                    payload: &[],
                });
            }
            _ => {
                if pos.checked_add(2).is_none_or(|end| end > data.len()) {
                    truncated = true;
                    break;
                }
                let seg_len = usize::from(u16::from_be_bytes([data[pos], data[pos + 1]]));
                if seg_len < 2 {
                    truncated = true;
                    break;
                }
                let Some(seg_end) = pos.checked_add(seg_len) else {
                    truncated = true;
                    break;
                };
                if seg_end > data.len() {
                    truncated = true;
                    break;
                }
                let payload = &data[pos + 2..seg_end];
                pos = seg_end;

                if marker == 0xDA {
                    while pos < data.len() {
                        if data[pos] != 0xFF {
                            pos += 1;
                            continue;
                        }
                        let marker_start = pos;
                        let mut k = pos;
                        while k < data.len() && data[k] == 0xFF {
                            k += 1;
                        }
                        if k >= data.len() {
                            pos = data.len();
                            truncated = true;
                            break;
                        }
                        let next = data[k];
                        if next == 0x00 || (0xD0..=0xD7).contains(&next) {
                            pos = k + 1;
                        } else {
                            pos = marker_start;
                            break;
                        }
                    }
                    segments.push(JpegSegment {
                        marker,
                        raw: &data[seg_start..pos],
                        payload,
                    });
                } else {
                    segments.push(JpegSegment {
                        marker,
                        raw: &data[seg_start..seg_end],
                        payload,
                    });
                }
            }
        }
    }

    Some(JpegLayout {
        segments,
        eoi_end,
        truncated,
    })
}

fn parse_sof_dims(payload: &[u8]) -> Option<(u16, u16)> {
    if payload.len() < 5 {
        return None;
    }
    let height = u16::from_be_bytes([payload[1], payload[2]]);
    let width = u16::from_be_bytes([payload[3], payload[4]]);
    if width > 0 && height > 0 {
        Some((width, height))
    } else {
        None
    }
}

fn parse_jpeg_dims(data: &[u8]) -> Option<(u16, u16)> {
    let layout = parse_jpeg_layout(data)?;
    for seg in &layout.segments {
        if (0xC0..=0xC3).contains(&seg.marker) {
            if let Some(dims) = parse_sof_dims(seg.payload) {
                return Some(dims);
            }
        }
    }
    None
}

struct IfdEntry {
    tag: u16,
    field_type: u16,
    offset: usize,
}

fn parse_exif_app1(payload: &[u8]) -> Option<ExifScan> {
    let tiff = payload.strip_prefix(b"Exif\0\0")?;
    if tiff.len() < 8 {
        return None;
    }

    let le = match &tiff[0..2] {
        b"II" => true,
        b"MM" => false,
        _ => return None,
    };
    if read_u16(tiff, 2, le)? != 42 {
        return None;
    }

    let ifd0_offset = usize::try_from(read_u32(tiff, 4, le)?).ok()?;
    let (ifd0_entries, next_ifd_offset) = parse_ifd(tiff, ifd0_offset, le)?;

    let gps_bytes = ifd0_entries.iter().find(|e| e.tag == 0x8825).map(|e| {
        read_ifd_scalar(tiff, e.field_type, e.offset, le)
            .and_then(|off| usize::try_from(off).ok())
            .and_then(|off| read_u16(tiff, off, le))
            .and_then(|cnt| usize::from(cnt).checked_mul(12))
            .and_then(|bytes| bytes.checked_add(6))
            .map(|sz| sz.min(tiff.len()))
            .unwrap_or(12)
    });

    let thumbnail = next_ifd_offset
        .and_then(|off| usize::try_from(off).ok())
        .filter(|&off| off != 0 && off != ifd0_offset)
        .and_then(|ifd1_off| extract_ifd1_thumb(tiff, ifd1_off, le));

    Some(ExifScan {
        gps_bytes,
        thumbnail,
    })
}

fn extract_ifd1_thumb(tiff: &[u8], ifd1_offset: usize, le: bool) -> Option<ExtractedThumb> {
    let (entries, _) = parse_ifd(tiff, ifd1_offset, le)?;
    let mut thumb_off: Option<usize> = None;
    let mut thumb_len: Option<usize> = None;

    for e in &entries {
        match e.tag {
            0x0201 => {
                thumb_off = read_ifd_scalar(tiff, e.field_type, e.offset, le)
                    .and_then(|v| usize::try_from(v).ok());
            }
            0x0202 => {
                thumb_len = read_ifd_scalar(tiff, e.field_type, e.offset, le)
                    .and_then(|v| usize::try_from(v).ok());
            }
            _ => {}
        }
    }

    let off = thumb_off?;
    let len = thumb_len.filter(|&l| l >= 2)?;
    let end = off.checked_add(len)?;
    let slice = tiff.get(off..end)?;
    if !slice.starts_with(&[0xFF, 0xD8]) {
        return None;
    }

    Some(ExtractedThumb {
        dims: parse_jpeg_dims(slice),
        bytes: slice.to_vec(),
    })
}

fn parse_ifd(tiff: &[u8], offset: usize, le: bool) -> Option<(Vec<IfdEntry>, Option<u32>)> {
    let count = usize::from(read_u16(tiff, offset, le)?);
    let entries_start = offset.checked_add(2)?;
    let entries_len = count.checked_mul(12)?;
    let next_pos = entries_start.checked_add(entries_len)?;
    if next_pos > tiff.len() {
        return None;
    }

    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let entry_off = entries_start + i * 12;
        entries.push(IfdEntry {
            tag: read_u16(tiff, entry_off, le)?,
            field_type: read_u16(tiff, entry_off + 2, le)?,
            offset: entry_off,
        });
    }

    let next_ifd = read_u32(tiff, next_pos, le);
    Some((entries, next_ifd))
}

fn read_ifd_scalar(tiff: &[u8], field_type: u16, entry_off: usize, le: bool) -> Option<u32> {
    let val_off = entry_off.checked_add(8)?;
    match field_type {
        3 => read_u16(tiff, val_off, le).map(u32::from),
        _ => read_u32(tiff, val_off, le),
    }
}

fn read_u16(buf: &[u8], off: usize, le: bool) -> Option<u16> {
    let end = off.checked_add(2)?;
    let bytes: [u8; 2] = buf.get(off..end)?.try_into().ok()?;
    Some(if le {
        u16::from_le_bytes(bytes)
    } else {
        u16::from_be_bytes(bytes)
    })
}

fn read_u32(buf: &[u8], off: usize, le: bool) -> Option<u32> {
    let end = off.checked_add(4)?;
    let bytes: [u8; 4] = buf.get(off..end)?.try_into().ok()?;
    Some(if le {
        u32::from_le_bytes(bytes)
    } else {
        u32::from_be_bytes(bytes)
    })
}

fn is_thumb_mismatch(main_dims: Option<(u16, u16)>, thumb_dims: Option<(u16, u16)>) -> bool {
    let (Some((mw, mh)), Some((tw, th))) = (main_dims, thumb_dims) else {
        return false;
    };
    if tw > mw || th > mh {
        return true;
    }
    let main_ratio = f64::from(mw) / f64::from(mh);
    let thumb_ratio = f64::from(tw) / f64::from(th);
    let diff = (main_ratio - thumb_ratio).abs() / main_ratio.max(thumb_ratio);
    diff > 0.05
}

fn format_thumb_summary(
    main_dims: Option<(u16, u16)>,
    thumb_dims: Option<(u16, u16)>,
    len: usize,
    mismatch: bool,
) -> String {
    match (main_dims, thumb_dims) {
        (Some((mw, mh)), Some((tw, th))) if mismatch => format!(
            "EXIF IFD1 thumbnail ({tw}x{th}) mismatches main image ({mw}x{mh}) - possible uncropped pre-edit leak ({len} bytes)"
        ),
        (Some((mw, mh)), Some((tw, th))) => format!(
            "EXIF IFD1 embedded JPEG thumbnail ({tw}x{th}, main {mw}x{mh}, {len} bytes)"
        ),
        _ => format!("EXIF IFD1 embedded JPEG thumbnail ({len} bytes)"),
    }
}

fn parse_png_chunk(data: &[u8], pos: usize) -> Option<([u8; 4], &[u8], u32, usize)> {
    let header_end = pos.checked_add(8)?;
    if header_end > data.len() {
        return None;
    }
    let len = usize::try_from(u32::from_be_bytes([
        data[pos],
        data[pos + 1],
        data[pos + 2],
        data[pos + 3],
    ]))
    .ok()?;
    let chunk_type = [data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]];
    let data_end = header_end.checked_add(len)?;
    let chunk_end = data_end.checked_add(4)?;
    if chunk_end > data.len() {
        return None;
    }
    let crc = u32::from_be_bytes([
        data[data_end],
        data[data_end + 1],
        data[data_end + 2],
        data[data_end + 3],
    ]);
    Some((chunk_type, &data[header_end..data_end], crc, chunk_end))
}

fn is_png_meta_chunk(chunk_type: [u8; 4]) -> bool {
    matches!(&chunk_type, b"tEXt" | b"zTXt" | b"iTXt" | b"eXIf")
}

fn format_chunk_type(chunk_type: [u8; 4]) -> String {
    let mut s = String::with_capacity(4);
    for b in chunk_type {
        if (0x20..=0x7E).contains(&b) {
            s.push(b as char);
        } else {
            s.push('.');
        }
    }
    s
}

fn format_png_meta_preview(chunk_type: [u8; 4], data: &[u8]) -> String {
    match &chunk_type {
        b"tEXt" => {
            if let Some(nul) = data.iter().position(|&b| b == 0) {
                let key = sanitize_ascii(&String::from_utf8_lossy(&data[..nul]), 64);
                let val = sanitize_ascii(&String::from_utf8_lossy(&data[nul + 1..]), 180);
                format!("tEXt {key}: {val}")
            } else {
                format!(
                    "tEXt {}",
                    sanitize_ascii(&String::from_utf8_lossy(data), 200)
                )
            }
        }
        b"iTXt" => {
            if let Some(k_nul) = data.iter().position(|&b| b == 0) {
                let key = sanitize_ascii(&String::from_utf8_lossy(&data[..k_nul]), 64);
                let rest = &data[k_nul + 1..];
                if rest.len() >= 2 && rest[0] == 0 {
                    // Uncompressed iTXt: skip compression_flag(1), compression_method(1),
                    // language_tag\0, translated_keyword\0
                    let after_flags = &rest[2..];
                    if let Some(l_nul) = after_flags.iter().position(|&b| b == 0) {
                        let after_lang = &after_flags[l_nul + 1..];
                        if let Some(t_nul) = after_lang.iter().position(|&b| b == 0) {
                            let val = sanitize_ascii(
                                &String::from_utf8_lossy(&after_lang[t_nul + 1..]),
                                180,
                            );
                            return format!("iTXt {key}: {val}");
                        }
                    }
                }
                format!("iTXt {key} ({} bytes)", data.len())
            } else {
                format!(
                    "iTXt {}",
                    sanitize_ascii(&String::from_utf8_lossy(data), 200)
                )
            }
        }
        b"zTXt" => {
            let key = data
                .iter()
                .position(|&b| b == 0)
                .map(|nul| sanitize_ascii(&String::from_utf8_lossy(&data[..nul]), 64))
                .unwrap_or_else(|| "unknown".to_string());
            format!("zTXt {key} (compressed, {} bytes)", data.len())
        }
        _ => format!(
            "{} metadata ({} bytes): {}",
            format_chunk_type(chunk_type),
            data.len(),
            hex_preview(data, 16)
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jpeg_seg(marker: u8, payload: &[u8]) -> Vec<u8> {
        let len = u16::try_from(payload.len() + 2).expect("segment fits in u16");
        let mut out = Vec::with_capacity(4 + payload.len());
        out.push(0xFF);
        out.push(marker);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn sof0_payload(width: u16, height: u16) -> Vec<u8> {
        let mut p = vec![8u8];
        p.extend_from_slice(&height.to_be_bytes());
        p.extend_from_slice(&width.to_be_bytes());
        p.push(1); // 1 component
        p.extend_from_slice(&[1, 0x11, 0]);
        p
    }

    fn minimal_jpeg(width: u16, height: u16, extra_segments: &[Vec<u8>], tail: &[u8]) -> Vec<u8> {
        let mut out = vec![0xFF, 0xD8];
        for seg in extra_segments {
            out.extend_from_slice(seg);
        }
        out.extend_from_slice(&jpeg_seg(0xC0, &sof0_payload(width, height)));
        // Minimal SOS header + entropy scan containing byte-stuffed FF 00 and RST0 FF D0
        out.extend_from_slice(&jpeg_seg(0xDA, &[1, 1, 0, 0, 63, 0]));
        out.extend_from_slice(&[0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD0, 0x56]);
        out.extend_from_slice(&[0xFF, 0xD9]);
        out.extend_from_slice(tail);
        out
    }

    fn push_u16(buf: &mut Vec<u8>, v: u16, le: bool) {
        buf.extend_from_slice(&if le { v.to_le_bytes() } else { v.to_be_bytes() });
    }

    fn push_u32(buf: &mut Vec<u8>, v: u32, le: bool) {
        buf.extend_from_slice(&if le { v.to_le_bytes() } else { v.to_be_bytes() });
    }

    fn push_ifd_entry(
        buf: &mut Vec<u8>,
        tag: u16,
        field_type: u16,
        count: u32,
        val: u32,
        le: bool,
    ) {
        push_u16(buf, tag, le);
        push_u16(buf, field_type, le);
        push_u32(buf, count, le);
        if field_type == 3 {
            push_u16(buf, val as u16, le);
            push_u16(buf, 0, le);
        } else {
            push_u32(buf, val, le);
        }
    }

    fn build_exif_app1(le: bool, include_gps: bool, thumb: Option<&[u8]>) -> Vec<u8> {
        let mut tiff = Vec::new();
        tiff.extend_from_slice(if le { b"II" } else { b"MM" });
        push_u16(&mut tiff, 42, le);
        push_u32(&mut tiff, 8, le); // IFD0 at offset 8

        let ifd0_count: u16 = if include_gps { 1 } else { 0 };
        let ifd0_size = 2 + usize::from(ifd0_count) * 12 + 4;
        let gps_offset = 8 + ifd0_size;
        let gps_size = if include_gps { 2 + 12 + 4 } else { 0 };
        let ifd1_offset = if thumb.is_some() {
            gps_offset + gps_size
        } else {
            0
        };
        let thumb_offset = ifd1_offset + (2 + 2 * 12 + 4);

        push_u16(&mut tiff, ifd0_count, le);
        if include_gps {
            push_ifd_entry(&mut tiff, 0x8825, 4, 1, gps_offset as u32, le);
        }
        push_u32(&mut tiff, ifd1_offset as u32, le);

        if include_gps {
            assert_eq!(tiff.len(), gps_offset);
            push_u16(&mut tiff, 1, le);
            push_ifd_entry(&mut tiff, 0x0001, 2, 2, 0x4E00_0000, le);
            push_u32(&mut tiff, 0, le);
        }

        if let Some(thumb_bytes) = thumb {
            assert_eq!(tiff.len(), ifd1_offset);
            push_u16(&mut tiff, 2, le);
            push_ifd_entry(&mut tiff, 0x0201, 4, 1, thumb_offset as u32, le);
            push_ifd_entry(&mut tiff, 0x0202, 4, 1, thumb_bytes.len() as u32, le);
            push_u32(&mut tiff, 0, le);
            assert_eq!(tiff.len(), thumb_offset);
            tiff.extend_from_slice(thumb_bytes);
        }

        let mut payload = b"Exif\0\0".to_vec();
        payload.extend_from_slice(&tiff);
        jpeg_seg(0xE1, &payload)
    }

    fn png_chunk(chunk_type: [u8; 4], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(12 + data.len());
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(&chunk_type);
        out.extend_from_slice(data);
        let crc = crc32_ieee(&out[4..]);
        out.extend_from_slice(&crc.to_be_bytes());
        out
    }

    fn minimal_png(extra_chunks: &[Vec<u8>], tail: &[u8]) -> Vec<u8> {
        let mut out = PNG_SIGNATURE.to_vec();
        // 1x1 RGB IHDR
        let ihdr = [0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0];
        out.extend_from_slice(&png_chunk(*b"IHDR", &ihdr));
        for ch in extra_chunks {
            out.extend_from_slice(ch);
        }
        out.extend_from_slice(&png_chunk(*b"IDAT", &[0x78, 0x01, 0x01, 0x00, 0x00]));
        out.extend_from_slice(&png_chunk(*b"IEND", &[]));
        out.extend_from_slice(tail);
        out
    }

    #[test]
    fn jpeg_clean_has_zero_findings_and_scrub_is_noop() {
        let jpg = minimal_jpeg(
            64,
            48,
            &[jpeg_seg(0xE0, b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0")],
            &[],
        );
        assert!(scan_jpeg(&jpg).is_empty());
        let (scrubbed, removed) = scrub_jpeg(&jpg).expect("clean scrub");
        assert_eq!(removed, 0);
        assert_eq!(scrubbed, jpg);
    }

    #[test]
    fn jpeg_exif_little_and_big_endian_thumb_mismatch_and_gps() {
        for &le in &[true, false] {
            let thumb = minimal_jpeg(32, 16, &[], &[]);
            let app1 = build_exif_app1(le, true, Some(&thumb));
            let com = jpeg_seg(0xFE, b"Creator: secret_tool");
            let app13 = jpeg_seg(0xED, b"Photoshop 3.0\0fake_iptc");
            let tail = b"POST_EOI_SECRET_PAYLOAD_123456";
            let jpg = minimal_jpeg(16, 16, &[app1, com, app13], tail);

            let findings = scan_jpeg(&jpg);
            let thumb_f = findings
                .iter()
                .find(|f| f.code == "JPG_EXIF_THUMB")
                .expect("thumb finding");
            assert_eq!(thumb_f.severity, Severity::High);
            assert!(thumb_f.scrubbable);
            match &thumb_f.evidence {
                Some(Evidence::JpegThumbnail {
                    main_dims,
                    thumb_dims,
                    main_jpeg,
                    thumb_jpeg,
                }) => {
                    assert_eq!(*main_dims, Some((16, 16)));
                    assert_eq!(*thumb_dims, Some((32, 16)));
                    assert_eq!(thumb_jpeg, &thumb);
                    assert!(main_jpeg.starts_with(&[0xFF, 0xD8]));
                    assert!(main_jpeg.ends_with(&[0xFF, 0xD9]));
                }
                other => panic!("unexpected evidence: {other:?}"),
            }

            let gps_f = findings
                .iter()
                .find(|f| f.code == "JPG_EXIF_GPS")
                .expect("gps finding");
            assert_eq!(gps_f.severity, Severity::High);
            assert!(gps_f.scrubbable);

            let com_f = findings
                .iter()
                .find(|f| f.code == "JPG_COMMENT")
                .expect("comment finding");
            assert_eq!(com_f.severity, Severity::Med);
            assert!(matches!(
                &com_f.evidence,
                Some(Evidence::Snippets(s)) if s[0].contains("secret_tool")
            ));

            let tail_f = findings
                .iter()
                .find(|f| f.code == "JPG_POST_EOI")
                .expect("post-eoi finding");
            assert_eq!(tail_f.severity, Severity::High);
            assert_eq!(tail_f.ghost_bytes, tail.len());

            // Scrub round-trip: zero scrubbable findings and valid SOF/EOI preserved
            let (scrubbed, removed) = scrub_jpeg(&jpg).expect("scrub jpeg");
            assert!(removed > tail.len());
            assert_eq!(scrubbed.len() + removed, jpg.len());
            assert_eq!(parse_jpeg_dims(&scrubbed), Some((16, 16)));
            let post = scan_jpeg(&scrubbed);
            assert!(
                post.iter().all(|f| !f.scrubbable),
                "expected 0 scrubbable findings after scrub, got {post:?}"
            );
        }
    }

    #[test]
    fn jpeg_exif_matching_aspect_thumb_is_med_and_short_tail_is_med() {
        let thumb = minimal_jpeg(40, 30, &[], &[]);
        let app1 = build_exif_app1(true, false, Some(&thumb));
        let jpg = minimal_jpeg(400, 300, &[app1], b"12345");

        let findings = scan_jpeg(&jpg);
        let thumb_f = findings
            .iter()
            .find(|f| f.code == "JPG_EXIF_THUMB")
            .expect("thumb");
        assert_eq!(thumb_f.severity, Severity::Med);

        let tail_f = findings
            .iter()
            .find(|f| f.code == "JPG_POST_EOI")
            .expect("tail");
        assert_eq!(tail_f.severity, Severity::Med);
    }

    #[test]
    fn png_detects_meta_post_iend_bad_crc_and_scrubs_clean() {
        let text = png_chunk(*b"tEXt", b"Author\0/Users/alice/secrets.png");
        let itxt = png_chunk(*b"iTXt", b"Note\0\0\0en\0Note\0internal draft");
        let ztxt = png_chunk(*b"zTXt", b"Profile\0\0compressed_bytes");
        let exif = png_chunk(*b"eXIf", b"II*\0\x08\0\0\0");
        let tail = b"ACROPALYPSE_TRAILING_DATA_BLOCK_XYZ";

        let png = minimal_png(&[text, itxt, ztxt, exif], tail);
        let findings = scan_png(&png);

        let meta_count = findings
            .iter()
            .filter(|f| f.code == "PNG_META_CHUNK")
            .count();
        assert_eq!(meta_count, 4);
        assert!(findings.iter().any(|f| {
            f.code == "PNG_META_CHUNK"
                && matches!(&f.evidence, Some(Evidence::Snippets(v)) if v[0].contains("Author: /Users/alice/secrets.png"))
        }));
        assert!(findings.iter().any(|f| {
            f.code == "PNG_META_CHUNK"
                && matches!(&f.evidence, Some(Evidence::Snippets(v)) if v[0].contains("iTXt Note: internal draft"))
        }));

        let post_iend = findings
            .iter()
            .find(|f| f.code == "PNG_POST_IEND")
            .expect("post-iend");
        assert_eq!(post_iend.severity, Severity::High);
        assert_eq!(post_iend.ghost_bytes, tail.len());

        let (scrubbed, removed) = scrub_png(&png).expect("scrub png");
        assert!(removed > tail.len());
        assert_eq!(scrubbed.len() + removed, png.len());
        assert!(scan_png(&scrubbed).is_empty());

        // Corrupt a byte in IHDR CRC to verify PNG_BAD_CRC is non-scrubbable
        let mut bad_crc_png = scrubbed.clone();
        bad_crc_png[8 + 4 + 4 + 13] ^= 0xFF;
        let bad_findings = scan_png(&bad_crc_png);
        assert_eq!(bad_findings.len(), 1);
        assert_eq!(bad_findings[0].code, "PNG_BAD_CRC");
        assert_eq!(bad_findings[0].severity, Severity::Med);
        assert!(!bad_findings[0].scrubbable);
    }

    #[test]
    fn malformed_and_truncated_inputs_never_panic() {
        let cases: &[&[u8]] = &[
            b"",
            b"\xFF",
            b"\xFF\xD8",
            b"\xFF\xD8\xFF",
            b"\xFF\xD8\xFF\xE1\x00\x01",
            b"\xFF\xD8\xFF\xE1\xFF\xFFExif\0\0II*\0",
            b"\xFF\xD8\xFF\xDA\x00\x04\x00\x00\xFF\xFF",
            b"\xFF\xD8\xFF\xC0\x00\x05\x08\x00\x00",
            &PNG_SIGNATURE,
            b"\x89PNG\r\n\x1a\n\xFF\xFF\xFF\xFFIHDR",
            b"\x89PNG\r\n\x1a\n\x00\x00\x00\x04tEXtAB",
            b"not an image at all",
        ];

        for &bytes in cases {
            let _ = scan_jpeg(bytes);
            let _ = scrub_jpeg(bytes);
            let _ = scan_png(bytes);
            let _ = scrub_png(bytes);
        }

        // Crafted EXIF with out-of-bounds and overflowing IFD1 thumbnail length
        let mut evil_tiff = b"II".to_vec();
        push_u16(&mut evil_tiff, 42, true);
        push_u32(&mut evil_tiff, 8, true);
        push_u16(&mut evil_tiff, 0, true);
        push_u32(&mut evil_tiff, 14, true);
        push_u16(&mut evil_tiff, 2, true);
        push_ifd_entry(&mut evil_tiff, 0x0201, 4, 1, u32::MAX - 4, true);
        push_ifd_entry(&mut evil_tiff, 0x0202, 4, 1, 100, true);
        push_u32(&mut evil_tiff, 0, true);
        let mut payload = b"Exif\0\0".to_vec();
        payload.extend_from_slice(&evil_tiff);
        let evil_jpg = minimal_jpeg(16, 16, &[jpeg_seg(0xE1, &payload)], &[]);
        assert!(scan_jpeg(&evil_jpg).is_empty());
    }

    #[test]
    fn jpeg_eoi_inside_exif_not_mistaken_for_post_eoi_and_crop_same_aspect_is_high() {
        // Thumbnail contains FF D9 inside APP1, and is larger than main with same 1:1 aspect
        let thumb = minimal_jpeg(64, 64, &[], &[]);
        let app1 = build_exif_app1(false, false, Some(&thumb));
        let jpg = minimal_jpeg(32, 32, &[app1], &[]);

        let findings = scan_jpeg(&jpg);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "JPG_EXIF_THUMB");
        assert_eq!(findings[0].severity, Severity::High);
    }

    #[test]
    fn jpeg_fill_bytes_standalone_markers_and_512kib_cap() {
        let thumb = minimal_jpeg(32, 16, &[], &[]);
        let app1 = build_exif_app1(true, false, Some(&thumb));
        let mut jpg = vec![0xFF, 0xD8, 0xFF, 0x01, 0xFF]; // TEM + extra fill FF before APP1
        jpg.extend_from_slice(&app1);
        jpg.extend_from_slice(&jpeg_seg(0xC2, &sof0_payload(16, 16))); // SOF2 progressive
        jpg.extend_from_slice(&jpeg_seg(0xDA, &[1, 1, 0, 0, 63, 0]));
        jpg.extend(std::iter::repeat_n(0x42u8, MAX_MAIN_JPEG_EMBED + 1024));
        jpg.extend_from_slice(&[0xFF, 0xFF, 0xD9]);

        let findings = scan_jpeg(&jpg);
        let thumb_f = findings
            .iter()
            .find(|f| f.code == "JPG_EXIF_THUMB")
            .expect("thumb");
        assert!(matches!(
            &thumb_f.evidence,
            Some(Evidence::JpegThumbnail { main_jpeg, .. }) if main_jpeg.len() <= MAX_MAIN_JPEG_EMBED
        ));
        assert!(findings.iter().all(|f| f.code != "JPG_POST_EOI"));

        let (scrubbed, removed) = scrub_jpeg(&jpg).expect("scrub big jpeg");
        assert!(removed > 0);
        assert!(scan_jpeg(&scrubbed).is_empty());
    }

    #[test]
    fn png_clean_scrub_is_noop_and_missing_iend_errors() {
        let clean = minimal_png(&[], &[]);
        assert!(scan_png(&clean).is_empty());
        let (scrubbed, removed) = scrub_png(&clean).expect("clean png scrub");
        assert_eq!(removed, 0);
        assert_eq!(scrubbed, clean);

        let mut no_iend = PNG_SIGNATURE.to_vec();
        no_iend.extend_from_slice(&png_chunk(
            *b"IHDR",
            &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0],
        ));
        assert!(scrub_png(&no_iend).is_err());
    }
}
