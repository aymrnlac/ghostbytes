use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use crate::util::{adler32, crc32_ieee};

const DEMO_JPEG_NAME: &str = "cropped_badge.jpg";
const DEMO_PNG_NAME: &str = "screenshot_acropalypse.png";
const DEMO_PDF_NAME: &str = "contract_redacted.pdf";
const DEMO_DOCX_NAME: &str = "quarterly_report.docx";
const DEMO_SQLITE_NAME: &str = "app_export.sqlite";

const JPEG_POST_EOI_TAIL: &[u8; 64] =
    b"POST_EOI_GHOST_TAIL: exported_by=demo_pipeline build=2026-demo!!";

const PNG_POST_IEND_PREFIX: &[u8] =
    b"POST_IEND_GHOST_PAYLOAD: internal_staging_url=https://staging.example.invalid/token=demo_only";

// Standard JPEG Annex K Table K.3 (luminance DC Huffman specification, categories 0..=11).
const DC_HUFF_BITS: [u8; 16] = [0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0];
const DC_HUFF_VALS: [u8; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
const DC_HUFF_CODES: [(u16, u8); 12] = [
    (0b00, 2),
    (0b010, 3),
    (0b011, 3),
    (0b100, 3),
    (0b101, 3),
    (0b110, 3),
    (0b1110, 4),
    (0b11110, 5),
    (0b111110, 6),
    (0b1111110, 7),
    (0b11111110, 8),
    (0b111111110, 9),
];

// Minimal valid AC Huffman table: EOB (0x00 -> 00) and dummy 0x01 (-> 01); avoids all-1s codes.
const AC_HUFF_BITS: [u8; 16] = [0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const AC_HUFF_VALS: [u8; 2] = [0x00, 0x01];

/// Creates `dir` and writes 5 deterministic, spec-valid, zero-PII demo fixtures.
pub fn generate_demo_dir(dir: &Path) -> Result<Vec<PathBuf>, String> {
    fs::create_dir_all(dir)
        .map_err(|e| format!("failed to create demo directory {}: {e}", dir.display()))?;

    let fixtures: [(&str, Vec<u8>); 5] = [
        (DEMO_JPEG_NAME, build_demo_jpeg()),
        (DEMO_PNG_NAME, build_demo_png()),
        (DEMO_PDF_NAME, build_demo_pdf()),
        (DEMO_DOCX_NAME, build_demo_docx()),
        (DEMO_SQLITE_NAME, build_demo_sqlite()),
    ];

    let mut paths = Vec::with_capacity(fixtures.len());
    for (name, bytes) in fixtures {
        let path = dir.join(name);
        fs::write(&path, &bytes)
            .map_err(|e| format!("failed to write demo fixture {}: {e}", path.display()))?;
        paths.push(path);
    }

    Ok(paths)
}

// ---------------------------------------------------------------------------
// 1. JPEG fixture: valid 16x16 dark-blue baseline YCbCr JPEG + APP1 EXIF with
//    GPS IFD and wider 32x16 valid baseline amber/red JPEG thumbnail + COM +
//    64-byte post-EOI tail.
// ---------------------------------------------------------------------------

struct BitWriter {
    out: Vec<u8>,
    buf: u32,
    bits: u8,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            out: Vec::new(),
            buf: 0,
            bits: 0,
        }
    }

    fn write_bits(&mut self, value: u16, count: u8) {
        for shift in (0..count).rev() {
            let bit = u32::from((value >> shift) & 1);
            self.buf = (self.buf << 1) | bit;
            self.bits += 1;
            if self.bits == 8 {
                let byte = self.buf as u8;
                self.out.push(byte);
                if byte == 0xFF {
                    self.out.push(0x00);
                }
                self.buf = 0;
                self.bits = 0;
            }
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.bits > 0 {
            let pad = 8 - self.bits;
            let byte = ((self.buf << pad) | ((1u32 << pad) - 1)) as u8;
            self.out.push(byte);
            if byte == 0xFF {
                self.out.push(0x00);
            }
        }
        self.out
    }
}

fn rgb_to_ycbcr_shifted(r: u8, g: u8, b: u8) -> (i16, i16, i16) {
    let rf = f64::from(r);
    let gf = f64::from(g);
    let bf = f64::from(b);
    let y = (0.299 * rf + 0.587 * gf + 0.114 * bf)
        .round()
        .clamp(0.0, 255.0) as i16
        - 128;
    let cb = (128.0 - 0.168_736 * rf - 0.331_264 * gf + 0.5 * bf)
        .round()
        .clamp(0.0, 255.0) as i16
        - 128;
    let cr = (128.0 + 0.5 * rf - 0.418_688 * gf - 0.081_312 * bf)
        .round()
        .clamp(0.0, 255.0) as i16
        - 128;
    (y, cb, cr)
}

fn encode_dc_diff(bw: &mut BitWriter, diff: i16) {
    if diff == 0 {
        let (code, len) = DC_HUFF_CODES[0];
        bw.write_bits(code, len);
        return;
    }
    let abs_val = diff.unsigned_abs();
    let cat = (16 - abs_val.leading_zeros()) as usize;
    let (code, len) = DC_HUFF_CODES[cat];
    bw.write_bits(code, len);
    let extra = if diff > 0 {
        abs_val
    } else {
        ((1i32 << cat) - 1 + i32::from(diff)) as u16
    };
    bw.write_bits(extra, cat as u8);
}

fn push_jpeg_segment(out: &mut Vec<u8>, marker: u8, payload: &[u8]) {
    out.push(0xFF);
    out.push(marker);
    let len = (payload.len() + 2) as u16;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
}

/// Encodes a spec-valid baseline 4:4:4 YCbCr JPEG from an `mcu_w x mcu_h` grid of solid 8x8 RGB blocks.
/// Because each 8x8 block is constant and Q=8, DCT(0,0)/Q == shifted channel value and all AC terms are 0.
fn encode_baseline_jpeg(
    mcu_w: u16,
    mcu_h: u16,
    blocks: &[(u8, u8, u8)],
    extra_segments: &[(u8, Vec<u8>)],
) -> Vec<u8> {
    assert_eq!(blocks.len(), usize::from(mcu_w) * usize::from(mcu_h));
    let width = mcu_w * 8;
    let height = mcu_h * 8;
    let mut out = Vec::with_capacity(512);

    // SOI
    out.extend_from_slice(&[0xFF, 0xD8]);

    // JFIF APP0
    let app0 = [
        b'J', b'F', b'I', b'F', 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
    ];
    push_jpeg_segment(&mut out, 0xE0, &app0);

    for (marker, payload) in extra_segments {
        push_jpeg_segment(&mut out, *marker, payload);
    }

    // DQT (table 0, 8-bit precision, all entries = 8)
    let mut dqt = [8u8; 65];
    dqt[0] = 0x00;
    push_jpeg_segment(&mut out, 0xDB, &dqt);

    // SOF0 (Baseline DCT, 8-bit, 3 components, 4:4:4 sampling 0x11)
    let mut sof0 = Vec::with_capacity(15);
    sof0.push(8);
    sof0.extend_from_slice(&height.to_be_bytes());
    sof0.extend_from_slice(&width.to_be_bytes());
    sof0.push(3);
    for comp_id in 1u8..=3u8 {
        sof0.extend_from_slice(&[comp_id, 0x11, 0x00]);
    }
    push_jpeg_segment(&mut out, 0xC0, &sof0);

    // DHT DC table 0
    let mut dht_dc = Vec::with_capacity(1 + 16 + DC_HUFF_VALS.len());
    dht_dc.push(0x00);
    dht_dc.extend_from_slice(&DC_HUFF_BITS);
    dht_dc.extend_from_slice(&DC_HUFF_VALS);
    push_jpeg_segment(&mut out, 0xC4, &dht_dc);

    // DHT AC table 0
    let mut dht_ac = Vec::with_capacity(1 + 16 + AC_HUFF_VALS.len());
    dht_ac.push(0x10);
    dht_ac.extend_from_slice(&AC_HUFF_BITS);
    dht_ac.extend_from_slice(&AC_HUFF_VALS);
    push_jpeg_segment(&mut out, 0xC4, &dht_ac);

    // SOS
    let sos = [3, 1, 0x00, 2, 0x00, 3, 0x00, 0, 63, 0];
    push_jpeg_segment(&mut out, 0xDA, &sos);

    // Entropy-coded MCU blocks (DC diff + AC EOB `00`)
    let mut bw = BitWriter::new();
    let (mut prev_y, mut prev_cb, mut prev_cr) = (0i16, 0i16, 0i16);
    for &(r, g, b) in blocks {
        let (y, cb, cr) = rgb_to_ycbcr_shifted(r, g, b);
        encode_dc_diff(&mut bw, y - prev_y);
        bw.write_bits(0b00, 2); // EOB
        prev_y = y;

        encode_dc_diff(&mut bw, cb - prev_cb);
        bw.write_bits(0b00, 2); // EOB
        prev_cb = cb;

        encode_dc_diff(&mut bw, cr - prev_cr);
        bw.write_bits(0b00, 2); // EOB
        prev_cr = cr;
    }
    out.extend_from_slice(&bw.finish());

    // EOI
    out.extend_from_slice(&[0xFF, 0xD9]);
    out
}

fn push_ifd_entry_le(buf: &mut Vec<u8>, tag: u16, ty: u16, count: u32, value_or_offset: u32) {
    buf.extend_from_slice(&tag.to_le_bytes());
    buf.extend_from_slice(&ty.to_le_bytes());
    buf.extend_from_slice(&count.to_le_bytes());
    buf.extend_from_slice(&value_or_offset.to_le_bytes());
}

fn build_exif_app1_payload(thumb_jpeg: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(6 + 110 + thumb_jpeg.len());
    payload.extend_from_slice(b"Exif\0\0");

    // Little-endian TIFF header (offsets relative to TIFF start at payload[6]).
    payload.extend_from_slice(b"II");
    payload.extend_from_slice(&42u16.to_le_bytes());
    payload.extend_from_slice(&8u32.to_le_bytes()); // IFD0 offset = 8

    let gps_ifd_offset: u32 = 8 + 2 + 2 * 12 + 4; // 38
    let ifd1_offset: u32 = gps_ifd_offset + 2 + 2 * 12 + 4; // 68
    let thumb_offset: u32 = ifd1_offset + 2 + 3 * 12 + 4; // 110

    // IFD0 (offset 8): Orientation + GPSInfoIFDPointer -> next IFD1
    payload.extend_from_slice(&2u16.to_le_bytes());
    push_ifd_entry_le(&mut payload, 0x0112, 3, 1, 1);
    push_ifd_entry_le(&mut payload, 0x8825, 4, 1, gps_ifd_offset);
    payload.extend_from_slice(&ifd1_offset.to_le_bytes());

    // GPS IFD (offset 38): GPSLatitudeRef "N\0" + GPSLongitudeRef "W\0"
    payload.extend_from_slice(&2u16.to_le_bytes());
    push_ifd_entry_le(&mut payload, 0x0001, 2, 2, u32::from_le_bytes(*b"N\0\0\0"));
    push_ifd_entry_le(&mut payload, 0x0003, 2, 2, u32::from_le_bytes(*b"W\0\0\0"));
    payload.extend_from_slice(&0u32.to_le_bytes());

    // IFD1 (offset 68): Compression=JPEG, JPEGInterchangeFormat, JPEGInterchangeFormatLength
    payload.extend_from_slice(&3u16.to_le_bytes());
    push_ifd_entry_le(&mut payload, 0x0103, 3, 1, 6);
    push_ifd_entry_le(&mut payload, 0x0201, 4, 1, thumb_offset);
    push_ifd_entry_le(&mut payload, 0x0202, 4, 1, thumb_jpeg.len() as u32);
    payload.extend_from_slice(&0u32.to_le_bytes());

    debug_assert_eq!(payload.len() - 6, thumb_offset as usize);
    payload.extend_from_slice(thumb_jpeg);
    payload
}

fn build_demo_jpeg() -> Vec<u8> {
    // Wider 32x16 uncropped EXIF thumbnail (4x2 MCUs): left half matches badge blue,
    // right half shows bright amber/crimson "cropped-off" region.
    let thumb_blocks: [(u8, u8, u8); 8] = [
        (16, 36, 78),
        (28, 66, 128),
        (245, 158, 11),
        (220, 38, 38),
        (28, 66, 128),
        (16, 36, 78),
        (220, 38, 38),
        (245, 158, 11),
    ];
    let thumb_jpeg = encode_baseline_jpeg(4, 2, &thumb_blocks, &[]);

    // Main 16x16 cropped dark-blue badge (2x2 MCUs).
    let main_blocks: [(u8, u8, u8); 4] = [(16, 36, 78), (28, 66, 128), (28, 66, 128), (16, 36, 78)];
    let exif_payload = build_exif_app1_payload(&thumb_jpeg);
    let comment_payload = b"Exported from internal-host".to_vec();

    let mut jpeg = encode_baseline_jpeg(
        2,
        2,
        &main_blocks,
        &[(0xE1, exif_payload), (0xFE, comment_payload)],
    );
    jpeg.extend_from_slice(JPEG_POST_EOI_TAIL);
    jpeg
}

// ---------------------------------------------------------------------------
// 2. PNG fixture: valid 32x24 RGB PNG (stored zlib + Adler32 + CRC32) +
//    tEXt path leak + IEND + 256-byte Acropalypse-style trailing payload.
// ---------------------------------------------------------------------------

fn push_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let mut crc_input = Vec::with_capacity(4 + data.len());
    crc_input.extend_from_slice(chunk_type);
    crc_input.extend_from_slice(data);
    out.extend_from_slice(&crc32_ieee(&crc_input).to_be_bytes());
}

fn build_demo_png() -> Vec<u8> {
    const WIDTH: u32 = 32;
    const HEIGHT: u32 = 24;

    let mut out = Vec::with_capacity(3072);
    out.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);

    // IHDR: 32x24, 8-bit RGB (color type 2)
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&WIDTH.to_be_bytes());
    ihdr.extend_from_slice(&HEIGHT.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    push_png_chunk(&mut out, b"IHDR", &ihdr);

    // tEXt metadata leak
    push_png_chunk(
        &mut out,
        b"tEXt",
        b"Source\0/Users/dev/internal/release-notes.png",
    );

    // Uncompressed scanlines: 1 filter byte (0) + 32*3 RGB bytes per row
    let mut raw = Vec::with_capacity((HEIGHT as usize) * (1 + (WIDTH as usize) * 3));
    for y in 0..HEIGHT {
        raw.push(0x00);
        for x in 0..WIDTH {
            let (r, g, b) = if y < 5 {
                (34, 211, 238) // cyan header bar
            } else if (8..16).contains(&y) && (4..28).contains(&x) {
                (139, 92, 246) // UV-violet content card
            } else {
                (15, 23, 42) // dark slate canvas
            };
            raw.extend_from_slice(&[r, g, b]);
        }
    }

    // Stored RFC 1950 zlib stream wrapping raw scanlines
    let len = raw.len() as u16;
    let nlen = !len;
    let mut zlib = Vec::with_capacity(2 + 5 + raw.len() + 4);
    zlib.extend_from_slice(&[0x78, 0x01]);
    zlib.push(0x01); // BFINAL=1, BTYPE=00 (stored)
    zlib.extend_from_slice(&len.to_le_bytes());
    zlib.extend_from_slice(&nlen.to_le_bytes());
    zlib.extend_from_slice(&raw);
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());
    push_png_chunk(&mut out, b"IDAT", &zlib);

    // IEND
    push_png_chunk(&mut out, b"IEND", &[]);

    // 256-byte post-IEND Acropalypse-style trailing ghost payload
    let mut tail = Vec::with_capacity(256);
    tail.extend_from_slice(PNG_POST_IEND_PREFIX);
    let pad_unit = b" | residual_tail=demo_only";
    while tail.len() < 256 {
        let remaining = 256 - tail.len();
        let take = remaining.min(pad_unit.len());
        tail.extend_from_slice(&pad_unit[..take]);
    }
    out.extend_from_slice(&tail);
    out
}

// ---------------------------------------------------------------------------
// 3. PDF fixture: valid 2-revision %PDF-1.4 with exact xref/trailer/startxref,
//    leaked rev-1 bid string, redacted rev-2 page, unflattened Text annotation,
//    and Author metadata.
// ---------------------------------------------------------------------------

fn build_demo_pdf() -> Vec<u8> {
    let mut pdf = String::with_capacity(2048);
    pdf.push_str("%PDF-1.4\n");

    let mut offsets: [usize; 8] = [0; 8];

    // Revision 1 objects 1..=5
    offsets[1] = pdf.len();
    pdf.push_str("1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");

    offsets[2] = pdf.len();
    pdf.push_str("2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");

    offsets[3] = pdf.len();
    pdf.push_str(
        "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>\nendobj\n",
    );

    let stream_v1 = "BT /F1 12 Tf 72 720 Td (CONFIDENTIAL BID: $48,500 - INTERNAL DRAFT) Tj ET\n";
    offsets[4] = pdf.len();
    let _ = write!(
        pdf,
        "4 0 obj\n<< /Length {} >>\nstream\n{}endstream\nendobj\n",
        stream_v1.len(),
        stream_v1
    );

    offsets[5] = pdf.len();
    pdf.push_str("5 0 obj\n<< /Author (Finance Desk) /Producer (GhostBytes Demo) >>\nendobj\n");

    let xref1_offset = pdf.len();
    pdf.push_str("xref\n0 6\n0000000000 65535 f \n");
    for &off in &offsets[1..=5] {
        let _ = writeln!(pdf, "{off:010} 00000 n ");
    }
    let _ = write!(
        pdf,
        "trailer\n<< /Size 6 /Root 1 0 R /Info 5 0 R >>\nstartxref\n{xref1_offset}\n%%EOF\n"
    );

    // Revision 2 incremental update: replaces page 3 with redacted stream 6 + annotation 7
    let stream_v2 = "BT /F1 12 Tf 72 720 Td (PUBLIC SUMMARY: REDACTED) Tj ET\n";
    offsets[6] = pdf.len();
    let _ = write!(
        pdf,
        "6 0 obj\n<< /Length {} >>\nstream\n{}endstream\nendobj\n",
        stream_v2.len(),
        stream_v2
    );

    offsets[7] = pdf.len();
    pdf.push_str(
        "7 0 obj\n<< /Type /Annot /Subtype /Text /Rect [72 680 96 704] /Contents (Remember to remove old bid figure) >>\nendobj\n",
    );

    let page3_rev2_offset = pdf.len();
    pdf.push_str(
        "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 6 0 R /Annots [7 0 R] >>\nendobj\n",
    );

    let xref2_offset = pdf.len();
    pdf.push_str("xref\n3 1\n");
    let _ = writeln!(pdf, "{page3_rev2_offset:010} 00000 n ");
    pdf.push_str("6 2\n");
    let _ = writeln!(pdf, "{:010} 00000 n ", offsets[6]);
    let _ = writeln!(pdf, "{:010} 00000 n ", offsets[7]);
    let _ = write!(
        pdf,
        "trailer\n<< /Size 8 /Root 1 0 R /Info 5 0 R /Prev {xref1_offset} >>\nstartxref\n{xref2_offset}\n%%EOF\n"
    );

    pdf.into_bytes()
}

// ---------------------------------------------------------------------------
// 4. DOCX/ZIP fixture: stored ZIP with [Content_Types].xml, word/document.xml,
//    ghost LFH notes_internal_exec.xml omitted from Central Directory, and a
//    duplicate word/document.xml entry in Central Directory.
// ---------------------------------------------------------------------------

struct ZipEntryMeta<'a> {
    name: &'a [u8],
    crc: u32,
    size: u32,
    lfh_offset: u32,
}

fn push_zip_lfh<'a>(out: &mut Vec<u8>, name: &'a [u8], data: &[u8]) -> ZipEntryMeta<'a> {
    let lfh_offset = out.len() as u32;
    let crc = crc32_ieee(data);
    let size = data.len() as u32;

    out.extend_from_slice(b"PK\x03\x04");
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&0u16.to_le_bytes()); // method: stored
    out.extend_from_slice(&0u16.to_le_bytes()); // mod time
    out.extend_from_slice(&0u16.to_le_bytes()); // mod date
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra len
    out.extend_from_slice(name);
    out.extend_from_slice(data);

    ZipEntryMeta {
        name,
        crc,
        size,
        lfh_offset,
    }
}

fn push_zip_cd(out: &mut Vec<u8>, entry: &ZipEntryMeta<'_>) {
    out.extend_from_slice(b"PK\x01\x02");
    out.extend_from_slice(&20u16.to_le_bytes()); // version made by
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&0u16.to_le_bytes()); // method: stored
    out.extend_from_slice(&0u16.to_le_bytes()); // mod time
    out.extend_from_slice(&0u16.to_le_bytes()); // mod date
    out.extend_from_slice(&entry.crc.to_le_bytes());
    out.extend_from_slice(&entry.size.to_le_bytes());
    out.extend_from_slice(&entry.size.to_le_bytes());
    out.extend_from_slice(&(entry.name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra len
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out.extend_from_slice(&0u16.to_le_bytes()); // disk start
    out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
    out.extend_from_slice(&0u32.to_le_bytes()); // external attrs
    out.extend_from_slice(&entry.lfh_offset.to_le_bytes());
    out.extend_from_slice(entry.name);
}

fn build_demo_docx() -> Vec<u8> {
    let mut zip = Vec::with_capacity(1024);

    let content_types = br#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/></Types>"#;
    let doc_v1 = br#"<?xml version="1.0" encoding="UTF-8"?><w:document><w:body><w:p><w:r><w:t>Q4 Quarterly Summary - Public Edition</w:t></w:r></w:p></w:body></w:document>"#;
    let ghost_notes =
        br#"<?xml version="1.0" encoding="UTF-8"?><notes>EXEC ONLY: Q4 margin target 31%</notes>"#;
    let doc_v2 = br#"<?xml version="1.0" encoding="UTF-8"?><w:document><w:body><w:p><w:r><w:t>Q4 Quarterly Summary - Final Release</w:t></w:r></w:p></w:body></w:document>"#;

    let cd_ct = push_zip_lfh(&mut zip, b"[Content_Types].xml", content_types);
    let cd_doc1 = push_zip_lfh(&mut zip, b"word/document.xml", doc_v1);
    // Ghost Local File Header intentionally omitted from Central Directory!
    let _ghost = push_zip_lfh(&mut zip, b"notes_internal_exec.xml", ghost_notes);
    // Duplicate word/document.xml entry included in Central Directory.
    let cd_doc2 = push_zip_lfh(&mut zip, b"word/document.xml", doc_v2);

    let cd_offset = zip.len() as u32;
    let cd_entries = [cd_ct, cd_doc1, cd_doc2];
    for entry in &cd_entries {
        push_zip_cd(&mut zip, entry);
    }
    let cd_size = (zip.len() as u32) - cd_offset;

    // End of Central Directory (EOCD)
    let count = cd_entries.len() as u16;
    zip.extend_from_slice(b"PK\x05\x06");
    zip.extend_from_slice(&0u16.to_le_bytes()); // disk number
    zip.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
    zip.extend_from_slice(&count.to_le_bytes());
    zip.extend_from_slice(&count.to_le_bytes());
    zip.extend_from_slice(&cd_size.to_le_bytes());
    zip.extend_from_slice(&cd_offset.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes()); // comment len

    zip
}

// ---------------------------------------------------------------------------
// 5. SQLite 3 fixture: 2-page 4096-byte DB with live cell on page 1, linked
//    freeblock secret on page 1, and freelist trunk page 2 with deleted email.
// ---------------------------------------------------------------------------

fn build_demo_sqlite() -> Vec<u8> {
    const PAGE_SIZE: usize = 4096;
    let mut db = vec![0u8; PAGE_SIZE * 2];

    // 100-byte SQLite 3 database header on page 1
    db[0..16].copy_from_slice(b"SQLite format 3\0");
    db[16..18].copy_from_slice(&(PAGE_SIZE as u16).to_be_bytes());
    db[18] = 1; // write version
    db[19] = 1; // read version
    db[20] = 0; // reserved bytes
    db[21] = 64; // max embedded payload fraction
    db[22] = 32; // min embedded payload fraction
    db[23] = 32; // leaf payload fraction
    db[24..28].copy_from_slice(&1u32.to_be_bytes()); // file change counter
    db[28..32].copy_from_slice(&2u32.to_be_bytes()); // database size in pages
    db[32..36].copy_from_slice(&2u32.to_be_bytes()); // first freelist trunk page = 2
    db[36..40].copy_from_slice(&1u32.to_be_bytes()); // total freelist pages = 1
    db[40..44].copy_from_slice(&1u32.to_be_bytes()); // schema cookie
    db[44..48].copy_from_slice(&4u32.to_be_bytes()); // schema format
    db[56..60].copy_from_slice(&1u32.to_be_bytes()); // UTF-8 encoding
    db[92..96].copy_from_slice(&1u32.to_be_bytes()); // version-valid-for
    db[96..100].copy_from_slice(&3_045_000u32.to_be_bytes()); // SQLite version

    // Page 1 B-tree leaf table header (offset 100..108)
    let freeblock_off: u16 = 3900;
    let freeblock_size: u16 = 80;
    let live_cell_off: u16 = 4000;

    db[100] = 0x0D; // leaf table B-tree page
    db[101..103].copy_from_slice(&freeblock_off.to_be_bytes());
    db[103..105].copy_from_slice(&1u16.to_be_bytes()); // 1 live cell
    db[105..107].copy_from_slice(&freeblock_off.to_be_bytes()); // cell content start
    db[107] = 0; // fragmented free bytes
    db[108..110].copy_from_slice(&live_cell_off.to_be_bytes()); // cell pointer [0]

    // Linked freeblock at offset 3900..3980 (next = 0, size = 80)
    let fb = freeblock_off as usize;
    db[fb..fb + 2].copy_from_slice(&0u16.to_be_bytes());
    db[fb + 2..fb + 4].copy_from_slice(&freeblock_size.to_be_bytes());
    let fb_secret = b"deleted_demo_token_xyz987";
    db[fb + 4..fb + 4 + fb_secret.len()].copy_from_slice(fb_secret);

    // Live table-leaf cell at offset 4000: payload_size=19, rowid=1, header=[2, 47], "public_user_alice"
    let live_text = b"public_user_alice";
    let serial_type = (13 + 2 * live_text.len()) as u8;
    let payload_size = (2 + live_text.len()) as u8;
    let lc = live_cell_off as usize;
    db[lc] = payload_size;
    db[lc + 1] = 1; // rowid = 1
    db[lc + 2] = 2; // record header length = 2
    db[lc + 3] = serial_type;
    db[lc + 4..lc + 4 + live_text.len()].copy_from_slice(live_text);

    // Page 2 (offset 4096..8192): freelist trunk page (next=0, leaf_count=0) + carved email
    let p2 = PAGE_SIZE;
    db[p2..p2 + 4].copy_from_slice(&0u32.to_be_bytes());
    db[p2 + 4..p2 + 8].copy_from_slice(&0u32.to_be_bytes());
    let fl_secret = b"deleted_audit_email=former.vendor@example.invalid";
    db[p2 + 64..p2 + 64 + fl_secret.len()].copy_from_slice(fl_secret);

    db
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::FileKind;
    use crate::util::detect_kind;

    fn temp_demo_dir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("ghostbytes_demo_{tag}_{}", std::process::id()))
    }

    #[test]
    fn generates_all_five_spec_valid_fixtures() {
        let dir = temp_demo_dir("all");
        let _ = fs::remove_dir_all(&dir);
        let paths = generate_demo_dir(&dir).expect("generate demo dir");
        assert_eq!(paths.len(), 5);

        let jpg = fs::read(dir.join(DEMO_JPEG_NAME)).expect("read jpg");
        assert_eq!(detect_kind(&jpg), FileKind::Jpeg);
        assert!(jpg.starts_with(&[0xFF, 0xD8, 0xFF]));
        assert!(jpg.ends_with(JPEG_POST_EOI_TAIL));

        let png = fs::read(dir.join(DEMO_PNG_NAME)).expect("read png");
        assert_eq!(detect_kind(&png), FileKind::Png);
        assert!(png.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]));
        verify_all_png_chunk_crcs(&png);

        let pdf = fs::read(dir.join(DEMO_PDF_NAME)).expect("read pdf");
        assert_eq!(detect_kind(&pdf), FileKind::Pdf);
        let pdf_text = std::str::from_utf8(&pdf).expect("ascii pdf");
        assert!(pdf_text.starts_with("%PDF-1.4\n"));
        assert_eq!(pdf_text.matches("%%EOF").count(), 2);
        assert!(pdf_text.contains("CONFIDENTIAL BID: $48,500 - INTERNAL DRAFT"));
        assert!(pdf_text.contains("PUBLIC SUMMARY: REDACTED"));
        assert!(pdf_text.contains("/Subtype /Text"));
        assert!(pdf_text.contains("/Author (Finance Desk)"));

        let docx = fs::read(dir.join(DEMO_DOCX_NAME)).expect("read docx");
        assert_eq!(detect_kind(&docx), FileKind::Zip);
        assert!(docx.starts_with(b"PK\x03\x04"));
        assert!(docx
            .windows(b"notes_internal_exec.xml".len())
            .any(|w| w == b"notes_internal_exec.xml"));

        let sqlite = fs::read(dir.join(DEMO_SQLITE_NAME)).expect("read sqlite");
        assert_eq!(detect_kind(&sqlite), FileKind::Sqlite);
        assert_eq!(sqlite.len(), 8192);
        assert!(sqlite.starts_with(b"SQLite format 3\0"));
        assert_eq!(u16::from_be_bytes([sqlite[16], sqlite[17]]), 4096);
        assert_eq!(
            u32::from_be_bytes([sqlite[32], sqlite[33], sqlite[34], sqlite[35]]),
            2
        );
        assert_eq!(
            u32::from_be_bytes([sqlite[36], sqlite[37], sqlite[38], sqlite[39]]),
            1
        );
        assert_eq!(sqlite[100], 0x0D);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn demo_jpeg_has_valid_main_and_wider_exif_thumbnail_structure() {
        let jpg = build_demo_jpeg();
        // Verify main JPEG SOI..EOI plus exact 64-byte post-EOI tail
        let eoi_end = jpg.len() - JPEG_POST_EOI_TAIL.len();
        assert_eq!(&jpg[eoi_end - 2..eoi_end], &[0xFF, 0xD9]);

        // Walk top-level segments to locate APP1 EXIF and main SOF0
        let mut pos = 2usize;
        let mut found_sof0 = None;
        let mut found_exif: Option<&[u8]> = None;
        let mut found_com = false;
        while pos + 4 <= eoi_end {
            assert_eq!(jpg[pos], 0xFF, "expected marker at {pos}");
            let marker = jpg[pos + 1];
            if marker == 0xDA {
                break;
            }
            let seg_len = u16::from_be_bytes([jpg[pos + 2], jpg[pos + 3]]) as usize;
            let payload = &jpg[pos + 4..pos + 2 + seg_len];
            match marker {
                0xC0 => {
                    let h = u16::from_be_bytes([payload[1], payload[2]]);
                    let w = u16::from_be_bytes([payload[3], payload[4]]);
                    found_sof0 = Some((w, h));
                }
                0xE1 if payload.starts_with(b"Exif\0\0") => {
                    found_exif = Some(&payload[6..]);
                }
                0xFE => {
                    found_com = payload == b"Exported from internal-host";
                }
                _ => {}
            }
            pos += 2 + seg_len;
        }
        assert_eq!(found_sof0, Some((16, 16)));
        assert!(found_com);

        // Verify TIFF IFD1 thumbnail JPEG starts with SOI, ends with EOI, and has 32x16 SOF0
        let tiff = found_exif.expect("EXIF TIFF");
        assert_eq!(&tiff[0..2], b"II");
        let thumb_off = u32::from_le_bytes([tiff[90], tiff[91], tiff[92], tiff[93]]) as usize;
        let thumb_len = u32::from_le_bytes([tiff[102], tiff[103], tiff[104], tiff[105]]) as usize;
        let thumb = &tiff[thumb_off..thumb_off + thumb_len];
        assert!(thumb.starts_with(&[0xFF, 0xD8, 0xFF]));
        assert!(thumb.ends_with(&[0xFF, 0xD9]));
        let sof_pos = thumb
            .windows(2)
            .position(|w| w == [0xFF, 0xC0])
            .expect("thumb SOF0");
        let th = u16::from_be_bytes([thumb[sof_pos + 5], thumb[sof_pos + 6]]);
        let tw = u16::from_be_bytes([thumb[sof_pos + 7], thumb[sof_pos + 8]]);
        assert_eq!((tw, th), (32, 16));
    }

    #[test]
    fn demo_generation_is_deterministic() {
        assert_eq!(build_demo_jpeg(), build_demo_jpeg());
        assert_eq!(build_demo_png(), build_demo_png());
        assert_eq!(build_demo_pdf(), build_demo_pdf());
        assert_eq!(build_demo_docx(), build_demo_docx());
        assert_eq!(build_demo_sqlite(), build_demo_sqlite());
    }

    fn verify_all_png_chunk_crcs(png: &[u8]) {
        let mut pos = 8usize;
        let mut saw_iend = false;
        while pos + 12 <= png.len() {
            let len =
                u32::from_be_bytes([png[pos], png[pos + 1], png[pos + 2], png[pos + 3]]) as usize;
            let ctype = &png[pos + 4..pos + 8];
            let data_end = pos + 8 + len;
            let expected_crc = u32::from_be_bytes([
                png[data_end],
                png[data_end + 1],
                png[data_end + 2],
                png[data_end + 3],
            ]);
            assert_eq!(crc32_ieee(&png[pos + 4..data_end]), expected_crc);
            pos = data_end + 4;
            if ctype == b"IEND" {
                saw_iend = true;
                break;
            }
        }
        assert!(saw_iend);
        assert_eq!(png.len() - pos, 256);
        assert!(png[pos..].starts_with(PNG_POST_IEND_PREFIX));
    }
}
