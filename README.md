# ghostbytes

[![CI](https://github.com/aymrnlac/ghostbytes/actions/workflows/ci.yml/badge.svg)](https://github.com/aymrnlac/ghostbytes/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/aymrnlac/ghostbytes)](https://github.com/aymrnlac/ghostbytes/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A "before you share" binary ghost-data X-Ray for JPEG, PNG, PDF, ZIP/DOCX/XLSX, and SQLite files.  
Exposes hidden pre-crop thumbnails, Acropalypse tails, deleted PDF revisions, unindexed ZIP entries, and carved SQLite freeblocks in an offline forensic HTML report — and losslessly scrubs JPEG/PNG without re-encoding.

**Use it before sharing exports, screenshots, scans, office documents, or database files.** Ghostbytes is offline, dependency-free, and designed to reveal evidence that may be missing from the visible file output.

![ghostbytes offline forensic HTML report showing a cropped 16x16 JPEG beside its leaked 32x16 uncropped EXIF thumbnail](docs/uv-report-preview.png)

## 10-Second Quickstart

Download a prebuilt single binary for Linux, macOS, or Windows from [GitHub Releases](https://github.com/aymrnlac/ghostbytes/releases), or run directly from source:

```sh
cargo run -- demo --scrub
```

Generates 5 spec-valid, zero-PII demo files under `ghostbytes-demo/`, scans them in parallel, and writes a self-contained light/dark archival `ghostbytes-demo/uv-report.html` (including a side-by-side comparison of the cropped JPEG vs. its leaked uncropped EXIF thumbnail). Pass `--scrub` to also write losslessly cleaned JPEG/PNG copies under `ghostbytes-demo/scrubbed/`.

### Verified CLI Output (`cargo run --quiet -- demo`)

```text
ghostbytes X-Ray Report
==============================================================================
SEV    KIND    GHOST      FILE                          CODES
------------------------------------------------------------------------------
[HIGH] SQLITE  4.1 KB     app_export.sqlite             SQLITE_FREEBLOCK_CARVE, SQLITE_FREE...
[HIGH] PDF     742 B      contract_redacted.pdf         PDF_INC_REV, PDF_UNFLATTENED_ANNOT,...
[HIGH] JPEG    341 B      cropped_badge.jpg             JPG_EXIF_GPS, JPG_EXIF_THUMB, JPG_P...
[HIGH] ZIP     286 B      quarterly_report.docx         ZIP_DUPLICATE_ENTRY, ZIP_GHOST_LFH
[HIGH] PNG     312 B      screenshot_acropalypse.png    PNG_POST_IEND, PNG_META_CHUNK

Findings Detail
------------------------------------------------------------------------------
* ghostbytes-demo\app_export.sqlite (SQLITE, 8.0 KB, 4.1 KB ghost)
    [HIGH] SQLITE_FREEBLOCK_CARVE (80 B) - Carved 1 deleted string(s) from SQLite B-tree leaf freeblocks/unallocated space across 1 page(s)
           snippet:  deleted_demo_token_xyz987
           fix:      Compact database to purge deleted cell fragments: sqlite3 <file> "VACUUM;"
    [HIGH] SQLITE_FREELIST (4.0 KB) - 1 SQLite freelist page(s) (4096 bytes) retained in database
           snippet:  deleted_audit_email=former.vendor@example.invalid
           fix:      Compact database to purge freed pages: sqlite3 <file> "VACUUM;"
* ghostbytes-demo\contract_redacted.pdf (PDF, 1.0 KB, 742 B ghost)
    [HIGH] PDF_INC_REV (592 B) - 2 PDF incremental revisions; 1 text token(s) from earlier revision(s) absent from final revision
           snippet:  CONFIDENTIAL BID: $48,500 - INTERNAL DRAFT
           fix:      Flatten incremental revisions with: qpdf --linearize <in.pdf> <out.pdf> (or Ghostscript -sDEVICE=pdfwrite)
    [MED ] PDF_UNFLATTENED_ANNOT (101 B) - 1 unflattened PDF annotation(s) found
           snippet:  /Text: Remember to remove old bid figure
           fix:      Flatten annotations before sharing (e.g. Ghostscript -sDEVICE=pdfwrite or print to PDF)
    [LOW ] PDF_METADATA (49 B) - 2 PDF /Info metadata field(s) populated
           snippet:  /Author: Finance Desk
           snippet:  /Producer: GhostBytes Demo
           fix:      Strip PDF metadata with: exiftool -all= <in.pdf> && qpdf --linearize <in.pdf> <out.pdf>
* ghostbytes-demo\cropped_badge.jpg (JPEG, 624 B, 341 B ghost)
    [HIGH] JPG_EXIF_GPS (30 B) [scrubbable] - EXIF GPS location metadata pointer (0x8825) present
           fix:      Strip EXIF metadata losslessly: ghostbytes --scrub --out <dir>
    [HIGH] JPG_EXIF_THUMB (216 B) [scrubbable] - EXIF IFD1 thumbnail (32x16) mismatches main image (16x16) - possible uncropped pre-edit leak (216 bytes)
           evidence: main=16x16 vs embedded_thumb=32x16
           fix:      Strip EXIF thumbnails losslessly: ghostbytes --scrub --out <dir>
    [HIGH] JPG_POST_EOI (64 B) [scrubbable] - 64 trailing bytes appended after JPEG EOI (offset 0x230)
           tail:     offset=0x230 len=64B ascii="POST_EOI_GHOST_TAIL: exported_by=demo_pipeline build=2026-demo!!"
           fix:      Truncate post-EOI tail losslessly: ghostbytes --scrub --out <dir>
    [MED ] JPG_COMMENT (31 B) [scrubbable] - JPEG COM comment segment (27 bytes)
           snippet:  Exported from internal-host
           fix:      Strip JPEG comments losslessly: ghostbytes --scrub --out <dir>
* ghostbytes-demo\quarterly_report.docx (ZIP, 970 B, 286 B ghost)
    [HIGH] ZIP_DUPLICATE_ENTRY (149 B) - 1 duplicate or case-colliding ZIP Central Directory entry name(s)
           snippet:  exact duplicate: word/document.xml (x2)
           fix:      Re-pack clean archive from extracted files
    [HIGH] ZIP_GHOST_LFH (137 B) - 1 unindexed Local File Header(s) absent from ZIP Central Directory
           snippet:  notes_internal_exec.xml @0x1A8 (84B): <?xml version="1.0" encoding="UTF-8"?><notes>EXEC ONLY:...
           fix:      Re-pack clean archive from extracted files
* ghostbytes-demo\screenshot_acropalypse.png (PNG, 2.6 KB, 312 B ghost)
    [HIGH] PNG_POST_IEND (256 B) [scrubbable] - 256 trailing bytes after PNG IEND at offset 0x994 (Acropalypse / appended payload signature)
           tail:     offset=0x994 len=256B ascii="POST_IEND_GHOST_PAYLOAD: internal_staging_url=https://staging.example..."
           fix:      Truncate post-IEND trailing bytes losslessly: ghostbytes --scrub --out <dir>
    [MED ] PNG_META_CHUNK (56 B) [scrubbable] - PNG metadata chunk 'tEXt' (44 bytes payload)
           snippet:  tEXt Source: /Users/dev/internal/release-notes.png
           fix:      Strip PNG metadata chunks losslessly: ghostbytes --scrub --out <dir>
==============================================================================
Summary: files scanned=5 | files with ghost data=5 | findings=13 | total ghost bytes=5857 (5.7 KB) | elapsed_ms=1
Demo fixtures: ghostbytes-demo
UV-Light HTML: ghostbytes-demo\uv-report.html
```

## Format Coverage

| Format | Ghost-Data Vectors Detected | Remediation |
|---|---|---|
| **JPEG** | Embedded EXIF IFD1 thumbnails (`JPG_EXIF_THUMB`, `HIGH` on >5% aspect mismatch or crop leak; supports `II` LE & `MM` BE TIFF), GPS IFD pointer (`JPG_EXIF_GPS`), `COM` comments (`JPG_COMMENT`), trailing bytes after unescaped `EOI` (`JPG_POST_EOI`) | **Lossless `--scrub`**: drops `APP1`/`APP13`/`COM` and post-`EOI` tail without re-encoding pixels; re-scans output in memory |
| **PNG** | Trailing bytes after `IEND` / Acropalypse signature (`PNG_POST_IEND`), metadata chunks `tEXt`/`zTXt`/`iTXt`/`eXIf` (`PNG_META_CHUNK`), chunk CRC32 mismatch (`PNG_BAD_CRC`) | **Lossless `--scrub`**: drops `tEXt`/`zTXt`/`iTXt`/`eXIf` chunks and truncates strictly after `IEND` without re-encoding (`PNG_BAD_CRC` is advisory) |
| **PDF** | `startxref`-validated incremental revisions with deleted prior-revision text or earlier-revision `/FlateDecode` streams (`PDF_INC_REV`), unflattened annotations `/Highlight`/`/Text`/`/FreeText`/`/Redact`/`/Popup` (`PDF_UNFLATTENED_ANNOT`), `/Info` metadata (`PDF_METADATA`) | **Advisory**: flatten via `qpdf --linearize` or Ghostscript `-sDEVICE=pdfwrite` |
| **ZIP / DOCX / XLSX** | Unindexed Local File Headers absent from the Central Directory (`ZIP_GHOST_LFH`), exact or case-colliding Central Directory names (`ZIP_DUPLICATE_ENTRY`), prepended polyglot bytes (`ZIP_POLYGLOT_PREFIX`), trailing bytes after EOCD (`ZIP_TRAILING_BYTES`) | **Advisory**: extract and re-pack into a clean archive |
| **SQLite** | Retained freelist trunk/leaf pages (`SQLITE_FREELIST`) and carved strings from B-tree leaf-table (`0x0D`) freeblock chains and unallocated gaps (`SQLITE_FREEBLOCK_CARVE`) — live cells are never carved | **Advisory**: compact via `sqlite3 <file> "VACUUM;"` |

## Usage

```sh
# Scan files or directories recursively (magic-byte sniffed, parallelized via std::thread::scope)
ghostbytes ./exports/ ./deck.pdf

# Write an offline, self-contained UV-Light HTML proof report (zero external requests)
ghostbytes ./exports/ --html uv-report.html

# Emit RFC 8259 JSON for CI/scripting and filter by minimum severity (info|low|med|high)
ghostbytes ./exports/ --json --min-severity med

# Losslessly scrub JPEG/PNG into a separate output directory (never modifies inputs in place)
ghostbytes ./exports/ --scrub --out ./clean/
```

Exit codes: `0` clean scan (or `demo` completed), `2` ghost-data findings detected, `1` CLI/I/O/guardrail error.

## Why Zero-Dep Rust (`#![forbid(unsafe_code)]`)

Binary forensics tools parse untrusted, malformed, and adversarial containers — exactly where memory bugs and opaque transitive dependency chains do the most damage. `ghostbytes` compiles with zero external crates (`[dependencies]` is empty), `#![forbid(unsafe_code)]` across both library and binary, checked slice indexing throughout every format parser, and parallel directory scanning using `std::thread::scope`. The generated HTML proof report is equally self-contained: inline CSS/JS, base64 data URIs, and strict HTML escaping with zero external scripts or network calls.

## Known Limits

- **ZIP64 (>4 GiB):** Classic 32-bit ZIP EOCD/Central Directory structures are parsed; ZIP64 extended headers (>4 GiB archives) are not decoded.
- **Compressed PDF streams (`/FlateDecode`):** Earlier-revision `/FlateDecode` streams are reported honestly as `MED` advisory findings with byte size and flattening instructions rather than shipping a custom RFC 1951 inflater.
- **No in-place `--scrub`:** `--scrub` always requires `--out <dir>` and refuses to run if the canonical output path matches an input file. Only JPEG and PNG are scrubbed; PDF, ZIP/DOCX/XLSX, and SQLite remain advisory-only so structural container rewrites are left to dedicated tools (`qpdf`, `sqlite3`, re-archiving).
- **Per-file safety cap:** Individual files larger than 64 MiB are skipped with a report error to keep memory bounded during recursive scans.

## Reliability and Security

- Recursive directory scans skip symbolic links and process regular files in deterministic path order.
- Every supported format parser uses checked indexing and the library is built with `#![forbid(unsafe_code)]`.
- Parallel scan worker failures are surfaced as file-level scan errors instead of being silently converted to clean results.
- Corrupt and truncated inputs are exercised across every scanner and scrubber with deterministic pseudo-random mutation tests.
- HTML reports escape file names, findings, and evidence; the report and demo require no external scripts or network requests.

## Development

Run the complete local validation suite:

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
```

For a fast end-to-end smoke test:

```sh
cargo run --quiet -- demo --scrub
```

## License

MIT — see [LICENSE](LICENSE).
