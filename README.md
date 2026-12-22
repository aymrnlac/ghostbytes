# ghostbytes

[![CI](https://github.com/aymrnlac/ghostbytes/actions/workflows/ci.yml/badge.svg)](https://github.com/aymrnlac/ghostbytes/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/aymrnlac/ghostbytes)](https://github.com/aymrnlac/ghostbytes/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

You crop a photo, delete a few rows from a database, or save over a PDF. Often, the old stuff is still sitting inside the file.

`ghostbytes` checks **JPEG, PNG, PDF, ZIP/DOCX/XLSX, and SQLite** files before you email or upload them. It shows you what is still hiding inside in a single offline HTML report, and it can clean JPEGs and PNGs without touching your original files or hurting image quality.

![ghostbytes offline HTML report showing a cropped 16x16 JPEG beside its leaked 32x16 uncropped EXIF thumbnail](docs/uv-report-preview.png)

## 48-second video walkthrough

See `ghostbytes` catch and scrub a leaked EXIF thumbnail at `0:00-0:18` (followed by the rest of the toolkit):

https://github.com/user-attachments/assets/3174f9c0-a9b6-4846-af2a-9958787c93bb

## Try it in 10 seconds (no setup needed)

**Option 1: Download a ready-to-run file (easiest for beginners)**

1. Go to [GitHub Releases](https://github.com/aymrnlac/ghostbytes/releases/latest) and download the archive for Windows, macOS, or Linux.
2. Unzip it and open a terminal in that folder.
3. Run the safe built-in demo:

```bash
./ghostbytes demo --scrub
```

On Windows PowerShell:

```powershell
.\ghostbytes.exe demo --scrub
```

**Option 2: Run from source (if you have Rust installed)**

```bash
cargo run -- demo --scrub
```

The demo creates 5 tiny fake files inside a `ghostbytes-demo` folder (nothing from your computer is touched), scans them, writes a visual report at `ghostbytes-demo/uv-report.html` that you can open in any browser, and puts cleaned copies of the JPEG and PNG into `ghostbytes-demo/scrubbed/`.

## How to scan and clean your own files

Check a single file or a whole folder (read-only, never edits your files):

```bash
ghostbytes ./Downloads --html report.html
```

Open `report.html` in your browser to inspect every finding. If you only want high-risk leaks, add `--min-severity high`.

Clean JPEGs and PNGs into a new folder (your originals stay untouched):

```bash
ghostbytes ./photos --scrub --out ./clean-photos
```

Need machine-readable output for a script or CI? Pass `--json`.

Exit codes: `0` means clean (or `demo` finished), `2` means hidden data was found, and `1` means an error or blocked overwrite.

## What hidden data it looks for

- **JPEG photos:** Some cameras and editors keep a miniature copy of the *uncropped* photo inside EXIF metadata, plus GPS coordinates, comments, or stray bytes after the end of the image. `--scrub` strips these without re-compressing the pixels.
- **PNG screenshots:** Cropped screenshots sometimes leave leftover bytes tacked on past the end of the image (the "Acropalypse" bug) or save your local folder path inside text chunks. `--scrub` removes them losslessly.
- **PDF documents:** Saving a PDF often appends a new version to the end of the file instead of erasing the old one, leaving deleted text or sticky-note annotations inside. `ghostbytes` shows the leftover text and gives you the exact `qpdf` or Ghostscript command to flatten it.
- **ZIP, DOCX, and XLSX files:** Checks for "ghost" files left inside the archive that aren't listed in the table of contents, duplicate filenames, and extra bytes before or after the archive.
- **SQLite databases:** When you run `DELETE` in SQLite, the deleted text often stays in freed pages and freeblocks until you run `VACUUM;`. `ghostbytes` inspects only those freed areas (never your live rows) and shows any readable strings still hanging around.

## Sample demo output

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
==============================================================================
Summary: files scanned=5 | files with ghost data=5 | findings=13 | total ghost bytes=5857 (5.7 KB) | elapsed_ms=0
Demo fixtures: ghostbytes-demo
UV-Light HTML: ghostbytes-demo\uv-report.html
```

## How it stays safe

Scanning untrusted binary files is a common place for memory bugs, so `ghostbytes` uses zero third-party crates (`[dependencies]` is empty) and `#![forbid(unsafe_code)]` across the whole project.

- Folder scans skip symbolic links and run in a repeatable order.
- Worker failures are reported as explicit file errors instead of pretending a file is clean.
- Every scanner and scrubber is tested against corrupt and truncated byte inputs to confirm zero crashes.
- The HTML report escapes filenames and findings and makes zero network requests, adapting automatically to your light or dark theme.

## Honest limits

- **Huge ZIP64 archives (over 4 GiB):** Not parsed yet; only standard 32-bit ZIP archives are supported.
- **Compressed old PDF revisions (`/FlateDecode`):** Flagged with their byte size and exact `qpdf`/Ghostscript commands rather than bundling a custom PDF decompressor.
- **Never overwrites originals:** `--scrub` requires `--out <dir>` and refuses to run if the output points back at your input folder. PDFs, ZIPs, and SQLite files are never rewritten automatically; you get the exact safe command for each one.
- **64 MiB per-file limit:** Files larger than 64 MiB are skipped during folder scans so memory stays bounded.

## Development and contributing

Run the full check suite locally:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines and [SECURITY.md](SECURITY.md) for security reporting.

## License

MIT. See [LICENSE](LICENSE).
