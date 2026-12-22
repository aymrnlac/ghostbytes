#![forbid(unsafe_code)]

pub mod demo;
pub mod report;
pub mod scan_docs;
pub mod scan_media;
pub mod types;
pub mod util;

use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Instant;

use crate::types::{FileKind, FileReport, ScanSummary, ScrubStatus, Severity};

pub const MAX_SCAN_FILE_BYTES: u64 = 64 * 1024 * 1024;

pub fn scan_bytes(path: PathBuf, data: &[u8]) -> FileReport {
    let kind = util::detect_kind(data);
    let mut findings = match kind {
        FileKind::Jpeg => scan_media::scan_jpeg(data),
        FileKind::Png => scan_media::scan_png(data),
        FileKind::Pdf => scan_docs::scan_pdf(data),
        FileKind::Zip => scan_docs::scan_zip(data),
        FileKind::Sqlite => scan_docs::scan_sqlite(data),
        FileKind::Unknown => Vec::new(),
    };
    findings.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.code.cmp(b.code)));
    FileReport {
        path,
        kind,
        file_size: data.len(),
        findings,
        error: None,
    }
}

pub fn scan_paths(inputs: &[PathBuf], min_severity: Severity) -> ScanSummary {
    let start = Instant::now();
    let mut files = Vec::new();
    let mut early_errors = Vec::new();

    for input in inputs {
        collect_files(input, &mut files, &mut early_errors);
    }
    files.sort();
    files.dedup();
    early_errors.sort_by(|a, b| a.path.cmp(&b.path));

    let mut reports = if files.is_empty() {
        Vec::new()
    } else {
        let workers = thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .min(files.len())
            .max(1);
        let chunk_size = files.len().div_ceil(workers);

        thread::scope(|scope| {
            let mut handles = Vec::new();
            for chunk in files.chunks(chunk_size) {
                let chunk_paths = chunk.to_vec();
                handles.push((
                    chunk_paths.clone(),
                    scope.spawn(move || {
                        chunk_paths
                            .iter()
                            .map(|path| scan_single_file(path, min_severity))
                            .collect::<Vec<_>>()
                    }),
                ));
            }
            let mut merged = Vec::with_capacity(files.len());
            for (chunk_paths, handle) in handles {
                if let Ok(part) = handle.join() {
                    merged.extend(part);
                } else {
                    for path in chunk_paths {
                        merged.push(error_report(
                            path,
                            0,
                            "parallel scan worker failed unexpectedly".to_string(),
                        ));
                    }
                }
            }
            merged
        })
    };

    reports.extend(early_errors);
    reports.sort_by(|a, b| a.path.cmp(&b.path));

    let files_scanned = reports.len();
    let files_with_findings = reports.iter().filter(|r| !r.findings.is_empty()).count();
    let total_findings = reports.iter().map(|r| r.findings.len()).sum();
    let total_ghost_bytes = reports
        .iter()
        .fold(0usize, |acc, r| acc.saturating_add(r.total_ghost_bytes()));

    ScanSummary {
        files_scanned,
        files_with_findings,
        total_findings,
        total_ghost_bytes,
        elapsed_ms: start.elapsed().as_millis(),
        reports,
    }
}

pub fn scrub_file(input: &Path, out_dir: &Path) -> ScrubStatus {
    let Some(file_name) = input.file_name() else {
        return ScrubStatus::Error(format!("invalid input path: {}", input.display()));
    };

    let input_canon = match fs::canonicalize(input) {
        Ok(p) => p,
        Err(e) => return ScrubStatus::Error(format!("failed to resolve input: {e}")),
    };

    if let Err(e) = fs::create_dir_all(out_dir) {
        return ScrubStatus::Error(format!("failed to create output directory: {e}"));
    }

    let out_dir_canon = match fs::canonicalize(out_dir) {
        Ok(p) => p,
        Err(e) => return ScrubStatus::Error(format!("failed to resolve output directory: {e}")),
    };

    let out_path = out_dir.join(file_name);
    let out_canon = fs::canonicalize(&out_path).unwrap_or_else(|_| out_dir_canon.join(file_name));
    if out_canon == input_canon {
        return ScrubStatus::Error(
            "refusing to overwrite input file; choose a different --out directory".to_string(),
        );
    }

    let meta = match fs::metadata(input) {
        Ok(m) => m,
        Err(e) => return ScrubStatus::Error(format!("failed to stat input: {e}")),
    };
    if meta.len() > MAX_SCAN_FILE_BYTES {
        return ScrubStatus::Error(format!(
            "file exceeds {} MiB safety cap ({} bytes)",
            MAX_SCAN_FILE_BYTES / (1024 * 1024),
            meta.len()
        ));
    }

    let data = match fs::read(input) {
        Ok(d) => d,
        Err(e) => return ScrubStatus::Error(format!("failed to read input: {e}")),
    };

    match util::detect_kind(&data) {
        FileKind::Jpeg => match scan_media::scrub_jpeg(&data) {
            Ok((_, 0)) => ScrubStatus::Clean,
            Ok((cleaned, bytes_removed)) => {
                let remaining_scrubbable = scan_media::scan_jpeg(&cleaned)
                    .into_iter()
                    .filter(|f| f.scrubbable)
                    .count();
                if let Err(e) = fs::write(&out_path, &cleaned) {
                    return ScrubStatus::Error(format!("failed to write scrubbed output: {e}"));
                }
                ScrubStatus::Scrubbed {
                    out_path,
                    bytes_removed,
                    remaining_scrubbable,
                }
            }
            Err(e) => ScrubStatus::Error(e),
        },
        FileKind::Png => match scan_media::scrub_png(&data) {
            Ok((_, 0)) => ScrubStatus::Clean,
            Ok((cleaned, bytes_removed)) => {
                let remaining_scrubbable = scan_media::scan_png(&cleaned)
                    .into_iter()
                    .filter(|f| f.scrubbable)
                    .count();
                if let Err(e) = fs::write(&out_path, &cleaned) {
                    return ScrubStatus::Error(format!("failed to write scrubbed output: {e}"));
                }
                ScrubStatus::Scrubbed {
                    out_path,
                    bytes_removed,
                    remaining_scrubbable,
                }
            }
            Err(e) => ScrubStatus::Error(e),
        },
        FileKind::Pdf => ScrubStatus::AdvisoryOnly {
            hint: "PDF revisions require flattening: qpdf --linearize <in.pdf> <out.pdf>"
                .to_string(),
        },
        FileKind::Zip => ScrubStatus::AdvisoryOnly {
            hint: "ZIP/DOCX archives should be extracted and re-zipped cleanly to remove ghost entries"
                .to_string(),
        },
        FileKind::Sqlite => ScrubStatus::AdvisoryOnly {
            hint: "SQLite databases should be compacted with: sqlite3 <file.sqlite> \"VACUUM;\""
                .to_string(),
        },
        FileKind::Unknown => ScrubStatus::Clean,
    }
}

fn collect_files(path: &Path, files: &mut Vec<PathBuf>, errors: &mut Vec<FileReport>) {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) => {
            errors.push(error_report(path.to_path_buf(), 0, e.to_string()));
            return;
        }
    };

    if meta.file_type().is_symlink() {
        return;
    }

    if meta.is_dir() {
        let entries = match fs::read_dir(path) {
            Ok(rd) => rd,
            Err(e) => {
                errors.push(error_report(path.to_path_buf(), 0, e.to_string()));
                return;
            }
        };
        for entry in entries {
            match entry {
                Ok(e) => collect_files(&e.path(), files, errors),
                Err(e) => errors.push(error_report(path.to_path_buf(), 0, e.to_string())),
            }
        }
    } else if meta.is_file() {
        files.push(path.to_path_buf());
    }
}

fn scan_single_file(path: &Path, min_severity: Severity) -> FileReport {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) => return error_report(path.to_path_buf(), 0, e.to_string()),
    };
    if meta.len() > MAX_SCAN_FILE_BYTES {
        return error_report(
            path.to_path_buf(),
            usize::try_from(meta.len()).unwrap_or(usize::MAX),
            format!(
                "file exceeds {} MiB safety cap",
                MAX_SCAN_FILE_BYTES / (1024 * 1024)
            ),
        );
    }
    let data = match fs::read(path) {
        Ok(d) => d,
        Err(e) => return error_report(path.to_path_buf(), 0, e.to_string()),
    };
    let mut report = scan_bytes(path.to_path_buf(), &data);
    report.findings.retain(|f| f.severity >= min_severity);
    report
}

fn error_report(path: PathBuf, file_size: usize, message: String) -> FileReport {
    FileReport {
        path,
        kind: FileKind::Unknown,
        file_size,
        findings: Vec::new(),
        error: Some(message),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrub_refuses_in_place_overwrite() {
        let dir = std::env::temp_dir().join(format!("ghostbytes_lib_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let file = dir.join("sample.jpg");
        fs::write(&file, [0xFF, 0xD8, 0xFF, 0xD9]).expect("write sample");

        match scrub_file(&file, &dir) {
            ScrubStatus::Error(msg) => assert!(msg.contains("refusing to overwrite")),
            other => panic!("expected overwrite refusal, got {other:?}"),
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_paths_deterministic_order() {
        let dir =
            std::env::temp_dir().join(format!("ghostbytes_order_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        fs::write(dir.join("b.bin"), b"hello").expect("write b");
        fs::write(dir.join("a.bin"), b"world").expect("write a");

        let summary = scan_paths(std::slice::from_ref(&dir), Severity::Info);
        assert_eq!(summary.files_scanned, 2);
        assert!(summary.reports[0].path < summary.reports[1].path);

        let _ = fs::remove_dir_all(&dir);
    }
}
