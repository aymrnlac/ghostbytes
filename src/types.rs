use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Low,
    Med,
    High,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Low => "LOW",
            Severity::Med => "MED",
            Severity::High => "HIGH",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "info" => Ok(Severity::Info),
            "low" => Ok(Severity::Low),
            "med" | "medium" => Ok(Severity::Med),
            "high" => Ok(Severity::High),
            other => Err(format!(
                "invalid severity '{other}'; expected one of: info, low, med, high"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Jpeg,
    Png,
    Pdf,
    Zip,
    Sqlite,
    Unknown,
}

impl FileKind {
    pub fn as_str(self) -> &'static str {
        match self {
            FileKind::Jpeg => "JPEG",
            FileKind::Png => "PNG",
            FileKind::Pdf => "PDF",
            FileKind::Zip => "ZIP",
            FileKind::Sqlite => "SQLITE",
            FileKind::Unknown => "UNKNOWN",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Evidence {
    JpegThumbnail {
        main_dims: Option<(u16, u16)>,
        thumb_dims: Option<(u16, u16)>,
        main_jpeg: Vec<u8>,
        thumb_jpeg: Vec<u8>,
    },
    Snippets(Vec<String>),
    ByteTail {
        offset: usize,
        length: usize,
        ascii_preview: String,
        hex_preview: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub code: &'static str,
    pub severity: Severity,
    pub summary: String,
    pub ghost_bytes: usize,
    pub remediation: String,
    pub scrubbable: bool,
    pub evidence: Option<Evidence>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileReport {
    pub path: PathBuf,
    pub kind: FileKind,
    pub file_size: usize,
    pub findings: Vec<Finding>,
    pub error: Option<String>,
}

impl FileReport {
    pub fn max_severity(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.severity).max()
    }

    pub fn total_ghost_bytes(&self) -> usize {
        self.findings
            .iter()
            .fold(0usize, |acc, f| acc.saturating_add(f.ghost_bytes))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanSummary {
    pub files_scanned: usize,
    pub files_with_findings: usize,
    pub total_findings: usize,
    pub total_ghost_bytes: usize,
    pub elapsed_ms: u128,
    pub reports: Vec<FileReport>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScrubStatus {
    Scrubbed {
        out_path: PathBuf,
        bytes_removed: usize,
        remaining_scrubbable: usize,
    },
    Clean,
    AdvisoryOnly {
        hint: String,
    },
    Error(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_ord_parse_and_str() {
        assert!(Severity::Info < Severity::Low);
        assert!(Severity::Low < Severity::Med);
        assert!(Severity::Med < Severity::High);

        assert_eq!(Severity::parse("info"), Ok(Severity::Info));
        assert_eq!(Severity::parse("LOW"), Ok(Severity::Low));
        assert_eq!(Severity::parse("Medium"), Ok(Severity::Med));
        assert_eq!(Severity::parse("med"), Ok(Severity::Med));
        assert_eq!(Severity::parse(" high "), Ok(Severity::High));
        assert!(Severity::parse("critical").is_err());

        assert_eq!(Severity::Info.as_str(), "INFO");
        assert_eq!(Severity::High.as_str(), "HIGH");
    }

    #[test]
    fn file_report_helpers() {
        let mut report = FileReport {
            path: PathBuf::from("sample.jpg"),
            kind: FileKind::Jpeg,
            file_size: 1024,
            findings: Vec::new(),
            error: None,
        };
        assert_eq!(report.max_severity(), None);
        assert_eq!(report.total_ghost_bytes(), 0);

        report.findings.push(Finding {
            code: "JPG_COMMENT",
            severity: Severity::Low,
            summary: "comment".into(),
            ghost_bytes: 12,
            remediation: "scrub".into(),
            scrubbable: true,
            evidence: None,
        });
        report.findings.push(Finding {
            code: "JPG_EXIF_THUMB",
            severity: Severity::High,
            summary: "thumb".into(),
            ghost_bytes: 500,
            remediation: "scrub".into(),
            scrubbable: true,
            evidence: None,
        });

        assert_eq!(report.max_severity(), Some(Severity::High));
        assert_eq!(report.total_ghost_bytes(), 512);
    }
}
