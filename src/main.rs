#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ghostbytes::demo::generate_demo_dir;
use ghostbytes::report::{render_ascii_table, render_html, render_json};
use ghostbytes::types::{ScanSummary, ScrubStatus, Severity};
use ghostbytes::{scan_paths, scrub_file};

const DEFAULT_DEMO_DIR: &str = "ghostbytes-demo";
const DEFAULT_DEMO_HTML: &str = "uv-report.html";

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Help,
    Version,
    Demo(DemoArgs),
    Scan(ScanArgs),
}

#[derive(Debug, PartialEq, Eq)]
struct DemoArgs {
    out_dir: PathBuf,
    html_path: Option<PathBuf>,
    json: bool,
    min_severity: Severity,
    scrub: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct ScanArgs {
    paths: Vec<PathBuf>,
    html_path: Option<PathBuf>,
    json: bool,
    min_severity: Severity,
    scrub: bool,
    out_dir: Option<PathBuf>,
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match parse_args(&args) {
        Ok(Command::Help) => {
            print!("{}", help_text());
            ExitCode::SUCCESS
        }
        Ok(Command::Version) => {
            println!("ghostbytes {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Ok(Command::Demo(opts)) => run_demo(opts),
        Ok(Command::Scan(opts)) => run_scan(opts),
        Err(err) => {
            eprintln!("error: {err}");
            eprintln!("run `ghostbytes --help` for usage.");
            ExitCode::from(1)
        }
    }
}

fn parse_args(args: &[String]) -> Result<Command, String> {
    if args.is_empty() {
        return Err("missing input path or subcommand".to_string());
    }

    if args.iter().any(|a| a == "-h" || a == "--help") {
        return Ok(Command::Help);
    }
    if args.iter().any(|a| a == "-V" || a == "--version") {
        return Ok(Command::Version);
    }

    if args[0] == "demo" {
        return parse_demo_args(&args[1..]);
    }
    parse_scan_args(args)
}

fn parse_demo_args(args: &[String]) -> Result<Command, String> {
    let mut out_dir = PathBuf::from(DEFAULT_DEMO_DIR);
    let mut html_path = None;
    let mut json = false;
    let mut min_severity = Severity::Info;
    let mut scrub = false;

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if let Some(val) = arg.strip_prefix("--out=") {
            out_dir = require_non_empty_path("--out", val)?;
        } else if arg == "--out" {
            let val = next_val(args, &mut i, "--out")?;
            out_dir = require_non_empty_path("--out", val)?;
        } else if let Some(val) = arg.strip_prefix("--html=") {
            html_path = Some(require_non_empty_path("--html", val)?);
        } else if arg == "--html" {
            let val = next_val(args, &mut i, "--html")?;
            html_path = Some(require_non_empty_path("--html", val)?);
        } else if let Some(val) = arg.strip_prefix("--min-severity=") {
            min_severity = Severity::parse(val)?;
        } else if arg == "--min-severity" {
            let val = next_val(args, &mut i, "--min-severity")?;
            min_severity = Severity::parse(val)?;
        } else if arg == "--json" {
            json = true;
        } else if arg == "--scrub" {
            scrub = true;
        } else {
            return Err(format!("unknown argument for `demo`: {arg}"));
        }
        i += 1;
    }

    Ok(Command::Demo(DemoArgs {
        out_dir,
        html_path,
        json,
        min_severity,
        scrub,
    }))
}

fn parse_scan_args(args: &[String]) -> Result<Command, String> {
    let mut paths = Vec::new();
    let mut html_path = None;
    let mut json = false;
    let mut min_severity = Severity::Info;
    let mut scrub = false;
    let mut out_dir = None;
    let mut literal_only = false;

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if literal_only {
            paths.push(PathBuf::from(arg));
        } else if arg == "--" {
            literal_only = true;
        } else if let Some(val) = arg.strip_prefix("--html=") {
            html_path = Some(require_non_empty_path("--html", val)?);
        } else if arg == "--html" {
            let val = next_val(args, &mut i, "--html")?;
            html_path = Some(require_non_empty_path("--html", val)?);
        } else if let Some(val) = arg.strip_prefix("--out=") {
            out_dir = Some(require_non_empty_path("--out", val)?);
        } else if arg == "--out" {
            let val = next_val(args, &mut i, "--out")?;
            out_dir = Some(require_non_empty_path("--out", val)?);
        } else if let Some(val) = arg.strip_prefix("--min-severity=") {
            min_severity = Severity::parse(val)?;
        } else if arg == "--min-severity" {
            let val = next_val(args, &mut i, "--min-severity")?;
            min_severity = Severity::parse(val)?;
        } else if arg == "--json" {
            json = true;
        } else if arg == "--scrub" {
            scrub = true;
        } else if arg.starts_with('-') {
            return Err(format!("unknown option: {arg}"));
        } else {
            paths.push(PathBuf::from(arg));
        }
        i += 1;
    }

    if paths.is_empty() {
        return Err("no input paths provided".to_string());
    }
    if scrub && out_dir.is_none() {
        return Err(
            "--scrub requires --out <dir> (in-place overwrite is disabled for safety)".to_string(),
        );
    }

    Ok(Command::Scan(ScanArgs {
        paths,
        html_path,
        json,
        min_severity,
        scrub,
        out_dir,
    }))
}

fn next_val<'a>(args: &'a [String], idx: &mut usize, flag: &str) -> Result<&'a str, String> {
    *idx += 1;
    args.get(*idx)
        .map(String::as_str)
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn require_non_empty_path(flag: &str, val: &str) -> Result<PathBuf, String> {
    if val.trim().is_empty() {
        Err(format!("{flag} requires a non-empty path"))
    } else {
        Ok(PathBuf::from(val))
    }
}

fn run_demo(opts: DemoArgs) -> ExitCode {
    let generated = match generate_demo_dir(&opts.out_dir) {
        Ok(paths) => paths,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(1);
        }
    };

    let summary = scan_paths(&generated, opts.min_severity);
    let html_target = opts
        .html_path
        .unwrap_or_else(|| opts.out_dir.join(DEFAULT_DEMO_HTML));
    if let Err(err) = write_html_file(&html_target, &summary) {
        eprintln!("error: {err}");
        return ExitCode::from(1);
    }

    if opts.json {
        print!("{}", render_json(&summary));
        eprintln!("demo fixtures: {}", opts.out_dir.display());
        eprintln!("uv-light html: {}", html_target.display());
    } else {
        print!("{}", render_ascii_table(&summary));
        println!("Demo fixtures: {}", opts.out_dir.display());
        println!("UV-Light HTML: {}", html_target.display());
    }

    if opts.scrub {
        let scrub_dir = opts.out_dir.join("scrubbed");
        if run_scrub_pass(&summary, &scrub_dir, opts.json) {
            return ExitCode::from(1);
        }
    }

    if summary.reports.iter().any(|r| r.error.is_some()) {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn run_scan(opts: ScanArgs) -> ExitCode {
    let summary = scan_paths(&opts.paths, opts.min_severity);

    if let Some(html_path) = &opts.html_path {
        if let Err(err) = write_html_file(html_path, &summary) {
            eprintln!("error: {err}");
            return ExitCode::from(1);
        }
    }

    if opts.json {
        print!("{}", render_json(&summary));
        if let Some(html_path) = &opts.html_path {
            eprintln!("uv-light html: {}", html_path.display());
        }
    } else {
        print!("{}", render_ascii_table(&summary));
        if let Some(html_path) = &opts.html_path {
            println!("UV-Light HTML: {}", html_path.display());
        }
    }

    let mut had_error = summary.reports.iter().any(|r| r.error.is_some());
    if opts.scrub {
        if let Some(out_dir) = &opts.out_dir {
            if run_scrub_pass(&summary, out_dir, opts.json) {
                had_error = true;
            }
        }
    }

    if had_error {
        ExitCode::from(1)
    } else if summary.total_findings > 0 {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}

fn write_html_file(path: &Path, summary: &ScanSummary) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "failed to create HTML parent directory {}: {e}",
                    parent.display()
                )
            })?;
        }
    }
    let html = render_html(summary);
    fs::write(path, html)
        .map_err(|e| format!("failed to write HTML report {}: {e}", path.display()))
}

/// Runs lossless scrubbing into `out_dir` for all readable scanned files. Returns `true` on error.
fn run_scrub_pass(summary: &ScanSummary, out_dir: &Path, to_stderr: bool) -> bool {
    let mut had_error = false;
    let mut scrubbed_names = HashSet::new();
    let mut lines = Vec::new();
    lines.push(format!("\nScrub Results (out: {})", out_dir.display()));
    lines.push(
        "------------------------------------------------------------------------------"
            .to_string(),
    );

    for report in &summary.reports {
        if report.error.is_some() {
            continue;
        }
        let name = report.path.display();
        if matches!(
            report.kind,
            ghostbytes::types::FileKind::Jpeg | ghostbytes::types::FileKind::Png
        ) {
            if let Some(file_name) = report.path.file_name().and_then(|n| n.to_str()) {
                let collision_key = file_name.to_ascii_lowercase();
                if !scrubbed_names.insert(collision_key) {
                    had_error = true;
                    lines.push(format!(
                        "[ERROR] {name} -> cannot safely write: multiple files have the same output name '{file_name}'"
                    ));
                    continue;
                }
            }
        }
        match scrub_file(&report.path, out_dir) {
            ScrubStatus::Scrubbed {
                out_path,
                bytes_removed,
                remaining_scrubbable,
            } => {
                lines.push(format!(
                    "[SCRUB] {name} -> {} (-{bytes_removed} B, remaining_scrubbable={remaining_scrubbable})",
                    out_path.display()
                ));
            }
            ScrubStatus::Clean => {
                lines.push(format!("[CLEAN] {name} (nothing scrubbable)"));
            }
            ScrubStatus::AdvisoryOnly { hint } => {
                lines.push(format!("[HINT ] {name} -> {hint}"));
            }
            ScrubStatus::Error(err) => {
                had_error = true;
                lines.push(format!("[ERROR] {name} -> {err}"));
            }
        }
    }

    for line in lines {
        if to_stderr {
            eprintln!("{line}");
        } else {
            println!("{line}");
        }
    }
    had_error
}

fn help_text() -> &'static str {
    concat!(
        "ghostbytes ",
        env!("CARGO_PKG_VERSION"),
        " - Before-You-Share binary ghost-data X-Ray & lossless scrubber\n",
        "\n",
        "USAGE:\n",
        "  ghostbytes <paths...> [OPTIONS]\n",
        "  ghostbytes demo [--out <dir>] [--html <file>] [--json] [--scrub]\n",
        "\n",
        "OPTIONS:\n",
        "  --html <file>                 Write self-contained dark-mode UV-Light HTML report\n",
        "  --json                        Emit RFC 8259 JSON summary to stdout\n",
        "  --min-severity <lvl>          Minimum severity: info, low, med, high (default: info)\n",
        "  --scrub --out <dir>           Losslessly scrub JPEG/PNG into <dir> (never in-place)\n",
        "  -h, --help                    Print help information\n",
        "  -V, --version                 Print version information\n",
        "\n",
        "EXIT CODES:\n",
        "  0   Clean scan (or `demo` completed cleanly)\n",
        "  2   Ghost-data findings detected during scan\n",
        "  1   CLI or I/O error\n",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ghostbytes::types::FileReport;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    #[test]
    fn parses_scan_options_and_enforces_scrub_guardrail() {
        let cmd = parse_args(&s(&[
            "photo.jpg",
            "docs/",
            "--html",
            "out.html",
            "--min-severity",
            "med",
            "--scrub",
            "--out",
            "clean_dir",
        ]))
        .expect("parse scan");

        assert_eq!(
            cmd,
            Command::Scan(ScanArgs {
                paths: vec![PathBuf::from("photo.jpg"), PathBuf::from("docs/")],
                html_path: Some(PathBuf::from("out.html")),
                json: false,
                min_severity: Severity::Med,
                scrub: true,
                out_dir: Some(PathBuf::from("clean_dir")),
            })
        );

        let err = parse_args(&s(&["photo.jpg", "--scrub"])).expect_err("must require --out");
        assert!(err.contains("--out"));
    }

    #[test]
    fn parses_demo_defaults_and_flags() {
        let cmd = parse_args(&s(&["demo"])).expect("parse demo");
        assert_eq!(
            cmd,
            Command::Demo(DemoArgs {
                out_dir: PathBuf::from(DEFAULT_DEMO_DIR),
                html_path: None,
                json: false,
                min_severity: Severity::Info,
                scrub: false,
            })
        );

        let custom = parse_args(&s(&[
            "demo",
            "--out=custom-demo",
            "--html=report.html",
            "--json",
            "--scrub",
        ]))
        .expect("parse demo custom");
        assert_eq!(
            custom,
            Command::Demo(DemoArgs {
                out_dir: PathBuf::from("custom-demo"),
                html_path: Some(PathBuf::from("report.html")),
                json: true,
                min_severity: Severity::Info,
                scrub: true,
            })
        );
    }

    #[test]
    fn help_and_version_are_pure_ascii() {
        assert_eq!(parse_args(&s(&["--help"])), Ok(Command::Help));
        assert_eq!(parse_args(&s(&["-V"])), Ok(Command::Version));
        assert!(help_text().is_ascii());
    }

    #[test]
    fn scrub_pass_rejects_output_filename_collisions() {
        let dir =
            std::env::temp_dir().join(format!("ghostbytes_collision_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("a")).expect("mkdir a");
        fs::create_dir_all(dir.join("b")).expect("mkdir b");
        fs::write(dir.join("a/photo.jpg"), [0xFF, 0xD8, 0xFF, 0xD9]).expect("write a");
        fs::write(dir.join("b/photo.jpg"), [0xFF, 0xD8, 0xFF, 0xD9]).expect("write b");

        let summary = ScanSummary {
            files_scanned: 2,
            files_with_findings: 0,
            total_findings: 0,
            total_ghost_bytes: 0,
            elapsed_ms: 0,
            reports: vec![
                FileReport {
                    path: dir.join("a/photo.jpg"),
                    kind: ghostbytes::types::FileKind::Jpeg,
                    file_size: 4,
                    findings: Vec::new(),
                    error: None,
                },
                FileReport {
                    path: dir.join("b/photo.jpg"),
                    kind: ghostbytes::types::FileKind::Jpeg,
                    file_size: 4,
                    findings: Vec::new(),
                    error: None,
                },
            ],
        };

        assert!(run_scrub_pass(&summary, &dir.join("out"), false));
        let _ = fs::remove_dir_all(&dir);
    }
}
