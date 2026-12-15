#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use ghostbytes::demo::generate_demo_dir;
use ghostbytes::scan_bytes;
use ghostbytes::scan_docs::{scan_pdf, scan_sqlite, scan_zip};
use ghostbytes::scan_media::{scan_jpeg, scan_png, scrub_jpeg, scrub_png};
use ghostbytes::types::FileKind;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "ghostbytes_it_{}_{}_{}",
            label,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn ghostbytes_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ghostbytes")
}

#[test]
fn cli_demo_e2e_scans_all_formats_writes_self_contained_html_and_scrubs_clean() {
    let tmp = TempDir::new("demo_e2e");
    let demo_dir = tmp.path().join("fixtures");
    let html_path = tmp.path().join("uv-report.html");

    let output = Command::new(ghostbytes_bin())
        .args([
            "demo",
            "--out",
            demo_dir.to_str().expect("utf8 demo dir"),
            "--html",
            html_path.to_str().expect("utf8 html path"),
            "--scrub",
        ])
        .output()
        .expect("run ghostbytes demo");

    assert_eq!(
        output.status.code(),
        Some(0),
        "demo exited non-zero: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).expect("stdout utf8");
    for kind in ["JPEG", "PNG", "PDF", "ZIP", "SQLITE"] {
        assert!(
            stdout.contains(kind),
            "demo stdout missing format {kind}:\n{stdout}"
        );
    }
    assert!(stdout.contains("files scanned=5"));
    assert!(stdout.contains("files with ghost data=5"));

    let html = fs::read_to_string(&html_path).expect("read uv-report.html");
    assert!(html.to_ascii_lowercase().starts_with("<!doctype html>"));
    assert_no_external_html_links(&html);

    let data_img_count = html.matches("data:image/jpeg;base64,").count();
    assert!(
        data_img_count >= 2,
        "expected side-by-side main + thumbnail base64 JPEGs in HTML, found {data_img_count}"
    );

    let scrubbed_dir = demo_dir.join("scrubbed");
    let scrubbed_jpg = scrubbed_dir.join("cropped_badge.jpg");
    let scrubbed_png = scrubbed_dir.join("screenshot_acropalypse.png");
    assert!(scrubbed_jpg.is_file(), "missing scrubbed JPEG");
    assert!(scrubbed_png.is_file(), "missing scrubbed PNG");

    let jpg_bytes = fs::read(&scrubbed_jpg).expect("read scrubbed jpg");
    let jpg_report = scan_bytes(scrubbed_jpg, &jpg_bytes);
    assert_eq!(jpg_report.kind, FileKind::Jpeg);
    assert_eq!(
        jpg_report.findings.iter().filter(|f| f.scrubbable).count(),
        0,
        "scrubbed JPEG still has scrubbable findings: {:?}",
        jpg_report.findings
    );

    let png_bytes = fs::read(&scrubbed_png).expect("read scrubbed png");
    let png_report = scan_bytes(scrubbed_png, &png_bytes);
    assert_eq!(png_report.kind, FileKind::Png);
    assert_eq!(
        png_report.findings.iter().filter(|f| f.scrubbable).count(),
        0,
        "scrubbed PNG still has scrubbable findings: {:?}",
        png_report.findings
    );
}

#[test]
fn cli_scan_exit_codes_for_findings_clean_overwrite_and_bad_args() {
    let tmp = TempDir::new("exit_codes");
    let demo_dir = tmp.path().join("demo");
    let scrubbed_dir = tmp.path().join("scrubbed");

    generate_demo_dir(&demo_dir).expect("generate demo dir");

    // Findings exist -> exit code 2
    let with_findings = Command::new(ghostbytes_bin())
        .arg(&demo_dir)
        .output()
        .expect("run scan with findings");
    assert_eq!(with_findings.status.code(), Some(2));

    // Scrub into a separate directory, then scan scrubbed JPEG/PNG -> exit code 2 on original scan,
    // exit code 0 when scanning the scrubbed clean media outputs.
    let scrub_run = Command::new(ghostbytes_bin())
        .args([
            demo_dir.to_str().expect("utf8"),
            "--scrub",
            "--out",
            scrubbed_dir.to_str().expect("utf8"),
        ])
        .output()
        .expect("run scan with scrub");
    assert_eq!(scrub_run.status.code(), Some(2));

    let clean_scan = Command::new(ghostbytes_bin())
        .args([
            scrubbed_dir.join("cropped_badge.jpg"),
            scrubbed_dir.join("screenshot_acropalypse.png"),
        ])
        .output()
        .expect("run clean scan");
    assert_eq!(
        clean_scan.status.code(),
        Some(0),
        "expected exit 0 on clean scrubbed files; stdout={}",
        String::from_utf8_lossy(&clean_scan.stdout)
    );

    // In-place overwrite refusal (--out == input dir) -> exit code 1
    let in_place = Command::new(ghostbytes_bin())
        .args([
            demo_dir.to_str().expect("utf8"),
            "--scrub",
            "--out",
            demo_dir.to_str().expect("utf8"),
        ])
        .output()
        .expect("run in-place scrub refusal");
    assert_eq!(in_place.status.code(), Some(1));
    let in_place_out = String::from_utf8_lossy(&in_place.stdout);
    assert!(in_place_out.contains("refusing to overwrite"));

    // Bad CLI args -> exit code 1
    let bad_invocations: &[&[&str]] = &[
        &[],
        &["--unknown-flag"],
        &[demo_dir.to_str().expect("utf8"), "--scrub"],
        &[demo_dir.to_str().expect("utf8"), "--min-severity", "bogus"],
    ];
    for args in bad_invocations {
        let res = Command::new(ghostbytes_bin())
            .args(*args)
            .output()
            .expect("run bad args");
        assert_eq!(
            res.status.code(),
            Some(1),
            "expected exit 1 for args {args:?}"
        );
    }
}

#[test]
fn cli_json_output_is_valid_json_with_expected_structure() {
    let tmp = TempDir::new("json_check");
    let demo_dir = tmp.path().join("demo");
    generate_demo_dir(&demo_dir).expect("generate demo dir");

    let output = Command::new(ghostbytes_bin())
        .args([demo_dir.to_str().expect("utf8"), "--json"])
        .output()
        .expect("run --json scan");
    assert_eq!(output.status.code(), Some(2));

    let stdout = String::from_utf8(output.stdout).expect("json utf8");
    let parsed = parse_json(&stdout).unwrap_or_else(|e| panic!("invalid JSON ({e}):\n{stdout}"));
    let root = parsed.as_object().expect("top-level JSON object");

    assert_eq!(
        root.get("files_scanned").and_then(JsonValue::as_u64),
        Some(5)
    );
    assert_eq!(
        root.get("files_with_findings").and_then(JsonValue::as_u64),
        Some(5)
    );
    let total_findings = root
        .get("total_findings")
        .and_then(JsonValue::as_u64)
        .expect("total_findings u64");
    assert!(total_findings >= 5);

    let reports = root
        .get("reports")
        .and_then(JsonValue::as_array)
        .expect("reports array");
    assert_eq!(reports.len(), 5);

    let mut seen_kinds = Vec::new();
    let mut counted_findings = 0u64;
    for entry in reports {
        let obj = entry.as_object().expect("report object");
        let kind = obj
            .get("kind")
            .and_then(JsonValue::as_str)
            .expect("report kind");
        seen_kinds.push(kind.to_string());
        let findings = obj
            .get("findings")
            .and_then(JsonValue::as_array)
            .expect("findings array");
        assert!(!findings.is_empty(), "expected findings for {kind}");
        for f in findings {
            let fobj = f.as_object().expect("finding object");
            let scrubbable = fobj
                .get("scrubbable")
                .and_then(JsonValue::as_bool)
                .expect("scrubbable bool");
            assert_eq!(
                scrubbable,
                matches!(kind, "JPEG" | "PNG"),
                "unexpected scrubbable flag for {kind}"
            );
        }
        counted_findings += findings.len() as u64;
    }

    assert_eq!(counted_findings, total_findings);
    for expected in ["JPEG", "PNG", "PDF", "ZIP", "SQLITE"] {
        assert!(
            seen_kinds.iter().any(|k| k == expected),
            "missing kind {expected} in JSON reports: {seen_kinds:?}"
        );
    }
}

#[test]
fn corrupt_and_truncated_bytes_never_panic_across_all_scanners_and_scrubbers() {
    let tmp = TempDir::new("stress");
    let demo_dir = tmp.path().join("demo");
    let fixture_paths = generate_demo_dir(&demo_dir).expect("generate demo dir");
    let fixtures: Vec<Vec<u8>> = fixture_paths
        .iter()
        .map(|p| fs::read(p).expect("read fixture"))
        .collect();

    let mut rng = XorShift64(0x680e_d6bd_658e_4cf1);

    // 1. Pure pseudo-random slices across varied sizes
    for case in 0..160usize {
        let len = if case < 64 {
            case
        } else if case < 140 {
            64 + (rng.next_u64() as usize % 512)
        } else {
            512 + (rng.next_u64() as usize % 4096)
        };
        let mut buf = vec![0u8; len];
        rng.fill_bytes(&mut buf);
        exercise_all(&buf);
    }

    // 2. Deterministic prefix truncations and byte mutations of all 5 real fixtures
    for fixture in &fixtures {
        let step = (fixture.len() / 24).max(1);
        for cut in (0..=fixture.len()).step_by(step) {
            exercise_all(&fixture[..cut]);
        }

        for _ in 0..32 {
            let mut mutated = fixture.clone();
            let flips = 1 + (rng.next_u64() as usize % 16);
            for _ in 0..flips {
                if !mutated.is_empty() {
                    let idx = rng.next_u64() as usize % mutated.len();
                    mutated[idx] ^= (rng.next_u64() & 0xFF) as u8 | 1;
                }
            }
            let new_len = if mutated.is_empty() {
                0
            } else {
                rng.next_u64() as usize % (mutated.len() + 1)
            };
            mutated.truncate(new_len);
            exercise_all(&mutated);
        }
    }
}

fn exercise_all(data: &[u8]) {
    let _ = scan_jpeg(data);
    let _ = scan_png(data);
    let _ = scan_pdf(data);
    let _ = scan_zip(data);
    let _ = scan_sqlite(data);
    let _ = scrub_jpeg(data);
    let _ = scrub_png(data);
}

fn assert_no_external_html_links(html: &str) {
    let lower = html.to_ascii_lowercase();
    for attr in [
        "src=\"http://",
        "src=\"https://",
        "href=\"http://",
        "href=\"https://",
    ] {
        assert!(
            !lower.contains(attr),
            "HTML report must be self-contained, found external reference: {attr}"
        );
    }
    assert!(
        !lower.contains("<link"),
        "HTML report must not contain external <link> tags"
    );
    for tag in lower.split("<script").skip(1) {
        let header = tag.split('>').next().unwrap_or("");
        assert!(
            !header.contains("src="),
            "HTML <script> tag must be inline, found: <script{header}>"
        );
    }
}

struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }
}

// Minimal strict RFC 8259 JSON parser for zero-dependency test verification.
#[derive(Debug)]
enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            JsonValue::Object(m) => Some(m),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(a) => Some(a),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(s) => Some(s),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            JsonValue::Number(n) => n.parse::<u64>().ok(),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(b) => Some(*b),
            _ => None,
        }
    }
}

fn parse_json(input: &str) -> Result<JsonValue, String> {
    let mut p = JsonParser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    let val = p.parse_value()?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(format!("trailing bytes at offset {}", p.pos));
    }
    Ok(val)
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JsonValue, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(JsonValue::String),
            Some(b't') => self.expect_lit(b"true", JsonValue::Bool(true)),
            Some(b'f') => self.expect_lit(b"false", JsonValue::Bool(false)),
            Some(b'n') => self.expect_lit(b"null", JsonValue::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            other => Err(format!("unexpected byte {other:?} at {}", self.pos)),
        }
    }

    fn expect_lit(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("invalid literal at {}", self.pos))
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, String> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' at {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(format!("expected ',' or '}}' at {}", self.pos)),
            }
        }
    }

    fn parse_array(&mut self) -> Result<JsonValue, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(format!("expected ',' or ']' at {}", self.pos)),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected '\"' at {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = *self
                        .bytes
                        .get(self.pos)
                        .ok_or_else(|| "unterminated escape".to_string())?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex = self
                                .bytes
                                .get(self.pos..self.pos + 4)
                                .ok_or_else(|| "short \\u escape".to_string())?;
                            let hex_str = std::str::from_utf8(hex)
                                .map_err(|_| "invalid utf8 in \\u".to_string())?;
                            let code = u32::from_str_radix(hex_str, 16)
                                .map_err(|_| "invalid hex in \\u".to_string())?;
                            self.pos += 4;
                            out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
                        }
                        _ => return Err(format!("invalid escape '\\{}'", esc as char)),
                    }
                }
                0x00..=0x1F => return Err(format!("unescaped control char 0x{b:02X}")),
                _ => {
                    // Preserve multi-byte UTF-8 safely
                    let start = self.pos - 1;
                    let rest = std::str::from_utf8(&self.bytes[start..])
                        .map_err(|_| "invalid utf8 in string".to_string())?;
                    let ch = rest.chars().next().ok_or_else(|| "eof".to_string())?;
                    self.pos = start + ch.len_utf8();
                    out.push(ch);
                }
            }
        }
        Err("unterminated string".to_string())
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        if self.pos == digits_start {
            return Err(format!("expected digit at {}", self.pos));
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            let frac_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err(format!("expected fractional digit at {}", self.pos));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err(format!("expected exponent digit at {}", self.pos));
            }
        }
        let num = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid utf8 number".to_string())?;
        Ok(JsonValue::Number(num.to_string()))
    }
}
