use std::fmt::Write as _;

use crate::types::{Evidence, FileReport, Finding, ScanSummary, Severity};
use crate::util::{base64_encode, html_escape, json_escape, sanitize_ascii};

pub fn render_ascii_table(summary: &ScanSummary) -> String {
    let mut out = String::with_capacity(1024);
    out.push_str("ghostbytes X-Ray Report\n");
    out.push_str(
        "==============================================================================\n",
    );

    if summary.reports.is_empty() {
        out.push_str("No files scanned.\n");
    } else {
        out.push_str("SEV    KIND    GHOST      FILE                          CODES\n");
        out.push_str(
            "------------------------------------------------------------------------------\n",
        );

        for report in &summary.reports {
            let sev_tag = severity_badge(report);
            let kind = report.kind.as_str();
            let ghost = format_bytes(report.total_ghost_bytes());
            let name = sanitize_ascii(&display_name(report), 28);
            let codes = if report.error.is_some() {
                "READ_ERROR".to_string()
            } else if report.findings.is_empty() {
                "clean".to_string()
            } else {
                let joined = report
                    .findings
                    .iter()
                    .map(|f| f.code)
                    .collect::<Vec<_>>()
                    .join(", ");
                sanitize_ascii(&joined, 38)
            };
            let _ = writeln!(out, "{sev_tag:<6} {kind:<7} {ghost:<10} {name:<29} {codes}");
        }

        let detailed: Vec<&FileReport> = summary
            .reports
            .iter()
            .filter(|r| !r.findings.is_empty() || r.error.is_some())
            .collect();

        if !detailed.is_empty() {
            out.push_str("\nFindings Detail\n");
            out.push_str(
                "------------------------------------------------------------------------------\n",
            );
            for report in detailed {
                let path_str = sanitize_ascii(&report.path.display().to_string(), 90);
                let _ = writeln!(
                    out,
                    "* {} ({}, {}, {} ghost)",
                    path_str,
                    report.kind.as_str(),
                    format_bytes(report.file_size),
                    format_bytes(report.total_ghost_bytes())
                );
                if let Some(err) = &report.error {
                    let _ = writeln!(out, "    [ERR ] {}", sanitize_ascii(err, 120));
                    continue;
                }
                for finding in &report.findings {
                    write_ascii_finding(&mut out, finding);
                }
            }
        }
    }

    out.push_str(
        "==============================================================================\n",
    );
    let _ = writeln!(
        out,
        "Summary: files scanned={} | files with ghost data={} | findings={} | total ghost bytes={} ({}) | elapsed_ms={}",
        summary.files_scanned,
        summary.files_with_findings,
        summary.total_findings,
        summary.total_ghost_bytes,
        format_bytes(summary.total_ghost_bytes),
        summary.elapsed_ms
    );

    out
}

fn write_ascii_finding(out: &mut String, f: &Finding) {
    let badge = sev_bracket(f.severity);
    let scrub_tag = if f.scrubbable { " [scrubbable]" } else { "" };
    let _ = writeln!(
        out,
        "    {badge} {} ({}){} - {}",
        f.code,
        format_bytes(f.ghost_bytes),
        scrub_tag,
        sanitize_ascii(&f.summary, 110)
    );
    if let Some(ev) = &f.evidence {
        match ev {
            Evidence::JpegThumbnail {
                main_dims,
                thumb_dims,
                ..
            } => {
                let _ = writeln!(
                    out,
                    "           evidence: main={} vs embedded_thumb={}",
                    format_dims(*main_dims),
                    format_dims(*thumb_dims)
                );
            }
            Evidence::Snippets(items) => {
                for item in items.iter().take(2) {
                    let _ = writeln!(out, "           snippet:  {}", sanitize_ascii(item, 96));
                }
            }
            Evidence::ByteTail {
                offset,
                length,
                ascii_preview,
                ..
            } => {
                let _ = writeln!(
                    out,
                    "           tail:     offset=0x{offset:X} len={length}B ascii=\"{}\"",
                    sanitize_ascii(ascii_preview, 72)
                );
            }
        }
    }
    let _ = writeln!(
        out,
        "           fix:      {}",
        sanitize_ascii(&f.remediation, 110)
    );
}

pub fn render_json(summary: &ScanSummary) -> String {
    let mut out = String::with_capacity(1024);
    out.push_str("{\n");
    let _ = writeln!(out, "  \"files_scanned\": {},", summary.files_scanned);
    let _ = writeln!(
        out,
        "  \"files_with_findings\": {},",
        summary.files_with_findings
    );
    let _ = writeln!(out, "  \"total_findings\": {},", summary.total_findings);
    let _ = writeln!(
        out,
        "  \"total_ghost_bytes\": {},",
        summary.total_ghost_bytes
    );
    let _ = writeln!(out, "  \"elapsed_ms\": {},", summary.elapsed_ms);
    out.push_str("  \"reports\": [");

    if !summary.reports.is_empty() {
        out.push('\n');
    }
    for (r_idx, report) in summary.reports.iter().enumerate() {
        out.push_str("    {\n");
        let path_str = report.path.display().to_string();
        let _ = writeln!(out, "      \"path\": \"{}\",", json_escape(&path_str));
        let _ = writeln!(out, "      \"kind\": \"{}\",", report.kind.as_str());
        let _ = writeln!(out, "      \"file_size\": {},", report.file_size);
        match report.max_severity() {
            Some(sev) => {
                let _ = writeln!(out, "      \"max_severity\": \"{}\",", sev.as_str());
            }
            None => out.push_str("      \"max_severity\": null,\n"),
        }
        let _ = writeln!(
            out,
            "      \"total_ghost_bytes\": {},",
            report.total_ghost_bytes()
        );
        match &report.error {
            Some(err) => {
                let _ = writeln!(out, "      \"error\": \"{}\",", json_escape(err));
            }
            None => out.push_str("      \"error\": null,\n"),
        }
        out.push_str("      \"findings\": [");
        if !report.findings.is_empty() {
            out.push('\n');
        }
        for (f_idx, finding) in report.findings.iter().enumerate() {
            write_json_finding(&mut out, finding);
            if f_idx + 1 < report.findings.len() {
                out.push(',');
            }
            out.push('\n');
        }
        if report.findings.is_empty() {
            out.push_str("]\n");
        } else {
            out.push_str("      ]\n");
        }
        out.push_str("    }");
        if r_idx + 1 < summary.reports.len() {
            out.push(',');
        }
        out.push('\n');
    }

    if summary.reports.is_empty() {
        out.push_str("]\n");
    } else {
        out.push_str("  ]\n");
    }
    out.push_str("}\n");
    out
}

fn write_json_finding(out: &mut String, f: &Finding) {
    out.push_str("        {\n");
    let _ = writeln!(out, "          \"code\": \"{}\",", json_escape(f.code));
    let _ = writeln!(out, "          \"severity\": \"{}\",", f.severity.as_str());
    let _ = writeln!(
        out,
        "          \"summary\": \"{}\",",
        json_escape(&f.summary)
    );
    let _ = writeln!(out, "          \"ghost_bytes\": {},", f.ghost_bytes);
    let _ = writeln!(
        out,
        "          \"remediation\": \"{}\",",
        json_escape(&f.remediation)
    );
    let _ = writeln!(out, "          \"scrubbable\": {},", f.scrubbable);
    match &f.evidence {
        None => out.push_str("          \"evidence\": null\n"),
        Some(Evidence::JpegThumbnail {
            main_dims,
            thumb_dims,
            main_jpeg,
            thumb_jpeg,
        }) => {
            out.push_str("          \"evidence\": {\n");
            out.push_str("            \"type\": \"jpeg_thumbnail\",\n");
            let _ = writeln!(out, "            \"main_dims\": {},", json_dims(*main_dims));
            let _ = writeln!(
                out,
                "            \"thumb_dims\": {},",
                json_dims(*thumb_dims)
            );
            let _ = writeln!(out, "            \"main_bytes\": {},", main_jpeg.len());
            let _ = writeln!(out, "            \"thumb_bytes\": {}", thumb_jpeg.len());
            out.push_str("          }\n");
        }
        Some(Evidence::Snippets(items)) => {
            out.push_str("          \"evidence\": {\n");
            out.push_str("            \"type\": \"snippets\",\n");
            out.push_str("            \"items\": [");
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                let _ = write!(out, "\"{}\"", json_escape(item));
            }
            out.push_str("]\n");
            out.push_str("          }\n");
        }
        Some(Evidence::ByteTail {
            offset,
            length,
            ascii_preview,
            hex_preview,
        }) => {
            out.push_str("          \"evidence\": {\n");
            out.push_str("            \"type\": \"byte_tail\",\n");
            let _ = writeln!(out, "            \"offset\": {offset},");
            let _ = writeln!(out, "            \"length\": {length},");
            let _ = writeln!(
                out,
                "            \"ascii_preview\": \"{}\",",
                json_escape(ascii_preview)
            );
            let _ = writeln!(
                out,
                "            \"hex_preview\": \"{}\"",
                json_escape(hex_preview)
            );
            out.push_str("          }\n");
        }
    }
    out.push_str("        }");
}

pub fn render_html(summary: &ScanSummary) -> String {
    let mut high_count = 0usize;
    let mut med_count = 0usize;
    let mut low_count = 0usize;
    let mut info_count = 0usize;
    for r in &summary.reports {
        for f in &r.findings {
            match f.severity {
                Severity::High => high_count += 1,
                Severity::Med => med_count += 1,
                Severity::Low => low_count += 1,
                Severity::Info => info_count += 1,
            }
        }
    }

    let mut out = String::with_capacity(8192);
    out.push_str(HTML_HEAD);

    let _ = write!(
        out,
        r#"<header class="hero">
  <div class="brand">
    <span class="uv-dot"></span>
    <div>
      <h1>ghostbytes <span class="accent">// UV-Light Proof Report</span></h1>
      <p class="subtitle">Offline binary ghost-data X-Ray. Inspect hidden bytes before you share.</p>
    </div>
  </div>
  <section class="kpis">
    <div class="kpi"><span class="kpi-label">Files Scanned</span><span class="kpi-val">{}</span></div>
    <div class="kpi"><span class="kpi-label">Ghost Files</span><span class="kpi-val kpi-warn">{}</span></div>
    <div class="kpi"><span class="kpi-label">Total Findings</span><span class="kpi-val kpi-uv">{}</span></div>
    <div class="kpi"><span class="kpi-label">Hidden Ghost Bytes</span><span class="kpi-val kpi-danger">{}</span></div>
    <div class="kpi"><span class="kpi-label">Scan Time</span><span class="kpi-val">{} ms</span></div>
  </section>
  <section class="controls">
    <div class="pills" role="group" aria-label="Filter by severity">
      <button class="pill active" data-filter="ALL">All ({})</button>
      <button class="pill pill-high" data-filter="HIGH">HIGH ({})</button>
      <button class="pill pill-med" data-filter="MED">MED ({})</button>
      <button class="pill pill-low" data-filter="LOW">LOW ({})</button>
      <button class="pill pill-info" data-filter="INFO">INFO ({})</button>
    </div>
    <input id="searchBox" class="search" type="search" placeholder="Filter by file, finding code, or leaked string..." aria-label="Search findings">
  </section>
</header>
<main class="container" id="reportList">
"#,
        summary.files_scanned,
        summary.files_with_findings,
        summary.total_findings,
        html_escape(&format_bytes(summary.total_ghost_bytes)),
        summary.elapsed_ms,
        summary.total_findings,
        high_count,
        med_count,
        low_count,
        info_count,
    );

    if summary.reports.is_empty() {
        out.push_str("<div class=\"empty\">No files were scanned.</div>\n");
    } else {
        for report in &summary.reports {
            render_html_file_card(&mut out, report);
        }
    }

    out.push_str("<div id=\"noMatches\" class=\"empty\" style=\"display:none\">No files match the active filter.</div>\n");
    out.push_str("</main>\n");
    out.push_str(HTML_FOOT);
    out
}

fn render_html_file_card(out: &mut String, report: &FileReport) {
    let full_path = report.path.display().to_string();
    let short_name = display_name(report);
    let max_sev_str =
        report
            .max_severity()
            .map(Severity::as_str)
            .unwrap_or(if report.error.is_some() {
                "ERR"
            } else {
                "CLEAN"
            });
    let sev_class = max_sev_str.to_ascii_lowercase();

    let mut search_haystack = format!(
        "{} {} {}",
        full_path.to_ascii_lowercase(),
        report.kind.as_str().to_ascii_lowercase(),
        max_sev_str.to_ascii_lowercase()
    );
    for f in &report.findings {
        search_haystack.push(' ');
        search_haystack.push_str(&f.code.to_ascii_lowercase());
        search_haystack.push(' ');
        search_haystack.push_str(&f.summary.to_ascii_lowercase());
        if let Some(Evidence::Snippets(items)) = &f.evidence {
            for s in items {
                search_haystack.push(' ');
                search_haystack.push_str(&s.to_ascii_lowercase());
            }
        }
    }

    let _ = write!(
        out,
        r#"<article class="card" data-max-sev="{}" data-search="{}">
  <div class="card-head">
    <div class="file-meta">
      <span class="sev-badge sev-{}">{}</span>
      <span class="kind-badge">{}</span>
      <div class="file-names">
        <strong class="file-short">{}</strong>
        <span class="file-path" title="{}">{}</span>
      </div>
    </div>
    <div class="file-stats">
      <span class="stat">Size: {}</span>
      <span class="stat stat-ghost">Ghost: {}</span>
    </div>
  </div>
  <div class="card-body">
"#,
        html_escape(max_sev_str),
        html_escape(&search_haystack),
        sev_class,
        html_escape(max_sev_str),
        html_escape(report.kind.as_str()),
        html_escape(&short_name),
        html_escape(&full_path),
        html_escape(&full_path),
        html_escape(&format_bytes(report.file_size)),
        html_escape(&format_bytes(report.total_ghost_bytes())),
    );

    if let Some(err) = &report.error {
        let _ = writeln!(
            out,
            "    <div class=\"banner banner-err\">Read error: {}</div>",
            html_escape(err)
        );
    } else if report.findings.is_empty() {
        out.push_str(
            "    <div class=\"banner banner-clean\">No hidden ghost data detected.</div>\n",
        );
    } else {
        for finding in &report.findings {
            render_html_finding(out, finding);
        }
    }

    out.push_str("  </div>\n</article>\n");
}

fn render_html_finding(out: &mut String, f: &Finding) {
    let sev = f.severity.as_str();
    let sev_lc = sev.to_ascii_lowercase();
    let rem_pill = if f.scrubbable {
        format!(
            "<span class=\"rem-pill rem-scrub\">Lossless --scrub ready</span> <span class=\"rem-text\">{}</span>",
            html_escape(&f.remediation)
        )
    } else {
        format!(
            "<span class=\"rem-pill rem-cmd\">{}</span>",
            html_escape(&f.remediation)
        )
    };

    let _ = write!(
        out,
        r#"    <div class="finding" data-sev="{}">
      <div class="finding-top">
        <div class="finding-id">
          <span class="sev-badge sev-{}">{}</span>
          <code class="code-pill">{}</code>
          <span class="bytes-pill">{} ghost</span>
        </div>
        <div class="finding-rem">{}</div>
      </div>
      <p class="finding-summary">{}</p>
"#,
        sev,
        sev_lc,
        sev,
        html_escape(f.code),
        html_escape(&format_bytes(f.ghost_bytes)),
        rem_pill,
        html_escape(&f.summary),
    );

    if let Some(ev) = &f.evidence {
        render_html_evidence(out, ev);
    }

    out.push_str("    </div>\n");
}

fn render_html_evidence(out: &mut String, ev: &Evidence) {
    match ev {
        Evidence::JpegThumbnail {
            main_dims,
            thumb_dims,
            main_jpeg,
            thumb_jpeg,
        } => {
            let main_b64 = base64_encode(main_jpeg);
            let thumb_b64 = base64_encode(thumb_jpeg);
            let main_pix = is_small_dims(*main_dims);
            let thumb_pix = is_small_dims(*thumb_dims);

            out.push_str("      <div class=\"uv-compare\">\n");
            if let Some(callout) = aspect_mismatch_callout(*main_dims, *thumb_dims) {
                let _ = writeln!(
                    out,
                    "        <div class=\"mismatch-callout\">{}</div>",
                    html_escape(&callout)
                );
            }
            out.push_str("        <div class=\"uv-grid\">\n");
            let _ = write!(
                out,
                r#"          <figure class="uv-pane">
            <figcaption><span>Main Shared File</span><code>{}</code></figcaption>
            <div class="img-stage"><img class="uv-img{}" src="data:image/jpeg;base64,{}" alt="Main shared JPEG"></div>
          </figure>
          <figure class="uv-pane uv-pane-leak">
            <figcaption><span>Leaked Embedded EXIF Thumbnail</span><code>{}</code></figcaption>
            <div class="img-stage"><img class="uv-img{}" src="data:image/jpeg;base64,{}" alt="Leaked embedded EXIF thumbnail"></div>
          </figure>
"#,
                html_escape(&format_dims(*main_dims)),
                if main_pix { " pixelated" } else { "" },
                main_b64,
                html_escape(&format_dims(*thumb_dims)),
                if thumb_pix { " pixelated" } else { "" },
                thumb_b64,
            );
            out.push_str("        </div>\n      </div>\n");
        }
        Evidence::Snippets(items) => {
            out.push_str("      <div class=\"code-panel\">\n        <div class=\"panel-title\">Carved / Leaked Strings</div>\n        <pre>");
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push('\n');
                }
                let _ = write!(out, "[{:02}] {}", idx + 1, html_escape(item));
            }
            out.push_str("</pre>\n      </div>\n");
        }
        Evidence::ByteTail {
            offset,
            length,
            ascii_preview,
            hex_preview,
        } => {
            let _ = write!(
                out,
                r#"      <div class="code-panel">
        <div class="panel-title">Trailing Ghost Bytes (offset 0x{:X}, {} bytes)</div>
        <pre>ASCII: {}
HEX:   {}</pre>
      </div>
"#,
                offset,
                length,
                html_escape(ascii_preview),
                html_escape(hex_preview),
            );
        }
    }
}

fn is_small_dims(dims: Option<(u16, u16)>) -> bool {
    matches!(dims, Some((w, h)) if w <= 64 && h <= 64)
}

fn aspect_mismatch_callout(
    main_dims: Option<(u16, u16)>,
    thumb_dims: Option<(u16, u16)>,
) -> Option<String> {
    let ((mw, mh), (tw, th)) = (main_dims?, thumb_dims?);
    if mh == 0 || th == 0 {
        return None;
    }
    let mr = f64::from(mw) / f64::from(mh);
    let tr = f64::from(tw) / f64::from(th);
    let rel_diff = (mr - tr).abs() / mr.max(tr);
    if rel_diff > 0.05 {
        Some(format!(
            "Aspect-ratio mismatch ({mw}x{mh} [{mr:.2}:1] vs {tw}x{th} [{tr:.2}:1]) -- embedded EXIF thumbnail likely reveals uncropped content!"
        ))
    } else {
        None
    }
}

fn severity_badge(report: &FileReport) -> &'static str {
    if report.error.is_some() {
        return "[ERR ]";
    }
    match report.max_severity() {
        Some(sev) => sev_bracket(sev),
        None => "[CLN ]",
    }
}

fn sev_bracket(sev: Severity) -> &'static str {
    match sev {
        Severity::High => "[HIGH]",
        Severity::Med => "[MED ]",
        Severity::Low => "[LOW ]",
        Severity::Info => "[INFO]",
    }
}

fn display_name(report: &FileReport) -> String {
    report
        .path
        .file_name()
        .and_then(|n| n.to_str())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| report.path.display().to_string())
}

fn format_dims(dims: Option<(u16, u16)>) -> String {
    match dims {
        Some((w, h)) => format!("{w}x{h}"),
        None => "unknown".to_string(),
    }
}

fn json_dims(dims: Option<(u16, u16)>) -> String {
    match dims {
        Some((w, h)) => format!("[{w}, {h}]"),
        None => "null".to_string(),
    }
}

fn format_bytes(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", (bytes as f64) / 1024.0)
    } else {
        format!("{:.2} MB", (bytes as f64) / (1024.0 * 1024.0))
    }
}

const HTML_HEAD: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ghostbytes // UV-Light Proof Report</title>
<style>
:root{
  --bg:#090d16;--panel:#111827;--panel2:#0d1320;--border:#1f2a40;
  --text:#e5edf7;--muted:#8b9bb4;--uv:#a78bfa;--uv-bg:rgba(139,92,246,.16);
  --cyan:#22d3ee;--high:#f87171;--high-bg:rgba(239,68,68,.16);
  --med:#fbbf24;--med-bg:rgba(245,158,11,.16);
  --low:#38bdf8;--low-bg:rgba(56,189,248,.16);
  --info:#94a3b8;--info-bg:rgba(148,163,184,.16);
  --clean:#4ade80;--clean-bg:rgba(34,197,94,.16);
}
*{box-sizing:border-box}
body{margin:0;background:radial-gradient(circle at top right,#1a1435 0%,var(--bg) 42%);color:var(--text);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;min-height:100vh}
.hero{max-width:1120px;margin:0 auto;padding:28px 20px 14px}
.brand{display:flex;align-items:center;gap:14px;margin-bottom:20px}
.uv-dot{width:14px;height:14px;border-radius:50%;background:var(--uv);box-shadow:0 0 18px 4px rgba(167,139,250,.75);flex:none}
h1{margin:0;font-size:24px;letter-spacing:-.02em}
.accent{color:var(--uv);font-weight:500}
.subtitle{margin:2px 0 0;color:var(--muted);font-size:13px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:18px}
.kpi{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:12px 14px;display:flex;flex-direction:column;gap:4px}
.kpi-label{font-size:11px;text-transform:uppercase;letter-spacing:.08em;color:var(--muted)}
.kpi-val{font-size:22px;font-weight:700;font-variant-numeric:tabular-nums}
.kpi-warn{color:var(--med)}.kpi-uv{color:var(--uv)}.kpi-danger{color:var(--high)}
.controls{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between;background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:10px 12px}
.pills{display:flex;flex-wrap:wrap;gap:6px}
.pill{background:var(--panel2);color:var(--muted);border:1px solid var(--border);border-radius:999px;padding:5px 12px;font-size:12px;font-weight:600;cursor:pointer}
.pill:hover{border-color:var(--uv);color:var(--text)}
.pill.active{background:var(--uv-bg);border-color:var(--uv);color:#fff}
.search{flex:1 1 260px;max-width:420px;background:var(--panel2);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:7px 12px;font-size:13px;outline:none}
.search:focus{border-color:var(--uv)}
.container{max-width:1120px;margin:0 auto;padding:8px 20px 48px;display:flex;flex-direction:column;gap:16px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:12px;overflow:hidden}
.card-head{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;padding:14px 16px;background:rgba(255,255,255,.02);border-bottom:1px solid var(--border)}
.file-meta{display:flex;align-items:center;gap:10px;min-width:0}
.file-names{display:flex;flex-direction:column;min-width:0}
.file-short{font-size:15px}
.file-path{font-size:12px;color:var(--muted);font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:520px}
.file-stats{display:flex;gap:8px;flex-wrap:wrap}
.stat{font-size:12px;color:var(--muted);background:var(--panel2);border:1px solid var(--border);border-radius:6px;padding:3px 8px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.stat-ghost{color:var(--uv);border-color:rgba(167,139,250,.35)}
.sev-badge,.kind-badge,.code-pill,.bytes-pill,.rem-pill{display:inline-block;border-radius:6px;padding:2px 8px;font-size:11px;font-weight:700;letter-spacing:.04em}
.sev-high,.sev-err{background:var(--high-bg);color:var(--high);border:1px solid rgba(248,113,113,.35)}
.sev-med{background:var(--med-bg);color:var(--med);border:1px solid rgba(251,191,36,.35)}
.sev-low{background:var(--low-bg);color:var(--low);border:1px solid rgba(56,189,248,.35)}
.sev-info{background:var(--info-bg);color:var(--info);border:1px solid rgba(148,163,184,.35)}
.sev-clean{background:var(--clean-bg);color:var(--clean);border:1px solid rgba(74,222,128,.35)}
.kind-badge{background:var(--panel2);color:var(--cyan);border:1px solid var(--border)}
.card-body{padding:14px 16px;display:flex;flex-direction:column;gap:12px}
.finding{background:var(--panel2);border:1px solid var(--border);border-radius:10px;padding:12px 14px}
.finding-top{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;margin-bottom:8px}
.finding-id,.finding-rem{display:flex;flex-wrap:wrap;align-items:center;gap:8px}
.code-pill{background:#182236;color:#e2e8f0;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.bytes-pill{background:var(--uv-bg);color:var(--uv)}
.rem-scrub{background:var(--clean-bg);color:var(--clean);border:1px solid rgba(74,222,128,.35)}
.rem-cmd{background:#182236;color:#cbd5e1;border:1px solid var(--border);font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-weight:500}
.rem-text{font-size:12px;color:var(--muted)}
.finding-summary{margin:0 0 10px;color:#d7e1ef}
.uv-compare{border:1px solid rgba(167,139,250,.4);border-radius:10px;background:rgba(139,92,246,.06);padding:12px}
.mismatch-callout{background:var(--high-bg);color:#fecaca;border:1px solid rgba(248,113,113,.4);border-radius:8px;padding:8px 10px;margin-bottom:10px;font-size:12px;font-weight:600}
.uv-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px}
.uv-pane{margin:0;background:var(--panel);border:1px solid var(--border);border-radius:8px;overflow:hidden}
.uv-pane-leak{border-color:rgba(248,113,113,.55);box-shadow:0 0 22px rgba(239,68,68,.14)}
.uv-pane figcaption{display:flex;justify-content:space-between;align-items:center;padding:8px 10px;font-size:12px;background:rgba(255,255,255,.02);border-bottom:1px solid var(--border)}
.img-stage{display:flex;align-items:center;justify-content:center;min-height:150px;padding:14px;background:repeating-conic-gradient(#161f33 0% 25%,#111827 0% 50%) 50%/16px 16px}
.uv-img{max-width:100%;max-height:220px;min-height:96px;border-radius:4px;border:1px solid rgba(255,255,255,.15);object-fit:contain}
.pixelated{image-rendering:pixelated;min-width:128px}
.code-panel{background:#070b12;border:1px solid var(--border);border-radius:8px;overflow:hidden}
.panel-title{padding:6px 10px;font-size:11px;text-transform:uppercase;letter-spacing:.07em;color:var(--muted);background:#0d1422;border-bottom:1px solid var(--border)}
.code-panel pre{margin:0;padding:10px 12px;font:12px/1.55 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:#cbd5e1;overflow-x:auto;white-space:pre-wrap;word-break:break-word}
.banner{padding:10px 12px;border-radius:8px;font-size:13px}
.banner-clean{background:var(--clean-bg);color:var(--clean)}
.banner-err{background:var(--high-bg);color:var(--high)}
.empty{text-align:center;color:var(--muted);padding:32px;background:var(--panel);border:1px dashed var(--border);border-radius:10px}
footer{max-width:1120px;margin:0 auto;padding:0 20px 32px;color:var(--muted);font-size:12px;text-align:center}
</style>
</head>
<body>
"#;

const HTML_FOOT: &str = r#"<footer>Generated locally by ghostbytes (zero network requests, offline UV-Light proof report).</footer>
<script>
(function(){
  var active="ALL";
  var pills=document.querySelectorAll(".pill");
  var search=document.getElementById("searchBox");
  var cards=document.querySelectorAll(".card");
  var noMatches=document.getElementById("noMatches");
  function apply(){
    var q=(search.value||"").trim().toLowerCase();
    var shown=0;
    cards.forEach(function(card){
      var findings=card.querySelectorAll(".finding");
      var text=card.getAttribute("data-search")||"";
      var textOk=!q||text.indexOf(q)!==-1;
      var cardOk=false;
      if(findings.length===0){
        cardOk=active==="ALL"&&textOk;
      }else{
        findings.forEach(function(f){
          var sev=f.getAttribute("data-sev");
          var sevOk=active==="ALL"||sev===active;
          f.style.display=sevOk?"":"none";
          if(sevOk){cardOk=true;}
        });
        cardOk=cardOk&&textOk;
      }
      card.style.display=cardOk?"":"none";
      if(cardOk){shown++;}
    });
    if(noMatches){noMatches.style.display=shown===0?"":"none";}
  }
  pills.forEach(function(p){
    p.addEventListener("click",function(){
      pills.forEach(function(x){x.classList.remove("active");});
      p.classList.add("active");
      active=p.getAttribute("data-filter")||"ALL";
      apply();
    });
  });
  if(search){search.addEventListener("input",apply);}
})();
</script>
</body>
</html>
"#;

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::types::FileKind;

    fn sample_summary() -> ScanSummary {
        ScanSummary {
            files_scanned: 2,
            files_with_findings: 1,
            total_findings: 3,
            total_ghost_bytes: 512,
            elapsed_ms: 4,
            reports: vec![
                FileReport {
                    path: PathBuf::from("dir/<script>alert(1)</script>.jpg"),
                    kind: FileKind::Jpeg,
                    file_size: 2048,
                    error: None,
                    findings: vec![
                        Finding {
                            code: "JPG_EXIF_THUMB",
                            severity: Severity::High,
                            summary: "Embedded <script>thumb</script> differs".to_string(),
                            ghost_bytes: 320,
                            remediation: "Run ghostbytes --scrub --out clean/".to_string(),
                            scrubbable: true,
                            evidence: Some(Evidence::JpegThumbnail {
                                main_dims: Some((16, 16)),
                                thumb_dims: Some((32, 16)),
                                main_jpeg: vec![0xFF, 0xD8, 0xFF, 0xD9],
                                thumb_jpeg: vec![0xFF, 0xD8, 0x00, 0xFF, 0xD9],
                            }),
                        },
                        Finding {
                            code: "PDF_INC_REV",
                            severity: Severity::Med,
                            summary: "Prior revision text \"quoted\"\nline2".to_string(),
                            ghost_bytes: 128,
                            remediation: "qpdf --linearize in.pdf out.pdf".to_string(),
                            scrubbable: false,
                            evidence: Some(Evidence::Snippets(vec![
                                "<img src=x onerror=alert(1)>".to_string(),
                            ])),
                        },
                        Finding {
                            code: "JPG_POST_EOI",
                            severity: Severity::Low,
                            summary: "Trailing bytes after EOI".to_string(),
                            ghost_bytes: 64,
                            remediation: "Run ghostbytes --scrub --out clean/".to_string(),
                            scrubbable: true,
                            evidence: Some(Evidence::ByteTail {
                                offset: 1984,
                                length: 64,
                                ascii_preview: "<script>tail</script>".to_string(),
                                hex_preview: "3C 73 63 72".to_string(),
                            }),
                        },
                    ],
                },
                FileReport {
                    path: PathBuf::from("clean.png"),
                    kind: FileKind::Png,
                    file_size: 512,
                    error: None,
                    findings: Vec::new(),
                },
            ],
        }
    }

    #[test]
    fn ascii_report_is_pure_ascii_and_contains_footer() {
        let summary = sample_summary();
        let text = render_ascii_table(&summary);
        assert!(text.is_ascii(), "ASCII report must be pure ASCII");
        assert!(text.contains("[HIGH]"));
        assert!(text.contains("[CLN ]"));
        assert!(text.contains("JPG_EXIF_THUMB"));
        assert!(text.contains("files scanned=2"));
        assert!(text.contains("files with ghost data=1"));
        assert!(text.contains("total ghost bytes=512"));
        assert!(text.contains("elapsed_ms=4"));
    }

    #[test]
    fn json_report_escapes_strings_and_has_valid_structure() {
        let summary = sample_summary();
        let json = render_json(&summary);
        assert!(json.starts_with("{\n"));
        assert!(json.trim_end().ends_with('}'));
        assert!(json.contains("\"files_scanned\": 2"));
        assert!(json.contains("\"total_ghost_bytes\": 512"));
        assert!(json.contains("\"type\": \"jpeg_thumbnail\""));
        assert!(json.contains("\"main_dims\": [16, 16]"));
        assert!(json.contains("\"thumb_dims\": [32, 16]"));
        assert!(json.contains("\\\"quoted\\\"\\nline2"));
        // Verify balanced structural braces/brackets outside JSON strings
        let mut in_str = false;
        let mut escaped = false;
        let mut braces = 0i32;
        let mut brackets = 0i32;
        for ch in json.chars() {
            if in_str {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    in_str = false;
                }
            } else {
                match ch {
                    '"' => in_str = true,
                    '{' => braces += 1,
                    '}' => braces -= 1,
                    '[' => brackets += 1,
                    ']' => brackets -= 1,
                    _ => {}
                }
                assert!(braces >= 0 && brackets >= 0);
            }
        }
        assert!(!in_str);
        assert_eq!(braces, 0);
        assert_eq!(brackets, 0);
    }

    #[test]
    fn html_report_escapes_script_payloads_and_renders_uv_compare() {
        let summary = sample_summary();
        let html = render_html(&summary);

        // Zero raw XSS payload leaks anywhere in rendered HTML
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(!html.contains("<script>thumb</script>"));
        assert!(!html.contains("<script>tail</script>"));
        assert!(!html.contains("<img src=x onerror=alert(1)>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));

        // Side-by-side UV-Light JPEG base64 comparison + aspect ratio callout + remediation pills
        assert!(html.contains("data:image/jpeg;base64,/9j/2Q=="));
        assert!(html.contains("Main Shared File"));
        assert!(html.contains("Leaked Embedded EXIF Thumbnail"));
        assert!(html.contains("Aspect-ratio mismatch"));
        assert!(html.contains("Lossless --scrub ready"));
        assert!(html.contains("qpdf --linearize in.pdf out.pdf"));
    }
}
