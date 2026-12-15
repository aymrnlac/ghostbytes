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
        r#"<header class="masthead">
  <div class="masthead-top">
    <h1>ghostbytes</h1>
    <p class="deck">Offline binary ghost-data report. Inspect hidden bytes before sharing.</p>
  </div>
  <dl class="ledger" aria-label="Scan summary">
    <div class="ledger-item"><dt>Files scanned</dt><dd>{}</dd></div>
    <div class="ledger-item"><dt>Files with leaks</dt><dd class="val-med">{}</dd></div>
    <div class="ledger-item"><dt>Findings</dt><dd>{}</dd></div>
    <div class="ledger-item"><dt>Hidden ghost bytes</dt><dd class="val-high">{}</dd></div>
    <div class="ledger-item"><dt>Scan time</dt><dd>{} ms</dd></div>
  </dl>
  <div class="toolbar">
    <div class="filters" role="group" aria-label="Filter by severity">
      <button type="button" class="filter-btn" data-filter="ALL" aria-pressed="true">All ({})</button>
      <button type="button" class="filter-btn" data-filter="HIGH" aria-pressed="false"{}>High ({})</button>
      <button type="button" class="filter-btn" data-filter="MED" aria-pressed="false"{}>Med ({})</button>
      <button type="button" class="filter-btn" data-filter="LOW" aria-pressed="false"{}>Low ({})</button>
      <button type="button" class="filter-btn" data-filter="INFO" aria-pressed="false"{}>Info ({})</button>
    </div>
    <div class="search-wrap">
      <label class="search-label" for="searchBox">Filter</label>
      <input id="searchBox" class="search" type="search" placeholder="File, code, or carved text">
    </div>
  </div>
  <p id="filterStatus" class="filter-status" role="status" aria-live="polite">Showing {} of {} files ({} findings).</p>
</header>
<main class="container" id="reportList">
"#,
        summary.files_scanned,
        summary.files_with_findings,
        summary.total_findings,
        html_escape(&format_bytes(summary.total_ghost_bytes)),
        summary.elapsed_ms,
        summary.total_findings,
        if high_count == 0 { " disabled" } else { "" },
        high_count,
        if med_count == 0 { " disabled" } else { "" },
        med_count,
        if low_count == 0 { " disabled" } else { "" },
        low_count,
        if info_count == 0 { " disabled" } else { "" },
        info_count,
        summary.reports.len(),
        summary.reports.len(),
        summary.total_findings,
    );

    if summary.reports.is_empty() {
        out.push_str("<p class=\"empty\">No files were scanned.</p>\n");
    } else {
        for report in &summary.reports {
            render_html_file_card(&mut out, report);
        }
    }

    out.push_str(
        "<p id=\"noMatches\" class=\"empty\" hidden>No files match the active filter.</p>\n",
    );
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
        r#"<article class="file-section" data-max-sev="{}" data-search="{}" data-total-ghost="{}">
  <header class="file-head">
    <div class="file-title-row">
      <span class="sev-tag sev-{}">{}</span>
      <span class="kind-tag">{}</span>
      <h2 class="file-short">{}</h2>
    </div>
    <div class="file-meta-row">
      <code class="file-path">{}</code>
      <span class="file-figures">Size {} / Ghost <strong class="ghost-total">{}</strong></span>
    </div>
  </header>
  <div class="file-body">
"#,
        html_escape(max_sev_str),
        html_escape(&search_haystack),
        report.total_ghost_bytes(),
        sev_class,
        html_escape(max_sev_str),
        html_escape(report.kind.as_str()),
        html_escape(&short_name),
        html_escape(&full_path),
        html_escape(&format_bytes(report.file_size)),
        html_escape(&format_bytes(report.total_ghost_bytes())),
    );

    if let Some(err) = &report.error {
        let _ = writeln!(
            out,
            "    <p class=\"notice notice-err\">Read error: {}</p>",
            html_escape(err)
        );
    } else if report.findings.is_empty() {
        out.push_str("    <p class=\"notice notice-clean\">No hidden ghost data detected.</p>\n");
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
    let rem_html = if f.scrubbable {
        format!(
            "<span class=\"rem-ready\">Lossless --scrub ready</span> <span class=\"rem-detail\">{}</span>",
            html_escape(&f.remediation)
        )
    } else {
        format!(
            "<code class=\"rem-cmd\">{}</code>",
            html_escape(&f.remediation)
        )
    };

    let _ = write!(
        out,
        r#"    <section class="finding" data-sev="{}" data-ghost="{}">
      <div class="finding-head">
        <div class="finding-id">
          <span class="sev-tag sev-{}">{}</span>
          <code class="finding-code">{}</code>
        </div>
        <span class="finding-bytes">{} ghost</span>
      </div>
      <p class="finding-summary">{}</p>
      <p class="finding-rem">{}</p>
"#,
        sev,
        f.ghost_bytes,
        sev_lc,
        sev,
        html_escape(f.code),
        html_escape(&format_bytes(f.ghost_bytes)),
        html_escape(&f.summary),
        rem_html,
    );

    if let Some(ev) = &f.evidence {
        render_html_evidence(out, ev);
    }

    out.push_str("    </section>\n");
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
            let main_wh = img_size_attrs(*main_dims);
            let thumb_wh = img_size_attrs(*thumb_dims);

            out.push_str("      <div class=\"contact-sheet\">\n");
            if let Some(callout) = aspect_mismatch_callout(*main_dims, *thumb_dims) {
                let _ = writeln!(
                    out,
                    "        <p class=\"mismatch-note\">{}</p>",
                    html_escape(&callout)
                );
            }
            out.push_str("        <div class=\"sheet-grid\">\n");
            let _ = write!(
                out,
                r#"          <figure class="sheet-frame">
            <figcaption><span>Main Shared File</span><code>{}</code></figcaption>
            <div class="img-stage"><img class="uv-img{}" src="data:image/jpeg;base64,{}"{} alt="Main shared JPEG ({})"></div>
          </figure>
          <figure class="sheet-frame sheet-frame-leak">
            <figcaption><span>Leaked Embedded EXIF Thumbnail</span><code>{}</code></figcaption>
            <div class="img-stage"><img class="uv-img{}" src="data:image/jpeg;base64,{}"{} alt="Leaked embedded EXIF thumbnail ({})"></div>
          </figure>
"#,
                html_escape(&format_dims(*main_dims)),
                if main_pix { " pixelated" } else { "" },
                main_b64,
                main_wh,
                html_escape(&format_dims(*main_dims)),
                html_escape(&format_dims(*thumb_dims)),
                if thumb_pix { " pixelated" } else { "" },
                thumb_b64,
                thumb_wh,
                html_escape(&format_dims(*thumb_dims)),
            );
            out.push_str("        </div>\n      </div>\n");
        }
        Evidence::Snippets(items) => {
            out.push_str("      <div class=\"evidence-dump\">\n        <div class=\"dump-label\">Carved strings</div>\n        <pre>");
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
                r#"      <div class="evidence-dump">
        <div class="dump-label">Trailing bytes at offset 0x{:X} ({} bytes)</div>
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

fn img_size_attrs(dims: Option<(u16, u16)>) -> String {
    match dims {
        Some((w, h)) if w > 0 && h > 0 => format!(" width=\"{w}\" height=\"{h}\""),
        _ => String::new(),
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
            "Aspect-ratio mismatch ({mw}x{mh} [{mr:.2}:1] vs {tw}x{th} [{tr:.2}:1]): embedded EXIF thumbnail likely preserves cropped-out pixels."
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
<title>ghostbytes forensic report</title>
<style>
:root{
  color-scheme:light dark;
  --bg:#f6f4ef;--surface:#fbfaf7;--inset:#efece4;--rule:#d8d2c5;--rule-strong:#8f8776;
  --ink:#171614;--ink-muted:#575248;--focus:#171614;
  --high:#b42318;--high-tint:#fdebeb;
  --med:#92400e;--med-tint:#fef3c7;
  --low:#1d4ed8;--low-tint:#eff6ff;
  --info:#4b5563;--info-tint:#f3f4f6;
  --clean:#166534;--clean-tint:#ecfdf5;
  --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  --sans:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
  --r:3px;
}
@media(prefers-color-scheme:dark){
  :root{
    --bg:#111210;--surface:#171815;--inset:#0c0d0b;--rule:#2b2d27;--rule-strong:#595d50;
    --ink:#ecebe4;--ink-muted:#a4a296;--focus:#ecebe4;
    --high:#f87171;--high-tint:#2b1414;
    --med:#fbbf24;--med-tint:#281f0b;
    --low:#60a5fa;--low-tint:#132033;
    --info:#b4b8b0;--info-tint:#1d1f1b;
    --clean:#4ade80;--clean-tint:#112418;
  }
}
*{box-sizing:border-box}
::selection{background:var(--ink);color:var(--bg)}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 var(--sans);accent-color:var(--ink)}
a,button,input{font:inherit;color:inherit}
:focus-visible{outline:2px solid var(--focus);outline-offset:2px}
.masthead,.container,footer{max-width:960px;margin:0 auto;padding-inline:20px}
.masthead{padding-top:24px;padding-bottom:12px}
.masthead-top{margin-bottom:16px}
h1{margin:0;font:700 22px/1.2 var(--mono);letter-spacing:-0.01em}
.deck{margin:4px 0 0;color:var(--ink-muted);font-size:14px}
.ledger{display:flex;flex-wrap:wrap;gap:12px 24px;margin:0 0 16px;padding:12px 0;border-top:1px solid var(--rule-strong);border-bottom:1px solid var(--rule)}
.ledger-item{display:flex;flex-direction:column;gap:2px;min-width:110px}
.ledger-item dt{font-size:12px;color:var(--ink-muted)}
.ledger-item dd{margin:0;font:700 18px/1.2 var(--mono);font-variant-numeric:tabular-nums}
.val-high{color:var(--high)}.val-med{color:var(--med)}
.toolbar{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between;padding-bottom:12px;border-bottom:1px solid var(--rule)}
.filters{display:flex;flex-wrap:wrap;gap:6px}
.filter-btn{min-height:36px;padding:6px 12px;border:1px solid var(--rule-strong);border-radius:var(--r);background:var(--surface);color:var(--ink);font:600 13px/1.2 var(--mono);font-variant-numeric:tabular-nums;cursor:pointer}
.filter-btn:hover:not(:disabled):not([aria-pressed="true"]){background:var(--inset)}
.filter-btn[aria-pressed="true"]{background:var(--ink);color:var(--bg);border-color:var(--ink)}
.filter-btn:disabled{opacity:0.42;cursor:not-allowed}
.search-wrap{display:flex;align-items:center;gap:8px;flex:1 1 240px;max-width:360px}
.search-label{font-size:13px;color:var(--ink-muted);white-space:nowrap}
.search{width:100%;min-height:36px;padding:6px 10px;border:1px solid var(--rule-strong);border-radius:var(--r);background:var(--surface);color:var(--ink);font-size:16px}
.filter-status{margin:10px 0 0;font:13px/1.4 var(--mono);color:var(--ink-muted);font-variant-numeric:tabular-nums}
.container{padding-top:8px;padding-bottom:40px}
.file-section{border-top:2px solid var(--rule-strong);padding:18px 0 24px}
.file-head{margin-bottom:12px}
.file-title-row{display:flex;flex-wrap:wrap;align-items:baseline;gap:8px}
.file-short{margin:0;font:700 17px/1.3 var(--mono);overflow-wrap:anywhere}
.file-meta-row{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:baseline;gap:6px 16px;margin-top:4px;font-size:13px;color:var(--ink-muted)}
.file-path{font-family:var(--mono);font-size:12px;color:var(--ink-muted);overflow-wrap:anywhere;word-break:break-word}
.file-figures{font-family:var(--mono);font-size:12px;font-variant-numeric:tabular-nums;white-space:nowrap}
.ghost-total{color:var(--ink)}
.sev-tag{display:inline-block;padding:1px 6px;border-radius:var(--r);font:700 12px/1.4 var(--mono)}
.sev-high,.sev-err{background:var(--high-tint);color:var(--high)}
.sev-med{background:var(--med-tint);color:var(--med)}
.sev-low{background:var(--low-tint);color:var(--low)}
.sev-info{background:var(--info-tint);color:var(--info)}
.sev-clean{background:var(--clean-tint);color:var(--clean)}
.kind-tag{font:600 12px/1.4 var(--mono);color:var(--ink-muted)}
.file-body{display:flex;flex-direction:column}
.finding{border-top:1px solid var(--rule);padding:14px 0}
.finding-head{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:baseline;gap:8px;margin-bottom:6px}
.finding-id{display:flex;flex-wrap:wrap;align-items:baseline;gap:8px}
.finding-code{font:700 13px/1.3 var(--mono)}
.finding-bytes{font:600 13px/1.3 var(--mono);color:var(--ink-muted);font-variant-numeric:tabular-nums}
.finding-summary{margin:0 0 6px}
.finding-rem{margin:0 0 10px;font-size:13px;color:var(--ink-muted);display:flex;flex-wrap:wrap;align-items:baseline;gap:8px}
.rem-ready{display:inline-block;padding:1px 6px;border-radius:var(--r);background:var(--clean-tint);color:var(--clean);font:600 12px/1.4 var(--mono)}
.rem-cmd{font-family:var(--mono);font-size:12px;padding:2px 6px;border-radius:var(--r);background:var(--inset);color:var(--ink);overflow-wrap:anywhere}
.contact-sheet{margin-top:8px;padding:12px;background:var(--surface);border:1px solid var(--rule-strong);border-radius:var(--r)}
.mismatch-note{margin:0 0 10px;padding:8px 10px;border-left:3px solid var(--high);background:var(--high-tint);color:var(--high);font-size:13px;font-weight:600}
.sheet-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:16px}
.sheet-frame{margin:0;border:1px solid var(--rule);border-radius:var(--r);background:var(--bg)}
.sheet-frame-leak{border-color:var(--high)}
.sheet-frame figcaption{display:flex;justify-content:space-between;align-items:baseline;gap:8px;padding:8px 10px;border-bottom:1px solid var(--rule);font-size:13px}
.sheet-frame figcaption code{font-family:var(--mono);font-size:12px;color:var(--ink-muted)}
.img-stage{position:relative;display:flex;align-items:center;justify-content:center;min-height:140px;padding:18px;background:var(--inset)}
.img-stage::before,.img-stage::after{content:"";position:absolute;width:10px;height:10px;border-color:var(--rule-strong);border-style:solid;pointer-events:none}
.img-stage::before{top:6px;left:6px;border-width:1px 0 0 1px}
.img-stage::after{right:6px;bottom:6px;border-width:0 1px 1px 0}
.sheet-frame-leak .img-stage::before,.sheet-frame-leak .img-stage::after{border-color:var(--high)}
.uv-img{display:block;max-width:100%;height:auto;max-height:220px;border:1px solid var(--rule-strong);border-radius:var(--r);object-fit:contain}
.pixelated{image-rendering:pixelated;min-width:128px;min-height:64px}
.evidence-dump{margin-top:8px;border:1px solid var(--rule);border-radius:var(--r);background:var(--inset)}
.dump-label{padding:6px 10px;border-bottom:1px solid var(--rule);font:600 12px/1.3 var(--mono);color:var(--ink-muted)}
.evidence-dump pre{margin:0;padding:10px 12px;font:13px/1.5 var(--mono);color:var(--ink);overflow-x:auto;white-space:pre-wrap;word-break:break-word}
.notice{margin:8px 0 0;padding:8px 10px;border-radius:var(--r);font-size:14px}
.notice-clean{background:var(--clean-tint);color:var(--clean)}
.notice-err{background:var(--high-tint);color:var(--high)}
.empty{margin:16px 0;padding:24px 0;border-top:1px solid var(--rule);color:var(--ink-muted);font-family:var(--mono);font-size:13px}
footer{padding-top:12px;padding-bottom:32px;border-top:1px solid var(--rule);color:var(--ink-muted);font:12px/1.5 var(--mono)}
@media(max-width:640px){
  .masthead,.container,footer{padding-inline:14px}
  .search-wrap{max-width:none;flex-basis:100%}
  .file-figures{white-space:normal}
}
@media(prefers-reduced-motion:reduce){
  *{scroll-behavior:auto!important;transition:none!important;animation:none!important}
}
</style>
</head>
<body>
"#;

const HTML_FOOT: &str = r##"<footer>Generated locally by ghostbytes. Zero network requests.</footer>
<script>
(function(){
  var active="ALL";
  var btns=document.querySelectorAll(".filter-btn");
  var search=document.getElementById("searchBox");
  var sections=document.querySelectorAll(".file-section");
  var noMatches=document.getElementById("noMatches");
  var statusEl=document.getElementById("filterStatus");
  var totalFiles=sections.length;
  function fmtBytes(n){
    if(n<1024){return n+" B";}
    if(n<1048576){return (n/1024).toFixed(1)+" KB";}
    return (n/1048576).toFixed(2)+" MB";
  }
  function readHash(){
    var raw=(window.location.hash||"").replace(/^#/,"");
    if(!raw){return;}
    var parts=raw.split("&");
    parts.forEach(function(part){
      var eq=part.indexOf("=");
      if(eq===-1){return;}
      var k=part.slice(0,eq);
      var v=decodeURIComponent(part.slice(eq+1));
      if(k==="sev"&&/^(ALL|HIGH|MED|LOW|INFO)$/.test(v)){active=v;}
      if(k==="q"&&search){search.value=v;}
    });
  }
  function writeHash(){
    var q=(search&&search.value||"").trim();
    var items=[];
    if(active!=="ALL"){items.push("sev="+encodeURIComponent(active));}
    if(q){items.push("q="+encodeURIComponent(q));}
    var next=items.length?("#"+items.join("&")):"";
    if(window.location.hash!==next&&window.history&&window.history.replaceState){
      window.history.replaceState(null,"",next||window.location.pathname+window.location.search);
    }
  }
  function syncButtons(){
    btns.forEach(function(b){
      var match=(b.getAttribute("data-filter")||"ALL")===active;
      b.setAttribute("aria-pressed",match?"true":"false");
    });
  }
  function apply(pushHash){
    var q=(search&&search.value||"").trim().toLowerCase();
    var shownFiles=0;
    var shownFindings=0;
    sections.forEach(function(sec){
      var findings=sec.querySelectorAll(".finding");
      var text=sec.getAttribute("data-search")||"";
      var textOk=!q||text.indexOf(q)!==-1;
      var secOk=false;
      var visibleGhost=0;
      var secFindings=0;
      if(findings.length===0){
        secOk=active==="ALL"&&textOk;
      }else{
        findings.forEach(function(f){
          var sev=f.getAttribute("data-sev");
          var sevOk=active==="ALL"||sev===active;
          f.hidden=!sevOk;
          if(sevOk){
            secOk=true;
            secFindings++;
            visibleGhost+=parseInt(f.getAttribute("data-ghost")||"0",10)||0;
          }
        });
        secOk=secOk&&textOk;
        if(secOk){shownFindings+=secFindings;}else{visibleGhost=0;}
      }
      sec.hidden=!secOk;
      var ghostEl=sec.querySelector(".ghost-total");
      if(ghostEl&&findings.length>0){
        ghostEl.textContent=fmtBytes(visibleGhost);
      }
      if(secOk){shownFiles++;}
    });
    if(noMatches){noMatches.hidden=shownFiles!==0;}
    if(statusEl){
      var filterDesc=active==="ALL"?"all severities":active;
      statusEl.textContent="Showing "+shownFiles+" of "+totalFiles+" files ("+shownFindings+" findings, filter: "+filterDesc+(q?(", query: \""+q+"\""):"")+").";
    }
    if(pushHash){writeHash();}
  }
  btns.forEach(function(b){
    b.addEventListener("click",function(){
      if(b.disabled){return;}
      active=b.getAttribute("data-filter")||"ALL";
      syncButtons();
      apply(true);
    });
  });
  if(search){search.addEventListener("input",function(){apply(true);});}
  window.addEventListener("hashchange",function(){active="ALL";if(search){search.value="";}readHash();syncButtons();apply(false);});
  readHash();
  syncButtons();
  apply(false);
})();
</script>
</body>
</html>
"##;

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

        // Side-by-side JPEG base64 comparison + aspect ratio callout + remediation hints
        assert!(html.contains("data:image/jpeg;base64,/9j/2Q=="));
        assert!(html.contains("Main Shared File"));
        assert!(html.contains("Leaked Embedded EXIF Thumbnail"));
        assert!(html.contains("Aspect-ratio mismatch"));
        assert!(html.contains("Lossless --scrub ready"));
        assert!(html.contains("qpdf --linearize in.pdf out.pdf"));

        // Accessibility and web-floor invariants
        assert!(html.contains("aria-pressed=\"true\""));
        assert!(html.contains("aria-live=\"polite\""));
        assert!(html.contains("color-scheme:light dark"));
        assert!(html.contains("prefers-reduced-motion:reduce"));
        assert!(html.contains("width=\"16\" height=\"16\""));
        assert!(!html.contains("outline:none"));
    }
}
