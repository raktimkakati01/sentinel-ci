//! Native security scanners. No external tools are required.
pub mod deps;
pub mod iac;
pub mod pipeline_lint;
pub mod sast;
pub mod sbom;
pub mod secrets;

use crate::model::Finding;
use std::path::{Path, PathBuf};

pub const KINDS: &[&str] = &["secrets", "sast", "deps", "iac", "pipeline", "sbom"];

const SKIP_DIRS: &[&str] = &[".git", "target", "node_modules", "vendor", ".venv", "dist", "build", ".sentinel"];
const MAX_FILE: u64 = 1_000_000;

/// A readable text file discovered under the scan root.
pub struct SourceFile {
    pub rel: String,
    pub path: PathBuf,
    pub text: String,
}

/// `.sentinelignore` at the scan root: one path prefix (e.g. `tests/fixtures/`) or `*.ext` suffix per line.
fn load_ignores(root: &Path) -> Vec<String> {
    std::fs::read_to_string(root.join(".sentinelignore"))
        .map(|t| t.lines().map(|l| l.trim().trim_start_matches("./").to_string()).filter(|l| !l.is_empty() && !l.starts_with('#')).collect())
        .unwrap_or_default()
}

fn ignored(rel: &str, ig: &[String]) -> bool {
    ig.iter().any(|p| match p.strip_prefix('*') {
        Some(suffix) => rel.ends_with(suffix),
        None => rel == p.trim_end_matches('/') || rel.starts_with(&format!("{}/", p.trim_end_matches('/'))),
    })
}

pub fn collect_files(root: &Path) -> Vec<SourceFile> {
    let mut out = vec![];
    let root = match root.canonicalize() {
        Ok(r) => r,
        Err(_) => return out,
    };
    let ig = load_ignores(&root);
    for e in walkdir::WalkDir::new(&root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            !(e.file_type().is_dir() && SKIP_DIRS.contains(&e.file_name().to_string_lossy().as_ref()))
        })
        .flatten()
    {
        if !e.file_type().is_file() {
            continue;
        }
        let Ok(md) = e.metadata() else { continue };
        if md.len() > MAX_FILE {
            continue;
        }
        let Ok(bytes) = std::fs::read(e.path()) else { continue };
        if bytes.contains(&0) {
            continue; // binary
        }
        let Ok(text) = String::from_utf8(bytes) else { continue };
        let rel = e.path().strip_prefix(&root).unwrap_or(e.path()).to_string_lossy().to_string();
        if ignored(&rel, &ig) {
            continue;
        }
        out.push(SourceFile { rel, path: e.path().to_path_buf(), text });
    }
    out.sort_by(|a, b| a.rel.cmp(&b.rel));
    out
}

pub fn run_scan(kind: &str, root: &Path) -> Result<Vec<Finding>, String> {
    let files = collect_files(root);
    let mut f = match kind {
        "secrets" => secrets::scan(&files),
        "sast" => sast::scan(&files),
        "deps" => deps::scan(&files),
        "iac" => iac::scan(&files),
        "pipeline" => pipeline_lint::scan(&files),
        "sbom" => vec![],
        other => return Err(format!("unknown scanner {other}")),
    };
    f.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.file.cmp(&b.file)).then(a.line.cmp(&b.line)));
    Ok(crate::model::dedupe(f))
}

/// True when the line (or the line above) carries a suppression marker.
pub fn suppressed(lines: &[&str], idx: usize) -> bool {
    lines[idx].contains("sentinel:ignore") || (idx > 0 && lines[idx - 1].contains("sentinel:ignore"))
}

/// Redact: keep first 4 chars, mask the rest.
pub fn redact(s: &str) -> String {
    let s = s.trim();
    let keep: String = s.chars().take(4).collect();
    format!("{keep}{}", "*".repeat(s.chars().count().saturating_sub(4).min(12)))
}

pub fn snippet(line: &str) -> String {
    let t = line.trim();
    if t.chars().count() > 120 {
        format!("{}…", t.chars().take(120).collect::<String>())
    } else {
        t.to_string()
    }
}
