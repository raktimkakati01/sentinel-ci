use super::SourceFile;
use crate::model::{Finding, Severity};
use serde::Deserialize;

#[derive(Debug, Clone)]
pub struct Component {
    pub eco: &'static str,
    pub name: String,
    pub version: String,
    pub file: String,
}

#[derive(Debug, Deserialize, Clone)]
pub struct Advisory {
    pub id: String,
    pub eco: String,
    pub pkg: String,
    pub fixed: String,
    pub sev: String,
    pub summary: String,
}

pub fn advisories() -> Vec<Advisory> {
    // SENTINEL_ADVISORIES can point at a JSON file to replace the bundled snapshot.
    if let Ok(p) = std::env::var("SENTINEL_ADVISORIES")
        && let Ok(t) = std::fs::read_to_string(&p)
            && let Ok(v) = serde_json::from_str(&t) {
                return v;
            }
    serde_json::from_str(include_str!("../advisories.json")).unwrap_or_default()
}

fn ver_parts(v: &str) -> Vec<u64> {
    v.trim_start_matches(['v', '=', '^', '~'])
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .map(|s| s.parse().unwrap_or(0))
        .collect()
}

/// `a < b` using numeric segment comparison.
pub fn version_lt(a: &str, b: &str) -> bool {
    let (x, y) = (ver_parts(a), ver_parts(b));
    for i in 0..x.len().max(y.len()) {
        let (p, q) = (x.get(i).copied().unwrap_or(0), y.get(i).copied().unwrap_or(0));
        if p != q {
            return p < q;
        }
    }
    false
}

/// `fixed` is a comma list of patched versions (one per supported release line).
/// Vulnerable iff the version is below the first fix on its own-or-later minor line.
pub fn is_vulnerable(version: &str, fixed: &str) -> bool {
    let v = ver_parts(version);
    let key = |p: &[u64]| (p.first().copied().unwrap_or(0), p.get(1).copied().unwrap_or(0));
    let mut fixes: Vec<(Vec<u64>, &str)> = fixed.split(',').map(|f| (ver_parts(f.trim()), f.trim())).collect();
    fixes.sort_by(|a, b| a.0.cmp(&b.0));
    match fixes.iter().find(|(f, _)| key(f) >= key(&v)) {
        Some((_, f)) => version_lt(version, f),
        None => false,
    }
}

fn line_of(text: &str, needle: &str) -> u32 {
    text.lines().position(|l| l.contains(needle)).map(|i| i as u32 + 1).unwrap_or(1)
}

pub fn components(files: &[SourceFile]) -> Vec<Component> {
    let mut out = vec![];
    for f in files {
        let base = f.rel.rsplit('/').next().unwrap_or(&f.rel);
        match base {
            "Cargo.lock" => {
                let mut name = String::new();
                for l in f.text.lines() {
                    let l = l.trim();
                    if let Some(v) = l.strip_prefix("name = ") {
                        name = v.trim_matches('"').into();
                    } else if let Some(v) = l.strip_prefix("version = ") {
                        let ver: String = v.trim_matches('"').into();
                        if !name.is_empty() {
                            out.push(Component { eco: "cargo", name: name.clone(), version: ver, file: f.rel.clone() });
                            name.clear();
                        }
                    }
                }
            }
            "package-lock.json" => {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&f.text) {
                    if let Some(pk) = v.get("packages").and_then(|p| p.as_object()) {
                        for (k, val) in pk {
                            if let (Some(i), Some(ver)) = (k.rfind("node_modules/"), val.get("version").and_then(|x| x.as_str())) {
                                out.push(Component { eco: "npm", name: k[i + 13..].into(), version: ver.into(), file: f.rel.clone() });
                            }
                        }
                    } else if let Some(d) = v.get("dependencies").and_then(|p| p.as_object()) {
                        for (k, val) in d {
                            if let Some(ver) = val.get("version").and_then(|x| x.as_str()) {
                                out.push(Component { eco: "npm", name: k.clone(), version: ver.into(), file: f.rel.clone() });
                            }
                        }
                    }
                }
            }
            "package.json" => {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&f.text) {
                    for sect in ["dependencies", "devDependencies"] {
                        if let Some(d) = v.get(sect).and_then(|p| p.as_object()) {
                            for (k, val) in d {
                                if let Some(ver) = val.as_str()
                                    && ver.chars().any(|c| c.is_ascii_digit()) {
                                        out.push(Component { eco: "npm", name: k.clone(), version: ver.trim_start_matches(['^', '~', '=', 'v']).into(), file: f.rel.clone() });
                                    }
                            }
                        }
                    }
                }
            }
            n if n.starts_with("requirements") && n.ends_with(".txt") => {
                for l in f.text.lines() {
                    let l = l.split('#').next().unwrap_or("").trim();
                    if let Some((n, v)) = l.split_once("==") {
                        out.push(Component { eco: "pypi", name: n.trim().to_ascii_lowercase(), version: v.trim().into(), file: f.rel.clone() });
                    }
                }
            }
            "go.mod" => {
                for l in f.text.lines() {
                    let l = l.trim().trim_start_matches("require").trim();
                    let mut it = l.split_whitespace();
                    if let (Some(n), Some(v)) = (it.next(), it.next())
                        && v.starts_with('v') && n.contains('.') {
                            out.push(Component { eco: "go", name: n.into(), version: v.into(), file: f.rel.clone() });
                        }
                }
            }
            _ => {}
        }
    }
    // prefer lockfile resolution; dedupe identical tuples
    out.sort_by(|a, b| (a.eco, &a.name, &a.version, &a.file).cmp(&(b.eco, &b.name, &b.version, &b.file)));
    out.dedup_by(|a, b| a.eco == b.eco && a.name == b.name && a.version == b.version);
    out
}

pub fn scan(files: &[SourceFile]) -> Vec<Finding> {
    let adv = advisories();
    let comps = components(files);
    let mut out = vec![];
    for c in &comps {
        for a in adv.iter().filter(|a| a.eco == c.eco && a.pkg == c.name) {
            if is_vulnerable(&c.version, &a.fixed) {
                let text = files.iter().find(|f| f.rel == c.file).map(|f| f.text.as_str()).unwrap_or("");
                out.push(Finding {
                    scanner: "deps".into(),
                    rule_id: a.id.clone(),
                    title: format!("{} {} is vulnerable: {}", c.name, c.version, a.summary),
                    severity: Severity::parse(&a.sev).unwrap_or(Severity::Medium),
                    file: c.file.clone(),
                    line: line_of(text, &c.name),
                    evidence: format!("{}@{} (fixed in {})", c.name, c.version, a.fixed),
                    remediation: format!("Upgrade {} to >= {}.", c.name, a.fixed),
                    confidence: 0.9,
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compares_versions() {
        assert!(version_lt("4.17.11", "4.17.12"));
        assert!(!version_lt("4.17.21", "4.17.21"));
        assert!(version_lt("1.9.0", "1.10.0"));
        assert!(version_lt("v0.3.0", "0.7.0"));
        assert!(!version_lt("2.0.0", "1.99.99"));
        assert!(is_vulnerable("2.3.0", "2.2.5,2.3.2"));
        assert!(is_vulnerable("2.2.4", "2.2.5,2.3.2"));
        assert!(!is_vulnerable("2.2.5", "2.2.5,2.3.2"));
        assert!(!is_vulnerable("2.4.0", "2.2.5,2.3.2"));
        assert!(is_vulnerable("1.0.0", "2.2.5,2.3.2"));
    }
}
