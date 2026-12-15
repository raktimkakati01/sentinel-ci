use super::{redact, suppressed, SourceFile};
use crate::model::{Finding, Severity};
use regex::Regex;
use std::sync::OnceLock;

struct Rule {
    id: &'static str,
    title: &'static str,
    sev: Severity,
    re: Regex,
}

fn rules() -> &'static Vec<Rule> {
    static R: OnceLock<Vec<Rule>> = OnceLock::new();
    R.get_or_init(|| {
        let d = |id, title, sev, p: &str| Rule { id, title, sev, re: Regex::new(p).unwrap() };
        vec![
            d("SEC001", "AWS access key id", Severity::Critical, r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
            d("SEC002", "Private key block", Severity::Critical, r"-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
            d("SEC003", "GitHub token", Severity::Critical, r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
            d("SEC004", "Slack token", Severity::High, r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
            d("SEC005", "Stripe live key", Severity::Critical, r"\b[sr]k_live_[A-Za-z0-9]{16,}\b"),
            d("SEC006", "JSON Web Token", Severity::Medium, r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
            d("SEC007", "Google API key", Severity::High, r"\bAIza[0-9A-Za-z_-]{35}\b"),
            d("SEC008", "Database URL with password", Severity::High, r"\b(postgres|postgresql|mysql|mongodb|redis)://[^\s:/@]+:[^\s@]{3,}@"),
        ]
    })
}

fn generic() -> &'static Regex {
    static G: OnceLock<Regex> = OnceLock::new();
    G.get_or_init(|| {
        Regex::new(r#"(?i)(password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)[\w-]*\s*[:=]\s*["']([^"'\s]{8,})["']"#).unwrap()
    })
}

pub fn entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = std::collections::HashMap::new();
    for c in s.chars() {
        *counts.entry(c).or_insert(0usize) += 1;
    }
    let n = s.chars().count() as f64;
    counts.values().map(|&c| { let p = c as f64 / n; -p * p.log2() }).sum()
}

fn is_placeholder(v: &str) -> bool {
    let l = v.to_ascii_lowercase();
    ["example", "changeme", "placeholder", "your_", "your-", "xxxx", "<", "${", "{{", "dummy", "test", "todo", "redacted", "***"]
        .iter()
        .any(|p| l.contains(p))
}

pub fn scan(files: &[SourceFile]) -> Vec<Finding> {
    let mut out = vec![];
    for f in files {
        let lines: Vec<&str> = f.text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            if suppressed(&lines, i) {
                continue;
            }
            let mut hit = false;
            for r in rules() {
                if let Some(m) = r.re.find(line) {
                    // AWS example key from docs is a known placeholder
                    if m.as_str().contains("EXAMPLE") {
                        continue;
                    }
                    hit = true;
                    out.push(Finding {
                        scanner: "secrets".into(),
                        rule_id: r.id.into(),
                        title: r.title.into(),
                        severity: r.sev,
                        file: f.rel.clone(),
                        line: i as u32 + 1,
                        evidence: format!("…{}", redact(m.as_str())),
                        remediation: "Revoke the credential, rotate it, and load it from the secret store / environment instead of source control.".into(),
                        confidence: 0.95,
                    });
                }
            }
            if hit {
                continue;
            }
            if let Some(c) = generic().captures(line) {
                let val = &c[2];
                if is_placeholder(val) {
                    continue;
                }
                let ent = entropy(val);
                if ent >= 3.0 {
                    out.push(Finding {
                        scanner: "secrets".into(),
                        rule_id: "SEC100".into(),
                        title: "Hard-coded credential (high entropy)".into(),
                        severity: Severity::High,
                        file: f.rel.clone(),
                        line: i as u32 + 1,
                        evidence: format!("{} = {}", &c[1], redact(val)),
                        remediation: "Move the value to a secret manager and inject it at runtime.".into(),
                        confidence: (0.5 + (ent as f32 - 3.0) * 0.15).min(0.9),
                    });
                }
            }
        }
    }
    out
}
