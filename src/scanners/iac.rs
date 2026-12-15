use super::{snippet, suppressed, SourceFile};
use crate::model::{Finding, Severity};

fn f(file: &str, line: usize, id: &str, title: &str, sev: Severity, ev: &str, fix: &str) -> Finding {
    Finding {
        scanner: "iac".into(),
        rule_id: id.into(),
        title: title.into(),
        severity: sev,
        file: file.into(),
        line: line as u32,
        evidence: snippet(ev),
        remediation: fix.into(),
        confidence: 0.85,
    }
}

pub fn scan(files: &[SourceFile]) -> Vec<Finding> {
    let mut out = vec![];
    for sf in files {
        let base = sf.rel.rsplit('/').next().unwrap_or(&sf.rel);
        let lower = base.to_ascii_lowercase();
        let lines: Vec<&str> = sf.text.lines().collect();
        if lower.starts_with("dockerfile") || lower.ends_with(".dockerfile") {
            let mut has_user = false;
            let mut last_from = 0usize;
            for (i, l) in lines.iter().enumerate() {
                let t = l.trim();
                let up = t.to_ascii_uppercase();
                if up.starts_with("FROM ") {
                    last_from = i + 1;
                    let img = t[5..].split_whitespace().next().unwrap_or("");
                    if !suppressed(&lines, i) && (img.ends_with(":latest") || (!img.contains(':') && !img.contains('@') && img != "scratch" && !img.starts_with('$'))) {
                        out.push(f(&sf.rel, i + 1, "IAC001", "Base image not pinned (uses latest)", Severity::Medium, t, "Pin the image to a version tag or digest."));
                    }
                    has_user = false;
                }
                if up.starts_with("USER ") && !t[5..].trim().eq_ignore_ascii_case("root") {
                    has_user = true;
                }
                if up.starts_with("ADD ") && !suppressed(&lines, i) && !t.contains(".tar") {
                    out.push(f(&sf.rel, i + 1, "IAC002", "ADD used instead of COPY", Severity::Low, t, "Use COPY unless you need tar auto-extraction."));
                }
                if up.starts_with("RUN ") && (t.contains("| sh") || t.contains("|sh") || t.contains("| bash")) && !suppressed(&lines, i) {
                    out.push(f(&sf.rel, i + 1, "IAC003", "Remote script piped to shell", Severity::High, t, "Download, verify a checksum/signature, then execute."));
                }
                if up.starts_with("ENV ") && !suppressed(&lines, i) {
                    let lt = t.to_ascii_lowercase();
                    if ["password", "secret", "token", "api_key"].iter().any(|k| lt.contains(k)) && t.contains('=') {
                        out.push(f(&sf.rel, i + 1, "IAC004", "Secret baked into image ENV", Severity::High, t, "Inject secrets at runtime, never in image layers."));
                    }
                }
            }
            if !has_user && last_from > 0 {
                out.push(f(&sf.rel, last_from, "IAC005", "Container runs as root (no USER)", Severity::Medium, lines[last_from - 1], "Add a non-root USER instruction."));
            }
        }
        let is_yaml = lower.ends_with(".yml") || lower.ends_with(".yaml");
        if is_yaml && (sf.text.contains("apiVersion:") && sf.text.contains("kind:")) {
            for (i, l) in lines.iter().enumerate() {
                if suppressed(&lines, i) {
                    continue;
                }
                let t = l.trim();
                let m = |s: &str| t.replace(' ', "") == s;
                if m("privileged:true") {
                    out.push(f(&sf.rel, i + 1, "IAC010", "Privileged container", Severity::Critical, t, "Drop privileged; grant only needed capabilities."));
                }
                if m("hostNetwork:true") || m("hostPID:true") {
                    out.push(f(&sf.rel, i + 1, "IAC011", "Host namespace shared with pod", Severity::High, t, "Remove hostNetwork/hostPID."));
                }
                if m("allowPrivilegeEscalation:true") {
                    out.push(f(&sf.rel, i + 1, "IAC012", "Privilege escalation allowed", Severity::High, t, "Set allowPrivilegeEscalation: false."));
                }
                if m("runAsUser:0") {
                    out.push(f(&sf.rel, i + 1, "IAC013", "Pod runs as UID 0", Severity::Medium, t, "Use a non-zero runAsUser and runAsNonRoot: true."));
                }
                if t.starts_with("image:") && (t.ends_with(":latest") || !t.rsplit('/').next().unwrap_or("").contains(':')) {
                    out.push(f(&sf.rel, i + 1, "IAC014", "Image not pinned", Severity::Low, t, "Pin to a tag or digest."));
                }
            }
        }
        if lower.ends_with(".tf") {
            for (i, l) in lines.iter().enumerate() {
                if suppressed(&lines, i) {
                    continue;
                }
                let t = l.trim();
                if t.contains("0.0.0.0/0") {
                    out.push(f(&sf.rel, i + 1, "IAC020", "Network rule open to the world", Severity::High, t, "Restrict CIDR ranges to known networks."));
                }
                if t.replace(' ', "").contains("acl=\"public-read") {
                    out.push(f(&sf.rel, i + 1, "IAC021", "Public S3 bucket ACL", Severity::Critical, t, "Use private ACL and block public access."));
                }
                if t.replace(' ', "") == "encrypted=false" || t.replace(' ', "") == "storage_encrypted=false" {
                    out.push(f(&sf.rel, i + 1, "IAC022", "Storage encryption disabled", Severity::High, t, "Enable encryption at rest."));
                }
            }
        }
    }
    out
}
