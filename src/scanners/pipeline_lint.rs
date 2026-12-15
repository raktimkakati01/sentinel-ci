use super::{snippet, suppressed, SourceFile};
use crate::model::{Finding, Severity};

/// Lints CI definitions (sentinel*.yml, .github/workflows, .gitlab-ci.yml, Jenkinsfile, .circleci).
pub fn scan(files: &[SourceFile]) -> Vec<Finding> {
    let mut out = vec![];
    for sf in files {
        let r = sf.rel.to_ascii_lowercase();
        let is_ci = r.contains("sentinel") && (r.ends_with(".yml") || r.ends_with(".yaml"))
            || r.starts_with(".github/workflows/")
            || r.ends_with(".gitlab-ci.yml")
            || r.ends_with("jenkinsfile")
            || r.starts_with(".circleci/");
        if !is_ci {
            continue;
        }
        let lines: Vec<&str> = sf.text.lines().collect();
        for (i, l) in lines.iter().enumerate() {
            if suppressed(&lines, i) {
                continue;
            }
            let t = l.trim();
            let mk = |id: &str, title: &str, sev: Severity, fix: &str| Finding {
                scanner: "pipeline".into(),
                rule_id: id.into(),
                title: title.into(),
                severity: sev,
                file: sf.rel.clone(),
                line: i as u32 + 1,
                evidence: snippet(t),
                remediation: fix.into(),
                confidence: 0.85,
            };
            if (t.contains("curl") || t.contains("wget")) && (t.contains("| sh") || t.contains("|sh") || t.contains("| bash") || t.contains("|bash")) {
                out.push(mk("PIPE001", "Pipeline pipes remote script into shell", Severity::High, "Pin and checksum-verify downloaded tooling."));
            }
            if t.contains("curl") && (t.contains(" -k") || t.contains("--insecure")) {
                out.push(mk("PIPE002", "curl with TLS verification disabled", Severity::High, "Remove -k/--insecure."));
            }
            if t.contains("sudo ") {
                out.push(mk("PIPE003", "Pipeline step uses sudo", Severity::Medium, "Run steps with least privilege."));
            }
            if t.contains("chmod 777") || t.contains("chmod -R 777") {
                out.push(mk("PIPE004", "World-writable permissions", Severity::Medium, "Use the minimum required mode."));
            }
            if t.contains("docker run") && t.contains("--privileged") {
                out.push(mk("PIPE005", "Privileged container in pipeline", Severity::High, "Avoid --privileged."));
            }
            if t.contains("pull_request_target") {
                out.push(mk("PIPE006", "pull_request_target can expose secrets to forks", Severity::High, "Prefer pull_request or gate with approvals."));
            }
            if t.contains("git clone") && t.contains("http://") {
                out.push(mk("PIPE007", "Insecure (http) git clone", Severity::Medium, "Use https or ssh."));
            }
        }
    }
    out
}
