use super::{snippet, suppressed, SourceFile};
use crate::model::{Finding, Severity};
use regex::Regex;
use std::sync::OnceLock;

struct Rule {
    id: &'static str,
    title: &'static str,
    sev: Severity,
    exts: &'static [&'static str],
    re: Regex,
    unless: Option<Regex>,
    fix: &'static str,
}

fn rules() -> &'static Vec<Rule> {
    static R: OnceLock<Vec<Rule>> = OnceLock::new();
    R.get_or_init(|| {
        let r = |id, title, sev, exts, p: &str, fix| Rule { id, title, sev, exts, re: Regex::new(p).unwrap(), unless: None, fix };
        let js: &[&str] = &["js", "ts", "jsx", "tsx", "mjs"];
        let py: &[&str] = &["py"];
        let rs: &[&str] = &["rs"];
        let any: &[&str] = &["js", "ts", "jsx", "tsx", "mjs", "py", "rs", "go", "java", "php", "rb"];
        let mut v = vec![
            r("SAST001", "Dynamic code evaluation (eval)", Severity::High, &["js", "ts", "jsx", "tsx", "mjs", "py", "php", "rb"], r"\beval\s*\(", "Avoid eval; parse data with a safe parser or map inputs to functions."),
            r("SAST002", "OS command built from string (command injection)", Severity::Critical, py, r#"(os\.system|subprocess\.(call|run|Popen|check_output))\s*\(\s*(f["']|["'][^"']*["']\s*(\+|%)|.*shell\s*=\s*True)"#, "Pass an argv list, never shell=True with interpolated input."),
            r("SAST003", "Command execution with concatenated input", Severity::Critical, js, r#"(child_process\.)?\b(exec|execSync)\s*\(\s*(`[^`]*\$\{|["'][^"']*["']\s*\+)"#, "Use execFile/spawn with an argument array."),
            r("SAST004", "SQL built via string concatenation/format", Severity::High, any, r#"(?i)(select|insert|update|delete)\b[^;\n]{0,80}\b(from|into|set|where)\b[^;\n]*(["']\s*\+\s*\w|\$\{|["']\s*%\s*[\w(]|\.format\(|\bf["'])"#, "Use parameterised queries / prepared statements."),
            r("SAST005", "Weak hash (MD5/SHA-1)", Severity::Medium, any, r#"(?i)\b(md5|sha1)\b\s*(\(|::|\.new|\.create)|hashlib\.(md5|sha1)|createHash\(\s*["'](md5|sha1)"#, "Use SHA-256+ (or Argon2/bcrypt for passwords)."),
            r("SAST006", "TLS certificate verification disabled", Severity::High, any, r#"(?i)verify\s*=\s*False|rejectUnauthorized\s*:\s*false|danger_accept_invalid_certs\(\s*true|InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0"#, "Keep certificate validation on; pin/trust a CA instead."),
            r("SAST007", "Insecure deserialization (pickle/yaml.load)", Severity::High, py, r"\bpickle\.loads?\(|\byaml\.load\(", "Use json or yaml.safe_load for untrusted data."),
            r("SAST008", "DOM XSS sink (innerHTML / document.write)", Severity::Medium, js, r"\.innerHTML\s*=|document\.write\(|dangerouslySetInnerHTML", "Use textContent or sanitise with a vetted library."),
            r("SAST009", "Unsafe block", Severity::Low, rs, r"\bunsafe\s*\{", "Document the invariant or replace with a safe abstraction."),
            r("SAST010", "Hard-coded public IP address", Severity::Low, any, r#"["'](?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)["']"#, "Use configuration/DNS names rather than literal IPs."),
            r("SAST011", "Debug mode enabled in production code", Severity::Medium, py, r"(?i)\bdebug\s*=\s*True", "Disable debug in production builds."),
            r("SAST012", "Insecure random for security purposes", Severity::Medium, any, r"(?i)(token|secret|password|nonce|session)\w*\s*=\s*.*\b(Math\.random|random\.random|rand\(\))", "Use a CSPRNG (crypto.randomBytes, secrets, OsRng)."),
            r("SAST013", "Permissive CORS (*)", Severity::Medium, any, r#"(?i)Access-Control-Allow-Origin["']?\s*[:,]\s*["']\*["']|allow_origin\(\s*["']\*["']|origins?\s*[:=]\s*["']\*["']"#, "Restrict allowed origins to a known list."),
            r("SAST014", "Path traversal via unsanitised join", Severity::Medium, js, r"(readFile|readFileSync|createReadStream)\(\s*[^)]*(req\.|request\.)", "Normalise and constrain paths to an allowed base directory."),
        ];
        let safe_yaml = Regex::new(r"(?i)SafeLoader|safe_load|CSafeLoader").unwrap();
        for r in v.iter_mut().filter(|r| r.id == "SAST007") {
            r.unless = Some(safe_yaml.clone());
        }
        v
    })
}

pub fn scan(files: &[SourceFile]) -> Vec<Finding> {
    let mut out = vec![];
    for f in files {
        let ext = f.rel.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
        let lines: Vec<&str> = f.text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            let t = line.trim_start();
            if t.starts_with("//") || t.starts_with('#') || t.starts_with("/*") || t.starts_with('*') {
                continue;
            }
            if suppressed(&lines, i) {
                continue;
            }
            for r in rules() {
                if !r.exts.contains(&ext.as_str()) {
                    continue;
                }
                if r.re.is_match(line) && !r.unless.as_ref().map(|u| u.is_match(line)).unwrap_or(false) {
                    out.push(Finding {
                        scanner: "sast".into(),
                        rule_id: r.id.into(),
                        title: r.title.into(),
                        severity: r.sev,
                        file: f.rel.clone(),
                        line: i as u32 + 1,
                        evidence: snippet(line),
                        remediation: r.fix.into(),
                        confidence: 0.75,
                    });
                }
            }
        }
    }
    out
}
