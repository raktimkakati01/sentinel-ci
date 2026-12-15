use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn weight(self) -> u32 {
        match self {
            Severity::Critical => 40,
            Severity::High => 15,
            Severity::Medium => 5,
            Severity::Low => 1,
            Severity::Info => 0,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
            Severity::Info => "info",
        }
    }
    pub fn parse(s: &str) -> Option<Severity> {
        Some(match s.to_ascii_lowercase().as_str() {
            "critical" => Severity::Critical,
            "high" => Severity::High,
            "medium" => Severity::Medium,
            "low" => Severity::Low,
            "info" => Severity::Info,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Finding {
    pub scanner: String,
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub file: String,
    pub line: u32,
    /// Redacted evidence snippet (never contains a full secret).
    pub evidence: String,
    pub remediation: String,
    pub confidence: f32,
}

impl Finding {
    pub fn key(&self) -> String {
        format!("{}|{}|{}|{}", self.scanner, self.rule_id, self.file, self.line)
    }
}

/// Dedupe findings by key.
pub fn dedupe(mut v: Vec<Finding>) -> Vec<Finding> {
    let mut seen = std::collections::HashSet::new();
    v.retain(|f| seen.insert(f.key()));
    v
}

pub fn risk_score(findings: &[Finding]) -> u32 {
    let s: u32 = dedupe(findings.to_vec()).iter().map(|f| f.severity.weight()).sum();
    s.min(100)
}

// ---------------- pipeline definition ----------------

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Triggers {
    #[serde(default = "yes")]
    pub manual: bool,
    #[serde(default)]
    pub webhook: bool,
    #[serde(default)]
    pub interval_secs: Option<u64>,
    /// Only push events for these branches start a webhook run (empty = any).
    #[serde(default)]
    pub branches: Vec<String>,
    /// Name of a stored secret used to verify GitHub-style `X-Hub-Signature-256` webhook signatures.
    #[serde(default)]
    pub webhook_secret: Option<String>,
    /// Build pull requests. PR runs are UNTRUSTED: no secrets, no cache writes.
    #[serde(default)]
    pub pull_requests: bool,
}
fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    #[serde(default = "default_fail_on")]
    pub fail_on: String,
    #[serde(default)]
    pub max_secrets: Option<u32>,
    #[serde(default)]
    pub max_risk: Option<u32>,
    #[serde(default)]
    pub block_rules: Vec<String>,
    /// When true (default) the policy is enforced at the end of every run even without an explicit gate step.
    #[serde(default = "yes")]
    pub enforce: bool,
    /// Only findings that are NEW compared with the previous run of this pipeline count against the policy.
    #[serde(default)]
    pub new_only: bool,
}
fn default_fail_on() -> String {
    "high".into()
}
impl Default for Policy {
    fn default() -> Self {
        Policy { fail_on: default_fail_on(), max_secrets: Some(0), max_risk: None, block_rules: vec![], enforce: true, new_only: false }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Step {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub run: Option<String>,
    #[serde(default)]
    pub scan: Option<String>,
    #[serde(default)]
    pub gate: Option<String>,
    #[serde(default)]
    pub env: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub retries: Option<u32>,
    #[serde(default)]
    pub allow_failure: bool,
    /// Subdirectory (relative to the workspace) a scan targets.
    #[serde(default)]
    pub path: Option<String>,
    /// Run this `run:` step inside a container (needs Docker). Falls back to the pipeline-level `image`.
    #[serde(default)]
    pub image: Option<String>,
    /// Container network access (default true). `false` => `--network none`.
    #[serde(default)]
    pub network: Option<bool>,
    /// Pause the run until a human approves (message shown in the dashboard).
    #[serde(default)]
    pub approval: Option<String>,
    /// Only run when the condition holds; otherwise the step is skipped.
    #[serde(default)]
    pub when: Option<When>,
    /// Files (glob patterns relative to the workspace) to keep as downloadable build artifacts.
    #[serde(default)]
    pub artifacts: Vec<String>,
    /// Restore/save a dependency cache around this step.
    #[serde(default)]
    pub cache: Option<CacheSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct When {
    /// Branch names (exact). Empty = any.
    #[serde(default)]
    pub branch: Vec<String>,
    /// Trigger kinds: manual, webhook, schedule, pr. Empty = any.
    #[serde(default)]
    pub trigger: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheSpec {
    /// e.g. `npm-{{ checksum package-lock.json }}`
    pub key: String,
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GithubCfg {
    /// `owner/repo`
    pub repo: String,
    /// Name of the stored secret holding a token with `repo:status` permission.
    pub token_secret: String,
    #[serde(default)]
    pub api_url: Option<String>,
    #[serde(default)]
    pub context: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitSource {
    pub url: String,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub depth: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Notify {
    pub url: String,
    /// "failure" (default) or "always"
    #[serde(default)]
    pub on: Option<String>,
}

/// Matrix placeholders `${{ matrix.key }}` are checked after expansion; validate the rest now.
fn strip_matrix(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find("${{") {
        out.push_str(&rest[..i]);
        match rest[i..].find("}}") {
            Some(j) => {
                out.push('x');
                rest = &rest[i + j + 2..];
            }
            None => {
                out.push_str(&rest[i..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

fn valid_image(i: &str) -> bool {
    let i = strip_matrix(i);
    let i = i.as_str();
    !i.is_empty() && i.len() < 200 && !i.starts_with(['-', '.', '/']) && i.chars().all(|c| c.is_ascii_alphanumeric() || "._/:@-".contains(c))
}
fn valid_ref(b: &str) -> bool {
    !b.is_empty() && b.len() < 200 && !b.starts_with('-') && !b.contains("..") && b.chars().all(|c| c.is_ascii_alphanumeric() || "._/-".contains(c))
}

impl Step {
    pub fn display(&self) -> String {
        if let Some(n) = &self.name {
            return n.clone();
        }
        if let Some(s) = &self.scan {
            return format!("scan:{s}");
        }
        if let Some(g) = &self.gate {
            return format!("gate:{g}");
        }
        if let Some(a) = &self.approval {
            return format!("approve: {}", a.chars().take(40).collect::<String>());
        }
        if let Some(r) = &self.run {
            let first = r.lines().next().unwrap_or("");
            return first.chars().take(48).collect();
        }
        "step".into()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Job {
    pub name: String,
    #[serde(default)]
    pub steps: Vec<Step>,
    /// Fan this job out over every combination, e.g. `{ node: ["18", "20"], os: ["debian", "alpine"] }`.
    #[serde(default)]
    pub matrix: std::collections::BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stage {
    pub name: String,
    #[serde(default)]
    pub jobs: Vec<Job>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pipeline {
    pub name: String,
    #[serde(default)]
    pub on: Triggers,
    #[serde(default)]
    pub env: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub policy: Policy,
    /// Source directory the workspace is seeded from (copied per run).
    #[serde(default)]
    pub source: Option<String>,
    /// Clone a git repository into the workspace instead of copying `source`.
    #[serde(default)]
    pub git: Option<GitSource>,
    /// Default container image for `run:` steps.
    #[serde(default)]
    pub image: Option<String>,
    /// Post a JSON summary (Slack-compatible `text` field) when the run finishes.
    #[serde(default)]
    pub notify: Option<Notify>,
    /// Report commit statuses (pending/success/failure) to GitHub.
    #[serde(default)]
    pub github: Option<GithubCfg>,
    pub stages: Vec<Stage>,
}

impl Pipeline {
    pub fn parse(yaml: &str) -> Result<Pipeline, String> {
        let p: Pipeline = serde_yaml::from_str(yaml).map_err(|e| format!("invalid pipeline yaml: {e}"))?;
        p.validate()?;
        Ok(p)
    }
    /// Replace matrix jobs by one concrete job per combination. `MATRIX_<KEY>` env vars are
    /// injected and `${{ matrix.key }}` is substituted in commands, images and env values.
    pub fn expand(&self) -> Pipeline {
        let mut p = self.clone();
        for st in p.stages.iter_mut() {
            let mut jobs = vec![];
            for j in std::mem::take(&mut st.jobs) {
                if j.matrix.is_empty() {
                    jobs.push(j);
                    continue;
                }
                let mut combos: Vec<Vec<(String, String)>> = vec![vec![]];
                for (k, vals) in &j.matrix {
                    combos = combos.into_iter().flat_map(|c| vals.iter().map(move |v| { let mut n = c.clone(); n.push((k.clone(), v.clone())); n })).collect();
                }
                for c in combos {
                    let label = c.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(", ");
                    let subst = |s: &str| {
                        let mut out = s.to_string();
                        for (k, v) in &c {
                            out = out.replace(&format!("${{{{ matrix.{k} }}}}"), v);
                        }
                        out
                    };
                    let mut nj = j.clone();
                    nj.matrix.clear();
                    nj.name = format!("{} [{label}]", j.name);
                    for s in nj.steps.iter_mut() {
                        s.run = s.run.as_deref().map(subst);
                        s.image = s.image.as_deref().map(subst);
                        for v in s.env.values_mut() {
                            *v = subst(v);
                        }
                        for (k, v) in &c {
                            s.env.entry(format!("MATRIX_{}", k.to_ascii_uppercase())).or_insert_with(|| v.clone());
                        }
                    }
                    jobs.push(nj);
                }
            }
            st.jobs = jobs;
        }
        p
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() || self.name.len() > 80 {
            return Err("pipeline name must be 1-80 chars".into());
        }
        if self.stages.is_empty() {
            return Err("pipeline needs at least one stage".into());
        }
        if Severity::parse(&self.policy.fail_on).is_none() && self.policy.fail_on != "none" {
            return Err(format!("policy.fail_on '{}' invalid", self.policy.fail_on));
        }
        if self.git.is_some() && self.source.is_some() {
            return Err("use either `git` or `source`, not both".into());
        }
        if let Some(g) = &self.github {
            let ok_repo = g.repo.split('/').count() == 2 && g.repo.chars().all(|c| c.is_ascii_alphanumeric() || "._-/".contains(c));
            if !ok_repo {
                return Err("github.repo must look like owner/name".into());
            }
            if let Some(u) = &g.api_url
                && !(u.starts_with("https://") || u.starts_with("http://")) {
                    return Err("github.api_url must be http(s)".into());
                }
        }
        if let Some(g) = &self.git {
            let u = g.url.as_str();
            let ok_scheme = ["https://", "http://", "ssh://", "git@", "file://"].iter().any(|p| u.starts_with(p));
            if !ok_scheme || u.chars().any(|c| c.is_whitespace() || c.is_control()) || u.len() > 500 {
                return Err("git.url must be https://, http://, ssh://, git@host:path or file:// with no whitespace".into());
            }
            if let Some(b) = &g.branch
                && !valid_ref(b) {
                    return Err(format!("git.branch '{b}' is invalid"));
                }
        }
        if let Some(i) = &self.image
            && !valid_image(i) {
                return Err(format!("image '{i}' is invalid"));
            }
        if let Some(n) = &self.notify {
            if !(n.url.starts_with("https://") || n.url.starts_with("http://")) {
                return Err("notify.url must be http(s)".into());
            }
            if !matches!(n.on.as_deref(), None | Some("failure") | Some("always")) {
                return Err("notify.on must be 'failure' or 'always'".into());
            }
        }
        for b in &self.on.branches {
            if !valid_ref(b) {
                return Err(format!("on.branches entry '{b}' is invalid"));
            }
        }
        for st in &self.stages {
            for j in &st.jobs {
                let combos: usize = j.matrix.values().map(|v| v.len().max(1)).product();
                if !j.matrix.is_empty() && combos > 64 {
                    return Err(format!("job '{}': matrix has {combos} combinations (max 64)", j.name));
                }
                for (k, vals) in &j.matrix {
                    let ok_key = !k.is_empty() && !k.starts_with(|c: char| c.is_ascii_digit()) && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
                    if !ok_key || vals.is_empty() || vals.iter().any(|v| v.is_empty() || v.len() > 64 || v.chars().any(|c| c.is_control())) {
                        return Err(format!("job '{}': invalid matrix entry '{k}'", j.name));
                    }
                }
                for s in &j.steps {
                    if let Some(w) = &s.when {
                        if let Some(t) = w.trigger.iter().find(|t| !["manual", "webhook", "schedule", "pr"].contains(&t.as_str())) {
                            return Err(format!("when.trigger '{t}' invalid (manual, webhook, schedule, pr)"));
                        }
                        if let Some(b) = w.branch.iter().find(|b| !valid_ref(b)) {
                            return Err(format!("when.branch '{b}' invalid"));
                        }
                    }
                    let bad_path = |p: &String| p.is_empty() || p.starts_with('/') || p.contains("..") || p.contains('\\') || p.len() > 200;
                    if let Some(p) = s.artifacts.iter().find(|p| bad_path(p)) {
                        return Err(format!("artifact path '{p}' must be relative without '..'"));
                    }
                    if let Some(c) = &s.cache
                        && (c.key.is_empty() || c.key.len() > 200 || c.paths.is_empty() || c.paths.iter().any(bad_path)) {
                            return Err("cache needs a key and relative paths without '..'".into());
                        }
                }
            }
            if st.jobs.is_empty() {
                return Err(format!("stage '{}' has no jobs", st.name));
            }
            for j in &st.jobs {
                for s in &j.steps {
                    let kinds = s.run.is_some() as u8 + s.scan.is_some() as u8 + s.gate.is_some() as u8 + s.approval.is_some() as u8;
                    if kinds != 1 {
                        return Err(format!("job '{}': each step needs exactly one of run/scan/gate/approval", j.name));
                    }
                    if let Some(sc) = &s.scan
                        && !crate::scanners::KINDS.contains(&sc.as_str()) {
                            return Err(format!("unknown scanner '{sc}'"));
                        }
                    if let Some(i) = &s.image {
                        if !valid_image(i) {
                            return Err(format!("image '{i}' is invalid"));
                        }
                        if s.run.is_none() {
                            return Err("`image` only applies to `run` steps".into());
                        }
                    }
                    if let Some(p) = &s.path
                        && (p.contains("..") || p.starts_with('/')) {
                            return Err(format!("step path '{p}' must be relative without '..'"));
                        }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn matrix_expands_to_cartesian_product() {
        let y = "name: m\nstages:\n  - name: t\n    jobs:\n      - name: test\n        matrix: { node: [\"18\", \"20\"], os: [debian, alpine] }\n        steps: [ { run: \"echo ${{ matrix.node }} on ${{ matrix.os }}\", image: \"img-${{ matrix.os }}\" } ]\n";
        let p = Pipeline::parse(y).unwrap().expand();
        let jobs = &p.stages[0].jobs;
        assert_eq!(jobs.len(), 4);
        let names: Vec<_> = jobs.iter().map(|j| j.name.clone()).collect();
        assert!(names.contains(&"test [node=18, os=alpine]".to_string()), "{names:?}");
        let j = jobs.iter().find(|j| j.name == "test [node=20, os=debian]").unwrap();
        assert_eq!(j.steps[0].run.as_deref(), Some("echo 20 on debian"));
        assert_eq!(j.steps[0].image.as_deref(), Some("img-debian"));
        assert_eq!(j.steps[0].env["MATRIX_NODE"], "20");
        assert!(j.matrix.is_empty());
    }
    #[test]
    fn matrix_and_new_fields_are_validated() {
        let base = |extra: &str| format!("name: m\nstages:\n  - name: t\n    jobs:\n      - name: j\n{extra}\n        steps: [ {{ run: a }} ]\n");
        let big: String = (0..7).map(|i| format!("k{i}: [1,2,3]")).collect::<Vec<_>>().join(", ");
        assert!(Pipeline::parse(&base(&format!("        matrix: {{ {big} }}"))).is_err(), "3^7 combos must be rejected");
        assert!(Pipeline::parse(&base("        matrix: { \"bad key\": [1] }")).is_err());
        assert!(Pipeline::parse(&base("        matrix: { k: [] }")).is_err());
        let step = |s: &str| format!("name: m\nstages:\n  - name: t\n    jobs:\n      - name: j\n        steps: [ {{ run: a, {s} }} ]\n");
        for bad in ["artifacts: [\"../etc/passwd\"]", "artifacts: [\"/abs\"]", "cache: { key: k, paths: [\"../x\"] }", "cache: { key: k, paths: [] }", "when: { trigger: [sometimes] }", "when: { branch: [\"--x\"] }"] {
            assert!(Pipeline::parse(&step(bad)).is_err(), "should reject {bad}");
        }
        for ok in ["artifacts: [\"dist/**\"]", "cache: { key: \"npm-{{ checksum package-lock.json }}\", paths: [node_modules] }", "when: { branch: [main], trigger: [manual, pr] }"] {
            assert!(Pipeline::parse(&step(ok)).is_ok(), "should accept {ok}");
        }
    }
}
