use crate::model::{dedupe, risk_score, Finding, Policy, Severity};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Verdict {
    pub passed: bool,
    pub risk: u32,
    pub counts: Counts,
    pub violations: Vec<String>,
    /// Set when `policy.new_only` compared against an earlier run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline: Option<Baseline>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Baseline {
    pub run_id: String,
    pub new: u32,
    pub existing: u32,
    pub fixed: u32,
}

/// Line numbers drift between commits, so identity ignores them.
fn identity(f: &Finding) -> String {
    format!("{}|{}|{}|{}", f.scanner, f.rule_id, f.file, f.evidence)
}

/// Split `current` into findings absent from `baseline` (new) and count the rest.
pub fn diff_baseline(current: &[Finding], baseline: &[Finding]) -> (Vec<Finding>, u32, u32) {
    let old: std::collections::HashSet<String> = baseline.iter().map(identity).collect();
    let now: std::collections::HashSet<String> = current.iter().map(identity).collect();
    let new: Vec<Finding> = current.iter().filter(|f| !old.contains(&identity(f))).cloned().collect();
    let existing = (current.len() - new.len()) as u32;
    let fixed = old.difference(&now).count() as u32;
    (new, existing, fixed)
}

/// Like `evaluate`, but when `policy.new_only` is set and a baseline exists, only NEW findings can fail the gate.
pub fn evaluate_with_baseline(policy: &Policy, findings: &[Finding], baseline: Option<(String, Vec<Finding>)>) -> Verdict {
    if !policy.new_only {
        return evaluate(policy, findings);
    }
    let Some((run_id, base)) = baseline else { return evaluate(policy, findings) };
    let cur = dedupe(findings.to_vec());
    let base = dedupe(base);
    let (new, existing, fixed) = diff_baseline(&cur, &base);
    let mut v = evaluate(policy, &new);
    // report the full picture, judge only the delta
    v.risk = risk_score(&cur);
    v.counts = counts(&cur);
    v.violations = v.violations.into_iter().map(|x| format!("{x} (new since #{})", &run_id[..run_id.len().min(8)])).collect();
    v.baseline = Some(Baseline { run_id, new: new.len() as u32, existing, fixed });
    v
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Counts {
    pub critical: u32,
    pub high: u32,
    pub medium: u32,
    pub low: u32,
    pub info: u32,
    pub secrets: u32,
}

pub fn counts(findings: &[Finding]) -> Counts {
    let mut c = Counts::default();
    for f in findings {
        match f.severity {
            Severity::Critical => c.critical += 1,
            Severity::High => c.high += 1,
            Severity::Medium => c.medium += 1,
            Severity::Low => c.low += 1,
            Severity::Info => c.info += 1,
        }
        if f.scanner == "secrets" {
            c.secrets += 1;
        }
    }
    c
}

pub fn evaluate(policy: &Policy, findings: &[Finding]) -> Verdict {
    let findings = dedupe(findings.to_vec());
    let c = counts(&findings);
    let risk = risk_score(&findings);
    let mut v = vec![];
    if let Some(th) = Severity::parse(&policy.fail_on) {
        let n = findings.iter().filter(|f| f.severity >= th).count();
        if n > 0 {
            v.push(format!("{n} finding(s) at or above '{}' severity", th.as_str()));
        }
    }
    if let Some(m) = policy.max_secrets
        && c.secrets > m {
            v.push(format!("{} secret(s) detected, policy allows {m}", c.secrets));
        }
    if let Some(m) = policy.max_risk
        && risk > m {
            v.push(format!("risk score {risk} exceeds max {m}"));
        }
    for r in &policy.block_rules {
        let n = findings.iter().filter(|f| &f.rule_id == r).count();
        if n > 0 {
            v.push(format!("blocked rule {r} triggered {n} time(s)"));
        }
    }
    Verdict { passed: v.is_empty(), risk, counts: c, violations: v, baseline: None }
}

#[cfg(test)]
mod baseline_tests {
    use super::*;
    fn f(rule: &str, file: &str, line: u32, sev: Severity) -> Finding {
        Finding { scanner: "sast".into(), rule_id: rule.into(), title: rule.into(), severity: sev, file: file.into(), line, evidence: format!("ev-{rule}"), remediation: String::new(), confidence: 1.0 }
    }
    #[test]
    fn legacy_findings_do_not_fail_but_new_ones_do() {
        let policy = Policy { new_only: true, max_secrets: None, ..Policy::default() };
        let old = vec![f("A", "a.rs", 10, Severity::High), f("B", "b.rs", 5, Severity::Critical)];
        // same findings, line numbers moved: still "existing"
        let same = vec![f("A", "a.rs", 42, Severity::High), f("B", "b.rs", 9, Severity::Critical)];
        let v = evaluate_with_baseline(&policy, &same, Some(("run-old-123456".into(), old.clone())));
        assert!(v.passed, "{:?}", v.violations);
        let b = v.baseline.unwrap();
        assert_eq!((b.new, b.existing, b.fixed), (0, 2, 0));
        assert_eq!(v.counts.critical, 1, "full picture is still reported");
        // a new high finding fails; one old finding fixed
        let worse = vec![f("A", "a.rs", 10, Severity::High), f("C", "c.rs", 1, Severity::High)];
        let v = evaluate_with_baseline(&policy, &worse, Some(("run-old-123456".into(), old.clone())));
        assert!(!v.passed);
        assert!(v.violations[0].contains("new since #run-old-"), "{:?}", v.violations);
        let b = v.baseline.unwrap();
        assert_eq!((b.new, b.existing, b.fixed), (1, 1, 1));
    }
    #[test]
    fn without_flag_or_baseline_behaves_as_before() {
        let findings = vec![f("A", "a.rs", 1, Severity::High)];
        let strict = Policy { max_secrets: None, ..Policy::default() };
        assert!(!evaluate_with_baseline(&strict, &findings, Some(("r".into(), findings.clone()))).passed, "flag off => strict");
        let delta = Policy { new_only: true, ..strict };
        let v = evaluate_with_baseline(&delta, &findings, None);
        assert!(!v.passed && v.baseline.is_none(), "first run has no baseline => strict");
    }
}
