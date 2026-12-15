//! Scanner harness: recall on planted vulnerabilities, precision on a clean control repo.
use sentinel_ci::model::{Policy, Severity};
use sentinel_ci::{policy, scanners};
use std::path::Path;

fn fx(n: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(n)
}

fn all(path: &Path) -> Vec<sentinel_ci::model::Finding> {
    let mut v = vec![];
    for k in scanners::KINDS.iter().filter(|k| **k != "sbom") {
        v.extend(scanners::run_scan(k, path).unwrap());
    }
    v
}

fn has(fs: &[sentinel_ci::model::Finding], rule: &str, file: &str) -> bool {
    fs.iter().any(|f| f.rule_id == rule && f.file.ends_with(file))
}

#[test]
fn recall_every_planted_vulnerability_is_found() {
    let fs = all(&fx("vuln-app"));
    let planted = [
        ("SEC001", "src/app.py"), ("SEC003", "src/app.py"), ("SEC100", "src/app.py"),
        ("SAST004", "src/app.py"), ("SAST002", "src/app.py"), ("SAST007", "src/app.py"),
        ("SAST005", "src/app.py"), ("SAST006", "src/app.py"),
        ("SAST008", "src/ui.js"), ("SAST001", "src/ui.js"), ("SAST003", "src/ui.js"),
        ("SAST009", "src/lib.rs"),
        ("CVE-2019-10744", "package.json"), ("CVE-2021-44906", "package.json"),
        ("CVE-2022-34265", "requirements.txt"), ("CVE-2020-14343", "requirements.txt"), ("CVE-2023-30861", "requirements.txt"),
        ("RUSTSEC-2021-0003", "Cargo.lock"),
        ("IAC001", "Dockerfile"), ("IAC002", "Dockerfile"), ("IAC003", "Dockerfile"), ("IAC004", "Dockerfile"), ("IAC005", "Dockerfile"),
        ("IAC010", "k8s/deploy.yaml"), ("IAC011", "k8s/deploy.yaml"), ("IAC014", "k8s/deploy.yaml"),
        ("IAC020", "infra/main.tf"), ("IAC021", "infra/main.tf"),
        ("PIPE001", "sentinel-ci.yml"), ("PIPE003", "sentinel-ci.yml"),
    ];
    let missing: Vec<_> = planted.iter().filter(|(r, f)| !has(&fs, r, f)).collect();
    assert!(missing.is_empty(), "missed planted vulns: {missing:?}");
}

#[test]
fn precision_clean_app_has_zero_findings() {
    let fs = all(&fx("clean-app"));
    assert!(fs.is_empty(), "false positives on clean control: {:#?}", fs);
}

#[test]
fn placeholders_and_suppressions_are_respected() {
    let fs = all(&fx("vuln-app"));
    // AWS docs example key and the `sentinel:ignore` eval line must not be reported
    assert!(!fs.iter().any(|f| f.rule_id == "SEC001" && f.line == 6), "placeholder key flagged");
    assert!(!fs.iter().any(|f| f.file.ends_with("app.py") && f.rule_id == "SAST001"), "suppressed eval flagged");
    // parameterised query must not trigger SQLi
    assert!(!fs.iter().any(|f| f.rule_id == "SAST004" && f.line == 29), "safe query flagged");
    // patched dependency versions are not reported
    assert!(!fs.iter().any(|f| f.evidence.starts_with("requests@")), "patched requests flagged");
}

#[test]
fn secrets_are_never_stored_in_full() {
    for f in all(&fx("vuln-app")).iter().filter(|f| f.scanner == "secrets") {
        assert!(!f.evidence.contains("AKIAQ3EGRTFVBNHJKL12"), "{}", f.evidence);
        assert!(!f.evidence.contains("ghp_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"));
        assert!(!f.evidence.contains("Zx9#kQ2mV7pL4wRt"));
    }
}

#[test]
fn gate_fails_vuln_and_passes_clean() {
    let pol = Policy::default();
    let bad = policy::evaluate(&pol, &all(&fx("vuln-app")));
    assert!(!bad.passed && bad.risk == 100 && bad.counts.secrets >= 3, "{bad:?}");
    let good = policy::evaluate(&pol, &all(&fx("clean-app")));
    assert!(good.passed && good.risk == 0);
}

#[test]
fn policy_thresholds() {
    let fs = all(&fx("vuln-app"));
    let crit_only = Policy { fail_on: "critical".into(), max_secrets: None, ..Default::default() };
    assert!(!policy::evaluate(&crit_only, &fs).passed);
    let lenient = Policy { fail_on: "none".into(), max_secrets: None, max_risk: None, block_rules: vec![], enforce: true, new_only: false };
    assert!(policy::evaluate(&lenient, &fs).passed);
    let blocked = Policy { fail_on: "none".into(), max_secrets: None, max_risk: None, block_rules: vec!["IAC010".into()], enforce: true, new_only: false };
    let v = policy::evaluate(&blocked, &fs);
    assert!(!v.passed && v.violations[0].contains("IAC010"));
    let sevs: Vec<_> = fs.iter().map(|f| f.severity).collect();
    assert!(sevs.contains(&Severity::Critical));
}

#[test]
fn sbom_is_valid_cyclonedx_with_vulns() {
    let files = scanners::collect_files(&fx("vuln-app"));
    let s = scanners::sbom::generate("vuln-app", &files, "run1");
    assert_eq!(s["bomFormat"], "CycloneDX");
    assert_eq!(s["specVersion"], "1.5");
    let comps = s["components"].as_array().unwrap();
    assert!(comps.iter().any(|c| c["purl"] == "pkg:npm/lodash@4.17.11"));
    assert!(comps.iter().any(|c| c["purl"] == "pkg:pypi/django@3.2.10"));
    assert!(s["vulnerabilities"].as_array().unwrap().len() >= 5);
}

#[test]
fn scanner_skips_vendored_and_binary() {
    let d = std::env::temp_dir().join(format!("sent-skip-{}", std::process::id()));
    std::fs::create_dir_all(d.join("node_modules/x")).unwrap();
    std::fs::write(d.join("node_modules/x/a.js"), "eval(x)").unwrap();
    std::fs::write(d.join("bin.dat"), [0u8, 1, 2, b'e', b'v']).unwrap();
    std::fs::write(d.join("ok.js"), "const a = 1;").unwrap();
    let fs = scanners::run_scan("sast", &d).unwrap();
    assert!(fs.is_empty(), "{fs:?}");
    std::fs::remove_dir_all(d).ok();
}

#[test]
fn sentinelignore_excludes_paths() {
    let d = std::env::temp_dir().join(format!("sent-ign-{}", std::process::id()));
    std::fs::create_dir_all(d.join("fixtures")).unwrap();
    std::fs::write(d.join("fixtures/a.js"), "eval(x)").unwrap();
    std::fs::write(d.join("b.js"), "eval(y)").unwrap();
    std::fs::write(d.join("c.min.js"), "eval(z)").unwrap();
    assert_eq!(scanners::run_scan("sast", &d).unwrap().len(), 3);
    std::fs::write(d.join(".sentinelignore"), "# generated\nfixtures/\n*.min.js\n").unwrap();
    let fs = scanners::run_scan("sast", &d).unwrap();
    assert_eq!(fs.len(), 1, "{fs:?}");
    assert_eq!(fs[0].file, "b.js");
    std::fs::remove_dir_all(d).ok();
}
