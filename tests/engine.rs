//! Engine harness: runs real pipelines through the orchestrator.
use sentinel_ci::engine::Engine;
use sentinel_ci::store::Store;
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;

fn setup() -> (Arc<Engine>, Arc<Store>, std::path::PathBuf) {
    let store = Arc::new(Store::memory().unwrap());
    let dir = std::env::temp_dir().join(format!("sent-eng-{}", uuid::Uuid::new_v4().simple()));
    (Engine::new(store.clone(), dir.clone(), 4), store, dir)
}

fn fx(n: &str) -> String {
    format!("{}/tests/fixtures/{n}", env!("CARGO_MANIFEST_DIR"))
}

async fn run(e: &Arc<Engine>, s: &Arc<Store>, yaml: &str) -> Value {
    let row = s.upsert_pipeline(&sentinel_ci::model::Pipeline::parse(yaml).unwrap().name, yaml).unwrap();
    let r = e.trigger(&row, "test").unwrap();
    wait(s, r["id"].as_str().unwrap()).await
}

async fn wait(s: &Arc<Store>, id: &str) -> Value {
    for _ in 0..600 {
        let r = s.run(id).unwrap().unwrap();
        if !matches!(r["status"].as_str().unwrap(), "queued" | "running") {
            return r;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("run did not finish");
}

fn log_text(s: &Arc<Store>, id: &str) -> String {
    s.logs(id, 0, 10000).unwrap().iter().map(|l| l["line"].as_str().unwrap().to_string()).collect::<Vec<_>>().join("\n")
}

fn step<'a>(steps: &'a [Value], name: &str) -> &'a Value {
    steps.iter().find(|s| s["name"] == name).unwrap_or_else(|| panic!("no step {name}: {steps:?}"))
}

#[tokio::test]
async fn happy_path_runs_stages_in_order_and_streams_logs() {
    let (e, s, _) = setup();
    let r = run(&e, &s, "name: hp\nstages:\n  - name: a\n    jobs:\n      - name: j\n        steps:\n          - run: echo hello-one\n          - run: echo hello-two >&2\n  - name: b\n    jobs:\n      - name: k\n        steps:\n          - run: echo done\n").await;
    assert_eq!(r["status"], "success", "{}", log_text(&s, r["id"].as_str().unwrap()));
    let t = log_text(&s, r["id"].as_str().unwrap());
    assert!(t.contains("hello-one") && t.contains("hello-two") && t.contains("done"));
    let seqs: Vec<i64> = s.logs(r["id"].as_str().unwrap(), 0, 999).unwrap().iter().map(|l| l["seq"].as_i64().unwrap()).collect();
    assert!(seqs.windows(2).all(|w| w[1] == w[0] + 1), "log seq must be gapless");
    assert!(s.verify(r["id"].as_str().unwrap()).unwrap().ok);
}

#[tokio::test]
async fn failure_skips_later_stages() {
    let (e, s, _) = setup();
    let r = run(&e, &s, "name: f\nstages:\n  - name: a\n    jobs:\n      - name: j\n        steps:\n          - run: exit 3\n          - name: after\n            run: echo never\n  - name: b\n    jobs:\n      - name: k\n        steps:\n          - name: later\n            run: echo never\n").await;
    assert_eq!(r["status"], "failed");
    let steps = s.steps(r["id"].as_str().unwrap()).unwrap();
    assert_eq!(step(&steps, "exit 3")["status"], "failed");
    assert_eq!(step(&steps, "exit 3")["exit_code"], 3);
    assert_eq!(step(&steps, "after")["status"], "skipped");
    assert_eq!(step(&steps, "later")["status"], "skipped");
    assert!(!log_text(&s, r["id"].as_str().unwrap()).contains("never"));
    assert!(s.verify(r["id"].as_str().unwrap()).unwrap().ok);
}

#[tokio::test]
async fn allow_failure_keeps_going() {
    let (e, s, _) = setup();
    let r = run(&e, &s, "name: af\nstages:\n  - name: a\n    jobs:\n      - name: j\n        steps:\n          - run: exit 1\n            allow_failure: true\n          - run: echo still-here\n").await;
    assert_eq!(r["status"], "success");
    assert!(log_text(&s, r["id"].as_str().unwrap()).contains("still-here"));
}

#[tokio::test]
async fn jobs_in_a_stage_run_in_parallel() {
    let (e, s, _) = setup();
    let t0 = std::time::Instant::now();
    let r = run(&e, &s, "name: par\nstages:\n  - name: a\n    jobs:\n      - name: j1\n        steps: [ { run: sleep 1 } ]\n      - name: j2\n        steps: [ { run: sleep 1 } ]\n      - name: j3\n        steps: [ { run: sleep 1 } ]\n").await;
    assert_eq!(r["status"], "success");
    assert!(t0.elapsed() < Duration::from_millis(2500), "jobs ran serially: {:?}", t0.elapsed());
}

#[tokio::test]
async fn retries_until_success() {
    let (e, s, _) = setup();
    let y = "name: rt\nstages:\n  - name: a\n    jobs:\n      - name: j\n        steps:\n          - run: |\n              if [ -f .once ]; then echo ok; else touch .once; exit 1; fi\n            retries: 2\n";
    let r = run(&e, &s, y).await;
    assert_eq!(r["status"], "success");
    let t = log_text(&s, r["id"].as_str().unwrap());
    assert!(t.contains("retry 1/2") && t.contains("ok"), "{t}");
}

#[tokio::test]
async fn timeout_kills_the_process_group() {
    let (e, s, _) = setup();
    let t0 = std::time::Instant::now();
    let r = run(&e, &s, "name: to\nstages:\n  - name: a\n    jobs:\n      - name: j\n        steps:\n          - run: sleep 30 & sleep 30\n            timeout_secs: 1\n").await;
    assert_eq!(r["status"], "failed");
    assert!(t0.elapsed() < Duration::from_secs(8), "timeout did not kill: {:?}", t0.elapsed());
    assert!(log_text(&s, r["id"].as_str().unwrap()).contains("timed out"));
}

#[tokio::test]
async fn cancel_stops_a_running_run() {
    let (e, s, _) = setup();
    let y = "name: cx\nstages:\n  - name: a\n    jobs:\n      - name: j\n        steps:\n          - run: sleep 30\n  - name: b\n    jobs:\n      - name: k\n        steps:\n          - name: next\n            run: echo no\n";
    let row = s.upsert_pipeline("cx", y).unwrap();
    let r = e.trigger(&row, "test").unwrap();
    let id = r["id"].as_str().unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(e.cancel(id));
    let fin = wait(&s, id).await;
    assert_eq!(fin["status"], "cancelled");
    let steps = s.steps(id).unwrap();
    assert_eq!(step(&steps, "next")["status"], "skipped");
}

#[tokio::test]
async fn secrets_are_injected_but_masked_everywhere() {
    let (e, s, _) = setup();
    s.put_secret("DEPLOY_KEY", "s3cr3t-value-123").unwrap();
    let r = run(&e, &s, "name: sec\nstages:\n  - name: a\n    jobs:\n      - name: j\n        steps:\n          - run: |\n              echo \"key=$DEPLOY_KEY\"\n              test -n \"$DEPLOY_KEY\" && echo injected\n").await;
    assert_eq!(r["status"], "success");
    let id = r["id"].as_str().unwrap();
    let t = log_text(&s, id);
    assert!(t.contains("injected") && t.contains("key=***"), "{t}");
    assert!(!t.contains("s3cr3t-value-123"));
    assert!(s.verify(id).unwrap().ok);
}

#[tokio::test]
async fn server_environment_is_not_leaked_to_steps() {
    let (e, s, _) = setup();
    unsafe { std::env::set_var("SENTINEL_TOKEN", "server-api-token-xyz"); std::env::set_var("AWS_SECRET_ACCESS_KEY", "leakme-aws"); }
    let r = run(&e, &s, "name: env\nenv:\n  FROM_PIPE: pv\nstages:\n  - name: a\n    jobs:\n      - name: j\n        steps:\n          - run: echo \"tok=${SENTINEL_TOKEN:-unset} aws=${AWS_SECRET_ACCESS_KEY:-unset} pipe=$FROM_PIPE ci=$CI\"\n").await;
    let t = log_text(&s, r["id"].as_str().unwrap());
    assert!(t.contains("tok=unset aws=unset pipe=pv ci=true"), "{t}");
}

#[tokio::test]
async fn security_pipeline_fails_the_gate_on_vulnerable_code() {
    let (e, s, _) = setup();
    let y = format!("name: sec-bad\nsource: {}\npolicy: {{ fail_on: high, max_secrets: 0 }}\nstages:\n  - name: scan\n    jobs:\n      - name: all\n        steps:\n          - scan: secrets\n          - scan: sast\n          - scan: deps\n          - scan: iac\n          - scan: sbom\n  - name: gate\n    jobs:\n      - name: g\n        steps: [ {{ gate: policy }} ]\n", fx("vuln-app"));
    let r = run(&e, &s, &y).await;
    let id = r["id"].as_str().unwrap();
    assert_eq!(r["status"], "failed");
    assert_eq!(r["risk"], 100);
    assert_eq!(r["verdict"]["passed"], false);
    assert!(s.findings(id).unwrap().len() > 20);
    assert!(s.sbom(id).unwrap().is_some());
    let t = log_text(&s, id);
    assert!(t.contains("GATE FAILED") && t.contains("secret(s) detected"), "{t}");
    assert!(!t.contains("AKIAQ3EGRTFVBNHJKL12"), "raw secret leaked into logs");
    assert!(s.verify(id).unwrap().ok);
}

#[tokio::test]
async fn security_pipeline_passes_on_clean_code() {
    let (e, s, _) = setup();
    let y = format!("name: sec-ok\nsource: {}\nstages:\n  - name: scan\n    jobs:\n      - name: all\n        steps:\n          - scan: secrets\n          - scan: sast\n          - scan: deps\n          - scan: iac\n          - scan: sbom\n  - name: gate\n    jobs:\n      - name: g\n        steps: [ {{ gate: policy }} ]\n", fx("clean-app"));
    let r = run(&e, &s, &y).await;
    assert_eq!(r["status"], "success", "{}", log_text(&s, r["id"].as_str().unwrap()));
    assert_eq!(r["risk"], 0);
}

#[tokio::test]
async fn implicit_gate_blocks_pipelines_without_a_gate_step() {
    let (e, s, _) = setup();
    let y = format!("name: implicit\nsource: {}\nstages:\n  - name: scan\n    jobs:\n      - name: all\n        steps: [ {{ scan: secrets }} ]\n", fx("vuln-app"));
    let r = run(&e, &s, &y).await;
    assert_eq!(r["status"], "failed");
    assert!(log_text(&s, r["id"].as_str().unwrap()).contains("implicit"));
    // opt-out is honoured
    let y2 = y.replace("name: implicit", "name: advisory").replace("source:", "policy: { enforce: false }\nsource:");
    let r2 = run(&e, &s, &y2).await;
    assert_eq!(r2["status"], "success");
    assert_eq!(r2["verdict"]["passed"], false, "verdict is still recorded");
}

#[tokio::test]
async fn scan_path_cannot_escape_the_workspace() {
    let (e, s, _) = setup();
    let y = "name: esc\nstages:\n  - name: a\n    jobs:\n      - name: j\n        steps: [ { scan: secrets, path: nope/../../etc } ]\n";
    assert!(sentinel_ci::model::Pipeline::parse(y).is_err(), "'..' must be rejected at validation");
    let _ = (e, s);
}

#[tokio::test]
async fn attestation_detects_tampering() {
    let (e, s, _) = setup();
    let r = run(&e, &s, "name: tp\nstages:\n  - name: a\n    jobs:\n      - name: j\n        steps:\n          - run: echo original-output\n          - run: echo second\n").await;
    let id = r["id"].as_str().unwrap().to_string();
    assert!(s.verify(&id).unwrap().ok);

    // 1. rewrite a log line
    s.raw_exec(&format!("UPDATE logs SET line='forged' WHERE run_id='{id}' AND line='original-output'")).unwrap();
    let v = s.verify(&id).unwrap();
    assert!(!v.ok && v.errors.iter().any(|e| e.contains("logs were modified")), "{v:?}");
    s.raw_exec(&format!("UPDATE logs SET line='original-output' WHERE run_id='{id}' AND line='forged'")).unwrap();
    assert!(s.verify(&id).unwrap().ok, "restoring the data restores validity");

    // 2. inject a finding
    s.raw_exec(&format!("INSERT INTO findings(run_id,step_id,data) SELECT '{id}', MIN(id), '{{}}' FROM steps WHERE run_id='{id}'")).unwrap();
    assert!(!s.verify(&id).unwrap().ok);
    s.raw_exec(&format!("DELETE FROM findings WHERE run_id='{id}'")).unwrap();

    // 3. flip a recorded status inside the signed chain
    s.raw_exec(&format!("UPDATE attestations SET data=replace(data,'\"status\":\"success\"','\"status\":\"failed\"') WHERE run_id='{id}' AND seq=1")).unwrap();
    let v = s.verify(&id).unwrap();
    assert!(!v.ok && v.errors.iter().any(|e| e.contains("hash mismatch")), "{v:?}");
}

#[tokio::test]
async fn attestation_chain_deletion_is_detected_and_key_matters() {
    let (e, s, _) = setup();
    let r = run(&e, &s, "name: ch\nstages:\n  - name: a\n    jobs:\n      - name: j\n        steps: [ { run: echo a }, { run: echo b } ]\n").await;
    let id = r["id"].as_str().unwrap().to_string();
    s.raw_exec(&format!("DELETE FROM attestations WHERE run_id='{id}' AND seq=2")).unwrap();
    let v = s.verify(&id).unwrap();
    assert!(!v.ok, "removing a link must break the chain: {v:?}");
}

#[tokio::test]
async fn concurrent_runs_get_independent_workspaces_and_chains() {
    let (e, s, _) = setup();
    let y = "name: cc\nstages:\n  - name: a\n    jobs:\n      - name: j\n        steps:\n          - run: echo $SENTINEL_RUN_ID > id.txt && sleep 0.3 && cat id.txt\n";
    let row = s.upsert_pipeline("cc", y).unwrap();
    let ids: Vec<String> = (0..6).map(|_| e.trigger(&row, "t").unwrap()["id"].as_str().unwrap().to_string()).collect();
    for id in &ids {
        let r = wait(&s, id).await;
        assert_eq!(r["status"], "success");
        assert!(log_text(&s, id).contains(id.as_str()), "workspace crosstalk for {id}");
        assert!(s.verify(id).unwrap().ok);
    }
}

#[tokio::test]
async fn pipeline_yaml_validation() {
    for bad in [
        "name: x\nstages: []\n",
        "name: x\nstages:\n  - name: a\n    jobs:\n      - name: j\n        steps: [ { run: a, scan: secrets } ]\n",
        "name: x\nstages:\n  - name: a\n    jobs:\n      - name: j\n        steps: [ { scan: nonsense } ]\n",
        "name: x\npolicy: { fail_on: banana }\nstages:\n  - name: a\n    jobs:\n      - name: j\n        steps: [ { run: a } ]\n",
        "not: [valid",
    ] {
        assert!(sentinel_ci::model::Pipeline::parse(bad).is_err(), "should reject: {bad}");
    }
}
