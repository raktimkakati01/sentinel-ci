//! Harness for matrix, when, artifacts, cache, approvals, baseline-diff gate, triage and provenance bundles.
use sentinel_ci::engine::{Engine, RunOpts};
use sentinel_ci::store::Store;
use serde_json::Value;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

fn setup() -> (Arc<Engine>, Arc<Store>, PathBuf) {
    let store = Arc::new(Store::memory().unwrap());
    let dir = std::env::temp_dir().join(format!("sent-ci-{}", uuid::Uuid::new_v4().simple()));
    (Engine::new(store.clone(), dir.clone(), 4), store, dir)
}
async fn wait(s: &Arc<Store>, id: &str) -> Value {
    for _ in 0..1200 {
        let r = s.run(id).unwrap().unwrap();
        if !matches!(r["status"].as_str().unwrap(), "queued" | "running") {
            return r;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("run did not finish");
}
async fn run_as(e: &Arc<Engine>, s: &Arc<Store>, yaml: &str, trigger: &str, opts: RunOpts) -> Value {
    let name = sentinel_ci::model::Pipeline::parse(yaml).unwrap().name;
    let row = s.upsert_pipeline(&name, yaml).unwrap();
    let r = e.trigger_with(&row, trigger, opts).unwrap();
    wait(s, r["id"].as_str().unwrap()).await
}
async fn run(e: &Arc<Engine>, s: &Arc<Store>, yaml: &str) -> Value {
    run_as(e, s, yaml, "manual", RunOpts::default()).await
}
fn logs(s: &Arc<Store>, id: &str) -> String {
    s.logs(id, 0, 10000).unwrap().iter().map(|l| l["line"].as_str().unwrap().to_string()).collect::<Vec<_>>().join("\n")
}
fn status_of(s: &Arc<Store>, id: &str, job_contains: &str) -> String {
    s.steps(id).unwrap().iter().find(|x| x["job"].as_str().unwrap().contains(job_contains)).map(|x| x["status"].as_str().unwrap().to_string()).unwrap_or_default()
}

#[tokio::test]
async fn matrix_fans_out_and_substitutes() {
    let (e, s, _) = setup();
    let y = "name: mx\nstages:\n  - name: t\n    jobs:\n      - name: test\n        matrix: { v: [\"1\", \"2\", \"3\"] }\n        steps: [ { run: \"echo ver=${{ matrix.v }} env=$MATRIX_V\" } ]\n";
    let r = run(&e, &s, y).await;
    let id = r["id"].as_str().unwrap();
    assert_eq!(r["status"], "success");
    assert_eq!(s.steps(id).unwrap().len(), 3);
    let l = logs(&s, id);
    for v in ["1", "2", "3"] {
        assert!(l.contains(&format!("ver={v} env={v}")), "{l}");
    }
}

#[tokio::test]
async fn when_filters_by_trigger_and_branch() {
    let (e, s, _) = setup();
    let y = "name: wh\nstages:\n  - name: t\n    jobs:\n      - name: always\n        steps: [ { run: echo A } ]\n      - name: deploy\n        steps: [ { run: echo DEPLOYED, when: { trigger: [webhook], branch: [main] } } ]\n";
    let manual = run(&e, &s, y).await;
    assert_eq!(status_of(&s, manual["id"].as_str().unwrap(), "deploy"), "skipped");
    assert_eq!(manual["status"], "success", "a skipped step must not fail the run");
    assert!(!logs(&s, manual["id"].as_str().unwrap()).contains("DEPLOYED"));
    // webhook trigger but wrong branch still skips (no git source => no branch)
    let wh = run_as(&e, &s, y, "webhook", RunOpts { branch: Some("dev".into()), ..Default::default() }).await;
    assert_eq!(status_of(&s, wh["id"].as_str().unwrap(), "deploy"), "skipped");
}

#[tokio::test]
async fn when_trigger_matches_the_kind_of_a_user_started_run() {
    // the API records human-started runs as "manual:<username>"
    let (e, s, _) = setup();
    let y = "name: whm\nstages:\n  - name: t\n    jobs:\n      - name: j\n        steps: [ { run: echo RAN-FOR-MANUAL, when: { trigger: [manual] } }, { run: echo RAN-FOR-PR, when: { trigger: [pr] } } ]\n";
    let r = run_as(&e, &s, y, "manual:alice", RunOpts::default()).await;
    let l = logs(&s, r["id"].as_str().unwrap());
    assert!(l.contains("RAN-FOR-MANUAL"), "{l}");
    assert!(!l.contains("RAN-FOR-PR"));
}

#[tokio::test]
async fn artifacts_are_collected_hashed_and_cannot_escape_the_workspace() {
    let (e, s, dir) = setup();
    // traversal is rejected when the pipeline is saved
    let evil = "name: x\nstages:\n  - name: b\n    jobs:\n      - name: j\n        steps: [ { run: a, artifacts: [\"../outside.txt\"] } ]\n";
    assert!(sentinel_ci::model::Pipeline::parse(evil).is_err());
    // a symlink planted by the build that points outside is skipped at runtime
    let outside = dir.join("outside.txt");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(&outside, "secret").unwrap();
    let y = format!("name: art\nstages:\n  - name: b\n    jobs:\n      - name: build\n        steps:\n          - run: mkdir -p dist && echo hello > dist/app.txt && echo 2 > dist/b.txt && ln -s {} dist/evil.txt\n            artifacts: [\"dist/*.txt\"]\n", outside.display());
    let r = run(&e, &s, &y).await;
    let id = r["id"].as_str().unwrap();
    assert_eq!(r["status"], "success", "{}", logs(&s, id));
    let a = s.artifacts(id).unwrap();
    let paths: Vec<_> = a.iter().map(|x| x["path"].as_str().unwrap()).collect();
    assert_eq!(paths, vec!["dist/app.txt", "dist/b.txt"], "symlink to outside must be skipped: {paths:?}");
    assert_eq!(a[0]["sha256"], sentinel_ci::attest::sha256_hex(b"hello\n"));
    assert!(dir.join("artifacts").join(id).join("dist/app.txt").exists());
    assert!(!dir.join("artifacts").join(id).join("dist/evil.txt").exists());
    assert!(s.verify(id).unwrap().ok, "artifact log lines are part of the attested output");
}

#[tokio::test]
async fn cache_restores_on_second_run_and_never_writes_for_pr_runs() {
    let (e, s, _) = setup();
    let y = "name: ch\nstages:\n  - name: b\n    jobs:\n      - name: install\n        steps:\n          - run: \"[ -d deps ] && echo CACHE-HIT-$(cat deps/x) || (mkdir deps && echo ok > deps/x && echo BUILT)\"\n            cache: { key: \"deps-v1\", paths: [deps] }\n";
    let first = run(&e, &s, y).await;
    let l1 = logs(&s, first["id"].as_str().unwrap());
    assert!(l1.contains("cache miss") && l1.contains("BUILT") && l1.contains("cache saved"), "{l1}");
    let second = run(&e, &s, y).await;
    let l2 = logs(&s, second["id"].as_str().unwrap());
    assert!(l2.contains("cache restored") && l2.contains("CACHE-HIT-ok"), "{l2}");
    // untrusted PR run with a NEW key: builds, but must not populate the cache
    let y2 = y.replace("deps-v1", "deps-v2");
    let pr = run_as(&e, &s, &y2, "pr", RunOpts::default()).await;
    assert!(logs(&s, pr["id"].as_str().unwrap()).contains("cache not saved: pull-request runs are untrusted"));
    let after = run(&e, &s, &y2).await;
    assert!(logs(&s, after["id"].as_str().unwrap()).contains("cache miss"), "PR run must not have written the cache");
}

#[tokio::test]
async fn pr_runs_get_no_secrets_but_normal_runs_do() {
    let (e, s, _) = setup();
    s.put_secret("DEPLOY_TOKEN", "tok-1234567890").unwrap();
    let y = "name: sec\nsecrets: [DEPLOY_TOKEN]\nstages:\n  - name: b\n    jobs:\n      - name: j\n        steps:\n          - run: 'echo \"token=[${DEPLOY_TOKEN:-none}]\"'\n";
    let normal = run(&e, &s, y).await;
    let pr = run_as(&e, &s, y, "pr", RunOpts::default()).await;
    let ln = logs(&s, normal["id"].as_str().unwrap());
    let lp = logs(&s, pr["id"].as_str().unwrap());
    assert!(!ln.contains("tok-1234567890"), "secret must be masked in logs: {ln}");
    assert!(!ln.contains("token=[none]"), "normal run should receive the secret: {ln}");
    assert!(lp.contains("token=[none]"), "PR run must NOT receive secrets: {lp}");
}

#[tokio::test]
async fn approval_pauses_until_a_human_decides() {
    let (e, s, _) = setup();
    let y = "name: ap\nstages:\n  - name: b\n    jobs:\n      - name: j\n        steps: [ { run: echo built } ]\n  - name: d\n    jobs:\n      - name: deploy\n        steps: [ { approval: \"Ship to prod?\" }, { run: echo SHIPPED } ]\n";
    let row = s.upsert_pipeline("ap", y).unwrap();
    // approve path
    let r = e.trigger(&row, "manual").unwrap();
    let id = r["id"].as_str().unwrap().to_string();
    let mut step = 0;
    for _ in 0..200 {
        if let Some((sid, rid, msg)) = e.pending_approvals().first().cloned() {
            assert_eq!(rid, id);
            assert_eq!(msg, "Ship to prod?");
            step = sid;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(step != 0, "approval never became pending");
    assert_eq!(s.run(&id).unwrap().unwrap()["status"], "running", "run is paused, not finished");
    assert!(e.decide(step, true));
    assert!(!e.decide(step, true), "a decision can only be made once");
    let done = wait(&s, &id).await;
    assert_eq!(done["status"], "success");
    assert!(logs(&s, &id).contains("SHIPPED"));
    // reject path
    let r = e.trigger(&row, "manual").unwrap();
    let id2 = r["id"].as_str().unwrap().to_string();
    let mut step2 = 0;
    for _ in 0..200 {
        if let Some((sid, _, _)) = e.pending_approvals().first().cloned() {
            step2 = sid;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(e.decide(step2, false));
    let done = wait(&s, &id2).await;
    assert_eq!(done["status"], "failed");
    assert!(!logs(&s, &id2).contains("SHIPPED"), "rejected deploy must never run");
    assert!(s.verify(&id2).unwrap().ok);
}

#[tokio::test]
async fn cancelling_releases_a_waiting_approval() {
    let (e, s, _) = setup();
    let y = "name: apc\nstages:\n  - name: d\n    jobs:\n      - name: deploy\n        steps: [ { approval: wait }, { run: echo NO } ]\n";
    let row = s.upsert_pipeline("apc", y).unwrap();
    let r = e.trigger(&row, "manual").unwrap();
    let id = r["id"].as_str().unwrap().to_string();
    for _ in 0..200 {
        if !e.pending_approvals().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(e.cancel(&id));
    assert_eq!(wait(&s, &id).await["status"], "cancelled");
    assert!(e.pending_approvals().is_empty());
}

#[tokio::test]
async fn baseline_diff_gate_ignores_legacy_findings_but_blocks_new_ones() {
    let (e, s, dir) = setup();
    let src = dir.join("src-app");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("legacy.py"), "import hashlib\nh = hashlib.md5(b'x')\n").unwrap();
    let y = format!("name: bl\nsource: {}\npolicy: {{ fail_on: medium, max_secrets: 100, new_only: true }}\nstages:\n  - name: s\n    jobs:\n      - name: sast\n        steps: [ {{ scan: sast }} ]\n", src.display());
    let first = run(&e, &s, &y).await;
    assert_eq!(first["status"], "failed", "first run has no baseline: legacy finding fails strictly");
    let second = run(&e, &s, &y).await;
    assert_eq!(second["status"], "success", "same finding is now baseline: {}", logs(&s, second["id"].as_str().unwrap()));
    assert_eq!(second["verdict"]["baseline"]["new"], 0);
    assert_eq!(second["verdict"]["baseline"]["existing"], 1);
    std::fs::write(src.join("new.py"), "import os\nos.system('rm ' + user)\nimport hashlib\nhashlib.sha1(b'y')\n").unwrap();
    let third = run(&e, &s, &y).await;
    assert_eq!(third["status"], "failed", "a genuinely new finding must fail");
    assert!(third["verdict"]["baseline"]["new"].as_u64().unwrap() >= 1);
}

#[tokio::test]
async fn explicit_gate_step_also_honours_the_baseline() {
    let (e, s, dir) = setup();
    let src = dir.join("src-gate");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("legacy.py"), "import hashlib\nh = hashlib.md5(b'x')\n").unwrap();
    let y = format!("name: blg\nsource: {}\npolicy: {{ fail_on: medium, max_secrets: 100, new_only: true }}\nstages:\n  - name: s\n    jobs:\n      - name: sast\n        steps: [ {{ scan: sast }} ]\n  - name: g\n    jobs:\n      - name: policy\n        steps: [ {{ gate: policy }} ]\n", src.display());
    assert_eq!(run(&e, &s, &y).await["status"], "failed", "no baseline yet");
    let second = run(&e, &s, &y).await;
    let id = second["id"].as_str().unwrap();
    assert_eq!(second["status"], "success", "explicit gate must apply the same baseline as the final verdict: {}", logs(&s, id));
    assert!(logs(&s, id).contains("only new findings are judged"));
}

#[tokio::test]
async fn triage_explains_a_failed_step() {
    let (e, s, _) = setup();
    let y = "name: tr\nstages:\n  - name: b\n    jobs:\n      - name: j\n        steps: [ { run: \"definitely-not-a-real-tool --x\" } ]\n";
    let r = run(&e, &s, y).await;
    assert_eq!(r["status"], "failed");
    let id = r["id"].as_str().unwrap();
    let st = s.steps(id).unwrap();
    let failed = st.iter().find(|x| x["status"] == "failed").unwrap();
    let tail: Vec<String> = s.logs(id, 0, 1000).unwrap().iter().filter(|l| l["step_id"] == failed["id"]).map(|l| l["line"].as_str().unwrap().to_string()).collect();
    let hints = sentinel_ci::triage::analyze(&tail, failed["exit_code"].as_i64().map(|c| c as i32));
    assert_eq!(hints[0].cause, "command not found", "{tail:?}");
}

#[tokio::test]
async fn provenance_bundle_verifies_offline_and_detects_tampering() {
    let (e, s, _) = setup();
    let y = "name: pv\nstages:\n  - name: b\n    jobs:\n      - name: j\n        steps: [ { run: \"mkdir -p out && echo v1 > out/a.txt\", artifacts: [\"out/*.txt\"] } ]\n";
    let r = run(&e, &s, y).await;
    let id = r["id"].as_str().unwrap();
    let bundle = sentinel_ci::provenance::build(&s, id).unwrap();
    assert_eq!(bundle["artifacts"][0]["path"], "out/a.txt");
    let rep = sentinel_ci::provenance::verify(&bundle, Some(&s.key));
    assert!(rep.ok, "{:?}", rep.errors);
    assert!(sentinel_ci::provenance::verify(&bundle, None).ok, "keyless chain check");
    let mut bad = bundle.clone();
    bad["attestations"][0]["output_sha256"] = serde_json::json!("deadbeef");
    assert!(!sentinel_ci::provenance::verify(&bad, Some(&s.key)).ok);
    let mut wrong_status = bundle.clone();
    wrong_status["run"]["status"] = serde_json::json!("failed");
    assert!(!sentinel_ci::provenance::verify(&wrong_status, Some(&s.key)).ok);
}

#[tokio::test]
async fn github_commit_status_is_reported_pending_then_final_without_leaking_token() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (e, s, _) = setup();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let seen: Arc<std::sync::Mutex<Vec<String>>> = Default::default();
    let seen2 = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = l.accept().await else { return };
            let seen = seen2.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let mut got = 0;
                // read until the JSON body is complete (headers + content-length)
                loop {
                    let n = sock.read(&mut buf[got..]).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    got += n;
                    let txt = String::from_utf8_lossy(&buf[..got]).to_string();
                    if let Some(h) = txt.find("\r\n\r\n") {
                        let cl = txt.to_ascii_lowercase().split("content-length:").nth(1).and_then(|x| x.split("\r\n").next()).and_then(|x| x.trim().parse::<usize>().ok()).unwrap_or(0);
                        if got >= h + 4 + cl {
                            break;
                        }
                    }
                }
                seen.lock().unwrap().push(String::from_utf8_lossy(&buf[..got]).to_string());
                let _ = sock.write_all(b"HTTP/1.1 201 Created\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}").await;
            });
        }
    });
    s.put_secret("GH_TOKEN", "ghp_supersecrettoken1234567890").unwrap();
    let sha = "0123456789abcdef0123456789abcdef01234567";
    let y = format!("name: gh\ngithub: {{ repo: acme/shop, token_secret: GH_TOKEN, api_url: \"http://{addr}\", context: sentinel/ci }}\nstages:\n  - name: b\n    jobs:\n      - name: j\n        steps: [ {{ run: echo ok }} ]\n");
    let r = run_as(&e, &s, &y, "webhook", RunOpts { sha: Some(sha.into()), ..Default::default() }).await;
    assert_eq!(r["status"], "success");
    for _ in 0..100 {
        if seen.lock().unwrap().len() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let reqs = seen.lock().unwrap().clone();
    assert_eq!(reqs.len(), 2, "pending + final: {reqs:?}");
    for q in &reqs {
        assert!(q.starts_with(&format!("POST /repos/acme/shop/statuses/{sha} ")), "{q}");
        assert!(q.to_ascii_lowercase().contains("authorization: bearer ghp_supersecrettoken1234567890"));
        assert!(q.contains("sentinel/ci"));
    }
    assert!(reqs.iter().any(|q| q.contains("\"state\":\"pending\"")) && reqs.iter().any(|q| q.contains("\"state\":\"success\"")), "{reqs:?}");
    assert!(!logs(&s, r["id"].as_str().unwrap()).contains("ghp_supersecrettoken"), "token must never be logged");
    // a branch name is not a commit: no status is sent
    let before = seen.lock().unwrap().len();
    let _ = run_as(&e, &s, &y, "webhook", RunOpts { branch: Some("main".into()), ..Default::default() }).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(seen.lock().unwrap().len(), before, "no SHA => no status call");
}
