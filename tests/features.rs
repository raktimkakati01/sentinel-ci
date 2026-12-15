//! Harness for git checkout, Docker isolation and notifications.
use sentinel_ci::engine::{Engine, RunOpts};
use sentinel_ci::store::Store;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

fn setup() -> (Arc<Engine>, Arc<Store>) {
    let store = Arc::new(Store::memory().unwrap());
    let dir = std::env::temp_dir().join(format!("sent-feat-{}", uuid::Uuid::new_v4().simple()));
    (Engine::new(store.clone(), dir, 4), store)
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
async fn run(e: &Arc<Engine>, s: &Arc<Store>, yaml: &str, opts: RunOpts) -> Value {
    let name = sentinel_ci::model::Pipeline::parse(yaml).unwrap().name;
    let row = s.upsert_pipeline(&name, yaml).unwrap();
    let r = e.trigger_with(&row, "test", opts).unwrap();
    wait(s, r["id"].as_str().unwrap()).await
}
fn log_text(s: &Arc<Store>, id: &str) -> String {
    s.logs(id, 0, 10000).unwrap().iter().map(|l| l["line"].as_str().unwrap().to_string()).collect::<Vec<_>>().join("\n")
}
fn git(dir: &Path, args: &[&str]) -> String {
    let o = Command::new("git")
        .args(["-c", "user.email=t@t", "-c", "user.name=t", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main"])
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(o.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}
/// A throwaway repo with `main` (README) and `feature` (FEATURE.txt) branches.
fn make_repo() -> PathBuf {
    let d = std::env::temp_dir().join(format!("sent-repo-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&d).unwrap();
    git(&d, &["init", "-q"]);
    std::fs::write(d.join("README.md"), "hello from main\n").unwrap();
    git(&d, &["add", "."]);
    git(&d, &["commit", "-q", "-m", "init"]);
    git(&d, &["checkout", "-q", "-b", "feature"]);
    std::fs::write(d.join("FEATURE.txt"), "feature branch only\n").unwrap();
    git(&d, &["add", "."]);
    git(&d, &["commit", "-q", "-m", "feature"]);
    git(&d, &["checkout", "-q", "main"]);
    d
}
fn git_pipeline(name: &str, repo: &Path, extra: &str) -> String {
    format!("name: {name}\ngit: {{ url: \"file://{}\", branch: main }}\n{extra}stages:\n  - name: b\n    jobs:\n      - name: j\n        steps:\n          - run: ls && (cat FEATURE.txt 2>/dev/null || echo no-feature)\n", repo.display())
}

#[tokio::test]
async fn git_checkout_records_commit_and_attests_it() {
    let (e, s) = setup();
    let repo = make_repo();
    let r = run(&e, &s, &git_pipeline("g1", &repo, ""), RunOpts::default()).await;
    let id = r["id"].as_str().unwrap();
    assert_eq!(r["status"], "success", "{}", log_text(&s, id));
    let head = git(&repo, &["rev-parse", "main"]);
    assert_eq!(r["commit"], head.as_str());
    assert_eq!(r["branch"], "main");
    let t = log_text(&s, id);
    assert!(t.contains("README.md") && t.contains("no-feature"), "{t}");
    let steps = s.steps(id).unwrap();
    assert!(steps.iter().any(|x| x["kind"] == "checkout" && x["status"] == "success"));
    let atts = s.attestations(id).unwrap();
    assert!(atts.last().unwrap().subject.contains(&head[..12]), "run attestation must bind the commit: {:?}", atts.last().unwrap().subject);
    assert!(s.verify(id).unwrap().ok);
}

#[tokio::test]
async fn webhook_branch_override_checks_out_that_branch() {
    let (e, s) = setup();
    let repo = make_repo();
    let r = run(&e, &s, &git_pipeline("g2", &repo, ""), RunOpts { branch: Some("feature".into()), ..Default::default() }).await;
    let id = r["id"].as_str().unwrap();
    assert_eq!(r["status"], "success", "{}", log_text(&s, id));
    assert_eq!(r["branch"], "feature");
    assert_eq!(r["commit"], git(&repo, &["rev-parse", "feature"]).as_str());
    assert!(log_text(&s, id).contains("feature branch only"));
}

#[tokio::test]
async fn failed_clone_fails_the_run_and_skips_everything() {
    let (e, s) = setup();
    let y = "name: g3\ngit: { url: \"file:///definitely/not/a/repo\" }\nstages:\n  - name: b\n    jobs:\n      - name: j\n        steps: [ { run: echo never } ]\n";
    let r = run(&e, &s, y, RunOpts::default()).await;
    let id = r["id"].as_str().unwrap();
    assert_eq!(r["status"], "failed");
    let steps = s.steps(id).unwrap();
    assert!(steps.iter().any(|x| x["kind"] == "checkout" && x["status"] == "failed"));
    assert!(steps.iter().any(|x| x["name"] == "echo never" && x["status"] == "skipped"));
    assert!(!log_text(&s, id).contains("\nnever"));
    assert!(s.verify(id).unwrap().ok, "{:?}", s.verify(id).unwrap());
}

#[tokio::test]
async fn git_url_secret_substitution_is_masked() {
    let (e, s) = setup();
    let repo = make_repo();
    s.put_secret("REPO_PATH", repo.to_str().unwrap()).unwrap();
    let y = "name: g4\ngit: { url: \"file://${REPO_PATH}\", branch: main }\nstages:\n  - name: b\n    jobs:\n      - name: j\n        steps: [ { run: ls } ]\n";
    let r = run(&e, &s, y, RunOpts::default()).await;
    let id = r["id"].as_str().unwrap();
    assert_eq!(r["status"], "success", "{}", log_text(&s, id));
    let t = log_text(&s, id);
    assert!(!t.contains(repo.to_str().unwrap()), "secret leaked into logs: {t}");
    assert!(t.contains("README.md"));
}

#[test]
fn git_and_image_inputs_are_validated() {
    use sentinel_ci::model::Pipeline;
    let base = |g: &str| format!("name: x\n{g}\nstages:\n  - name: a\n    jobs:\n      - name: j\n        steps: [ {{ run: a }} ]\n");
    for bad in [
        "git: { url: \"--upload-pack=touch /tmp/pwn\" }",
        "git: { url: \"ext::sh -c touch% /tmp/pwn\" }",
        "git: { url: \"https://x.com/a b\" }",
        "git: { url: \"https://x.com/r\", branch: \"--evil\" }",
        "git: { url: \"https://x.com/r\", branch: \"a..b\" }",
        "git: { url: \"https://x.com/r\" }\nsource: .",
        "image: \"-v /:/host alpine\"",
        "image: \"alpine; rm -rf /\"",
        "notify: { url: \"ftp://x\" }",
        "notify: { url: \"https://x\", on: sometimes }",
        "on: { branches: [ \"--x\" ] }",
    ] {
        assert!(Pipeline::parse(&base(bad)).is_err(), "should reject: {bad}");
    }
    for good in ["git: { url: \"https://github.com/o/r.git\", branch: release/1.2 }", "git: { url: \"git@github.com:o/r.git\" }", "image: \"debian:bookworm-slim\"", "image: \"ghcr.io/o/i@sha256:abc\""] {
        assert!(Pipeline::parse(&base(good)).is_ok(), "should accept: {good}");
    }
}

// ---------------- docker ----------------
const IMG: &str = "debian:bookworm-slim";
fn docker_ready() -> bool {
    let up = Command::new("docker").args(["info"]).output().map(|o| o.status.success()).unwrap_or(false);
    up && Command::new("docker").args(["image", "inspect", IMG]).output().map(|o| o.status.success()).unwrap_or(false)
}

#[tokio::test]
async fn docker_steps_are_isolated() {
    if !docker_ready() {
        eprintln!("SKIPPED: docker daemon or {IMG} not available");
        return;
    }
    let (e, s) = setup();
    unsafe { std::env::set_var("SENTINEL_TOKEN", "host-token-should-not-leak") };
    let y = format!(
        "name: dk\nimage: {IMG}\nenv: {{ FROM_PIPE: pv }}\nstages:\n  - name: a\n    jobs:\n      - name: j\n        steps:\n          - run: |\n              . /etc/os-release && echo \"os=$ID\"\n              echo \"tok=${{SENTINEL_TOKEN:-unset}} pipe=$FROM_PIPE ci=$CI\"\n              grep CapEff /proc/self/status\n              echo from-container > made-in-container.txt\n          - name: offline\n            run: (getent hosts example.com >/dev/null && echo reachable) || echo isolated\n            network: false\n"
    );
    let r = run(&e, &s, &y, RunOpts::default()).await;
    let id = r["id"].as_str().unwrap();
    let t = log_text(&s, id);
    assert_eq!(r["status"], "success", "{t}");
    assert!(t.contains("os=debian"), "did not run in the container: {t}");
    assert!(t.contains("tok=unset pipe=pv ci=true"), "{t}");
    assert!(t.contains("CapEff:\t0000000000000000"), "capabilities not dropped: {t}");
    assert!(t.contains("isolated"), "network:false must cut the network: {t}");
    let ws = e.data_dir.join("workspaces").join(id).join("made-in-container.txt");
    assert!(ws.exists(), "workspace bind mount must persist files");
    assert!(s.verify(id).unwrap().ok);
}

#[tokio::test]
async fn docker_timeout_removes_the_container() {
    if !docker_ready() {
        eprintln!("SKIPPED: docker daemon or {IMG} not available");
        return;
    }
    let (e, s) = setup();
    let y = format!("name: dkt\nstages:\n  - name: a\n    jobs:\n      - name: j\n        steps:\n          - run: sleep 60\n            image: {IMG}\n            timeout_secs: 2\n");
    let t0 = std::time::Instant::now();
    let r = run(&e, &s, &y, RunOpts::default()).await;
    assert_eq!(r["status"], "failed");
    assert!(t0.elapsed() < Duration::from_secs(20), "{:?}", t0.elapsed());
    tokio::time::sleep(Duration::from_millis(500)).await;
    let out = Command::new("docker").args(["ps", "-q", "--filter", &format!("name=sentinel-{}", &r["id"].as_str().unwrap()[..8])]).output().unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).trim().is_empty(), "container still running after timeout");
}

// ---------------- notifications ----------------
async fn capture_server() -> (String, Arc<std::sync::Mutex<Vec<Value>>>) {
    use axum::{routing::post, Json, Router};
    let got: Arc<std::sync::Mutex<Vec<Value>>> = Default::default();
    let g = got.clone();
    let app = Router::new().route("/hook", post(move |Json(v): Json<Value>| { let g = g.clone(); async move { g.lock().unwrap().push(v); "ok" } }));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/hook", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (url, got)
}

#[tokio::test]
async fn notifications_fire_on_failure_and_respect_always() {
    let (e, s) = setup();
    let (url, got) = capture_server().await;
    let mk = |name: &str, cmd: &str, on: &str| format!("name: {name}\nnotify: {{ url: \"{url}\"{on} }}\nstages:\n  - name: a\n    jobs:\n      - name: j\n        steps: [ {{ run: \"{cmd}\" }} ]\n");
    run(&e, &s, &mk("n-ok", "true", ""), RunOpts::default()).await; // success + default(on failure) => silent
    run(&e, &s, &mk("n-bad", "exit 1", ""), RunOpts::default()).await;
    run(&e, &s, &mk("n-all", "true", ", on: always"), RunOpts::default()).await;
    for _ in 0..40 {
        if got.lock().unwrap().len() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let v = got.lock().unwrap().clone();
    assert_eq!(v.len(), 2, "expected exactly failure + always notifications: {v:?}");
    let bad = v.iter().find(|x| x["pipeline"] == "n-bad").expect("failure notification");
    assert!(bad["text"].as_str().unwrap().contains('❌') && bad["status"] == "failed");
    let all = v.iter().find(|x| x["pipeline"] == "n-all").expect("always notification");
    assert!(all["text"].as_str().unwrap().contains('✅'));
}
