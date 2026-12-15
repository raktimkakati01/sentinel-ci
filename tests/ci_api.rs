//! HTTP-level checks for artifacts, approvals (RBAC + audit), pull-request webhooks, triage and provenance bundles.
use sentinel_ci::{api, engine::Engine, store::Store};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

const ADMIN: &str = "bootstrap-admin-token";
const PW: &str = "correct-horse-battery";

struct T {
    b: String,
    c: reqwest::Client,
    store: Arc<Store>,
}
impl T {
    async fn new() -> T {
        let store = Arc::new(Store::memory().unwrap());
        let dir = std::env::temp_dir().join(format!("sent-capi-{}", uuid::Uuid::new_v4().simple()));
        let engine = Engine::new(store.clone(), dir, 4);
        let app = api::router(api::AppState::new(engine, store.clone(), ADMIN.into()));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let b = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        T { b, c: reqwest::Client::new(), store }
    }
    async fn req(&self, m: &str, path: &str, tok: Option<&str>, body: Option<Value>) -> (u16, Value) {
        let mut r = self.c.request(m.parse().unwrap(), format!("{}/api{path}", self.b));
        if let Some(t) = tok {
            r = r.bearer_auth(t);
        }
        if let Some(b) = body {
            r = r.json(&b);
        }
        let resp = r.send().await.unwrap();
        let st = resp.status().as_u16();
        (st, resp.json().await.unwrap_or(Value::Null))
    }
    async fn login(&self, name: &str, role: &str) -> String {
        let (s, v) = self.req("POST", "/users", Some(ADMIN), Some(json!({"username":name,"password":PW,"role":role}))).await;
        assert_eq!(s, 200, "{v}");
        let (_, v) = self.req("POST", "/auth/login", None, Some(json!({"username":name,"password":PW}))).await;
        v["token"].as_str().unwrap().to_string()
    }
    async fn wait_run(&self, id: &str) -> Value {
        for _ in 0..600 {
            let (_, r) = self.req("GET", &format!("/runs/{id}"), Some(ADMIN), None).await;
            if !matches!(r["status"].as_str().unwrap_or("queued"), "queued" | "running") {
                return r;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("run did not finish")
    }
}

#[tokio::test]
async fn artifacts_download_and_reject_unknown_or_tampered_files() {
    let t = T::new().await;
    let y = "name: art\nstages:\n  - name: b\n    jobs:\n      - name: j\n        steps: [ { run: \"mkdir -p out && printf PAYLOAD > out/r.bin\", artifacts: [\"out/r.bin\"] } ]\n";
    let (_, p) = t.req("POST", "/pipelines", Some(ADMIN), Some(json!({"yaml": y}))).await;
    let (_, r) = t.req("POST", &format!("/pipelines/{}/run", p["id"].as_str().unwrap()), Some(ADMIN), None).await;
    let id = r["id"].as_str().unwrap().to_string();
    assert_eq!(t.wait_run(&id).await["status"], "success");
    let (s, list) = t.req("GET", &format!("/runs/{id}/artifacts"), Some(ADMIN), None).await;
    assert_eq!(s, 200);
    assert_eq!(list[0]["path"], "out/r.bin");
    let url = format!("{}/api/runs/{id}/artifacts/out/r.bin", t.b);
    let ok = t.c.get(&url).bearer_auth(ADMIN).send().await.unwrap();
    assert_eq!(ok.status(), 200);
    assert!(ok.headers()["content-disposition"].to_str().unwrap().contains("attachment"));
    assert_eq!(ok.headers()["x-content-type-options"], "nosniff");
    assert_eq!(ok.bytes().await.unwrap().as_ref(), b"PAYLOAD");
    for bad in ["../../etc/passwd", "out/other.bin", "%2e%2e/%2e%2e/etc/passwd"] {
        let r = t.c.get(format!("{}/api/runs/{id}/artifacts/{bad}", t.b)).bearer_auth(ADMIN).send().await.unwrap();
        assert!(r.status() == 404 || r.status() == 400, "{bad} => {}", r.status());
    }
    assert_eq!(t.c.get(&url).send().await.unwrap().status(), 401, "artifacts need auth");
}

#[tokio::test]
async fn approvals_http_rbac_and_audit() {
    let t = T::new().await;
    let viewer = t.login("vera", "viewer").await;
    let dev = t.login("dan", "developer").await;
    let y = "name: ap\nstages:\n  - name: d\n    jobs:\n      - name: deploy\n        steps: [ { approval: \"Deploy?\" }, { run: echo SHIPPED } ]\n";
    let (_, p) = t.req("POST", "/pipelines", Some(ADMIN), Some(json!({"yaml": y}))).await;
    let (_, r) = t.req("POST", &format!("/pipelines/{}/run", p["id"].as_str().unwrap()), Some(&dev), None).await;
    let id = r["id"].as_str().unwrap().to_string();
    let mut step = 0;
    for _ in 0..200 {
        let (_, list) = t.req("GET", "/approvals", Some(&viewer), None).await;
        if let Some(a) = list.as_array().and_then(|a| a.first()) {
            assert_eq!(a["message"], "Deploy?");
            step = a["step_id"].as_i64().unwrap();
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(step != 0);
    let path = format!("/approvals/{step}/approve");
    assert_eq!(t.req("POST", &path, Some(&viewer), None).await.0, 403, "viewers cannot approve");
    assert_eq!(t.req("POST", &path, None, None).await.0, 401);
    assert_eq!(t.req("POST", &format!("/approvals/{step}/maybe"), Some(&dev), None).await.0, 400);
    assert_eq!(t.req("POST", &path, Some(&dev), None).await.0, 200);
    assert_eq!(t.req("POST", &path, Some(&dev), None).await.0, 404, "already decided");
    assert_eq!(t.wait_run(&id).await["status"], "success");
    let (_, audit) = t.req("GET", "/audit", Some(ADMIN), None).await;
    assert!(audit.as_array().unwrap().iter().any(|a| a["action"] == "approval.approve" && a["actor"] == "dan"), "{audit}");
}

#[tokio::test]
async fn pull_request_webhook_builds_untrusted_and_respects_opt_in() {
    let t = T::new().await;
    let off = "name: pr-off\non: { webhook: true }\nstages:\n  - name: a\n    jobs:\n      - name: j\n        steps: [ { run: echo hi } ]\n";
    let (_, p) = t.req("POST", "/pipelines", Some(ADMIN), Some(json!({"yaml": off}))).await;
    let hook = |tok: &str| format!("{}/api/hooks/{tok}", t.b);
    let payload = json!({"action":"opened","number":7,"pull_request":{"head":{"sha":"abcdef1234567"}}});
    let r = t.c.post(hook(p["hook_token"].as_str().unwrap())).header("x-github-event", "pull_request").json(&payload).send().await.unwrap();
    let v: Value = r.json().await.unwrap();
    assert!(v["ignored"].as_str().unwrap().contains("pull_requests"), "PRs are opt-in: {v}");

    let on = "name: pr-on\non: { webhook: true, pull_requests: true }\nstages:\n  - name: a\n    jobs:\n      - name: j\n        steps: [ { run: echo hi } ]\n";
    let (_, p2) = t.req("POST", "/pipelines", Some(ADMIN), Some(json!({"yaml": on}))).await;
    let tok = p2["hook_token"].as_str().unwrap();
    let closed = json!({"action":"closed","number":7});
    let v: Value = t.c.post(hook(tok)).header("x-github-event", "pull_request").json(&closed).send().await.unwrap().json().await.unwrap();
    assert!(v["ignored"].is_string(), "closed PRs are ignored: {v}");
    let r = t.c.post(hook(tok)).header("x-github-event", "pull_request").json(&payload).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let run: Value = r.json().await.unwrap();
    assert_eq!(run["trigger"], "pr");
    assert_eq!(t.wait_run(run["id"].as_str().unwrap()).await["status"], "success");
}

#[tokio::test]
async fn triage_and_bundle_endpoints() {
    let t = T::new().await;
    let y = "name: tb\nstages:\n  - name: b\n    jobs:\n      - name: j\n        steps: [ { run: \"nonexistent-binary-xyz\" } ]\n";
    let (_, p) = t.req("POST", "/pipelines", Some(ADMIN), Some(json!({"yaml": y}))).await;
    let (_, r) = t.req("POST", &format!("/pipelines/{}/run", p["id"].as_str().unwrap()), Some(ADMIN), None).await;
    let id = r["id"].as_str().unwrap().to_string();
    assert_eq!(t.wait_run(&id).await["status"], "failed");
    let (s, tri) = t.req("GET", &format!("/runs/{id}/triage"), Some(ADMIN), None).await;
    assert_eq!(s, 200);
    assert_eq!(tri["failed_steps"][0]["hints"][0]["cause"], "command not found", "{tri}");
    let resp = t.c.get(format!("{}/api/runs/{id}/bundle", t.b)).bearer_auth(ADMIN).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert!(resp.headers()["content-disposition"].to_str().unwrap().contains("sentinel-provenance-"));
    let bundle: Value = resp.json().await.unwrap();
    assert!(sentinel_ci::provenance::verify(&bundle, Some(&t.store.key)).ok);
    assert_eq!(t.req("GET", "/runs/nope/bundle", Some(ADMIN), None).await.0, 404);
}
