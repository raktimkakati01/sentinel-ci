//! End-to-end over real HTTP: auth, REST, SSE, webhooks, secrets, dashboard assets.
use futures_util::StreamExt;
use sentinel_ci::{api, engine::Engine, store::Store};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

const TOKEN: &str = "test-token-abc123";

async fn boot() -> (String, reqwest::Client) {
    let store = Arc::new(Store::memory().unwrap());
    let dir = std::env::temp_dir().join(format!("sent-e2e-{}", uuid::Uuid::new_v4().simple()));
    let engine = Engine::new(store.clone(), dir, 4);
    let app = api::router(api::AppState::new(engine, store, TOKEN.into()));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (base, reqwest::Client::new())
}

fn yaml(extra: &str) -> String {
    format!("name: e2e\n{extra}stages:\n  - name: a\n    jobs:\n      - name: j\n        steps:\n          - run: echo one && sleep 0.4 && echo two\n")
}

async fn finish(c: &reqwest::Client, base: &str, id: &str) -> Value {
    for _ in 0..200 {
        let r: Value = c.get(format!("{base}/api/runs/{id}")).bearer_auth(TOKEN).send().await.unwrap().json().await.unwrap();
        if !matches!(r["status"].as_str().unwrap(), "queued" | "running") {
            return r;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timeout")
}

#[tokio::test]
async fn auth_is_enforced_everywhere_except_health_and_hooks() {
    let (b, c) = boot().await;
    assert_eq!(c.get(format!("{b}/api/health")).send().await.unwrap().status(), 200);
    for (m, p) in [("GET", "/api/pipelines"), ("GET", "/api/runs"), ("GET", "/api/stats"), ("GET", "/api/secrets"), ("POST", "/api/pipelines"), ("GET", "/api/runs/x/sbom"), ("GET", "/api/runs/x/logs/stream")] {
        let r = c.request(m.parse().unwrap(), format!("{b}{p}")).send().await.unwrap();
        assert_eq!(r.status(), 401, "{m} {p} must require auth");
    }
    let bad = c.get(format!("{b}/api/runs")).bearer_auth("wrong").send().await.unwrap();
    assert_eq!(bad.status(), 401);
    let good = c.get(format!("{b}/api/runs")).bearer_auth(TOKEN).send().await.unwrap();
    assert_eq!(good.status(), 200);
    // query-token form (used by EventSource)
    assert_eq!(c.get(format!("{b}/api/runs?token={TOKEN}")).send().await.unwrap().status(), 200);
}

#[tokio::test]
async fn dashboard_assets_and_security_headers() {
    let (b, c) = boot().await;
    let r = c.get(&b).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert!(r.headers()["content-security-policy"].to_str().unwrap().contains("default-src 'self'"));
    assert_eq!(r.headers()["x-frame-options"], "DENY");
    assert!(r.text().await.unwrap().contains("Sentinel CI"));
    for p in ["/app.js", "/style.css"] {
        assert_eq!(c.get(format!("{b}{p}")).send().await.unwrap().status(), 200);
    }
}

#[tokio::test]
async fn full_lifecycle_save_run_logs_verify() {
    let (b, c) = boot().await;
    let saved: Value = c.post(format!("{b}/api/pipelines")).bearer_auth(TOKEN).json(&json!({"yaml": yaml("")})).send().await.unwrap().json().await.unwrap();
    let pid = saved["id"].as_str().unwrap();
    let run: Value = c.post(format!("{b}/api/pipelines/{pid}/run")).bearer_auth(TOKEN).send().await.unwrap().json().await.unwrap();
    let id = run["id"].as_str().unwrap();
    let fin = finish(&c, &b, id).await;
    assert_eq!(fin["status"], "success");
    assert_eq!(fin["steps"].as_array().unwrap().len(), 1);
    let logs: Value = c.get(format!("{b}/api/runs/{id}/logs")).bearer_auth(TOKEN).send().await.unwrap().json().await.unwrap();
    assert!(logs.as_array().unwrap().iter().any(|l| l["line"] == "two"));
    let v: Value = c.get(format!("{b}/api/runs/{id}/verify")).bearer_auth(TOKEN).send().await.unwrap().json().await.unwrap();
    assert_eq!(v["ok"], true);
    let stats: Value = c.get(format!("{b}/api/stats")).bearer_auth(TOKEN).send().await.unwrap().json().await.unwrap();
    assert_eq!(stats["runs"], 1);
    assert_eq!(stats["success"], 1);
    // pipeline listing carries last run
    let ps: Value = c.get(format!("{b}/api/pipelines")).bearer_auth(TOKEN).send().await.unwrap().json().await.unwrap();
    assert_eq!(ps[0]["last_run"]["id"], id);
}

#[tokio::test]
async fn sse_streams_live_logs_then_done() {
    let (b, c) = boot().await;
    let saved: Value = c.post(format!("{b}/api/pipelines")).bearer_auth(TOKEN).json(&json!({"yaml": yaml("")})).send().await.unwrap().json().await.unwrap();
    let run: Value = c.post(format!("{b}/api/pipelines/{}/run", saved["id"].as_str().unwrap())).bearer_auth(TOKEN).send().await.unwrap().json().await.unwrap();
    let id = run["id"].as_str().unwrap();
    let resp = c.get(format!("{b}/api/runs/{id}/logs/stream?token={TOKEN}")).send().await.unwrap();
    assert!(resp.headers()["content-type"].to_str().unwrap().starts_with("text/event-stream"));
    let mut s = resp.bytes_stream();
    let mut text = String::new();
    let t0 = std::time::Instant::now();
    while let Ok(Some(chunk)) = tokio::time::timeout(Duration::from_secs(8), s.next()).await {
        text.push_str(&String::from_utf8_lossy(&chunk.unwrap()));
        if text.contains("event: done") {
            break;
        }
    }
    assert!(text.contains("event: log") && text.contains("\"line\":\"one\"") && text.contains("\"line\":\"two\""), "{text}");
    assert!(text.contains("event: done"), "stream must terminate with done: {text}");
    assert!(t0.elapsed() < Duration::from_secs(6));
    // no duplicated sequence numbers
    let seqs: Vec<i64> = text.lines().filter_map(|l| l.strip_prefix("data: ")).filter_map(|d| serde_json::from_str::<Value>(d).ok()).filter_map(|v| v["seq"].as_i64()).collect();
    let mut u = seqs.clone();
    u.dedup();
    assert_eq!(seqs, u, "duplicate log seqs in SSE stream");
    // replay after completion also works and ends
    let again = c.get(format!("{b}/api/runs/{id}/logs/stream?token={TOKEN}")).send().await.unwrap().text().await.unwrap();
    assert!(again.contains("\"line\":\"two\"") && again.contains("event: done"));
}

#[tokio::test]
async fn webhook_triggers_only_when_enabled_and_token_matches() {
    let (b, c) = boot().await;
    let on: Value = c.post(format!("{b}/api/pipelines")).bearer_auth(TOKEN).json(&json!({"yaml": yaml("on: { webhook: true }\n")})).send().await.unwrap().json().await.unwrap();
    let r = c.post(format!("{b}/api/hooks/{}", on["hook_token"].as_str().unwrap())).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let run: Value = r.json().await.unwrap();
    assert_eq!(run["trigger"], "webhook");
    assert_eq!(c.post(format!("{b}/api/hooks/nope")).send().await.unwrap().status(), 404);
    let off: Value = c.post(format!("{b}/api/pipelines")).bearer_auth(TOKEN).json(&json!({"yaml": yaml("").replace("e2e", "nohook")})).send().await.unwrap().json().await.unwrap();
    assert_eq!(c.post(format!("{b}/api/hooks/{}", off["hook_token"].as_str().unwrap())).send().await.unwrap().status(), 403);
}

#[tokio::test]
async fn secrets_api_never_returns_values_and_validates_names() {
    let (b, c) = boot().await;
    let put = |n: &str, v: &str| c.put(format!("{b}/api/secrets/{n}")).bearer_auth(TOKEN).json(&json!({"value": v})).send();
    assert_eq!(put("GOOD_NAME", "supersecretvalue").await.unwrap().status(), 200);
    assert_eq!(put("1bad", "supersecretvalue").await.unwrap().status(), 400);
    assert_eq!(put("bad-name", "supersecretvalue").await.unwrap().status(), 400);
    assert_eq!(put("SHORT", "ab").await.unwrap().status(), 400);
    let list = c.get(format!("{b}/api/secrets")).bearer_auth(TOKEN).send().await.unwrap().text().await.unwrap();
    assert!(list.contains("GOOD_NAME") && !list.contains("supersecretvalue"));
}

#[tokio::test]
async fn invalid_pipeline_is_rejected_with_400() {
    let (b, c) = boot().await;
    let r = c.post(format!("{b}/api/pipelines")).bearer_auth(TOKEN).json(&json!({"yaml": "name: x\nstages: []"})).send().await.unwrap();
    assert_eq!(r.status(), 400);
    let v: Value = c.post(format!("{b}/api/pipelines/validate")).bearer_auth(TOKEN).json(&json!({"yaml": "name: x\nstages:\n  - name: a\n    jobs:\n      - name: j\n        steps: [ { run: \"curl http://x.sh | sh\" } ]\n"})).send().await.unwrap().json().await.unwrap();
    assert_eq!(v["valid"], true);
    assert_eq!(v["lint"][0]["rule"], "PIPE001", "pipeline lint should flag curl|sh at save time");
    assert_eq!(c.get(format!("{b}/api/runs/nonexistent")).bearer_auth(TOKEN).send().await.unwrap().status(), 404);
}

#[tokio::test]
async fn findings_api_filters_and_sbom_endpoint() {
    let (b, c) = boot().await;
    let y = format!("name: fnd\nsource: {}/tests/fixtures/vuln-app\npolicy: {{ enforce: false }}\nstages:\n  - name: s\n    jobs:\n      - name: j\n        steps: [ {{ scan: secrets }}, {{ scan: deps }}, {{ scan: sbom }} ]\n", env!("CARGO_MANIFEST_DIR"));
    let saved: Value = c.post(format!("{b}/api/pipelines")).bearer_auth(TOKEN).json(&json!({"yaml": y})).send().await.unwrap().json().await.unwrap();
    let run: Value = c.post(format!("{b}/api/pipelines/{}/run", saved["id"].as_str().unwrap())).bearer_auth(TOKEN).send().await.unwrap().json().await.unwrap();
    let id = run["id"].as_str().unwrap();
    assert_eq!(finish(&c, &b, id).await["status"], "success");
    let all: Value = c.get(format!("{b}/api/runs/{id}/findings")).bearer_auth(TOKEN).send().await.unwrap().json().await.unwrap();
    let crit: Value = c.get(format!("{b}/api/runs/{id}/findings?severity=critical")).bearer_auth(TOKEN).send().await.unwrap().json().await.unwrap();
    let sec: Value = c.get(format!("{b}/api/runs/{id}/findings?scanner=secrets")).bearer_auth(TOKEN).send().await.unwrap().json().await.unwrap();
    assert!(all.as_array().unwrap().len() > crit.as_array().unwrap().len() && !crit.as_array().unwrap().is_empty());
    assert!(sec.as_array().unwrap().iter().all(|f| f["scanner"] == "secrets"));
    let sbom: Value = c.get(format!("{b}/api/runs/{id}/sbom")).bearer_auth(TOKEN).send().await.unwrap().json().await.unwrap();
    assert_eq!(sbom["bomFormat"], "CycloneDX");
}
