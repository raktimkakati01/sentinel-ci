//! Users, roles (RBAC), sessions, brute-force protection, audit log and signed webhooks — over real HTTP.
use sentinel_ci::{api, engine::Engine, store::Store};
use serde_json::{json, Value};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

const ADMIN_TOKEN: &str = "bootstrap-admin-token";
const PW: &str = "correct-horse-battery";

struct T {
    b: String,
    c: reqwest::Client,
}
impl T {
    async fn new() -> T {
        let store = Arc::new(Store::memory().unwrap());
        let dir = std::env::temp_dir().join(format!("sent-auth-{}", uuid::Uuid::new_v4().simple()));
        let engine = Engine::new(store.clone(), dir, 4);
        let app = api::router(api::AppState::new(engine, store, ADMIN_TOKEN.into()));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let b = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        T { b, c: reqwest::Client::new() }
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
    async fn mkuser(&self, name: &str, role: &str) -> String {
        let (s, v) = self.req("POST", "/users", Some(ADMIN_TOKEN), Some(json!({"username":name,"password":PW,"role":role}))).await;
        assert_eq!(s, 200, "{v}");
        let (s, v) = self.req("POST", "/auth/login", None, Some(json!({"username":name,"password":PW}))).await;
        assert_eq!(s, 200, "{v}");
        v["token"].as_str().unwrap().to_string()
    }
}

type Case = (&'static str, String, Option<Value>, u16, u16, u16);

const PIPE: &str = "name: p1\non: { webhook: true }\nstages:\n  - name: a\n    jobs:\n      - name: j\n        steps: [ { run: echo hi } ]\n";

#[tokio::test]
async fn rbac_matrix() {
    let t = T::new().await;
    let viewer = t.mkuser("vera", "viewer").await;
    let dev = t.mkuser("dan", "developer").await;
    let admin = t.mkuser("ada", "admin").await;
    let (_, saved) = t.req("POST", "/pipelines", Some(&admin), Some(json!({"yaml": PIPE}))).await;
    let pid = saved["id"].as_str().unwrap();

    // (method, path, body, viewer, developer, admin) expected statuses
    let secret = || Some(json!({"value":"abcdefgh"}));
    let cases: Vec<Case> = vec![
        ("GET", "/pipelines".into(), None, 200, 200, 200),
        ("GET", "/runs".into(), None, 200, 200, 200),
        ("GET", "/stats".into(), None, 200, 200, 200),
        ("GET", "/auth/me".into(), None, 200, 200, 200),
        ("POST", format!("/pipelines/{pid}/run"), None, 403, 200, 200),
        ("POST", "/pipelines/validate".into(), Some(json!({"yaml": PIPE})), 403, 200, 200),
        ("POST", "/pipelines".into(), Some(json!({"yaml": PIPE})), 403, 403, 200),
        ("PUT", "/secrets/FOO_BAR".into(), secret(), 403, 403, 200),
        ("DELETE", "/secrets/FOO_BAR".into(), None, 403, 403, 200),
        ("GET", "/users".into(), None, 403, 403, 200),
        ("GET", "/audit".into(), None, 403, 403, 200),
        ("POST", "/users".into(), Some(json!({"username":"zed","password":PW,"role":"viewer"})), 403, 403, 200),
        ("DELETE", format!("/pipelines/{pid}"), None, 403, 403, 200),
    ];
    for (m, p, body, v, d, a) in cases {
        for (who, tok, want) in [("viewer", &viewer, v), ("developer", &dev, d), ("admin", &admin, a)] {
            let (got, resp) = t.req(m, &p, Some(tok), body.clone()).await;
            assert_eq!(got, want, "{who} {m} {p} -> {resp}");
        }
    }
}

#[tokio::test]
async fn non_admins_never_see_hook_tokens_or_password_hashes() {
    let t = T::new().await;
    let viewer = t.mkuser("vera", "viewer").await;
    t.req("POST", "/pipelines", Some(ADMIN_TOKEN), Some(json!({"yaml": PIPE}))).await;
    let (_, as_admin) = t.req("GET", "/pipelines", Some(ADMIN_TOKEN), None).await;
    assert!(as_admin[0]["hook_token"].is_string());
    let (_, as_viewer) = t.req("GET", "/pipelines", Some(&viewer), None).await;
    assert!(as_viewer[0].get("hook_token").is_none(), "{as_viewer}");
    let (_, one) = t.req("GET", &format!("/pipelines/{}", as_admin[0]["id"].as_str().unwrap()), Some(&viewer), None).await;
    assert!(one.get("hook_token").is_none());
    let (_, users) = t.req("GET", "/users", Some(ADMIN_TOKEN), None).await;
    assert!(!users.to_string().contains("pbkdf2") && !users.to_string().contains("password"), "{users}");
}

#[tokio::test]
async fn login_failures_are_uniform_and_brute_force_is_throttled() {
    let t = T::new().await;
    t.mkuser("bob", "viewer").await;
    let (s1, v1) = t.req("POST", "/auth/login", None, Some(json!({"username":"bob","password":"wrong-password"}))).await;
    let (s2, v2) = t.req("POST", "/auth/login", None, Some(json!({"username":"nobody","password":"wrong-password"}))).await;
    assert_eq!((s1, &v1), (s2, &v2), "unknown user and wrong password must look identical");
    assert_eq!(s1, 401);
    for _ in 0..4 {
        t.req("POST", "/auth/login", None, Some(json!({"username":"bob","password":"nope-nope-nope"}))).await;
    }
    let (s, _) = t.req("POST", "/auth/login", None, Some(json!({"username":"bob","password":PW}))).await;
    assert_eq!(s, 429, "5 failures must lock the account for a minute, even for the right password");
}

#[tokio::test]
async fn sessions_end_on_logout_password_change_disable_and_delete() {
    let t = T::new().await;
    let tok = t.mkuser("sam", "developer").await;
    assert_eq!(t.req("GET", "/auth/me", Some(&tok), None).await.0, 200);
    // logout
    assert_eq!(t.req("POST", "/auth/logout", Some(&tok), None).await.0, 200);
    assert_eq!(t.req("GET", "/auth/me", Some(&tok), None).await.0, 401);
    // password change kills other sessions, old password stops working
    let tok = t.req("POST", "/auth/login", None, Some(json!({"username":"sam","password":PW}))).await.1["token"].as_str().unwrap().to_string();
    let other = t.req("POST", "/auth/login", None, Some(json!({"username":"sam","password":PW}))).await.1["token"].as_str().unwrap().to_string();
    assert_eq!(t.req("POST", "/auth/password", Some(&tok), Some(json!({"current":"bad-current-pw","new":"a-brand-new-password"}))).await.0, 401);
    assert_eq!(t.req("POST", "/auth/password", Some(&tok), Some(json!({"current":PW,"new":"short"}))).await.0, 400);
    assert_eq!(t.req("POST", "/auth/password", Some(&tok), Some(json!({"current":PW,"new":"a-brand-new-password"}))).await.0, 200);
    assert_eq!(t.req("GET", "/auth/me", Some(&other), None).await.0, 401);
    assert_eq!(t.req("POST", "/auth/login", None, Some(json!({"username":"sam","password":PW}))).await.0, 401);
    let tok = t.req("POST", "/auth/login", None, Some(json!({"username":"sam","password":"a-brand-new-password"}))).await.1["token"].as_str().unwrap().to_string();
    // disable
    assert_eq!(t.req("PATCH", "/users/sam", Some(ADMIN_TOKEN), Some(json!({"disabled":true}))).await.0, 200);
    assert_eq!(t.req("GET", "/auth/me", Some(&tok), None).await.0, 401);
    assert_eq!(t.req("POST", "/auth/login", None, Some(json!({"username":"sam","password":"a-brand-new-password"}))).await.0, 401);
    // re-enable + role change takes effect immediately
    t.req("PATCH", "/users/sam", Some(ADMIN_TOKEN), Some(json!({"disabled":false,"role":"viewer"}))).await;
    let tok = t.req("POST", "/auth/login", None, Some(json!({"username":"sam","password":"a-brand-new-password"}))).await.1["token"].as_str().unwrap().to_string();
    assert_eq!(t.req("GET", "/auth/me", Some(&tok), None).await.1["role"], "viewer");
    // delete
    assert_eq!(t.req("DELETE", "/users/sam", Some(ADMIN_TOKEN), None).await.0, 200);
    assert_eq!(t.req("GET", "/auth/me", Some(&tok), None).await.0, 401);
}

#[tokio::test]
async fn user_management_guards() {
    let t = T::new().await;
    let admin = t.mkuser("ada", "admin").await;
    let post = |u: &str, p: &str, r: &str| t.req("POST", "/users", Some(ADMIN_TOKEN), Some(json!({"username":u,"password":p,"role":r})));
    assert_eq!(post("ada", PW, "admin").await.0, 409, "duplicate");
    assert_eq!(post("x", PW, "viewer").await.0, 400, "short username");
    assert_eq!(post("bad name", PW, "viewer").await.0, 400);
    assert_eq!(post("ok-user", "short", "viewer").await.0, 400, "weak password");
    assert_eq!(post("ok-user", PW, "superuser").await.0, 400, "bad role");
    assert_eq!(t.req("DELETE", "/users/ada", Some(&admin), None).await.0, 409, "cannot delete yourself");
    assert_eq!(t.req("PATCH", "/users/ada", Some(&admin), Some(json!({"role":"viewer"}))).await.0, 409, "cannot demote the last admin");
    assert_eq!(t.req("DELETE", "/users/ghost", Some(&admin), None).await.0, 404);
}

#[tokio::test]
async fn audit_log_records_security_relevant_actions() {
    let t = T::new().await;
    let dev = t.mkuser("dan", "developer").await;
    t.req("POST", "/auth/login", None, Some(json!({"username":"dan","password":"wrong-password"}))).await;
    let (_, p) = t.req("POST", "/pipelines", Some(ADMIN_TOKEN), Some(json!({"yaml": PIPE}))).await;
    let (_, run) = t.req("POST", &format!("/pipelines/{}/run", p["id"].as_str().unwrap()), Some(&dev), None).await;
    assert_eq!(run["trigger"], "manual:dan", "runs record who started them");
    t.req("PUT", "/secrets/API_KEY", Some(ADMIN_TOKEN), Some(json!({"value":"zzzzzzzz"}))).await;
    let (_, log) = t.req("GET", "/audit", Some(ADMIN_TOKEN), None).await;
    let actions: Vec<String> = log.as_array().unwrap().iter().map(|e| format!("{}:{}", e["actor"].as_str().unwrap(), e["action"].as_str().unwrap())).collect();
    for want in ["admin-token:user.create", "dan:login", "dan:login.failed", "admin-token:pipeline.save", "dan:run.trigger", "admin-token:secret.put"] {
        assert!(actions.contains(&want.to_string()), "missing {want} in {actions:?}");
    }
    assert!(!log.to_string().contains("zzzzzzzz"), "audit must never contain secret values");
}

#[tokio::test]
async fn unauthenticated_and_garbage_tokens_are_rejected() {
    let t = T::new().await;
    for tok in [None, Some(""), Some("garbage"), Some("Bearer x")] {
        let (s, _) = t.req("GET", "/runs", tok, None).await;
        assert_eq!(s, 401);
    }
    assert_eq!(t.req("GET", "/health", None, None).await.0, 200);
}

// ---------------- signed webhooks ----------------
fn sign(secret: &str, body: &str) -> String {
    format!("sha256={}", sentinel_ci::attest::hmac_hex(secret.as_bytes(), body.as_bytes()))
}
async fn hook(t: &T, token: &str, body: &str, sig: Option<String>, event: Option<&str>) -> (u16, Value) {
    let mut r = t.c.post(format!("{}/api/hooks/{token}", t.b)).header("content-type", "application/json").body(body.to_string());
    if let Some(s) = sig {
        r = r.header("x-hub-signature-256", s);
    }
    if let Some(e) = event {
        r = r.header("x-github-event", e);
    }
    let resp = r.send().await.unwrap();
    (resp.status().as_u16(), resp.json().await.unwrap_or(Value::Null))
}

#[tokio::test]
async fn webhook_signature_branch_filter_and_events() {
    let t = T::new().await;
    t.req("PUT", "/secrets/GH_SECRET", Some(ADMIN_TOKEN), Some(json!({"value":"whsec-1234567"}))).await;
    let y = "name: wh\non: { webhook: true, webhook_secret: GH_SECRET, branches: [main] }\nstages:\n  - name: a\n    jobs:\n      - name: j\n        steps: [ { run: echo hi } ]\n";
    let (_, p) = t.req("POST", "/pipelines", Some(ADMIN_TOKEN), Some(json!({"yaml": y}))).await;
    let tok = p["hook_token"].as_str().unwrap();
    let body = r#"{"ref":"refs/heads/main","after":"abc"}"#;

    assert_eq!(hook(&t, tok, body, None, Some("push")).await.0, 401, "missing signature");
    assert_eq!(hook(&t, tok, body, Some(sign("other-secret", body)), Some("push")).await.0, 401, "wrong secret");
    assert_eq!(hook(&t, tok, body, Some("sha256=deadbeef".into()), Some("push")).await.0, 401, "garbage signature");
    let tampered = r#"{"ref":"refs/heads/main","after":"EVIL"}"#;
    assert_eq!(hook(&t, tok, tampered, Some(sign("whsec-1234567", body)), Some("push")).await.0, 401, "signature must cover the body");

    let (s, run) = hook(&t, tok, body, Some(sign("whsec-1234567", body)), Some("push")).await;
    assert_eq!(s, 200, "{run}");
    assert_eq!(run["trigger"], "webhook");

    let dev = r#"{"ref":"refs/heads/dev"}"#;
    let (s, v) = hook(&t, tok, dev, Some(sign("whsec-1234567", dev)), Some("push")).await;
    assert_eq!(s, 202, "branch not in on.branches must be ignored: {v}");
    let del = r#"{"ref":"refs/heads/main","deleted":true}"#;
    assert_eq!(hook(&t, tok, del, Some(sign("whsec-1234567", del)), Some("push")).await.0, 202);
    let ping = "{}";
    assert_eq!(hook(&t, tok, ping, Some(sign("whsec-1234567", ping)), Some("ping")).await, (200, json!({"pong": true})));
    assert_eq!(hook(&t, tok, ping, Some(sign("whsec-1234567", ping)), Some("issues")).await.0, 202, "non-push events ignored");
}

#[tokio::test]
async fn webhook_push_checks_out_the_pushed_branch() {
    let t = T::new().await;
    // repo with main + feature
    let d = std::env::temp_dir().join(format!("sent-hookrepo-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&d).unwrap();
    let g = |a: &[&str]| assert!(Command::new("git").args(["-c", "user.email=t@t", "-c", "user.name=t", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main"]).args(a).current_dir(&d).status().unwrap().success());
    g(&["init", "-q"]);
    std::fs::write(d.join("a.txt"), "a").unwrap();
    g(&["add", "."]);
    g(&["commit", "-q", "-m", "1"]);
    g(&["checkout", "-q", "-b", "feature"]);
    std::fs::write(d.join("b.txt"), "b").unwrap();
    g(&["add", "."]);
    g(&["commit", "-q", "-m", "2"]);
    let y = format!("name: whg\non: {{ webhook: true }}\ngit: {{ url: \"file://{}\", branch: main }}\nstages:\n  - name: a\n    jobs:\n      - name: j\n        steps: [ {{ run: ls }} ]\n", d.display());
    let (_, p) = t.req("POST", "/pipelines", Some(ADMIN_TOKEN), Some(json!({"yaml": y}))).await;
    let (s, run) = hook(&t, p["hook_token"].as_str().unwrap(), r#"{"ref":"refs/heads/feature"}"#, None, Some("push")).await;
    assert_eq!(s, 200, "{run}");
    let id = run["id"].as_str().unwrap();
    for _ in 0..200 {
        let (_, r) = t.req("GET", &format!("/runs/{id}"), Some(ADMIN_TOKEN), None).await;
        if r["status"] == "success" || r["status"] == "failed" {
            assert_eq!(r["status"], "success", "{r}");
            assert_eq!(r["branch"], "feature");
            let (_, logs) = t.req("GET", &format!("/runs/{id}/logs"), Some(ADMIN_TOKEN), None).await;
            assert!(logs.to_string().contains("b.txt"), "feature file must be checked out: {logs}");
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("run did not finish");
}
