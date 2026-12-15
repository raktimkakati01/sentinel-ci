use crate::auth::{self, Principal, Role};
use crate::engine::{Engine, RunOpts};
use crate::model::Pipeline;
use crate::store::Store;
use axum::{
    body::{Body, Bytes},
    extract::{Path, Query, Request, State},
    http::{header, HeaderMap, Method, StatusCode},
    middleware::{self, Next},
    response::{sse::{Event, KeepAlive, Sse}, IntoResponse, Response},
    routing::{get, patch, post, put},
    Extension, Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub engine: Arc<Engine>,
    pub store: Arc<Store>,
    /// Bootstrap admin token (always works; use it to create the first users).
    pub token: Arc<String>,
    pub attempts: Arc<std::sync::Mutex<HashMap<String, (u32, std::time::Instant)>>>,
}

impl AppState {
    pub fn new(engine: Arc<Engine>, store: Arc<Store>, token: String) -> Self {
        AppState { engine, store, token: Arc::new(token), attempts: Default::default() }
    }
}

type ApiResult = Result<Json<Value>, (StatusCode, Json<Value>)>;

fn err(code: StatusCode, msg: impl ToString) -> (StatusCode, Json<Value>) {
    (code, Json(json!({"error": msg.to_string()})))
}
fn ise(e: String) -> (StatusCode, Json<Value>) {
    err(StatusCode::INTERNAL_SERVER_ERROR, e)
}

fn bearer(req: &Request) -> Option<String> {
    let hdr = req.headers().get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).map(|s| s.to_string());
    hdr.or_else(|| req.uri().query().and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("token="))).map(|s| s.to_string()))
}

/// Minimum role needed for a request.
fn required_role(m: &Method, path: &str) -> Role {
    let seg: Vec<&str> = path.trim_matches('/').split('/').collect();
    match (m.as_str(), seg.as_slice()) {
        ("GET" | "HEAD", ["users"] | ["audit"]) => Role::Admin,
        ("GET" | "HEAD", _) => Role::Viewer,
        ("POST", ["auth", "logout"] | ["auth", "password"]) => Role::Viewer,
        ("POST", ["pipelines", "validate"] | ["pipelines", _, "run"] | ["runs", _, "cancel"]) => Role::Developer,
        // approving a deploy is a privileged decision
        ("POST", ["approvals", _, _]) => Role::Developer,
        _ => Role::Admin,
    }
}

async fn auth(State(st): State<AppState>, mut req: Request, next: Next) -> Response {
    let Some(tok) = bearer(&req) else { return err(StatusCode::UNAUTHORIZED, "missing or invalid API token").into_response() };
    let principal = if auth::ct_eq(tok.as_bytes(), st.token.as_bytes()) {
        Some(Principal { name: "admin-token".into(), role: Role::Admin })
    } else {
        st.store.session_user(&auth::token_hash(&tok)).ok().flatten().and_then(|(n, r)| Role::parse(&r).map(|role| Principal { name: n, role }))
    };
    let Some(p) = principal else { return err(StatusCode::UNAUTHORIZED, "missing or invalid API token").into_response() };
    let need = required_role(req.method(), req.uri().path());
    if p.role < need {
        return err(StatusCode::FORBIDDEN, format!("role '{}' cannot do this (needs '{}')", p.role.as_str(), need.as_str())).into_response();
    }
    req.extensions_mut().insert(p);
    next.run(req).await
}

pub fn router(state: AppState) -> Router {
    let protected = Router::new()
        .route("/pipelines", get(list_pipelines).post(save_pipeline))
        .route("/pipelines/{id}", get(get_pipeline).delete(del_pipeline))
        .route("/pipelines/{id}/run", post(run_pipeline))
        .route("/pipelines/validate", post(validate))
        .route("/runs", get(list_runs))
        .route("/runs/{id}", get(get_run))
        .route("/runs/{id}/cancel", post(cancel_run))
        .route("/runs/{id}/logs", get(get_logs))
        .route("/runs/{id}/logs/stream", get(stream_logs))
        .route("/runs/{id}/findings", get(get_findings))
        .route("/runs/{id}/sbom", get(get_sbom))
        .route("/runs/{id}/attestation", get(get_att))
        .route("/runs/{id}/verify", get(verify))
        .route("/runs/{id}/artifacts", get(list_artifacts))
        .route("/runs/{id}/artifacts/{*path}", get(download_artifact))
        .route("/runs/{id}/triage", get(triage_run))
        .route("/runs/{id}/bundle", get(bundle_run))
        .route("/approvals", get(list_approvals))
        .route("/approvals/{step}/{decision}", post(decide_approval))
        .route("/stats", get(stats))
        .route("/secrets", get(list_secrets))
        .route("/secrets/{name}", put(put_secret).delete(del_secret))
        .route("/auth/me", get(me))
        .route("/auth/logout", post(logout))
        .route("/auth/password", post(change_password))
        .route("/users", get(list_users).post(create_user))
        .route("/users/{name}", patch(update_user).delete(delete_user))
        .route("/audit", get(audit_log))
        .layer(middleware::from_fn_with_state(state.clone(), auth));
    let api = Router::new()
        .route("/health", get(|| async { Json(json!({"status":"ok","version":env!("CARGO_PKG_VERSION")})) }))
        .route("/hooks/{token}", post(hook))
        .route("/auth/login", post(login))
        .merge(protected);
    Router::new()
        .nest("/api", api)
        .route("/", get(index))
        .route("/app.js", get(|| async { asset("application/javascript", include_str!("../web/app.js")) }))
        .route("/style.css", get(|| async { asset("text/css", include_str!("../web/style.css")) }))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

fn asset(ct: &'static str, body: &'static str) -> Response {
    Response::builder().header(header::CONTENT_TYPE, format!("{ct}; charset=utf-8")).body(Body::from(body)).unwrap()
}
async fn index() -> Response {
    asset("text/html", include_str!("../web/index.html"))
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut r = next.run(req).await;
    let h = r.headers_mut();
    h.insert("x-content-type-options", "nosniff".parse().unwrap());
    h.insert("x-frame-options", "DENY".parse().unwrap());
    h.insert("referrer-policy", "no-referrer".parse().unwrap());
    h.insert("content-security-policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'".parse().unwrap());
    r
}

// ---------------- handlers ----------------

async fn list_pipelines(State(s): State<AppState>, Extension(me): Extension<Principal>) -> ApiResult {
    let mut ps = s.store.pipelines().map_err(ise)?;
    for p in ps.iter_mut() {
        let parsed = Pipeline::parse(p["yaml"].as_str().unwrap_or(""));
        if let Ok(pp) = parsed {
            p["stages"] = json!(pp.stages.iter().map(|st| json!({"name":st.name,"jobs":st.jobs.len()})).collect::<Vec<_>>());
            p["triggers"] = json!(pp.on);
            p["policy"] = json!(pp.policy);
        }
        let last = s.store.runs(1, p["id"].as_str()).map_err(ise)?;
        p["last_run"] = last.into_iter().next().unwrap_or(Value::Null);
        redact_hook(p, &me);
    }
    Ok(Json(json!(ps)))
}

#[derive(Deserialize)]
struct SaveBody {
    yaml: String,
}

async fn validate(Json(b): Json<SaveBody>) -> ApiResult {
    match Pipeline::parse(&b.yaml) {
        Ok(p) => Ok(Json(json!({"valid":true,"name":p.name,"stages":p.stages.len(),"lint":lint_yaml(&b.yaml)}))),
        Err(e) => Ok(Json(json!({"valid":false,"error":e}))),
    }
}

/// Pipeline hardening lint run at save time on the pipeline's own commands.
fn lint_yaml(yaml: &str) -> Vec<Value> {
    let f = crate::scanners::SourceFile { rel: "sentinel.yml".into(), path: "sentinel.yml".into(), text: yaml.into() };
    crate::scanners::pipeline_lint::scan(&[f]).into_iter().map(|f| json!({"rule":f.rule_id,"title":f.title,"line":f.line,"severity":f.severity})).collect()
}

/// Only admins may see webhook tokens (anyone holding one can trigger the pipeline).
fn redact_hook(p: &mut Value, me: &Principal) {
    if me.role < Role::Admin {
        p.as_object_mut().map(|o| o.remove("hook_token"));
    }
}

async fn save_pipeline(State(s): State<AppState>, Extension(me): Extension<Principal>, Json(b): Json<SaveBody>) -> ApiResult {
    if b.yaml.len() > 256 * 1024 {
        return Err(err(StatusCode::PAYLOAD_TOO_LARGE, "pipeline too large"));
    }
    let p = Pipeline::parse(&b.yaml).map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    let row = s.store.upsert_pipeline(&p.name, &b.yaml).map_err(ise)?;
    s.store.add_audit(&me.name, "pipeline.save", &p.name);
    let mut out = row;
    out["lint"] = json!(lint_yaml(&b.yaml));
    Ok(Json(out))
}

async fn get_pipeline(State(s): State<AppState>, Extension(me): Extension<Principal>, Path(id): Path<String>) -> ApiResult {
    let mut p = s.store.pipeline(&id).map_err(ise)?.ok_or_else(|| err(StatusCode::NOT_FOUND, "pipeline not found"))?;
    redact_hook(&mut p, &me);
    Ok(Json(p))
}
async fn del_pipeline(State(s): State<AppState>, Extension(me): Extension<Principal>, Path(id): Path<String>) -> ApiResult {
    if s.store.delete_pipeline(&id).map_err(ise)? {
        s.store.add_audit(&me.name, "pipeline.delete", &id);
        Ok(Json(json!({"deleted":true})))
    } else {
        Err(err(StatusCode::NOT_FOUND, "pipeline not found"))
    }
}
async fn run_pipeline(State(s): State<AppState>, Extension(me): Extension<Principal>, Path(id): Path<String>) -> ApiResult {
    let p = s.store.pipeline(&id).map_err(ise)?.ok_or_else(|| err(StatusCode::NOT_FOUND, "pipeline not found"))?;
    let run = s.engine.trigger(&p, &format!("manual:{}", me.name)).map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    s.store.add_audit(&me.name, "run.trigger", p["name"].as_str().unwrap_or(""));
    Ok(Json(run))
}
async fn hook(State(s): State<AppState>, Path(token): Path<String>, headers: HeaderMap, body: Bytes) -> Result<(StatusCode, Json<Value>), (StatusCode, Json<Value>)> {
    let p = s.store.pipeline_by_token(&token).map_err(ise)?.ok_or_else(|| err(StatusCode::NOT_FOUND, "unknown hook"))?;
    let pipe = Pipeline::parse(p["yaml"].as_str().unwrap_or("")).map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    if !pipe.on.webhook {
        return Err(err(StatusCode::FORBIDDEN, "webhook trigger disabled for this pipeline"));
    }
    // GitHub-style signature verification
    if let Some(name) = &pipe.on.webhook_secret {
        let secret = s.store.secrets().map_err(ise)?.into_iter().find(|(k, _)| k == name).map(|(_, v)| v);
        let Some(secret) = secret else { return Err(err(StatusCode::INTERNAL_SERVER_ERROR, format!("webhook secret '{name}' is not configured"))) };
        let sig = headers.get("x-hub-signature-256").and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("sha256=")).unwrap_or("");
        let want = crate::attest::hmac_hex(secret.as_bytes(), &body);
        if !auth::ct_eq(sig.as_bytes(), want.as_bytes()) {
            return Err(err(StatusCode::UNAUTHORIZED, "invalid webhook signature"));
        }
    }
    let event = headers.get("x-github-event").and_then(|v| v.to_str().ok()).unwrap_or("");
    if event == "ping" {
        return Ok((StatusCode::OK, Json(json!({"pong": true}))));
    }
    let payload: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let mut opts = RunOpts::default();
    let mut trigger = "webhook";
    if event == "pull_request" {
        if !pipe.on.pull_requests {
            return Ok((StatusCode::ACCEPTED, Json(json!({"ignored": "on.pull_requests is not enabled"}))));
        }
        let action = payload["action"].as_str().unwrap_or("");
        if !["opened", "synchronize", "reopened"].contains(&action) {
            return Ok((StatusCode::ACCEPTED, Json(json!({"ignored": format!("pull_request action '{action}'")}))));
        }
        let Some(n) = payload["number"].as_u64() else { return Err(err(StatusCode::BAD_REQUEST, "pull_request payload has no number")) };
        opts.pr = Some(n);
        opts.sha = payload["pull_request"]["head"]["sha"].as_str().map(String::from);
        trigger = "pr";
    } else if !event.is_empty() && event != "push" {
        return Ok((StatusCode::ACCEPTED, Json(json!({"ignored": format!("event '{event}' does not trigger runs")}))));
    }
    if trigger == "webhook" {
        opts.sha = payload["after"].as_str().filter(|s| !s.chars().all(|c| c == '0')).map(String::from);
    }
    if let Some(r) = payload["ref"].as_str() {
        if payload["deleted"] == true {
            return Ok((StatusCode::ACCEPTED, Json(json!({"ignored": "branch deletion"}))));
        }
        if let Some(b) = r.strip_prefix("refs/heads/") {
            if !pipe.on.branches.is_empty() && !pipe.on.branches.iter().any(|x| x == b) {
                return Ok((StatusCode::ACCEPTED, Json(json!({"ignored": format!("branch '{b}' not in on.branches")}))));
            }
            if pipe.git.is_some() {
                opts.branch = Some(b.to_string());
            }
        }
    }
    let run = s.engine.trigger_with(&p, trigger, opts).map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    s.store.add_audit("webhook", "run.trigger", p["name"].as_str().unwrap_or(""));
    Ok((StatusCode::OK, Json(run)))
}

async fn list_runs(State(s): State<AppState>, Query(q): Query<HashMap<String, String>>) -> ApiResult {
    let limit = q.get("limit").and_then(|l| l.parse().ok()).unwrap_or(50).clamp(1, 500);
    Ok(Json(json!(s.store.runs(limit, q.get("pipeline").map(|s| s.as_str())).map_err(ise)?)))
}
async fn get_run(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let mut r = s.store.run(&id).map_err(ise)?.ok_or_else(|| err(StatusCode::NOT_FOUND, "run not found"))?;
    r["steps"] = json!(s.store.steps(&id).map_err(ise)?);
    r["pipeline"] = s
        .store
        .run_yaml(&id)
        .map_err(ise)?
        .and_then(|y| Pipeline::parse(&y).ok())
        .map(|p| json!({"policy":p.policy,"stages":p.stages.iter().map(|s| s.name.clone()).collect::<Vec<_>>()}))
        .unwrap_or(Value::Null);
    Ok(Json(r))
}
async fn cancel_run(State(s): State<AppState>, Extension(me): Extension<Principal>, Path(id): Path<String>) -> ApiResult {
    s.store.add_audit(&me.name, "run.cancel", &id);
    Ok(Json(json!({"cancelled": s.engine.cancel(&id)})))
}
async fn get_logs(State(s): State<AppState>, Path(id): Path<String>, Query(q): Query<HashMap<String, String>>) -> ApiResult {
    let after = q.get("after").and_then(|a| a.parse().ok()).unwrap_or(0);
    Ok(Json(json!(s.store.logs(&id, after, 20000).map_err(ise)?)))
}

async fn stream_logs(State(s): State<AppState>, Path(id): Path<String>, Query(q): Query<HashMap<String, String>>) -> Result<Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>>, (StatusCode, Json<Value>)> {
    s.store.run(&id).map_err(ise)?.ok_or_else(|| err(StatusCode::NOT_FOUND, "run not found"))?;
    let from: i64 = q.get("after").and_then(|a| a.parse().ok()).unwrap_or(0);
    let mut rx = s.engine.subscribe(&id);
    let store = s.store.clone();
    let stream = async_stream::stream! {
        let mut last = from;
        // replay persisted lines first (subscription is already open, so nothing is lost)
        loop {
            let batch = store.logs(&id, last, 2000).unwrap_or_default();
            if batch.is_empty() { break; }
            for l in batch { last = l["seq"].as_i64().unwrap_or(last); yield Ok(Event::default().event("log").data(l.to_string())); }
        }
        let finished = |st: &Store| st.run(&id).ok().flatten().map(|r| !matches!(r["status"].as_str(), Some("queued") | Some("running"))).unwrap_or(true);
        if let Some(rx) = rx.as_mut() {
            loop {
                if finished(&store) {
                    // flush anything persisted between replay and now
                    for l in store.logs(&id, last, 5000).unwrap_or_default() { last = l["seq"].as_i64().unwrap_or(last); yield Ok(Event::default().event("log").data(l.to_string())); }
                    break;
                }
                match tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv()).await {
                    Ok(Ok(ev)) => {
                        if ev.event == "log" {
                            let seq = ev.data["seq"].as_i64().unwrap_or(0);
                            if seq <= last { continue; }
                            last = seq;
                        }
                        let done = ev.event == "done";
                        yield Ok(Event::default().event(ev.event).data(ev.data.to_string()));
                        if done { return; }
                    }
                    Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {
                        for l in store.logs(&id, last, 5000).unwrap_or_default() { last = l["seq"].as_i64().unwrap_or(last); yield Ok(Event::default().event("log").data(l.to_string())); }
                    }
                    Ok(Err(_)) => break,
                    Err(_) => {}
                }
            }
        }
        let st = store.run(&id).ok().flatten().map(|r| r["status"].clone()).unwrap_or(Value::Null);
        yield Ok(Event::default().event("done").data(json!({"status":st}).to_string()));
    };
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

async fn get_findings(State(s): State<AppState>, Path(id): Path<String>, Query(q): Query<HashMap<String, String>>) -> ApiResult {
    let mut f = crate::model::dedupe(s.store.findings(&id).map_err(ise)?);
    if let Some(sev) = q.get("severity").and_then(|x| crate::model::Severity::parse(x)) {
        f.retain(|x| x.severity == sev);
    }
    if let Some(sc) = q.get("scanner") {
        f.retain(|x| &x.scanner == sc);
    }
    f.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.file.cmp(&b.file)).then(a.line.cmp(&b.line)));
    Ok(Json(json!(f)))
}
async fn get_sbom(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult {
    s.store.sbom(&id).map_err(ise)?.map(Json).ok_or_else(|| err(StatusCode::NOT_FOUND, "no SBOM for this run (add `scan: sbom`)"))
}
async fn get_att(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult {
    Ok(Json(json!(s.store.attestations(&id).map_err(ise)?)))
}
async fn verify(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult {
    Ok(Json(serde_json::to_value(s.store.verify(&id).map_err(ise)?).unwrap()))
}
async fn stats(State(s): State<AppState>) -> ApiResult {
    Ok(Json(s.store.stats().map_err(ise)?))
}
async fn list_secrets(State(s): State<AppState>) -> ApiResult {
    Ok(Json(json!(s.store.secret_names().map_err(ise)?)))
}
#[derive(Deserialize)]
struct SecretBody {
    value: String,
}
async fn put_secret(State(s): State<AppState>, Extension(me): Extension<Principal>, Path(name): Path<String>, Json(b): Json<SecretBody>) -> ApiResult {
    let ok = !name.is_empty() && name.len() <= 64 && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && !name.chars().next().unwrap().is_ascii_digit();
    if !ok {
        return Err(err(StatusCode::BAD_REQUEST, "secret name must match [A-Za-z_][A-Za-z0-9_]*"));
    }
    if b.value.len() < 4 || b.value.len() > 8192 {
        return Err(err(StatusCode::BAD_REQUEST, "secret value must be 4-8192 chars (shorter values cannot be masked reliably)"));
    }
    s.store.put_secret(&name, &b.value).map_err(ise)?;
    s.store.add_audit(&me.name, "secret.put", &name);
    Ok(Json(json!({"name":name})))
}
async fn del_secret(State(s): State<AppState>, Extension(me): Extension<Principal>, Path(name): Path<String>) -> ApiResult {
    s.store.add_audit(&me.name, "secret.delete", &name);
    Ok(Json(json!({"deleted": s.store.delete_secret(&name).map_err(ise)?})))
}

// ---------------- auth & users ----------------

#[derive(Deserialize)]
struct LoginBody {
    username: String,
    password: String,
}

const SESSION_TTL: i64 = 12 * 3600;

async fn login(State(s): State<AppState>, Json(b): Json<LoginBody>) -> ApiResult {
    let key = b.username.to_ascii_lowercase();
    {
        let mut a = s.attempts.lock().unwrap();
        if let Some((n, at)) = a.get(&key) {
            if at.elapsed().as_secs() > 60 {
                a.remove(&key);
            } else if *n >= 5 {
                return Err(err(StatusCode::TOO_MANY_REQUESTS, "too many failed attempts; try again in a minute"));
            }
        }
    }
    let user = s.store.user(&b.username).map_err(ise)?;
    // always burn one hash so unknown users and wrong passwords take the same time
    static DUMMY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let (hash, role, disabled, exists) = match &user {
        Some((h, r, d)) => (h.clone(), r.clone(), *d, true),
        None => (DUMMY.get_or_init(|| auth::hash_password("dummy-password")).clone(), "viewer".into(), true, false),
    };
    let ok = auth::verify_password(&b.password, &hash) && exists && !disabled;
    if !ok {
        let mut a = s.attempts.lock().unwrap();
        let e = a.entry(key).or_insert((0, std::time::Instant::now()));
        e.0 += 1;
        e.1 = std::time::Instant::now();
        s.store.add_audit(&b.username, "login.failed", "");
        return Err(err(StatusCode::UNAUTHORIZED, "invalid username or password"));
    }
    s.attempts.lock().unwrap().remove(&key);
    let token = auth::random_hex(32);
    s.store.create_session(&auth::token_hash(&token), &b.username, SESSION_TTL).map_err(ise)?;
    s.store.add_audit(&b.username, "login", "");
    Ok(Json(json!({"token": token, "username": b.username, "role": role, "expires_in": SESSION_TTL})))
}

async fn me(Extension(me): Extension<Principal>) -> ApiResult {
    Ok(Json(json!({"username": me.name, "role": me.role.as_str()})))
}

async fn logout(State(s): State<AppState>, Extension(me): Extension<Principal>, req_headers: HeaderMap) -> ApiResult {
    if let Some(t) = req_headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")) {
        s.store.delete_session(&auth::token_hash(t)).map_err(ise)?;
    }
    s.store.add_audit(&me.name, "logout", "");
    Ok(Json(json!({"ok": true})))
}

#[derive(Deserialize)]
struct PwBody {
    current: String,
    new: String,
}

fn check_password_strength(p: &str) -> Result<(), (StatusCode, Json<Value>)> {
    if p.len() < 10 || p.len() > 200 {
        return Err(err(StatusCode::BAD_REQUEST, "password must be 10-200 characters"));
    }
    Ok(())
}

async fn change_password(State(s): State<AppState>, Extension(me): Extension<Principal>, Json(b): Json<PwBody>) -> ApiResult {
    let (hash, _, _) = s.store.user(&me.name).map_err(ise)?.ok_or_else(|| err(StatusCode::BAD_REQUEST, "the bootstrap admin token has no password"))?;
    if !auth::verify_password(&b.current, &hash) {
        return Err(err(StatusCode::UNAUTHORIZED, "current password is wrong"));
    }
    check_password_strength(&b.new)?;
    s.store.update_user(&me.name, None, Some(&auth::hash_password(&b.new)), None).map_err(ise)?;
    s.store.add_audit(&me.name, "password.change", &me.name);
    Ok(Json(json!({"ok": true, "note": "all sessions were signed out"})))
}

async fn list_users(State(s): State<AppState>) -> ApiResult {
    Ok(Json(json!(s.store.users().map_err(ise)?)))
}

#[derive(Deserialize)]
struct NewUser {
    username: String,
    password: String,
    role: String,
}

async fn create_user(State(s): State<AppState>, Extension(me): Extension<Principal>, Json(b): Json<NewUser>) -> ApiResult {
    if !auth::valid_username(&b.username) {
        return Err(err(StatusCode::BAD_REQUEST, "username must be 2-32 chars of [A-Za-z0-9._-]"));
    }
    let role = Role::parse(&b.role).ok_or_else(|| err(StatusCode::BAD_REQUEST, "role must be viewer, developer or admin"))?;
    check_password_strength(&b.password)?;
    s.store.create_user(&b.username, &auth::hash_password(&b.password), role.as_str()).map_err(|e| err(StatusCode::CONFLICT, e))?;
    s.store.add_audit(&me.name, "user.create", &format!("{} ({})", b.username, role.as_str()));
    Ok(Json(json!({"username": b.username, "role": role.as_str()})))
}

#[derive(Deserialize)]
struct PatchUser {
    role: Option<String>,
    password: Option<String>,
    disabled: Option<bool>,
}

async fn update_user(State(s): State<AppState>, Extension(me): Extension<Principal>, Path(name): Path<String>, Json(b): Json<PatchUser>) -> ApiResult {
    let (_, cur_role, _) = s.store.user(&name).map_err(ise)?.ok_or_else(|| err(StatusCode::NOT_FOUND, "user not found"))?;
    let role = match &b.role {
        Some(r) => Some(Role::parse(r).ok_or_else(|| err(StatusCode::BAD_REQUEST, "invalid role"))?.as_str()),
        None => None,
    };
    let demoting = cur_role == "admin" && (role.is_some_and(|r| r != "admin") || b.disabled == Some(true));
    if demoting && s.store.admin_count().map_err(ise)? <= 1 && me.name != "admin-token" {
        return Err(err(StatusCode::CONFLICT, "cannot demote or disable the last admin"));
    }
    let pw = match &b.password {
        Some(p) => {
            check_password_strength(p)?;
            Some(auth::hash_password(p))
        }
        None => None,
    };
    s.store.update_user(&name, role, pw.as_deref(), b.disabled).map_err(ise)?;
    s.store.add_audit(&me.name, "user.update", &name);
    Ok(Json(json!({"ok": true})))
}

async fn delete_user(State(s): State<AppState>, Extension(me): Extension<Principal>, Path(name): Path<String>) -> ApiResult {
    if name == me.name {
        return Err(err(StatusCode::CONFLICT, "you cannot delete yourself"));
    }
    if !s.store.delete_user(&name).map_err(ise)? {
        return Err(err(StatusCode::NOT_FOUND, "user not found"));
    }
    s.store.add_audit(&me.name, "user.delete", &name);
    Ok(Json(json!({"deleted": true})))
}

async fn audit_log(State(s): State<AppState>, Query(q): Query<HashMap<String, String>>) -> ApiResult {
    let limit = q.get("limit").and_then(|l| l.parse().ok()).unwrap_or(200).clamp(1, 1000);
    Ok(Json(json!(s.store.audit(limit).map_err(ise)?)))
}

// ---------- artifacts, approvals, triage, provenance ----------

async fn list_artifacts(State(s): State<AppState>, Path(id): Path<String>) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    Ok(Json(Value::Array(s.store.artifacts(&id).map_err(ise)?)))
}

async fn download_artifact(State(s): State<AppState>, Path((id, path)): Path<(String, String)>) -> Result<Response, (StatusCode, Json<Value>)> {
    // Only files recorded for this run are downloadable, so a crafted path can never read anything else.
    let known = s.store.artifacts(&id).map_err(ise)?;
    let rec = known.iter().find(|a| a["path"].as_str() == Some(path.as_str())).ok_or_else(|| err(StatusCode::NOT_FOUND, "no such artifact"))?;
    let file = s.engine.data_dir.join("artifacts").join(&id).join(&path);
    let bytes = std::fs::read(&file).map_err(|_| err(StatusCode::NOT_FOUND, "artifact file is gone"))?;
    if crate::attest::sha256_hex(&bytes) != rec["sha256"].as_str().unwrap_or("") {
        return Err(err(StatusCode::CONFLICT, "artifact was modified after the run (digest mismatch)"));
    }
    let name = path.rsplit('/').next().unwrap_or("artifact").replace(|c: char| !(c.is_ascii_alphanumeric() || "._-".contains(c)), "_");
    Ok(([
        (header::CONTENT_TYPE, "application/octet-stream".to_string()),
        (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\"")),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
    ], bytes).into_response())
}

async fn list_approvals(State(s): State<AppState>) -> Json<Value> {
    Json(Value::Array(s.engine.pending_approvals().into_iter().map(|(step, run, msg)| json!({"step_id": step, "run_id": run, "message": msg})).collect()))
}

async fn decide_approval(State(s): State<AppState>, Extension(who): Extension<Principal>, Path((step, decision)): Path<(i64, String)>) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let approve = match decision.as_str() {
        "approve" => true,
        "reject" => false,
        _ => return Err(err(StatusCode::BAD_REQUEST, "decision must be approve or reject")),
    };
    if !s.engine.decide(step, approve) {
        return Err(err(StatusCode::NOT_FOUND, "no approval is waiting on that step"));
    }
    s.store.add_audit(&who.name, &format!("approval.{decision}"), &format!("step {step}"));
    Ok(Json(json!({"ok": true, "approved": approve})))
}

async fn triage_run(State(s): State<AppState>, Path(id): Path<String>) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let steps = s.store.steps(&id).map_err(ise)?;
    let mut out = vec![];
    for st in steps.iter().filter(|x| x["status"] == "failed") {
        let sid = st["id"].as_i64().unwrap_or(0);
        let logs = s.store.logs(&id, 0, 100000).map_err(ise)?;
        let tail: Vec<String> = logs.iter().filter(|l| l["step_id"].as_i64() == Some(sid)).map(|l| l["line"].as_str().unwrap_or("").to_string()).collect();
        let tail: Vec<String> = tail.iter().rev().take(200).rev().cloned().collect();
        let hints = crate::triage::analyze(&tail, st["exit_code"].as_i64().map(|c| c as i32));
        out.push(json!({"step_id": sid, "stage": st["stage"], "job": st["job"], "name": st["name"], "exit_code": st["exit_code"], "hints": hints}));
    }
    Ok(Json(json!({"failed_steps": out})))
}

async fn bundle_run(State(s): State<AppState>, Path(id): Path<String>) -> Result<Response, (StatusCode, Json<Value>)> {
    let b = crate::provenance::build(&s.store, &id).map_err(|e| err(StatusCode::NOT_FOUND, e))?;
    Ok(([(header::CONTENT_TYPE, "application/json".to_string()), (header::CONTENT_DISPOSITION, format!("attachment; filename=\"sentinel-provenance-{}.json\"", &id[..id.len().min(12)]))], serde_json::to_string_pretty(&b).unwrap_or_default()).into_response())
}
