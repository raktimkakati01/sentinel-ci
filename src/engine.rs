use crate::model::{Pipeline, Step};
use crate::policy;
use crate::scanners;
use crate::store::{R, Store};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::{broadcast, oneshot, watch, Semaphore};

const MAX_STEP_OUTPUT: usize = 5 * 1024 * 1024;
const MAX_LINE: usize = 8192;

#[derive(Clone, Serialize, Debug)]
pub struct LiveEvent {
    pub event: String,
    pub data: Value,
}

/// Per-run overrides (e.g. the branch pushed in a webhook payload).
#[derive(Debug, Clone, Default)]
pub struct RunOpts {
    pub branch: Option<String>,
    /// Filled in by `trigger_with`.
    pub trigger: String,
    /// Commit to report GitHub statuses against (set by webhooks).
    pub sha: Option<String>,
    /// Pull-request number: build `refs/pull/N/head` (works for forks too).
    pub pr: Option<u64>,
}

/// A step blocked on a human: (run id, message, decision channel).
type Waiting = (String, String, oneshot::Sender<bool>);

pub struct Engine {
    pub store: Arc<Store>,
    pub data_dir: PathBuf,
    base_dir: PathBuf,
    buses: Mutex<HashMap<String, broadcast::Sender<LiveEvent>>>,
    cancels: Mutex<HashMap<String, watch::Sender<bool>>>,
    /// step id -> (run id, message, decision channel) for steps waiting on a human.
    approvals: Mutex<HashMap<i64, Waiting>>,
    sem: Arc<Semaphore>,
}

struct RunCtx {
    engine: Arc<Engine>,
    run_id: String,
    seq: AtomicI64,
    masks: Vec<String>,
    tx: broadcast::Sender<LiveEvent>,
    trigger: String,
    branch: Option<String>,
    pipeline_id: String,
}

impl RunCtx {
    /// Pull-request runs come from untrusted code: no secrets, no cache writes.
    fn untrusted(&self) -> bool {
        self.trigger_kind() == "pr"
    }
    /// The API records human-started runs as `manual:<user>`; conditions match on the kind only.
    fn trigger_kind(&self) -> &str {
        self.trigger.split(':').next().unwrap_or("")
    }
}

struct StepOut {
    hasher: Sha256,
    bytes: usize,
    truncated: bool,
}
impl StepOut {
    fn new() -> Self {
        StepOut { hasher: Sha256::new(), bytes: 0, truncated: false }
    }
}

impl RunCtx {
    fn emit(&self, event: &str, data: Value) {
        let _ = self.tx.send(LiveEvent { event: event.into(), data });
    }
    fn mask(&self, line: &str) -> String {
        let mut s: String = line.chars().take(MAX_LINE).collect();
        for m in &self.masks {
            if s.contains(m.as_str()) {
                s = s.replace(m.as_str(), "***");
            }
        }
        s
    }
    fn log(&self, step_id: i64, stream: &str, raw: &str, out: &mut StepOut) {
        if out.truncated {
            return;
        }
        let mut line = self.mask(raw);
        out.bytes += line.len() + 1;
        if out.bytes > MAX_STEP_OUTPUT {
            out.truncated = true;
            line = "[output truncated: 5 MiB step limit reached]".into();
        }
        out.hasher.update(line.as_bytes());
        out.hasher.update(b"\n");
        let seq = self.seq.fetch_add(1, Ordering::SeqCst);
        let _ = self.engine.store.add_log(&self.run_id, seq, Some(step_id), stream, &line);
        self.emit("log", json!({"seq":seq,"step_id":step_id,"stream":stream,"line":line}));
    }
    fn step_status(&self, step_id: i64, status: &str, exit: Option<i32>) {
        let _ = self.engine.store.update_step(step_id, status, exit, None);
        self.emit("step", json!({"id":step_id,"status":status,"exit_code":exit}));
    }
}

fn copy_dir(src: &Path, dst: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for e in std::fs::read_dir(src)? {
        let e = e?;
        let name = e.file_name();
        let n = name.to_string_lossy();
        let ft = e.file_type()?;
        if ft.is_symlink() {
            continue; // never follow or copy symlinks into a workspace
        }
        if ft.is_dir() {
            if [".git", "target", "node_modules", ".sentinel"].contains(&n.as_ref()) {
                continue;
            }
            copy_dir(&e.path(), &dst.join(&name))?;
        } else if ft.is_file() {
            std::fs::copy(e.path(), dst.join(&name))?;
        }
    }
    Ok(())
}

impl Engine {
    pub fn new(store: Arc<Store>, data_dir: PathBuf, workers: usize) -> Arc<Engine> {
        std::fs::create_dir_all(data_dir.join("workspaces")).ok();
        Arc::new(Engine {
            store,
            data_dir,
            base_dir: std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
            buses: Mutex::new(HashMap::new()),
            cancels: Mutex::new(HashMap::new()),
            approvals: Mutex::new(HashMap::new()),
            sem: Arc::new(Semaphore::new(workers.max(1))),
        })
    }

    pub fn subscribe(&self, run_id: &str) -> Option<broadcast::Receiver<LiveEvent>> {
        self.buses.lock().unwrap().get(run_id).map(|b| b.subscribe())
    }

    pub fn cancel(&self, run_id: &str) -> bool {
        if let Some(c) = self.cancels.lock().unwrap().get(run_id) {
            let _ = c.send(true);
            true
        } else {
            false
        }
    }

    /// Create a run and start it in the background. Returns the queued run row.
    /// Pending approvals: (step id, run id, message).
    pub fn pending_approvals(&self) -> Vec<(i64, String, String)> {
        let m = self.approvals.lock().unwrap();
        let mut v: Vec<_> = m.iter().map(|(k, (r, msg, _))| (*k, r.clone(), msg.clone())).collect();
        v.sort();
        v
    }

    /// Resolve a waiting approval step. Returns false if nothing is waiting on that step.
    pub fn decide(&self, step_id: i64, approve: bool) -> bool {
        match self.approvals.lock().unwrap().remove(&step_id) {
            Some((_, _, tx)) => tx.send(approve).is_ok(),
            None => false,
        }
    }

    pub fn trigger(self: &Arc<Self>, pipeline_row: &Value, trigger: &str) -> R<Value> {
        self.trigger_with(pipeline_row, trigger, RunOpts::default())
    }

    pub fn trigger_with(self: &Arc<Self>, pipeline_row: &Value, trigger: &str, opts: RunOpts) -> R<Value> {
        let yaml = pipeline_row["yaml"].as_str().ok_or("pipeline has no yaml")?;
        let pipe = Pipeline::parse(yaml)?.expand();
        let mut opts = opts;
        opts.trigger = trigger.to_string();
        let pid = pipeline_row["id"].as_str().unwrap_or_default();
        let run = self.store.create_run(pid, &pipe.name, trigger, yaml)?;
        let run_id = run["id"].as_str().unwrap().to_string();
        // pre-create every step so the UI can draw the graph immediately
        let mut ids: Vec<Vec<Vec<i64>>> = vec![];
        for st in &pipe.stages {
            let mut js = vec![];
            for j in &st.jobs {
                let mut ss = vec![];
                for s in &j.steps {
                    let kind = if s.run.is_some() { "run" } else if s.scan.is_some() { "scan" } else if s.approval.is_some() { "approval" } else { "gate" };
                    ss.push(self.store.create_step(&run_id, &st.name, &j.name, &s.display(), kind)?);
                }
                js.push(ss);
            }
            ids.push(js);
        }
        let (tx, _) = broadcast::channel(8192);
        self.buses.lock().unwrap().insert(run_id.clone(), tx.clone());
        let (ctx_cancel, rx_cancel) = watch::channel(false);
        self.cancels.lock().unwrap().insert(run_id.clone(), ctx_cancel);
        let me = self.clone();
        let pid_owned = pid.to_string();
        tokio::spawn(async move {
            me.execute(run_id, pid_owned, pipe, ids, tx, rx_cancel, opts).await;
        });
        Ok(run)
    }

    async fn execute(
        self: Arc<Self>,
        run_id: String,
        pipeline_id: String,
        pipe: Pipeline,
        ids: Vec<Vec<Vec<i64>>>,
        tx: broadcast::Sender<LiveEvent>,
        rx_cancel: watch::Receiver<bool>,
        opts: RunOpts,
    ) {
        let _permit = self.sem.clone().acquire_owned().await.expect("semaphore");
        let masks: Vec<String> = self.store.secrets().unwrap_or_default().into_iter().map(|(_, v)| v).filter(|v| v.len() >= 4).collect();
        let mut secret_env: Vec<(String, String)> = self.store.secrets().unwrap_or_default();
        let untrusted = opts.trigger.split(':').next() == Some("pr");
        if untrusted {
            secret_env.clear(); // fork/PR code never sees secrets
        }
        let branch_now = opts.branch.clone().or(pipe.git.as_ref().and_then(|g| g.branch.clone()));
        let ctx = Arc::new(RunCtx { engine: self.clone(), run_id: run_id.clone(), seq: AtomicI64::new(1), masks, tx, trigger: opts.trigger.clone(), branch: branch_now, pipeline_id: pipeline_id.clone() });
        let gh_token: Option<String> = pipe.github.as_ref().and_then(|g| self.store.secrets().unwrap_or_default().into_iter().find(|(n, _)| *n == g.token_secret).map(|(_, v)| v));
        let gh_sha: Option<String> = opts.sha.clone();
        self.github_status(&pipe, gh_token.as_deref(), gh_sha.as_deref().or(opts.branch.as_deref()), "pending", "Sentinel CI is running", &run_id);
        let mut final_status = "success".to_string();

        if *rx_cancel.borrow() {
            self.finish_cancelled(&ctx, &ids).await;
            return;
        }
        let _ = self.store.set_run_status(&run_id, "running");
        ctx.emit("run", json!({"status":"running"}));

        // workspace
        let ws = self.data_dir.join("workspaces").join(&run_id);
        let mut prep: Result<(), String> = std::fs::create_dir_all(&ws).map_err(|e| e.to_string());
        let ws = ws.canonicalize().unwrap_or(ws);
        let mut commit: Option<String> = None;
        if prep.is_ok() {
            if let Some(g) = &pipe.git {
                let (sid, mut out) = self.system_step(&ctx, "source", "checkout", "git clone");
                let res = self.git_checkout(&ctx, g, opts.branch.as_deref(), opts.pr, sid, &ws, &secret_env, &mut out).await;
                self.finish_system_step(&ctx, sid, res.is_ok(), "git clone", out);
                match res {
                    Ok(sha) => {
                        let branch = opts.branch.clone().or(g.branch.clone());
                        let _ = self.store.set_run_commit(&run_id, &sha, branch.as_deref());
                        commit = Some(sha);
                    }
                    Err(e) => prep = Err(e),
                }
            } else if let Some(src) = &pipe.source {
                let copied = (|| -> Result<(), String> {
                    let p = PathBuf::from(src);
                    let p = if p.is_absolute() { p } else { self.base_dir.join(p) };
                    let p = p.canonicalize().map_err(|e| format!("source '{src}': {e}"))?;
                    copy_dir(&p, &ws).map_err(|e| e.to_string())
                })();
                if let Err(e) = copied {
                    let (sid, mut out) = self.system_step(&ctx, "source", "workspace", "prepare workspace");
                    ctx.log(sid, "stderr", &format!("workspace setup failed: {e}"), &mut out);
                    self.finish_system_step(&ctx, sid, false, "prepare workspace", out);
                    prep = Err(e);
                }
            }
        }
        let mut gate_ran = false;

        if prep.is_err() {
            final_status = "failed".into();
            self.skip_all(&ctx, &ids, 0, 0).await;
        } else {
            let mut failed = false;
            for (si, stage) in pipe.stages.iter().enumerate() {
                if failed || *rx_cancel.borrow() {
                    for j in &ids[si] {
                        for s in j {
                            self.skip_step(&ctx, *s);
                        }
                    }
                    continue;
                }
                let mut handles = vec![];
                for (ji, job) in stage.jobs.iter().enumerate() {
                    let ctx = ctx.clone();
                    let pipe = pipe.clone();
                    let job = job.clone();
                    let step_ids = ids[si][ji].clone();
                    let ws = ws.clone();
                    let rx = rx_cancel.clone();
                    let senv = secret_env.clone();
                    handles.push(tokio::spawn(async move {
                        let mut job_ok = true;
                        let mut gate = false;
                        for (k, step) in job.steps.iter().enumerate() {
                            if !job_ok || *rx.borrow() {
                                ctx.step_status(step_ids[k], "skipped", None);
                                attest_step(&ctx, step_ids[k], "skipped", &job.name, StepOut::new());
                                continue;
                            }
                            if step.gate.is_some() {
                                gate = true;
                            }
                            let ok = ctx.engine.clone().run_step(&ctx, &pipe, step, step_ids[k], &ws, rx.clone(), &senv).await;
                            if !ok && !step.allow_failure {
                                job_ok = false;
                            }
                        }
                        (job_ok, gate)
                    }));
                }
                for h in handles {
                    match h.await {
                        Ok((ok, gate)) => {
                            if !ok {
                                failed = true;
                            }
                            gate_ran |= gate;
                        }
                        Err(_) => failed = true,
                    }
                }
            }
            if failed {
                final_status = "failed".into();
            }
        }

        // final policy evaluation (implicit gate)
        let findings = self.store.findings(&run_id).unwrap_or_default();
        let baseline = if pipe.policy.new_only { self.store.baseline(&pipeline_id, &run_id).unwrap_or(None) } else { None };
        let verdict = policy::evaluate_with_baseline(&pipe.policy, &findings, baseline);
        if pipe.policy.enforce && !gate_ran && !verdict.passed && final_status == "success" {
            final_status = "failed".into();
            let sid = self.store.create_step(&run_id, "policy", "implicit-gate", "implicit policy gate", "gate").unwrap_or(0);
            ctx.emit("step", json!({"id":sid,"status":"failed","implicit":true}));
            let mut o = StepOut::new();
            ctx.log(sid, "stderr", "POLICY GATE FAILED (implicit — pipeline had no explicit gate step)", &mut o);
            for v in &verdict.violations {
                ctx.log(sid, "stderr", &format!("  ✗ {v}"), &mut o);
            }
            let _ = self.store.update_step(sid, "failed", Some(1), None);
            attest_step(&ctx, sid, "failed", "implicit-gate", o);
        }
        if *rx_cancel.borrow() {
            final_status = "cancelled".into();
        }
        let vjson = serde_json::to_value(&verdict).unwrap_or(json!({}));
        let _ = self.store.set_run_verdict(&run_id, verdict.risk, &vjson);
        // run-level attestation
        let all_f = findings.iter().map(|f| serde_json::to_string(f).unwrap_or_default()).collect::<Vec<_>>().join("\n");
        let _ = self.store.append_attestation(
            &run_id,
            "run",
            &match &commit {
                Some(c) => format!("{} @ {}", pipe.name, &c[..c.len().min(12)]),
                None => pipe.name.clone(),
            },
            &final_status,
            None,
            &crate::attest::sha256_hex(vjson.to_string().as_bytes()),
            &crate::attest::sha256_hex(all_f.as_bytes()),
        );
        let _ = self.store.set_run_status(&run_id, &final_status);
        {
            let (state, desc) = match final_status.as_str() {
                "success" => ("success", format!("Passed — risk {}/100", verdict.risk)),
                "cancelled" => ("error", "Cancelled".to_string()),
                _ => ("failure", format!("Failed — risk {}/100", verdict.risk)),
            };
            self.github_status(&pipe, gh_token.as_deref(), gh_sha.as_deref().or(commit.as_deref()).or(opts.branch.as_deref()), state, &desc, &run_id);
        }
        ctx.emit("run", json!({"status":final_status,"risk":verdict.risk,"verdict":vjson}));
        ctx.emit("done", json!({"status":final_status}));
        self.cancels.lock().unwrap().remove(&run_id);
        if let Some(n) = &pipe.notify {
            let want = n.on.as_deref().unwrap_or("failure");
            if want == "always" || final_status == "failed" {
                let num = self.store.run(&run_id).ok().flatten().and_then(|r| r["number"].as_i64()).unwrap_or(0);
                let icon = match final_status.as_str() { "success" => "✅", "failed" => "❌", _ => "⚪" };
                let text = format!(
                    "{icon} {} #{num} {final_status} — risk {}/100, {} critical, {} high{}",
                    pipe.name,
                    verdict.risk,
                    verdict.counts.critical,
                    verdict.counts.high,
                    commit.as_ref().map(|c| format!(" @ {}", &c[..c.len().min(8)])).unwrap_or_default()
                );
                let body = json!({"text": text, "run_id": run_id, "pipeline": pipe.name, "status": final_status, "risk": verdict.risk, "commit": commit, "verdict": vjson});
                let url = n.url.clone();
                tokio::spawn(async move {
                    let client = reqwest::Client::builder().timeout(Duration::from_secs(10)).build();
                    if let Ok(c) = client
                        && let Err(e) = c.post(&url).json(&body).send().await {
                            eprintln!("notify failed: {e}");
                        }
                });
            }
        }
        let me = self.clone();
        let rid = run_id.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(30)).await;
            me.buses.lock().unwrap().remove(&rid);
        });
    }

    /// Best-effort GitHub commit status. Never blocks or fails a run; the token never leaves this call.
    fn github_status(&self, pipe: &Pipeline, token: Option<&str>, sha: Option<&str>, state: &str, desc: &str, run_id: &str) {
        let (Some(g), Some(tok), Some(sha)) = (&pipe.github, token, sha) else { return };
        // a status needs a commit SHA, not a branch name
        if sha.len() < 7 || !sha.chars().all(|c| c.is_ascii_hexdigit()) {
            return;
        }
        let base = g.api_url.clone().unwrap_or_else(|| "https://api.github.com".into());
        let url = format!("{}/repos/{}/statuses/{}", base.trim_end_matches('/'), g.repo, sha);
        let body = json!({"state": state, "description": desc.chars().take(140).collect::<String>(), "context": g.context.clone().unwrap_or_else(|| "sentinel-ci".into()), "target_url": format!("run:{run_id}")});
        let tok = tok.to_string();
        tokio::spawn(async move {
            if let Ok(c) = reqwest::Client::builder().timeout(Duration::from_secs(10)).user_agent("sentinel-ci").build()
                && let Err(e) = c.post(&url).bearer_auth(tok).header("Accept", "application/vnd.github+json").json(&body).send().await
            {
                eprintln!("github status failed: {e}");
            }
        });
    }

    /// Does this step's `when:` allow it to run?
    fn when_allows(ctx: &RunCtx, step: &Step) -> bool {
        let Some(w) = &step.when else { return true };
        let trig_ok = w.trigger.is_empty() || w.trigger.iter().any(|t| t == ctx.trigger_kind());
        let br_ok = w.branch.is_empty() || ctx.branch.as_ref().is_some_and(|b| w.branch.iter().any(|x| x == b));
        trig_ok && br_ok
    }

    /// Block until a human approves/rejects (or the run is cancelled). `true` = approved.
    async fn wait_approval(&self, ctx: &Arc<RunCtx>, sid: i64, msg: &str, mut rx: watch::Receiver<bool>, out: &mut StepOut) -> bool {
        let (tx, decision) = oneshot::channel();
        self.approvals.lock().unwrap().insert(sid, (ctx.run_id.clone(), msg.to_string(), tx));
        ctx.log(sid, "system", &format!("⏸ waiting for approval: {msg}"), out);
        ctx.emit("approval", json!({"step_id": sid, "message": msg, "pending": true}));
        let approved = tokio::select! {
            d = decision => d.unwrap_or(false),
            _ = async { while !*rx.borrow() { if rx.changed().await.is_err() { std::future::pending::<()>().await; } } } => false,
        };
        self.approvals.lock().unwrap().remove(&sid);
        ctx.log(sid, "system", if approved { "✓ approved" } else { "✗ rejected or cancelled" }, out);
        ctx.emit("approval", json!({"step_id": sid, "pending": false, "approved": approved}));
        approved
    }

    /// A pseudo-step (checkout, workspace prep) that shows up in the graph and the attestation chain.
    fn system_step(&self, ctx: &Arc<RunCtx>, stage: &str, job: &str, name: &str) -> (i64, StepOut) {
        let sid = self.store.create_step(&ctx.run_id, stage, job, name, "checkout").unwrap_or(0);
        let _ = self.store.update_step(sid, "running", None, Some(1));
        ctx.emit("step", json!({"id":sid,"status":"running","stage":stage,"job":job,"name":name,"kind":"checkout"}));
        (sid, StepOut::new())
    }
    fn finish_system_step(&self, ctx: &Arc<RunCtx>, sid: i64, ok: bool, subject: &str, out: StepOut) {
        let status = if ok { "success" } else { "failed" };
        let _ = self.store.update_step(sid, status, Some(if ok { 0 } else { 1 }), None);
        ctx.emit("step", json!({"id":sid,"status":status}));
        attest_step(ctx, sid, status, subject, out);
    }

    #[allow(clippy::too_many_arguments)]
    async fn git_checkout(
        &self,
        ctx: &Arc<RunCtx>,
        g: &crate::model::GitSource,
        branch_override: Option<&str>,
        pr: Option<u64>,
        sid: i64,
        ws: &Path,
        secrets: &[(String, String)],
        out: &mut StepOut,
    ) -> Result<String, String> {
        // `${SECRET_NAME}` in the URL is replaced from the secret store (e.g. a deploy token); logs are masked.
        let mut url = g.url.clone();
        for (k, v) in secrets {
            url = url.replace(&format!("${{{k}}}"), v);
        }
        let branch = branch_override.map(|s| s.to_string()).or(g.branch.clone());
        ctx.log(sid, "system", &format!("$ git clone --depth {} {} {}", g.depth.unwrap_or(1), branch.as_deref().map(|b| format!("--branch {b}")).unwrap_or_default(), url), out);
        let run_git = |args: Vec<String>| {
            let mut c = Command::new("git");
            c.args(args)
                .current_dir(ws)
                .env_clear()
                .env("PATH", std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into()))
                .env("HOME", &self.data_dir)
                .env("GIT_TERMINAL_PROMPT", "0")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_ALLOW_PROTOCOL", "https:http:ssh:file")
                .kill_on_drop(true);
            if let Ok(s) = std::env::var("SSH_AUTH_SOCK") {
                c.env("SSH_AUTH_SOCK", s);
            }
            c
        };
        let mut args: Vec<String> = ["clone", "--depth", &g.depth.unwrap_or(1).max(1).to_string(), "--no-tags", "--quiet"].map(String::from).to_vec();
        if let Some(b) = &branch {
            args.extend(["--branch".into(), b.clone()]);
        }
        args.extend(["--".into(), url, ".".into()]);
        let res = tokio::time::timeout(Duration::from_secs(300), run_git(args).output()).await;
        match res {
            Err(_) => {
                ctx.log(sid, "stderr", "git clone timed out after 300s", out);
                return Err("git clone timed out".into());
            }
            Ok(Err(e)) => {
                ctx.log(sid, "stderr", &format!("cannot run git: {e}"), out);
                return Err(format!("cannot run git: {e}"));
            }
            Ok(Ok(o)) => {
                for l in String::from_utf8_lossy(&o.stderr).lines().chain(String::from_utf8_lossy(&o.stdout).lines()) {
                    ctx.log(sid, "stderr", l, out);
                }
                if !o.status.success() {
                    return Err(format!("git clone failed (exit {})", o.status.code().unwrap_or(-1)));
                }
            }
        }
        if let Some(n) = pr {
            ctx.log(sid, "system", &format!("$ git fetch origin pull/{n}/head"), out);
            let f = run_git(vec!["fetch".into(), "--depth".into(), "1".into(), "--quiet".into(), "origin".into(), format!("pull/{n}/head")]).output().await.map_err(|e| e.to_string())?;
            if !f.status.success() {
                for l in String::from_utf8_lossy(&f.stderr).lines() {
                    ctx.log(sid, "stderr", l, out);
                }
                return Err(format!("cannot fetch pull request #{n}"));
            }
            let c = run_git(vec!["checkout".into(), "--quiet".into(), "--detach".into(), "FETCH_HEAD".into()]).output().await.map_err(|e| e.to_string())?;
            if !c.status.success() {
                return Err(format!("cannot check out pull request #{n}"));
            }
        }
        let head = run_git(vec!["rev-parse".into(), "HEAD".into()]).output().await.map_err(|e| e.to_string())?;
        let sha = String::from_utf8_lossy(&head.stdout).trim().to_string();
        if sha.len() < 7 {
            return Err("could not resolve HEAD after clone".into());
        }
        ctx.log(sid, "stdout", &format!("✓ checked out {}", &sha[..sha.len().min(12)]), out);
        Ok(sha)
    }

    async fn finish_cancelled(&self, ctx: &Arc<RunCtx>, ids: &[Vec<Vec<i64>>]) {
        self.skip_all(ctx, ids, 0, 0).await;
        let _ = self.store.set_run_status(&ctx.run_id, "cancelled");
        let _ = self.store.append_attestation(&ctx.run_id, "run", "cancelled", "cancelled", None, &crate::attest::sha256_hex(b""), &crate::attest::sha256_hex(b""));
        ctx.emit("run", json!({"status":"cancelled"}));
        ctx.emit("done", json!({"status":"cancelled"}));
        self.cancels.lock().unwrap().remove(&ctx.run_id);
    }

    async fn skip_all(&self, ctx: &Arc<RunCtx>, ids: &[Vec<Vec<i64>>], _a: usize, _b: usize) {
        for st in ids {
            for j in st {
                for s in j {
                    self.skip_step(ctx, *s);
                }
            }
        }
    }
    fn skip_step(&self, ctx: &Arc<RunCtx>, sid: i64) {
        let cur = self.store.steps(&ctx.run_id).unwrap_or_default().into_iter().find(|s| s["id"].as_i64() == Some(sid));
        if cur.map(|c| c["status"] == "pending").unwrap_or(false) {
            ctx.step_status(sid, "skipped", None);
            attest_step(ctx, sid, "skipped", "skipped", StepOut::new());
        }
    }

    /// Returns true on success.
    async fn run_step(
        self: Arc<Self>,
        ctx: &Arc<RunCtx>,
        pipe: &Pipeline,
        step: &Step,
        sid: i64,
        ws: &Path,
        rx: watch::Receiver<bool>,
        secrets: &[(String, String)],
    ) -> bool {
        if !Self::when_allows(ctx, step) {
            ctx.step_status(sid, "skipped", None);
            let mut o = StepOut::new();
            ctx.log(sid, "system", &format!("⤼ skipped by `when` (trigger={}, branch={})", ctx.trigger, ctx.branch.as_deref().unwrap_or("-")), &mut o);
            attest_step(ctx, sid, "skipped", &step.display(), o);
            return true;
        }
        let _ = self.store.update_step(sid, "running", None, Some(1));
        ctx.emit("step", json!({"id":sid,"status":"running"}));
        let mut out = StepOut::new();
        if let Some(msg) = &step.approval {
            let ok = self.wait_approval(ctx, sid, msg, rx.clone(), &mut out).await;
            let status = if *rx.borrow() { "cancelled" } else if ok { "success" } else { "failed" };
            let _ = self.store.update_step(sid, status, Some(if ok { 0 } else { 1 }), None);
            ctx.emit("step", json!({"id":sid,"status":status}));
            attest_step(ctx, sid, status, &step.display(), out);
            return ok;
        }
        let cache_file = step.cache.as_ref().map(|c| crate::artifacts::cache_file(&self.data_dir.join("cache"), &pipe.name, &crate::artifacts::resolve_key(&c.key, ws)));
        if let (Some(cf), Some(c)) = (&cache_file, &step.cache) {
            if cf.exists() {
                match crate::artifacts::unpack(cf, ws) {
                    Ok(()) => ctx.log(sid, "system", &format!("♻ cache restored ({})", c.paths.join(", ")), &mut out),
                    Err(e) => ctx.log(sid, "system", &format!("cache restore failed: {e}"), &mut out),
                }
            } else {
                ctx.log(sid, "system", "cache miss", &mut out);
            }
        }
        let attempts = step.retries.unwrap_or(0).min(5) + 1;
        let mut ok = false;
        let mut code = 1;
        for attempt in 1..=attempts {
            if attempt > 1 {
                ctx.log(sid, "system", &format!("↻ retry {}/{}", attempt - 1, attempts - 1), &mut out);
                let _ = self.store.update_step(sid, "running", None, Some(attempt));
            }
            let (r, c) = if let Some(cmd) = &step.run {
                self.exec_shell(ctx, pipe, step, cmd, sid, ws, rx.clone(), secrets, &mut out).await
            } else if let Some(kind) = &step.scan {
                self.exec_scan(ctx, kind, step, sid, ws, &mut out).await
            } else {
                self.exec_gate(ctx, pipe, sid, &mut out)
            };
            ok = r;
            code = c;
            if ok || *rx.borrow() {
                break;
            }
        }
        if ok
            && let (Some(cf), Some(c)) = (&cache_file, &step.cache) {
                if ctx.untrusted() {
                    ctx.log(sid, "system", "cache not saved: pull-request runs are untrusted", &mut out);
                } else if !cf.exists() {
                    match crate::artifacts::pack(ws, &c.paths, cf) {
                        Ok(n) => ctx.log(sid, "system", &format!("💾 cache saved ({} KiB)", n / 1024), &mut out),
                        Err(e) => ctx.log(sid, "system", &format!("cache save failed: {e}"), &mut out),
                    }
                }
            }
        if !step.artifacts.is_empty() && (ok || step.allow_failure) {
            let dest = self.data_dir.join("artifacts").join(&ctx.run_id);
            let got = crate::artifacts::collect(ws, &step.artifacts, &dest);
            for a in &got {
                let _ = self.store.add_artifact(&ctx.run_id, sid, &a.path, a.size, &a.sha256);
                ctx.log(sid, "system", &format!("📦 artifact {} ({} bytes, sha256 {})", a.path, a.size, &a.sha256[..12]), &mut out);
            }
            if got.is_empty() {
                ctx.log(sid, "system", "no files matched `artifacts`", &mut out);
            }
        }
        let status = if *rx.borrow() && !ok { "cancelled" } else if ok { "success" } else { "failed" };
        let _ = self.store.update_step(sid, status, Some(if ok { 0 } else { code }), None);
        ctx.emit("step", json!({"id":sid,"status":status,"exit_code":code}));
        attest_step(ctx, sid, status, &step.display(), out);
        ok || step.allow_failure
    }

    async fn exec_shell(
        &self,
        ctx: &Arc<RunCtx>,
        pipe: &Pipeline,
        step: &Step,
        cmd: &str,
        sid: i64,
        ws: &Path,
        mut rx: watch::Receiver<bool>,
        secrets: &[(String, String)],
        out: &mut StepOut,
    ) -> (bool, i32) {
        let image = step.image.clone().or_else(|| pipe.image.clone());
        let container = format!("sentinel-{}-{}", &ctx.run_id[..ctx.run_id.len().min(8)], sid);
        let first = cmd.lines().next().unwrap_or("");
        match &image {
            Some(img) => ctx.log(sid, "system", &format!("$ [container {img}] {first}"), out),
            None => ctx.log(sid, "system", &format!("$ {first}"), out),
        }
        let sys_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into());
        // environment for the step: pipeline < secrets < step (server env is never inherited)
        let mut env: Vec<(String, String)> = vec![
            ("LANG".into(), "C.UTF-8".into()),
            ("CI".into(), "true".into()),
            ("SENTINEL".into(), "true".into()),
            ("SENTINEL_RUN_ID".into(), ctx.run_id.clone()),
        ];
        env.extend(pipe.env.iter().map(|(k, v)| (k.clone(), v.clone())));
        env.extend(secrets.iter().cloned());
        env.extend(step.env.iter().map(|(k, v)| (k.clone(), v.clone())));
        let mut c;
        if let Some(img) = &image {
            c = Command::new("docker");
            c.env_clear().env("PATH", &sys_path).env("HOME", ws);
            if let Ok(h) = std::env::var("DOCKER_HOST") {
                c.env("DOCKER_HOST", h);
            }
            c.args(["run", "--rm", "--init", "--name", &container, "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "1024", "--memory", "2g"]);
            c.arg("-v").arg(format!("{}:/workspace", ws.display())).args(["-w", "/workspace"]);
            if step.network == Some(false) {
                c.args(["--network", "none"]);
            }
            if let Some(u) = host_user() {
                c.args(["--user", &u]);
            }
            c.args(["-e", "HOME=/workspace", "-e", "SENTINEL_WORKSPACE=/workspace"]);
            for (k, v) in &env {
                // pass by name: the value travels via the docker CLI's environment, never argv (`ps`)
                c.env(k, v).args(["-e", k]);
            }
            c.args([img.as_str(), "sh", "-c", cmd]);
        } else {
            c = Command::new("sh");
            c.arg("-c").arg(cmd).current_dir(ws).env_clear();
            // minimal, explicit environment — the server's own env (incl. its API token) is NOT inherited
            c.env("PATH", &sys_path).env("HOME", ws).env("SENTINEL_WORKSPACE", ws);
            for (k, v) in &env {
                c.env(k, v);
            }
        }
        c.stdout(Stdio::piped()).stderr(Stdio::piped()).stdin(Stdio::null()).kill_on_drop(true);
        #[cfg(unix)]
        c.process_group(0);
        let kill_container = image.is_some().then(|| container.clone());
        let mut child = match c.spawn() {
            Ok(c) => c,
            Err(e) => {
                ctx.log(sid, "stderr", &format!("failed to spawn: {e}"), out);
                return (false, 127);
            }
        };
        let pid = child.id();
        let so = child.stdout.take().unwrap();
        let se = child.stderr.take().unwrap();
        let (ltx, mut lrx) = tokio::sync::mpsc::channel::<(bool, String)>(1024);
        let t1 = {
            let ltx = ltx.clone();
            tokio::spawn(async move {
                let mut l = BufReader::new(so).lines();
                while let Ok(Some(line)) = l.next_line().await {
                    if ltx.send((false, line)).await.is_err() {
                        break;
                    }
                }
            })
        };
        let t2 = tokio::spawn(async move {
            let mut l = BufReader::new(se).lines();
            while let Ok(Some(line)) = l.next_line().await {
                if ltx.send((true, line)).await.is_err() {
                    break;
                }
            }
        });
        let deadline = tokio::time::sleep(Duration::from_secs(step.timeout_secs.unwrap_or(600).clamp(1, 6 * 3600)));
        tokio::pin!(deadline);
        let mut exit: Option<i32> = None;
        let mut killed: Option<&str> = None;
        let mut wait_done = false;
        let mut tasks = Some((t1, t2));
        loop {
            tokio::select! {
                m = lrx.recv(), if !wait_done => match m {
                    Some((is_err, line)) => ctx.log(sid, if is_err {"stderr"} else {"stdout"}, &line, out),
                    None => { wait_done = true; }
                },
                st = child.wait(), if exit.is_none() => {
                    exit = Some(st.ok().and_then(|s| s.code()).unwrap_or(-1));
                    // drain what's left quickly
                    if let Some((a, b)) = tasks.take() {
                        let _ = tokio::time::timeout(Duration::from_secs(2), async { let _ = a.await; let _ = b.await; }).await;
                    }
                    while let Ok((is_err, line)) = lrx.try_recv() { ctx.log(sid, if is_err {"stderr"} else {"stdout"}, &line, out); }
                    break;
                },
                _ = &mut deadline, if killed.is_none() => { killed = Some("timeout"); kill_group(pid); kill_docker(&kill_container); }
                _ = rx.changed(), if killed.is_none() => { if *rx.borrow() { killed = Some("cancelled"); kill_group(pid); kill_docker(&kill_container); } }
            }
        }
        if exit.is_none() {
            let _ = child.wait().await;
        }
        match killed {
            Some("timeout") => {
                ctx.log(sid, "stderr", &format!("✗ step timed out after {}s and was killed", step.timeout_secs.unwrap_or(600)), out);
                (false, 124)
            }
            Some(_) => {
                ctx.log(sid, "stderr", "✗ cancelled", out);
                (false, 130)
            }
            None => {
                let code = exit.unwrap_or(-1);
                if code != 0 {
                    ctx.log(sid, "stderr", &format!("✗ exited with code {code}"), out);
                }
                (code == 0, code)
            }
        }
    }

    async fn exec_scan(&self, ctx: &Arc<RunCtx>, kind: &str, step: &Step, sid: i64, ws: &Path, out: &mut StepOut) -> (bool, i32) {
        ctx.log(sid, "system", &format!("▶ native scanner: {kind}"), out);
        let mut root = ws.to_path_buf();
        if let Some(p) = &step.path {
            match ws.join(p).canonicalize() {
                Ok(c) if c.starts_with(ws) => root = c,
                _ => {
                    ctx.log(sid, "stderr", &format!("scan path '{p}' escapes the workspace or does not exist"), out);
                    return (false, 2);
                }
            }
        }
        let kind_s = kind.to_string();
        let run_id = ctx.run_id.clone();
        let root2 = root.clone();
        let res = tokio::task::spawn_blocking(move || -> Result<(Vec<crate::model::Finding>, Option<Value>), String> {
            if kind_s == "sbom" {
                let files = scanners::collect_files(&root2);
                let name = root2.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or("app".into());
                Ok((vec![], Some(scanners::sbom::generate(&name, &files, &run_id))))
            } else {
                Ok((scanners::run_scan(&kind_s, &root2)?, None))
            }
        })
        .await;
        match res {
            Ok(Ok((findings, sbom))) => {
                if let Some(s) = sbom {
                    let n = s["components"].as_array().map(|a| a.len()).unwrap_or(0);
                    let v = s["vulnerabilities"].as_array().map(|a| a.len()).unwrap_or(0);
                    let _ = self.store.put_sbom(&ctx.run_id, &s);
                    ctx.log(sid, "stdout", &format!("CycloneDX 1.5 SBOM: {n} components, {v} known vulnerabilities"), out);
                }
                for f in &findings {
                    ctx.log(sid, "stdout", &format!("[{:<8}] {} {}:{}  {}", f.severity.as_str().to_uppercase(), f.rule_id, f.file, f.line, f.title), out);
                }
                let _ = self.store.add_findings(&ctx.run_id, sid, &findings);
                let c = policy::counts(&findings);
                ctx.log(sid, "stdout", &format!("✓ {kind}: {} finding(s) — {} critical, {} high, {} medium, {} low", findings.len(), c.critical, c.high, c.medium, c.low), out);
                ctx.emit("findings", json!({"step_id":sid,"count":findings.len()}));
                (true, 0)
            }
            Ok(Err(e)) => {
                ctx.log(sid, "stderr", &format!("scanner error: {e}"), out);
                (false, 2)
            }
            Err(e) => {
                ctx.log(sid, "stderr", &format!("scanner crashed: {e}"), out);
                (false, 2)
            }
        }
    }

    fn exec_gate(&self, ctx: &Arc<RunCtx>, pipe: &Pipeline, sid: i64, out: &mut StepOut) -> (bool, i32) {
        let findings = self.store.findings(&ctx.run_id).unwrap_or_default();
        let baseline = if pipe.policy.new_only { self.store.baseline(&ctx.pipeline_id, &ctx.run_id).unwrap_or(None) } else { None };
        let v = policy::evaluate_with_baseline(&pipe.policy, &findings, baseline);
        if let Some(b) = &v.baseline {
            ctx.log(sid, "system", &format!("Δ baseline run {}: {} new, {} existing, {} fixed — only new findings are judged", &b.run_id[..b.run_id.len().min(8)], b.new, b.existing, b.fixed), out);
        }
        ctx.log(sid, "system", &format!("▶ security gate (fail_on={}, max_secrets={:?}, max_risk={:?})", pipe.policy.fail_on, pipe.policy.max_secrets, pipe.policy.max_risk), out);
        ctx.log(sid, "stdout", &format!("risk score {}/100 — {} critical, {} high, {} medium, {} low", v.risk, v.counts.critical, v.counts.high, v.counts.medium, v.counts.low), out);
        if v.passed {
            ctx.log(sid, "stdout", "✓ GATE PASSED", out);
            (true, 0)
        } else {
            for x in &v.violations {
                ctx.log(sid, "stderr", &format!("  ✗ {x}"), out);
            }
            ctx.log(sid, "stderr", "✗ GATE FAILED", out);
            (false, 1)
        }
    }
}

fn attest_step(ctx: &Arc<RunCtx>, sid: i64, status: &str, subject: &str, out: StepOut) {
    let oh = hex::encode(out.hasher.finalize());
    let fh = ctx.engine.store.step_findings_hash(sid).unwrap_or_default();
    match ctx.engine.store.append_attestation(&ctx.run_id, "step", subject, status, Some(sid), &oh, &fh) {
        Ok(a) => ctx.emit("attestation", json!({"seq":a.seq,"subject":a.subject,"hash":a.hash})),
        Err(e) => eprintln!("attestation error: {e}"),
    }
}

#[cfg(unix)]
fn kill_group(pid: Option<u32>) {
    if let Some(p) = pid {
        let _ = std::process::Command::new("kill").args(["-KILL", &format!("-{p}")]).stderr(Stdio::null()).status();
    }
}
#[cfg(not(unix))]
fn kill_group(_pid: Option<u32>) {}

fn kill_docker(container: &Option<String>) {
    if let Some(c) = container {
        let _ = std::process::Command::new("docker").args(["rm", "-f", c]).stdout(Stdio::null()).stderr(Stdio::null()).status();
    }
}

/// uid:gid of the server user so files written in containers stay owned by us.
#[cfg(unix)]
fn host_user() -> Option<String> {
    static U: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    U.get_or_init(|| {
        let run = |a: &str| std::process::Command::new("id").arg(a).output().ok().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
        match (run("-u"), run("-g")) {
            (Some(u), Some(g)) if !u.is_empty() && !g.is_empty() => Some(format!("{u}:{g}")),
            _ => None,
        }
    })
    .clone()
}
#[cfg(not(unix))]
fn host_user() -> Option<String> {
    None
}
