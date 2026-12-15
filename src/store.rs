use crate::attest::{self, Attestation};
use crate::model::Finding;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::sync::Mutex;

pub type R<T> = Result<T, String>;
fn e<E: ToString>(x: E) -> String {
    x.to_string()
}

pub struct Store {
    conn: Mutex<Connection>,
    pub key: Vec<u8>,
}

pub fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

impl Store {
    pub fn open(path: &str) -> R<Store> {
        let conn = Connection::open(path).map_err(e)?;
        Self::init(conn)
    }
    pub fn memory() -> R<Store> {
        Self::init(Connection::open_in_memory().map_err(e)?)
    }
    fn init(conn: Connection) -> R<Store> {
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;
             CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS pipelines(id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, yaml TEXT NOT NULL, hook_token TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS runs(id TEXT PRIMARY KEY, number INTEGER NOT NULL, pipeline_id TEXT NOT NULL, pipeline_name TEXT NOT NULL, status TEXT NOT NULL, trigger TEXT NOT NULL, created_at TEXT NOT NULL, started_at TEXT, finished_at TEXT, risk INTEGER NOT NULL DEFAULT 0, verdict TEXT, yaml TEXT NOT NULL, commit_sha TEXT, branch TEXT);
             CREATE TABLE IF NOT EXISTS steps(id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL, stage TEXT NOT NULL, job TEXT NOT NULL, name TEXT NOT NULL, kind TEXT NOT NULL, status TEXT NOT NULL, started_at TEXT, finished_at TEXT, exit_code INTEGER, attempts INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE IF NOT EXISTS logs(run_id TEXT NOT NULL, seq INTEGER NOT NULL, step_id INTEGER, ts TEXT NOT NULL, stream TEXT NOT NULL, line TEXT NOT NULL, PRIMARY KEY(run_id, seq));
             CREATE TABLE IF NOT EXISTS findings(id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL, step_id INTEGER, data TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS attestations(run_id TEXT NOT NULL, seq INTEGER NOT NULL, data TEXT NOT NULL, PRIMARY KEY(run_id, seq));
             CREATE TABLE IF NOT EXISTS artifacts(id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL, step_id INTEGER, path TEXT NOT NULL, size INTEGER NOT NULL, sha256 TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS sboms(run_id TEXT PRIMARY KEY, data TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS secrets(name TEXT PRIMARY KEY, value TEXT NOT NULL, created_at TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY, password_hash TEXT NOT NULL, role TEXT NOT NULL, disabled INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, username TEXT NOT NULL, expires_at TEXT NOT NULL, created_at TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL);
             CREATE INDEX IF NOT EXISTS idx_logs_step ON logs(step_id);
             CREATE INDEX IF NOT EXISTS idx_findings_run ON findings(run_id);",
        )
        .map_err(e)?;
        // migrate databases created before git support
        for col in ["commit_sha", "branch"] {
            let _ = conn.execute(&format!("ALTER TABLE runs ADD COLUMN {col} TEXT"), []);
        }
        // signing key: env override or persisted random
        let key = if let Ok(k) = std::env::var("SENTINEL_KEY") {
            k.into_bytes()
        } else {
            let existing: Option<String> =
                conn.query_row("SELECT v FROM meta WHERE k='signing_key'", [], |r| r.get(0)).optional().map_err(e)?;
            match existing {
                Some(k) => hex::decode(k).map_err(e)?,
                None => {
                    let k = format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple());
                    conn.execute("INSERT INTO meta(k,v) VALUES('signing_key',?1)", params![hex::encode(k.as_bytes())]).map_err(e)?;
                    k.into_bytes()
                }
            }
        };
        Ok(Store { conn: Mutex::new(conn), key })
    }

    fn c(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|p| p.into_inner())
    }

    // ---------- pipelines ----------
    pub fn upsert_pipeline(&self, name: &str, yaml: &str) -> R<Value> {
        let c = self.c();
        let ts = now();
        let existing: Option<String> =
            c.query_row("SELECT id FROM pipelines WHERE name=?1", params![name], |r| r.get(0)).optional().map_err(e)?;
        let id = match existing {
            Some(id) => {
                c.execute("UPDATE pipelines SET yaml=?1, updated_at=?2 WHERE id=?3", params![yaml, ts, id]).map_err(e)?;
                id
            }
            None => {
                let id = uuid::Uuid::new_v4().simple().to_string()[..12].to_string();
                let tok = uuid::Uuid::new_v4().simple().to_string();
                c.execute(
                    "INSERT INTO pipelines(id,name,yaml,hook_token,created_at,updated_at) VALUES(?1,?2,?3,?4,?5,?5)",
                    params![id, name, yaml, tok, ts],
                )
                .map_err(e)?;
                id
            }
        };
        drop(c);
        self.pipeline(&id)?.ok_or("vanished".into())
    }
    fn pipeline_row(r: &rusqlite::Row) -> rusqlite::Result<Value> {
        Ok(json!({"id":r.get::<_,String>(0)?,"name":r.get::<_,String>(1)?,"yaml":r.get::<_,String>(2)?,"hook_token":r.get::<_,String>(3)?,"created_at":r.get::<_,String>(4)?,"updated_at":r.get::<_,String>(5)?}))
    }
    pub fn pipeline(&self, id: &str) -> R<Option<Value>> {
        self.c()
            .query_row("SELECT id,name,yaml,hook_token,created_at,updated_at FROM pipelines WHERE id=?1 OR name=?1", params![id], Self::pipeline_row)
            .optional()
            .map_err(e)
    }
    pub fn pipeline_by_token(&self, tok: &str) -> R<Option<Value>> {
        self.c()
            .query_row("SELECT id,name,yaml,hook_token,created_at,updated_at FROM pipelines WHERE hook_token=?1", params![tok], Self::pipeline_row)
            .optional()
            .map_err(e)
    }
    pub fn pipelines(&self) -> R<Vec<Value>> {
        let c = self.c();
        let mut st = c.prepare("SELECT id,name,yaml,hook_token,created_at,updated_at FROM pipelines ORDER BY name").map_err(e)?;
        let rows = st.query_map([], Self::pipeline_row).map_err(e)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(e)
    }
    pub fn delete_pipeline(&self, id: &str) -> R<bool> {
        Ok(self.c().execute("DELETE FROM pipelines WHERE id=?1", params![id]).map_err(e)? > 0)
    }

    // ---------- runs ----------
    pub fn create_run(&self, pipeline_id: &str, name: &str, trigger: &str, yaml: &str) -> R<Value> {
        let c = self.c();
        let id = uuid::Uuid::new_v4().simple().to_string()[..16].to_string();
        let number: i64 = c
            .query_row("SELECT COALESCE(MAX(number),0)+1 FROM runs WHERE pipeline_id=?1", params![pipeline_id], |r| r.get(0))
            .map_err(e)?;
        c.execute(
            "INSERT INTO runs(id,number,pipeline_id,pipeline_name,status,trigger,created_at,yaml) VALUES(?1,?2,?3,?4,'queued',?5,?6,?7)",
            params![id, number, pipeline_id, name, trigger, now(), yaml],
        )
        .map_err(e)?;
        drop(c);
        self.run(&id)?.ok_or("vanished".into())
    }
    const RUN_COLS: &'static str = "id,number,pipeline_id,pipeline_name,status,trigger,created_at,started_at,finished_at,risk,verdict,commit_sha,branch";
    fn run_row(r: &rusqlite::Row) -> rusqlite::Result<Value> {
        let verdict: Option<String> = r.get(10)?;
        Ok(json!({
            "id":r.get::<_,String>(0)?,"number":r.get::<_,i64>(1)?,"pipeline_id":r.get::<_,String>(2)?,"pipeline_name":r.get::<_,String>(3)?,
            "status":r.get::<_,String>(4)?,"trigger":r.get::<_,String>(5)?,"created_at":r.get::<_,String>(6)?,
            "started_at":r.get::<_,Option<String>>(7)?,"finished_at":r.get::<_,Option<String>>(8)?,"risk":r.get::<_,i64>(9)?,
            "verdict":verdict.and_then(|v| serde_json::from_str::<Value>(&v).ok()),
            "commit":r.get::<_,Option<String>>(11)?,"branch":r.get::<_,Option<String>>(12)?
        }))
    }
    pub fn run(&self, id: &str) -> R<Option<Value>> {
        self.c()
            .query_row(&format!("SELECT {} FROM runs WHERE id=?1", Self::RUN_COLS), params![id], Self::run_row)
            .optional()
            .map_err(e)
    }
    pub fn run_yaml(&self, id: &str) -> R<Option<String>> {
        self.c().query_row("SELECT yaml FROM runs WHERE id=?1", params![id], |r| r.get(0)).optional().map_err(e)
    }
    pub fn runs(&self, limit: i64, pipeline: Option<&str>) -> R<Vec<Value>> {
        let c = self.c();
        let sql = format!(
            "SELECT {} FROM runs {} ORDER BY created_at DESC, rowid DESC LIMIT ?1",
            Self::RUN_COLS,
            if pipeline.is_some() { "WHERE pipeline_id=?2" } else { "" }
        );
        let mut st = c.prepare(&sql).map_err(e)?;
        let rows = if let Some(p) = pipeline {
            st.query_map(params![limit, p], Self::run_row).map_err(e)?.collect::<Result<Vec<_>, _>>()
        } else {
            st.query_map(params![limit], Self::run_row).map_err(e)?.collect::<Result<Vec<_>, _>>()
        };
        rows.map_err(e)
    }
    pub fn set_run_status(&self, id: &str, status: &str) -> R<()> {
        let c = self.c();
        match status {
            "running" => c.execute("UPDATE runs SET status=?1, started_at=?2 WHERE id=?3", params![status, now(), id]),
            "queued" => c.execute("UPDATE runs SET status=?1 WHERE id=?2", params![status, id]),
            _ => c.execute("UPDATE runs SET status=?1, finished_at=?2 WHERE id=?3", params![status, now(), id]),
        }
        .map_err(e)?;
        Ok(())
    }
    pub fn set_run_verdict(&self, id: &str, risk: u32, verdict: &Value) -> R<()> {
        self.c().execute("UPDATE runs SET risk=?1, verdict=?2 WHERE id=?3", params![risk, verdict.to_string(), id]).map_err(e)?;
        Ok(())
    }
    pub fn set_run_commit(&self, id: &str, commit: &str, branch: Option<&str>) -> R<()> {
        self.c().execute("UPDATE runs SET commit_sha=?1, branch=?2 WHERE id=?3", params![commit, branch, id]).map_err(e)?;
        Ok(())
    }
    /// Mark runs left queued/running by a previous process as failed.
    pub fn recover_orphans(&self) -> R<usize> {
        self.c()
            .execute("UPDATE runs SET status='failed', finished_at=?1 WHERE status IN ('queued','running')", params![now()])
            .map_err(e)
    }

    // ---------- steps ----------
    pub fn create_step(&self, run_id: &str, stage: &str, job: &str, name: &str, kind: &str) -> R<i64> {
        let c = self.c();
        c.execute("INSERT INTO steps(run_id,stage,job,name,kind,status) VALUES(?1,?2,?3,?4,?5,'pending')", params![run_id, stage, job, name, kind]).map_err(e)?;
        Ok(c.last_insert_rowid())
    }
    pub fn update_step(&self, id: i64, status: &str, exit: Option<i32>, attempts: Option<u32>) -> R<()> {
        let c = self.c();
        match status {
            "running" => c.execute("UPDATE steps SET status='running', started_at=COALESCE(started_at,?1), attempts=COALESCE(?2,attempts) WHERE id=?3", params![now(), attempts, id]),
            _ => c.execute("UPDATE steps SET status=?1, finished_at=?2, exit_code=?3 WHERE id=?4", params![status, now(), exit, id]),
        }
        .map_err(e)?;
        Ok(())
    }
    pub fn steps(&self, run_id: &str) -> R<Vec<Value>> {
        let c = self.c();
        let mut st = c.prepare("SELECT id,stage,job,name,kind,status,started_at,finished_at,exit_code,attempts FROM steps WHERE run_id=?1 ORDER BY id").map_err(e)?;
        let rows = st
            .query_map(params![run_id], |r| {
                Ok(json!({"id":r.get::<_,i64>(0)?,"stage":r.get::<_,String>(1)?,"job":r.get::<_,String>(2)?,"name":r.get::<_,String>(3)?,"kind":r.get::<_,String>(4)?,"status":r.get::<_,String>(5)?,"started_at":r.get::<_,Option<String>>(6)?,"finished_at":r.get::<_,Option<String>>(7)?,"exit_code":r.get::<_,Option<i64>>(8)?,"attempts":r.get::<_,i64>(9)?}))
            })
            .map_err(e)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(e)
    }

    // ---------- logs ----------
    pub fn next_log_seq(&self, run_id: &str) -> R<i64> {
        self.c().query_row("SELECT COALESCE(MAX(seq),0)+1 FROM logs WHERE run_id=?1", params![run_id], |r| r.get(0)).map_err(e)
    }
    pub fn add_log(&self, run_id: &str, seq: i64, step_id: Option<i64>, stream: &str, line: &str) -> R<()> {
        self.c().execute("INSERT INTO logs(run_id,seq,step_id,ts,stream,line) VALUES(?1,?2,?3,?4,?5,?6)", params![run_id, seq, step_id, now(), stream, line]).map_err(e)?;
        Ok(())
    }
    pub fn logs(&self, run_id: &str, after: i64, limit: i64) -> R<Vec<Value>> {
        let c = self.c();
        let mut st = c.prepare("SELECT seq,step_id,ts,stream,line FROM logs WHERE run_id=?1 AND seq>?2 ORDER BY seq LIMIT ?3").map_err(e)?;
        let rows = st
            .query_map(params![run_id, after, limit], |r| Ok(json!({"seq":r.get::<_,i64>(0)?,"step_id":r.get::<_,Option<i64>>(1)?,"ts":r.get::<_,String>(2)?,"stream":r.get::<_,String>(3)?,"line":r.get::<_,String>(4)?})))
            .map_err(e)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(e)
    }
    pub fn step_output_hash(&self, step_id: i64) -> R<String> {
        use sha2::{Digest, Sha256};
        let c = self.c();
        let mut st = c.prepare("SELECT line FROM logs WHERE step_id=?1 ORDER BY seq").map_err(e)?;
        let mut h = Sha256::new();
        let rows = st.query_map(params![step_id], |r| r.get::<_, String>(0)).map_err(e)?;
        for l in rows {
            h.update(l.map_err(e)?.as_bytes());
            h.update(b"\n");
        }
        Ok(hex::encode(h.finalize()))
    }

    // ---------- findings ----------
    pub fn add_findings(&self, run_id: &str, step_id: i64, fs: &[Finding]) -> R<()> {
        let c = self.c();
        for f in fs {
            c.execute("INSERT INTO findings(run_id,step_id,data) VALUES(?1,?2,?3)", params![run_id, step_id, serde_json::to_string(f).map_err(e)?]).map_err(e)?;
        }
        Ok(())
    }
    pub fn findings(&self, run_id: &str) -> R<Vec<Finding>> {
        let c = self.c();
        let mut st = c.prepare("SELECT data FROM findings WHERE run_id=?1 ORDER BY id").map_err(e)?;
        let rows = st.query_map(params![run_id], |r| r.get::<_, String>(0)).map_err(e)?;
        let mut out = vec![];
        for r in rows {
            out.push(serde_json::from_str(&r.map_err(e)?).map_err(e)?);
        }
        Ok(out)
    }
    pub fn step_findings_hash(&self, step_id: i64) -> R<String> {
        use sha2::{Digest, Sha256};
        let c = self.c();
        let mut st = c.prepare("SELECT data FROM findings WHERE step_id=?1 ORDER BY id").map_err(e)?;
        let rows = st.query_map(params![step_id], |r| r.get::<_, String>(0)).map_err(e)?;
        let mut h = Sha256::new();
        for r in rows {
            h.update(r.map_err(e)?.as_bytes());
            h.update(b"\n");
        }
        Ok(hex::encode(h.finalize()))
    }

    // ---------- sbom ----------
    pub fn add_artifact(&self, run_id: &str, step_id: i64, path: &str, size: u64, sha: &str) -> R<()> {
        self.c().execute("INSERT INTO artifacts(run_id,step_id,path,size,sha256) VALUES(?1,?2,?3,?4,?5)", params![run_id, step_id, path, size as i64, sha]).map_err(e)?;
        Ok(())
    }
    pub fn artifacts(&self, run_id: &str) -> R<Vec<Value>> {
        let c = self.c();
        let mut st = c.prepare("SELECT path,size,sha256,step_id FROM artifacts WHERE run_id=?1 ORDER BY path").map_err(e)?;
        let rows = st.query_map(params![run_id], |r| Ok(json!({"path":r.get::<_,String>(0)?,"size":r.get::<_,i64>(1)?,"sha256":r.get::<_,String>(2)?,"step_id":r.get::<_,Option<i64>>(3)?}))).map_err(e)?;
        rows.map(|r| r.map_err(e)).collect()
    }
    /// Findings of the most recent finished run of the same pipeline before `run_id` (the baseline).
    pub fn baseline(&self, pipeline_id: &str, run_id: &str) -> R<Option<(String, Vec<Finding>)>> {
        let prev: Option<String> = self
            .c()
            .query_row("SELECT id FROM runs WHERE pipeline_id=?1 AND id!=?2 AND status IN ('success','failed') AND created_at < (SELECT created_at FROM runs WHERE id=?2) ORDER BY created_at DESC LIMIT 1", params![pipeline_id, run_id], |r| r.get(0))
            .optional()
            .map_err(e)?;
        match prev {
            Some(id) => {
                let f = self.findings(&id)?;
                Ok(Some((id, f)))
            }
            None => Ok(None),
        }
    }
    pub fn put_sbom(&self, run_id: &str, v: &Value) -> R<()> {
        self.c().execute("INSERT OR REPLACE INTO sboms(run_id,data) VALUES(?1,?2)", params![run_id, v.to_string()]).map_err(e)?;
        Ok(())
    }
    pub fn sbom(&self, run_id: &str) -> R<Option<Value>> {
        let s: Option<String> = self.c().query_row("SELECT data FROM sboms WHERE run_id=?1", params![run_id], |r| r.get(0)).optional().map_err(e)?;
        Ok(s.and_then(|s| serde_json::from_str(&s).ok()))
    }

    // ---------- secrets ----------
    pub fn put_secret(&self, name: &str, value: &str) -> R<()> {
        self.c().execute("INSERT OR REPLACE INTO secrets(name,value,created_at) VALUES(?1,?2,?3)", params![name, value, now()]).map_err(e)?;
        Ok(())
    }
    pub fn delete_secret(&self, name: &str) -> R<bool> {
        Ok(self.c().execute("DELETE FROM secrets WHERE name=?1", params![name]).map_err(e)? > 0)
    }
    pub fn secret_names(&self) -> R<Vec<Value>> {
        let c = self.c();
        let mut st = c.prepare("SELECT name,created_at FROM secrets ORDER BY name").map_err(e)?;
        let rows = st.query_map([], |r| Ok(json!({"name":r.get::<_,String>(0)?,"created_at":r.get::<_,String>(1)?}))).map_err(e)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(e)
    }
    pub fn secrets(&self) -> R<Vec<(String, String)>> {
        let c = self.c();
        let mut st = c.prepare("SELECT name,value FROM secrets").map_err(e)?;
        let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))).map_err(e)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(e)
    }

    // ---------- attestations ----------
    /// Atomically appends to the run's hash chain.
    pub fn append_attestation(&self, run_id: &str, kind: &str, subject: &str, status: &str, step_id: Option<i64>, output: &str, findings: &str) -> R<Attestation> {
        let c = self.c();
        let last: Option<String> = c
            .query_row("SELECT data FROM attestations WHERE run_id=?1 ORDER BY seq DESC LIMIT 1", params![run_id], |r| r.get(0))
            .optional()
            .map_err(e)?;
        let (seq, prev) = match last {
            Some(d) => {
                let a: Attestation = serde_json::from_str(&d).map_err(e)?;
                (a.seq + 1, a.hash)
            }
            None => (1, attest::GENESIS.to_string()),
        };
        let a = attest::seal(
            &self.key,
            Attestation {
                run_id: run_id.into(),
                seq,
                kind: kind.into(),
                subject: subject.into(),
                status: status.into(),
                step_id,
                output_sha256: output.into(),
                findings_sha256: findings.into(),
                prev_hash: prev,
                ts: now(),
                hash: String::new(),
                sig: String::new(),
            },
        );
        c.execute("INSERT INTO attestations(run_id,seq,data) VALUES(?1,?2,?3)", params![run_id, seq, serde_json::to_string(&a).map_err(e)?]).map_err(e)?;
        Ok(a)
    }
    pub fn attestations(&self, run_id: &str) -> R<Vec<Attestation>> {
        let c = self.c();
        let mut st = c.prepare("SELECT data FROM attestations WHERE run_id=?1 ORDER BY seq").map_err(e)?;
        let rows = st.query_map(params![run_id], |r| r.get::<_, String>(0)).map_err(e)?;
        let mut out = vec![];
        for r in rows {
            out.push(serde_json::from_str(&r.map_err(e)?).map_err(e)?);
        }
        Ok(out)
    }
    /// Full verification: chain linkage, hash, HMAC signature, and re-hash of stored logs/findings.
    pub fn verify(&self, run_id: &str) -> R<attest::VerifyReport> {
        let atts = self.attestations(run_id)?;
        let mut errors = vec![];
        let mut prev = attest::GENESIS.to_string();
        for (i, a) in atts.iter().enumerate() {
            if a.seq != i as i64 + 1 {
                errors.push(format!("seq gap at {}", a.seq));
            }
            if a.prev_hash != prev {
                errors.push(format!("#{} chain broken (prev hash mismatch)", a.seq));
            }
            if attest::sha256_hex(attest::canonical(a).as_bytes()) != a.hash {
                errors.push(format!("#{} {} payload altered (hash mismatch)", a.seq, a.subject));
            }
            if !attest::verify_sig(&self.key, &a.hash, &a.sig) {
                errors.push(format!("#{} {} signature invalid", a.seq, a.subject));
            }
            if let Some(sid) = a.step_id {
                if self.step_output_hash(sid)? != a.output_sha256 {
                    errors.push(format!("#{} {} logs were modified after the run", a.seq, a.subject));
                }
                if self.step_findings_hash(sid)? != a.findings_sha256 {
                    errors.push(format!("#{} {} findings were modified after the run", a.seq, a.subject));
                }
            }
            prev = a.hash.clone();
        }
        if atts.is_empty() {
            errors.push("no attestations recorded".into());
        }
        Ok(attest::VerifyReport { ok: errors.is_empty(), checked: atts.len(), errors })
    }

    /// Test helper: raw SQL (used by the tamper test through the public API surface of Store only).
    pub fn raw_exec(&self, sql: &str) -> R<usize> {
        self.c().execute(sql, []).map_err(e)
    }

    // ---------- users / sessions / audit ----------
    pub fn create_user(&self, username: &str, password_hash: &str, role: &str) -> R<()> {
        self.c()
            .execute("INSERT INTO users(username,password_hash,role,created_at) VALUES(?1,?2,?3,?4)", params![username, password_hash, role, now()])
            .map_err(|x| if x.to_string().contains("UNIQUE") { "username already exists".to_string() } else { x.to_string() })?;
        Ok(())
    }
    pub fn user(&self, username: &str) -> R<Option<(String, String, bool)>> {
        self.c()
            .query_row("SELECT password_hash,role,disabled FROM users WHERE username=?1", params![username], |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? != 0)))
            .optional()
            .map_err(e)
    }
    pub fn users(&self) -> R<Vec<Value>> {
        let c = self.c();
        let mut st = c.prepare("SELECT username,role,disabled,created_at FROM users ORDER BY username").map_err(e)?;
        let rows = st.query_map([], |r| Ok(json!({"username":r.get::<_,String>(0)?,"role":r.get::<_,String>(1)?,"disabled":r.get::<_,i64>(2)? != 0,"created_at":r.get::<_,String>(3)?}))).map_err(e)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(e)
    }
    pub fn update_user(&self, username: &str, role: Option<&str>, password_hash: Option<&str>, disabled: Option<bool>) -> R<bool> {
        let c = self.c();
        let mut n = 0;
        if let Some(r) = role {
            n += c.execute("UPDATE users SET role=?1 WHERE username=?2", params![r, username]).map_err(e)?;
        }
        if let Some(p) = password_hash {
            n += c.execute("UPDATE users SET password_hash=?1 WHERE username=?2", params![p, username]).map_err(e)?;
            c.execute("DELETE FROM sessions WHERE username=?1", params![username]).map_err(e)?;
        }
        if let Some(d) = disabled {
            n += c.execute("UPDATE users SET disabled=?1 WHERE username=?2", params![d as i64, username]).map_err(e)?;
            if d {
                c.execute("DELETE FROM sessions WHERE username=?1", params![username]).map_err(e)?;
            }
        }
        Ok(n > 0)
    }
    pub fn delete_user(&self, username: &str) -> R<bool> {
        let c = self.c();
        c.execute("DELETE FROM sessions WHERE username=?1", params![username]).map_err(e)?;
        Ok(c.execute("DELETE FROM users WHERE username=?1", params![username]).map_err(e)? > 0)
    }
    pub fn admin_count(&self) -> R<i64> {
        self.c().query_row("SELECT COUNT(*) FROM users WHERE role='admin' AND disabled=0", [], |r| r.get(0)).map_err(e)
    }
    pub fn create_session(&self, token_hash: &str, username: &str, ttl_secs: i64) -> R<()> {
        let exp = (chrono::Utc::now() + chrono::Duration::seconds(ttl_secs)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let c = self.c();
        c.execute("DELETE FROM sessions WHERE expires_at < ?1", params![now()]).map_err(e)?;
        c.execute("INSERT INTO sessions(token_hash,username,expires_at,created_at) VALUES(?1,?2,?3,?4)", params![token_hash, username, exp, now()]).map_err(e)?;
        Ok(())
    }
    /// Returns (username, role) for a live session of an enabled user.
    pub fn session_user(&self, token_hash: &str) -> R<Option<(String, String)>> {
        self.c()
            .query_row(
                "SELECT s.username,u.role FROM sessions s JOIN users u ON u.username=s.username WHERE s.token_hash=?1 AND s.expires_at > ?2 AND u.disabled=0",
                params![token_hash, now()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(e)
    }
    pub fn delete_session(&self, token_hash: &str) -> R<()> {
        self.c().execute("DELETE FROM sessions WHERE token_hash=?1", params![token_hash]).map_err(e)?;
        Ok(())
    }
    pub fn add_audit(&self, actor: &str, action: &str, target: &str) {
        let _ = self.c().execute("INSERT INTO audit(ts,actor,action,target) VALUES(?1,?2,?3,?4)", params![now(), actor, action, target]);
    }
    pub fn audit(&self, limit: i64) -> R<Vec<Value>> {
        let c = self.c();
        let mut st = c.prepare("SELECT ts,actor,action,target FROM audit ORDER BY id DESC LIMIT ?1").map_err(e)?;
        let rows = st.query_map(params![limit], |r| Ok(json!({"ts":r.get::<_,String>(0)?,"actor":r.get::<_,String>(1)?,"action":r.get::<_,String>(2)?,"target":r.get::<_,String>(3)?}))).map_err(e)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(e)
    }

    // ---------- stats ----------
    pub fn stats(&self) -> R<Value> {
        let c = self.c();
        let total: i64 = c.query_row("SELECT COUNT(*) FROM runs", [], |r| r.get(0)).map_err(e)?;
        let ok: i64 = c.query_row("SELECT COUNT(*) FROM runs WHERE status='success'", [], |r| r.get(0)).map_err(e)?;
        let bad: i64 = c.query_row("SELECT COUNT(*) FROM runs WHERE status='failed'", [], |r| r.get(0)).map_err(e)?;
        let running: i64 = c.query_row("SELECT COUNT(*) FROM runs WHERE status IN ('running','queued')", [], |r| r.get(0)).map_err(e)?;
        let pipes: i64 = c.query_row("SELECT COUNT(*) FROM pipelines", [], |r| r.get(0)).map_err(e)?;
        let mut st = c.prepare("SELECT number,pipeline_name,risk,status,created_at FROM runs WHERE status IN ('success','failed') ORDER BY created_at DESC, rowid DESC LIMIT 30").map_err(e)?;
        let trend: Vec<Value> = st
            .query_map([], |r| Ok(json!({"number":r.get::<_,i64>(0)?,"pipeline":r.get::<_,String>(1)?,"risk":r.get::<_,i64>(2)?,"status":r.get::<_,String>(3)?,"at":r.get::<_,String>(4)?})))
            .map_err(e)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(e)?
            .into_iter()
            .rev()
            .collect();
        let avg_secs: f64 = c
            .query_row("SELECT COALESCE(AVG((julianday(finished_at)-julianday(started_at))*86400.0),0) FROM runs WHERE finished_at IS NOT NULL AND started_at IS NOT NULL", [], |r| r.get(0))
            .map_err(e)?;
        // severity totals across each pipeline's latest finished run
        let mut st = c.prepare("SELECT data FROM findings WHERE run_id IN (SELECT id FROM runs r WHERE status IN ('success','failed') AND created_at=(SELECT MAX(created_at) FROM runs WHERE pipeline_id=r.pipeline_id AND status IN ('success','failed')))").map_err(e)?;
        let mut sev = std::collections::BTreeMap::<String, i64>::new();
        let mut rules = std::collections::HashMap::<String, (String, i64)>::new();
        for d in st.query_map([], |r| r.get::<_, String>(0)).map_err(e)? {
            if let Ok(f) = serde_json::from_str::<Finding>(&d.map_err(e)?) {
                *sev.entry(f.severity.as_str().into()).or_insert(0) += 1;
                rules.entry(f.rule_id.clone()).or_insert((f.title.clone(), 0)).1 += 1;
            }
        }
        let mut top: Vec<_> = rules.into_iter().collect();
        top.sort_by(|a, b| b.1 .1.cmp(&a.1 .1).then(a.0.cmp(&b.0)));
        let top: Vec<Value> = top.into_iter().take(8).map(|(id, (t, n))| json!({"rule":id,"title":t,"count":n})).collect();
        Ok(json!({"runs":total,"success":ok,"failed":bad,"active":running,"pipelines":pipes,
            "pass_rate": if ok+bad>0 { (ok as f64/(ok+bad) as f64*100.0).round() } else { 0.0 },
            "avg_duration_secs": (avg_secs*10.0).round()/10.0,"severity":sev,"trend":trend,"top_rules":top}))
    }
}
