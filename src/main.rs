use clap::{Parser, Subcommand};
use sentinel_ci::{api, engine::Engine, model::Pipeline, policy, scanners, store::Store};
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(name = "sentinel", version, about = "Sentinel CI — a DevSecOps-native CI/CD server")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Start the server + dashboard
    Serve {
        #[arg(long, default_value = "127.0.0.1:9137")]
        addr: String,
        #[arg(long, default_value = ".sentinel")]
        data: PathBuf,
        #[arg(long, default_value_t = 4)]
        workers: usize,
        /// Pipeline files to load at startup
        #[arg(long = "load")]
        load: Vec<PathBuf>,
    },
    /// Run all native scanners against a directory (exit 1 if policy fails)
    Scan {
        path: PathBuf,
        #[arg(long, default_value = "high")]
        fail_on: String,
        #[arg(long)]
        json: bool,
    },
    /// Validate a pipeline file
    Validate { file: PathBuf },
    /// Verify a downloaded provenance bundle offline. Signatures are checked when a key is available
    /// ($SENTINEL_KEY, or the key stored in --data's database); otherwise only the hash chain is.
    VerifyBundle {
        file: PathBuf,
        #[arg(long)]
        data: Option<PathBuf>,
    },
    /// Create a user directly in the database (password from $SENTINEL_PASSWORD or stdin)
    UserAdd {
        name: String,
        #[arg(long, default_value = "admin")]
        role: String,
        #[arg(long, default_value = ".sentinel")]
        data: PathBuf,
    },
}

#[tokio::main]
async fn main() {
    match Cli::parse().cmd {
        Cmd::Serve { addr, data, workers, load } => serve(addr, data, workers, load).await,
        Cmd::Scan { path, fail_on, json } => {
            let mut all = vec![];
            for k in scanners::KINDS.iter().filter(|k| **k != "sbom") {
                match scanners::run_scan(k, &path) {
                    Ok(f) => all.extend(f),
                    Err(e) => {
                        eprintln!("{e}");
                        std::process::exit(2);
                    }
                }
            }
            let pol = sentinel_ci::model::Policy { fail_on, ..Default::default() };
            let v = policy::evaluate(&pol, &all);
            if json {
                println!("{}", serde_json::json!({"findings":all,"verdict":v}));
            } else {
                for f in &all {
                    println!("[{:<8}] {:<8} {}:{}  {}", f.severity.as_str().to_uppercase(), f.rule_id, f.file, f.line, f.title);
                }
                println!("\nrisk {}/100 — {}", v.risk, if v.passed { "PASS" } else { "FAIL" });
                for x in &v.violations {
                    println!("  ✗ {x}");
                }
            }
            std::process::exit(if v.passed { 0 } else { 1 });
        }
        Cmd::UserAdd { name, role, data } => {
            let fail = |m: &str| -> ! {
                eprintln!("✗ {m}");
                std::process::exit(1)
            };
            if !sentinel_ci::auth::valid_username(&name) {
                fail("username must be 2-32 chars of [A-Za-z0-9._-]");
            }
            let Some(role) = sentinel_ci::auth::Role::parse(&role) else { fail("role must be viewer, developer or admin") };
            let pw = std::env::var("SENTINEL_PASSWORD").unwrap_or_else(|_| {
                eprint!("password for {name} (10+ chars, input is visible): ");
                let mut s = String::new();
                std::io::stdin().read_line(&mut s).ok();
                s.trim_end().to_string()
            });
            if pw.len() < 10 {
                fail("password must be at least 10 characters");
            }
            std::fs::create_dir_all(&data).ok();
            let store = Store::open(data.join("sentinel.db").to_str().unwrap()).unwrap_or_else(|e| fail(&e));
            match store.create_user(&name, &sentinel_ci::auth::hash_password(&pw), role.as_str()) {
                Ok(()) => println!("✓ created {} user '{name}'", role.as_str()),
                Err(e) => fail(&e),
            }
        }
        Cmd::VerifyBundle { file, data } => {
            let bundle: serde_json::Value = match std::fs::read_to_string(&file).map_err(|e| e.to_string()).and_then(|t| serde_json::from_str(&t).map_err(|e| e.to_string())) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("✗ cannot read bundle: {e}");
                    std::process::exit(2);
                }
            };
            let key: Option<Vec<u8>> = match (std::env::var("SENTINEL_KEY").ok(), data) {
                (Some(k), _) => Some(k.into_bytes()),
                (None, Some(d)) => Store::open(d.join("sentinel.db").to_str().unwrap()).ok().map(|s| s.key.clone()),
                _ => None,
            };
            let r = sentinel_ci::provenance::verify(&bundle, key.as_deref());
            let run = &bundle["run"];
            println!("run {} #{} — {} ({})", run["pipeline"].as_str().unwrap_or("?"), run["number"], run["status"].as_str().unwrap_or("?"), run["id"].as_str().unwrap_or("?"));
            if r.ok {
                println!("✓ {} attestations verified — {}", r.checked, if key.is_some() { "hash chain and HMAC signatures" } else { "hash chain only (no key: signatures NOT checked)" });
            } else {
                for e in &r.errors {
                    eprintln!("✗ {e}");
                }
                std::process::exit(1);
            }
        }
        Cmd::Validate { file } => match std::fs::read_to_string(&file).map_err(|e| e.to_string()).and_then(|t| Pipeline::parse(&t)) {
            Ok(p) => println!("✓ {} — {} stage(s)", p.name, p.stages.len()),
            Err(e) => {
                eprintln!("✗ {e}");
                std::process::exit(1);
            }
        },
    }
}

async fn serve(addr: String, data: PathBuf, workers: usize, load: Vec<PathBuf>) {
    std::fs::create_dir_all(&data).expect("create data dir");
    let store = Arc::new(Store::open(data.join("sentinel.db").to_str().unwrap()).expect("open db"));
    let orphans = store.recover_orphans().unwrap_or(0);
    if orphans > 0 {
        eprintln!("recovered {orphans} interrupted run(s) → failed");
    }
    let engine = Engine::new(store.clone(), data.clone(), workers);
    for f in load {
        match std::fs::read_to_string(&f).map_err(|e| e.to_string()).and_then(|t| Pipeline::parse(&t).map(|p| (p, t))) {
            Ok((p, t)) => {
                store.upsert_pipeline(&p.name, &t).expect("save pipeline");
                println!("loaded pipeline '{}'", p.name);
            }
            Err(e) => eprintln!("skip {}: {e}", f.display()),
        }
    }
    let token = std::env::var("SENTINEL_TOKEN").unwrap_or_else(|_| uuid::Uuid::new_v4().simple().to_string());
    spawn_scheduler(engine.clone(), store.clone());
    let app = api::router(api::AppState::new(engine, store, token.clone()));
    let listener = tokio::net::TcpListener::bind(&addr).await.unwrap_or_else(|e| {
        eprintln!("cannot bind {addr}: {e}");
        std::process::exit(1)
    });
    println!("\n  ◆ Sentinel CI v{}\n  dashboard  http://{addr}/#token={token}\n  api token  {token}\n", env!("CARGO_PKG_VERSION"));
    axum::serve(listener, app).await.unwrap();
}

fn spawn_scheduler(engine: Arc<Engine>, store: Arc<Store>) {
    tokio::spawn(async move {
        let mut last: std::collections::HashMap<String, std::time::Instant> = Default::default();
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            for row in store.pipelines().unwrap_or_default() {
                let Ok(p) = Pipeline::parse(row["yaml"].as_str().unwrap_or("")) else { continue };
                let Some(every) = p.on.interval_secs else { continue };
                let id = row["id"].as_str().unwrap_or("").to_string();
                let t = last.entry(id).or_insert_with(std::time::Instant::now);
                if t.elapsed().as_secs() >= every.max(10) {
                    *t = std::time::Instant::now();
                    let _ = engine.trigger(&row, "schedule");
                }
            }
        }
    });
}
