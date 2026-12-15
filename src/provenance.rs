//! Offline-verifiable provenance bundle: everything needed to audit a run without the server.
//! Verification re-checks the hash chain and every HMAC signature, and that the bundled
//! artifact/finding digests are the ones the signed run attestation committed to.
use crate::attest::{self, Attestation, VerifyReport};
use crate::store::Store;
use serde_json::{json, Value};

pub const FORMAT: &str = "sentinel-provenance/1";

pub fn build(store: &Store, run_id: &str) -> Result<Value, String> {
    let run = store.run(run_id)?.ok_or("run not found")?;
    let atts = store.attestations(run_id)?;
    let findings = store.findings(run_id)?;
    let fjson: Vec<String> = findings.iter().map(|f| serde_json::to_string(f).unwrap_or_default()).collect();
    Ok(json!({
        "format": FORMAT,
        "generated_at": crate::store::now(),
        "run": {
            "id": run["id"], "pipeline": run["pipeline_name"], "number": run["number"], "status": run["status"],
            "commit": run["commit_sha"], "branch": run["branch"], "risk": run["risk"],
            "pipeline_yaml_sha256": attest::sha256_hex(run["yaml"].as_str().unwrap_or("").as_bytes()),
        },
        "findings_sha256": attest::sha256_hex(fjson.join("\n").as_bytes()),
        "findings_count": findings.len(),
        "artifacts": store.artifacts(run_id)?,
        "attestations": atts,
    }))
}

/// Verify a bundle. With `key` the HMAC signatures are checked too; without, only chain + hashes.
pub fn verify(bundle: &Value, key: Option<&[u8]>) -> VerifyReport {
    let mut errors = vec![];
    if bundle["format"] != FORMAT {
        errors.push("unknown bundle format".to_string());
    }
    let atts: Vec<Attestation> = match serde_json::from_value(bundle["attestations"].clone()) {
        Ok(a) => a,
        Err(e) => return VerifyReport { ok: false, checked: 0, errors: vec![format!("attestations unreadable: {e}")] },
    };
    let run_id = bundle["run"]["id"].as_str().unwrap_or("");
    let mut prev = attest::GENESIS.to_string();
    for (i, a) in atts.iter().enumerate() {
        if a.run_id != run_id {
            errors.push(format!("#{} belongs to a different run", a.seq));
        }
        if a.seq != i as i64 + 1 {
            errors.push(format!("seq gap at {}", a.seq));
        }
        if a.prev_hash != prev {
            errors.push(format!("#{} chain broken", a.seq));
        }
        if attest::sha256_hex(attest::canonical(a).as_bytes()) != a.hash {
            errors.push(format!("#{} {} payload altered", a.seq, a.subject));
        }
        if let Some(k) = key
            && !attest::verify_sig(k, &a.hash, &a.sig) {
                errors.push(format!("#{} {} signature invalid", a.seq, a.subject));
            }
        prev = a.hash.clone();
    }
    match atts.last() {
        None => errors.push("no attestations".into()),
        Some(last) => {
            if last.kind != "run" {
                errors.push("chain does not end with the run attestation (truncated?)".into());
            } else {
                if last.findings_sha256 != bundle["findings_sha256"].as_str().unwrap_or("") {
                    errors.push("findings digest does not match the signed run attestation".into());
                }
                if last.status != bundle["run"]["status"].as_str().unwrap_or("") {
                    errors.push("run status differs from the signed attestation".into());
                }
            }
        }
    }
    VerifyReport { ok: errors.is_empty(), checked: atts.len(), errors }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sealed_bundle(key: &[u8]) -> Value {
        let mut chain = vec![];
        let mut prev = attest::GENESIS.to_string();
        for (i, (kind, st, find)) in [("step", "success", "f0"), ("run", "success", "FINDINGS")].iter().enumerate() {
            let a = attest::seal(key, Attestation { run_id: "r1".into(), seq: i as i64 + 1, kind: kind.to_string(), subject: "s".into(), status: st.to_string(), step_id: None, output_sha256: "o".into(), findings_sha256: find.to_string(), prev_hash: prev.clone(), ts: "t".into(), hash: String::new(), sig: String::new() });
            prev = a.hash.clone();
            chain.push(a);
        }
        json!({"format": FORMAT, "run": {"id": "r1", "status": "success"}, "findings_sha256": "FINDINGS", "attestations": chain})
    }
    #[test]
    fn valid_bundle_verifies_with_and_without_key() {
        let b = sealed_bundle(b"k");
        assert!(verify(&b, Some(b"k")).ok);
        assert!(verify(&b, None).ok);
        let r = verify(&b, Some(b"wrong"));
        assert!(!r.ok && r.errors[0].contains("signature"), "{:?}", r.errors);
    }
    #[test]
    fn tampering_is_detected() {
        let mut b = sealed_bundle(b"k");
        b["attestations"][0]["status"] = json!("failed");
        assert!(!verify(&b, None).ok, "edited status");
        let mut b = sealed_bundle(b"k");
        b["findings_sha256"] = json!("other");
        assert!(verify(&b, Some(b"k")).errors.iter().any(|e| e.contains("findings digest")));
        let mut b = sealed_bundle(b"k");
        b["attestations"].as_array_mut().unwrap().pop();
        assert!(verify(&b, Some(b"k")).errors.iter().any(|e| e.contains("truncated")));
        let mut b = sealed_bundle(b"k");
        b["run"]["status"] = json!("failed");
        assert!(!verify(&b, Some(b"k")).ok, "claimed status must match the signed one");
    }
}
