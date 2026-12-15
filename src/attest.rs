//! Tamper-evident, hash-chained, HMAC-signed attestations.
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

type HmacSha = Hmac<Sha256>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Attestation {
    pub run_id: String,
    pub seq: i64,
    pub kind: String, // "step" | "run"
    pub subject: String,
    pub status: String,
    pub step_id: Option<i64>,
    pub output_sha256: String,
    pub findings_sha256: String,
    pub prev_hash: String,
    pub ts: String,
    pub hash: String,
    pub sig: String,
}

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub fn sha256_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

/// Canonical payload: fixed field order, newline separated.
pub fn canonical(a: &Attestation) -> String {
    format!(
        "v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        a.run_id,
        a.seq,
        a.kind,
        a.subject,
        a.status,
        a.step_id.map(|x| x.to_string()).unwrap_or_default(),
        a.output_sha256,
        a.findings_sha256,
        a.prev_hash
    ) + &format!("\n{}", a.ts)
}

pub fn sign(key: &[u8], hash: &str) -> String {
    let mut m = HmacSha::new_from_slice(key).expect("hmac key");
    m.update(hash.as_bytes());
    hex::encode(m.finalize().into_bytes())
}

/// Raw HMAC-SHA256 over arbitrary bytes (used to verify webhook signatures).
pub fn hmac_hex(key: &[u8], data: &[u8]) -> String {
    let mut m = HmacSha::new_from_slice(key).expect("hmac key");
    m.update(data);
    hex::encode(m.finalize().into_bytes())
}

pub fn seal(key: &[u8], mut a: Attestation) -> Attestation {
    a.hash = sha256_hex(canonical(&a).as_bytes());
    a.sig = sign(key, &a.hash);
    a
}

pub fn verify_sig(key: &[u8], hash: &str, sig: &str) -> bool {
    let Ok(sig_bytes) = hex::decode(sig) else { return false };
    let mut m = HmacSha::new_from_slice(key).expect("hmac key");
    m.update(hash.as_bytes());
    m.verify_slice(&sig_bytes).is_ok()
}

#[derive(Debug, Serialize)]
pub struct VerifyReport {
    pub ok: bool,
    pub checked: usize,
    pub errors: Vec<String>,
}
