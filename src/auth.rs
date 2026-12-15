//! Users, roles, password hashing (PBKDF2-HMAC-SHA256) and session tokens.
use hmac::{digest::KeyInit, Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

type HmacSha = Hmac<Sha256>;

#[cfg(test)]
pub const ITERATIONS: u32 = 1_000;
#[cfg(not(test))]
pub const ITERATIONS: u32 = 120_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Viewer,
    Developer,
    Admin,
}

impl Role {
    pub fn parse(s: &str) -> Option<Role> {
        Some(match s {
            "viewer" => Role::Viewer,
            "developer" => Role::Developer,
            "admin" => Role::Admin,
            _ => return None,
        })
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Developer => "developer",
            Role::Admin => "admin",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Principal {
    pub name: String,
    pub role: Role,
}

fn pbkdf2(password: &[u8], salt: &[u8], iters: u32) -> [u8; 32] {
    let mut mac = HmacSha::new_from_slice(password).expect("hmac key");
    mac.update(salt);
    mac.update(&1u32.to_be_bytes());
    let mut u = mac.finalize().into_bytes();
    let mut out = u;
    for _ in 1..iters {
        let mut m = HmacSha::new_from_slice(password).expect("hmac key");
        m.update(&u);
        u = m.finalize().into_bytes();
        for (o, x) in out.iter_mut().zip(u.iter()) {
            *o ^= x;
        }
    }
    out.into()
}

pub fn random_hex(bytes: usize) -> String {
    let mut s = String::new();
    while s.len() < bytes * 2 {
        s.push_str(&uuid::Uuid::new_v4().simple().to_string());
    }
    s.truncate(bytes * 2);
    s
}

pub fn hash_password(pw: &str) -> String {
    let salt = random_hex(16);
    format!("pbkdf2${ITERATIONS}${salt}${}", hex::encode(pbkdf2(pw.as_bytes(), salt.as_bytes(), ITERATIONS)))
}

pub fn verify_password(pw: &str, stored: &str) -> bool {
    let p: Vec<&str> = stored.split('$').collect();
    if p.len() != 4 || p[0] != "pbkdf2" {
        return false;
    }
    let Ok(iters) = p[1].parse::<u32>() else { return false };
    let got = hex::encode(pbkdf2(pw.as_bytes(), p[2].as_bytes(), iters));
    ct_eq(got.as_bytes(), p[3].as_bytes())
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn token_hash(t: &str) -> String {
    hex::encode(Sha256::digest(t.as_bytes()))
}

pub fn valid_username(u: &str) -> bool {
    (2..=32).contains(&u.len()) && u.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn password_roundtrip() {
        let h = hash_password("correct horse battery");
        assert!(verify_password("correct horse battery", &h));
        assert!(!verify_password("wrong", &h));
        assert_ne!(h, hash_password("correct horse battery"), "salted");
        assert!(!verify_password("x", "garbage"));
    }
    #[test]
    fn pbkdf2_known_vector() {
        // RFC 7914 §11: PBKDF2-HMAC-SHA256("passwd","salt",1) first bytes
        let k = pbkdf2(b"passwd", b"salt", 1);
        assert_eq!(hex::encode(&k[..8]), "55ac046e56e3089f");
    }
}
