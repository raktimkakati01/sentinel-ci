//! Build artifacts and dependency caches: safe packing, unpacking and collection.
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub const MAX_ARTIFACT_FILE: u64 = 100 * 1024 * 1024;
pub const MAX_ARTIFACTS_TOTAL: u64 = 500 * 1024 * 1024;
pub const MAX_CACHE: u64 = 1024 * 1024 * 1024;

/// `{{ checksum FILE }}` -> first 16 hex chars of the file's SHA-256 (or `none` if absent).
pub fn resolve_key(key: &str, ws: &Path) -> String {
    let mut out = String::new();
    let mut rest = key;
    while let Some(i) = rest.find("{{") {
        out.push_str(&rest[..i]);
        let Some(j) = rest[i..].find("}}") else {
            out.push_str(&rest[i..]);
            rest = "";
            break;
        };
        let expr = rest[i + 2..i + j].trim();
        if let Some(file) = expr.strip_prefix("checksum ") {
            let f = file.trim();
            let safe = !f.starts_with('/') && !f.contains("..");
            let sum = if safe { std::fs::read(ws.join(f)).map(|b| hex::encode(Sha256::digest(&b))[..16].to_string()).unwrap_or_else(|_| "none".into()) } else { "none".into() };
            out.push_str(&sum);
        }
        rest = &rest[i + j + 2..];
    }
    out.push_str(rest);
    out
}

/// Filesystem-safe cache file stem, scoped by pipeline so pipelines can't poison each other.
pub fn cache_file(dir: &Path, pipeline: &str, key: &str) -> PathBuf {
    let clean = |s: &str| s.chars().map(|c| if c.is_ascii_alphanumeric() || "-_.".contains(c) { c } else { '_' }).collect::<String>();
    let k = clean(key);
    let h = hex::encode(Sha256::digest(format!("{pipeline}\0{key}").as_bytes()));
    dir.join(format!("{}-{}-{}.tar.gz", clean(pipeline).chars().take(40).collect::<String>(), k.chars().take(60).collect::<String>(), &h[..12]))
}

fn inside(ws: &Path, p: &Path) -> Option<PathBuf> {
    let c = p.canonicalize().ok()?;
    c.starts_with(ws).then_some(c)
}

/// Pack workspace-relative paths into a .tar.gz (regular files and directories only; symlinks are skipped).
pub fn pack(ws: &Path, paths: &[String], dest: &Path) -> std::io::Result<u64> {
    let ws = ws.canonicalize()?;
    if let Some(p) = dest.parent() {
        std::fs::create_dir_all(p)?;
    }
    let tmp = dest.with_extension("tmp");
    let f = std::fs::File::create(&tmp)?;
    let mut b = tar::Builder::new(flate2::write::GzEncoder::new(f, flate2::Compression::fast()));
    b.follow_symlinks(false);
    let mut total = 0u64;
    for p in paths {
        let Some(full) = inside(&ws, &ws.join(p)) else { continue };
        for e in walkdir::WalkDir::new(&full).follow_links(false) {
            let e = e.map_err(std::io::Error::other)?;
            let ft = e.file_type();
            if ft.is_symlink() {
                continue;
            }
            let rel = e.path().strip_prefix(&ws).unwrap_or(e.path());
            if ft.is_dir() {
                b.append_dir(rel, e.path())?;
            } else if ft.is_file() {
                total += e.metadata().map(|m| m.len()).unwrap_or(0);
                if total > MAX_CACHE {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(std::io::Error::other("cache exceeds 1 GiB"));
                }
                b.append_path_with_name(e.path(), rel)?;
            }
        }
    }
    b.into_inner()?.finish()?.flush()?;
    std::fs::rename(&tmp, dest)?;
    Ok(total)
}

/// Unpack a tar.gz into `dst`. The tar crate refuses entries that would escape `dst`.
pub fn unpack(archive: &Path, dst: &Path) -> std::io::Result<()> {
    let f = std::fs::File::open(archive)?;
    let mut a = tar::Archive::new(flate2::read::GzDecoder::new(f));
    a.set_preserve_permissions(true);
    a.set_unpack_xattrs(false);
    a.unpack(dst)
}

#[derive(Debug, Clone)]
pub struct Collected {
    pub path: String,
    pub size: u64,
    pub sha256: String,
}

pub fn sha256_file(p: &Path) -> std::io::Result<String> {
    let mut f = std::fs::File::open(p)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

/// Copy files matching glob `patterns` (relative to the workspace) into `dest`.
pub fn collect(ws: &Path, patterns: &[String], dest: &Path) -> Vec<Collected> {
    let Ok(ws) = ws.canonicalize() else { return vec![] };
    let mut out: Vec<Collected> = vec![];
    let mut total = 0u64;
    let opts = glob::MatchOptions { case_sensitive: true, require_literal_separator: true, require_literal_leading_dot: false };
    for pat in patterns {
        let full = format!("{}/{}", glob::Pattern::escape(&ws.to_string_lossy()), pat);
        let Ok(paths) = glob::glob_with(&full, opts) else { continue };
        for p in paths.flatten() {
            let Ok(md) = std::fs::symlink_metadata(&p) else { continue };
            if !md.is_file() {
                continue; // skips dirs and symlinks
            }
            let Some(c) = inside(&ws, &p) else { continue };
            let rel = c.strip_prefix(&ws).unwrap().to_string_lossy().to_string();
            if out.iter().any(|x| x.path == rel) || md.len() > MAX_ARTIFACT_FILE || total + md.len() > MAX_ARTIFACTS_TOTAL {
                continue;
            }
            let target = dest.join(&rel);
            if let Some(par) = target.parent()
                && std::fs::create_dir_all(par).is_err() {
                    continue;
                }
            if std::fs::copy(&c, &target).is_err() {
                continue;
            }
            let Ok(sha) = sha256_file(&target) else { continue };
            total += md.len();
            out.push(Collected { path: rel, size: md.len(), sha256: sha });
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    fn tmp(n: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("sent-art-{n}-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }
    #[test]
    fn checksum_key_changes_with_file_content() {
        let d = tmp("k");
        std::fs::write(d.join("lock.json"), "v1").unwrap();
        let a = resolve_key("npm-{{ checksum lock.json }}-x", &d);
        std::fs::write(d.join("lock.json"), "v2").unwrap();
        let b = resolve_key("npm-{{ checksum lock.json }}-x", &d);
        assert_ne!(a, b);
        assert!(a.starts_with("npm-") && a.ends_with("-x") && a.len() == "npm--x".len() + 16);
        assert_eq!(resolve_key("k-{{ checksum ../../etc/passwd }}", &d), "k-none", "no traversal");
        assert_eq!(resolve_key("k-{{ checksum missing }}", &d), "k-none");
    }
    #[test]
    fn pack_unpack_roundtrip_skips_symlinks_and_outside_paths() {
        let ws = tmp("p");
        std::fs::create_dir_all(ws.join("node_modules/a")).unwrap();
        std::fs::write(ws.join("node_modules/a/i.js"), "x=1").unwrap();
        let outside = tmp("o");
        std::fs::write(outside.join("secret.txt"), "TOP").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(outside.join("secret.txt"), ws.join("node_modules/link")).unwrap();
        let arc = tmp("a").join("c.tar.gz");
        pack(&ws, &["node_modules".into(), "../".into(), "/etc".into()], &arc).unwrap();
        let dst = tmp("d");
        unpack(&arc, &dst).unwrap();
        assert_eq!(std::fs::read_to_string(dst.join("node_modules/a/i.js")).unwrap(), "x=1");
        assert!(!dst.join("node_modules/link").exists(), "symlinks must not be cached");
        assert!(!dst.join("secret.txt").exists());
    }
    #[test]
    fn collect_globs_and_refuses_escapes() {
        let ws = tmp("c");
        std::fs::create_dir_all(ws.join("dist/sub")).unwrap();
        std::fs::write(ws.join("dist/a.js"), "a").unwrap();
        std::fs::write(ws.join("dist/sub/b.js"), "bb").unwrap();
        std::fs::write(ws.join("note.txt"), "n").unwrap();
        let outside = tmp("o2");
        std::fs::write(outside.join("s.txt"), "S").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(outside.join("s.txt"), ws.join("dist/evil.js")).unwrap();
        let dest = tmp("dest");
        let got = collect(&ws, &["dist/**/*.js".into(), "note.txt".into(), "../*".into()], &dest);
        let names: Vec<_> = got.iter().map(|c| c.path.as_str()).collect();
        assert_eq!(names, vec!["dist/a.js", "dist/sub/b.js", "note.txt"], "{names:?}");
        assert!(!dest.join("dist/evil.js").exists(), "symlink target outside workspace must not be exported");
        assert_eq!(got[1].size, 2);
        assert_eq!(got[0].sha256, hex::encode(Sha256::digest(b"a")));
    }
}
