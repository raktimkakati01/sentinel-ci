use super::{deps, SourceFile};
use sha2::{Digest, Sha256};

pub fn purl(c: &deps::Component) -> String {
    let t = match c.eco {
        "cargo" => "cargo",
        "npm" => "npm",
        "pypi" => "pypi",
        "go" => "golang",
        o => o,
    };
    format!("pkg:{t}/{}@{}", c.name, c.version.trim_start_matches('v'))
}

/// CycloneDX 1.5 SBOM.
pub fn generate(project: &str, files: &[SourceFile], run_id: &str) -> serde_json::Value {
    let comps = deps::components(files);
    let adv = deps::advisories();
    let mut components = vec![];
    let mut vulns = vec![];
    for c in &comps {
        let p = purl(c);
        components.push(serde_json::json!({
            "type":"library","bom-ref":p,"name":c.name,"version":c.version.trim_start_matches('v'),"purl":p,
            "properties":[{"name":"sentinel:source","value":c.file},{"name":"sentinel:ecosystem","value":c.eco}]
        }));
        for a in adv.iter().filter(|a| a.eco == c.eco && a.pkg == c.name && deps::is_vulnerable(&c.version, &a.fixed)) {
            vulns.push(serde_json::json!({
                "id":a.id,"description":a.summary,
                "ratings":[{"severity":a.sev}],
                "recommendation":format!("Upgrade to >= {}", a.fixed),
                "affects":[{"ref":p}]
            }));
        }
    }
    let mut manifests = vec![];
    for f in files {
        let b = f.rel.rsplit('/').next().unwrap_or("");
        if ["Cargo.lock", "package-lock.json", "package.json", "go.mod"].contains(&b) || (b.starts_with("requirements") && b.ends_with(".txt")) {
            manifests.push(serde_json::json!({"file":f.rel,"sha256":hex::encode(Sha256::digest(f.text.as_bytes()))}));
        }
    }
    serde_json::json!({
        "bomFormat":"CycloneDX","specVersion":"1.5","version":1,
        "serialNumber":format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "metadata":{
            "timestamp":chrono::Utc::now().to_rfc3339(),
            "tools":[{"vendor":"Sentinel CI","name":"sentinel-sbom","version":env!("CARGO_PKG_VERSION")}],
            "component":{"type":"application","name":project,"bom-ref":run_id},
            "properties":[{"name":"sentinel:manifests","value":serde_json::to_string(&manifests).unwrap_or_default()}]
        },
        "components":components,
        "vulnerabilities":vulns
    })
}
