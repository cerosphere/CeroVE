use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let src_path = "src/bin/cero_daemon.rs";
    println!("cargo:rerun-if-changed={src_path}");
    let src = fs::read_to_string(src_path).unwrap_or_default();
    let mut routes: BTreeMap<String, Vec<&'static str>> = BTreeMap::new();
    for line in src.lines() {
        let Some(pos) = line.find(".route(\"") else { continue };
        let rest = &line[pos + 8..];
        let Some(end_q) = rest.find('"') else { continue };
        let path = &rest[..end_q];
        if !(path.starts_with("/api/") || path.starts_with("/api2/")) {
            continue;
        }
        let after = &rest[end_q + 1..];
        let entry = routes.entry(path.to_string()).or_default();
        for verb in ["get", "post", "put", "delete", "patch"] {
            let needle = format!("{verb}(");
            if after.contains(&needle) && !entry.contains(&verb) {
                entry.push(verb);
            }
        }
        if entry.is_empty() {
            entry.push("get");
        }
    }
    let mut out = String::from("pub const OPENAPI_ROUTES: &[(&str, &str)] = &[\n");
    for (p, vs) in routes {
        out.push_str(&format!("    ({p:?}, {:?}),\n", vs.join(",")));
    }
    out.push_str("];\n");
    let dst = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR")).join("openapi_routes.rs");
    fs::write(dst, out).expect("write openapi_routes.rs");
}
