use crate::core::*;
use crate::db::*;
use crate::detect::{arch_info, detect, hash_target, Detection};
use crate::parsers::{import_ghidra_jsonl, parse_dex, parse_java_class, parse_native, parse_pyc, parse_wasm, EdgeRow, Parsed, StrRow, SymRow};
use crate::unpack::{collect_candidates, extract_asar, extract_pyinstaller, extract_source_map, extract_zip, run_tool};
use rayon::prelude::*;
use regex::Regex;
use rusqlite::{params, Connection};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

const SKIP_DIRS: &[&str] = &[".git", "__pycache__", "node_modules", ".venv", "venv"];

fn text_exts() -> HashSet<String> {
    "js mjs cjs ts tsx jsx json map html htm css xml svg py pyc pyo go rs cs java class \
     kt c cc cpp h hpp sh ps1 yaml yml toml ini cfg conf txt md plist gradle properties \
     sql proto wat swift m ps smali cnf sfo tmd dol wasm pyi"
        .split_whitespace()
        .map(|s| s.to_string())
        .collect()
}

fn read_head(path: &Path, max: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    if let Ok(f) = fs::File::open(path) {
        let _ = f.take(max as u64).read_to_end(&mut buf);
    }
    buf
}

pub fn walk_files(base: &Path) -> Vec<PathBuf> {
    if base.is_file() { return vec![base.to_path_buf()]; }
    let mut out = Vec::new();
    let mut stack = vec![base.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            let name = p.file_name().unwrap_or_default().to_string_lossy().to_string();
            if SKIP_DIRS.contains(&name.as_str()) { continue; }
            if p.is_dir() { stack.push(p); } else if !p.is_symlink() { out.push(p); }
        }
    }
    out.sort();
    out
}

fn detection_fields(d: &Detection, include_header: bool) -> Vec<(&'static str, Value)> {
    vec![
        ("kind", Value::String(d.kind.clone())),
        ("recommended_module", Value::String(d.recommended_module.clone())),
        ("secondary_modules", json!(d.secondary_modules)),
        ("magic_hex", Value::String(d.magic_hex.clone())),
        ("markers", json!(d.markers)),
        ("notes", json!(d.notes)),
        ("signature_matches", json!(d.signatures)),
        ("arch", d.arch.clone()),
        ("header", if include_header { d.header.clone().unwrap_or(Value::Null) } else { Value::Null }),
    ]
}

pub fn cmd_doctor(max_bytes: usize, install: bool) {
    let reg = load_registry();
    let os = std::env::consts::OS;
    let mut tools = Vec::new();
    if let Some(tbl) = reg.get("tools").and_then(|v| v.as_table()) {
        for (name, spec) in tbl {
            let kind = spec.get("kind").and_then(|v| v.as_str()).unwrap_or("cli");
            let found = which(name).is_some();
            let key_os = if os == "macos" { "darwin" }
                else if os.ends_with("bsd") { "bsd" }
                else { os };
            let install_key = format!("install_{}", key_os);
            tools.push(json!({
                "tool": name, "kind": kind, "available": found,
                "path": which(name),
                "install": spec.get(&install_key).or_else(|| spec.get("install_linux")).and_then(|v| v.as_str()).unwrap_or("")
            }));
        }
    }
    let mut install_results = Vec::new();
    if install {
        for t in &tools {
            if t["available"].as_bool().unwrap_or(false) { continue; }
            let hint = t["install"].as_str().unwrap_or("");
            let cmd: Option<Vec<String>> = if let Some(rest) = hint.strip_prefix("apt install ") {
                Some(vec!["sudo".into(), "-n".into(), "env".into(), "DEBIAN_FRONTEND=noninteractive".into(),
                    "apt-get".into(), "install".into(), "-y".into(), "-qq".into(), rest.into()])
            } else if let Some(rest) = hint.strip_prefix("pip install ") {
                let mut c = vec!["python3".into(), "-m".into(), "pip".into(), "install".into()];
                if os == "linux" { c.push("--break-system-packages".into()); }
                c.push("-q".into());
                c.push(rest.into());
                Some(c)
            } else if let Some(rest) = hint.strip_prefix("npm install -g ") {
                Some(vec!["npm".into(), "install".into(), "-g".into(), "--silent".into(), rest.into()])
            } else if let Some(rest) = hint.strip_prefix("brew install ") {
                Some(vec!["brew".into(), "install".into(), rest.into()])
            } else if let Some(rest) = hint.strip_prefix("winget install ") {
                Some(vec!["winget".into(), "install".into(), "-e".into(), "--id".into(), rest.into()])
            } else { None };
            if let Some(c) = cmd {
                let ok = Command::new(&c[0]).args(&c[1..]).output().map(|o| o.status.success()).unwrap_or(false);
                install_results.push(json!({"tool": t["tool"], "ok": ok, "cmd": c.join(" ")}));
            }
        }
    }
    let mut obj = json_ok(vec![
        ("name", json!("deconstruct")),
        ("os", json!(os)),
        ("arch", json!(std::env::consts::ARCH)),
        ("signature_count", json!(load_signatures().get("signature").and_then(|v| v.as_table()).map(|t| t.len()).unwrap_or(0))),
        ("fts5_trigram", json!(trigram_supported())),
        ("cache_root", json!(cache_root().display().to_string())),
        ("tools_available", json!(tools.iter().filter(|t| t["available"].as_bool().unwrap_or(false)).count())),
        ("tools_total", json!(tools.len())),
        ("tools", json!(tools)),
        ("install_results", json!(install_results)),
    ]);
    if let Some(m) = obj.as_object_mut() { m.insert("max_bytes".into(), json!(max_bytes)); }
    emit(obj, None, "doctor", max_bytes, 0, Some("tools"));
}

pub fn which(name: &str) -> Option<String> {
    let path_var = std::env::var("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(name);
        if cand.is_file() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if cand.metadata().map(|m| m.permissions().mode() & 0o111 != 0).unwrap_or(false) {
                    return Some(cand.display().to_string());
                }
            }
            #[cfg(not(unix))]
            return Some(cand.display().to_string());
        }
    }
    None
}

pub fn cmd_probe(target: &Path, max_bytes: usize) {
    if !target.exists() { fail(&format!("Target not found: {}", target.display()), None, "probe"); }
    let d = detect(target);
    let mut fields = detection_fields(&d, true);
    fields.push(("target", json!(target.display().to_string())));
    fields.push(("size", json!(fs::metadata(target).map(|m| m.len()).unwrap_or(0))));
    if target.is_file() {
        fields.push(("sha256", json!(sha256_file(target))));
        let head = read_head(target, 512 * 1024);
        if d.kind.starts_with("native.") || d.kind.starts_with("console.") {
            let p = parse_native(target, &target.display().to_string(), &head, true);
            fields.push(("symbol_sample", json!(p.symbols.iter().take(40).map(|s| json!({"name":s.1,"addr":s.3,"kind":s.5})).collect::<Vec<_>>())));
            fields.push(("strings_sample", json!(p.strings.iter().take(80).map(|s| &s.2).collect::<Vec<_>>())));
        } else if head.len() < 1024 * 1024 {
            let p = parse_native(target, "", &head, true);
            fields.push(("strings_sample", json!(p.strings.iter().take(80).map(|s| &s.2).collect::<Vec<_>>())));
        }
    }
    emit(json_ok(fields), None, "probe", max_bytes, 0, Some("strings_sample"));
}

fn copy_target(src: &Path, dst: &Path) -> String {
    if dst.exists() { return "cached".into(); }
    if let Some(parent) = dst.parent() { let _ = fs::create_dir_all(parent); }
    let is_file = src.is_file();
    #[cfg(target_os = "macos")]
    {
        if Command::new("cp").arg("-c").arg(if is_file { "" } else { "-R" }).arg(src).arg(dst).status().map(|s| s.success()).unwrap_or(false) {
            return "apfs_clone".into();
        }
    }
    if is_file {
        #[cfg(unix)]
        if std::fs::hard_link(src, dst).is_ok() { return "hardlink".into(); }
        if fs::copy(src, dst).is_ok() { return "copy".into(); }
    } else {
        fn cp_dir(src: &Path, dst: &Path) -> std::io::Result<()> {
            fs::create_dir_all(dst)?;
            for e in fs::read_dir(src)? {
                let e = e?;
                let name = e.file_name();
                let s = name.to_string_lossy();
                if SKIP_DIRS.contains(&s.as_ref()) { continue; }
                let p = e.path();
                if p.is_dir() { cp_dir(&p, &dst.join(&name))?; }
                else { let _ = fs::copy(&p, &dst.join(&name)); }
            }
            Ok(())
        }
        if cp_dir(src, dst).is_ok() { return "copy".into(); }
    }
    "failed".into()
}

pub fn cmd_triage(target: &Path, no_copy: bool, max_bytes: usize) {
    let (v, ws) = run_triage(target, no_copy);
    emit(v, Some(&ws), "triage", max_bytes, 0, None);
}

pub fn run_triage(target: &Path, no_copy: bool) -> (Value, PathBuf) {
    if !target.exists() { fail(&format!("Target not found: {}", target.display()), None, "triage"); }
    let (digest, size) = hash_target(target);
    let ws = cache_root().join(&digest[..16]);
    let _ = fs::create_dir_all(ws.join("extracted"));
    let _ = fs::create_dir_all(ws.join("spill"));
    let dst = ws.join("target").join(target.file_name().unwrap_or_default());
    let (copy_mode, stored) = if no_copy {
        ("reference_only".to_string(), target.display().to_string())
    } else {
        let m = copy_target(target, &dst);
        (m, dst.display().to_string())
    };
    let d = detect(target);
    let conn = open_db(&ws, false).unwrap_or_else(|e| fail(&e, None, "triage"));
    set_meta(&conn, "source_path", &target.display().to_string());
    set_meta(&conn, "target_path", &stored);
    set_meta(&conn, "target_name", &target.file_name().unwrap_or_default().to_string_lossy());
    set_meta(&conn, "is_dir", if target.is_dir() { "1" } else { "0" });
    set_meta(&conn, "sha256", &digest);
    set_meta(&conn, "size", &size.to_string());
    set_meta(&conn, "kind", &d.kind);
    set_meta(&conn, "recommended_module", &d.recommended_module);
    set_meta_json(&conn, "secondary_modules", &json!(d.secondary_modules));
    set_meta_json(&conn, "arch", &d.arch);
    set_meta_json(&conn, "markers", &json!(d.markers));
    set_meta_json(&conn, "signatures", &json!(d.signatures));
    if let Some(h) = &d.header { set_meta_json(&conn, "header", h); }
    set_meta(&conn, "copy_mode", &copy_mode);
    let _ = conn.execute_batch("COMMIT");
    let mut fields = detection_fields(&d, true);
    fields.push(("workspace", json!(ws.display().to_string())));
    fields.push(("workspace_id", json!(&digest[..16])));
    fields.push(("sha256", json!(digest)));
    fields.push(("size", json!(size)));
    fields.push(("copy_mode", json!(copy_mode)));
    (json_ok(fields), ws)
}

pub fn cmd_unpack(ws_arg: &str, tool: &str, max_bytes: usize) {
    let (v, ws) = run_unpack(ws_arg, tool);
    emit(v, Some(&ws), "unpack", max_bytes, 0, Some("actions"));
}

pub fn run_unpack(ws_arg: &str, tool: &str) -> (Value, PathBuf) {
    let ws = resolve_ws(ws_arg).unwrap_or_else(|e| fail(&e, None, "unpack"));
    let conn = open_db(&ws, false).unwrap_or_else(|e| fail(&e, Some(&ws), "unpack"));
    let target = PathBuf::from(get_meta(&conn, "target_path").unwrap_or_else(|| fail("run triage first", Some(&ws), "unpack")));
    let kind = get_meta(&conn, "kind").unwrap_or_default();
    drop(conn);
    let out_dir = ws.join("extracted");
    let _ = fs::create_dir_all(&out_dir);
    let cands = collect_candidates(&target);
    let mut actions = Vec::new();
    let mut errors = Vec::new();
    let mut sm_count = 0usize;

    for p in &cands {
        let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("").to_lowercase();
        let head = read_head(p, 16);
        if ext == "asar" && matches!(tool, "auto" | "asar") {
            let dest = out_dir.join(p.file_stem().unwrap_or_default());
            match extract_asar(p, &dest) {
                Ok(n) => actions.push(json!({"action":"asar_extract","file":p.file_name().unwrap_or_default().to_string_lossy(),"files":n,"ok":true})),
                Err(e) => errors.push(format!("asar({}): {}", p.display(), e)),
            }
        }
        if ext == "map" {
            let n = extract_source_map(p, &out_dir.join("sourcemap_src"));
            if n > 0 {
                sm_count += n;
                actions.push(json!({"action":"sourcemap_extract","file":p.file_name().unwrap_or_default().to_string_lossy(),"files":n,"ok":true}));
            }
        }
        if (head.starts_with(b"MEI\x0c\x0b\x0a\x0b\x0e") || crate::unpack::has_pyi_cookie(p))
            && matches!(tool, "auto" | "unzip") {
            let dest = out_dir.join(format!("{}_pyi", p.file_stem().unwrap_or_default().to_string_lossy()));
            match extract_pyinstaller(p, &dest) {
                Ok((n, info)) => actions.push(json!({"action":"pyinstaller_extract","file":p.file_name().unwrap_or_default().to_string_lossy(),"files":n,"info":info,"ok":true})),
                Err(e) => errors.push(format!("pyinstaller: {}", e)),
            }
        }
        if (ext == "zip" || ext == "apk" || ext == "aab" || ext == "ipa" || ext == "jar" || ext == "whl" || ext == "egg" || ext == "docx" || ext == "xlsx")
            && head.starts_with(b"PK\x03\x04") && matches!(tool, "auto" | "unzip") {
            let dest = out_dir.join(p.file_stem().unwrap_or_default());
            match extract_zip(p, &dest) {
                Ok(n) => actions.push(json!({"action":"zip_extract","file":p.file_name().unwrap_or_default().to_string_lossy(),"files":n,"ok":true})),
                Err(e) => errors.push(format!("zip({}): {}", p.display(), e)),
            }
        }
        if matches!(&head[..3.min(head.len())], b"FWS" | b"CWS" | b"ZWS") {
            let bytes = read_head(p, 256 * 1024 * 1024);
            let dest = out_dir.join(format!("{}_swf", p.file_stem().unwrap_or_default().to_string_lossy()));
            let r = crate::unpack::extract_swf(&bytes, &dest);
            actions.push(json!({"action":"swf_extract","file":p.file_name().unwrap_or_default().to_string_lossy(),"ok":r["ok"],"info":r}));
        }
        if head.starts_with(&[0x27, 0x05, 0x19, 0x56]) || head.starts_with(b"070701")
            || matches!(head.first(), Some(b':')) || head.starts_with(b"S0") || head.starts_with(b"S1")
            || head.starts_with(b"S2") || head.starts_with(b"S3") {
            let bytes = read_head(p, 128 * 1024 * 1024);
            let dest = out_dir.join(format!("{}_fw", p.file_stem().unwrap_or_default().to_string_lossy()));
            let (action, n) = if head.starts_with(&[0x27, 0x05, 0x19, 0x56]) {
                ("uboot_uimage", crate::unpack::extract_uboot(&bytes, &dest))
            } else if head.starts_with(b"070701") {
                ("cpio_newc", crate::unpack::extract_cpio_newc(&bytes, &dest))
            } else {
                ("ihex_srec", crate::unpack::decode_ihex_srec(&bytes, &dest).unwrap_or(0))
            };
            actions.push(json!({"action":action,"file":p.file_name().unwrap_or_default().to_string_lossy(),
                "files":n,"ok":n>0}));
        }
        if head.starts_with(b"GDPC") || head.starts_with(b"IWAD") || head.starts_with(b"PWAD")
            || head.starts_with(b"PACK") || head.starts_with(b"SARC") || head.starts_with(b"Yaz0") {
            let bytes = read_head(p, 256 * 1024 * 1024);
            let dest = out_dir.join(format!("{}_game", p.file_stem().unwrap_or_default().to_string_lossy()));
            let n = if head.starts_with(b"GDPC") { crate::unpack::extract_godot_pck(&bytes, &dest) }
                else if head.starts_with(b"IWAD") || head.starts_with(b"PWAD") || head.starts_with(b"PACK") {
                    crate::unpack::extract_wad_pak(&bytes, &dest)
                } else if head.starts_with(b"SARC") { crate::unpack::extract_sarc(&bytes, &dest) }
                else { crate::unpack::decompress_yaz0(&bytes).map(|d| {
                    let _ = fs::create_dir_all(&dest);
                    let out = dest.join(format!("{}_decompressed", p.file_name().unwrap_or_default().to_string_lossy()));
                    if fs::write(&out, d).is_ok() { 1 } else { 0 }
                }).unwrap_or(0) };
            actions.push(json!({"action":"game_container","format":String::from_utf8_lossy(&head[..4]),
                "file":p.file_name().unwrap_or_default().to_string_lossy(),"files":n,"ok":n>0}));
        }
        if ext == "gz" { decompress_single(p, &out_dir, "gzip", &mut actions, &mut errors); }
        if ext == "bz2" { decompress_single(p, &out_dir, "bzip2", &mut actions, &mut errors); }
        if ext == "xz" { decompress_single(p, &out_dir, "xz", &mut actions, &mut errors); }
        if ext == "zst" { decompress_single(p, &out_dir, "zstd", &mut actions, &mut errors); }
        if ext == "tar" {
            if let Ok(f) = fs::File::open(p) {
                let mut arc = tar::Archive::new(f);
                let dest = out_dir.join(p.file_stem().unwrap_or_default());
                let _ = fs::create_dir_all(&dest);
                if arc.unpack(&dest).is_ok() {
                    actions.push(json!({"action":"tar_extract","file":p.file_name().unwrap_or_default().to_string_lossy(),"ok":true}));
                }
            }
        }
    }
    for m in walk_files(&out_dir) {
        if m.extension().and_then(|s| s.to_str()).unwrap_or("") == "map" {
            let n = extract_source_map(&m, &out_dir.join("sourcemap_src"));
            sm_count += n;
        }
    }

    // Registry-driven external unpackers (one TOML block = one new format/tool)
    let reg = load_registry();
    if let Some(rules) = reg.get("unpack_rules").and_then(|v| v.as_table()) {
        for (name, spec) in rules {
            let want_tool = spec.get("tool").and_then(|v| v.as_str()).unwrap_or("");
            if tool != "auto" && tool != want_tool { continue; }
            let bin = spec.get("cmd").and_then(|v| v.as_array()).and_then(|a| a.first()).and_then(|v| v.as_str()).unwrap_or("");
            if which(bin).is_none() { continue; }
            for p in &cands {
                let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("").to_lowercase();
                let exts_ok = spec.get("extensions").and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|x| x.as_str()).any(|x| x == ext)).unwrap_or(false);
                let head = read_head(p, 8);
                let magics_ok = spec.get("magic").and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|x| x.as_str()).any(|h| hex::encode(&head).starts_with(h))).unwrap_or(false);
                if exts_ok || magics_ok {
                    if let Some(res) = run_tool(spec, &ws, p, &out_dir) {
                        actions.push(json!({"action":name,"file":p.file_name().unwrap_or_default().to_string_lossy(),"ok":res["ok"],"stdout":res["stdout"]}));
                        if !res["ok"].as_bool().unwrap_or(false) { errors.push(format!("{}: {}", name, res["stderr"])); }
                    }
                }
            }
        }
    }
    if tool == "webcrack" && which("webcrack").is_some() {
        for p in &cands {
            if matches!(p.extension().and_then(|s| s.to_str()).unwrap_or(""), "js" | "mjs" | "cjs") {
                let dest = out_dir.join("webcrack").join(p.file_stem().unwrap_or_default());
                let _ = fs::create_dir_all(&dest);
                if let Ok(res) = Command::new("webcrack").arg(p).arg("-o").arg(&dest).output() {
                    actions.push(json!({"action":"webcrack","file":p.file_name().unwrap_or_default().to_string_lossy(),"ok":res.status.success()}));
                }
            }
        }
    }
    let (total_files, total_bytes) = count_tree(&out_dir);
    (json_ok(vec![
        ("workspace", json!(ws.display().to_string())),
        ("kind", json!(kind)),
        ("extracted_files", json!(total_files)),
        ("extracted_bytes", json!(total_bytes)),
        ("sourcemap_files_recovered", json!(sm_count)),
        ("actions", json!(actions)),
        ("errors", json!(errors)),
    ]), ws)
}

fn decompress_single(p: &Path, out_dir: &Path, kind: &str, actions: &mut Vec<Value>, errors: &mut Vec<String>) {
    let dest = out_dir.join(format!("{}_decompressed", p.file_name().unwrap_or_default().to_string_lossy()));
    let res = (|| -> std::io::Result<usize> {
        let src = fs::File::open(p)?;
        let mut out = fs::File::create(&dest)?;
        let mut n = 0usize;
        match kind {
            "gzip" => { let mut d = flate2::read::GzDecoder::new(src); let mut buf = [0u8; 1<<20]; loop { let k = d.read(&mut buf)?; if k == 0 { break; } out.write_all(&buf[..k])?; n += k; } }
            "bzip2" => { let mut d = bzip2::read::BzDecoder::new(src); let mut buf = [0u8; 1<<20]; loop { let k = d.read(&mut buf)?; if k == 0 { break; } out.write_all(&buf[..k])?; n += k; } }
            "xz" => { let mut d = xz2::read::XzDecoder::new(src); let mut buf = [0u8; 1<<20]; loop { let k = d.read(&mut buf)?; if k == 0 { break; } out.write_all(&buf[..k])?; n += k; } }
            "zstd" => { let mut d = zstd::Decoder::new(src)?; let mut buf = [0u8; 1<<20]; loop { let k = d.read(&mut buf)?; if k == 0 { break; } out.write_all(&buf[..k])?; n += k; } }
            _ => {}
        }
        Ok(n)
    })();
    match res {
        Ok(n) => actions.push(json!({"action":kind,"file":p.file_name().unwrap_or_default().to_string_lossy(),"bytes":n,"ok":true})),
        Err(e) => errors.push(format!("{}: {}", kind, e)),
    }
}

fn count_tree(root: &Path) -> (usize, u64) {
    let mut n = 0usize;
    let mut b = 0u64;
    for p in walk_files(root) {
        if let Ok(m) = p.metadata() { n += 1; b += m.len(); }
    }
    (n, b)
}

fn text_index(path: &Path, rel: &str, include_strings: bool) -> Parsed {
    let mut out = Parsed::new();
    let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("").to_lowercase();
    if ext == "pyc" || ext == "pyo" { return parse_pyc(&read_head(path, 32 * 1024 * 1024), rel); }
    if ext == "class" { return parse_java_class(&read_head(path, 16 * 1024 * 1024), rel); }
    if ext == "wasm" { return parse_wasm(&read_head(path, 32 * 1024 * 1024), rel); }
    let Ok(content) = fs::read_to_string(path) else { return out };
    if include_strings {
        let lines: Vec<&str> = content.lines().collect();
        if lines.len() <= 20 && content.len() > 2000 {
            let bytes = content.as_bytes();
            for pos in (0..bytes.len().min(2_000_000)).step_by(800) {
                let end = (pos + 860).min(bytes.len());
                let s = String::from_utf8_lossy(&bytes[pos..end]).to_string();
                out.strings.push((rel.to_string(), format!("char:{}", pos), s));
            }
        } else {
            for (i, line) in lines.iter().enumerate().take(50000) {
                let s = line.trim();
                if !s.is_empty() { out.strings.push((rel.to_string(), format!("L{}", i + 1), s.chars().take(2000).collect())); }
            }
        }
    }
    let pats: Vec<(&str, Regex)> = vec![
        ("ipc", Regex::new(r#"ipc(?:Main|Renderer)\.(?:handle|handleOnce|on|once|invoke|send|sendSync)\s*\(\s*['"`]([^'"`]{1,120})['"`]"#).unwrap()),
        ("route", Regex::new(r#"\b(?:app|router)\.(?:get|post|put|delete|patch|use|all)\s*\(\s*['"`]([^'"`]{1,160})['"`]"#).unwrap()),
        ("fn", Regex::new(r"\b(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$-]{1,80})\s*\(").unwrap()),
        ("class", Regex::new(r"\bclass\s+([A-Za-z_$][A-Za-z0-9_$]{1,80})\b").unwrap()),
        ("export", Regex::new(r"\bexport\s+(?:default\s+)?(?:async\s+)?(?:function|class|const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]{1,80})\b").unwrap()),
        ("py_def", Regex::new(r"(?m)^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]{1,80})\s*\(").unwrap()),
        ("go_fn", Regex::new(r"(?m)^func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]{1,80})\s*\(").unwrap()),
        ("rs_fn", Regex::new(r"\b(?:pub\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]{1,80})\s*[<(]").unwrap()),
        ("cs_fn", Regex::new(r"\b(?:public|private|protected|internal|static|async|void|Task)\b[^;{}]{0,80}\b([A-Za-z_][A-Za-z0-9_]{2,80})\s*\(").unwrap()),
        ("url", Regex::new(r"https?://[A-Za-z0-9.~:/?#\[\]@!&'()*+,;=%-]{4,180}").unwrap()),
    ];
    let mut seen: HashSet<(String, String)> = HashSet::new();
    for (kind, rx) in &pats {
        if *kind == "py_def" && ext != "py" { continue; }
        if *kind == "go_fn" && ext != "go" { continue; }
        if *kind == "rs_fn" && ext != "rs" { continue; }
        if *kind == "cs_fn" && ext != "cs" { continue; }
        for cap in rx.captures_iter(&content) {
            let name = cap.get(1).map(|m| m.as_str()).unwrap_or("");
            if name.is_empty() || name.len() > 180 { continue; }
            if !seen.insert((kind.to_string(), name.to_string())) { continue; }
            let byte_off = cap.get(0).unwrap().start();
            let line = content[..byte_off].bytes().filter(|&b| b == b'\n').count() + 1;
            out.sym(rel, name, &format!("L{}", line), 0, kind);
            if out.symbols.len() >= 6000 { break; }
        }
    }
    out
}

pub fn cmd_index(ws_arg: &str, import_jsonl: Option<&str>, include_strings: bool,
                 max_file_mb: f64, max_bytes: usize) {
    let (v, ws) = run_index(ws_arg, import_jsonl, include_strings, max_file_mb);
    emit(v, Some(&ws), "index", max_bytes, 0, None);
}

pub fn run_index(ws_arg: &str, import_jsonl: Option<&str>, include_strings: bool,
                 max_file_mb: f64) -> (Value, PathBuf) {
    let ws = resolve_ws(ws_arg).unwrap_or_else(|e| fail(&e, None, "index"));
    let conn = open_db(&ws, false).unwrap_or_else(|e| fail(&e, Some(&ws), "index"));
    if let Some(jp) = import_jsonl {
        let p = PathBuf::from(jp).expand_home();
        if !p.exists() { fail(&format!("JSONL not found: {}", p.display()), Some(&ws), "index"); }
        let rel = get_meta(&conn, "target_name").unwrap_or_else(|| "ghidra".into());
        let (s, e, st) = import_ghidra_jsonl(&conn, &p, &rel);
        let _ = conn.execute_batch("COMMIT");
        return (json_ok(vec![("workspace", json!(ws.display().to_string())), ("imported_jsonl", json!(p.display().to_string())),
            ("symbols", json!(s)), ("edges", json!(e)), ("strings", json!(st))]), ws);
    }
    let target = PathBuf::from(get_meta(&conn, "target_path").unwrap_or_else(|| fail("run triage first", Some(&ws), "index")));
    let extracted = ws.join("extracted");
    for tbl in ["artifacts", "symbols", "edges", "strings_fts"] {
        let _ = conn.execute(&format!("DELETE FROM {}", tbl), []);
    }
    let mut roots: Vec<(String, PathBuf)> = Vec::new();
    if extracted.exists() && walk_files(&extracted).len() > 0 { roots.push(("extracted".into(), extracted)); }
    if target.exists() { roots.push(("target".into(), target)); }

    let mut files: Vec<(String, PathBuf)> = Vec::new();
    let target_parent = ws.join("target");
    for (label, base) in &roots {
        let rel_base: &Path = if label == "target" && base.is_dir() && base.starts_with(&target_parent) {
            &target_parent
        } else {
            base
        };
        for p in walk_files(base) {
            let rel_file = p.strip_prefix(rel_base).unwrap_or(&p);
            let name = if rel_file.as_os_str().is_empty() {
                p.file_name().unwrap_or_default().to_string_lossy().to_string()
            } else {
                rel_file.display().to_string()
            };
            files.push((format!("{}/{}", label, name), p));
        }
    }
    let max_file = (max_file_mb * 1024.0 * 1024.0) as u64;
    let exts = text_exts();
    let parsed: Vec<(String, String, u64, Option<Parsed>)> = files.par_iter().map(|(rel, p)| {
        let size = p.metadata().map(|m| m.len()).unwrap_or(0);
        if size > max_file { return (rel.clone(), "skipped_large".into(), size, None); }
        let bytes = read_head(p, 64 * 1024 * 1024);
        let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("").to_lowercase();
        let mut pr = Parsed::new();
        let kind = if bytes.starts_with(b"\x7fELF") || bytes.starts_with(b"MZ")
            || bytes.starts_with(b"\xcf\xfa\xed\xfe") || bytes.starts_with(b"\xfe\xed\xfa\xcf")
            || bytes.starts_with(b"\xce\xfa\xed\xfe") || bytes.starts_with(b"\xfe\xed\xfa\xce")
            || (bytes.starts_with(b"\xca\xfe\xba\xbe") && ext != "class") {
            pr = parse_native(p, rel, &bytes, include_strings);
            "native"
        } else if bytes.starts_with(b"dex\n") {
            pr = parse_dex(&bytes, rel);
            "dex"
        } else if bytes.starts_with(b"SQLite format 3\0") {
            if let Ok(src) = Connection::open_with_flags(p, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY) {
                if let Ok(mut st) = src.prepare("SELECT type, name, sql FROM sqlite_master WHERE name IS NOT NULL") {
                    if let Ok(rows) = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?))) {
                        for row in rows.flatten() {
                            pr.sym(rel, &row.1, "", 0, &format!("sqlite_{}", row.0));
                            if let Some(sql) = row.2 { pr.strings.push((rel.clone(), format!("schema:{}:{}", row.0, row.1), sql.chars().take(4000).collect())); }
                        }
                    }
                }
            }
            "sqlite"
        } else if bytes.starts_with(b"bplist00") || ext == "plist" {
            if include_strings {
                let s = String::from_utf8_lossy(&bytes[..bytes.len().min(40000)]).to_string();
                pr.strings.push((rel.clone(), "plist".into(), s.chars().take(40000).collect()));
            }
            "plist"
        } else if exts.contains(&ext) || bytes.starts_with(b"#!") {
            pr = text_index(p, rel, include_strings);
            "text"
        } else {
            if include_strings && size <= 8 * 1024 * 1024 && !matches!(ext.as_str(), "zip" | "apk" | "ipa" | "7z" | "png" | "jpg" | "jpeg") {
                pr = parse_native(p, rel, &bytes, true);
            }
            "binary"
        };
        (rel.clone(), kind.to_string(), size, Some(pr))
    }).collect();

    let mut art_rows = Vec::new();
    let mut sym_rows: Vec<SymRow> = Vec::new();
    let mut edge_rows: Vec<EdgeRow> = Vec::new();
    let mut str_rows: Vec<StrRow> = Vec::new();
    for (rel, kind, size, pr) in parsed {
        let hash = if size <= 64 * 1024 * 1024 {
            files.iter().find(|(r, _)| *r == rel).map(|(_, p)| sha256_file(p)).unwrap_or_default()
        } else { String::new() };
        art_rows.push((rel, kind, size, hash));
        if let Some(mut p) = pr {
            sym_rows.append(&mut p.symbols);
            edge_rows.append(&mut p.edges);
            str_rows.append(&mut p.strings);
        }
    }
    sym_rows.truncate(200000);
    str_rows.truncate(300000);
    let _ = conn.execute_batch("BEGIN");
    for a in &art_rows {
        let _ = conn.execute("INSERT OR REPLACE INTO artifacts(path,kind,size,sha256) VALUES(?1,?2,?3,?4)",
            params![a.0, a.1, a.2 as i64, a.3]);
    }
    for s in &sym_rows {
        let _ = conn.execute("INSERT INTO symbols(artifact,name,stem,addr,size,kind) VALUES(?1,?2,?3,?4,?5,?6)",
            params![s.0, s.1, s.2, s.3, s.4, s.5]);
    }
    let mut seen_edges = HashSet::new();
    for e in &edge_rows {
        if seen_edges.insert(e.clone()) {
            let _ = conn.execute("INSERT INTO edges(src_sym,dst_sym,kind) VALUES(?1,?2,?3)", params![e.0, e.1, e.2]);
        }
    }
    for s in &str_rows {
        let _ = conn.execute("INSERT INTO strings_fts(artifact,loc,text) VALUES(?1,?2,?3)", params![s.0, s.1, s.2]);
    }
    let _ = conn.execute_batch("COMMIT");
    set_meta(&conn, "indexed_at", &utc_now());
    let tok = get_meta(&conn, "fts_tokenizer").unwrap_or_else(|| "unknown".into());
    drop(conn);
    (json_ok(vec![
        ("workspace", json!(ws.display().to_string())),
        ("fts_tokenizer", json!(tok)),
        ("artifacts", json!(art_rows.len())),
        ("symbols", json!(sym_rows.len())),
        ("edges", json!(seen_edges.len())),
        ("strings", json!(str_rows.len())),
    ]), ws)
}

pub fn cmd_query(ws_arg: &str, needle: &str, kind: Option<&str>, regex: bool,
                 limit: usize, offset: usize, max_bytes: usize) {
    let ws = resolve_ws(ws_arg).unwrap_or_else(|e| fail(&e, None, "query"));
    let conn = open_db(&ws, true).unwrap_or_else(|e| fail(&e, Some(&ws), "query"));
    let lim = limit.min(200);
    let tok = get_meta(&conn, "fts_tokenizer").unwrap_or_else(|| "trigram".into());
    let nstem = normalize_stem(needle);
    let mut sym_hits: Vec<Value> = Vec::new();
    let mut str_hits: Vec<Value> = Vec::new();
    let mut matched_stems: HashSet<String> = HashSet::new();
    let mut matched_names: HashSet<String> = HashSet::new();

    if regex {
        let Ok(rx) = Regex::new(needle) else { fail("Invalid regex", Some(&ws), "query") };
        let sql = if kind.is_some() { "SELECT artifact,name,stem,addr,size,kind FROM symbols WHERE kind=?1" }
                  else { "SELECT artifact,name,stem,addr,size,kind FROM symbols" };
        let mut st = conn.prepare(sql).unwrap();
        let rows = if let Some(k) = kind {
            st.query_map(params![k], sym_row).unwrap().flatten().collect::<Vec<_>>()
        } else {
            st.query_map([], sym_row).unwrap().flatten().collect::<Vec<_>>()
        };
        for r in rows {
            if rx.is_match(&r["name"].as_str().unwrap_or("")) {
                matched_stems.insert(r["stem"].as_str().unwrap_or("").into());
                matched_names.insert(r["name"].as_str().unwrap_or("").into());
                sym_hits.push(r);
            }
        }
        let mut st2 = conn.prepare("SELECT artifact,loc,text FROM strings_fts").unwrap();
        for r in st2.query_map([], str_row).unwrap().flatten() {
            if rx.is_match(r["text"].as_str().unwrap_or("")) {
                str_hits.push(r);
                if str_hits.len() >= offset + lim { break; }
            }
        }
    } else {
        let like = format!("%{}%", needle);
        let stem_like = format!("%{}%", nstem);
        let sql = if kind.is_some() {
            "SELECT artifact,name,stem,addr,size,kind FROM symbols WHERE (name LIKE ?1 OR stem = ?2 OR stem LIKE ?3) AND kind=?4 ORDER BY (CASE WHEN name=?5 THEN 0 WHEN stem=?6 THEN 1 ELSE 2 END), id LIMIT ?7 OFFSET ?8"
        } else {
            "SELECT artifact,name,stem,addr,size,kind FROM symbols WHERE (name LIKE ?1 OR stem = ?2 OR stem LIKE ?3) ORDER BY (CASE WHEN name=?4 THEN 0 WHEN stem=?5 THEN 1 ELSE 2 END), id LIMIT ?6 OFFSET ?7"
        };
        let mut st = conn.prepare(sql).unwrap();
        let rows: Vec<Value> = if let Some(k) = kind {
            st.query_map(params![like, nstem, stem_like, k, needle, nstem, lim as i64, offset as i64], sym_row).unwrap().flatten().collect()
        } else {
            st.query_map(params![like, nstem, stem_like, needle, nstem, lim as i64, offset as i64], sym_row).unwrap().flatten().collect()
        };
        for r in rows {
            matched_stems.insert(r["stem"].as_str().unwrap_or("").into());
            matched_names.insert(r["name"].as_str().unwrap_or("").into());
            sym_hits.push(r);
        }
        let (qsql, qpat) = if tok == "trigram" && needle.chars().count() >= 3 {
            ("SELECT artifact,loc,text FROM strings_fts WHERE strings_fts MATCH ?1 LIMIT ?2 OFFSET ?3",
             format!("\"{}\"", needle.replace('"', "\"\"")))
        } else if tok == "unicode61" && needle.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            ("SELECT artifact,loc,text FROM strings_fts WHERE strings_fts MATCH ?1 LIMIT ?2 OFFSET ?3",
             format!("\"{}\"", needle.replace('"', "\"\"")))
        } else {
            ("SELECT artifact,loc,text FROM strings_fts WHERE text LIKE ?1 LIMIT ?2 OFFSET ?3", like)
        };
        let mut st2 = conn.prepare(qsql).unwrap();
        str_hits = st2.query_map(params![qpat, lim as i64, offset as i64], str_row).unwrap().flatten().collect();
    }

    let mut siblings: Vec<Value> = Vec::new();
    if !nstem.is_empty() { matched_stems.insert(nstem.clone()); }
    if !matched_stems.is_empty() {
        let ph = (0..matched_stems.len()).map(|_| "?").collect::<Vec<_>>().join(",");
        let sql = format!("SELECT DISTINCT name,stem,artifact,addr,kind FROM symbols WHERE stem IN ({}) ORDER BY stem,name LIMIT 40", ph);
        let vals: Vec<String> = matched_stems.into_iter().collect();
        let mut st = conn.prepare(&sql).unwrap();
        let params: Vec<&dyn rusqlite::ToSql> = vals.iter().map(|v| v as &dyn rusqlite::ToSql).collect();
        for r in st.query_map(params.as_slice(), |r| Ok(json!({
            "name": r.get::<_,String>(0)?,"stem":r.get::<_,Option<String>>(1)?,"artifact":r.get::<_,Option<String>>(2)?,
            "addr":r.get::<_,Option<String>>(3)?,"kind":r.get::<_,Option<String>>(4)?
        }))).unwrap().flatten() {
            if !matched_names.contains(r["name"].as_str().unwrap_or("")) {
                siblings.push(r);
                if siblings.len() >= 25 { break; }
            }
        }
    }
    drop(conn);
    let mut results: Vec<Value> = Vec::new();
    let sym_count = sym_hits.len();
    let str_count = str_hits.len();
    for mut s in sym_hits { s["hit_type"] = json!("symbol"); results.push(s); }
    for mut s in str_hits { s["hit_type"] = json!("string"); results.push(s); }
    emit(json_ok(vec![
        ("needle", json!(needle)), ("stem", json!(nstem)), ("offset", json!(offset)), ("limit", json!(lim)),
        ("symbol_hits", json!(sym_count)), ("string_hits", json!(str_count)),
        ("siblings", json!(siblings)), ("results", json!(results)),
    ]), Some(&ws), "query", max_bytes, offset, Some("results"));
}

pub fn sym_row(r: &rusqlite::Row) -> rusqlite::Result<Value> {
    Ok(json!({
        "artifact": r.get::<_, Option<String>>(0)?, "name": r.get::<_, Option<String>>(1)?,
        "stem": r.get::<_, Option<String>>(2)?, "addr": r.get::<_, Option<String>>(3)?,
        "size": r.get::<_, Option<i64>>(4)?, "kind": r.get::<_, Option<String>>(5)?
    }))
}
pub fn str_row(r: &rusqlite::Row) -> rusqlite::Result<Value> {
    Ok(json!({"artifact": r.get::<_, Option<String>>(0)?, "loc": r.get::<_, Option<String>>(1)?,
        "text": r.get::<_, Option<String>>(2)?}))
}

pub fn resolve_ws_file(ws: &Path, rel_or_abs: &str) -> Option<PathBuf> {
    let p = PathBuf::from(rel_or_abs).expand_home();
    let mut cands = Vec::new();
    if p.is_absolute() { cands.push(p); }
    else {
        cands.push(ws.join(rel_or_abs));
        cands.push(ws.join("extracted").join(rel_or_abs));
        cands.push(ws.join("target").join(rel_or_abs));
    }
    for c in cands {
        if c.is_file() && inside(ws, &c) { return Some(c.canonicalize().unwrap_or(c)); }
    }
    None
}

pub fn cmd_slice(ws_arg: &str, file: &str, spec: &str, context: usize, occurrence: usize, max_bytes: usize) {
    let ws = resolve_ws(ws_arg).unwrap_or_else(|e| fail(&e, None, "slice"));
    let Some(fp) = resolve_ws_file(&ws, file) else { fail(&format!("File not inside workspace: {}", file), Some(&ws), "slice") };
    let rel = fp.strip_prefix(&ws).unwrap_or(&fp).display().to_string();
    let ctx = context.max(1);
    if spec.starts_with("byte:") || spec.starts_with("0x") {
        let pos = if let Some(h) = spec.strip_prefix("0x") { i64::from_str_radix(h, 16).unwrap_or(0) }
                  else { spec[5..].parse::<i64>().unwrap_or_else(|_| i64::from_str_radix(spec[5..].trim_start_matches("0x"), 16).unwrap_or(0)) };
        let start = (pos - ctx as i64).max(0) as u64;
        let mut f = fs::File::open(&fp).unwrap();
        use std::io::Seek;
        f.seek(std::io::SeekFrom::Start(start)).unwrap();
        let mut buf = vec![0u8; ctx * 2];
        let n = f.read(&mut buf).unwrap_or(0);
        emit(json_ok(vec![("file", json!(rel)), ("mode", json!("byte")), ("offset", json!(pos)),
            ("window_start", json!(start)), ("excerpt", json!(String::from_utf8_lossy(&buf[..n]).to_string()))]),
            Some(&ws), "slice", max_bytes, 0, None);
        return;
    }
    let text = fs::read_to_string(&fp).unwrap_or_default();
    if spec.starts_with("line:") || spec.chars().all(|c| c.is_ascii_digit()) {
        let line_no = spec.strip_prefix("line:").unwrap_or(spec).parse::<usize>().unwrap_or(1);
        let lines: Vec<&str> = text.lines().collect();
        let lc = if ctx <= 40 { ctx.max(1) } else { 10 };
        let lo = line_no.saturating_sub(lc).max(1);
        let hi = (line_no + lc).min(lines.len().max(1));
        let excerpt = (lo..=hi).filter_map(|i| lines.get(i-1).map(|l| format!("{}: {}", i, l))).collect::<Vec<_>>().join("\n");
        emit(json_ok(vec![("file", json!(rel)), ("mode", json!("line")), ("line", json!(line_no)),
            ("range", json!(format!("{}-{}", lo, hi))), ("excerpt", json!(excerpt))]),
            Some(&ws), "slice", max_bytes, 0, None);
        return;
    }
    let mut pos = None;
    let mut from = 0usize;
    for _ in 0..occurrence.max(1) {
        if let Some(idx) = text[from..].find(spec) { pos = Some(from + idx); from = from + idx + 1; }
        else { break; }
    }
    let Some(pos) = pos else { fail(&format!("Match not found: {}", spec), Some(&ws), "slice") };
    let line_no = text[..pos].bytes().filter(|&b| b == b'\n').count() + 1;
    let col = pos - text[..pos].rfind('\n').map(|i| i + 1).unwrap_or(0) + 1;
    let lo = pos.saturating_sub(ctx);
    let hi = (pos + spec.len() + ctx).min(text.len());
    emit(json_ok(vec![("file", json!(rel)), ("mode", json!("match")), ("match", json!(spec)),
        ("occurrence", json!(occurrence)), ("loc", json!(format!("{}:{}:{}", rel, line_no, col))),
        ("char_offset", json!(pos)), ("window", json!(format!("{}:{}", lo, hi))),
        ("excerpt", json!(text[lo..hi].to_string()))]), Some(&ws), "slice", max_bytes, 0, None);
}

pub fn cmd_xref(ws_arg: &str, sym: &str, depth: usize, direction: &str, limit: usize, max_bytes: usize) {
    let ws = resolve_ws(ws_arg).unwrap_or_else(|e| fail(&e, None, "xref"));
    let conn = open_db(&ws, true).unwrap_or_else(|e| fail(&e, Some(&ws), "xref"));
    let d = depth.clamp(1, 5);
    let lim = limit.min(200);
    let mut edges_out: Vec<Value> = Vec::new();
    let mut seen: HashSet<(String, String, String)> = HashSet::new();
    let mut q = VecDeque::from([(sym.to_string(), 0usize)]);
    let mut visited = HashSet::from([sym.to_string()]);
    while let Some((curr, dist)) = q.pop_front() {
        if dist >= d || edges_out.len() >= lim { break; }
        if direction == "both" || direction == "callers" {
            let mut st = conn.prepare("SELECT src_sym,dst_sym,kind FROM edges WHERE dst_sym=?1 LIMIT 50").unwrap();
            for r in st.query_map(params![curr], |r| Ok((r.get::<_,String>(0)?, r.get::<_,String>(1)?, r.get::<_,Option<String>>(2)?))).unwrap().flatten() {
                let k = (r.0, r.1, r.2.unwrap_or_default());
                if seen.insert(k.clone()) {
                    edges_out.push(json!({"src":k.0,"dst":k.1,"kind":k.2,"dir":"caller","depth":dist+1}));
                    if visited.insert(k.0.clone()) { q.push_back((k.0, dist+1)); }
                }
            }
        }
        if direction == "both" || direction == "callees" {
            let mut st = conn.prepare("SELECT src_sym,dst_sym,kind FROM edges WHERE src_sym=?1 LIMIT 50").unwrap();
            for r in st.query_map(params![curr], |r| Ok((r.get::<_,String>(0)?, r.get::<_,String>(1)?, r.get::<_,Option<String>>(2)?))).unwrap().flatten() {
                let k = (r.0, r.1, r.2.unwrap_or_default());
                if seen.insert(k.clone()) {
                    edges_out.push(json!({"src":k.0,"dst":k.1,"kind":k.2,"dir":"callee","depth":dist+1}));
                    if visited.insert(k.1.clone()) { q.push_back((k.1, dist+1)); }
                }
            }
        }
    }
    let tok = get_meta(&conn, "fts_tokenizer").unwrap_or_else(|| "trigram".into());
    let (qsql, qpat) = if tok == "trigram" && sym.len() >= 3 {
        ("SELECT artifact,loc,text FROM strings_fts WHERE strings_fts MATCH ?1 LIMIT 20", format!("\"{}\"", sym.replace('"', "\"\"")))
    } else {
        ("SELECT artifact,loc,text FROM strings_fts WHERE text LIKE ?1 LIMIT 20", format!("%{}%", sym))
    };
    let str_refs: Vec<Value> = {
        let mut st = conn.prepare(qsql).unwrap();
        st.query_map(params![qpat], str_row).unwrap().flatten().collect()
    };
    drop(conn);
    emit(json_ok(vec![("symbol", json!(sym)), ("depth", json!(d)), ("direction", json!(direction)),
        ("edge_count", json!(edges_out.len())), ("edges", json!(edges_out)), ("string_refs", json!(str_refs))]),
        Some(&ws), "xref", max_bytes, 0, Some("edges"));
}

fn source_slice(ws: &Path, artifact: &str, addr: &str, sym: &str) -> Option<String> {
    if !artifact.starts_with("extracted/") && !artifact.starts_with("target/") { return None; }
    let fp = ws.join(artifact);
    if !fp.is_file() || !text_exts().contains(&fp.extension().and_then(|s| s.to_str()).unwrap_or("").to_lowercase()) { return None; }
    let text = fs::read_to_string(&fp).ok()?;
    if let Some(ln) = addr.strip_prefix('L').and_then(|s| s.parse::<usize>().ok()) {
        let lines: Vec<&str> = text.lines().collect();
        let lo = ln.saturating_sub(2).max(1);
        let hi = (ln + 35).min(lines.len().max(1));
        return Some((lo..=hi).filter_map(|i| lines.get(i-1).map(|l| format!("{}: {}", i, l))).collect::<Vec<_>>().join("\n"));
    }
    text.find(sym).map(|pos| text[pos.saturating_sub(60)..(pos + 1500).min(text.len())].to_string())
}

pub fn cmd_decompile(ws_arg: &str, sym: &str, backend: &str, no_cache: bool, max_bytes: usize) {
    let ws = resolve_ws(ws_arg).unwrap_or_else(|e| fail(&e, None, "decompile"));
    let conn = open_db(&ws, false).unwrap_or_else(|e| fail(&e, Some(&ws), "decompile"));
    if !no_cache {
        if let Ok(c) = conn.query_row("SELECT backend,body,updated_at FROM decompile_cache WHERE sym=?1", params![sym],
            |r| Ok((r.get::<_,String>(0)?, r.get::<_,String>(1)?, r.get::<_,String>(2)?))) {
            if backend == "auto" || backend == c.0 {
                emit(json_ok(vec![("symbol", json!(sym)), ("backend", json!(c.0)), ("cached", json!(true)),
                    ("updated_at", json!(c.2)), ("body", json!(c.1))]), Some(&ws), "decompile", max_bytes, 0, None);
                return;
            }
        }
    }
    let sym_row: Option<(String, String, String)> = conn.query_row(
        "SELECT artifact,name,addr FROM symbols WHERE name=?1 OR addr=?1 LIMIT 1", params![sym],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).ok();
    let target_str = get_meta(&conn, "target_path").unwrap_or_default();
    let arch = get_meta(&conn, "arch").and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .unwrap_or_else(|| arch_info(None, None));
    drop(conn);

    if matches!(backend, "auto" | "source") {
        if let Some((ref art, ref name, ref addr)) = sym_row {
            if let Some(body) = source_slice(&ws, art, addr, name) {
                let c = open_db(&ws, false).unwrap();
                let _ = c.execute("INSERT OR REPLACE INTO decompile_cache(sym,backend,body,updated_at) VALUES(?1,'source',?2,?3)",
                    params![sym, body, utc_now()]);
                let _ = c.execute_batch("COMMIT");
                drop(c);
                emit(json_ok(vec![("symbol", json!(sym)), ("artifact", json!(art)), ("addr", json!(addr)),
                    ("backend", json!("source")), ("cached", json!(false)), ("body", json!(body))]),
                    Some(&ws), "decompile", max_bytes, 0, None);
                return;
            }
        }
    }
    let native = if Path::new(&target_str).is_file() { Some(PathBuf::from(&target_str)) }
                 else { sym_row.as_ref().and_then(|(a, _, _)| { let p = ws.join(a); if p.is_file() { Some(p) } else { None } }) };

    // Architecture-aware Ghidra/Rizin: uses detected CPU, bits, endianness for console & desktop targets
    let rizin_arch = arch.get("rizin").and_then(|v| v.as_str()).unwrap_or("x86");
    let rizin_bits = arch.get("bits").and_then(|v| v.as_u64()).unwrap_or(64);
    let rizin_endian = arch.get("endian").and_then(|v| v.as_str()).unwrap_or("little");
    let ghidra_lang = arch.get("ghidra").and_then(|v| v.as_str()).unwrap_or("");

    if (backend == "ghidra" || (backend == "auto" && which("rizin").is_none()))
        && which("analyzeHeadless").is_some() {
        if let Some(ref bin) = native {
            if !ghidra_lang.is_empty() {
                let proj = ws.join("ghidra_proj");
                let _ = fs::create_dir_all(&proj);
                let out_json = ws.join("spill").join(format!("ghidra_dec_{}.json", &sha256_bytes(sym.as_bytes())[..10]));
                let _ = fs::create_dir_all(out_json.parent().unwrap());
                let proj_name = "deconstruct_proj";
                let mut cmd = Command::new("analyzeHeadless");
                cmd.arg(&proj).arg(proj_name);
                if proj.join(format!("{}.gpr", proj_name)).exists() {
                    cmd.arg("-process").arg(&bin.file_name().unwrap_or_default()).arg("-noanalysis");
                } else {
                    cmd.arg("-import").arg(bin).arg("-lang").arg(ghidra_lang);
                }
                cmd.arg("-scriptPath").arg(scripts_dir())
                   .arg("-postScript").arg("ghidra_decompile.py").arg(sym).arg(&out_json);
                if let Ok(res) = cmd.output() {
                    if res.status.success() && out_json.exists() {
                        if let Ok(v) = serde_json::from_slice::<Value>(&fs::read(&out_json).unwrap_or_default()) {
                            if v["found"].as_bool().unwrap_or(false) {
                                let body = format!("{}\n{}", v["signature"].as_str().unwrap_or(""), v["code"].as_str().unwrap_or(""));
                                let c = open_db(&ws, false).unwrap();
                                let _ = c.execute("INSERT OR REPLACE INTO decompile_cache(sym,backend,body,updated_at) VALUES(?1,'ghidra',?2,?3)",
                                    params![sym, body, utc_now()]);
                                let _ = c.execute_batch("COMMIT");
                                emit(json_ok(vec![("symbol", json!(v["name"])), ("addr", json!(v["addr"])),
                                    ("backend", json!("ghidra")), ("ghidra_lang", json!(ghidra_lang)),
                                    ("cached", json!(false)), ("body", json!(body))]), Some(&ws), "decompile", max_bytes, 0, None);
                                return;
                            }
                        }
                    }
                }
            }
        }
    }
    if matches!(backend, "auto" | "rizin") && which("rizin").is_some() {
        if let Some(ref bin) = native {
            let cmd_str = format!("e scr.color=0;e asm.arch={};e asm.bits={};e cfg.bigendian={};s {};pd 40",
                rizin_arch, rizin_bits, if rizin_endian == "big" { "true" } else { "false" }, sym);
            if let Ok(res) = Command::new("rizin").args(["-q", "-n", "-c", &cmd_str]).arg(bin).output() {
                let body = String::from_utf8_lossy(&res.stdout).trim().to_string();
                if body.lines().count() > 2 {
                    emit(json_ok(vec![("symbol", json!(sym)), ("backend", json!("rizin_disasm")),
                        ("arch", json!(rizin_arch)), ("bits", json!(rizin_bits)), ("endian", json!(rizin_endian)),
                        ("cached", json!(false)), ("body", json!(body))]), Some(&ws), "decompile", max_bytes, 0, None);
                    return;
                }
            }
        }
    }
    if matches!(backend, "auto" | "objdump") && which("objdump").is_some() {
        if let Some(ref bin) = native {
            if let Ok(res) = Command::new("objdump").args(["-d", &format!("--disassemble={}", sym)]).arg(bin).output() {
                let body = String::from_utf8_lossy(&res.stdout).trim().to_string();
                if !body.is_empty() {
                    emit(json_ok(vec![("symbol", json!(sym)), ("backend", json!("objdump")),
                        ("cached", json!(false)), ("body", json!(body))]), Some(&ws), "decompile", max_bytes, 0, None);
                    return;
                }
            }
        }
    }
    let mut extra = Map::new();
    extra.insert("backend_requested".into(), json!(backend));
    extra.insert("arch".into(), json!(rizin_arch));
    extra.insert("missing_tools".into(), json!(["analyzeHeadless", "rizin", "objdump"].iter().filter(|t| which(t).is_none()).collect::<Vec<_>>()));
    let mut err = json_err(&format!("No usable decompile backend produced output for '{}'", sym), Some(Value::Object(extra)));
    if let Some(m) = err.as_object_mut() {
        m.insert("hint".into(), json!("Run doctor to see decompilers, or import ghidra_export.jsonl first."));
    }
    emit(err, Some(&ws), "decompile", max_bytes, 0, None);
}

pub fn cmd_diff(ws_a: &str, ws_b: &str, section: &str, limit: usize, offset: usize, max_bytes: usize) {
    let a = resolve_ws(ws_a).unwrap_or_else(|e| fail(&e, None, "diff"));
    let b = resolve_ws(ws_b).unwrap_or_else(|e| fail(&e, None, "diff"));
    let ca = open_db(&a, true).unwrap_or_else(|e| fail(&e, Some(&b), "diff"));
    let cb = open_db(&b, true).unwrap_or_else(|e| fail(&e, Some(&b), "diff"));
    let mut changes = Vec::new();
    let mut summary = Map::new();
    if section == "all" || section == "meta" {
        let ma = meta_map(&ca); let mb = meta_map(&cb);
        let mut c = 0;
        for k in ma.keys().chain(mb.keys()).collect::<HashSet<_>>() {
            if matches!(k.as_str(), "indexed_at" | "target_path" | "source_path" | "target_name" | "copy_mode") { continue; }
            if ma.get(k) != mb.get(k) { c += 1; changes.push(json!({"section":"meta","op":"changed","key":k,"old":ma.get(k),"new":mb.get(k)})); }
        }
        summary.insert("meta_changed".into(), json!(c));
    }
    if section == "all" || section == "artifacts" {
        let mut aa = HashMap::new(); let mut ab = HashMap::new();
        if let Ok(mut s) = ca.prepare("SELECT path,kind,size,sha256 FROM artifacts") {
            for r in s.query_map([], |r| Ok((r.get::<_,String>(0)?, (r.get::<_,String>(1)?, r.get::<_,i64>(2)?, r.get::<_,Option<String>>(3)?)))).unwrap().flatten() { aa.insert(r.0, r.1); }
        }
        if let Ok(mut s) = cb.prepare("SELECT path,kind,size,sha256 FROM artifacts") {
            for r in s.query_map([], |r| Ok((r.get::<_,String>(0)?, (r.get::<_,String>(1)?, r.get::<_,i64>(2)?, r.get::<_,Option<String>>(3)?)))).unwrap().flatten() { ab.insert(r.0, r.1); }
        }
        let mut add = 0; let mut rem = 0; let mut chg = 0;
        for (p, v) in &ab { if !aa.contains_key(p) { add += 1; changes.push(json!({"section":"artifact","op":"added","path":p,"size":v.1,"kind":v.0})); } }
        for (p, v) in &aa { if !ab.contains_key(p) { rem += 1; changes.push(json!({"section":"artifact","op":"removed","path":p,"size":v.1,"kind":v.0})); } }
        for (p, v) in &aa { if let Some(w) = ab.get(p) { if v.2 != w.2 || v.1 != w.1 { chg += 1; changes.push(json!({"section":"artifact","op":"changed","path":p,"old_size":v.1,"new_size":w.1})); } } }
        summary.insert("artifacts_added".into(), json!(add));
        summary.insert("artifacts_removed".into(), json!(rem));
        summary.insert("artifacts_changed".into(), json!(chg));
    }
    if section == "all" || section == "symbols" {
        let mut sa: HashMap<(String,String),(String,Option<String>,i64)> = HashMap::new();
        let mut sb: HashMap<(String,String),(String,Option<String>,i64)> = HashMap::new();
        for (conn, map) in [(&ca, &mut sa), (&cb, &mut sb)] {
            if let Ok(mut s) = conn.prepare("SELECT name,kind,artifact,addr,size FROM symbols") {
                for r in s.query_map([], |r| Ok((r.get::<_,String>(0)?, r.get::<_,String>(1)?, r.get::<_,String>(2)?, r.get::<_,Option<String>>(3)?, r.get::<_,i64>(4)?))).unwrap().flatten() {
                    map.insert((r.0, r.1), (r.2, r.3, r.4));
                }
            }
        }
        let mut add = 0; let mut rem = 0; let mut chg = 0;
        for (k, v) in &sb { if !sa.contains_key(k) { add += 1; changes.push(json!({"section":"symbol","op":"added","name":k.0,"kind":k.1,"artifact":v.0,"addr":v.1})); } }
        for (k, v) in &sa { if !sb.contains_key(k) { rem += 1; changes.push(json!({"section":"symbol","op":"removed","name":k.0,"kind":k.1,"artifact":v.0,"addr":v.1})); } }
        for (k, v) in &sa { if let Some(w) = sb.get(k) { if v.1 != w.1 || v.2 != w.2 { chg += 1; changes.push(json!({"section":"symbol","op":"changed","name":k.0,"kind":k.1,"old_addr":v.1,"new_addr":w.1})); } } }
        summary.insert("symbols_added".into(), json!(add));
        summary.insert("symbols_removed".into(), json!(rem));
        summary.insert("symbols_changed".into(), json!(chg));
    }
    drop(ca); drop(cb);
    let total = changes.len();
    let page = changes.into_iter().skip(offset).take(limit.min(500)).collect::<Vec<_>>();
    emit(json_ok(vec![("ws_a", json!(a.file_name().unwrap_or_default().to_string_lossy())),
        ("ws_b", json!(b.file_name().unwrap_or_default().to_string_lossy())),
        ("section", json!(section)), ("offset", json!(offset)), ("total_changes", json!(total)),
        ("summary", Value::Object(summary)), ("changes", json!(page))]),
        Some(&b), "diff", max_bytes, offset, Some("changes"));
}

pub fn cmd_claim(ws_arg: &str, action: &str, id: Option<i64>, status: &str,
                 status_filter: Option<&str>, text: Option<&str>, evidence: Option<&str>,
                 cmd_used: Option<&str>, max_bytes: usize) {
    let ws = resolve_ws(ws_arg).unwrap_or_else(|e| fail(&e, None, "claim"));
    let conn = open_db(&ws, false).unwrap_or_else(|e| fail(&e, Some(&ws), "claim"));
    if action == "add" {
        let Some(t) = text else { fail("--text is required", Some(&ws), "claim") };
        match claim_add(&conn, status, t, evidence.unwrap_or(""), cmd_used.unwrap_or("")) {
            Ok(i) => emit(json_ok(vec![("id", json!(i)), ("status", json!(status)), ("claim", json!(t)),
                ("evidence", json!(evidence.unwrap_or("")))]), Some(&ws), "claim", max_bytes, 0, None),
            Err(e) => fail(&e, Some(&ws), "claim"),
        }
    } else if action == "update" {
        let Some(i) = id else { fail("--id is required", Some(&ws), "claim") };
        let _ = conn.execute("UPDATE claims SET status=?1 WHERE id=?2", params![status, i]);
        if let Some(e) = evidence { let _ = conn.execute("UPDATE claims SET evidence=?1 WHERE id=?2", params![e, i]); }
        if let Some(t) = text { let _ = conn.execute("UPDATE claims SET claim=?1 WHERE id=?2", params![t, i]); }
        let _ = conn.execute_batch("COMMIT");
        emit(json_ok(vec![("id", json!(i)), ("status", json!(status))]), Some(&ws), "claim", max_bytes, 0, None);
    } else {
        let sql = if status_filter.is_some() {
            "SELECT id,status,claim,evidence,cmd,created_at FROM claims WHERE status=?1 ORDER BY id"
        } else { "SELECT id,status,claim,evidence,cmd,created_at FROM claims ORDER BY id" };
        let mut st = conn.prepare(sql).unwrap();
        let rows: Vec<Value> = if let Some(f) = status_filter {
            st.query_map(params![f], |r| Ok(json!({"id":r.get::<_,i64>(0)?,"status":r.get::<_,String>(1)?,
                "claim":r.get::<_,String>(2)?,"evidence":r.get::<_,Option<String>>(3)?,
                "cmd":r.get::<_,Option<String>>(4)?,"created_at":r.get::<_,Option<String>>(5)?}))).unwrap().flatten().collect()
        } else {
            st.query_map([], |r| Ok(json!({"id":r.get::<_,i64>(0)?,"status":r.get::<_,String>(1)?,
                "claim":r.get::<_,String>(2)?,"evidence":r.get::<_,Option<String>>(3)?,
                "cmd":r.get::<_,Option<String>>(4)?,"created_at":r.get::<_,Option<String>>(5)?}))).unwrap().flatten().collect()
        };
        emit(json_ok(vec![("count", json!(rows.len())), ("claims", json!(rows))]), Some(&ws), "claim", max_bytes, 0, Some("claims"));
    }
}

pub fn cmd_status(ws_arg: &str, max_bytes: usize) {
    let ws = resolve_ws(ws_arg).unwrap_or_else(|e| fail(&e, None, "status"));
    let conn = open_db(&ws, true).unwrap_or_else(|e| fail(&e, Some(&ws), "status"));
    let meta = meta_map(&conn);
    let counts = json!({
        "artifacts": conn.query_row("SELECT COUNT() FROM artifacts", [], |r| r.get::<_,i64>(0)).unwrap_or(0),
        "symbols": conn.query_row("SELECT COUNT() FROM symbols", [], |r| r.get::<_,i64>(0)).unwrap_or(0),
        "edges": conn.query_row("SELECT COUNT() FROM edges", [], |r| r.get::<_,i64>(0)).unwrap_or(0),
        "strings": conn.query_row("SELECT COUNT() FROM strings_fts", [], |r| r.get::<_,i64>(0)).unwrap_or(0),
        "decompile_cache": conn.query_row("SELECT COUNT() FROM decompile_cache", [], |r| r.get::<_,i64>(0)).unwrap_or(0),
    });
    let mut claims = Map::new();
    if let Ok(mut s) = conn.prepare("SELECT status,COUNT() FROM claims GROUP BY status") {
        for r in s.query_map([], |r| Ok((r.get::<_,String>(0)?, r.get::<_,i64>(1)?))).unwrap().flatten() {
            claims.insert(r.0, json!(r.1));
        }
    }
    drop(conn);
    let spill = fs::read_dir(ws.join("spill")).map(|d| d.count()).unwrap_or(0);
    emit(json_ok(vec![("workspace", json!(ws.display().to_string())), ("meta", Value::Object(meta)),
        ("counts", counts),
        ("claims", Value::Object(claims)), ("spill_files", json!(spill))]),
        Some(&ws), "status", max_bytes, 0, None);
}
