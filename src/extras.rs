use crate::commands::{str_row, sym_row, which};
use crate::core::*;
use crate::db::*;
use crate::unpack::run_tool;
use goblin::elf::Elf;
use rusqlite::params;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn cmd_scan(ws_arg: &str, tool: Option<&str>, max_bytes: usize) {
    let ws = resolve_ws(ws_arg).unwrap_or_else(|e| fail(&e, None, "scan"));
    let conn = open_db(&ws, false).unwrap_or_else(|e| fail(&e, Some(&ws), "scan"));
    let target = PathBuf::from(get_meta(&conn, "target_path").unwrap_or_else(|| fail("run triage first", Some(&ws), "scan")));
    let kind = get_meta(&conn, "kind").unwrap_or_default();
    drop(conn);
    let reg = load_registry();
    let mut actions = Vec::new();
    let mut errors = Vec::new();
    if let Some(rules) = reg.get("scan_rules").and_then(|v| v.as_table()) {
        for (name, spec) in rules {
            if let Some(want) = tool {
                if want != "all" && want != name { continue; }
            } else if spec.get("default").and_then(|v| v.as_bool()).unwrap_or(false) == false {
                continue;
            }
            let bin = spec.get("cmd").and_then(|v| v.as_array()).and_then(|a| a.first()).and_then(|v| v.as_str()).unwrap_or("");
            if which(bin).is_none() { continue; }
            let exts_ok = spec.get("extensions").and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str()).any(|x| target.extension().and_then(|s| s.to_str()).unwrap_or("") == x))
                .unwrap_or(true);
            let kinds_ok = spec.get("kinds").and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str()).any(|x| kind.starts_with(x)))
                .unwrap_or(true);
            if !exts_ok || !kinds_ok { continue; }
            if let Some(res) = run_tool(&spec, &ws, &target, &ws.join("extracted")) {
                actions.push(json!({"tool":name,"ok":res["ok"],"stdout":res["stdout"]}));
                if !res["ok"].as_bool().unwrap_or(false) { errors.push(format!("{}: {}", name, res["stderr"])); }
                if name == "floss" && res["ok"].as_bool().unwrap_or(false) {
                    let c = open_db(&ws, false).unwrap();
                    for line in res["stdout"].as_str().unwrap_or("").lines().take(4000) {
                        let s = line.trim();
                        if s.len() >= 5 {
                            let _ = c.execute("INSERT INTO strings_fts(artifact,loc,text) VALUES(?1,'floss',?2)",
                                params![target.file_name().unwrap_or_default().to_string_lossy(), s]);
                        }
                    }
                    let _ = c.execute_batch("COMMIT");
                }
            }
        }
    }
    emit(json_ok(vec![("workspace", json!(ws.display().to_string())),
        ("tool", json!(tool.unwrap_or("default"))), ("actions", json!(actions)), ("errors", json!(errors))]),
        Some(&ws), "scan", max_bytes, 0, Some("actions"));
}

pub fn cmd_contract(ws_arg: &str, max_bytes: usize) {
    let ws = resolve_ws(ws_arg).unwrap_or_else(|e| fail(&e, None, "contract"));
    let v = build_contract(&ws);
    emit(v.clone(), Some(&ws), "contract", max_bytes, 0, Some("exports"));
}

pub fn build_contract(ws: &Path) -> Value {
    let conn = open_db(ws, true).unwrap_or_else(|e| fail(&e, Some(ws), "contract"));
    let meta = meta_map(&conn);
    let mut endpoints: Vec<Value> = Vec::new();
    let mut ipc: Vec<Value> = Vec::new();
    let mut config: Vec<Value> = Vec::new();
    let mut exports: Vec<Value> = Vec::new();
    let mut assets: Vec<Value> = Vec::new();
    let mut seen = HashSet::new();

    let url_rx = regex::Regex::new(r"https?://[A-Za-z0-9.~:/?#\[\]@!&'()*+,;=%-]{4,180}").unwrap();
    let route_rx = regex::Regex::new(r"/[a-zA-Z0-9_.:{}-]*(?:api|v\d|auth|login|session|token|user|config|game|save|score|level)[a-zA-Z0-9_.:/{}-]*").unwrap();
    let cfg_rx = regex::Regex::new(r"(?i)\b(api[_-]?key|base[_-]?url|secret|token|endpoint|host|port|version|build|bundle[_-]?id|package)\b").unwrap();

    if let Ok(mut st) = conn.prepare("SELECT artifact,loc,text FROM strings_fts LIMIT 120000") {
        for row in st.query_map([], str_row).unwrap().flatten() {
            let text = row["text"].as_str().unwrap_or("");
            let loc = format!("{}:{}", row["artifact"].as_str().unwrap_or(""), row["loc"].as_str().unwrap_or(""));
            if url_rx.is_match(text) && seen.insert(("url", text.to_string())) {
                endpoints.push(json!({"kind":"url","value":text.chars().take(200).collect::<String>(),"evidence":loc}));
            } else if route_rx.is_match(text) && text.len() <= 160 && seen.insert(("route", text.to_string())) {
                endpoints.push(json!({"kind":"route","value":text.to_string(),"evidence":loc}));
            } else if cfg_rx.is_match(text) && text.len() <= 180 && seen.insert(("cfg", text.to_string())) {
                config.push(json!({"value":text.to_string(),"evidence":loc}));
            }
            if endpoints.len() >= 120 || config.len() >= 60 { break; }
        }
    }
    if let Ok(mut st) = conn.prepare("SELECT artifact,name,addr,kind FROM symbols LIMIT 120000") {
        for row in st.query_map([], |r| Ok((r.get::<_,Option<String>>(0)?, r.get::<_,String>(1)?,
            r.get::<_,Option<String>>(2)?, r.get::<_,String>(3)?))).unwrap().flatten() {
            let (art, name, addr, kind) = row;
            if kind == "ipc" || name.contains("ipcMain") || name.contains("ipcRenderer") || name.contains("exposeIn") {
                if ipc.len() < 80 {
                    ipc.push(json!({"channel":name,"addr":addr,"evidence":format!("{}:{}", art.as_deref().unwrap_or_default(), addr.as_deref().unwrap_or_default())}));
                }
            }
            if matches!(kind.as_str(), "native_export" | "pe_export" | "wasm_export" | "export" | "pyc_code" | "java_class" | "dex_method") {
                if exports.len() < 150 {
                    exports.push(json!({"name":name,"kind":kind,"addr":addr}));
                }
            }
        }
    }
    if let Ok(mut st) = conn.prepare("SELECT path,kind,size,sha256 FROM artifacts ORDER BY size DESC LIMIT 400") {
        for row in st.query_map([], |r| Ok(json!({"path":r.get::<_,String>(0)?,"kind":r.get::<_,String>(1)?,
            "size":r.get::<_,i64>(2)?,"sha256":r.get::<_,Option<String>>(3)?}))).unwrap().flatten() {
            assets.push(row);
        }
    }
    let mut claims = Vec::new();
    if let Ok(mut st) = conn.prepare("SELECT status,claim,evidence FROM claims ORDER BY id") {
        for row in st.query_map([], |r| Ok(json!({"status":r.get::<_,String>(0)?,"claim":r.get::<_,String>(1)?,
            "evidence":r.get::<_,Option<String>>(2)?}))).unwrap().flatten() { claims.push(row); }
    }
    drop(conn);
    let full = json_ok(vec![
        ("workspace", json!(ws.display().to_string())),
        ("platform", meta.get("header").and_then(|v| v.get("platform")).or_else(|| meta.get("kind")).cloned().unwrap_or(Value::Null)),
        ("arch", meta.get("arch").cloned().unwrap_or(Value::Null)),
        ("header", meta.get("header").cloned().unwrap_or(Value::Null)),
        ("signatures", meta.get("signatures").cloned().unwrap_or(json!([]))),
        ("endpoints", json!(endpoints)), ("ipc", json!(ipc)), ("config_keys", json!(config)),
        ("exports", json!(exports)), ("assets", json!(assets)), ("claims", json!(claims)),
    ]);
    let _ = fs::write(ws.join("contract.json"), serde_json::to_vec_pretty(&full).unwrap_or_default());
    full
}

pub fn cmd_analyze(target_arg: &str, autopilot: bool, max_bytes: usize) {
    let t0 = std::time::Instant::now();
    let target = PathBuf::from(target_arg).expand_home();
    let (triage, ws) = crate::commands::run_triage(&target, false);
    let (unpack, _) = crate::commands::run_unpack(&ws.display().to_string(), "auto");
    let (index, _) = crate::commands::run_index(&ws.display().to_string(), None, true, 64.0);
    let contract = build_contract(&ws);
    let project = ws.join("project");
    let src_dir = project.join("src");
    let _ = fs::create_dir_all(&src_dir);
    let _ = fs::write(project.join("contract.json"), serde_json::to_vec_pretty(&contract).unwrap_or_default());

    // One-command deterministic head start: function map, free byte-verified C, twin groups, work plan
    let (funcs, ap, twins, plan) = if autopilot {
        let f = run_funcs(&ws, true);
        let a = run_autopilot(&ws, None, None, 200);
        let t = run_twins(&ws, 8);
        let p = run_plan(&ws);
        let _ = fs::write(project.join("matches.json"), serde_json::to_vec_pretty(&a).unwrap_or_default());
        let _ = fs::write(project.join("twins.json"), serde_json::to_vec_pretty(&t).unwrap_or_default());
        let _ = fs::write(project.join("plan.json"), serde_json::to_vec_pretty(&p).unwrap_or_default());
        if let Some(arr) = a.get("matches").and_then(|v| v.as_array()) {
            for m in arr {
                if let (Some(name), Some(path)) = (m["name"].as_str(), m["file"].as_str()) {
                    if let Ok(c) = fs::read_to_string(path) {
                        let _ = fs::write(src_dir.join(format!("{}.c", name.replace('/', "_"))), c);
                    }
                }
            }
        }
        (f, a, t, p)
    } else {
        (Value::Null, Value::Null, Value::Null, run_plan(&ws))
    };
    let manifest = json!({
        "target": target.display().to_string(),
        "workspace": ws.display().to_string(),
        "project": project.display().to_string(),
        "arch": triage.get("arch"),
        "header": triage.get("header"),
        "recommended_module": triage.get("recommended_module"),
        "secondary_modules": triage.get("secondary_modules"),
        "index": index,
        "functions": funcs.get("functions"),
        "autopilot": {
            "matched": ap.get("matched"), "flag_permute_matches": ap.get("flag_permute_matches"),
            "twins_propagated": ap.get("twins_propagated"), "candidates_compiled": ap.get("candidates_compiled")
        },
        "twin_groups": twins.get("twin_groups"),
        "assets": contract.get("assets").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0),
        "endpoint_count": contract.get("endpoints").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0),
        "config_key_count": contract.get("config_keys").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0),
        "elapsed_ms": t0.elapsed().as_millis(),
        "next_steps": plan.get("next_steps")
    });
    let _ = fs::write(project.join("MANIFEST.json"), serde_json::to_vec_pretty(&manifest).unwrap_or_default());
    let total = json_ok(vec![
        ("workspace", json!(ws.display().to_string())),
        ("project", json!(project.display().to_string())),
        ("manifest", json!(project.join("MANIFEST.json").display().to_string())),
        ("contract", json!(project.join("contract.json").display().to_string())),
        ("sha256", triage.get("sha256").cloned().unwrap_or(Value::Null)),
        ("size", triage.get("size").cloned().unwrap_or(Value::Null)),
        ("kind", triage.get("kind").cloned().unwrap_or(Value::Null)),
        ("recommended_module", triage.get("recommended_module").cloned().unwrap_or(Value::Null)),
        ("secondary_modules", triage.get("secondary_modules").cloned().unwrap_or(json!([]))),
        ("arch", triage.get("arch").cloned().unwrap_or(Value::Null)),
        ("header", triage.get("header").cloned().unwrap_or(Value::Null)),
        ("signature_matches", triage.get("signature_matches").cloned().unwrap_or(json!([]))),
        ("markers", triage.get("markers").cloned().unwrap_or(json!([]))),
        ("unpack", json!({"files": unpack.get("extracted_files"), "sourcemaps": unpack.get("sourcemap_files_recovered"),
            "errors": unpack.get("errors")})),
        ("index", json!({"artifacts": index.get("artifacts"), "symbols": index.get("symbols"),
            "edges": index.get("edges"), "strings": index.get("strings")})),
        ("functions", funcs.get("functions").cloned().unwrap_or(Value::Null)),
        ("autopilot_matched", ap.get("matched").cloned().unwrap_or(Value::Null)),
        ("flag_permute_matches", ap.get("flag_permute_matches").cloned().unwrap_or(Value::Null)),
        ("twins_propagated", ap.get("twins_propagated").cloned().unwrap_or(Value::Null)),
        ("twin_groups", twins.get("twin_groups").cloned().unwrap_or(Value::Null)),
        ("platform", contract.get("platform").cloned().unwrap_or(Value::Null)),
        ("endpoints", contract.get("endpoints").cloned().unwrap_or(json!([]))),
        ("ipc", contract.get("ipc").cloned().unwrap_or(json!([]))),
        ("config_keys", contract.get("config_keys").cloned().unwrap_or(json!([]))),
        ("exports", contract.get("exports").cloned().unwrap_or(json!([]))),
        ("asset_count", json!(contract.get("assets").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0))),
        ("elapsed_ms", json!(t0.elapsed().as_millis())),
    ]);
    emit(total, Some(&ws), "analyze", max_bytes, 0, Some("exports"));
}

fn run_capture(cmd: &[String]) -> (i32, String, String) {
    if cmd.is_empty() { return (-1, String::new(), "empty command".into()); }
    match Command::new(&cmd[0]).args(&cmd[1..]).output() {
        Ok(o) => (o.status.code().unwrap_or(-1),
                  String::from_utf8_lossy(&o.stdout).chars().take(200000).collect(),
                  String::from_utf8_lossy(&o.stderr).chars().take(20000).collect()),
        Err(e) => (-1, String::new(), e.to_string()),
    }
}

pub fn cmd_baseline(ws_arg: &str, name: &str, cmd: &[String], max_bytes: usize) {
    let ws = resolve_ws(ws_arg).unwrap_or_else(|e| fail(&e, None, "baseline"));
    let conn = open_db(&ws, false).unwrap_or_else(|e| fail(&e, Some(&ws), "baseline"));
    let (code, stdout, stderr) = run_capture(cmd);
    let digest = sha256_bytes(stdout.as_bytes());
    let _ = conn.execute(
        "INSERT OR REPLACE INTO baselines(name,cmd,stdout_sha256,exit_code,stdout,stderr,created_at) VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![name, serde_json::to_string(cmd).unwrap_or_default(), digest, code, stdout.chars().take(65536).collect::<String>(), stderr.chars().take(8192).collect::<String>(), utc_now()]);
    let _ = conn.execute_batch("COMMIT");
    drop(conn);
    emit(json_ok(vec![("workspace", json!(ws.display().to_string())), ("name", json!(name)),
        ("exit_code", json!(code)), ("stdout_sha256", json!(digest)), ("stdout_bytes", json!(stdout.len()))]),
        Some(&ws), "baseline", max_bytes, 0, None);
}

pub fn cmd_check(ws_arg: &str, name: &str, cmd: &[String], max_bytes: usize) {
    let ws = resolve_ws(ws_arg).unwrap_or_else(|e| fail(&e, None, "check"));
    let conn = open_db(&ws, true).unwrap_or_else(|e| fail(&e, Some(&ws), "check"));
    let Ok(base) = conn.query_row("SELECT cmd,stdout_sha256,exit_code,stdout FROM baselines WHERE name=?1", params![name],
        |r| Ok((r.get::<_,String>(0)?, r.get::<_,String>(1)?, r.get::<_,i32>(2)?, r.get::<_,String>(3)?))) else {
        fail(&format!("Baseline '{}' not found; run baseline first", name), Some(&ws), "check")
    };
    drop(conn);
    let effective = if cmd.is_empty() { serde_json::from_str::<Vec<String>>(&base.0).unwrap_or_default() } else { cmd.to_vec() };
    let (code, stdout, stderr) = run_capture(&effective);
    let digest = sha256_bytes(stdout.as_bytes());
    let mut diffs = Vec::new();
    if code != base.2 { diffs.push(json!({"field":"exit_code","expected":base.2,"actual":code})); }
    if digest != base.1 { diffs.push(json!({"field":"stdout_sha256","expected":base.1,"actual":digest})); }
    let first_diff = base.3.lines().zip(stdout.lines()).position(|(a, b)| a != b);
    if let Some(line) = first_diff {
        diffs.push(json!({"field":"first_diff_line","line":line+1,
            "expected":base.3.lines().nth(line).unwrap_or("").chars().take(200).collect::<String>(),
            "actual":stdout.lines().nth(line).unwrap_or("").chars().take(200).collect::<String>()}));
    }
    emit(json_ok(vec![("workspace", json!(ws.display().to_string())), ("name", json!(name)),
        ("match", json!(diffs.is_empty())), ("exit_code", json!(code)),
        ("stdout_sha256", json!(digest)), ("differences", json!(diffs)),
        ("stderr", json!(stderr.chars().take(500).collect::<String>()))]),
        Some(&ws), "check", max_bytes, 0, Some("differences"));
}

pub fn cmd_hook(ws_arg: &str, target: Option<&str>, trace: Option<&str>, script: Option<&str>, max_bytes: usize) {
    let ws = resolve_ws(ws_arg).unwrap_or_else(|e| fail(&e, None, "hook"));
    let conn = open_db(&ws, false).unwrap_or_else(|e| fail(&e, Some(&ws), "hook"));
    let default_target = get_meta(&conn, "target_path").unwrap_or_default();
    drop(conn);
    let tgt = target.unwrap_or(&default_target);
    if !Path::new(tgt).is_file() { fail("Hook requires a single executable file (--target <bin>)", Some(&ws), "hook"); }
    let hooks = ws.join("hooks");
    let _ = fs::create_dir_all(&hooks);
    let js: String = if let Some(p) = script {
        fs::read_to_string(PathBuf::from(p).expand_home()).unwrap_or_else(|e| fail(&e, Some(&ws), "hook"))
    } else if let Some(sym) = trace {
        format!("Interceptor.attach(Module.findExportByName(null, {:?}), {{\n  onEnter(args) {{ console.log('CALL {} ' + args.slice(0,6).map(String).join(' ')); }},\n  onLeave(retval) {{ console.log('RET {} ' + retval); }}\n}});\n", sym, sym, sym)
    } else {
        fail("Provide --trace <symbol> or --script <file.js>", Some(&ws), "hook")
    };
    let js_path = hooks.join("hook.js");
    let _ = fs::write(&js_path, &js);
    if which("frida").is_none() {
        emit(json_ok(vec![("workspace", json!(ws.display().to_string())), ("script", json!(js_path.display().to_string())),
            ("frida_available", json!(false)), ("hint", json!("pip install frida-tools; run frida -f <target> -l <script> --no-pause"))]),
            Some(&ws), "hook", max_bytes, 0, None);
        return;
    }
    let frida_args = ["-f", tgt, "-l", js_path.to_str().unwrap_or(""), "--no-pause"];
    let res = if which("timeout").is_some() {
        let mut c = Command::new("timeout");
        c.arg("15s").arg("frida").args(frida_args);
        c.output()
    } else {
        Command::new("frida").args(frida_args).output()
    };
    match res {
        Ok(o) => emit(json_ok(vec![("workspace", json!(ws.display().to_string())),
            ("script", json!(js_path.display().to_string())), ("frida_available", json!(true)),
            ("exit_code", json!(o.status.code().unwrap_or(-1))),
            ("stdout", json!(String::from_utf8_lossy(&o.stdout).chars().take(4000).collect::<String>())),
            ("stderr", json!(String::from_utf8_lossy(&o.stderr).chars().take(1000).collect::<String>()))]),
            Some(&ws), "hook", max_bytes, 0, None),
        Err(e) => fail(&e, Some(&ws), "hook"),
    }
}

pub fn cmd_patch(ws_arg: &str, file: &str, offset_spec: &str, hexdata: &str, max_bytes: usize) {
    let ws = resolve_ws(ws_arg).unwrap_or_else(|e| fail(&e, None, "patch"));
    let Some(fp) = crate::commands::resolve_ws_file(&ws, file) else {
        fail("File not inside workspace", Some(&ws), "patch")
    };
    let Ok(bytes) = hex::decode(hexdata.replace(' ', "")) else { fail("Invalid hex bytes", Some(&ws), "patch") };
    let before = fs::read(&fp).unwrap_or_default();
    let offset = if let Some(pat) = offset_spec.strip_prefix("find:") {
        let Ok(needle) = hex::decode(pat.replace(' ', "")) else { fail("Invalid find hex", Some(&ws), "patch") };
        match before.windows(needle.len()).position(|w| w == needle.as_slice()) {
            Some(i) => i as u64,
            None => fail("Pattern not found for patch", Some(&ws), "patch"),
        }
    } else if let Some(h) = offset_spec.strip_prefix("0x") {
        u64::from_str_radix(h, 16).unwrap_or_else(|_| fail("Invalid hex offset", Some(&ws), "patch"))
    } else {
        offset_spec.parse::<u64>().unwrap_or_else(|_| fail("Invalid offset", Some(&ws), "patch"))
    };
    let backup = ws.join("backup").join(fp.strip_prefix(&ws).unwrap_or(&fp));
    if let Some(p) = backup.parent() { let _ = fs::create_dir_all(p); }
    if !backup.exists() { let _ = fs::copy(&fp, &backup); }
    let mut patched = before.clone();
    let end = offset.saturating_add(bytes.len() as u64);
    if end > patched.len() as u64 { fail("Patch exceeds file length", Some(&ws), "patch"); }
    let old = patched[offset as usize..end as usize].to_vec();
    patched[offset as usize..end as usize].copy_from_slice(&bytes);
    let mut f = fs::File::create(&fp).unwrap_or_else(|e| fail(&e, Some(&ws), "patch"));
    let _ = f.write_all(&patched);
    emit(json_ok(vec![("file", json!(fp.strip_prefix(&ws).unwrap_or(&fp).display().to_string())),
        ("offset", json!(offset)), ("old_hex", json!(hex::encode(old))), ("new_hex", json!(hex::encode(&bytes))),
        ("backup", json!(backup.display().to_string())),
        ("sha256_before", json!(sha256_bytes(&before))), ("sha256_after", json!(sha256_bytes(&patched)))]),
        Some(&ws), "patch", max_bytes, 0, None);
}

pub fn cmd_solve(ws_arg: &str, target: &str, find: &str, avoid: Option<&str>, max_bytes: usize) {
    let ws = resolve_ws(ws_arg).unwrap_or_else(|e| fail(&e, None, "solve"));
    let tgt = PathBuf::from(target).expand_home();
    if !tgt.exists() { fail("Target not found", Some(&ws), "solve"); }
    let find_expr = if find.starts_with("0x") { find.to_string() } else { format!("0x{}", find) };
    let avoid_expr = avoid.map(|a| if a.starts_with("0x") { a.to_string() } else { format!("0x{}", a) });
    let dir = ws.join("solve");
    let _ = fs::create_dir_all(&dir);
    let py = dir.join("angr_solve.py");
    let script = format!(r#"import angr, sys, json
p = angr.Project({:?}, auto_load_libs=False)
st = p.factory.entry_state()
sim = p.factory.simgr(st)
find = int({:?}, 0)
avoid = int({:?}, 0) if {:?} else None
sim.explore(find=find, avoid=avoid)
if sim.found:
    s = sim.found[0]
    print(json.dumps({{"ok": True, "input_hex": s.posix.dumps(0).hex(), "input_ascii": s.posix.dumps(0).decode("latin1")}}))
else:
    print(json.dumps({{"ok": False, "error": "No satisfying path found"}}))
"#, tgt.display().to_string(), find_expr, avoid_expr.as_deref().unwrap_or_default(), avoid_expr.is_some());
    let _ = fs::write(&py, script);
    let has_angr = Command::new("python3").args(["-c", "import angr"]).output().map(|o| o.status.success()).unwrap_or(false);
    if !has_angr {
        emit(json_ok(vec![("workspace", json!(ws.display().to_string())), ("script", json!(py.display().to_string())),
            ("angr_available", json!(false)), ("hint", json!("pip install angr"))]),
            Some(&ws), "solve", max_bytes, 0, None);
        return;
    }
    let res = Command::new("python3").arg(&py).output();
    match res {
        Ok(o) => {
            let out = String::from_utf8_lossy(&o.stdout).trim().to_string();
            let parsed = serde_json::from_str::<Value>(&out).unwrap_or_else(|_| json!({"ok":false,"error":out}));
            emit(parsed, Some(&ws), "solve", max_bytes, 0, None);
        }
        Err(e) => fail(&e, Some(&ws), "solve"),
    }
}

pub fn cmd_plan(ws_arg: &str, max_bytes: usize) {
    let ws = resolve_ws(ws_arg).unwrap_or_else(|e| fail(&e, None, "plan"));
    let v = run_plan(&ws);
    emit(v, Some(&ws), "plan", max_bytes, 0, Some("prioritized_targets"));
}

pub fn run_plan(ws: &Path) -> Value {
    let conn = open_db(&ws, true).unwrap_or_else(|e| fail(&e, Some(&ws), "plan"));
    let mut degree: HashMap<String, i64> = HashMap::new();
    if let Ok(mut st) = conn.prepare("SELECT src_sym,dst_sym FROM edges") {
        for row in st.query_map([], |r| Ok((r.get::<_,String>(0)?, r.get::<_,String>(1)?))).unwrap().flatten() {
            *degree.entry(row.0).or_insert(0) += 2;
            *degree.entry(row.1).or_insert(0) += 3;
        }
    }
    let mut targets: Vec<Value> = Vec::new();
    if let Ok(mut st) = conn.prepare("SELECT artifact,name,stem,addr,size,kind FROM symbols LIMIT 100000") {
        for row in st.query_map([], sym_row).unwrap().flatten() {
            let name = row["name"].as_str().unwrap_or("");
            let kind = row["kind"].as_str().unwrap_or("");
            let mut score = *degree.get(name).unwrap_or(&0);
            if matches!(kind, "native_export" | "pe_export" | "wasm_export" | "ghidra_func" | "export" | "ipc" | "route") { score += 10; }
            if name == "main" || name.starts_with("main.") || name == "start" || name == "_start" { score += 30; }
            if row["addr"].as_str().unwrap_or("").is_empty() { score -= 2; }
            let sib_count: i64 = conn.query_row("SELECT COUNT()-1 FROM symbols WHERE stem=?1", params![row["stem"].as_str().unwrap_or("")], |r| r.get(0)).unwrap_or(0);
            if sib_count > 0 { score += 5; }
            targets.push(json!({
                "name": name, "kind": kind, "addr": row["addr"], "artifact": row["artifact"],
                "score": score, "sibling_variants": sib_count.max(0),
                "next_cmd": format!("decompile {} {}", ws.display(), name),
            }));
        }
    }
    targets.sort_by(|a, b| b["score"].as_i64().unwrap_or(0).cmp(&a["score"].as_i64().unwrap_or(0)));
    targets.truncate(60);
    let mut claims: Vec<Value> = Vec::new();
    if let Ok(mut st) = conn.prepare("SELECT status,claim,evidence FROM claims ORDER BY id") {
        for row in st.query_map([], |r| Ok(json!({"status":r.get::<_,String>(0)?,"claim":r.get::<_,String>(1)?,
            "evidence":r.get::<_,Option<String>>(2)?}))).unwrap().flatten() { claims.push(row); }
    }
    let unknown_count = claims.iter().filter(|c| c["status"] == "unknown").count();
    drop(conn);
    let next_steps = vec![
        format!("cat {}/contract.json", ws.display()),
        format!("deconstruct query {} <stem> -- verify versioned variants", ws.display()),
        format!("deconstruct baseline {} verify -- <original_command>", ws.display()),
    ];
    let full = json_ok(vec![
        ("workspace", json!(ws.display().to_string())),
        ("prioritized_targets", json!(targets)),
        ("claims", json!(claims)),
        ("unknowns_open", json!(unknown_count)),
        ("next_steps", json!(next_steps)),
    ]);
    let _ = fs::write(ws.join("plan.json"), serde_json::to_vec_pretty(&full).unwrap_or_default());
    full
}

fn build_api_spec(ws: &Path, url: &str) -> Value {
    let conn = open_db(ws, true).unwrap_or_else(|e| fail(&e, Some(ws), "website"));
    let call_patterns: Vec<(&str, regex::Regex)> = vec![
        ("GET", regex::Regex::new(r#"(?i)fetch\s*\(\s*['"`]([^'"`]+)['"`]"#).unwrap()),
        ("POST", regex::Regex::new(r#"(?i)axios\.(?:post|put|patch|delete)\s*\(\s*['"`]([^'"`]+)['"`]"#).unwrap()),
        ("GET", regex::Regex::new(r#"(?i)(?:EventSource|axios\.get)\s*\(\s*['"`]([^'"`]+)['"`]"#).unwrap()),
        ("WS", regex::Regex::new(r#"(?i)WebSocket\s*\(\s*['"`]([^'"`]+)['"`]"#).unwrap()),
        ("METHOD", regex::Regex::new(r#"(?i)['"`](GET|POST|PUT|PATCH|DELETE)['"`][^;\n]{0,120}?['"`](/[^'"`]+|https?://[^'"`]+)['"`]"#).unwrap()),
    ];
    let url_rx = regex::Regex::new(r"(?i)(?:https?://|wss?://)[A-Za-z0-9.~:/?#\[\]@!&'()*+,;=%-]{4,220}").unwrap();
    let gql_rx = regex::Regex::new(r"(?i)\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]{1,80})").unwrap();
    let auth_rx = regex::Regex::new(r"(?i)(Bearer\s+[A-Za-z0-9._-]+|Authorization|X-API-Key|api[_-]?key|access[_-]?token|session[_-]?token|client[_-]?secret)").unwrap();
    let mut calls: Vec<Value> = Vec::new();
    let mut urls: Vec<Value> = Vec::new();
    let mut gql: Vec<Value> = Vec::new();
    let mut auth: Vec<Value> = Vec::new();
    let mut streaming = false;
    let mut seen_calls = HashSet::new();
    let mut seen_urls = HashSet::new();
    if let Ok(mut st) = conn.prepare("SELECT artifact,loc,text FROM strings_fts LIMIT 200000") {
        for row in st.query_map([], str_row).unwrap().flatten() {
            let text = row["text"].as_str().unwrap_or("");
            let ev = format!("{}:{}", row["artifact"].as_str().unwrap_or(""), row["loc"].as_str().unwrap_or(""));
            if text.contains("text/event-stream") || text.contains("data: ") || text.contains("EventSource") {
                streaming = true;
            }
            for m in url_rx.find_iter(text) {
                let v = m.as_str().trim_end_matches(['\\', '"', '\'', ',', ';']);
                if seen_urls.insert(v.to_string()) && urls.len() < 120 {
                    urls.push(json!({"url": v, "evidence": ev}));
                }
            }
            for (default_method, rx) in &call_patterns {
                for m in rx.captures_iter(text) {
                    let (method, path) = if *default_method == "METHOD" {
                        (m.get(1).map(|x| x.as_str().to_uppercase()).unwrap_or_else(|| "GET".into()),
                         m.get(2).map(|x| x.as_str()).unwrap_or(""))
                    } else {
                        ((*default_method).to_string(), m.get(1).map(|x| x.as_str()).unwrap_or(""))
                    };
                    let key = format!("{} {}", method, path);
                    if seen_calls.insert(key.clone()) && calls.len() < 120 {
                        calls.push(json!({"method": method, "path": path, "evidence": ev}));
                    }
                }
            }
            for m in gql_rx.captures_iter(text) {
                let item = format!("{} {}", &m[1], &m[2]);
                if gql.len() < 60 && !gql.iter().any(|x| x["operation"] == item) {
                    gql.push(json!({"operation": item, "evidence": ev}));
                }
            }
            for m in auth_rx.find_iter(text) {
                let v = m.as_str();
                if auth.len() < 60 && !auth.iter().any(|x| x["hint"] == v) {
                    auth.push(json!({"hint": v, "evidence": ev}));
                }
            }
        }
    }
    drop(conn);
    json!({
        "url": url, "api_calls": calls, "urls": urls, "graphql": gql,
        "auth_hints": auth, "streaming": streaming,
        "next_steps": [
            "Verify endpoint auth and request/response schemas with a live HTTP client or Browser MCP",
            "Use deconstruct baseline/check to compare a reimplementation's wire output"
        ]
    })
}

pub fn cmd_website(url: &str, max_bytes: usize) {
    if !url.starts_with("http://") && !url.starts_with("https://") {
        fail("website requires an http:// or https:// URL", None, "website");
    }
    if which("curl").is_none() { fail("curl not found on PATH", None, "website"); }
    let ws = cache_root().join(&sha256_bytes(url.as_bytes())[..16]);
    let site = ws.join("extracted").join("site");
    let _ = fs::create_dir_all(&site);
    let _ = fs::create_dir_all(ws.join("spill"));
    let fetch = |u: &str, dest: &Path| -> bool {
        Command::new("curl").args(["-fsSL", "--max-time", "20", "--compressed", "-o"])
            .arg(dest).arg(u).output().map(|o| o.status.success()).unwrap_or(false)
    };
    let html_dest = site.join("index.html");
    if !fetch(url, &html_dest) { fail(&format!("Failed to fetch {}", url), Some(&ws), "website"); }
    let html = fs::read_to_string(&html_dest).unwrap_or_default();
    let mut fetched = vec![url.to_string()];
    let rx = regex::Regex::new(r#"(?:src|href)\s*=\s*["']([^"']+\.(?:js|mjs|json|css|map|wasm)(?:\?[^"']*)?)["']"#).unwrap();
    let mut seen = HashSet::new();
    for cap in rx.captures_iter(&html) {
        if fetched.len() >= 25 { break; }
        let raw = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        let Ok(base_url) = url::Url::parse(url) else { break };
        let Ok(resolved) = base_url.join(raw) else { continue };
        let u = resolved.to_string();
        if !seen.insert(u.clone()) { continue; }
        let name = resolved.path().trim_start_matches('/').replace("..", "__").replace('/', "_");
        if name.is_empty() { continue; }
        let dest = site.join(&name);
        if fetch(&u, &dest) { fetched.push(u); }
    }
    let inline_rx = regex::Regex::new(r"(?is)<script\b[^>]*>(.*?)</script>").unwrap();
    let inline: String = inline_rx.captures_iter(&html)
        .filter_map(|c| c.get(1).map(|m| m.as_str()))
        .collect::<Vec<_>>().join("\n;\n");
    if !inline.trim().is_empty() { let _ = fs::write(site.join("inline.js"), inline); }
    let conn = open_db(&ws, false).unwrap_or_else(|e| fail(e, Some(&ws), "website"));
    set_meta(&conn, "source_path", url);
    set_meta(&conn, "target_path", &site.display().to_string());
    set_meta(&conn, "target_name", "website");
    set_meta(&conn, "kind", "bundle.web");
    set_meta(&conn, "recommended_module", "modules/web.md");
    let _ = conn.execute_batch("COMMIT");
    drop(conn);
    let (idx, _) = crate::commands::run_index(&ws.display().to_string(), None, true, 32.0);
    let contract = build_contract(&ws);
    let api_spec = build_api_spec(&ws, url);
    let proj = ws.join("project");
    let _ = fs::create_dir_all(&proj);
    let _ = fs::write(proj.join("api_spec.json"), serde_json::to_vec_pretty(&api_spec).unwrap_or_default());
    emit(json_ok(vec![
        ("workspace", json!(ws.display().to_string())),
        ("url", json!(url)),
        ("fetched", json!(fetched)),
        ("index", idx),
        ("endpoints", contract.get("endpoints").cloned().unwrap_or(json!([]))),
        ("config_keys", contract.get("config_keys").cloned().unwrap_or(json!([]))),
        ("api_spec", json!(proj.join("api_spec.json").display().to_string())),
        ("api_calls", api_spec.get("api_calls").cloned().unwrap_or(json!([]))),
        ("auth_hints", api_spec.get("auth_hints").cloned().unwrap_or(json!([]))),
        ("streaming", api_spec.get("streaming").cloned().unwrap_or(Value::Bool(false))),
        ("contract_path", json!(ws.join("contract.json").display().to_string())),
    ]), Some(&ws), "website", max_bytes, 0, Some("fetched"));
}

pub fn cmd_hex(ws_arg: &str, file: &str, offset: u64, length: usize, max_bytes: usize) {
    let ws = resolve_ws(ws_arg).unwrap_or_else(|e| fail(&e, None, "hex"));
    let Some(fp) = crate::commands::resolve_ws_file(&ws, file) else {
        fail("File not inside workspace", Some(&ws), "hex")
    };
    let data = fs::read(&fp).unwrap_or_default();
    let start = (offset as usize).min(data.len());
    let end = (start.saturating_add(length.min(8192))).min(data.len());
    let mut out = String::new();
    for (i, chunk) in data[start..end].chunks(16).enumerate() {
        let addr = start + i * 16;
        let hex: String = chunk.iter().map(|b| format!("{:02x} ", b)).collect::<Vec<_>>().join("");
        let ascii: String = chunk.iter().map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' }).collect();
        out.push_str(&format!("{:08x}: {:<48} |{}|\n", addr, hex, ascii));
    }
    emit(json_ok(vec![("file", json!(fp.strip_prefix(&ws).unwrap_or(&fp).display().to_string())),
        ("offset", json!(start)), ("length", json!(end - start)), ("total_size", json!(data.len())),
        ("dump", json!(out))]), Some(&ws), "hex", max_bytes, 0, None);
}

pub fn cmd_bytes(ws_arg: &str, pattern: &str, max_bytes: usize) {
    let ws = resolve_ws(ws_arg).unwrap_or_else(|e| fail(&e, None, "bytes"));
    let clean: String = pattern.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.len() % 2 != 0 || clean.len() < 2 || clean.len() > 4096 {
        fail("Pattern must be an even-length hex string (use ?? for wildcards)", Some(&ws), "bytes");
    }
    let mut mask: Vec<Option<u8>> = Vec::new();
    for pair in clean.as_bytes().chunks(2) {
        if pair == b"??" { mask.push(None); }
        else {
            let s = std::str::from_utf8(pair).unwrap_or("");
            let Some(v) = u8::from_str_radix(s, 16).ok() else { fail("Invalid hex pattern", Some(&ws), "bytes") };
            mask.push(Some(v));
        }
    }
    if mask.iter().all(|m| m.is_none()) { fail("Pattern has no concrete bytes", Some(&ws), "bytes"); }
    let mut hits = Vec::new();
    for fp in crate::commands::walk_files(&ws) {
        if hits.len() >= 200 { break; }
        let Ok(data) = fs::read(&fp) else { continue };
        if data.len() < mask.len() { continue; }
        for off in 0..=(data.len() - mask.len()) {
            let ok = mask.iter().enumerate().all(|(i, m)| match m { None => true, Some(v) => data[off + i] == *v });
            if ok {
                hits.push(json!({"file": fp.strip_prefix(&ws).unwrap_or(&fp).display().to_string(),
                    "offset": off, "hex": hex::encode(&data[off..off + mask.len()])}));
                if hits.len() >= 200 { break; }
            }
        }
    }
    emit(json_ok(vec![("pattern", json!(clean)), ("hit_count", json!(hits.len())), ("hits", json!(hits))]),
        Some(&ws), "bytes", max_bytes, 0, Some("hits"));
}

pub fn cmd_match(ws_arg: &str, a: &str, b: &str, max_bytes: usize) {
    let ws = resolve_ws(ws_arg).unwrap_or_else(|e| fail(&e, None, "match"));
    let fa = crate::commands::resolve_ws_file(&ws, a).unwrap_or_else(|| fail(&format!("File not inside workspace: {}", a), Some(&ws), "match"));
    let fb = crate::commands::resolve_ws_file(&ws, b).unwrap_or_else(|| fail(&format!("File not inside workspace: {}", b), Some(&ws), "match"));
    let da = fs::read(&fa).unwrap_or_default();
    let db = fs::read(&fb).unwrap_or_default();
    let n = da.len().min(db.len());
    let mut first_diff: Option<usize> = None;
    let mut mismatches = 0usize;
    for i in 0..n {
        if da[i] != db[i] {
            if first_diff.is_none() { first_diff = Some(i); }
            mismatches += 1;
        }
    }
    let common_prefix = first_diff.unwrap_or(n);
    let sim = if da.len().max(db.len()) == 0 { 100.0 } else {
        100.0 * (1.0 - (mismatches + da.len().abs_diff(db.len())) as f64 / da.len().max(db.len()) as f64)
    };
    emit(json_ok(vec![
        ("a", json!(fa.display().to_string())), ("b", json!(fb.display().to_string())),
        ("match", json!(da == db)), ("len_a", json!(da.len())), ("len_b", json!(db.len())),
        ("first_diff", json!(first_diff)), ("common_prefix_bytes", json!(common_prefix)),
        ("mismatch_bytes", json!(mismatches)), ("similarity_pct", json!((sim * 100.0).round() / 100.0)),
        ("sha256_a", json!(sha256_bytes(&da))), ("sha256_b", json!(sha256_bytes(&db))),
    ]), Some(&ws), "match", max_bytes, 0, None);
}

pub fn cmd_brute(ws_arg: &str, target: &str, list: Option<&str>, range: Option<&str>,
                 max: usize, template: &[String], max_bytes: usize) {
    let ws = resolve_ws(ws_arg).unwrap_or_else(|e| fail(&e, None, "brute"));
    if template.is_empty() { fail("Provide a command template after -- with {guess}", Some(&ws), "brute"); }
    let target_bytes: Vec<u8> = if target.len() % 2 == 0 && target.chars().all(|c| c.is_ascii_hexdigit()) {
        hex::decode(target).unwrap_or_else(|_| target.as_bytes().to_vec())
    } else { target.as_bytes().to_vec() };
    let mut guesses: Vec<String> = Vec::new();
    if let Some(p) = list {
        if let Ok(text) = fs::read_to_string(PathBuf::from(p).expand_home()) {
            for line in text.lines() { if !line.trim().is_empty() { guesses.push(line.trim().to_string()); } }
        }
    }
    if guesses.is_empty() {
        let (lo, hi) = if let Some(r) = range {
            let parts: Vec<&str> = r.split(':').collect();
            (parts[0].parse::<u64>().unwrap_or(0), parts.get(1).and_then(|s| s.parse::<u64>().ok()).unwrap_or(255))
        } else { (0, 255) };
        for v in lo..=hi { guesses.push(format!("{:02x}", v)); }
    }
    let cap = max.min(65536);
    let mut best_prefix = 0usize;
    let mut best_guess: Option<String> = None;
    let mut found: Option<String> = None;
    let mut attempts = 0usize;
    for guess in guesses.into_iter().take(cap) {
        let args: Vec<String> = template.iter().map(|a| a.replace("{guess}", &guess)).collect();
        let res = if which("timeout").is_some() {
            let mut c = Command::new("timeout");
            c.arg("5s").args(&args);
            c.output()
        } else { Command::new(&args[0]).args(&args[1..]).output() };
        let out = res.map(|o| o.stdout).unwrap_or_default();
        attempts += 1;
        let prefix = out.iter().zip(target_bytes.iter()).take_while(|(a, b)| a == b).count();
        if out == target_bytes { found = Some(guess.clone()); best_guess = Some(guess); best_prefix = target_bytes.len(); break; }
        if prefix > best_prefix { best_prefix = prefix; best_guess = Some(guess); }
    }
    emit(json_ok(vec![("workspace", json!(ws.display().to_string())), ("found", json!(found.is_some())),
        ("guess", json!(best_guess)), ("attempts", json!(attempts)),
        ("best_common_prefix_bytes", json!(best_prefix)), ("target_bytes", json!(target_bytes.len()))]),
        Some(&ws), "brute", max_bytes, 0, None);
}

fn vaddr_to_offset(data: &[u8], vaddr: u64) -> Option<usize> {
    if let Ok(elf) = Elf::parse(data) {
        for ph in &elf.program_headers {
            if ph.p_type == goblin::elf::program_header::PT_LOAD && vaddr >= ph.p_vaddr {
                let off = ph.p_offset + (vaddr - ph.p_vaddr);
                if (off as usize) < data.len() { return Some(off as usize); }
            }
        }
        for sh in &elf.section_headers {
            if sh.sh_addr != 0 && vaddr >= sh.sh_addr {
                let off = sh.sh_offset + (vaddr - sh.sh_addr);
                if (off as usize) < data.len() { return Some(off as usize); }
            }
        }
        return None;
    }
    let v = vaddr as usize;
    if v < data.len() { Some(v) } else { None }
}

fn elf_text_bytes(data: &[u8]) -> Option<Vec<u8>> {
    let elf = Elf::parse(data).ok()?;
    let sh = elf.section_headers.iter().find(|s| {
        elf.shdr_strtab.get_at(s.sh_name) == Some(".text")
    })?;
    let start = sh.sh_offset as usize;
    let end = start.checked_add(sh.sh_size as usize)?;
    data.get(start..end).map(|s| s.to_vec())
}

fn compile_candidate(compiler: &str, flags: &[&str], src: &str, dir: &Path, idx: usize) -> Option<Vec<u8>> {
    let cfile = dir.join(format!("cand_{}.c", idx));
    let ofile = dir.join(format!("cand_{}.o", idx));
    fs::write(&cfile, src).ok()?;
    let mut cmd = Command::new(compiler);
    cmd.args(flags).arg("-c").arg(&cfile).arg("-o").arg(&ofile);
    let res = cmd.output().ok()?;
    if !res.status.success() { return None; }
    let obj = fs::read(&ofile).ok()?;
    let _ = fs::remove_file(&cfile);
    let _ = fs::remove_file(&ofile);
    elf_text_bytes(&obj)
}

fn autopilot_candidates() -> Vec<(String, String)> {
    let sigs = [
        ("int f(void)", ""),
        ("int f(int a)", "int a"),
        ("int f(int a, int b)", "int a, int b"),
        ("int f(int b, int a)", "int b, int a"),
    ];
    let bodies = [
        "return 0;", "return 1;", "return -1;", "return 2;", "return 16;",
        "return 100;", "return 255;", "return 1024;", "return a;", "return b;",
        "return a + b;", "return a - b;", "return a * b;", "return a & b;",
        "return a | b;", "return a ^ b;", "return a << 1;", "return a >> 1;",
        "return a + 1;", "return a - 1;", "return -a;", "return ~a;",
        "return !a;", "return a == b;", "return a != b;", "return a < b;",
        "return a > b;", "return a <= b;", "return a >= b;", "return (a + b) * 2;",
    ];
    let mut out = Vec::new();
    for (sig, params) in sigs {
        let has_a = params.contains("int a");
        let has_b = params.contains("int b");
        let usable: Vec<&str> = bodies.iter().copied()
            .filter(|b| (!b.contains('a') || has_a) && (!b.contains('b') || has_b))
            .collect();
        for body in usable {
            out.push((params.to_string(), format!("{} {{ {} }}\n", sig, body)));
        }
    }
    out
}

fn trivial_pattern(bytes: &[u8]) -> Option<String> {
    // x86-64 / x86 trivial leaf functions
    if bytes == [0xc3] { return Some("void f(void) {}\n".into()); }
    if bytes.len() == 3 && bytes[0] == 0x31 && bytes[1] == 0xc0 && bytes[2] == 0xc3 {
        return Some("int f(void) { return 0; }\n".into());
    }
    if bytes.len() == 6 && bytes[0] == 0xb8 && bytes[5] == 0xc3 {
        let imm = u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        return Some(format!("int f(void) {{ return {}; }}\n", imm as i32));
    }
    if bytes.len() == 5 && bytes[0] == 0x48 && bytes[1] == 0x83 && bytes[2] == 0xc4 && bytes[4] == 0xc3 {
        return Some("int f(void) { return 0; }\n".into());
    }
    // MIPS: jr $ra; nop
    if bytes == [0x03, 0xe0, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00] {
        return Some("void f(void) {}\n".into());
    }
    // PowerPC: blr
    if bytes == [0x4e, 0x80, 0x00, 0x20] {
        return Some("void f(void) {}\n".into());
    }
    None
}

pub fn cmd_autopilot(ws_arg: &str, compiler: Option<&str>, flags_csv: Option<&str>,
                     max_tries: usize, max_bytes: usize) {
    let ws = resolve_ws(ws_arg).unwrap_or_else(|e| fail(&e, None, "autopilot"));
    let v = run_autopilot(&ws, compiler, flags_csv, max_tries);
    emit(v, Some(&ws), "autopilot", max_bytes, 0, Some("matches"));
}

pub fn run_autopilot(ws: &Path, compiler: Option<&str>, flags_csv: Option<&str>,
                     max_tries: usize) -> Value {
    let conn = open_db(ws, false).unwrap_or_else(|e| fail(&e, Some(ws), "autopilot"));
    let target = PathBuf::from(get_meta(&conn, "target_path").unwrap_or_default());
    let arch = get_meta(&conn, "arch").unwrap_or_else(|| "{}".into());
    drop(conn);
    let bin = if target.is_file() { Some(target) } else {
        let conn = open_db(&ws, true).unwrap();
        let found: Option<String> = conn.query_row(
            "SELECT path FROM artifacts WHERE kind='native' ORDER BY size DESC LIMIT 1", [], |r| r.get(0)).ok();
        drop(conn);
        found.map(|p| ws.join(p))
    };
    let Some(bin) = bin.filter(|p| p.is_file()) else {
        return json_ok(vec![("workspace", json!(ws.display().to_string())),
            ("functions_scanned", json!(0)), ("candidates_compiled", json!(0)),
            ("matched", json!(0)), ("flag_permute_matches", json!(0)), ("twins_propagated", json!(0)),
            ("matches", json!([])), ("hint", json!("No native executable; skipped deterministic autopilot"))]);
    };
    let data = fs::read(&bin).unwrap_or_default();
    // Function map from funcs/Ghidra JSONL (with raw bytes) or indexed symbols
    let mut funcs: Vec<(String, u64, usize, Option<String>)> = Vec::new();
    let jsonl = ws.join("ghidra_export.jsonl");
    if jsonl.is_file() {
        if let Ok(text) = fs::read_to_string(&jsonl) {
            for line in text.lines() {
                if let Ok(v) = serde_json::from_str::<Value>(line) {
                    let name = v["name"].as_str().unwrap_or("").to_string();
                    let addr = v["addr"].as_str().and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok());
                    let size = v["size"].as_u64().unwrap_or(0) as usize;
                    let bytes_hex = v["bytes"].as_str().map(|s| s.to_string());
                    if let (Some(a), s) = (addr, size) { funcs.push((name, a, s, bytes_hex)); }
                }
            }
        }
    }
    if funcs.is_empty() {
        let conn = open_db(&ws, true).unwrap();
        if let Ok(mut st) = conn.prepare("SELECT name,addr,size FROM symbols WHERE addr LIKE '0x%' AND size > 0 LIMIT 10000") {
            for row in st.query_map([], |r| Ok((r.get::<_,String>(0)?, r.get::<_,String>(1)?, r.get::<_,i64>(2)?))).unwrap().flatten() {
                if let Ok(a) = u64::from_str_radix(row.1.trim_start_matches("0x"), 16) {
                    funcs.push((row.0, a, row.2 as usize, None));
                }
            }
        }
        drop(conn);
    }
    if funcs.is_empty() {
        fail("No function map: import Ghidra JSONL with 'index <ws> --import-jsonl <out.jsonl>' or index a binary with symbols", Some(&ws), "autopilot")
    }
    let cc = compiler
        .map(str::to_string)
        .or_else(|| ["gcc", "clang", "cc"].iter().find(|c| which(c).is_some()).map(|s| s.to_string()));
    let arch_val: Value = serde_json::from_str(&arch).unwrap_or(Value::Null);
    let bits = arch_val.get("bits").and_then(|v| v.as_u64()).unwrap_or(64);
    let cpu_name = arch_val.get("cpu").and_then(|v| v.as_str()).unwrap_or("");
    let arch_flags: Vec<String> = if cpu_name.starts_with("x86") {
        vec![if bits == 32 { "-m32" } else { "-m64" }.to_string()]
    } else { Vec::new() };
    let flag_sets: Vec<Vec<String>> = match flags_csv {
        Some(f) => f.split(';').filter(|s| !s.is_empty()).map(|s| {
            let mut v = arch_flags.clone();
            v.extend(s.split_whitespace().map(str::to_string));
            v
        }).collect(),
        None => vec![
            ["-O2", "-fno-asynchronous-unwind-tables", "-fno-stack-protector"],
            ["-Os", "-fno-asynchronous-unwind-tables", "-fno-stack-protector"],
        ].iter().map(|base| {
            let mut v = arch_flags.clone();
            v.extend(base.iter().map(|s| s.to_string()));
            v
        }).collect(),
    };
    let work = ws.join("autopilot");
    let tmp = work.join("tmp");
    let _ = fs::create_dir_all(&tmp);
    let mut candidates: HashMap<String, (String, String)> = HashMap::new();
    let mut cand_list: Vec<(Vec<u8>, String, String)> = Vec::new();
    let mut compiled = 0usize;
    let mut compile_failures = 0usize;
    let mut first_error = String::new();
    if let Some(ref cc) = cc {
        let budget = max_tries.min(400);
        'outer: for flags in &flag_sets {
            let flag_refs: Vec<&str> = flags.iter().map(|s| s.as_str()).collect();
            for (idx, (_params, src)) in autopilot_candidates().iter().enumerate() {
                if compiled >= budget { break 'outer; }
                if let Some(bytes) = compile_candidate(cc, &flag_refs, src, &tmp, idx) {
                    if bytes.len() <= 96 {
                        let key = hex::encode(&bytes);
                        if !candidates.contains_key(&key) {
                            candidates.insert(key, (src.clone(), flags.join(" ")));
                            cand_list.push((bytes, src.clone(), flags.join(" ")));
                        }
                    }
                    compiled += 1;
                } else {
                    compile_failures += 1;
                    if first_error.is_empty() { first_error = format!("{} {:?}: {}", cc, flags, src); }
                }
            }
        }
    }
    let mut small_funcs: Vec<(String, u64, Vec<u8>)> = Vec::new();
    for (name, addr, size, raw_hex) in &funcs {
        if *size == 0 || *size > 96 { continue; }
        let bytes_vec: Vec<u8> = if let Some(h) = raw_hex {
            hex::decode(h).unwrap_or_default()
        } else {
            let Some(off) = vaddr_to_offset(&data, *addr) else { continue };
            data.get(off..off.saturating_add(*size)).unwrap_or(&[]).to_vec()
        };
        if bytes_vec.len() != *size { continue; }
        small_funcs.push((name.clone(), *addr, bytes_vec));
    }
    let mut matches: Vec<Value> = Vec::new();
    let mut by_bytes: HashMap<String, Vec<(String, u64)>> = HashMap::new();
    let mut unmatched: Vec<(String, u64, Vec<u8>)> = Vec::new();
    for (name, addr, bytes) in &small_funcs {
        let key = hex::encode(bytes);
        by_bytes.entry(key.clone()).or_default().push((name.clone(), *addr));
        let hit = candidates.get(&key).map(|(src, flags)| (src.clone(), Some(flags.clone()), "compiler_byte_match"))
            .or_else(|| trivial_pattern(bytes).map(|src| (src, None, "trivial_pattern")));
        if let Some((src, flags, method)) = hit {
            let label = if name.is_empty() { format!("func_{:08x}", addr) } else { name.clone() };
            let fname = format!("{}.c", label.replace('/', "_"));
            let _ = fs::create_dir_all(&work);
            let _ = fs::write(work.join(&fname), src.replace("int f(", &format!("int {}(", label)));
            matches.push(json!({"name": label, "addr": format!("0x{:x}", addr), "size": bytes.len(),
                "method": method, "compiler": cc, "flags": flags, "file": work.join(&fname).display().to_string()}));
        } else {
            unmatched.push((name.clone(), *addr, bytes.clone()));
        }
    }
    // Chained deterministic near-miss sweep: closest C draft -> compiler flag permutations -> byte check
    let mut flag_matches = 0usize;
    if let Some(ref cc) = cc {
        let extra_flags: Vec<Vec<&str>> = vec![
            vec!["-O0", "-fno-asynchronous-unwind-tables", "-fno-stack-protector"],
            vec!["-O1", "-fno-asynchronous-unwind-tables", "-fno-stack-protector"],
            vec!["-O2", "-fno-asynchronous-unwind-tables"],
            vec!["-O2", "-fno-asynchronous-unwind-tables", "-fno-stack-protector", "-fomit-frame-pointer"],
            vec!["-O2", "-fno-asynchronous-unwind-tables", "-fno-stack-protector", "-fno-pic"],
            vec!["-O3", "-fno-asynchronous-unwind-tables", "-fno-stack-protector"],
            vec!["-Os", "-fno-asynchronous-unwind-tables"],
            vec!["-Os", "-fno-asynchronous-unwind-tables", "-fno-stack-protector", "-fomit-frame-pointer"],
        ];
        let mut src_cache: HashMap<(String, String), Option<Vec<u8>>> = HashMap::new();
        let mut still_unmatched: Vec<(String, u64, Vec<u8>)> = Vec::new();
        for (name, addr, bytes) in &unmatched {
            // Find the closest candidate by byte similarity (bounded by length difference)
            let mut best: Option<(usize, String, String)> = None;
            for (cb, src, fl) in &cand_list {
                if cb.len().abs_diff(bytes.len()) > 2 { continue; }
                let diff = cb.iter().zip(bytes.iter()).filter(|(a, b)| a != b).count() + cb.len().abs_diff(bytes.len());
                if best.as_ref().map(|(d, _, _)| diff < *d).unwrap_or(true) {
                    best = Some((diff, src.clone(), fl.clone()));
                }
            }
            let Some((diff, src, _)) = best else { still_unmatched.push((name.clone(), *addr, bytes.clone())); continue };
            if diff as f64 > bytes.len().max(1) as f64 * 0.5 {
                still_unmatched.push((name.clone(), *addr, bytes.clone()));
                continue;
            }
            let mut solved = false;
            for fl in &extra_flags {
                if compiled >= max_tries.min(600) { break; }
                let mut full_flags = arch_flags.clone();
                full_flags.extend(fl.iter().map(|s| s.to_string()));
                let full_refs: Vec<&str> = full_flags.iter().map(|s| s.as_str()).collect();
                let fkey = (src.clone(), full_flags.join(" "));
                let out = if let Some(v) = src_cache.get(&fkey) { v.clone() }
                else {
                    let idx = compiled % 4096;
                    let v = compile_candidate(cc, &full_refs, &src, &tmp, idx);
                    compiled += 1;
                    src_cache.insert(fkey, v.clone());
                    v
                };
                if out.as_ref() == Some(bytes) {
                    let label = if name.is_empty() { format!("func_{:08x}", addr) } else { name.clone() };
                    let fname = format!("{}.c", label.replace('/', "_"));
                    let _ = fs::create_dir_all(&work);
                    let _ = fs::write(work.join(&fname), src.replace("int f(", &format!("int {}(", label)));
                    matches.push(json!({"name": label, "addr": format!("0x{:x}", addr), "size": bytes.len(),
                        "method": "flag_permute_match", "compiler": cc, "flags": full_flags.join(" "),
                        "file": work.join(&fname).display().to_string()}));
                    flag_matches += 1;
                    by_bytes.entry(hex::encode(bytes)).or_default().push((label, *addr));
                    solved = true;
                    break;
                }
            }
            if !solved { still_unmatched.push((name.clone(), *addr, bytes.clone())); }
        }
    }
    let _ = fs::remove_dir_all(&tmp);
    // Twin propagation: identical bytes share the same verified C
    let mut twins = 0usize;
    let verified: HashMap<String, Value> = matches.iter()
        .filter_map(|m| m["addr"].as_str().map(|a| (a.to_string(), m.clone()))).collect();
    for (_key, group) in &by_bytes {
        if group.len() < 2 { continue; }
        let first = verified.get(&format!("0x{:x}", group[0].1));
        if let Some(src_match) = first {
            for (name, addr) in group.iter().skip(1) {
                if verified.contains_key(&format!("0x{:x}", addr)) { continue; }
                let label = if name.is_empty() { format!("func_{:08x}", addr) } else { name.clone() };
                let fname = format!("{}.c", label.replace('/', "_"));
                let c = fs::read_to_string(PathBuf::from(src_match["file"].as_str().unwrap_or("")))
                    .unwrap_or_default().replace(&format!("int {}(", src_match["name"].as_str().unwrap_or("f")), &format!("int {}(", label));
                let _ = fs::write(work.join(&fname), c);
                matches.push(json!({"name": label, "addr": format!("0x{:x}", addr), "method": "twin_byte_match",
                    "file": work.join(&fname).display().to_string()}));
                twins += 1;
            }
        }
    }
    let conn = open_db(&ws, false).unwrap_or_else(|e| fail(&e, Some(&ws), "autopilot"));
    for m in &matches {
        let c_src = fs::read_to_string(m["file"].as_str().unwrap_or("")).unwrap_or_default();
        let digest = sha256_bytes(c_src.as_bytes());
        let _ = conn.execute(
            "INSERT OR REPLACE INTO autopilot_matches(addr,name,c_source,compiler,flags,sha256) VALUES(?1,?2,?3,?4,?5,?6)",
            params![m["addr"].as_str().unwrap_or(""), m["name"].as_str().unwrap_or(""),
                c_src, m["compiler"].as_str().unwrap_or(""), m["flags"].as_str().unwrap_or(""), &digest[..16]]);
    }
    let _ = conn.execute_batch("COMMIT");
    drop(conn);
    let _ = fs::write(work.join("matches.json"), serde_json::to_vec_pretty(&json!(matches)).unwrap_or_default());
    json_ok(vec![
        ("workspace", json!(ws.display().to_string())),
        ("arch", serde_json::from_str::<Value>(&arch).unwrap_or(Value::Null)),
        ("functions_scanned", json!(funcs.len())),
        ("candidates_compiled", json!(compiled)),
        ("compile_failures", json!(compile_failures)),
        ("first_compile_error", json!(first_error)),
        ("matched", json!(matches.len())),
        ("flag_permute_matches", json!(flag_matches)),
        ("twins_propagated", json!(twins)),
        ("output_dir", json!(work.display().to_string())),
        ("matches", json!(matches)),
    ])
}

pub fn cmd_flags(ws_arg: &str, c_file: &str, target_hex: &str, compiler: Option<&str>,
                 max: usize, max_bytes: usize) {
    let ws = resolve_ws(ws_arg).unwrap_or_else(|e| fail(&e, None, "flags"));
    let Some(fp) = crate::commands::resolve_ws_file(&ws, c_file) else {
        fail("C source not inside workspace", Some(&ws), "flags")
    };
    let clean: String = target_hex.chars().filter(|c| !c.is_whitespace()).collect();
    let Ok(target) = hex::decode(&clean) else { fail("Invalid target hex", Some(&ws), "flags") };
    let cc = compiler.map(str::to_string)
        .or_else(|| ["gcc", "clang", "cc"].iter().find(|c| which(c).is_some()).map(|s| s.to_string()))
        .unwrap_or_default();
    if cc.is_empty() { fail("No C compiler found (gcc/clang/cc)", Some(&ws), "flags"); }
    let opt_levels = ["-O0", "-O1", "-O2", "-O3", "-Os"];
    let extras = [
        vec![],
        vec!["-fno-asynchronous-unwind-tables"],
        vec!["-fno-asynchronous-unwind-tables", "-fno-stack-protector"],
        vec!["-fno-asynchronous-unwind-tables", "-fno-stack-protector", "-fomit-frame-pointer"],
        vec!["-fno-asynchronous-unwind-tables", "-fno-stack-protector", "-fno-pic"],
    ];
    let tmp = ws.join("flags_tmp");
    let _ = fs::create_dir_all(&tmp);
    let mut results: Vec<Value> = Vec::new();
    let mut tried = 0usize;
    for opt in opt_levels {
        for extra in &extras {
            if tried >= max.min(40) { break; }
            let mut flags = vec![opt];
            flags.extend_from_slice(extra);
            let ofile = tmp.join(format!("f_{}.o", tried));
            let res = Command::new(&cc).args(&flags).arg("-c").arg(&fp).arg("-o").arg(&ofile).output();
            tried += 1;
            if !res.map(|o| o.status.success()).unwrap_or(false) { continue; }
            let Ok(obj) = fs::read(&ofile) else { continue };
            let _ = fs::remove_file(&ofile);
            let Some(bytes) = elf_text_bytes(&obj) else { continue };
            let prefix = bytes.iter().zip(target.iter()).take_while(|(a, b)| a == b).count();
            let mismatches = bytes.iter().zip(target.iter()).filter(|(a, b)| a != b).count()
                + bytes.len().abs_diff(target.len());
            let sim = if target.len().max(bytes.len()) == 0 { 100.0 } else {
                100.0 * (1.0 - mismatches as f64 / target.len().max(bytes.len()) as f64)
            };
            results.push(json!({"compiler": cc, "flags": flags.join(" "),
                "exact": bytes == target, "compiled_bytes": bytes.len(), "target_bytes": target.len(),
                "common_prefix_bytes": prefix, "similarity_pct": (sim * 100.0).round() / 100.0}));
        }
    }
    let _ = fs::remove_dir_all(&tmp);
    results.sort_by(|a, b| b["similarity_pct"].as_f64().unwrap_or(0.0).partial_cmp(&a["similarity_pct"].as_f64().unwrap_or(0.0)).unwrap_or(std::cmp::Ordering::Equal));
    let exact = results.iter().any(|r| r["exact"].as_bool().unwrap_or(false));
    emit(json_ok(vec![("workspace", json!(ws.display().to_string())), ("c_file", json!(fp.display().to_string())),
        ("combinations_tried", json!(tried)), ("exact_match_found", json!(exact)),
        ("best", json!(results.iter().take(8).collect::<Vec<_>>()))]),
        Some(&ws), "flags", max_bytes, 0, Some("best"));
}

pub fn cmd_funcs(ws_arg: &str, force: bool, max_bytes: usize) {
    let ws = resolve_ws(ws_arg).unwrap_or_else(|e| fail(&e, None, "funcs"));
    let v = run_funcs(&ws, force);
    emit(v, Some(&ws), "funcs", max_bytes, 0, None);
}

pub fn run_funcs(ws: &Path, force: bool) -> Value {
    let out = ws.join("ghidra_export.jsonl");
    if out.exists() && !force {
        let count = fs::read_to_string(&out).unwrap_or_default().lines().count();
        return json_ok(vec![("workspace", json!(ws.display().to_string())),
            ("functions", json!(count)), ("path", json!(out.display().to_string())), ("cached", json!(true))]);
    }
    let conn = open_db(&ws, true).unwrap_or_else(|e| fail(&e, Some(&ws), "funcs"));
    let target = PathBuf::from(get_meta(&conn, "target_path").unwrap_or_default());
    let bin_opt = if target.is_file() { Some(target) } else {
        let found: Option<String> = conn.query_row(
            "SELECT path FROM artifacts WHERE kind='native' ORDER BY size DESC LIMIT 1", [], |r| r.get(0)).ok();
        found.map(|p| ws.join(p))
    };
    drop(conn);
    let Some(bin) = bin_opt.filter(|p| p.is_file()) else {
        return json_ok(vec![("workspace", json!(ws.display().to_string())), ("functions", json!(0)),
            ("total_code_bytes", json!(0)), ("elapsed_ms", json!(0)),
            ("path", json!(out.display().to_string())), ("cached", json!(false))]);
    };
    let objdump = which("objdump").unwrap_or_default();
    if objdump.is_empty() { fail("objdump not found on PATH", Some(&ws), "funcs"); }
    let t0 = std::time::Instant::now();
    let mut cmd = Command::new("timeout");
    cmd.arg("120s").arg(&objdump).args(["-d", "--show-raw-insn", &bin.display().to_string()]);
    let res = cmd.output().unwrap_or_else(|e| fail(e, Some(&ws), "funcs"));
    let text = String::from_utf8_lossy(&res.stdout);
    let hdr_rx = regex::Regex::new(r"^([0-9a-fA-F]+)\s+<([^>]+)>:\s*$").unwrap();
    let ins_rx = regex::Regex::new(r"^\s*([0-9a-fA-F]+):\s+((?:[0-9a-fA-F]{2}\s+)+)\s*(\S+)?").unwrap();
    let call_rx = regex::Regex::new(r"(?i)\bcall\w*\s+(?:0x)?([0-9a-fA-F]{4,16})\b").unwrap();
    let mut call_targets: HashSet<u64> = HashSet::new();
    let mut insns: Vec<(u64, String, String)> = Vec::new();
    let mut current_label = String::new();
    let mut pending_label_addr: Option<u64> = None;
    for line in text.lines() {
        if let Some(c) = hdr_rx.captures(line) {
            let addr = u64::from_str_radix(c.get(1).unwrap().as_str(), 16).unwrap_or(0);
            let label = c.get(2).unwrap().as_str();
            if !label.starts_with('.') { current_label = label.to_string(); pending_label_addr = Some(addr); }
            else { current_label.clear(); pending_label_addr = None; }
            continue;
        }
        if let Some(c) = ins_rx.captures(line) {
            let addr = u64::from_str_radix(c.get(1).unwrap().as_str(), 16).unwrap_or(0);
            let bytes: String = c.get(2).unwrap().as_str().split_whitespace().collect();
            let mnem = c.get(3).map(|m| m.as_str()).unwrap_or("").to_string();
            if mnem.starts_with("call") {
                if let Some(t) = call_rx.captures(line).and_then(|m| m.get(1))
                    .and_then(|m| u64::from_str_radix(m.as_str(), 16).ok()) {
                    call_targets.insert(t);
                }
            }
            insns.push((addr, bytes, mnem));
            if insns.len() >= 1_500_000 { break; }
        }
    }
    let label_at: HashMap<u64, String> = if pending_label_addr.is_some() {
        vec![(pending_label_addr.unwrap(), current_label.clone())].into_iter().collect()
    } else { HashMap::new() };
    let mut entries: Vec<(String, u64, String)> = Vec::new();
    let mut cur: Option<(String, u64, String)> = None;
    for (addr, bytes, mnem) in &insns {
        if mnem.starts_with("int3") || mnem.starts_with("nop") || mnem.starts_with("xchg")
            || mnem.starts_with("nopw") || mnem.starts_with("data16") || mnem.starts_with("cs") {
            if let Some(prev) = cur.take() { if !prev.2.is_empty() { entries.push(prev); } }
            continue;
        }
        let is_start = call_targets.contains(addr) || label_at.contains_key(addr);
        if is_start || cur.is_none() {
            if let Some(prev) = cur.take() { if !prev.2.is_empty() { entries.push(prev); } }
            let name = label_at.get(addr).cloned().unwrap_or_else(|| format!("sub_{:x}", addr));
            cur = Some((name, *addr, String::new()));
        }
        if let Some(ref mut f) = cur {
            if f.2.len() < 8192 { f.2.push_str(bytes); }
            if mnem.starts_with("ret") {
                let prev = cur.take().unwrap();
                if !prev.2.is_empty() { entries.push(prev); }
            }
        }
        if entries.len() >= 100000 { break; }
    }
    if let Some(prev) = cur.take() { if !prev.2.is_empty() { entries.push(prev); } }
    let mut lines_out = Vec::new();
    for (name, addr, bytes) in &entries {
        lines_out.push(json!({"name": name, "addr": format!("0x{:x}", addr),
            "size": bytes.len() / 2, "bytes": bytes}).to_string());
    }
    let _ = fs::write(&out, lines_out.join("\n") + "\n");
    let total_bytes: usize = entries.iter().map(|e| e.2.len() / 2).sum();
    json_ok(vec![("workspace", json!(ws.display().to_string())),
        ("functions", json!(entries.len())), ("total_code_bytes", json!(total_bytes)),
        ("elapsed_ms", json!(t0.elapsed().as_millis())), ("path", json!(out.display().to_string())),
        ("cached", json!(false))])
}

pub fn cmd_twins(ws_arg: &str, min_size: usize, max_bytes: usize) {
    let ws = resolve_ws(ws_arg).unwrap_or_else(|e| fail(&e, None, "twins"));
    let v = run_twins(&ws, min_size);
    emit(v, Some(&ws), "twins", max_bytes, 0, Some("twins"));
}

pub fn run_twins(ws: &Path, min_size: usize) -> Value {
    let conn = open_db(ws, false).unwrap_or_else(|e| fail(&e, Some(ws), "twins"));
    let target = PathBuf::from(get_meta(&conn, "target_path").unwrap_or_default());
    let jsonl = ws.join("ghidra_export.jsonl");
    let mut funcs: Vec<(String, u64, usize, Option<String>)> = Vec::new();
    if jsonl.is_file() {
        for line in fs::read_to_string(&jsonl).unwrap_or_default().lines() {
            if let Ok(v) = serde_json::from_str::<Value>(line) {
                let addr = v["addr"].as_str().and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok());
                let size = v["size"].as_u64().unwrap_or(0) as usize;
                let raw_hex = v["bytes"].as_str().map(|s| s.to_string());
                if let (Some(a), s) = (addr, size) { funcs.push((v["name"].as_str().unwrap_or("").into(), a, s, raw_hex)); }
            }
        }
    }
    if funcs.is_empty() {
        if let Ok(mut st) = conn.prepare("SELECT name,addr,size FROM symbols WHERE addr LIKE '0x%' AND size > 0 LIMIT 20000") {
            for row in st.query_map([], |r| Ok((r.get::<_,String>(0)?, r.get::<_,String>(1)?, r.get::<_,i64>(2)?))).unwrap().flatten() {
                if let Ok(a) = u64::from_str_radix(row.1.trim_start_matches("0x"), 16) {
                    funcs.push((row.0, a, row.2 as usize, None));
                }
            }
        }
    }
    drop(conn);
    let bin = if target.is_file() { Some(target) } else {
        let conn = open_db(&ws, true).unwrap();
        let found: Option<String> = conn.query_row("SELECT path FROM artifacts WHERE kind='native' ORDER BY size DESC LIMIT 1", [], |r| r.get(0)).ok();
        drop(conn);
        found.map(|p| ws.join(p))
    };
    let Some(bin) = bin.filter(|p| p.is_file()) else {
        return json_ok(vec![("workspace", json!(ws.display().to_string())), ("functions_scanned", json!(0)),
            ("twin_groups", json!(0)), ("twins", json!([])),
            ("hint", json!("No native executable in workspace; run analyze on a binary"))]);
    };
    let data = fs::read(&bin).unwrap_or_default();
    let mut groups: HashMap<String, Vec<String>> = HashMap::new();
    let mut scanned = 0usize;
    for (name, addr, size, raw_hex) in &funcs {
        if *size < min_size.max(4) || *size > 4096 { continue; }
        let bytes_vec: Vec<u8> = if let Some(h) = raw_hex {
            hex::decode(h).unwrap_or_default()
        } else {
            let Some(off) = vaddr_to_offset(&data, *addr) else { continue };
            data.get(off..off.saturating_add(*size)).unwrap_or(&[]).to_vec()
        };
        let bytes = bytes_vec.as_slice();
        if bytes.len() != *size { continue; }
        scanned += 1;
        let key = hex::encode(Sha256::digest(bytes));
        groups.entry(key).or_default().push(format!("{}@0x{:x}", name, addr));
    }
    let mut twins: Vec<Value> = groups.into_iter()
        .filter(|(_, v)| v.len() >= 2)
        .map(|(h, mut names)| { names.sort(); json!({"sha256": &h[..16], "count": names.len(), "functions": names}) })
        .collect();
    twins.sort_by(|a, b| b["count"].as_u64().unwrap_or(0).cmp(&a["count"].as_u64().unwrap_or(0)));
    json_ok(vec![("workspace", json!(ws.display().to_string())), ("functions_scanned", json!(scanned)),
        ("twin_groups", json!(twins.len())), ("twins", json!(twins))])
}

fn disasm_lines(bin: &Path, sym: &str) -> Vec<String> {
    let arch = ["x86_64", "x86_32", "arm32", "arm64", "mips32", "mips64_r5900", "ppc32", "ppc64"];
    let _ = arch;
    if let Ok(res) = Command::new("objdump").args(["-d", "--no-show-raw-insn", &format!("--disassemble={}", sym)])
        .arg(bin).output() {
        if res.status.success() {
            return String::from_utf8_lossy(&res.stdout).lines()
                .filter(|l| l.contains('\t') && !l.trim().is_empty())
                .map(|l| {
                    let parts: Vec<&str> = l.split('\t').collect();
                    if parts.len() >= 2 { parts[1].trim().to_string() } else { l.trim().to_string() }
                }).collect();
        }
    }
    if let Ok(res) = Command::new("rizin").args(["-q", "-c", &format!("aa;s {};pdf", sym)]).arg(bin).output() {
        return String::from_utf8_lossy(&res.stdout).lines()
            .filter(|l| l.contains(':') && l.chars().any(|c| c.is_ascii_digit()))
            .map(|l| l.split(':').nth(1).unwrap_or(l).trim().to_string())
            .take(400).collect();
    }
    Vec::new()
}

pub fn cmd_objdiff(ws_arg: &str, a: &str, sym_a: &str, b: &str, sym_b: &str, max_bytes: usize) {
    let ws = resolve_ws(ws_arg).unwrap_or_else(|e| fail(&e, None, "objdiff"));
    let fa = crate::commands::resolve_ws_file(&ws, a).unwrap_or_else(|| fail("File A not in workspace", Some(&ws), "objdiff"));
    let fb = crate::commands::resolve_ws_file(&ws, b).unwrap_or_else(|| fail("File B not in workspace", Some(&ws), "objdiff"));
    let la = disasm_lines(&fa, sym_a);
    let lb = disasm_lines(&fb, sym_b);
    let disassembler = which("objdump").or_else(|| which("rizin"));
    let n = la.len().min(lb.len());
    let equal: usize = (0..n).filter(|&i| la[i] == lb[i]).count();
    let pct = if la.len().max(lb.len()) == 0 { 100.0 } else { 100.0 * equal as f64 / la.len().max(lb.len()) as f64 };
    let mut diff: Vec<Value> = Vec::new();
    for i in 0..la.len().max(lb.len()) {
        let x = la.get(i).map(|s| s.as_str()).unwrap_or("");
        let y = lb.get(i).map(|s| s.as_str()).unwrap_or("");
        if x != y {
            diff.push(json!({"index": i, "a": x, "b": y}));
            if diff.len() >= 80 { break; }
        }
    }
    emit(json_ok(vec![("workspace", json!(ws.display().to_string())),
        ("sym_a", json!(sym_a)), ("sym_b", json!(sym_b)),
        ("disassembler", disassembler.map(Value::String).unwrap_or(Value::Null)),
        ("insns_a", json!(la.len())), ("insns_b", json!(lb.len())),
        ("matching_insns", json!(equal)), ("similarity_pct", json!((pct * 100.0).round() / 100.0)),
        ("first_differences", json!(diff))]),
        Some(&ws), "objdiff", max_bytes, 0, Some("first_differences"));
}

pub fn cmd_portcheck(ws_arg: &str, max_bytes: usize) {
    let ws = resolve_ws(ws_arg).unwrap_or_else(|e| fail(&e, None, "portcheck"));
    let conn = open_db(&ws, true).unwrap_or_else(|e| fail(&e, Some(&ws), "portcheck"));
    let target = PathBuf::from(get_meta(&conn, "target_path").unwrap_or_default());
    let arch = get_meta(&conn, "arch").unwrap_or_else(|| "{}".into());
    drop(conn);
    let bin = if target.is_file() { Some(target) } else {
        let conn = open_db(&ws, true).unwrap();
        let found: Option<String> = conn.query_row("SELECT path FROM artifacts WHERE kind='native' ORDER BY size DESC LIMIT 1", [], |r| r.get(0)).ok();
        drop(conn);
        found.map(|p| ws.join(p))
    };
    let Some(bin) = bin.filter(|p| p.is_file()) else { fail("No native binary in workspace", Some(&ws), "portcheck") };
    let disasm_path = ws.join("disasm.txt");
    if !disasm_path.exists() {
        let objdump = which("objdump").unwrap_or_default();
        if objdump.is_empty() { fail("objdump not found", Some(&ws), "portcheck"); }
        let mut cmd = Command::new("timeout");
        cmd.arg("120s").arg(objdump).args(["-d", "--show-raw-insn", &bin.display().to_string()]);
        let res = cmd.output().unwrap_or_else(|e| fail(e, Some(&ws), "portcheck"));
        let _ = fs::write(&disasm_path, res.stdout);
    }
    let text = fs::read_to_string(&disasm_path).unwrap_or_default();
    let hdr_rx = regex::Regex::new(r"^([0-9a-fA-F]+)\s+<([^>]+)>:\s*$").unwrap();
    let ins_rx = regex::Regex::new(r"^\s*([0-9a-fA-F]+):\s+(?:[0-9a-fA-F]{2}\s+)+\s*(\S+)(?:\s+(.*))?$").unwrap();
    let mut fmap: Vec<(u64, u64, String)> = Vec::new();
    if let Ok(jl) = fs::read_to_string(ws.join("ghidra_export.jsonl")) {
        for line in jl.lines() {
            if let Ok(v) = serde_json::from_str::<Value>(line) {
                let addr = v["addr"].as_str().and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok());
                let size = v["size"].as_u64().unwrap_or(0);
                let name = v["name"].as_str().unwrap_or("").to_string();
                if let Some(a) = addr { fmap.push((a, size, name)); }
            }
        }
        fmap.sort_by_key(|x| x.0);
    }
    let categories: Vec<(&str, regex::Regex)> = vec![
        ("x87_fpu", regex::Regex::new(r"^(?:fld|fst|fadd|fsub|fmul|fdiv|fcom|fucom|fist|fild|fnst|fldcw|fabs|fsqrt|fchs|fprem|ftst|fxch|fnop|fwait|fldz|fld1|fldpi)").unwrap()),
        ("removed_32bit_insn", regex::Regex::new(r"^(?:pusha|popa|pushad|popad|pushf|popf|sahf|lahf|cdq|cwd|cbw|daa|das|aaa|aas|aam|aad|into|bound|lds|les|lfs|lgs|lss|arpl|lsl|lar|verr|verw|sgdt|sidt|sldt|smsw|lgdt|lidt|lldt|ltr|str|sysenter|sysexit)").unwrap()),
        ("stdcall_ret_imm", regex::Regex::new(r"^ret\s+\$0x").unwrap()),
        ("stack_esp_ebp", regex::Regex::new(r"\[(?:esp|ebp)(?:\s*[-+]|\])").unwrap()),
        ("int2e_or_16bit", regex::Regex::new(r"^(?:int\s+0x2e|int3?\s+0x|iret|iretd)").unwrap()),
        ("absolute_ptr_imm", regex::Regex::new(r"(?:mov|call|jmp|push)\s+.*0x[0-9a-fA-F]{7,8}").unwrap()),
    ];
    let mut totals: HashMap<&str, usize> = HashMap::new();
    let mut per_fn: HashMap<String, (usize, HashMap<String, usize>)> = HashMap::new();
    let mut cur_label = String::new();
    let mut fi = 0usize;
    for line in text.lines() {
        if let Some(c) = hdr_rx.captures(line) {
            cur_label = c.get(2).unwrap().as_str().to_string();
            continue;
        }
        if let Some(c) = ins_rx.captures(line) {
            let addr = u64::from_str_radix(c.get(1).unwrap().as_str(), 16).unwrap_or(0);
            let mnem = c.get(2).unwrap().as_str().to_lowercase();
            let full = line.to_lowercase();
            let owner = if !fmap.is_empty() {
                while fi + 1 < fmap.len() && fmap[fi + 1].0 <= addr { fi += 1; }
                while fi > 0 && fmap[fi].0 > addr { fi -= 1; }
                if fmap[fi].0 <= addr && (fmap[fi].1 == 0 || addr < fmap[fi].0 + fmap[fi].1) {
                    fmap[fi].2.clone()
                } else { continue; }
            } else { cur_label.clone() };
            if owner.is_empty() { continue; }
            for (cat, rx) in &categories {
                let hay = if *cat == "stack_esp_ebp" || *cat == "absolute_ptr_imm" { &full } else { &mnem };
                if rx.is_match(hay) {
                    let entry = per_fn.entry(owner.clone()).or_insert((0, HashMap::new()));
                    entry.0 += 1;
                    *entry.1.entry((*cat).to_string()).or_insert(0) += 1;
                    *totals.entry(cat).or_insert(0) += 1;
                }
            }
        }
    }
    let functions = if fmap.is_empty() { per_fn.len() } else { fmap.len() };
    let affected = per_fn.len();
    let mut top: Vec<(usize, String, HashMap<String, usize>)> = per_fn.into_iter()
        .map(|(name, (count, cats))| (count, name, cats)).collect();
    top.sort_by(|a, b| b.0.cmp(&a.0));
    let blocking = totals.get("removed_32bit_insn").copied().unwrap_or(0) + totals.get("int2e_or_16bit").copied().unwrap_or(0);
    let samples: Vec<Value> = top.iter().take(12).map(|(count, name, cats)| json!({
        "function": name, "hazard_count": count, "categories": cats
    })).collect();
    let plan = json!({
        "workspace": ws.display().to_string(),
        "arch": serde_json::from_str::<Value>(&arch).unwrap_or(Value::Null),
        "functions_scanned": functions,
        "affected_functions": affected,
        "blocking_instructions": blocking,
        "hazard_totals": totals,
        "top_hazard_functions": samples,
        "port_64bit_steps": [
            "Recompile with a 64-bit-capable toolchain; removed 32-bit instructions must be rewritten",
            "Fix x87 FPU sequences (convert to SSE2 scalar doubles or preserve x87 if supported)",
            "Audit int<->pointer casts, sizeof(void*) assumptions, and struct alignment",
            "Convert stdcall/ret-imm functions to Win64 ABI (RCX/RDX/R8/R9, shadow space)",
            "Rebuild and verify with deconstruct baseline/check + match/objdiff"
        ]
    });
    let proj = ws.join("project");
    let _ = fs::create_dir_all(&proj);
    let _ = fs::write(proj.join("port_plan.json"), serde_json::to_vec_pretty(&plan).unwrap_or_default());
    emit(json_ok(vec![
        ("workspace", json!(ws.display().to_string())),
        ("port_plan", json!(proj.join("port_plan.json").display().to_string())),
        ("functions_scanned", json!(functions)),
        ("affected_functions", json!(affected)),
        ("blocking_instructions", json!(blocking)),
        ("hazard_totals", json!(totals)),
        ("top_hazard_functions", json!(samples)),
    ]), Some(&ws), "portcheck", max_bytes, 0, Some("top_hazard_functions"));
}

pub fn cmd_lift(ws_arg: &str, max_bytes: usize) {
    let ws = resolve_ws(ws_arg).unwrap_or_else(|e| fail(&e, None, "lift"));
    let matches_path = ws.join("project").join("matches.json");
    let matches_path = if matches_path.exists() { matches_path } else { ws.join("autopilot").join("matches.json") };
    let Ok(data) = serde_json::from_slice::<Value>(&fs::read(&matches_path).unwrap_or_default()) else {
        fail("No autopilot matches.json; run analyze first", Some(&ws), "lift")
    };
    let Some(arr) = data.get("matches").and_then(|v| v.as_array()) else {
        fail("No matches array in matches.json", Some(&ws), "lift")
    };
    let out_dir = ws.join("port64").join("src");
    let tmp = ws.join("port64").join("tmp");
    let _ = fs::create_dir_all(&out_dir);
    let _ = fs::create_dir_all(&tmp);
    let mut compiled64 = 0usize;
    let mut failed = 0usize;
    let mut manifest = Vec::new();
    for (i, m) in arr.iter().enumerate() {
        let Some(name) = m["name"].as_str() else { continue };
        let Some(path) = m["file"].as_str() else { continue };
        let Ok(src) = fs::read_to_string(path) else { continue };
        let cfile = tmp.join(format!("lift_{}.c", i));
        let ofile = tmp.join(format!("lift_{}.o", i));
        if fs::write(&cfile, &src).is_err() { continue; }
        let ok = Command::new("gcc").args(["-m64", "-O2", "-fno-asynchronous-unwind-tables", "-fno-stack-protector", "-c"])
            .arg(&cfile).arg("-o").arg(&ofile).output()
            .map(|o| o.status.success()).unwrap_or(false);
        let _ = fs::remove_file(&cfile);
        let _ = fs::remove_file(&ofile);
        let dest = out_dir.join(format!("{}.c", name.replace('/', "_")));
        if ok {
            compiled64 += 1;
            let _ = fs::write(&dest, &src);
            manifest.push(json!({"name": name, "addr": m["addr"], "file": dest.display().to_string(),
                "source_method": m["method"], "x64_compiles": true}));
        } else { failed += 1; }
    }
    let _ = fs::remove_dir_all(&tmp);
    let _ = fs::write(ws.join("port64").join("manifest.json"), serde_json::to_vec_pretty(&json!(manifest)).unwrap_or_default());
    emit(json_ok(vec![("workspace", json!(ws.display().to_string())),
        ("output_dir", json!(out_dir.display().to_string())),
        ("x64_compiled", json!(compiled64)), ("failed", json!(failed)),
        ("manifest", json!(ws.join("port64").join("manifest.json").display().to_string()))]),
        Some(&ws), "lift", max_bytes, 0, None);
}

pub fn cmd_difftest(ws_arg: &str, addr: u64, c_file: &str, args: usize, samples: usize,
                    max_bytes: usize) {
    let ws = resolve_ws(ws_arg).unwrap_or_else(|e| fail(&e, None, "difftest"));
    let Some(cp) = crate::commands::resolve_ws_file(&ws, c_file) else {
        fail("C source not inside workspace", Some(&ws), "difftest")
    };
    let jl = ws.join("ghidra_export.jsonl");
    let Ok(text) = fs::read_to_string(&jl) else {
        fail("Run analyze/funcs first to build the function map", Some(&ws), "difftest")
    };
    let mut func_bytes: Option<String> = None;
    for line in text.lines() {
        if let Ok(v) = serde_json::from_str::<Value>(line) {
            let a = v["addr"].as_str().and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok());
            if a == Some(addr) { func_bytes = v["bytes"].as_str().map(|s| s.to_string()); break; }
        }
    }
    let Some(code_hex) = func_bytes else {
        fail(&format!("Function 0x{:x} not found in function map", addr), Some(&ws), "difftest")
    };
    let nargs = args.min(6);
    let nsamples = samples.clamp(1, 200);
    let dir = ws.join("difftest");
    let _ = fs::create_dir_all(&dir);
    let script = dir.join("run.py");
    let py = format!(r#"import ctypes, json, random, subprocess, sys, tempfile
from pathlib import Path
from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UcError
from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_ESP, UC_X86_REG_EIP

CODE = 0x10000000
STACK = 0x20000000
RET = 0x7f000000
BYTES = bytes.fromhex({:?})
C_FILE = {:?}
NARGS = {}
NSAMPLES = {}

def emulate(argvals):
    try:
        mu = Uc(UC_ARCH_X86, UC_MODE_32)
        mu.mem_map(CODE, 0x100000)
        mu.mem_map(STACK, 0x100000)
        mu.mem_map(RET & ~0xfff, 0x1000)
        mu.mem_write(CODE, BYTES)
        esp = STACK + 0xf0000
        mu.mem_write(esp, RET.to_bytes(4, "little"))
        for i, v in enumerate(argvals):
            mu.mem_write(esp + 4 + i * 4, (v & 0xffffffff).to_bytes(4, "little"))
        mu.reg_write(UC_X86_REG_ESP, esp)
        mu.emu_start(CODE, RET, count=20000)
        return mu.reg_read(UC_X86_REG_EAX) & 0xffffffff
    except UcError as e:
        return None

with tempfile.TemporaryDirectory() as td:
    so = Path(td) / "cand.so"
    r = subprocess.run(["gcc", "-m64", "-shared", "-fPIC", "-O2", C_FILE, "-o", str(so)],
                       capture_output=True, text=True)
    if r.returncode != 0:
        print(json.dumps({{"ok": False, "error": "compile failed: " + r.stderr[:400]}}))
        sys.exit(0)
    lib = ctypes.CDLL(str(so))
    fn = getattr(lib, "f")
    fn.argtypes = [ctypes.c_int32] * NARGS
    fn.restype = ctypes.c_int32
    vectors = [[0] * NARGS, [1] * NARGS, [0xffffffff] * NARGS, [0x7fffffff] * NARGS]
    random.seed(0x1234)
    while len(vectors) < NSAMPLES:
        vectors.append([random.getrandbits(32) for _ in range(NARGS)])
    passed = 0
    mismatches = []
    for v in vectors:
        orig = emulate(v)
        cand = fn(*v) & 0xffffffff
        if orig == cand:
            passed += 1
        elif len(mismatches) < 8:
            mismatches.append({{"args": v, "orig_eax": orig, "cand_eax": cand}})
    print(json.dumps({{"ok": True, "passed": passed, "total": len(vectors),
                       "mismatches": mismatches, "emulation_unsupported": sum(1 for m in mismatches if m["orig_eax"] is None)}}))
"#, code_hex, cp.display().to_string(), nargs, nsamples);
    let _ = fs::write(&script, py);
    let res = Command::new("python3").arg(&script).output();
    match res {
        Ok(o) => {
            let out = String::from_utf8_lossy(&o.stdout).trim().to_string();
            let parsed = serde_json::from_str::<Value>(&out)
                .unwrap_or_else(|_| json!({"ok": false, "error": out.chars().take(400).collect::<String>()}));
            let mut v = if let Some(m) = parsed.as_object() { m.clone() } else { serde_json::Map::new() };
            v.insert("ok".into(), Value::Bool(parsed["ok"].as_bool().unwrap_or(false)));
            v.insert("addr".into(), json!(format!("0x{:x}", addr)));
            v.insert("c_file".into(), json!(cp.display().to_string()));
            v.insert("script".into(), json!(script.display().to_string()));
            emit(Value::Object(v), Some(&ws), "difftest", max_bytes, 0, Some("mismatches"));
        }
        Err(e) => fail(e, Some(&ws), "difftest"),
    }
}

pub fn add_extra_tables(conn: &rusqlite::Connection) {
    let _ = conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS baselines (
           name TEXT PRIMARY KEY, cmd TEXT, stdout_sha256 TEXT, exit_code INTEGER,
           stdout TEXT, stderr TEXT, created_at TEXT);");
}
