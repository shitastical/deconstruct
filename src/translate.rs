use crate::commands::which;
use crate::core::{emit, fail, json_ok, resolve_ws, sha256_bytes};
use crate::db::{get_meta, open_db};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn parse_imm(s: &str) -> Option<String> {
    let s = s.trim();
    if let Some(h) = s.strip_prefix("0x") {
        u64::from_str_radix(h, 16).ok().map(|v| format!("{}u", v))
    } else if s.chars().all(|c| c.is_ascii_digit()) {
        s.parse::<u64>().ok().map(|v| format!("{}u", v))
    } else { None }
}

fn stack_arg(operand: &str, frame: bool) -> Option<(usize, String)> {
    let lo = operand.find('[')?;
    let hi = operand.rfind(']')?;
    if hi <= lo { return None; }
    let inner = operand[lo + 1..hi].trim();
    let off = if let Some(rest) = inner.strip_prefix("esp+") {
        let hex = rest.trim().strip_prefix("0x");
        let v = match hex {
            Some(h) => u64::from_str_radix(h, 16).ok()?,
            None => rest.trim().parse::<u64>().ok()?,
        };
        if v < 4 { return None; }
        v - 4
    } else if let Some(rest) = inner.strip_prefix("ebp+") {
        if !frame { return None; }
        let hex = rest.trim().strip_prefix("0x");
        let v = match hex {
            Some(h) => u64::from_str_radix(h, 16).ok()?,
            None => rest.trim().parse::<u64>().ok()?,
        };
        if v < 8 { return None; }
        v - 8
    } else { return None };
    if off % 4 != 0 || off > 12 { return None; }
    let idx = (off / 4) as usize;
    let names = ["a", "b", "c", "d"];
    Some((idx, names.get(idx)?.to_string()))
}

fn operand_expr(op: &str, regs: &HashMap<String, String>, frame: bool) -> Option<String> {
    let o = op.trim().to_lowercase();
    if let Some(v) = parse_imm(&o) { return Some(v); }
    if o.contains('[') {
        return stack_arg(&o, frame).map(|(_, name)| name);
    }
    regs.get(&o).cloned()
}

fn lift_x86_32(lines: &[String]) -> Option<(usize, String)> {
    let mut regs: HashMap<String, String> = HashMap::new();
    let mut frame = false;
    let mut nargs = 0usize;
    for raw in lines {
        let l = raw.trim().to_lowercase();
        // strip trailing comments
        let l = l.split('#').next().unwrap_or("").split(';').next().unwrap_or("").trim();
        let parts: Vec<&str> = l.splitn(2, char::is_whitespace).collect();
        if parts.is_empty() { continue; }
        let mnem = parts[0];
        let ops: Vec<&str> = parts.get(1).map(|s| s.split(',').map(|x| x.trim()).collect()).unwrap_or_default();
        match mnem {
            "push" | "nop" | "leave" | "cld" => continue,
            "pop" => return None,
            "mov" | "movzx" if ops.len() == 2 => {
                let dst = ops[0];
                if mnem == "mov" && dst == "ebp" && ops[1] == "esp" { frame = true; continue; }
                if !["eax", "ebx", "ecx", "edx", "esi", "edi"].contains(&dst) { return None; }
                let src = ops[1];
                if src == "esp" || src == "ebp" { continue; }
                if let Some((idx, name)) = stack_arg(src, frame) {
                    nargs = nargs.max(idx + 1);
                    regs.insert(dst.to_string(), name);
                } else if let Some(e) = operand_expr(src, &regs, frame) {
                    regs.insert(dst.to_string(), e);
                } else { return None; }
            }
            "xor" | "sub" | "and" | "or" | "add" | "shl" | "shr" | "sar" | "imul" if ops.len() == 2 => {
                let dst = ops[0];
                if !["eax", "ebx", "ecx", "edx", "esi", "edi"].contains(&dst) { return None; }
                let op = match mnem {
                    "add" => "+", "sub" => "-", "and" => "&", "or" => "|",
                    "xor" => "^", "shl" => "<<", "shr" | "sar" => ">>", "imul" => "*",
                    _ => return None,
                };
                if mnem == "xor" && dst == ops[1] {
                    regs.insert(dst.to_string(), "0u".into());
                    continue;
                }
                let left = regs.get(dst).cloned().unwrap_or_else(|| "0u".into());
                let Some(right) = operand_expr(ops[1], &regs, frame) else { return None };
                if let Some((idx, _name)) = stack_arg(ops[1], frame) { nargs = nargs.max(idx + 1); }
                regs.insert(dst.to_string(), format!("({} {} {})", left, op, right));
            }
            "neg" | "not" | "inc" | "dec" if ops.len() == 1 => {
                let dst = ops[0];
                let left = regs.get(dst).cloned()?;
                let e = match mnem {
                    "neg" => format!("(-{})", left),
                    "not" => format!("(~{})", left),
                    "inc" => format!("({}+1u)", left),
                    _ => format!("({}-1u)", left),
                };
                regs.insert(dst.to_string(), e);
            }
            "ret" => {
                let expr = regs.get("eax").cloned().unwrap_or_else(|| "0u".into());
                return Some((nargs, expr));
            }
            _ => return None,
        }
    }
    None
}

fn disasm_by_addr(path: &Path, fmap: &[(u64, u64)]) -> HashMap<u64, Vec<String>> {
    let mut out: HashMap<u64, Vec<String>> = HashMap::new();
    let Ok(text) = fs::read_to_string(path) else { return out };
    let ins_rx = regex::Regex::new(r"^\s*([0-9a-fA-F]+):\s+(?:[0-9a-fA-F]{2}\s+)+\s*(.*)$").unwrap();
    let mut idx = 0usize;
    let mut owner: Option<u64> = None;
    for line in text.lines() {
        if let Some(c) = ins_rx.captures(line) {
            let Ok(a) = u64::from_str_radix(c.get(1).unwrap().as_str(), 16) else { continue };
            while idx + 1 < fmap.len() && fmap[idx + 1].0 <= a { idx += 1; }
            while idx > 0 && fmap[idx].0 > a { idx -= 1; }
            if fmap[idx].0 <= a {
                let start = fmap[idx].0;
                if fmap[idx].1 == 0 || a < start.saturating_add(fmap[idx].1) {
                    owner = Some(start);
                    out.entry(start).or_default().push(c.get(2).unwrap().as_str().to_string());
                } else { owner = None; }
            } else { owner = None; }
            continue;
        }
        if let Some(a) = owner {
            let t = line.trim();
            if !t.is_empty() && !t.contains(">:") {
                if let Some(v) = out.get_mut(&a) { v.push(format!(" {}", t)); }
            }
        }
    }
    out
}

pub fn cmd_translate(ws_arg: &str, max_funcs: usize, max_bytes: usize) {
    let ws = resolve_ws(ws_arg).unwrap_or_else(|e| fail(&e, None, "translate"));
    let jl = ws.join("ghidra_export.jsonl");
    let Ok(text) = fs::read_to_string(&jl) else {
        fail("Run analyze/funcs first", Some(&ws), "translate")
    };
    let dis_path = ws.join("disasm_intel.txt");
    if !dis_path.exists() {
        let bin_str = {
            let conn = open_db(&ws, true).unwrap_or_else(|e| fail(&e, Some(&ws), "translate"));
            get_meta(&conn, "target_path").unwrap_or_default()
        };
        let bin = PathBuf::from(bin_str);
        let objdump = which("objdump").unwrap_or_default();
        if objdump.is_empty() || !bin.is_file() { fail("objdump or native binary missing", Some(&ws), "translate"); }
        let res = Command::new("timeout").arg("120s").arg(objdump)
            .args(["-d", "-M", "intel", "--show-raw-insn", &bin.display().to_string()])
            .output().unwrap_or_else(|e| fail(e, Some(&ws), "translate"));
        let _ = fs::write(&dis_path, res.stdout);
    }
    let mut fmap: Vec<(u64, u64)> = Vec::new();
    for line in text.lines() {
        if let Ok(v) = serde_json::from_str::<Value>(line) {
            let a = v["addr"].as_str().and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok());
            let sz = v["size"].as_u64().unwrap_or(0);
            if let Some(a) = a { fmap.push((a, sz)); }
        }
    }
    fmap.sort_by_key(|x| x.0);
    let dis = disasm_by_addr(&dis_path, &fmap);
    let mut candidates: Vec<Value> = Vec::new();
    for line in text.lines() {
        if candidates.len() >= max_funcs.min(20000) { break; }
        let Ok(v) = serde_json::from_str::<Value>(line) else { continue };
        let addr = v["addr"].as_str().and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok());
        let size = v["size"].as_u64().unwrap_or(0);
        let bytes = v["bytes"].as_str().unwrap_or("");
        let name = v["name"].as_str().unwrap_or("");
        let (Some(a), true) = (addr, size >= 2 && size <= 64 && bytes.len() == size as usize * 2) else { continue };
        let Some(lines) = dis.get(&a) else { continue };
        // join continuation lines into their instruction
        let mut insns: Vec<String> = Vec::new();
        for l in lines {
            if l.starts_with(' ') { if let Some(last) = insns.last_mut() { last.push_str(l); } }
            else { insns.push(l.clone()); }
        }
        if let Some((nargs, expr)) = lift_x86_32(&insns) {
            candidates.push(json!({"name": name, "addr": format!("0x{:x}", a),
                "nargs": nargs, "expr": expr, "bytes": bytes}));
        }
    }
    let out_dir = ws.join("translate");
    let _ = fs::create_dir_all(&out_dir);
    let cand_path = out_dir.join("candidates.json");
    let _ = fs::write(&cand_path, serde_json::to_vec(&candidates).unwrap_or_default());
    if candidates.is_empty() {
        emit(json_ok(vec![("workspace", json!(ws.display().to_string())),
            ("candidates", json!(0)), ("verified", json!(0)),
            ("hint", json!("No liftable leaf functions found in this binary"))]),
            Some(&ws), "translate", max_bytes, 0, None);
        return;
    }
    let py_path = out_dir.join("verify.py");
    let py = r##"import ctypes, json, random, subprocess, sys, tempfile
from pathlib import Path
from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UcError
from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_ESP

CODE = 0x10000000
STACK = 0x20000000
RET = 0x7f000000
CAND = Path(sys.argv[1])
OUT = Path(sys.argv[2])
cands = json.loads(CAND.read_text())

parts = ["#include <stdint.h>"]
for i, c in enumerate(cands):
    params = ", ".join(["int " + n for n in ["a","b","c","d"][:c["nargs"]]])
    parts.append("int fn_%d(%s) { return (int)(uint32_t)(%s); }" % (i, params if params else "void", c["expr"]))
src = "\n".join(parts) + "\n"
with tempfile.TemporaryDirectory() as td:
    cfile = Path(td) / "c.c"
    so = Path(td) / "c.so"
    cfile.write_text(src)
    r = subprocess.run(["gcc", "-m64", "-shared", "-fPIC", "-O2", str(cfile), "-o", str(so)], capture_output=True, text=True)
    if r.returncode != 0:
        OUT.write_text(json.dumps({"ok": False, "error": r.stderr[:600]}))
        sys.exit(0)
    lib = ctypes.CDLL(str(so))
    random.seed(0x5eed)
    verified = []
    for i, c in enumerate(cands):
        fn = getattr(lib, "fn_%d" % i)
        fn.argtypes = [ctypes.c_int32] * c["nargs"]
        fn.restype = ctypes.c_int32
        code = bytes.fromhex(c["bytes"])
        vectors = [[0]*c["nargs"], [1]*c["nargs"], [0xffffffff]*c["nargs"], [0x7fffffff]*c["nargs"]]
        while len(vectors) < 20:
            vectors.append([random.getrandbits(32) for _ in range(c["nargs"])])
        ok = True
        for v in vectors:
            try:
                mu = Uc(UC_ARCH_X86, UC_MODE_32)
                mu.mem_map(CODE, 0x100000)
                mu.mem_map(STACK, 0x100000)
                mu.mem_map(RET & ~0xfff, 0x1000)
                mu.mem_write(CODE, code)
                esp = STACK + 0xf0000
                mu.mem_write(esp, RET.to_bytes(4, "little"))
                for k, val in enumerate(v):
                    mu.mem_write(esp + 4 + k*4, (val & 0xffffffff).to_bytes(4, "little"))
                mu.reg_write(UC_X86_REG_ESP, esp)
                mu.emu_start(CODE, RET, count=10000)
                orig = mu.reg_read(UC_X86_REG_EAX) & 0xffffffff
            except UcError:
                ok = False
                break
            cand = fn(*v) & 0xffffffff
            if orig != cand:
                ok = False
                break
        if ok:
            params = ", ".join(["int " + n for n in ["a","b","c","d"][:c["nargs"]]])
            verified.append({"name": c["name"], "addr": c["addr"], "nargs": c["nargs"],
                             "expr": c["expr"], "c_source": "int %s(%s) { return (int)(uint32_t)(%s); }\n" % (c["name"], params if params else "void", c["expr"])})
    OUT.write_text(json.dumps({"ok": True, "total": len(cands), "verified": verified}))
"##;
    let _ = fs::write(&py_path, py);
    let res_path = out_dir.join("results.json");
    let res = Command::new("python3").args([py_path.to_str().unwrap_or(""),
        cand_path.to_str().unwrap_or(""), res_path.to_str().unwrap_or("")]).output();
    let parsed: Value = match res {
        Ok(o) if o.status.success() => serde_json::from_slice(&fs::read(&res_path).unwrap_or_default())
            .unwrap_or_else(|_| json!({"ok": false, "error": "invalid verifier output"})),
        Ok(o) => json!({"ok": false, "error": String::from_utf8_lossy(&o.stderr).chars().take(400).collect::<String>()}),
        Err(e) => json!({"ok": false, "error": e.to_string()}),
    };
    let verified = parsed.get("verified").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let vdir = ws.join("port64").join("verified");
    let _ = fs::create_dir_all(&vdir);
    let mut manifest = Vec::new();
    for v in &verified {
        let name = v["name"].as_str().unwrap_or("");
        let file = vdir.join(format!("{}.c", name.replace('/', "_")));
        let c_src = v["c_source"].as_str().unwrap_or("");
        let _ = fs::write(&file, c_src);
        manifest.push(json!({"name": name, "addr": v["addr"], "nargs": v["nargs"],
            "expr": v["expr"], "file": file.display().to_string(), "verified_by": "unicorn_differential"}));
    }
    let _ = fs::write(vdir.join("manifest.json"), serde_json::to_vec_pretty(&json!(manifest)).unwrap_or_default());
    let digest = sha256_bytes(serde_json::to_string(&verified).unwrap_or_default().as_bytes());
    emit(json_ok(vec![
        ("workspace", json!(ws.display().to_string())),
        ("candidates", parsed.get("total").cloned().unwrap_or(json!(candidates.len()))),
        ("verified", json!(verified.len())),
        ("verification_hash", json!(&digest[..12])),
        ("output_dir", json!(vdir.display().to_string())),
        ("manifest", json!(vdir.join("manifest.json").display().to_string())),
        ("sample", json!(manifest.iter().take(6).collect::<Vec<_>>())),
    ]), Some(&ws), "translate", max_bytes, 0, Some("sample"));
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lift_add_and_sub() {
        let add = vec![
            "mov    eax,DWORD PTR [esp+0x8]".to_string(),
            "add    eax,DWORD PTR [esp+0x4]".to_string(),
            "ret".to_string(),
        ];
        assert_eq!(stack_arg("dword ptr [esp+0x8]", false), Some((1, "b".into())));
        assert_eq!(lift_x86_32(&add), Some((2, "(b + a)".into())));
        let sub = vec![
            "mov    eax,DWORD PTR [esp+0x4]".to_string(),
            "sub    eax,DWORD PTR [esp+0x8]".to_string(),
            "ret".to_string(),
        ];
        assert_eq!(lift_x86_32(&sub), Some((2, "(a - b)".into())));
    }
}
