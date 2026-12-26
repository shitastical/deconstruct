use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const SCHEMA_VERSION: &str = "1";
pub const DEFAULT_MAX_BYTES: usize = 6144;

pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

pub fn registry_path() -> PathBuf {
    repo_root().join("registry.toml")
}

pub fn signatures_path() -> PathBuf {
    repo_root().join("signatures.toml")
}

pub fn scripts_dir() -> PathBuf {
    repo_root().join("scripts")
}

pub fn cache_root() -> PathBuf {
    if let Ok(v) = std::env::var("DECONSTRUCT_HOME") {
        return PathBuf::from(v).expand_home();
    }
    if let Ok(v) = std::env::var("XDG_CACHE_HOME") {
        return PathBuf::from(v).expand_home().join("deconstruct");
    }
    dirs::home_dir().unwrap_or_else(|| PathBuf::from(".")).join(".cache/deconstruct")
}

pub trait ExpandHome {
    fn expand_home(&self) -> PathBuf;
}

impl ExpandHome for PathBuf {
    fn expand_home(&self) -> PathBuf {
        let s = self.to_string_lossy();
        if let Some(rest) = s.strip_prefix("~/") {
            if let Some(h) = dirs::home_dir() {
                return h.join(rest);
            }
        }
        self.clone()
    }
}

pub fn load_toml(path: &Path) -> toml::Value {
    match fs::read_to_string(path) {
        Ok(s) => match toml::from_str::<toml::Value>(&s) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("deconstruct: TOML parse error in {}: {}", path.display(), e);
                toml::Value::Table(toml::map::Map::new())
            }
        },
        Err(e) => {
            eprintln!("deconstruct: cannot read {}: {}", path.display(), e);
            toml::Value::Table(toml::map::Map::new())
        }
    }
}

pub fn load_registry() -> toml::Value {
    load_toml(&registry_path())
}

pub fn load_signatures() -> toml::Value {
    load_toml(&signatures_path())
}

pub fn sha256_file(path: &Path) -> String {
    let mut hasher = Sha256::new();
    if let Ok(mut f) = fs::File::open(path) {
        let mut buf = [0u8; 1 << 20];
        loop {
            match std::io::Read::read(&mut f, &mut buf) {
                Ok(0) => break,
                Ok(n) => hasher.update(&buf[..n]),
                Err(_) => break,
            }
        }
    }
    hex::encode(hasher.finalize())
}

pub fn sha256_dir(path: &Path, max_files: usize) -> String {
    let mut entries: Vec<String> = Vec::new();
    collect_hashes(path, path, &mut entries, max_files);
    let mut hasher = Sha256::new();
    hasher.update(entries.join("\n").as_bytes());
    hex::encode(hasher.finalize())
}

fn collect_hashes(root: &Path, cur: &Path, out: &mut Vec<String>, max: usize) {
    if out.len() >= max {
        return;
    }
    let Ok(rd) = fs::read_dir(cur) else { return };
    let mut items: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
    items.sort();
    for p in items {
        if out.len() >= max {
            break;
        }
        let name = p.file_name().unwrap_or_default().to_string_lossy();
        if matches!(name.as_ref(), ".git" | "__pycache__" | "node_modules" | ".venv" | "venv") {
            continue;
        }
        if p.is_dir() {
            collect_hashes(root, &p, out, max);
        } else if let Ok(m) = p.metadata() {
            out.push(format!("{}:{}", p.strip_prefix(root).unwrap_or(&p).display(), m.len()));
        }
    }
}

pub fn resolve_ws(arg: &str) -> Result<PathBuf, String> {
    let p = PathBuf::from(arg).expand_home();
    if p.exists() {
        return Ok(p.canonicalize().unwrap_or(p));
    }
    let candidate = cache_root().join(arg);
    if candidate.exists() {
        return Ok(candidate.canonicalize().unwrap_or(candidate));
    }
    Err(format!("Workspace not found: {}", arg))
}

pub fn inside(root: &Path, candidate: &Path) -> bool {
    let r = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let c = candidate.canonicalize().unwrap_or_else(|_| candidate.to_path_buf());
    c == r || c.starts_with(&r) || candidate.starts_with(root)
}

pub fn normalize_stem(name: &str) -> String {
    let mut s = name.trim().to_string();
    loop {
        let prev = s.clone();
        s = regex_replace(r"(?i)[.:/_-]?v\d+[a-z0-9]*$", &s, "");
        s = regex_replace(
            r"(?i)[.:/_-]?(?:alpha|beta|rc|rev|next|new|old|legacy|preview|final)\d*$",
            &s,
            "",
        );
        s = regex_replace(r"[.:/_-]\d+$", &s, "");
        if s == prev {
            break;
        }
    }
    s = regex_replace(r"(?<=[a-zA-Z])V\d+$", &s, "");
    s = regex_replace(r"(?<=[a-zA-Z]{2})\d+$", &s, "");
    s = regex_replace(r"([a-z0-9])([A-Z])", &s, "${1}_${2}");
    s.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_lowercase()
}

fn regex_replace(pat: &str, text: &str, rep: &str) -> String {
    match regex::Regex::new(pat) {
        Ok(rx) => rx.replace(text, rep).to_string(),
        Err(_) => text.to_string(),
    }
}

pub fn utc_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = secs / 86400;
    let rem = secs % 86400;
    let (y, m, d) = civil_from_days(days as i64);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (y + if m <= 2 { 1 } else { 0 }, m as u32, d as u32)
}

fn shrink_strings(v: &mut Value, cap: usize) {
    match v {
        Value::String(s) => {
            if s.len() > cap {
                let end = cap.saturating_sub(15);
                *s = format!("{}...[truncated]", &s[..end.min(s.len())]);
            }
        }
        Value::Array(a) => {
            for item in a.iter_mut() {
                shrink_strings(item, cap);
            }
        }
        Value::Object(m) => {
            for item in m.values_mut() {
                shrink_strings(item, cap);
            }
        }
        _ => {}
    }
}

pub fn emit(
    obj: Value,
    ws: Option<&Path>,
    cmd: &str,
    max_bytes: usize,
    offset: usize,
    list_key: Option<&str>,
) {
    let cap = max_bytes.max(512);
    let full = serde_json::to_vec(&obj).unwrap_or_else(|_| b"{}".to_vec());
    if full.len() <= cap {
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(&full);
        let _ = out.write_all(b"\n");
        let _ = out.flush();
        return;
    }
    let spill_dir = ws
        .map(|p| p.join("spill"))
        .unwrap_or_else(|| cache_root().join("spill"));
    let _ = fs::create_dir_all(&spill_dir);
    let digest = sha256_bytes(&full);
    let spill_path = spill_dir.join(format!("{}_{}.json", cmd, &digest[..12]));
    let _ = fs::write(&spill_path, &full);

    let key = list_key.map(str::to_string).or_else(|| {
        obj.as_object().and_then(|m| {
            m.iter()
                .filter(|(_, v)| v.is_array())
                .max_by_key(|(_, v)| v.as_array().map(|a| a.len()).unwrap_or(0))
                .map(|(k, _)| k.clone())
        })
    });

    let mut preview = obj.clone();
    if let Some(m) = preview.as_object_mut() {
        m.insert("truncated".into(), Value::Bool(true));
        m.insert("spill_path".into(), Value::String(spill_path.display().to_string()));
        m.insert("full_bytes".into(), Value::from(full.len()));
        m.insert("max_bytes".into(), Value::from(cap));
    }

    if let Some(ref k) = key {
        if let (Some(full_list), Some(prev_map)) = (
            obj.get(k).and_then(|v| v.as_array()),
            preview.as_object_mut(),
        ) {
            prev_map.insert("total_items".into(), Value::from(full_list.len()));
            let mut lo = 0usize;
            let mut hi = full_list.len();
            let mut best: Option<Vec<u8>> = None;
            while lo <= hi {
                let mid = (lo + hi) / 2;
                let mut cand = prev_map.clone();
                cand.insert(k.clone(), Value::Array(full_list[..mid].to_vec()));
                cand.insert("returned_items".into(), Value::from(mid));
                cand.insert(
                    "next_offset".into(),
                    if mid < full_list.len() {
                        Value::from(offset + mid)
                    } else {
                        Value::Null
                    },
                );
                let bytes = serde_json::to_vec(&Value::Object(cand)).unwrap_or_default();
                if bytes.len() <= cap {
                    best = Some(bytes);
                    lo = mid + 1;
                } else if mid == 0 {
                    break;
                } else {
                    hi = mid - 1;
                }
            }
            if let Some(bytes) = best {
                write_stdout(&bytes);
                return;
            }
        }
    }

    for str_cap in [512usize, 256, 128, 64, 32] {
        let mut shrunk = preview.clone();
        shrink_strings(&mut shrunk, str_cap);
        if let (Some(ref k), Some(m)) = (&key, shrunk.as_object_mut()) {
            let arr_len = if let Some(arr) = m.get_mut(k).and_then(|v| v.as_array_mut()) {
                arr.truncate(1);
                arr.len()
            } else { 0 };
            if m.contains_key(k) { m.insert("returned_items".into(), Value::from(arr_len)); }
        }
        let bytes = serde_json::to_vec(&shrunk).unwrap_or_default();
        if bytes.len() <= cap {
            write_stdout(&bytes);
            return;
        }
    }

    let mut minimal = Map::new();
    minimal.insert("ok".into(), Value::Bool(obj.get("ok").and_then(|v| v.as_bool()).unwrap_or(true)));
    minimal.insert("truncated".into(), Value::Bool(true));
    minimal.insert("spill_path".into(), Value::String(spill_path.display().to_string()));
    minimal.insert("full_bytes".into(), Value::from(full.len()));
    minimal.insert("max_bytes".into(), Value::from(cap));
    write_stdout(&serde_json::to_vec(&Value::Object(minimal)).unwrap_or_default());
}

fn write_stdout(bytes: &[u8]) {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(bytes);
    let _ = out.write_all(b"\n");
    let _ = out.flush();
}

pub fn sha256_bytes(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub fn json_ok(fields: Vec<(&str, Value)>) -> Value {
    let mut m = Map::new();
    m.insert("ok".into(), Value::Bool(true));
    for (k, v) in fields {
        m.insert(k.to_string(), v);
    }
    Value::Object(m)
}

pub fn json_err(msg: &str, extra: Option<Value>) -> Value {
    let mut m = Map::new();
    m.insert("ok".into(), Value::Bool(false));
    m.insert("error".into(), Value::String(msg.to_string()));
    if let Some(Value::Object(e)) = extra {
        for (k, v) in e {
            m.insert(k, v);
        }
    }
    Value::Object(m)
}

pub fn fail(msg: impl std::fmt::Display, ws: Option<&Path>, cmd: &str) -> ! {
    emit(json_err(&msg.to_string(), None), ws, cmd, DEFAULT_MAX_BYTES, 0, None);
    std::process::exit(1);
}
