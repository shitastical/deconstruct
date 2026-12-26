use crate::core::normalize_stem;
use crate::db::set_meta;
use goblin::elf::Elf;
use goblin::mach::Mach;
use goblin::pe::PE;
use regex::Regex;
use rusqlite::Connection;
use std::collections::HashSet;
use std::fs;
use std::path::Path;

pub type SymRow = (String, String, String, String, i64, String);
pub type StrRow = (String, String, String);
pub type EdgeRow = (String, String, String);

pub struct Parsed {
    pub symbols: Vec<SymRow>,
    pub strings: Vec<StrRow>,
    pub edges: Vec<EdgeRow>,
}

impl Parsed {
    pub fn new() -> Self {
        Self { symbols: Vec::new(), strings: Vec::new(), edges: Vec::new() }
    }
    pub fn sym(&mut self, rel: &str, name: &str, addr: &str, size: i64, kind: &str) {
        if !name.is_empty() && name.len() <= 512 {
            self.symbols.push((rel.to_string(), name.to_string(), normalize_stem(name), addr.to_string(), size, kind.to_string()));
        }
    }
    fn text(&mut self, rel: &str, loc: &str, text: &str, max: usize) {
        let s = text.trim();
        if !s.is_empty() {
            self.strings.push((rel.to_string(), loc.to_string(), s.chars().take(max).collect()));
        }
    }
}

pub fn parse_native(path: &Path, rel: &str, data: &[u8], include_strings: bool) -> Parsed {
    let mut out = Parsed::new();
    if data.starts_with(b"\x7fELF") {
        if let Ok(elf) = Elf::parse(data) {
            for s in &elf.syms {
                if let Some(name) = elf.strtab.get_at(s.st_name) {
                    out.sym(rel, name, &format!("0x{:x}", s.st_value), s.st_size as i64, "elf_sym");
                }
            }
            for s in &elf.dynsyms {
                if let Some(name) = elf.dynstrtab.get_at(s.st_name) {
                    out.sym(rel, name, &format!("0x{:x}", s.st_value), s.st_size as i64, "elf_dynsym");
                }
            }
            for s in &elf.section_headers {
                if let Some(name) = elf.shdr_strtab.get_at(s.sh_name) {
                    if !name.is_empty() { out.sym(rel, name, "", 0, "elf_section"); }
                }
            }
        }
    } else if data.starts_with(b"MZ") {
        if let Ok(pe) = PE::parse(data) {
            for e in &pe.exports {
                if let Some(name) = e.name {
                    out.sym(rel, name, &format!("0x{:x}", e.rva), 0, "pe_export");
                }
            }
            for imp in &pe.imports {
                out.sym(rel, &imp.name, "", 0, "pe_import");
                out.edges.push((rel.to_string(), imp.dll.to_string(), "links_dll".to_string()));
            }
        }
    } else if data.len() >= 8 && (data.starts_with(b"\xcf\xfa\xed\xfe") || data.starts_with(b"\xfe\xed\xfa\xcf")
        || data.starts_with(b"\xce\xfa\xed\xfe") || data.starts_with(b"\xfe\xed\xfa\xce")
        || data.starts_with(b"\xca\xfe\xba\xbe") || data.starts_with(b"\xbe\xba\xfe\xca")) {
        match Mach::parse(data) {
            Ok(Mach::Fat(fat)) => {
                if let Ok(arches) = fat.arches() {
                    for arch in arches {
                        if let Ok(Mach::Binary(mach)) = Mach::parse(arch.slice(data)) {
                            collect_mach(&mach, rel, &mut out);
                        }
                    }
                }
            }
            Ok(Mach::Binary(mach)) => collect_mach(&mach, rel, &mut out),
            _ => {}
        }
    }
    if include_strings {
        extract_ascii_strings(data, rel, &mut out, 8000);
    }
    out
}

fn collect_mach(mach: &goblin::mach::MachO, rel: &str, out: &mut Parsed) {
    for s in mach.symbols.iter().flatten() {
        if let Ok((name, n)) = s {
            out.sym(rel, name.trim_start_matches('_'), &format!("0x{:x}", n.n_value), 0, "macho_sym");
        }
    }
    for lib in &mach.libs {
        out.edges.push((rel.to_string(), lib.to_string(), "links_lib".to_string()));
    }
}

fn extract_ascii_strings(data: &[u8], rel: &str, out: &mut Parsed, limit: usize) {
    let mut seen = HashSet::new();
    let mut i = 0usize;
    let mut count = 0usize;
    while i < data.len() && count < limit {
        let b = data[i];
        if (0x20..0x7f).contains(&b) {
            let start = i;
            while i < data.len() && (0x20..0x7f).contains(&data[i]) && i - start < 240 { i += 1; }
            let len = i - start;
            if len >= 5 {
                let s = String::from_utf8_lossy(&data[start..i]).trim().to_string();
                let clean = s.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '/' | '.' | ':' | '-' | '\\' | '@')).count();
                if clean * 100 / s.len().max(1) >= 60 && seen.insert(s.clone()) {
                    out.strings.push((rel.to_string(), format!("0x{:x}", start), s));
                    count += 1;
                }
            }
        } else {
            i += 1;
        }
    }
}

pub fn parse_dex(data: &[u8], rel: &str) -> Parsed {
    let mut out = Parsed::new();
    if !data.starts_with(b"dex\n") || data.len() < 0x70 { return out; }
    let le32 = |o: usize| -> u32 {
        data.get(o..o+4).and_then(|s| s.try_into().ok()).map(u32::from_le_bytes).unwrap_or(0)
    };
    let uleb = |p: &mut usize| -> u64 {
        let mut val = 0u64;
        let mut shift = 0;
        for _ in 0..5 {
            let Some(&b) = data.get(*p) else { break };
            *p += 1;
            val |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 { break; }
            shift += 7;
        }
        val
    };
    let string_count = le32(0x38).min(200000);
    let string_off = le32(0x3c) as usize;
    let method_count = le32(0x58).min(200000);
    let method_off = le32(0x5c) as usize;
    let mut strings: Vec<String> = Vec::with_capacity(string_count as usize);
    for i in 0..string_count {
        let off = le32(string_off + i as usize * 4) as usize;
        let mut p = off;
        let len = uleb(&mut p) as usize;
        if let Some(slice) = data.get(p..p.saturating_add(len.min(4096))) {
            let s = String::from_utf8_lossy(slice).to_string();
            strings.push(s.clone());
            out.text(rel, &format!("DEX_STR:{:x}", off), &s, 2000);
            if i < 40000 { out.sym(rel, &s, &format!("0x{:x}", off), 0, "dex_string"); }
        }
    }
    for i in 0..method_count {
        let base = method_off + i as usize * 8;
        if base + 8 > data.len() { break; }
        let name_idx = u16::from_le_bytes([data[base+4], data[base+5]]) as usize;
        if let Some(name) = strings.get(name_idx) {
            out.sym(rel, name, "", 0, "dex_method");
        }
    }
    out
}

pub fn parse_java_class(data: &[u8], rel: &str) -> Parsed {
    let mut out = Parsed::new();
    if data.len() < 10 || data[..4] != [0xca, 0xfe, 0xba, 0xbe] { return out; }
    let major = u16::from_be_bytes([data[6], data[7]]);
    if !(45..=75).contains(&major) { return out; }
    let cp_count = u16::from_be_bytes([data[8], data[9]]) as usize;
    let mut p = 10usize;
    let mut utf8: Vec<(usize, String)> = Vec::new();
    let mut class_names: Vec<u16> = Vec::new();
    let mut i = 1;
    while i < cp_count && p < data.len() {
        let tag = data[p]; p += 1;
        match tag {
            1 => {
                let len = u16::from_be_bytes([data[p], data[p+1]]) as usize;
                p += 2;
                if let Some(slice) = data.get(p..p+len) {
                    let s = String::from_utf8_lossy(slice).to_string();
                    out.text(rel, &format!("CP:{}", i), &s, 2000);
                    if s.len() <= 200 { out.sym(rel, &s, "", 0, "java_utf8"); }
                    utf8.push((i, s));
                }
                p += len;
            }
            3 | 4 => p += 4,
            5 | 6 => { p += 8; i += 1; }
            7 | 8 | 16 | 19 | 20 => {
                if p + 2 <= data.len() {
                    let idx = u16::from_be_bytes([data[p], data[p+1]]);
                    if tag == 7 { class_names.push(idx); }
                    p += 2;
                }
            }
            9 | 10 | 11 | 12 | 17 | 18 => p += 4,
            15 => p += 3,
            _ => break,
        }
        i += 1;
    }
    let map: std::collections::HashMap<usize, &str> = utf8.iter().map(|(k, v)| (*k, v.as_str())).collect();
    for idx in class_names {
        if let Some(name) = map.get(&(idx as usize)) {
            out.sym(rel, name, "", 0, "java_class");
        }
    }
    out
}

pub fn parse_wasm(data: &[u8], rel: &str) -> Parsed {
    let mut out = Parsed::new();
    if !data.starts_with(b"\0asm") || data.len() < 8 { return out; }
    let mut p = 8usize;
    while p < data.len() {
        let id = data[p]; p += 1;
        let (size, np) = read_uleb(data, p);
        if np <= p { break; }
        let end = (np + size as usize).min(data.len());
        let sec = &data[np..end];
        p = end;
        match id {
            2 | 7 => {
                let (count, mut q) = read_uleb(sec, 0);
                for _ in 0..count.min(100000) {
                    let (nl, q1) = read_uleb(sec, q);
                    q = q1;
                    let name = String::from_utf8_lossy(sec.get(q..q+nl as usize).unwrap_or(&[])).to_string();
                    q += nl as usize;
                    if id == 2 { let _ = read_uleb(sec, q); if q < sec.len() { q += 1; } } else { let _ = read_uleb(sec, q); }
                    if !name.is_empty() {
                        out.sym(rel, &name, "", 0, if id == 7 { "wasm_export" } else { "wasm_import" });
                    }
                }
            }
            0 => {
                if sec.starts_with(b"name") {
                    let mut q = 4usize;
                    while q + 1 < sec.len() {
                        let sub = sec[q]; q += 1;
                        let (sl, q1) = read_uleb(sec, q); q = q1;
                        let send = (q + sl as usize).min(sec.len());
                        if sub == 1 {
                            let (count, mut r) = read_uleb(sec, q);
                            for _ in 0..count.min(100000) {
                                let (idx, r1) = read_uleb(sec, r); r = r1;
                                let (nl, r2) = read_uleb(sec, r); r = r2;
                                let name = String::from_utf8_lossy(sec.get(r..r+nl as usize).unwrap_or(&[])).to_string();
                                r += nl as usize;
                                if !name.is_empty() { out.sym(rel, &name, &format!("fn:{}", idx), 0, "wasm_func"); }
                            }
                        }
                        q = send;
                    }
                }
            }
            11 => {
                let (count, mut q) = read_uleb(sec, 0);
                for _ in 0..count.min(10000) {
                    let _ = read_uleb(sec, q);
                    if q < sec.len() { q += 1; }
                    let (dl, q1) = read_uleb(sec, q); q = q1;
                    let chunk = sec.get(q..q+dl as usize).unwrap_or(&[]);
                    let s = String::from_utf8_lossy(chunk);
                    let alnum: String = s.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '/' || *c == '.' || *c == '-').collect();
                    if alnum.len() >= 5 {
                        out.text(rel, &format!("DATA:{:x}", q), &alnum.chars().take(1000).collect::<String>(), 1000);
                    }
                    q += dl as usize;
                }
            }
            _ => {}
        }
    }
    out
}

fn read_uleb(data: &[u8], mut p: usize) -> (u64, usize) {
    let mut val = 0u64;
    let mut shift = 0;
    for _ in 0..10 {
        let Some(&b) = data.get(p) else { break };
        p += 1;
        val |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 { break; }
        shift += 7;
    }
    (val, p)
}

struct MarshalReader<'a> {
    data: &'a [u8],
    pos: usize,
    refs: Vec<String>,
}

impl<'a> MarshalReader<'a> {
    fn byte(&mut self) -> Option<u8> {
        let b = *self.data.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }
    fn u32(&mut self) -> Option<u32> {
        let b = self.data.get(self.pos..self.pos+4)?;
        self.pos += 4;
        Some(u32::from_le_bytes(b.try_into().ok()?))
    }
    fn string(&mut self) -> Option<String> {
        let n = self.u32()? as usize;
        let s = String::from_utf8_lossy(self.data.get(self.pos..self.pos+n)?).to_string();
        self.pos += n;
        Some(s)
    }
    fn value(&mut self, depth: usize) -> Option<String> {
        if depth > 12 { return None; }
        let t = self.byte()? as char;
        let flag = (t as u8) & 0x80 != 0;
        let code = (t as u8) & 0x7f;
        let idx = self.refs.len();
        if flag {
            self.refs.push(String::new());
        }
        let res = match code {
            b'0' => Some("None".into()),
            b'F' => Some("False".into()),
            b'T' => Some("True".into()),
            b'N' => Some("...".into()),
            b'i' => self.u32().map(|v| v.to_string()),
            b'I' => self.data.get(self.pos..self.pos+8).map(|b| i64::from_le_bytes(b.try_into().unwrap()).to_string()).map(|s| { self.pos += 8; s }),
            b's' | b't' | b'u' => self.string(),
            b'(' | b'[' => {
                let n = self.u32()? as usize;
                let mut parts = Vec::new();
                for _ in 0..n.min(10000) {
                    if let Some(v) = self.value(depth + 1) { parts.push(v); }
                }
                Some(parts.join(","))
            }
            b'{' => {
                let mut parts = Vec::new();
                loop {
                    if self.pos >= self.data.len() { break; }
                    if self.data[self.pos] == b'0' { self.pos += 1; break; }
                    let k = self.value(depth + 1);
                    let v = self.value(depth + 1);
                    if let (Some(k), Some(v)) = (k, v) { parts.push(format!("{}:{}", k, v)); }
                }
                Some(parts.join(","))
            }
            b'c' => {
                for _ in 0..16 {
                    if self.u32().is_none() { break; }
                }
                let name = self.string().unwrap_or_default();
                for _ in 0..4 {
                    if self.value(depth + 1).is_none() { break; }
                }
                if flag && idx < self.refs.len() { self.refs[idx] = name.clone(); }
                Some(name)
            }
            b'?' | b'r' => {
                let n = self.u32()? as usize;
                self.refs.get(n).cloned()
            }
            b'R' => self.string(),
            b'f' | b'g' => { self.pos += 4; Some("float".into()) }
            b'y' | b'z' => { self.pos += 2; Some("bytes".into()) }
            b'l' => self.string(),
            _ => None,
        };
        let _ = idx;
        res
    }
    fn code_objects(&mut self, out: &mut Parsed, rel: &str, depth: usize) {
        if depth > 6 || self.pos >= self.data.len() { return; }
        let t = self.data[self.pos] as char;
        if t == 'c' {
            let start = self.pos;
            let s = self.value(0);
            if let Some(name) = s {
                out.sym(rel, &name, &format!("char:{}", start), 0, "pyc_code");
            }
        } else {
            // scan forward for next code object marker
            let _ = self.value(0);
        }
    }
}

pub fn parse_pyc(data: &[u8], rel: &str) -> Parsed {
    let mut out = Parsed::new();
    let Some(marshal_data) = pyc_marshal_offset(data) else { return out };
    let mut r = MarshalReader { data: &data[marshal_data..], pos: 0, refs: Vec::new() };
    // Walk top-level code object and nested consts via raw byte scan for code markers
    if let Some(code) = r.value(0) {
        out.sym(rel, &code, &format!("char:{}", marshal_data), 0, "pyc_code");
    }
    // Extract ASCII strings + dotted module names from bytecode
    let s = String::from_utf8_lossy(&data[marshal_data..]);
    let rx = Regex::new(r"[A-Za-z_][A-Za-z0-9_.]{3,120}").unwrap();
    let mut seen = HashSet::new();
    for m in rx.find_iter(&s) {
        let t = m.as_str();
        if seen.insert(t.to_string()) {
            out.sym(rel, t, "", 0, "pyc_name");
            if out.symbols.len() >= 8000 { break; }
        }
    }
    out
}

fn pyc_marshal_offset(data: &[u8]) -> Option<usize> {
    for off in [16usize, 12, 8, 4, 0] {
        if off < data.len() && (data[off] as u8 & 0x7f) == b'c' {
            return Some(off);
        }
    }
    None
}

pub fn extract_pyz(data: &[u8], out_dir: &Path, pymaj: u32, pymin: u32) -> usize {
    let host = (std::env::consts::OS, 3u32, 12u32);
    let _ = host;
    if !data.starts_with(b"PYZ\x00") || data.len() < 12 { return 0; }
    if pymaj != 3 || pymin != 12 { return 0; }
    let toc_pos = u32::from_be_bytes(data[8..12].try_into().unwrap()) as usize;
    if toc_pos >= data.len() { return 0; }
    let mut r = MarshalReader { data: &data[toc_pos..], pos: 0, refs: Vec::new() };
    let Some(list) = r.value(0) else { return 0 };
    let _ = fs::create_dir_all(out_dir);
    let count = list.split(',').filter(|s| !s.is_empty()).count();
    // Write a compact index of PYZ module names for FTS search
    let _ = fs::write(out_dir.join("PYZ_MODULES.txt"), list.replace(',', "\n"));
    count
}

pub fn import_ghidra_jsonl(conn: &Connection, path: &Path, rel: &str) -> (usize, usize, usize) {
    let mut s = 0usize; let mut e = 0usize; let mut st = 0usize;
    let Ok(text) = fs::read_to_string(path) else { return (0, 0, 0) };
    let mut syms = Vec::new();
    let mut edges = Vec::new();
    let mut strings: Vec<(String, String, String)> = Vec::new();
    for line in text.lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else { continue };
        let name = v.get("name").and_then(|x| x.as_str()).unwrap_or("");
        let addr = v.get("addr").and_then(|x| x.as_str()).unwrap_or("");
        let size = v.get("size").and_then(|x| x.as_i64()).unwrap_or(0);
        if !name.is_empty() {
            syms.push((rel.to_string(), name.to_string(), normalize_stem(name), addr.to_string(), size, "ghidra_func".to_string()));
        }
        for c in v.get("callers").and_then(|x| x.as_array()).into_iter().flatten() {
            if let Some(n) = c.as_str() { edges.push((n.to_string(), name.to_string(), "ghidra_call".to_string())); }
        }
        for c in v.get("callees").and_then(|x| x.as_array()).into_iter().flatten() {
            if let Some(n) = c.as_str() { edges.push((name.to_string(), n.to_string(), "ghidra_call".to_string())); }
        }
        for x in v.get("strings").and_then(|x| x.as_array()).into_iter().flatten() {
            if let Some(t) = x.as_str() { strings.push((rel.to_string(), format!("{}@{}", name, addr), t.chars().take(1000).collect::<String>())); }
        }
    }
    s = syms.len();
    let _ = conn.execute_batch("BEGIN");
    for row in &syms {
        let _ = conn.execute("INSERT INTO symbols(artifact,name,stem,addr,size,kind) VALUES(?1,?2,?3,?4,?5,?6)",
            rusqlite::params![row.0, row.1, row.2, row.3, row.4, row.5]);
    }
    let mut seen = HashSet::new();
    for row in edges {
        if seen.insert(row.clone()) {
            let _ = conn.execute("INSERT INTO edges(src_sym,dst_sym,kind) VALUES(?1,?2,?3)",
                rusqlite::params![row.0, row.1, row.2]);
            e += 1;
        }
    }
    for row in &strings {
        let _ = conn.execute("INSERT INTO strings_fts(artifact,loc,text) VALUES(?1,?2,?3)",
            rusqlite::params![row.0, row.1, row.2]);
    }
    st = strings.len();
    let _ = conn.execute_batch("COMMIT");
    set_meta(conn, "ghidra_jsonl_imported", "1");
    (s, e, st)
}
