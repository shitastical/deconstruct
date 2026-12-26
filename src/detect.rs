use crate::core::{load_registry, load_signatures, sha256_file, sha256_dir};
use serde_json::{json, Map, Value};
use std::fs;
use std::path::{Path, PathBuf};

pub struct Detection {
    pub kind: String,
    pub recommended_module: String,
    pub secondary_modules: Vec<String>,
    pub magic_hex: String,
    pub markers: Vec<String>,
    pub notes: Vec<String>,
    pub signatures: Vec<Value>,
    pub arch: Value,
    pub header: Option<Value>,
}

fn cpu_table() -> Value {
    json!({
      "mips32":  {"bits":32,"endian":"little","rizin":"mips","ghidra":"MIPS:LE:32:default"},
      "mips32_allegrex": {"bits":32,"endian":"little","rizin":"mips","ghidra":"MIPS:LE:32:allegrex"},
      "mips64_r5900": {"bits":64,"endian":"little","rizin":"mips","ghidra":"MIPS:LE:64:R5900"},
      "mips64":  {"bits":64,"endian":"big","rizin":"mips","ghidra":"MIPS:BE:64:default"},
      "ppc32":   {"bits":32,"endian":"big","rizin":"ppc","ghidra":"PowerPC:BE:32:default"},
      "ppc64":   {"bits":64,"endian":"big","rizin":"ppc","ghidra":"PowerPC:BE:64:default"},
      "x86_32":  {"bits":32,"endian":"little","rizin":"x86","ghidra":"x86:LE:32:default"},
      "x86_64":  {"bits":64,"endian":"little","rizin":"x86","ghidra":"x86:LE:64:default"},
      "arm32":   {"bits":32,"endian":"little","rizin":"arm","ghidra":"ARM:LE:32:v7"},
      "arm64":   {"bits":64,"endian":"little","rizin":"arm","ghidra":"AARCH64:LE:64:v8A"},
      "sh4":     {"bits":32,"endian":"little","rizin":"sh","ghidra":"SuperH:LE:32:SH-4"},
      "sh2":     {"bits":32,"endian":"big","rizin":"sh","ghidra":"SuperH:BE:32:SH-2"},
      "m68k":    {"bits":32,"endian":"big","rizin":"m68k","ghidra":"68000:BE:32:default"},
      "6502":    {"bits":8,"endian":"little","rizin":"6502","ghidra":""},
      "65816":   {"bits":16,"endian":"little","rizin":"6502","ghidra":""},
      "z80":     {"bits":8,"endian":"little","rizin":"z80","ghidra":""},
      "wasm":    {"bits":32,"endian":"little","rizin":"wasm","ghidra":""}
    })
}

pub fn arch_info(cpu: Option<&str>, endian: Option<&str>) -> Value {
    let table = cpu_table();
    let mut out = match cpu.and_then(|c| table.get(c)) {
        Some(v) => v.clone(),
        None => json!({"bits":64,"endian":"little","rizin":"x86","ghidra":"x86:LE:64:default"}),
    };
    if let Some(m) = out.as_object_mut() {
        m.insert("cpu".into(), Value::String(cpu.unwrap_or("unknown").to_string()));
        if let Some(e) = endian {
            if e == "little" || e == "big" {
                m.insert("endian".into(), Value::String(e.to_string()));
            }
        }
    }
    out
}

fn module_for(name: &str, platforms: &[String]) -> String {
    let low = name.to_lowercase();
    let p = platforms.join(" ").to_lowercase();
    if p.contains("wii") || p.contains("gamecube") || p.contains("playstation") || p.contains("xbox")
        || p.contains("nintendo") || p.contains("sega") || p.contains("atari") || p.contains("dreamcast")
        || p.contains("neo geo") || p.contains("game boy") || p.contains("nes") || p.contains("super nintendo")
        || p.contains("n64") || p.contains("commodore") || p.contains("amiga") || p.contains("zx spectrum")
        || p.contains("pc engine") || p.contains("wonderswan") || p.contains("virtual boy")
    {
        return "modules/consoles.md".into();
    }
    if low.contains("electron") || low.contains("asar") { return "modules/electron.md".into(); }
    if low.contains("hermes") || low.contains("dart") || low.contains("flutter") || low.contains("apk")
        || low.contains("dex") || low.contains("ipa") || low.contains("3dsx") || low.contains("cia")
    { return "modules/mobile.md".into(); }
    if low.contains("il2cpp") || low.contains("unity") || low.contains("unreal") || low.contains("godot")
        || low.contains("gamemaker") || low.contains("wasm") || low.contains("webassembly")
    { return "modules/games.md".into(); }
    if low.contains("pyinstaller") || low.contains("pyc") || low.contains("java class")
        || low.contains("beam") || low.contains("lua") || low.contains("ruby") || low.contains(".net")
        || low.contains("single-file") || low.contains("pdb")
    { return "modules/bytecode.md".into(); }
    if low.contains("pcap") || low.contains("har") || low.contains("http") || low.contains("binary formatter")
    { return "modules/network.md".into(); }
    if low.contains("sqlite") || low.contains("plist") || low.contains("zip") || low.contains("archive")
        || low.contains("registry") || low.contains("ole") || low.contains("pdf") || low.contains("database")
    { return "modules/data.md".into(); }
    "modules/web.md".into()
}

fn match_signatures(head: &[u8], ext: &str, sigs: &toml::Value) -> Vec<Value> {
    let head_hex = hex::encode(&head[..head.len().min(64)]);
    let mut matches: Vec<(i32, Value)> = Vec::new();
    if let Some(table) = sigs.get("signature").and_then(|v| v.as_table()) {
        for (key, val) in table {
            let mut score = 0i32;
            let mut matched_magic = String::new();
            let mut exact_ext = false;
            if let Some(magics) = val.get("magic").and_then(|v| v.as_array()) {
                for m in magics {
                    if let Some(h) = m.as_str() {
                        if h.len() >= 6 && head_hex.starts_with(h) {
                            score += (h.len() / 2) as i32 * 3;
                            if matched_magic.is_empty() { matched_magic = h.to_string(); }
                            break;
                        }
                    }
                }
            }
            if let Some(exts) = val.get("extensions").and_then(|v| v.as_array()) {
                for e in exts {
                    if let Some(s) = e.as_str() {
                        if !ext.is_empty() && ext == s.to_lowercase() {
                            exact_ext = true;
                            score += 8;
                            break;
                        }
                    }
                }
            }
            if score == 0 { continue; }
            if matched_magic.is_empty() && !exact_ext { continue; }
            if matched_magic.is_empty() && score < 8 { continue; }
            let mut obj = Map::new();
            obj.insert("id".into(), Value::String(key.clone()));
            obj.insert("name".into(), Value::String(val.get("name").and_then(|v| v.as_str()).unwrap_or(key).to_string()));
            if !matched_magic.is_empty() { obj.insert("magic".into(), Value::String(matched_magic)); }
            if let Some(c) = val.get("cpu").and_then(|v| v.as_str()) { obj.insert("cpu".into(), Value::String(c.to_string())); }
            if let Some(e) = val.get("endian").and_then(|v| v.as_str()) { obj.insert("endian".into(), Value::String(e.to_string())); }
            if let Some(p) = val.get("platforms") {
                obj.insert("platforms".into(), serde_json::to_value(p).unwrap_or(Value::Null));
            }
            matches.push((score, Value::Object(obj)));
        }
    }
    matches.sort_by(|a, b| b.0.cmp(&a.0));
    matches.into_iter().take(6).map(|(_, v)| v).collect()
}

pub fn header_details(path: &Path, head: &[u8], _ext: &str) -> Option<Value> {
    if head.len() < 16 { return None; }
    let be32 = |o: usize| -> u32 { u32::from_be_bytes([head[o], head[o+1], head[o+2], head[o+3]]) };
    let le32 = |o: usize| -> u32 { u32::from_le_bytes([head[o], head[o+1], head[o+2], head[o+3]]) };
    let ascii = |a: usize, b: usize| -> String {
        head.get(a..b).unwrap_or(&[]).iter().map(|&c| if (0x20..0x7f).contains(&c) { c as char } else { '.' }).collect()
    };

    if head.starts_with(b"PS-X EXE") && head.len() >= 0x30 {
        return Some(json!({"format":"PS-X EXE","platform":"PlayStation","cpu":"mips32",
            "entry":format!("0x{:08x}", le32(0x10)),"gp0":format!("0x{:08x}", le32(0x14)),
            "load_addr":format!("0x{:08x}", le32(0x18)),"image_size":le32(0x1c)}));
    }
    if matches!(&head[..3.min(head.len())], b"FWS" | b"CWS" | b"ZWS") && head.len() >= 8 {
        let sig = String::from_utf8_lossy(&head[..3]).to_string();
        return Some(json!({"format":"SWF Flash","signature":sig,"version":head[3],
            "declared_length":u32::from_le_bytes([head[4],head[5],head[6],head[7]]),
            "compressed": sig != "FWS"}));
    }
    if head.starts_with(b"\x00PBP") && head.len() >= 40 {
        let offs: Vec<u32> = (0..8).map(|i| le32(8 + i * 4)).collect();
        return Some(json!({"format":"PBP (PSP EBOOT)","platform":"PlayStation Portable","cpu":"mips32_allegrex",
            "member_offsets":offs}));
    }
    if head.starts_with(b"XBEH") {
        return Some(json!({"format":"XBE","platform":"Xbox","cpu":"x86_32","base":format!("0x{:08x}", le32(0x104)),
            "cert_addr":format!("0x{:08x}", le32(0x118)),"section_count":le32(0x11c)}));
    }
    if head.starts_with(b"XEX2") {
        return Some(json!({"format":"XEX2","platform":"Xbox 360","cpu":"ppc64"}));
    }
    if head.starts_with(b"SCE\x00") {
        return Some(json!({"format":"SCE SELF","platform":"PlayStation 3/Vita","cpu":"ppc64"}));
    }
    if head.starts_with(b"NES\x1a") {
        return Some(json!({"format":"iNES","platform":"NES","cpu":"6502",
            "prg_banks":head[4],"chr_banks":head[5],"mapper":(head[6] >> 4) | (head[7] & 0xf0)}));
    }
    if head.starts_with(&[0x80, 0x37, 0x12, 0x40]) || head.starts_with(&[0x37, 0x80, 0x40, 0x12])
        || head.starts_with(&[0x40, 0x12, 0x37, 0x80]) {
        let order = if head[0] == 0x80 { "z64 (big)" } else if head[0] == 0x37 { "v64 (16-swapped)" } else { "n64 (little)" };
        return Some(json!({"format":"Nintendo 64 ROM","platform":"Nintendo 64","cpu":"mips64",
            "byte_order":order,"title":ascii(0x20,0x34).trim_matches('\0')}));
    }
    if head.starts_with(b"3DSX") {
        return Some(json!({"format":"3DSX","platform":"Nintendo 3DS","cpu":"arm32"}));
    }
    if head.starts_with(b"PFS0") {
        return Some(json!({"format":"PFS0","platform":"Nintendo Switch","cpu":"arm64"}));
    }
    if head.starts_with(b"NCA3") || head.starts_with(b"NCA2") {
        return Some(json!({"format":"NCA","platform":"Nintendo Switch","cpu":"arm64"}));
    }
    if head.starts_with(b"HEAD") && head.len() >= 0x20 {
        return Some(json!({"format":"XCI","platform":"Nintendo Switch","cpu":"arm64"}));
    }
    if head.starts_with(b"MEI\x0c\x0b\x0a\x0b\x0e") {
        return Some(json!({"format":"PyInstaller CArchive","packed":true}));
    }
    if head.starts_with(b"UPX!") {
        return Some(json!({"format":"UPX packed","packed":true}));
    }
    if head.starts_with(b"dex\n") && head.len() >= 0x70 {
        return Some(json!({"format":"DEX","platform":"Android","cpu":"arm32",
            "string_ids":le32(0x38),"type_ids":le32(0x40),"method_ids":le32(0x58),"class_defs":le32(0x60)}));
    }
    // GameCube / Wii disc magic at 0x18 / 0x1C
    if head.len() >= 0x60 && (be32(0x18) == 0x5D1C9EA3 || be32(0x1C) == 0xC2339F3D) {
        let wii = be32(0x18) == 0x5D1C9EA3;
        return Some(json!({"format":"GCM disc","platform":if wii {"Nintendo Wii"} else {"Nintendo GameCube"},
            "cpu":"ppc32","game_id":ascii(0,4),"title":ascii(0x20,0x60).trim_matches('\0'),
            "dol_offset":be32(0x420),"fst_offset":be32(0x424)}));
    }
    // DOL: 0x100-byte big-endian header with plausible section offsets
    if head.len() >= 0x100 {
        let mut sections = 0usize;
        let mut valid = true;
        let file_len = fs::metadata(path).map(|m| m.len() as u32).unwrap_or(0);
        for i in 0..18 {
            let off = be32(i * 4);
            let size = be32(0x90 + i * 4);
            if size > 0 {
                sections += 1;
                if off == 0 || off.saturating_add(size) > file_len.max(0x100) {
                    valid = false;
                    break;
                }
            }
        }
        let entry = be32(0xe0);
        let pad_ok = head[0xe4..0x100].iter().all(|&b| b == 0);
        if valid && sections > 0 && pad_ok && (0x80000000..0x90000000).contains(&entry) {
            return Some(json!({"format":"DOL executable","platform":"GameCube/Wii","cpu":"ppc32",
                "endian":"big","entry":format!("0x{:08x}", entry),"bss_addr":format!("0x{:08x}", be32(0xd8)),
                "bss_size":be32(0xdc),"sections":sections}));
        }
    }
    // ELF header details (MIPS e_flags reveal PS2 / PSP / N64)
    if head.starts_with(b"\x7fELF") && head.len() >= 0x30 {
        let class = head[4];
        let little = head[5] == 1;
        let e_type = if little { u16::from_le_bytes([head[16], head[17]]) } else { u16::from_be_bytes([head[16], head[17]]) };
        let e_machine = if little { u16::from_le_bytes([head[18], head[19]]) } else { u16::from_be_bytes([head[18], head[19]]) };
        let flags_off = if class == 2 { 0x30 } else { 0x24 };
        let e_flags = if little { le32(flags_off) } else { be32(flags_off) };
        let (cpu, platform) = match (e_machine, e_flags & 0x00ff0000, little) {
            (8, 0x00920000, _) => ("mips64_r5900", "PlayStation 2"),
            (8, 0x00100000, _) => ("mips32_allegrex", "PlayStation Portable"),
            (8, _, true) => ("mips32", "MIPS little-endian"),
            (8, _, false) => ("mips64", "MIPS big-endian"),
            (20, _, false) => ("ppc32", "Wii U / GameCube / Wii"),
            (21, _, false) => ("ppc64", "PlayStation 3 / Xbox 360"),
            (183, _, true) => ("arm64", "Nintendo Switch / ARM64"),
            (40, _, true) => ("arm32", "ARM"),
            (3, _, true) => ("x86_32", "x86"),
            (62, _, true) => ("x86_64", "x86-64"),
            (243, _, true) => ("arm64", "ARM64"),
            (_, _, _) => ("unknown", "ELF"),
        };
        let _ = e_type;
        return Some(json!({"format":"ELF","platform":platform,"cpu":cpu,
            "bits":if class == 2 { 64 } else { 32 },"endian":if little {"little"} else {"big"},
            "e_machine":e_machine,"e_flags":format!("0x{:08x}", e_flags)}));
    }
    // PE header details
    if head.starts_with(b"MZ") && head.len() >= 0x40 {
        let pe = le32(0x3c) as usize;
        if head.get(pe..pe+4) == Some(b"PE\0\0") && head.len() >= pe + 24 {
            let machine = u16::from_le_bytes([head[pe+4], head[pe+5]]);
            let sections = u16::from_le_bytes([head[pe+6], head[pe+7]]);
            let timestamp = le32(pe+8);
            let opt_magic = u16::from_le_bytes([head[pe+24], head[pe+25]]);
            let (bits, cpu, pe_type) = match (machine, opt_magic) {
                (0x8664, 0x20b) => (64, "x86_64", "PE32+"),
                (0x14c, 0x10b) => (32, "x86_32", "PE32"),
                (0xaa64, 0x20b) => (64, "arm64", "PE32+"),
                (0x1c0 | 0x1c4, 0x10b) => (32, "arm32", "PE32"),
                (0x8664, _) => (64, "x86_64", "PE"),
                (0x14c, _) => (32, "x86_32", "PE"),
                _ => (if opt_magic == 0x20b { 64 } else { 32 }, "unknown", "PE"),
            };
            let entry_rva = head.get(pe+40..pe+44).and_then(|s| s.try_into().ok())
                .map(|b| format!("0x{:x}", u32::from_le_bytes(b))).unwrap_or_default();
            return Some(json!({"format": pe_type, "platform": "Windows", "cpu": cpu,
                "bits": bits, "machine": format!("0x{:04x}", machine),
                "sections": sections, "timestamp": timestamp, "entry_rva": entry_rva}));
        }
    }
    // Mach-O / Java class disambiguation
    if head.starts_with(b"\xca\xfe\xba\xbe") && _ext == "class" {
        return Some(json!({"format":"Java class file","cpu":"jvm"}));
    }
    // WAD header (size, 0x00010000 version at +4)
    if head.len() >= 0x20 && be32(4) == 0x00010000 && le32(0) >= 0x20 && le32(0) < 16 * 1024 * 1024 {
        return Some(json!({"format":"WAD","platform":"Nintendo Wii","cpu":"ppc32"}));
    }
    None
}

pub fn detect(target: &Path) -> Detection {
    let reg = load_registry();
    let sigs = load_signatures();
    let ext = target.extension().and_then(|s| s.to_str()).unwrap_or("").to_lowercase();
    let mut secondary: Vec<String> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    let mut markers: Vec<String> = Vec::new();
    let mut header: Option<Value> = None;
    let mut signatures: Vec<Value> = Vec::new();

    let (kind, module, magic_hex, _head_bytes) = if target.is_dir() {
        let mut names = std::collections::HashSet::new();
        let mut sample_paths: Vec<String> = Vec::new();
        let mut count = 0usize;
        walk_dir(target, target, &mut names, &mut sample_paths, &mut count);
        let k = if names.contains("app.asar") || names.contains("electron.asar") || names.contains("electron.exe") {
            "bundle.electron"
        } else if names.contains("libflutter.so") || names.contains("libapp.so") || names.contains("flutter_assets") {
            "mobile.flutter"
        } else if names.contains("AndroidManifest.xml") || names.contains("classes.dex") {
            "mobile.apk"
        } else if names.contains("Info.plist") && sample_paths.iter().any(|p| p.ends_with(".app")) {
            "mobile.ipa"
        } else if names.contains("global-metadata.dat") || names.contains("libil2cpp.so") {
            "game.il2cpp"
        } else if names.iter().any(|n| n.ends_with(".map") || n.ends_with(".js") || n.ends_with(".mjs")) {
            "bundle.web"
        } else {
            "text.generic"
        };
        for m in ["app.asar", "electron.exe", "libflutter.so", "libapp.so", "AndroidManifest.xml", "classes.dex", "Info.plist", "global-metadata.dat", "libil2cpp.so"] {
            if names.contains(m) { markers.push(m.into()); }
        }
        let module = reg.get("formats").and_then(|v| v.get(k)).and_then(|v| v.get("module"))
            .and_then(|v| v.as_str()).unwrap_or("modules/web.md").to_string();
        (k.to_string(), module, String::new(), Vec::new())
    } else {
        let head = read_head(target, 65536);
        let hex = hex::encode(&head[..head.len().min(32)]);
        signatures = match_signatures(&head, &ext, &sigs);
        header = header_details(target, &head, &ext);
        let hstr = head.iter().map(|&b| b as char).collect::<String>();
        for m in ["Go buildinf", "runtime.goexit", "rustc/", "_ZN4core", "RUST_BACKTRACE",
                  "mscorlib", "BSJB", "sourceMappingURL", "webpackChunk", "UPX!", "MEI\u{0c}\u{0b}\u{0a}\u{0b}\u{0e}",
                  "libil2cpp.so", "global-metadata.dat", "UnityFS", "UE4", "NKIT", "libhermes.so"] {
            if hstr.contains(m) { markers.push(m.to_string()); }
        }
        let pyi = crate::unpack::has_pyi_cookie(target);
        if pyi {
            header = Some(json!({"format":"PyInstaller CArchive","packed":true}));
            markers.push("MEI\\x0c\\x0b\\x0a\\x0b\\x0e".into());
        }
        let k = if pyi || head.starts_with(b"MEI\x0c") || head.starts_with(b"UPX!") { "packer.binary" }
            else if head.starts_with(b"GDPC") || head.starts_with(b"IWAD") || head.starts_with(b"PWAD")
                || head.starts_with(b"PACK") || head.starts_with(b"SARC") || head.starts_with(b"Yaz0")
                || head.starts_with(b"UnityFS") || head.starts_with(b"FWS") || head.starts_with(b"CWS") || head.starts_with(b"ZWS") { "game.container" }
            else if ext == "class" { "bytecode.java" }
            else if head.starts_with(b"\x7fELF") { "native.elf" }
            else if head.starts_with(b"MZ") { "native.pe" }
            else if matches!(hex.as_str(), s if s.starts_with("feedface") || s.starts_with("feedfacf")
                || s.starts_with("cefaedfe") || s.starts_with("cffaedfe") || s.starts_with("cafebabe") || s.starts_with("bebafeca")) { "native.macho" }
            else if head.starts_with(b"\0asm") || ext == "wasm" { "native.wasm" }
            else if head.starts_with(b"SQLite format 3\0") || matches!(ext.as_str(), "sqlite" | "sqlite3" | "db") { "data.sqlite" }
            else if head.starts_with(b"bplist00") || ext == "plist" { "data.plist" }
            else if head.starts_with(b"\xc6\x1f\xbc\x03") { "mobile.hermes" }
            else if head.starts_with(b"\xf5\xf5\xdc\xdc") { "mobile.flutter" }
            else if head.starts_with(b"PK\x03\x04") || head.starts_with(b"PK\x05\x06") {
                if matches!(ext.as_str(), "apk" | "aab") { "mobile.apk" }
                else if ext == "ipa" { "mobile.ipa" }
                else if ext == "jar" { "bytecode.java" }
                else { "archive.zip" }
            }
            else if head.starts_with(b"PS-X EXE") || head.starts_with(b"\x00PBP") || head.starts_with(b"XBEH")
                || head.starts_with(b"XEX2") || head.starts_with(b"SCE\0") || head.starts_with(b"dex\n") || head.starts_with(b"3DSX")
                || head.starts_with(b"PFS0") || head.starts_with(b"NCA3") || head.starts_with(b"NCA2")
                || head.starts_with(b"HEAD") || head.starts_with(b"NES\x1a") { "console.binary" }
            else if head.starts_with(b"\x80\x37\x12\x40") || head.starts_with(b"\x37\x80\x40\x12")
                || head.starts_with(b"\x40\x12\x37\x80") || (head.len() >= 0x60
                    && (u32::from_be_bytes([head[0x18],head[0x19],head[0x1a],head[0x1b]]) == 0x5d1c9ea3
                        || u32::from_be_bytes([head[0x1c],head[0x1d],head[0x1e],head[0x1f]]) == 0xc2339f3d)) { "console.rom" }
            else if ext == "asar" { "bundle.electron" }
            else if ext == "map" { "text.source_map" }
            else if matches!(ext.as_str(), "js" | "mjs" | "cjs" | "ts" | "jsx" | "tsx" | "html") { "bundle.web" }
            else if matches!(ext.as_str(), "pyc" | "pyo") { "bytecode.python" }
            else if matches!(ext.as_str(), "dol" | "xbe" | "xex" | "pbp" | "prx") { "console.binary" }
            else if matches!(ext.as_str(), "z64" | "v64" | "n64" | "nes" | "gba" | "nds" | "gcm") { "console.rom" }
            else if matches!(ext.as_str(), "zip" | "7z" | "gz" | "bz2" | "xz" | "zst" | "tar") { "archive.zip" }
            else { "text.generic" };

        let module = match reg.get("formats").and_then(|v| v.get(k)).and_then(|v| v.get("module")).and_then(|v| v.as_str()) {
            Some(m) => m.to_string(),
            None => signatures.first().and_then(|s| s.get("name").and_then(|n| n.as_str()))
                .map(|n| module_for(n, &[])).unwrap_or_else(|| "modules/web.md".to_string()),
        };
        (k.to_string(), module, hex, head)
    };

    if kind.starts_with("native.") || kind == "console.binary" || kind == "console.rom" {
        secondary.push("modules/consoles.md".into());
    }
    if kind.starts_with("bytecode.") {
        secondary.push("modules/bytecode.md".into());
    }
    if kind.starts_with("data.") || kind.starts_with("archive.") {
        secondary.push("modules/data.md".into());
    }
    if markers.iter().any(|m| m == "Go buildinf" || m == "runtime.goexit" || m == "rustc/" || m.starts_with("_ZN4core")) {
        secondary.push("modules/go_rust.md".into());
        notes.push("Go/Rust runtime marker".into());
    }
    if markers.iter().any(|m| m == "mscorlib" || m == "BSJB") {
        secondary.push("modules/dotnet.md".into());
        notes.push(".NET CLR marker".into());
    }
    if markers.iter().any(|m| m == "libil2cpp.so" || m == "global-metadata.dat" || m == "UnityFS") {
        secondary.push("modules/games.md".into());
        notes.push("Unity/IL2CPP marker".into());
    }
    secondary.dedup();
    secondary.sort();

    let cpu = header.as_ref().and_then(|h| h.get("cpu")).and_then(|v| v.as_str())
        .or_else(|| signatures.first().and_then(|s| s.get("cpu")).and_then(|v| v.as_str()));
    let endian = header.as_ref().and_then(|h| h.get("endian")).and_then(|v| v.as_str())
        .or_else(|| signatures.first().and_then(|s| s.get("endian")).and_then(|v| v.as_str()));
    let arch = arch_info(cpu, endian);

    Detection {
        kind,
        recommended_module: module,
        secondary_modules: secondary,
        magic_hex,
        markers,
        notes,
        signatures,
        arch,
        header,
    }
}

pub fn hash_target(target: &Path) -> (String, u64) {
    if target.is_file() {
        let size = fs::metadata(target).map(|m| m.len()).unwrap_or(0);
        (sha256_file(target), size)
    } else {
        let mut size = 0u64;
        if let Ok(rd) = fs::read_dir(target) {
            for e in rd.flatten() {
                if let Ok(m) = e.metadata() {
                    if m.is_file() { size += m.len(); }
                }
            }
        }
        (sha256_dir(target, 2000), size)
    }
}

fn read_head(path: &Path, max: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    if let Ok(f) = fs::File::open(path) {
        use std::io::Read;
        let _ = f.take(max as u64).read_to_end(&mut buf);
    }
    buf
}

fn walk_dir(root: &Path, cur: &Path, names: &mut std::collections::HashSet<String>,
            samples: &mut Vec<String>, count: &mut usize) {
    if *count > 3000 { return; }
    let Ok(rd) = fs::read_dir(cur) else { return };
    let mut items: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
    items.sort();
    for p in items {
        if *count > 3000 { break; }
        let name = p.file_name().unwrap_or_default().to_string_lossy().to_string();
        if matches!(name.as_str(), ".git" | "__pycache__" | "node_modules" | ".venv" | "venv") { continue; }
        *count += 1;
        names.insert(name.clone());
        if samples.len() < 500 {
            samples.push(p.strip_prefix(root).unwrap_or(&p).display().to_string());
        }
        if p.is_dir() { walk_dir(root, &p, names, samples, count); }
    }
}
