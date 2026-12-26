use crate::core::inside;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs;
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn extract_zip(zip_path: &Path, out_dir: &Path) -> Result<usize, String> {
    let file = fs::File::open(zip_path).map_err(|e| e.to_string())?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| e.to_string())?;
    let mut count = 0usize;
    fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    for i in 0..archive.len() {
        let mut member = archive.by_index(i).map_err(|e| e.to_string())?;
        let rel = member.name().replace('\\', "/");
        let dest = out_dir.join(&rel);
        if !inside(out_dir, &dest) { continue; }
        if member.is_dir() {
            let _ = fs::create_dir_all(&dest);
            continue;
        }
        if let Some(parent) = dest.parent() { let _ = fs::create_dir_all(parent); }
        if let Ok(mut out) = fs::File::create(&dest) {
            let _ = std::io::copy(&mut member, &mut out);
            count += 1;
        }
    }
    Ok(count)
}

pub fn extract_asar(asar_path: &Path, out_dir: &Path) -> Result<usize, String> {
    let mut f = fs::File::open(asar_path).map_err(|e| e.to_string())?;
    let mut head = [0u8; 8];
    f.read_exact(&mut head).map_err(|e| e.to_string())?;
    let first = u32::from_le_bytes(head[0..4].try_into().unwrap());
    let header_size = u32::from_le_bytes(head[4..8].try_into().unwrap()) as usize;
    if header_size <= 4 || header_size > 256 * 1024 * 1024 {
        return Err("Invalid ASAR header size".into());
    }
    let mut blob = vec![0u8; header_size];
    f.read_exact(&mut blob).map_err(|e| e.to_string())?;
    let body = if first >= 4 { &blob[4..] } else { &blob[..] };
    let header: Value = serde_json::from_slice(body)
        .or_else(|_| {
            let start = match blob.iter().position(|&b| b == b'{') {
                Some(s) => s,
                None => return Err(serde_json::Error::io(std::io::Error::other("no JSON"))),
            };
            let slice = &blob[start..];
            let end = slice.iter().rposition(|&b| b != 0).unwrap_or(slice.len());
            serde_json::from_slice(&slice[..end])
        })
        .map_err(|e| format!("ASAR header parse failed: {}", e))?;
    let base = 8u64 + header_size as u64;
    fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    let mut count = 0usize;
    walk_asar(&header, out_dir, &mut f, base, out_dir, &mut count);
    Ok(count)
}

fn asar_num(v: Option<&Value>) -> Option<u64> {
    match v {
        Some(Value::Number(n)) => n.as_u64(),
        Some(Value::String(s)) => s.parse::<u64>().ok(),
        _ => None,
    }
}

fn walk_asar(node: &Value, root: &Path, f: &mut fs::File, base: u64,
             prefix: &Path, count: &mut usize) {
    let Some(files) = node.get("files").and_then(|v| v.as_object()) else { return };
    for (name, entry) in files {
        let dest = prefix.join(name);
        if !inside(root, &dest) { continue; }
        if let Some(children) = entry.get("files") {
            let _ = fs::create_dir_all(&dest);
            walk_asar(children, root, f, base, &dest, count);
        } else if let (Some(off), Some(size)) = (
            asar_num(entry.get("offset")),
            asar_num(entry.get("size")),
        ) {
            if entry.get("unpacked").and_then(|v| v.as_bool()).unwrap_or(false) || size > 256 * 1024 * 1024 {
                continue;
            }
            if let Some(parent) = dest.parent() { let _ = fs::create_dir_all(parent); }
            if f.seek(std::io::SeekFrom::Start(base + off)).is_ok() {
                if let Ok(mut out) = fs::File::create(&dest) {
                    let mut rem = size;
                    let mut buf = [0u8; 1 << 20];
                    while rem > 0 {
                        let want = (rem as usize).min(buf.len());
                        match f.read(&mut buf[..want]) {
                            Ok(0) => break,
                            Ok(n) => { let _ = out.write_all(&buf[..n]); rem -= n as u64; }
                            Err(_) => break,
                        }
                    }
                    *count += 1;
                }
            }
        }
    }
}

pub fn extract_source_map(map_path: &Path, out_dir: &Path) -> usize {
    let Ok(text) = fs::read_to_string(map_path) else { return 0 };
    let Ok(data) = serde_json::from_str::<Value>(&text) else { return 0 };
    let (Some(sources), Some(contents)) = (
        data.get("sources").and_then(|v| v.as_array()),
        data.get("sourcesContent").and_then(|v| v.as_array()),
    ) else { return 0 };
    let mut count = 0usize;
    for (src, content) in sources.iter().zip(contents.iter()) {
        let (Some(src), Some(content)) = (src.as_str(), content.as_str()) else { continue };
        let clean = src.split("://").last().unwrap_or(src).trim_start_matches('/').replace('\\', "/");
        let parts: Vec<&str> = clean.split('/').filter(|p| !p.is_empty() && *p != "." && *p != "..").collect();
        if parts.is_empty() { continue; }
        let dest = out_dir.join(parts.join("/"));
        if !inside(out_dir, &dest) { continue; }
        if let Some(parent) = dest.parent() { let _ = fs::create_dir_all(parent); }
        if fs::write(&dest, content).is_ok() { count += 1; }
    }
    count
}

pub fn has_pyi_cookie(path: &Path) -> bool {
    const MAGIC: &[u8] = b"MEI\x0c\x0b\x0a\x0b\x0e";
    let Ok(mut f) = fs::File::open(path) else { return false };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    if len < MAGIC.len() as u64 { return false; }
    let mut end = len;
    while end > 0 {
        let start = end.saturating_sub(8192);
        let want = (end - start) as usize;
        if f.seek(std::io::SeekFrom::Start(start)).is_err() { return false; }
        let mut buf = vec![0u8; want];
        if f.read_exact(&mut buf).is_err() { return false; }
        if buf.windows(MAGIC.len()).any(|w| w == MAGIC) { return true; }
        if start == 0 { break; }
        end = start + MAGIC.len() as u64 - 1;
    }
    false
}

pub fn extract_pyinstaller(exe: &Path, out_dir: &Path) -> Result<(usize, Value), String> {
    const MAGIC: &[u8] = b"MEI\x0c\x0b\x0a\x0b\x0e";
    let mut f = fs::File::open(exe).map_err(|e| e.to_string())?;
    let file_len = f.metadata().map_err(|e| e.to_string())?.len();
    let mut cookie_pos: Option<u64> = None;
    let mut end = file_len;
    while end > 0 && cookie_pos.is_none() {
        let start = end.saturating_sub(8192);
        let len = (end - start) as usize;
        f.seek(std::io::SeekFrom::Start(start)).map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; len];
        f.read_exact(&mut buf).map_err(|e| e.to_string())?;
        if let Some(pos) = buf.windows(MAGIC.len()).rposition(|w| w == MAGIC) {
            cookie_pos = Some(start + pos as u64);
        }
        if start == 0 { break; }
        end = start + MAGIC.len() as u64 - 1;
    }
    let cookie = cookie_pos.ok_or("PyInstaller cookie not found")?;
    f.seek(std::io::SeekFrom::Start(cookie)).map_err(|e| e.to_string())?;
    let mut cbuf = [0u8; 88];
    let n = f.read(&mut cbuf).map_err(|e| e.to_string())?;
    let ver21 = cbuf[24..n.min(88)].windows(6).any(|w| w.eq_ignore_ascii_case(b"python"));
    let cookie_size = if ver21 { 88u64 } else { 24u64 };
    let be32 = |a: usize| u32::from_be_bytes(cbuf[a..a+4].try_into().unwrap());
    let (pkg_len, toc, toc_len, pyver) = (be32(8), be32(12), be32(16), be32(20));
    let tail = file_len.saturating_sub(cookie + cookie_size);
    let overlay_pos = file_len.saturating_sub(pkg_len as u64 + tail);
    let toc_pos = overlay_pos.saturating_add(toc as u64);
    let pymaj = if pyver >= 100 { pyver / 100 } else { pyver / 10 };
    let pymin = if pyver >= 100 { pyver % 100 } else { pyver % 10 };
    fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    f.seek(std::io::SeekFrom::Start(toc_pos)).map_err(|e| e.to_string())?;
    let mut toc_buf = vec![0u8; toc_len as usize];
    f.read_exact(&mut toc_buf).map_err(|e| e.to_string())?;
    let mut pos = 0usize;
    let mut entries: Vec<(u64, usize, u8, u8, String)> = Vec::new();
    while pos + 4 <= toc_buf.len() {
        let entry_size = u32::from_be_bytes(toc_buf[pos..pos+4].try_into().unwrap()) as usize;
        if entry_size < 18 || pos + entry_size > toc_buf.len() { break; }
        let e = &toc_buf[pos+4..pos+entry_size];
        let entry_pos = u32::from_be_bytes(e[0..4].try_into().unwrap()) as u64;
        let cmpr_size = u32::from_be_bytes(e[4..8].try_into().unwrap()) as usize;
        let flag = e[12];
        let kind = e[13];
        let name = String::from_utf8_lossy(&e[14..]).trim_end_matches('\0').to_string();
        let clean = name.trim_start_matches('/').replace('\\', "/").replace("..", "__");
        if !clean.is_empty() && kind != b'd' && kind != b'o' {
            entries.push((overlay_pos + entry_pos, cmpr_size, flag, kind, clean));
        }
        pos += entry_size;
    }
    let mut pyc_magic: Option<Vec<u8>> = None;
    let mut pyz_entries = 0usize;
    let mut extracted = 0usize;
    for (off, size, flag, kind, name) in entries {
        if size > 256 * 1024 * 1024 { continue; }
        if f.seek(std::io::SeekFrom::Start(off)).is_err() { continue; }
        let mut raw = vec![0u8; size];
        if f.read_exact(&mut raw).is_err() { continue; }
        let data = if flag == 1 {
            let mut dec = flate2::read::ZlibDecoder::new(&raw[..]);
            let mut out = Vec::new();
            let _ = dec.read_to_end(&mut out);
            out
        } else { raw };
        if matches!(kind, b'M' | b'm' | b'z' | b'Z') && data.len() >= 4 && data[2] == b'\r' && data[3] == b'\n' {
            pyc_magic = Some(data[..4].to_vec());
        }
        let is_pyc = matches!(kind, b's' | b'M' | b'm');
        let mut dest = out_dir.join(&name);
        if !inside(out_dir, &dest) { continue; }
        if is_pyc {
            let s = dest.to_string_lossy().to_string();
            dest = PathBuf::from(if s.ends_with(".pyc") { s } else { s + ".pyc" });
        }
        if let Some(parent) = dest.parent() { let _ = fs::create_dir_all(parent); }
        let out_bytes = if is_pyc && data.len() >= 4 && data[2] != b'\r' {
            let mut hdr = pyc_magic.clone().unwrap_or_else(|| {
                let v = (pymaj * 10 + pymin) as u32;
                if v >= 37 { vec![0xcb, 0, 0, 0] } else { vec![0x00, 0x00, 0x00, 0x00] }
            });
            let pad = if pymaj >= 3 && pymin >= 7 { 12 } else if pymaj >= 3 && pymin >= 3 { 8 } else { 4 };
            hdr.resize(4 + pad, 0);
            hdr.extend_from_slice(&data);
            hdr
        } else { data.clone() };
        if fs::write(&dest, &out_bytes).is_ok() { extracted += 1; }
        if matches!(kind, b'z' | b'Z') && data.starts_with(b"PYZ\x00") {
            let pyz_dir = out_dir.join(format!("{}_extracted", name));
            pyz_entries = crate::parsers::extract_pyz(&data, &pyz_dir, pymaj, pymin);
        }
    }
    Ok((extracted, json!({"format":"PyInstaller CArchive","python_version":format!("{}.{}", pymaj, pymin),
        "cookie":cookie,"pyz_entries":pyz_entries})))
}

fn le32_opt(data: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(o..o+4)?.try_into().ok()?))
}
fn le64_opt(data: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(data.get(o..o+8)?.try_into().ok()?))
}
fn be16_opt(data: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_be_bytes(data.get(o..o+2)?.try_into().ok()?))
}
fn be32_opt(data: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_be_bytes(data.get(o..o+4)?.try_into().ok()?))
}

pub fn extract_godot_pck(data: &[u8], out_dir: &Path) -> usize {
    if !data.starts_with(b"GDPC") || data.len() < 16 { return 0; }
    let version = le32_opt(data, 4).unwrap_or(1);
    let flags = le32_opt(data, 8).unwrap_or(0);
    let count = le32_opt(data, 12).unwrap_or(0).min(100000);
    let mut p = 16usize;
    let wide = version >= 2;
    let mut entries: Vec<(String, u64, u64)> = Vec::new();
    for _ in 0..count {
        let Some(nlen) = le32_opt(data, p) else { return 0 };
        let nlen = nlen as usize;
        p += 4;
        let Some(name_bytes) = data.get(p..p+nlen) else { return 0 };
        let name = String::from_utf8_lossy(name_bytes).to_string();
        p += (nlen + 3) & !3;
        let (off, size) = if wide {
            let (Some(o), Some(s)) = (le64_opt(data, p), le64_opt(data, p+8)) else { return 0 };
            p += 16;
            (o, s)
        } else {
            let (Some(o), Some(s)) = (le32_opt(data, p), le32_opt(data, p+4)) else { return 0 };
            p += 8;
            (o as u64, s as u64)
        };
        if flags & 2 != 0 { p += 16; }
        let clean = name.replace('\\', "/").trim_start_matches('/').replace("..", "__");
        if !clean.is_empty() { entries.push((clean, off, size)); }
    }
    let _ = fs::create_dir_all(out_dir);
    let mut written = 0usize;
    for (name, off, size) in entries {
        if size > 256 * 1024 * 1024 { continue; }
        let Some(slice) = data.get(off as usize..(off.saturating_add(size)) as usize) else { continue };
        let dest = out_dir.join(&name);
        if !inside(out_dir, &dest) { continue; }
        if let Some(parent) = dest.parent() { let _ = fs::create_dir_all(parent); }
        if fs::write(&dest, slice).is_ok() { written += 1; }
    }
    written
}

pub fn extract_wad_pak(data: &[u8], out_dir: &Path) -> usize {
    let le32 = |o: usize| -> u32 { data.get(o..o+4).and_then(|s| s.try_into().ok()).map(u32::from_le_bytes).unwrap_or(0) };
    let is_wad = data.starts_with(b"IWAD") || data.starts_with(b"PWAD");
    let is_pak = data.starts_with(b"PACK");
    if !is_wad && !is_pak { return 0; }
    let (count, table) = (le32(4), le32(8));
    if count > 100000 { return 0; }
    let _ = fs::create_dir_all(out_dir);
    let mut written = 0usize;
    for i in 0..count as usize {
        let entry = if is_wad { table as usize + i * 16 } else { table as usize + i * 64 };
        let (off, size, raw_name) = if is_wad {
            let nm = data.get(entry+8..entry+16).unwrap_or(&[]);
            (le32(entry) as usize, le32(entry+4) as usize, nm)
        } else {
            let nm = data.get(entry..entry+56).unwrap_or(&[]);
            (le32(entry+56) as usize, le32(entry+60) as usize, nm)
        };
        if size > 256 * 1024 * 1024 { continue; }
        let Some(slice) = data.get(off..off.saturating_add(size)) else { continue };
        let name = String::from_utf8_lossy(raw_name).trim_end_matches('\0').replace('\\', "/");
        let clean = format!("{:04}_{}", i, name.trim_start_matches('/').replace("..", "__"));
        let dest = out_dir.join(clean);
        if !inside(out_dir, &dest) { continue; }
        if fs::write(&dest, slice).is_ok() { written += 1; }
    }
    written
}

pub fn extract_sarc(data: &[u8], out_dir: &Path) -> usize {
    if !data.starts_with(b"SARC") || data.len() < 0x14 { return 0; }
    let Some(data_off) = be32_opt(data, 0xc) else { return 0 };
    let data_off = data_off as usize;
    let p = 0x14usize;
    if data.get(p..p+4) != Some(b"SFAT") { return 0; }
    let Some(count) = be16_opt(data, p+6) else { return 0 };
    let mut q = p + 0xc;
    let mut entries: Vec<(u32, u32, u32)> = Vec::new();
    for _ in 0..(count as usize).min(100000) {
        let (Some(off), Some(b), Some(e)) = (be16_opt(data, q), be32_opt(data, q+4), be32_opt(data, q+8)) else { return 0 };
        entries.push((off as u32, b, e));
        q += 16;
    }
    if data.get(q..q+4) != Some(b"SFNT") { return 0; }
    let names_start = q + 8;
    let _ = fs::create_dir_all(out_dir);
    let mut written = 0usize;
    for (name_off, begin, end) in entries {
        let start = names_start + name_off as usize;
        let name_end = match data.get(start..).and_then(|s| s.iter().position(|&b| b == 0)) {
            Some(x) => start + x,
            None => continue,
        };
        let Some(name_bytes) = data.get(start..name_end) else { continue };
        let name = String::from_utf8_lossy(name_bytes).replace('\\', "/");
        let from = data_off + (begin as usize) * 4;
        let to = data_off + (end as usize) * 4;
        if to <= from || to > data.len() || to - from > 256 * 1024 * 1024 { continue; }
        let dest = out_dir.join(name.trim_start_matches('/').replace("..", "__"));
        if !inside(out_dir, &dest) { continue; }
        if let Some(parent) = dest.parent() { let _ = fs::create_dir_all(parent); }
        if fs::write(&dest, &data[from..to]).is_ok() { written += 1; }
    }
    written
}

pub fn decompress_yaz0(data: &[u8]) -> Option<Vec<u8>> {
    if !data.starts_with(b"Yaz0") || data.len() < 0x10 { return None; }
    let out_size = u32::from_be_bytes(data.get(4..8)?.try_into().ok()?) as usize;
    if out_size > 256 * 1024 * 1024 { return None; }
    let mut out = Vec::with_capacity(out_size);
    let mut src = 0x10usize;
    while src < data.len() && out.len() < out_size {
        let flags = data[src]; src += 1;
        for bit in 0..8 {
            if out.len() >= out_size || src >= data.len() { break; }
            if flags & (0x80 >> bit) != 0 {
                out.push(data[src]); src += 1;
            } else {
                let b1 = *data.get(src)? as usize;
                let b2 = *data.get(src+1)? as usize;
                src += 2;
                let dist = (((b1 & 0x0f) << 8) | b2) + 1;
                let len = match b1 >> 4 {
                    0 => 18 + (data.get(src)? & 0xff) as usize,
                    n => (n as usize) + 2,
                };
                if len == 18 { src += 1; }
                if dist > out.len() { return None; }
                for _ in 0..len {
                    if out.len() >= out_size { break; }
                    let byte = out[out.len() - dist];
                    out.push(byte);
                }
            }
        }
    }
    Some(out)
}

pub fn extract_swf(data: &[u8], out_dir: &Path) -> Value {
    if data.len() < 8 || !matches!(&data[..3], b"FWS" | b"CWS" | b"ZWS") {
        return json!({"ok": false, "error": "not SWF"});
    }
    let sig = String::from_utf8_lossy(&data[..3]).to_string();
    let version = data[3];
    let total_len = le32_opt(data, 4).unwrap_or(0) as usize;
    let body = if sig == "FWS" {
        data[8..].to_vec()
    } else if sig == "CWS" {
        let mut d = flate2::read::ZlibDecoder::new(&data[8..]);
        let mut out = Vec::new();
        let _ = d.read_to_end(&mut out);
        out
    } else {
        if data.len() < 17 { return json!({"ok": false, "error": "truncated ZWS"}); }
        let mut alone = Vec::new();
        alone.extend_from_slice(&data[8..13]);
        alone.extend_from_slice(&((total_len.saturating_sub(8)) as u64).to_le_bytes());
        alone.extend_from_slice(&data[17..]);
        let mut out = Vec::new();
        match lzma_rs::lzma_decompress(&mut &alone[..], &mut out) {
            Ok(()) => out,
            Err(e) => return json!({"ok": false, "error": format!("ZWS lzma: {}", e)}),
        }
    };
    if body.len() < 7 { return json!({"ok": false, "error": "short SWF body"}); }
    let nbits = (body[0] >> 3) as usize;
    let rect_bytes = (5 + 4 * nbits + 7) / 8;
    let mut p = rect_bytes + 4;
    let mut tag_counts: std::collections::HashMap<u32, usize> = std::collections::HashMap::new();
    let mut strings: Vec<String> = Vec::new();
    let mut tag_index: Vec<Value> = Vec::new();
    let mut seen = HashSet::new();
    while p + 2 <= body.len() {
        let word = u16::from_le_bytes([body[p], body[p+1]]); p += 2;
        let tag_type = (word >> 6) as u32;
        let mut len = (word & 0x3f) as usize;
        if len == 0x3f {
            if p + 4 > body.len() { break; }
            len = le32_opt(&body, p).unwrap_or(0) as usize;
            p += 4;
        }
        let end = (p + len).min(body.len());
        let payload = &body[p..end];
        *tag_counts.entry(tag_type).or_insert(0) += 1;
        if tag_index.len() < 400 {
            tag_index.push(json!({"type": tag_type, "offset": p, "size": payload.len()}));
        }
        if matches!(tag_type, 12 | 59 | 76 | 77 | 82 | 87) {
            let s = String::from_utf8_lossy(payload);
            let rx = regex::Regex::new(r"[A-Za-z_][A-Za-z0-9_./:$-]{3,160}").unwrap();
            for m in rx.find_iter(&s) {
                let t = m.as_str();
                if seen.insert(t.to_string()) {
                    strings.push(t.to_string());
                    if strings.len() >= 6000 { break; }
                }
            }
        }
        p = end;
        if tag_type == 0 { break; }
    }
    let _ = fs::create_dir_all(out_dir);
    let _ = fs::write(out_dir.join("swf_header.json"), serde_json::to_vec(&json!({
        "signature": sig, "version": version, "declared_length": total_len,
        "tag_counts": tag_counts, "tags": tag_index,
    })).unwrap_or_default());
    let _ = fs::write(out_dir.join("swf_strings.txt"), strings.join("\n"));
    json!({"ok": true, "format": "SWF", "signature": sig, "version": version,
        "tags": tag_counts.len(), "strings": strings.len(), "out_dir": out_dir.display().to_string()})
}

pub fn extract_uboot(data: &[u8], out_dir: &Path) -> usize {
    if !data.starts_with(&[0x27, 0x05, 0x19, 0x56]) || data.len() < 64 { return 0; }
    let be32 = |o: usize| -> u32 {
        data.get(o..o+4).and_then(|s| s.try_into().ok()).map(u32::from_be_bytes).unwrap_or(0)
    };
    let (hdr_crc, ts, dsize, load, entry, dcrc, os, arch, itype, comp) = (
        be32(4), be32(8), be32(12),
        be32(16), be32(20), be32(24),
        data.get(28).copied().unwrap_or(0), data.get(29).copied().unwrap_or(0),
        data.get(30).copied().unwrap_or(0), data.get(31).copied().unwrap_or(0),
    );
    let name = String::from_utf8_lossy(data.get(32..64).unwrap_or(&[])).trim_end_matches('\0').to_string();
    let _ = fs::create_dir_all(out_dir);
    let hdr = json!({"format":"U-Boot legacy uImage","name":name,"timestamp":ts,
        "data_size":dsize,"load_addr":format!("0x{:x}",load),"entry_addr":format!("0x{:x}",entry),
        "os":os,"arch":arch,"image_type":itype,"compression":comp,
        "header_crc":format!("0x{:08x}",hdr_crc),"data_crc":format!("0x{:08x}",dcrc)});
    let _ = fs::write(out_dir.join("uimage_header.json"), serde_json::to_vec_pretty(&hdr).unwrap_or_default());
    let end = 64usize.checked_add(dsize as usize).unwrap_or(data.len()).min(data.len());
    if fs::write(out_dir.join("uimage_payload.bin"), &data[64..end]).is_ok() { 1 } else { 0 }
}

pub fn extract_cpio_newc(data: &[u8], out_dir: &Path) -> usize {
    if !data.starts_with(b"070701") { return 0; }
    let hex = |s: &[u8]| -> Option<u64> { u64::from_str_radix(std::str::from_utf8(s).ok()?, 16).ok() };
    let mut p = 0usize;
    let mut count = 0usize;
    let _ = fs::create_dir_all(out_dir);
    while p + 110 <= data.len() && &data[p..p+6] == b"070701" {
        let fields: Vec<u64> = (0..13).filter_map(|i| {
            let off = p + 6 + i * 8;
            hex(data.get(off..off+8)?)
        }).collect();
        if fields.len() < 13 { break; }
        let namesize = fields[11] as usize;
        let filesize = fields[6] as usize;
        let nstart = p + 110;
        let nend = nstart.checked_add(namesize).unwrap_or(data.len());
        if nend > data.len() { break; }
        let name = String::from_utf8_lossy(&data[nstart..nend]).trim_end_matches('\0').to_string();
        p = (nend + 3) & !3;
        let fend = p.checked_add(filesize).unwrap_or(data.len()).min(data.len());
        let clean = name.replace('\\', "/").trim_start_matches('/').replace("..", "__");
        if clean != "TRAILER!!!" && !clean.is_empty() && filesize < 256 * 1024 * 1024 {
            let dest = out_dir.join(&clean);
            if inside(out_dir, &dest) {
                if let Some(parent) = dest.parent() { let _ = fs::create_dir_all(parent); }
                if fs::write(&dest, &data[p..fend]).is_ok() { count += 1; }
            }
        }
        p = (fend + 3) & !3;
    }
    count
}

pub fn decode_ihex_srec(data: &[u8], out_dir: &Path) -> Option<usize> {
    let text = std::str::from_utf8(data).ok()?;
    let mut bytes: Vec<(u32, u8)> = Vec::new();
    let mut base = 0u32;
    for line in text.lines() {
        let l = line.trim();
        if l.starts_with(':') {
            let body = &l[1..];
            if body.len() < 10 { continue; }
            let h = |s: &str| u8::from_str_radix(s, 16).ok();
            let count = h(&body[0..2])? as usize;
            if body.len() < 10 + count * 2 { continue; }
            let addr = u16::from_str_radix(&body[2..6], 16).ok()? as u32;
            let rtype = h(&body[6..8])?;
            if rtype == 2 { base = (h(&body[8..10])? as u32) << 4; continue; }
            if rtype == 4 { base = (u16::from_str_radix(&body[8..12], 16).ok()? as u32) << 16; continue; }
            if rtype == 0 {
                for i in 0..count {
                    if let Some(b) = h(&body[8 + i*2..10 + i*2]) { bytes.push((base + addr + i as u32, b)); }
                }
            }
        } else if l.starts_with('S') && l.len() >= 10 {
            let t = l.as_bytes().get(1).copied().unwrap_or(b'0');
            if t == b'0' || t == b'1' || t == b'2' || t == b'3' {
                let count = u8::from_str_radix(&l[2..4], 16).ok()? as usize;
                let alen = match t { b'1' => 2, b'2' => 3, _ => 4 };
                if l.len() < 4 + (alen + count - alen - 1) * 2 { continue; }
                let addr = u32::from_str_radix(&l[4..4 + alen*2], 16).ok()?;
                let dstart = 4 + alen * 2;
                let dbytes = count.saturating_sub(alen + 1);
                for i in 0..dbytes {
                    if let Ok(b) = u8::from_str_radix(l.get(dstart + i*2..dstart + i*2 + 2)?, 16) {
                        bytes.push((addr + i as u32, b));
                    }
                }
            }
        }
    }
    if bytes.is_empty() { return None; }
    bytes.sort_by_key(|x| x.0);
    let lo = bytes[0].0;
    let hi = bytes.last().unwrap().0;
    let mut out = vec![0xffu8; (hi - lo + 1) as usize];
    for (a, b) in bytes { out[(a - lo) as usize] = b; }
    let _ = fs::create_dir_all(out_dir);
    let dest = out_dir.join("firmware_decoded.bin");
    if fs::write(&dest, &out).is_ok() { Some(out.len()) } else { None }
}

pub fn run_tool(spec: &toml::Value, ws: &Path, target: &Path, out_dir: &Path) -> Option<Value> {
    let cmd = spec.get("cmd")?.as_array()?;
    let mut args: Vec<String> = Vec::new();
    let name = target.file_name().unwrap_or_default().to_string_lossy().to_string();
    let stem = target.file_stem().unwrap_or_default().to_string_lossy().to_string();
    for item in cmd {
        let s = item.as_str()?;
        args.push(s
            .replace("{path}", &target.display().to_string())
            .replace("{out}", &out_dir.display().to_string())
            .replace("{name}", &name)
            .replace("{stem}", &stem)
            .replace("{ws}", &ws.display().to_string())
            .replace("{scripts}", &crate::core::scripts_dir().display().to_string()));
    }
    if args.is_empty() { return None; }
    let res = Command::new(&args[0]).args(&args[1..]).output().ok()?;
    Some(json!({
        "tool": args[0],
        "ok": res.status.success(),
        "stdout": String::from_utf8_lossy(&res.stdout).chars().take(2000).collect::<String>(),
        "stderr": String::from_utf8_lossy(&res.stderr).chars().take(1000).collect::<String>(),
    }))
}

pub fn collect_candidates(target: &Path) -> Vec<PathBuf> {
    if target.is_file() { return vec![target.to_path_buf()]; }
    let mut out = Vec::new();
    let mut stack = vec![target.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            let name = p.file_name().unwrap_or_default().to_string_lossy().to_string();
            if matches!(name.as_str(), ".git" | "__pycache__" | "node_modules" | ".venv" | "venv") { continue; }
            if p.is_dir() { stack.push(p); } else if !p.is_symlink() { out.push(p); }
        }
    }
    out.sort();
    out.truncate(10000);
    out
}
