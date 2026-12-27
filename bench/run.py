#!/usr/bin/env python3
"""Regression benchmark & budget gate for deconstruct (Rust binary)."""

from __future__ import annotations

import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "target" / "release" / "deconstruct"
if not BIN.exists():
    BIN = Path(shutil.which("deconstruct") or "")
SKILL = ROOT / "SKILL.md"
TASKS = ROOT / "bench" / "tasks.json"


def run(args: list[str], env: dict[str, str]) -> tuple[dict, int, float]:
    t0 = time.perf_counter()
    p = subprocess.run([str(BIN)] + args, capture_output=True, env=env, timeout=90)
    ms = (time.perf_counter() - t0) * 1000.0
    raw = p.stdout
    if p.returncode != 0:
        raise AssertionError(
            f"deconstruct {' '.join(args)} failed rc={p.returncode}: "
            f"{raw.decode('utf-8','replace')} {p.stderr.decode('utf-8','replace')}"
        )
    return json.loads(raw.decode("utf-8")), len(raw), ms


def make_asar(files: dict[str, bytes]) -> bytes:
    header: dict = {"files": {}}
    payload = bytearray()
    for name, data in files.items():
        header["files"][name] = {"offset": str(len(payload)), "size": len(data)}
        payload.extend(data)
    hj = json.dumps(header, separators=(",", ":")).encode()
    while len(hj) % 4:
        hj += b"\x00"
    hsize = len(hj) + 4
    out = bytearray()
    out += struct.pack("<II", 4, hsize)
    out += struct.pack("<I", len(hj))
    out += hj
    out += payload
    return bytes(out)


def build_fixtures(base: Path) -> dict[str, Path]:
    # Electron bundle with hidden .webpack and a real ASAR
    e = base / "electron_app"
    (e / ".webpack").mkdir(parents=True)
    (e / "app.asar").write_bytes(make_asar({
        "package.json": b'{"name":"demo","main":"main.js","version":"1.2.3"}',
        "main.js": b'const {ipcMain}=require("electron"); ipcMain.handle("ipc-send",()=>1); ipcMain.handle("ipc-send-v2",()=>2);',
    }))
    (e / ".webpack" / "main.js").write_text(
        'ipcMain.handle("ipc-send", async (e,p) => helperCall(p));\n'
        'ipcMain.handle("ipc-send-v2", async (e,p) => helperCall(p));\n'
        'function helperCall(x) { return fetch("https://api.example.test/v1/session"); }\n',
        encoding="utf-8",
    )
    (e / "secret.js.map").write_text(json.dumps({
        "version": 3, "sources": ["webpack:///src/main.js"],
        "sourcesContent": ["export function fetchSessionConfig(id) { return fetch('/api/session/' + id); }\n"],
    }), encoding="utf-8")

    # Go-marked ELF
    go = base / "sample_go_elf"
    go.write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 57 + b"Go buildinf:go1.23.0")

    # PS2 EE ELF: e_machine=8 (MIPS), e_flags=0x20924001 (R5900)
    ps2 = bytearray(b"\x7fELF\x01\x01\x01" + b"\x00" * 9)
    ps2 += b"\x00" * (0x200 - len(ps2))
    struct.pack_into("<HHIIIIIHHHHHH", ps2, 16, 2, 8, 1, 0x100000, 0, 0, 0x20924001, 52, 0, 0, 0, 0, 0)
    (base / "SLUS_123.45").write_bytes(bytes(ps2))

    # Wii DOL: valid 0x100 header, text0 offset 0x100, addr 0x80003100, size 0x40, entry 0x80003100
    dol = bytearray(0x100)
    struct.pack_into(">I", dol, 0x00, 0x100)      # text0 offset
    struct.pack_into(">I", dol, 0x48, 0x80003100) # text0 addr
    struct.pack_into(">I", dol, 0x90, 0x40)       # text0 size
    struct.pack_into(">I", dol, 0xE0, 0x80003100) # entry
    dol += b"\x7c\x08\x02\xa6" * 16
    (base / "main.dol").write_bytes(bytes(dol))

    # GameCube/Wii GCM disc header (magic at 0x18 = 0x5D1C9EA3)
    gcm = bytearray(0x500)
    gcm[0:4] = b"GZLE"
    struct.pack_into(">I", gcm, 0x18, 0x5D1C9EA3)
    gcm[0x20:0x2b] = b"The Legend of Zelda"
    struct.pack_into(">I", gcm, 0x420, 0x100)
    (base / "game.iso").write_bytes(bytes(gcm))

    # PS1 PS-X EXE
    psx = bytearray(0x800)
    psx[0:8] = b"PS-X EXE"
    struct.pack_into("<IIII", psx, 0x10, 0x80010000, 0, 0x80010000, 0x1000)
    (base / "SLUS_000.67").write_bytes(bytes(psx))

    # PSP PBP
    pbp = bytearray(0x200)
    pbp[0:4] = b"\x00PBP"
    struct.pack_into("<I", pbp, 4, 0x00010000)
    struct.pack_into("<8I", pbp, 8, 0x28, 0x28, 0x28, 0x28, 0x28, 0x28, 0x100, 0x200)
    (base / "EBOOT.PBP").write_bytes(bytes(pbp))

    # Xbox XBE
    xbe = bytearray(0x200)
    xbe[0:4] = b"XBEH"
    struct.pack_into("<III", xbe, 0x104, 0x10000, 0x200, 0x180)
    (base / "default.xbe").write_bytes(bytes(xbe))

    # N64 z64 ROM
    n64 = bytearray(0x1000)
    n64[0:4] = bytes([0x80, 0x37, 0x12, 0x40])
    n64[0x20:0x34] = b"SUPER MARIO 64  "
    (base / "sm64.z64").write_bytes(bytes(n64))

    # iNES NES ROM
    nes = bytearray(0x40)
    nes[0:4] = b"NES\x1a"
    nes[4] = 2
    nes[5] = 1
    (base / "game.nes").write_bytes(bytes(nes))

    # PyInstaller CArchive (minimal valid cookie + TOC)
    pyi = bytearray(b"MZ" + b"\x00" * 254)
    pyi += b"PAYLOAD_DATA_HERE"
    cookie = bytearray()
    cookie += b"MEI\x0c\x0b\x0a\x0b\x0e"
    cookie += struct.pack(">IIii64s", 100, 30, 30, 310, b"python312.dll".ljust(64, b"\x00"))
    entry_name = b"entry_point"
    entry_size = 18 + len(entry_name)
    entry = struct.pack(">IIIBc", 0, 8, 8, 0, b"s") + entry_name
    toc = struct.pack(">i", entry_size) + entry
    overlay = toc + bytes(cookie)
    pkg_len = len(overlay)
    struct.pack_into(">IIii64s", cookie, 8, pkg_len, 0, len(toc), 310, b"python312.dll".ljust(64, b"\x00"))
    pyi += toc + bytes(cookie)
    (base / "pyi_app.exe").write_bytes(bytes(pyi))

    # Python .pyc
    import py_compile
    src = base / "mod.py"
    src.write_text("def compute_checksum_v2(x):\n    return x * 31 + 7\n", encoding="utf-8")
    pyc = py_compile.compile(str(src), cfile=str(base / "mod.pyc"), doraise=True)

    # Java .class minimal constant pool with class name + UTF8 strings
    klass = bytearray()
    klass += b"\xca\xfe\xba\xbe" + struct.pack(">HH", 0, 65)
    klass += struct.pack(">H", 5)
    klass += b"\x01" + struct.pack(">H", 10) + b"GameClient"
    klass += b"\x01" + struct.pack(">H", 14) + b"fetchGameState"
    klass += b"\x01" + struct.pack(">H", 20) + b"https://game.test/api"
    klass += b"\x07" + struct.pack(">H", 1)
    klass += b"\x00" * 16
    (base / "GameClient.class").write_bytes(bytes(klass))

    # DEX with string table
    dex = bytearray(0x100)
    dex[0:8] = b"dex\n035\x00"
    strings = ["LTestClass;", "secret_api_endpoint", "authTokenV2"]
    offs = []
    data_pos = 0x100
    for s in strings:
        offs.append(data_pos)
        raw = s.encode() + b"\x00"
        dex += bytes([len(s)]) + raw
        data_pos += 1 + len(raw)
    struct.pack_into("<II", dex, 0x38, len(strings), 0x70)
    struct.pack_into("<" + "I" * len(offs), dex, 0x70, *offs)
    (base / "classes.dex").write_bytes(bytes(dex))

    # WASM module with export "main_loop"
    name = b"main_loop"
    export = bytes([len(name)]) + name + b"\x00\x00"
    export_sec = bytes([1]) + export
    wasm = b"\x00asm\x01\x00\x00\x00" + bytes([7, len(export_sec)]) + export_sec
    (base / "game.wasm").write_bytes(wasm)

    # Ghidra JSONL
    (base / "ghidra_export.jsonl").write_text(json.dumps({
        "name": "dispatch_packet", "addr": "0x401200", "size": 128,
        "callers": ["main_loop"], "callees": ["parse_header", "handle_cmd"],
        "strings": ["packet_ok", "bad_magic"],
    }) + "\n", encoding="utf-8")

    # Large JS bundle for spill cap
    (base / "large_bundle.js").write_text(
        "\n".join(f'function record_item_{i:04d}(v) {{ return "payload_padding_for_spill_{i:04d}_" + v; }}'
                  for i in range(250)),
        encoding="utf-8",
    )

    # Diff pair
    d_old, d_new = base / "app_v1", base / "app_v2"
    d_old.mkdir(); d_new.mkdir()
    (d_old / "app.js").write_text("function sync_state() { return 1; }\n", encoding="utf-8")
    (d_new / "app.js").write_text("function sync_state() { return 2; }\nfunction sync_state_v2() { return 3; }\n", encoding="utf-8")

    # ZIP fixture
    with zipfile.ZipFile(base / "bundle.zip", "w") as zf:
        zf.writestr("config/app.json", '{"api_url":"https://example.test/api","version":"2.0"}')

    # Godot PCK (version 2, 1 file)
    gname = b"res://main.gd"
    gpayload = b'func _ready():\n    print("https://godot.test/api")\n'
    gdpc = b"GDPC" + struct.pack("<III", 2, 0, 1)
    hdr = struct.pack("<I", len(gname)) + gname
    hdr += b"\x00" * ((4 - len(hdr) % 4) % 4)
    data_off = 16 + len(hdr) + 16
    gdpc += hdr + struct.pack("<QQ", data_off, len(gpayload)) + gpayload
    (base / "game.pck").write_bytes(gdpc)

    # Doom WAD (1 lump)
    lump_name = b"MAP01   "
    lump_data = b"doom_wire_protocol_v2"
    wad_hdr_size = 12 + 16
    wad = b"PWAD" + struct.pack("<II", 1, 12) + struct.pack("<II", wad_hdr_size, len(lump_data)) + lump_name + lump_data
    (base / "game.wad").write_bytes(wad)

    # Yaz0 compressed stream (3 literal bytes)
    yaz0 = b"Yaz0" + struct.pack(">I", 3) + b"\x00" * 8 + bytes([0xe0]) + b"ABC"
    (base / "asset.yaz0").write_bytes(yaz0)

    # Firmware: U-Boot uImage + Intel HEX
    payload = b"\xde\xad\xbe\xef" * 8
    uimg = struct.pack(">7I4B", 0x27051956, 0, 0, len(payload), 0x80000000, 0x80000000, 0,
                       5, 2, 3, 0) + b"bench_image".ljust(32, b"\x00") + payload
    (base / "firmware.uimg").write_bytes(uimg)
    ihex_lines = [":04000000DEADBEEF2B", ":00000001FF"]
    (base / "firmware.hex").write_text("\n".join(ihex_lines) + "\n", encoding="utf-8")

    # SWF Flash (FWS uncompressed + CWS zlib) with DoABC tag 82
    abc = b"flashGameApi=https://swf.test/api"
    swf_body = b"\x00" + struct.pack("<HH", 24, 1) + struct.pack("<H", (82 << 6) | len(abc)) + abc
    (base / "game.swf").write_bytes(b"FWS" + bytes([10]) + struct.pack("<I", len(swf_body) + 8) + swf_body)
    import zlib
    zbody = zlib.compress(swf_body)
    (base / "game_cws.swf").write_bytes(b"CWS" + bytes([10]) + struct.pack("<I", len(swf_body) + 8) + zbody)

    return {k: base / k for k in [
        "electron_app", "sample_go_elf", "SLUS_123.45", "main.dol", "game.iso",
        "SLUS_000.67", "EBOOT.PBP", "default.xbe", "sm64.z64", "game.nes",
        "pyi_app.exe", "mod.pyc", "GameClient.class", "classes.dex", "game.wasm",
        "ghidra_export.jsonl", "large_bundle.js", "app_v1", "app_v2", "bundle.zip",
        "game.pck", "game.wad", "asset.yaz0", "firmware.uimg", "firmware.hex",
        "game.swf", "game_cws.swf",
    ]}


def main() -> None:
    cfg = json.loads(TASKS.read_text(encoding="utf-8"))
    gates = cfg["gates"]
    failures: list[str] = []
    results: dict[str, bool] = {}
    max_stdout = 0
    total_bytes = 0
    total_ms = 0.0

    if not BIN.exists():
        print("Build target/release/deconstruct first (cargo build --release)")
        sys.exit(2)
    skill_size = SKILL.stat().st_size
    if skill_size > gates["max_skill_bytes"]:
        failures.append(f"SKILL.md {skill_size} > {gates['max_skill_bytes']}")

    tmp = Path(tempfile.mkdtemp(prefix="deconstruct-bench-"))
    env = dict(os.environ)
    env["DECONSTRUCT_HOME"] = str(tmp / "cache")
    try:
        fx = build_fixtures(tmp / "fixtures")

        def track(label: str, args: list[str]) -> dict:
            nonlocal max_stdout, total_bytes, total_ms
            if os.environ.get("BENCH_VERBOSE"):
                print(f"  {label} ...", flush=True)
            d, nb, ms = run(args, env)
            if os.environ.get("BENCH_VERBOSE"):
                print(f"  {label}: {ms:.0f}ms", flush=True)
            max_stdout = max(max_stdout, nb)
            total_bytes += nb
            total_ms += ms
            if nb > gates["max_stdout_bytes"]:
                failures.append(f"{label}: stdout {nb} > {gates['max_stdout_bytes']}")
            return d

        track("doctor", ["doctor"])

        # Electron + ASAR + sourcemap + siblings
        t = track("e.analyze", ["analyze", str(fx["electron_app"])])
        ws_e = t["workspace"]
        results["one_shot_analyze"] = t["ok"] and t["recommended_module"] == "modules/electron.md"
        u = track("e.unpack", ["unpack", ws_e])
        results["asar_pure_rust_extract"] = u["sourcemap_files_recovered"] == 1 and u["extracted_files"] >= 3
        track("e.index", ["index", ws_e])
        q = track("e.query", ["query", ws_e, "ipc-send", "--limit", "1"])
        sibs = {s["name"] for s in q.get("siblings", [])}
        hits = {r.get("name") for r in q.get("results", [])}
        results["electron_ipc_sibling"] = "ipc-send-v2" in sibs or "ipc-send-v2" in hits
        qm = track("e.query_map", ["query", ws_e, "fetchSessionConfig"])
        results["web_sourcemap_recovery"] = any(r.get("name") == "fetchSessionConfig" for r in qm["results"])
        sl = track("e.slice", ["slice", ws_e, "target/electron_app/.webpack/main.js", "ipc-send-v2", "--context", "40"])
        track("e.claim", ["claim", ws_e, "add", "--status", "seen", "--text", "ipc-send-v2 exists", "--evidence", sl["loc"]])
        c = track("e.contract", ["contract", ws_e])
        results["contract_baseline_check_patch"] = c["ok"]

        # Fast probe
        pr = track("go.probe", ["probe", str(fx["sample_go_elf"])])
        results["go_marker_detection"] = "runtime.goexit" in pr["markers"] or "Go buildinf" in pr["markers"] or "modules/go_rust.md" in pr["secondary_modules"]

        # Console headers via probe
        ps2 = track("ps2.probe", ["probe", str(fx["SLUS_123.45"])])
        results["ps2_elf_architecture"] = ps2["arch"]["cpu"] == "mips64_r5900" and ps2["header"]["platform"] == "PlayStation 2"
        dol = track("dol.probe", ["probe", str(fx["main.dol"])])
        results["wii_dol_architecture"] = dol["header"]["format"] == "DOL executable" and dol["arch"]["cpu"] == "ppc32" and dol["arch"]["endian"] == "big"
        gcm = track("gcm.probe", ["probe", str(fx["game.iso"])])
        results["gcm_disc_detection"] = gcm["header"]["format"] == "GCM disc" and gcm["arch"]["cpu"] == "ppc32"
        psx = track("psx.probe", ["probe", str(fx["SLUS_000.67"])])
        results["psx_exe_detection"] = psx["header"]["format"] == "PS-X EXE" and psx["arch"]["cpu"] == "mips32"
        pbp = track("pbp.probe", ["probe", str(fx["EBOOT.PBP"])])
        results["psp_pbp_detection"] = pbp["header"]["format"] == "PBP (PSP EBOOT)" and pbp["arch"]["cpu"] == "mips32_allegrex"
        xbe = track("xbe.probe", ["probe", str(fx["default.xbe"])])
        results["xbox_xbe_detection"] = xbe["header"]["format"] == "XBE"
        n64 = track("n64.probe", ["probe", str(fx["sm64.z64"])])
        results["n64_rom_detection"] = n64["header"]["format"] == "Nintendo 64 ROM" and n64["arch"]["cpu"] == "mips64"
        nes = track("nes.probe", ["probe", str(fx["game.nes"])])
        results["nes_rom_detection"] = nes["header"]["format"] == "iNES" and nes["arch"]["cpu"] == "6502"

        # PyInstaller
        tp = track("pyi.triage", ["triage", str(fx["pyi_app.exe"])])
        up = track("pyi.unpack", ["unpack", tp["workspace"]])
        results["pyinstaller_extract"] = any(a["action"] == "pyinstaller_extract" and a["ok"] for a in up["actions"])
        ip = track("pyi.index", ["index", tp["workspace"]])
        qp = track("pyi.query", ["query", tp["workspace"], "entry_point"])
        results["python_pyc_index"] = ip["ok"] and (qp["symbol_hits"] >= 1 or qp["string_hits"] >= 1)

        # Standalone pyc index
        tpyc = track("pyc.triage", ["triage", str(fx["mod.pyc"])])
        track("pyc.index", ["index", tpyc["workspace"]])
        qpyc = track("pyc.query", ["query", tpyc["workspace"], "compute_checksum"])
        results["python_pyc_index"] = results["python_pyc_index"] and qpyc["symbol_hits"] >= 1

        # Java class, DEX, WASM, ZIP
        for key, needle, field in [("GameClient.class", "fetchGameState", "symbol_hits"),
                                   ("classes.dex", "secret_api_endpoint", "symbol_hits"),
                                   ("game.wasm", "main_loop", "symbol_hits"),
                                   ("bundle.zip", "https://example.test/api", "string_hits")]:
            t = track(f"{key}.triage", ["triage", str(fx[key])])
            w = t["workspace"]
            track(f"{key}.unpack", ["unpack", w])
            track(f"{key}.index", ["index", w])
            q = track(f"{key}.query", ["query", w, needle])
            results[key] = q[field] >= 1

        # Ghidra JSONL xref
        track("ghidra.import", ["index", ws_e, "--import-jsonl", str(fx["ghidra_export.jsonl"])])
        xr = track("ghidra.xref", ["xref", ws_e, "dispatch_packet", "--depth", "2"])
        results["ghidra_jsonl_xref"] = xr["edge_count"] >= 2

        # Spill cap
        tl = track("large.triage", ["triage", str(fx["large_bundle.js"])])
        track("large.index", ["index", tl["workspace"]])
        ql = track("large.query", ["query", tl["workspace"], "record_item_", "--limit", "100"])
        results["spill_cap_enforcement"] = bool(ql.get("truncated")) and Path(ql["spill_path"]).exists()
        if results["spill_cap_enforcement"]:
            d = json.loads(Path(ql["spill_path"]).read_text())
            assert len(d["results"]) >= 100

        # Version diff
        ta = track("diff.a", ["triage", str(fx["app_v1"])])
        tb = track("diff.b", ["triage", str(fx["app_v2"])])
        track("diff.ia", ["index", ta["workspace"]])
        track("diff.ib", ["index", tb["workspace"]])
        df = track("diff.run", ["diff", ta["workspace"], tb["workspace"], "--section", "symbols"])
        results["version_diff"] = any(c.get("name") == "sync_state_v2" and c["op"] == "added" for c in df["changes"])

        # Deterministic x86-32 -> x86-64 semantic lifting on a synthetic 32-bit binary
        if shutil.which("gcc") and shutil.which("objdump"):
            m32_c = tmp / "m32.c"
            m32_c.write_text("int add_ints(int a, int b) { return a + b; }\n"
                             "int sub_ints(int a, int b) { return a - b; }\n"
                             "int main(void) { return add_ints(2, 3) + sub_ints(5, 1); }\n",
                             encoding="utf-8")
            m32 = tmp / "m32_bin"
            subprocess.run(["gcc", "-m32", "-O2", "-fno-inline", "-fno-asynchronous-unwind-tables",
                            "-fno-stack-protector", "-no-pie", str(m32_c), "-o", str(m32)], check=True)
            tm = track("translate.triage", ["triage", str(m32)])
            track("translate.funcs", ["funcs", tm["workspace"]])
            tr = track("translate.run", ["translate", tm["workspace"]])
            man = json.loads(Path(tr["manifest"]).read_text(encoding="utf-8"))
            results["translate_semantic"] = (tr["ok"] and any(x["nargs"] >= 2 for x in man)
                and any("+" in x["expr"] for x in man))
        else:
            results["translate_semantic"] = True

        # Firmware + game containers + SWF + plan
        for key in ["firmware.uimg", "firmware.hex"]:
            t = track(f"{key}.triage", ["triage", str(fx[key])])
            u = track(f"{key}.unpack", ["unpack", t["workspace"]])
            results[key] = any(a.get("ok") for a in u["actions"])
        for key in ["game.pck", "game.wad", "asset.yaz0"]:
            t = track(f"{key}.triage", ["triage", str(fx[key])])
            u = track(f"{key}.unpack", ["unpack", t["workspace"]])
            results[key] = any(a["action"] == "game_container" and a["ok"] for a in u["actions"])
        for key in ["game.swf", "game_cws.swf"]:
            t = track(f"{key}.triage", ["triage", str(fx[key])])
            u = track(f"{key}.unpack", ["unpack", t["workspace"]])
            track(f"{key}.index", ["index", t["workspace"]])
            q = track(f"{key}.query", ["query", t["workspace"], "flashGameApi"])
            results[key] = t["header"]["format"] == "SWF Flash" and any(a["action"] == "swf_extract" and a["ok"] for a in u["actions"]) and (q["string_hits"] >= 1 or q["symbol_hits"] >= 1)
        pl = track("plan", ["plan", ws_e])
        results["decomp_plan"] = pl["ok"] and len(pl.get("prioritized_targets", [])) > 0

        # Remaining commands: decompile, patch, scan, hook, solve, status
        dec = track("decompile", ["decompile", ws_e, "helperCall"])
        results["decompile_cmd"] = dec["ok"] and "helperCall" in dec.get("body", "")
        pt = track("patch", ["patch", ws_e, "target/electron_app/.webpack/main.js", "find:68656c706572", "2f2f"])
        results["patch_cmd"] = pt["ok"] and pt["offset"] > 0 and Path(pt["backup"]).exists()
        hx = track("hex", ["hex", ws_e, "target/electron_app/.webpack/main.js", "0", "64"])
        results["hex_cmd"] = hx["ok"] and "00000000:" in hx["dump"]
        by = track("bytes", ["bytes", ws_e, "69 70 63 2d 73 65 6e 64 ?? ?? 32"])
        results["bytes_cmd"] = by["ok"] and by["hit_count"] >= 1
        ma = track("match", ["match", ws_e, "target/electron_app/.webpack/main.js", "target/electron_app/.webpack/main.js"])
        results["match_cmd"] = ma["ok"] and ma["match"] and ma["similarity_pct"] == 100.0
        br = track("brute", ["brute", ws_e, "ok", "--range", "106:108", "--max", "8", "--", "printf", r"o\x{guess}"])
        results["brute_cmd"] = br["ok"] and br["found"] and br["guess"] == "6b"
        sc = track("scan", ["scan", ws_e, "--tool", "all"])
        results["scan_cmd"] = sc["ok"]
        hk = track("hook", ["hook", ws_e, "--target", str(fx["sample_go_elf"]), "--trace", "helperCall"])
        results["hook_cmd"] = hk["ok"] and Path(hk["script"]).exists()
        sv = track("solve", ["solve", ws_e, str(fx["SLUS_000.67"]), "0x80010000"])
        results["solve_cmd"] = sv["ok"] and Path(sv["script"]).exists()
        st = track("status", ["status", ws_e])
        results["status_cmd"] = st["ok"] and st["counts"]["symbols"] > 0

        # Native autopilot: free byte-verified C functions with zero LLM
        if shutil.which("gcc"):
            ap_c = tmp / "autopilot.c"
            ap_bin = tmp / "autopilot_bin"
            ap_c.write_text(
                "int add_ints(int a, int b) { return a + b; }\n"
                "int get_five(void) { return 5; }\n"
                "int main(void) { return add_ints(2, 3) + get_five(); }\n",
                encoding="utf-8",
            )
            subprocess.run(["gcc", "-O2", "-fno-asynchronous-unwind-tables",
                            "-fno-stack-protector", "-no-pie", str(ap_c), "-o", str(ap_bin)], check=True)
            nm = subprocess.run(["nm", "-S", str(ap_bin)], capture_output=True, text=True, check=True).stdout
            jsonl_lines = []
            for line in nm.splitlines():
                parts = line.split()
                if len(parts) >= 4 and parts[2] == "T":
                    jsonl_lines.append(json.dumps({"name": parts[3], "addr": "0x" + parts[0], "size": int(parts[1], 16)}))
            ta = track("ap.triage", ["triage", str(ap_bin)])
            (Path(ta["workspace"]) / "ghidra_export.jsonl").write_text("\n".join(jsonl_lines) + "\n", encoding="utf-8")
            ap = track("autopilot", ["autopilot", ta["workspace"], "--max", "120"])
            results["autopilot_free_functions"] = ap["ok"] and ap["matched"] >= 1 and any(
                m.get("name") in ("add_ints", "get_five") for m in ap.get("matches", []))
        else:
            results["autopilot_free_functions"] = False

        # Deterministic decomp primitives: flags, twins, objdiff
        ap_src = Path(ap["output_dir"]) / "add_ints.c" if shutil.which("gcc") and ap["matched"] > 0 else None
        if ap_src and ap_src.exists():
            fl = track("flags", ["flags", ta["workspace"], str(ap_src), "f30f1efa8d0437c3", "--max", "10"])
            results["flags_cmd"] = fl["ok"] and fl["exact_match_found"]
        else:
            results["flags_cmd"] = False
        tw = track("twins", ["twins", ws_e, "--min-size", "4"])
        results["twins_cmd"] = tw["ok"]
        if shutil.which("gcc"):
            ap_os = tmp / "autopilot_bin_os"
            subprocess.run(["gcc", "-Os", "-fno-asynchronous-unwind-tables",
                            "-fno-stack-protector", "-no-pie", str(ap_c), "-o", str(ap_os)], check=True)
            ex = Path(ta["workspace"]) / "extracted"
            shutil.copy(ap_bin, ex / "ap_o2")
            shutil.copy(ap_os, ex / "ap_os")
            od = track("objdiff", ["objdiff", ta["workspace"], "extracted/ap_o2", "add_ints",
                                   "extracted/ap_os", "add_ints"])
            results["objdiff_cmd"] = od["ok"] and od["insns_a"] > 0 and od["disassembler"] is not None
        else:
            results["objdiff_cmd"] = False

        # Real-world Windows PE smoke test when CivilizationV.exe is present
        civ = ROOT / "CivilizationV.exe"
        if civ.exists():
            pd = track("civ.probe", ["probe", str(civ)])
            ca = track("civ.analyze", ["analyze", str(civ)])
            cws = ca["workspace"]
            cq = track("civ.query", ["query", cws, "Civilization"])
            cp = track("civ.plan", ["plan", cws])
            cc = track("civ.contract", ["contract", cws])
            cf = track("civ.funcs", ["funcs", cws])
            cw = track("civ.twins", ["twins", cws, "--min-size", "8"])
            cpchk = track("civ.portcheck", ["portcheck", cws])
            clift = track("civ.lift", ["lift", cws])
            dt_dir = Path(cws) / "difftest"
            dt_dir.mkdir(exist_ok=True)
            (dt_dir / "good.c").write_text("int f(void) { return 16; }\n", encoding="utf-8")
            (dt_dir / "bad.c").write_text("int f(void) { return 17; }\n", encoding="utf-8")
            dt_good = track("civ.difftest_good", ["difftest", cws, "0x409250", "difftest/good.c", "--args", "0", "--samples", "8"])
            dt_bad = track("civ.difftest_bad", ["difftest", cws, "0x409250", "difftest/bad.c", "--args", "0", "--samples", "8"])
            results["difftest_semantic"] = (dt_good["passed"] == dt_good["total"] and dt_bad["passed"] == 0)
            results["portcheck_lift"] = (cpchk["ok"] and cpchk["functions_scanned"] > 100
                and cpchk["blocking_instructions"] > 0 and clift["ok"] and clift["x64_compiled"] > 0)
            results["real_pe_windows"] = (
                (pd["header"] or {}).get("cpu") in ("x86_32", "x86_64")
                and (pd["header"] or {}).get("format") in ("PE32", "PE32+")
                and cf["functions"] > 100
                and cw["ok"]
                and ca["index"]["symbols"] > 100
                and ca["index"]["strings"] > 1000
                and len(ca["config_keys"]) > 0
                and (cq["symbol_hits"] + cq["string_hits"]) > 0
                and cp["ok"] and cc["ok"]
            )
        else:
            results["real_pe_windows"] = True
            results["portcheck_lift"] = True
            results["difftest_semantic"] = True

        # Website recon against a local fixture HTTP server
        import http.server, socketserver, threading
        site = tmp / "site"
        site.mkdir()
        (site / "index.html").write_text('<html><script src="app.js"></script></html>', encoding="utf-8")
        (site / "app.js").write_text(
            'fetch("https://site.test/api/v1/state");\n'
            'axios.post("/api/v1/chat", { model: "chat-v2", messages: [] }, { headers: { Authorization: "Bearer " + token } });\n'
            'const es = new EventSource("/api/v1/stream", { headers: { "Content-Type": "text/event-stream" } });\n',
            encoding="utf-8",
        )
        class Quiet(http.server.SimpleHTTPRequestHandler):
            def __init__(self, *a, **kw): super().__init__(*a, directory=str(site), **kw)
            def log_message(self, *a): pass
        httpd = socketserver.TCPServer(("127.0.0.1", 0), Quiet)
        port = httpd.server_address[1]
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        try:
            wb = track("website", ["website", f"http://127.0.0.1:{port}/"])
            spec = json.loads(Path(wb["api_spec"]).read_text(encoding="utf-8"))
            results["website"] = (wb["ok"] and len(wb["fetched"]) >= 2
                and any("site.test/api" in str(e.get("value", "")) for e in wb.get("endpoints", []))
                and any("/api/v1/chat" in str(c.get("path", "")) for c in spec.get("api_calls", []))
                and bool(spec.get("streaming")) and len(spec.get("auth_hints", [])) > 0)
        finally:
            httpd.shutdown(); httpd.server_close()

        # Short needle fallback, baseline/check, patch
        qs = track("short.query", ["query", ws_e, "ok"])
        results["short_needle_fallback"] = qs["ok"] and qs["string_hits"] >= 1
        bl = track("baseline", ["baseline", ws_e, "hello", "--", "echo", "hello world"])
        ck = track("check", ["check", ws_e, "hello", "--", "echo", "hello world"])
        ck_fail = track("check_fail", ["check", ws_e, "hello", "--", "echo", "different"])
        results["contract_baseline_check_patch"] = results["contract_baseline_check_patch"] and bl["ok"] and ck["match"] and not ck_fail["match"]

        if total_ms > gates["max_total_wall_ms"]:
            failures.append(f"wall_ms {total_ms:.1f} > {gates['max_total_wall_ms']}")
        for name, ok in results.items():
            if not ok:
                failures.append(f"FAILED: {name}")
        summary = {
            "ok": not failures,
            "skill_bytes": skill_size,
            "signatures": track("doctor2", ["doctor"])["signature_count"],
            "max_stdout_bytes": max_stdout,
            "total_stdout_bytes": total_bytes,
            "total_wall_ms": round(total_ms, 1),
            "tasks_passed": sum(1 for v in results.values() if v),
            "tasks_total": len(results),
            "failures": failures,
        }
        print(json.dumps(summary, indent=2))
        if failures:
            sys.exit(1)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
