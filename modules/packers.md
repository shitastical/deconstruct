# Module: Packers, Loaders & Obfuscation

1. `triage` detects UPX (`55 50 58 21`), PyInstaller (`MEI\x0c\x0b\x0a\x0b\x0e` cookie near EOF), and common NSIS/Inno/installer stubs; `header` reports the packer.
2. `unpack <ws>` extracts PyInstaller CArchive + PYZ in pure Rust (no Python needed for CArchive); `upx -d` runs automatically when UPX is installed. For NSIS/Inno/dmg/cab use `unpack --tool 7z`.
3. `scan <ws> --tool all` runs Detect It Easy (`diec`), FLOSS (stack/obfuscated strings, indexed into FTS5), capa (capability identification), and checksec where available.
4. After unpacking, re-run `index <ws>` so extracted `.pyc`/DLLs/embedded configs enter SQLite FTS5.
5. Python bytecode: `decompile <ws> <sym>` returns a bounded slice; use `pycdc` or `decompyle3` for full decompilation when installed.
6. For runtime-unpacked payloads, attach Frida via `hook <ws> --trace <symbol>` or dump memory and re-run `analyze` on the dumped image.
