# Module: Native Binaries (ELF / PE / Mach-O)

1. `index <ws>`: with `lief` installed, symbols/imports/exports/linked libraries are extracted uniformly across ELF, PE, and thin/fat Mach-O. Without `lief`, falls back to `rz-bin -sj`, `nm -P`, `readelf -sW`.
2. `query <ws> <needle>` then inspect `siblings` for versioned/overloaded variants. `slice <ws> <file> byte:0x<addr> --context 200` reads around a raw byte offset.
3. Fast capability map before decompilation: imports + strings (`query <ws> --kind native_import`, `query <ws> 'https://'`).
4. Full call graph via Ghidra (once per SHA-256 workspace, no project-lock collisions):
   `analyzeHeadless <ws>/ghidra_proj proj -import <ws>/target/<bin> -scriptPath scripts -postScript ghidra_export.py <ws>/ghidra_export.jsonl -deleteProject`
   then `index <ws> --import-jsonl <ws>/ghidra_export.jsonl`, then `xref <ws> <sym> --depth 2`.
5. Single function: `decompile <ws> <sym>` (source slice / Ghidra / rizin `pdc` / objdump, cached in `decompile_cache`).
6. macOS extras: `otool -L`, `otool -ov` (ObjC), `xcrun dyld_info -exports -imports`, `codesign -d --entitlements :-`. ELF: `readelf -dW`, `checksec`. PE: `objdump -x`, `wrestool -x`.
