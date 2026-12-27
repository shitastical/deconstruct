---
name: deconstruct
description: Universal zero-MCP reverse engineering CLI (single Rust binary). One command sets up a project and does all free deterministic work before the agent starts. Covers desktop, mobile, consoles, bytecode, games, SWF, websites. 273 format signatures.
---

# deconstruct: one-command contract

Full deep inspection by default; no policy locks. One call does everything: `deconstruct analyze <target>` (or `bin/deconstruct analyze <target>`). It clones the target into a SHA-256 cache, unpacks, indexes into SQLite FTS5, extracts the contract, discovers every function with raw bytes, runs deterministic autopilot (compiler/flag permutations, trivial patterns, twins) to recover byte-verified C with zero LLM, and writes a ready project to `<workspace>/project/` (`MANIFEST.json`, `contract.json`, `plan.json`, `matches.json`, `twins.json`, `src/*.c`).

Every command prints <=6 KB JSON; overflow spills to `spill_path` with `next_offset`. Read ONLY `recommended_module` (+ `secondary_modules` when relevant). Never `cat` minified JS, disassemblies, or decompiler dumps.

## Rules
- Start with ONE `analyze <target>` call. Use `--no-autopilot` only for a fast metadata-only pass.
- Always inspect `siblings` in `query` output before reporting a symbol, route, channel, or API (catches `-v2`/`_v3`).
- Log findings with `claim add` (`seen`, `inferred`, `unknown`) plus `file:offset`. Unknown means not found, not absent.
- `decompile` is architecture-aware (Ghidra/rizin language, bits, endianness auto-selected for PS1/PS2/PSP/Wii/GC/Xbox/360/PS3/Switch/etc.).
- Verify rebuilds with `baseline`/`check` and byte-exact matches with `match`/`objdiff`; never trust self-assessment.
- `doctor [--install]` checks/installs specialist tools; adding a format/tool needs one registry.toml or signatures.toml entry, no code changes.

## Core commands (everything else is in `deconstruct --help`)
`analyze <target>` · `website <url>` (writes `project/api_spec.json`) · `difftest <ws> <addr> <c_file>` · `translate <ws>` (x86-32→x86-64 C lifting proven by Unicorn) · `portcheck <ws>` · `lift <ws>` · `plan <ws>` · `autopilot <ws>` · `query <ws> <needle>` · `slice <ws> <file> <match|line:N|byte:N>` · `decompile <ws> <sym>` · `xref <ws> <sym>` · `diff <ws_a> <ws_b>` · `contract <ws>` · `claim <ws> add|list` · `baseline <ws> <name> -- <cmd>` · `check <ws> <name> -- <cmd>` · `scan <ws>` · `hex <ws> <file>` · `bytes <ws> <HEX??>` · `match <ws> <a> <b>` · `brute <ws> <target> -- <cmd>` · `patch <ws> <file> <offset|find:HEX> <hex>` · `doctor`

Binary: `target/release/deconstruct` (or `deconstruct` on PATH). Data: `registry.toml`, `signatures.toml`, `modules/`, `scripts/`.
