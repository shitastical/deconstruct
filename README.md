> **DISCLAIMER — VERY EARLY RESEARCH PROTOTYPE**
>
> This is not a finished product. I wouldn't even call it pre-alpha yet. It is a research
> prototype that has **not** been tested or proven in long-term agentic work or in a real,
> meaningful decompilation/porting project. Expect broken edge cases, incomplete format
> handlers, and unfinished workflows. The benchmark suite proves the commands listed below
> work on controlled fixtures and one real Windows PE sample, but that is not proof of
> end-to-end project success. Use it as a head-start tool and verify everything it produces.

# deconstruct

A single-binary, zero-MCP reverse engineering CLI built for AI agents. It is the progressive-disclosure successor to LeanREA: a ~2.5 KB `SKILL.md` command contract, a fast Rust engine, 273 declarative format signatures, lazy-loaded domain modules, hard-capped JSON output, and a persistent SQLite FTS5 workspace cache.

The central design goal: **one command gives an agent the maximum possible free head start before it spends a single token on hard logic.**

```sh
deconstruct analyze <binary-or-folder>
```

That single command clones the target into a SHA-256-keyed cache, unpacks archives, builds an FTS5 trigram index, discovers every function with raw bytes, runs a deterministic autopilot (compiler candidate catalog + compiler/flag permutations + trivial leaf patterns + identical-byte twin propagation) to recover byte-verified C, and writes a ready project scaffold to `<workspace>/project/`:

```
project/
  MANIFEST.json    # target, arch, header, counts, next steps
  contract.json    # endpoints, IPC channels, config keys, exports, assets, claims
  plan.json        # prioritized functions to work on next + concrete next commands
  matches.json     # every byte-verified C match with method/flags/evidence
  twins.json       # identical-byte function groups (one fix solves the whole group)
  src/<func>.c     # recovered byte-identical C functions
```

## Install (Linux, macOS, BSD, Windows)

Rust 1.75+ is the only build requirement; the resulting binary has zero mandatory runtime dependencies.

```sh
./install.sh                 # builds + installs ~/.local/bin/deconstruct only
./install.sh --claude        # also registers the skill in Claude Code (explicit opt-in)
./install.sh --cc            # Command Code
./install.sh --codex         # Codex
./install.sh --opencode      # OpenCode
./install.sh --gemini        # Gemini CLI
./install.sh --freebuff      # Freebuff
./install.sh --all-skills    # all of the above, explicitly
./install.sh --with-tools    # optional: install specialist RE tools via host package manager
./install.sh --no-build      # install an already-built binary without rebuilding
```

Windows (PowerShell): `.\install.ps1`, `.\install.ps1 -WithTools -Claude`, `.\install.ps1 -CC -Claude -Codex -OpenCode -Gemini -Freebuff -AllSkills`.

`install.sh` auto-detects apt, dnf, pacman, zypper, apk, xbps, nix, Homebrew (macOS), pkg (FreeBSD), pkgin, and pkg_add (NetBSD/OpenBSD); `install.ps1` uses winget, pip, and npm. `deconstruct doctor [--install]` reports and optionally installs missing tools from `registry.toml` with OS-specific hints. No CLI config or skill directory is touched unless you pass its flag.

## Proven quick work on a real game binary (CivilizationV.exe)

`CivilizationV.exe` (9.1 MB, stripped 32-bit Windows PE32, MSVC x86) in one `analyze` call:

| Result | Value |
|---|---|
| Wall time | ~9.5 s (single command, 0 LLM tokens) |
| Architecture | `x86_32`, PE32, machine `0x014c`, entry RVA `0x46028a`, 8 sections |
| Indexed symbols / strings | 918 symbols, 8,000 capped strings, 28 edges |
| Functions discovered (no Ghidra) | 31,514 functions + raw bytes |
| Byte-verified C recovered | 263 functions (compiler byte matches + trivial patterns) |
| Identical-byte twin groups | 326 groups (largest: 143 identical functions) |
| Contract | 29 config keys, 22 exports, endpoint & asset inventory |
| Output | `<workspace>/project/` with `MANIFEST.json`, `src/*.c`, `plan.json`, `matches.json`, `twins.json`, `contract.json` |

`portcheck` on the same binary maps 32→64-bit port hazards across all 31,514 functions in ~5s: 10,186 affected functions, 16,324 x87 FPU instructions, 512 removed 32-bit instructions (`cdq`, `pushf`, `lahf`, etc.), 31,387 absolute pointer immediates, written to `project/port_plan.json`. `lift` compiles all 263 recovered C functions cleanly under `gcc -m64` into `port64/src/`.

Reproduce with `python3 bench/run.py` (includes the CivilizationV.exe assertions when the file is present).

## What makes this different from REA, LeanREA, and Craft Anything

| Dimension | LeanREA | REA 6.5.0 | Craft Anything | deconstruct |
|---|---|---|---|---|
| Idle context | ~8 KB single SKILL.md, 0 MCP tools | ~25 MB npm pkg, 207 tools (~400k tokens eager) | Compiled workbench, ~314–320 tools | **2.5 KB `SKILL.md`, 0 MCP tools, 0 eager schemas** |
| Cost per question | 1–2 batched raw shell dumps | Large JSON dumps + evidence IDs | GUI/MCP workflow overhead | **One <= 6 KB JSON answer + spill, one call for full recon** |
| First move | Manual batched `file`/`nm`/`strings`/`rg` | MCP tool triage | Study → Build → Check → Ready | **`analyze <target>` does triage → unpack → index → function map → free C → contract → plan in one call** |
| State | Prose `seen`/`inferred`/`unknown` labels | Evidence IDs (large dumps) | Versioned schemas + unknowns ledger | **SHA-256 workspace + SQLite FTS5 trigram + normalized symbol stems + claim ledger** |
| Versioned siblings | 74/75 benchmark (one miss) | Evidence IDs | Registry-driven | **`siblings` array in every query from normalized stems (`-v2`, `_v3`)** |
| Console/CPU support | macOS-first `otool`/`lipo` defaults | Node + optional Ghidra/Hopper/IDA | Desktop + CLI | **273 signatures with CPU/bits/endianness; arch-aware rizin/Ghidra; pure-Rust DOL/GCM/PSX/PBP/XBE/N64/iNES/PCK/WAD/SARC/Yaz0/SWF** |
| Free deterministic work | Inspection only | Guided rebuild | Clean-room/Deep + check | **Native autopilot: compile-once hash catalog, near-miss flag permutations, trivial leaf patterns, twin propagation, compiler-flag search, byte/insn diff** |
| Output safety | `head` caps in prose | Megabyte JSON risk | Workbench UI | **Hard `emit()` cap <= 6 KB on every command with spill + `next_offset`** |
| Extensibility | Edit SKILL.md prose | MCP tool code | Declarative registries | **One `registry.toml` or `signatures.toml` entry; no Rust rebuild for new external tools** |

### Unique capabilities

1. **One-command project setup + free work.** `analyze` does not stop at identification: it builds the scaffold and fills `src/` with byte-verified C obtained deterministically, so the agent starts from a working baseline instead of an empty directory.
2. **Compile-once, match-many autopilot.** A catalog of small C candidates is compiled once per flag set (architecture-correct `-m32`/`-m64`), hashed by `.text` bytes, and matched against every function in the binary in milliseconds. Near misses feed a deterministic flag-permutation sweep; exact-byte twins propagate a single verified C to every copy.
3. **No-Ghidra function discovery.** `funcs` recovers every function and its raw bytes from stripped binaries via call-target/ret/int3 boundary heuristics in ~4.8 s on a 9 MB PE, feeding `autopilot` and `twins` directly.
4. **Architecture-first console pipeline.** ELF `e_flags` identify PS2 R5900 / PSP Allegrex; DOL/GCM/PS-X EXE/PBP/XBE/XEX2/N64/iNES headers carry CPU, bits, and endianness into `decompile` (Ghidra language ID + rizin arch/bits/endian). PS1, PS2, PSP, PS3, GameCube, Wii, Wii U, Switch, 3DS, DS, GBA, Xbox, Xbox 360, N64, NES, SNES, Mega Drive, Dreamcast, Saturn, GB/GG/SMS, ZX Spectrum, Amiga, Atari, PC Engine, WonderSwan, Virtual Boy are in the signature table.
5. **Token-budget discipline as a hard invariant.** `bench/run.py` fails any change that pushes `SKILL.md` over 4 KB, any command stdout over 6 KB, or wall-time/accuracy regressions. String indexing filters low-quality binary noise to keep `contract`/`query` signals dense.
6. **Zero external service dependency.** No MCP server, no daemon, no paid API, no dependency on any third-party decomp app. Optional specialist CLIs are dispatched declaratively via `registry.toml`.

## Command reference

`analyze <target> [--no-autopilot]` — the one-command entry point.
`website <url>` — fetch HTML + linked JS/JSON/CSS/maps/wasm, index, contract, and structured API reconstruction (`project/api_spec.json`: API calls with methods/paths, URLs, GraphQL ops, auth hints, streaming/SSE detection, evidence `file:line`).
`difftest <ws> <addr> <c_file> [--args N]` — deterministic differential execution: emulates the original x86-32 function with Unicorn and compares EAX against a compiled x86-64 C candidate across randomized inputs.
`translate <ws>` — batch deterministic x86-32 → x86-64 semantic lifting: translates leaf functions to C expressions, compiles them as x64 in one shared object, and keeps only functions proven equivalent to original bytes by Unicorn over 20 input vectors (`port64/verified/`).
`probe <target>` — single-call metadata/strings without creating a workspace.
`triage` / `unpack` / `index` / `query` / `slice` / `xref` / `decompile` / `diff` / `claim` / `status` — indexed inspection and evidence ledger.
`funcs <ws>` / `autopilot <ws>` / `flags <ws> <file.c> <target_hex>` / `twins <ws>` / `objdiff <ws> <a> <sym_a> <b> <sym_b>` — deterministic decomp/recomp primitives.
`portcheck <ws>` / `lift <ws>` — 32→64-bit port audit (x87 FPU, removed 32-bit instructions, stdcall/ret-imm, absolute pointers; writes `project/port_plan.json`) and x86-64 compilation of autopilot's byte-verified C into `port64/src/`.
`contract <ws>` / `plan <ws>` — clone interface and prioritized worklist.
`baseline <ws> <name> -- <cmd>` / `check <ws> <name> -- <cmd>` — deterministic rebuild verification.
`scan <ws>` — FLOSS/capa/Detect It Easy/checksec/APKiD via registry.
`hook <ws> --trace <sym>` / `patch <ws> <file> <offset|find:HEX> <hex>` / `solve <ws> <bin> <find_addr>` — Frida hooks, backed-up byte patches, angr symbolic solving.
`hex <ws> <file>` / `bytes <ws> <HEX with ?? wildcards>` / `match <ws> <a> <b>` / `brute <ws> <target> -- <cmd with {guess}>` — byte matching, hex dumping/editing, bounded brute force.

All commands accept `--max-bytes N` (default 6144).

## Architecture

- `Cargo.toml` + `src/`: one Rust binary using `rusqlite` (bundled SQLite FTS5 trigram), `goblin` (ELF/PE/Mach-O), `rayon` (parallel indexing), `flate2`/`bzip2`/`xz2`/`zstd`/`zip`/`tar`/`lzma-rs`, `regex`, `sha2`, `url`.
- `registry.toml`: 27 tools with OS install hints, 25 format routes, 11 `unpack_rules`, 6 `scan_rules` (`{path}`, `{out}`, `{name}`, `{ws}`, `{scripts}` placeholders).
- `signatures.toml`: 273 magic/extension/platform/CPU signatures mined from ReverseEngineering.wiki (CC BY-SA 4.0) plus curated console and game-container entries. Never loaded into agent context.
- `modules/*.md`: lazy-loaded domain playbooks, read only when `recommended_module` points to them.
- `scripts/ghidra_export.py`, `scripts/ghidra_decompile.py`: Jython 2.7-compatible Ghidra headless bridge.
- `install.sh`: explicit opt-in binary + skill installer.
- `bench/run.py`, `bench/tasks.json`: 46 regression assertions across desktop, mobile, consoles, bytecode, game containers, SWF Flash, websites, packers, output caps, deterministic decomp primitives, and the real CivilizationV.exe sample.

## Methodology / design rules

1. **Zero idle context.** Capability lives in the binary and data tables, never in `SKILL.md` or MCP schemas.
2. **Work on copies.** SHA-256 hash + APFS clone / hardlink / copy into `~/.cache/deconstruct/<sha16>/`; originals are never modified.
3. **Index once, query many.** FTS5 trigram + normalized stems turn repeated crawls into sub-millisecond queries; `siblings` surfaces versioned variants automatically.
4. **Hard output caps.** Every subcommand enforces <= 6 KB stdout with spill + pagination.
5. **Architecture first.** Correct CPU/bits/endianness before any disassembly or decompilation.
6. **Evidence discipline.** Claims are `seen`, `inferred`, or `unknown` with `file:offset`; rebuilds verified with `baseline` + `check`, byte matching with `match` and `objdiff`.
7. **Free work before agent work.** `analyze` runs every deterministic recovery step before handing control to the LLM.
8. **Regression-gated growth.** New modules/commands must pass `bench/run.py` without increasing `SKILL.md` size, stdout cap, or wall time.

## Known limitations

- Autopilot currently compiles C candidates only for x86 32/64-bit targets with gcc/clang; console cross-compilers must be supplied via `--compiler` and `--flags`.
- `analyze` on a non-native package (e.g. Electron folder, APK) skips function discovery and autopilot cleanly and still delivers contract + plan.
- `hook` (Frida) and `solve` (angr) are thin bridges; the underlying tools must be installed.
- Several format handlers (UnityFS, Unreal pak, VPK, NSIS/Inno) rely on optional external tools registered in `registry.toml`.
- Not validated across long-term multi-hour agentic decompilation projects.
