# Module: Go & Rust Binaries

Go
- `go version -m <bin>` gives toolchain, module path, deps, and build flags in one call; `index` captures it into `meta.go_buildinfo` automatically when `go` is on PATH.
- Without `go`: `query <ws> "Go buildinf"` or `strings -a <bin> | rg -m1 -A200 'Go buildinf'`. Go retains `pclntab` function names even in stripped binaries: `query <ws> main.`, `go tool nm <bin> | rg main.`.
- Verify function boundaries around `main.main` in Ghidra before `decompile`.

Rust
- `query <ws> "rustc/"` (compiler hash), `query <ws> ".rs"` (crate source paths), `query <ws> "core::panicking"`.
- `cargo audit bin <bin>` reads `.dep-v0` / `__DATA,.dep-v0` for crate versions when cargo-auditable was used.
- Demangle `_ZN...` / `_RNv...` with `rustfilt` or `c++filt`, then re-run `index` to normalize stems.
- Record crate/compiler findings with `claim add --status seen`.
