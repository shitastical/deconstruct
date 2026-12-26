# Module: Version & Build Diffing

- `triage <old>` -> ws_a, `triage <new>` -> ws_b; run `unpack` + `index` on both.
- `diff <ws_a> <ws_b> --section all` (or `artifacts` / `symbols` / `meta`) reports added/removed/changed only.
- Paginate with `--limit` / `--offset`; if `truncated: true`, read `spill_path` for the full JSON.
- Follow new or moved symbols with `query <ws_b> <stem>` and inspect `siblings`, then `slice` or `decompile`.
- Log material behavioral changes: `claim <ws_b> add --status seen --evidence "diff <ws_a>..<ws_b>"`.
