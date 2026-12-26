# Module: Web Bundles, Source Maps & WASM

1. `unpack <ws>` recovers `.map` `sourcesContent` into `extracted/sourcemap_src/` in pure Python. Check `extracted_files` and `sourcemap_files_recovered` before touching minified code.
2. If `webcrack` is installed, `unpack <ws> --tool webcrack` deobfuscates webpack/browserify bundles; otherwise `npx -y prettier --parser babel <file> > <out>.pretty.js` and re-index.
3. `index <ws>`, then query `fetch(`, `/api/`, `WebSocket`, `graphql`, `postMessage`, `sourceMappingURL`, `__webpack_require__`.
4. Slice minified single-line bundles with `slice <ws> <file> <needle> --context 200`; never print whole files.
5. Check dynamic chunk manifests and `import(` targets so secondary chunks are present in the workspace.
6. WASM: `wasm-objdump -x <file>`, `wasm2wat`, `wasm-decompile` (WABT), or `rz-bin -E/-i <file>`.
