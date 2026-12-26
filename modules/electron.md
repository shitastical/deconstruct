# Module: Electron & ASAR

1. `bin/deconstruct unpack <ws>` — extracts `.asar` via pure-Python header parser (no npm needed), plus `app.asar.unpacked/`, ZIP/APK, and `.map` sources.
2. `bin/deconstruct index <ws>` — walks hidden `.webpack/`, `.vite/`, `.next/` dirs automatically.
3. Read `package.json` main/preload: `query <ws> '"main"'` or `slice <ws> extracted/<asar>/package.json main`.
4. Map IPC: `query <ws> ipcMain`, `query <ws> ipcRenderer`, `query <ws> exposeInMainWorld`, `query <ws> contextBridge`. Check `siblings` on every channel name; app wrappers often hide versioned channels (`-v2`, `_v3`).
5. Find channel strings with `query <ws> --regex '"[a-z0-9_.:-]+:[a-z0-9_.:-]+"'`.
6. Fuses: `npx -y @electron/fuses read --app <App.app>`. Native `.node` addons under `app.asar.unpacked/`: run `triage` on each as its own workspace and follow `modules/native.md`.
7. Electron version = `query <ws> '"electron"'`, or read `LICENSES.chromium.html` / `electron.asar` markers.
