# Module: .NET Assemblies (CLR / IL)

- Confirm CLR markers (`BSJB`, `mscorlib`, `System.Runtime`) via `triage` or `query <ws> BSJB`.
- `ilspycmd -p -o <ws>/extracted/cs <ws>/target/<assembly.dll>` for readable C#; then `index <ws>` so classes, methods, namespaces, and routes enter FTS5 with sibling matching.
- `query <ws> DllImport` for P/Invoke boundaries; `query <ws> HttpClient` or `/api/` for endpoints.
- Check `.resources`, `*.deps.json`, `*.runtimeconfig.json` for embedded data and dependency graphs.
- NativeAOT / IL2CPP builds are native binaries: follow `modules/native.md`.
