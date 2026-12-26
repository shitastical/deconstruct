# Module: Managed Runtimes & Bytecode

- Python `.pyc` (3.3–3.12): `index` parses the marshal code object and registers function/module names and string constants; `query <ws> <name>` then `decompile <ws> <name>` returns a bounded function slice. For full source use `pycdc` or `decompyle3`.
- PyInstaller: `unpack` extracts CArchive + PYZ natively; re-run `index` on extracted `.pyc` files.
- Java `.class`/`.jar`: `index` parses the constant pool (UTF8, class, method/field names). `javap -c -p <class>` or `cfr`/`procyon` for full bytecode/decompilation; `unpack --tool jadx` for APK/DEX to Java.
- Android DEX: `index` parses string_ids/method_ids directly even without `jadx`; `unpack --tool jadx` or `apktool` for full decompilation/resources.
- .NET: `unpack --tool ilspycmd` for C#; `query <ws> DllImport` for native boundaries.
- Erlang/Elixir BEAM, Lua/LuaJIT/Luau, Ruby YARB, WebAssembly, V8 snapshots, Godot GDScript tokens: `signatures.toml` identifies them; dispatch the matching tool via `registry.toml`.
- Always check `siblings` for versioned class/method names before declaring uniqueness.
