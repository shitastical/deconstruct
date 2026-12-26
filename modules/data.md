# Module: Data Stores, Plists & Archives

- SQLite: `index <ws>` reads `sqlite_master` read-only (tables, views, indexes, triggers) into symbols/strings without modifying the DB. Check for sibling `-wal`/`-shm` files; copy them alongside the DB before querying. Deeper: `sqlite3 'file:<db>?mode=ro' '.schema'` and `SELECT * FROM t LIMIT 20`.
- Binary/XML plists: `index <ws>` parses via Python `plistlib` cross-platform (`plutil -p` on macOS is optional).
- ZIP/JAR/WHL/Office XML: `unpack <ws>` extracts safely, then `index <ws>`.
- Protobuf/JSON/LevelDB configs: `query <ws> '.proto'`, `query <ws> 'schema'`, `query <ws> 'https://'`, then `slice` for exact context.
