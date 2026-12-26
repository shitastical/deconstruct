use crate::core::{SCHEMA_VERSION, utc_now};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{Map, Value};
use std::path::Path;

pub fn trigram_supported() -> bool {
    let c = Connection::open_in_memory();
    match c {
        Ok(conn) => conn
            .execute_batch("CREATE VIRTUAL TABLE t USING fts5(x, tokenize='trigram');")
            .is_ok(),
        Err(_) => false,
    }
}

pub fn open_db(ws: &Path, readonly: bool) -> Result<Connection, String> {
    let db = ws.join("index.db");
    let conn = if readonly {
        if !db.exists() {
            return Err(format!("No index in workspace: {}; run index first", ws.display()));
        }
        Connection::open_with_flags(&db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| e.to_string())?
    } else {
        let conn = Connection::open(&db).map_err(|e| e.to_string())?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;
             CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
             CREATE TABLE IF NOT EXISTS artifacts (path TEXT PRIMARY KEY, kind TEXT, size INTEGER, sha256 TEXT);
             CREATE TABLE IF NOT EXISTS symbols (
                id INTEGER PRIMARY KEY AUTOINCREMENT, artifact TEXT, name TEXT,
                stem TEXT, addr TEXT, size INTEGER, kind TEXT);
             CREATE INDEX IF NOT EXISTS idx_sym_stem ON symbols(stem);
             CREATE INDEX IF NOT EXISTS idx_sym_name ON symbols(name);
             CREATE TABLE IF NOT EXISTS edges (src_sym TEXT, dst_sym TEXT, kind TEXT);
             CREATE INDEX IF NOT EXISTS idx_edges_src ON edges(src_sym);
             CREATE INDEX IF NOT EXISTS idx_edges_dst ON edges(dst_sym);
             CREATE TABLE IF NOT EXISTS claims (
                id INTEGER PRIMARY KEY AUTOINCREMENT, status TEXT, claim TEXT,
                evidence TEXT, cmd TEXT, created_at TEXT);
             CREATE TABLE IF NOT EXISTS decompile_cache (
                sym TEXT PRIMARY KEY, backend TEXT, body TEXT, updated_at TEXT);
             CREATE TABLE IF NOT EXISTS autopilot_matches (
                addr TEXT PRIMARY KEY, name TEXT, c_source TEXT, compiler TEXT, flags TEXT, sha256 TEXT);",
        )
        .map_err(|e| e.to_string())?;
        let exists: Option<i32> = conn
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='strings_fts'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if exists.is_none() {
            let tok = if trigram_supported() { "trigram" } else { "unicode61" };
            conn.execute_batch(&format!(
                "CREATE VIRTUAL TABLE strings_fts USING fts5(artifact, loc, text, tokenize='{}');",
                tok
            ))
            .map_err(|e| e.to_string())?;
            set_meta(&conn, "fts_tokenizer", tok);
        }
        crate::extras::add_extra_tables(&conn);
        set_meta(&conn, "schema_version", SCHEMA_VERSION);
        conn
    };
    Ok(conn)
}

pub fn set_meta(conn: &Connection, key: &str, value: &str) {
    let _ = conn.execute(
        "INSERT INTO meta(key, value) VALUES(?1, ?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        params![key, value],
    );
}

pub fn set_meta_json(conn: &Connection, key: &str, value: &Value) {
    set_meta(conn, key, &serde_json::to_string(value).unwrap_or_default());
}

pub fn get_meta(conn: &Connection, key: &str) -> Option<String> {
    conn.query_row("SELECT value FROM meta WHERE key=?1", params![key], |r| r.get(0))
        .optional()
        .unwrap_or(None)
}

pub fn meta_map(conn: &Connection) -> Map<String, Value> {
    let mut m = Map::new();
    if let Ok(mut stmt) = conn.prepare("SELECT key, value FROM meta") {
        if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))) {
            for row in rows.flatten() {
                let val = serde_json::from_str::<Value>(&row.1).unwrap_or(Value::String(row.1));
                m.insert(row.0, val);
            }
        }
    }
    m
}

pub fn parse_meta_list(raw: Option<String>) -> Vec<String> {
    match raw {
        Some(s) => serde_json::from_str::<Vec<String>>(&s).unwrap_or_default(),
        None => Vec::new(),
    }
}

pub fn claim_add(
    conn: &Connection,
    status: &str,
    text: &str,
    evidence: &str,
    cmd: &str,
) -> Result<i64, String> {
    conn.execute(
        "INSERT INTO claims(status, claim, evidence, cmd, created_at) VALUES(?1,?2,?3,?4,?5)",
        params![status, text, evidence, cmd, utc_now()],
    )
    .map(|_| conn.last_insert_rowid())
    .map_err(|e| e.to_string())
}
