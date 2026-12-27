mod commands;
mod core;
mod db;
mod detect;
mod extras;
mod parsers;
mod translate;
mod unpack;

use clap::{Parser, Subcommand};
use core::{ExpandHome, DEFAULT_MAX_BYTES};

#[derive(Parser)]
#[command(name = "deconstruct", about = "Universal zero-MCP reverse engineering CLI")]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand)]
enum Command {
    Doctor {
        #[arg(long)] install: bool,
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)] max_bytes: usize,
    },
    Analyze {
        target: String,
        #[arg(long)] no_autopilot: bool,
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)] max_bytes: usize,
    },
    Website { url: String, #[arg(long, default_value_t = DEFAULT_MAX_BYTES)] max_bytes: usize },
    Probe { target: String, #[arg(long, default_value_t = DEFAULT_MAX_BYTES)] max_bytes: usize },
    Triage {
        target: String,
        #[arg(long)] no_copy: bool,
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)] max_bytes: usize,
    },
    Unpack {
        ws: String,
        #[arg(long, default_value = "auto")] tool: String,
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)] max_bytes: usize,
    },
    Index {
        ws: String,
        #[arg(long)] import_jsonl: Option<String>,
        #[arg(long)] no_strings: bool,
        #[arg(long, default_value_t = 64.0)] max_file_mb: f64,
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)] max_bytes: usize,
    },
    Query {
        ws: String,
        needle: String,
        #[arg(long)] kind: Option<String>,
        #[arg(long)] regex: bool,
        #[arg(long, default_value_t = 25)] limit: usize,
        #[arg(long, default_value_t = 0)] offset: usize,
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)] max_bytes: usize,
    },
    Slice {
        ws: String,
        file: String,
        match_spec: String,
        #[arg(long, default_value_t = 200)] context: usize,
        #[arg(long, default_value_t = 1)] occurrence: usize,
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)] max_bytes: usize,
    },
    Xref {
        ws: String,
        sym: String,
        #[arg(long, default_value_t = 2)] depth: usize,
        #[arg(long, default_value = "both")] direction: String,
        #[arg(long, default_value_t = 60)] limit: usize,
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)] max_bytes: usize,
    },
    Decompile {
        ws: String,
        sym: String,
        #[arg(long, default_value = "auto")] backend: String,
        #[arg(long)] no_cache: bool,
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)] max_bytes: usize,
    },
    Diff {
        ws_a: String,
        ws_b: String,
        #[arg(long, default_value = "all")] section: String,
        #[arg(long, default_value_t = 100)] limit: usize,
        #[arg(long, default_value_t = 0)] offset: usize,
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)] max_bytes: usize,
    },
    Claim {
        ws: String,
        action: String,
        #[arg(long)] id: Option<i64>,
        #[arg(long, default_value = "seen")] status: String,
        #[arg(long)] status_filter: Option<String>,
        #[arg(long)] text: Option<String>,
        #[arg(long)] evidence: Option<String>,
        #[arg(long)] cmd: Option<String>,
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)] max_bytes: usize,
    },
    Status { ws: String, #[arg(long, default_value_t = DEFAULT_MAX_BYTES)] max_bytes: usize },
    Scan {
        ws: String,
        #[arg(long, default_value = "default")] tool: String,
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)] max_bytes: usize,
    },
    Contract { ws: String, #[arg(long, default_value_t = DEFAULT_MAX_BYTES)] max_bytes: usize },
    Plan { ws: String, #[arg(long, default_value_t = DEFAULT_MAX_BYTES)] max_bytes: usize },
    Autopilot {
        ws: String,
        #[arg(long)] compiler: Option<String>,
        #[arg(long)] flags: Option<String>,
        #[arg(long, default_value_t = 200)] max: usize,
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)] max_bytes: usize,
    },
    Translate {
        ws: String,
        #[arg(long, default_value_t = 20000)] max: usize,
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)] max_bytes: usize,
    },
    Difftest {
        ws: String,
        addr: String,
        c_file: String,
        #[arg(long, default_value_t = 2)] args: usize,
        #[arg(long, default_value_t = 24)] samples: usize,
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)] max_bytes: usize,
    },
    Portcheck { ws: String, #[arg(long, default_value_t = DEFAULT_MAX_BYTES)] max_bytes: usize },
    Lift { ws: String, #[arg(long, default_value_t = DEFAULT_MAX_BYTES)] max_bytes: usize },
    Flags {
        ws: String,
        c_file: String,
        target_hex: String,
        #[arg(long)] compiler: Option<String>,
        #[arg(long, default_value_t = 25)] max: usize,
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)] max_bytes: usize,
    },
    Funcs {
        ws: String,
        #[arg(long)] force: bool,
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)] max_bytes: usize,
    },
    Twins {
        ws: String,
        #[arg(long, default_value_t = 16)] min_size: usize,
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)] max_bytes: usize,
    },
    Objdiff {
        ws: String,
        a: String,
        sym_a: String,
        b: String,
        sym_b: String,
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)] max_bytes: usize,
    },
    Baseline {
        ws: String,
        name: String,
        #[arg(last = true)] cmd: Vec<String>,
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)] max_bytes: usize,
    },
    Check {
        ws: String,
        name: String,
        #[arg(last = true)] cmd: Vec<String>,
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)] max_bytes: usize,
    },
    Hook {
        ws: String,
        #[arg(long)] target: Option<String>,
        #[arg(long)] trace: Option<String>,
        #[arg(long)] script: Option<String>,
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)] max_bytes: usize,
    },
    Patch {
        ws: String,
        file: String,
        offset: String,
        hexdata: String,
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)] max_bytes: usize,
    },
    Hex {
        ws: String,
        file: String,
        #[arg(default_value_t = 0)] offset: u64,
        #[arg(default_value_t = 1024)] length: usize,
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)] max_bytes: usize,
    },
    Bytes {
        ws: String,
        pattern: String,
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)] max_bytes: usize,
    },
    Match {
        ws: String,
        a: String,
        b: String,
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)] max_bytes: usize,
    },
    Brute {
        ws: String,
        target: String,
        #[arg(long)] list: Option<String>,
        #[arg(long)] range: Option<String>,
        #[arg(long, default_value_t = 256)] max: usize,
        #[arg(last = true)] cmd: Vec<String>,
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)] max_bytes: usize,
    },
    Solve {
        ws: String,
        target: String,
        find: String,
        #[arg(long)] avoid: Option<String>,
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)] max_bytes: usize,
    },
}

fn main() {
    let cli = Cli::parse();
    match cli.cmd {
        Command::Doctor { install, max_bytes } => commands::cmd_doctor(max_bytes, install),
        Command::Analyze { target, no_autopilot, max_bytes } => {
            extras::cmd_analyze(&target, !no_autopilot, max_bytes)
        }
        Command::Website { url, max_bytes } => extras::cmd_website(&url, max_bytes),
        Command::Probe { target, max_bytes } => {
            let p = std::path::PathBuf::from(target).expand_home();
            commands::cmd_probe(&p, max_bytes)
        }
        Command::Triage { target, no_copy, max_bytes } => {
            let p = std::path::PathBuf::from(target).expand_home();
            commands::cmd_triage(&p, no_copy, max_bytes)
        }
        Command::Unpack { ws, tool, max_bytes } => commands::cmd_unpack(&ws, &tool, max_bytes),
        Command::Index { ws, import_jsonl, no_strings, max_file_mb, max_bytes } => {
            commands::cmd_index(&ws, import_jsonl.as_deref(), !no_strings, max_file_mb, max_bytes)
        }
        Command::Query { ws, needle, kind, regex, limit, offset, max_bytes } => {
            commands::cmd_query(&ws, &needle, kind.as_deref(), regex, limit, offset, max_bytes)
        }
        Command::Slice { ws, file, match_spec, context, occurrence, max_bytes } => {
            commands::cmd_slice(&ws, &file, &match_spec, context, occurrence, max_bytes)
        }
        Command::Xref { ws, sym, depth, direction, limit, max_bytes } => {
            commands::cmd_xref(&ws, &sym, depth, &direction, limit, max_bytes)
        }
        Command::Decompile { ws, sym, backend, no_cache, max_bytes } => {
            commands::cmd_decompile(&ws, &sym, &backend, no_cache, max_bytes)
        }
        Command::Diff { ws_a, ws_b, section, limit, offset, max_bytes } => {
            commands::cmd_diff(&ws_a, &ws_b, &section, limit, offset, max_bytes)
        }
        Command::Claim { ws, action, id, status, status_filter, text, evidence, cmd, max_bytes } => {
            commands::cmd_claim(&ws, &action, id, &status, status_filter.as_deref(),
                text.as_deref(), evidence.as_deref(), cmd.as_deref(), max_bytes)
        }
        Command::Status { ws, max_bytes } => commands::cmd_status(&ws, max_bytes),
        Command::Scan { ws, tool, max_bytes } => extras::cmd_scan(&ws, Some(&tool), max_bytes),
        Command::Contract { ws, max_bytes } => extras::cmd_contract(&ws, max_bytes),
        Command::Plan { ws, max_bytes } => extras::cmd_plan(&ws, max_bytes),
        Command::Autopilot { ws, compiler, flags, max, max_bytes } => {
            extras::cmd_autopilot(&ws, compiler.as_deref(), flags.as_deref(), max, max_bytes)
        }
        Command::Translate { ws, max, max_bytes } => translate::cmd_translate(&ws, max, max_bytes),
        Command::Difftest { ws, addr, c_file, args, samples, max_bytes } => {
            let a = u64::from_str_radix(addr.trim_start_matches("0x"), 16)
                .unwrap_or_else(|_| addr.parse::<u64>().unwrap_or(0));
            extras::cmd_difftest(&ws, a, &c_file, args, samples, max_bytes)
        }
        Command::Portcheck { ws, max_bytes } => extras::cmd_portcheck(&ws, max_bytes),
        Command::Lift { ws, max_bytes } => extras::cmd_lift(&ws, max_bytes),
        Command::Flags { ws, c_file, target_hex, compiler, max, max_bytes } => {
            extras::cmd_flags(&ws, &c_file, &target_hex, compiler.as_deref(), max, max_bytes)
        }
        Command::Funcs { ws, force, max_bytes } => extras::cmd_funcs(&ws, force, max_bytes),
        Command::Twins { ws, min_size, max_bytes } => extras::cmd_twins(&ws, min_size, max_bytes),
        Command::Objdiff { ws, a, sym_a, b, sym_b, max_bytes } => {
            extras::cmd_objdiff(&ws, &a, &sym_a, &b, &sym_b, max_bytes)
        }
        Command::Baseline { ws, name, cmd, max_bytes } => extras::cmd_baseline(&ws, &name, &cmd, max_bytes),
        Command::Check { ws, name, cmd, max_bytes } => extras::cmd_check(&ws, &name, &cmd, max_bytes),
        Command::Hook { ws, target, trace, script, max_bytes } => {
            extras::cmd_hook(&ws, target.as_deref(), trace.as_deref(), script.as_deref(), max_bytes)
        }
        Command::Patch { ws, file, offset, hexdata, max_bytes } => {
            extras::cmd_patch(&ws, &file, &offset, &hexdata, max_bytes)
        }
        Command::Hex { ws, file, offset, length, max_bytes } => {
            extras::cmd_hex(&ws, &file, offset, length, max_bytes)
        }
        Command::Bytes { ws, pattern, max_bytes } => extras::cmd_bytes(&ws, &pattern, max_bytes),
        Command::Match { ws, a, b, max_bytes } => extras::cmd_match(&ws, &a, &b, max_bytes),
        Command::Brute { ws, target, list, range, max, cmd, max_bytes } => {
            extras::cmd_brute(&ws, &target, list.as_deref(), range.as_deref(), max, &cmd, max_bytes)
        }
        Command::Solve { ws, target, find, avoid, max_bytes } => {
            extras::cmd_solve(&ws, &target, &find, avoid.as_deref(), max_bytes)
        }
    }
}
