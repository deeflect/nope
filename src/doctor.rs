use crate::core::{ctx, event::GuardAction, state::StateDb};
use crate::{
    guards::{bigread, safebash},
    install,
};
use serde_json::json;
use std::{
    error::Error,
    fs,
    io::{self, Write},
    path::Path,
    process::{Command, Stdio},
    time::Instant,
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn markers(dir: &Path, checkpoints: bool, prune: bool) -> io::Result<usize> {
    let mut count = 0;
    for item in fs::read_dir(dir)? {
        let item = item?;
        let name = item.file_name();
        let s = name.to_string_lossy();
        if matches!(
            s.as_ref(),
            "bm-index.json"
                | "quota-cooldowns.json"
                | "google-backup-last.json"
                | "decisions.jsonl"
        ) || s.ends_with("-usage.json")
        {
            continue;
        }
        let kind = item.file_type()?;
        if kind.is_dir() && (checkpoints || s == "checkpoints") {
            count += markers(&item.path(), true, prune)?;
            if prune && fs::read_dir(item.path())?.next().is_none() {
                fs::remove_dir(item.path())?;
            }
        } else if !kind.is_dir()
            && (checkpoints
                || [
                    "verify.",
                    "verify-unknown.",
                    "verify-denies.",
                    "verify-cap.",
                    "kick.",
                    "tail-",
                    "brief.",
                    "gitinit.",
                    "memhint.",
                ]
                .iter()
                .any(|p| s.starts_with(p)))
        {
            if prune {
                fs::remove_file(item.path())?;
            }
            count += 1;
        }
    }
    Ok(count)
}

fn benchmark(exe: &Path) -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let read =
        json!({"tool_name":"Read","tool_input":{"file_path":tmp.path().join("file"),"limit":1}});
    let shell = json!({"tool_name":"Bash","cwd":tmp.path(),"tool_input":{"command":"pwd"}});
    for (name, input, check) in [
        (
            "Read",
            read,
            bigread::check as fn(&serde_json::Value) -> GuardAction,
        ),
        ("Bash", shell, safebash::check),
    ] {
        let stdin = serde_json::to_vec(&input)?;
        let iterations = 1000;
        let start = Instant::now();
        for _ in 0..iterations {
            if std::hint::black_box(check(std::hint::black_box(&input))) != GuardAction::Allow {
                return Err(format!("{name} benchmark unexpectedly blocked").into());
            }
        }
        println!(
            "{name} guard in-process mean ({iterations} samples): {:.3} µs",
            start.elapsed().as_secs_f64() * 1e6 / f64::from(iterations)
        );
        let iterations = 20;
        let start = Instant::now();
        for _ in 0..iterations {
            let mut child = Command::new(exe)
                .args(["hook", "claude", "pre-tool-use"])
                .current_dir(tmp.path())
                .env("NOPE_DIR", tmp.path())
                .env("NOPE_STATE_DIR", tmp.path())
                .env("NOPE_HEADLESS", "1")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?;
            child.stdin.take().unwrap().write_all(&stdin)?;
            let out = child.wait_with_output()?;
            if !out.status.success() || !out.stdout.is_empty() {
                return Err("hook benchmark did not return an allow response".into());
            }
        }
        println!(
            "{name} hook subprocess mean ({iterations} samples): {:.3} µs",
            start.elapsed().as_secs_f64() * 1e6 / f64::from(iterations)
        );
    }
    Ok(())
}

fn doctor(args: &[String]) -> Result<()> {
    if args.iter().any(|a| a != "--bench") {
        return Err("usage: doctor [--bench]".into());
    }
    let exe = std::env::current_exe()?;
    let dir = ctx::state_dir();
    let path = StateDb::db_path(&dir);
    println!("Binary: {}", exe.display());
    let db = StateDb::open_in_dir(&dir)?;
    let (keys, writers) = db.stats()?;
    println!(
        "SQLite: {} ({} bytes, {keys} keys, {writers} writers)",
        path.display(),
        path.metadata()?.len()
    );
    println!("Legacy marker files: {}", markers(&dir, false, false)?);
    for (h, p) in install::paths() {
        let status = if !p.exists() {
            "not installed".into()
        } else {
            match install::wiring(&p, h) {
                Ok((ready, total)) => format!("{ready}/{total} events wired"),
                Err(e) => e,
            }
        };
        println!("{}: {status} ({})", h.as_str(), p.display());
    }
    let codex_cfg = ctx::home_dir().join(".codex/config.toml");
    if let Ok(toml) = fs::read_to_string(&codex_cfg) {
        let trusted = toml
            .lines()
            .filter(|l| l.contains(".codex/hooks.json:"))
            .count();
        println!(
            "codex trust-state: {trusted} hook position(s) recorded in {} (verify via Codex /hooks after config updates)",
            codex_cfg.display()
        );
    }
    if args.iter().any(|s| s == "--bench") {
        benchmark(&exe)?;
    }
    Ok(())
}

fn gc(args: &[String]) -> Result<()> {
    if args
        .iter()
        .any(|a| !matches!(a.as_str(), "--prune-legacy" | "--vacuum"))
    {
        return Err("usage: gc [--vacuum] [--prune-legacy]".into());
    }
    let dir = ctx::state_dir();
    let db = StateDb::open_in_dir(&dir)?;
    let removed = db.force_gc()?;
    if args.iter().any(|s| s == "--vacuum") {
        match db.vacuum() {
            Ok(()) => println!("SQLite vacuumed; {removed} expired keys removed."),
            Err(e) => {
                eprintln!("gc warning: VACUUM skipped ({e}); {removed} expired keys removed.")
            }
        }
    } else {
        println!("{removed} expired keys removed.");
    }
    if args.iter().any(|s| s == "--prune-legacy") {
        println!(
            "Legacy marker files removed: {}",
            markers(&dir, false, true)?
        );
    }
    Ok(())
}

pub fn run_doctor(args: &[String]) {
    if let Err(e) = doctor(args) {
        eprintln!("doctor: {e}");
        std::process::exit(1);
    }
}
pub fn run_gc(args: &[String]) {
    if let Err(e) = gc(args) {
        eprintln!("gc: {e}");
        std::process::exit(1);
    }
}
