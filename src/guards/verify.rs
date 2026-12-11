use super::{
    bigread::{input, truth},
    gitguard::{self, Changes},
    privacy::{re, shell_quote, split_shell},
};
use crate::core::{
    ctx,
    event::{GuardAction, Harness},
    state::{DEFAULT_TTL_SECS, StateDb},
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{BufRead, BufReader, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    process::Command,
};

fn code(p: &Path) -> bool {
    matches!(
        p.extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str(),
        "py" | "js"
            | "jsx"
            | "ts"
            | "tsx"
            | "mjs"
            | "cjs"
            | "sh"
            | "bash"
            | "go"
            | "rs"
            | "swift"
            | "java"
            | "kt"
            | "c"
            | "cc"
            | "cpp"
            | "h"
            | "hpp"
            | "cs"
            | "rb"
            | "php"
            | "dart"
            | "vue"
            | "svelte"
            | "astro"
            | "sql"
            | "html"
            | "css"
            | "scss"
            | "lua"
    )
}
fn script(s: &str) -> bool {
    matches!(
        s,
        "test" | "build" | "lint" | "typecheck" | "check" | "scenarios:prove"
    ) || ["check:", "test:", "lint:", "typecheck:"]
        .iter()
        .any(|p| s.starts_with(p))
        || !s.starts_with("deploy:")
            && [":check", ":test", ":lint", ":typecheck"]
                .iter()
                .any(|p| s.ends_with(p))
}
fn single(mut parts: &[String]) -> bool {
    loop {
        let Some((head, mut args)) = parts.split_first() else {
            return false;
        };
        let head = head.rsplit('/').next().unwrap();
        if args
            .iter()
            .any(|a| matches!(a.as_str(), "--help" | "-h" | "--version" | "-V"))
        {
            return false;
        }
        let first = |args: &[String], names: &[&str]| {
            args.first().is_some_and(|s| names.contains(&s.as_str()))
        };
        return match head {
            "cap" => {
                let Some(i) = args.iter().position(|s| s == "--") else {
                    return false;
                };
                if i > 1 || (i == 1 && !re!(r"^\d+$").is_match(&args[0])) {
                    return false;
                }
                parts = &args[i + 1..];
                continue;
            }
            "timeout" | "gtimeout" => {
                while args.first().is_some_and(|s| s.starts_with('-')) {
                    let n = if first(args, &["-k", "-s", "--kill-after", "--signal"]) {
                        2
                    } else {
                        1
                    };
                    args = args.get(n..).unwrap_or_default()
                }
                if !args
                    .first()
                    .is_some_and(|s| re!(r"^\d+(?:\.\d+)?[smhd]?$").is_match(s))
                {
                    return false;
                }
                parts = &args[1..];
                continue;
            }
            "pytest" | "unittest" | "jest" | "vitest" | "mocha" | "rspec" | "phpunit" | "tsc"
            | "eslint" | "oxlint" | "flake8" | "mypy" | "pylint" | "swiftlint" | "shellcheck"
            | "bats" | "playwright" | "check.sh" => true,
            "just" => args == ["check"],
            "ruff" => first(args, &["check"]),
            "make" | "gradle" => first(args, &["test", "build", "check", "lint"]),
            "mvn" | "xcodebuild" => {
                args.iter().any(|s| {
                    if head == "mvn" {
                        matches!(s.as_str(), "test" | "package" | "verify" | "compile")
                    } else {
                        matches!(s.as_str(), "build" | "test")
                    }
                }) && !args.iter().any(|s| s == "clean")
            }
            "cmake" => first(args, &["--build"]),
            "python" | "python3" if first(args, &["-m"]) => {
                first(&args[1..], &["pytest", "unittest", "compileall"])
            }
            "python" | "python3" => {
                args.first().is_some_and(|s| {
                    let base = s.rsplit('/').next().unwrap();
                    base.ends_with(".py")
                        && (base.starts_with("test_")
                            || base.ends_with("_test.py")
                            || base.starts_with("validate_")
                            || base.starts_with("check_")
                            || base.ends_with("_check.py")
                            || args
                                .iter()
                                .skip(1)
                                .any(|a| matches!(a.as_str(), "--selftest" | "--self-test" | "--check")))
                })
            }
            "node" | "tsx" => {
                if head == "node" {
                    while first(
                        args,
                        &[
                            "--experimental-strip-types",
                            "--no-warnings",
                            "--conditions=browser",
                        ],
                    ) {
                        args = &args[1..]
                    }
                    if args
                        .get(..2)
                        .is_some_and(|a| a == ["--import", "./scripts/ts-resolve.mjs"])
                    {
                        args = &args[2..];
                        while first(args, &["--experimental-strip-types", "--no-warnings"]) {
                            args = &args[1..]
                        }
                    }
                }
                args.first().is_some_and(|s|re!(r"^(?:\./)?scripts/(?:check[-_][^/]+|[^/]+_check)\.(?:js|mjs|cjs|ts|tsx)$").is_match(s))
            }
            "npx" | "uv" => {
                if first(args, &["run"]) {
                    parts = &args[1..];
                    continue;
                }
                first(
                    args,
                    &[
                        "tsc",
                        "eslint",
                        "oxlint",
                        "vitest",
                        "jest",
                        "playwright",
                        "pytest",
                        "mypy",
                    ],
                ) || args.get(..2).is_some_and(|a| a == ["ruff", "check"])
            }
            "npm" | "pnpm" | "yarn" | "bun" | "vp" => {
                while args.len() >= 2
                    && first(
                        args,
                        &[
                            "--filter",
                            "-F",
                            "-C",
                            "--prefix",
                            "--cwd",
                            "--dir",
                            "-w",
                            "--workspace",
                        ],
                    )
                {
                    args = &args[2..]
                }
                while args.first().is_some_and(|s| {
                    ["--filter=", "--prefix=", "--cwd=", "--dir=", "--workspace="]
                        .iter()
                        .any(|p| s.starts_with(p))
                }) {
                    args = &args[1..]
                }
                first(args, &["test", "build", "lint", "typecheck", "check"])
                    || first(args, &["run"]) && args.get(1).is_some_and(|s| script(s))
            }
            "cargo" | "go" | "swift" => first(
                args,
                &["test", "nextest", "build", "vet", "clippy", "check"],
            ),
            "biome" => first(args, &["check", "lint"]),
            "deno" => first(args, &["test", "check", "lint"]),
            "zig" => first(args, &["build", "test"]),
            _ => false,
        };
    }
}
pub fn check_command(cmd: &str) -> bool {
    let cmd = re!(r"\s+2>&1\s*$").replace(cmd, "");
    if cmd.contains(['|', ';', '\n', '`', '>', '<']) || cmd.contains("$(") {
        return false;
    }
    let Some(words) = split_shell(&cmd, false) else {
        return false;
    };
    if words.iter().any(|w| w == "&") {
        return false;
    }
    let segs: Vec<&[String]> = words.split(|w| w == "&&").collect();
    !segs.is_empty() && segs.iter().all(|s| !s.is_empty()) && single(segs[segs.len() - 1])
}
fn response(p: &Value) -> &Value {
    ["tool_response", "toolResponse"]
        .iter()
        .find_map(|k| truth(&p[k]).then_some(&p[k]))
        .unwrap_or(&p["result"])
}
fn outcome(p: &Value, h: Harness) -> Option<bool> {
    if h == Harness::Claude && p["tool_name"] != "Bash" {
        return None;
    }
    if truth(&p["error"]) {
        return Some(false);
    }
    let ti = input(p);
    if truth(&ti["run_in_background"]) || truth(&ti["isDaemon"]) {
        return None;
    }
    let mut res = response(p);
    if res.is_object() {
        if ["is_error", "isError", "interrupted"]
            .iter()
            .any(|k| truth(&res[k]))
        {
            return Some(false);
        }
        if [
            "running",
            "session_id",
            "backgroundTaskId",
            "background_task_id",
            "run_in_background",
        ]
        .iter()
        .any(|k| truth(&res[k]))
        {
            return None;
        }
        for k in [
            "exit_code",
            "exitCode",
            "exit_status",
            "exitStatus",
            "status",
        ] {
            if let Some(v) = res.get(k) {
                return (v.is_i64() || v.is_u64()).then(|| v.as_i64() == Some(0));
            }
        }
        if h == Harness::Claude {
            return Some(true);
        }
        if h == Harness::Codex {
            return None;
        }
        res = &res["output"];
    }
    let text = res.as_str()?;
    let c = re!(r"^(?:Chunk ID: [^\r\n]+\r?\n)?(?:Wall time: [^\r\n]+\r?\n)?Process exited with code (-?\d+)(?:\r?\n|$)")
        .captures(text)
        .or_else(|| {
            (h == Harness::Agy)
                .then(|| {
                    re!(r"(?:^|\n)Command exited with code (-?\d+)\.(?:\r?\n|$)").captures(text)
                })
                .flatten()
        })?;
    Some(c[1].parse::<i128>().ok() == Some(0))
}
fn stamp(c: &Changes, root: &Path) -> Option<String> {
    if c.error.is_some() {
        return None;
    }
    let mut states = BTreeMap::new();
    for p in c.files.iter().filter(|p| p.starts_with(root) && code(p)) {
        let v = gitguard::hash_file(p).ok()?;
        if v.as_ref().is_some_and(|s| s.starts_with("oversize:")) {
            return None;
        }
        states.insert(gitguard::path_key(p), v);
    }
    Some(ctx::sha256_hex(&serde_json::to_string(&states).ok()?))
}
fn pending(p: &Value) -> Option<Value> {
    let r = response(p);
    let text = r.as_str().or_else(|| r["output"].as_str())?;
    let id = re!(r"Tool is running as a background task with task id:\s*(\S+)").captures(text)?;
    let log = re!(r"Task logs are available at:\s*file://(\S+)").captures(text)?;
    let tasks = Path::new(log[1].trim_end_matches(['.', ',', ';', ')'])).parent()?;
    if tasks.file_name()? != "tasks" {
        return None;
    }
    Some(json!({"task_id":&id[1],"sysgen_dir":tasks.parent()?}))
}
fn tail(path: &Path, limit: u64) -> Option<String> {
    let mut f = BufReader::new(fs::File::open(path).ok()?);
    let size = f.get_ref().metadata().ok()?.len();
    if size > limit {
        f.seek(SeekFrom::Start(size - limit)).ok()?;
        f.skip_until(b'\n').ok()?;
    }
    let mut b = vec![];
    f.take(limit).read_to_end(&mut b).ok()?;
    Some(String::from_utf8_lossy(&b).into_owned())
}
fn bg_finished(meta: &Value) -> bool {
    let Some(dir) = meta["sysgen_dir"].as_str().map(Path::new) else {
        return false;
    };
    let Some(id) = meta["task_id"].as_str() else {
        return false;
    };
    let marker = format!("Task id \"{id}\" finished with result:");
    let Some(transcript) = tail(&dir.join("logs/transcript.jsonl"), 1_500_000) else {
        return false;
    };
    let exit = re!(r"(?:^|\n)Command exited with code 0\.(?:\r?\n|$)");
    for line in transcript.lines().rev().filter(|s| s.contains(id)) {
        let Ok(entry) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let Some(s) = entry["content"]
            .as_str()
            .filter(|s| entry["type"] == "SYSTEM_MESSAGE" && s.contains(&marker))
        else {
            continue;
        };
        if exit.is_match(s) {
            return true;
        }
        if let Some(c) = re!(r"file://(\S+/steps/\d+/output\.txt)").captures(s)
            && let Ok(p) = Path::new(&c[1]).canonicalize()
            && dir.canonicalize().is_ok_and(|d| p.starts_with(d))
            && let Ok(f) = fs::File::open(p)
        {
            let mut buf = vec![];
            return f.take(4096).read_to_end(&mut buf).is_ok()
                && exit.is_match(&String::from_utf8_lossy(&buf));
        }
        return false;
    }
    false
}
fn proof_key(db: &StateDb, p: &Value, root: &Path) -> Option<String> {
    let k = gitguard::key(p, root);
    db.get(&k).ok()??;
    Some(format!("{k}.verify"))
}
fn check_roots(cmd: &str, p: &Value) -> BTreeSet<PathBuf> {
    let mut roots = BTreeSet::new();
    if let Some(root) = gitguard::session_root(p) {
        roots.insert(root);
    }
    if let Some(words) = split_shell(cmd, false) {
        for word in words {
            let candidate = if word.starts_with('/') {
                Some(word.as_str())
            } else {
                word.split_once('=').map(|(_, v)| v).filter(|v| v.starts_with('/'))
            };
            if let Some(path) = candidate
                && let Some(root) = gitguard::repo_for_path(Path::new(path))
            {
                roots.insert(root);
            }
        }
    }
    roots
}
pub fn post_tool(p: &Value, h: Harness) -> GuardAction {
    let ti = input(p);
    let cmd = ti["command"].as_str().or(ti["cmd"].as_str()).unwrap_or("");
    if !check_command(cmd)
        || h == Harness::Codex
            && !matches!(
                p["tool_name"].as_str(),
                Some("Bash" | "exec_command" | "functions.exec_command")
            )
    {
        return GuardAction::Allow;
    }
    let roots = check_roots(cmd, p);
    if roots.is_empty() {
        return GuardAction::Allow;
    }
    let Some(_lock) = gitguard::state_lock() else {
        ctx::log_decision(
            "verify",
            "unknown",
            "state-lock",
            Some(p),
            Some(h.as_str()),
            None,
        );
        return GuardAction::Allow;
    };
    let Some(db) = ctx::open_state_db() else {
        ctx::log_decision(
            "verify",
            "unknown",
            "state-db",
            Some(p),
            Some(h.as_str()),
            None,
        );
        return GuardAction::Allow;
    };
    let targets: Vec<(PathBuf, String)> = roots
        .into_iter()
        .filter_map(|root| proof_key(&db, p, &root).map(|k| (root, k)))
        .collect();
    if targets.is_empty() {
        return GuardAction::Allow;
    }
    let log = |out, tag| ctx::log_decision("verify", out, tag, Some(p), Some(h.as_str()), None);
    let passed = outcome(p, h);
    if passed == Some(false) {
        for (_, k) in &targets {
            let _ = db.delete(k);
        }
        log("fail", "no-successful-check");
    } else if passed == Some(true) {
        let changes = gitguard::changes(&db, p);
        let mut any_ok = false;
        let mut any_write_err = false;
        for (root, k) in &targets {
            if let Some(s) = stamp(&changes, root) {
                if db.set(k, &json!(s).to_string(), DEFAULT_TTL_SECS).is_ok() {
                    any_ok = true;
                } else {
                    any_write_err = true;
                }
            }
        }
        if any_ok {
            super::post::clear_edit_streak(p);
            log("allow", "successful-check")
        } else if any_write_err {
            log("unknown", "proof-write-failed")
        } else {
            log("unknown", "no-tree-evidence")
        }
    } else if let Some(base_meta) = (h == Harness::Agy).then(|| pending(p)).flatten() {
        let changes = gitguard::changes(&db, p);
        let mut any_ok = false;
        let mut any_write_err = false;
        for (root, k) in &targets {
            let _ = db.delete(k);
            if let Some(s) = stamp(&changes, root) {
                let mut meta = base_meta.clone();
                meta["stamp"] = json!(s);
                if db.set(k, &meta.to_string(), DEFAULT_TTL_SECS).is_ok() {
                    any_ok = true;
                } else {
                    any_write_err = true;
                }
            }
        }
        if any_ok {
            log("allow", "pending-bg-check")
        } else if any_write_err {
            log("unknown", "proof-write-failed")
        } else {
            log("unknown", "no-successful-check")
        }
    } else {
        log("unknown", "no-successful-check")
    }
    GuardAction::Allow
}
fn transcript_edits(path: &Path) -> usize {
    let Some(text) = tail(path, 3_000_000) else {
        return 0;
    };
    let mut files = BTreeSet::new();
    let mut edit = |v: &Value| {
        if let Some(s) = v.as_str()
            && code(Path::new(s))
        {
            files.insert(s.to_owned());
        }
    };
    for line in text.lines() {
        let Ok(e) = serde_json::from_str::<Value>(line.trim()) else {
            continue;
        };
        for c in e["tool_calls"].as_array().into_iter().flatten() {
            if matches!(c["name"].as_str(), Some("edit_file" | "write_file")) {
                edit(&c["args"]["Path"])
            }
        }
        let mut blocks = e["message"]["content"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let p = &e["payload"];
        if p["type"] == "function_call" {
            let args = serde_json::from_str::<Value>(p["arguments"].as_str().unwrap_or(""))
                .unwrap_or_default();
            blocks.push(json!({"type":"tool_use","name":p["name"],"input":args}));
        }
        for b in blocks {
            if b["type"] == "tool_use"
                && matches!(
                    b["name"].as_str(),
                    Some("Edit" | "Write" | "MultiEdit" | "NotebookEdit" | "apply_patch")
                )
                && let Some(v) = ["file_path", "notebook_path", "path"]
                    .iter()
                    .find_map(|k| b["input"].get(*k).filter(|v| truth(v)))
            {
                edit(v)
            }
        }
    }
    files.len()
}
fn stale(root: &Path) -> Option<&'static str> {
    for name in ["BRIEF.md", "HANDOFF.md"] {
        let path = root.join(name);
        if !path.is_file() {
            continue;
        }
        let Ok(f) = fs::File::open(path) else {
            continue;
        };
        let mut buf = vec![];
        if f.take(24000).read_to_end(&mut buf).is_err() {
            continue;
        }
        let s: String = String::from_utf8_lossy(&buf).chars().take(6000).collect();
        if s.contains("seeded by nope; unfilled") || s.contains("seeded by agent-guard; unfilled") {
            continue;
        }
        if let Some(c) =
            re!(r"(?i)(?:^|\n)(?:##\s*)?(?:\*\*)?Next action(?:\*\*)?\s*:\s*(\S[^\n]*)")
                .captures(&s)
        {
            if c[1].trim().starts_with('<') {
                return Some(name);
            }
            continue;
        }
        if re!(r"(?i)(?:^|\n)(?:##\s*)?Next action\s*:?\s*\n+(.{0,200})")
            .captures(&s)
            .is_none_or(|c| {
                let n = c[1].trim();
                n.is_empty() || n.starts_with(['<', '#'])
            })
        {
            return Some(name);
        }
    }
    None
}
pub fn check_stop(p: &Value) -> GuardAction {
    if truth(&p["stop_hook_active"]) || truth(&p["stopHookActive"]) {
        return GuardAction::Allow;
    }
    let Some(_lock) = gitguard::state_lock() else {
        ctx::log_decision("verify", "unknown", "state-lock", Some(p), None, None);
        return GuardAction::block(
            "VERIFICATION CHECK: verification state lock timed out — confirm checks passed before stopping.",
        );
    };
    let Some(db) = ctx::open_state_db() else {
        ctx::log_decision("verify", "unknown", "state-db", Some(p), None, None);
        return GuardAction::block(
            "VERIFICATION CHECK: verification state DB unavailable — confirm checks passed before stopping.",
        );
    };
    let c = gitguard::changes(&db, p);
    let mut edits = c.files.iter().filter(|p| code(p)).count();
    let mut verified = c.error.is_none();
    let claim = |k: &str| db.claim_once(k, DEFAULT_TTL_SECS).unwrap_or(false);
    let sid = ctx::session_id(p);
    let session = ctx::sha256_hex(&sid);
    for root in &c.roots {
        if !c.files.iter().any(|p| p.starts_with(root) && code(p)) {
            continue;
        }
        let k = format!("{}.verify", gitguard::key(p, root));
        let value = db
            .get(&k)
            .ok()
            .flatten()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .unwrap_or_default();
        let Some(s) = stamp(&c, root) else {
            verified = false;
            continue;
        };
        if value.as_str() == Some(&s) {
            continue;
        }
        if value["stamp"].as_str() == Some(&s) && bg_finished(&value) {
            let _ = db.set(&k, &json!(s).to_string(), DEFAULT_TTL_SECS);
            ctx::log_decision("verify", "allow", "bg-check-verified", Some(p), None, None);
        } else {
            verified = false
        }
    }
    let mut messages = Vec::new();
    let in_t3 = ctx::in_t3_code();
    if let Some(e) = c.error {
        if let Some(t) = ctx::transcript_path(p) {
            edits = transcript_edits(&t)
        }
        if e == "no-baseline"
            && edits < 3
            && claim(&format!(
                "verify-unknown.{session}.{}",
                ctx::sha256_hex(&json!(c.roots).to_string())
            ))
        {
            let msg = "VERIFICATION UNKNOWN: this repository has no session baseline. Check the changed files and run the relevant test before ending the turn.";
            if in_t3 {
                ctx::log_decision("verify", "nudge", "t3-no-baseline", Some(p), None, None);
                messages.push(msg.into());
            } else {
                ctx::log_decision("verify", "unknown", "no-baseline", Some(p), None, None);
                return GuardAction::block(msg);
            }
        }
    }
    if edits >= 3 && !verified {
        let hashes = c
            .files
            .iter()
            .filter(|p| code(p))
            .map(|p| (gitguard::path_key(p), gitguard::hash_file(p).ok().flatten()))
            .collect::<BTreeMap<_, _>>();
        if claim(&format!(
            "verify.{session}.{}",
            ctx::sha256_hex(&json!(hashes).to_string())
        )) {
            let msg = format!(
                "VERIFICATION CHECK: {edits} code file(s) changed, no passing check since. Run the smallest check bare, no |, > or ; (piped checks do not count), or say what is verified vs only reasoned; don't claim done from reading code."
            );
            if in_t3 {
                ctx::log_decision("verify", "nudge", "t3-stop-advisory", Some(p), None, None);
                messages.push(msg);
            } else if (0..2).any(|i| claim(&format!("verify-denies.{session}.{i}"))) {
                ctx::log_decision(
                    "verify",
                    "deny",
                    "missing-current-check",
                    Some(p),
                    None,
                    None,
                );
                return GuardAction::block(msg);
            } else if claim(&format!("verify-cap.{session}")) {
                ctx::log_decision("verify", "unknown", "deny-cap-reached", Some(p), None, None);
                messages.push(msg)
            }
        }
    }
    for path in &c.files {
        let (limit, action) = match path.file_name().and_then(|n| n.to_str()) {
            Some("HANDOFF.md") => (6144, "Shorten the handoff"),
            Some("LEDGER.md") => (102400, "Rotate the ledger"),
            _ => continue,
        };
        if let Ok(m) = path.symlink_metadata()
            && m.is_file()
            && m.len() > limit
        {
            messages.push(format!(
                "{action}: {} is {} bytes (limit {limit}).",
                path.display(),
                m.len()
            ))
        }
    }
    if edits >= 3
        && let Some(f) = stale(&ctx::cwd(p))
        && claim(&format!("brief.{sid}"))
    {
        messages.push(format!("SESSION STATE: {edits} file(s) were edited and `{f}` still has no filled-in 'Next action'.\nUpdate it now — Goal, Current state, and a one-line Next action — so the next session starts from disk instead of from a re-pasted prompt. Then end the turn."))
    }
    if messages.is_empty() {
        GuardAction::Allow
    } else {
        GuardAction::Context(messages.join("\n"))
    }
}

pub fn run_check(argv: &[String]) -> i32 {
    let Some((program, args)) = argv.split_first().filter(|_| {
        check_command(
            &argv
                .iter()
                .map(|s| shell_quote(s))
                .collect::<Vec<_>>()
                .join(" "),
        )
    }) else {
        eprintln!("verify: expected a recognized direct check command");
        return 2;
    };
    let sid = std::env::var("CODEX_SESSION_ID")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("CODEX_THREAD_ID").ok());
    let p = json!({"session_id":sid,"cwd":std::env::current_dir().unwrap_or_else(|_|PathBuf::from("."))});
    let root = sid.and_then(|_| gitguard::session_root(&p));
    let mut before = None;
    if let Some(root) = &root
        && let Some(_lock) = gitguard::state_lock()
        && let Some(db) = ctx::open_state_db()
        && let Some(k) = proof_key(&db, &p, root)
    {
        if db.delete(&k).is_err() {
            eprintln!("verify: could not clear earlier check proof");
            return 2;
        }
        before = stamp(&gitguard::changes(&db, &p), root);
    }
    let status = match Command::new(program).args(args).status() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("verify: check could not start: {e}");
            return 127;
        }
    };
    if let Some(root) = root
        && let Some(_lock) = gitguard::state_lock()
        && let Some(db) = ctx::open_state_db()
        && let Some(k) = proof_key(&db, &p, &root)
    {
        if !status.success() {
            let _ = db.delete(&k);
        } else if let Some(s) = before
            && Some(&s) == stamp(&gitguard::changes(&db, &p), &root).as_ref()
            && db.set(&k, &json!(s).to_string(), DEFAULT_TTL_SECS).is_ok()
        {
            ctx::log_decision(
                "verify",
                "allow",
                "runner-successful-check",
                Some(&p),
                None,
                None,
            );
            return 0;
        }
    }
    ctx::log_decision("verify", "unknown", "runner-no-proof", Some(&p), None, None);
    status.code().unwrap_or(1)
}
