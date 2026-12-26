use super::{
    bigread::{input, truth},
    gitguard::{self, Changes},
    privacy::{re, shell_quote, split_shell},
};
use crate::core::{
    ctx,
    event::{GuardAction, Harness},
    state::{BASELINE_TTL_SECS, DEFAULT_TTL_SECS, StateDb},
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
fn single(parts: &[String]) -> bool {
    check_kind(parts).is_some()
}

fn check_kind(mut parts: &[String]) -> Option<&'static str> {
    loop {
        let (head, mut args) = parts.split_first()?;
        let head = head.rsplit('/').next().unwrap();
        if args.iter().any(|a| {
            matches!(
                a.as_str(),
                "--help"
                    | "-h"
                    | "--version"
                    | "-V"
                    | "--list"
                    | "--collect-only"
                    | "--co"
                    | "--collectonly"
                    | "--dry-run"
                    | "--listTests"
                    | "--showConfig"
                    | "--list-tests"
                    | "-DskipTests"
            )
        }) {
            return None;
        }
        let first = |args: &[String], names: &[&str]| {
            args.first().is_some_and(|s| names.contains(&s.as_str()))
        };
        let recognized = match head {
            "cap" => {
                let i = args.iter().position(|s| s == "--")?;
                if i > 1 || (i == 1 && !re!(r"^\d+$").is_match(&args[0])) {
                    return None;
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
                    return None;
                }
                parts = &args[1..];
                continue;
            }
            "pytest" | "unittest" | "jest" | "vitest" | "mocha" | "rspec" | "phpunit" | "tsc"
            | "eslint" | "oxlint" | "flake8" | "mypy" | "pylint" | "swiftlint" | "shellcheck"
            | "bats" | "check.sh" => !first(args, &["list"]),
            "playwright" => first(args, &["test"]),
            "just" => matches!(args, [a] if matches!(a.as_str(), "check" | "verify" | "test")),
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
            "python" | "python3" => args.first().is_some_and(|s| {
                let base = s.rsplit('/').next().unwrap();
                base.ends_with(".py")
                    && (base.starts_with("test_")
                        || base.ends_with("_test.py")
                        || base.starts_with("validate_")
                        || base.starts_with("check_")
                        || base.ends_with("_check.py")
                        || args.iter().skip(1).any(|a| {
                            matches!(a.as_str(), "--selftest" | "--self-test" | "--check")
                        }))
            }),
            "node" if first(args, &["--test"]) => return Some("test"),
            "node" if first(args, &["--check"]) => args.len() == 2 && !args[1].starts_with('-'),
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
                if first(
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
                        "ruff",
                    ],
                ) {
                    parts = args;
                    continue;
                }
                false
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
            "cargo" | "go" | "swift" => {
                first(args, &["test", "build", "vet", "clippy", "check"])
                    || head == "cargo" && args.get(..2).is_some_and(|a| a == ["nextest", "run"])
            }
            "biome" => first(args, &["check", "lint"]),
            "deno" => first(args, &["test", "check", "lint"]),
            "zig" => first(args, &["build", "test"]),
            _ => false,
        };
        if !recognized {
            return None;
        }
        let verb = match head {
            "npm" | "pnpm" | "yarn" | "bun" | "vp" => {
                args.get(usize::from(first(args, &["run"])))?.as_str()
            }
            "python" | "python3" => args
                .get(usize::from(first(args, &["-m"])))?
                .rsplit('/')
                .next()?,
            "mvn" | "xcodebuild" if args.iter().any(|s| s == "test") => "test",
            "mvn" | "xcodebuild" | "cmake" => "build",
            "make" | "gradle" | "cargo" | "go" | "swift" | "deno" | "zig" | "biome" => {
                args.first()?.as_str()
            }
            _ => head,
        };
        return Some(match verb {
            _ if args.iter().any(|s| s == "--no-run") => "build",
            "test" | "pytest" | "unittest" | "vitest" | "jest" | "mocha" | "rspec"
            | "playwright" | "phpunit" | "bats" | "nextest" | "scenarios:prove" => "test",
            v if v.starts_with("test:")
                || v.ends_with(":test")
                || v.starts_with("test_") && v.ends_with(".py")
                || v.ends_with("_test.py") =>
            {
                "test"
            }
            "build" | "compileall" => "build",
            "clippy" | "ruff" | "lint" | "eslint" | "oxlint" | "shellcheck" | "mypy" | "tsc"
            | "typecheck" | "flake8" | "pylint" | "swiftlint" | "vet" => "lint",
            _ => "check",
        });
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
/// `set -o pipefail; <check> | <trimmer> | …` (also `-eo`, `-uo`, `-euo`, `-ueo`, or `&&` after it):
/// pipefail makes the pipeline fail whenever the check fails, and the trimmers only shorten output.
/// Returns the check part. Any other shape, including anything this cannot read exactly, is no proof.
pub fn pipefail_check(cmd: &str) -> Option<&str> {
    let rest =
        re!(r"^[\x20\t]*set[\x20\t]+-(?:e|u|eu|ue)?o[\x20\t]+pipefail[\x20\t]*(?:;|&&)(.*)$")
            .captures(cmd)?
            .get(1)?
            .as_str();
    // Separators, groups, substitutions, escapes and comments could run something after the pipeline
    // or hide where it ends.
    if rest.contains([';', '\n', '\r', '`', '\\', '(', ')', '{', '}', '<', '#', '!'])
        || rest.contains("||")
        || rest.contains("|&")
        // `&&` and the check's trailing `2>&1` are the only `&` and `>` allowed; `cmd&` backgrounds.
        || rest.replace("&&", "").replace("2>&1", "").contains(['&', '>'])
    {
        return None;
    }
    let mut stages = rest.split('|');
    let check = stages.next()?;
    // Only `cd <dir> &&` may come before the check: `exit 0 && pytest` would end the shell with 0.
    if !check_command(check)
        || !split_shell(check, false)?
            .split(|w| w == "&&")
            .rev()
            .skip(1)
            .all(|seg| matches!(seg, [cd, _] if cd == "cd"))
    {
        return None;
    }
    for stage in stages {
        if stage.contains(['&', '>', '$']) {
            return None;
        }
        // Unbalanced quotes mean a `|` was inside them.
        let words = split_shell(stage, false)?;
        let args = words.get(1..)?;
        // Only flags that read: `tee`, sed `w`/`e` and `rg --pre` could rewrite files after the check read them.
        let ok = match words[0].as_str() {
            "tail" | "head" => args
                .iter()
                .all(|a| re!(r"^(?:-n|(?:-n)?[+-]?[0-9]+)$").is_match(a)),
            "grep" | "rg" => args.iter().all(|a| {
                !a.starts_with('-') || re!(r"^-(?:[EFivnwxc]+|[ABCm][0-9]*|e)$").is_match(a)
            }),
            "wc" => args.iter().all(|a| re!(r"^-[lwcm]+$").is_match(a)),
            "cat" => args.is_empty(),
            "sed" => {
                args.len() == 2
                    && args[0] == "-n"
                    && re!(r"^(?:(?:[0-9]+|/[^/]*/)(?:,(?:[0-9]+|/[^/]*/))?)?p$").is_match(&args[1])
            }
            _ => false,
        };
        if !ok {
            return None;
        }
    }
    Some(check)
}
fn response(p: &Value) -> &Value {
    ["tool_response", "toolResponse"]
        .iter()
        .find_map(|k| truth(&p[k]).then_some(&p[k]))
        .unwrap_or(&p["result"])
}
pub(super) fn terminated(p: &Value) -> bool {
    let res = response(p);
    res["interrupted"] == true
        || res["cancelled"] == true
        || res["canceled"] == true
        || [res.as_str(), res["output"].as_str(), p["error"].as_str()]
            .into_iter()
            .flatten()
            .any(|s| s.lines().next() == Some("Command was terminated by signal or canceled."))
}

fn outcome(p: &Value, h: Harness) -> Option<bool> {
    if h == Harness::Claude && p["tool_name"] != "Bash" {
        return None;
    }
    if truth(&p["error"]) || terminated(p) {
        return Some(false);
    }
    let ti = input(p);
    if truth(&ti["run_in_background"]) || truth(&ti["isDaemon"]) {
        return None;
    }
    let mut res = response(p);
    if res.is_object() {
        // Claude Code reports some non-zero exits as success, e.g. exit 1 of a pipeline ending in grep or rg.
        if [
            "is_error",
            "isError",
            "interrupted",
            "returnCodeInterpretation",
            "exitMeaning",
        ]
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
    if h == Harness::Codex {
        return None;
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
fn check_root(cmd: &str, p: &Value) -> Option<PathBuf> {
    let words = split_shell(cmd, true)?;
    let mut roots = BTreeSet::new();
    let mut cwd = input(p)["workdir"]
        .as_str()
        .filter(|s| s.starts_with('/'))
        .map(PathBuf::from)
        .unwrap_or_else(|| ctx::cwd(p));
    for segment in words.split(|s| s == "&&") {
        if let [cd, dir] = segment
            && cd == "cd"
        {
            cwd = cwd.join(ctx::expand_tilde(dir));
            continue;
        }
        if !single(segment) {
            continue;
        }
        let mut targets = BTreeSet::new();
        for (idx, arg) in segment.iter().enumerate().skip(1) {
            let (flag, path) = arg.split_once('=').unwrap_or((&segment[idx - 1], arg));
            if path.starts_with('/')
                || path.starts_with("../")
                || path.starts_with("~/")
                || path.contains("/../")
            {
                let root = gitguard::repo_for_path(&cwd.join(ctx::expand_tilde(path)))?;
                // A cache, config or output directory does not identify the checked repo.
                if flag.starts_with('-')
                    && !matches!(
                        flag,
                        "-s" | "-C"
                            | "--manifest-path"
                            | "--cwd"
                            | "--dir"
                            | "--prefix"
                            | "--start-directory"
                    )
                    && gitguard::repo_for_path(&cwd).as_ref() != Some(&root)
                {
                    return None;
                }
                targets.insert(root);
            }
        }
        if targets.is_empty() {
            targets.insert(gitguard::repo_for_path(&cwd)?);
        }
        roots.extend(targets);
    }
    (roots.len() == 1).then(|| roots.pop_first()).flatten()
}

fn kind(cmd: &str) -> &'static str {
    let words = split_shell(cmd, true).unwrap_or_default();
    let mut kind = "check";
    for result in words.split(|s| s == "&&").filter_map(check_kind) {
        if result == "test" {
            return result;
        }
        kind = result;
    }
    kind
}

// Codex's unified exec hook supplies raw stdout without an authoritative exit code.
// Wrap only direct, literal checks after the normal shell and privacy checks.
pub fn codex_runner(p: &Value) -> Option<GuardAction> {
    let ti = input(p);
    let field = match (ti.get("command"), ti.get("cmd")) {
        (Some(_), None) => "command",
        (None, Some(_)) => "cmd",
        _ => return None,
    };
    let cmd = ti[field].as_str()?;
    if ctx::session_id(p) == "unknown" || ctx::env_var("NOPE_VERIFY_WRAP").as_deref() == Ok("0") {
        return None;
    }
    // Code-mode helpers prefix checks with `export D=…; ` or put them on their own line.
    // Wrap each literal check statement and leave the rest as written. Heredocs,
    // substitutions and escapes can hide a separator, so those scripts stay unwrapped.
    if ["<<", "`", "$(", "\\;", "\\\n"]
        .iter()
        .any(|s| cmd.contains(s))
    {
        return None;
    }
    let exe = std::env::current_exe().ok()?;
    let prefix = format!("{} verify ", shell_quote(exe.to_str()?));
    let (mut rewritten, mut cds, mut wrapped) = (String::new(), String::new(), false);
    for piece in cmd.split_inclusive([';', '\n']) {
        let (stmt, sep) = piece.split_at(piece.len() - usize::from(piece.ends_with([';', '\n'])));
        // A separator inside quotes leaves this piece unbalanced.
        split_shell(stmt, false)?;
        let body = stmt.trim();
        let lead = stmt.len() - stmt.trim_start().len();
        rewritten.push_str(&stmt[..lead]);
        match wrap_check(body, &cds, p, &prefix) {
            Some(w) => {
                rewritten.push_str(&w);
                wrapped = true
            }
            None => rewritten.push_str(body),
        }
        rewritten.push_str(&stmt[lead + body.len()..]);
        rewritten.push_str(sep);
        if re!(r"^cd\x20+[a-zA-Z0-9_@%+=:,./-]+$").is_match(body) {
            cds.push_str(body);
            cds.push_str(" && ");
        }
    }
    if !wrapped {
        return None;
    }
    let mut ti = ti.clone();
    ti[field] = json!(rewritten);
    Some(GuardAction::ModifyInput {
        updated_input: ti,
        context: None,
    })
}

// One statement: literal checks joined by &&, with an optional cd, group, env prefix, redirect and head/tail.
// An env prefix only sets the runner's environment, so the check's argv stays literal.
fn wrap_check(stmt: &str, cds: &str, p: &Value, prefix: &str) -> Option<String> {
    // Keep shell syntax outside the runner. Only literal words can occur inside
    // quotes, so splitting the checks on && cannot split an argument.
    let parts = re!(r#"(?x)^
        (?P<cd>cd\x20+(?:[a-zA-Z0-9_@%+=:,./-]+|'[a-zA-Z0-9_@%+=:,./\x20-]+'|"[a-zA-Z0-9_@%+=:,./\x20-]+")\x20+&&\x20+)?
        (?P<open>\()?
        (?:[A-Za-z_][A-Za-z0-9_]*=[a-zA-Z0-9_@%+=:,./$-]*\x20+)*
        (?P<checks>(?:[a-zA-Z0-9_@%+=:,./\x20-]|&&|'[a-zA-Z0-9_@%+=:,./\x20-]*'|"[a-zA-Z0-9_@%+=:,./\x20-]*")+)
        (?P<close>\))?
        (?:\x20+>\x20+[a-zA-Z0-9_@%+=:,./-]+)?
        (?:\x20+2>&1)?
        (?:\x20*\|\x20*(?:head|tail)(?:\x20+-(?:n\x20*)?[0-9]+)?)?$"#)
    .captures(stmt)?;
    let checks = parts.name("checks")?;
    let cd = parts.name("cd").map_or("", |m| m.as_str());
    if parts.name("open").is_some() != parts.name("close").is_some()
        || !checks.as_str().split("&&").all(check_command)
        || check_root(&format!("{cds}{cd}{}", checks.as_str()), p).is_none()
    {
        return None;
    }
    let mut rewritten = stmt[..checks.start()].to_owned();
    for (i, check) in checks.as_str().split("&&").enumerate() {
        if i != 0 {
            rewritten.push_str("&&");
        }
        let start = check.len() - check.trim_start().len();
        rewritten.push_str(&check[..start]);
        rewritten.push_str(prefix);
        rewritten.push_str(&check[start..]);
    }
    rewritten.push_str(&stmt[checks.end()..]);
    Some(rewritten)
}

fn record(db: &StateDb, k: &str, s: &str, kind: &str) -> rusqlite::Result<()> {
    let prior = db
        .get(k)?
        .and_then(|v| serde_json::from_str::<Value>(&v).ok())
        .unwrap_or_default();
    let tests = kind == "test" || prior["stamp"] == s && prior["tests"] == true;
    db.set(
        k,
        &json!({"stamp":s,"kind":kind,"tests":tests}).to_string(),
        BASELINE_TTL_SECS,
    )
}
pub fn post_tool(p: &Value, h: Harness) -> GuardAction {
    let ti = input(p);
    let full = ti["command"].as_str().or(ti["cmd"].as_str()).unwrap_or("");
    if full.contains("xcodebuild")
        && let Some(passed) = outcome(p, h)
    {
        super::post::simulator_result(p, full, passed);
    }
    // A pipefail pipeline is judged by its check part; its exit code still comes from the whole command.
    let Some(cmd) = (if check_command(full) {
        Some(full)
    } else {
        // Codex reports no exit code for a pipeline its runner does not wrap, so leave its proof alone.
        pipefail_check(full).filter(|_| h != Harness::Codex)
    }) else {
        return GuardAction::Allow;
    };
    if h == Harness::Codex
        && !matches!(
            p["tool_name"].as_str(),
            Some("Bash" | "exec_command" | "functions.exec_command")
        )
    {
        return GuardAction::Allow;
    }
    let Some(root) = check_root(cmd, p) else {
        ctx::log_decision(
            "verify",
            "unknown",
            "ambiguous-target",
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
    let Some(k) = proof_key(&db, p, &root) else {
        return GuardAction::Allow;
    };
    let log = |out, tag| ctx::log_decision("verify", out, tag, Some(p), Some(h.as_str()), None);
    let passed = outcome(p, h);
    let pending = (h == Harness::Agy && passed.is_none())
        .then(|| pending(p))
        .flatten();
    // Codex ran this check through `nope verify`, which records or clears the proof itself.
    // A PostToolUse without an exit code must not erase that fresh proof.
    if passed.is_none() && h == Harness::Codex && codex_runner(p).is_some() {
        return GuardAction::Allow;
    }
    // Dropping a proof needs no lock and must not wait for one.
    if passed != Some(true) {
        let _ = db.delete(&k);
    }
    if passed == Some(false) {
        if terminated(p) {
            log("unknown", "terminated");
        } else {
            log("fail", "no-successful-check");
        }
        return GuardAction::Allow;
    } else if passed.is_none() && pending.is_none() {
        log("unknown", "no-successful-check");
        return GuardAction::Allow;
    }
    // Inspect the tree before locking; the lock only guards the proof read/modify/write.
    let s = stamp(&gitguard::changes(&db, p), &root);
    let Some(_lock) = gitguard::state_lock(p) else {
        log("unknown", "state-lock");
        return GuardAction::Allow;
    };
    if let Some(s) = s {
        let kind = kind(cmd);
        if let Some(mut meta) = pending {
            meta["stamp"] = json!(s);
            meta["kind"] = json!(kind);
            if db.set(&k, &meta.to_string(), BASELINE_TTL_SECS).is_ok() {
                log("allow", "pending-bg-check")
            } else {
                log("unknown", "proof-write-failed")
            }
        } else if record(&db, &k, &s, kind).is_ok() {
            super::post::clear_edit_streak(p);
            log("allow", "successful-check");
        } else {
            log("unknown", "proof-write-failed")
        }
    } else {
        log("unknown", "no-tree-evidence")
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
    let in_t3 = ctx::in_t3_code(p);
    let uncertain = |msg: &str| {
        if in_t3 {
            GuardAction::Context(msg.to_owned())
        } else {
            GuardAction::block(msg)
        }
    };
    let Some(db) = ctx::open_state_db() else {
        ctx::log_decision("verify", "unknown", "state-db", Some(p), None, None);
        return uncertain(
            "VERIFICATION CHECK: verification state DB unavailable — confirm checks passed before stopping.",
        );
    };
    // Inspect the tree before locking so a slow repo does not stall the session's other hooks.
    let c = gitguard::changes(&db, p);
    let Some(_lock) = gitguard::state_lock(p) else {
        ctx::log_decision("verify", "unknown", "state-lock", Some(p), None, None);
        return uncertain(
            "VERIFICATION CHECK: verification state lock timed out — confirm checks passed before stopping.",
        );
    };
    let mut edits = c.files.iter().filter(|p| code(p)).count();
    let mut verified = c.error.is_none();
    let mut tested = true;
    let mut kinds = BTreeSet::new();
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
        let kind = value["kind"].as_str().unwrap_or("check");
        if value["stamp"] != s {
            verified = false;
            continue;
        }
        if value["task_id"].is_string() {
            if !bg_finished(&value) {
                verified = false;
                continue;
            }
            let _ = record(&db, &k, &s, kind);
            ctx::log_decision("verify", "allow", "bg-check-verified", Some(p), None, None);
        }
        tested &= kind == "test" || value["tests"] == true;
        kinds.insert(kind.to_owned());
    }
    let mut messages = Vec::new();
    if edits > 0 && verified {
        let reason = if tested {
            "tested-tree"
        } else {
            "checked-tree"
        };
        ctx::log_decision("verification-stop", "allow", reason, Some(p), None, None);
        if !tested
            && claim(&format!(
                "check-only.{session}.{}",
                ctx::sha256_hex(&json!(c.files).to_string())
            ))
        {
            messages.push(format!(
                "Checks passed ({}). No test result for the current changes.",
                kinds.into_iter().collect::<Vec<_>>().join(", ")
            ));
        }
    }
    if let Some(e) = c.error {
        if let Some(t) = ctx::transcript_path(p) {
            edits = edits.max(transcript_edits(&t))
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
    if edits > 0 && !verified {
        ctx::log_decision(
            "verification-stop",
            "unknown",
            "unverified-tree",
            Some(p),
            None,
            None,
        );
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
                "VERIFICATION CHECK: {edits} code file(s) changed, no passing check since. Run a direct check in the changed repository or report what remains unverified. A piped check counts only if you prefix it with `set -o pipefail;`."
            );
            if in_t3 || edits < 3 {
                ctx::log_decision(
                    "verify",
                    "nudge",
                    if in_t3 {
                        "t3-stop-advisory"
                    } else {
                        "small-edit-advisory"
                    },
                    Some(p),
                    None,
                    None,
                );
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

fn focused_args(argv: &[String], changes: &Changes, root: &Path) -> Option<Vec<String>> {
    if !matches!(
        argv.first()?.as_str(),
        "cargo" | "npm" | "pytest" | "python3" | "vitest"
    ) || changes.error.is_some()
        || std::env::current_dir().ok()? != root
    {
        return None;
    }
    let mut paths = changes
        .files
        .iter()
        .filter_map(|p| p.strip_prefix(root).ok())
        .filter(|p| p.is_file());
    let npm = argv.get(..2).is_some_and(|a| a == ["npm", "test"]);
    let vitest = argv.get(..2).is_some_and(|a| a == ["vitest", "run"]);
    if npm || vitest {
        let options = &argv[2..];
        if !options.is_empty()
            && !(npm
                && matches!(options, [sep, workers]
            if sep == "--" && re!(r"^--maxWorkers=[1-9][0-9]*$").is_match(workers)))
        {
            return None;
        }
        if !paths.any(|p| {
            matches!(
                p.extension().and_then(|e| e.to_str()),
                Some("js" | "jsx" | "ts" | "tsx")
            )
        }) {
            return None;
        }
        let mut flags = vec![];
        if npm {
            let pkg: Value = serde_json::from_slice(&fs::read("package.json").ok()?).ok()?;
            let scripts = &pkg["scripts"];
            if !matches!(
                scripts["test"].as_str(),
                Some("vitest run" | "vitest run --root .")
            ) || scripts.get("pretest").is_some()
                || scripts.get("posttest").is_some()
            {
                return None;
            }
            if options.is_empty() {
                flags.push("--".to_owned());
            }
        }
        flags.extend(["--changed".to_owned(), "--passWithNoTests".to_owned()]);
        return Some(flags);
    }
    let cargo = argv.get(..2).is_some_and(|a| a == ["cargo", "test"])
        && argv[2..]
            .iter()
            .all(|s| matches!(s.as_str(), "--offline" | "--locked" | "--quiet" | "-q"));
    let pytest = argv == ["pytest"] || argv == ["python3", "-m", "pytest"];
    if !cargo && !pytest {
        return None;
    }
    let mut flags = Vec::new();
    for path in paths {
        let name = path.file_name()?.to_str()?;
        if pytest
            && ((name.starts_with("test_") && name.ends_with(".py")) || name.ends_with("_test.py"))
        {
            flags.push(format!("./{}", path.to_str()?));
        } else if cargo
            && path.parent() == Some(Path::new("tests"))
            && let Some(target) = name.strip_suffix(".rs")
            && re!(r"^[a-zA-Z0-9_]+$").is_match(target)
        {
            flags.extend(["--test".to_owned(), target.to_owned()]);
        }
    }
    (!flags.is_empty()).then_some(flags)
}

pub fn run_check(argv: &[String]) -> i32 {
    let cmd = argv
        .iter()
        .map(|s| shell_quote(s))
        .collect::<Vec<_>>()
        .join(" ");
    let Some((program, args)) = argv
        .split_first()
        .filter(|_| single(argv) && check_command(&cmd))
    else {
        eprintln!("verify: expected a recognized direct check command");
        return 2;
    };
    let sid = std::env::var("CODEX_SESSION_ID")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("CODEX_THREAD_ID").ok());
    let p = json!({"session_id":sid,"cwd":std::env::current_dir().unwrap_or_else(|_|PathBuf::from("."))});
    let root = sid.and_then(|_| check_root(&cmd, &p));
    let mut focus = None;
    let mut before = None;
    let mut tested = false;
    if let Some(root) = &root
        && let Some(db) = ctx::open_state_db()
        && let Some(k) = proof_key(&db, &p, root)
    {
        // Inspect the tree before locking; without the lock no proof can be recorded.
        let changes = gitguard::changes(&db, &p);
        focus = focused_args(argv, &changes, root);
        let now = stamp(&changes, root);
        if let Some(_lock) = gitguard::state_lock(&p) {
            before = now;
            if let Some(prev) = db
                .get(&k)
                .ok()
                .flatten()
                .and_then(|v| serde_json::from_str::<Value>(&v).ok())
            {
                tested = prev["tests"] == true && prev["stamp"].as_str() == before.as_deref();
            }
        }
        if db.delete(&k).is_err() {
            eprintln!("verify: could not clear earlier check proof");
            return 2;
        }
    }
    let execute = |extra: &[String]| Command::new(program).args(args).args(extra).status();
    let mut failure = "no-successful-check";
    let result = if let Some(flags) = focus {
        eprintln!("nope: checking affected tests before the full suite");
        let pytest = program == "pytest" || program == "python3";
        match execute(&flags) {
            // Pytest exit 5 means the selected files collected no tests.
            Ok(s) if s.success() || (pytest && s.code() == Some(5)) => execute(&[]),
            other => {
                failure = "focused-test-failed";
                other
            }
        }
    } else {
        execute(&[])
    };
    let status = match result {
        Ok(s) => s,
        Err(e) => {
            eprintln!("verify: check could not start: {e}");
            return 127;
        }
    };
    super::post::simulator_result(&p, &cmd, status.success());
    if let Some(root) = root
        && let Some(db) = ctx::open_state_db()
        && let Some(k) = proof_key(&db, &p, &root)
    {
        if !status.success() {
            let _ = db.delete(&k);
        } else if let Some(s) = before
            && Some(&s) == stamp(&gitguard::changes(&db, &p), &root).as_ref()
            && let Some(_lock) = gitguard::state_lock(&p)
            && record(&db, &k, &s, if tested { "test" } else { kind(&cmd) }).is_ok()
        {
            super::post::clear_edit_streak(&p);
            ctx::log_decision(
                "verify",
                "allow",
                "runner-successful-check",
                Some(&p),
                Some("codex"),
                None,
            );
            return 0;
        }
    }
    if status.success() {
        ctx::log_decision(
            "verify",
            "unknown",
            "runner-no-proof",
            Some(&p),
            Some("codex"),
            None,
        );
        eprintln!("nope: check passed without matching session and unchanged tree");
    } else {
        let (outcome, reason) = if status.code().is_none() {
            ("unknown", "terminated")
        } else {
            ("fail", failure)
        };
        ctx::log_decision("verify", outcome, reason, Some(&p), Some("codex"), None);
    }
    status.code().unwrap_or(1)
}
