use nope::{
    core::{
        ctx,
        event::{GuardAction, Harness},
        state::DEFAULT_TTL_SECS,
    },
    guards::{bigread, gitguard, verify},
};
use serde_json::{Value, json};
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};
use tempfile::TempDir;

fn isolated(name: &str) -> bool {
    if env::var("CORE_TEST").as_deref() == Ok(name) {
        return true;
    }
    let tmp = TempDir::new().unwrap();
    let mut cmd = Command::new(env::current_exe().unwrap());
    for (k, _) in env::vars_os() {
        if k.to_string_lossy().starts_with("GIT_") {
            cmd.env_remove(k);
        }
    }
    let r = cmd
        .args(["--exact", name, "--nocapture"])
        .env("CORE_TEST", name)
        .env("NOPE_STATE_DIR", tmp.path().join("state"))
        .env("NOPE_HEADLESS", "1")
        .env("NOPE_READ_LIMIT", "100000")
        .env("HOME", tmp.path().join("home"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("CODEX_SESSION_ID")
        .env_remove("CODEX_THREAD_ID")
        .env_remove("T3CODE_THREAD_ID")
        .output()
        .unwrap();
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    false
}
fn git(root: &Path, args: &[&str]) -> Vec<u8> {
    let r = Command::new("git")
        .current_dir(root)
        .args(args)
        .output()
        .unwrap();
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    r.stdout
}
fn repo(dir: &Path, name: &str) -> PathBuf {
    let root = dir.join(name);
    fs::create_dir(&root).unwrap();
    git(&root, &["init", "-q"]);
    git(&root, &["config", "user.name", "Fixture"]);
    git(&root, &["config", "user.email", "fixture@example.test"]);
    edits(&root, "base");
    git(&root, &["add", "."]);
    git(&root, &["commit", "-qm", "base"]);
    root.canonicalize().unwrap()
}
fn edits(root: &Path, value: &str) {
    for f in ["a.rs", "b.py", "c.ts"] {
        fs::write(root.join(f), value).unwrap()
    }
}
fn check(p: &Value, cmd: &str, r: Value, h: Harness) {
    let mut p = p.clone();
    p["tool_name"] = json!(if h == Harness::Agy {
        "run_command"
    } else {
        "Bash"
    });
    p["tool_input"] = json!({"command":cmd});
    p["result"] = r;
    verify::post_tool(&p, h);
}
fn blocked(p: &Value) -> bool {
    verify::check_stop(p).is_block()
}
fn context(p: &Value) -> String {
    match verify::check_stop(p) {
        GuardAction::Context(s) => s,
        GuardAction::Allow => String::new(),
        other => panic!("{other:?}"),
    }
}
#[test]
fn bigread_thresholds() {
    if !isolated("bigread_thresholds") {
        return;
    }
    let d = TempDir::new().unwrap();
    let p = d.path().join("file");
    fs::write(&p, vec![b'a'; 100001]).unwrap();
    // Read ignores `pages` outside PDFs, which the extension check already exempts.
    assert!(bigread::check(&json!({"tool_input":{"file_path":p,"pages":"1"}})).is_block());
    for limit in [json!(null), json!(0), json!(501), json!("bad")] {
        assert!(
            bigread::check(&json!({"toolInput":{"path":p,"limit":limit,"offset":100}})).is_block()
        )
    }
    assert!(
        bigread::check(&json!({"tool_input":{"path":p,"StartLine":1,"EndLine":600}})).is_block()
    );
    for opts in [
        json!({"limit":500}),
        json!({"limit":"1"}),
        json!({"StartLine":1,"EndLine":200}),
    ] {
        let mut opts = opts;
        opts["filePath"] = json!(p);
        assert!(!bigread::check(&json!({"tool_input":opts})).is_block())
    }
    let pdf = p.with_extension("pdf");
    fs::copy(&p, &pdf).unwrap();
    assert!(!bigread::check(&json!({"tool_input":{"file_path":pdf,"pages":"1-3"}})).is_block());
    let media = p.with_extension("PNG");
    fs::rename(&p, &media).unwrap();
    assert!(!bigread::check(&json!({"tool_input":{"file_path":media}})).is_block());
    fs::write(&p, vec![0; 100000]).unwrap();
    assert!(!bigread::check(&json!({"tool_input":{"file_path":p}})).is_block())
}
#[test]
fn check_command_allowlist() {
    for cmd in [
        "just check",
        "just verify",
        "just test",
        "node --experimental-strip-types scripts/check-prompt-board-revisions.ts",
        "./node_modules/.bin/tsx scripts/check-worker-assets.ts",
        "node --conditions=browser scripts/changes_status_check.mjs",
        "node --import ./scripts/ts-resolve.mjs --experimental-strip-types --no-warnings scripts/terminal_find_refresh_check.mjs",
        "node scripts/check-workflow-mcp.cjs",
        "pnpm run check:worker-assets",
        "vp test run apps/server/src/foo.test.ts",
        "vp run check:changed",
        "vp run typecheck",
        "vp run i18n:check",
        "pnpm --filter @t3tools/web typecheck",
        "pnpm typecheck && pnpm test",
        "cd apps/web && vp run typecheck && vp test run foo.test.ts",
        "npx vitest run",
        "uv run python -m pytest",
        "oxlint apps/web/src",
        "cap 40 -- npm run check",
        "cap -- pytest",
        "timeout 120 pytest",
        "timeout -k 5 120 pytest",
        "timeout --foreground 2m python3 -m unittest",
        "cd apps/web && cap 30 -- vp run typecheck",
        "python3 -m pytest 2>&1",
        "cd /x && make test 2>&1",
        "cargo clippy",
        "cmake --build .",
        "mvn verify",
        "gradle lint",
        "xcodebuild test",
        "git add -A && cargo test",
        "pnpm install && pnpm test",
        "cargo nextest run",
        "biome check .",
    ] {
        assert!(verify::check_command(cmd), "{cmd}")
    }
    for cmd in [
        "just check-all",
        "just check deploy",
        "node scripts/app.mjs",
        "node -e 'console.log(0)'",
        "node --import ./scripts/other.mjs scripts/check-worker-assets.ts",
        "tsx scripts/check-worker-assets.ts | tee output",
        "pnpm run deploy:check",
        "echo node scripts/check-worker-assets.ts",
        "vp run dev",
        "vp install",
        "pytest && echo ok",
        "cap 40 -- echo ok",
        "cap x -- pytest",
        "cap 40 pytest",
        "timeout pytest",
        "timeout 120 npm install",
        "cap 40 -- pytest | tail",
        "echo pytest",
        "pytest | tee out",
        "pytest 2>&1 | tail -20",
        "pytest > out 2>&1",
        "pytest 2>&1; true",
        "pytest 2>&1 2>&1",
        "pytest &",
        "make clean",
        "make deploy",
        "gradle clean",
        "mvn clean",
        "ruff format .",
        "npm install test",
        "pytest --help",
        "pytest --collect-only",
        "cargo test -- --list",
        "cargo nextest list",
        "npx playwright install",
        "vitest list",
        "jest --listTests",
        "npm test -- --dry-run",
    ] {
        assert!(!verify::check_command(cmd), "{cmd}")
    }
}
#[test]
fn legacy_full_baseline_ignores_clean_files_and_detects_commits() {
    if !isolated("legacy_full_baseline_ignores_clean_files_and_detects_commits") {
        return;
    }
    let d = TempDir::new().unwrap();
    let r = repo(d.path(), "project");
    let p = json!({"session_id":"legacy","cwd":r});
    gitguard::baseline(&p);
    let hash = ctx::sha256_hex("base");
    let legacy = json!({"root":r,"head":String::from_utf8(git(&r, &["rev-parse","HEAD"])).unwrap().trim(),
        "files":{"a.rs":hash, "b.py":hash, "c.ts":hash},"backups":{}});
    let conn = rusqlite::Connection::open(ctx::state_dir().join("nope.db")).unwrap();
    conn.execute(
        "UPDATE kv SET value=?1 WHERE key LIKE 'baseline.%'",
        [legacy.to_string()],
    )
    .unwrap();
    assert_eq!(verify::check_stop(&p), GuardAction::Allow);
    fs::write(r.join("a.rs"), "edited").unwrap();
    assert!(context(&p).contains("1 code file"));
    edits(&r, "committed");
    git(&r, &["commit", "-qam", "changes"]);
    assert!(blocked(&p));
}

#[test]
fn baselines_preserve_index_and_store_only_hashes() {
    if !isolated("baselines_preserve_index_and_store_only_hashes") {
        return;
    }
    let d = TempDir::new().unwrap();
    let r = repo(d.path(), "project");
    let p = json!({"session_id":"fixture","cwd":r});
    fs::write(r.join(".gitignore"), ".env\n").unwrap();
    fs::write(r.join(".env"), "do not persist").unwrap();
    fs::write(r.join(".npmrc"), "do not copy me").unwrap();
    fs::write(r.join("a.rs"), "dirty").unwrap();
    git(&r, &["add", "a.rs"]);
    fs::create_dir(r.join("target")).unwrap();
    fs::write(r.join("target/generated.rs"), "generated").unwrap();
    let index = git(&r, &["ls-files", "-s"]);
    gitguard::baseline(&p);
    assert_eq!(git(&r, &["ls-files", "-s"]), index);
    let conn = rusqlite::Connection::open(ctx::state_dir().join("nope.db")).unwrap();
    let (raw, ttl): (String, i64) = conn
        .query_row(
            "SELECT value, expires_at-updated_at FROM kv WHERE key LIKE 'baseline.%'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(ttl, 86_400);
    let snapshot: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(snapshot["v"], 2);
    assert_eq!(snapshot["files"].as_object().unwrap().len(), 3);
    for name in ["a.rs", ".npmrc", ".gitignore"] {
        assert!(snapshot["files"][name].is_string());
    }
    conn.execute(
        "UPDATE kv SET expires_at=updated_at+60 WHERE key LIKE 'baseline.%'",
        [],
    )
    .unwrap();
    gitguard::baseline(&p);
    let renewed: i64 = conn
        .query_row(
            "SELECT expires_at-unixepoch() FROM kv WHERE key LIKE 'baseline.%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!((86_390..=86_400).contains(&renewed));
    for s in [".env", "do not persist", "do not copy me"] {
        assert!(!raw.contains(s))
    }
    edits(&r, "changed");
    gitguard::baseline(&p);
    assert!(blocked(&p));
    check(
        &p,
        "python3 -m unittest",
        json!({"exit_code":0}),
        Harness::Codex,
    );
    git(&r, &["add", "."]);
    git(&r, &["commit", "-qm", "changes"]);
    fs::write(r.join("render.glb"), "model").unwrap();
    assert!(!blocked(&p));
    edits(&r, "later");
    assert!(blocked(&p));
    assert!(
        fs::read_to_string(ctx::state_dir().join("decisions.jsonl"))
            .unwrap()
            .contains("successful-check")
    );
}
#[test]
fn caps_brief_and_doc_sizes() {
    if !isolated("caps_brief_and_doc_sizes") {
        return;
    }
    let d = TempDir::new().unwrap();
    let r = repo(d.path(), "repo");
    let p = json!({"session_id":"cap-test","cwd":r});
    let handoff = r.join("HANDOFF.md");
    let ledger = r.join("LEDGER.md");
    fs::write(&ledger, vec![0; 102401]).unwrap();
    gitguard::baseline(&p);
    assert!(context(&p).is_empty());
    fs::write(&handoff, vec![0; 6144]).unwrap();
    fs::write(&ledger, vec![0; 102400]).unwrap();
    assert!(context(&p).is_empty());
    fs::write(&handoff, vec![0; 6145]).unwrap();
    fs::write(&ledger, vec![1; 102401]).unwrap();
    let s = context(&p);
    assert!(s.contains("6145 bytes (limit 6144)"));
    assert!(s.contains("102401 bytes (limit 102400)"));
    fs::remove_file(&ledger).unwrap();
    fs::write(&handoff, "Stale state\n").unwrap();
    for i in 0..4 {
        edits(&r, &i.to_string());
        match i {
            0 | 1 => assert!(blocked(&p)),
            2 => {
                let s = context(&p);
                assert!(s.contains("SESSION STATE"));
                assert!(s.contains("VERIFICATION CHECK"))
            }
            _ => assert_eq!(context(&p), ""),
        }
    }
    let log = fs::read_to_string(ctx::state_dir().join("decisions.jsonl")).unwrap();
    assert_eq!(log.matches("deny-cap-reached").count(), 1);
}
#[test]
fn verified_results_are_tied_to_repo_and_tree() {
    if !isolated("verified_results_are_tied_to_repo_and_tree") {
        return;
    }
    let d = TempDir::new().unwrap();
    let a = repo(d.path(), "a");
    let b = repo(d.path(), "b");
    let stop = json!({"session_id":"multi","cwd":d.path()});
    let pa = json!({"session_id":"multi","cwd":a});
    let pb = json!({"session_id":"multi","cwd":b});
    gitguard::baseline(&pa);
    gitguard::baseline(&pb);
    edits(&b, "changed");
    check(&pa, "pytest", json!({"exit_code":0}), Harness::Codex);
    assert!(blocked(&stop));
    assert!(!blocked(&stop));
    let mut p = stop.clone();
    p["tool_input"] = json!({"command":format!("cd '{}' && pytest",b.display())});
    p["tool_name"] = json!("Bash");
    p["result"] = json!({"stdout":"good","interrupted":false});
    verify::post_tool(&p, Harness::Claude);
    git(&b, &["add", "."]);
    git(&b, &["commit", "-qm", "mine"]);
    assert!(!blocked(&stop));
    edits(&b, "newer");
    assert!(blocked(&stop));
    let missing = json!({"session_id":"new","cwd":a});
    assert!(blocked(&missing));
    assert!(!blocked(&missing));
}
#[test]
fn removed_worktree_generated_and_upstream_edits() {
    if !isolated("removed_worktree_generated_and_upstream_edits") {
        return;
    }
    let d = TempDir::new().unwrap();
    let r = repo(d.path(), "repo");
    let w = d.path().join("secondary");
    git(
        &r,
        &["worktree", "add", "-q", "--detach", w.to_str().unwrap()],
    );
    fs::write(r.join("a.rs"), "pre-session dirty").unwrap();
    let p = json!({"session_id":"worktrees","cwd":r});
    gitguard::baseline(&p);
    gitguard::baseline(&json!({"session_id":"worktrees","cwd":w}));
    git(&r, &["worktree", "remove", w.to_str().unwrap()]);
    fs::write(&w, "removed").unwrap();
    for f in ["up.py", "stream.rs", "up.css"] {
        fs::write(r.join(f), "upstream").unwrap()
    }
    git(&r, &["add", "."]);
    assert!(
        Command::new("git")
            .current_dir(&r)
            .args(["commit", "-qm", "upstream"])
            .env("GIT_COMMITTER_EMAIL", "bot@example.test")
            .status()
            .unwrap()
            .success()
    );
    for f in [
        "node_modules/pkg/index.js",
        "dist/app.js",
        "apps/web/.next/x.js",
        "target/a.rs",
        ".claude/worktrees/w/f.py",
        ".worktrees/w/f.py",
    ] {
        let f = r.join(f);
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(f, "generated").unwrap();
    }
    assert_eq!(verify::check_stop(&p), GuardAction::Allow);
    edits(&r, "own");
    assert!(blocked(&p));
}
#[test]
fn result_proof_requires_completed_exit() {
    if !isolated("result_proof_requires_completed_exit") {
        return;
    }
    let d = TempDir::new().unwrap();
    let r = repo(d.path(), "repo");
    for (i, (h, result, pass)) in [
        (
            Harness::Claude,
            json!({"stdout":"ok","stderr":"","interrupted":false}),
            true,
        ),
        (
            Harness::Claude,
            json!({"exit_code":0,"interrupted":true}),
            false,
        ),
        (Harness::Codex, json!({"exit_code":0}), true),
        (
            Harness::Codex,
            json!({"output":"Process exited with code 0\n"}),
            false,
        ),
        (Harness::Codex, json!("Process exited with code 0\n"), false),
        (
            Harness::Codex,
            json!("Chunk ID: abc\nWall time: 0.2 seconds\nProcess exited with code 0\nOutput:\nok"),
            false,
        ),
        (Harness::Codex, json!("Process exited with code 1\nFAIL"), false),
        (
            Harness::Codex,
            json!("Chunk ID: abc\nWall time: 0.1 seconds\nProcess running with session ID 99\nOutput:\nProcess exited with code 0\n"),
            false,
        ),
        (
            Harness::Codex,
            json!({"exit_code":1,"output":"Process exited with code 0\n"}),
            false,
        ),
        (
            Harness::Codex,
            json!({"exit_code":0,"session_id":42}),
            false,
        ),
        (Harness::Codex, json!({"exit_code":0,"running":true}), false),
        (Harness::Codex, json!({"exitCode":false}), false),
        (
            Harness::Agy,
            json!("...\nCommand exited with code 0.\n"),
            true,
        ),
        (
            Harness::Agy,
            json!("...\nCommand exited with code 1.\n"),
            false,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let p = json!({"session_id":format!("outcome-{i}"),"cwd":r});
        gitguard::baseline(&p);
        edits(&r, &format!("value-{i}"));
        check(&p, "pytest", result, h);
        assert_eq!(blocked(&p), !pass, "case {i}");
    }
}
#[test]
fn agy_background_checks() {
    if !isolated("agy_background_checks") {
        return;
    }
    let d = TempDir::new().unwrap();
    let r = repo(d.path(), "repo");
    let p = json!({"conversationId":"conv","cwd":r});
    gitguard::baseline(&p);
    let sys = d.path().join(".system_generated");
    for name in ["tasks", "logs", "steps/1"] {
        fs::create_dir_all(sys.join(name)).unwrap()
    }
    for (i, status) in [None, Some(0), Some(1), Some(0)].into_iter().enumerate() {
        edits(&r, &format!("edit {i}"));
        let id = format!("conv/task-{i}");
        check(
            &p,
            "vp run check:changed",
            json!(format!(
                "Tool is running as a background task with task id: {id}\nTask logs are available at: file://{}/tasks/task.log",
                sys.display()
            )),
            Harness::Agy,
        );
        if let Some(code) = status {
            let report = if i == 3 {
                fs::write(
                    sys.join("steps/1/output.txt"),
                    "Command exited with code 0.\n",
                )
                .unwrap();
                format!("file://{}/steps/1/output.txt", sys.display())
            } else {
                format!("Command exited with code {code}.")
            };
            fs::write(sys.join("logs/transcript.jsonl"),json!({"type":"SYSTEM_MESSAGE","content":format!("Task id \"{id}\" finished with result:\n{report}\n")}).to_string()).unwrap();
        }
        assert_eq!(blocked(&p), status != Some(0), "case {i}");
    }
}
#[test]
fn transcript_fallback_and_stop_recursion() {
    if !isolated("transcript_fallback_and_stop_recursion") {
        return;
    }
    let d = TempDir::new().unwrap();
    let t = d.path().join("session.jsonl");
    let lines = [
        json!({"tool_calls":[{"name":"edit_file","args":{"Path":"a.py"}}]}),
        json!({"message":{"content":[{"type":"tool_use","name":"Edit","input":{"file_path":"b.rs"}}]}}),
        json!({"payload":{"type":"function_call","name":"apply_patch","arguments":"{\"path\":\"c.ts\"}"}}),
    ];
    fs::write(&t, lines.map(|v| v.to_string()).join("\n")).unwrap();
    let mut p =
        json!({"session_id":"no-repo","cwd":d.path(),"transcript_path":t,"stopHookActive":true});
    assert!(!blocked(&p));
    p["stopHookActive"] = json!(false);
    assert!(blocked(&p));
    assert!(!blocked(&p))
}
#[test]
fn explicit_runner() {
    if !isolated("explicit_runner") {
        return;
    }
    let d = TempDir::new().unwrap();
    let r = repo(d.path(), "repo");
    env::set_current_dir(&r).unwrap();
    // This test runs alone in its own process.
    unsafe { env::set_var("CODEX_THREAD_ID", "runner") }
    let p = json!({"cwd":r,"session_id":"runner"});
    gitguard::baseline(&p);
    edits(&r, "changed");
    fs::write(r.join("test_runner.py"),"import pathlib, sys\nif sys.argv[1]=='mutate': pathlib.Path('a.rs').write_text('again')\nsys.exit(sys.argv[1]=='fail')\n").unwrap();
    let run =
        |mode: &str| verify::run_check(&["python3".into(), "test_runner.py".into(), mode.into()]);
    assert_eq!(run("mutate"), 0);
    assert!(blocked(&p));
    assert_eq!(run("pass"), 0);
    assert!(!blocked(&p));
    edits(&r, "new");
    assert_eq!(run("fail"), 1);
    assert!(blocked(&p));
    assert_eq!(verify::run_check(&["echo".into(), "pytest".into()]), 2)
}

#[test]
fn auto_init_and_nested_repo_boundaries() {
    if !isolated("auto_init_and_nested_repo_boundaries") {
        return;
    }
    let parent = if cfg!(target_os = "macos") {
        "/private/var/tmp"
    } else {
        "/dev/shm"
    };
    let d = tempfile::tempdir_in(parent).unwrap();
    let project = d.path().join("project");
    fs::create_dir(&project).unwrap();
    let config = d.path().join("gitconfig");
    fs::write(
        &config,
        "[user]\n name = Test\n email = test@example.test\n",
    )
    .unwrap();
    // This fixture has its own process and temporary Git identity.
    unsafe {
        env::set_var("GIT_CONFIG_GLOBAL", &config);
    }
    fs::write(project.join(".env"), "never staged").unwrap();
    fs::write(project.join("small.py"), "pass\n").unwrap();
    fs::File::create(project.join("large.dat"))
        .unwrap()
        .set_len(21 * 1024 * 1024)
        .unwrap();
    let mut p = json!({"cwd":project,"session_id":"init","tool_input":{"file_path":".gitignore"}});
    assert_eq!(gitguard::check(&p), GuardAction::Allow);
    assert!(!project.join(".git").exists());
    p["tool_input"]["file_path"] = json!("small.py");
    assert!(
        matches!(gitguard::check(&p),GuardAction::Context(msg) if msg.contains("committed a baseline"))
    );
    assert_eq!(git(&project, &["ls-files"]), b".gitignore\nsmall.py\n");
    assert!(
        fs::read_to_string(project.join(".gitignore"))
            .unwrap()
            .contains("large.dat")
    );
    let conn = rusqlite::Connection::open(ctx::state_dir().join("nope.db")).unwrap();
    let ttl: i64 = conn
        .query_row(
            "SELECT expires_at-updated_at FROM kv WHERE key LIKE 'gitinit.%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(ttl, DEFAULT_TTL_SECS);
    let container = d.path().join("container");
    fs::create_dir(&container).unwrap();
    git(&container, &["init", "-q", "subproject"]);
    p["cwd"] = json!(container);
    assert!(
        matches!(gitguard::check(&p),GuardAction::Context(msg) if msg.contains("contains other git repos"))
    );
    assert!(!container.join(".git").exists());
}

#[test]
fn concurrent_baselines_keep_the_first_snapshot() {
    if !isolated("concurrent_baselines_keep_the_first_snapshot") {
        return;
    }
    let d = TempDir::new().unwrap();
    let r = repo(d.path(), "repo");
    let p = json!({"session_id":"concurrent","cwd":r});
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| gitguard::baseline(&p));
        }
    });
    edits(&r, "changed");
    gitguard::baseline(&p);
    assert!(blocked(&p));
    let log = fs::read_to_string(ctx::state_dir().join("decisions.jsonl")).unwrap();
    assert_eq!(log.matches("baseline-captured").count(), 1);
}

#[test]
fn git_status_preserves_non_utf8_paths() {
    use std::os::unix::ffi::OsStrExt;
    if !isolated("git_status_preserves_non_utf8_paths") {
        return;
    }
    let d = TempDir::new().unwrap();
    let r = repo(d.path(), "repo");
    let p = json!({"session_id":"path-bytes","cwd":r});
    gitguard::baseline(&p);
    // The index supports arbitrary path bytes even on filesystems that reject them.
    let blob = String::from_utf8(git(&r, &["rev-parse", "HEAD:b.py"])).unwrap();
    let path = std::ffi::OsStr::from_bytes(b"\xff.py");
    assert!(
        Command::new("git")
            .current_dir(&r)
            .args([
                "update-index",
                "--add",
                "--cacheinfo",
                "100644",
                blob.trim()
            ])
            .arg(path)
            .status()
            .unwrap()
            .success()
    );
    fs::write(r.join("b.py"), "changed").unwrap();
    fs::write(r.join("c.ts"), "changed").unwrap();
    assert!(blocked(&p));
    git(&r, &["add", "b.py", "c.ts"]);
    git(&r, &["commit", "-qm", "change"]);
    check(&p, "pytest", json!({"exit_code":0}), Harness::Codex);
    assert!(
        fs::read_to_string(ctx::state_dir().join("decisions.jsonl"))
            .unwrap()
            .contains("successful-check")
    );
}

#[test]
fn corrupt_state_db_blocks_stop_once() {
    if !isolated("corrupt_state_db_blocks_stop_once") {
        return;
    }
    let d = TempDir::new().unwrap();
    fs::write(ctx::state_dir().join("nope.db"), b"not-a-sqlite-db").unwrap();
    let mut p = json!({"session_id":"corrupt-db","cwd":d.path()});
    assert!(blocked(&p));
    assert!(
        fs::read_to_string(ctx::state_dir().join("decisions.jsonl"))
            .unwrap()
            .contains("state-db")
    );
    p["stop_hook_active"] = json!(true);
    assert!(!blocked(&p));
}

#[test]
fn post_large_output_and_doom_loop_nudges() {
    if !isolated("post_large_output_and_doom_loop_nudges") {
        return;
    }
    use nope::guards::post;
    // 1. Large shell output nudge
    let big = json!({
        "session_id": "loop-1",
        "tool_name": "Bash",
        "tool_input": {"command": "cat big.log"},
        "tool_response": "x".repeat(120_000)
    });
    match post::check(&big, Harness::Claude, false) {
        GuardAction::Context(s) => assert!(s.contains("Large Bash output")),
        other => panic!("expected large output nudge, got {other:?}"),
    }
    // 2. Fail-streak circuit breaker on 2nd consecutive failure (DS-930 2-failure stop)
    let fail = json!({
        "session_id": "loop-1",
        "tool_name": "Bash",
        "tool_input": {"command": "cargo test broken"},
        "tool_response": {"exit_code": 1}
    });
    assert_eq!(
        post::check(&fail, Harness::Claude, true),
        GuardAction::Allow
    );
    match post::check(&fail, Harness::Claude, true) {
        GuardAction::Context(s) => assert!(s.contains("failed 2× in a row")),
        other => panic!("expected fail-streak nudge, got {other:?}"),
    }
    // 2b. Broad pkill / macOS trailing-flag pkill / killall blocked by safebash
    for bad_kill in [
        r#"pkill -f "vite --host 127.0.0.1" -u $USER -n"#,
        "pkill -f node",
        "pkill -f claude",
        "killall node",
    ] {
        let p = json!({"tool_name": "Bash", "tool_input": {"command": bad_kill}, "cwd": "/tmp"});
        match nope::guards::safebash::check(&p) {
            GuardAction::Block { reason: s, .. } => assert!(s.contains("Kill strictly by recorded PID"), "got {s}"),
            other => panic!("expected safebash block for {bad_kill}, got {other:?}"),
        }
    }
    let narrow_kill = json!({
        "tool_name": "Bash",
        "tool_input": {"command": "pkill -f /tmp/unique-harness-worker-99881.py"},
        "cwd": "/tmp"
    });
    assert_eq!(nope::guards::safebash::check(&narrow_kill), GuardAction::Allow);
    // Success clears the fail streak
    let pass = json!({
        "session_id": "loop-1",
        "tool_name": "Bash",
        "tool_input": {"command": "cargo test broken"},
        "tool_response": {"exit_code": 0}
    });
    assert_eq!(
        post::check(&pass, Harness::Claude, false),
        GuardAction::Allow
    );
    assert_eq!(
        post::check(&fail, Harness::Claude, true),
        GuardAction::Allow
    );

    // 3. Same-file edit streak nudges on 6th consecutive edit and resets on clear_edit_streak
    let edit = json!({
        "session_id": "loop-2",
        "tool_name": "Edit",
        "tool_input": {"file_path": "/tmp/foo.rs"}
    });
    for _ in 0..5 {
        assert_eq!(
            post::check(&edit, Harness::Claude, false),
            GuardAction::Allow
        );
    }
    match post::check(&edit, Harness::Claude, false) {
        GuardAction::Context(s) => assert!(s.contains("edited foo.rs 6× in a row")),
        other => panic!("expected edit-streak nudge, got {other:?}"),
    }
    post::clear_edit_streak(&edit);
    assert_eq!(
        post::check(&edit, Harness::Claude, false),
        GuardAction::Allow
    );
}
#[test]
fn t3_stop_advisory_multirepo_and_python_check_scripts() {
    if !isolated("t3_stop_advisory_multirepo_and_python_check_scripts") {
        return;
    }
    for cmd in [
        "python3 validate_recipe.py",
        "python3 scripts/dna_check.py",
        "python3 check_all.py",
        "python3 tool.py --selftest",
        "python3 tool.py --self-test",
    ] {
        assert!(verify::check_command(cmd), "expected check: {cmd}");
    }
    assert!(!verify::check_command("python3 app.py"));

    // Multi-repo: session cwd is repo A, edits happen in repo B, check passes repo B via --manifest-path.
    let d = TempDir::new().unwrap();
    let a = repo(d.path(), "a");
    let b = repo(d.path(), "b");
    let p_a = json!({"session_id":"multi","cwd":a});
    let p_b = json!({"session_id":"multi","cwd":a,"tool_input":{"file_path":b.join("a.rs")}});
    gitguard::baseline(&p_a);
    gitguard::baseline(&p_b);
    edits(&b, "changed-b");
    check(
        &p_a,
        &format!(
            "cargo test --manifest-path {}",
            b.join("Cargo.toml").display()
        ),
        json!({"exit_code":0}),
        Harness::Claude,
    );
    assert_eq!(verify::check_stop(&p_a), GuardAction::Allow);

    // Inside T3 Code, unverified Stop returns non-blocking Context instead of Block.
    edits(&b, "unverified-b");
    unsafe { env::set_var("T3CODE_THREAD_ID", "thread-123") };
    assert!(context(&p_a).contains("VERIFICATION CHECK"));
    unsafe { env::remove_var("T3CODE_THREAD_ID") };
}

#[test]
fn scope_and_check_kind_are_not_interchangeable() {
    if !isolated("scope_and_check_kind_are_not_interchangeable") {
        return;
    }
    let d = TempDir::new().unwrap();
    let a = repo(d.path(), "a");
    let b = repo(d.path(), "b");
    let p = json!({"session_id":"scope","cwd":a});
    gitguard::baseline(&p);
    gitguard::baseline(&json!({"session_id":"scope","cwd":b}));
    edits(&a, "failing");
    assert!(
        verify::codex_runner(&json!({"session_id":"scope","cwd":a,
        "tool_input":{"command":format!("cargo test --target-dir {}/out", b.display())}}))
        .is_none()
    );
    check(
        &p,
        &format!("python3 -m unittest discover -s {}", b.display()),
        json!({"exit_code":0}),
        Harness::Claude,
    );
    assert!(blocked(&p));
    edits(&a, "changed");
    check(&p, "pytest ../b", json!({"exit_code":0}), Harness::Claude);
    assert!(blocked(&p));
    check(
        &p,
        "python3 -m compileall .",
        json!({"exit_code":0}),
        Harness::Claude,
    );
    assert!(context(&p).contains("No test result"));
    check(&p, "pytest", json!({"exit_code":0}), Harness::Claude);
    assert_eq!(verify::check_stop(&p), GuardAction::Allow);
    fs::write(a.join("a.rs"), "changed again").unwrap();
    let transcript = d.path().join("rollout-1.jsonl");
    fs::write(
        &transcript,
        r#"{"type":"session_meta","payload":{"originator":"T3 Code","id":"scope"}}"#,
    )
    .unwrap();
    assert!(
        context(&json!({"session_id":"scope","cwd":a,"transcript_path":transcript}))
            .contains("VERIFICATION CHECK")
    );
    let other = json!({"session_id":"small","cwd":a});
    gitguard::baseline(&other);
    fs::write(a.join("b.py"), "single change").unwrap();
    assert!(context(&other).contains("VERIFICATION CHECK"));
}

#[test]
fn compiling_or_linting_a_test_is_not_running_it() {
    if !isolated("compiling_or_linting_a_test_is_not_running_it") {
        return;
    }
    let d = TempDir::new().unwrap();
    for (i, cmd) in [
        "cargo test --no-run",
        "ruff check test_example.py",
        "cargo build --bin test",
    ]
    .iter()
    .enumerate()
    {
        let root = repo(d.path(), &format!("r{i}"));
        let p = json!({"session_id":format!("fixture{i}"), "cwd":root});
        gitguard::baseline(&p);
        edits(&root, "changed");
        check(&p, cmd, json!({"exit_code":0}), Harness::Claude);
        assert!(context(&p).contains("No test result"), "{cmd}");
    }
}

#[test]
fn gc_returns_expired_space_to_disk() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("nope.db");
    let db = nope::core::state::StateDb::open_path(&path).unwrap();
    let blob = "x".repeat(1 << 20);
    for i in 0..8 {
        db.set(&format!("baseline.s{i}.r"), &blob, 1).unwrap();
    }
    db.set("baseline.live.r", "kept", DEFAULT_TTL_SECS).unwrap();
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
        .unwrap();
    let full = fs::metadata(&path).unwrap().len();
    std::thread::sleep(std::time::Duration::from_millis(2100));
    assert_eq!(db.force_gc().unwrap(), 8);
    let after = fs::metadata(&path).unwrap().len();
    assert!(after * 4 < full, "file stayed at {after} of {full} bytes");
    assert_eq!(db.get("baseline.live.r").unwrap().as_deref(), Some("kept"));
}

#[test]
fn codex_pipefail_pipeline_leaves_proof_alone() {
    if !isolated("codex_pipefail_pipeline_leaves_proof_alone") {
        return;
    }
    let d = TempDir::new().unwrap();
    let r = repo(d.path(), "repo");
    let p = json!({"session_id":"codex-pipefail","cwd":r});
    gitguard::baseline(&p);
    edits(&r, "codex");
    check(&p, "cargo test", json!({"exit_code":0}), Harness::Codex);
    // Codex gives no exit code here and its runner does not wrap grep: the run neither proves nor clears.
    check(
        &p,
        "set -o pipefail; cargo test 2>&1 | grep -e 'test result'",
        json!("Process exited with code 0\n"),
        Harness::Codex,
    );
    assert!(!blocked(&p));
}
#[test]
fn pipefail_piped_check_shapes() {
    for (cmd, inner) in [
        (
            "set -o pipefail; cargo test 2>&1 | tail -5",
            "cargo test 2>&1",
        ),
        ("set -euo pipefail; cargo test | tail -5", "cargo test"),
        (
            "set -eo pipefail; pytest -q | grep -e passed -e failed",
            "pytest -q",
        ),
        ("set -o pipefail && cargo test | tail -n 20", "cargo test"),
        (
            "set -o pipefail; cd apps/web && vp run typecheck 2>&1 | head -40",
            "cd apps/web && vp run typecheck 2>&1",
        ),
        (
            "set -o pipefail; pytest | rg FAIL | sed -n '1,20p' | wc -l",
            "pytest",
        ),
        (
            "set -o pipefail; pytest 2>&1 | grep -B2 -A 6 -nE -e FAIL -e ok | tail -n +5",
            "",
        ),
        (
            "set -o pipefail; pytest | grep -m3 -e x | sed -n '/not ok/,/^ok 5/p' | head -40",
            "",
        ),
        ("set -o pipefail; cargo test | cat", "cargo test"),
        ("set -o pipefail; cargo test", "cargo test"),
    ] {
        let got = verify::pipefail_check(cmd);
        assert!(got.is_some(), "expected proof shape: {cmd}");
        if !inner.is_empty() {
            assert_eq!(got.unwrap().trim(), inner, "{cmd}");
        }
    }
    for cmd in [
        "cargo test 2>&1 | tail -5",
        "cargo test | cat",
        "set -o pipefail; cargo test | tail -5 || true",
        "set -o pipefail; cargo test | tail -5; true",
        "set -o pipefail; cargo test | tail -5; echo ok",
        "(set -o pipefail; cargo test | tail -5)",
        "(set -o pipefail); cargo test | tail -5",
        "true && set -o pipefail; cargo test | tail -5",
        "cd x && set -o pipefail; cargo test | tail -5",
        "true || set -o pipefail; cargo test | tail -5",
        "set +o pipefail; cargo test | tail -5",
        "set -o pipefail; set +o pipefail; cargo test | tail -5",
        "set -o pipefail; cargo test | awk '{print}'",
        "set -o pipefail; cargo test | sh",
        "set -o pipefail; cargo test | xargs echo",
        "set -o pipefail; cargo test | sed 's/x/y/'",
        "set -o pipefail; cargo test | /usr/bin/tail -5",
        "set -o pipefail; cargo test |& tail -5",
        "set -o pipefail; cargo test | | tail",
        "set -o pipefail; cargo test |",
        "set -o pipefail; ! cargo test | tail -5",
        "set -o pipefail; cargo test | ! tail -5",
        "set -o pipefail; cargo test | tail -5 &",
        "set -o pipefail; cargo test& | tail -5",
        "set -o pipefail; cargo test | tail -5 > out",
        "set -o pipefail; cargo test > out | tail -5",
        "set -o pipefail; cargo test | tail -5 2>&1",
        "set -o pipefail; cargo test | grep x\necho ok",
        "set -o pipefail\ncargo test | tail -5",
        "set -o pipefail; cargo test | grep $(echo x)",
        "set -o pipefail; cargo test | grep `echo x`",
        "set -o pipefail; cargo test | grep 'a|b'",
        "set -o pipefail; cargo test | grep ';'",
        "set -o pipefail \\; cargo test | tail -5",
        "set -o pipefail ';' cargo test | tail -5",
        "set -o pipefail; cargo test | grep '#' # x",
        "set -o pipefail; time cargo test | tail -5",
        "set -o pipefail; env cargo test | tail -5",
        "set -o pipefail; exec cargo test | tail -5",
        "set -o pipefail; eval cargo test | tail -5",
        "set -o pipefail; echo cargo test | tail -5",
        "set -o pipefail; cargo test --help | tail -5",
        "set -o pipefail; sh <<EOF | tail\ncargo test\nEOF",
        "set -o pipefail; { cargo test; } | tail -5",
        "set -o pipefail; f() { true; }; cargo test | tail -5",
        "if set -o pipefail; then cargo test | tail -5; fi",
        "set -o pipefail; cargo test; echo ${PIPESTATUS[0]} | tail",
        "set -o pipefail; cargo test | tail -5; exit ${pipestatus[1]}",
        "setopt pipefail; cargo test | tail -5",
        "set -o pipefail; cargo test | tail -5 | true",
        "set -o pipefail; cargo test | grep *(e:true:)",
        "set -o pipefail; pytest -x& | tail -5",
        "set -o pipefail; pytest -x&",
        "set -o pipefail; cargo test | tail -5 2>&1 >&2",
        "set -o pipefail; cargo test | grep $x",
        "set -o pipefail; cargo test | grep -E 'ok$'",
        "set -o pipefail; cargo test | sed -n -i p",
        "set -o pipefail; cargo test | sed -n p file extra",
        "set -o pipefail;cargo test|tail -5|",
        "set -o pipefail; cargo test | tail -5 |",
        "set -o pipefail; | tail -5",
        "set -o pipefail;",
        "set -o pipefail; cargo test 2>&1 >/dev/null | tail -5",
        "set -o pipefail; exit 0 && cargo test | tail -5",
        "set -o pipefail; return 0 && cargo test | tail -5",
        "set -o pipefail; cd x y && cargo test | tail -5",
        "set -o pipefail; git add -A && cargo test | tail -5",
        // Trimmers that write or run something.
        "set -o pipefail; pytest | tee out.log",
        "set -o pipefail; pytest 2>&1 | tee -a b.py",
        "set -o pipefail; pytest | sed -n 'w b.py'",
        "set -o pipefail; pytest | sed -n 1wb.py",
        "set -o pipefail; pytest | sed -n 'e touch b.py'",
        "set -o pipefail; pytest | rg --pre ./x.sh pat src",
        "set -o pipefail; pytest | rg --pre=./x.sh pat src",
        "set -o pipefail; pytest | rg --hostname-bin ./x.sh pat",
        "set -o pipefail; pytest | grep -f patterns",
        "set -o pipefail; pytest | grep -r x .",
        "set -o pipefail; pytest | tail -f",
        "set -o pipefail; pytest | head -c0",
        "set -o pipefail; pytest | wc --files0-from=list",
        "set -o pipefail; pytest | cat b.py",
    ] {
        assert!(
            verify::pipefail_check(cmd).is_none(),
            "expected no proof: {cmd:?}"
        );
    }
}
#[test]
fn pipefail_piped_check_records_proof() {
    if !isolated("pipefail_piped_check_records_proof") {
        return;
    }
    let d = TempDir::new().unwrap();
    let r = repo(d.path(), "repo");
    for (i, (cmd, result, h, pass)) in [
        (
            "set -o pipefail; cargo test 2>&1 | tail -5",
            json!({"stdout":"ok","interrupted":false}),
            Harness::Claude,
            true,
        ),
        (
            "set -o pipefail; cargo test 2>&1 | tail -5",
            json!({"exit_code":101}),
            Harness::Claude,
            false,
        ),
        (
            "set -euo pipefail; cargo test | grep 'test result'",
            json!("...\nCommand exited with code 0.\n"),
            Harness::Agy,
            true,
        ),
        (
            "set -o pipefail; cargo test | tail -5",
            json!("...\nCommand exited with code 1.\n"),
            Harness::Agy,
            false,
        ),
        (
            "cargo test 2>&1 | tail -5",
            json!({"exit_code":0}),
            Harness::Claude,
            false,
        ),
        (
            "set -o pipefail; cargo test | tail -5 || true",
            json!({"exit_code":0}),
            Harness::Claude,
            false,
        ),
        (
            "set -o pipefail; cargo test | tail -5; echo ok",
            json!({"exit_code":0}),
            Harness::Claude,
            false,
        ),
        (
            "set -o pipefail; cargo test | awk 1",
            json!({"exit_code":0}),
            Harness::Claude,
            false,
        ),
        ("cargo test", json!({"exit_code":0}), Harness::Claude, true),
        ("cargo test", json!({"exit_code":1}), Harness::Claude, false),
    ]
    .into_iter()
    .enumerate()
    {
        let p = json!({"session_id":format!("pipefail-{i}"),"cwd":r});
        gitguard::baseline(&p);
        edits(&r, &format!("value-{i}"));
        check(&p, cmd, result, h);
        assert_eq!(!blocked(&p), pass, "case {i}: {cmd}");
    }
    // A failing piped run drops an earlier proof for the same tree.
    let p = json!({"session_id":"pipefail-drop","cwd":r});
    gitguard::baseline(&p);
    edits(&r, "drop");
    check(&p, "cargo test", json!({"exit_code":0}), Harness::Claude);
    check(
        &p,
        "set -o pipefail; cargo test | tail -5",
        json!({"exit_code":1}),
        Harness::Claude,
    );
    assert!(blocked(&p));
    // The stop message names the fix for a piped check in one line.
    let p = json!({"session_id":"pipefail-msg","cwd":r});
    gitguard::baseline(&p);
    edits(&r, "msg");
    match verify::check_stop(&p) {
        GuardAction::Block { reason, .. } => {
            assert!(
                reason.contains("prefix it with `set -o pipefail;`"),
                "{reason}"
            )
        }
        other => panic!("{other:?}"),
    }
}
#[test]
fn pipefail_grep_exit_one_is_no_proof() {
    if !isolated("pipefail_grep_exit_one_is_no_proof") {
        return;
    }
    let d = TempDir::new().unwrap();
    let r = repo(d.path(), "repo");
    // Claude Code reports exit 1 as success when a pipeline ends in grep or rg, as these real results show.
    let no_match = json!({"stdout":"1 failed","stderr":"","interrupted":false,"isImage":false,"returnCodeInterpretation":"No matches found","exitMeaning":"no_match","noOutputExpected":false});
    let older = json!({"stdout":"1 failed","stderr":"","interrupted":false,"isImage":false,"returnCodeInterpretation":"No matches found"});
    for (i, (cmd, result, pass)) in [
        (
            "set -o pipefail; pytest 2>&1 | grep -e passed -e failed",
            no_match.clone(),
            false,
        ),
        (
            "set -eo pipefail; cargo test | rg 'test result'",
            no_match.clone(),
            false,
        ),
        (
            "set -o pipefail; pytest | tail -5 | grep failed",
            older,
            false,
        ),
        (
            "set -o pipefail; pytest 2>&1 | grep -e passed",
            json!({"stdout":"3 passed","stderr":"","interrupted":false}),
            true,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let p = json!({"session_id":format!("pipefail-grep-{i}"),"cwd":r});
        gitguard::baseline(&p);
        edits(&r, &format!("grep-{i}"));
        check(&p, cmd, result, Harness::Claude);
        assert_eq!(!blocked(&p), pass, "case {i}: {cmd}");
    }
}

#[test]
fn simulator_retries_are_scoped_and_recover() {
    if !isolated("simulator_retries_are_scoped_and_recover") {
        return;
    }
    use nope::guards::safebash;
    let cmd = "xcodebuild test -scheme App -destination 'platform=iOS Simulator,id=A'";
    let mut p = json!({"conversationId":"sim","tool_name":"run_command",
        "tool_input":{"command":cmd},"result":"Command was terminated by signal or canceled.\n\nCommand output: ... "});
    verify::post_tool(&p, Harness::Agy);
    assert!(!safebash::check(&p).is_block());
    p["tool_input"]["command"] = json!(format!("{cmd} -quiet"));
    p["result"] = json!("Command exited with code 65.");
    verify::post_tool(&p, Harness::Agy);
    for other in [
        cmd.replace("App", "Other"),
        format!("{cmd} -only-testing:App/U"),
        cmd.replace("test", "build"),
    ] {
        p["tool_input"]["command"] = json!(other);
        assert!(!safebash::check(&p).is_block());
    }
    p["tool_input"]["command"] = json!(cmd);
    assert!(safebash::check(&p).is_block());
    p["conversationId"] = json!("other");
    assert!(!safebash::check(&p).is_block());
    p["conversationId"] = json!("sim");
    p["result"] = json!("Command exited with code 0.");
    verify::post_tool(&p, Harness::Agy);
    assert!(!safebash::check(&p).is_block());
}

#[test]
fn changed_vitest_runs_before_the_full_suite() {
    if !isolated("changed_vitest_runs_before_the_full_suite") {
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let d = TempDir::new().unwrap();
    let r = repo(d.path(), "repo");
    env::set_current_dir(&r).unwrap();
    fs::write(
        "package.json",
        r#"{"scripts":{"test":"vitest run --root ."}}"#,
    )
    .unwrap();
    let npm = d.path().join("npm");
    fs::write(
        &npm,
        "#!/bin/sh\necho \"$*\" >> ../calls\nif [ -f ../fail ] && [ $# -gt 1 ]; then exit 7; fi\n",
    )
    .unwrap();
    fs::set_permissions(&npm, fs::Permissions::from_mode(0o755)).unwrap();
    // This test runs in its own process.
    unsafe {
        env::set_var(
            "PATH",
            format!("{}:{}", d.path().display(), env::var("PATH").unwrap()),
        );
        env::set_var("CODEX_THREAD_ID", "focus");
    }
    let p = json!({"cwd":r,"session_id":"focus"});
    gitguard::baseline(&p);
    edits(&r, "changed");
    let args = ["npm".to_owned(), "test".to_owned()];
    fs::write("../fail", "").unwrap();
    assert_eq!(verify::run_check(&args), 7);
    assert!(blocked(&p));
    fs::remove_file("../fail").unwrap();
    assert_eq!(verify::run_check(&args), 0);
    assert_eq!(
        fs::read_to_string("../calls").unwrap(),
        "test -- --changed --passWithNoTests\ntest -- --changed --passWithNoTests\ntest\n"
    );
    assert!(!blocked(&p));
    for tool in ["cargo", "pytest"] {
        std::os::unix::fs::symlink(&npm, d.path().join(tool)).unwrap();
    }
    fs::create_dir("tests").unwrap();
    fs::write("tests/check.rs", "").unwrap();
    fs::write("tests/test_check.py", "").unwrap();
    fs::write("../calls", "").unwrap();
    for cmd in [
        "npm test -- --maxWorkers=3",
        "cargo test --locked",
        "pytest",
        "pytest tests/test_check.py",
    ] {
        assert_eq!(
            verify::run_check(
                &cmd.split_whitespace()
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            ),
            0
        );
    }
    assert_eq!(
        fs::read_to_string("../calls").unwrap(),
        "test -- --maxWorkers=3 --changed --passWithNoTests\ntest -- --maxWorkers=3\ntest --locked --test check\ntest --locked\n./tests/test_check.py\n\ntests/test_check.py\n"
    );
}
