use nope::core::state::StateDb;
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};
use tempfile::TempDir;

struct Fixture(TempDir, Vec<(&'static str, &'static str)>);
impl Fixture {
    fn new() -> Self {
        Self(tempfile::tempdir().unwrap(), Vec::new())
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }
    fn cmd(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_nope"));
        c.current_dir(self.0.path())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", self.0.path())
            .env("NOPE_HEADLESS", "1")
            .env("NOPE_DIR", self.path(".nope"))
            .env("NOPE_STATE_DIR", self.path("state"))
            .env("MEMNIGHTLY", "1")
            .envs(self.1.iter().copied());
        c
    }
    fn raw(&self, h: &str, ev: &str, data: &[u8]) -> Output {
        let mut c = self
            .cmd()
            .args(["hook", h, ev])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(data).unwrap();
        c.wait_with_output().unwrap()
    }
    fn event(&self, h: &str, ev: &str, p: Value) -> Output {
        self.raw(h, ev, &serde_json::to_vec(&p).unwrap())
    }
    fn agy(&self, name: &str, args: Value) -> Value {
        out_json(self.event(
            "agy",
            "pre-tool-use",
            json!({"conversationId":"a","workspacePaths":[self.0.path()],
            "stepIdx":1,"toolCall":{"name":name,"args":args}}),
        ))
    }
    fn db(&self) -> StateDb {
        StateDb::open_in_dir(&self.path("state")).unwrap()
    }
}
fn out_json(out: Output) -> Value {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("{e} in {:?}", String::from_utf8_lossy(&out.stdout)))
}
fn write(path: &Path, data: impl AsRef<[u8]>) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, data).unwrap();
}

#[test]
fn privacy_denies_malformed_raw_inputs_across_all_four_protocols() {
    let f = Fixture::new();
    for h in ["claude", "codex", "cursor", "agy"] {
        for data in [&b"{"[..], &b"[]"[..], &b"{}"[..], &b"\xff"[..]] {
            let v = out_json(f.raw(h, "pre-tool-use", data));
            match h {
                "cursor" => {
                    assert_eq!(v["permission"], "deny");
                    assert_eq!(v["agent_message"], v["user_message"]);
                }
                "agy" => assert_eq!(v["decision"], "deny"),
                _ => {
                    assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "deny");
                    assert_eq!(v["hookSpecificOutput"]["hookEventName"], "PreToolUse");
                }
            }
            assert!(v.to_string().contains("Privacy guard"));
        }
    }
}
#[test]
fn privacy_runs_before_any_writer_or_baseline_and_preserves_read_only_rewrites() {
    let f = Fixture::new();
    write(
        &f.path(".nope/privacy/config.json"),
        br#"{"literals":["adapter-private"]}"#,
    );
    let r = out_json(f.event(
        "claude",
        "pre-tool-use",
        json!({"tool_name":"WebSearch","tool_input":{"query":"find adapter-private","extra":7}}),
    ));
    assert_eq!(
        r,
        json!({"hookSpecificOutput":{"hookEventName":"PreToolUse","updatedInput":{"query":"find [REDACTED]","extra":7}}})
    );
    assert_eq!(
        f.agy(
            "invoke_subagent",
            json!({"TypeName":"self","Role":"coder","Prompt":"adapter-private; Do not touch: none"})
        )["decision"],
        "deny"
    );
    assert_eq!(f.db().stats().unwrap().1, 0);
    write(&f.path(".nope/privacy/config.json"), b"{");
    for h in ["claude", "codex", "cursor"] {
        let v = out_json(f.event(
            h,
            "pre-tool-use",
            json!({"tool_name":"Bash","tool_input":{"command":"pwd"}}),
        ));
        assert!(v.to_string().contains("malformed input or config"));
    }
}
#[test]
fn shell_guards_translate_native_commands_and_deliver_block_on_the_right_stream() {
    let f = Fixture::new();
    for (cmd, blocked) in [("pwd", false), ("git reset --hard", true)] {
        for (h, name, key) in [
            ("claude", "Bash", "command"),
            ("codex", "exec_command", "cmd"),
        ] {
            let out = f.event(
                h,
                "pre-tool-use",
                json!({"tool_name":name,"tool_input":{key:cmd}}),
            );
            assert_eq!(out.status.code(), Some(if blocked { 2 } else { 0 }), "{h}");
            assert!(out.stdout.is_empty());
            assert_eq!(
                String::from_utf8_lossy(&out.stderr).contains("BLOCKED"),
                blocked
            );
        }
        let agy = f.agy(
            "run_command",
            json!({"CommandLine":serde_json::to_string(cmd).unwrap(),"Cwd":f.0.path()}),
        );
        let cursor = out_json(f.event(
            "cursor",
            "before-shell",
            json!({"command":cmd,"cwd":f.0.path()}),
        ));
        let cursor_pre=out_json(f.event("cursor","pre-tool-use",json!({"tool_name":"Shell","tool_input":{"command":cmd,"working_directory":f.0.path()}})));
        let decision = if blocked { "deny" } else { "allow" };
        assert_eq!(agy["decision"], decision);
        assert_eq!(cursor["permission"], decision);
        assert_eq!(cursor_pre, cursor);
        if blocked {
            assert_eq!(cursor["agent_message"], agy["reason"]);
        }
    }
}
#[test]
fn reads_normalize_agy_ranges_and_cursor_paths() {
    let f = Fixture::new();
    let path = f.path("large.txt");
    write(&path, vec![b'x'; 100_001]);
    let claude = f.event(
        "claude",
        "pre-tool-use",
        json!({"tool_name":"Read","tool_input":{"file_path":path}}),
    );
    assert_eq!(claude.status.code(), Some(2));
    let cursor = out_json(f.event(
        "cursor",
        "pre-tool-use",
        json!({"tool_name":"ReadFile","tool_input":{"path":path}}),
    ));
    assert_eq!(cursor["permission"], "deny");
    for (first, last, decision) in [
        ("1", "501", "deny"),
        ("4", "503", "allow"),
        ("1", "oops", "deny"),
    ] {
        let r=f.agy("view_file",json!({"AbsolutePath":serde_json::to_string(&path).unwrap(),"StartLine":first,"EndLine":last}));
        assert_eq!(r["decision"], decision);
    }
}
#[test]
fn agent_contract_and_subagent_start_use_claude_json_envelopes() {
    let f = Fixture::new();
    for input in [
        json!({"subagent_type":"coder","prompt":"edit x"}),
        json!({"prompt":"do it"}),
    ] {
        let v = out_json(f.event(
            "claude",
            "PreToolUse",
            json!({"tool_name":"Agent","tool_input":input}),
        ));
        assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "deny");
    }
    let started = out_json(f.event(
        "claude",
        "SubagentStart",
        json!({"agent_type":"scout","agent_id":"abc"}),
    ));
    assert_eq!(
        started["hookSpecificOutput"]["hookEventName"],
        "SubagentStart"
    );
    assert!(
        started["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .contains("## Contract")
    );
    for (ev, tool) in [
        ("PostToolUseFailure", "Agent"),
        ("PermissionDenied", "Agent"),
        ("SubagentStop", "Agent"),
        ("PostToolUse", "Read"),
        ("PostCompact", ""),
    ] {
        let out = f.event("claude", ev, json!({"tool_name":tool}));
        assert!(out.status.success(), "{ev}");
    }
}
#[test]
fn delegates_match_only_the_native_server_names_and_unwrap_tool_call() {
    let f = Fixture::new();
    let bad = json!({"task":"build", "target":{"driverKind":"codex","model":"gpt-6.2-sol"}});
    for (h, server) in [
        ("claude", "t3-code"),
        ("codex", "t3-code"),
        ("codex", "t3_code"),
        ("codex", "t3_code_direct"),
        ("codex", "t3-code_direct"),
    ] {
        for (suffix, input) in [
            ("delegate_task", bad.clone()),
            ("tool_call", json!({"name":"delegate_task","arguments":bad})),
        ] {
            let out = f.event(
                h,
                "pre-tool-use",
                json!({"tool_name":format!("mcp__{server}__{suffix}"),"tool_input":input}),
            );
            assert_eq!(out.status.code(), Some(2), "{h} {server} {suffix}");
            assert!(String::from_utf8_lossy(&out.stderr).contains("reasoningEffort"));
        }
    }
    for (name, packet) in [
        ("mcp__other__delegate_task", bad.clone()),
        ("mcp__t3_code_direct__delegate_task_suffix", bad.clone()),
        (
            "mcp__t3_code_direct__tool_call",
            json!({"name":"t3_thread_launch","arguments":bad}),
        ),
    ] {
        assert!(
            f.event(
                "codex",
                "pre-tool-use",
                json!({"tool_name":name,"tool_input":packet})
            )
            .status
            .success()
        );
    }
    for (tool, args) in [
        ("mcp_t3-code_delegate_task", bad.clone()),
        (
            "mcp_t3-code_tool_call",
            json!({"name":"delegate_task","arguments":bad.to_string()}),
        ),
    ] {
        assert_eq!(f.agy(tool, args)["decision"], "deny");
    }
    assert_eq!(
        f.agy(
            "delegate_task",
            json!({"role":"design","task":"Sketch a menu"})
        )["decision"],
        "allow"
    );
    let mut f = f;
    f.1.push(("NOPE_DESIGN_REQUIRED_TERMS", r"\bsketch\b, menu"));
    for (task, decision) in [
        ("SKETCH a menu", "allow"),
        ("sketchbook menu", "deny"),
        ("sketch a button", "deny"),
    ] {
        assert_eq!(
            f.agy("delegate_task", json!({"role":"design","task":task}))["decision"],
            decision
        );
    }
}
#[test]
fn agy_builtin_role_model_boundaries_and_footer() {
    let f = Fixture::new();
    for (args, tag) in [
        (json!({"TypeName":"repo-custom"}), "custom-agent quota"),
        (
            json!({"TypeName":"self","Role":"Backend Coder","Model":"flash"}),
            "tierguard",
        ),
        (
            json!({"TypeName":"self","Role":"reviewer","Model":"haiku"}),
            "tierguard",
        ),
        (
            json!({"TypeName":"self","Role":"frontend","Prompt":"Edit b"}),
            "contract",
        ),
        (
            json!({"TypeName":"research","Model":"flash","Prompt":"nope-ok"}),
            "model pin",
        ),
        (
            json!({"Subagents":serde_json::to_string(&json!([{"TypeName":"self","Model":"flash"}]).to_string()).unwrap()}),
            "model pin",
        ),
    ] {
        let v = f.agy("invoke_subagent", args);
        assert_eq!(v["decision"], "deny");
        assert!(v["reason"].as_str().unwrap().contains(tag));
    }
    for kind in ["self", "research", "image-generator"] {
        let v = f.agy(
            "invoke_subagent",
            json!({"TypeName":kind,"Prompt":"Inspect src."}),
        );
        assert_eq!(v["decision"], "allow");
        if kind == "self" {
            assert!(
                v["overwrite"]["Prompt"]
                    .as_str()
                    .unwrap()
                    .starts_with("Inspect src.\n\n## Contract")
            );
        }
    }
    assert_eq!(
        f.agy(
            "invoke_subagent",
            json!({"TypeName":"self","Prompt":"## Contract"})
        ),
        json!({"decision":"allow"})
    );
    assert_eq!(
        f.agy(
            "invoke_subagent",
            json!({"TypeName":"self","Role":"coder","Prompt":"Hands-off: docs","Workspace":"share"})
        )["decision"],
        "allow"
    );
}
#[test]
fn agy_batch_validation_precedes_reservation_and_cleanup_matches_owner_and_step() {
    let f = Fixture::new();
    let writer = json!({"TypeName":"self","Role":"coder","Prompt":"Edit a. Do not touch: b"});
    let front = json!({"TypeName":"self","Role":"frontend","Prompt":"Edit b. Off-limits: a"});
    assert_eq!(
        f.agy("invoke_subagent", json!({"Subagents":[writer,front]}))["decision"],
        "deny"
    );
    assert_eq!(
        f.agy(
            "invoke_subagent",
            json!({"Subagents":[writer,{"TypeName":"invalid"}]})
        )["decision"],
        "deny"
    );
    assert_eq!(f.db().stats().unwrap().1, 0);
    assert_eq!(
        f.agy("invoke_subagent", writer.clone())["decision"],
        "allow"
    );
    assert_eq!(f.agy("invoke_subagent", front.clone())["decision"], "deny");
    let mut isolated = front.clone();
    isolated["Workspace"] = json!("branch");
    assert_eq!(f.agy("invoke_subagent", isolated)["decision"], "allow");
    for (id, step) in [("other", 1), ("a", 2), ("a", 1)] {
        let out=out_json(f.event("agy","post-tool-use",json!({"conversationId":id,"stepIdx":step,"toolCall":{"name":"invoke_subagent","args":writer},"error":"failed"})));
        assert_eq!(out, json!({}));
        assert_eq!(
            f.db().stats().unwrap().1,
            usize::from((id, step) != ("a", 1))
        );
    }
    assert_eq!(f.agy("invoke_subagent", front)["decision"], "allow");
    let db = f.db();
    assert_eq!(db.list_writers("agy", 1800).unwrap().len(), 1);
    assert_eq!(
        out_json(f.event(
            "agy",
            "stop",
            json!({"conversationId":"a","fullyIdle":true,"continuationActive":true})
        )),
        json!({"decision":"allow"})
    );
    assert_eq!(db.stats().unwrap().1, 0);
}

#[test]
fn only_one_parallel_agy_writer_claim_succeeds() {
    let f = Fixture::new();
    let _db = f.db();
    std::thread::scope(|s| {
        let jobs = (0..8)
            .map(|_| {
                s.spawn(|| {
                    f.agy(
                        "invoke_subagent",
                        json!({"TypeName":"self","Role":"simple"}),
                    )
                })
            })
            .collect::<Vec<_>>();
        let allowed = jobs
            .into_iter()
            .map(|j| j.join().unwrap())
            .filter(|v| v["decision"] == "allow")
            .count();
        assert_eq!(allowed, 1);
    });
}

#[test]
fn workflows_inspect_python_ast_aliases_bindings_file_and_argument_splats() {
    let f = Fixture::new();
    for (source, decision) in [
        ("model = 'flash'\nawait agent('x', {}, model=model)", "deny"),
        ("a = agent\nb = a\nawait b('x', {}, model='flash')", "deny"),
        ("await agent('x', {}, None, 'self', None, 'flash')", "deny"),
        ("await agent(**{'prompt':'x','model':'flash'})", "deny"),
        (
            "options=dict(model='flash')\nawait agent('x',{},**options)",
            "deny",
        ),
        (r#"await (agent)(**{"mo\x64el":"flash"})"#, "deny"),
        (
            "alias=(agent)\nawait (alias)('x', {}, model='flash')",
            "deny",
        ),
        (
            "options={'model':'inherit'}\noptions, unused = external\nawait agent('x',{},**options)",
            "deny",
        ),
        (
            "await agent('x', {}, type_name=('re' 'search'), model=(r'inherit'))",
            "allow",
        ),
        ("await agent(**opts)", "deny"),
        ("await agent(*args['workers'])", "deny"),
        ("await agent(*('x', {}))", "allow"),
        ("await agent('x', {}, type_name='scout')", "deny"),
        (
            "await agent('x', {}, type_name='research', model='inherit')",
            "allow",
        ),
        ("kw={'model':'inherit'}\nawait agent('x',{},**kw)", "allow"),
        (
            "# agent(model='flash')\nlog(args['model'])\nawait agent('x', {})",
            "allow",
        ),
    ] {
        let v = f.agy(
            "run_workflow",
            json!({"Script":source,"Args":"{\"model\":\"database-record\"}"}),
        );
        assert_eq!(v["decision"], decision, "{source}: {v}");
    }
    write(
        &f.path("flow.py"),
        b"await agent('x', {}, model=args['model'])",
    );
    assert_eq!(
        f.agy("run_workflow", json!({"ScriptPath":"flow.py"}))["decision"],
        "deny"
    );
    assert_eq!(
        f.agy(
            "run_workflow",
            json!({"File":"missing.py","Args":{"model":"flash"}})
        )["decision"],
        "deny"
    );
    assert_eq!(
        f.agy(
            "run_workflow",
            json!({"File":"missing.py","Args":{"model":"inherit"}})
        )["decision"],
        "allow"
    );
}

const CONFIGS: [&str; 4] = [
    ".claude/settings.json",
    ".codex/hooks.json",
    ".cursor/hooks.json",
    ".gemini/config/hooks.json",
];
fn configs(f: &Fixture) -> Vec<Vec<u8>> {
    let third =
        json!({"type":"command","command":"fixture-trace hook session", "async":true,"timeout":5});
    let guard = json!({"type":"command","command":"python3 ~/.nope/privacy/guard.py codex"});
    let settings = json!({"model":"keep","other":{"hooks":[{"command":"~/.nope/unchanged.py"}]},
        "hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[guard,third]},{"hooks":[{"command":"~/.nope/safebash.py"}]}],
            "Unrelated":[{"hooks":[{"command":"echo ~/.nope/brief.py"}]}]}});
    let mut claude = settings.clone();
    claude["statusLine"] = json!({"type":"command","command":"python3 /Users/fixture/.agent-guard/statusline.py","refreshInterval":60});
    let cursor = json!({"version":1,"hooks":{"beforeShellExecution":[{"command":"~/.nope/cursor-safebash.sh"}],
        "preToolUse":[{"command":"fixture-check"},guard],"sessionStart":[{"command":"fixture-notify sessionStart"},{"command":"fixture-style"}]}});
    let agy = json!({"fixture":{"PreInvocation":[third]}, "privacy-guard":{"PreToolUse":[{"matcher":"*","hooks":[guard]}]},
        "nope":{"PreToolUse":[{"matcher":"other","hooks":[third,{"command":"~/.nope/agy-hook.py pre-tool-use"}]}]}});
    CONFIGS
        .iter()
        .zip([claude, settings, cursor, agy])
        .map(|(name, v)| {
            let bytes = format!(" \n{v}\n").into_bytes();
            write(&f.path(name), &bytes);
            fs::set_permissions(f.path(name), fs::Permissions::from_mode(0o640)).unwrap();
            bytes
        })
        .collect()
}
fn backups(path: &Path) -> Vec<PathBuf> {
    let prefix = format!("{}.bak-", path.file_name().unwrap().to_str().unwrap());
    fs::read_dir(path.parent().unwrap())
        .unwrap()
        .map(Result::unwrap)
        .filter(|f| f.file_name().to_string_lossy().starts_with(&prefix))
        .map(|f| f.path())
        .collect()
}
#[test]
fn install_dry_run_apply_backup_permissions_preservation_and_idempotence() {
    let f = Fixture::new();
    let originals = configs(&f);
    let install = |apply| {
        let mut cmd = f.cmd();
        cmd.args(["install", "--binary", "/opt/a b/guard's bin"]);
        for (h, p) in ["claude", "codex", "cursor", "agy"].iter().zip(CONFIGS) {
            cmd.arg(format!("--{h}-path")).arg(f.path(p));
        }
        if apply {
            cmd.arg("--apply");
        }
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    install(false);
    for (name, orig) in CONFIGS.iter().zip(&originals) {
        assert_eq!(fs::read(f.path(name)).unwrap(), *orig);
        assert!(backups(&f.path(name)).is_empty());
    }
    install(true);
    let first = CONFIGS.map(|name| fs::read(f.path(name)).unwrap());
    for (n, name) in CONFIGS.iter().enumerate() {
        let path = f.path(name);
        let b = backups(&path);
        assert_eq!(b.len(), 1);
        assert_eq!(fs::read(&b[0]).unwrap(), originals[n]);
        for file in [&path, &b[0]] {
            assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o640);
        }
        let v: Value = serde_json::from_slice(&first[n]).unwrap();
        let orig: Value = serde_json::from_slice(&originals[n]).unwrap();
        let cmd = "'/opt/a b/guard'\"'\"'s bin'";
        if n < 2 {
            assert_eq!(v["model"], orig["model"]);
            assert_eq!(v["other"], orig["other"]);
            assert_eq!(v["hooks"]["Unrelated"], orig["hooks"]["Unrelated"]);
            assert_eq!(
                v["hooks"]["PreToolUse"][0]["hooks"][0],
                orig["hooks"]["PreToolUse"][0]["hooks"][1]
            );
            assert_eq!(
                v["hooks"]["PreToolUse"][1]["hooks"][0]["onFailure"],
                "block"
            );
            if n == 0 {
                assert_eq!(v["statusLine"]["refreshInterval"], 60);
                assert_eq!(v["statusLine"]["command"], format!("{cmd} statusline"));
            }
        } else if n == 2 {
            assert_eq!(v["hooks"]["preToolUse"][0]["command"], "fixture-check");
            assert_eq!(v["hooks"]["preToolUse"][1]["failClosed"], true);
            assert_eq!(
                &v["hooks"]["sessionStart"].as_array().unwrap()[..2],
                orig["hooks"]["sessionStart"].as_array().unwrap()
            );
        } else {
            assert_eq!(v["fixture"], orig["fixture"]);
            assert!(v.get("privacy-guard").is_none());
            assert_eq!(
                v["nope"]["PreToolUse"][0]["hooks"][0],
                orig["nope"]["PreToolUse"][0]["hooks"][0]
            );
            assert_eq!(v["nope"]["PreToolUse"][1]["matcher"], "*");
        }
        let expected = [10, 5, 5, 5][n];
        assert_eq!(
            String::from_utf8_lossy(&first[n]).matches(" hook ").count(),
            expected
                + if n < 2 {
                    1
                } else if n == 3 {
                    2
                } else {
                    0
                }
        );
    }
    install(true);
    for (n, name) in CONFIGS.iter().enumerate() {
        assert_eq!(fs::read(f.path(name)).unwrap(), first[n]);
        assert_eq!(backups(&f.path(name)).len(), 1);
    }
    let out = f.cmd().arg("doctor").output().unwrap();
    assert!(out.status.success());
    let report = String::from_utf8(out.stdout).unwrap();
    for (h, n) in [("claude", 10), ("codex", 5), ("cursor", 5), ("agy", 5)] {
        assert!(
            report.contains(&format!("{h}: {n}/{n} events wired")),
            "{report}"
        );
    }
}
#[test]
fn install_preflights_all_configs_and_leaves_unrelated_statusline_in_place() {
    let f = Fixture::new();
    let orig = configs(&f);
    for bad in [
        b"{".as_slice(),
        br#"{"nope":{"PreToolUse":"wrong"}}"#.as_slice(),
    ] {
        write(&f.path(CONFIGS[3]), bad);
        let out = f.cmd().args(["install", "--apply"]).output().unwrap();
        assert!(!out.status.success());
        for name in CONFIGS {
            assert!(backups(&f.path(name)).is_empty());
        }
        assert_eq!(fs::read(f.path(CONFIGS[0])).unwrap(), orig[0]);
    }
    write(&f.path(CONFIGS[3]), &orig[3]);
    write(
        &f.path(CONFIGS[0]),
        br#"{"statusLine":{"type":"command","command":"custom-status"},"hooks":{}}"#,
    );
    assert!(
        f.cmd()
            .args(["install", "--apply"])
            .output()
            .unwrap()
            .status
            .success()
    );
    let v: Value = serde_json::from_slice(&fs::read(f.path(CONFIGS[0])).unwrap()).unwrap();
    assert_eq!(v["statusLine"]["command"], "custom-status");
}
#[test]
fn gc_vacuums_sqlite_and_prunes_only_opted_in_flat_markers() {
    let f = Fixture::new();
    let db = f.db();
    let keep = [
        "bm-index.json",
        "claude-usage.json",
        "quota-cooldowns.json",
        "google-backup-last.json",
        "decisions.jsonl",
        "unrelated.txt",
        "verify.fake-usage.json",
        "checkpoints/nested/bm-index.json",
    ];
    for name in keep {
        write(&f.path(&format!("state/{name}")), b"keep");
    }
    let remove = [
        "verify.1",
        "verify-denies.2",
        "verify-cap.3",
        "kick.4",
        "tail-warn.5",
        "brief.6",
        "gitinit.7",
        "memhint.8",
        "checkpoints/nested/a.verify",
        "checkpoints/root.json",
    ];
    for name in remove {
        write(&f.path(&format!("state/{name}")), b"marker");
    }
    write(&f.path("outside/reference"), b"keep");
    symlink(f.path("outside"), f.path("state/checkpoints/link")).unwrap();
    db.set("live", "value", 600).unwrap();
    let conn = rusqlite::Connection::open(f.path("state/nope.db")).unwrap();
    conn.execute("INSERT INTO kv VALUES('expired','value',0,0)", [])
        .unwrap();
    let report = f.cmd().args(["doctor", "--bench"]).output().unwrap();
    assert!(
        report.status.success(),
        "{}",
        String::from_utf8_lossy(&report.stderr)
    );
    let report = String::from_utf8(report.stdout).unwrap();
    for s in [
        "Binary:",
        "SQLite:",
        "Legacy marker files: 11",
        "in-process mean",
        "subprocess mean",
    ] {
        assert!(report.contains(s), "{report}");
    }
    assert!(f.cmd().arg("gc").output().unwrap().status.success());
    assert_eq!(db.stats().unwrap().0, 1);
    assert!(f.path("state/verify.1").exists());
    assert!(
        f.cmd()
            .args(["gc", "--prune-legacy"])
            .output()
            .unwrap()
            .status
            .success()
    );
    for name in remove {
        assert!(!f.path(&format!("state/{name}")).exists());
    }
    for name in keep {
        assert_eq!(fs::read(f.path(&format!("state/{name}"))).unwrap(), b"keep");
    }
    assert!(f.path("outside/reference").is_file());
    assert_eq!(db.get("live").unwrap().as_deref(), Some("value"));
    assert!(
        !f.cmd()
            .args(["gc", "--unknown"])
            .output()
            .unwrap()
            .status
            .success()
    );
}

#[test]
fn session_context_combines_project_memory_and_cursor_rules_in_native_envelopes() {
    let mut f = Fixture::new();
    f.1.push(("NOPE_MEMORY_HINT", "Read project notes."));
    write(&f.path("repo/BRIEF.md"), b"Fixture project brief");
    write(
        &f.path(".cursor/rules/work.mdc"),
        b"---\ndescription: fixture\n---\nFixture cursor rule",
    );
    for (h, key) in [
        ("claude", "/hookSpecificOutput/additionalContext"),
        ("codex", "/hookSpecificOutput/additionalContext"),
        ("cursor", "/additional_context"),
        ("agy", "/injectSteps/0/systemMessage/systemMessage"),
    ] {
        let v = out_json(f.event(
            h,
            "session-start",
            json!({"cwd":f.path("repo"),"session_id":"startup"}),
        ));
        let context = v.pointer(key).and_then(Value::as_str).unwrap();
        assert!(context.contains("Fixture project brief"), "{h}");
        assert!(context.contains("Read project notes."), "{h}: {context}");
        assert_eq!(context.contains("Fixture cursor rule"), h == "cursor");
        assert!(!context.contains("description: fixture"));
    }
}
#[test]
fn agy_posttool_delegate_failure_sets_account_cooldown() {
    let f = Fixture::new();
    let packet =
        json!({"task":"review","target":{"providerInstanceId":"cursor","model":"claude-opus-5-5"}});
    let args = json!({"name":"delegate_task","arguments":packet.to_string()});
    assert_eq!(
        f.agy("mcp_t3-code_tool_call", args.clone())["decision"],
        "allow"
    );
    let p = json!({"toolCall":{"name":"mcp_t3-code_tool_call","args":args},"error":"Claude Opus is not included in your weekly usage. Buy credits or switch to a Grok model."});
    assert_eq!(out_json(f.event("agy", "post-tool-use", p)), json!({}));
    let cooldown: Value =
        serde_json::from_slice(&fs::read(f.path("state/quota-cooldowns.json")).unwrap()).unwrap();
    assert!(cooldown["cursor:main:claude-opus"]["resets_at"].is_number());
    assert_eq!(f.agy("mcp_t3-code_tool_call", args)["decision"], "deny");
    let mut overridden = packet;
    overridden["task"] = json!("review nope-ok");
    assert_eq!(f.agy("delegate_task", overridden)["decision"], "allow");
    let log = fs::read_to_string(f.path("state/decisions.jsonl")).unwrap();
    let rows = log
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .filter(|v| v["hook"] == "agy-delegate")
        .collect::<Vec<_>>();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[1]["reason"], "entitlement");
    assert_eq!(rows[2]["quota"]["override"], true);
    assert_eq!(
        rows[2]["quota"]["cooldown_until"],
        rows[1]["quota"]["cooldown_until"]
    );
}
fn git_repo(f: &Fixture) -> PathBuf {
    let repo = f.path("repo");
    fs::create_dir_all(&repo).unwrap();
    for n in 0..3 {
        write(&repo.join(format!("source{n}.rs")), b"fn old() {}");
    }
    for args in [
        &["init", "-q"][..],
        &["add", "."],
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "fixture",
        ],
    ] {
        let out = Command::new("git")
            .args(args)
            .current_dir(&repo)
            .env("HOME", f.0.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    repo
}

#[test]
fn posttool_verification_requires_foreground_check_and_real_exit_code() {
    for h in ["cursor", "agy"] {
        let f = Fixture::new();
        let repo = git_repo(&f);
        let mut p = if h == "agy" {
            json!({"conversationId":"proof","workspacePaths":[repo],"toolCall":{"name":"run_command","args":{"CommandLine":"cargo test","Cwd":repo}}})
        } else {
            json!({"conversation_id":"proof","workspace_roots":[repo],"tool_name":"Shell","tool_input":{"command":"cargo test","working_directory":repo}})
        };
        let _ = out_json(f.event(h, "pre-tool-use", p.clone()));
        for n in 0..3 {
            write(&repo.join(format!("source{n}.rs")), b"fn edited() {}");
        }
        let mut result = p.clone();
        if h == "agy" {
            result["toolCall"]["args"]["IsDaemon"] = json!("true");
            result["result"] = json!({"exitCode":0});
        } else {
            result["tool_input"]["is_background"] = json!(true);
            result["tool_output"] = json!("{\"exitCode\":0}");
        }
        assert_eq!(out_json(f.event(h, "post-tool-use", result)), json!({}));
        let conn = rusqlite::Connection::open(f.path("state/nope.db")).unwrap();
        let count = || {
            conn.query_row(
                "SELECT COUNT(*) FROM kv WHERE key LIKE '%.verify'",
                [],
                |r| r.get::<_, usize>(0),
            )
            .unwrap()
        };
        assert_eq!(count(), 0);
        let _ = out_json(f.event(h, "post-tool-use", p.clone()));
        assert_eq!(count(), 0);
        let stop = out_json(f.event(h, "stop", p.clone()));
        let reason = if h == "agy" {
            &stop["reason"]
        } else {
            &stop["followup_message"]
        };
        assert!(
            reason.as_str().unwrap().contains("VERIFICATION CHECK"),
            "{stop}"
        );
        if h == "agy" {
            p["result"] = json!({"exitCode":0});
        } else {
            p["tool_output"] = json!("{\"exitCode\":0}");
        }
        let _ = out_json(f.event(h, "post-tool-use", p.clone()));
        assert_eq!(count(), 1);
        if h == "agy" {
            write(&repo.join("HANDOFF.md"), vec![b'x'; 6145]);
        }
        let stop = out_json(f.event(h, "stop", p.clone()));
        if h == "agy" {
            assert_eq!(stop, json!({"decision":"allow"}));
            let _ = out_json(f.event(h, "stop", p.clone()));
            let v = out_json(f.event(h, "pre-invocation", p.clone()));
            let context = v["injectSteps"][0]["systemMessage"]["systemMessage"]
                .as_str()
                .unwrap();
            assert_eq!(context.matches("6145 bytes").count(), 1);
            assert_eq!(out_json(f.event(h, "pre-invocation", p)), json!({}));
        } else {
            assert_eq!(stop, json!({}));
        }
    }
}

#[test]
fn agy_storage_failure_preserves_valid_output_and_privacy_decision() {
    let f = Fixture::new();
    write(&f.path("state"), b"unwritable directory");
    let v = f.agy(
        "invoke_subagent",
        json!({"TypeName":"self","Role":"simple","Prompt":"Do the task"}),
    );
    assert_eq!(v["decision"], "allow");
    write(&f.path(".nope/privacy/config.json"), b"{");
    assert_eq!(
        f.agy("run_command", json!({"CommandLine":"pwd"}))["decision"],
        "deny"
    );
}

#[test]
fn prompt_events_emit_one_message_in_each_native_schema() {
    let f = Fixture::new();
    let dump = format!(
        "Traceback (most recent call last)\n{}",
        "  File \"/project/f.py\", line 12, in f\n    failed()\n".repeat(32)
    );
    for (h, ev) in [
        ("claude", "user-prompt-submit"),
        ("codex", "user-prompt-submit"),
        ("agy", "pre-invocation"),
    ] {
        let data =
            json!({"session_id":"prompt","invocationNum":2,"lastUserInput":dump,"prompt":dump});
        let mut child = f
            .cmd()
            .args(["hook", h, ev])
            .env("NOPE_HEADLESS", "0")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(data.to_string().as_bytes())
            .unwrap();
        let v = out_json(child.wait_with_output().unwrap());
        let key = if h == "agy" {
            "/injectSteps/0/systemMessage/systemMessage"
        } else {
            "/hookSpecificOutput/additionalContext"
        };
        assert!(
            v.pointer(key)
                .and_then(Value::as_str)
                .unwrap()
                .contains("Pasted dump")
        );
        if h != "agy" {
            assert_eq!(v["hookSpecificOutput"]["hookEventName"], "UserPromptSubmit");
        }
    }
}

#[test]
fn t3_code_hooks_cover_call_mcp_tool_prompt_unwrap_null_args_and_nonblocking_stop() {
    let mut f = Fixture::new();
    f.1.push(("T3CODE_THREAD_ID", "thread-t3-1"));

    // 1. AGY call_mcp_tool delegates (direct and via tool_call) are intercepted.
    let bad_delegate = json!({"task":"build","target":{"providerInstanceId":"codex","model":"gpt-6.3-astra"}});
    let direct = f.agy(
        "call_mcp_tool",
        json!({"ServerName":"t3-code","ToolName":"delegate_task","Arguments":bad_delegate}),
    );
    assert_eq!(direct["decision"], "deny");
    assert!(direct["reason"].as_str().unwrap().contains("reasoningEffort"));

    let wrapped = f.agy(
        "call_mcp_tool",
        json!({"ServerName":"t3-code","ToolName":"tool_call","Arguments":{"name":"delegate_task","arguments":bad_delegate}}),
    );
    assert_eq!(wrapped["decision"], "deny");
    assert!(wrapped["reason"].as_str().unwrap().contains("reasoningEffort"));

    // 2. Cursor delegate_task is intercepted too.
    let cur = out_json(f.event(
        "cursor",
        "pre-tool-use",
        json!({"tool_name":"mcp__t3-code__delegate_task","tool_input":bad_delegate}),
    ));
    assert_eq!(cur["permission"], "deny");
    assert!(cur["agent_message"].as_str().unwrap().contains("reasoningEffort"));

    // 3. AGY zero-arg MCP call (omitted/null args) passes privacy; array args still fail closed.
    let ok_zero = out_json(f.event(
        "agy",
        "pre-tool-use",
        json!({"conversationId":"a","workspacePaths":[f.0.path()],"stepIdx":1,"toolCall":{"name":"orchestrator_capabilities"}}),
    ));
    assert_eq!(ok_zero["decision"], "allow");
    let bad_arr = out_json(f.event(
        "agy",
        "pre-tool-use",
        json!({"conversationId":"a","workspacePaths":[f.0.path()],"stepIdx":1,"toolCall":{"name":"orchestrator_capabilities","args":[]}}),
    ));
    assert_eq!(bad_arr["decision"], "deny");

    // 4. T3 <t3_code_instructions> wrapper is stripped before kick/dump checks.
    let t3_wrapped = format!(
        "<t3_code_instructions>\n{}\n</t3_code_instructions>\n\n<user_request>\nmake it better\n</user_request>",
        "line: info detail\n".repeat(50)
    );
    let mut child = f
        .cmd()
        .args(["hook", "claude", "user-prompt-submit"])
        .env("NOPE_HEADLESS", "0")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(
            json!({"session_id":"t3-wrap","cwd":f.0.path(),"prompt":t3_wrapped})
                .to_string()
                .as_bytes(),
        )
        .unwrap();
    let pv = out_json(child.wait_with_output().unwrap());
    let ctx = pv["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap_or("");
    assert!(ctx.contains("Done when:"), "expected kick nudge, got: {ctx}");
    assert!(!ctx.contains("Pasted dump"), "unexpected dump nudge: {ctx}");

    // 5. Inside T3 Code, Stop hook does not block/double-post on AGY, Claude, or Cursor.
    let repo_dir = f.path("repo");
    fs::create_dir(&repo_dir).unwrap();
    for args in [
        &["init", "-q"][..],
        &["config", "user.name", "Fix"][..],
        &["config", "user.email", "fix@example.test"][..],
    ] {
        assert!(Command::new("git").current_dir(&repo_dir).args(args).status().unwrap().success());
    }
    for name in ["a.rs", "b.py", "c.ts"] {
        write(&repo_dir.join(name), "base");
    }
    assert!(Command::new("git").current_dir(&repo_dir).args(["add", "."]).status().unwrap().success());
    assert!(Command::new("git").current_dir(&repo_dir).args(["commit", "-qm", "base"]).status().unwrap().success());

    let agy_start = json!({"conversationId":"t3-stop-agy","workspacePaths":[&repo_dir]});
    out_json(f.event("agy", "session-start", agy_start.clone()));
    for name in ["a.rs", "b.py", "c.ts"] {
        write(&repo_dir.join(name), "edited");
    }
    let agy_stop = out_json(f.event("agy", "stop", agy_start.clone()));
    assert_eq!(agy_stop["decision"], "allow");
    let agy_next = out_json(f.event("agy", "pre-invocation", agy_start));
    assert!(
        agy_next
            .pointer("/injectSteps/0/systemMessage/systemMessage")
            .and_then(Value::as_str)
            .unwrap_or("")
            .contains("VERIFICATION CHECK")
    );

    let claude_start = json!({"session_id":"t3-stop-claude","cwd":&repo_dir});
    let _ = f.event("claude", "session-start", claude_start.clone());
    for name in ["a.rs", "b.py", "c.ts"] {
        write(&repo_dir.join(name), "edited-2");
    }
    let claude_stop = f.event("claude", "stop", claude_start);
    assert_eq!(claude_stop.status.code(), Some(0));
    let claude_json: Value = serde_json::from_slice(&claude_stop.stdout).unwrap();
    assert!(
        claude_json["systemMessage"]
            .as_str()
            .unwrap_or("")
            .contains("VERIFICATION CHECK")
    );
}
