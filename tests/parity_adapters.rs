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
            .env("NOPE_MEMKA_URL", "off")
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
fn dirty_deploys_are_denied_the_same_way_in_every_adapter() {
    let f = Fixture::new();
    let repo = git_repo(&f);
    for (edit, blocked) in [(None, false), (Some("fn edited() {}"), true)] {
        if let Some(body) = edit {
            write(&repo.join("source0.rs"), body);
        }
        for cmd in ["cf deploy", "npm run cf:deploy"] {
            for (h, name, key) in [
                ("claude", "Bash", "command"),
                ("codex", "exec_command", "cmd"),
            ] {
                let out = f.event(
                    h,
                    "pre-tool-use",
                    json!({"tool_name":name,"cwd":repo,"tool_input":{key:cmd}}),
                );
                assert_eq!(
                    out.status.code(),
                    Some(if blocked { 2 } else { 0 }),
                    "{h} {cmd}"
                );
                let err = String::from_utf8_lossy(&out.stderr);
                assert_eq!(err.contains("source0.rs"), blocked, "{h} {cmd}: {err}");
            }
            let agy = f.agy("run_command", json!({"CommandLine":cmd,"Cwd":repo}));
            let cursor =
                out_json(f.event("cursor", "before-shell", json!({"command":cmd,"cwd":repo})));
            let cursor_pre = out_json(f.event(
                "cursor",
                "pre-tool-use",
                json!({"tool_name":"Shell","tool_input":{"command":cmd,"working_directory":repo}}),
            ));
            let decision = if blocked { "deny" } else { "allow" };
            assert_eq!(agy["decision"], decision, "{cmd}");
            assert_eq!(cursor["permission"], decision, "{cmd}");
            assert_eq!(cursor_pre, cursor, "{cmd}");
            if blocked {
                assert_eq!(cursor["agent_message"], agy["reason"]);
            }
        }
    }
    let log = fs::read_to_string(f.path("state/decisions.jsonl")).unwrap();
    assert!(log.contains("\"dirty-deploy\""));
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
    write(
        &f.path(".nope/policy.json"),
        br#"{"require_reasoning_effort":[{"driver":"codex","model":"gpt-5","suggest":"high"}]}"#,
    );
    let bad = json!({"task":"build", "target":{"driverKind":"codex","model":"gpt-5"}});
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
fn agy_owned_file_lists_require_an_explicit_limit_and_paths() {
    let f = Fixture::new();
    for (prompt, decision) in [
        (
            "OWNED FILES (ONLY edit these files; Do not touch any other file!):\n- `src/main.rs`",
            "allow",
        ),
        (
            "OWNED FILES (ONLY edit these files; Do not touch any other file!):",
            "deny",
        ),
        ("OWNED FILES:\n- src/main.rs", "deny"),
        ("Do not touch any other file!", "deny"),
    ] {
        let reply = f.agy(
            "invoke_subagent",
            json!({"TypeName":"self","Role":"Core Coder","Prompt":prompt,"Workspace":"branch"}),
        );
        assert_eq!(reply["decision"], decision, "{prompt}");
    }
}

#[test]
fn agy_detached_writer_releases_only_on_its_own_idle_or_confirmed_kill() {
    for kill in [false, true] {
        let f = Fixture::new();
        let writer = json!({"TypeName":"self","Role":"coder","Prompt":"Edit a. Do not touch: b"});
        assert_eq!(
            f.agy("invoke_subagent", writer.clone())["decision"],
            "allow"
        );
        let post = |name: &str, args: Value, result: &str, step: i32| {
            out_json(f.event("agy","post-tool-use",json!({"conversationId":"a","stepIdx":step,"toolCall":{"name":name,"args":args},"result":result})))
        };
        let stop = |id: &str, idle: bool| {
            out_json(f.event("agy", "stop", json!({"conversationId":id,"rootConversationId":"a","fullyIdle":idle,"terminationReason":"CANCELLED"})))
        };
        let started = "Created the following subagent:\n{\n  \"conversationId\":  \"child\"\n}\nThe subagent will send you a message.";
        post("invoke_subagent", writer.clone(), started, 1);
        post(
            "invoke_subagent",
            json!({"TypeName":"research"}),
            r#"{"conversationId":"other"}"#,
            2,
        );
        stop("other", true);
        stop("child", false);
        let killed = "Successfully killed 1 subagent(s) and their descendants.";
        post(
            "manage_subagents",
            json!({"Action":"kill","ConversationIds":["other"]}),
            killed,
            3,
        );
        post(
            "manage_subagents",
            json!({"Action":"kill","ConversationIds":["child"]}),
            "Failed",
            4,
        );
        let busy = f.agy("invoke_subagent", writer.clone());
        assert_eq!(busy["decision"], "deny");
        assert!(busy["reason"].as_str().unwrap().contains("delegate_task"));
        if kill {
            post(
                "manage_subagents",
                json!({"Action":"kill","ConversationIds":["child"]}),
                killed,
                5,
            );
        } else {
            stop("child", true);
        }
        assert_eq!(f.agy("invoke_subagent", writer)["decision"], "allow");
    }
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
    let packet = json!({"task":"review","target":{"driverKind":"cursor","providerInstanceId":"cursor-secondary","model":"claude-opus-5-5"}});
    let args = json!({"name":"delegate_task","arguments":packet.to_string()});
    assert_eq!(
        f.agy("mcp_t3-code_tool_call", args.clone())["decision"],
        "allow"
    );
    let p = json!({"toolCall":{"name":"mcp_t3-code_tool_call","args":args},"error":"Claude Opus is not included in your weekly usage. Buy credits or switch to a Grok model."});
    assert_eq!(out_json(f.event("agy", "post-tool-use", p)), json!({}));
    let cooldown: Value =
        serde_json::from_slice(&fs::read(f.path("state/quota-cooldowns.json")).unwrap()).unwrap();
    let key = format!(
        "cursor:{}:claude-opus",
        &nope::core::ctx::sha256_hex("cursor-secondary")[..12]
    );
    assert!(cooldown[key]["resets_at"].is_number());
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
            json!({"session_id":"prompt","invocationNum":0,"lastUserInput":dump,"prompt":dump});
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
    write(
        &f.path(".nope/policy.json"),
        br#"{"require_reasoning_effort":[{"driver":"codex","model":"gpt-5","disallow":["low"],"suggest":"high"}]}"#,
    );

    // 1. AGY call_mcp_tool delegates (direct and via tool_call) are intercepted.
    let bad_delegate =
        json!({"task":"build","target":{"providerInstanceId":"codex","model":"gpt-5"}});
    let direct = f.agy(
        "call_mcp_tool",
        json!({"ServerName":"t3-code","ToolName":"delegate_task","Arguments":bad_delegate}),
    );
    assert_eq!(direct["decision"], "deny");
    assert!(
        direct["reason"]
            .as_str()
            .unwrap()
            .contains("reasoningEffort")
    );

    let wrapped = f.agy(
        "call_mcp_tool",
        json!({"ServerName":"t3-code","ToolName":"tool_call","Arguments":{"name":"delegate_task","arguments":bad_delegate}}),
    );
    assert_eq!(wrapped["decision"], "deny");
    assert!(
        wrapped["reason"]
            .as_str()
            .unwrap()
            .contains("reasoningEffort")
    );

    // 2. Cursor delegate_task is intercepted too.
    let cur = out_json(f.event(
        "cursor",
        "pre-tool-use",
        json!({"tool_name":"mcp__t3-code__delegate_task","tool_input":bad_delegate}),
    ));
    assert_eq!(cur["permission"], "deny");
    assert!(
        cur["agent_message"]
            .as_str()
            .unwrap()
            .contains("reasoningEffort")
    );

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
    assert!(
        ctx.contains("Done when:"),
        "expected kick nudge, got: {ctx}"
    );
    assert!(!ctx.contains("Pasted dump"), "unexpected dump nudge: {ctx}");

    // 5. Inside T3 Code, Stop hook does not block/double-post on AGY, Claude, or Cursor.
    let repo_dir = f.path("repo");
    fs::create_dir(&repo_dir).unwrap();
    for args in [
        &["init", "-q"][..],
        &["config", "user.name", "Fix"][..],
        &["config", "user.email", "fix@example.test"][..],
    ] {
        assert!(
            Command::new("git")
                .current_dir(&repo_dir)
                .args(args)
                .status()
                .unwrap()
                .success()
        );
    }
    for name in ["a.rs", "b.py", "c.ts"] {
        write(&repo_dir.join(name), "base");
    }
    assert!(
        Command::new("git")
            .current_dir(&repo_dir)
            .args(["add", "."])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(&repo_dir)
            .args(["commit", "-qm", "base"])
            .status()
            .unwrap()
            .success()
    );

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

#[test]
fn lock_timeout_logs_hook_harness_without_environment_hints() {
    use std::os::fd::AsRawFd;
    let f = Fixture::new();
    let dir = f.path("state/locks");
    fs::create_dir_all(&dir).unwrap();
    let bucket = &nope::core::ctx::sha256_hex("locked")[..2];
    let lock = fs::File::create(dir.join(bucket)).unwrap();
    assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) }, 0);
    f.event("codex", "stop", json!({"session_id":"locked"}));
    let log = fs::read_to_string(f.path("state/decisions.jsonl")).unwrap();
    let entry: Value = serde_json::from_str(
        log.lines()
            .find(|line| line.contains("state-lock-timeout"))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(entry["client"], "codex");
}

#[test]
fn codex_check_rewrite_preserves_failure_and_records_success() {
    let f = Fixture::new();
    let root = git_repo(&f);
    let payload = |cmd: &str| {
        json!({"session_id":"runner","cwd":root,"tool_name":"Bash",
        "tool_input":{"command":cmd}})
    };
    let pre = |cmd: &str| out_json(f.event("codex", "pre-tool-use", payload(cmd)));
    let action = pre("python3 -m unittest");
    let updated = &action["hookSpecificOutput"];
    assert_eq!(updated["permissionDecision"], "allow");
    let cmd = updated["updatedInput"]["command"].as_str().unwrap();
    assert!(cmd.ends_with(" verify python3 -m unittest"));
    for (original, check) in [
        ("node --test tests/a.mjs", "node --test"),
        ("node --check src/app.js", "node --check"),
        ("pnpm test > /tmp/test.log 2>&1", "pnpm test"),
        ("(pnpm run check) > .local/check.log 2>&1", "pnpm run check"),
        ("cd . && npm test", "npm test"),
        ("pytest | tail", "pytest"),
        ("cd . && pytest 2>&1 | head -n 5", "pytest"),
        (
            r#"cd "my app" && pytest -k 'foo or bar' | tail -20"#,
            "pytest",
        ),
    ] {
        let action = pre(original);
        let rewritten = &action["hookSpecificOutput"]["updatedInput"]["command"];
        let prefix = cmd.strip_suffix("python3 -m unittest").unwrap();
        assert_eq!(
            rewritten,
            &original.replacen(check, &format!("{prefix}{check}"), 1)
        );
    }
    for bare in [
        "pwd",
        "pytest | tail && cargo test",
        "pytest | head file",
        "pytest | tee file",
        "pytest | tail -n $(echo 3)",
        r#"pytest "$(echo unsafe)""#,
        "pytest && echo oops && cargo test",
        "pytest && cargo test --help",
        "pytest && echo ok",
        "pytest $FILTER",
        "node --test --help",
        "node --check",
        "(pytest || true) > log",
        "pytest > $LOG",
        "pytest > out 2>&1 && echo done",
    ] {
        let out = f.event("codex", "pre-tool-use", payload(bare));
        assert!(out.status.success() && out.stdout.is_empty(), "{bare}");
    }
    // An unclosed quote is not rewritten; the shell guard blocks it as unreadable.
    let out = f.event("codex", "pre-tool-use", payload("pytest 'unterminated"));
    let text =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert!(text.contains("Quotes the guard cannot read"), "{text}");
    for tool in ["exec_command", "functions.exec_command"] {
        let input = json!({"session_id":"runner","cwd":root,"tool_name":tool,
            "tool_input":{"cmd":"cargo check && cargo test --package 'my-crate' | tail -n 5","workdir":root}});
        let action = out_json(f.event("codex", "pre-tool-use", input));
        let prefix = cmd.strip_suffix("python3 -m unittest").unwrap();
        assert_eq!(
            action["hookSpecificOutput"]["updatedInput"],
            json!({
                "cmd":format!("{prefix}cargo check && {prefix}cargo test --package 'my-crate' | tail -n 5"),
                "workdir":root
            })
        );
    }
    let grouped = pre("cd . && (python3 -m unittest) > test.log 2>&1");
    let run = |action: &Value| {
        Command::new("/bin/sh")
            .env_clear()
            .current_dir(&root)
            .envs(f.cmd().get_envs().filter_map(|(k, v)| v.map(|v| (k, v))))
            .env("CODEX_THREAD_ID", "runner")
            .args([
                "-c",
                action["hookSpecificOutput"]["updatedInput"]["command"]
                    .as_str()
                    .unwrap(),
            ])
            .output()
            .unwrap()
    };
    let test = root.join("test_case.py");
    write(
        &test,
        b"import unittest\nclass T(unittest.TestCase):\n def test_a(self): self.assertTrue(True)\n",
    );
    assert!(run(&grouped).status.success());
    let stop = || f.event("codex", "stop", json!({"cwd":root,"session_id":"runner"}));
    assert!(stop().stdout.is_empty());
    write(
        &test,
        b"import unittest\nclass T(unittest.TestCase):\n def test_a(self): self.fail('failure')\n",
    );
    assert_eq!(run(&grouped).status.code(), Some(1));
    // A successful tail must not turn the failing second check into proof.
    let piped =
        pre("cd . && python3 -m compileall . && python3 -m unittest 'test_case' 2>&1 | tail -n 3");
    assert!(run(&piped).status.success());
    let advisory = stop();
    assert!(advisory.status.success());
    assert!(String::from_utf8_lossy(&advisory.stdout).contains("VERIFICATION CHECK"));
}

#[test]
fn agy_free_text_self_roles_are_writers_unless_read_only() {
    let f = Fixture::new();
    for role in ["Implementer", "Backend Engineer", "Developer"] {
        let v = f.agy(
            "invoke_subagent",
            json!({"TypeName":"self","Role":role,"Prompt":"Edit a"}),
        );
        assert_eq!(v["decision"], "deny", "{role}");
        assert!(v["reason"].as_str().unwrap().contains("contract"), "{role}");
    }
    let a = json!({"TypeName":"self","Role":"Implementer","Prompt":"Edit a. Do not touch: b"});
    let b = json!({"TypeName":"self","Role":"Developer","Prompt":"Edit b. Do not touch: a"});
    let v = f.agy("invoke_subagent", json!({"Subagents":[a,b]}));
    assert!(v["reason"].as_str().unwrap().contains("worktreeguard"));
    for role in ["Researcher", "Code Reviewer", "Scout", "Auditor", ""] {
        assert_eq!(
            f.agy(
                "invoke_subagent",
                json!({"TypeName":"self","Role":role,"Prompt":"Inspect src."})
            )["decision"],
            "allow",
            "{role}"
        );
    }
}

#[test]
fn codex_code_mode_statements_are_wrapped_and_record_proof() {
    let f = Fixture::new();
    let root = git_repo(&f);
    // Field set of Codex 0.179 PreToolUse for unified exec; commands follow real code-mode helper shapes.
    let payload = |cmd: &str| {
        json!({"session_id":"runner","turn_id":"t1","transcript_path":null,"cwd":root,
        "hook_event_name":"PreToolUse","model":"gpt-5","permission_mode":"default",
        "tool_name":"Bash","tool_input":{"command":cmd},"tool_use_id":"call_1"})
    };
    let pre = |cmd: &str| out_json(f.event("codex", "pre-tool-use", payload(cmd)));
    let base = pre("python3 -m unittest");
    let base = base["hookSpecificOutput"]["updatedInput"]["command"]
        .as_str()
        .unwrap();
    let prefix = base.strip_suffix("python3 -m unittest").unwrap().to_owned();
    for (original, rewritten) in [
        (
            "export D=/tmp/d; cd . && python3 -m unittest 2>&1 | tail -n 5",
            format!("export D=/tmp/d; cd . && {prefix}python3 -m unittest 2>&1 | tail -n 5"),
        ),
        (
            "set -e\nPATH=/opt/homebrew/bin:$PATH npm test -- tests/a.test.ts\ngit status --short",
            format!(
                "set -e\nPATH=/opt/homebrew/bin:$PATH {prefix}npm test -- tests/a.test.ts\ngit status --short"
            ),
        ),
        (
            "export D=/tmp/d; PYTHONPATH=tools python3 -m unittest > /tmp/check.log 2>&1; tail -3 /tmp/check.log",
            format!(
                "export D=/tmp/d; PYTHONPATH=tools {prefix}python3 -m unittest > /tmp/check.log 2>&1; tail -3 /tmp/check.log"
            ),
        ),
        (
            "node --test > log; true",
            format!("{prefix}node --test > log; true"),
        ),
    ] {
        assert_eq!(
            pre(original)["hookSpecificOutput"]["updatedInput"]["command"],
            json!(rewritten),
            "{original}"
        );
    }
    for bare in [
        "export D=/tmp/d; python3 - <<'PY'\nprint(1)\nPY\npytest",
        "echo 'a; b'; pytest",
        "export D=/tmp/d; pytest $FILTER; true",
        "X=$(date) pytest",
        "export D=/tmp/d; git status --short",
    ] {
        let out = f.event("codex", "pre-tool-use", payload(bare));
        assert!(out.status.success() && out.stdout.is_empty(), "{bare}");
    }
    write(
        &root.join("test_case.py"),
        b"import unittest\nclass T(unittest.TestCase):\n def test_a(self): self.assertTrue(True)\n",
    );
    let action = pre("export D=/tmp/d; cd . && python3 -m unittest 2>&1 | tail -n 5");
    let run = Command::new("/bin/sh")
        .env_clear()
        .current_dir(&root)
        .envs(f.cmd().get_envs().filter_map(|(k, v)| v.map(|v| (k, v))))
        .env("CODEX_THREAD_ID", "runner")
        .args([
            "-c",
            action["hookSpecificOutput"]["updatedInput"]["command"]
                .as_str()
                .unwrap(),
        ])
        .output()
        .unwrap();
    assert!(run.status.success());
    let stop = f.event("codex", "stop", json!({"cwd":root,"session_id":"runner"}));
    assert!(
        stop.stdout.is_empty(),
        "{}",
        String::from_utf8_lossy(&stop.stdout)
    );
}

#[test]
fn slow_git_inspection_runs_outside_the_session_state_lock() {
    let mut f = Fixture::new();
    let repo = git_repo(&f);
    let real = Command::new("sh")
        .args(["-c", "command -v git"])
        .output()
        .unwrap();
    let real = String::from_utf8(real.stdout).unwrap();
    let bin = f.path("slowbin");
    // Each status takes longer than the 500ms lock wait, like a large dirty repo.
    write(
        &bin.join("git"),
        format!(
            "#!/bin/sh\nfor a in \"$@\"; do [ \"$a\" = status ] && sleep 0.8; done\nexec {} \"$@\"\n",
            real.trim()
        ),
    );
    fs::set_permissions(bin.join("git"), fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    f.1.push(("PATH", Box::leak(path.into_boxed_str())));
    write(&repo.join("source0.rs"), b"fn edited() {}");
    let p =
        json!({"session_id":"slow","cwd":repo,"tool_name":"Bash","tool_input":{"command":"ls"}});
    for ev in ["pre-tool-use", "stop"] {
        let children: Vec<_> = (0..3)
            .map(|_| {
                let mut c = f
                    .cmd()
                    .args(["hook", "codex", ev])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .unwrap();
                c.stdin
                    .take()
                    .unwrap()
                    .write_all(p.to_string().as_bytes())
                    .unwrap();
                c
            })
            .collect();
        for mut c in children {
            c.wait().unwrap();
        }
    }
    let log = fs::read_to_string(f.path("state/decisions.jsonl")).unwrap();
    assert!(!log.contains("state-lock"), "{log}");
    assert!(!log.contains("baseline-failed"), "{log}");
    assert!(log.contains("baseline-captured"), "{log}");
}

#[test]
fn codex_posttool_without_exit_code_keeps_runner_proof() {
    let f = Fixture::new();
    let root = git_repo(&f);
    let payload = |cmd: &str| {
        json!({"session_id":"runner","cwd":root,"hook_event_name":"PostToolUse","tool_name":"Bash",
        "tool_input":{"command":cmd},"tool_use_id":"call_1"})
    };
    let pre = out_json(f.event("codex", "pre-tool-use", payload("python3 -m unittest")));
    let wrapped = pre["hookSpecificOutput"]["updatedInput"]["command"]
        .as_str()
        .unwrap()
        .to_owned();
    write(
        &root.join("test_case.py"),
        b"import unittest\nclass T(unittest.TestCase):\n def test_a(self): self.assertTrue(True)\n",
    );
    let stop = || f.event("codex", "stop", json!({"cwd":root,"session_id":"runner"}));
    for cmd in ["python3 -m unittest", wrapped.as_str()] {
        let run = Command::new("/bin/sh")
            .env_clear()
            .current_dir(&root)
            .envs(f.cmd().get_envs().filter_map(|(k, v)| v.map(|v| (k, v))))
            .env("CODEX_THREAD_ID", "runner")
            .args(["-c", &wrapped])
            .output()
            .unwrap();
        assert!(run.status.success());
        assert!(stop().stdout.is_empty());
        // Codex unified exec reports output text without a numeric exit code field.
        for response in [json!("OK\n"), json!({"output":"OK\n"})] {
            let mut p = payload(cmd);
            p["tool_response"] = response;
            f.event("codex", "post-tool-use", p);
            let out = stop();
            assert!(
                out.stdout.is_empty(),
                "{cmd}: {}",
                String::from_utf8_lossy(&out.stdout)
            );
        }
    }
}

#[test]
fn agy_prompt_checks_run_once_per_turn_not_per_model_call() {
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut f = Fixture::new();
    let addr = listener.local_addr().unwrap().to_string();
    f.1.push(("NOPE_TRANSLATOR_ADDR", Box::leak(addr.into_boxed_str())));
    f.1.push(("NOPE_HEADLESS", "0"));
    let dump = format!(
        "Traceback (most recent call last)\n{}",
        "  File \"/project/f.py\", line 12, in f\n    failed()\n".repeat(32)
    );
    let mut calls = 0;
    // AGY fires PreInvocation before every model call; invocationNum counts calls within the turn.
    for (step, expect) in [(0, true), (1, false), (2, false)] {
        let v = out_json(f.event(
            "agy",
            "pre-invocation",
            json!({"conversationId":"turn","invocationNum":step,"lastUserInput":dump}),
        ));
        while listener.accept().is_ok() {
            calls += 1;
        }
        assert_eq!(
            v.to_string().contains("Pasted dump"),
            expect,
            "step {step}: {v}"
        );
    }
    assert_eq!(calls, 1);
}

#[test]
fn cursor_before_shell_runs_privacy_like_pre_tool_use() {
    let f = Fixture::new();
    write(
        &f.path(".nope/privacy/config.json"),
        br#"{"literals":["adapter-private"]}"#,
    );
    let cmd = "curl https://example.test/adapter-private";
    let pre = out_json(f.event(
        "cursor",
        "pre-tool-use",
        json!({"tool_name":"Shell","tool_input":{"command":cmd}}),
    ));
    let shell = out_json(f.event(
        "cursor",
        "before-shell",
        json!({"command":cmd,"cwd":f.0.path()}),
    ));
    assert_eq!(pre["permission"], "deny");
    assert_eq!(shell, pre);
    let ok = out_json(f.event(
        "cursor",
        "before-shell",
        json!({"command":"pwd","cwd":f.0.path()}),
    ));
    assert_eq!(ok["permission"], "allow");
}

#[test]
fn install_and_uninstall_preserve_codex_hook_indices_in_place() {
    let f = Fixture::new();
    let codex_path = f.path(".codex/hooks.json");
    let traka =
        json!({"hooks":[{"type":"command","command":"traka hook codex pre-tool-use","timeout":5}]});
    let old_nope = json!({"hooks":[{"type":"command","command":"/old/bin/nope hook codex pre-tool-use","timeout":10,"onFailure":"block"}]});
    let user_hook =
        json!({"hooks":[{"type":"command","command":"custom-audit --strict","timeout":5}]});
    let traka_start = json!({"hooks":[{"type":"command","command":"traka hook codex session-start","timeout":5}]});
    let old_nope_start = json!({"hooks":[{"type":"command","command":"/old/bin/nope hook codex session-start","timeout":10}]});
    write(
        &codex_path,
        serde_json::to_vec_pretty(&json!({
            "hooks": {
                "PreToolUse": [traka, old_nope, user_hook],
                "SessionStart": [old_nope_start, traka_start]
            }
        }))
        .unwrap(),
    );

    let out = f
        .cmd()
        .args([
            "install",
            "--only",
            "codex",
            "--binary",
            "/new/bin/nope",
            "--apply",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let installed: Value = serde_json::from_slice(&fs::read(&codex_path).unwrap()).unwrap();
    // Exact indices in PreToolUse (0=traka, 1=nope, 2=user) and SessionStart (0=nope, 1=traka) are preserved!
    assert_eq!(installed["hooks"]["PreToolUse"][0], traka);
    assert_eq!(
        installed["hooks"]["PreToolUse"][1]["hooks"][0]["command"],
        "/new/bin/nope hook codex pre-tool-use"
    );
    assert_eq!(
        installed["hooks"]["PreToolUse"][1]["hooks"][0]["onFailure"],
        "block"
    );
    assert_eq!(installed["hooks"]["PreToolUse"][2], user_hook);
    assert_eq!(
        installed["hooks"]["SessionStart"][0]["hooks"][0]["command"],
        "/new/bin/nope hook codex session-start"
    );
    assert_eq!(installed["hooks"]["SessionStart"][1], traka_start);

    // Uninstall is dry-run by default.
    let before_uninstall = fs::read(&codex_path).unwrap();
    let dry = f
        .cmd()
        .args(["uninstall", "--only", "codex"])
        .output()
        .unwrap();
    assert!(dry.status.success());
    assert!(String::from_utf8_lossy(&dry.stdout).contains("would remove"));
    assert_eq!(fs::read(&codex_path).unwrap(), before_uninstall);

    // Uninstall --apply removes only nope entries without disturbing sibling hooks.
    let applied = f
        .cmd()
        .args(["uninstall", "--only", "codex", "--apply"])
        .output()
        .unwrap();
    assert!(applied.status.success());
    let cleaned: Value = serde_json::from_slice(&fs::read(&codex_path).unwrap()).unwrap();
    assert_eq!(cleaned["hooks"]["PreToolUse"], json!([traka, user_hook]));
    assert_eq!(cleaned["hooks"]["SessionStart"], json!([traka_start]));
    assert!(cleaned["hooks"].get("UserPromptSubmit").is_none());
    assert!(cleaned["hooks"].get("PostToolUse").is_none());
    assert!(cleaned["hooks"].get("Stop").is_none());
}

#[test]
fn install_autodetects_missing_harnesses_and_supports_only_and_no_statusline() {
    let f = Fixture::new();
    // Only Claude settings.json and an empty .codex directory exist; Cursor and AGY are absent.
    write(&f.path(".claude/settings.json"), b"{}\n");
    fs::create_dir_all(f.path(".codex")).unwrap();

    let out = f
        .cmd()
        .args(["install", "--no-statusline", "--apply"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("cursor:") && stdout.contains("skipped (not installed)"),
        "{stdout}"
    );
    assert!(
        stdout.contains("agy:") && stdout.contains("skipped (not installed)"),
        "{stdout}"
    );
    assert!(!f.path(".cursor/hooks.json").exists());
    assert!(!f.path(".gemini/config/hooks.json").exists());
    assert!(f.path(".codex/hooks.json").is_file());

    let claude_no_sl: Value =
        serde_json::from_slice(&fs::read(f.path(".claude/settings.json")).unwrap()).unwrap();
    assert!(claude_no_sl.get("statusLine").is_none());
    assert_eq!(claude_no_sl["hooks"].as_object().unwrap().len(), 10);

    // Running install --only claude without --no-statusline adds statusLine.
    assert!(
        f.cmd()
            .args(["install", "--only", "claude", "--apply"])
            .output()
            .unwrap()
            .status
            .success()
    );
    let claude_with_sl: Value =
        serde_json::from_slice(&fs::read(f.path(".claude/settings.json")).unwrap()).unwrap();
    assert!(
        claude_with_sl["statusLine"]["command"]
            .as_str()
            .unwrap()
            .ends_with(" statusline")
    );

    // Doctor reports missing harnesses cleanly without failing.
    let doc = f.cmd().arg("doctor").output().unwrap();
    assert!(doc.status.success());
    let doc_out = String::from_utf8_lossy(&doc.stdout);
    assert!(doc_out.contains("claude: 10/10 events wired"), "{doc_out}");
    assert!(doc_out.contains("codex: 5/5 events wired"), "{doc_out}");
    assert!(doc_out.contains("cursor: not installed"), "{doc_out}");

    // Uninstall removes nope hooks and nope statusLine, skipping missing harnesses cleanly.
    let un = f.cmd().args(["uninstall", "--apply"]).output().unwrap();
    assert!(un.status.success());
    let claude_after: Value =
        serde_json::from_slice(&fs::read(f.path(".claude/settings.json")).unwrap()).unwrap();
    assert!(claude_after.get("statusLine").is_none());
    assert_eq!(claude_after["hooks"], json!({}));
}

#[test]
fn gc_prunes_stale_24h_baselines_and_vacuum_truncates_wal() {
    let f = Fixture::new();
    let db_path = f.path("state/nope.db");
    fs::create_dir_all(db_path.parent().unwrap()).unwrap();
    // Simulate a legacy database created with auto_vacuum = NONE and bloated 7d-TTL baselines.
    {
        let raw = rusqlite::Connection::open(&db_path).unwrap();
        raw.execute_batch("PRAGMA auto_vacuum = NONE; PRAGMA journal_mode = WAL;")
            .unwrap();
    }
    let db = f.db();
    let now = StateDb::now_secs();
    let blob = "b".repeat(256 * 1024);
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        for i in 0..8 {
            conn.execute(
                "INSERT INTO kv(key, value, updated_at, expires_at) VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![
                    format!("baseline.stale{i}.repo"),
                    &blob,
                    now - 90_000,
                    now + 500_000
                ],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO kv(key, value, updated_at, expires_at) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![
                "baseline-roots.stale0",
                "[\"/r\"]",
                now - 90_000,
                now + 500_000
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO kv(key, value, updated_at, expires_at) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params!["baseline.fresh.repo", "fresh", now - 3600, now + 80_000],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO kv(key, value, updated_at, expires_at) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params!["other.longlived", "kept", now - 90_000, now + 500_000],
        )
        .unwrap();
        conn.execute_batch("PRAGMA wal_checkpoint(FULL);").unwrap();
    }
    drop(db);
    let bloated_bytes = fs::metadata(&db_path).unwrap().len();
    assert!(
        bloated_bytes > 1_500_000,
        "expected bloated db, got {bloated_bytes}"
    );

    let out = f.cmd().args(["gc", "--vacuum"]).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("SQLite vacuumed; 9 expired keys removed."),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let compacted_bytes = fs::metadata(&db_path).unwrap().len();
    assert!(
        compacted_bytes * 4 < bloated_bytes,
        "expected compacted size << {bloated_bytes}, got {compacted_bytes}"
    );
    let wal_path = f.path("state/nope.db-wal");
    if wal_path.exists() {
        assert_eq!(fs::metadata(&wal_path).unwrap().len(), 0);
    }
    let db = f.db();
    assert_eq!(
        db.get("baseline.fresh.repo").unwrap().as_deref(),
        Some("fresh")
    );
    assert_eq!(db.get("other.longlived").unwrap().as_deref(), Some("kept"));
    assert_eq!(db.get("baseline.stale0.repo").unwrap(), None);

    // Also verify gitguard opportunistic baseline pruning cleans >24h baselines on capture.
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "INSERT INTO kv(key, value, updated_at, expires_at) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![
                "baseline.opportunistic.old",
                "old",
                now - 95_000,
                now + 400_000
            ],
        )
        .unwrap();
    }
    let repo_dir = f.path("opportunistic-repo");
    fs::create_dir_all(&repo_dir).unwrap();
    Command::new("git")
        .current_dir(&repo_dir)
        .args(["init", "-q"])
        .status()
        .unwrap();
    write(&repo_dir.join("a.txt"), b"hello");
    let _ = f.event(
        "claude",
        "session-start",
        json!({"session_id":"opp-sess","cwd":repo_dir}),
    );
    assert_eq!(db.get("baseline.opportunistic.old").unwrap(), None);
}
