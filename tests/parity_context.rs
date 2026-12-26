use nope::{
    core::{
        ctx,
        event::{GuardAction, Harness},
        state::StateDb,
    },
    guards::{prompt::*, quota::*, session::*, subagent::*},
    statusline,
};
use regex::Regex;
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

/// Each case gets its own process so home, quota overrides and common hook markers are isolated.
fn isolated(name: &str, body: impl FnOnce(&Path)) {
    if std::env::var("PARITY_CONTEXT_CASE").as_deref() == Ok(name) {
        body(&ctx::home_dir());
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    for (k, _) in std::env::vars_os() {
        let k = k.to_string_lossy();
        if k.starts_with("NOPE_")
            || k.starts_with("T3CODE_")
            || k == "AGENT_STACK_STATE_DIR"
            || k == "XDG_STATE_HOME"
            || k == "XDG_CONFIG_HOME"
            || k == "OPENCODE_DB"
            || k == "OPENCODE_GO_CAP_USD"
            || k == "CLAUDE_CODE_AUTO_COMPACT_WINDOW"
        {
            cmd.env_remove(k.as_ref());
        }
    }
    let out = cmd
        .args(["--exact", name, "--nocapture"])
        .current_dir(dir.path())
        .env("PARITY_CONTEXT_CASE", name)
        .env("HOME", dir.path())
        .env("NOPE_MEMKA_URL", "off")
        .env(
            "NOPE_HEADLESS",
            if name == "tier_and_packet" { "1" } else { "0" },
        )
        .env("MEMNIGHTLY", "1")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
macro_rules! case {
    ($name:ident,|$root:ident| $body:block) => {
        #[test]
        fn $name() {
            isolated(stringify!($name), |$root| $body)
        }
    };
}
fn put(path: impl AsRef<Path>, data: impl AsRef<[u8]>) {
    let p = path.as_ref();
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}
fn context(a: GuardAction) -> String {
    let GuardAction::Context(s) = a else {
        panic!("expected context, got {a:?}")
    };
    s
}
fn deny(a: GuardAction) -> String {
    let GuardAction::Block { reason, .. } = a else {
        panic!("expected deny, got {a:?}")
    };
    reason
}
fn state() -> PathBuf {
    ctx::state_dir()
}
fn logs() -> Vec<Value> {
    fs::read_to_string(state().join("decisions.jsonl"))
        .unwrap_or_default()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}
fn launch(root: &Path, tid: &str) -> Value {
    let repo = root.join("repo");
    fs::create_dir_all(repo.join(".git")).unwrap();
    json!({"cwd":repo,"session_id":"secret-session","agent_type":"coder","tool_use_id":tid,"tool_input":{"subagent_type":"coder","prompt":"private prompt"}})
}
case!(tier_and_packet, |root| {
    // Without policy.json, only generic subagent tier rules apply (no personal model names).
    for (t, m, blocked) in [
        ("coder", "haiku", true),
        ("simple", "claude-haiku-5-5", true),
        ("scout", "haiku", false),
        ("reviewer", "HAIKU", true),
        ("frontend", "opus", false),
        ("Explore", "haiku", false),
        ("fork", "opus", true),
        ("coder", "preview-only-1", false),
    ] {
        assert_eq!(
            check_tier(&json!({"toolInput":{"subagentType":t,"model":m}})).is_block(),
            blocked,
            "{t} {m}"
        )
    }
    // With policy.json disallow_models, banned models are blocked in both Agent and Workflow calls.
    put(
        root.join(".nope/policy.json"),
        r#"{"disallow_models":[{"match":"preview-only"},{"match":"main-reserved"}]}"#,
    );
    assert!(
        check_tier(&json!({"toolInput":{"subagentType":"coder","model":"preview-only-1"}}))
            .is_block()
    );
    assert!(
        check_tier(&json!({"toolInput":{"subagentType":"claude","model":"main-reserved"}}))
            .is_block()
    );
    assert!(
        deny(check_tier(&json!({"tool_input":{"subagent_type":"Plan"}})))
            .contains("model=\"sonnet\"")
    );
    assert_eq!(
        check_tier(&json!({"tool_input":{"subagent_type":"Explore"}})),
        GuardAction::Allow
    );
    assert!(deny(check_tier(&json!({"tool_name":"Workflow","tool_input":{"script":"agent('a',{model:'sonnet'}); agent('b')"}}))).contains("#2"));
    assert!(
        check_tier(
            &json!({"tool_name":"Workflow","tool_input":{"script":"agent('a',{model:'preview-only'})"}})
        )
        .is_block()
    );
    for (role, text, blocked) in [
        ("coder", "change it", true),
        ("frontend", "Do-not-touch: foo", false),
        ("coder", "forbidden files: foo", false),
        ("coder", "nope-ok", false),
        ("reviewer", "change it", false),
    ] {
        assert_eq!(
            check_contract_pre(&json!({"tool_input":{"subagent_type":role,"prompt":text}}))
                .is_block(),
            blocked
        )
    }
    assert!(
        context(check_contract_subagent_start(&json!({}))).starts_with("## Contract\n- Do only")
    );
});
case!(writer_lifecycle, |root| {
    let mut a = launch(root, "A");
    let mut b = launch(root, "B");
    assert_eq!(check_worktree_pre(&a), GuardAction::Allow);
    assert_eq!(check_worktree_pre(&a), GuardAction::Allow);
    let nested = root.join("repo/sub");
    fs::create_dir(&nested).unwrap();
    b["cwd"] = json!(nested);
    assert!(check_worktree_pre(&b).is_block());
    a["agent_id"] = json!("worker");
    worktree_bind(&a);
    let mut wrong = a.clone();
    wrong["session_id"] = json!("other");
    worktree_clear(&wrong);
    assert!(check_worktree_pre(&b).is_block());
    worktree_clear(&a);
    assert_eq!(check_worktree_pre(&b), GuardAction::Allow);
    worktree_failed(&b);
    assert_eq!(ctx::open_state_db().unwrap().stats().unwrap().1, 0);
    let text = serde_json::to_string(&logs()).unwrap();
    for private in ["private prompt", "secret-session", root.to_str().unwrap()] {
        assert!(!text.contains(private))
    }
});
case!(writer_overlaps, |root| {
    let mut a = launch(root, "A");
    let mut b = launch(root, "B");
    b["tool_input"]["prompt"] = json!("nope-ok");
    let c = launch(root, "C");
    for failed in [None, Some("A"), Some("B")] {
        for v in [&a, &b] {
            assert_eq!(check_worktree_pre(v), GuardAction::Allow)
        }
        a["agent_id"] = json!("a");
        b["agent_id"] = json!("b");
        if let Some(f) = failed {
            let (survivor, loser) = if f == "A" { (&b, &a) } else { (&a, &b) };
            worktree_bind(survivor);
            worktree_failed(loser);
            assert!(check_worktree_pre(&c).is_block());
            worktree_clear(survivor);
        } else {
            worktree_bind(&b);
            worktree_clear(&b);
            assert!(check_worktree_pre(&c).is_block());
            worktree_bind(&a);
            worktree_clear(&a);
        }
        assert_eq!(ctx::open_state_db().unwrap().stats().unwrap().1, 0)
    }
});
case!(writer_pruning, |root| {
    let mut a = launch(root, "A");
    a["parent_pid"] = json!(2_147_483_647);
    let mut b = launch(root, "B");
    let c = launch(root, "C");
    assert_eq!(check_worktree_pre(&a), GuardAction::Allow);
    assert_eq!(check_worktree_pre(&b), GuardAction::Allow);
    let db = rusqlite::Connection::open(StateDb::db_path(&state())).unwrap();
    db.execute("UPDATE writers SET updated_at=updated_at-91", [])
        .unwrap();
    assert_eq!(check_worktree_pre(&c), GuardAction::Allow);
    put(
        root.join("log"),
        json!({"message":{"content":[{"type":"tool_result","tool_use_id":"C","is_error":true}]}})
            .to_string(),
    );
    b["transcript_path"] = json!(root.join("log"));
    assert_eq!(check_worktree_pre(&b), GuardAction::Allow);
    assert!(!state().join("writers.json").exists());
});
case!(concurrent_writers, |root| {
    let base = launch(root, "pre");
    let barrier = std::sync::Barrier::new(8);
    let allowed = std::thread::scope(|s| {
        let handles: Vec<_> = (0..8)
            .map(|i| {
                let mut p = base.clone();
                p["tool_use_id"] = json!(i.to_string());
                let barrier = &barrier;
                s.spawn(move || {
                    barrier.wait();
                    check_worktree_pre(&p) == GuardAction::Allow
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| usize::from(h.join().unwrap()))
            .sum::<usize>()
    });
    assert_eq!(allowed, 1);
});
case!(first_prompt_memory_and_nudge, |root| {
    let cwd = root.join(".t3/scratch/work-sample-playback");
    fs::create_dir_all(&cwd).unwrap();
    put(state().join("bm-index.json"),json!([{"path":"decisions/play.md","title":"Sample playback","folder":"decisions","project":"Sample","links":["Film"]},{"path":"reference/film.md","title":"Film","folder":"reference"},{"path":"noise","title":"Other","folder":"reference"}]).to_string());
    let mut p = json!({"conversationId":"new","workspacePaths":[cwd],"lastUserInput":"Verify sample playback. Done when tests pass."});
    let h = context(check_kick(&p));
    assert!(h.contains("decisions/play.md\nreference/film.md"));
    assert!(h.len() <= 188);
    assert!(!h.contains("<nope>"));
    p["lastUserInput"] = json!("make it better");
    assert_eq!(check_kick(&p), GuardAction::Allow);
    put(state().join("bm-index.json"), "{");
    p["conversationId"] = json!("second");
    assert!(context(check_kick(&p)).contains("Done when:"));
    assert_eq!(check_kick(&p), GuardAction::Allow);
    let db = ctx::open_state_db().unwrap();
    assert!(db.get("memhint.second").unwrap().is_some());
    assert!(db.get("kick.second").unwrap().is_some());
});
case!(dump_and_duplicate_corrections, |_root| {
    let dump = (0..45)
        .map(|i| format!("$ npm run build{i}"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        context(check_dump(
            &json!({"message":[{"type":"text","text":dump}]})
        ))
        .contains("Pasted dump")
    );
    for text in [
        "Traceback (most recent call last)",
        "x".repeat(5000).as_str(),
    ] {
        assert_eq!(check_dump(&json!({"prompt":text})), GuardAction::Allow)
    }
    let tail = |t| check_tail(&json!({"session_id":"s","text":t}));
    for s in [
        "still broken",
        "still broken",
        "still broken",
        "new task",
        "still broken",
        "same issue",
    ] {
        assert_eq!(tail(s), GuardAction::Allow)
    }
    assert!(context(tail("nope")).contains("DEBUG TAIL"));
    assert_eq!(tail("again"), GuardAction::Allow);
    assert!(
        ctx::open_state_db()
            .unwrap()
            .get("tailnudge-s")
            .unwrap()
            .is_some()
    )
});
case!(session_state_and_cursor_rules, |root| {
    put(root.join("HANDOFF.md"), "home state");
    assert_eq!(check_brief(&json!({"cwd":root})), GuardAction::Allow);
    let repo = root.join("repo");
    let text = (0..7)
        .map(|i| {
            format!(
                "## Lane {i}\n{}\n- Next action ({i}): Verify lane {i}.",
                "old detail ".repeat(175)
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    put(repo.join("HANDOFF.md"), text);
    put(repo.join("LEDGER.md"), "old\n".repeat(9) + "new");
    let s = context(check_brief(&json!({"cwd":repo})));
    for i in 0..7 {
        assert!(s.contains(&format!("Verify lane {i}.")))
    }
    assert!(s.contains("latest request wins"));
    assert!(s.contains("LEDGER.md (tail)"));
    assert!(s.len() < 2500);
    put(root.join(".cursor/rules/z.mdc"), " Z \n");
    put(root.join(".cursor/rules/a.mdc"), "---\nabc\n---\n A");
    assert_eq!(context(check_cursor_rules(&json!({}))), "A\n\nZ");
    assert_eq!(check_memmap(&json!({})), GuardAction::Allow);
});
case!(compaction_and_resume, |root| {
    let repo = root.join("project");
    put(repo.join("HANDOFF.md"), "canonical");
    let mut p = json!({"cwd":repo,"session_id":"Mine","compact_summary":"<analysis>private</analysis><summary>goal\nNext action: run</summary>"});
    check_handoff_post_compact(&p);
    p["source"] = json!("resume");
    let s = context(check_brief(&p));
    assert!(s.contains("goal\nNext action: run"));
    assert!(!s.contains("private"));
    assert_eq!(
        fs::read_to_string(repo.join("HANDOFF.md")).unwrap(),
        "canonical"
    );
    p["session_id"] = json!("mine");
    assert!(!context(check_brief(&p)).contains("Next action: run"));
    p["session_id"] = json!("Mine");
    p["compact_summary"] = json!("## Next action\n## History\nold");
    check_handoff_post_compact(&p);
    assert!(context(check_brief(&p)).contains("not captured"));
    assert!(context(check_handoff_post_compact(&p)).contains("compacted 3x"));
    p["source"] = json!("compact");
    assert!(context(check_brief(&p)).contains("COMPACTION #3"));
    p["compact_summary"] = json!(" ");
    check_handoff_post_compact(&p);
    assert_eq!(logs().last().unwrap()["outcome"], "skip");
});
fn delegate(driver: &str, model: &str) -> Value {
    json!({"tool_name":"mcp__t3-code__delegate_task","tool_input":{"task":"job","target":{"driverKind":driver,"model":model,"options":{"reasoningEffort":"high"}}}})
}
fn trace_event(driver: &str, at: f64, w: Value) -> Value {
    json!({"event":"provider.usage_limits.trace","properties":{"driver":driver,"checkedAt":at,"windows":w}})
}
fn timestamp() -> f64 {
    chrono::Utc::now().timestamp_millis() as f64 / 1000.
}
case!(trace_cache_precedence_and_expiry, |root| {
    let t = timestamp();
    let trace = root.join(".local/share/harness-trace/t3-events.ndjson");
    put(
        &trace,
        trace_event(
            "antigravity",
            t - 60.,
            json!([{"id":"3p-5h","leftPercent":20,"resetsAt":t+3600.}]),
        )
        .to_string(),
    );
    let cache = state().join("agy-cli-usage.json");
    put(&cache,json!({"parsed":{"accounts":{"antigravity:Signed in":{"provider":"antigravity","active":true,"fetched_at":t-20.,"windows":[{"label":"Claude+GPT 5h","left":1,"resets_at":t+3600.}]}}}}).to_string());
    let p = delegate("antigravity", "claude-opus-5-5");
    assert!(deny(delegate_hook(&p, Harness::Claude)).contains("1% left"));
    assert!(context(session_advisor(&json!({}))).contains("AGY Claude+GPT 5h EXHAUSTED"));
    fs::remove_file(cache).unwrap();
    assert_eq!(delegate_hook(&p, Harness::Agy), GuardAction::Allow);
    let record = logs().pop().unwrap();
    assert_eq!(record["quota"]["windows"]["Claude+GPT 5h"]["left"], 20.0);
    assert_eq!(record["outcome"], "allow");
    put(
        &trace,
        trace_event(
            "opencode",
            t - 12. * 3600.,
            json!([{"id":"go_monthly","usedPercent":100,"resetsAt":t+3600.}]),
        )
        .to_string(),
    );
    let oc = delegate("opencode", "go");
    assert!(deny(delegate_hook(&oc, Harness::Claude)).contains("Go Monthly is exhausted"));
    put(
        &trace,
        trace_event(
            "opencode",
            t - 12. * 3600.,
            json!([{"id":"go_monthly","usedPercent":100,"resetsAt":t-60.}]),
        )
        .to_string(),
    );
    assert_eq!(delegate_hook(&oc, Harness::Claude), GuardAction::Allow)
});
case!(delegate_routing_and_wrapped_arguments, |root| {
    // 1. Without policy.json, personal model routing rules are NOT enforced.
    let mut p = delegate("", "gpt-5");
    assert_eq!(delegate_hook(&p, Harness::Agy), GuardAction::Allow);
    p["tool_input"]["target"]["options"] = json!({});
    assert_eq!(delegate_hook(&p, Harness::Codex), GuardAction::Allow);
    let mut f = delegate("claudeAgent", "preview-only");
    assert_eq!(delegate_hook(&f, Harness::Claude), GuardAction::Allow);

    // 2. Load policy.example.json from the repo to validate its schema and rules end-to-end.
    let example =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("policy.example.json"))
            .unwrap();
    put(root.join(".nope/policy.json"), example);

    let mut p = delegate("", "gpt-5");
    assert!(deny(delegate_hook(&p, Harness::Agy)).contains("never route GPT"));
    assert_eq!(delegate_hook(&p, Harness::Codex), GuardAction::Allow);
    p["tool_input"]["target"]["options"] = json!({});
    let args = p["tool_input"].to_string();
    let outer = json!({"toolCall":{"name":"mcp_t3-code_tool_call","args":{"name":"\"delegate_task\"","arguments":args}}});
    assert!(deny(delegate_hook(&outer, Harness::Codex)).contains("reasoningEffort"));
    p["tool_input"]["target"]["options"] = json!({"reasoningEffort":"low"});
    assert!(deny(delegate_hook(&p, Harness::Codex)).contains("reasoningEffort"));
    p["tool_input"]["target"]["options"] = json!({});
    p["tool_input"]["task"] = json!("nope-ok");
    assert_eq!(delegate_hook(&p, Harness::Agy), GuardAction::Allow);
    assert_eq!(logs().last().unwrap()["quota"]["override"], true);
    assert!(deny(delegate_hook(&f, Harness::Claude)).contains("claude-opus-4-6"));
    f["tool_input"]["target"]["options"] = json!({"effort":"medium"});
    assert!(deny(delegate_hook(&f, Harness::Claude)).contains("claude-opus-4-6"));
    f["tool_input"]["task"] = json!("nope-ok");
    assert_eq!(delegate_hook(&f, Harness::Claude), GuardAction::Allow);
});
case!(cursor_plan_and_pool_routing, |root| {
    let t = timestamp();
    let trace = root.join(".local/share/harness-trace/t3-events.ndjson");
    let cursor = |left| {
        trace_event(
            "cursor",
            t,
            json!([
                {"id":"autoPercentUsed","leftPercent":left,"resetsAt":t+600.},
                {"id":"totalPercentUsed","leftPercent":80,"resetsAt":t+600.},
                {"id":"apiPercentUsed","leftPercent":0,"resetsAt":t+600.}
            ]),
        )
        .to_string()
    };
    put(&trace, cursor(47));

    // Without policy.json: Cursor delegates are NOT restricted to a specific model,
    // while generic pool exhaustion (<=2%) is still enforced!
    assert_eq!(
        delegate_hook(&delegate("cursor", "claude-sonnet-4-6"), Harness::Claude),
        GuardAction::Allow
    );
    let generic_advice = context(session_advisor(&json!({})));
    assert!(generic_advice.contains("cursor 7d 47%"), "{generic_advice}");
    put(&trace, cursor(2));
    assert!(
        deny(delegate_hook(
            &delegate("cursor", "claude-sonnet-4-6"),
            Harness::Codex
        ))
        .contains("exhausted")
    );

    // With policy.json: account_models enforces allowed models on cursor:main.
    put(&trace, cursor(47));
    put(
        root.join(".nope/policy.json"),
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("policy.example.json"))
            .unwrap(),
    );
    let mut call = json!({"tool_name":"mcp__t3-code__delegate_task","tool_input":{
        "task":"review","target":{"providerInstanceId":"cursor","model":"gemini-2.5-pro","options":{"reasoning_effort":"high"}}
    }});
    for h in [
        Harness::Codex,
        Harness::Claude,
        Harness::Agy,
        Harness::Cursor,
    ] {
        assert!(deny(delegate_hook(&call, h)).contains("antigravity"));
        assert!(
            deny(delegate_hook(&delegate("cursor", "claude-sonnet-4-6"), h)).contains("grok-3")
        );
        assert_eq!(
            delegate_hook(&delegate("antigravity", "gemini-2.5-pro"), h),
            GuardAction::Allow
        );
    }
    call["tool_input"]["target"]
        .as_object_mut()
        .unwrap()
        .remove("model");
    assert!(delegate_hook(&call, Harness::Claude).is_block());
    let grok = delegate("cursor", "grok-3");
    assert_eq!(delegate_hook(&grok, Harness::Claude), GuardAction::Allow);
    let advice = context(session_advisor(&json!({})));
    assert!(advice.contains("cursor/grok-3 only 47%"), "{advice}");
    put(&trace, cursor(2));
    assert!(deny(delegate_hook(&grok, Harness::Codex)).contains("exhausted"));
    assert!(is_t3_delegate_tool("t3-code-direct.delegate_task"));
    assert!(!is_t3_delegate_tool("other.delegate_task"));
});
case!(advisor_respects_all_go_windows, |root| {
    let t = timestamp();
    put(
        root.join(".local/share/harness-trace/t3-events.ndjson"),
        trace_event(
            "opencode",
            t,
            json!([{"id":"go_monthly","leftPercent":0,"resetsAt":t+86400.},
               {"id":"go_weekly","leftPercent":100,"resetsAt":t+3600.}]),
        )
        .to_string(),
    );
    let advice = context(session_advisor(&json!({})));
    assert!(advice.contains("OpenCode Go Monthly EXHAUSTED"));
    assert!(!advice.contains("Expiring soon"), "{advice}");
});
case!(cooldown_and_cursor_recovery, |root| {
    let msg = context(trip_hook(
        &json!({"text":"Third-party quota reached. Resets in 3h15m."}),
    ));
    assert!(msg.contains("3h15m"));
    assert!(
        deny(delegate_hook(
            &delegate("antigravity", "claude-opus-5-5"),
            Harness::Agy
        ))
        .contains("Third-party quota reached")
    );
    let mut opus = delegate("cursor", "claude-opus-5-5");
    opus["tool_input"]["target"]["providerInstanceId"] = json!("secondary");
    assert!(
        detect_and_record_quota_trip(
            "Cursor Opus is excluded from your weekly usage",
            None,
            None,
            Some("secondary")
        )
        .is_some()
    );
    assert!(deny(delegate_hook(&opus, Harness::Agy)).contains("entitlement"));
    assert!(delegate_hook(&delegate("cursor", "grok-3"), Harness::Agy) == GuardAction::Allow);
    assert!(
        detect_and_record_quota_trip(
            "Cursor Opus is now included in your weekly usage",
            None,
            None,
            Some("secondary")
        )
        .is_none()
    );
    assert_eq!(delegate_hook(&opus, Harness::Agy), GuardAction::Allow);
    assert!(
        detect_and_record_quota_trip(
            "Review Cursor Opus \x60not included in your weekly usage\x60",
            None,
            None,
            Some("secondary")
        )
        .is_none()
    );
    let db_path = root.join(".t3/userdata/statev2.sqlite");
    fs::create_dir_all(db_path.parent().unwrap()).unwrap();
    let db = rusqlite::Connection::open(db_path).unwrap();
    db.execute_batch("CREATE TABLE orchestration_v2_projection_subagents(driver,provider_instance_id,status,completed_at,payload_json)").unwrap();
    db.execute(
        "INSERT INTO orchestration_v2_projection_subagents VALUES ('cursor','work','failed',?,?)",
        rusqlite::params![
            chrono::Utc::now().to_rfc3339(),
            json!({"model":"claude-opus-5-5","result":"Opus not entitled to use this model"})
                .to_string()
        ],
    )
    .unwrap();
    let mut work = opus.clone();
    work["tool_input"]["target"]["providerInstanceId"] = json!("work");
    assert!(delegate_hook(&work, Harness::Agy).is_block());
    assert_eq!(delegate_hook(&opus, Harness::Agy), GuardAction::Allow)
});
case!(advisor_credits_and_attention, |root| {
    assert_eq!(session_advisor(&json!({})), GuardAction::Allow);
    let t = timestamp();
    put(state().join("quota-cache.json"),json!({"accounts":{"codex:main":{"active":true,"windows":[{"label":"7d","left":49,"resets_at":t+3600.}]},"cursor:main":{"active":true,"error":"login","windows":[{"label":"Monthly","left":61,"resets_at":t+1200.},{"label":"Auto","left":61,"resets_at":t+1200.}]}}}).to_string());
    put(
        root.join(".env.ai"),
        "export ANTHROPIC_API_KEY=private\nGEMINI_API_KEY=x\nOPENAI_API_KEY=\n",
    );
    put(state().join("colab-usage.json"), r#"{"balance":1167.59}"#);
    let s = context(session_advisor(&json!({})));
    assert!(s.starts_with("## Quota advisor\n- Pools: codex 7d 49%"));
    assert!(s.contains("API accounts (Claude, Google)"));
    assert!(!s.contains("private"));
    assert!(!s.contains(" via "));
    assert!(s.contains("Colab 1,168 CU"));
    assert_eq!(s.matches("Expiring soon:").count(), 2);
    assert!(s.contains("cursor:main (login)"));
    put(state().join("cf-gateway-usage.json"),json!({"month":chrono::Utc::now().format("%Y-%m").to_string(),"providers":{"anthropic":12374,"openai":0}}).to_string());
    assert!(
        context(session_advisor(&json!({})))
            .contains("Claude 12,374 reqs, OpenAI 0 reqs, Google cost unknown")
    );
    put(state().join("cf-gateway-usage.json"),json!({"month":chrono::Utc::now().format("%Y-%m").to_string(),"providers":{"anthropic":{"cost":12.40,"cap":150}}}).to_string());
    assert!(context(session_advisor(&json!({}))).contains("Claude $12.40/$150 ($138 left)"));
    let out = Command::new(env!("CARGO_BIN_EXE_nope"))
        .args(["hook", "claude", "session-start"])
        .env("NOPE_AI_CLIENT", "/opt/example/client")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(
        String::from_utf8(out.stdout)
            .unwrap()
            .contains(" via /opt/example/client")
    );
});
case!(
    advisor_conserves_codex_when_claude_and_agy_fuller,
    |_root| {
        let t = timestamp();
        put(
        state().join("quota-cache.json"),
        json!({"accounts":{
            "codex:main":{"active":true,"windows":[{"label":"7d","left":51,"resets_at":t+432000.}]},
            "antigravity:Signed in":{"active":true,"windows":[
                {"label":"Gemini 7d","left":89,"resets_at":t+324000.},
                {"label":"Claude+GPT 7d","left":73,"resets_at":t+576000.}
            ]},
            "claude:main":{"active":true,"windows":[
                {"label":"7d","left":86,"resets_at":t+396000.},
                {"label":"Fable 7d","left":85,"resets_at":t+396000.}
            ]}
        }})
        .to_string(),
    );
        let advice = context(session_advisor(&json!({})));
        assert!(
            advice.contains("Codex 7d 51% left — conserve for visual"),
            "{advice}"
        );
        assert!(
            advice.contains("AGY Gemini 7d 89% left — plenty of headroom"),
            "{advice}"
        );
        assert!(
            advice.contains("Claude 7d 86% left — plenty of headroom"),
            "{advice}"
        );
        put(
            state().join("quota-cache.json"),
            json!({"accounts":{
                "claude:main":{"active":true,"windows":[
                    {"label":"7d","left":21,"resets_at":t+216000.},
                    {"label":"Fable 7d","left":99,"resets_at":t+216000.}
                ]}
            }})
            .to_string(),
        );
        let low_claude = context(session_advisor(&json!({})));
        assert!(low_claude.contains("claude 7d 21%"), "{low_claude}");
        assert!(!low_claude.contains("Fable"), "{low_claude}");
        assert!(
            !low_claude.contains("separate fuller bucket"),
            "{low_claude}"
        );
    }
);
case!(statusline_widths_and_colors, |root| {
    put(
        root.join(".claude/settings.json"),
        r#"{"autoCompactWindow":250000,"modelSettings":{"opus":{"autoCompactWindow":200000}}}"#,
    );
    let mut p = json!({"model":{"display_name":"Opus 5.5","id":"opus"},"effort":{"level":"high"},"workspace":{"current_dir":root},"context_window":{"context_window_size":1000000,"current_usage":{"input_tokens":10000,"cache_creation_input_tokens":10000,"cache_read_input_tokens":30000}},"cost":{"total_duration_ms":3900000},"rate_limits":{"seven_day":{"used_percentage":100}}});
    let ansi = Regex::new(r"\x1b\[[0-9;]*m").unwrap();
    for w in [36, 50, 64, 80, 100, 120, 140] {
        let raw = statusline::render(&p, w);
        let plain = ansi.replace_all(&raw, "");
        assert!(plain.lines().all(|s| s.chars().count() <= w - 4));
        assert!(plain.contains("7d 0% left"));
        assert!(plain.lines().any(|s| s.ends_with("75% to compact")));
        assert!(raw.contains("\x1b[1;31m0%"));
        if w >= 100 {
            assert_eq!(plain.lines().count(), 2);
            assert!(plain.contains("25% used  50k/200k"));
            assert!(plain.contains("1h 05m"));
            assert_eq!(plain.lines().last().unwrap().chars().count(), w - 4);
        }
    }
    p["model"] = json!({"display_name":"Gemini (Medium)","effort":"medium"});
    p["quota"] = json!({"gemini-weekly":{"remaining_fraction":0.94}});
    p["rate_limits"] = Value::Null;
    let raw = statusline::render(&p, 120);
    let plain = ansi.replace_all(&raw, "");
    assert!(plain.contains("5% used"));
    assert!(plain.contains("7d 94% left"));
    assert!(!plain.contains("medium"));
    let blank = statusline::render(&json!({}), 100);
    assert!(blank.contains("Context  —"));
    assert!(blank.contains("7d pending"));
});
case!(statusline_account_cache_match, |root| {
    let t = timestamp();
    let p = json!({"workspace":{"current_dir":root},"rate_limits":{"seven_day":{"used_percentage":35,"resets_at":t+3600.}}});
    let cache = state().join("quota-cache.json");
    let account = json!({"provider":"claude","fetched_at":t,"windows":[{"label":"7d","left":59,"resets_at":t+3600.}]});
    put(
        &cache,
        json!({"accounts":{"secondary":account}}).to_string(),
    );
    assert!(statusline::render(&p, 120).contains("59%"));
    put(
        &cache,
        json!({"accounts":{"main":account,"secondary":account}}).to_string(),
    );
    assert!(statusline::render(&p, 120).contains("65%"));
});
case!(portable_packets, |root| {
    for (agent, rows) in [
        (
            "claude",
            vec![
                json!({"message":{"role":"user","content":"<system-reminder>ignore</system-reminder>Build."}}),
                json!({"message":{"role":"assistant","content":[{"type":"tool_use","name":"Edit","input":{"file_path":"/repo/a"}},{"type":"tool_use","name":"Bash","input":{"command":"cargo test"}},{"type":"text","text":"Verified."}]}}),
            ],
        ),
        (
            "codex",
            vec![
                json!({"payload":{"type":"user_message","message":"Build."}}),
                json!({"payload":{"type":"patch_apply_end","path":"/repo/a"}}),
                json!({"payload":{"type":"function_call","name":"exec_command","arguments":"{\"cmd\":\"cargo test\"}"}}),
                json!({"type":"response_item","payload":{"role":"assistant","content":[{"type":"output_text","text":"Verified."}]}}),
            ],
        ),
        (
            "agy",
            vec![
                json!({"type":"USER_INPUT","content":"<USER_REQUEST>Build.</USER_REQUEST>"}),
                json!({"type":"PLANNER_RESPONSE","tool_calls":[{"name":"edit_file","args":{"Path":"\"/repo/a\""}},{"name":"run_command","args":{"CommandLine":"\"cargo test\""}}],"response":"Verified."}),
            ],
        ),
    ] {
        let path = root.join("sample.jsonl");
        put(
            &path,
            rows.iter()
                .map(Value::to_string)
                .collect::<Vec<_>>()
                .join("\n"),
        );
        let out = root.join(format!("{agent}.md"));
        let args = [
            "--agent",
            agent,
            "--path",
            path.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ]
        .map(str::to_owned);
        assert_eq!(run_handoff_pack_cli(&args), 0);
        let text = fs::read_to_string(out).unwrap();
        for needle in [
            "## Original request\nBuild.",
            "## Files touched (1 total)",
            "/repo/a",
            "cargo test",
            "Verified.",
            "2 of 2",
        ] {
            assert!(text.contains(needle), "{text}")
        }
        assert!(!text.contains("ignore"));
    }
    assert_eq!(run_handoff_pack_cli(&["--self-check".into()]), 0);
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_nope"))
        .arg("statusline")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    cmd.stdin.take().unwrap().write_all(b"{}").unwrap();
    assert!(
        String::from_utf8(cmd.wait_with_output().unwrap().stdout)
            .unwrap()
            .contains("Context")
    );
});

case!(statusline_cli_uses_first_reported_bucket, |_root| {
    let mut command = Command::new(env!("CARGO_BIN_EXE_nope"))
        .arg("statusline")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    command.stdin.take().unwrap().write_all(br#"{"quota":{"z-first":{"remaining_fraction":0.91},"a-second":{"remaining_fraction":0.12}}}"#).unwrap();
    let result = command.wait_with_output().unwrap();
    assert!(result.status.success());
    assert!(String::from_utf8(result.stdout).unwrap().contains("91%"));
});
case!(nightly_spawn_is_detached_and_stale_only, |root| {
    use std::os::unix::fs::PermissionsExt;
    let script = ctx::guard_dir().join("memnightly.py");
    put(
        &script,
        "#!/bin/sh\nprintf x >> \"$HOME/runs\"\nfor i in 1 2 3 4 5; do [ -f \"$HOME/continue\" ] && exit 0; sleep 1; done\n",
    );
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
    let marker = root.join("runs");

    // 1. Unconfigured (NOPE_MEMNIGHTLY_CMD unset): ~/.nope/memnightly.py is NOT auto-spawned.
    let unconfigured = Command::new(env!("CARGO_BIN_EXE_nope"))
        .args(["hook", "cursor", "session-start"])
        .env_remove("MEMNIGHTLY")
        .env_remove("NOPE_MEMNIGHTLY_CMD")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(unconfigured.status.success());
    std::thread::sleep(std::time::Duration::from_millis(60));
    assert!(
        !marker.exists(),
        "memnightly.py should not auto-spawn unconfigured"
    );

    // 2. Configured via ~/.nope/config.env (exercising ctx::env_var for both flags!):
    put(
        root.join(".nope/config.env"),
        format!(
            "NOPE_MEMNIGHTLY_CMD=\"{}\"\nNOPE_MEMORY_HINT=\"Read project notes.\"\n",
            script.display()
        ),
    );
    let invoke = || {
        let out = Command::new(env!("CARGO_BIN_EXE_nope"))
            .args(["hook", "cursor", "session-start"])
            .env_remove("MEMNIGHTLY")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(out.status.success());
        assert!(
            String::from_utf8(out.stdout)
                .unwrap()
                .contains("Read project notes.")
        );
    };
    let began = std::time::Instant::now();
    invoke();
    assert!(began.elapsed() < std::time::Duration::from_secs(2));
    for _ in 0..100 {
        if marker.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10))
    }
    assert_eq!(fs::read(&marker).unwrap(), b"x");
    put(root.join("continue"), "");
    put(state().join("memnightly/stamp"), "");
    invoke();
    put(state().join("memnightly/retry.json"), "{}");
    put(state().join("memnightly/last-try"), "");
    invoke();
    std::thread::sleep(std::time::Duration::from_millis(50));
    assert_eq!(fs::read(marker).unwrap(), b"x");
});
case!(codex_session_tier_and_workflow_file, |root| {
    put(root.join(".codex/config.toml"), "model = 'nano-example'\n");
    let session = json!({"session_id":"test","hook_event_name":"SessionStart"});
    assert!(context(check_tier(&session)).contains("nano-example"));
    assert_eq!(check_tier(&session), GuardAction::Allow);
    put(
        root.join("workflow.js"),
        "await agent('read', {agentType: 'scout'});",
    );
    assert_eq!(
        check_tier(
            &json!({"tool_name":"Workflow","tool_input":{"scriptPath":"~/workflow.js","script":"agent('untrusted')"}})
        ),
        GuardAction::Allow
    )
});
case!(advisory_statusline_and_claude_mirrors, |root| {
    let t = timestamp();
    let reset = chrono::DateTime::from_timestamp(t as i64 + 5432, 0)
        .unwrap()
        .to_rfc3339();
    put(root.join(".gemini/antigravity-cli/statusline-quota.json"),json!({"checkedAt":t,"quota":{"3p-weekly":{"remaining_fraction":0,"reset_in_seconds":5432},"gemini-weekly":{"remaining_fraction":0.31,"reset_time":reset},"gemini-5h":{"remaining_fraction":0,"disabled":true}}}).to_string());
    put(state().join("claude-limits.json"),json!({"updated_at":t,"windows":[{"label":"5h","left":0,"resets_at":reset},{"label":"7d","left":20,"resets_at":reset}]}).to_string());
    let s = context(session_advisor(&json!({})));
    assert!(s.contains("agy Gemini 7d 31%"));
    assert!(s.contains("codex (claudeAgent is also exhausted)"));
    assert!(
        deny(delegate_hook(
            &delegate("antigravity", "claude-opus-5-5"),
            Harness::Claude
        ))
        .contains("claudeAgent is also exhausted")
    );
});
case!(sqlite_opencode_fallback_and_disabled_quota, |root| {
    let path = root.join(".local/share/opencode/opencode.db");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let db = rusqlite::Connection::open(path).unwrap();
    db.execute_batch("CREATE TABLE message(data,time_created)")
        .unwrap();
    for (role, prov, cost) in [
        ("assistant", "opencode-go", 12.5),
        ("user", "opencode-go", 61.),
        ("assistant", "other", 22.),
    ] {
        db.execute(
            "INSERT INTO message VALUES (?,?)",
            rusqlite::params![
                json!({"role":role,"providerID":prov,"cost":cost}).to_string(),
                chrono::Utc::now().timestamp_millis()
            ],
        )
        .unwrap();
    }
    assert!(context(session_advisor(&json!({}))).contains("OpenCode Go $12/$100 used"));
    let out = Command::new(env!("CARGO_BIN_EXE_nope"))
        .args(["hook", "claude", "session-start"])
        .env("NOPE_QUOTA_DISABLE", "1")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(
        !String::from_utf8(out.stdout)
            .unwrap()
            .contains("Quota advisor")
    );
});
case!(openrouter_gateway_not_blocked_by_opencode_go, |root| {
    let t = timestamp();
    let trace = root.join(".local/share/harness-trace/t3-events.ndjson");
    put(
        &trace,
        trace_event(
            "opencode",
            t - 60.,
            json!([{"id":"go_monthly","usedPercent":100,"resetsAt":t+3600.}]),
        )
        .to_string(),
    );
    let go_call = json!({
        "tool_name": "mcp__t3-code__delegate_task",
        "tool_input": {
            "task": "scout",
            "target": {"providerInstanceId": "opencode", "driverKind": "opencode", "model": "opencode-go/beam-contributor"}
        }
    });
    assert!(delegate_hook(&go_call, Harness::Claude).is_block());
    let or_call = json!({
        "tool_name": "mcp__t3-code__delegate_task",
        "tool_input": {
            "task": "scout",
            "target": {"providerInstanceId": "openrouterGateway", "driverKind": "opencode", "model": "openrouter-gw/deepseek/deepseek-v4-pro-0813"}
        }
    });
    assert_eq!(delegate_hook(&or_call, Harness::Claude), GuardAction::Allow);
});

case!(scheduled_prompts_skip_translator, |_root| {
    use std::net::TcpListener;
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    server.set_nonblocking(true).unwrap();
    unsafe {
        std::env::set_var(
            "NOPE_TRANSLATOR_ADDR",
            server.local_addr().unwrap().to_string(),
        )
    };
    for text in [
        " [T3 Code: scheduled task] run checks",
        "[T3 Code: scheduled] <user_request>run checks</user_request>",
    ] {
        assert_eq!(
            check_translate(&json!({"prompt":text}), Harness::Codex),
            GuardAction::Allow
        );
        assert_eq!(
            server.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
});

case!(personal_guard_settings_load_from_config_env, |root| {
    assert!(ctx::env_var("NOPE_DESIGN_REQUIRED_TERMS").is_err());
    fs::create_dir_all(root.join(".nope")).unwrap();
    fs::write(
        root.join(".nope/config.env"),
        "# personal guards\nexport NOPE_DESIGN_REQUIRED_TERMS=\"/design,figma\"\nNOPE_AI_CLIENT=ai.py\n",
    )
    .unwrap();
    assert_eq!(
        ctx::env_var("NOPE_DESIGN_REQUIRED_TERMS").as_deref(),
        Ok("/design,figma")
    );
    assert_eq!(ctx::env_var("NOPE_AI_CLIENT").as_deref(), Ok("ai.py"));
    assert!(ctx::env_var("NOPE_ALT_GIT_EMAIL").is_err());
});

case!(memka_hint_endpoint_and_bm_index_fallback, |root| {
    use std::io::Read;
    use std::net::TcpListener;

    let cwd = root.join("projects/sample");
    fs::create_dir_all(&cwd).unwrap();

    // 1. Neither memka running nor bm-index.json present -> silent no-op.
    let closed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);
    unsafe {
        std::env::set_var("NOPE_MEMKA_URL", format!("http://{closed_addr}/hint"));
    }
    assert_eq!(memory_hints("Check sample playback", &cwd), None);

    // 2. When HTTP fails/unreachable AND bm-index.json exists -> falls back to bm-index.json.
    put(
        state().join("bm-index.json"),
        json!([{"path":"decisions/fallback.md","title":"Sample playback","folder":"decisions","project":"sample"}]).to_string(),
    );
    let fb = memory_hints("Check sample playback", &cwd).unwrap();
    assert!(fb.contains("decisions/fallback.md"), "{fb}");

    // 3. When memka POST /hint responds 200 with non-empty hints -> uses memka and ignores bm-index.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let cwd_str = cwd.to_string_lossy().into_owned();
    let server = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut buf = [0u8; 2048];
        let n = sock.read(&mut buf).unwrap();
        let req = String::from_utf8_lossy(&buf[..n]).into_owned();
        assert!(req.starts_with("POST /hint HTTP/1.1\r\n"), "{req}");
        let (_, body) = req.split_once("\r\n\r\n").unwrap();
        let payload: Value = serde_json::from_str(body).unwrap();
        assert_eq!(payload["prompt"], "Check sample playback");
        assert_eq!(payload["cwd"], cwd_str);
        assert_eq!(payload["budget_bytes"], 188);
        let resp = r#"{"hints":"projects/memka-hit.md"}"#;
        let http = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            resp.len(),
            resp
        );
        sock.write_all(http.as_bytes()).unwrap();
    });
    unsafe {
        std::env::set_var("NOPE_MEMKA_URL", format!("http://{addr}/hint"));
    }
    let got = memory_hints("Check sample playback", &cwd).unwrap();
    server.join().unwrap();
    assert_eq!(
        got,
        "<memory-hints>\nprojects/memka-hit.md\n</memory-hints>"
    );

    // 4. NOPE_MEMORY_HINT=0 via config.env disables memory_hints and emits no literal "0" at session start.
    unsafe { std::env::remove_var("NOPE_MEMORY_HINT") };
    put(root.join(".nope/config.env"), "NOPE_MEMORY_HINT=0\n");
    assert_eq!(memory_hints("Check sample playback", &cwd), None);
    assert_eq!(check_memmap(&json!({"cwd":cwd})), GuardAction::Allow);

    // 5. Translator skips HTTP when config.json has "mode": "off" or NOPE_NO_TRANSLATE=1 in config.env.
    let tr_server = TcpListener::bind("127.0.0.1:0").unwrap();
    tr_server.set_nonblocking(true).unwrap();
    put(
        root.join(".nope/config.env"),
        format!("NOPE_TRANSLATOR_ADDR={}\n", tr_server.local_addr().unwrap()),
    );
    put(
        root.join(".nope/translator/config.json"),
        r#"{"mode":"off"}"#,
    );
    assert_eq!(
        check_translate(&json!({"prompt":"hello world"}), Harness::Claude),
        GuardAction::Allow
    );
    assert_eq!(
        tr_server.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    put(
        root.join(".nope/translator/config.json"),
        r#"{"mode":"auto"}"#,
    );
    put(
        root.join(".nope/config.env"),
        format!(
            "NOPE_TRANSLATOR_ADDR={}\nNOPE_NO_TRANSLATE=1\n",
            tr_server.local_addr().unwrap()
        ),
    );
    assert_eq!(
        check_translate(&json!({"prompt":"hello world"}), Harness::Claude),
        GuardAction::Allow
    );
    assert_eq!(
        tr_server.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
});

case!(agent_stack_exchange_paths_and_agy_context_json, |root| {
    let t = timestamp();
    let stack = root.join(".local/state/agent-stack");
    fs::create_dir_all(&stack).unwrap();

    // Legacy state files have different values from agent-stack/ so precedence is observable.
    put(
        state().join("quota-cache.json"),
        json!({"accounts":{"codex:main":{"active":true,"fetched_at":t,"windows":[{"label":"7d","left":11,"resets_at":t+3600.}]}}}).to_string(),
    );
    put(
        stack.join("quota.json"),
        json!({"accounts":{"codex:main":{"active":true,"fetched_at":t,"windows":[{"label":"7d","left":83,"resets_at":t+3600.}]}}}).to_string(),
    );
    put(
        state().join("claude-limits.json"),
        json!({"updated_at":t,"windows":[{"label":"7d","left":15,"resets_at":t+3600.}]})
            .to_string(),
    );
    put(
        stack.join("claude-limits.json"),
        json!({"updated_at":t,"windows":[{"label":"7d","left":77,"resets_at":t+3600.}]})
            .to_string(),
    );
    put(
        root.join(".local/share/harness-trace/t3-events.ndjson"),
        trace_event(
            "opencode",
            t,
            json!([{"id":"go_weekly","leftPercent":19,"resetsAt":t+3600.}]),
        )
        .to_string(),
    );
    put(
        root.join(".local/share/traka/t3-events.ndjson"),
        trace_event(
            "opencode",
            t,
            json!([{"id":"go_weekly","leftPercent":42,"resetsAt":t+3600.}]),
        )
        .to_string(),
    );
    put(
        stack.join("events.ndjson"),
        trace_event(
            "opencode",
            t,
            json!([{"id":"go_weekly","leftPercent":91,"resetsAt":t+3600.}]),
        )
        .to_string(),
    );

    let advice = context(session_advisor(&json!({})));
    assert!(advice.contains("codex 7d 83%"), "{advice}");
    assert!(advice.contains("claude 7d 77%"), "{advice}");
    assert!(advice.contains("opencode-go 7d 91%"), "{advice}");

    // Removing agent-stack/events.ndjson falls back to traka/t3-events.ndjson before harness-trace.
    fs::remove_file(stack.join("events.ndjson")).unwrap();
    let advice2 = context(session_advisor(&json!({})));
    assert!(advice2.contains("opencode-go 7d 42%"), "{advice2}");

    // Explicit env overrides win over agent-stack/.
    let custom_quota = root.join("custom-quota.json");
    put(
        &custom_quota,
        json!({"accounts":{"codex:main":{"active":true,"fetched_at":t,"windows":[{"label":"7d","left":64,"resets_at":t+3600.}]}}}).to_string(),
    );
    unsafe { std::env::set_var("NOPE_QUOTA_CACHE", &custom_quota) };
    let advice3 = context(session_advisor(&json!({})));
    assert!(advice3.contains("codex 7d 64%"), "{advice3}");

    // AGY context_hint reads agent-stack/context.json FIRST without needing trace.db.
    put(
        stack.join("context.json"),
        json!({"sessions":{"agy:conv-stack":{"prompt_tok_est":345000}}}).to_string(),
    );
    let mut child = Command::new(env!("CARGO_BIN_EXE_nope"))
        .args(["hook", "agy", "pre-invocation"])
        .env("HOME", root)
        .env("NOPE_HEADLESS", "0")
        .env("NOPE_MEMKA_URL", "off")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(
            json!({"conversationId":"conv-stack","invocationNum":1,"lastUserInput":"Continue. Done when tests pass."})
                .to_string()
                .as_bytes(),
        )
        .unwrap();
    let out: Value = serde_json::from_slice(&child.wait_with_output().unwrap().stdout).unwrap();
    let msg = out
        .pointer("/injectSteps/0/systemMessage/systemMessage")
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(msg.contains("Last indexed context ~345k."), "{out}");
});

case!(
    statusline_plugin_fragments_sorting_timeout_and_opt_out,
    |root| {
        use std::os::unix::fs::PermissionsExt;
        let dir = root.join(".config/agent-stack/statusline.d");
        fs::create_dir_all(&dir).unwrap();

        // 1. Sorted order: 10-exec runs before 20-text; .hidden is ignored; 30-slow times out at 50ms.
        let exec_badge = dir.join("10-exec.sh");
        put(
            &exec_badge,
            "#!/bin/sh\nprintf 'memka:ok\\nignored-second-line\\n'\n",
        );
        fs::set_permissions(&exec_badge, fs::Permissions::from_mode(0o755)).unwrap();
        // Warm macOS amfid first-exec inode hash cache so the 50ms plugin budget measures runtime, not Gatekeeper first-seen scan.
        let _ = Command::new(&exec_badge).output();

        put(
            dir.join("20-long.txt"),
            "badge-with-more-than-forty-characters-0123456789abcdef\n",
        );
        put(dir.join(".hidden"), "should-not-appear\n");

        let slow_badge = dir.join("30-slow.sh");
        put(&slow_badge, "#!/bin/sh\nsleep 2\nprintf 'too-slow'\n");
        fs::set_permissions(&slow_badge, fs::Permissions::from_mode(0o755)).unwrap();

        let start = std::time::Instant::now();
        let rendered = statusline::render(&json!({"workspace":{"current_dir":root}}), 120);
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_millis(800),
            "slow plugin was not timed out at 50ms: {elapsed:?}"
        );
        let ansi = Regex::new(r"\x1b\[[0-9;]*m").unwrap();
        let plain = ansi.replace_all(&rendered, "");
        let pos_exec = plain.find("memka:ok").expect("missing executable badge");
        let pos_long = plain
            .find("badge-with-more-than-forty-characters-0…")
            .unwrap_or_else(|| panic!("missing clipped text badge in: {plain}"));
        assert!(pos_exec < pos_long, "badges not sorted: {plain}");
        assert!(!plain.contains("0123456789abcdef"), "{plain}");
        assert!(!plain.contains("should-not-appear"), "{plain}");
        assert!(!plain.contains("too-slow"), "{plain}");

        // 2. NOPE_STATUSLINE_NO_PLUGINS=1 via config.env skips statusline.d plugins.
        put(
            root.join(".nope/config.env"),
            "NOPE_STATUSLINE_NO_PLUGINS=1\n",
        );
        let plain_off = ansi
            .replace_all(
                &statusline::render(&json!({"workspace":{"current_dir":root}}), 120),
                "",
            )
            .into_owned();
        assert!(!plain_off.contains("memka:ok"), "{plain_off}");
        assert!(!plain_off.contains("badge-with-more"), "{plain_off}");
    }
);
