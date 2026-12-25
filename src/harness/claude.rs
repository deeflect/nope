use crate::core::event::{GuardAction, Harness, HookEvent};
use crate::guards::{
    bigread, gitguard, post, privacy, prompt, quota, safebash, session, subagent, verify,
};
use privacy::PrivacyOutcome;
use serde_json::{Value, json};
use std::io::{self, IsTerminal, Read};

pub(super) fn raw_input(ev: HookEvent) -> String {
    let mut raw = String::new();
    let cap = if ev == HookEvent::PreToolUse {
        4_000_001
    } else {
        u64::MAX
    };
    if !io::stdin().is_terminal() && io::stdin().take(cap).read_to_string(&mut raw).is_err() {
        raw.clear();
    }
    raw
}

// All PreToolUse entry points pass the original bytes through privacy before dispatch.
pub(super) fn checked_input(
    h: Harness,
    ev: HookEvent,
    raw: &str,
) -> Result<(Value, Option<Value>), String> {
    // Cursor's beforeShellExecution carries the command outside tool_input; check it as a Shell call.
    // Unparseable input becomes an empty payload, which privacy denies as malformed.
    let shell = (ev == HookEvent::BeforeShell).then(|| {
        serde_json::from_str::<Value>(raw).map_or_else(
            |_| String::new(),
            |v| json!({"tool_name":"Shell","tool_input":{"command":v["command"]}}).to_string(),
        )
    });
    let rewrite = if matches!(ev, HookEvent::PreToolUse | HookEvent::BeforeShell) {
        let raw = shell.as_deref().unwrap_or(raw);
        match std::panic::catch_unwind(|| privacy::check_pre_tool(h, raw)) {
            Ok(PrivacyOutcome::Allow) => None,
            Ok(PrivacyOutcome::Deny { reason }) => return Err(reason),
            Ok(PrivacyOutcome::Rewrite {
                updated_input,
                reason,
            }) => {
                if !matches!(h, Harness::Claude | Harness::Codex) {
                    return Err(reason);
                }
                Some(updated_input)
            }
            Err(_) => return Err("Privacy guard: malformed input or config".into()),
        }
    } else {
        None
    };
    let mut p = match serde_json::from_str(raw) {
        Ok(v @ Value::Object(_)) => v,
        _ if ev == HookEvent::PreToolUse => return Err("Privacy guard: malformed input".into()),
        _ => json!({}),
    };
    if let Some(input) = &rewrite {
        p["tool_input"] = input.clone();
    }
    Ok((p, rewrite))
}

pub(super) fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(v) => *v,
        Value::Number(n) => n.as_f64() != Some(0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

pub(super) fn chunks(actions: impl IntoIterator<Item = GuardAction>) -> String {
    actions
        .into_iter()
        .filter_map(|a| match a {
            GuardAction::Context(s) if !s.is_empty() => Some(s),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n\n")
}

pub(super) fn session_start(h: Harness, p: &Value) -> GuardAction {
    gitguard::baseline(p);
    let mut actions = vec![
        session::check_brief(p),
        session::check_memmap(p),
        quota::session_advisor(p),
    ];
    if h == Harness::Codex {
        let mut codex_p = p.clone();
        if codex_p
            .get("hook_event_name")
            .and_then(Value::as_str)
            .is_none()
        {
            codex_p["hook_event_name"] = json!("SessionStart");
        }
        actions.push(subagent::check_tier(&codex_p));
    }
    GuardAction::Context(chunks(actions))
}

fn json_deny(reason: &str) -> u8 {
    println!(
        "{}",
        json!({"hookSpecificOutput":{"hookEventName":"PreToolUse",
        "permissionDecision":"deny","permissionDecisionReason":reason}})
    );
    0
}

fn pre_claude(p: &Value) -> Result<GuardAction, String> {
    Ok(match p["tool_name"].as_str().unwrap_or("") {
        "Bash" => {
            gitguard::baseline(p);
            safebash::check(p)
        }
        "Edit" | "Write" | "MultiEdit" | "NotebookEdit" => {
            gitguard::baseline(p);
            gitguard::check(p)
        }
        "Read" => bigread::check(p),
        "Agent" => {
            let tier = subagent::check_tier(p);
            if tier != GuardAction::Allow {
                if let GuardAction::Block { reason, .. } = &tier
                    && reason.starts_with("nope: generic subagent needs an explicit model")
                {
                    return Err(reason.clone());
                }
                return Ok(tier);
            }
            let contract = subagent::check_contract_pre(p);
            match contract {
                GuardAction::Block { reason, .. } => return Err(reason),
                GuardAction::Allow => {}
                other => return Ok(other),
            }
            subagent::check_worktree_pre(p)
        }
        "Workflow" => subagent::check_tier(p),
        name if quota::is_t3_delegate_tool(name) => quota::delegate_hook(p, Harness::Claude),
        _ => GuardAction::Allow,
    })
}

pub(super) fn run_native(h: Harness, ev: HookEvent) -> u8 {
    let (p, rewrite) = match checked_input(h, ev, &raw_input(ev)) {
        Ok(input) => input,
        Err(reason) => return json_deny(&reason),
    };
    let action = match ev {
        HookEvent::SessionStart => session_start(h, &p),
        HookEvent::UserPromptSubmit => {
            let mut actions = Vec::new();
            if h == Harness::Claude {
                actions.push(prompt::check_kick(&p));
            }
            actions.extend([
                prompt::check_dump(&p),
                prompt::check_tail(&p),
                prompt::check_translate(&p, h),
            ]);
            if h == Harness::Claude {
                actions.push(quota::trip_hook(&p));
            }
            GuardAction::Context(chunks(actions))
        }
        HookEvent::PreToolUse if h == Harness::Codex => super::codex::pre(&p),
        HookEvent::PreToolUse => match pre_claude(&p) {
            Ok(action) => action,
            Err(reason) => return json_deny(&reason),
        },
        HookEvent::PostToolUse => {
            verify::post_tool(&p, h);
            post::check(&p, h, false)
        }
        HookEvent::PostToolUseFailure if h == Harness::Claude => {
            verify::post_tool(&p, h);
            if p["tool_name"] == "Agent" {
                subagent::worktree_failed(&p);
            }
            post::check(&p, h, true)
        }
        HookEvent::PermissionDenied if h == Harness::Claude && p["tool_name"] == "Agent" => {
            subagent::worktree_failed(&p);
            GuardAction::Allow
        }
        HookEvent::SubagentStart if h == Harness::Claude => {
            let action = subagent::check_contract_subagent_start(&p);
            subagent::worktree_bind(&p);
            action
        }
        HookEvent::SubagentStop if h == Harness::Claude => {
            subagent::worktree_clear(&p);
            GuardAction::Allow
        }
        HookEvent::PostCompact if h == Harness::Claude => session::check_handoff_post_compact(&p),
        HookEvent::Stop => verify::check_stop(&p),
        _ => GuardAction::Allow,
    };
    let (updated, context) = match action {
        GuardAction::Block { reason, .. } => {
            eprintln!("{reason}");
            return 2;
        }
        GuardAction::ModifyInput {
            updated_input,
            context,
        } => (Some(updated_input), context),
        GuardAction::Context(s) => (rewrite, Some(s)),
        GuardAction::Allow => (rewrite, None),
    };
    let context = context.filter(|s| !s.is_empty());
    if updated.is_none() && context.is_none() {
        return 0;
    }
    if ev == HookEvent::PostCompact {
        if let Some(message) = context {
            println!("{message}");
        }
    } else if ev == HookEvent::Stop {
        if let Some(message) = context {
            println!("{}", json!({"systemMessage":message}));
        }
    } else {
        let mut out = json!({"hookEventName":format!("{ev:?}")});
        if let Some(value) = updated {
            if h == Harness::Codex {
                out["permissionDecision"] = json!("allow");
            }
            out["updatedInput"] = value;
        }
        if let Some(s) = context {
            out["additionalContext"] = json!(s);
        }
        println!("{}", json!({"hookSpecificOutput":out}));
    }
    0
}

pub fn run(event: HookEvent, _extra_args: &[String]) -> u8 {
    run_native(Harness::Claude, event)
}
