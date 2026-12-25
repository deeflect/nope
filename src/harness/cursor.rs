use super::claude::{checked_input, chunks, raw_input, truthy};
use crate::core::event::{GuardAction, Harness, HookEvent};
use crate::guards::{bigread, gitguard, quota, safebash, session, verify};
use serde_json::{Value, json};

fn permission(action: GuardAction) -> Value {
    match action {
        GuardAction::Block {
            reason,
            user_message,
        } => json!({"permission":"deny",
            "agent_message":reason,"user_message":user_message.as_deref().unwrap_or("nope blocked a tool call")}),
        _ => json!({"permission":"allow"}),
    }
}

fn dispatch(ev: HookEvent, mut p: Value) -> Value {
    if ev == HookEvent::BeforeShell {
        p["tool_input"] = json!({"command":p["command"],"workdir":p["cwd"]});
        p["tool_name"] = json!("Bash");
    } else if let Some(ti) = p["tool_input"].as_object_mut()
        && !ti.contains_key("workdir")
        && let Some(wd) = ti.get("working_directory").cloned()
    {
        ti.insert("workdir".into(), wd);
    }
    match ev {
        HookEvent::SessionStart => {
            gitguard::baseline(&p);
            let context = chunks([
                session::check_cursor_rules(&p),
                session::check_brief(&p),
                session::check_memmap(&p),
                quota::session_advisor(&p),
            ]);
            if !context.is_empty() {
                return json!({"additional_context":context});
            }
        }
        HookEvent::BeforeShell => {
            gitguard::baseline(&p);
            return permission(safebash::check(&p));
        }
        HookEvent::PreToolUse => {
            let name = p["tool_name"].as_str().unwrap_or("");
            if matches!(name, "Read" | "ReadFile") {
                return permission(bigread::check(&p));
            }
            gitguard::baseline(&p);
            let action = match name {
                "Shell" if p["tool_input"]["command"].is_string() => {
                    p["tool_name"] = json!("Bash");
                    safebash::check(&p)
                }
                "Write" | "Edit" | "MultiEdit" | "NotebookEdit" | "ApplyPatch" => {
                    gitguard::check(&p)
                }
                n if quota::is_t3_delegate_tool(n) => quota::delegate_hook(&p, Harness::Cursor),
                _ => GuardAction::Allow,
            };
            return permission(action);
        }
        HookEvent::PostToolUse if p["tool_name"] == "Shell" => {
            let ti = &p["tool_input"];
            if !truthy(&ti["is_background"])
                && !truthy(&ti["run_in_background"])
                && let Some(result) = p["tool_output"]
                    .as_str()
                    .and_then(|s| serde_json::from_str::<Value>(s).ok())
                && result["exitCode"].is_i64()
            {
                p["tool_response"] = result;
                verify::post_tool(&p, Harness::Cursor);
            }
        }
        HookEvent::Stop if p["status"].is_null() || p["status"] == "completed" => {
            if let GuardAction::Block { reason, .. } = verify::check_stop(&p) {
                return json!({"followup_message":reason});
            }
        }
        _ => {}
    }
    json!({})
}

pub fn run(ev: HookEvent, _extra_args: &[String]) -> u8 {
    let out = match checked_input(Harness::Cursor, ev, &raw_input(ev)) {
        Ok((p, _)) => std::panic::catch_unwind(|| dispatch(ev, p)).unwrap_or_else(|_| {
            if matches!(ev, HookEvent::BeforeShell | HookEvent::PreToolUse) {
                json!({"permission":"allow"})
            } else {
                json!({})
            }
        }),
        Err(reason) => json!({"permission":"deny","user_message":reason,"agent_message":reason}),
    };
    println!("{out}");
    0
}
