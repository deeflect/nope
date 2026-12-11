use crate::core::event::{GuardAction, Harness, HookEvent};
use crate::guards::{gitguard, quota, safebash};
use serde_json::Value;

pub(super) fn pre(p: &Value) -> GuardAction {
    gitguard::baseline(p);
    let action = safebash::check(p);
    if action != GuardAction::Allow {
        return action;
    }
    let name = p["tool_name"].as_str().unwrap_or("");
    if let Some((server, tool)) = name.rsplit_once("__")
        && matches!(
            server,
            "mcp__t3-code" | "mcp__t3_code" | "mcp__t3-code_direct" | "mcp__t3_code_direct"
        )
        && matches!(tool, "delegate_task" | "tool_call")
    {
        return quota::delegate_hook(p, Harness::Codex);
    }
    GuardAction::Allow
}

pub fn run(event: HookEvent, _extra_args: &[String]) -> u8 {
    super::claude::run_native(Harness::Codex, event)
}
