use crate::core::event::{GuardAction, Harness, HookEvent};
use crate::guards::{gitguard, quota, safebash, verify};
use serde_json::Value;

pub(super) fn pre(p: &Value) -> GuardAction {
    gitguard::baseline(p);
    let action = safebash::check(p);
    if action != GuardAction::Allow {
        return action;
    }
    let name = p["tool_name"].as_str().unwrap_or("");
    if matches!(name, "Bash" | "exec_command" | "functions.exec_command")
        && let Some(action) = verify::codex_runner(p)
    {
        return action;
    }
    if quota::is_t3_delegate_tool(name) {
        return quota::delegate_hook(p, Harness::Codex);
    }
    GuardAction::Allow
}

pub fn run(event: HookEvent, _extra_args: &[String]) -> u8 {
    super::claude::run_native(Harness::Codex, event)
}
