use super::bigread::{input, truth};
use crate::core::{
    ctx,
    event::{GuardAction, Harness},
};
use serde_json::{Value, json};
use std::path::Path;

const STREAK_TTL_SECS: i64 = 3600;
const FAIL_THRESHOLD: u64 = 3;
const EDIT_THRESHOLD: u64 = 6;

fn output_limit() -> usize {
    crate::core::ctx::env_var("NOPE_OUTPUT_LIMIT")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(100_000)
}

fn response_bytes(p: &Value) -> usize {
    for k in ["tool_response", "toolResponse", "result", "tool_output"] {
        if let Some(v) = p.get(k)
            && !v.is_null()
        {
            return match v {
                Value::String(s) => s.len(),
                other => serde_json::to_string(other).map_or(0, |s| s.len()),
            };
        }
    }
    0
}

fn is_large_output_tool(p: &Value, name: &str) -> bool {
    if matches!(
        name,
        "Bash"
            | "Shell"
            | "exec_command"
            | "functions.exec_command"
            | "run_command"
            | "preview_snapshot"
            | "mcp__t3-code__preview_snapshot"
            | "mcp_t3-code_preview_snapshot"
    ) {
        return true;
    }
    if name == "call_mcp_tool" {
        let ti = input(p);
        let tool = ti["ToolName"].as_str().unwrap_or("");
        return tool == "preview_snapshot"
            || (tool == "tool_call" && ti["Arguments"]["name"].as_str() == Some("preview_snapshot"));
    }
    false
}

fn is_edit_tool(name: &str) -> bool {
    matches!(
        name,
        "Edit"
            | "Write"
            | "MultiEdit"
            | "NotebookEdit"
            | "apply_patch"
            | "edit_file"
            | "write_file"
            | "write_to_file"
            | "replace_file_content"
            | "multi_replace_file_content"
    )
}

fn target_key(p: &Value, name: &str) -> Option<String> {
    let ti = input(p);
    for k in [
        "file_path",
        "filePath",
        "path",
        "Path",
        "TargetFile",
        "notebook_path",
    ] {
        if let Some(s) = ti[k].as_str().filter(|s| !s.trim().is_empty()) {
            return Some(s.trim().to_owned());
        }
    }
    for k in ["command", "CommandLine", "cmd"] {
        if let Some(s) = ti[k].as_str().filter(|s| !s.trim().is_empty()) {
            return Some(format!("{name}:{}", s.trim()));
        }
    }
    None
}

fn failed(p: &Value, explicit_failure: bool) -> bool {
    if explicit_failure || truth(&p["error"]) {
        return true;
    }
    for k in ["tool_response", "toolResponse", "result"] {
        let r = &p[k];
        if r.is_object() {
            if ["is_error", "isError", "interrupted"]
                .iter()
                .any(|f| truth(&r[f]))
            {
                return true;
            }
            for ek in ["exit_code", "exitCode", "exit_status", "exitStatus"] {
                if let Some(code) = r.get(ek).and_then(Value::as_i64)
                    && code != 0
                {
                    return true;
                }
            }
        }
    }
    false
}

pub fn clear_edit_streak(p: &Value) {
    let sid = ctx::session_id(p);
    if sid == "unknown" {
        return;
    }
    if let Some(db) = ctx::open_state_db() {
        let _ = db.delete(&format!("edit-streak.{}", &ctx::sha256_hex(&sid)[..16]));
    }
}

pub fn check(p: &Value, h: Harness, explicit_failure: bool) -> GuardAction {
    let name = p["tool_name"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or_else(|| p["toolCall"]["name"].as_str())
        .unwrap_or("");
    if name.is_empty() {
        return GuardAction::Allow;
    }
    let mut notes = Vec::new();

    // 1. Large shell/snapshot output nudge
    let limit = output_limit();
    if is_large_output_tool(p, name) && limit > 0 {
        let bytes = response_bytes(p);
        if bytes > limit {
            ctx::log_decision(
                "post",
                "nudge",
                "large-output",
                Some(p),
                Some(h.as_str()),
                None,
            );
            notes.push(format!(
                "<nope>Large {name} output (~{}KB) — filter with head/rg/--delta so context stays lean.</nope>",
                bytes / 1000
            ));
        }
    }

    // 2. Doom-loop circuit breaker (failure streaks + repetitive single-file edits)
    let sid = ctx::session_id(p);
    if sid != "unknown"
        && let Some(db) = ctx::open_state_db()
    {
        let sid_hash = &ctx::sha256_hex(&sid)[..16];
        let is_fail = failed(p, explicit_failure);
        if let Some(target) = target_key(p, name) {
            let t_hash = &ctx::sha256_hex(&target)[..16];
            let fail_key = format!("fail-streak.{sid_hash}.{t_hash}");
            if is_fail {
                let next = db
                    .get(&fail_key)
                    .ok()
                    .flatten()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0)
                    + 1;
                let _ = db.set(&fail_key, &next.to_string(), STREAK_TTL_SECS);
                if next >= FAIL_THRESHOLD && next % FAIL_THRESHOLD == 0 {
                    ctx::log_decision(
                        "loopguard",
                        "nudge",
                        "fail-streak",
                        Some(p),
                        Some(h.as_str()),
                        None,
                    );
                    notes.push(format!(
                        "<nope>Loop check: same {name} call failed {next}× in a row — stop retrying, re-read the error and diagnose root cause.</nope>"
                    ));
                }
            } else {
                let _ = db.delete(&fail_key);
            }

            if !is_fail && is_edit_tool(name) {
                let edit_key = format!("edit-streak.{sid_hash}");
                let (prev_target, prev_count) = db
                    .get(&edit_key)
                    .ok()
                    .flatten()
                    .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                    .map(|v| {
                        (
                            v["target"].as_str().unwrap_or("").to_owned(),
                            v["count"].as_u64().unwrap_or(0),
                        )
                    })
                    .unwrap_or_default();
                let count = if prev_target == target {
                    prev_count + 1
                } else {
                    1
                };
                let _ = db.set(
                    &edit_key,
                    &json!({"target": target, "count": count}).to_string(),
                    STREAK_TTL_SECS,
                );
                if count >= EDIT_THRESHOLD && count % EDIT_THRESHOLD == 0 {
                    let base = Path::new(&target)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or(&target);
                    ctx::log_decision(
                        "loopguard",
                        "nudge",
                        "edit-streak",
                        Some(p),
                        Some(h.as_str()),
                        None,
                    );
                    notes.push(format!(
                        "<nope>Loop check: edited {base} {count}× in a row without a passing check — pause, step back, and run a check.</nope>"
                    ));
                }
            }
        }
    }

    if notes.is_empty() {
        GuardAction::Allow
    } else {
        GuardAction::Context(notes.join("\n"))
    }
}
