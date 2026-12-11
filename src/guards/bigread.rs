use crate::core::{ctx, event::GuardAction};
use serde_json::Value;
use std::path::Path;

pub(super) fn truth(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(x) => *x,
        Value::String(x) => !x.is_empty(),
        Value::Array(x) => !x.is_empty(),
        Value::Object(x) => !x.is_empty(),
        Value::Number(x) => x.as_f64() != Some(0.0),
    }
}

pub(super) fn input(v: &Value) -> &Value {
    if truth(&v["tool_input"]) {
        &v["tool_input"]
    } else {
        &v["toolInput"]
    }
}

pub(super) fn exempt(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str(),
        "png"
            | "jpg"
            | "jpeg"
            | "gif"
            | "webp"
            | "bmp"
            | "svg"
            | "ico"
            | "pdf"
            | "mp4"
            | "mov"
            | "mp3"
            | "wav"
            | "ipynb"
    )
}

fn max_read_lines() -> i64 {
    crate::core::ctx::env_var("NOPE_READ_LINES")
        .ok()
        .and_then(|s| s.trim().parse::<i64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(500)
}

pub(super) fn large_message(path: &Path) -> Option<String> {
    let size = path.metadata().ok()?.len();
    let limit = crate::core::ctx::env_var("NOPE_READ_LIMIT")
        .unwrap_or_else(|_| "100000".into())
        .trim()
        .parse::<i128>()
        .ok()?;
    if i128::from(size) <= limit || exempt(path) {
        return None;
    }
    let name = path.file_name()?.to_string_lossy();
    let max_lines = max_read_lines();
    Some(format!(
        "BLOCKED by nope: {name} is {:.0}KB — reading it whole would consume roughly ~{}k tokens of this session's context.\nDo one of these instead:\n  • Read with offset/limit (limit <= {max_lines} lines) to get just the part you need\n  • Grep for the symbol or section first, then read that range\n  • Delegate to a scout subagent and keep only its summary in this thread\nIf you genuinely need the whole file here, say so and I will raise the limit.",
        size as f64 / 1000.0,
        size / 4000
    ))
}

fn parse_int(v: &Value) -> Option<i64> {
    v.as_str()
        .and_then(|s| s.trim().parse::<i64>().ok())
        .or_else(|| v.as_f64().map(|n| n as i64))
        .or_else(|| v.as_bool().map(i64::from))
}

pub fn check(payload: &Value) -> GuardAction {
    let ti = input(payload);
    let max_lines = max_read_lines();
    let n = parse_int(&ti["limit"]).or_else(|| {
        let start = parse_int(&ti["StartLine"]).or_else(|| parse_int(&ti["start_line"]))?;
        let end = parse_int(&ti["EndLine"]).or_else(|| parse_int(&ti["end_line"]))?;
        (start > 0 && end >= start).then_some(end - start + 1)
    });
    if truth(&ti["pages"]) || n.is_some_and(|v| (1..=max_lines).contains(&v)) {
        return GuardAction::Allow;
    }
    if let Some(msg) = ["file_path", "filePath", "path"]
        .iter()
        .find_map(|k| ti[k].as_str().filter(|s| !s.is_empty()))
        .and_then(|p| large_message(&ctx::expand_tilde(p)))
    {
        ctx::log_decision("bigread", "deny", "large-read", Some(payload), None, None);
        GuardAction::block(msg)
    } else {
        GuardAction::Allow
    }
}
