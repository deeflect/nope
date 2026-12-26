use crate::core::state::{DEFAULT_TTL_SECS, StateDb};
use chrono::{Duration, Utc};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const TAIL_BYTES: u64 = 400_000;

const TRANSCRIPT_KEYS: &[&str] = &[
    "transcript_path",
    "transcriptPath",
    "rollout_path",
    "rolloutPath",
    "session_file",
    "sessionFile",
    "session_path",
];

const CWD_KEYS: &[&str] = &[
    "cwd",
    "current_dir",
    "currentDir",
    "workspace_root",
    "workspaceRoot",
    "project_dir",
];

const USAGE_FIELDS: &[&str] = &[
    "input_tokens",
    "cache_read_input_tokens",
    "cache_read_tokens",
    "cache_creation_input_tokens",
    "cached_input_tokens",
    "output_tokens",
];

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")))
}

pub fn expand_tilde(path: &str) -> PathBuf {
    if path == "~" {
        return home_dir();
    }
    if let Some(rest) = path.strip_prefix("~/") {
        let trimmed = rest.trim_start_matches('/');
        if trimmed.is_empty() {
            return home_dir();
        }
        return home_dir().join(trimmed);
    }
    PathBuf::from(path)
}

/// Read `NOPE_*`, falling back to the legacy `AGENT_GUARD_*` name, then `<nope dir>/config.env`.
pub fn env_var(name: &str) -> Result<String, std::env::VarError> {
    std::env::var(name).or_else(|e| match name.strip_prefix("NOPE_") {
        Some(rest) => {
            std::env::var(format!("AGENT_GUARD_{rest}")).or_else(|_| config_var(name).ok_or(e))
        }
        None => config_var(name).ok_or(e),
    })
}

/// `KEY=VALUE` lines, so personal guards work in every harness without exporting env.
fn config_var(name: &str) -> Option<String> {
    let dir = std::env::var("NOPE_DIR")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map_or_else(|| home_dir().join(".nope"), |v| expand_tilde(&v));
    std::fs::read_to_string(dir.join("config.env"))
        .ok()?
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.strip_prefix("export ").unwrap_or(l).split_once('='))
        .find(|(k, _)| k.trim() == name)
        .map(|(_, v)| {
            let v = v.trim();
            if v.len() >= 2
                && ((v.starts_with('"') && v.ends_with('"'))
                    || (v.starts_with('\'') && v.ends_with('\'')))
            {
                v[1..v.len() - 1].to_string()
            } else {
                v.trim_matches('"').to_string()
            }
        })
}

/// True when text carries the `nope-ok` override (or legacy `agent-guard-ok`).
pub fn has_override(s: &str) -> bool {
    s.contains("nope-ok") || s.contains("agent-guard-ok")
}

pub fn guard_dir() -> PathBuf {
    if let Ok(v) = env_var("NOPE_DIR")
        && !v.trim().is_empty()
    {
        return expand_tilde(&v);
    }
    let new = home_dir().join(".nope");
    let legacy = home_dir().join(".agent-guard");
    if !new.exists() && legacy.exists() {
        legacy
    } else {
        new
    }
}

pub fn state_dir() -> PathBuf {
    let dir = match env_var("NOPE_STATE_DIR") {
        Ok(v) if !v.trim().is_empty() => expand_tilde(&v),
        _ => guard_dir().join("state"),
    };
    let _ = fs::create_dir_all(&dir);
    dir
}

/// Shared `agent-stack` state exchange directory:
/// `${AGENT_STACK_STATE_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/agent-stack}`.
pub fn agent_stack_state_dir() -> PathBuf {
    if let Ok(v) = env_var("AGENT_STACK_STATE_DIR")
        && !v.trim().is_empty()
    {
        return expand_tilde(v.trim());
    }
    if let Ok(v) = env_var("XDG_STATE_HOME")
        && !v.trim().is_empty()
    {
        return expand_tilde(v.trim()).join("agent-stack");
    }
    home_dir().join(".local/state/agent-stack")
}

/// Shared `agent-stack` config directory: `${XDG_CONFIG_HOME:-~/.config}/agent-stack`.
pub fn agent_stack_config_dir() -> PathBuf {
    if let Ok(v) = env_var("XDG_CONFIG_HOME")
        && !v.trim().is_empty()
    {
        return expand_tilde(v.trim()).join("agent-stack");
    }
    home_dir().join(".config/agent-stack")
}

/// Optional colon-separated worktree roots from `NOPE_WORKTREE_ROOTS`, normalized without trailing `/`.
pub fn worktree_roots() -> Vec<String> {
    let Ok(raw) = env_var("NOPE_WORKTREE_ROOTS") else {
        return Vec::new();
    };
    raw.split(':')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter_map(|entry| {
            let expanded = expand_tilde(entry);
            let abs = if expanded.is_absolute() {
                expanded
            } else {
                std::env::current_dir().ok()?.join(expanded)
            };
            let mut norm = PathBuf::new();
            for comp in abs.components() {
                match comp {
                    std::path::Component::Prefix(pr) => norm.push(pr.as_os_str()),
                    std::path::Component::RootDir => norm.push("/"),
                    std::path::Component::CurDir => {}
                    std::path::Component::ParentDir => {
                        norm.pop();
                    }
                    std::path::Component::Normal(c) => norm.push(c),
                }
            }
            let s = norm.to_string_lossy();
            let trimmed = s.trim_end_matches('/');
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        })
        .collect()
}

pub fn open_state_db() -> Option<StateDb> {
    StateDb::open_in_dir(&state_dir()).ok()
}

pub fn stdin_json() -> Value {
    unsafe {
        if libc::isatty(libc::STDIN_FILENO) != 0 {
            return Value::Object(Map::new());
        }
    }
    let mut buf = String::new();
    if std::io::stdin().read_to_string(&mut buf).is_err() {
        return Value::Object(Map::new());
    }
    if buf.trim().is_empty() {
        return Value::Object(Map::new());
    }
    match serde_json::from_str::<Value>(&buf) {
        Ok(v @ Value::Object(_)) => v,
        _ => Value::Object(Map::new()),
    }
}

pub fn is_headless() -> bool {
    env_var("NOPE_HEADLESS").ok().as_deref() == Some("1")
}

/// True inside a T3 Code thread (where blocking Stop hooks double-post streamed UI replies).
pub fn in_t3_code(p: &Value) -> bool {
    if env_var("NOPE_STOP_BLOCK").ok().as_deref() == Some("1") {
        return false;
    }
    if std::env::var("T3CODE_THREAD_ID").is_ok_and(|s| !s.trim().is_empty()) {
        return true;
    }
    // Codex puts the T3 thread marker on shells, not necessarily on the hook process.
    let Some(path) = transcript_path(p) else {
        return false;
    };
    if !path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with("rollout-"))
    {
        return false;
    }
    let Ok(file) = fs::File::open(path) else {
        return false;
    };
    let mut line = String::new();
    if BufReader::new(file.take(256 * 1024))
        .read_line(&mut line)
        .is_err()
    {
        return false;
    }
    let Ok(entry) = serde_json::from_str::<Value>(&line) else {
        return false;
    };
    let meta = &entry["payload"];
    entry["type"] == "session_meta"
        && meta["originator"] == "T3 Code"
        && (meta["id"] == session_id(p) || meta["session_id"] == session_id(p))
}

pub fn dig_str<'a>(payload: &'a Value, keys: &[&str], depth: usize) -> Option<&'a str> {
    if depth > 3 {
        return None;
    }
    let obj = payload.as_object()?;
    for k in keys {
        if let Some(s) = obj.get(*k).and_then(Value::as_str)
            && !s.trim().is_empty()
        {
            return Some(s);
        }
    }
    for v in obj.values() {
        if v.is_object()
            && let Some(found) = dig_str(v, keys, depth + 1)
        {
            return Some(found);
        }
    }
    None
}

pub fn transcript_path(payload: &Value) -> Option<PathBuf> {
    dig_str(payload, TRANSCRIPT_KEYS, 0).map(expand_tilde)
}

pub fn session_id(payload: &Value) -> String {
    if let Some(obj) = payload.as_object() {
        for k in [
            "session_id",
            "sessionId",
            "conversation_id",
            "conversationId",
            "id",
        ] {
            if let Some(s) = obj.get(k).and_then(Value::as_str)
                && !s.trim().is_empty()
            {
                return s.replace('/', "_");
            }
        }
    }
    if let Some(tp) = transcript_path(payload)
        && let Some(name) = tp.file_name().and_then(|s| s.to_str())
    {
        return name.to_string();
    }
    "unknown".to_string()
}

pub fn cwd(payload: &Value) -> PathBuf {
    if let Some(p) = dig_str(payload, CWD_KEYS, 0) {
        let ep = expand_tilde(p);
        if ep.is_dir() {
            return ep;
        }
    }
    if let Some(obj) = payload.as_object() {
        for key in ["workspacePaths", "workspace_roots"] {
            if let Some(arr) = obj.get(key).and_then(Value::as_array) {
                for wp in arr {
                    if let Some(s) = wp.as_str()
                        && !s.trim().is_empty()
                    {
                        let ep = expand_tilde(s);
                        if ep.is_dir() {
                            return ep;
                        }
                    }
                }
            }
        }
    }
    std::env::current_dir().unwrap_or_else(|_| home_dir())
}

pub fn detect_client(payload: Option<&Value>) -> String {
    if let Ok(env_c) = env_var("NOPE_CLIENT")
        && !env_c.trim().is_empty()
    {
        return env_c;
    }
    if let Some(p) = payload
        && let Some(obj) = p.as_object()
    {
        if obj.contains_key("conversationId")
            || obj.contains_key("workspacePaths")
            || obj.contains_key("toolCall")
        {
            return "agy".to_string();
        }
        if obj.contains_key("cursor_version") || obj.contains_key("workspace_roots") {
            return "cursor".to_string();
        }
        if let Some(tp) = transcript_path(p) {
            let s = tp.to_string_lossy();
            let base = tp.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if s.contains("/.codex/") || base.starts_with("rollout-") {
                return "codex".to_string();
            }
            if s.contains("/.claude") {
                return "claude".to_string();
            }
        }
        if obj.get("hook_event_name").is_some() {
            if std::env::var("CODEX_SESSION_ID").is_ok() || std::env::var("CODEX_THREAD_ID").is_ok()
            {
                return "codex".to_string();
            }
            return "claude".to_string();
        }
    }
    if std::env::var("CODEX_SESSION_ID").is_ok() || std::env::var("CODEX_THREAD_ID").is_ok() {
        return "codex".to_string();
    }
    if std::env::var("CLAUDECODE").is_ok() || std::env::var("CLAUDE_CODE_ENTRYPOINT").is_ok() {
        return "claude".to_string();
    }
    "unknown".to_string()
}

fn sum_usage(u: Option<&Value>) -> u64 {
    let Some(obj) = u.and_then(Value::as_object) else {
        return 0;
    };
    let mut total = 0u64;
    for f in USAGE_FIELDS {
        if let Some(v) = obj.get(*f) {
            if let Some(n) = v.as_u64() {
                total = total.saturating_add(n);
            } else if let Some(n) = v.as_f64()
                && n > 0.0
            {
                total = total.saturating_add(n as u64);
            }
        }
    }
    total
}

fn usage_from_entry(entry: &Value) -> u64 {
    let Some(obj) = entry.as_object() else {
        return 0;
    };
    if let Some(msg) = obj.get("message").and_then(Value::as_object) {
        let got = sum_usage(msg.get("usage"));
        if got > 0 {
            return got;
        }
    }
    let got = sum_usage(obj.get("usage"));
    if got > 0 {
        return got;
    }
    if let Some(pl) = obj.get("payload").and_then(Value::as_object) {
        if let Some(info) = pl.get("info").and_then(Value::as_object) {
            for k in ["last_token_usage", "total_token_usage"] {
                let got = sum_usage(info.get(k));
                if got > 0 {
                    return got;
                }
            }
        }
        let got = sum_usage(pl.get("usage"));
        if got > 0 {
            return got;
        }
    }
    0
}

pub fn context_tokens(path: &Path) -> u64 {
    let Ok(meta) = fs::metadata(path) else {
        return 0;
    };
    if !meta.is_file() {
        return 0;
    }
    let Ok(mut f) = fs::File::open(path) else {
        return 0;
    };
    let size = meta.len();
    if size > TAIL_BYTES {
        let _ = f.seek(SeekFrom::Start(size - TAIL_BYTES));
        let mut reader = BufReader::new(&mut f);
        let mut discard = String::new();
        let _ = reader.read_line(&mut discard);
    }
    let mut raw = Vec::new();
    if f.read_to_end(&mut raw).is_err() {
        return 0;
    }
    let chunk = String::from_utf8_lossy(&raw);
    for line in chunk.lines().rev() {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        if let Ok(entry) = serde_json::from_str::<Value>(trimmed) {
            let got = usage_from_entry(&entry);
            if got > 0 {
                return got;
            }
        }
    }
    0
}

pub fn fmt_tokens(n: u64) -> String {
    if n == 0 {
        "–".to_string()
    } else if n < 1000 {
        n.to_string()
    } else {
        format!("{}k", ((n as f64) / 1000.0).round() as u64)
    }
}

pub fn thresholds(default_warn: u64, default_hard: u64) -> (u64, u64) {
    let read = |name: &str, fb: u64| {
        env_var(name)
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(fb)
    };
    (
        read("NOPE_WARN", default_warn),
        read("NOPE_HARD", default_hard),
    )
}

pub fn claim_once(key: &str) -> bool {
    if let Some(db) = open_state_db()
        && let Ok(v) = db.claim_once(key, DEFAULT_TTL_SECS)
    {
        return v;
    }
    false
}

pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let out = hasher.finalize();
    let mut s = String::with_capacity(64);
    for b in out {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub fn notify(title: &str, message: &str) {
    if is_headless() {
        return;
    }
    let script = format!(
        "display notification {} with title {}",
        serde_json::to_string(message).unwrap_or_else(|_| "\"\"".into()),
        serde_json::to_string(title).unwrap_or_else(|_| "\"\"".into())
    );
    let _ = Command::new("osascript")
        .args(["-e", &script])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

pub fn log_decision(
    hook: &str,
    outcome: &str,
    reason: &str,
    payload: Option<&Value>,
    client: Option<&str>,
    quota: Option<&Value>,
) {
    let now = Utc::now();
    let mut rec = Map::new();
    rec.insert("time".into(), json!(now.to_rfc3339()));
    rec.insert("version".into(), json!(1));
    rec.insert("hook".into(), json!(hook));
    rec.insert("outcome".into(), json!(outcome));
    rec.insert("reason".into(), json!(reason));
    rec.insert(
        "client".into(),
        json!(
            client
                .map(str::to_string)
                .unwrap_or_else(|| detect_client(payload))
        ),
    );
    if let Some(q) = quota {
        rec.insert("quota".into(), q.clone());
    }
    if let Some(p) = payload {
        let sid_hash = sha256_hex(&session_id(p));
        rec.insert("session".into(), json!(&sid_hash[..12]));
    }
    let dir = state_dir();
    let path = dir.join("decisions.jsonl");
    let lock_path = dir.join("decisions.jsonl.lock");
    if let Ok(lock_file) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&lock_path)
    {
        unsafe {
            libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX);
        }
        if let Ok(meta) = fs::metadata(&path)
            && meta.len() > 4 * 1024 * 1024
        {
            let marker = dir.join("decisions.jsonl.pruned");
            let should_prune = fs::metadata(&marker)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .map(|d| d.as_secs() >= 86_400)
                .unwrap_or(true);
            if should_prune {
                let _ = rotate_decisions(&path, now);
                let _ = OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(&marker);
            }
        }
        if let Ok(mut fh) = OpenOptions::new().create(true).append(true).open(&path)
            && let Ok(line) = serde_json::to_string(&Value::Object(rec))
        {
            let _ = writeln!(fh, "{line}");
        }
        unsafe {
            libc::flock(lock_file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn rotate_decisions(path: &Path, now: chrono::DateTime<Utc>) -> std::io::Result<()> {
    let cutoff = (now - Duration::days(14)).to_rfc3339();
    let keep_path = path.with_extension("jsonl.keep");
    let exp_path = path.with_extension("jsonl.expired");
    let src = fs::File::open(path)?;
    let mut keep = fs::File::create(&keep_path)?;
    let mut exp = fs::File::create(&exp_path)?;
    let mut archived = false;
    for line in BufReader::new(src).lines() {
        let line = line?;
        let expired = serde_json::from_str::<Value>(&line)
            .ok()
            .and_then(|v| {
                v.get("time")
                    .and_then(Value::as_str)
                    .map(|t| t < cutoff.as_str())
            })
            .unwrap_or(false);
        if expired {
            writeln!(exp, "{line}")?;
            archived = true;
        } else {
            writeln!(keep, "{line}")?;
        }
    }
    if archived {
        fs::rename(&exp_path, path.with_extension("jsonl.old"))?;
        fs::rename(&keep_path, path)?;
    } else {
        let _ = fs::remove_file(&exp_path);
        let _ = fs::remove_file(&keep_path);
    }
    Ok(())
}

/// Fast local git root lookup by walking up `.git` without spawning git when possible.
pub fn find_git_root_fast(start: &Path) -> Option<PathBuf> {
    let mut cur = if start.is_file() {
        start.parent()?.to_path_buf()
    } else {
        start.to_path_buf()
    };
    loop {
        if cur.join(".git").exists() {
            return Some(cur);
        }
        if !cur.pop() {
            return None;
        }
    }
}
