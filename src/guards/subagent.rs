const FORK_MSG: &str = r##"BLOCKED by nope: subagent_type=fork always runs on the parent model, so it inherits the main model. Use coder/reviewer with model=opus."##;
const WORKFLOW_MSG: &str = r##"BLOCKED by nope: Workflow agent() call #{n} names no model, so it would inherit the main model. Main orchestrates only: give every agent() a `model` ('haiku' lookups, 'sonnet' research/verify/mechanical, 'opus' implementation/review) or a typed `agentType` (scout, scout-deep, coder, frontend, simple, verify, reviewer)."##;
const MSG: &str = r##"BLOCKED by nope: {model} on subagent_type={tier} is a tool-calling implementation loop on a scout-tier model — that pattern caused correction spirals. Use the tier's own model (drop the `model` override) or send this to `scout`/`Explore` instead."##;
const CODEX_WARN: &str = r##"<nope>
Configured Codex model is `{model}` — a nano/mini tier. Fine for lookups and
mechanical edits; do not hand it a multi-step implementation loop. Escalate the
model before starting one.
</nope>"##;
const PACKET_MSG: &str = r##"Writer packet needs a `Do not touch: <paths>` line naming the neighbours this task must not edit. Re-send the same Agent call with that line added."##;
const FOOTER: &str = r##"## Contract
- Do only the stated task; write only inside the stated scope (ask nothing, note blockers instead).
- Before finishing run the smallest real check that proves it works.
- Reply in ≤150 words, this shape:
  Changed: file:line list
  Verified: what you actually ran + result
  Reasoned-only: what you did NOT verify
  Blockers/next: one line
- No file dumps, no pasted logs, no restating the task."##;

use crate::core::{ctx, event::GuardAction, state::StateDb};
use regex::Regex;
use rusqlite::{Connection, TransactionBehavior, params};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    fs,
    io::{BufRead, BufReader, Read, Seek, SeekFrom},
    path::Path,
};

fn input(p: &Value) -> &Value {
    p.get("tool_input")
        .filter(|v| v.as_object().is_some_and(|m| !m.is_empty()))
        .unwrap_or(&p["toolInput"])
}
fn role(t: &Value) -> Option<&str> {
    t["subagent_type"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or(t["subagentType"].as_str())
}
fn bypass() -> bool {
    crate::core::ctx::env_var("NOPE_ALLOW").as_deref() == Ok("1")
}
fn log(h: &str, outcome: &str, reason: &str, p: &Value) {
    ctx::log_decision(h, outcome, reason, Some(p), None, None);
}
pub fn check_tier(p: &Value) -> GuardAction {
    if bypass() {
        return GuardAction::Allow;
    }
    let t = input(p);
    if p["hook_event_name"]
        .as_str()
        .is_some_and(|s| s.eq_ignore_ascii_case("SessionStart"))
    {
        let cfg =
            fs::read_to_string(ctx::home_dir().join(".codex/config.toml")).unwrap_or_default();
        let pat = Regex::new(r#"(?m)^\s*model\s*=\s*["']([^"']+)["']"#).unwrap();
        if let Some(m) = pat.captures(&cfg) {
            let model = &m[1];
            let lower = model.to_lowercase();
            if (lower.contains("nano") || lower.contains("mini"))
                && ctx::claim_once(&format!("tierguard.{}", ctx::session_id(p)))
            {
                return GuardAction::Context(CODEX_WARN.replace("{model}", model));
            }
        }
        return GuardAction::Allow;
    }
    let Some(obj) = t.as_object().filter(|m| !m.is_empty()) else {
        return GuardAction::Allow;
    };
    let mut tag = "tier-policy";
    let reason = if p["tool_name"] == "Workflow" {
        let script = if let Some(path) = t["scriptPath"].as_str() {
            fs::read_to_string(ctx::expand_tilde(path)).ok()
        } else {
            t["script"].as_str().map(str::to_owned)
        };
        let Some(script) = script.filter(|s| !crate::core::ctx::has_override(s)) else {
            return GuardAction::Allow;
        };
        let policy = super::quota::load_policy();
        let banned = policy.as_ref().and_then(|pol| {
            pol.disallow_models.iter().find(|r| {
                !r.pattern.is_empty()
                    && regex::RegexBuilder::new(&format!(
                        r#"model\s*:\s*['"\x60][^'"\x60]*{}"#,
                        regex::escape(&r.pattern)
                    ))
                    .case_insensitive(true)
                    .build()
                    .is_ok_and(|re| re.is_match(&script))
            })
        });
        if let Some(rule) = banned {
            rule.reason.clone().unwrap_or_else(|| {
                format!(
                    "BLOCKED by nope: model matching '{}' is disallowed for subagents by policy. Re-send with the tier's own model (drop `model`) or model=opus.",
                    rule.pattern
                )
            })
        } else {
            let pin = Regex::new(r"\b(model|agentType)\s*:").unwrap();
            let call = Regex::new(r"\bagent\(").unwrap();
            let Some(i) = call.split(&script).skip(1).position(|s| !pin.is_match(s)) else {
                return GuardAction::Allow;
            };
            WORKFLOW_MSG.replace("{n}", &(i + 1).to_string())
        }
    } else {
        if t["prompt"]
            .as_str()
            .is_some_and(crate::core::ctx::has_override)
        {
            return GuardAction::Allow;
        }
        let tier = role(t).unwrap_or("general-purpose").trim();
        let kind = tier.to_lowercase();
        let model = obj.get("model").and_then(Value::as_str).map(str::trim);
        let lower = model.unwrap_or("").to_lowercase();
        let policy = super::quota::load_policy();
        if kind == "fork" {
            FORK_MSG.to_string()
        } else if let Some(rule) = policy.as_ref().and_then(|pol| {
            pol.disallow_models
                .iter()
                .find(|r| !r.pattern.is_empty() && lower.contains(&r.pattern.to_lowercase()))
        }) {
            rule.reason.clone().unwrap_or_else(|| {
                format!(
                    "BLOCKED by nope: model matching '{}' is disallowed for subagents by policy. Re-send with the tier's own model (drop `model`) or model=opus.",
                    rule.pattern
                )
            })
        } else if model.is_none() && matches!(kind.as_str(), "general-purpose" | "plan" | "claude")
        {
            tag = "missing-model-pin";
            let default = if kind == "plan" { "sonnet" } else { "opus" };
            format!(
                "nope: generic subagent needs an explicit model. Re-send the same Agent call with model=\"{default}\"."
            )
        } else if matches!(lower.as_str(), "haiku" | "claude-haiku-5-5")
            && matches!(kind.as_str(), "coder" | "frontend" | "reviewer" | "simple")
        {
            MSG.replace("{model}", model.unwrap_or(""))
                .replace("{tier}", tier)
        } else {
            return GuardAction::Allow;
        }
    };
    log("tierguard", "deny", tag, p);
    if tag == "tier-policy" {
        ctx::notify(
            "nope blocked a subagent",
            &reason.chars().skip(25).take(65).collect::<String>(),
        )
    }
    GuardAction::block(reason)
}
pub fn check_contract_pre(p: &Value) -> GuardAction {
    let t = input(p);
    let txt = t["prompt"].as_str().unwrap_or("");
    if !bypass()
        && !txt.trim().is_empty()
        && !crate::core::ctx::has_override(txt)
        && (matches!(role(t), Some("coder" | "frontend"))
            || (txt.chars().count() > 600 && txt.to_lowercase().contains("write scope")))
        && !Regex::new("(?i)do[- ]not[- ]touch|forbidden files")
            .unwrap()
            .is_match(txt)
    {
        log("contract", "deny", "missing-do-not-touch", p);
        GuardAction::block(PACKET_MSG)
    } else {
        GuardAction::Allow
    }
}
pub fn check_contract_subagent_start(_: &Value) -> GuardAction {
    if bypass() {
        GuardAction::Allow
    } else {
        GuardAction::Context(FOOTER.into())
    }
}

// Multi-row lifecycle transitions must serialize with competing hook processes.
pub(super) fn state_connection() -> rusqlite::Result<Connection> {
    let dir = ctx::state_dir();
    // Simultaneous first opens can collide while SQLite enables WAL, before BEGIN IMMEDIATE.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        match StateDb::open_in_dir(&dir) {
            Ok(_) => break,
            Err(e)
                if matches!(
                    e.sqlite_error_code(),
                    Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
                ) && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(std::time::Duration::from_millis(5))
            }
            Err(e) => return Err(e),
        }
    }
    let conn = Connection::open(StateDb::db_path(&dir))?;
    conn.busy_timeout(std::time::Duration::from_secs(2))?;
    Ok(conn)
}
fn failed_ids(path: &Path) -> std::io::Result<HashSet<String>> {
    let mut file = fs::File::open(path)?;
    let start = file.metadata()?.len().saturating_sub(200_000);
    file.seek(SeekFrom::Start(start))?;
    let mut reader = BufReader::new(file);
    if start > 0 {
        reader.read_until(b'\n', &mut Vec::new())?;
    }
    let mut buf = Vec::new();
    reader.read_to_end(&mut buf)?;
    let mut ids = HashSet::new();
    for line in buf.split(|c| *c == b'\n') {
        if let Ok(row) = serde_json::from_slice::<Value>(line) {
            for b in row["message"]["content"].as_array().into_iter().flatten() {
                if b["type"] == "tool_result"
                    && b["is_error"] == true
                    && let Some(id) = b["tool_use_id"].as_str()
                {
                    ids.insert(id.to_owned());
                }
            }
        }
    }
    Ok(ids)
}
fn writer(s: &str) -> bool {
    matches!(s, "coder" | "simple" | "frontend")
}
#[derive(Clone, Copy, PartialEq)]
enum Step {
    Reserve,
    Bind,
    Clear,
    Fail,
}
fn transition(p: &Value, step: Step) -> rusqlite::Result<GuardAction> {
    let t = input(p);
    let tier = role(t).unwrap_or("").trim().to_lowercase();
    let aid = p["agent_id"].as_str().unwrap_or("");
    let tid = p["tool_use_id"].as_str().unwrap_or("");
    let kind = p["agent_type"].as_str().unwrap_or("");
    let record = |out: &str, why: &str| log("worktreeguard", out, why, p);
    if step == Step::Reserve {
        if !writer(&tier)
            || t["isolation"]
                .as_str()
                .is_some_and(|s| s.eq_ignore_ascii_case("worktree"))
        {
            return Ok(GuardAction::Allow);
        }
    } else if matches!(step, Step::Bind | Step::Clear) && !writer(kind) {
        return Ok(GuardAction::Allow);
    }
    let Some(root) = ctx::cwd(p)
        .canonicalize()
        .ok()
        .and_then(|p| ctx::find_git_root_fast(&p))
    else {
        return Ok(GuardAction::Allow);
    };
    if matches!(step, Step::Bind | Step::Clear) && aid.is_empty() {
        return Ok(GuardAction::Allow);
    }
    if step == Step::Fail && tid.is_empty() {
        if writer(&tier) {
            record("unknown", "failure_identity")
        }
        return Ok(GuardAction::Allow);
    }
    let root = root.to_string_lossy();
    let sid = ctx::session_id(p);
    let now = StateDb::now_secs();
    let ttl: i64 = crate::core::ctx::env_var("NOPE_WRITER_TTL")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(7200);
    let mut conn = state_connection()?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    // Expire abandoned projects as well as the checkout receiving this event.
    tx.execute(
        "DELETE FROM writers WHERE scope='claude' AND updated_at <=
                CASE WHEN json_valid(data) AND json_extract(data,'$.state')='reserved'
                     THEN ?1 ELSE ?2 END",
        params![now.saturating_sub(90), now.saturating_sub(ttl)],
    )?;
    let mut rows = Vec::new();
    {
        let mut stmt=tx.prepare("SELECT holder_id,data,updated_at FROM writers WHERE scope='claude' AND repo_key=? ORDER BY rowid")?;
        for row in stmt.query_map([root.as_ref()], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })? {
            let (id, data, ts) = row?;
            let v: Value = serde_json::from_str(&data).unwrap_or_default();
            let alive = v["pid"]
                .as_i64()
                .and_then(|n| i32::try_from(n).ok())
                .filter(|n| *n > 0)
                .is_none_or(|pid| unsafe {
                    libc::kill(pid, 0) == 0
                        || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
                });
            if alive && v.is_object() {
                rows.push((id, v, ts));
            }
        }
    }
    let mut result = GuardAction::Allow;
    match step {
        Step::Reserve => {
            if !rows.is_empty()
                && let Some(ids) = ctx::transcript_path(p).and_then(|path| failed_ids(&path).ok())
            {
                let before = rows.len();
                rows.retain(|(_, r, _)| {
                    !r["tool_use_id"].as_str().is_some_and(|id| ids.contains(id))
                });
                if rows.len() < before {
                    record("failure", "transcript_error")
                }
            }
            let duplicate = !tid.is_empty()
                && rows.iter().any(|(_, r, _)| {
                    r["state"] == "reserved" && r["session"] == sid && r["tool_use_id"] == tid
                });
            if !duplicate {
                let escape = bypass()
                    || t["prompt"]
                        .as_str()
                        .is_some_and(crate::core::ctx::has_override);
                if let Some((_, r, _)) = rows.first().filter(|_| !escape) {
                    let other = r["type"].as_str().unwrap_or("writer");
                    result = GuardAction::block(format!(
                        "BLOCKED by nope: another writer subagent ({other}) is already active in this repo ({root}) — pass isolation: \"worktree\" or wait for it to finish."
                    ));
                    record("deny", "writer_active");
                } else {
                    let id = tx.query_row("SELECT hex(randomblob(16))", [], |r| r.get(0))?;
                    let mut entry =
                        json!({"session":sid,"type":tier,"tool_use_id":tid,"state":"reserved"});
                    // Only track PID when explicitly supplied; wrapper shells exit immediately so getppid() is unreliable.
                    if let Some(pid) = p["parent_pid"].as_i64().filter(|p| *p > 0) {
                        entry["pid"] = json!(pid);
                    }
                    rows.push((id, entry, now));
                    record("reserve", if escape { "bypass" } else { "writer" });
                }
            }
        }
        Step::Bind | Step::Clear => {
            let group: Vec<_> = rows
                .iter_mut()
                .filter(|(_, r, _)| {
                    r["session"] == sid
                        && r["type"] == kind
                        && (step == Step::Bind || r["state"] == "active")
                })
                .collect();
            let known = group.iter().any(|(_, r, _)| {
                r["agent_ids"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|i| i == aid))
            });
            if group.is_empty() || step == Step::Clear && !known {
                // Non-matching subagent lifecycle events are expected for read-only or worktree agents; stay silent.
            } else {
                let count = group.len();
                let mut owners = HashSet::new();
                let mut stopped = HashSet::new();
                for (_, r, ts) in group {
                    let field = if step == Step::Bind {
                        "agent_ids"
                    } else {
                        "stopped_ids"
                    };
                    if !r[field].is_array() {
                        r[field] = json!([])
                    }
                    let a = r[field].as_array_mut().unwrap();
                    if !a.iter().any(|x| x == aid) {
                        a.push(json!(aid));
                    }
                    if step == Step::Bind {
                        r["state"] = json!("active");
                        *ts = now;
                    }
                    for (key, set) in [("agent_ids", &mut owners), ("stopped_ids", &mut stopped)] {
                        set.extend(
                            r[key]
                                .as_array()
                                .into_iter()
                                .flatten()
                                .filter_map(Value::as_str)
                                .map(str::to_owned),
                        );
                    }
                }
                if step == Step::Bind {
                    record("bind", "writer")
                } else if owners.len() >= count && owners.is_subset(&stopped) {
                    rows.retain(|(_, r, _)| {
                        !(r["session"] == sid && r["type"] == kind && r["state"] == "active")
                    });
                    record("release", "writer_stopped")
                } else {
                    record("hold", "owner_stopped")
                }
            }
        }
        Step::Fail => {
            let before = rows.len();
            rows.retain(|(_, r, _)| !(r["session"] == sid && r["tool_use_id"] == tid));
            if rows.len() != before {
                record("failure", "reservation_released")
            } else if writer(&tier) {
                record("unknown", "unmatched_failure")
            }
        }
    }
    tx.execute(
        "DELETE FROM writers WHERE scope='claude' AND repo_key=?",
        [root.as_ref()],
    )?;
    for (id, r, ts) in rows {
        tx.execute("INSERT INTO writers(scope,repo_key,holder_id,data,updated_at) VALUES ('claude',?,?,?,?)",params![root.as_ref(),id,r.to_string(),ts])?;
    }
    tx.commit()?;
    Ok(result)
}
pub fn check_worktree_pre(p: &Value) -> GuardAction {
    transition(p, Step::Reserve).unwrap_or(GuardAction::Allow)
}
pub fn worktree_bind(p: &Value) {
    let _ = transition(p, Step::Bind);
}
pub fn worktree_clear(p: &Value) {
    let _ = transition(p, Step::Clear);
}
pub fn worktree_failed(p: &Value) {
    let _ = transition(p, Step::Fail);
}
