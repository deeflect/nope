use crate::core::{
    ctx,
    event::{GuardAction, Harness},
};
use chrono::{DateTime, Datelike, Local, NaiveDateTime, TimeZone, Utc};
use regex::Regex;
use rusqlite::{Connection, OpenFlags};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::{Read, Seek, SeekFrom},
    os::fd::AsRawFd,
    path::{Path, PathBuf},
};

#[derive(Deserialize, Default, Clone)]
pub(crate) struct AccountModelRule {
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Deserialize, Default, Clone)]
pub(crate) struct ModelBanRule {
    #[serde(rename = "match")]
    pub pattern: String,
    #[serde(default)]
    pub reason: Option<String>,
}

fn default_suggest_effort() -> String {
    "high".into()
}

#[derive(Deserialize, Default, Clone)]
pub(crate) struct ReasoningEffortRule {
    #[serde(default)]
    pub driver: Option<String>,
    pub model: String,
    #[serde(default)]
    pub disallow: Vec<String>,
    #[serde(default = "default_suggest_effort")]
    pub suggest: String,
}

#[derive(Deserialize, Default, Clone)]
pub(crate) struct Policy {
    #[serde(default)]
    pub account_models: HashMap<String, AccountModelRule>,
    #[serde(default)]
    pub driver_disallow: HashMap<String, Vec<ModelBanRule>>,
    #[serde(default)]
    pub disallow_models: Vec<ModelBanRule>,
    #[serde(default)]
    pub require_reasoning_effort: Vec<ReasoningEffortRule>,
    #[serde(default)]
    pub claude_fallback: Option<String>,
    #[serde(default)]
    pub advisor_notes: Vec<String>,
}

pub(crate) fn policy_path() -> PathBuf {
    if let Ok(v) = ctx::env_var("NOPE_POLICY_FILE")
        && !v.trim().is_empty()
    {
        return ctx::expand_tilde(v.trim());
    }
    ctx::guard_dir().join("policy.json")
}

pub(crate) fn load_policy() -> Option<Policy> {
    let bytes = fs::read(policy_path()).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn format_policy_block(
    tag: &str,
    custom: Option<&str>,
    fallback: &str,
    overridable: bool,
) -> String {
    let body = custom
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback);
    if body.starts_with("BLOCKED by nope") {
        return body.to_owned();
    }
    let suffix = if overridable && !body.contains("nope-ok") {
        " (include 'nope-ok' in task to override)."
    } else if !body.ends_with('.') {
        "."
    } else {
        ""
    };
    format!("BLOCKED by nope ({tag}): {body}{suffix}")
}

fn now() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}
fn source(env_key: &str, path: &str) -> PathBuf {
    if let Ok(v) = ctx::env_var(env_key)
        && !v.trim().is_empty()
    {
        return ctx::expand_tilde(v.trim());
    }
    if let Some(s) = path.strip_prefix("state/") {
        ctx::state_dir().join(s)
    } else {
        ctx::home_dir().join(path)
    }
}
fn resolve_source(env_key: &str, candidates: &[PathBuf]) -> PathBuf {
    if let Ok(v) = ctx::env_var(env_key)
        && !v.trim().is_empty()
    {
        return ctx::expand_tilde(v.trim());
    }
    for p in candidates {
        if p.is_file() {
            return p.clone();
        }
    }
    candidates.last().cloned().unwrap_or_default()
}
fn quota_cache_path() -> PathBuf {
    resolve_source(
        "NOPE_QUOTA_CACHE",
        &[
            ctx::agent_stack_state_dir().join("quota.json"),
            ctx::state_dir().join("quota-cache.json"),
        ],
    )
}
fn claude_limits_path() -> PathBuf {
    resolve_source(
        "NOPE_CLAUDE_LIMITS_PATH",
        &[
            ctx::agent_stack_state_dir().join("claude-limits.json"),
            ctx::state_dir().join("claude-limits.json"),
        ],
    )
}
fn telemetry_events_path() -> PathBuf {
    resolve_source(
        "T3CODE_LOCAL_TELEMETRY_LOG",
        &[
            ctx::agent_stack_state_dir().join("events.ndjson"),
            ctx::home_dir().join(".local/share/traka/t3-events.ndjson"),
            ctx::home_dir().join(".local/share/harness-trace/t3-events.ndjson"),
        ],
    )
}
fn read(path: &Path) -> Value {
    fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}
fn s(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}
fn ts(v: &Value) -> Option<f64> {
    v.as_f64()
        .or_else(|| {
            let x = v.as_str()?.trim();
            DateTime::parse_from_rfc3339(x)
                .map(|t| t.timestamp_micros() as f64 / 1e6)
                .ok()
                .or_else(|| {
                    NaiveDateTime::parse_from_str(x, "%Y-%m-%dT%H:%M:%S%.f")
                        .ok()
                        .map(|t| t.and_utc().timestamp_micros() as f64 / 1e6)
                })
        })
        .filter(|t| *t > 0.)
}
fn duration(secs: f64) -> String {
    let t = secs as u64;
    if t >= 86400 {
        let (d, h) = (t / 86400, t % 86400 / 3600);
        if h == 0 {
            format!("{d}d")
        } else {
            format!("{d}d{h}h")
        }
    } else if t >= 3600 {
        let (h, m) = (t / 3600, t % 3600 / 60);
        if m == 0 {
            format!("{h}h")
        } else {
            format!("{h}h{m:02}m")
        }
    } else {
        format!("{}m", (t / 60).max(1))
    }
}
fn cooldown_file() -> PathBuf {
    source("NOPE_QUOTA_COOLDOWNS", "state/quota-cooldowns.json")
}
fn cooldowns(t: f64) -> Map<String, Value> {
    read(&cooldown_file())
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| {
            let trip = ts(&v["tripped_at"])?;
            let reset = ts(&v["resets_at"]);
            (t - trip <= 604800. && reset.is_none_or(|r| r > t))
                .then(|| (k.clone(), json!({"tripped_at":trip,"resets_at":reset})))
        })
        .collect()
}
fn update_cooldown(key: &str, entry: Option<Value>, t: f64) -> std::io::Result<()> {
    let path = cooldown_file();
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(dir)?;
    let mut lockpath = path.as_os_str().to_owned();
    lockpath.push(".lock");
    let lock = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(lockpath)?;
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut data = cooldowns(t);
    let included = format!("{key}:included");
    let prev = data
        .get(key)
        .and_then(|e| ts(&e["tripped_at"]))
        .unwrap_or(0.);
    let recovery = data
        .get(&included)
        .and_then(|e| ts(&e["tripped_at"]))
        .unwrap_or(0.);
    if prev > t || recovery > t {
        return Ok(());
    }
    if let Some(entry) = entry {
        data.insert(key.into(), entry);
    } else {
        if prev == t || recovery == t {
            return Ok(());
        }
        data.remove(key);
        if key.ends_with(":claude-opus") {
            data.insert(included, json!({"tripped_at":t,"resets_at":t+86400.}));
        }
    }
    let tmp = tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer(&tmp, &data)?;
    tmp.persist(path)?;
    Ok(())
}
fn cursor_account(instance: Option<&str>) -> String {
    match instance {
        None | Some("" | "cursor") => "cursor:main".into(),
        Some(i) => format!("cursor:{}", &ctx::sha256_hex(i)[..12]),
    }
}
fn exclusion(text: &str) -> bool {
    let low = text.to_lowercase();
    let re=Regex::new(r"\b(?:excluded from|not included in) [^.!?\n]{0,72}weekly usage\b|\b(?:entitlement denied|not entitled to (?:use )?(?:this model|claude[- ]opus))\b").unwrap();
    re.find_iter(&low).any(|m| {
        !low[..m.start()].ends_with("not ")
            || m.as_str().starts_with("entitlement")
            || m.as_str().starts_with("not entitled")
    })
}
pub fn detect_and_record_quota_trip(
    text: &str,
    driver: Option<&str>,
    model: Option<&str>,
    instance: Option<&str>,
) -> Option<String> {
    let low = text.to_lowercase();
    let t = now();
    let cursor = driver.filter(|d| !d.is_empty()).map_or_else(
        || low.contains("cursor") || low.contains("switch to a grok model"),
        |d| d.to_lowercase().starts_with("cursor"),
    );
    let opus = model.filter(|m| !m.is_empty()).map_or_else(
        || Regex::new(r"\bopus\b").unwrap().is_match(&low),
        |m| m.to_lowercase().starts_with("claude-opus"),
    );
    if cursor && opus {
        let unquoted = if driver.is_none() {
            Regex::new(r#""[^"\n]{0,160}"|\x60[^\x60\n]{0,160}\x60"#)
                .unwrap()
                .replace_all(&low, " ")
                .into_owned()
        } else {
            low.clone()
        };
        let key = format!("{}:claude-opus", cursor_account(instance));
        if exclusion(&unquoted) {
            let _ = update_cooldown(&key, Some(json!({"tripped_at":t,"resets_at":t+86400.})), t);
            return Some("Cursor excludes Claude Opus from this account's weekly usage.".into());
        }
        if Regex::new(r"\b(?:is|now) included in [^.!?\n]{0,72}weekly usage\b")
            .unwrap()
            .is_match(&unquoted)
        {
            let _ = update_cooldown(&key, None, t);
        }
    }
    if !low.contains("third-party quota reached") {
        return None;
    }
    let secs = Regex::new(
        r"resets?\s+in\s+(?:(\d+)\s*d)?\s*(?:(\d+)\s*h)?\s*(?:(\d+)\s*m)?\s*(?:(\d+)\s*s)?",
    )
    .unwrap()
    .captures(&low)
    .map(|m| {
        [86400., 3600., 60., 1.]
            .into_iter()
            .enumerate()
            .map(|(i, k)| {
                m.get(i + 1)
                    .and_then(|n| n.as_str().parse::<f64>().ok())
                    .unwrap_or(0.)
                    * k
            })
            .sum::<f64>()
    })
    .filter(|n| *n > 0. && n.is_finite())
    .unwrap_or(900.);
    let _ = update_cooldown(
        "antigravity:Claude+GPT",
        Some(json!({"tripped_at":t,"resets_at":t+secs})),
        t,
    );
    let claude_fb = load_policy()
        .and_then(|p| p.claude_fallback)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_CLAUDE_FALLBACK.into());
    Some(format!(
        "AGY Claude+GPT quota hit 0% (resets in {}) — immediately retry/finish any unfinished Claude task on {claude_fb}; do NOT retry antigravity until reset.",
        duration(secs)
    ))
}
pub fn trip_hook(p: &Value) -> GuardAction {
    if crate::core::ctx::env_var("NOPE_QUOTA_DISABLE").as_deref() == Ok("1") {
        return GuardAction::Allow;
    }
    [
        "prompt",
        "user_prompt",
        "userPrompt",
        "lastUserInput",
        "message",
        "text",
    ]
    .iter()
    .find_map(|k| p[k].as_str().filter(|s| !s.trim().is_empty()))
    .and_then(|s| detect_and_record_quota_trip(s, None, None, None))
    .map_or(GuardAction::Allow, GuardAction::Context)
}

const AGY: &str = "antigravity:Signed in";
const CLAUDE: &str = "claude:main";
const DEFAULT_CLAUDE_FALLBACK: &str = "claudeAgent";
fn windows(a: &Value) -> &[Value] {
    a["windows"].as_array().map_or(&[], Vec::as_slice)
}
fn agy_label(id: &str) -> Option<&'static str> {
    match id {
        "3p-5h" => Some("Claude+GPT 5h"),
        "3p-7d" | "3p-weekly" => Some("Claude+GPT 7d"),
        "gemini-5h" => Some("Gemini 5h"),
        "gemini-7d" | "gemini-weekly" => Some("Gemini 7d"),
        _ => None,
    }
}
fn t3_windows(driver: &str, raw: &[Value]) -> Vec<Value> {
    raw.iter()
        .filter_map(|w| {
            let id = s(&w["id"]);
            let label = s(&w["label"]);
            let low = format!("{id} {label}").to_lowercase();
            let left = w["leftPercent"]
                .as_f64()
                .or_else(|| Some((100. - w["usedPercent"].as_f64()?).clamp(0., 100.)))?;
            let fallback = if label.is_empty() { id } else { label };
            let name = match driver {
                "antigravity" => agy_label(&id.to_lowercase())
                    .map(str::to_owned)
                    .unwrap_or_else(|| {
                        let win = if low.contains("5h") || low.contains("5-hour") {
                            "5h"
                        } else {
                            "7d"
                        };
                        if ["claude", "3p", "gpt"].iter().any(|k| low.contains(k)) {
                            format!("Claude+GPT {win}")
                        } else if low.contains("gemini") {
                            format!("Gemini {win}")
                        } else {
                            fallback.into()
                        }
                    }),
                "claudeAgent" => match id {
                    "five_hour" => "5h".into(),
                    "seven_day" => "7d".into(),
                    _ if id.starts_with("seven_day_") => {
                        let scope = Regex::new(r"(?i)^Weekly\s*[·\-]\s*")
                            .unwrap()
                            .replace(label, "");
                        let scope = scope.trim();
                        if scope.is_empty() {
                            id.into()
                        } else {
                            format!("{scope} 7d")
                        }
                    }
                    _ => fallback.into(),
                },
                "codex" => if ["5h", "five_hour", "session"]
                    .iter()
                    .any(|k| low.contains(k))
                {
                    "5h"
                } else {
                    "7d"
                }
                .into(),
                "cursor" => {
                    if matches!(id, "apiPercentUsed" | "totalPercentUsed") {
                        return None;
                    }
                    if (low.contains("weekly") || low.contains("7d"))
                        && s(&w["model"]).to_lowercase().starts_with("claude-opus-")
                    {
                        "Opus 7d"
                    } else {
                        "7d"
                    }
                    .into()
                }
                "opencode" => match id {
                    "go_rolling" => "Go 5h",
                    "go_weekly" => "Go 7d",
                    "go_monthly" => "Go Monthly",
                    _ => fallback,
                }
                .into(),
                _ => return None,
            };
            (!name.is_empty())
                .then(|| json!({"label":name,"left":left,"resets_at":ts(&w["resetsAt"])}))
        })
        .collect()
}
fn account(key: &str, wins: Vec<Value>, fetched: Option<f64>) -> Value {
    let (provider, name) = key.split_once(':').unwrap_or((key, ""));
    json!({"provider":provider,"name":name,"active":true,"windows":wins,"fetched_at":fetched})
}
fn trace(requested: &str) -> Map<String, Value> {
    let cursor = if requested.starts_with("cursor:") {
        requested
    } else {
        "cursor:main"
    };
    let mut accounts = Map::new();
    let Ok(mut file) = fs::File::open(telemetry_events_path()) else {
        return accounts;
    };
    let mut pos = file.metadata().map(|m| m.len()).unwrap_or(0);
    let stop = pos.saturating_sub(16 * 1024 * 1024);
    let mut rem = Vec::new();
    while pos > stop && accounts.len() < 5 {
        let step = (pos - stop).min(262144);
        pos -= step;
        let mut block = vec![0; step as usize];
        if file.seek(SeekFrom::Start(pos)).is_err() || file.read_exact(&mut block).is_err() {
            break;
        }
        block.append(&mut rem);
        let mut lines = block.split(|b| *b == b'\n');
        if pos > 0 {
            rem = lines.next().unwrap_or_default().to_vec();
        }
        for l in lines.rev() {
            if !std::str::from_utf8(l)
                .is_ok_and(|line| line.contains("provider.usage_limits.trace"))
            {
                continue;
            }
            let Ok(ev) = serde_json::from_slice::<Value>(l) else {
                continue;
            };
            if ev["event"] != "provider.usage_limits.trace" {
                continue;
            }
            let p = &ev["properties"];
            let driver = s(&p["driver"]);
            let key = match driver {
                "antigravity" => AGY,
                "claudeAgent" => CLAUDE,
                "codex" => "codex:main",
                "cursor" if cursor_account(p["instanceId"].as_str()) == cursor => cursor,
                "opencode" => "opencode:go",
                _ => continue,
            };
            if accounts.contains_key(key) {
                continue;
            }
            let wins = t3_windows(driver, windows(p));
            if !wins.is_empty() {
                accounts.insert(
                    key.into(),
                    account(key, wins, ts(&p["checkedAt"]).or_else(|| ts(&ev["ts"]))),
                );
            }
        }
    }
    accounts
}
fn merge(all: &mut Map<String, Value>, key: &str, mut new: Value) {
    if !new.is_object() {
        return;
    }
    if let Some(old) = all.get(key) {
        let t = ts(&new["fetched_at"]).unwrap_or(0.);
        let prev = ts(&old["fetched_at"]).unwrap_or(0.);
        if t < prev || windows(&new).is_empty() && !windows(old).is_empty() {
            return;
        }
        if t == prev {
            let extra: Vec<_> = windows(old)
                .iter()
                .filter(|w| !windows(&new).iter().any(|n| n["label"] == w["label"]))
                .cloned()
                .collect();
            if let Some(w) = new["windows"].as_array_mut() {
                w.extend(extra);
            }
        }
    }
    all.insert(key.into(), new);
}
pub(crate) fn account_cache() -> Value {
    read(&quota_cache_path())
}

fn sources(advisor: bool, key: &str, t: f64) -> Map<String, Value> {
    let mut all = Map::new();
    if advisor {
        let cache = account_cache();
        if let Some(accounts) = cache["accounts"].as_object() {
            all = accounts.clone()
        }
    }
    let mut cli = Value::Null;
    if advisor || key == AGY {
        let raw = read(&source(
            "NOPE_AGY_QUOTA",
            ".gemini/antigravity-cli/statusline-quota.json",
        ));
        let checked = ts(&raw["checkedAt"]);
        let mut wins = Vec::new();
        let mut seen = HashSet::new();
        for (id, b) in raw["quota"].as_object().into_iter().flatten() {
            let Some(label) = agy_label(&id.to_lowercase()) else {
                continue;
            };
            if b["disabled"] == true {
                continue;
            }
            if let Some(frac) = b["remaining_fraction"].as_f64()
                && seen.insert(label)
            {
                let reset = ts(&b["reset_time"]).or_else(|| {
                    Some(checked? + b["reset_in_seconds"].as_f64().filter(|n| *n > 0.)?)
                });
                wins.push(
                    json!({"label":label,"left":(100.*frac).clamp(0.,100.),"resets_at":reset}),
                );
            }
        }
        if !wins.is_empty() {
            merge(&mut all, AGY, account(AGY, wins, checked))
        }
        let raw = read(&source("NOPE_AGY_CLI_CACHE", "state/agy-cli-usage.json"));
        let parsed = &raw["parsed"]["accounts"];
        if ts(&parsed[AGY]["fetched_at"]).is_none_or(|ts| ts <= t + 300.) {
            cli = parsed.clone();
        }
        if !advisor {
            for (k, v) in cli.as_object().into_iter().flatten() {
                merge(&mut all, k, v.clone())
            }
        }
    }
    if advisor || matches!(key, AGY | CLAUDE) {
        let raw = read(&claude_limits_path());
        let wins: Vec<_> = windows(&raw)
            .iter()
            .filter(|w| !s(&w["label"]).is_empty() && w["left"].is_number())
            .map(|w| json!({"label":w["label"],"left":w["left"],"resets_at":ts(&w["resets_at"])}))
            .collect();
        if !wins.is_empty() {
            merge(
                &mut all,
                CLAUDE,
                account(CLAUDE, wins, ts(&raw["updated_at"])),
            )
        }
    }
    for (k, v) in trace(key) {
        merge(&mut all, &k, v)
    }
    if advisor {
        for (k, v) in cli.as_object().into_iter().flatten() {
            merge(&mut all, k, v.clone())
        }
    }
    all
}
fn exhausted<'a>(acct: &'a Value, labels: &[&str], t: f64) -> Option<(&'a str, f64, Option<f64>)> {
    let age = ts(&acct["fetched_at"]).map(|ts| t - ts);
    windows(acct).iter().find_map(|w| {
        let lbl = s(&w["label"]);
        let left = w["left"].as_f64()?;
        let rem = ts(&w["resets_at"]).map(|r| r - t);
        (labels.contains(&lbl)
            && left <= 2.
            && rem.is_none_or(|r| r > 0.)
            && if rem.is_some() {
                age.is_none_or(|s| s <= 604800.)
            } else {
                age.is_some_and(|s| s <= 900.)
            })
        .then_some((lbl, left, rem))
    })
}
fn readonly(path: PathBuf, ms: u64) -> Option<Connection> {
    if !path.is_file() {
        return None;
    }
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;
    db.busy_timeout(std::time::Duration::from_millis(ms)).ok()?;
    Some(db)
}
fn child_trip(instance: Option<&str>, t: f64) -> Option<Value> {
    let db = readonly(
        source("NOPE_T3_STATE_DB", ".t3/userdata/statev2.sqlite"),
        200,
    )?;
    let since = DateTime::from_timestamp(t as i64 - 86400, 0)?.to_rfc3339();
    let mut stmt=db.prepare("SELECT completed_at,json_extract(payload_json,'$.result') FROM orchestration_v2_projection_subagents WHERE driver='cursor' AND provider_instance_id=? AND status='failed' AND completed_at>=? AND json_extract(payload_json,'$.model') GLOB 'claude-opus-*' ORDER BY completed_at DESC").ok()?;
    let rows = stmt
        .query_map(
            [
                instance.filter(|s| !s.is_empty()).unwrap_or("cursor"),
                &since,
            ],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )
        .ok()?;
    for (time, result) in rows.flatten() {
        if let Some(v) = ts(&json!(time))
            && t - v >= 0.
            && t - v < 86400.
            && exclusion(&result)
        {
            return Some(json!({"tripped_at":v,"resets_at":v+86400.}));
        }
    }
    None
}
fn quota_reason(
    drv: &str,
    mdl: &str,
    instance: Option<&str>,
    policy: Option<&Policy>,
    evidence: &mut Value,
) -> Option<String> {
    let cursor = cursor_account(instance);
    let acct_key = if drv == "cursor" {
        cursor.as_str()
    } else {
        drv
    };
    if let Some(pol) = policy
        && let Some(rule) = pol.account_models.get(acct_key).or_else(|| {
            (drv == "cursor")
                .then(|| pol.account_models.get("cursor"))
                .flatten()
        })
        && !rule.allow.is_empty()
        && !rule.allow.iter().any(|a| a.eq_ignore_ascii_case(mdl))
    {
        if rule.allow.len() == 1 {
            *evidence = json!({"state":"checked","account":acct_key,"allowed_model":rule.allow[0]});
        } else {
            *evidence = json!({"state":"checked","account":acct_key,"allowed_models":rule.allow});
        }
        return Some(format_policy_block(
            "entitlement",
            rule.reason.as_deref(),
            &format!(
                "{acct_key} delegates require explicit model: {}",
                rule.allow.join(", ")
            ),
            false,
        ));
    }
    let canon_drv = match drv {
        "agy" => "antigravity",
        "claude" => "claudeagent",
        other => other,
    };
    if let Some(pol) = policy {
        for (d_key, rules) in &pol.driver_disallow {
            let dk = match d_key.to_ascii_lowercase().as_str() {
                "agy" => "antigravity".to_string(),
                "claude" => "claudeagent".to_string(),
                other => other.to_string(),
            };
            if dk == canon_drv
                && let Some(rule) = rules
                    .iter()
                    .find(|r| !r.pattern.is_empty() && mdl.contains(&r.pattern.to_lowercase()))
            {
                return Some(format_policy_block(
                    "routing",
                    rule.reason.as_deref(),
                    &format!(
                        "model matching '{}' is disallowed on {canon_drv}",
                        rule.pattern
                    ),
                    true,
                ));
            }
        }
    }
    let claude_fb = policy
        .and_then(|p| p.claude_fallback.as_deref())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(DEFAULT_CLAUDE_FALLBACK);
    let (key, mut label_vec, mut fallback): (&str, Vec<String>, String) = match drv {
        "agy" | "antigravity"
            if ["claude", "opus", "sonnet", "haiku", "3p", "gpt"]
                .iter()
                .any(|k| mdl.contains(k)) =>
        {
            (
                AGY,
                vec!["Claude+GPT 5h".into(), "Claude+GPT 7d".into()],
                claude_fb.to_owned(),
            )
        }
        "agy" | "antigravity"
            if mdl.contains("gemini")
                || matches!(
                    mdl,
                    "neon" | "carbon" | "helium" | "hydrogen" | "pro" | "flash"
                ) =>
        {
            (
                AGY,
                vec!["Gemini 5h".into(), "Gemini 7d".into()],
                "codex or claudeAgent".into(),
            )
        }
        "opencode" | "opencode-go"
            if !instance
                .unwrap_or("")
                .to_ascii_lowercase()
                .contains("openrouter")
                && !mdl.starts_with("openrouter") =>
        {
            (
                "opencode:go",
                vec!["Go 5h".into(), "Go 7d".into(), "Go Monthly".into()],
                "codex, claudeAgent, or native research".into(),
            )
        }
        "codex" => (
            "codex:main",
            vec!["5h".into(), "7d".into()],
            "claudeAgent or antigravity".into(),
        ),
        "claude" | "claudeagent" => (
            CLAUDE,
            vec!["5h".into(), "7d".into()],
            "antigravity (if 3P pool has headroom) or codex".into(),
        ),
        "cursor" => (
            cursor.as_str(),
            if mdl.starts_with("claude-opus-") {
                vec!["Opus 7d".into()]
            } else {
                vec!["7d".into()]
            },
            "codex or claudeAgent".into(),
        ),
        _ => return None,
    };
    let t = now();
    let accounts = sources(false, key, t);
    let acct = accounts.get(key).unwrap_or(&Value::Null);
    if key == CLAUDE {
        for w in windows(acct) {
            if let Some(scope) = s(&w["label"]).strip_suffix(" 7d")
                && !scope.is_empty()
                && mdl.contains(&scope.to_lowercase())
            {
                label_vec.push(s(&w["label"]).to_owned());
            }
        }
    }
    let label_refs: Vec<&str> = label_vec.iter().map(String::as_str).collect();
    let labels = label_refs.as_slice();
    let third = key == AGY && labels.first() == Some(&"Claude+GPT 5h");
    let mut trip = Value::Null;
    let mut cooldown_key = None;
    if third || drv == "cursor" && mdl.starts_with("claude-opus-") {
        let trip_key = if third {
            "antigravity:Claude+GPT".to_owned()
        } else {
            format!("{key}:claude-opus")
        };
        cooldown_key = Some(trip_key.clone());
        let trips = cooldowns(t);
        trip = trips.get(&trip_key).cloned().unwrap_or_default();
        if drv == "cursor"
            && let Some(child) = child_trip(instance, t)
            && child["tripped_at"].as_f64().unwrap_or(0.)
                > ts(&trip["tripped_at"]).unwrap_or(0.).max(
                    trips
                        .get(&format!("{trip_key}:included"))
                        .and_then(|v| ts(&v["tripped_at"]))
                        .unwrap_or(0.),
                )
        {
            trip = child;
        }
        if let Some(stamp) = ts(&trip["tripped_at"])
            && let Some(fetched) = ts(&acct["fetched_at"]).filter(|f| *f > stamp && *f <= t)
            && windows(acct).iter().any(|w| {
                (if drv == "cursor" {
                    w["label"] == "Opus 7d"
                } else {
                    labels.contains(&s(&w["label"]))
                }) && w["left"].as_f64().is_some_and(|n| n > 2.)
                    && ts(&w["resets_at"]).is_none_or(|r| r > t)
            })
        {
            let _ = update_cooldown(&trip_key, None, fetched);
            trip = cooldowns(t).remove(&trip_key).unwrap_or_default();
        }

        if exhausted(
            accounts.get(CLAUDE).unwrap_or(&Value::Null),
            &["5h", "7d"],
            t,
        )
        .is_some()
        {
            fallback = "codex (claudeAgent is also exhausted)".into();
        }
    }
    let wins: Map<_, _> = windows(acct)
        .iter()
        .filter(|w| labels.contains(&s(&w["label"])))
        .map(|w| {
            (
                s(&w["label"]).into(),
                json!({"left":w["left"],"reset_at":w["resets_at"]}),
            )
        })
        .collect();
    *evidence = json!({"state":"checked","account":key,"read_at":ts(&acct["fetched_at"]),"windows":wins,"cooldown_key":cooldown_key,"cooldown_until":trip["resets_at"]});
    if drv == "cursor" && !trip.is_null() {
        return Some("BLOCKED by nope (entitlement): this Cursor account excludes Claude Opus from weekly usage.".into());
    }
    let when = |rem: Option<f64>| {
        rem.filter(|n| *n > 0.).map_or_else(
            || "reset pending".into(),
            |r| format!("resets in {}", duration(r)),
        )
    };
    if let Some((label, left, rem)) = exhausted(acct, labels, t) {
        return Some(format!(
            "BLOCKED by nope (quota): {} {label} is exhausted ({left:.0}% left, {}). Delegate to {fallback} instead — do not retry this pool until reset (include 'nope-ok' in task to override).",
            key.split(':').next()?,
            when(rem)
        ));
    }
    (!trip.is_null()).then(||format!("BLOCKED by nope (quota): antigravity Claude+GPT recently hit Third-party quota reached ({}). Delegate to {fallback} instead — do not retry this pool until reset (include 'nope-ok' in task to override).",when(ts(&trip["resets_at"]).map(|r|r-t))))
}
fn json_arg(v: &Value) -> Value {
    let mut out = v.clone();
    for _ in 0..2 {
        if let Some(next) = out.as_str().and_then(|s| serde_json::from_str(s).ok()) {
            out = next
        } else {
            break;
        }
    }
    out
}
fn arg(v: &Value) -> String {
    let text = s(v);
    if text.trim().starts_with('"') {
        serde_json::from_str::<String>(text.trim())
            .unwrap_or_else(|_| text.trim().trim_matches('"').into())
    } else {
        text.into()
    }
}
pub fn evaluate_delegate(p: &Value, h: Harness) -> (Option<String>, Value) {
    let disabled = crate::core::ctx::env_var("NOPE_QUOTA_DISABLE").as_deref() == Ok("1")
        || crate::core::ctx::env_var("NOPE_ALLOW").as_deref() == Ok("1");
    let name = p["tool_name"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or(s(&p["toolCall"]["name"]))
        .to_lowercase();
    let mut args = json_arg(p.get("tool_input").unwrap_or(&p["toolCall"]["args"]));
    if name.ends_with("tool_call") {
        if arg(&args["name"]).trim().to_lowercase() != "delegate_task" {
            return (None, json!({"state":"unchecked"}));
        }
        args = json_arg(&args["arguments"]);
    } else if !name.contains("delegate_task") {
        return (None, json!({"state":"unchecked"}));
    }
    let bypass = disabled
        || arg(&args["task"]).to_lowercase().contains("nope-ok")
        || arg(&args["task"]).to_lowercase().contains("agent-guard-ok");
    if bypass && h != Harness::Agy {
        return (None, json!({"state":"unchecked"}));
    }
    let target = json_arg(&args["target"]);
    if !target.is_object() {
        return (None, json!({"state":"unchecked"}));
    }
    let instance = arg(&target["providerInstanceId"]);
    let instance = instance.trim();
    let driver = arg(&target["driverKind"]);
    let drv = [driver.trim(), instance]
        .into_iter()
        .find(|s| !s.is_empty())
        .unwrap_or(match h {
            Harness::Agy => "antigravity",
            Harness::Claude => "claudeAgent",
            _ => h.as_str(),
        })
        .to_lowercase();
    let model = arg(&target["model"]);
    let model = model.trim();
    let mdl = model.to_lowercase();
    let opts = json_arg(&target["options"]);
    let reasoning = arg(&opts["reasoningEffort"]).trim().to_lowercase();
    let policy = load_policy();
    let mut evidence = json!({"state":"unchecked"});
    let drv = if instance == "cursor" { "cursor" } else { &drv };
    let pool_reason = quota_reason(drv, &mdl, Some(instance), policy.as_ref(), &mut evidence);
    let reason = if bypass {
        evidence["override"] = json!(true);
        None
    } else if let Some(pol) = &policy
        && let Some(rule) = pol
            .disallow_models
            .iter()
            .find(|r| !r.pattern.is_empty() && mdl.contains(&r.pattern.to_lowercase()))
    {
        Some(format_policy_block(
            "routing",
            rule.reason.as_deref(),
            &format!("do not route to '{model}' — disallowed by policy"),
            true,
        ))
    } else if let Some(pol) = &policy
        && let Some(rule) = pol.require_reasoning_effort.iter().find(|r| {
            r.driver
                .as_deref()
                .is_none_or(|d| d.eq_ignore_ascii_case(drv))
                && !r.model.is_empty()
                && mdl.contains(&r.model.to_lowercase())
        })
        && (reasoning.is_empty()
            || rule
                .disallow
                .iter()
                .any(|d| d.eq_ignore_ascii_case(&reasoning)))
    {
        let drv_label = if drv == "codex" { "Codex" } else { drv };
        Some(format!(
            "BLOCKED by nope (routing): pass target.options={{'reasoningEffort': '{}'}} explicitly on {drv_label} {model} (include 'nope-ok' in task to override).",
            rule.suggest
        ))
    } else {
        pool_reason
    };
    (reason, evidence)
}

pub fn is_t3_delegate_tool(name: &str) -> bool {
    if matches!(
        name,
        "t3-code-direct.delegate_task" | "t3-code-direct.tool_call"
    ) {
        return true;
    }
    name.rsplit_once("__").is_some_and(|(server, tool)| {
        matches!(
            server,
            "mcp__t3-code"
                | "mcp__t3_code"
                | "mcp__t3-code_direct"
                | "mcp__t3_code_direct"
                | "mcp__t3-code-direct"
        ) && matches!(tool, "delegate_task" | "tool_call")
    })
}

pub fn delegate_hook(p: &Value, h: Harness) -> GuardAction {
    let (reason, evidence) = evaluate_delegate(p, h);
    if let Some(r) = reason {
        let tag = if r.contains("(routing)") {
            "routing"
        } else if r.contains("(entitlement)") {
            "entitlement"
        } else {
            "quota"
        };
        ctx::log_decision(
            &format!("{}-delegate", h.as_str()),
            "deny",
            tag,
            Some(p),
            Some(h.as_str()),
            (h == Harness::Agy).then_some(&evidence),
        );
        GuardAction::block(r)
    } else {
        if h == Harness::Agy {
            ctx::log_decision(
                "agy-delegate",
                "allow",
                "allowed",
                Some(p),
                Some("agy"),
                Some(&evidence),
            );
        }
        GuardAction::Allow
    }
}

#[derive(Clone, Copy)]
struct Pool {
    left: f64,
    rem: Option<f64>,
}
impl Pool {
    fn exhausted(self) -> bool {
        self.left <= 2. && self.rem.is_none_or(|n| n > 0.)
    }
    fn format(self, name: &str) -> String {
        format!(
            "{name} {:.0}%{}",
            self.left,
            self.rem
                .filter(|r| *r > 0.)
                .map(|r| format!(" ({})", duration(r)))
                .unwrap_or_default()
        )
    }
    fn when(self) -> String {
        self.rem
            .filter(|r| *r > 0.)
            .map(|r| format!(", resets in {}", duration(r)))
            .unwrap_or_default()
    }
    fn alert(self, name: &str, route: &str) -> String {
        format!(
            "{name} EXHAUSTED ({:.0}% left{}) — {route}",
            self.left,
            self.when()
        )
    }
}
fn grouped(mut digits: String) -> String {
    let mut i = digits.len();
    while i > 3 {
        i -= 3;
        digits.insert(i, ',');
    }
    digits
}
fn credits() -> String {
    let via = ctx::env_var("NOPE_AI_CLIENT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|s| format!(" via {s}"))
        .unwrap_or_default();
    let specs = [
        ("ANTHROPIC_API_KEY", "anthropic", "Claude"),
        ("OPENAI_API_KEY", "openai", "OpenAI"),
        ("GEMINI_API_KEY", "google-ai-studio", "Google"),
    ];
    let content = fs::read_to_string(source("NOPE_ENV_AI", ".env.ai")).unwrap_or_default();
    let keys: HashSet<_> = content
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.strip_prefix("export ").unwrap_or(l).split_once('='))
        .filter(|(_, v)| !v.trim().trim_matches('"').trim_matches('\'').is_empty())
        .map(|(k, _)| k.trim())
        .collect();
    let active: Vec<_> = specs
        .iter()
        .filter(|(k, _, _)| keys.contains(k))
        .map(|(_, _, name)| *name)
        .collect();
    let cf = read(&source("NOPE_CF_CACHE", "state/cf-gateway-usage.json"));
    let month = Utc::now().format("%Y-%m").to_string();
    let mut parts = Vec::new();
    if cf["month"] == month
        && let Some(providers) = cf["providers"].as_object()
    {
        let list: Vec<_> = specs
            .iter()
            .filter(|(k, id, _)| {
                active.is_empty() || keys.contains(k) || providers.contains_key(*id)
            })
            .map(|(_, id, name)| {
                let usage = &cf["providers"][*id];
                if let Some(count) = usage.as_u64() {
                    return format!("{name} {} reqs", grouped(count.to_string()));
                }
                let Some(spent) = usage["cost"].as_f64() else {
                    return format!("{name} cost unknown");
                };
                if let Some(cap) = usage["cap"].as_f64() {
                    format!(
                        "{name} \x24{spent:.2}/\x24{cap:.0} (\x24{:.0} left)",
                        (cap - spent).max(0.)
                    )
                } else {
                    format!("{name} \x24{spent:.2}")
                }
            })
            .collect();
        if !list.is_empty() {
            let gateway = cf["gateway"]
                .as_str()
                .filter(|s| !s.is_empty())
                .unwrap_or("default");
            parts.push(format!(
                "CF AI Gateway ({gateway} {month}): {}{via}",
                list.join(", ")
            ));
        }
    } else if !active.is_empty() {
        parts.push(format!("API accounts ({}{via})", active.join(", ")))
    }
    let colab = read(&source("NOPE_COLAB_CACHE", "state/colab-usage.json"));
    if let Some(v) = colab["balance"].as_f64().filter(|n| *n >= 5.) {
        let pretty = grouped(format!("{v:.0}"));
        parts.push(format!("Colab {pretty} CU observed"));
    }
    parts.join("; ")
}
fn opencode_spend() -> Option<f64> {
    let db = readonly(
        source("OPENCODE_DB", ".local/share/opencode/opencode.db"),
        500,
    )?;
    let now = Local::now();
    let start = Local
        .with_ymd_and_hms(now.year(), now.month(), 1, 0, 0, 0)
        .earliest()?
        .timestamp_millis();
    db.query_row("SELECT coalesce(sum(coalesce(json_extract(data,'$.cost'),0)),0) FROM message WHERE time_created>=? AND json_extract(data,'$.role')='assistant' AND json_extract(data,'$.providerID')='opencode-go'",[start],|r|r.get(0)).ok()
}
pub fn session_advisor(_: &Value) -> GuardAction {
    if crate::core::ctx::env_var("NOPE_QUOTA_DISABLE").as_deref() == Ok("1") {
        return GuardAction::Allow;
    }
    let t = now();
    let accounts = sources(true, "", t);
    let mut map = HashMap::new();
    let mut attention = Vec::new();
    let mut expiring = Vec::new();
    for (key, acct) in &accounts {
        let (kp, kn) = key.split_once(':').unwrap_or((key, ""));
        let provider = acct["provider"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or(kp);
        let name = acct["name"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or(kn);
        let label = if provider == "antigravity" || name.is_empty() {
            provider.to_string()
        } else {
            format!("{provider}:{name}")
        };
        if ts(&acct["fetched_at"])
            .or_else(|| ts(&acct["last_attempt"]))
            .is_some_and(|v| t - v > 86400.)
        {
            continue;
        }
        let active = acct["active"] == true;
        let err = s(&acct["error"]);
        if !err.is_empty() {
            attention.push(format!("{label} ({err})"))
        }
        let go_blocked =
            key == "opencode:go" && exhausted(acct, &["Go 5h", "Go 7d", "Go Monthly"], t).is_some();
        let mut idle = false;
        for w in windows(acct) {
            let title = s(&w["label"]);
            let Some(left) = w["left"].as_f64() else {
                continue;
            };
            let rem = ts(&w["resets_at"]).map(|v| v - t);
            if title == "Auto"
                && windows(acct).iter().any(|m| {
                    m["label"] == "Monthly"
                        && m["resets_at"] == w["resets_at"]
                        && m["left"].as_f64().is_some_and(|n| {
                            (n * 10.).round_ties_even() == (left * 10.).round_ties_even()
                        })
                })
            {
                continue;
            }
            let short = ["5h", "5-hour", "hourly", "burst", "session"]
                .iter()
                .any(|s| title.to_lowercase().contains(s));
            if active {
                map.insert((label.clone(), title), Pool { left, rem });
                if let Some(r) = rem.filter(|r| *r > 0. && *r <= 129600.)
                    && left >= 25.
                    && !go_blocked
                    && !short
                {
                    expiring.push((
                        r,
                        format!(
                            "{label} {title}: {left:.0}% left, resets in {}{}",
                            duration(r),
                            if err.is_empty() {
                                ""
                            } else {
                                " [login needs attention]"
                            }
                        ),
                    ));
                }
            } else if err.is_empty() && !short && left >= 95. && !idle {
                attention.push(format!("{label} {title}: {left:.0}% unused (inactive)"));
                idle = true;
            }
        }
    }
    let get = |a: &str, w: &str| map.get(&(a.to_owned(), w)).copied();
    let (g, g5) = (
        get("antigravity", "Gemini 7d"),
        get("antigravity", "Gemini 5h"),
    );
    let (a, mut a5) = (
        get("antigravity", "Claude+GPT 7d"),
        get("antigravity", "Claude+GPT 5h"),
    );
    let (c, c5) = (get("codex:main", "7d"), get("codex:main", "5h"));
    let (cl, cl5) = (get(CLAUDE, "7d"), get(CLAUDE, "5h"));
    let cursor = get("cursor:main", "7d").or_else(|| get("cursor:main", "Monthly"));
    let oc = ["Monthly", "7d", "5h"].map(|w| (w, get("opencode:go", &format!("Go {w}"))));
    let oc_live = oc.iter().any(|(_, p)| p.is_some());
    let oc_out = oc
        .iter()
        .find_map(|(w, p)| p.filter(|p| p.exhausted()).map(|p| (*w, p)));
    let spend = if oc_live { None } else { opencode_spend() };
    let cap = ctx::env_var("OPENCODE_GO_CAP_USD")
        .ok()
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(100.);
    let credits = credits();
    if accounts.is_empty() && spend.is_none() && credits.is_empty() {
        return GuardAction::Allow;
    }
    if !a5.is_some_and(Pool::exhausted)
        && !a.is_some_and(Pool::exhausted)
        && let Some(trip) = cooldowns(t).get("antigravity:Claude+GPT")
        && accounts
            .get(AGY)
            .and_then(|a| ts(&a["fetched_at"]))
            .is_none_or(|n| n <= ts(&trip["tripped_at"]).unwrap_or(0.))
    {
        a5 = Some(Pool {
            left: 0.,
            rem: ts(&trip["resets_at"]).map(|v| v - t),
        });
    }
    let mut pools = Vec::new();
    for (label, weekly, short) in [
        ("agy Gemini", g, g5),
        ("agy Claude+GPT", a, a5),
        ("codex", c, c5),
    ] {
        if let Some(p) = short.filter(|p| {
            if label == "codex" {
                weekly.is_none() || p.exhausted()
            } else {
                p.left < 25. && p.rem.is_none_or(|r| r > 0.)
                    || label == "agy Gemini" && weekly.is_none()
            }
        }) {
            let tail = weekly
                .map(|w| format!(" / 7d {:.0}%", w.left))
                .unwrap_or_default();
            pools.push(p.format(&format!("{label} 5h")) + &tail)
        } else if let Some(w) = weekly {
            pools.push(w.format(&format!("{label} 7d")))
        }
    }
    if let Some(p) = cl5.filter(|_| cl.is_none()) {
        pools.push(p.format("claude 5h"))
    }
    if let Some(w) = cl {
        pools.push(if let Some(s) = cl5.filter(|p| p.exhausted()) {
            format!("{} / 7d {:.0}%", s.format("claude 5h"), w.left)
        } else {
            format!(
                "claude 7d {:.0}%{}",
                w.left,
                w.rem
                    .filter(|r| *r > 0.)
                    .map(|r| format!(" ({})", duration(r)))
                    .unwrap_or_default()
            )
        });
    }
    let policy = load_policy();
    let cursor_allowed = policy
        .as_ref()
        .and_then(|p| p.account_models.get("cursor:main"))
        .filter(|r| !r.allow.is_empty())
        .map(|r| r.allow.join("/"));
    if let Some(w) = cursor {
        if let Some(allowed) = &cursor_allowed {
            pools.push(w.format(&format!("cursor/{allowed} only")));
        } else {
            pools.push(w.format("cursor 7d"));
        }
    }
    if let Some((label, p)) =
        oc_out.or_else(|| oc[..2].iter().find_map(|(w, p)| p.map(|p| (*w, p))))
    {
        pools.push(p.format(&format!("opencode-go {label}")))
    } else if let Some(n) = spend {
        pools.push(format!("opencode-go \x24{n:.0}/\x24{cap:.0}"))
    }
    let mut routes = Vec::new();
    if let Some(p) = cursor.filter(|p| p.exhausted()) {
        routes.push(p.alert("Cursor Models", "skip Cursor until reset"))
    }
    let claude_fb = policy
        .as_ref()
        .and_then(|p| p.claude_fallback.as_deref())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(DEFAULT_CLAUDE_FALLBACK);
    let spill = if cl.is_some_and(Pool::exhausted) || cl5.is_some_and(Pool::exhausted) {
        "codex (claudeAgent is also exhausted)"
    } else {
        claude_fb
    };
    if let Some((label, p)) = [("5h", a5), ("7d", a)]
        .into_iter()
        .find_map(|(l, p)| p.filter(|p| p.exhausted()).map(|p| (l, p)))
    {
        routes.push(p.alert(
            &format!("AGY Claude+GPT {label}"),
            &format!("DO NOT delegate 3P models to antigravity; route directly to {spill} instead"),
        ));
    } else if let Some(p) = a.filter(|p| p.left > 2.) {
        routes.push(format!(
            "AGY Claude+GPT 7d {:.0}% left — shared 3P pool available; spill to {claude_fb} immediately if either window reaches 2%",
            p.left
        ))
    }
    let other_max = [
        (!a5.is_some_and(Pool::exhausted) && !a.is_some_and(Pool::exhausted))
            .then_some(a.map(|p| p.left))
            .flatten(),
        (!g5.is_some_and(Pool::exhausted) && !g.is_some_and(Pool::exhausted))
            .then_some(g.map(|p| p.left))
            .flatten(),
        (!cl5.is_some_and(Pool::exhausted) && !cl.is_some_and(Pool::exhausted))
            .then_some(cl.map(|p| p.left))
            .flatten(),
    ]
    .into_iter()
    .flatten()
    .reduce(f64::max);
    if let Some(p) = c5.filter(|p| p.exhausted()) {
        routes.push(p.alert(
            "Codex 5h",
            "shift hard logic/debugging to antigravity or claudeAgent until reset",
        ))
    } else if let Some(p) = c {
        let n = p.left;
        if p.exhausted() {
            routes.push(p.alert("Codex 7d", "use antigravity or claudeAgent until reset"))
        } else if n < 20. {
            routes.push(if let Some(r) = p.rem.filter(|r| *r > 0. && *r <= 64800.) {
                format!(
                    "Codex 7d low ({n:.0}%, resets soon in {}) — fine to use up before reset; if exhausted early, fall back to antigravity or claudeAgent",
                    duration(r)
                )
            } else {
                format!(
                    "Codex 7d low ({n:.0}%{}) — reserve for visual/creative work & gnarly debugging; shift routine coding & review to claudeAgent or antigravity",
                    p.when()
                )
            })
        } else if other_max.is_some_and(|m| m >= n + 15.) {
            routes.push(format!(
                "Codex 7d {n:.0}% left — conserve for visual/motion/3D work & gnarly debugging; fuller pools available on claudeAgent or antigravity"
            ))
        } else if n >= 75. || (n >= 25. && other_max.is_some_and(|m| n > m)) {
            routes.push(format!(
                "Codex 7d {n:.0}% left (fuller pool) — headroom available to route backend, hard debugging, perf & cross-family review to codex"
            ))
        }
    }
    if let Some(p) = g5.filter(|p| p.exhausted()) {
        routes.push(p.alert("AGY Gemini 5h", "offload execution to claudeAgent or codex"))
    } else if let Some(p) = g.filter(|p| p.exhausted()) {
        routes.push(p.alert("AGY Gemini 7d", "avoid Gemini until reset"))
    } else if let Some(p) = g.filter(|p| p.left < 25.) {
        routes.push(format!(
            "AGY Gemini 7d low ({:.0}%) — offload coding/review/sweeps to fuller pools",
            p.left
        ))
    } else if let Some(p) = g.filter(|p| p.left >= 75.) {
        routes.push(format!(
            "AGY Gemini 7d {:.0}% left — plenty of headroom on antigravity Gemini",
            p.left
        ))
    }
    if let Some(p) = cl5.filter(|p| p.exhausted()) {
        routes.push(p.alert("Claude 5h", "avoid claudeAgent until reset"))
    } else if let Some(p) = cl.filter(|p| p.exhausted()) {
        routes.push(p.alert("Claude 7d", "avoid claudeAgent until reset"))
    } else if let Some(p) = cl.filter(|p| p.left >= 75.) {
        routes.push(format!(
            "Claude 7d {:.0}% left — plenty of headroom for coding, refactors & reviews on claudeAgent",
            p.left
        ))
    }
    const SIMPLE: &str = "strictly zero-risk simple/mechanical read-only tasks ONLY (bulk URL/doc collection, file inventory, plain summaries); never code, logic, or error-prone extraction";
    if let Some((label, p)) = oc_out {
        routes.push(p.alert(&format!("OpenCode Go {label}"), "skip opencode"))
    } else if oc_live && oc[0].1.is_none_or(|w| w.left >= 15.) {
        if let Some((label, p)) = oc[..2].iter().find_map(|(l, p)| p.map(|p| (*l, p))) {
            routes.push(format!(
                "OpenCode Go ({:.0}% {label} left) — {SIMPLE}",
                p.left
            ))
        }
    } else if let Some(n) = spend.filter(|n| cap > 0. && 100. * n / cap < 85.) {
        routes.push(format!(
            "OpenCode Go \x24{n:.0}/\x24{cap:.0} used — {SIMPLE}"
        ))
    }
    let mut lines = Vec::new();
    if !pools.is_empty() {
        lines.push(format!("- Pools: {}", pools.join(" | ")))
    }
    if let Some(pol) = &policy
        && !pol.advisor_notes.is_empty()
    {
        for note in &pol.advisor_notes {
            let trimmed = note.trim();
            if !trimmed.is_empty() {
                lines.push(format!("- {}", trimmed.trim_start_matches("- ").trim()));
            }
        }
    } else if let Some(allowed) = &cursor_allowed {
        lines.push(format!(
            "- Delegate on main Cursor only with {allowed}. Check the relevant pool before sending."
        ));
    } else if !pools.is_empty() {
        lines.push("- Check the relevant pool before delegating.".into());
    }
    expiring.sort_by(|a, b| a.0.total_cmp(&b.0));
    lines.extend(
        expiring
            .into_iter()
            .take(2)
            .map(|(_, s)| format!("- Expiring soon: {s} — use it or lose it.")),
    );
    lines.extend(routes.into_iter().map(|s| format!("- Route: {s}.")));
    if !credits.is_empty() {
        lines.push(format!("- Credits & GPU: {credits}."))
    }
    if !attention.is_empty() {
        attention.truncate(3);
        lines.push(format!("- Check accounts: {}.", attention.join("; ")))
    }
    if lines.is_empty() {
        GuardAction::Allow
    } else {
        GuardAction::Context(format!("## Quota advisor\n{}", lines.join("\n")))
    }
}
