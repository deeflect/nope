const VAGUE: &str = r##"(?i)\b(make (it|this|them|everything) (better|good|proper|nice|clean|proper)|improve (it|this|the)|optimi[sz]e|fix (it|this|everything|all)|clean(\s?up| it up)|make sure (everything|it all|its all|it's all)|review (the|this|it|everything).{0,40}\b(fix|adjust|improve|optimi|update)|(check|analyz|analys)e? (the )?(current )?(state|app|project|system|code)|up to date|what (can|could) we (add|adjust|fix|improve)|refactor (it|this|everything)|modular)"##;
const BOUNDED: &str = r##"(?i)(done when|acceptance|success criteri|so that\b|until\b|must pass|should pass|passes\b|test[s]? pass|\bexactly\b|only\b.{0,30}\bfile|do not\b|don'?t\b touch|audit|send (an? )?(opus|sonnet|haiku|worker|agent|subagent)|cron|check properly)"##;
const KICK_NUDGE: &str = r##"<nope>
This opening request has no acceptance criterion.

State a one-line `Done when:` for the work and proceed immediately — do not wait
for confirmation and do not expand the request into a Goal/Constraints/Risk block.
Ask only if different readings of the ask would produce materially different work.
If the request is genuinely several tasks, do the first slice and say what's next.
</nope>"##;
const STRONG: &str = r##"(?:(?m)^Traceback \(most recent call last\))|(?:(?m)^\s*File "[^"]+", line \d+)|(?:\x1b\[[0-9;]*m)|(?:(?m)^npm ERR!)|(?:(?m)^\s+at [\w.$<>]+ \(.*:\d+:\d+\))"##;
const LINEWISE: &str = r##"(?:^\s*[\$%>]\s+\S)|(?:^\s*[➜❯]\s)|(?:^\s*>>>\s)|(?:^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})|(?:\b(ERROR|WARN|WARNING|INFO|DEBUG|TRACE|FATAL)\b.*\S)|(?:^\s*"[\w.-]+"\s*:\s)|(?:(?i)^\s*(at |from |caused by:))|(?:^\s*\S+\.(py|ts|tsx|js|jsx|go|rs|rb|java):\d+)|(?:(?i)error (TS|CS|E)\d+)"##;
const DUMP_NUDGE: &str = r##"<nope>Pasted dump detected: reduce to the relevant lines first, act on those, never echo it back.</nope>"##;
const CORRECTION: &str = r##"(?i)(\bstill\b|\bagain\b|\bsame (error|issue|thing|problem)\b|not work|doesn'?t work|didn'?t work|dont work|\bbroken\b|\bwrong\b|\bnope\b|^no\b|\bwtf\b|\bfix it\b|nothing (changed|happened|works)|\bstuck\b|\bwhy (is|does|did|isnt|isn't)\b|\bnot fixed\b|\bthis is (not|wrong)\b)"##;
const TAIL_NUDGE: &str = r##"<nope>
DEBUG TAIL: this is the 3rd correction prompt in a row on what looks like the same bug.
Say so in one line and offer, in this order: (a) ship without it, (b) park with the bug
written into notes, (c) hand the bug to a fresh subagent and move on. Then do
whatever the user picks — including "keep going". One stuck bug must not derail the session.
</nope>"##;

use crate::core::{
    ctx,
    event::{GuardAction, Harness},
    state::{DEFAULT_TTL_SECS, StateDb},
};
use regex::Regex;
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    path::Path,
    sync::LazyLock,
    time::{Duration, Instant},
};
fn unwrap_t3_user_request(s: String) -> String {
    if let Some(start) = s.rfind("<user_request>") {
        let after = &s[start + "<user_request>".len()..];
        if let Some(end) = after.find("</user_request>") {
            let inner = after[..end].trim();
            if !inner.is_empty() {
                return inner.to_owned();
            }
        }
    }
    s
}
pub(super) fn prompt_text(p: &Value, parts: bool) -> Option<String> {
    raw_prompt_text(p, parts).map(unwrap_t3_user_request)
}
fn raw_prompt_text(p: &Value, parts: bool) -> Option<String> {
    for k in [
        "prompt",
        "user_prompt",
        "userPrompt",
        "lastUserInput",
        "message",
        "text",
    ] {
        if let Some(s) = p[k].as_str().filter(|s| !s.trim().is_empty()) {
            return Some(s.to_owned());
        }
        if parts && let Some(arr) = p[k].as_array() {
            let text = arr
                .iter()
                .filter(|b| b["type"] == "text")
                .filter_map(|b| b["text"].as_str())
                .filter(|s| !s.trim().is_empty())
                .collect::<Vec<_>>()
                .join("\n");
            if !text.is_empty() {
                return Some(text);
            }
        }
    }
    None
}
fn field<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}
fn parse_http_endpoint(raw: &str) -> Option<(String, SocketAddr, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || matches!(
            trimmed.to_ascii_lowercase().as_str(),
            "off" | "0" | "false" | "none" | "disabled"
        )
    {
        return None;
    }
    if trimmed.starts_with("https://") {
        return None;
    }
    let without_scheme = trimmed.strip_prefix("http://").unwrap_or(trimmed);
    let (authority, path) = match without_scheme.split_once('/') {
        Some((a, rest)) => (a, format!("/{rest}")),
        None => (without_scheme, "/hint".to_string()),
    };
    if authority.is_empty() {
        return None;
    }
    let addr = if let Ok(sa) = authority.parse::<SocketAddr>() {
        sa
    } else if let Some(port_str) = authority.strip_prefix("localhost:") {
        SocketAddr::from(([127, 0, 0, 1], port_str.parse::<u16>().ok()?))
    } else if authority.eq_ignore_ascii_case("localhost") {
        SocketAddr::from(([127, 0, 0, 1], 80))
    } else {
        format!("{authority}:80").parse::<SocketAddr>().ok()?
    };
    Some((authority.to_string(), addr, path))
}

fn decode_http_json_body(resp_body: &str) -> Option<Value> {
    let trimmed = resp_body.trim();
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        return Some(v);
    }
    // Support simple single-chunk HTTP/1.1 Transfer-Encoding: chunked responses.
    if let Some((_, after_len)) = trimmed.split_once("\r\n") {
        let candidate = after_len
            .rsplit_once("\r\n0")
            .map_or(after_len, |(body, _)| body)
            .trim();
        if let Ok(v) = serde_json::from_str::<Value>(candidate) {
            return Some(v);
        }
    }
    None
}

fn memka_hint(prompt: &str, cwd: &Path) -> Result<Option<String>, ()> {
    let url = ctx::env_var("NOPE_MEMKA_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "http://127.0.0.1:8001/hint".to_string());
    let (host, addr, path) = parse_http_endpoint(&url).ok_or(())?;
    let deadline = Instant::now() + Duration::from_millis(60);
    let mut stream =
        TcpStream::connect_timeout(&addr, Duration::from_millis(25)).map_err(|_| ())?;
    let rem = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(())?;
    stream.set_write_timeout(Some(rem)).map_err(|_| ())?;
    let clipped_prompt = &prompt[..prompt.floor_char_boundary(prompt.len().min(16_384))];
    let body = json!({
        "prompt": clipped_prompt,
        "cwd": cwd.to_string_lossy(),
        "budget_bytes": 188,
    })
    .to_string();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).map_err(|_| ())?;
    let mut raw = Vec::with_capacity(512);
    let mut buf = [0u8; 1024];
    loop {
        let rem = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(())?;
        stream.set_read_timeout(Some(rem)).map_err(|_| ())?;
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() >= 16_384 {
                    break;
                }
            }
            Err(_) => return Err(()),
        }
    }
    let text = String::from_utf8_lossy(&raw);
    let (headers, resp_body) = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))
        .ok_or(())?;
    let status = headers.lines().next().unwrap_or("");
    if !status.contains(" 200") {
        return Err(());
    }
    let parsed = decode_http_json_body(resp_body).ok_or(())?;
    let Some(obj) = parsed.as_object() else {
        return Err(());
    };
    if !obj.contains_key("hints") {
        return Err(());
    }
    if obj["hints"].is_null() {
        return Ok(None);
    }
    let hints = obj["hints"].as_str().ok_or(())?.trim();
    if hints.is_empty() {
        return Ok(None);
    }
    if hints.starts_with("<memory-hints>") {
        Ok(Some(hints.to_owned()))
    } else {
        Ok(Some(format!("<memory-hints>\n{hints}\n</memory-hints>")))
    }
}

fn bm_index_hints(prompt: &str, cwd: &Path) -> Option<String> {
    let bm_path = ctx::state_dir().join("bm-index.json");
    if !bm_path.is_file() {
        return None;
    }
    let rows: Vec<Value> = serde_json::from_slice(&fs::read(&bm_path).ok()?).ok()?;
    static WORDS: LazyLock<Regex> = LazyLock::new(|| Regex::new("[a-z][a-z0-9]+").unwrap());
    static STOP: LazyLock<HashSet<&str>> = LazyLock::new(|| {
        "the this that with from into about make check review please project should have what when and for can you our does update work need status current state next action".split_whitespace().collect()
    });
    let text = prompt.chars().take(6000).collect::<String>().to_lowercase();
    let words: Vec<_> = WORDS.find_iter(&text).map(|m| m.as_str()).collect();
    let query: HashSet<_> = words
        .iter()
        .copied()
        .filter(|w| !STOP.contains(w))
        .collect();
    let phrases: Vec<_> = words
        .windows(2)
        .take(24)
        .filter(|p| p.iter().all(|w| query.contains(w)))
        .map(|p| p.join(" "))
        .collect();
    let cwd = cwd.to_string_lossy().to_lowercase();
    let dirs: HashSet<_> = cwd.split('/').collect();
    let scratch = if cwd.contains("/.t3/scratch/") {
        format!("-{}-", cwd.rsplit('/').next()?)
    } else {
        String::new()
    };
    let mut ranked = Vec::new();
    for row in &rows {
        let project = field(row, "project").to_lowercase();
        let terms = if let Some(terms) = row["terms"].as_str().filter(|t| !t.is_empty()) {
            terms.to_owned()
        } else {
            WORDS
                .find_iter(
                    &format!(
                        "{} {} {project}",
                        row["title"].as_str()?,
                        row["folder"].as_str()?
                    )
                    .to_lowercase(),
                )
                .map(|m| m.as_str())
                .collect::<Vec<_>>()
                .join(" ")
        };
        let overlap = terms
            .split_whitespace()
            .filter(|w| query.contains(w))
            .collect::<HashSet<_>>()
            .len();
        let local = !project.is_empty()
            && project != "general"
            && (dirs.contains(project.as_str()) || scratch.contains(&format!("-{project}-")));
        if overlap > 0 || local {
            let score = 3
                * (overlap + usize::from(local) + usize::from(query.contains(project.as_str())))
                + 2 * usize::from(phrases.iter().any(|p| terms.contains(p)));
            ranked.push((score, field(row, "date"), row["path"].as_str()?, row));
        }
    }
    ranked.sort_by(|a, b| (b.0, b.1, b.2).cmp(&(a.0, a.1, a.2)));
    let mut picks: Vec<_> = ranked.into_iter().take(4).map(|r| r.3).collect();
    let targets: HashSet<_> = picks
        .iter()
        .flat_map(|r| {
            r["links"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_lowercase)
        })
        .collect();
    if let Some(link) = rows.iter().find(|r| {
        targets.contains(&field(r, "path").to_lowercase())
            || targets.contains(&field(r, "title").to_lowercase())
    }) && picks.first() != Some(&link)
    {
        picks.retain(|r| *r != link);
        picks.insert(1, link);
        picks.truncate(4);
    }
    let mut budget = 188 - "<memory-hints>\n</memory-hints>".len();
    let mut lines = Vec::new();
    for (i, row) in picks.iter().enumerate() {
        let room = budget - 1 - 30 * (picks.len() - 1 - i);
        let path = row["path"].as_str()?;
        let title = row["title"].as_str()?;
        static NON_PRINTABLE: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"[[\p{C}\p{Z}]&&[^ ]]").unwrap());
        if [path, title]
            .iter()
            .any(|s| s.is_empty() || s.contains('<') || NON_PRINTABLE.is_match(s))
        {
            continue;
        }
        let label = if path.len() <= room {
            path.to_owned()
        } else if title.len() <= room {
            title.to_owned()
        } else {
            let prefix = &title[..title.floor_char_boundary(room.saturating_sub(3))];
            format!(
                "{}…",
                prefix
                    .rsplit_once(' ')
                    .map(|p| p.0)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(prefix)
            )
        };
        budget -= 1 + label.len();
        lines.push(label);
    }
    (!lines.is_empty()).then(|| format!("<memory-hints>\n{}\n</memory-hints>", lines.join("\n")))
}

pub fn memory_hints(prompt: &str, cwd: &Path) -> Option<String> {
    if ctx::env_var("NOPE_MEMORY_HINT").ok().is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "off"
        )
    }) {
        return None;
    }
    match memka_hint(prompt, cwd) {
        Ok(res) => res,
        Err(()) => bm_index_hints(prompt, cwd),
    }
}
pub fn check_kick(p: &Value) -> GuardAction {
    if ctx::is_headless() {
        return GuardAction::Allow;
    }
    let sid = ctx::session_id(p);
    let Some(prompt) = prompt_text(p, false).filter(|_| sid != "unknown") else {
        return GuardAction::Allow;
    };
    let mut out = Vec::new();
    if ctx::claim_once(&format!("memhint.{sid}"))
        && let Some(h) = memory_hints(&prompt, &ctx::cwd(p))
    {
        out.push(h)
    }
    static V: LazyLock<Regex> = LazyLock::new(|| Regex::new(VAGUE).unwrap());
    static B: LazyLock<Regex> = LazyLock::new(|| Regex::new(BOUNDED).unwrap());
    if ctx::claim_once(&format!("kick.{sid}"))
        && prompt.chars().count() <= 1200
        && !Regex::new(r"(?i)\.md\b|HANDOFF|BRIEF|SPEC|read .*and execute")
            .unwrap()
            .is_match(&prompt)
        && !B.is_match(&prompt)
        && V.is_match(&prompt)
    {
        ctx::log_decision("kickcheck", "nudge", "vague-opener", Some(p), None, None);
        out.push(KICK_NUDGE.into());
    }
    if out.is_empty() {
        GuardAction::Allow
    } else {
        GuardAction::Context(out.join("\n"))
    }
}
pub fn check_dump(p: &Value) -> GuardAction {
    if ctx::is_headless() {
        return GuardAction::Allow;
    }
    let Some(text) = prompt_text(p, true).filter(|s| !crate::core::ctx::has_override(s)) else {
        return GuardAction::Allow;
    };
    let limit = |k, default| {
        ctx::env_var(k)
            .ok()
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(default)
    };
    let n = text.lines().count();
    if (n as i64) < limit("NOPE_DUMP_LINES", 40)
        && text.chars().count() as i64 <= limit("NOPE_DUMP_CHARS", 3000)
    {
        return GuardAction::Allow;
    }
    static STR: LazyLock<Regex> = LazyLock::new(|| Regex::new(STRONG).unwrap());
    static LINE: LazyLock<Regex> = LazyLock::new(|| Regex::new(LINEWISE).unwrap());
    if STR.is_match(&text)
        || n >= 8 && text.lines().filter(|s| LINE.is_match(s)).count() >= (n / 5).max(5)
    {
        ctx::log_decision("dumpcheck", "nudge", "pasted-dump", Some(p), None, None);
        GuardAction::Context(DUMP_NUDGE.into())
    } else {
        GuardAction::Allow
    }
}
fn streak(sid: &str, text: &str) -> rusqlite::Result<u8> {
    let mut db = super::subagent::state_connection()?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let key = format!("tail-{sid}");
    let last = format!("tail-last-{sid}");
    let t = StateDb::now_secs();
    let get = |k: &str| {
        tx.query_row(
            "SELECT value FROM kv WHERE key=? AND expires_at>?",
            params![k, t],
            |r| r.get::<_, String>(0),
        )
        .optional()
    };
    let hash = ctx::sha256_hex(text);
    if get(&last)?.as_deref() == Some(&hash) {
        return Ok(0);
    }
    static PAT: LazyLock<Regex> = LazyLock::new(|| Regex::new(CORRECTION).unwrap());
    let n = if text.chars().count() <= 240
        && !text.starts_with('<')
        && !crate::core::ctx::has_override(text)
        && PAT.is_match(text)
    {
        get(&key)?
            .and_then(|s| s.parse::<u8>().ok())
            .unwrap_or(0)
            .min(5)
            + 1
    } else {
        0
    };
    for (k, v) in [(last, hash), (key, n.to_string())] {
        tx.execute(
            "INSERT OR REPLACE INTO kv(key,value,updated_at,expires_at) VALUES(?,?,?,?)",
            params![k, v, t, t + DEFAULT_TTL_SECS],
        )?;
    }
    tx.commit()?;
    Ok(n)
}
pub fn check_tail(p: &Value) -> GuardAction {
    if ctx::is_headless() {
        return GuardAction::Allow;
    }
    let sid = ctx::session_id(p);
    let Some(txt) = prompt_text(p, true).filter(|_| sid != "unknown") else {
        return GuardAction::Allow;
    };
    if streak(&sid, txt.trim()).unwrap_or(0) >= 3 && ctx::claim_once(&format!("tailnudge-{sid}")) {
        ctx::log_decision("tailcheck", "nudge", "debug-tail", Some(p), None, None);
        GuardAction::Context(TAIL_NUDGE.into())
    } else {
        GuardAction::Allow
    }
}

fn translate_via_addr(addr: SocketAddr, body: &str) -> Option<String> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(80)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(850)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
    let req = format!(
        "POST /translate HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream.write_all(req.as_bytes()).ok()?;
    let mut raw = Vec::with_capacity(1024);
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw);
    let (_, resp_body) = text.split_once("\r\n\r\n")?;
    let parsed: Value = serde_json::from_str(resp_body.trim()).ok()?;
    let inject = parsed["inject"].as_str()?.trim();
    if inject.is_empty() {
        None
    } else {
        Some(inject.to_owned())
    }
}

fn translator_enabled() -> bool {
    if ctx::env_var("NOPE_NO_TRANSLATE").ok().is_some_and(|v| {
        !matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "" | "0" | "false" | "off"
        )
    }) {
        return false;
    }
    let cfg_path = ctx::guard_dir().join("translator/config.json");
    if let Ok(bytes) = fs::read(&cfg_path) {
        let Ok(cfg) = serde_json::from_slice::<Value>(&bytes) else {
            return false;
        };
        return !cfg["mode"]
            .as_str()
            .is_some_and(|m| m.trim().eq_ignore_ascii_case("off"));
    }
    ctx::env_var("NOPE_TRANSLATOR_ADDR")
        .ok()
        .is_some_and(|s| !s.trim().is_empty())
}

pub fn check_translate(p: &Value, harness: Harness) -> GuardAction {
    if ctx::is_headless() || !translator_enabled() {
        return GuardAction::Allow;
    }
    let Some(raw) = raw_prompt_text(p, true) else {
        return GuardAction::Allow;
    };
    if raw.trim_start().starts_with("[T3 Code:") {
        return GuardAction::Allow;
    }
    let txt = unwrap_t3_user_request(raw);
    let trimmed = txt.trim();
    if trimmed.is_empty()
        || trimmed.starts_with(['/', '!', '<'])
        || trimmed.starts_with("[T3 Code:")
    {
        return GuardAction::Allow;
    }
    let addr: SocketAddr = ctx::env_var("NOPE_TRANSLATOR_ADDR")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 7742)));
    let cwd = p["cwd"]
        .as_str()
        .or_else(|| p["workspacePath"].as_str())
        .unwrap_or("");
    let body = json!({
        "session_id": ctx::session_id(p),
        "harness": harness.as_str(),
        "cwd": cwd,
        "prompt": trimmed,
    })
    .to_string();
    match translate_via_addr(addr, &body) {
        Some(inject) => GuardAction::Context(inject),
        None => GuardAction::Allow,
    }
}

#[cfg(test)]
mod translate_tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn fail_open_when_daemon_unreachable() {
        let dead = SocketAddr::from(([127, 0, 0, 1], 1));
        assert_eq!(translate_via_addr(dead, "{}"), None);
    }

    #[test]
    fn injects_brief_from_local_daemon() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf);
            let resp = r#"{"inject":"<intent-brief>personal os = iPad</intent-brief>"}"#;
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp.len(),
                resp
            );
            sock.write_all(http.as_bytes()).unwrap();
        });
        let got = translate_via_addr(addr, r#"{"prompt":"personal os app"}"#);
        handle.join().unwrap();
        assert_eq!(
            got.as_deref(),
            Some("<intent-brief>personal os = iPad</intent-brief>")
        );
    }
}
