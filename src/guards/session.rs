use crate::core::{ctx, event::GuardAction};
use chrono::Local;
use regex::Regex;
use serde_json::Value;
use std::{
    collections::HashSet,
    fs,
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write},
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::LazyLock,
    time::Duration,
};
const AUTO: &str = "# HANDOFF — auto-written by compaction";
fn read(path: &Path) -> io::Result<String> {
    fs::read(path).map(|b| String::from_utf8_lossy(&b).into_owned())
}
fn first(s: &str, n: usize) -> &str {
    &s[..s.char_indices().nth(n).map(|x| x.0).unwrap_or(s.len())]
}
fn last(s: &str, n: usize) -> &str {
    if n == 0 {
        ""
    } else {
        &s[s.char_indices().rev().nth(n - 1).map_or(0, |x| x.0)..]
    }
}
fn slug(s: &str) -> String {
    let s = Regex::new("[^A-Za-z0-9]+").unwrap().replace_all(s, "-");
    let s = s.trim_matches('-').to_ascii_lowercase();
    if s.is_empty() { "root".into() } else { s }
}
fn home(root: &Path) -> bool {
    root.canonicalize()
        .is_ok_and(|p| Some(p) == ctx::home_dir().canonicalize().ok())
}
fn attr<'a>(p: &'a Value, keys: &[&str]) -> &'a str {
    keys.iter()
        .find_map(|k| p[k].as_str().filter(|s| !s.is_empty()))
        .unwrap_or("")
}
fn relative(path: &Path, base: &Path) -> String {
    let a: Vec<_> = base.components().collect();
    let b: Vec<_> = path.components().collect();
    let n = a.iter().zip(&b).take_while(|(a, b)| a == b).count();
    let mut out = PathBuf::new();
    for _ in n..a.len() {
        out.push("..")
    }
    for c in &b[n..] {
        out.push(c)
    }
    out.to_string_lossy().into_owned()
}
fn recovery(root: &Path, sid: &str) -> PathBuf {
    ctx::state_dir()
        .join("handoffs")
        .join(slug(&root.to_string_lossy()))
        .join(format!("{}.md", slug(sid)))
}
fn excerpt(body: &str) -> String {
    if body.chars().count() <= 1800 {
        return body.to_owned();
    }
    const LABEL: &str = r"(?:[-*+]\s+)?(?:\*\*)?Next action\b(?:\s*\([^\n)]*\))?";
    let head = Regex::new(&format!(r"(?i)^#{{1,6}} +{LABEL}")).unwrap();
    let inline = Regex::new(&format!(r"(?i)^[ \t]*{LABEL}(?::\*\*|\*\*:|:)")).unwrap();
    let any = Regex::new(r"^#{1,6} ").unwrap();
    let mut sections = Vec::new();
    let mut lines = body.lines().peekable();
    while let Some(l) = lines.next() {
        if head.is_match(l) {
            let mut part = l.to_owned();
            while lines
                .peek()
                .is_some_and(|n| !any.is_match(n) && !inline.is_match(n))
            {
                part.push('\n');
                part += lines.next().unwrap();
            }
            sections.push(part);
        } else if inline.is_match(l) {
            sections.push(l.into());
        }
    }
    let share = (900 / sections.len().max(1)).saturating_sub(1);
    let act = sections
        .iter()
        .map(|v| first(v.trim(), share))
        .collect::<Vec<_>>()
        .join("\n");
    let act = first(&act, 900);
    let marker = "\n[Excerpt; read the file for remaining detail.]\n";
    let head = first(body, 1800 - marker.chars().count() - act.chars().count());
    // A Next action that starts inside the head would print twice; cut the head there.
    let head = sections
        .first()
        .and_then(|v| v.lines().next())
        .and_then(|l| head.find(l))
        .map_or(head, |i| &head[..i]);
    format!("{head}{marker}{act}")
}
fn compactions() -> String {
    read(&ctx::state_dir().join("compactions.log")).unwrap_or_default()
}
pub fn check_brief(p: &Value) -> GuardAction {
    let root = ctx::cwd(p);
    if home(&root) {
        return GuardAction::Allow;
    }
    let mut parts = Vec::new();
    for name in [
        "RULES.md",
        "BRIEF.md",
        "HANDOFF.md",
        "HANDOFF_CURRENT.md",
        "docs/BRIEF.md",
        "docs/HANDOFF.md",
    ] {
        if let Ok(body) = read(&root.join(name))
            && !body.starts_with(AUTO)
        {
            parts.push((name.to_owned(), body));
            if parts.len() == 3 {
                break;
            }
        }
    }
    let source = attr(p, &["source", "trigger"]);
    let sid = attr(p, &["session_id", "sessionId"]);
    let logs = if matches!(source, "resume" | "compact") {
        compactions()
    } else {
        String::new()
    };
    if source == "resume" && !sid.is_empty() {
        let path = recovery(&root, sid);
        if path.is_file() {
            let root_str = root.to_string_lossy();
            let root_key = slug(&root_str);
            let sid_key = slug(sid);
            let owner = logs
                .lines()
                .rev()
                .map(|l| l.split('\t').collect::<Vec<_>>())
                .find(|f| f.len() == 5 && slug(f[4]) == sid_key && slug(f[1]) == root_key);
            if owner.map_or(sid == sid_key, |f| f[1] == root_str && f[4] == sid)
                && let Ok(body) = read(&path)
            {
                parts.push((relative(&path, &root), body))
            }
        }
    }
    let ledger = (|| -> io::Result<String> {
        let mut file = fs::File::open(root.join("LEDGER.md"))?;
        file.seek(SeekFrom::Start(file.metadata()?.len().saturating_sub(2800)))?;
        let mut buf = Vec::new();
        file.read_to_end(&mut buf)?;
        let text = String::from_utf8_lossy(&buf);
        let lines: Vec<_> = text.lines().collect();
        Ok(lines[lines.len().saturating_sub(8)..]
            .join("\n")
            .trim()
            .to_owned())
    })()
    .unwrap_or_default();
    if parts.is_empty() && ledger.is_empty() {
        return GuardAction::Allow;
    }
    let mut out = vec!["## Project state (loaded automatically from disk)".to_string()];
    let n = if source == "compact" {
        let id = ctx::session_id(p);
        logs.lines()
            .filter(|l| l.rsplit('\t').next() == Some(&id))
            .count()
    } else {
        0
    };
    if n >= 6 {
        out.push(format!("\n### COMPACTION #{n} IN THIS SESSION — too long to stay coherent. Finish the current step, update HANDOFF.md (goal, status, Next action), then tell the user in one line to /clear and restart from it. Say it once; if the user says keep going, keep going."))
    } else if n >= 3 {
        out.push(format!("\n### COMPACTION #{n} IN THIS SESSION — context has been summarised {n} times. If a requirement or prior result is missing, recover that specific evidence from the handoff or source. Continue coherent work; this count alone does not require /clear."))
    }
    for (name, body) in parts {
        let short = excerpt(&body);
        let short = if short.contains("seeded by nope; unfilled")
            || short.contains("seeded by agent-guard; unfilled")
        {
            "(stub, never filled in — fill it before this session ends)"
        } else {
            short.trim_end()
        };
        out.push(format!("\n### {name}\n{short}"));
    }
    if !ledger.is_empty() {
        let tail = if ledger.chars().count() > 700 {
            format!(
                "[Excerpt; read LEDGER.md for earlier decisions.]\n{}",
                last(&ledger, 700)
            )
        } else {
            ledger
        };
        out.push(format!("\n### LEDGER.md (tail)\n{tail}"))
    }
    out.push("\nUse this state only when it matches the user's current task; the latest request wins. Read omitted details only as needed. Keep the current goal and Next action at the top of the project handoff, and update it before ending.".into());
    GuardAction::Context(out.join("\n"))
}
fn stale(path: &Path, seconds: u64) -> bool {
    fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .is_none_or(|t| t.elapsed().unwrap_or_default() >= Duration::from_secs(seconds))
}
fn detach(c: &mut Command) {
    c.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        c.pre_exec(|| {
            if libc::setsid() < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        });
    }
    let _ = c.spawn();
}
pub fn check_memmap(p: &Value) -> GuardAction {
    let raw_hint = ctx::env_var("NOPE_MEMORY_HINT").unwrap_or_default();
    let trimmed_hint = raw_hint.trim();
    let hints_disabled = matches!(
        trimmed_hint.to_ascii_lowercase().as_str(),
        "0" | "false" | "off"
    );
    let hint = if hints_disabled
        || matches!(
            trimmed_hint.to_ascii_lowercase().as_str(),
            "" | "1" | "true" | "on"
        ) {
        ""
    } else {
        trimmed_hint
    };
    let dir = ctx::state_dir().join("memnightly");
    if !ctx::is_headless()
        && let Ok(cmd_str) = ctx::env_var("NOPE_MEMNIGHTLY_CMD")
        && !cmd_str.trim().is_empty()
        && std::env::var_os("MEMNIGHTLY").is_none_or(|s| s.is_empty())
        && (stale(&dir.join("stamp"), 72000) || dir.join("retry.json").exists())
        && stale(&dir.join("last-try"), 7200)
    {
        let parts = super::privacy::split_shell(cmd_str.trim(), false)
            .unwrap_or_else(|| vec![cmd_str.trim().to_string()]);
        if let Some((first, rest)) = parts.split_first() {
            let prog = ctx::expand_tilde(first);
            if !prog.to_string_lossy().contains('/') || prog.is_file() {
                let mut cmd = Command::new(prog);
                cmd.args(rest);
                detach(&mut cmd);
            }
        }
    }
    // A first prompt is normally delivered separately. Some adapters include it at startup.
    if !ctx::is_headless()
        && !hints_disabled
        && let Some(prompt) = super::prompt::prompt_text(p, false)
    {
        let sid = ctx::session_id(p);
        if sid != "unknown"
            && ctx::claim_once(&format!("memhint.{sid}"))
            && let Some(h) = super::prompt::memory_hints(&prompt, &ctx::cwd(p))
        {
            return GuardAction::Context(if hint.is_empty() {
                h
            } else {
                format!("{hint}\n{h}")
            });
        }
    }
    if hint.is_empty() {
        GuardAction::Allow
    } else {
        GuardAction::Context(hint.to_string())
    }
}
pub fn check_cursor_rules(_: &Value) -> GuardAction {
    let mut paths: Vec<_> = fs::read_dir(ctx::home_dir().join(".cursor/rules"))
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.extension().is_some_and(|e| e == "mdc")
                && !p
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .starts_with('.')
        })
        .collect();
    paths.sort();
    let parts: Vec<_> = paths
        .iter()
        .filter_map(|p| read(p).ok())
        .map(|s| {
            let body = if let Some(t) = s.strip_prefix("---")
                && let Some(i) = t.find("\n---")
            {
                &t[i + 4..]
            } else {
                &s
            };
            body.trim().to_owned()
        })
        .collect();
    if parts.is_empty() {
        GuardAction::Allow
    } else {
        GuardAction::Context(parts.join("\n\n"))
    }
}
fn atomic(path: &Path, body: &str) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|s| !s.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(body.as_bytes())?;
    temp.persist(path)?;
    Ok(())
}
pub fn check_handoff_post_compact(p: &Value) -> GuardAction {
    let raw = attr(p, &["compact_summary", "compactSummary"]);
    let root = ctx::cwd(p);
    let rootstr = root.to_string_lossy();
    if raw.trim().is_empty()
        || rootstr.contains("/.claude/worktrees/")
        || rootstr.contains("/worktrees/agent-")
    {
        ctx::log_decision(
            "handoff",
            "skip",
            "no_summary_or_subagent",
            Some(p),
            None,
            None,
        );
        return GuardAction::Allow;
    }
    let sid = attr(p, &["session_id", "sessionId"]);
    let canonical = root.join("HANDOFF.md");
    let target = if !sid.is_empty() {
        recovery(&root, sid)
    } else if home(&root)
        || ![".git", "BRIEF.md", "HANDOFF.md"]
            .iter()
            .any(|k| root.join(k).exists())
        || read(&canonical).is_ok_and(|s| !s.starts_with(AUTO))
    {
        ctx::state_dir()
            .join("handoffs")
            .join(format!("{}.md", slug(&rootstr)))
    } else {
        canonical
    };
    let clean = Regex::new(r"(?is)<analysis>.*?</analysis>\s*|</?(summary|compact_summary)>")
        .unwrap()
        .replace_all(raw, "");
    let mut summary = clean.trim().to_owned();
    let heading = Regex::new(r"(?im)^[\s>#*_\-]*next action.*$").unwrap();
    if summary.chars().count() > 6000 {
        let tail = heading
            .find(&summary)
            .map(|m| first(summary[m.start()..].trim(), 1200))
            .unwrap_or("");
        let head = first(&summary, 5920 - tail.chars().count()).trim_end();
        let head = head.rsplit_once('\n').map_or(head, |p| p.0);
        summary =
            format!("{head}\n\n[trimmed to 6000 chars; LEDGER.md has the decisions]\n\n{tail}");
    }
    let next = Regex::new(r"(?i)^[\s>#*_\-]*next action[\s:*\-]*").unwrap();
    let lines: Vec<_> = summary.lines().collect();
    let has = lines.iter().enumerate().any(|(i, l)| {
        next.find(l).is_some_and(|m| {
            !l[m.end()..].trim().is_empty()
                || lines[i + 1..]
                    .iter()
                    .take_while(|n| !n.trim_start().starts_with('#'))
                    .any(|n| !n.trim().is_empty())
        })
    });
    let trigger = if p["trigger"] == "manual" {
        "manual"
    } else {
        "auto"
    };
    let timestamp = Local::now().format("%Y-%m-%dT%H:%M:%S").to_string();
    let stub = if has {
        ""
    } else {
        "\n\n## Next action\n(not captured — set on next turn)"
    };
    let body = format!(
        "{AUTO} {timestamp} (trigger={trigger})\n\n{}{stub}\n",
        summary.trim()
    );
    if let Ok(prev) = read(&target) {
        let _ = atomic(&target.with_extension("prev.md"), &prev);
    }
    if atomic(&target, &body).is_err() {
        return GuardAction::Allow;
    }
    ctx::log_decision("handoff", "write", "session_recovery", Some(p), None, None);
    let id = ctx::session_id(p);
    if let Ok(mut f) = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(ctx::state_dir().join("compactions.log"))
    {
        let _ = f.write_all(
            format!(
                "{timestamp}\t{rootstr}\t{trigger}\t{}\t{id}\n",
                raw.chars().count()
            )
            .as_bytes(),
        );
    }
    if !ctx::is_headless() && id != "unknown" {
        let n = compactions()
            .lines()
            .filter(|l| l.split('\t').nth(4) == Some(&id))
            .count();
        if n >= 3 && ctx::claim_once(&format!("compact-churn-{id}")) {
            ctx::log_decision("handoff", "nudge", "compaction-churn", Some(p), None, None);
            return GuardAction::Context(format!(
                "<nope>This session has compacted {n}x. Consider rolling into a fresh thread with \x60nope handoff-pack --session {id}\x60.</nope>"
            ));
        }
    }
    GuardAction::Allow
}

fn redact(text: &str) -> String {
    static SECRET: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{25,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._-]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----").unwrap()
    });
    SECRET.replace_all(text, "[REDACTED]").into_owned()
}
fn clean(text: &str) -> String {
    static TAGS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
        [
            "system-reminder",
            "user-prompt-submit-hook",
            "environment_context",
            "user_instructions",
            "in-app-browser-context",
            "recommended_plugins",
            "ide_context",
            "ide_opened_file",
            "local-command-caveat",
        ]
        .iter()
        .map(|tag| Regex::new(&format!(r"(?is)<{tag}\b.*?(</{tag}>|\z)")).unwrap())
        .collect()
    });
    let mut text = text.to_owned();
    for pat in TAGS.iter() {
        if pat.is_match(&text) {
            text = pat.replace_all(&text, "").into_owned()
        }
    }
    redact(
        Regex::new(r"^\s*#+\s*My request for Codex:\s*")
            .unwrap()
            .replace(&text, "")
            .trim(),
    )
}
fn detect(path: &Path) -> &'static str {
    let p = path.to_string_lossy();
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    if p.contains("/antigravity-cli/brain/") || name == "transcript.jsonl" {
        "agy"
    } else if p.contains("/.codex/") || name.starts_with("rollout-") {
        "codex"
    } else {
        "claude"
    }
}
fn transcripts(dir: &Path, agent: &str, recursive: bool, files: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        let name = e.file_name();
        let name = name.to_string_lossy();
        if name.starts_with('.') {
            continue;
        }
        if recursive
            && e.file_type().is_ok_and(|t| t.is_dir())
            && !matches!(name.as_ref(), "subagents" | "tool-results")
        {
            transcripts(&p, agent, true, files)
        } else if name.ends_with(".jsonl")
            && (agent == "claude" || name.starts_with("rollout-"))
            && p.is_file()
        {
            files.push(p)
        }
    }
}
fn find_transcript(
    path: Option<&str>,
    session: Option<&str>,
    cwd: Option<&str>,
    agent: &str,
) -> Option<PathBuf> {
    if let Some(p) = path {
        let p = ctx::expand_tilde(p);
        return p.is_file().then_some(p);
    }
    let mut files = Vec::new();
    let home = ctx::home_dir();
    if matches!(agent, "auto" | "claude") {
        transcripts(&home.join(".claude/projects"), "claude", true, &mut files)
    }
    if matches!(agent, "auto" | "codex") {
        transcripts(&home.join(".codex/sessions"), "codex", true, &mut files);
        transcripts(
            &home.join(".codex/archived_sessions"),
            "codex",
            false,
            &mut files,
        );
    }
    if matches!(agent, "auto" | "agy") {
        for e in fs::read_dir(home.join(".gemini/antigravity-cli/brain"))
            .into_iter()
            .flatten()
            .flatten()
        {
            let p = e.path().join(".system_generated/logs/transcript.jsonl");
            if p.is_file() {
                files.push(p)
            }
        }
    }
    files.sort_by_cached_key(|p| std::cmp::Reverse(p.metadata().and_then(|m| m.modified()).ok()));
    if let Some(s) = session.filter(|s| !s.is_empty()) {
        return files.into_iter().find(|f| f.to_string_lossy().contains(s));
    }
    if let Some(c) = cwd {
        let p = ctx::expand_tilde(c);
        let path = p.canonicalize().unwrap_or(p);
        let target = path.to_string_lossy();
        let slug = Regex::new("[^A-Za-z0-9]")
            .unwrap()
            .replace_all(&target, "-");
        for f in files.iter().take(200) {
            if detect(f) == "claude" && f.to_string_lossy().contains(slug.as_ref()) {
                return Some(f.clone());
            }
            if let Ok(file) = fs::File::open(f) {
                let mut b = Vec::new();
                if file.take(128000).read_to_end(&mut b).is_ok()
                    && first(&String::from_utf8_lossy(&b), 32000).contains(target.as_ref())
                {
                    return Some(f.clone());
                }
            }
        }
    }
    files.into_iter().next()
}
fn unquote(text: &str) -> String {
    if text.starts_with('"') && text.ends_with('"') && text.len() >= 2 {
        serde_json::from_str(text).unwrap_or_else(|_| text[1..text.len() - 1].into())
    } else {
        text.into()
    }
}
fn packet(path: &Path, agent: &str, max_tokens: i64) -> io::Result<String> {
    let mut turns = Vec::<(&str, String)>::new();
    let mut files = Vec::new();
    let mut seen = HashSet::new();
    let mut commands = Vec::new();
    let mut cwd = String::new();
    let (mut start, mut end) = (String::new(), String::new());
    let mut add_file = |p: &str| {
        if p.starts_with('/') && seen.insert(p.to_owned()) {
            files.push(p.to_owned());
        }
    };
    let mut add_cmd = |c: &str| {
        let c = redact(c).trim().replace('\n', " ");
        if !c.is_empty() {
            commands.push(first(&c, 180).to_owned())
        }
    };
    for line in BufReader::new(fs::File::open(path)?).split(b'\n') {
        let line = line?;
        let Ok(row) = serde_json::from_slice::<Value>(&line) else {
            continue;
        };
        let ts = attr(&row, &["timestamp", "created_at"]);
        if !ts.is_empty() {
            if start.is_empty() {
                start = ts.into()
            }
            end = ts.into();
        }
        match agent {
            "claude" => {
                if cwd.is_empty() {
                    cwd = attr(&row, &["cwd"]).into()
                }
                let m = &row["message"];
                let content = &m["content"];
                if m["role"] == "user" && row["isMeta"] != true {
                    let raw = if let Some(s) = content.as_str() {
                        s.to_owned()
                    } else {
                        content
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter(|b| b["type"] == "text")
                            .map(|b| attr(b, &["text"]))
                            .collect::<Vec<_>>()
                            .join("\n")
                    };
                    let t = clean(&raw);
                    if !t.is_empty() && !t.starts_with(['<', '[']) {
                        turns.push(("user", t))
                    }
                } else if m["role"] == "assistant" {
                    let mut texts = Vec::new();
                    for b in content.as_array().into_iter().flatten() {
                        if b["type"] == "text" && !attr(b, &["text"]).is_empty() {
                            texts.push(redact(attr(b, &["text"])).trim().to_owned())
                        } else if b["type"] == "tool_use" {
                            match attr(b, &["name"]) {
                                "Edit" | "Write" | "MultiEdit" | "NotebookEdit" => {
                                    add_file(attr(&b["input"], &["file_path"]))
                                }
                                "Bash" => add_cmd(attr(&b["input"], &["command"])),
                                _ => {}
                            }
                        }
                    }
                    if !texts.is_empty() {
                        turns.push(("assistant", texts.join("\n")))
                    }
                }
            }
            "codex" => {
                let p = &row["payload"];
                if row["type"] == "session_meta" && cwd.is_empty() {
                    cwd = attr(p, &["cwd"]).into()
                } else if p["type"] == "user_message" {
                    let t = clean(attr(p, &["message"]));
                    if !t.is_empty() {
                        turns.push(("user", t));
                    }
                } else if row["type"] == "response_item" && p["role"] == "assistant" {
                    let txt = p["content"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter(|b| {
                            matches!(attr(b, &["type"]), "output_text" | "text")
                                && !attr(b, &["text"]).is_empty()
                        })
                        .map(|b| redact(attr(b, &["text"])).trim().to_owned())
                        .collect::<Vec<_>>()
                        .join("\n");
                    if !txt.is_empty() {
                        turns.push(("assistant", txt));
                    }
                } else if p["type"] == "patch_apply_end" {
                    if let Some(path) = p["path"].as_str().filter(|s| !s.is_empty()) {
                        add_file(path)
                    } else if let Some(map) = p["changes"].as_object() {
                        for k in map.keys() {
                            add_file(k)
                        }
                    }
                } else if matches!(attr(p, &["type"]), "custom_tool_call" | "function_call")
                    && matches!(
                        attr(p, &["name"]),
                        "exec" | "exec_command" | "shell_command"
                    )
                {
                    let args = p
                        .get("arguments")
                        .filter(|a| !a.is_null() && a.as_str() != Some(""))
                        .unwrap_or(&p["input"]);
                    let obj = args
                        .as_str()
                        .filter(|s| s.starts_with('{'))
                        .and_then(|s| serde_json::from_str::<Value>(s).ok());
                    let v = obj.as_ref().unwrap_or(args);
                    add_cmd(v.as_str().unwrap_or_else(|| attr(v, &["cmd", "command"])));
                }
            }
            _ => {
                if row["type"] == "USER_INPUT" {
                    let raw = attr(&row, &["content"]);
                    static USER_REQUEST: LazyLock<Regex> = LazyLock::new(|| {
                        Regex::new(r"(?s)<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>").unwrap()
                    });
                    let t = USER_REQUEST
                        .captures(raw)
                        .map_or_else(|| clean(raw), |c| redact(c[1].trim()));
                    if !t.is_empty() {
                        turns.push(("user", t))
                    }
                } else if row["type"] == "PLANNER_RESPONSE" {
                    for tc in row["tool_calls"].as_array().into_iter().flatten() {
                        let args = &tc["args"];
                        match attr(tc, &["name"]) {
                            "edit_file"
                            | "write_file"
                            | "write_to_file"
                            | "replace_file_content"
                            | "multi_replace_file_content" => {
                                let fp = unquote(attr(args, &["Path", "TargetFile", "file_path"]));
                                add_file(&fp);
                                if cwd.is_empty() && fp.starts_with('/') {
                                    cwd = Path::new(&fp)
                                        .parent()
                                        .unwrap_or(Path::new("/"))
                                        .to_string_lossy()
                                        .into_owned();
                                }
                            }
                            "run_command" => {
                                add_cmd(&unquote(attr(args, &["CommandLine", "command"])))
                            }
                            _ => {}
                        }
                    }
                    let r = attr(&row, &["response", "content"]).trim();
                    if !r.is_empty() {
                        turns.push(("assistant", redact(r)))
                    }
                }
            }
        }
    }
    let sid = if agent == "agy" {
        path.ancestors().nth(3).and_then(Path::file_name)
    } else {
        path.file_stem()
    }
    .unwrap_or_default()
    .to_string_lossy();
    let mut header = vec![format!(
        "# Portable Handoff Packet ({agent} · \x60{sid}\x60)"
    )];
    for v in [&mut cwd, &mut start, &mut end] {
        if v.is_empty() {
            v.push('?')
        }
    }
    header.extend([
        format!("- **Workspace:** \x60{cwd}\x60"),
        format!("- **Span:** {start} → {end}"),
        format!(
            "- **Raw transcript (on-demand lookup):** \x60{}\x60",
            path.display()
        ),
        String::new(),
    ]);
    if let Some((_, t)) = turns.iter().find(|(r, _)| *r == "user") {
        header.extend([
            "## Original request".into(),
            first(t, 1600).into(),
            String::new(),
        ]);
    }
    for (title, list, n) in [
        ("Files touched", files, 40),
        ("Recent commands", commands, 20),
    ] {
        if !list.is_empty() {
            header.push(format!("## {title} ({} total)", list.len()));
            header.extend(
                list[list.len().saturating_sub(n)..]
                    .iter()
                    .map(|v| format!("- \x60{v}\x60")),
            );
            header.push(String::new())
        }
    }
    let head = header.join("\n");
    let rem = (max_tokens.saturating_mul(4).max(2000) as usize)
        .saturating_sub(head.chars().count() + 120)
        .max(800);
    let mut picked = Vec::new();
    let mut used = 0;
    for (role, text) in turns.iter().rev() {
        let clip = if text.chars().count() > 4000 {
            format!(
                "{}\n...[trimmed]...\n{}",
                first(text, 2000),
                last(text, 1500)
            )
        } else {
            text.clone()
        };
        let block = format!("### {role}\n{clip}\n");
        if used + block.chars().count() > rem {
            if picked.is_empty() {
                picked.push(format!(
                    "### {role}\n{}\n",
                    first(&clip, rem.saturating_sub(32).max(200))
                ));
            }
            break;
        }
        used += block.chars().count();
        picked.push(block);
    }
    picked.reverse();
    let mut out = vec![
        head,
        format!(
            "## Recent turns ({} of {}; {} earlier omitted — read raw transcript if needed)",
            picked.len(),
            turns.len(),
            turns.len() - picked.len()
        ),
        String::new(),
    ];
    out.extend(picked);
    Ok(format!("{}\n", out.join("\n").trim()))
}
pub fn run_handoff_pack_cli(args: &[String]) -> u8 {
    let (mut path, mut session, mut cwd, mut out) = (None, None, None, None);
    let (mut agent, mut budget, mut check) = ("auto", 16000, false);
    let mut args = args.iter().map(String::as_str);
    while let Some(arg) = args.next() {
        if arg == "--self-check" {
            check = true;
            continue;
        }
        if matches!(arg, "--help" | "-h") {
            println!(
                "handoff-pack [--path FILE] [--session ID] [--cwd DIR] [--agent auto|claude|codex|agy] [--max-tokens N] [--out FILE] [--self-check]"
            );
            return 0;
        }
        let (k, value) = arg
            .split_once('=')
            .map_or((arg, None), |(k, v)| (k, Some(v)));
        let Some(v) = value.or_else(|| args.next()) else {
            eprintln!("missing value for {k}");
            return 2;
        };
        match k {
            "--path" => path = Some(v),
            "--session" => session = Some(v),
            "--cwd" => cwd = Some(v),
            "--out" => out = Some(v),
            "--agent" if matches!(v, "auto" | "claude" | "codex" | "agy") => agent = v,
            "--max-tokens" => {
                let Ok(n) = v.parse() else {
                    eprintln!("invalid token budget");
                    return 2;
                };
                budget = n
            }
            _ => {
                eprintln!("invalid argument: {arg}");
                return 2;
            }
        }
    }
    if check {
        let result = (|| -> io::Result<bool> {
            let mut f = tempfile::NamedTempFile::new()?;
            let sample = format!("Build with sk-{}", "x".repeat(20));
            writeln!(
                f,
                "{}",
                serde_json::json!({"message":{"role":"user","content":sample}})
            )?;
            let p = packet(f.path(), "claude", 2000)?;
            Ok(p.contains("[REDACTED]")
                && !p.contains(&sample)
                && p.contains("## Original request"))
        })();
        if result.unwrap_or(false) {
            println!("handoff-pack: self-check OK");
            return 0;
        }
        return 1;
    }
    let Some(path) = find_transcript(path, session, cwd, agent) else {
        eprintln!("handoff-pack: no matching transcript found");
        return 1;
    };
    let agent = if agent == "auto" {
        detect(&path)
    } else {
        agent
    };
    match packet(&path, agent, budget) {
        Ok(body) => {
            if let Some(out) = out {
                let p = ctx::expand_tilde(out);
                if let Err(e) = atomic(&p, &body) {
                    eprintln!("{e}");
                    return 1;
                }
                let n = body.chars().count();
                println!("wrote {n} chars (~{} tok) -> {}", n / 4, p.display());
            } else {
                print!("{body}")
            }
            0
        }
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::excerpt;

    #[test]
    fn excerpt_prints_an_early_next_action_once() {
        let body = format!(
            "# H\n\n## Next action\n- do it\n\n## Notes\n{}",
            "x ".repeat(1500)
        );
        let out = excerpt(&body);
        assert_eq!(out.matches("## Next action").count(), 1, "{out}");
        assert!(out.contains("- do it") && out.starts_with("# H"));
    }
}
