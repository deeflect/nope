use crate::core::{ctx, event::Harness};
use regex::Regex;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs,
    io::{self, Read, Write},
};

macro_rules! re {
    ($pattern:literal) => {{
        static PATTERN: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        PATTERN.get_or_init(|| regex::Regex::new($pattern).unwrap())
    }};
}
pub(super) use re;

const LIMIT: usize = 1_000_000;
const MASK: &str = "[REDACTED]";
type Kinds = BTreeSet<&'static str>;
#[derive(Debug, Clone)]
pub enum PrivacyOutcome {
    Allow,
    Deny {
        reason: String,
    },
    Rewrite {
        updated_input: Value,
        reason: String,
    },
}

fn config() -> Option<Vec<String>> {
    let path = ctx::guard_dir().join("privacy/config.json");
    let f = match fs::File::open(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound && !path.is_symlink() => return Some(vec![]),
        other => other.ok()?,
    };
    if f.metadata().ok()?.len() > LIMIT as u64 {
        return None;
    }
    let mut buf = Vec::new();
    f.take(LIMIT as u64 + 1).read_to_end(&mut buf).ok()?;
    if buf.len() > LIMIT {
        return None;
    }
    let v: Value = serde_json::from_slice(&buf).ok()?;
    if v.as_object()?.len() != 1 {
        return None;
    }
    v["literals"]
        .as_array()?
        .iter()
        .map(|v| {
            v.as_str()
                .filter(|s| !s.is_empty() && s.chars().count() <= 4096)
                .map(str::to_owned)
        })
        .collect()
}

fn decoded(s: &str) -> String {
    let mut s = s.to_owned();
    for _ in 0..3 {
        if !s.contains('%') {
            break;
        }
        let mut bytes = Vec::with_capacity(s.len());
        let input = s.as_bytes();
        let mut i = 0;
        while i < input.len() {
            if input[i] == b'%'
                && let Some(hex) = s.get(i + 1..i + 3)
                && hex.bytes().all(|b| b.is_ascii_hexdigit())
            {
                bytes.push(u8::from_str_radix(hex, 16).unwrap());
                i += 3;
            } else {
                bytes.push(input[i]);
                i += 1
            }
        }
        let next = String::from_utf8_lossy(&bytes);
        if next == s {
            break;
        }
        s = next.into_owned();
    }
    s
}
fn email_pattern() -> &'static Regex {
    re!(r"(?i)\b[A-Zİı0-9._%+-]{1,64}@[A-Zİı0-9.-]{1,253}\.[A-Zİı]{2,63}\b")
}
fn pem_re() -> &'static Regex {
    re!(r"-----BEGIN ((?:[A-Z0-9]+ )*PRIVATE KEY)-----")
}
fn token_re() -> &'static Regex {
    re!(
        r"(?i)\b(?:gh[pousr]_[A-Za-zİı0-9_]{20,}|g[iİı]thub_pat_[A-Za-zİı0-9_]{20,}|sk-[A-Za-zİı0-9_-]{20,}|xox[baprs]-[A-Za-zİı0-9-]{10,}|AK[Iİı]A[0-9A-Zİı]{16})\b"
    )
}
/// True when `s` contains an API token or private key.
pub fn has_secret(s: &str) -> bool {
    token_re().is_match(s) || pem_re().is_match(s)
}
fn redact(value: &str, literals: &[String], email: bool) -> (String, Kinds) {
    let mut kinds = Kinds::new();
    let (pem, token) = (pem_re(), token_re());
    let expanded = decoded(value);
    if expanded != value {
        if pem.is_match(&expanded) {
            kinds.insert("private key");
        }
        if token.is_match(&expanded) {
            kinds.insert("token");
        }
        if email && expanded.contains('@') && email_pattern().is_match(&expanded) {
            kinds.insert("email");
        }
        if literals.iter().any(|l| expanded.contains(l)) {
            kinds.insert("personal literal");
        }
        if !kinds.is_empty() {
            return (MASK.into(), kinds);
        }
    }
    let mut s = String::new();
    let mut rest = value;
    while let Some(c) = pem.captures(rest) {
        let m = c.get(0).unwrap();
        s.push_str(&rest[..m.start()]);
        s.push_str(MASK);
        kinds.insert("private key");
        rest = rest[m.end()..]
            .split_once(&format!("-----END {}-----", &c[1]))
            .map_or("", |(_, r)| r);
    }
    s.push_str(rest);
    if token.is_match(&s) {
        s = token.replace_all(&s, MASK).into_owned();
        kinds.insert("token");
    }
    if email && s.contains('@') && email_pattern().is_match(&s) {
        s = email_pattern().replace_all(&s, MASK).into_owned();
        kinds.insert("email");
    }
    for l in literals {
        if s.contains(l) {
            s = s.replace(l, MASK);
            kinds.insert("personal literal");
        }
    }
    (s, kinds)
}
fn detect(v: &Value, l: &[String], k: &mut Kinds) {
    detect_depth(v, l, k, 0);
}
fn detect_depth(v: &Value, l: &[String], k: &mut Kinds, depth: u8) {
    match v {
        Value::Object(o) => {
            for (key, v) in o {
                k.extend(redact(key, l, false).1);
                detect_depth(v, l, k, depth)
            }
        }
        Value::Array(a) => {
            for v in a {
                detect_depth(v, l, k, depth)
            }
        }
        Value::String(s) => {
            k.extend(redact(s, l, false).1);
            // Decode JSON-encoded string values (e.g. AGY args with \uXXXX escapes) up to depth 2.
            if depth < 2 && s.contains('\\') {
                let t = s.trim();
                if matches!(t.as_bytes().first(), Some(b'"' | b'{' | b'['))
                    && let Ok(parsed) = serde_json::from_str::<Value>(t)
                {
                    detect_depth(&parsed, l, k, depth + 1);
                }
            }
        }
        _ => {}
    }
}
fn has_email(s: &str) -> bool {
    let s = decoded(s);
    s.contains('@') && email_pattern().is_match(&s)
}
fn emails(v: &Value) -> bool {
    v.as_str().is_some_and(has_email) || v.as_array().is_some_and(|a| a.iter().any(emails))
}
fn header(s: &str) -> bool {
    s.lines().any(|line| {
        line.split_once(':')
            .is_some_and(|(k, v)| k.trim().eq_ignore_ascii_case("user-agent") && has_email(v))
    })
}
fn headers(v: &Value) -> bool {
    match v {
        Value::String(s) => header(s),
        Value::Array(a)
            if a.len() == 2
                && a[0]
                    .as_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case("user-agent")) =>
        {
            emails(&a[1])
        }
        Value::Array(a) => a.iter().any(headers),
        Value::Object(_) => {
            v["name"]
                .as_str()
                .is_some_and(|s| s.eq_ignore_ascii_case("user-agent"))
                && emails(&v["value"])
        }
        _ => false,
    }
}
fn structured(v: &Value) -> bool {
    match v {
        Value::Object(o) => o.iter().any(|(k, v)| {
            (k.replace(['-', '_'], "").eq_ignore_ascii_case("useragent") && emails(v))
                || (k.eq_ignore_ascii_case("headers") && headers(v))
                || structured(v)
        }),
        Value::Array(a) => a.iter().any(structured),
        _ => false,
    }
}
// Split POSIX shell words without expansion. The user-agent lexer also emits runs of punctuation.
pub(super) fn split_shell(s: &str, punctuation: bool) -> Option<Vec<String>> {
    let mut it = s.chars().peekable();
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut started = false;
    while let Some(ch) = it.next() {
        if quote == Some(ch) {
            quote = None;
            continue;
        }
        if quote.is_none() && matches!(ch, '\'' | '"') {
            quote = Some(ch);
            started = true;
            continue;
        }
        if ch == '\\' && quote != Some('\'') {
            let Some(next) = it.next() else {
                return punctuation.then_some(words);
            };
            if quote == Some('"') && !matches!(next, '\\' | '"') {
                word.push('\\')
            }
            word.push(next);
            started = true;
            continue;
        }
        if quote.is_none() {
            let sep = |c: char| punctuation && ";&|()`\n".contains(c);
            if punctuation && ch == '#' && !started {
                let mut saw_newline = false;
                for c in it.by_ref() {
                    if c == '\n' {
                        saw_newline = true;
                        break;
                    }
                }
                if saw_newline {
                    words.push("\n".to_owned());
                }
                continue;
            }
            if sep(ch) || " \t\r\n".contains(ch) {
                if started {
                    words.push(std::mem::take(&mut word));
                    started = false
                }
                if sep(ch) {
                    let mut p = ch.to_string();
                    while it.peek().is_some_and(|&c| sep(c)) {
                        p.push(it.next().unwrap())
                    }
                    words.push(p);
                }
                continue;
            }
        }
        started = true;
        word.push(ch);
    }
    if quote.is_some() {
        return punctuation.then_some(words);
    }
    if started {
        words.push(word)
    }
    Some(words)
}
pub(super) fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_@%+=:,./-".contains(&b))
    {
        s.to_owned()
    } else {
        format!("'{}'", s.replace('\'', "'\"'\"'"))
    }
}
fn shell_ua(cmd: &str) -> bool {
    if !decoded(cmd).contains('@') {
        return false;
    }
    let mut client = "";
    let mut start = true;
    let mut wrapper_flags = false;
    let mut skip_wrapper_arg = false;
    let mut option = None;
    let Some(words) = split_shell(cmd, true) else {
        return false;
    };
    for w in &words {
        if !w.is_empty() && w.chars().all(|c| ";&|()`\n".contains(c)) {
            client = "";
            start = true;
            wrapper_flags = false;
            skip_wrapper_arg = false;
            option = None;
            continue;
        }
        if let Some(h) = option.take() {
            if if h { header(w) } else { has_email(w) } {
                return true;
            }
            continue;
        }
        if !client.is_empty() {
            if w == "--" {
                client = "";
                continue;
            }
            let (flag, mut value) = w
                .split_once('=')
                .map_or((w.as_str(), None), |(f, v)| (f, Some(v)));
            if flag == "--user-agent" {
                option = Some(false)
            } else if flag == "--header" && matches!(client, "curl" | "wget") {
                option = Some(true)
            } else {
                let short = match client {
                    "curl" => re!(r"(?s)^-[sSfILv]*([AH])(.*)$").captures(w),
                    "wget" => re!(r"(?s)^-(U)(.*)$").captures(w),
                    _ => None,
                };
                if let Some(c) = short {
                    option = Some(&c[1] == "H");
                    value = c.get(2).map(|m| m.as_str()).filter(|s| !s.is_empty())
                }
            }
            if let (Some(h), Some(v)) = (option, value) {
                if if h { header(v) } else { has_email(v) } {
                    return true;
                }
                option = None;
            }
        } else if start {
            if skip_wrapper_arg {
                skip_wrapper_arg = false;
                continue;
            }
            if matches!(
                w.as_str(),
                "command" | "env" | "exec" | "sudo" | "nohup" | "time"
            ) {
                wrapper_flags = true;
                continue;
            }
            if re!(r"^[A-Za-z_]\w*=").is_match(w) {
                continue;
            }
            if wrapper_flags && w.starts_with('-') {
                if matches!(
                    w.as_str(),
                    "-u" | "-g" | "-h" | "-p" | "-C" | "-U" | "--user" | "--group"
                ) {
                    skip_wrapper_arg = true;
                }
                continue;
            }
            wrapper_flags = false;
            let p = w.rsplit('/').next().unwrap_or("");
            if matches!(
                p,
                "curl"
                    | "wget"
                    | "chromium"
                    | "google-chrome"
                    | "chrome"
                    | "Chromium"
                    | "Google Chrome"
                    | "agent-browser"
            ) {
                client = p
            }
            start = false;
        }
    }
    false
}
fn hook_kinds(tool: &str, args: &Value, l: &[String]) -> Kinds {
    let mut k = Kinds::new();
    detect(args, l, &mut k);
    let field = match tool {
        "Bash" | "Shell" => Some("command"),
        "exec_command" | "functions.exec_command" => Some("cmd"),
        "agy:run_command" => Some("CommandLine"),
        _ => None,
    };
    if structured(args) || field.and_then(|f| args[f].as_str()).is_some_and(shell_ua) {
        k.insert("email");
    }
    k
}
fn safe_url(s: &str, l: &[String], curl: bool) -> Option<String> {
    let clean = s
        .trim_start_matches(|c: char| c <= ' ')
        .replace(['\t', '\n', '\r'], "");
    let (scheme, rest) = clean.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https") {
        return None;
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let host = &rest[..end];
    if host.is_empty()
        || host.contains('@')
        // Reject characters that introduce authority delimiters under NFKC.
        || host.chars().any(|c| "⁇⁈⁉℀℁℅℆⩴︓︖﹕﹖﹟﹫＃／：？＠".contains(c))
    {
        return None;
    }
    if host.contains(['[', ']']) {
        let (address, port) = host.strip_prefix('[')?.split_once(']')?;
        if !port.is_empty() && !port.starts_with(':') {
            return None;
        }
        let valid = if address.starts_with('v') {
            re!(r"^v[0-9A-Fa-f]+\..+$").is_match(address)
        } else {
            let (ip, zone) = address
                .split_once('%')
                .map_or((address, None), |(ip, z)| (ip, Some(z)));
            ip.parse::<std::net::Ipv6Addr>().is_ok()
                && zone.is_none_or(|z| !z.is_empty() && !z.contains('%'))
        };
        if !valid {
            return None;
        }
    }
    let (rest, frag) = rest[end..].split_once('#').unwrap_or((&rest[end..], ""));
    let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
    let sensitive = |v: &str| !redact(v, l, false).1.is_empty();
    if if curl {
        sensitive(host)
    } else {
        sensitive(&format!("{scheme}{host}{path}{frag}"))
    } {
        return None;
    }
    let mut result = format!(
        "{scheme}://{host}{}",
        if curl {
            redact(path, l, false).0.replace(MASK, "%5BREDACTED%5D")
        } else {
            path.to_owned()
        }
    );
    if !query.is_empty() {
        let mut sanitized = Vec::new();
        for item in query.split('&') {
            let (k, v) = item.split_once('=').unwrap_or((item, ""));
            if sensitive(k) {
                return None;
            }
            sanitized.push(if sensitive(v) {
                format!("{k}=%5BREDACTED%5D")
            } else {
                item.to_owned()
            })
        }
        result.push('?');
        result.push_str(&sanitized.join("&"));
    }
    if !frag.is_empty() {
        result.push('#');
        result.push_str(&if curl {
            redact(frag, l, false).0
        } else {
            frag.to_owned()
        })
    }
    Some(result)
}
fn rewrite_curl(cmd: &str, l: &[String]) -> Option<String> {
    if cmd.chars().any(|c| "$`|;&<>\\\n\r(){}#*![]".contains(c)) {
        return None;
    }
    let mut words = split_shell(cmd, false)?.into_iter();
    if words.next()?.as_str() != "curl" {
        return None;
    }
    let mut result = vec!["curl".to_owned(), "-q".to_owned()];
    let mut urls = 0;
    while let Some(word) = words.next() {
        if matches!(
            word.as_str(),
            "-s" | "-S" | "-f" | "-I" | "--silent" | "--show-error" | "--fail" | "--head"
        ) {
            result.push(word);
            continue;
        }
        if !word.starts_with('-') {
            urls += 1;
            result.push(safe_url(&word, l, true)?);
            continue;
        }
        let (flag, inline) = word
            .split_once('=')
            .map_or((word.as_str(), None), |(k, v)| (k, Some(v)));
        if inline.is_some() && !flag.starts_with("--") {
            return None;
        }
        let value = inline.map(str::to_owned).or_else(|| words.next())?;
        let val = match flag {
            "--url" => {
                urls += 1;
                safe_url(&value, l, true)?
            }
            "-A" | "--user-agent" => redact(&value, l, true).0,
            "-H" | "--header" => {
                let (k, v) = value.split_once(':')?;
                if !re!(r"^[A-Za-z-]+$").is_match(k)
                    || matches!(
                        k.to_ascii_lowercase().as_str(),
                        "host" | "authorization" | "proxy-authorization" | "cookie" | "set-cookie"
                    )
                    || v.trim_start().starts_with('@')
                {
                    return None;
                }
                format!(
                    "{k}:{}",
                    redact(v, l, k.eq_ignore_ascii_case("user-agent")).0
                )
            }
            _ => return None,
        };
        result.extend([flag.to_owned(), val]);
    }
    if urls != 1 || result.iter().any(|s| !redact(s, l, false).1.is_empty()) {
        return None;
    }
    Some(
        result
            .iter()
            .map(|s| shell_quote(s))
            .collect::<Vec<_>>()
            .join(" "),
    )
}
fn rewrite(v: &mut Value, l: &[String]) -> Option<()> {
    match v {
        Value::Object(o) => {
            for (k, v) in o {
                if !redact(k, l, false).1.is_empty() {
                    return None;
                }
                if let Some(s) = v.as_str()
                    && matches!(k.as_str(), "q" | "query" | "search_query" | "url")
                {
                    *v = json!(if k == "url" {
                        safe_url(s, l, false)?
                    } else {
                        redact(s, l, false).0
                    })
                } else {
                    rewrite(v, l)?
                }
            }
        }
        Value::Array(a) => {
            for v in a {
                rewrite(v, l)?
            }
        }
        Value::String(s) if !redact(s, l, false).1.is_empty() => return None,
        _ => {}
    }
    Some(())
}
fn decision(
    h: Harness,
    event: &Value,
    l: &[String],
) -> Option<(PrivacyOutcome, &'static str, Kinds)> {
    let empty_obj = json!({});
    let (tool, args) = if h == Harness::Agy {
        let call = &event["toolCall"];
        let name = call["name"].as_str().filter(|s| !s.is_empty())?;
        let local = matches!(
            name,
            "read_file"
                | "view_file"
                | "write_file"
                | "edit_file"
                | "write_to_file"
                | "replace_file_content"
                | "multi_replace_file_content"
        );
        let raw_args = if call["args"].is_null() {
            &empty_obj
        } else {
            &call["args"]
        };
        (
            if local {
                "Read".into()
            } else {
                format!("agy:{name}")
            },
            raw_args,
        )
    } else {
        (
            event["tool_name"].as_str()?.to_owned(),
            &event["tool_input"],
        )
    };
    args.as_object()?;
    let local = matches!(
        tool.as_str(),
        "Read"
            | "Glob"
            | "Grep"
            | "LS"
            | "Edit"
            | "Write"
            | "MultiEdit"
            | "NotebookEdit"
            | "apply_patch"
            | "Agent"
            | "Task"
            | "AskUserQuestion"
            | "SendMessage"
            | "SubagentHandback"
    );
    let k = if local {
        Kinds::new()
    } else {
        hook_kinds(&tool, args, l)
    };
    if k.is_empty() {
        return Some((PrivacyOutcome::Allow, "pass", k));
    }
    let reason = format!(
        "Privacy guard: {}",
        k.iter().copied().collect::<Vec<_>>().join(", ")
    );
    if h == Harness::Claude {
        let mut updated = args.clone();
        if tool == "Bash"
            && let Some(cmd) = args["command"].as_str().and_then(|s| rewrite_curl(s, l))
        {
            updated["command"] = json!(cmd);
            if hook_kinds(&tool, &updated, l).is_empty() {
                return Some((
                    PrivacyOutcome::Deny {
                        reason: format!("{reason}. Re-send this redacted command instead: {cmd}"),
                    },
                    "resend",
                    k,
                ));
            }
        }
        if matches!(tool.as_str(), "WebSearch" | "WebFetch")
            && rewrite(&mut updated, l).is_some()
            && hook_kinds(&tool, &updated, l).is_empty()
        {
            return Some((
                PrivacyOutcome::Rewrite {
                    updated_input: updated,
                    reason,
                },
                "rewrite",
                k,
            ));
        }
    }
    Some((PrivacyOutcome::Deny { reason }, "deny", k))
}
pub fn check_pre_tool(harness: Harness, raw_payload: &str) -> PrivacyOutcome {
    let event = (raw_payload.chars().count() <= LIMIT)
        .then(|| serde_json::from_str::<Value>(raw_payload).ok())
        .flatten();
    let (outcome, action, k) = match (event.as_ref(), config()) {
        (Some(e), Some(l)) => {
            decision(harness, e, &l).unwrap_or_else(|| malformed("malformed input"))
        }
        _ => malformed("malformed input or config"),
    };
    if action != "pass" {
        ctx::log_decision(
            "privacy",
            action,
            &k.into_iter().collect::<Vec<_>>().join(","),
            event.as_ref(),
            Some(harness.as_str()),
            None,
        )
    }
    outcome
}
fn malformed(tag: &'static str) -> (PrivacyOutcome, &'static str, Kinds) {
    (
        PrivacyOutcome::Deny {
            reason: format!("Privacy guard: {tag}"),
        },
        "deny",
        Kinds::from([tag]),
    )
}
pub fn run_cli(args: &[String]) -> u8 {
    let [mode] = args else { return 2 };
    let mut raw = String::new();
    let valid = io::stdin()
        .take((LIMIT * 4 + 1) as u64)
        .read_to_string(&mut raw)
        .is_ok()
        && raw.chars().count() <= LIMIT;
    if mode == "redact" {
        if valid && let Some(l) = config() {
            return if io::stdout()
                .write_all(redact(&raw, &l, true).0.as_bytes())
                .is_ok()
            {
                0
            } else {
                2
            };
        }
        print!("{MASK}");
        return 2;
    }
    let Some(h) = Harness::parse(mode) else {
        return 2;
    };
    let result = match check_pre_tool(h, if valid { &raw } else { "" }) {
        PrivacyOutcome::Allow => match h {
            Harness::Cursor => json!({"permission":"allow"}),
            Harness::Agy => json!({"decision":"allow"}),
            _ => json!({}),
        },
        PrivacyOutcome::Deny { reason } => match h {
            Harness::Cursor => {
                json!({"permission":"deny","user_message":reason,"agent_message":reason})
            }
            Harness::Agy => json!({"decision":"deny","reason":reason}),
            _ => {
                json!({"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":reason}})
            }
        },
        PrivacyOutcome::Rewrite { updated_input, .. } => {
            json!({"hookSpecificOutput":{"hookEventName":"PreToolUse","updatedInput":updated_input}})
        }
    };
    println!("{result}");
    0
}
