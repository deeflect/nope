use super::{
    bigread, deploy, gitguard,
    privacy::{has_secret, re, shell_quote, split_shell},
    skills,
};
use crate::core::{ctx, event::GuardAction};
use serde_json::Value;
use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    rc::Rc,
};

/// printf / `$'..'` escape decoding: \xHH, \uHHHH, octal and the single-letter escapes.
fn c_unescape(s: &str) -> String {
    let b = s.as_bytes();
    let (mut out, mut i) = (Vec::with_capacity(b.len()), 0);
    while i < b.len() {
        if b[i] != b'\\' || i + 1 >= b.len() {
            out.push(b[i]);
            i += 1;
            continue;
        }
        let c = b[i + 1];
        i += 2;
        let (radix, max) = match c {
            b'x' => (16, 2),
            b'u' => (16, 4),
            b'U' => (16, 8),
            b'0'..=b'7' => {
                i -= 1; // the digit itself is part of the octal number
                (8, 3)
            }
            _ => (0, 0),
        };
        if radix == 0 {
            match c {
                b'n' => out.push(b'\n'),
                b't' => out.push(b'\t'),
                b'r' => out.push(b'\r'),
                b'a' => out.push(7),
                b'b' => out.push(8),
                b'e' | b'E' => out.push(27),
                b'f' => out.push(12),
                b'v' => out.push(11),
                b'\\' | b'\'' | b'"' => out.push(c),
                _ => out.extend([b'\\', c]),
            }
            continue;
        }
        let digits = b[i..]
            .iter()
            .take(max)
            .take_while(|d| (**d as char).is_digit(radix))
            .count();
        let n = u32::from_str_radix(std::str::from_utf8(&b[i..i + digits]).unwrap(), radix).ok();
        i += digits;
        match (n, c) {
            (Some(n), b'u' | b'U') => {
                out.extend(char::from_u32(n).unwrap_or('\u{FFFD}').to_string().bytes())
            }
            (Some(n), _) => out.push(n as u8),
            (None, _) => out.extend([b'\\', c]),
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}
fn b64_decode(s: &str) -> Option<String> {
    let (mut acc, mut bits, mut out) = (0u32, 0, vec![]);
    for c in s.trim().bytes().filter(|c| !c.is_ascii_whitespace()) {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            _ => return None,
        };
        acc = acc << 6 | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8)
        }
    }
    (!out.is_empty()).then(|| String::from_utf8_lossy(&out).into_owned())
}
fn unquote(s: &str) -> String {
    if let Some(v) = s.strip_prefix("$'").and_then(|s| s.strip_suffix('\'')) {
        return c_unescape(v);
    }
    split_shell(s, false)
        .and_then(|v| v.into_iter().next())
        .unwrap_or_else(|| s.to_owned())
}

type Bodies = Rc<RefCell<Vec<String>>>;
/// A segment `commands` emits for a heredoc that never meets its delimiter.
const UNCLOSED: &str = "\0unclosed-heredoc";
/// `s` ends in a `\` that escapes the newline after it, not an escaped `\\`.
fn continues(s: &str) -> bool {
    (s.len() - s.trim_end_matches('\\').len()) % 2 == 1
}
/// A segment `commands` emits where it cannot tell where a quote, `$(…)`, backtick or `${…}` ends.
const UNREAD: &str = "\0unread-quote";
/// Past a `'…'` or `$'…'` body starting at `i`; `\` escapes only in `$'…'`.
fn quote_end(s: &[u8], mut i: usize, escapes: bool) -> Option<usize> {
    loop {
        i = match *s.get(i)? {
            b'\'' => return Some(i + 1),
            b'\\' if escapes => i + 2,
            _ => i + 1,
        }
    }
}
/// Past a backtick body: bash and zsh end it at the next unescaped backtick, whatever quotes it holds.
fn tick_end(s: &[u8], mut i: usize) -> Option<usize> {
    loop {
        i = match *s.get(i)? {
            b'`' => return Some(i + 1),
            b'\\' => i + 2,
            _ => i + 1,
        }
    }
}
/// Past `((…))` starting at its first `(`; quotes, escapes or a newline inside are not modelled.
fn arith_end(s: &[u8], mut i: usize) -> Option<usize> {
    let mut open = 0;
    loop {
        match *s.get(i)? {
            b'(' => open += 1,
            b')' if open == 1 => return Some(i + 1),
            b')' => open -= 1,
            b'\'' | b'"' | b'`' | b'\\' | b'\n' => return None,
            _ => {}
        }
        i += 1
    }
}
/// Past `"…"` whose body starts at `i`, reading `$(…)`, `${…}` and backticks nested in it.
fn dq_end(s: &[u8], mut i: usize, depth: u8, legacy: bool) -> Option<usize> {
    loop {
        i = match *s.get(i)? {
            b'"' => return Some(i + 1),
            b'\\' => i + 2,
            b'`' => tick_end(s, i + 1)?,
            b'$' => dollar_end(s, i, depth, legacy, true)?,
            _ => i + 1,
        }
    }
}
/// Past `$(…)`, `$((…))` or `${…}` at `i`, or just past the `$`.
fn dollar_end(s: &[u8], i: usize, depth: u8, legacy: bool, dq: bool) -> Option<usize> {
    if depth > 32 {
        return None;
    }
    match (s.get(i + 1), s.get(i + 2)) {
        (Some(b'('), Some(b'(')) => arith_end(s, i + 1),
        (Some(b'('), _) => Some(subst_end(s, i + 2, depth + 1, legacy)? + 1),
        (Some(b'{'), _) => brace_end(s, i + 2, depth + 1, legacy, dq),
        (Some(b'\''), _) if !dq => quote_end(s, i + 2, true),
        _ => Some(i + 1),
    }
}
/// Past `${…}` whose body starts at `i`. Where bash and zsh read it differently, None.
fn brace_end(s: &[u8], mut i: usize, depth: u8, legacy: bool, dq: bool) -> Option<usize> {
    loop {
        i = match *s.get(i)? {
            b'}' => return Some(i + 1),
            // zsh counts a nested `{` unquoted and bash does not; bash reads `'` as a quote inside "…${…}", zsh as a letter.
            b'{' if !dq => return None,
            b'\'' if dq => return None,
            b'\'' => quote_end(s, i + 1, false)?,
            b'\\' => i + 2,
            b'"' => dq_end(s, i + 1, depth, legacy)?,
            b'`' => tick_end(s, i + 1)?,
            b'$' => dollar_end(s, i, depth, legacy, dq)?,
            _ => i + 1,
        }
    }
}
/// Where the shell word at `i` ends. None when a quote has no clear end.
fn word_end(s: &[u8], mut i: usize, depth: u8, legacy: bool) -> Option<usize> {
    while let Some(&c) = s.get(i) {
        i = match c {
            b' ' | b'\t' | b'\n' | b';' | b'&' | b'|' | b'(' | b')' | b'<' | b'>' => break,
            b'\\' => i + 2,
            b'\'' => quote_end(s, i + 1, false)?,
            b'"' => dq_end(s, i + 1, depth, legacy)?,
            b'`' => tick_end(s, i + 1)?,
            // An unquoted `$(` stays split into `$` and `(` for the reader below.
            b'$' if s.get(i + 1) != Some(&b'(') => dollar_end(s, i, depth, legacy, false)?,
            _ => i + 1,
        }
    }
    Some(i.min(s.len()))
}
/// The `)` that closes a `$(` whose text starts at `i`. `legacy` reads heredoc bodies as code,
/// as bash 3.2 does inside `$(…)`. None when unclosed or not modelled.
fn subst_end(s: &[u8], mut i: usize, depth: u8, legacy: bool) -> Option<usize> {
    let (mut open, mut cases, mut first) = (0, 0, true);
    let mut pending: Vec<(String, bool, bool)> = vec![];
    while i < s.len() {
        match s[i] {
            b' ' | b'\t' => i += 1,
            b'\n' => {
                i += 1;
                first = true;
                for (delimiter, strip, quoted) in pending.drain(..) {
                    loop {
                        if i >= s.len() {
                            return None;
                        }
                        let mut end = s[i..]
                            .iter()
                            .position(|&c| c == b'\n')
                            .map_or(s.len(), |e| i + e);
                        while !quoted
                            && end < s.len()
                            && continues(&String::from_utf8_lossy(&s[i..end]))
                        {
                            end = s[end + 1..]
                                .iter()
                                .position(|&c| c == b'\n')
                                .map_or(s.len(), |e| end + 1 + e);
                        }
                        let line = String::from_utf8_lossy(&s[i..end]).replace("\\\n", "");
                        i = end + 1;
                        if (if strip {
                            line.trim_start_matches('\t')
                        } else {
                            &line
                        }) == delimiter
                        {
                            break;
                        }
                    }
                }
            }
            b'#' => {
                i = s[i..]
                    .iter()
                    .position(|&c| c == b'\n')
                    .map_or(s.len(), |e| i + e)
            }
            b'(' if s.get(i + 1) == Some(&b'(') => i = arith_end(s, i)?,
            b'(' => (open, i, first) = (open + 1, i + 1, true),
            b')' if open > 0 => (open, i) = (open - 1, i + 1),
            // A `pat)` inside `case … esac` does not close the `$(`.
            b')' if cases > 0 => (i, first) = (i + 1, true),
            b')' => return Some(i),
            b'<' if s.get(i + 1) == Some(&b'<') && s.get(i + 2) != Some(&b'<') => {
                let strip = s.get(i + 2) == Some(&b'-');
                i += if strip { 3 } else { 2 };
                while matches!(s.get(i), Some(b' ' | b'\t')) {
                    i += 1
                }
                let end = word_end(s, i, depth, legacy)?;
                let word = String::from_utf8_lossy(&s[i..end]).into_owned();
                if word.is_empty() {
                    return None;
                }
                if !legacy {
                    pending.push((
                        unquote(&word) + if word.ends_with('\r') { "\r" } else { "" },
                        strip,
                        word.contains(['\'', '"', '\\']),
                    ))
                }
                i = end
            }
            b'<' if s.get(i + 1) == Some(&b'<') => i += 3,
            b';' | b'&' | b'|' => (i, first) = (i + 1, true),
            b'<' | b'>' => i += 1,
            _ => {
                let end = word_end(s, i, depth, legacy).filter(|e| *e > i)?;
                let w = &s[i..end];
                if first && w == b"case" {
                    cases += 1
                } else if w == b"esac" && cases > 0 {
                    cases -= 1
                }
                first = matches!(
                    w,
                    b"do"
                        | b"then"
                        | b"else"
                        | b"elif"
                        | b"if"
                        | b"while"
                        | b"until"
                        | b"!"
                        | b"{"
                        | b"time"
                );
                i = end
            }
        }
    }
    None
}
/// The outermost `$(…)` bodies in a word, as the shell reads them; single-quoted text is skipped.
fn subst_bodies(t: &str) -> Vec<&str> {
    let s = t.as_bytes();
    let (mut out, mut i, mut dq) = (vec![], 0, false);
    while i < s.len() {
        let next = match s[i] {
            b'"' => {
                dq = !dq;
                Some(i + 1)
            }
            b'\\' => Some(i + 2),
            b'\'' if !dq => quote_end(s, i + 1, false),
            b'$' if !dq && s.get(i + 1) == Some(&b'\'') => quote_end(s, i + 2, true),
            b'`' => tick_end(s, i + 1),
            b'$' if s.get(i + 1) == Some(&b'(') && s.get(i + 2) != Some(&b'(') => {
                subst_end(s, i + 2, 0, false).map(|e| {
                    out.push(&t[i + 2..e]);
                    e + 1
                })
            }
            _ => Some(i + 1),
        };
        // One pass: text past a quote with no end is not read again.
        let Some(n) = next else { break };
        i = n
    }
    out
}
fn commands(cmd: &str) -> Vec<(Vec<String>, Bodies)> {
    let token = re!(
        r#"^(?:[ \t]+|\#[^\n]*|\n|&&|\|\||<(?:\\\n)*<(?:\\\n)*<|<(?:\\\n)*<(?:(?:\\\n)*-)?|>>|>\||[;&|()<>])"#
    );
    let b = cmd.as_bytes();
    let mut pos = 0;
    let mut segment: Vec<String> = Vec::new();
    let mut bodies = Bodies::default();
    let mut result = Vec::new();
    let mut pending: Vec<(String, bool, bool, Bodies)> = Vec::new();
    // Open parens; true inside `$((…))` or `((…))`, where `<<` is a shift, not a heredoc.
    let mut parens: Vec<bool> = Vec::new();
    let mut shifted = false; // a `<<` read as a shift inside the open `((`
    while pos < cmd.len() {
        let start = pos;
        pos = match token.find(&cmd[pos..]) {
            Some(m) => pos + m.end(),
            None => {
                let end = word_end(b, pos, 0, false).filter(|e| *e > pos);
                // bash 3.2 reads a heredoc body inside "$(…)" as code: a word it ends elsewhere hides text.
                let legacy = || word_end(b, pos, 0, true);
                match end {
                    Some(e) if !cmd[pos..e].contains("<<") || legacy().is_none_or(|l| l == e) => e,
                    _ => {
                        result.push((vec![UNREAD.into(), start.to_string()], Bodies::default()));
                        break;
                    }
                }
            }
        };
        let t = &cmd[start..pos];
        let t = if t == ">|" { ">" } else { t };
        if matches!(t, "\n" | ";" | "&&" | "||" | "|" | "&") {
            // zsh reads an unclosed `((`/`$((` as subshells, so that `<<` may start a heredoc.
            if t == "\n" && shifted && parens.last() == Some(&true) {
                result.push((vec![UNCLOSED.into()], Bodies::default()));
                break;
            }
            let mut next = Bodies::default();
            if let Some(head) = segment.first() {
                if t == "|" {
                    let a = segment
                        .iter()
                        .skip(1)
                        .map(|x| unquote(x))
                        .collect::<Vec<_>>();
                    // stdin of this stage: the pipe/heredoc bodies plus a `<<<` here-string operand
                    let stdin = || {
                        let mut v = bodies.borrow().clone();
                        v.extend(a.iter().skip_while(|x| *x != "<<<").nth(1).cloned());
                        v
                    };
                    match unquote(head).as_str() {
                        // Decoders hand their output to the next stage, so `| base64 -d | sh` is inspected as `sh`.
                        "base64"
                            if a.iter()
                                .any(|x| matches!(x.as_str(), "-d" | "-D" | "--decode")) =>
                        {
                            next.borrow_mut()
                                .extend(stdin().iter().filter_map(|x| b64_decode(x)))
                        }
                        "rev" => next.borrow_mut().extend(stdin().iter().map(|x| {
                            x.lines()
                                .map(|l| l.chars().rev().collect::<String>())
                                .collect::<Vec<_>>()
                                .join("\n")
                        })),
                        "printf" if a.first().is_some_and(|f| !f.contains('%')) => {
                            next.borrow_mut().push(c_unescape(&a[0]))
                        }
                        "cat" if a.is_empty() || matches!(a[0].as_str(), "<<" | "<<-") => {
                            next = bodies.clone()
                        }
                        // `cat x.sh | bash` runs the file's lines, as `. x.sh` does.
                        "cat"
                            if a.iter()
                                .all(|x| !x.starts_with('-') && !x.contains(['<', '>'])) =>
                        {
                            next.borrow_mut()
                                .extend(a.iter().map(|f| format!(". {}", shell_quote(f))))
                        }
                        "echo" => next.borrow_mut().push(a.join(" ")),
                        "printf"
                            if a.first()
                                .is_some_and(|s| matches!(s.as_str(), "%s" | "%s\\n")) =>
                        {
                            next.borrow_mut().push(a[1..].join(if a[0] == "%s" {
                                ""
                            } else {
                                "\n"
                            }))
                        }
                        _ => {}
                    }
                }
                result.push((std::mem::take(&mut segment), bodies.clone()));
            }
            bodies = next;
            if t == "\n" {
                for (delimiter, strip, quoted, dest) in pending.drain(..) {
                    let start = pos;
                    let mut closed = false;
                    while pos < cmd.len() {
                        let old = pos;
                        let mut end = cmd[pos..].find('\n').map_or(cmd.len(), |i| pos + i);
                        // An unquoted body joins `\`-newline before the delimiter is matched; a quoted one never does.
                        while !quoted && end < cmd.len() && continues(&cmd[pos..end]) {
                            end = cmd[end + 1..].find('\n').map_or(cmd.len(), |i| end + 1 + i);
                        }
                        let line = cmd[pos..end].replace("\\\n", "");
                        pos = (end + 1).min(cmd.len());
                        if (if strip {
                            line.trim_start_matches('\t')
                        } else {
                            &line
                        }) == delimiter
                        {
                            // A quoted body reaches its reader raw; joined too, as earlier rounds read it.
                            let body = &cmd[start..old];
                            let joined = body.replace("\\\n", "");
                            let mut d = dest.borrow_mut();
                            if quoted && joined != body {
                                d.push(body.into())
                            }
                            d.push(joined);
                            closed = true;
                            break;
                        }
                    }
                    // The shell runs the rest as the body; the guard cannot tell what it hides.
                    if !closed {
                        result.push((vec![UNCLOSED.into()], Bodies::default()))
                    }
                }
            }
        } else if !t.trim().is_empty() && !t.starts_with('#') && t != "\\\n" {
            // Line continuation: `g\<newline>it` is `git`. Heredoc bodies are read raw above.
            let joined = t.replace("\\\n", "");
            let t = joined.as_str();
            if t.is_empty() {
                continue;
            }
            if t == "(" {
                // Same check for an unquoted `$(` that holds a heredoc.
                if cmd[..start].ends_with('$')
                    && !cmd[pos..].starts_with('(')
                    && cmd[pos..].contains("<<")
                    && subst_end(b, pos, 0, true)
                        .is_some_and(|l| Some(l) != subst_end(b, pos, 0, false))
                {
                    result.push((vec![UNREAD.into(), start.to_string()], Bodies::default()));
                    break;
                }
                let starts = segment.last().is_none_or(|w| {
                    matches!(
                        w.as_str(),
                        "if" | "elif" | "while" | "until" | "then" | "do" | "else" | "!"
                    )
                });
                parens.push(
                    parens.last() == Some(&true)
                        || (cmd[pos..].starts_with('(') && (starts || cmd[..start].ends_with('$'))),
                )
            } else if t == ")" && parens.is_empty() {
                // `case x in a) rm …`: a `)` with no open `(` ends a pattern; the next word is a command.
                segment.push(t.into());
                result.push((std::mem::take(&mut segment), bodies.clone()));
                continue;
            } else if t == ")" {
                parens.pop();
                shifted &= parens.last() == Some(&true);
            }
            shifted |= parens.last() == Some(&true) && matches!(t, "<<" | "<<-");
            if parens.last() != Some(&true)
                && segment
                    .last()
                    .is_some_and(|x| matches!(x.as_str(), "<<" | "<<-"))
            {
                pending.push((
                    // `<<EOF\r` (a CRLF line) ends only at a line `EOF\r`, as in bash and zsh.
                    unquote(t) + if t.ends_with('\r') { "\r" } else { "" },
                    segment.last().unwrap() == "<<-",
                    t.contains(['\'', '"', '\\']),
                    bodies.clone(),
                ))
            }
            // `git${IFS}reset` is three words once the shell expands IFS.
            if t.starts_with('\'') {
                segment.push(t.into())
            } else {
                segment.extend(
                    re!(r"\$\{IFS\}|\$IFS\b")
                        .split(t)
                        .filter(|p| !p.is_empty())
                        .map(String::from),
                )
            }
        }
    }
    if !segment.is_empty() {
        result.push((segment, bodies))
    }
    result
}
fn has_escape(cmd: &str) -> bool {
    if cmd.contains('\n')
        || !(cmd.trim_end().ends_with("# nope-ok") || cmd.trim_end().ends_with("# agent-guard-ok"))
    {
        return false;
    }
    let mut quote = None;
    let mut escaped = false;
    for (i, c) in cmd.char_indices() {
        if escaped {
            escaped = false
        } else if c == '\\' && quote != Some('\'') {
            escaped = true
        } else if matches!(c, '\'' | '"') {
            if quote == Some(c) {
                quote = None
            } else if quote.is_none() {
                quote = Some(c)
            }
        } else if c == '#'
            && quote.is_none()
            && matches!(cmd[i..].trim(), "# nope-ok" | "# agent-guard-ok")
        {
            return true;
        }
    }
    false
}
fn backticks(raw: &[String]) -> Vec<String> {
    let s = raw.join(" ");
    let mut it = s.chars();
    let mut quote = None;
    let mut active = false;
    let mut inner = String::new();
    let mut result = Vec::new();
    while let Some(c) = it.next() {
        if c == '\\' {
            if let Some(n) = it.next()
                && active
            {
                inner.push(n)
            }
            continue;
        }
        if active {
            if c == '`' {
                result.push(std::mem::take(&mut inner));
                active = false
            } else {
                inner.push(c)
            }
        } else if matches!(c, '\'' | '"') {
            if quote == Some(c) {
                quote = None
            } else if quote.is_none() {
                quote = Some(c)
            }
        } else if c == '`' && quote != Some('\'') {
            active = true
        }
    }
    result
}
/// The command without heredoc bodies, one simple command per line: the text a shell runs.
fn shell_text(cmd: &str) -> String {
    commands(cmd)
        .into_iter()
        .map(|(raw, _)| raw.join(" "))
        .collect::<Vec<_>>()
        .join("\n")
}
/// Other ways to set or clear `NAME`: `printf -v`, a `-n` name reference, `unset`, and
/// `NAME=` right after a quote (`eval "NAME=…"`), which the `NAME=` scan does not see.
fn set_oddly(n: &str) -> String {
    format!(
        r#"|\bprintf\b[^;&|\n]*\s-v\s*['"]?{n}\b|\b(?:declare|local|typeset)\b[^;&|\n]*\s-[A-Za-z]*n[A-Za-z]*\s[^;&|\n]*\b{n}\b|\bunset\b[^;&|\n]*\b{n}\b|["'`]{n}="#
    )
}
/// `NAME` is also set by a loop, `read`-like builtin or `+=`, so no single `NAME=` value holds.
fn set_otherwise(name: &str, cmd: &str) -> bool {
    let n = regex::escape(name);
    regex::Regex::new(&format!(
        r"\bfor\s+{n}\b|\b(?:read|mapfile|readarray|getopts|select)\b[^;&|\n]*\b{n}\b|(?:^|[\s;&(]){n}\+={}",
        set_oddly(&n)
    ))
    .is_ok_and(|r| r.is_match(cmd))
}
fn expand(tok: &str, cmd: &str, session: &Path) -> String {
    let cmd = &shell_text(cmd);
    let mut env: HashMap<String, Option<String>> = HashMap::new();
    // An unusable TMPDIR stays unexpanded, so a target built on it is refused.
    if tmp_root().is_some()
        && let Ok(t) = std::env::var("TMPDIR")
    {
        env.insert("TMPDIR".into(), Some(t));
    }
    if !re!(r"(?:^|[\s;&(])(?:cd|pushd)\s").is_match(cmd) {
        env.insert("PWD".into(), Some(session.to_string_lossy().into()));
    }
    // A custom IFS splits any value into words the guard cannot see; `IFS=… read` sets it for `read` only.
    let ifs = re!(r"(?:^|[\s;&(])IFS=([^\s;&|)]*)(\s+read\b)?")
        .captures_iter(cmd)
        .any(|c| !c[1].is_empty() && c.get(2).is_none());
    if ifs {
        env.clear()
    }
    // `X=` (empty) is a value too: `S=/tmp/x; S=; rm -rf $S/Users/…` deletes from `/`.
    for c in re!(r"(?:^|[\s;&(])([A-Za-z_]\w*)=([^\s;&|)]*)").captures_iter(cmd) {
        // `X=(a b)`, `X=<(…)`: an array or a substitution, not an empty value.
        let later = cmd[c.get(0).unwrap().end()..].trim_start_matches([' ', '\t']);
        if c[2].is_empty() && later.starts_with(['(', '<', '>']) {
            env.insert(c[1].to_string(), None);
            continue;
        }
        let v = c[2].trim_matches(['\'', '"']).to_owned();
        // `X="a /b"` or `X=a\ /b` captures only `a`; unquoted, the value splits into more words.
        let split = ifs
            || c[2].contains('\\')
            || c[2].matches('"').count() % 2 == 1
            || c[2].matches('\'').count() % 2 == 1;
        // Two different values: which one a later word sees is unknown.
        let e = env
            .entry(c[1].to_string())
            .or_insert_with(|| Some(v.clone()));
        if split || e.as_ref().is_some_and(|o| *o != v) {
            *e = None
        }
    }
    // `${X:=…}`, zsh `${X::=…}` and `X[i]=…` set X too, and TMPDIR or PWD as well.
    for c in re!(r"\$\{([A-Za-z_]\w*):{0,2}=|(?:^|[\s;&(])([A-Za-z_]\w*)\[[^\]\s]*\]\+?=")
        .captures_iter(cmd)
    {
        env.insert(c.get(1).or(c.get(2)).unwrap().as_str().into(), None);
    }
    let env: HashMap<_, _> = env
        .into_iter()
        .filter(|(k, _)| k == "PWD" || k == "TMPDIR" || !set_otherwise(k, cmd))
        .filter_map(|(k, v)| Some((k, v?)))
        .collect();
    let mut tok = tok.to_owned();
    for _ in 0..3 {
        // zsh reads `$X:h` and `$X[2,9]` as a modifier or a slice, and `${X…}` may hold one: left as written.
        let next = re!(r"\$(?:\{([A-Za-z_]\w*)(\}?)|([A-Za-z_]\w*)([:\[]?))").replace_all(
            &tok,
            |c: &regex::Captures| {
                let name = c.get(1).or(c.get(3)).unwrap().as_str();
                if c.get(1).is_some_and(|_| c[2].is_empty())
                    || c.get(4).is_some_and(|m| !m.is_empty())
                {
                    return c[0].to_string();
                }
                env.get(name).cloned().unwrap_or_else(|| c[0].into())
            },
        );
        if next == tok {
            break;
        }
        tok = next.into_owned();
    }
    tok
}
/// The values `for NAME in …` gives NAME, only when every one is a plain name (no `/`, `..`,
/// glob or expansion) and nothing else sets NAME.
fn loop_values(name: &str, cmd: &str) -> Option<Vec<String>> {
    let cmd = &shell_text(cmd);
    let mut vals = vec![];
    for c in re!(r"\bfor\s+([A-Za-z_]\w*)\s+in\s+([^;\n]*)").captures_iter(cmd) {
        if &c[1] != name {
            continue;
        }
        for w in c[2].split_whitespace() {
            let w = unquote(w);
            if !re!(r"^[A-Za-z0-9_][A-Za-z0-9._+@%,=-]*$").is_match(&w) || w.contains("..") {
                return None;
            }
            vals.push(w)
        }
    }
    let other = regex::Regex::new(&format!(
        r"\b(?:read|mapfile|readarray|getopts|select)\b[^;&|\n]*\b{0}\b|(?:^|[\s;&(]){0}\+?=|\bfor\s+{0}\s*(?:;|\n|do\b){1}",
        regex::escape(name),
        set_oddly(&regex::escape(name))
    ))
    .ok()?;
    (!vals.is_empty() && !other.is_match(cmd)).then_some(vals)
}
fn scratch(p: &str) -> Option<&str> {
    [
        "/tmp/",
        "/private/tmp/",
        "/private/var/folders/",
        "/var/folders/",
        "/var/tmp/",
        "/private/var/tmp/",
    ]
    .iter()
    .find_map(|r| p.strip_prefix(r))
    .or_else(|| p.strip_prefix(&format!("{}/.t3/scratch/", ctx::home_dir().display())))
}
/// `p` with every symlink in its existing part resolved; the missing tail is kept as written.
fn real(p: &Path) -> PathBuf {
    let mut tail = vec![];
    let mut cur = p;
    loop {
        if let Ok(r) = cur.canonicalize() {
            return tail.iter().rev().fold(r, |a, c| a.join(c));
        }
        match (cur.parent(), cur.file_name()) {
            (Some(parent), Some(name)) => {
                tail.push(name);
                cur = parent
            }
            _ => return p.to_path_buf(),
        }
    }
}
/// The hook's TMPDIR, only when it is absolute, at least two parts deep and neither home nor
/// above it; an empty or `/` TMPDIR would make every path scratch.
fn tmp_root() -> Option<PathBuf> {
    let t = PathBuf::from(std::env::var_os("TMPDIR")?);
    let r = real(&t);
    // Only a real temp folder; a TMPDIR like /Volumes/data would make a whole drive scratch.
    let temp = [
        "/private/var/folders",
        "/private/tmp",
        "/private/var/tmp",
        "/tmp",
        "/var/tmp",
    ];
    (t.is_absolute()
        && !t.iter().any(|c| c == "..")
        && temp.iter().any(|d| r.starts_with(d))
        // Under /private/var/folders only a user's own `<a>/<b>/T` is temp; the rest holds other users' and caches.
        && r.strip_prefix("/private/var/folders")
            .map_or(true, |x| x.iter().nth(2).is_some_and(|c| c == "T"))
        && !real(&ctx::home_dir()).starts_with(&r))
    .then_some(r)
}
/// Strictly inside a temp root or an agent's scratch or review dir, never the root itself.
/// T3 thread folders under `.offload/t3/` are real work without git, never scratch.
fn in_scratch(p: &Path) -> bool {
    let inside = |root: &Path| {
        p.strip_prefix(real(root))
            .is_ok_and(|r| r.components().next().is_some())
    };
    [PathBuf::from("/tmp"), PathBuf::from("/var/tmp")]
        .into_iter()
        .chain(tmp_root())
        .any(|r| inside(&r))
        || ctx::env_var("NOPE_OFFLOAD_ROOT")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .is_some_and(|root| {
                p.strip_prefix(real(Path::new(root.trim()))).is_ok_and(|r| {
                    let c: Vec<_> = r.iter().map(|c| c.to_string_lossy()).collect();
                    c.first().is_some_and(|f| f.starts_with("review-"))
                        || (c.first().is_some_and(|f| f != "t3")
                            && c.iter().rev().skip(1).any(|x| x.starts_with("scratch")))
                })
            })
}
/// Every path `p` can name, after symlinks resolve, is inside a scratch root; a glob or brace
/// only in the last part, and then only below a literal dir that is itself inside the root.
fn scratch_target(p: &Path) -> bool {
    let wild = |c: &str| c.contains(['*', '?', '[', '$', '{']);
    let name = p
        .file_name()
        .map(|n| n.to_string_lossy())
        .unwrap_or_default();
    let dir = match p.parent() {
        Some(dir) if wild(&name) => dir,
        _ => p,
    };
    !dir.iter().any(|c| wild(&c.to_string_lossy())) && in_scratch(&real(dir))
}
/// Every value `tok` can take is a path rm may delete without asking: inside a scratch root,
/// inside the project, or relative. Anything not provable is refused.
fn safe_target(tok: &str, cmd: &str, session: &Path) -> bool {
    let s = expand(tok, cmd, session);
    if s.contains("$(") || s.contains('`') {
        return false;
    }
    // A trailing `/` follows a link in the last part, so that part must be written out.
    let mut base = s.as_str();
    while let Some(b) = base.strip_suffix('/').or_else(|| base.strip_suffix("/.")) {
        base = b
    }
    if base.len() < s.len()
        && base
            .rsplit('/')
            .next()
            .is_some_and(|l| l.contains(['*', '?', '[', '$', '{']))
    {
        return false;
    }
    // Loop variables: each value the loop gives is judged as a literal path.
    let mut paths = vec![s.clone()];
    for c in re!(r"\$(?:\{([A-Za-z_]\w*)\}|([A-Za-z_]\w*))").captures_iter(&s) {
        let name = c.get(1).or(c.get(2)).unwrap().as_str();
        let Some(vals) = loop_values(name, cmd) else {
            return false;
        };
        paths = paths
            .iter()
            .flat_map(|p| vals.iter().map(|v| p.replace(&c[0], v)))
            .collect();
        if paths.len() > 256 {
            return false;
        }
    }
    paths
        .iter()
        .all(|s| !s.contains('$') && literal_target(s, session))
}
fn literal_target(s: &str, session: &Path) -> bool {
    let p = ctx::expand_tilde(s);
    let s = p.to_string_lossy();
    if s.split('/').any(|x| x == "..") {
        return false;
    }
    // Relative paths would resolve against the hook's own folder, not the shell's.
    if p.is_absolute() && scratch_target(&p) {
        return true;
    }
    if !s.starts_with(['/', '~']) {
        let normal = s
            .split('/')
            .filter(|x| !matches!(*x, "" | "."))
            .collect::<Vec<_>>();
        return !normal.is_empty() && normal != ["*"];
    }
    !ctx::home_dir().starts_with(session)
        && s.strip_prefix(&format!("{}/", session.display()))
            .is_some_and(|r| !matches!(r.trim_matches('/'), "" | "*" | "."))
}
/// An `rm -r` target that may name something outside the project or scratch.
fn unsafe_target(t: &str, cmd: &str, session: &Path) -> bool {
    // Brace expansion can name any path; only plain names in the last part are judged.
    for b in [t.to_owned(), expand(t, cmd, session)] {
        let b = re!(r"\$\{[^}]*\}").replace_all(&b, "");
        if b.find('{')
            .is_some_and(|i| b[i..].contains(['/', '~']) || b.contains(".."))
        {
            return true;
        }
    }
    (t.starts_with(['/', '~'])
        || t.contains(['$', '`'])
        || t.contains("..")
        || t.ends_with('/')
        || matches!(t, "*" | "." | "./" | "./*"))
        && !safe_target(t, cmd, session)
}
/// A `cd` target the guard may join onto the known folder even though it did not resolve.
fn plain_name(to: &str) -> bool {
    re!(r"^[A-Za-z0-9_.][A-Za-z0-9._+@%,=/-]*$").is_match(to) && !to.split('/').any(|c| c == "..")
}
/// Why a relative delete that a `cd` moved out of the project is refused, and what to do instead.
fn moved_why(t: &str, cwd: &Path, lost: Option<&str>, moved: Option<&str>) -> String {
    let fix = "Use an absolute path inside the project or a scratch folder, or run the delete from the project folder.";
    let dir = match lost {
        None => real(cwd),
        Some(to) if plain_name(to) => real(&cwd.join(to)),
        Some(_) => {
            return format!(
                "Relative delete moved by `cd`: the guard cannot tell where `{}` leaves the shell, so `{t}` may land outside the project. {fix}",
                moved.unwrap_or("cd")
            );
        }
    };
    let path = format!("{}/{}", dir.display(), t.trim_start_matches("./"));
    match moved {
        Some(m) => format!(
            "Relative delete moved by `cd`: after `{m}` the shell is in {}, so `{t}` is {path}, outside the project. {fix}",
            dir.display()
        ),
        None => format!(
            "Relative delete outside the project: the shell is in {}, so `{t}` is {path}. {fix}",
            dir.display()
        ),
    }
}
/// A relative delete target that lands outside the project: after a `cd` that left it, or after
/// a `cd` that did not resolve, unless that `cd` named a plain folder below the known one.
/// Another repo's work tree counts as a project (`cd ../other && rm -rf dist`); home and its parents never do.
fn moved_target(t: &str, cmd: &str, session: &Path, cwd: &Path, lost: Option<&str>) -> bool {
    let e = expand(t, cmd, session);
    if e.starts_with(['/', '~']) {
        return false; // judged as written by unsafe_target
    }
    let base = match lost {
        None => cwd.to_path_buf(),
        // `mkdir -p out && cd out`: a plain name that no link made in this command points away.
        Some(to)
            if plain_name(to)
                && !cmd.contains("CDPATH")
                && !new_links(cmd, session).iter().any(|(l, _)| {
                    let (to, l) = (to.trim_start_matches("./"), l.trim_start_matches("./"));
                    to.trim_end_matches('/') == l.trim_end_matches('/')
                        || to.starts_with(&format!("{l}/"))
                }) =>
        {
            cwd.join(to)
        }
        Some(_) => return true,
    };
    let r = real(&base);
    let home = real(&ctx::home_dir());
    !r.starts_with(real(session))
        && !ctx::find_git_root_fast(&r).is_some_and(|g| !home.starts_with(&g))
        && unsafe_target(&format!("{}/{e}", r.display()), cmd, session)
}
/// Names this command points elsewhere before a delete can reach them: `ln -s` link names
/// (false), and `mv` destinations that receive something from outside the project (true).
fn new_links(cmd: &str, session: &Path) -> Vec<(String, bool)> {
    let mut out = vec![];
    for (raw, _) in commands(cmd) {
        let words: Vec<String> = raw.iter().map(|x| unquote(x)).collect();
        let Some(i) = words
            .iter()
            .position(|w| matches!(w.rsplit('/').next(), Some("ln" | "mv")))
        else {
            continue;
        };
        let mv = words[i].ends_with("mv");
        // `2>/dev/null` is a redirect, not an operand; the words as written are read too.
        let mut plain: Vec<String> = vec![];
        let mut it = words[i + 1..].iter();
        while let Some(a) = it.next() {
            if matches!(a.as_str(), "<" | ">" | ">>") {
                it.next();
                if plain
                    .last()
                    .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()))
                {
                    plain.pop();
                }
            } else {
                plain.push(a.clone())
            }
        }
        for args in [plain, words[i + 1..].to_vec()] {
            if !mv
                && !args.iter().any(|a| {
                    a == "--symbolic"
                        || (a.starts_with('-') && !a.starts_with("--") && a.contains('s'))
                })
            {
                continue;
            }
            let (mut pos, mut dirs) = (vec![], vec![]);
            let mut it = args.iter();
            while let Some(a) = it.next() {
                match a.as_str() {
                    "-t" | "--target-directory" => dirs.extend(it.next().cloned()),
                    a if a.starts_with("--target-directory=") => dirs.push(a[19..].into()),
                    a if a.starts_with('-') => {}
                    a => pos.push(a.to_owned()),
                }
            }
            if dirs.is_empty() && pos.len() > 1 {
                dirs.extend(pos.pop())
            } else if dirs.is_empty() && !mv {
                // One operand links its basename into the current folder.
                dirs.extend(
                    pos.iter()
                        .filter_map(|s| s.rsplit('/').next().map(String::from)),
                )
            }
            if mv && !pos.iter().any(|p| unsafe_target(p, cmd, session)) {
                continue;
            }
            out.extend(dirs.into_iter().map(|d| (d, mv)))
        }
    }
    out.iter()
        .flat_map(|(l, m)| [(l.clone(), *m), (expand(l, cmd, session), *m)])
        .map(|(l, m)| (l.trim_end_matches('/').to_owned(), m))
        .filter(|(l, _)| !l.is_empty())
        .collect()
}

fn protected_write(target: &str) -> Option<String> {
    if !target.starts_with(['/', '~']) && !target.starts_with("$HOME") {
        return None;
    }
    let path = ctx::expand_tilde(&target.replace("$HOME", "~"));
    let p = path.to_string_lossy();
    if p.starts_with("/dev/") || scratch(&p).is_some() {
        return None;
    }
    let mut norm = PathBuf::new();
    for c in path.components() {
        if c == std::path::Component::ParentDir {
            norm.pop();
        } else {
            norm.push(c)
        }
    }
    if norm
        .strip_prefix(ctx::home_dir().join(".claude/projects"))
        .ok()
        .is_some_and(|r| re!(r"^[^/]+/memory/[^/]+$").is_match(&r.to_string_lossy()))
    {
        return None;
    }
    let dir = if path.is_dir() {
        path.as_path()
    } else {
        path.parent()?
    };
    gitguard::protected_dir(dir).then(||format!("In-place write to {p}, which has no git history to diff or revert. Use the Edit tool for edits, or git-init the dir."))
}
fn large_read(words: &[String], cwd: &Path) -> Option<String> {
    let command = words.join(" ");
    if command.contains(['|', '>']) {
        return None;
    }
    let mut candidates = Vec::new();
    if let Some(c) = re!(r#"\bsed\s+-n\s+['"]?(\d+),(\d+)p['"]?\s+([^|;&<>]+)"#).captures(&command)
        && c[2].parse::<f64>().ok()? - c[1].parse::<f64>().ok()? + 1.0 > 2000.0
    {
        candidates.push(c.get(3)?.as_str());
    }
    if let Some(c) = re!(r"\bhead\s+(?:-n\s*|-)(\d+)\s+([^|;&<>]+)").captures(&command)
        && c[1].parse::<f64>().ok()? > 2000.0
    {
        candidates.push(c.get(2)?.as_str());
    }
    if let Some(c) = re!(r"\b(?:cat|less|more)\s+([^|;&<>]+)").captures(&command) {
        candidates.push(c.get(1)?.as_str())
    }
    for args in candidates {
        if let Some(path) = args
            .split_whitespace()
            .filter(|s| !s.starts_with('-'))
            .map(|s| cwd.join(ctx::expand_tilde(s.trim_matches(['\'', '"']))))
            .find(|p| p.is_file() && !bigread::exempt(p))
            && let Some(s) = bigread::large_message(&path)
        {
            return Some(format!("{s}\nOr re-run with '# nope-ok' appended."));
        }
    }
    None
}
fn git_options(args: &[String], bodies: &[String]) -> (bool, bool) {
    let trailer = re!(r"(?im)^[ \t]*Co-Authored-By:[^\n]*\b(?:claude|anthropic)\b");
    let mut iter = args.iter();
    let mut author = false;
    while let Some(arg) = iter.next() {
        if arg == "--" {
            break;
        }
        author |= arg == "--author" || arg.starts_with("--author=");
        let (mut opt, mut v) = arg
            .split_once('=')
            .map_or((arg.as_str(), None), |(k, v)| (k, Some(v)));
        if !matches!(opt, "--message" | "--trailer" | "--file") {
            let Some(c) = re!(r"(?s)^-[a-zA-Z]*?([mF])(.*)$").captures(arg) else {
                continue;
            };
            opt = if &c[1] == "m" { "--message" } else { "--file" };
            v = c.get(2).map(|m| m.as_str()).filter(|v| !v.is_empty());
        }
        let val = v.or_else(|| iter.next().map(String::as_str)).unwrap_or("");
        let found = match opt {
            "--file" => val == "-" && bodies.iter().any(|v| trailer.is_match(v)),
            "--trailer" => trailer.is_match(&re!(r"(?i)^(\s*Co-Authored-By)=").replace(val, "$1:")),
            _ => trailer.is_match(val),
        };
        if found {
            return (true, author);
        }
    }
    (false, author)
}
fn short_flag(s: &str, c: char) -> bool {
    !s.starts_with("--") && s.strip_prefix('-').is_some_and(|x| x.contains(c))
}
fn identity(git: &[String], cwd: &Path, overridden: bool) -> Option<String> {
    let email = gitguard::alt_git_email()?;
    let run = |extra: &[&str]| {
        let mut a: Vec<&str> = git.iter().map(String::as_str).collect();
        a.extend(extra);
        gitguard::run_git(cwd, &a, 3)
    };
    let failed = "Could not verify the Git identity. Check the target repository and retry.";
    let Ok(out) = run(&["rev-parse", "--absolute-git-dir", "--show-toplevel"]) else {
        return Some(failed.into());
    };
    if !String::from_utf8_lossy(&out.stdout).lines().any(|p| {
        gitguard::matches_alt_git_path(&Path::new(p).canonicalize().unwrap_or_else(|_| p.into()))
    }) {
        return None;
    }
    if overridden {
        return Some(
            "Remove the Git identity override and use the confirmed repo-local alternate identity."
                .into(),
        );
    }
    for args in [
        &["config", "--local", "--get", "user.email"][..],
        &["config", "--get", "user.email"],
    ] {
        let Ok(out) = run(args) else {
            return Some(failed.into());
        };
        if !out.status.success() || String::from_utf8_lossy(&out.stdout).trim() != email {
            return Some(format!(
                "Confirm the alternate Git identity for this repo, then set git config --local user.email {email} and retry."
            ));
        }
    }
    None
}
fn inspect_git(
    mut args: &[String],
    cmd: &str,
    cwd: &Path,
    session: &Path,
    mut overridden: bool,
    bodies: &[String],
) -> Option<String> {
    let mut git = vec![];
    let mut aliases = HashMap::new();
    while let Some(opt) = args
        .first()
        .map(String::as_str)
        .filter(|s| s.starts_with('-'))
    {
        if matches!(
            opt,
            "--no-pager" | "-P" | "--no-replace-objects" | "--no-optional-locks" | "--bare"
        ) {
            if opt == "--bare" {
                git.push(opt.to_owned())
            }
            args = &args[1..];
            continue;
        }
        let (key, v, n) = if matches!(
            opt,
            "-C" | "-c"
                | "--git-dir"
                | "--work-tree"
                | "--config-env"
                | "--namespace"
                | "--attr-source"
        ) && args.len() > 1
        {
            (opt, args[1].as_str(), 2)
        } else if (opt.starts_with("-C") || opt.starts_with("-c")) && opt.len() > 2 {
            (&opt[..2], &opt[2..], 1)
        } else if let Some((k, v)) = opt.split_once('=')
            && matches!(k, "--git-dir" | "--work-tree" | "--config-env")
        {
            (k, v, 1)
        } else {
            // Unknown global flags (-p, --paginate, --literal-pathspecs …) must not hide the subcommand.
            args = &args[1..];
            continue;
        };
        if matches!(key, "-c" | "--config-env") {
            overridden |= v.to_ascii_lowercase().starts_with("user.");
            if let Some((k, a)) = v.split_once('=')
                && let Some(name) = k.to_ascii_lowercase().strip_prefix("alias.")
            {
                aliases.insert(name.to_owned(), a.to_owned());
            }
        } else if !matches!(key, "--namespace" | "--attr-source") {
            git.extend([
                key.into(),
                ctx::expand_tilde(&expand(v, cmd, session))
                    .to_string_lossy()
                    .into_owned(),
            ])
        }
        args = &args[n..];
    }
    let (sub, opts) = args.split_first()?;
    let expanded: Vec<String>;
    let (sub, opts) = match aliases.get(&sub.to_ascii_lowercase()) {
        Some(a) if a.starts_with('!') => {
            let shell = format!("{} {}", &a[1..], opts.join(" "));
            return inspect(&shell, 1, session, cwd.to_path_buf(), HashSet::new());
        }
        Some(a) => {
            expanded = split_shell(a, false)?
                .into_iter()
                .chain(opts.iter().cloned())
                .collect();
            expanded.split_first()?
        }
        None => (sub, opts),
    };
    let has = |k: &str| opts.iter().any(|s| s == k);
    if matches!(sub.as_str(), "commit" | "tag") {
        let (trailer, author) = git_options(opts, bodies);
        if trailer {
            return Some("Remove the Claude/Anthropic Co-Authored-By trailer.".into());
        }
        overridden |= author
    }
    if matches!(sub.as_str(), "commit" | "push") {
        overridden |= sub == "push"
            && opts
                .iter()
                .any(|s| s == "--author" || s.starts_with("--author="));
        if let Some(s) = identity(&git, cwd, overridden) {
            return Some(s);
        }
    }
    let why = match sub.as_str() {
        // Git accepts unique long-option prefixes (`--ha`, `--forc`).
        "reset"
            if opts
                .iter()
                .any(|s| s.len() >= 4 && "--hard".starts_with(s.as_str())) =>
        {
            "Hard reset discards uncommitted work irreversibly. Use `git stash` first."
        }
        "push"
            if opts.iter().any(|s| {
                s.starts_with("--force")
                    || (s.len() >= 5 && "--force".starts_with(s.as_str()))
                    || s.starts_with('+')
                    || (!s.starts_with("--")
                        && s.strip_prefix('-')
                            .is_some_and(|x| x.split('o').next().unwrap().contains('f')))
            }) =>
        {
            "Force push rewrites remote history."
        }
        "clean"
            if !opts.iter().any(|s| s == "--dry-run" || short_flag(s, 'n'))
                && opts.iter().any(|s| s == "--force" || short_flag(s, 'f')) =>
        {
            "git clean deletes untracked files permanently. Review `git clean -n` first."
        }
        "checkout" | "restore"
            if opts.iter().any(|s| matches!(s.as_str(), "." | "./" | ":/"))
                && !(sub == "restore"
                    && (has("--staged") || has("-S"))
                    && !(has("--worktree") || has("-W"))) =>
        {
            "Discards all local modifications. Stash your changes first."
        }
        "worktree" => return check_worktree_add(opts, cwd),
        _ => return None,
    };
    Some(why.into())
}

fn normalize_worktree_path(raw: &str, cwd: &Path) -> PathBuf {
    let expanded = ctx::expand_tilde(raw);
    let joined = if expanded.is_absolute() {
        expanded
    } else {
        cwd.join(expanded)
    };
    let mut norm = PathBuf::new();
    for comp in joined.components() {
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
    if norm.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        norm
    }
}

fn dangerous_worktree_dir(norm: &Path, cwd: &Path) -> bool {
    let s = norm.to_string_lossy();
    let trimmed = if s == "/" {
        "/"
    } else {
        s.trim_end_matches('/')
    };
    let exact_forbidden = [
        "/",
        "~",
        "/Users",
        "/home",
        "/Volumes",
        "/tmp",
        "/private/tmp",
        "/var",
        "/private/var",
        "/opt",
        "~/Desktop",
        "~/Downloads",
        "~/Documents",
    ];
    for entry in exact_forbidden {
        let p = normalize_worktree_path(entry, cwd);
        let ps = p.to_string_lossy();
        let pt = if ps == "/" {
            "/"
        } else {
            ps.trim_end_matches('/')
        };
        if trimmed == pt {
            return true;
        }
    }
    let prefix_forbidden = [
        "/etc",
        "/private/etc",
        "/System",
        "/Library",
        "/Applications",
        "/bin",
        "/sbin",
        "/usr",
        "/dev",
        "/proc",
        "/sys",
        "/boot",
        "/root",
        "~/.ssh",
        "~/.aws",
        "~/.gnupg",
        "~/.kube",
        "~/.nope",
        "~/.agent-guard",
    ];
    for entry in prefix_forbidden {
        let p = normalize_worktree_path(entry, cwd);
        let ps = p.to_string_lossy();
        let pt = ps.trim_end_matches('/');
        if trimmed == pt || trimmed.starts_with(&format!("{pt}/")) {
            return true;
        }
    }
    false
}

fn check_worktree_add(opts: &[String], cwd: &Path) -> Option<String> {
    if opts.first().map(String::as_str) != Some("add") {
        return None;
    }
    let mut i = 1;
    let mut after_dd = false;
    let mut target: Option<&str> = None;
    while i < opts.len() {
        let a = opts[i].as_str();
        if !after_dd {
            if a == "--" {
                after_dd = true;
                i += 1;
                continue;
            }
            if matches!(a, "-b" | "-B" | "--reason") {
                i += 2;
                continue;
            }
            if a.starts_with('-') {
                i += 1;
                continue;
            }
        }
        target = Some(a);
        break;
    }
    let raw = target?;
    let norm = normalize_worktree_path(raw, cwd);
    if dangerous_worktree_dir(&norm, cwd) {
        return Some(format!(
            "Refusing to create a git worktree in protected system or home directory `{}`.",
            norm.display()
        ));
    }
    let roots = ctx::worktree_roots();
    if roots.is_empty() {
        return None;
    }
    let s = norm.to_string_lossy();
    let t3_home = ctx::expand_tilde("~/.t3/worktrees");
    let t3_home_s = format!("{}/", t3_home.to_string_lossy().trim_end_matches('/'));
    let allowed = roots.iter().any(|r| s.starts_with(&format!("{r}/")))
        || s.starts_with(&t3_home_s)
        || s.starts_with("/tmp/")
        || s.starts_with("/private/tmp/")
        || s.starts_with("/var/folders/")
        || s.starts_with("/private/var/folders/");
    if allowed {
        return None;
    }
    let where_msg = if roots.len() == 1 {
        format!("{}/<repo>-<slug>", roots[0])
    } else {
        format!("{} (e.g. {}/<repo>-<slug>)", roots.join(" or "), roots[0])
    };
    Some(format!(
        "Put manual worktrees in {where_msg} (never sibling or nested repo folders), and remove them with `git worktree remove` after merging."
    ))
}

/// `$(…)` / backtick bodies that only decode or print text, replaced by their output, so
/// `eval "$(echo … | base64 -d)"` is inspected as the command it decodes to.
fn subst(s: &str) -> Option<String> {
    let mut changed = false;
    let out = re!(r"\$\(([^()]*)\)|`([^`]*)`").replace_all(s, |c: &regex::Captures| {
        let inner = c.get(1).or(c.get(2)).unwrap().as_str();
        // `| cat` makes the last stage's input (the decoded text) observable
        let text = commands(&format!("{inner} | cat"))
            .pop()
            .map(|(_, b)| b.borrow().join("\n"))
            .filter(|t| !t.is_empty());
        changed |= text.is_some();
        text.unwrap_or_else(|| c[0].into())
    });
    changed.then(|| out.into_owned())
}
/// String literals of an interpreter one-liner (`'…'`, `"…"`, Perl `q~…~`), each a candidate shell command.
// shortcut: argv-list forms like subprocess.run(["git","reset","--hard"]) are not joined; add if seen in the wild.
fn literals(code: &str) -> Vec<String> {
    let c: Vec<char> = code.chars().collect();
    let (mut out, mut i) = (vec![], 0);
    while i < c.len() {
        let q = c[i];
        let perl_q = q == 'q' && (i == 0 || !c[i - 1].is_alphanumeric() && c[i - 1] != '_');
        let open = if perl_q {
            c.get(i + 1)
                .copied()
                .filter(|d| !d.is_alphanumeric() && !d.is_whitespace())
        } else {
            None
        };
        let (start, close) = match (q, open) {
            ('\'' | '"', _) => (i + 1, q),
            (_, Some(d)) => (
                i + 2,
                match d {
                    '(' => ')',
                    '[' => ']',
                    '{' => '}',
                    '<' => '>',
                    d => d,
                },
            ),
            _ => {
                i += 1;
                continue;
            }
        };
        let mut j = start;
        while j < c.len() && c[j] != close {
            j += if c[j] == '\\' { 2 } else { 1 }
        }
        out.push(c[start..j.min(c.len())].iter().collect());
        i = j + 1;
    }
    out
}
fn inspect(
    cmd: &str,
    depth: u8,
    session: &Path,
    mut cwd: PathBuf,
    mut env: HashSet<String>,
) -> Option<String> {
    if depth > 4 {
        return Some("Nested shell depth exceeded.".into());
    }
    // Each `$(` level is read again one level down, and past 4 levels the answer is a block; a
    // deep nest is refused here, before that rereading takes quadratic time.
    let (mut open, mut levels) = (vec![], 0);
    for (i, c) in cmd.bytes().enumerate() {
        match c {
            b'(' => {
                let s = i > 0 && matches!(cmd.as_bytes()[i - 1], b'$' | b'<' | b'>');
                levels += s as usize;
                open.push(s)
            }
            b')' => levels -= open.pop().unwrap_or(false) as usize,
            _ => {}
        }
        if levels > 8 {
            return Some("Command substitutions nested more than 8 deep: the guard cannot check them. Split the command into steps.".into());
        }
    }
    let mut scopes = vec![];
    let mut lost: Option<String> = None; // a `cd` that did not resolve: the real folder is unknown
    let mut moved: Option<String> = None; // the last `cd`, `pushd`, `popd` or `eval cd`, as written
    let mut closing = 0;
    for (raw, body) in commands(cmd) {
        if raw[0] == UNREAD {
            return Some("Quotes the guard cannot read: a quote, `$(…)`, backtick or `${…}` with no clear end, or one bash and zsh end in different places. The shell may run text the guard never checked. Close every quote, or put the text in a file or a quoted heredoc (<<'EOF').".into());
        }
        if raw[0] == UNCLOSED {
            return Some("Unclosed heredoc, or a `<<` inside `((…))` that spans lines: the shell may read the rest as a heredoc body, so the guard cannot check it. End each heredoc with its delimiter line and keep `((…))` on one line.".into());
        }
        for _ in 0..closing {
            if let Some((dir, vars, was_lost, was_moved)) = scopes.pop() {
                cwd = dir;
                env = vars;
                lost = was_lost;
                moved = was_moved
            }
        }
        if raw[0] == "(" {
            scopes.push((cwd.clone(), env.clone(), lost.clone(), moved.clone()))
        }
        closing = raw.iter().rev().take_while(|s| *s == ")").count();
        let words: Vec<String> = raw.iter().map(|x| unquote(x)).collect();
        // A credential that only exists after quotes / variables are resolved evades the privacy guard.
        let flat = words
            .iter()
            .map(|w| {
                if w.contains('$') {
                    expand(w, cmd, session)
                } else {
                    w.clone()
                }
            })
            .collect::<Vec<_>>()
            .join(" ");
        if has_secret(&flat) && !has_secret(cmd) {
            return Some("Credential assembled from quotes or variables.".into());
        }
        let mut nested = backticks(&raw);
        for (i, pair) in raw.windows(2).enumerate() {
            if pair[1] == "(" && (pair[0].ends_with('$') || matches!(pair[0].as_str(), "<" | ">")) {
                nested.push(
                    raw[i + 2..]
                        .iter()
                        .take_while(|s| *s != ")")
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(" "),
                )
            }
        }
        for t in raw.iter().filter(|s| !s.starts_with('\'')) {
            // Each `$(…)` body as the shell reads it, plus the innermost-parens guess read before.
            nested.extend(subst_bodies(t).into_iter().map(String::from));
            nested.extend(
                re!(r"\$\(([^()]*)\)")
                    .captures_iter(t)
                    .map(|c| c[1].to_string()),
            )
        }
        for s in nested {
            if let Some(why) = inspect(&s, depth + 1, session, cwd.clone(), env.clone()) {
                return Some(why);
            }
        }
        let identity_var = |s: &str| re!(r"^GIT_(?:AUTHOR|COMMITTER)_\w+=").is_match(s);
        let mut vars = HashSet::new();
        // `f(){ …; }` / `function f { …; }` definitions: the body is code that may run.
        let mut prefix = if words.first().is_some_and(|w| w == "function") {
            2
        } else if words.get(1).is_some_and(|w| w == "(") && words.get(2).is_some_and(|w| w == ")") {
            1
        } else {
            0
        };
        while words.get(prefix).is_some_and(|w| w == "(")
            && words.get(prefix + 1).is_some_and(|w| w == ")")
        {
            prefix += 2
        }
        for w in &words[prefix.min(words.len())..] {
            if !matches!(
                w.as_str(),
                "(" | "{" | "if" | "then" | "do" | "while" | "until" | "!" | "time" | "nohup"
            ) && !re!(r"^[A-Za-z_][A-Za-z0-9_]*=").is_match(w)
            {
                break;
            }
            if identity_var(w) {
                vars.insert(w.split('=').next().unwrap().to_owned());
            }
            prefix += 1
        }
        let Some((first, mut args)) = words[prefix..].split_first() else {
            env.extend(vars);
            continue;
        };
        let expanded_first; // `a=g;b=it;$a$b …`
        let first = if first.contains('$') {
            expanded_first = expand(first, cmd, session);
            &expanded_first
        } else {
            first
        };
        let mut full = first.as_str();
        let mut head = first.rsplit('/').next().unwrap();
        let mut mlx_safe = false;
        let mut via_xargs = false; // targets come from input the hook cannot see
        if matches!(head, "env" | "command" | "builtin")
            && let Some(i) = args
                .iter()
                .position(|x| !x.contains('=') && !x.starts_with('-'))
        {
            vars.extend(
                args[..i]
                    .iter()
                    .filter(|w| identity_var(w))
                    .map(|s| s.split('=').next().unwrap().into()),
            );
            full = &args[i];
            head = args[i].rsplit('/').next().unwrap();
            args = &args[i + 1..];
        }
        while matches!(
            head,
            "sudo"
                | "doas"
                | "exec"
                | "nice"
                | "timeout"
                | "xargs"
                | "nohup"
                | "time"
                | "caffeinate"
                | "stdbuf"
                | "mlx-safe"
        ) {
            let privileged = matches!(head, "sudo" | "doas");
            mlx_safe |= head == "mlx-safe";
            via_xargs |= head == "xargs";
            let mut i = 0;
            while let Some(a) = args.get(i) {
                if matches!(
                    a.as_str(),
                    "-u" | "-g"
                        | "-n"
                        | "-k"
                        | "-t"
                        | "-w"
                        | "-I"
                        | "-L"
                        | "-P"
                        | "-p"
                        | "-C"
                        | "-U"
                        | "-D"
                        | "-E"
                        | "-d"
                        | "-r"
                ) {
                    i += 2
                } else if a.starts_with('-') || re!(r"^\d+(?:\.\d+)?[smhd]?$").is_match(a) {
                    i += 1
                } else {
                    break;
                }
            }
            let Some((next, rest)) = args.get(i..).and_then(|a| a.split_first()) else {
                break;
            };
            full = next;
            head = next.rsplit('/').next().unwrap();
            args = rest;
            if privileged && head == "rm" {
                return Some("Privileged delete.".into());
            }
        }
        let has = |s: &str| args.iter().any(|a| a == s);
        // This command as written, `$(` and `)` rejoined: `cd $(dirname "$0")`.
        let shown = || {
            let text = raw[raw.len() - args.len() - 1..].join(" ");
            re!(r"\$ \( ?")
                .replace_all(&re!(r" \)").replace_all(&text, ")"), "$$(")
                .into_owned()
        };
        let inner = match head {
            "export" => {
                env.extend(
                    args.iter()
                        .filter(|w| identity_var(w))
                        .map(|w| w.split('=').next().unwrap().into()),
                );
                None
            }
            "unset" => {
                for w in args {
                    env.remove(w);
                }
                None
            }
            "cd" | "pushd" | "popd" => {
                moved = Some(shown());
                // After a `cd` that did not resolve, `$PWD` and relative targets are unknown too;
                // an empty `lost` never resolves.
                let known = lost.is_none();
                let unknown = |a: &String| if known { a.clone() } else { String::new() };
                match (head, args.first()) {
                    // Bare `cd` goes home; `pushd` and `popd` move along a stack the guard does not track.
                    ("cd", None) => lost = Some("~".into()),
                    ("pushd", Some(a)) => lost = Some(unknown(a)),
                    ("pushd" | "popd", _) | (_, None) => lost = Some("-".into()),
                    (_, Some(a)) => {
                        let mut to = expand(a, cmd, session);
                        if known {
                            // `w=$PWD/app; cd "$w"`: PWD is the folder the shell is in at this point.
                            to = re!(r"\$(?:\{PWD\}|PWD\b)")
                                .replace_all(&to, cwd.to_string_lossy())
                                .into_owned();
                        }
                        let target = ctx::expand_tilde(&to);
                        match cwd.join(&target).canonicalize() {
                            // With CDPATH set, a relative `cd x` may land in another folder named x.
                            Ok(p)
                                if p.is_dir()
                                    && (known || target.is_absolute())
                                    && (to.starts_with('/') || !cmd.contains("CDPATH")) =>
                            {
                                (cwd, lost) = (p, None)
                            }
                            _ => lost = Some(unknown(a)),
                        }
                    }
                }
                None
            }
            "eval" => {
                let text = args.join(" ");
                // `eval cd ..` moves the shell too; the folder is unknown from here on.
                if re!(r"(?:^|[\s;&|(){}`])(?:cd|pushd|popd)(?:[\s;&|)}`]|$)").is_match(&text) {
                    (lost, moved) = (Some(String::new()), Some(shown()))
                }
                Some(text)
            }
            "runbg" if args.len() > 1 => Some(
                args[1..]
                    .iter()
                    .map(|s| shell_quote(s))
                    .collect::<Vec<_>>()
                    .join(" "),
            ),
            _ => None,
        };
        let mut inner = inner.into_iter().collect::<Vec<_>>();
        let quoted = |a: &[String]| {
            a.iter()
                .map(|s| shell_quote(s))
                .collect::<Vec<_>>()
                .join(" ")
        };
        match head {
            "portless"
                if args.len() > 1
                    && !args[0].starts_with('-')
                    && !matches!(
                        args[0].as_str(),
                        "proxy"
                            | "service"
                            | "get"
                            | "alias"
                            | "list"
                            | "doctor"
                            | "trust"
                            | "clean"
                            | "prune"
                    ) =>
            {
                inner.push(quoted(&args[1..]))
            }
            "find" => {
                for (i, a) in args.iter().enumerate() {
                    if matches!(a.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir") {
                        let end = args[i + 1..].iter().position(|x| x == ";" || x == "+");
                        inner.push(quoted(&args[i + 1..end.map_or(args.len(), |e| i + 1 + e)]))
                    }
                }
            }
            "script" => {
                let mut i = 0;
                while args.get(i).is_some_and(|a| a.starts_with('-')) {
                    i += if args[i] == "-t" { 2 } else { 1 }
                }
                if let Some(rest) = args.get(i + 1..).filter(|r| !r.is_empty()) {
                    inner.push(quoted(rest))
                }
            }
            h if re!(r"^(?:python[\d.]*|perl|ruby|node|nodejs|awk|gawk|mawk|nawk|php|lua)$")
                .is_match(h) =>
            {
                // One-liners that shell out: every string literal is a candidate command line.
                let exec = re!(
                    r"\b(?:system|popen|exec\w*|spawn\w*|shell_exec|passthru|subprocess|check_output|check_call|child_process)\b|`"
                );
                for a in args.iter().filter(|a| exec.is_match(a)) {
                    inner.extend(literals(a))
                }
            }
            _ => {}
        }
        if matches!(head, "sh" | "bash" | "zsh" | "dash" | "ksh") {
            inner.extend(
                args.windows(2)
                    .filter(|p| short_flag(&p[0], 'c'))
                    .map(|p| p[1].clone()),
            );
            // No -c and no script operand: the shell executes its heredoc or piped stdin.
            let redirect = |s: &str| matches!(s, "<" | "<<" | "<<-" | "<<<" | ">" | ">>");
            if args.iter().enumerate().all(|(i, a)| {
                redirect(a)
                    || (i > 0 && redirect(&args[i - 1]))
                    || (a.starts_with('-') && !short_flag(a, 'c'))
            }) {
                inner.extend(body.borrow().iter().cloned());
                inner.extend(
                    args.windows(2)
                        .filter(|p| p[0] == "<<<")
                        .map(|p| p[1].clone()),
                );
            }
        }
        for s in inner {
            for s in std::iter::once(s.clone()).chain(subst(&s)) {
                if has_secret(&s) && !has_secret(cmd) {
                    return Some("Decoded command contains a credential.".into());
                }
                if let Some(why) = inspect(
                    &s,
                    depth + 1,
                    session,
                    cwd.clone(),
                    env.union(&vars).cloned().collect(),
                ) {
                    return Some(why);
                }
            }
        }
        if head == "rm" {
            let flags = args
                .iter()
                .filter(|w| w.starts_with('-') && !w.starts_with("--"))
                .map(|w| w.to_ascii_lowercase())
                .collect::<String>();
            let recursive = flags.contains('r') || has("--recursive");
            let mut targets: Vec<&str> = vec![];
            let mut redirect = false;
            for w in args {
                if matches!(w.as_str(), "<" | ">" | ">>") {
                    redirect = true;
                    if targets
                        .last()
                        .is_some_and(|s| s.bytes().all(|b| b.is_ascii_digit()))
                    {
                        targets.pop();
                    }
                } else if redirect {
                    redirect = false
                } else if !w.starts_with('-') {
                    targets.push(w)
                }
            }
            for &t in &targets {
                for x in [t, &expand(t, cmd, session)] {
                    if x.split('/').any(|p| p == ".git") && (recursive || !x.ends_with(".lock")) {
                        return Some("Deleting a .git directory destroys all history irreversibly, even inside the project.".into());
                    }
                }
            }
            if recursive && via_xargs {
                return Some("Recursive delete of paths read from input.".into());
            }
            let links = new_links(cmd, session);
            if recursive
                && let Some(t) = targets.iter().find(|t| {
                    !unsafe_target(t, cmd, session)
                        && moved_target(t, cmd, session, &cwd, lost.as_deref())
                })
            {
                return Some(moved_why(t, &cwd, lost.as_deref(), moved.as_deref()));
            }
            if recursive
                && targets.iter().any(|t| {
                    unsafe_target(t, cmd, session)
                        || moved_target(t, cmd, session, &cwd, lost.as_deref())
                        || [t.to_string(), expand(t, cmd, session)].iter().any(|t| {
                            let t = t.trim_end_matches('/');
                            links.iter().any(|(l, moved)| {
                                t == l
                                    || t.starts_with(&format!("{l}/"))
                                    || t.ends_with(&format!("/{l}"))
                                    || l.ends_with(&format!("/{t}"))
                                    // Moved-in content is deleted with any folder that holds it.
                                    || (*moved && l.starts_with(&format!("{t}/")))
                            })
                        })
                })
            {
                return Some("Recursive delete outside the project.".into());
            }
        }
        if head == "find" {
            let exec_rm = args.iter().enumerate().any(|(i, a)| {
                matches!(a.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir")
                    && args[i + 1..]
                        .iter()
                        .take_while(|x| *x != ";" && *x != "+")
                        .any(|x| re!(r"(?:^|[\s/;&|(])(?:rm|unlink)(?:\s|$)").is_match(x))
            });
            if has("-delete") || exec_rm {
                let opts = ["-H", "-L", "-P", "-E", "-X", "-s", "-x", "-d", "--"];
                let mut start: Vec<&str> = vec![];
                let mut it = args.iter();
                while let Some(a) = it.next() {
                    match a.as_str() {
                        // BSD `find -f path`: the next word is a start path, whatever it looks like.
                        "-f" => start.extend(it.next().map(String::as_str)),
                        a if start.is_empty() && opts.contains(&a) => {}
                        a if a.starts_with(['-', '(', '!']) => break,
                        a => start.push(a),
                    }
                }
                if start.is_empty() {
                    start.push(".")
                }
                // `find . -name x -delete` picks within the project; a bare `.` deletes it all.
                let picks = args.iter().any(|a| {
                    re!(r"^-i?(?:name|path|wholename|regex)$|^-empty$|^-newer").is_match(a)
                });
                if let Some(t) = start.iter().find(|t| {
                    !(!(picks && matches!(**t, "." | "./")) && unsafe_target(t, cmd, session))
                        && moved_target(t, cmd, session, &cwd, lost.as_deref())
                }) && !has("-L")
                    && !has("-follow")
                {
                    return Some(moved_why(t, &cwd, lost.as_deref(), moved.as_deref()));
                }
                if has("-L")
                    || has("-follow")
                    || start.iter().any(|t| {
                        (!(picks && matches!(*t, "." | "./")) && unsafe_target(t, cmd, session))
                            || moved_target(t, cmd, session, &cwd, lost.as_deref())
                    })
                {
                    return Some("Recursive delete outside the project.".into());
                }
            }
        }
        let why = match head {
            "portless"
                if args
                    .first()
                    .is_some_and(|s| matches!(s.as_str(), "prune" | "clean"))
                    || has("--force") =>
            {
                Some("Use portless list and stop only the preview you started.")
            }
            "tailscale" => {
                let skip = match args.first().map(String::as_str) {
                    Some("--socket" | "-socket") => 2,
                    Some(v) if v.starts_with("--socket=") || v.starts_with("-socket=") => 1,
                    _ => 0,
                };
                (args.get(skip).is_some_and(|s| s == "funnel"))
                    .then_some("Use the private preview URL instead of Tailscale Funnel.")
            }
            "dd" if args.iter().any(|s| s.starts_with("of=/dev/")) => {
                Some("Destroys a disk or volume.")
            }
            h if h == "mkfs" || h.starts_with("mkfs.") || h.starts_with("newfs") => {
                Some("Destroys a disk or volume.")
            }
            "diskutil"
                if args.iter().any(|a| {
                    let a = a.to_ascii_lowercase();
                    a.starts_with("erase")
                        || matches!(a.as_str(), "reformat" | "secureerase" | "zerodisk" | "randomdisk" | "partitiondisk")
                }) =>
            {
                Some("Destroys a disk or volume.")
            }
            "chmod"
                if (has("--recursive")
                    || args.iter().any(|a| !a.starts_with("--") && a.starts_with('-') && a.contains('R')))
                    && args.iter().any(|a| re!(r"^(?:0?777|a\+rwx)$").is_match(a))
                    && args.iter().any(|s| s.starts_with(['/', '~'])) =>
            {
                Some("Recursive world-writable permissions at a root path.")
            }
            "pkill" => {
                let mut has_f = false;
                let mut seen_pat = false;
                let mut trailing_flag = false;
                let mut pats: Vec<&str> = Vec::new();
                let mut i = 0;
                while i < args.len() {
                    let a = args[i].as_str();
                    if a == "--" {
                        pats.extend(args[i + 1..].iter().map(String::as_str));
                        break;
                    }
                    if a.starts_with('-') && a.len() > 1 {
                        if seen_pat {
                            trailing_flag = true;
                        }
                        if a == "--full" || (!a.starts_with("--") && a.contains('f')) {
                            has_f = true;
                        }
                        if matches!(
                            a,
                            "-u" | "-U" | "-g" | "-G" | "-P" | "-s" | "-t" | "-F" | "-signal"
                        ) {
                            i += 1;
                        }
                    } else {
                        seen_pat = true;
                        pats.push(a);
                    }
                    i += 1;
                }
                let broad_target = pats.iter().any(|p| {
                    let lo = p.to_ascii_lowercase();
                    let bare = lo.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_');
                    matches!(
                        bare,
                        "node"
                            | "vite"
                            | "next"
                            | "bun"
                            | "python"
                            | "python3"
                            | "claude"
                            | "codex"
                            | "agy"
                            | "chrome"
                            | "chromium"
                            | "brave"
                            | "electron"
                            | "t3"
                            | "t3code"
                            | "tsx"
                            | "uvicorn"
                            | "cargo"
                            | "esbuild"
                            | "webpack"
                    ) || (has_f
                        && (lo.len() < 8
                            || re!(r"(?i)(?:^|\b)(?:claude|codex|agy|chrome|brave|electron|t3code|vite|node|python3?|bun)(?:\b|$)")
                                .is_match(&lo)))
                });
                (trailing_flag || broad_target).then_some(
                    "Broad pkill (or trailing flags after pattern on macOS) can kill live agent sessions, T3 Code, or browsers. Kill strictly by recorded PID (`kill <pid>`) or handle (`portless`/`runbg`).",
                )
            }
            "killall"
                if args.iter().any(|a| {
                    !a.starts_with('-')
                        && matches!(
                            a.to_ascii_lowercase().as_str(),
                            "node"
                                | "vite"
                                | "next"
                                | "bun"
                                | "python"
                                | "python3"
                                | "claude"
                                | "codex"
                                | "agy"
                                | "chrome"
                                | "google chrome"
                                | "brave browser"
                                | "electron"
                                | "t3"
                                | "t3code"
                        )
                }) =>
            {
                Some(
                    "Broad killall can kill live agent sessions, T3 Code, or browsers. Kill strictly by recorded PID (`kill <pid>`) or handle (`portless`/`runbg`).",
                )
            }
            "agy"
                if args
                    .iter()
                    .any(|s| s == "--agent" || s.starts_with("--agent=")) =>
            {
                Some(
                    "agy --agent runs a custom agent billed at ~4x quota; omit --agent and pass role instructions in the prompt/rules.",
                )
            }
            "sysctl"
                if args
                    .iter()
                    .any(|s| s.contains("iogpu.wired_limit") && s.contains('=')) =>
            {
                Some(
                    "Changing iogpu.wired_limit_mb risks kernel panics on this 24 GB Mac; keep the capped LaunchDaemon limit.",
                )
            }
            h if !mlx_safe && matches!(
                h,
                "mlx_lm"
                    | "mlx-lm"
                    | "mlx_vlm"
                    | "mlx-vlm"
                    | "fish-realtime"
                    | "llama-server"
                    | "llama-cli"
            ) || h.starts_with("mlx_lm.")
                || h.starts_with("mlx_vlm.") =>
            {
                Some(
                    "Wrap MLX/Metal workloads with `mlx-safe <cmd>` so GPU memory is capped and single-flight locked.",
                )
            }
            h if !mlx_safe && ((re!(r"^python[\d.]*$").is_match(h)
                && !args
                    .windows(2)
                    .any(|w| w[0] == "-m" && matches!(w[1].as_str(), "pip" | "venv" | "py_compile")))
                || (h == "uv" && has("run"))) =>
            {
                args.iter()
                    .any(|a| {
                        re!(r"(?i)(?:^|[\s/._-])mlx(?:_lm|_vlm|\.core|\b)|import\s+mlx").is_match(a)
                    })
                    .then_some(
                        "Wrap MLX/Metal workloads with `mlx-safe <cmd>` so GPU memory is capped and single-flight locked.",
                    )
            }
            _ => None,
        };
        if let Some(s) = why {
            return Some(s.into());
        }
        if let Some(s) = skills::check(head, args) {
            return Some(s.into());
        }
        if let Some(s) = deploy::check(
            full,
            head,
            args,
            &cwd,
            lost.as_deref().zip(moved.as_deref()),
        ) {
            return Some(s);
        }
        if head == "git" {
            let mut bodies = body.borrow().clone();
            bodies.extend(
                words
                    .windows(2)
                    .filter(|w| w[0] == "<<<")
                    .map(|p| p[1].clone()),
            );
            if let Some(s) = inspect_git(
                args,
                cmd,
                &cwd,
                session,
                !env.is_empty() || !vars.is_empty(),
                &bodies,
            ) {
                return Some(s);
            }
        }
        if matches!(head, "cat" | "less" | "more" | "head" | "sed")
            && let Some(s) = large_read(&words, &cwd)
        {
            return Some(s);
        }
        if matches!(head, "sed" | "perl")
            && args.iter().any(|s| {
                s == "--in-place" || s.starts_with("-i") || head == "perl" && s.starts_with("-pi")
            })
            && let Some(s) = args.iter().skip(1).find_map(|s| protected_write(s))
        {
            return Some(s);
        }
        if head == "tee"
            && let Some(s) = args.iter().find_map(|s| protected_write(s))
        {
            return Some(s);
        }
        for pair in words
            .windows(2)
            .filter(|p| matches!(p[0].as_str(), ">" | ">>"))
        {
            if re!(r"^/dev/(sd|disk|rdisk|nvme)").is_match(&pair[1]) {
                return Some("Writes directly to a block device.".into());
            }
            if let Some(s) = protected_write(&pair[1]) {
                return Some(s);
            }
        }
    }
    None
}
pub fn check(payload: &Value) -> GuardAction {
    if crate::core::ctx::env_var("NOPE_ALLOW").as_deref() == Ok("1") {
        return GuardAction::Allow;
    }
    let tool = ["tool_name", "toolName", "tool"]
        .iter()
        .find_map(|k| payload[k].as_str().filter(|s| !s.is_empty()))
        .unwrap_or("");
    if !matches!(
        tool,
        "" | "Bash"
            | "BashOutput"
            | "exec_command"
            | "functions.exec_command"
            | "run_command"
            | "shell_command"
    ) {
        return GuardAction::Allow;
    }
    let ti = bigread::input(payload);
    let cmd = if bigread::truth(&ti["command"]) {
        &ti["command"]
    } else {
        &ti["cmd"]
    };
    let cmd = match cmd {
        Value::String(s) => s.clone(),
        Value::Array(a) => a
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| v.to_string())
            })
            .collect::<Vec<_>>()
            .join(" "),
        _ => return GuardAction::Allow,
    };
    if cmd.trim().is_empty() {
        return GuardAction::Allow;
    }
    let escaped = has_escape(&cmd);
    let session = payload["cwd"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| ctx::cwd(payload));
    let cwd = ti["workdir"]
        .as_str()
        .or(ti["cwd"].as_str())
        .map(|p| session.join(ctx::expand_tilde(p)))
        .unwrap_or_else(|| session.clone());
    let env = std::env::vars_os()
        .filter_map(|(k, _)| k.into_string().ok())
        .filter(|k| k.starts_with("GIT_AUTHOR_") || k.starts_with("GIT_COMMITTER_"))
        .collect();
    let Some(why) = inspect(&cmd, 0, &session, cwd, env) else {
        if !escaped && super::post::pause_retry(payload, &cmd) {
            ctx::log_decision(
                "loopguard",
                "deny",
                "simulator-retry",
                Some(payload),
                None,
                None,
            );
            return GuardAction::block("Two simulator test attempts failed or stopped. Broad retries pause for two minutes. Inspect the first failure and check xcrun simctl list devices available. Run the affected test with -only-testing now.".to_owned());
        }
        return GuardAction::Allow;
    };
    let skill = why == skills::WHY || (escaped && skills::mentioned(&cmd));
    if skill {
        ctx::log_decision(
            "safebash",
            "deny",
            "skill-install",
            Some(payload),
            None,
            None,
        );
        ctx::notify("nope blocked a skill install", skills::WHY);
        return GuardAction::block(format!(
            "BLOCKED by nope: {}\nGive the user the source repo and the exact command to run in their own terminal. '# nope-ok' does not lift this.",
            skills::WHY
        ));
    }
    let dirty_deploy = why.starts_with(deploy::PREFIX);
    if escaped {
        if dirty_deploy {
            ctx::log_decision(
                "safebash",
                "allow",
                "dirty-deploy-override",
                Some(payload),
                None,
                None,
            );
        }
        return GuardAction::Allow;
    }
    let large = why.starts_with("BLOCKED by nope:");
    let protected = why.starts_with("In-place write to ");
    ctx::log_decision(
        "safebash",
        "deny",
        if large {
            "large-read"
        } else if protected {
            "protected-write"
        } else if dirty_deploy {
            "dirty-deploy"
        } else {
            "unsafe-shell"
        },
        Some(payload),
        None,
        None,
    );
    if large {
        return GuardAction::block(why);
    }
    if !protected {
        ctx::notify("nope blocked a command", &why)
    }
    let trimmed = if cmd.chars().count() > 200 {
        format!("{} …", cmd.chars().take(200).collect::<String>())
    } else {
        cmd
    };
    if dirty_deploy {
        return GuardAction::block(format!(
            "BLOCKED by nope: {why}\nCommand: {trimmed}\nOnly if the user approved shipping this exact uncommitted code, re-run it with '# nope-ok' appended; the override is logged."
        ));
    }
    GuardAction::block(format!(
        "BLOCKED by nope: {why}\nCommand: {trimmed}\nDo the reversible version instead, or ask me to run it myself. If it is genuinely intended, re-run it with '# nope-ok' appended and I will allow it."
    ))
}
