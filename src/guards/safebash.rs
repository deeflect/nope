use super::{
    bigread, gitguard,
    privacy::{has_secret, re, shell_quote, split_shell},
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
fn commands(cmd: &str) -> Vec<(Vec<String>, Bodies)> {
    let token = re!(
        r#"(?s)[ \t\r]+|\#[^\n]*|\n|&&|\|\||<<<|<<-?|>>|[;&|()<>]|(?:'[^']*'|"(?:\\.|[^"\\])*"|\\.|[^\s'"\\;&|()<>])+"#
    );
    let mut pos = 0;
    let mut segment: Vec<String> = Vec::new();
    let mut bodies = Bodies::default();
    let mut result = Vec::new();
    let mut pending: Vec<(String, bool, Bodies)> = Vec::new();
    while pos < cmd.len() {
        let Some(m) = token.find_at(cmd, pos).filter(|m| m.start() == pos) else {
            break;
        };
        pos = m.end();
        let t = m.as_str();
        if matches!(t, "\n" | ";" | "&&" | "||" | "|" | "&") {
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
                for (delimiter, strip, dest) in pending.drain(..) {
                    let start = pos;
                    while pos < cmd.len() {
                        let old = pos;
                        let end = cmd[pos..].find('\n').map_or(cmd.len(), |i| pos + i);
                        let line = &cmd[pos..end];
                        pos = (end + 1).min(cmd.len());
                        if (if strip {
                            line.trim_start_matches('\t')
                        } else {
                            line
                        }) == delimiter
                        {
                            dest.borrow_mut().push(cmd[start..old].into());
                            break;
                        }
                    }
                }
            }
        } else if !t.trim().is_empty() && !t.starts_with('#') && t != "\\\n" {
            if segment
                .last()
                .is_some_and(|x| matches!(x.as_str(), "<<" | "<<-"))
            {
                pending.push((unquote(t), segment.last().unwrap() == "<<-", bodies.clone()))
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
fn expand(tok: &str, cmd: &str, session: &Path) -> String {
    let mut env = HashMap::from([(
        "TMPDIR".to_owned(),
        std::env::var("TMPDIR").unwrap_or_else(|_| "/tmp/".into()),
    )]);
    if !re!(r"(?:^|[\s;&(])(?:cd|pushd)\s").is_match(cmd) {
        env.insert("PWD".into(), session.to_string_lossy().into());
    }
    for c in re!(r"(?:^|[\s;&(])([A-Za-z_]\w*)=([^\s;&|)]+)").captures_iter(cmd) {
        env.insert(c[1].to_string(), c[2].trim_matches(['\'', '"']).to_owned());
    }
    let mut tok = tok.to_owned();
    for _ in 0..3 {
        let next = re!(r"\$\{?([A-Za-z_]\w*)\}?").replace_all(&tok, |c: &regex::Captures| {
            env.get(&c[1]).cloned().unwrap_or_else(|| c[0].into())
        });
        if next == tok {
            break;
        }
        tok = next.into_owned();
    }
    tok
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
fn safe_target(tok: &str, cmd: &str, session: &Path) -> bool {
    let p = ctx::expand_tilde(&expand(tok, cmd, session));
    let s = p.to_string_lossy();
    if s.split('/').any(|x| x == "..") {
        return false;
    }
    if let Some(rest) = scratch(&s) {
        let f = rest.split('/').next().unwrap();
        return !f.is_empty() && !f.contains(['*', '?', '[', '$']);
    }
    if s.contains('$') {
        return false;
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
    if !String::from_utf8_lossy(&out.stdout)
        .lines()
        .any(|p| gitguard::matches_alt_git_path(&Path::new(p).canonicalize().unwrap_or_else(|_| p.into())))
    {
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
        _ => return None,
    };
    Some(why.into())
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
    let joined = cmd.replace("\\\n", ""); // line continuation: `g\<newline>it` is `git`
    let cmd = joined.as_str();
    let mut scopes = vec![];
    let mut closing = 0;
    for (raw, body) in commands(cmd) {
        for _ in 0..closing {
            if let Some((dir, vars)) = scopes.pop() {
                cwd = dir;
                env = vars
            }
        }
        if raw[0] == "(" {
            scopes.push((cwd.clone(), env.clone()))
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
        let mut head = first.rsplit('/').next().unwrap();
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
        ) {
            let privileged = matches!(head, "sudo" | "doas");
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
            head = next.rsplit('/').next().unwrap();
            args = rest;
            if privileged && head == "rm" {
                return Some("Privileged delete.".into());
            }
        }
        let has = |s: &str| args.iter().any(|a| a == s);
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
            "cd" if !args.is_empty() => {
                if let Ok(p) = cwd
                    .join(ctx::expand_tilde(&expand(&args[0], cmd, session)))
                    .canonicalize()
                    && p.is_dir()
                {
                    cwd = p
                }
                None
            }
            "eval" => Some(args.join(" ")),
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
            let force = flags.contains('f') || has("--force");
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
            if recursive
                && force
                && targets.iter().any(|t| {
                    (t.starts_with(['/', '~', '$'])
                        || t.starts_with("..")
                        || t.contains("/..")
                        || matches!(*t, "*" | "." | "./" | "./*"))
                        && !safe_target(t, cmd, session)
                })
            {
                return Some("Recursive force delete outside the project.".into());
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
            "mkfs" => Some("Destroys a disk or volume."),
            "diskutil" if has("erase") || has("reformat") => Some("Destroys a disk or volume."),
            "chmod"
                if has("-R") && has("777") && args.iter().any(|s| s.starts_with(['/', '~'])) =>
            {
                Some("Recursive world-writable permissions at a root path.")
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
            _ => None,
        };
        if let Some(s) = why {
            return Some(s.into());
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
            && let Some(s) = args.last().and_then(|s| protected_write(s))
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
    if cmd.trim().is_empty() || has_escape(&cmd) {
        return GuardAction::Allow;
    }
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
        return GuardAction::Allow;
    };
    let large = why.starts_with("BLOCKED by nope:");
    let protected = why.starts_with("In-place write to ");
    ctx::log_decision(
        "safebash",
        "deny",
        if large {
            "large-read"
        } else if protected {
            "protected-write"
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
    GuardAction::block(format!(
        "BLOCKED by nope: {why}\nCommand: {trimmed}\nDo the reversible version instead, or ask me to run it myself. If it is genuinely intended, re-run it with '# nope-ok' appended and I will allow it."
    ))
}
