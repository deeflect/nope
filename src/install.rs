use crate::core::{ctx, event::Harness};
use chrono::Utc;
use regex::Regex;
use serde_json::{Map, Value, json};
use std::{
    fs,
    io::{self, Write},
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::{Path, PathBuf},
    sync::LazyLock,
};
use tempfile::NamedTempFile;

pub(crate) fn paths() -> [(Harness, PathBuf); 4] {
    let home = ctx::home_dir();
    [
        (Harness::Claude, home.join(".claude/settings.json")),
        (Harness::Codex, home.join(".codex/hooks.json")),
        (Harness::Cursor, home.join(".cursor/hooks.json")),
        (Harness::Agy, home.join(".gemini/config/hooks.json")),
    ]
}

fn events(h: Harness) -> &'static [(&'static str, &'static str)] {
    match h {
        Harness::Claude => &[
            ("SessionStart", "session-start"),
            ("UserPromptSubmit", "user-prompt-submit"),
            ("PreToolUse", "pre-tool-use"),
            ("PostToolUse", "post-tool-use"),
            ("PostToolUseFailure", "post-tool-use-failure"),
            ("PermissionDenied", "permission-denied"),
            ("SubagentStart", "subagent-start"),
            ("SubagentStop", "subagent-stop"),
            ("PostCompact", "post-compact"),
            ("Stop", "stop"),
        ],
        Harness::Codex => &[
            ("SessionStart", "session-start"),
            ("UserPromptSubmit", "user-prompt-submit"),
            ("PreToolUse", "pre-tool-use"),
            ("PostToolUse", "post-tool-use"),
            ("Stop", "stop"),
        ],
        Harness::Cursor => &[
            ("sessionStart", "session-start"),
            ("beforeShellExecution", "before-shell"),
            ("preToolUse", "pre-tool-use"),
            ("postToolUse", "post-tool-use"),
            ("stop", "stop"),
        ],
        Harness::Agy => &[
            ("SessionStart", "session-start"),
            ("PreInvocation", "pre-invocation"),
            ("PreToolUse", "pre-tool-use"),
            ("PostToolUse", "post-tool-use"),
            ("Stop", "stop"),
        ],
    }
}

fn quote(path: &str) -> String {
    if path
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || b"/_.-".contains(&c))
    {
        return path.to_string();
    }
    format!("'{}'", path.replace('\'', "'\"'\"'"))
}

fn legacy(command: &str) -> bool {
    // Anchor the executable position. A notification or other hook can mention our paths in its arguments.
    static RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"^(?:(?:/[^ "';&|]+/)?(?:python[23]?(?:\.\d+)?|bash|sh)\s+)?(?:"([^"]+)"|'([^']+)'|([^\s"';&|]+))(?:\s+[\w.-]+)*$"#).unwrap()
    });
    let Some(caps) = RE.captures(command.trim()) else {
        return false;
    };
    let path = caps.iter().skip(1).flatten().next().unwrap().as_str();
    let Some((_, script)) = path
        .rsplit_once("/.agent-guard/")
        .or_else(|| path.rsplit_once("/.nope/"))
    else {
        return false;
    };
    script == "privacy/guard.py"
        || script == "cursor-safebash.sh"
        || (!script.contains('/') && script.ends_with(".py"))
}

fn guard_binary(s: &str) -> bool {
    let owned;
    let path = if let Some(p) = s.strip_prefix('\'').and_then(|p| p.strip_suffix('\'')) {
        owned = p.replace("'\"'\"'", "'");
        owned.as_str()
    } else if let Some(p) = s.strip_prefix('"').and_then(|p| p.strip_suffix('"')) {
        p
    } else if !s.contains(char::is_whitespace) && !s.contains([';', '|', '&', '\'', '"']) {
        s
    } else {
        return false;
    };
    Path::new(path)
        .file_name()
        .is_some_and(|n| n == "agent-guard" || n == "nope")
}

fn unified(command: &str, h: Harness, binary: &str) -> bool {
    let Some((executable, tail)) = command.rsplit_once(" hook ") else {
        return false;
    };
    let Some((client, mode)) = tail.split_once(' ') else {
        return false;
    };
    client == h.as_str()
        && events(h).iter().any(|&(_, m)| m == mode)
        && (executable == binary || guard_binary(executable))
}

fn managed(entry: &Value, h: Harness, binary: &str) -> bool {
    entry
        .get("command")
        .and_then(Value::as_str)
        .is_some_and(|c| legacy(c) || unified(c, h, binary))
}

fn clean_list(list: &mut Vec<Value>, h: Harness, binary: &str) {
    list.retain_mut(|entry| {
        if managed(entry, h, binary) {
            return false;
        }
        if let Some(hooks) = entry.get_mut("hooks").and_then(Value::as_array_mut) {
            let before = hooks.len();
            hooks.retain(|hk| !managed(hk, h, binary));
            return before == 0 || !hooks.is_empty();
        }
        true
    });
}

fn clean(map: &mut Map<String, Value>, h: Harness, binary: &str) {
    for list in map.values_mut().filter_map(Value::as_array_mut) {
        clean_list(list, h, binary);
    }
}

fn is_pure_managed_slot(item: &Value, h: Harness, binary: &str) -> bool {
    if managed(item, h, binary) {
        return true;
    }
    item.get("hooks")
        .and_then(Value::as_array)
        .is_some_and(|hks| !hks.is_empty() && hks.iter().all(|hk| managed(hk, h, binary)))
}

fn upsert_in_place(list: &mut Vec<Value>, h: Harness, binary: &str, mode: &str) {
    let target = entry(h, binary, mode);
    let mut placed = false;
    let mut out = Vec::with_capacity(list.len() + 1);
    for mut item in std::mem::take(list) {
        if is_pure_managed_slot(&item, h, binary) {
            if !placed {
                out.push(target.clone());
                placed = true;
            }
            continue;
        }
        if let Some(hks) = item.get_mut("hooks").and_then(Value::as_array_mut) {
            let before = hks.len();
            hks.retain(|hk| !managed(hk, h, binary));
            if before > 0 && hks.is_empty() {
                continue;
            }
        }
        out.push(item);
    }
    if !placed {
        out.push(target);
    }
    *list = out;
}

fn is_managed_statusline(command: &str, binary: &str) -> bool {
    legacy(command)
        || command == format!("{binary} statusline")
        || command
            .strip_suffix(" statusline")
            .is_some_and(guard_binary)
}

fn entry(h: Harness, binary: &str, mode: &str) -> Value {
    let command = format!("{binary} hook {} {mode}", h.as_str());
    if h == Harness::Cursor {
        let mut out = json!({"command":command,"timeout":20});
        if mode == "pre-tool-use" {
            out["failClosed"] = json!(true);
        }
        return out;
    }
    let mut hook = json!({"type":"command","command":command,"timeout":10});
    if h == Harness::Agy {
        hook["timeout"] = json!(15);
        if matches!(mode, "pre-tool-use" | "post-tool-use") {
            return json!({"matcher":"*","hooks":[hook]});
        }
        return hook;
    }
    if mode == "pre-tool-use" {
        hook["onFailure"] = json!("block");
    }
    json!({"hooks":[hook]})
}

pub fn updated_config(
    mut config: Value,
    h: Harness,
    binary: &str,
    statusline: bool,
) -> Result<Value, String> {
    let obj = config.as_object_mut().ok_or("expected a JSON object")?;
    let key = if h == Harness::Agy { "nope" } else { "hooks" };
    if h == Harness::Agy {
        let mut emptied: Vec<String> = vec![];
        for (name, section) in obj.iter_mut() {
            if name == key {
                continue;
            }
            if let Some(map) = section.as_object_mut() {
                let original = map.clone();
                clean(map, h, binary);
                map.retain(|event, v| {
                    !(v.as_array().is_some_and(Vec::is_empty) && original.get(event) != Some(v))
                });
                // legacy "agent-guard" section is superseded by "nope"; drop it once nothing foreign remains
                if matches!(name.as_str(), "privacy-guard" | "agent-guard")
                    && !original.is_empty()
                    && map.is_empty()
                {
                    emptied.push(name.clone());
                }
            }
        }
        for name in emptied {
            obj.remove(&name);
        }
    }
    let map = obj
        .entry(key)
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| format!("expected {key} object"))?;
    let active_events: Vec<&str> = events(h).iter().map(|&(ev, _)| ev).collect();
    let mut stale_empty = Vec::new();
    for (ev_name, val) in map.iter_mut() {
        if !active_events.contains(&ev_name.as_str())
            && let Some(list) = val.as_array_mut()
        {
            let was_non_empty = !list.is_empty();
            clean_list(list, h, binary);
            if was_non_empty && list.is_empty() {
                stale_empty.push(ev_name.clone());
            }
        }
    }
    for k in stale_empty {
        map.remove(&k);
    }
    for &(event, mode) in events(h) {
        let list = map
            .entry(event)
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or_else(|| format!("expected array for {key}.{event}"))?;
        upsert_in_place(list, h, binary, mode);
    }
    if h == Harness::Claude && statusline {
        let status = obj
            .entry("statusLine")
            .or_insert_with(|| json!({"type":"command","command":format!("{binary} statusline")}));
        if let Some(c) = status.get("command").and_then(Value::as_str)
            && is_managed_statusline(c, binary)
        {
            status["command"] = json!(format!("{binary} statusline"));
        }
    }
    if h == Harness::Cursor {
        obj.entry("version").or_insert(json!(1));
    }
    Ok(config)
}

pub fn uninstalled_config(mut config: Value, h: Harness, binary: &str) -> Result<Value, String> {
    let obj = config.as_object_mut().ok_or("expected a JSON object")?;
    if h == Harness::Agy {
        let mut emptied = Vec::new();
        for (name, section) in obj.iter_mut() {
            if let Some(map) = section.as_object_mut() {
                let original = map.clone();
                clean(map, h, binary);
                map.retain(|event, v| {
                    !(v.as_array().is_some_and(Vec::is_empty) && original.get(event) != Some(v))
                });
                if matches!(name.as_str(), "nope" | "privacy-guard" | "agent-guard")
                    && !original.is_empty()
                    && map.is_empty()
                {
                    emptied.push(name.clone());
                }
            }
        }
        for name in emptied {
            obj.remove(&name);
        }
    } else {
        if let Some(hooks_val) = obj.get_mut("hooks") {
            let map = hooks_val.as_object_mut().ok_or("expected hooks object")?;
            let original = map.clone();
            clean(map, h, binary);
            map.retain(|event, v| {
                !(v.as_array().is_some_and(Vec::is_empty) && original.get(event) != Some(v))
            });
        }
        if h == Harness::Claude
            && obj
                .get("statusLine")
                .and_then(|s| s.get("command"))
                .and_then(Value::as_str)
                .is_some_and(|c| is_managed_statusline(c, binary))
        {
            obj.remove("statusLine");
        }
    }
    Ok(config)
}

// Compare the installed shape, including privacy failure handling, while allowing a custom binary path.
pub(crate) fn wiring(path: &Path, h: Harness) -> Result<(usize, usize), String> {
    let config: Value = serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let root = &config[if h == Harness::Agy { "nope" } else { "hooks" }];
    let count = events(h)
        .iter()
        .filter(|&&(event, mode)| {
            let Some(entries) = root[event].as_array() else {
                return false;
            };
            entries.iter().any(|item| {
                let cmd = item["command"]
                    .as_str()
                    .or_else(|| item["hooks"][0]["command"].as_str())
                    .unwrap_or("");
                let suffix = format!(" hook {} {mode}", h.as_str());
                cmd.strip_suffix(&suffix)
                    .is_some_and(|bin| !bin.is_empty() && *item == entry(h, bin, mode))
            })
        })
        .count();
    Ok((count, events(h).len()))
}

fn replace(path: &Path, before: &[u8], after: &Value) -> io::Result<PathBuf> {
    let dir = path
        .parent()
        .ok_or_else(|| io::Error::other("missing config directory"))?;
    let directory = fs::File::open(dir)?;
    if unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let perms = path.metadata()?.permissions();
    let mut tmp = NamedTempFile::new_in(dir)?;
    serde_json::to_writer_pretty(&mut tmp, after)?;
    writeln!(tmp)?;
    tmp.as_file().set_permissions(perms.clone())?;
    tmp.as_file().sync_all()?;
    if fs::read(path)? != before {
        return Err(io::Error::other("config changed during install; retry"));
    }
    let stamp = Utc::now().format("%Y%m%dT%H%M%S%9fZ");
    let mut name = path
        .file_name()
        .ok_or_else(|| io::Error::other("missing filename"))?
        .to_owned();
    name.push(format!(".bak-{stamp}"));
    let backup = dir.join(name);
    let mut saved = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&backup)?;
    saved.write_all(before)?;
    saved.set_permissions(perms)?;
    saved.sync_all()?;
    tmp.persist(path)?;
    directory.sync_all()?;
    Ok(backup)
}

fn create_new_config(path: &Path, after: &Value) -> io::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| io::Error::other("missing config directory"))?;
    fs::create_dir_all(dir)?;
    let directory = fs::File::open(dir)?;
    if unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if path.exists() {
        return Err(io::Error::other("config appeared during install; retry"));
    }
    let mut tmp = NamedTempFile::new_in(dir)?;
    serde_json::to_writer_pretty(&mut tmp, after)?;
    writeln!(tmp)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    tmp.as_file().sync_all()?;
    tmp.persist(path)?;
    directory.sync_all()?;
    Ok(())
}

fn harness_dir_exists(h: Harness) -> bool {
    let home = ctx::home_dir();
    match h {
        Harness::Claude => home.join(".claude").is_dir(),
        Harness::Codex => home.join(".codex").is_dir(),
        Harness::Cursor => home.join(".cursor").is_dir(),
        Harness::Agy => {
            home.join(".gemini/config").is_dir()
                || home.join(".gemini/antigravity").is_dir()
                || home.join(".gemini/antigravity-cli").is_dir()
        }
    }
}

fn parse_only(val: &str) -> Result<Vec<Harness>, String> {
    let mut out = Vec::new();
    for raw in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let h = Harness::parse(raw).ok_or_else(|| format!("unknown harness in --only: {raw}"))?;
        if !out.contains(&h) {
            out.push(h);
        }
    }
    if out.is_empty() {
        return Err("missing harness name in --only".into());
    }
    Ok(out)
}

enum PlanAction {
    Skip(PathBuf),
    Create(PathBuf, Value),
    Modify {
        path: PathBuf,
        before: Vec<u8>,
        changed: Option<Value>,
    },
}

struct CliOpts {
    apply: bool,
    statusline: bool,
    binary: String,
    targets: Vec<(Harness, PathBuf, bool)>,
}

fn parse_cli_opts(args: &[String], allow_no_statusline: bool) -> Result<CliOpts, String> {
    let mut apply = false;
    let mut statusline = true;
    let mut binary = ctx::home_dir().join(".local/bin/nope");
    let mut configs: Vec<(Harness, PathBuf, bool)> =
        paths().into_iter().map(|(h, p)| (h, p, false)).collect();
    let mut only: Option<Vec<Harness>> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--apply" {
            apply = true;
            continue;
        }
        if allow_no_statusline && arg == "--no-statusline" {
            statusline = false;
            continue;
        }
        let (flag, inline_val) = match arg.split_once('=') {
            Some((f, v)) => (f, Some(v)),
            None => (arg.as_str(), None),
        };
        let mut next_val = |inline: Option<&str>| -> Result<String, String> {
            match inline {
                Some(v) if !v.is_empty() => Ok(v.to_string()),
                Some(_) => Err(format!("missing value for {flag}")),
                None => iter
                    .next()
                    .filter(|s| !s.is_empty())
                    .cloned()
                    .ok_or_else(|| format!("missing value for {flag}")),
            }
        };
        match flag {
            "--only" => {
                let v = next_val(inline_val)?;
                only = Some(parse_only(&v)?);
            }
            "--binary" | "--claude-path" | "--codex-path" | "--cursor-path" | "--agy-path" => {
                let v = next_val(inline_val)?;
                let path = ctx::expand_tilde(&v);
                if flag == "--binary" {
                    binary = path;
                } else if let Some((_, p, explicit)) = configs
                    .iter_mut()
                    .find(|(h, _, _)| format!("--{}-path", h.as_str()) == flag)
                {
                    *p = path;
                    *explicit = true;
                }
            }
            _ => return Err(format!("unknown option {arg}")),
        }
    }
    if let Some(filter) = only {
        configs.retain(|(h, _, _)| filter.contains(h));
    }
    let binary = quote(binary.to_str().ok_or("invalid binary path")?);
    Ok(CliOpts {
        apply,
        statusline,
        binary,
        targets: configs,
    })
}

pub fn run_cli(args: &[String]) -> Result<(), String> {
    let opts = parse_cli_opts(args, true)?;
    let mut plans: Vec<(Harness, PlanAction)> = Vec::new();
    let mut seen_paths: Vec<PathBuf> = Vec::new();
    for (h, path, explicit) in opts.targets {
        if !path.exists() {
            if !explicit && harness_dir_exists(h) {
                let created = updated_config(json!({}), h, &opts.binary, opts.statusline)
                    .map_err(|e| format!("{}: {e}", path.display()))?;
                plans.push((h, PlanAction::Create(path, created)));
            } else {
                plans.push((h, PlanAction::Skip(path)));
            }
            continue;
        }
        let canon = fs::canonicalize(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if seen_paths.contains(&canon) {
            return Err(format!("duplicate config path {}", canon.display()));
        }
        seen_paths.push(canon.clone());
        let before = fs::read(&canon).map_err(|e| format!("{}: {e}", canon.display()))?;
        let config: Value =
            serde_json::from_slice(&before).map_err(|e| format!("{}: {e}", canon.display()))?;
        let after = updated_config(config.clone(), h, &opts.binary, opts.statusline)
            .map_err(|e| format!("{}: {e}", canon.display()))?;
        let changed = (after != config).then_some(after);
        plans.push((
            h,
            PlanAction::Modify {
                path: canon,
                before,
                changed,
            },
        ));
    }
    let mut codex_updated = false;
    for (h, action) in plans {
        match action {
            PlanAction::Skip(path) => {
                println!(
                    "{}: {}: skipped (not installed)",
                    h.as_str(),
                    path.display()
                );
            }
            PlanAction::Create(path, config) => {
                let status: &str = if !opts.apply {
                    "would create"
                } else {
                    if h == Harness::Codex {
                        codex_updated = true;
                    }
                    create_new_config(&path, &config)
                        .map_err(|e| format!("{}: {e}", path.display()))?;
                    "created"
                };
                println!("{}: {}: {status}", h.as_str(), path.display());
            }
            PlanAction::Modify {
                path,
                before,
                changed,
            } => {
                let status = match changed {
                    None => "already installed".into(),
                    Some(_) if !opts.apply => "would update".into(),
                    Some(config) => {
                        if h == Harness::Codex {
                            codex_updated = true;
                        }
                        format!(
                            "updated; backup {}",
                            replace(&path, &before, &config)
                                .map_err(|e| format!("{}: {e}", path.display()))?
                                .display()
                        )
                    }
                };
                println!("{}: {}: {status}", h.as_str(), path.display());
            }
        }
    }
    if codex_updated {
        println!(
            "NOTE: Codex trusts hooks by position in ~/.codex/config.toml [hooks.state]. Open Codex and run /hooks to re-trust the updated nope hooks (especially PreToolUse privacy)."
        );
    }
    Ok(())
}

pub fn run_uninstall_cli(args: &[String]) -> Result<(), String> {
    let opts = parse_cli_opts(args, false)?;
    let mut plans: Vec<(Harness, PlanAction)> = Vec::new();
    let mut seen_paths: Vec<PathBuf> = Vec::new();
    for (h, path, _) in opts.targets {
        if !path.exists() {
            plans.push((h, PlanAction::Skip(path)));
            continue;
        }
        let canon = fs::canonicalize(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if seen_paths.contains(&canon) {
            return Err(format!("duplicate config path {}", canon.display()));
        }
        seen_paths.push(canon.clone());
        let before = fs::read(&canon).map_err(|e| format!("{}: {e}", canon.display()))?;
        let config: Value =
            serde_json::from_slice(&before).map_err(|e| format!("{}: {e}", canon.display()))?;
        let after = uninstalled_config(config.clone(), h, &opts.binary)
            .map_err(|e| format!("{}: {e}", canon.display()))?;
        let changed = (after != config).then_some(after);
        plans.push((
            h,
            PlanAction::Modify {
                path: canon,
                before,
                changed,
            },
        ));
    }
    for (h, action) in plans {
        match action {
            PlanAction::Skip(path) => {
                println!("{}: {}: skipped (not found)", h.as_str(), path.display());
            }
            PlanAction::Create(..) => unreachable!(),
            PlanAction::Modify {
                path,
                before,
                changed,
            } => {
                let status = match changed {
                    None => "already clean".into(),
                    Some(_) if !opts.apply => "would remove".into(),
                    Some(config) => format!(
                        "removed; backup {}",
                        replace(&path, &before, &config)
                            .map_err(|e| format!("{}: {e}", path.display()))?
                            .display()
                    ),
                };
                println!("{}: {}: {status}", h.as_str(), path.display());
            }
        }
    }
    Ok(())
}
