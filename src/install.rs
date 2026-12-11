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
    let path = if let Some(p) = s.strip_prefix('\'').and_then(|p| p.strip_suffix('\'')) {
        p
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

fn clean(map: &mut Map<String, Value>, h: Harness, binary: &str) {
    for list in map.values_mut().filter_map(Value::as_array_mut) {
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

fn updated(mut config: Value, h: Harness, binary: &str) -> Result<Value, String> {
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
    clean(map, h, binary);
    for &(event, mode) in events(h) {
        let list = map
            .entry(event)
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or_else(|| format!("expected array for {key}.{event}"))?;
        list.push(entry(h, binary, mode));
    }
    if h == Harness::Claude {
        let status = obj
            .entry("statusLine")
            .or_insert_with(|| json!({"type":"command","command":format!("{binary} statusline")}));
        if let Some(c) = status.get("command").and_then(Value::as_str)
            && (legacy(c) || c.strip_suffix(" statusline").is_some_and(guard_binary))
        {
            status["command"] = json!(format!("{binary} statusline"));
        }
    }
    if h == Harness::Cursor {
        obj.entry("version").or_insert(json!(1));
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

pub fn run_cli(args: &[String]) -> Result<(), String> {
    let mut apply = false;
    let mut binary = ctx::home_dir().join(".local/bin/nope");
    let mut configs = paths();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "--apply" {
            apply = true;
            continue;
        }
        let val = match arg.as_str() {
            "--binary" | "--claude-path" | "--codex-path" | "--cursor-path" | "--agy-path" => args
                .next()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("missing value for {arg}"))?,
            _ => return Err(format!("unknown option {arg}")),
        };
        let path = ctx::expand_tilde(val);
        if arg == "--binary" {
            binary = path;
        } else if let Some((_, p)) = configs
            .iter_mut()
            .find(|(h, _)| format!("--{}-path", h.as_str()) == *arg)
        {
            *p = path;
        }
    }
    let binary = quote(binary.to_str().ok_or("invalid binary path")?);
    let mut plans = Vec::new();
    for (h, path) in configs {
        let path = fs::canonicalize(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if plans.iter().any(|(_, p, _, _)| p == &path) {
            return Err(format!("duplicate config path {}", path.display()));
        }
        let before = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let config: Value =
            serde_json::from_slice(&before).map_err(|e| format!("{}: {e}", path.display()))?;
        let updated =
            updated(config.clone(), h, &binary).map_err(|e| format!("{}: {e}", path.display()))?;
        let changed = (updated != config).then_some(updated);
        plans.push((h, path, before, changed));
    }
    let mut codex_updated = false;
    for (h, path, before, changed) in plans {
        let status = match changed {
            None => "already installed".into(),
            Some(_) if !apply => "would update".into(),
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
    if codex_updated {
        println!(
            "NOTE: Codex trusts hooks by position in ~/.codex/config.toml [hooks.state]. Open Codex and run /hooks to re-trust the updated nope hooks (especially PreToolUse privacy)."
        );
    }
    Ok(())
}
