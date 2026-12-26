use crate::core::ctx;
use regex::Regex;
use serde_json::Value;
use std::{
    fs,
    io::Read,
    os::unix::{fs::PermissionsExt, process::CommandExt},
    path::Path,
    process::{Command, Stdio},
    sync::LazyLock,
    time::{Duration, Instant},
};
const DIM: &str = "\x1b[2m";
const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const GREEN: &str = "\x1b[32m";
const AMBER: &str = "\x1b[33m";
const RED: &str = "\x1b[1;31m";
const ORANGE: &str = "\x1b[38;5;208m";
fn ansi() -> &'static Regex {
    static RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\x1b\[[0-9;]*m").unwrap());
    &RE
}
fn cells(c: char) -> usize {
    if c.is_ascii() {
        return 1;
    }
    if ZERO_WIDTH.is_match(c.encode_utf8(&mut [0; 4])) {
        0
    } else if WIDE.is_match(c.encode_utf8(&mut [0; 4])) {
        2
    } else {
        1
    }
}
fn width(s: &str) -> usize {
    ansi().replace_all(s, "").chars().map(cells).sum()
}
fn clip(s: &str, limit: usize) -> String {
    static CONTROL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\p{C}").unwrap());
    let text = CONTROL.replace_all(s, "");
    if width(&text) <= limit {
        return text.into_owned();
    }
    if limit == 0 {
        return String::new();
    }
    let mut used = 0;
    let mut out = String::new();
    for c in text.chars() {
        used += cells(c);
        if used >= limit {
            break;
        }
        out.push(c);
    }
    out.push('…');
    out
}
fn clip_badge(s: &str, limit: usize) -> String {
    if limit == 0 {
        return String::new();
    }
    static CONTROL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\p{C}").unwrap());
    let mut used = 0usize;
    let mut out = String::new();
    let mut has_ansi = false;
    let mut clipped = false;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b
            && let Some(m) = ansi().find(&s[i..])
            && m.start() == 0
        {
            out.push_str(m.as_str());
            has_ansi = true;
            i += m.end();
            continue;
        }
        let ch = s[i..].chars().next().unwrap();
        i += ch.len_utf8();
        let mut buf = [0u8; 4];
        if CONTROL.is_match(ch.encode_utf8(&mut buf)) {
            continue;
        }
        let w = cells(ch);
        if used + w > limit {
            clipped = true;
            break;
        }
        used += w;
        out.push(ch);
    }
    if !clipped {
        if has_ansi && !out.ends_with(RESET) {
            out.push_str(RESET);
        }
        return out;
    }
    // Re-walk cleanly capping to `limit - 1` visible cells so trailing `…` fits within `limit`.
    out.clear();
    used = 0;
    has_ansi = false;
    i = 0;
    let cap = limit.saturating_sub(1);
    while i < bytes.len() {
        if bytes[i] == 0x1b
            && let Some(m) = ansi().find(&s[i..])
            && m.start() == 0
        {
            out.push_str(m.as_str());
            has_ansi = true;
            i += m.end();
            continue;
        }
        let ch = s[i..].chars().next().unwrap();
        i += ch.len_utf8();
        let mut buf = [0u8; 4];
        if CONTROL.is_match(ch.encode_utf8(&mut buf)) {
            continue;
        }
        let w = cells(ch);
        if used + w > cap {
            break;
        }
        used += w;
        out.push(ch);
    }
    out.push('…');
    if has_ansi {
        out.push_str(RESET);
    }
    out
}
fn run_plugin(path: &Path, cwd: &str, timeout_ms: u64) -> Option<String> {
    let mut output = tempfile::tempfile().ok()?;
    let mut cmd = Command::new(path);
    cmd.process_group(0)
        .stdin(Stdio::null())
        .stdout(output.try_clone().ok()?)
        .stderr(Stdio::null());
    if Path::new(cwd).is_dir() {
        cmd.current_dir(cwd);
    }
    let mut child = cmd.spawn().ok()?;
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let status = loop {
        if let Some(st) = child.try_wait().ok()? {
            break st;
        }
        if Instant::now() >= deadline {
            unsafe {
                libc::kill(-(child.id() as i32), libc::SIGKILL);
            }
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        std::thread::sleep(Duration::from_millis(2));
    };
    if !status.success() {
        return None;
    }
    use std::io::Seek;
    output.rewind().ok()?;
    let mut text = String::new();
    output.read_to_string(&mut text).ok()?;
    Some(text)
}
fn statusline_badges(cwd: &str) -> Vec<String> {
    if ctx::env_var("NOPE_STATUSLINE_NO_PLUGINS")
        .ok()
        .is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
    {
        return Vec::new();
    }
    let dir = ctx::agent_stack_config_dir().join("statusline.d");
    let Ok(rd) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut entries: Vec<_> = rd
        .filter_map(Result::ok)
        .filter(|e| {
            let name = e.file_name();
            let s = name.to_string_lossy();
            !s.starts_with('.') && !s.ends_with('~') && e.path().is_file()
        })
        .collect();
    entries.sort_by_key(|e| e.file_name());
    let mut badges = Vec::new();
    for entry in entries {
        let path = entry.path();
        let is_exec = fs::metadata(&path)
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false);
        let raw = if is_exec {
            run_plugin(&path, cwd, 50)
        } else {
            fs::read_to_string(&path).ok()
        };
        let Some(raw) = raw else {
            continue;
        };
        let Some(line) = raw.lines().map(str::trim).find(|l| !l.is_empty()) else {
            continue;
        };
        let clipped = clip_badge(line, 40);
        if width(&clipped) > 0 {
            badges.push(clipped);
        }
    }
    badges
}
fn git(cwd: &str, args: &[&str], timeout: u64) -> Option<String> {
    // A temp file avoids a full pipe blocking a large git status while we enforce the deadline.
    let mut output = tempfile::tempfile().ok()?;
    let mut child = Command::new("git")
        .args(["-C", cwd])
        .args(args)
        .stdin(Stdio::null())
        .stdout(output.try_clone().ok()?)
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + Duration::from_millis(timeout);
    loop {
        if child.try_wait().ok()?.is_some() {
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    use std::io::Seek;
    output.rewind().ok()?;
    let mut text = String::new();
    output.read_to_string(&mut text).ok()?;
    Some(text)
}
fn quota(d: &Value) -> Option<f64> {
    let native = &d["rate_limits"];
    let weekly = &native["seven_day"];
    if native.as_object().is_none_or(|m| m.is_empty())
        && let Some(frac) = d["quota"]
            .as_object()
            .into_iter()
            .flat_map(|m| m.values())
            .find_map(|b| b["remaining_fraction"].as_f64())
    {
        return Some(100. - (1. - frac.clamp(0., 1.)) * 100.);
    }
    let used = weekly["used_percentage"].as_f64();
    let fallback = used.map(|u| 100. - u);
    let Some(reset) = weekly["resets_at"].as_f64() else {
        return fallback;
    };
    let cache = crate::guards::quota::account_cache();
    let mut matches = cache["accounts"]
        .as_object()
        .into_iter()
        .flat_map(|m| m.values())
        .filter(|a| {
            a["provider"] == "claude"
                && a["windows"].as_array().into_iter().flatten().any(|w| {
                    w["label"] == "7d"
                        && w["resets_at"]
                            .as_f64()
                            .is_some_and(|r| (reset - r).abs() <= 1.)
                })
        });
    let Some(acct) = matches.next() else {
        return fallback;
    };
    let now = chrono::Utc::now().timestamp_millis() as f64 / 1000.;
    if matches.next().is_some()
        || acct["error"].as_str().is_some_and(|e| !e.is_empty())
        || !(0. ..=300.).contains(&(now - acct["fetched_at"].as_f64().unwrap_or(0.)))
    {
        return fallback;
    }
    let mut left = fallback;
    for w in acct["windows"].as_array().into_iter().flatten() {
        if w["label"] == "7d"
            && let Some(n) = w["left"].as_f64().filter(|v| (0. ..=100.).contains(v))
            && w["resets_at"]
                .as_f64()
                .is_some_and(|r| r > now && (used.is_none() || (r - reset).abs() <= 1.))
        {
            left = Some(fallback.map_or(n, |v| v.min(n)));
        }
    }
    left
}
fn fmt_k(n: f64) -> String {
    if n < 1e6 {
        format!("{:.0}k", n / 1000.)
    } else {
        format!("{:.2}M", n / 1e6)
    }
}
fn window(id: &str) -> f64 {
    if let Some(w) = std::env::var("CLAUDE_CODE_AUTO_COMPACT_WINDOW")
        .ok()
        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|w| *w > 0)
    {
        return w as f64;
    }
    let cfg = fs::read(ctx::home_dir().join(".claude/settings.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .unwrap_or_default();
    [
        &cfg["modelSettings"][id]["autoCompactWindow"],
        &cfg["autoCompactWindow"],
    ]
    .iter()
    .find_map(|v| v.as_u64().filter(|n| *n > 0))
    .unwrap_or(250000) as f64
}
pub fn render(d: &Value, columns: usize) -> String {
    let available = columns.saturating_sub(4).max(1);
    let m = &d["model"];
    let model = [m["display_name"].as_str(), m["id"].as_str(), m.as_str()]
        .into_iter()
        .flatten()
        .find(|s| !s.is_empty())
        .unwrap_or("Claude");
    let effort = [d["effort"]["level"].as_str(), m["effort"].as_str()]
        .into_iter()
        .flatten()
        .find(|s| !s.is_empty())
        .filter(|s| {
            !model
                .to_lowercase()
                .contains(&format!("({})", s.to_lowercase()))
        })
        .unwrap_or("");
    let current = std::env::current_dir().unwrap_or_default();
    let cwd = d["workspace"]["current_dir"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or(current.to_str().unwrap_or("."));
    let short = if Path::new(cwd) == ctx::home_dir() {
        "~"
    } else {
        Path::new(cwd)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(cwd)
    };
    let mut heading = format!(
        "{BOLD}{}{RESET}",
        clip(
            model,
            available.saturating_sub(effort.chars().count() + 2).max(1)
        )
    );
    if !effort.is_empty() {
        heading.push_str(&format!(" {DIM}{}{RESET}", clip(effort, 12)))
    }
    let mut location = clip(short, 24);
    if let Some(branch) =
        git(cwd, &["branch", "--show-current"], 1000).filter(|s| !s.trim().is_empty())
        && let Some(status) = git(cwd, &["status", "--porcelain", "-uno"], 1500)
    {
        location += &format!(" {DIM}/{RESET} {}", clip(branch.trim(), 24));
        let n = status.lines().filter(|s| !s.trim().is_empty()).count();
        if n > 0 {
            location += &format!(" {AMBER}+{n}{RESET}")
        }
    }
    let cw = &d["context_window"];
    let cu = &cw["current_usage"];
    let keys = [
        "input_tokens",
        "cache_creation_input_tokens",
        "cache_read_input_tokens",
    ];
    let native = cw["context_window_size"].as_f64().filter(|v| *v > 0.);
    let agy = d["quota"].is_object()
        || ["gemini", "orchestrator"]
            .iter()
            .any(|s| model.to_lowercase().contains(s));
    let win = if let Some(win) = native.filter(|_| agy) {
        win
    } else {
        window(m["id"].as_str().unwrap_or("")).min(native.unwrap_or(f64::INFINITY))
    };
    let (mut context, compact) = if keys.iter().any(|k| cu.get(*k).is_some()) {
        let tokens = keys.iter().filter_map(|k| cu[k].as_f64()).sum::<f64>();
        let frac = tokens / win;
        let color = if frac < 0.6 {
            GREEN
        } else if frac < 0.85 {
            AMBER
        } else {
            RED
        };
        let size = if available >= 76 { 10 } else { 6 };
        let filled = (frac * size as f64)
            .round_ties_even()
            .clamp(0., size as f64) as usize;
        let bar = format!(
            "{color}{}{RESET}{DIM}{}{RESET}",
            "▰".repeat(filled),
            "▱".repeat(size - filled)
        );
        let mut context = format!(
            "{DIM}Context{RESET} {bar} {color}{:.0}%{RESET} {DIM}used{RESET}",
            frac * 100.
        );
        if available >= 90 {
            context += &format!("  {DIM}{}/{}{RESET}", fmt_k(tokens), fmt_k(win))
        }
        (
            context,
            format!(
                "{color}{:.0}%{RESET} {DIM}to compact{RESET}",
                ((1. - frac) * 100.).clamp(0., 100.)
            ),
        )
    } else {
        (
            format!("{DIM}Context  —{RESET}"),
            format!("{DIM}— to compact{RESET}"),
        )
    };
    let tail = d["cost"]["total_duration_ms"]
        .as_f64()
        .filter(|n| *n > 0.)
        .map(|n| {
            let m = (n / 60000.) as u64;
            let time = if m >= 60 {
                format!("{}h {:02}m", m / 60, m % 60)
            } else {
                format!("{m}m")
            };
            format!("{DIM}{time}{RESET}")
        })
        .filter(|s| width(&heading) + 4 + width(s) <= available)
        .unwrap_or_default();
    if width(&heading) + 7 + width(&location) + width(&tail) <= available {
        heading += &format!("   {location}")
    }
    if !tail.is_empty() {
        heading += &" ".repeat(
            available
                .saturating_sub(width(&heading) + width(&tail))
                .max(3),
        );
        heading += &tail;
    }
    let quota = if let Some(left) = quota(d) {
        let left = left.clamp(0., 100.);
        let color = if left <= 10. {
            RED
        } else if left <= 25. {
            ORANGE
        } else if left <= 50. {
            AMBER
        } else {
            GREEN
        };
        format!("{DIM}7d{RESET} {color}{left:.0}%{RESET}")
    } else {
        format!("{DIM}7d pending{RESET}")
    };
    let quota = format!("{quota} {DIM}left{RESET}");
    let badges = statusline_badges(cwd);
    let sep = format!("  {DIM}│{RESET}  ");
    let mut second = format!("{context}{sep}{quota}");
    let mut remaining_badges = badges.as_slice();
    if !badges.is_empty() {
        let joined = badges.join(&sep);
        if width(&second) + width(&sep) + width(&joined) + width(&compact) + 3 <= available {
            second = format!("{second}{sep}{joined}");
            remaining_badges = &[];
        }
    }
    let mut lines = vec![heading];
    if width(&second) + width(&compact) + 3 <= available {
        lines.push(format!(
            "{second}{}{compact}",
            " ".repeat(available - width(&second) - width(&compact))
        ));
    } else {
        if width(&context) + width(&compact) + 3 > available {
            context = context
                .replace("Context", "Ctx")
                .replace(&format!(" {DIM}used{RESET}"), "");
        }
        if width(&context) + width(&compact) < available {
            context += &" ".repeat(available - width(&context) - width(&compact));
            context += &compact
        }
        lines.extend([context, quota]);
    }
    if !remaining_badges.is_empty() {
        let mut cur = String::new();
        for b in remaining_badges {
            let item = if width(b) > available {
                clip_badge(b, available)
            } else {
                b.clone()
            };
            if cur.is_empty() {
                cur = item;
            } else if width(&cur) + width(&sep) + width(&item) <= available {
                cur = format!("{cur}{sep}{item}");
            } else {
                lines.push(cur);
                cur = item;
            }
        }
        if !cur.is_empty() {
            lines.push(cur);
        }
    }
    lines
        .into_iter()
        .map(|s| {
            if width(&s) > available {
                clip(&ansi().replace_all(&s, ""), available)
            } else {
                s
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}
// AGY orders quota buckets by relevance on the wire. Value's sorted map loses that order.
fn first_bucket<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<f64>, D::Error> {
    struct Buckets;
    impl<'de> serde::de::Visitor<'de> for Buckets {
        type Value = Option<f64>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a quota bucket map")
        }
        fn visit_map<M: serde::de::MapAccess<'de>>(
            self,
            mut map: M,
        ) -> Result<Self::Value, M::Error> {
            let mut first = None;
            while let Some((_, bucket)) = map.next_entry::<serde::de::IgnoredAny, Value>()? {
                if first.is_none() {
                    first = bucket["remaining_fraction"].as_f64();
                }
            }
            Ok(first)
        }
    }
    d.deserialize_map(Buckets)
}
pub fn run_cli() {
    use std::io::IsTerminal;
    #[derive(serde::Deserialize)]
    struct Ordered {
        #[serde(default, deserialize_with = "first_bucket")]
        quota: Option<f64>,
    }
    let mut bytes = Vec::new();
    if !std::io::stdin().is_terminal() {
        let _ = std::io::stdin().read_to_end(&mut bytes);
    }
    let mut p: Value = serde_json::from_slice(&bytes).unwrap_or_default();
    if p["quota"].as_object().is_some_and(|m| m.len() > 1)
        && p["rate_limits"].as_object().is_none_or(|m| m.is_empty())
        && let Ok(Ordered { quota: Some(frac) }) = serde_json::from_slice(&bytes)
    {
        p["quota"] = serde_json::json!({"first":{"remaining_fraction":frac}});
    }
    let w = p["terminal_width"]
        .as_u64()
        .filter(|v| *v > 0)
        .or_else(|| std::env::var("COLUMNS").ok()?.parse().ok())
        .unwrap_or(100);
    println!("{}", render(&p, w as usize));
}

// Unicode cell widths follow the combining class and East Asian width used by Python.
static WIDE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
"[",
r"\x{1100}-\x{115f}\x{231a}-\x{231b}\x{2329}-\x{232a}\x{23e9}-\x{23ec}\x{23f0}\x{23f3}\x{25fd}-\x{25fe}\x{2614}-\x{2615}",
r"\x{2630}-\x{2637}\x{2648}-\x{2653}\x{267f}\x{268a}-\x{268f}\x{2693}\x{26a1}\x{26aa}-\x{26ab}\x{26bd}-\x{26be}",
r"\x{26c4}-\x{26c5}\x{26ce}\x{26d4}\x{26ea}\x{26f2}-\x{26f3}\x{26f5}\x{26fa}\x{26fd}",
r"\x{2705}\x{270a}-\x{270b}\x{2728}\x{274c}\x{274e}\x{2753}-\x{2755}\x{2757}\x{2795}-\x{2797}",
r"\x{27b0}\x{27bf}\x{2b1b}-\x{2b1c}\x{2b50}\x{2b55}\x{2e80}-\x{2e99}\x{2e9b}-\x{2ef3}\x{2f00}-\x{2fd5}",
r"\x{2ff0}-\x{303e}\x{3041}-\x{3096}\x{3099}-\x{30ff}\x{3105}-\x{312f}\x{3131}-\x{318e}\x{3190}-\x{31e5}\x{31ef}-\x{321e}\x{3220}-\x{3247}",
r"\x{3250}-\x{a48c}\x{a490}-\x{a4c6}\x{a960}-\x{a97c}\x{ac00}-\x{d7a3}\x{f900}-\x{fa6d}\x{fa70}-\x{fad9}\x{fe10}-\x{fe19}\x{fe30}-\x{fe52}",
r"\x{fe54}-\x{fe66}\x{fe68}-\x{fe6b}\x{ff01}-\x{ff60}\x{ffe0}-\x{ffe6}\x{16fe0}-\x{16fe4}\x{16ff0}-\x{16ff6}\x{17000}-\x{18cd5}\x{18cff}-\x{18d1e}",
r"\x{18d80}-\x{18df2}\x{1aff0}-\x{1aff3}\x{1aff5}-\x{1affb}\x{1affd}-\x{1affe}\x{1b000}-\x{1b122}\x{1b132}\x{1b150}-\x{1b152}\x{1b155}",
r"\x{1b164}-\x{1b167}\x{1b170}-\x{1b2fb}\x{1d300}-\x{1d356}\x{1d360}-\x{1d376}\x{1f004}\x{1f0cf}\x{1f18e}\x{1f191}-\x{1f19a}",
r"\x{1f200}-\x{1f202}\x{1f210}-\x{1f23b}\x{1f240}-\x{1f248}\x{1f250}-\x{1f251}\x{1f260}-\x{1f265}\x{1f300}-\x{1f320}\x{1f32d}-\x{1f335}\x{1f337}-\x{1f37c}",
r"\x{1f37e}-\x{1f393}\x{1f3a0}-\x{1f3ca}\x{1f3cf}-\x{1f3d3}\x{1f3e0}-\x{1f3f0}\x{1f3f4}\x{1f3f8}-\x{1f43e}\x{1f440}\x{1f442}-\x{1f4fc}",
r"\x{1f4ff}-\x{1f53d}\x{1f54b}-\x{1f54e}\x{1f550}-\x{1f567}\x{1f57a}\x{1f595}-\x{1f596}\x{1f5a4}\x{1f5fb}-\x{1f64f}\x{1f680}-\x{1f6c5}",
r"\x{1f6cc}\x{1f6d0}-\x{1f6d2}\x{1f6d5}-\x{1f6d8}\x{1f6dc}-\x{1f6df}\x{1f6eb}-\x{1f6ec}\x{1f6f4}-\x{1f6fc}\x{1f7e0}-\x{1f7eb}\x{1f7f0}",
r"\x{1f90c}-\x{1f93a}\x{1f93c}-\x{1f945}\x{1f947}-\x{1f9ff}\x{1fa70}-\x{1fa7c}\x{1fa80}-\x{1fa8a}\x{1fa8e}-\x{1fac6}\x{1fac8}\x{1facd}-\x{1fadc}",
r"\x{1fadf}-\x{1faea}\x{1faef}-\x{1faf8}\x{20000}-\x{2a6df}\x{2a700}-\x{2b81d}\x{2b820}-\x{2cead}\x{2ceb0}-\x{2ebe0}\x{2ebf0}-\x{2ee5d}\x{2f800}-\x{2fa1d}",
r"\x{30000}-\x{3134a}\x{31350}-\x{33479}",
"]")).unwrap()
});
static ZERO_WIDTH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
"[",
r"\x{300}-\x{34e}\x{350}-\x{36f}\x{483}-\x{487}\x{591}-\x{5bd}\x{5bf}\x{5c1}-\x{5c2}\x{5c4}-\x{5c5}\x{5c7}",
r"\x{610}-\x{61a}\x{64b}-\x{65f}\x{670}\x{6d6}-\x{6dc}\x{6df}-\x{6e4}\x{6e7}-\x{6e8}\x{6ea}-\x{6ed}\x{711}",
r"\x{730}-\x{74a}\x{7eb}-\x{7f3}\x{7fd}\x{816}-\x{819}\x{81b}-\x{823}\x{825}-\x{827}\x{829}-\x{82d}\x{859}-\x{85b}",
r"\x{897}-\x{89f}\x{8ca}-\x{8e1}\x{8e3}-\x{8ff}\x{93c}\x{94d}\x{951}-\x{954}\x{9bc}\x{9cd}",
r"\x{9fe}\x{a3c}\x{a4d}\x{abc}\x{acd}\x{b3c}\x{b4d}\x{bcd}",
r"\x{c3c}\x{c4d}\x{c55}-\x{c56}\x{cbc}\x{ccd}\x{d3b}-\x{d3c}\x{d4d}\x{dca}",
r"\x{e38}-\x{e3a}\x{e48}-\x{e4b}\x{eb8}-\x{eba}\x{ec8}-\x{ecb}\x{f18}-\x{f19}\x{f35}\x{f37}\x{f39}",
r"\x{f71}-\x{f72}\x{f74}\x{f7a}-\x{f7d}\x{f80}\x{f82}-\x{f84}\x{f86}-\x{f87}\x{fc6}\x{1037}",
r"\x{1039}-\x{103a}\x{108d}\x{135d}-\x{135f}\x{1714}-\x{1715}\x{1734}\x{17d2}\x{17dd}\x{18a9}",
r"\x{1939}-\x{193b}\x{1a17}-\x{1a18}\x{1a60}\x{1a75}-\x{1a7c}\x{1a7f}\x{1ab0}-\x{1abd}\x{1abf}-\x{1add}\x{1ae0}-\x{1aeb}",
r"\x{1b34}\x{1b44}\x{1b6b}-\x{1b73}\x{1baa}-\x{1bab}\x{1be6}\x{1bf2}-\x{1bf3}\x{1c37}\x{1cd0}-\x{1cd2}",
r"\x{1cd4}-\x{1ce0}\x{1ce2}-\x{1ce8}\x{1ced}\x{1cf4}\x{1cf8}-\x{1cf9}\x{1dc0}-\x{1dff}\x{20d0}-\x{20dc}\x{20e1}",
r"\x{20e5}-\x{20f0}\x{2cef}-\x{2cf1}\x{2d7f}\x{2de0}-\x{2dff}\x{302a}-\x{302f}\x{3099}-\x{309a}\x{a66f}\x{a674}-\x{a67d}",
r"\x{a69e}-\x{a69f}\x{a6f0}-\x{a6f1}\x{a806}\x{a82c}\x{a8c4}\x{a8e0}-\x{a8f1}\x{a92b}-\x{a92d}\x{a953}",
r"\x{a9b3}\x{a9c0}\x{aab0}\x{aab2}-\x{aab4}\x{aab7}-\x{aab8}\x{aabe}-\x{aabf}\x{aac1}\x{aaf6}",
r"\x{abed}\x{fb1e}\x{fe20}-\x{fe2f}\x{101fd}\x{102e0}\x{10376}-\x{1037a}\x{10a0d}\x{10a0f}",
r"\x{10a38}-\x{10a3a}\x{10a3f}\x{10ae5}-\x{10ae6}\x{10d24}-\x{10d27}\x{10d69}-\x{10d6d}\x{10eab}-\x{10eac}\x{10efa}-\x{10efb}\x{10efd}-\x{10eff}",
r"\x{10f46}-\x{10f50}\x{10f82}-\x{10f85}\x{11046}\x{11070}\x{1107f}\x{110b9}-\x{110ba}\x{11100}-\x{11102}\x{11133}-\x{11134}",
r"\x{11173}\x{111c0}\x{111ca}\x{11235}-\x{11236}\x{112e9}-\x{112ea}\x{1133b}-\x{1133c}\x{1134d}\x{11366}-\x{1136c}",
r"\x{11370}-\x{11374}\x{113ce}-\x{113d0}\x{11442}\x{11446}\x{1145e}\x{114c2}-\x{114c3}\x{115bf}-\x{115c0}\x{1163f}",
r"\x{116b6}-\x{116b7}\x{1172b}\x{11839}-\x{1183a}\x{1193d}-\x{1193e}\x{11943}\x{119e0}\x{11a34}\x{11a47}",
r"\x{11a99}\x{11c3f}\x{11d42}\x{11d44}-\x{11d45}\x{11d97}\x{11f41}-\x{11f42}\x{1612f}\x{16af0}-\x{16af4}",
r"\x{16b30}-\x{16b36}\x{16ff0}-\x{16ff1}\x{1bc9e}\x{1d165}-\x{1d169}\x{1d16d}-\x{1d172}\x{1d17b}-\x{1d182}\x{1d185}-\x{1d18b}\x{1d1aa}-\x{1d1ad}",
r"\x{1d242}-\x{1d244}\x{1e000}-\x{1e006}\x{1e008}-\x{1e018}\x{1e01b}-\x{1e021}\x{1e023}-\x{1e024}\x{1e026}-\x{1e02a}\x{1e08f}\x{1e130}-\x{1e136}",
r"\x{1e2ae}\x{1e2ec}-\x{1e2ef}\x{1e4ec}-\x{1e4ef}\x{1e5ee}-\x{1e5ef}\x{1e6e3}\x{1e6e6}\x{1e6ee}-\x{1e6ef}\x{1e6f5}",
r"\x{1e8d0}-\x{1e8d6}\x{1e944}-\x{1e94a}",
"]")).unwrap()
});
