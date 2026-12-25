use super::{
    bigread::input,
    privacy::{re, split_shell},
};
use crate::core::{
    ctx,
    event::{GuardAction, Harness},
    state::{BASELINE_TTL_SECS, StateDb},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Read, Write},
    os::unix::{fs::MetadataExt, io::AsRawFd, process::CommandExt},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

pub(super) fn alt_git_email() -> Option<String> {
    ctx::env_var("NOPE_ALT_GIT_EMAIL")
        .ok()
        .filter(|s| !s.trim().is_empty())
}

pub(super) fn matches_alt_git_path(p: &Path) -> bool {
    let path = p.to_string_lossy().to_lowercase();
    let patterns = ctx::env_var("NOPE_ALT_GIT_PATHS")
        .unwrap_or_default()
        .to_lowercase();
    patterns
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .any(|pattern| path.contains(pattern))
}
fn normalize_path(p: &Path) -> PathBuf {
    use std::path::Component;
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(p)
    };
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::Prefix(pr) => out.push(pr.as_os_str()),
            Component::RootDir => out.push("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(c) => out.push(c),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        out
    }
}

pub(super) fn protected_dir(p: &Path) -> bool {
    let norm = normalize_path(p);
    let s = norm.to_string_lossy();
    let trimmed = if s == "/" {
        "/"
    } else {
        s.trim_end_matches('/')
    };
    [
        "~",
        "/",
        "/Volumes",
        "/tmp",
        "/private/tmp",
        "/Users",
        "/Applications",
        "~/Desktop",
        "~/Downloads",
        "~/Documents",
    ]
    .iter()
    .any(|r| {
        let target = normalize_path(&ctx::expand_tilde(r));
        let ts = target.to_string_lossy();
        let tt = if ts == "/" {
            "/"
        } else {
            ts.trim_end_matches('/')
        };
        trimmed == tt
    }) || [
        "~/.claude",
        "~/.codex",
        "~/.cursor",
        "~/.kimi",
        "~/.gemini",
        "~/.agent-guard",
        "~/.nope",
        "~/.t3/userdata",
        "~/.t3/caches",
        "/tmp",
        "/private/tmp",
        "/var",
    ]
    .iter()
    .any(|r| {
        let target = normalize_path(&ctx::expand_tilde(r));
        let ts = target.to_string_lossy();
        let tt = ts.trim_end_matches('/');
        trimmed == tt || trimmed.starts_with(&format!("{tt}/"))
    })
}
fn run(cwd: &Path, program: &str, args: &[&str], timeout: u64) -> io::Result<Output> {
    let mut child = Command::new(program)
        .args(args)
        .current_dir(cwd)
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut pipe = child.stdout.take().unwrap();
    let reader = thread::spawn(move || {
        let mut b = Vec::new();
        pipe.read_to_end(&mut b).map(|_| b)
    });
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if start.elapsed() >= Duration::from_secs(timeout) {
            unsafe {
                libc::kill(-(child.id() as i32), libc::SIGKILL);
            }
            let _ = child.wait();
            return Err(io::ErrorKind::TimedOut.into());
        }
        thread::sleep(Duration::from_millis(1))
    };
    let stdout = reader
        .join()
        .map_err(|_| io::Error::other("read git output"))??;
    Ok(Output {
        status,
        stdout,
        stderr: vec![],
    })
}
pub(super) fn run_git(cwd: &Path, args: &[&str], timeout: u64) -> io::Result<Output> {
    run(cwd, "git", args, timeout)
}
fn checked_bytes(root: &Path, args: &[&str], timeout: u64) -> io::Result<Vec<u8>> {
    let r = run_git(root, args, timeout)?;
    if !r.status.success() {
        return Err(io::Error::other("Git command failed"));
    }
    Ok(r.stdout)
}
fn checked(root: &Path, args: &[&str], timeout: u64) -> io::Result<String> {
    String::from_utf8(checked_bytes(root, args, timeout)?).map_err(io::Error::other)
}
fn repo(root: &Path) -> Option<PathBuf> {
    if std::env::var_os("GIT_DIR").is_none() && ctx::find_git_root_fast(root).is_none() {
        return None;
    }
    let out = checked(root, &["rev-parse", "--show-toplevel"], 8).ok()?;
    Path::new(out.trim_end_matches('\n')).canonicalize().ok()
}
fn allowed(root: &Path) -> bool {
    root != Path::new("/")
        && root != ctx::home_dir()
        && !root
            .strip_prefix(ctx::home_dir())
            .ok()
            .is_some_and(|p| p.to_string_lossy().starts_with('.'))
}
pub(super) fn repo_for_path(path: &Path) -> Option<PathBuf> {
    let mut p = path.to_path_buf();
    while !p.is_dir() {
        if !p.pop() {
            return None;
        }
    }
    repo(&p).filter(|r| allowed(r))
}
pub(super) fn session_root(payload: &Value) -> Option<PathBuf> {
    let ti = input(payload);
    let mut p = ["workdir", "cwd", "file_path", "filePath", "path"]
        .iter()
        .find_map(|k| ti[k].as_str().filter(|s| s.starts_with('/')))
        .map(PathBuf::from)
        .unwrap_or_else(|| ctx::cwd(payload));
    if let Some(w) = ti["command"]
        .as_str()
        .or(ti["cmd"].as_str())
        .and_then(|s| split_shell(s, false))
        && w.len() >= 2
        && w[0] == "cd"
    {
        let expanded = re!(r"\$(?:\{([A-Za-z_]\w*)\}|([A-Za-z_]\w*))").replace_all(
            &w[1],
            |c: &regex::Captures| {
                std::env::var(c.get(1).or(c.get(2)).unwrap().as_str())
                    .unwrap_or_else(|_| c[0].to_owned())
            },
        );
        p = p.join(ctx::expand_tilde(&expanded));
    }
    repo_for_path(&p)
}

// Coordinate baseline creation and proof read/modify/write across hook processes.
// Bounded non-blocking flock avoids stalling all tool calls if another hook hangs.
pub(super) fn state_lock(p: &Value) -> Option<fs::File> {
    // All roots of a session share one baseline index. Bound the number of lock files.
    let dir = ctx::state_dir().join("locks");
    fs::create_dir_all(&dir).ok()?;
    let bucket = &ctx::sha256_hex(&ctx::session_id(p))[..2];
    let f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join(bucket))
        .ok()?;
    let deadline = Instant::now() + Duration::from_millis(500);
    loop {
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Some(f);
        }
        if Instant::now() >= deadline {
            let mut args = std::env::args_os().skip(1);
            let harness = match args.next().as_deref().and_then(|s| s.to_str()) {
                Some("hook") => args
                    .next()
                    .as_deref()
                    .and_then(|s| Harness::parse(s.to_str()?)),
                Some("verify") => Some(Harness::Codex),
                _ => None,
            };
            ctx::log_decision(
                "gitguard",
                "unknown",
                "state-lock-timeout",
                Some(p),
                harness.map(Harness::as_str),
                None,
            );
            return None;
        }
        thread::sleep(Duration::from_millis(10));
    }
}
pub(super) fn key(p: &Value, root: &Path) -> String {
    format!(
        "baseline.{}.{}",
        ctx::sha256_hex(&ctx::session_id(p)),
        ctx::sha256_hex(&root.to_string_lossy())
    )
}
fn roots_key(p: &Value) -> String {
    format!("baseline-roots.{}", ctx::sha256_hex(&ctx::session_id(p)))
}
fn saved_roots(db: &StateDb, p: &Value) -> io::Result<BTreeSet<PathBuf>> {
    match db.get(&roots_key(p)).map_err(io::Error::other)? {
        None => Ok(BTreeSet::new()),
        Some(s) => serde_json::from_str(&s).map_err(io::Error::other),
    }
}
pub(super) fn hash_file(p: &Path) -> io::Result<Option<String>> {
    let meta = match p.symlink_metadata() {
        Ok(m) if m.is_file() => m,
        Ok(_) => return Ok(None),
        Err(e) if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::EILSEQ) => {
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    let ext = p
        .extension()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();
    let tag = if matches!(
        ext.as_str(),
        "png"
            | "jpg"
            | "jpeg"
            | "gif"
            | "webp"
            | "svg"
            | "glb"
            | "gltf"
            | "mp4"
            | "mov"
            | "wav"
            | "mp3"
            | "pdf"
            | "zip"
            | "tar"
            | "gz"
            | "bin"
            | "onnx"
            | "gguf"
            | "safetensors"
            | "pt"
            | "pth"
            | "ckpt"
    ) {
        Some("asset")
    } else if meta.len() > 16 * 1024 * 1024 {
        Some("oversize")
    } else {
        None
    };
    if let Some(t) = tag {
        return Ok(Some(format!(
            "{t}:{}:{}",
            meta.len(),
            i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec())
        )));
    }
    let mut f = fs::File::open(p)?;
    let mut digest = Sha256::new();
    io::copy(&mut f, &mut digest)?;
    Ok(Some(format!("{:x}", digest.finalize())))
}
// Git paths are arbitrary Unix bytes. NUL cannot occur in a path and distinguishes
// reversible byte encoding from an ordinary UTF-8 key in a JSON checkpoint.
pub(super) fn path_key(path: &Path) -> String {
    path.to_str().map(str::to_owned).unwrap_or_else(|| {
        let mut key = String::from("\0");
        key.extend(
            path.as_os_str()
                .as_encoded_bytes()
                .iter()
                .copied()
                .map(char::from),
        );
        key
    })
}
fn key_path(key: &str) -> PathBuf {
    use std::os::unix::ffi::OsStringExt;
    match key.strip_prefix('\0') {
        None => PathBuf::from(key),
        Some(raw) => std::ffi::OsString::from_vec(raw.chars().map(|c| c as u8).collect()).into(),
    }
}
fn git_path(raw: &[u8]) -> &Path {
    use std::os::unix::ffi::OsStrExt;
    Path::new(std::ffi::OsStr::from_bytes(raw))
}
type Files = BTreeMap<String, Option<String>>;
fn file_state(root: &Path) -> io::Result<Files> {
    let out = checked_bytes(
        root,
        &["status", "--porcelain=v1", "-z", "--untracked-files=all"],
        20,
    )?;
    let mut records = out.split(|&b| b == 0).filter(|r| !r.is_empty());
    let mut files = Files::new();
    let mut record_path = |raw: &[u8]| {
        let p = git_path(raw);
        if !generated(&p.to_string_lossy()) {
            files.insert(path_key(p), hash_file(&root.join(p)).unwrap_or(None));
        }
    };
    while let Some(record) = records.next() {
        record_path(
            record
                .get(3..)
                .ok_or_else(|| io::Error::other("bad status record"))?,
        );
        if record[..2].iter().any(|b| matches!(b, b'R' | b'C'))
            && let Some(from) = records.next()
        {
            record_path(from)
        }
    }
    Ok(files)
}
fn head(root: &Path) -> Option<String> {
    checked(root, &["rev-parse", "--verify", "HEAD"], 8)
        .ok()
        .map(|s| s.trim().into())
}
#[derive(Deserialize, Serialize)]
struct Baseline {
    #[serde(default)]
    v: u8,
    head: Option<String>,
    files: Files,
}
fn capture(p: &Value, root: &Path) -> io::Result<()> {
    if !allowed(root) || ctx::session_id(p) == "unknown" {
        return Ok(());
    }
    let db = ctx::open_state_db().ok_or_else(|| io::Error::other("state db"))?;
    let k = key(p, root);
    if db.get(&k).map_err(io::Error::other)?.is_some() {
        return Ok(());
    }
    // Inspect the tree before locking: git status and hashing can take seconds on a large
    // dirty repo, and the lock is shared by every hook in the session. The re-check under
    // the lock still lets only the first capture write the baseline.
    let baseline = Baseline {
        v: 2,
        files: file_state(root)?,
        head: head(root),
    };
    let _lock = state_lock(p).ok_or_else(|| io::Error::other("state lock"))?;
    if db.get(&k).map_err(io::Error::other)?.is_some() {
        return Ok(());
    }
    let mut roots = saved_roots(&db, p)?;
    roots.insert(root.into());
    db.set(
        &roots_key(p),
        &serde_json::to_string(&roots)?,
        BASELINE_TTL_SECS,
    )
    .map_err(io::Error::other)?;
    db.set(&k, &serde_json::to_string(&baseline)?, BASELINE_TTL_SECS)
        .map_err(io::Error::other)?;
    ctx::log_decision(
        "gitguard",
        "allow",
        "baseline-captured",
        Some(p),
        None,
        None,
    );
    Ok(())
}
fn autosnap(p: &Value, r: &Path) {
    if capture(p, r).is_err() {
        ctx::log_decision(
            "gitguard",
            "unknown",
            "baseline-failed",
            Some(p),
            None,
            None,
        )
    }
}
pub fn baseline(p: &Value) -> GuardAction {
    if let Some(root) = session_root(p) {
        autosnap(p, &root)
    }
    GuardAction::Allow
}
fn generated(s: &str) -> bool {
    s.starts_with(".claude/worktrees/")
        || s.rsplit_once('/').is_some_and(|(dir, _)| {
            dir.split('/').any(|s| {
                matches!(
                    s,
                    "node_modules" | "dist" | ".next" | "build" | "target" | ".worktrees"
                )
            })
        })
}
fn changes_in(root: &Path, b: &Baseline) -> io::Result<BTreeSet<PathBuf>> {
    let after = file_state(root)?;
    let now = head(root);
    let moved = now != b.head;
    let mut changes = BTreeSet::new();
    for (path, hash) in &after {
        if b.files.get(path) != Some(hash) {
            changes.insert(root.join(key_path(path)));
        }
    }
    if !moved {
        for (path, hash) in &b.files {
            if after.contains_key(path) {
                continue;
            }
            let path = key_path(path);
            // Older snapshots may also list clean tracked files.
            if b.v < 2
                && (generated(&path.to_string_lossy()) || hash_file(&root.join(&path))? == *hash)
            {
                continue;
            }
            changes.insert(root.join(path));
        }
    }
    if moved {
        let now = now.ok_or_else(|| io::Error::other("head-disappeared"))?;
        let email = checked(root, &["config", "user.email"], 8).unwrap_or_default();
        let email = email.trim();
        let history = if !email.is_empty() {
            let range = b
                .head
                .as_ref()
                .map_or_else(|| now.clone(), |before| format!("{before}..{now}"));
            checked_bytes(
                root,
                &[
                    "log",
                    "--no-merges",
                    "-F",
                    &format!("--committer=<{email}>"),
                    "--name-only",
                    "-z",
                    "--format=",
                    &range,
                ],
                20,
            )?
        } else if let Some(before) = &b.head {
            checked_bytes(root, &["diff", "--name-only", "-z", before, &now], 20)?
        } else {
            checked_bytes(root, &["ls-tree", "-r", "--name-only", "-z", &now], 20)?
        };
        changes.extend(
            history
                .split(|&b| b == 0)
                .filter(|p| !p.is_empty())
                .map(git_path)
                .filter(|p| !generated(&p.to_string_lossy()))
                .map(|p| root.join(p)),
        );
    }
    Ok(changes)
}
pub(super) struct Changes {
    pub roots: BTreeSet<PathBuf>,
    pub files: BTreeSet<PathBuf>,
    pub error: Option<&'static str>,
}
pub(super) fn changes(db: &StateDb, p: &Value) -> Changes {
    let saved = saved_roots(db, p);
    let mut c = Changes {
        error: saved.as_ref().err().map(|_| "state-error"),
        roots: saved.unwrap_or_default(),
        files: BTreeSet::new(),
    };
    c.roots.extend(session_root(p));
    if c.roots.is_empty() {
        c.error = Some("no-repo")
    }
    for root in &c.roots {
        if !root.is_dir() {
            continue;
        }
        let result = (|| -> io::Result<Option<_>> {
            let Some(raw) = db.get(&key(p, root)).map_err(io::Error::other)? else {
                return Ok(None);
            };
            let b = serde_json::from_str(&raw)?;
            changes_in(root, &b).map(Some)
        })();
        match result {
            Ok(Some(files)) => c.files.extend(files),
            Ok(None) => c.error = Some("no-baseline"),
            Err(_) if !root.is_dir() => {}
            Err(_) => {
                c.files.clear();
                c.error = Some("git-inspection-failed");
                ctx::log_decision(
                    "gitguard",
                    "unknown",
                    "git-inspection-failed",
                    Some(p),
                    None,
                    None,
                );
                break;
            }
        }
    }
    c
}
const IGNORE: &str = "# created by nope alongside the baseline commit\n.DS_Store\nnode_modules/\n__pycache__/\n*.pyc\n.venv/\nvenv/\n.env\n.env.*\n.npmrc\n.netrc\n.pypirc\n.git-credentials\n.aws/\n.ssh/\n.kube/\n*.pem\n*.key\n*.p12\n*.pfx\ndist/\nbuild/\n.next/\ntarget/\n*.log\n.cache/\n# model weights, media and archives — never belong in a baseline commit\n*.safetensors\n*.ckpt\n*.pt\n*.pth\n*.bin\n*.gguf\n*.onnx\n*.mp4\n*.mov\n*.avi\n*.mkv\n*.wav\n*.zip\n*.tar.gz\n*.dmg\n";
fn append_ignores(root: &Path, paths: &[&str], why: &str) -> io::Result<()> {
    if paths.is_empty() {
        return Ok(());
    }
    let mut f = fs::OpenOptions::new()
        .append(true)
        .open(root.join(".gitignore"))?;
    writeln!(f, "\n# {why} — excluded by nope")?;
    for p in paths.iter().take(500) {
        writeln!(f, "{p}")?
    }
    Ok(())
}
fn init(root: &Path, p: &Value) -> io::Result<GuardAction> {
    let name = root.file_name().unwrap_or_default().to_string_lossy();
    let repos = run(
        root,
        "find",
        &[
            ".",
            "-maxdepth",
            "3",
            "-name",
            ".git",
            "-not",
            "-path",
            "./.git",
        ],
        30,
    )?;
    if !repos.stdout.is_empty() {
        return Ok(GuardAction::Context(format!(
            "[nope] {name} contains other git repos — left alone. It is a container of sub-projects, not a project; version the sub-projects individually."
        )));
    }
    checked(root, &["init", "-q"], 90)?;
    if let Some(email) = alt_git_email()
        && matches_alt_git_path(root)
    {
        if let Ok(name) = ctx::env_var("NOPE_ALT_GIT_NAME")
            && !name.trim().is_empty()
        {
            checked(root, &["config", "--local", "user.name", &name], 15)?;
        }
        checked(root, &["config", "--local", "user.email", &email], 15)?;
    }
    let gi = root.join(".gitignore");
    if gi.is_symlink() {
        return Ok(GuardAction::Allow);
    }
    if !gi.exists() {
        fs::write(&gi, IGNORE)?
    }
    let large = run(
        root,
        "find",
        &[
            ".", "-type", "f", "-size", "+20M", "-not", "-path", "./.git/*", "-print0",
        ],
        60,
    )?;
    let large = String::from_utf8(large.stdout).map_err(io::Error::other)?;
    append_ignores(
        root,
        &large
            .split_terminator('\0')
            .filter_map(|s| s.strip_prefix("./"))
            .collect::<Vec<_>>(),
        "larger than 20MB",
    )?;
    checked(root, &["add", "-A"], 90)?;
    let staged = checked(root, &["ls-files", "-s", "-z"], 60)?;
    let mut big = vec![];
    let mut links = vec![];
    for rec in staged.split_terminator('\0') {
        if let Some((mode, path)) = rec.split_once('\t') {
            let list = if root
                .join(path)
                .metadata()
                .is_ok_and(|m| m.len() > 20 * 1024 * 1024)
            {
                &mut big
            } else if mode.starts_with("160000") {
                &mut links
            } else {
                continue;
            };
            checked(root, &["rm", "-q", "--cached", "--", path], 30)?;
            list.push(path);
        }
    }
    append_ignores(root, &big, "oversized, unstaged")?;
    if !big.is_empty() {
        checked(root, &["add", "-A", "--", ".gitignore"], 30)?;
    }
    append_ignores(root, &links, "nested git repos")?;
    checked(
        root,
        &[
            "commit",
            "-q",
            "--no-verify",
            "-m",
            "baseline before agent edits (nope)",
        ],
        90,
    )?;
    autosnap(p, root);
    Ok(GuardAction::Context(format!(
        "[nope] {name} had no git — initialised and committed a baseline, so this edit is reviewable and revertible."
    )))
}
pub fn check(p: &Value) -> GuardAction {
    let ti = input(p);
    let Some(target) = ["file_path", "filePath", "notebook_path", "path"]
        .iter()
        .find_map(|k| ti[k].as_str().filter(|s| !s.is_empty()))
    else {
        return GuardAction::Allow;
    };
    let cwd = ctx::cwd(p);
    let target = cwd.join(ctx::expand_tilde(target));
    let Some(dir) = target.parent() else {
        return GuardAction::Allow;
    };
    // Resolve the closest existing ancestor before deciding to initialize a repository.
    let Some(existing) = dir.ancestors().find(|p| p.is_dir()) else {
        return GuardAction::Allow;
    };
    if let Some(root) = repo(existing) {
        autosnap(p, &root);
        return GuardAction::Allow;
    }
    if target.components().any(|s| s.as_os_str() == ".git")
        || target.file_name().is_some_and(|s| {
            matches!(
                s.to_str(),
                Some(".gitignore" | ".gitattributes" | ".gitmodules")
            )
        })
    {
        return GuardAction::Allow;
    }
    let root = if dir.starts_with(&cwd) {
        cwd.as_path()
    } else {
        dir
    };
    if protected_dir(root) {
        return GuardAction::Allow;
    }
    let Ok(root) = root.canonicalize() else {
        return GuardAction::Allow;
    };
    if !root.is_dir() || protected_dir(&root) || root.to_string_lossy().matches('/').count() < 3 {
        return GuardAction::Allow;
    }
    if !ctx::claim_once(&format!(
        "gitinit.{}",
        ctx::sha256_hex(&root.to_string_lossy())
    )) {
        return GuardAction::Allow;
    }
    match init(&root, p) {
        Ok(a) => a,
        Err(e) if e.kind() == io::ErrorKind::TimedOut => GuardAction::Context(format!(
            "[nope] {}: git init done but the baseline commit timed out (large tree). Commit manually before trusting the diff.",
            root.file_name().unwrap_or_default().to_string_lossy()
        )),
        Err(_) => GuardAction::Allow,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protects_t3_internal_dirs_not_scratch() {
        assert!(protected_dir(&ctx::expand_tilde("~/.t3/userdata")));
        assert!(protected_dir(&ctx::expand_tilde("~/.t3/userdata/providers")));
        assert!(protected_dir(&ctx::expand_tilde("~/.t3/caches")));
        assert!(!protected_dir(Path::new("/Volumes/dee/.offload/t3/scratch/demo")));
    }
}
