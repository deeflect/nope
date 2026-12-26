use super::{gitguard, privacy::re};
use crate::core::ctx;
use std::path::{Path, PathBuf};

pub(super) const PREFIX: &str = "Deploy from uncommitted code";

fn value<'a>(args: &'a [String], names: &[&str]) -> Option<&'a str> {
    args.iter().enumerate().find_map(|(i, a)| {
        names.iter().find_map(|n| {
            if a == n {
                args.get(i + 1).map(String::as_str)
            } else {
                a.strip_prefix(n)?.strip_prefix('=')
            }
        })
    })
}
/// Words that are not flags, skipping the values of the flags listed.
fn positionals<'a>(args: &'a [String], valued: &[&str]) -> Vec<&'a str> {
    let mut out = vec![];
    let mut skip = false;
    for a in args {
        if std::mem::take(&mut skip) {
            continue;
        }
        if a == "--" {
            continue;
        }
        if a.starts_with('-') {
            skip = valued.contains(&a.as_str());
        } else {
            out.push(a.as_str())
        }
    }
    out
}
fn symlink_repo_on_path(name: &str) -> Option<PathBuf> {
    let candidate = std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|d| d.join(name))
        .find(|p| p.is_file())?;
    if !std::fs::symlink_metadata(&candidate)
        .ok()?
        .file_type()
        .is_symlink()
    {
        return None;
    }
    let real = candidate.canonicalize().ok()?;
    if ["/opt/homebrew/", "/usr/local/", "/home/linuxbrew/"]
        .iter()
        .any(|p| real.to_string_lossy().starts_with(p))
    {
        return None;
    }
    ctx::find_git_root_fast(&real)
}
fn glob_match(pat: &str, text: &str) -> bool {
    if !pat.contains('*') {
        return pat == text;
    }
    let parts: Vec<&str> = pat.split('*').collect();
    let mut rem = text;
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx == 0 {
            let Some(rest) = rem.strip_prefix(part) else {
                return false;
            };
            rem = rest;
        } else if idx == parts.len() - 1 {
            return rem.ends_with(part);
        } else {
            let Some(pos) = rem.find(part) else {
                return false;
            };
            rem = &rem[pos + part.len()..];
        }
    }
    true
}
fn token_match(pat: &str, tok: &str) -> bool {
    glob_match(pat, tok) || tok.rsplit('/').next().is_some_and(|b| glob_match(pat, b))
}
fn seq_match(pats: &[&str], seq: &[&str]) -> bool {
    !pats.is_empty()
        && seq.len() >= pats.len()
        && pats.iter().zip(seq).all(|(p, t)| token_match(p, t))
}
fn configured_deploy_target(
    full: &str,
    head: &str,
    args: &[String],
    pos: &[&str],
    cwd: &Path,
) -> Option<(PathBuf, Vec<String>)> {
    let raw = ctx::env_var("NOPE_DEPLOY_COMMANDS").ok()?;
    let mut seq_head = Vec::with_capacity(1 + pos.len());
    seq_head.push(head);
    seq_head.extend_from_slice(pos);
    let mut seq_full = Vec::with_capacity(1 + pos.len());
    seq_full.push(full);
    seq_full.extend_from_slice(pos);
    let is_interp = re!(r"^(?:python[\d.]*|node|ruby|perl)$").is_match(head);
    for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let pats: Vec<&str> = entry.split_whitespace().collect();
        if pats.is_empty() {
            continue;
        }
        let via_cmd = seq_match(&pats, &seq_head) || seq_match(&pats, &seq_full);
        let via_script = !via_cmd && is_interp && !pos.is_empty() && seq_match(&pats, pos);
        if !via_cmd && !via_script {
            continue;
        }
        if let Some(d) = value(args, &["--cwd", "-C", "--dir", "--prefix"]) {
            return Some((cwd.join(ctx::expand_tilde(d)), vec![".".into()]));
        }
        if via_script {
            let script = cwd.join(ctx::expand_tilde(pos[0]));
            if script.is_file()
                && let Some(repo) = ctx::find_git_root_fast(&script)
            {
                let dir = if cwd.starts_with(&repo) {
                    cwd.to_path_buf()
                } else {
                    repo
                };
                return Some((dir, vec![".".into()]));
            }
            return Some((cwd.to_path_buf(), vec![".".into()]));
        }
        if !full.contains('/')
            && let Some(repo) = symlink_repo_on_path(head)
        {
            return Some((repo, vec![".".into()]));
        }
        if full.contains('/') {
            let file = cwd.join(ctx::expand_tilde(full));
            if file.is_file()
                && let Some(repo) = ctx::find_git_root_fast(&file)
            {
                let dir = if cwd.starts_with(&repo) {
                    cwd.to_path_buf()
                } else {
                    repo
                };
                return Some((dir, vec![".".into()]));
            }
        }
        return Some((cwd.to_path_buf(), vec![".".into()]));
    }
    None
}
fn deploy_script(name: &str) -> bool {
    let tokens: Vec<&str> = name.split([':', '-', '_', '.']).collect();
    tokens.contains(&"deploy")
        && !tokens.iter().any(|t| {
            matches!(
                *t,
                "dry" | "dryrun" | "check" | "preview" | "staging" | "stg" | "dev"
            )
        })
}
const PM_VALUED: &[&str] = &[
    "--prefix",
    "-C",
    "--dir",
    "--cwd",
    "--filter",
    "-F",
    "--workspace",
];
// Untracked paths that never ship, relative to the deploy folder; every other untracked file counts.
const NOT_SHIPPED: &[&str] = &[
    "design/",
    "videos/",
    "docs/",
    "research/",
    "artifacts/",
    "evidence/",
    "notes/",
    "*.md",
];
fn not_shipped(rel: &str) -> bool {
    let first = rel.split('/').next().unwrap_or_default();
    NOT_SHIPPED
        .iter()
        .any(|e| match (e.strip_suffix('/'), e.strip_prefix('*')) {
            (Some(d), _) => first == d && rel.len() > d.len(),
            // Only top-level notes; `src/content/blog/x.md` is a page that ships.
            (_, Some(ext)) => !rel.contains('/') && rel.ends_with(ext),
            _ => rel == *e,
        })
}
/// A build folder outside the current one was built from the repo around it; check that repo whole.
fn repo_of(dir: &Path) -> PathBuf {
    ctx::find_git_root_fast(dir).unwrap_or_else(|| dir.to_path_buf())
}
/// The folder a production deploy ships from, and the pathspecs inside it to check.
fn target(full: &str, head: &str, args: &[String], cwd: &Path) -> Option<(PathBuf, Vec<String>)> {
    // A package manager keeps its own flags and runs the script anyway; only words after `--` reach it.
    let opts = match head {
        "npm" | "pnpm" | "yarn" | "bun" => args
            .iter()
            .position(|a| a == "--")
            .map_or(&[][..], |i| &args[i + 1..]),
        _ => args,
    };
    if opts.iter().any(|a| {
        matches!(
            a.as_str(),
            "--dry-run" | "--dryrun" | "-h" | "--help" | "--list"
        ) || a.starts_with("--dry-run=")
    }) || value(opts, &["--env", "-e"])
        .is_some_and(|e| matches!(e, "staging" | "stg" | "preview" | "dev"))
    {
        return None;
    }
    let here = |dir: Option<&str>| {
        (
            dir.map_or(cwd.to_path_buf(), |d| cwd.join(ctx::expand_tilde(d))),
            vec![".".into()],
        )
    };
    let pos = positionals(args, &[]);
    match head {
        // `npx wrangler deploy`, `pnpm exec cf deploy`, `bun x vercel --prod`
        "npx" | "bunx" | "pnpx" => {
            let i = (0..args.len()).find(|&i| {
                !args[i].starts_with('-')
                    && (i == 0 || !matches!(args[i - 1].as_str(), "-p" | "--package"))
            })?;
            // `wrangler@4` and `@scope/pkg@latest` run the same tool.
            let h = args[i]
                .rsplit('/')
                .next()
                .unwrap()
                .split('@')
                .next()
                .unwrap();
            target(&args[i], h, &args[i + 1..], cwd)
        }
        "npm" | "pnpm" | "yarn" | "bun"
            if pos
                .first()
                .is_some_and(|s| matches!(*s, "exec" | "dlx" | "x")) =>
        {
            let i = args.iter().position(|a| a == pos[0])?;
            target(full, "npx", &args[i + 1..], cwd)
        }
        "npm" | "pnpm" | "yarn" | "bun" => {
            // npm's `-w` names a workspace; pnpm's `-w` is a plain flag.
            let valued = [PM_VALUED, if head == "npm" { &["-w"] } else { &[] }].concat();
            let pos = positionals(args, &valued);
            let script = match pos.as_slice() {
                ["run" | "run-script", s, ..] => *s,
                // pnpm's own `deploy` copies a workspace package; it ships nothing.
                [s, ..] if head != "npm" && !(head == "pnpm" && *s == "deploy") => *s,
                _ => return None,
            };
            if !deploy_script(script) {
                return None;
            }
            // A workspace filter still checks the whole folder: the package bundles its siblings.
            Some(here(value(args, &["--prefix", "-C", "--dir", "--cwd"])))
        }
        "wrangler" => {
            let mut pages = None;
            let prod = match pos.as_slice() {
                ["deploy" | "publish", ..] | ["versions", "upload", ..] => true,
                // Promoting one named version is a rollback; the bare form ships the latest upload.
                ["versions", "deploy", rest @ ..] => {
                    !rest.iter().any(|v| v.contains('@'))
                        && !args.iter().any(|a| a.starts_with("--version-id"))
                }
                // Pages deploys to another branch are previews.
                ["pages", "deploy" | "publish", rest @ ..] => {
                    // A build folder given outside this folder is what ships.
                    pages = rest
                        .iter()
                        .map(|d| cwd.join(ctx::expand_tilde(d)))
                        .find(|d| d.is_dir() && !d.starts_with(cwd))
                        .map(|d| repo_of(&d));
                    value(args, &["--branch"])
                        .is_none_or(|b| matches!(b, "main" | "master" | "production"))
                }
                _ => false,
            };
            let config = value(args, &["--config", "-c"])
                .map(|c| cwd.join(ctx::expand_tilde(c)))
                .and_then(|c| c.parent().map(Path::to_path_buf));
            prod.then(|| match value(args, &["--cwd"]) {
                Some(d) => here(Some(d)),
                None => (
                    pages.or(config).unwrap_or_else(|| cwd.to_path_buf()),
                    vec![".".into()],
                ),
            })
        }
        "cf" => {
            let rest = match pos.as_slice() {
                ["deploy", rest @ ..] | ["pages", "deploy", rest @ ..] => rest,
                _ => return None,
            };
            // A folder outside this one is what ships; a build folder inside it was built from it.
            let dir = rest
                .iter()
                .map(|d| cwd.join(ctx::expand_tilde(d)))
                .find(|d| d.is_dir())
                .filter(|d| !d.starts_with(cwd))
                .map(|d| repo_of(&d));
            Some((dir.unwrap_or_else(|| cwd.to_path_buf()), vec![".".into()]))
        }
        "make"
            if !args
                .iter()
                .any(|a| matches!(a.as_str(), "-n" | "--just-print" | "--recon")) =>
        {
            let pos = positionals(
                args,
                &[
                    "-C",
                    "--directory",
                    "-f",
                    "--file",
                    "--makefile",
                    "-j",
                    "--jobs",
                    "-I",
                    "-o",
                    "-W",
                ],
            );
            pos.iter()
                .any(|t| deploy_script(t))
                .then(|| here(value(args, &["-C", "--directory"])))
        }
        "vercel" => {
            let prod = args
                .iter()
                .any(|a| matches!(a.as_str(), "--prod" | "--production" | "--prod=true"));
            let pos = positionals(
                args,
                &[
                    "--cwd",
                    "--scope",
                    "--token",
                    "-t",
                    "--env",
                    "-e",
                    "--build-env",
                    "-b",
                    "--meta",
                    "-m",
                    "--target",
                ],
            );
            (prod
                && pos
                    .first()
                    .is_none_or(|s| *s == "deploy" || cwd.join(s).is_dir()))
            .then(|| here(value(args, &["--cwd"])))
        }
        // `source x.sh` and `. x.sh` run the script in this shell; `cat x.sh | bash` arrives as `. x.sh`.
        "sh" | "bash" | "zsh" | "dash" | "ksh" | "source" | "." => {
            // `-o pipefail`, `-euo pipefail` and `--rcfile f` take the next word as their value.
            let valued = |f: &str| {
                matches!(f, "--rcfile" | "--init-file")
                    || (f.starts_with(['-', '+'])
                        && !f.starts_with("--")
                        && f.ends_with(['o', 'O']))
            };
            // `bash -s < x.sh` and `sh < x.sh` run the file on stdin.
            let end = args.iter().position(|a| a == "<").unwrap_or(args.len());
            let i = (0..end)
                .find(|&i| !args[i].starts_with(['-', '+']) && (i == 0 || !valued(&args[i - 1])));
            let flags = &args[..i.unwrap_or(end)];
            let short = |c: &[char]| {
                flags
                    .iter()
                    .any(|f| f.starts_with(['-', '+']) && !f.starts_with("--") && f.contains(c))
            };
            // `-c` runs a string inspected on its own, `-n` only parses.
            if short(&['c', 'n']) {
                return None;
            }
            let (script, rest) = match i {
                Some(i) if !short(&['s']) => (&args[i], &args[i + 1..end]),
                _ => (args.get(end + 1)?, &[][..]),
            };
            let script = Some(script).filter(|s| cwd.join(ctx::expand_tilde(s)).is_file())?;
            let name = script.rsplit('/').next().unwrap();
            target(script, name, rest, cwd)
        }
        h if re!(r"^(?:.*[-_])?(?:deploy|rollout)(?:[-_.].*)?\.sh$").is_match(h)
            && cwd.join(ctx::expand_tilde(full)).is_file() =>
        {
            // A helper script outside git is scratch glue; the deploy it runs is invisible here.
            let repo = ctx::find_git_root_fast(&cwd.join(ctx::expand_tilde(full)))?;
            // Run from inside its repo, the script ships the folder it runs in, like `npm run deploy`.
            let dir = if cwd.starts_with(&repo) {
                cwd.to_path_buf()
            } else {
                repo
            };
            Some((dir, vec![".".into()]))
        }
        _ => configured_deploy_target(full, head, args, &pos, cwd),
    }
}
/// Deny a production deploy whose folder has uncommitted or untracked, non-ignored files.
pub(super) fn check(
    full: &str,
    head: &str,
    args: &[String],
    cwd: &Path,
    lost: Option<(&str, &str)>,
) -> Option<String> {
    let (dir, specs) = target(full, head, args, cwd)?;
    // An unresolved cd leaves the folder unknown; the repo around the known folder is the widest it can be.
    let (dir, specs) = match lost {
        None => (dir, specs),
        // `cd $OTHER`, `cd ~/x`, `cd /x` or `eval cd …` (empty target) may leave that repo entirely.
        Some((to, shown)) if to.is_empty() || to.contains(['$', '/', '~', '`']) => {
            return Some(format!(
                "{PREFIX}: `{shown}` before this deploy did not resolve, and it may name another repo, so the folder that ships is unknown. Run it as cd /absolute/path && … so it can be checked."
            ));
        }
        Some((_, shown)) => match ctx::find_git_root_fast(cwd) {
            Some(root) => (root, vec![".".into()]),
            None => {
                return Some(format!(
                    "{PREFIX}: `{shown}` before this deploy did not resolve, so the folder that ships is unknown. Run it as cd /absolute/path && … so it can be checked."
                ));
            }
        },
    };
    let dir = dir.canonicalize().unwrap_or(dir);
    // A workspace package may bundle its siblings, so the workspace root is checked too.
    let workspace = (specs == ["."])
        .then(|| workspace_root(&dir))
        .flatten()
        .filter(|w| *w != dir);
    dirty(&dir, &specs, lost).or_else(|| dirty(&workspace?, &specs, lost))
}
/// The topmost folder from `dir` up to its git root that declares a pnpm, npm, yarn or bun workspace.
fn workspace_root(dir: &Path) -> Option<PathBuf> {
    let git = ctx::find_git_root_fast(dir)?;
    let git = git.canonicalize().unwrap_or(git);
    dir.ancestors()
        .take_while(|a| a.starts_with(&git))
        .filter(|a| {
            a.join("pnpm-workspace.yaml").is_file()
                || std::fs::read_to_string(a.join("package.json"))
                    .is_ok_and(|s| s.contains("\"workspaces\""))
        })
        .last()
        .map(Path::to_path_buf)
}
/// Why `dir` holds uncommitted paths that would ship, if it does.
fn dirty(dir: &Path, specs: &[String], lost: Option<(&str, &str)>) -> Option<String> {
    let shown = dir.display();
    if !dir.is_dir() {
        return Some(format!(
            "{PREFIX}: the folder {shown} does not exist, so what ships cannot be checked."
        ));
    }
    let Some(root) = ctx::find_git_root_fast(dir) else {
        return Some(format!(
            "{PREFIX}: {shown} — this folder is not in git. Put it in git and commit, or deploy from a clean worktree of the release branch."
        ));
    };
    // Status paths are repo-relative; shipped paths are judged from the deploy folder.
    let prefix = dir
        .strip_prefix(root.canonicalize().unwrap_or(root))
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
        .filter(|p| !p.is_empty())
        .map(|p| p + "/");
    let explicit = specs != ["."];
    let mut git = vec![
        "--no-optional-locks",
        "status",
        "--porcelain=v1",
        "-z",
        "--",
    ];
    git.extend(specs.iter().map(String::as_str));
    let out = match gitguard::run_git(dir, &git, 5) {
        Ok(o) if o.status.success() => o.stdout,
        _ => {
            return Some(format!(
                "{PREFIX}: could not read git status in {shown}, so the deploy is blocked. Retry, or deploy from a clean worktree of the release branch."
            ));
        }
    };
    let mut records = out.split(|&b| b == 0).filter(|r| !r.is_empty());
    let mut paths = vec![];
    while let Some(r) = records.next() {
        if matches!(r[0], b'R' | b'C') {
            records.next(); // the rename source
        }
        let p = String::from_utf8_lossy(r.get(3..).unwrap_or_default()).into_owned();
        // An explicit file list ships its untracked files too; a whole folder skips only NOT_SHIPPED ones.
        if r.starts_with(b"??") && !explicit {
            let rel = match &prefix {
                Some(pre) => p.strip_prefix(pre.as_str()),
                None => Some(p.as_str()),
            };
            // `""` is the deploy folder itself, wholly untracked.
            if rel.is_some_and(|rel| !rel.is_empty() && not_shipped(rel)) {
                continue;
            }
        }
        // Dependencies, tool caches and build output are rebuilt on deploy; they are not the source that ships.
        if !p.trim_end_matches('/').split('/').any(|c| {
            matches!(
                c,
                "" | "node_modules"
                    | "dist"
                    | ".next"
                    | "build"
                    | "target"
                    | ".worktrees"
                    | ".wrangler"
                    | ".cloudflare"
                    | ".vercel"
                    | ".astro"
                    | ".maintain"
                    | ".craft"
                    | ".hyperframes"
            )
        }) && !p.ends_with(".tsbuildinfo")
            && !p.contains(".claude/worktrees/")
        {
            paths.push(p)
        }
    }
    if paths.is_empty() {
        return None;
    }
    let more = match paths.len() {
        n if n > 5 => format!(" and {} more", n - 5),
        _ => String::new(),
    };
    // After an unresolved cd the repo checked is the one the shell was last known in, not the target.
    let unknown = lost.map_or(String::new(), |(_, shown)| {
        format!(
            " (`{shown}` did not resolve, so the repo around the last known folder was checked)"
        )
    });
    let wt_hint = {
        let roots = ctx::worktree_roots();
        if roots.is_empty() {
            String::new()
        } else {
            format!(" in {}/", roots[0])
        }
    };
    Some(format!(
        "{PREFIX}: {} uncommitted path(s) in {shown}{unknown}: {}{more}. Commit it on a branch, or deploy from a clean worktree of the release branch{wt_hint} (then merge back into main/master and git worktree remove it).",
        paths.len(),
        paths[..paths.len().min(5)].join(", ")
    ))
}
