//! Agents may not install or update skills and plugins: a skill is code and instructions from a stranger.
//! `# nope-ok` does not lift this, because an agent can type it.
use super::privacy::re;

pub const WHY: &str = "Installing or updating agent skills and plugins is the user's call.";

/// `skills@latest`, `skills` and the older `add-skill` run the same installer.
fn package(s: &str) -> &str {
    s.split('@').next().unwrap_or(s)
}
fn words(args: &[String]) -> impl Iterator<Item = &str> {
    args.iter()
        .map(String::as_str)
        .filter(|a| !a.starts_with('-'))
}
pub fn check(head: &str, args: &[String]) -> Option<&'static str> {
    let installs = match package(head) {
        // Anything the CLI does beyond reading or removing is a block, so new verbs are covered.
        "skills" => words(args).next().is_some_and(|v| {
            !matches!(
                v,
                "list" | "ls" | "find" | "search" | "check" | "init" | "remove" | "rm" | "help"
            )
        }),
        "add-skill" => words(args).next().is_some(),
        "npx" | "bunx" | "pnpx" => {
            let i = (0..args.len()).find(|&i| {
                !args[i].starts_with('-')
                    && (i == 0 || !matches!(args[i - 1].as_str(), "-p" | "--package"))
            })?;
            return check(&args[i], &args[i + 1..]);
        }
        "npm" | "pnpm" | "yarn" | "bun" => {
            let i = args.iter().position(|a| !a.starts_with('-'))?;
            return matches!(args[i].as_str(), "exec" | "dlx" | "x")
                .then(|| check("npx", &args[i + 1..]))?;
        }
        "gh" | "claude" | "codex" | "agy" | "gemini" => {
            let mut w = words(args);
            let group = w.next().unwrap_or("");
            let verb = w.next().unwrap_or("");
            let verb = if verb == "marketplace" {
                w.next().unwrap_or("")
            } else {
                verb
            };
            matches!(
                group,
                "skill" | "skills" | "plugin" | "plugins" | "extension" | "extensions"
            ) && !(head == "gh" && group.starts_with("ext"))
                && matches!(
                    verb,
                    "install" | "i" | "add" | "update" | "upgrade" | "link" | "import"
                )
        }
        "git" => {
            words(args).any(|a| a == "clone" || a == "submodule")
                && args.iter().any(|a| skill_dir(a))
        }
        _ => false,
    } || (!matches!(
        head,
        "cat" | "head" | "tail" | "sed" | "less" | "grep" | "rg" | "ls" | "wc" | "git"
    ) && std::iter::once(head)
        .chain(args.iter().map(String::as_str))
        .any(|a| a.ends_with("install-skill-from-github.py")));
    installs.then_some(WHY)
}
fn skill_dir(p: &str) -> bool {
    re!(r"\.(?:agents|claude|codex|cursor|gemini|config/opencode)/(?:[^/]+/)?(?:skills|plugins)(?:/|$)")
        .is_match(p)
}
/// Raw-text check for a command carrying `# nope-ok`, where another refusal may have come first.
pub fn mentioned(cmd: &str) -> bool {
    re!(r"\b(?:skills?(?:@[^\s'\x22]+)?|plugins?(?:\s+marketplace)?)['\x22]?\s+(?:-\S+\s+)*['\x22]?(?:add|install|i|update|upgrade|link|import|experimental_\w+)\b|\badd-skill\b|install-skill-from-github\.py")
        .is_match(cmd)
}
