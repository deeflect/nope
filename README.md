![nope. — Refuses the bad tool calls before they run.](assets/readme-hero.png)

# nope.

**Customs for tool calls — every no stamped, filed, explained.**

![Rust](https://img.shields.io/badge/Rust-single%20binary-222222) [![MIT license](https://img.shields.io/badge/license-MIT-222222)](LICENSE) ![Harnesses](https://img.shields.io/badge/harnesses-Claude%20Code%20%C2%B7%20Codex%20%C2%B7%20Cursor%20%C2%B7%20Antigravity-222222)

An agent can force-push `main`, send an API key inside a `\u`-escaped argument, or spend 120k tokens reading a lockfile. All three look like ordinary tool calls until they run.

One compiled Rust binary sits between the request and the tool. A guard can decide in microseconds. A refusal names the operation, states the consequence, and gives the agent a way to finish the job.

## What it refuses (and what it says)

| Guard | When it acts | What the agent gets |
| --- | --- | --- |
| Privacy bouncer | An outbound argument contains a token, private key, configured literal, or an email in a User-Agent. | A reason such as `Privacy guard: token`. Eligible Claude read-only calls can continue with sensitive fields redacted. |
| Split secrets and obfuscation | Shell parsing reveals a credential assembled from fragments or a destructive command inside a wrapper. | “Credential assembled from quotes or variables.” |
| Destructive shell | A force-push, hard reset, or recursive force delete outside the project. | “Force push rewrites remote history.” The shell guard accepts a trailing `# nope-ok` for an intentional operation. |
| Dirty deploys | A production deploy (`cf deploy`, `wrangler deploy`, `wrangler pages deploy` to the main branch, `vercel --prod`, an npm/pnpm/yarn/bun `*deploy*` script, a `make *deploy*` target, a `deploy*.sh`/`rollout*.sh` script, or any command matching `NOPE_DEPLOY_COMMANDS`) would ship a folder with uncommitted or untracked files, or one outside Git. Dry runs, previews, listings, rollbacks and tails pass. | The first five uncommitted paths and a count, and “commit it on a branch, or deploy from a clean worktree of the release branch.” `# nope-ok` overrides once and is logged as `dirty-deploy-override`. |
| Skill installs | `skills add`/`update` through any package runner, `gh skill install`, a `claude`/`codex`/`agy`/`gemini` plugin or skill install, Codex's `install-skill-from-github.py`, or `git clone` into a skills folder. Listing, searching and removing pass. | “Installing or updating agent skills and plugins is the user's call.” `# nope-ok` does not override it. |
| Large reads | A text file over 100 KB is requested whole, or with a range over 500 lines. | The filename, size, and estimated token cost. Search for the symbol or request a slice of up to 500 lines. |
| Git safety | Edits need a baseline, a commit carries a Claude/Anthropic trailer, or a configured alternate identity mismatches. | Eligible unversioned projects get a Git repo and a baseline commit before edits. Trailer and identity refusals name the exact correction. |
| Stop verification | Code changed after the last passing check. | “Run the smallest check bare.” The gate looks for a completed check against the current changes. |
| Single-writer worktrees | A second writer tries to enter an occupied checkout. | The active writer's role and a choice to use worktree isolation or wait for it to finish. |
| Large output and retry loops | A tool floods the transcript, the same call fails three times, or edits keep hitting one file. | A nudge to filter output or diagnose the repeated failure. |
| Quota routing | A delegate request targets a depleted pool or violates a routing rule. | A routing decision with the reason. A two-line ANSI statusline reports context and available quota in Claude Code. |

![Form N-403 — Refusal of tool call](assets/refusal-slip.png)

## Benchmarks

`nope doctor --bench` times two allowed requests, a bounded read and a Bash `pwd`. Each in-process figure averages 1,000 checks. Each subprocess figure averages 20 complete Claude pre-tool invocations, including process startup, JSON parsing, and hook dispatch.

| Measurement | Apple Silicon (release) |
| --- | ---: |
| Read guard, in process | 0.18 µs |
| Bash guard, in process | 4.43 µs |
| Full read hook subprocess | 2.55 ms |
| Full Bash hook subprocess | 3.52 ms |

![Refused in 4.4 µs — Paperwork attached](assets/terminal-proof.png)

## Quickstart

From the repository root on macOS or Linux, build with a current stable Rust toolchain, a C compiler, and the SQLite development library. The standard hooks run without Python or Node. Git guards use the local Git executable.

```sh
cargo build --release
mkdir -p ~/.local/bin
install -m 755 target/release/nope ~/.local/bin/nope
export PATH="$HOME/.local/bin:$PATH"
```

The installer auto-detects installed harnesses, skips missing ones cleanly, and updates existing `nope` hook entries in place so sibling hook indices (such as Codex `[hooks.state]` trust positions for `traka` or custom hooks) never shift.

```sh
nope install                        # dry run across auto-detected harnesses
nope install --apply                # backs up each changed config beside the original
nope install --only claude,codex    # target specific harnesses (--no-statusline skips Claude statusLine)
nope uninstall --apply              # remove only nope hooks and nope statusline
nope doctor --bench                 # checks event wiring and measures local latency
```

After adding `nope` to Codex for the first time, open `/hooks` in Codex to review and trust the hook positions.

| Command | Use |
| --- | --- |
| `nope hook <claude\|codex\|cursor\|agy> <event>` | Process one JSON event on stdin and emit the harness's native response. |
| `nope privacy <claude\|codex\|cursor\|agy>` | Run the privacy guard on a single event. Use `nope privacy redact` for plain text. |
| `nope statusline` | Render Claude Code's status payload from stdin, appending optional 1-line badges from `~/.config/agent-stack/statusline.d/`. |
| `nope install` / `nope uninstall` | Wire or remove single-entry hooks in place (`--apply`, `--only ...`, `--no-statusline`). |
| `nope gc [--vacuum] [--prune-legacy]` | Expire stale state (including `baseline.*` rows older than 24h); `--vacuum` runs `WAL` truncation and `VACUUM`. |

## Supported harnesses

| Harness | Events wired | Configuration updated by `nope install --apply` |
| --- | ---: | --- |
| Claude Code | 10 | `~/.claude/settings.json` |
| Codex | 5 | `~/.codex/hooks.json` |
| Cursor | 5 | `~/.cursor/hooks.json` |
| Antigravity | 5 | `~/.gemini/config/hooks.json` |

## Configuration and escape hatches

Append `# nope-ok` as a shell comment to authorize one intentional command. `NOPE_ALLOW=1` bypasses shell and selected delegation guards for processes that inherit it. Outbound privacy checks still run.

Add exact strings to `~/.nope/privacy/config.json` to recognize private identifiers in outbound arguments. For example, `{"literals":["internal-example"]}`. A malformed privacy config blocks outbound tool processing until corrected.

| Optional setting | Effect |
| --- | --- |
| `NOPE_POLICY_FILE` | Optional model-routing policy JSON (defaults to `~/.nope/policy.json` when present; see [`policy.example.json`](policy.example.json)). Without a policy file, `nope` enforces only generic pool-exhaustion checks (≤2%). |
| `NOPE_WORKTREE_ROOTS` | Optional colon-separated root directories enforced for `git worktree add` (and cited in dirty-deploy hints). When unset, normal worktree paths are allowed while system/home root directories remain protected. |
| `NOPE_DEPLOY_COMMANDS` | Optional comma-separated command patterns (supports `*` wildcards, for example `my-cli deploy,site_release.py deploy`) checked by the dirty-deploy guard alongside built-in cloud/package deployers. |
| `NOPE_MEMKA_URL` | Optional `memka` hint endpoint (`POST`, default `http://127.0.0.1:8001/hint`, `off` to disable; 25 ms connect / 60 ms total timeout), falling back to `~/.nope/state/bm-index.json` only when unreachable. |
| `NOPE_MEMORY_HINT` | Static reminder text to include at session start, or `0` to disable `<memory-hints>` entirely. |
| `NOPE_MEMNIGHTLY_CMD` | Optional command spawned detached at session start when nightly memory state is stale. Never auto-spawned when unset. |
| `NOPE_NO_TRANSLATE`, `NOPE_TRANSLATOR_ADDR` | Set `NOPE_NO_TRANSLATE=1` (or `"mode": "off"` / omit `~/.nope/translator/config.json`) to skip local prompt-translator calls. |
| `NOPE_STATUSLINE_NO_PLUGINS` | Set to `1` to skip reading `${XDG_CONFIG_HOME:-~/.config}/agent-stack/statusline.d/` badge fragments. |
| `AGENT_STACK_STATE_DIR` | Shared `agent-stack` exchange directory (default `${XDG_STATE_HOME:-~/.local/state}/agent-stack`) read before legacy local state paths for `quota.json`, `claude-limits.json`, `events.ndjson`, and `context.json`. |
| `NOPE_ALT_GIT_EMAIL`, `NOPE_ALT_GIT_NAME` | Optional local Git identity enforced on commits and pushes in matching directories. On automatic Git initialization, nope sets that local email and any supplied name. |
| `NOPE_ALT_GIT_PATHS` | Comma-separated, case-insensitive path fragments (for example `/work/,/client-a/`) where `NOPE_ALT_GIT_EMAIL` applies. |
| `NOPE_AI_CLIENT` | Displays the supplied client path beside API credit information. |
| `NOPE_QUOTA_CACHE`, `NOPE_CLAUDE_LIMITS_PATH` | Explicit path overrides for account quota or Claude limits JSON. |
| `NOPE_DESIGN_REQUIRED_TERMS` | Comma-separated, case-insensitive regular expressions. An Antigravity design delegate's brief must match each configured expression. |
| `NOPE_AGY_NOTIFY` | Optional executable that receives Antigravity notification events. |
| `NOPE_OFFLOAD_ROOT` | Optional scratch/offload root directory where `review-*` and nested `scratch/*` subdirs (excluding `t3/`) may be cleaned by agents. |

Every `NOPE_*` flag can be exported in the environment or placed as `KEY=VALUE` lines in `~/.nope/config.env`.

## Scope and host monitors

`nope` is strictly synchronous agent policy and tool-call hooks: it runs when a harness invokes a hook and exits immediately, with zero background daemons by default. Background jobs (such as `NOPE_MEMNIGHTLY_CMD`) are strictly opt-in, and host-level RAM, worktree, or process-janitor policing belongs in an opt-in host monitor such as `babka` rather than inside `nope`.

## Architecture

| Location | Responsibility |
| --- | --- |
| [src/harness](src/harness) | Translates each harness's JSON and event names into guard calls, then formats its response. |
| [src/guards](src/guards) | Inspects arguments, tracks baselines and writers, and checks verification evidence. |
| [src/core](src/core) | Shares event types, project context, and the SQLite state store. |

Session markers, baselines, and writer reservations share one SQLite database at `~/.nope/state/nope.db`. Write-ahead logging lets hooks read state while another hook records a decision. The decision log lives alongside the database in `decisions.jsonl`.

## License

[MIT](LICENSE) © 2026 deeflect.
