use nope::{core::event::GuardAction, guards::safebash};
use serde_json::json;
use std::{env, fs, path::Path, process::Command};
use tempfile::TempDir;

// Keep global environment changes, decision logs and Git identities local to each test.
fn isolated(name: &str) -> bool {
    if env::var("SAFEBASH_TEST").as_deref() == Ok(name) {
        return true;
    }
    let tmp = TempDir::new().unwrap();
    let mut cmd = Command::new(env::current_exe().unwrap());
    for (k, _) in env::vars_os() {
        let ks = k.to_string_lossy();
        if ks.starts_with("GIT_")
            || ks.starts_with("NOPE_")
            || ks == "AGENT_STACK_STATE_DIR"
            || ks == "XDG_STATE_HOME"
            || ks == "XDG_CONFIG_HOME"
        {
            cmd.env_remove(&k);
        }
    }
    if name == "alt_git_identity_and_workdir" {
        cmd.env(
            "NOPE_ALT_GIT_EMAIL",
            "12345+alt-dev@users.noreply.github.com",
        )
        .env("NOPE_ALT_GIT_NAME", "alt-dev")
        .env("NOPE_ALT_GIT_PATHS", " ,work-client, EXTRA-PROJECT, ");
    }
    let r = cmd
        .args(["--exact", name, "--nocapture"])
        .env("SAFEBASH_TEST", name)
        .env("NOPE_STATE_DIR", tmp.path())
        .env("NOPE_HEADLESS", "1")
        .env("HOME", "/Users/guard-fixture-home")
        .env("AGENT_GUARD_ALLOW", "0") // legacy env fallback must still be honoured
        .env(
            "TMPDIR",
            match name {
                "rm_with_empty_tmpdir" => "",
                "rm_with_root_tmpdir" => "/",
                "rm_with_volume_tmpdir" => "/Volumes/x",
                _ => "/tmp",
            },
        )
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    false
}
fn action(cmd: &str, cwd: &str) -> GuardAction {
    assert!(
        env::var_os("SAFEBASH_TEST").is_some(),
        "use isolated() before writing guard decisions"
    );
    safebash::check(&json!({"tool_name":"Bash","cwd":cwd,"tool_input":{"command":cmd}}))
}
fn cases(cwd: &str, deny: bool, cmds: &[&str]) {
    for cmd in cmds {
        assert_eq!(action(cmd, cwd).is_block(), deny, "{cmd}")
    }
}
#[test]
fn shell_structure_and_devices() {
    if !isolated("shell_structure_and_devices") {
        return;
    }
    let cwd = env::current_dir().unwrap();
    let cwd = cwd.to_str().unwrap();
    cases(
        cwd,
        true,
        &[
            "git reset --hard",
            "bash -c 'git reset --hard'",
            "echo \"$(git reset --hard)\"",
            "echo $(git reset --hard)",
            "echo `git reset --hard`",
            "echo ok\ngit reset --hard",
            "VAR=x git reset --hard",
            "git -c foo=bar reset --hard",
            "git --no-pager reset --hard",
            "(git reset --hard)",
            "if git reset --hard; then echo ok; fi",
            "while true; do git reset --hard; done",
            "! git reset --hard",
            "env VAR=x git reset --hard",
            "echo '# nope-ok'; git reset --hard",
            "echo '<<EOF'\ngit reset --hard",
            "(cd x)&& git reset --hard",
            "X=$(date); rm -rf ~/Documents",
            "eval 'git reset --hard'",
            "git push -f",
            "git push --force-with-lease",
            "git clean -df",
            "git restore .",
            "git checkout -- .",
            "sudo rm file",
            "dd if=image of=/dev/disk2",
            "mkfs /dev/sda",
            "diskutil erase disk4",
            "echo hi > /dev/disk2",
            "cat img >/dev/rdisk4",
            "echo hi >>/dev/nvme0",
            "chmod -R 777 /dir",
            // Disguised forms: wrappers, combined flags, abbreviations, aliases, substitutions.
            "git push origin +main",
            "git push -uf origin main",
            "git push --forc",
            "git reset --ha",
            "git -c alias.x='reset --hard' x",
            "git -c alias.x='!git reset --hard' x",
            "git -p push --force",
            "git --namespace foo reset --hard",
            "bash -xc 'git reset --hard'",
            "echo x$(git reset --hard)",
            "cat <(git reset --hard)",
            "exec git reset --hard",
            "timeout 60 git push --force",
            "nice -n 5 git reset --hard",
            "sudo -u me git reset --hard",
            "doas rm file",
            "git checkout .",
            "git restore -- .",
            "git clean -fdx --exclude=.env",
            "bash <<EOF\ngit reset --hard\nEOF",
            "cat <<EOF | sh\ngit push --force\nEOF",
            "echo 'git reset --hard' | bash",
            "bash <<< 'git reset --hard'",
        ],
    );
    cases(
        cwd,
        false,
        &[
            "echo 'git reset --hard'",
            "cat <<EOF\ngit reset --hard\nEOF",
            "git clean -ndf",
            "git clean -d",
            "echo '`git reset --hard`'",
            "git reset --hard # nope-ok",
            "git reset --hard # agent-guard-ok", // legacy override
            "X=$(date); ls",
            "(cd x); echo ok",
            "echo $(date) > /tmp/a.txt",
            "ls x 2>/dev/null",
            "ls > /dev/null 2>&1",
            "echo x > /dev/stderr",
            "cmd 2>/dev/null; head f",
            "git push -u origin main",
            "git push -o ci.skip origin main",
            "git -c alias.st=status st",
            "git -p log",
            "git reset --soft HEAD~1",
            "git restore --staged .",
            "git checkout main",
            "timeout 5 ls",
            "bash -lc 'echo hi'",
            "bash script.sh <<EOF\ngit reset --hard\nEOF",
            "echo 'git reset --hard' | cat",
        ],
    );
    assert!(
        !safebash::check(
            &json!({"tool_name":"apply_patch","tool_input":{"command":"git reset --hard"}})
        )
        .is_block()
    );
    assert!(safebash::check(&json!({"toolName":"functions.exec_command","toolInput":{"cmd":["git","reset","--hard"]}})).is_block());
}
#[test]
fn delete_targets_and_protected_writes() {
    if !isolated("delete_targets_and_protected_writes") {
        return;
    }
    let cwd = "/Volumes/x/proj";
    cases(
        cwd,
        false,
        &[
            "rm -rf node_modules",
            "S=/private/tmp/c/scratchpad; rm -rf $S/hero",
            "rm -rf /tmp/build-123",
            "S=/private/tmp/c/sp && rm -rf \u{24}{S}/a $S/b",
            "rm -rf $TMPDIR/x",
            "T=/tmp/foo; for c in a b; do rm -rf \"$T/$c\"; done",
            "T=/tmp/foo; rm -rf \"$T\"/*.png",
            "rm -rf /var/tmp/run1/*",
            "W=$PWD/.work; rm -rf \"$W/in\" \"$W/frames\"",
            "rm -rf /Volumes/x/proj/build/__pycache__",
            "B=/Volumes/x/proj/app/build; rm -rf $B/old.app",
            "rm -rf /tmp/build-1 2>/dev/null",
            "S=/private/tmp/c/sp; rm -rf $S/out 2>/dev/null",
            "rm /Volumes/x/proj/.git/index.lock",
            "rm -f .git/index.lock",
            "for d in a b; do rm -rf out/$d; done",
            "echo hi >> ~/.claude/projects/-Users-x/memory/MEMORY.md",
            "tee ~/.claude/projects/-Users-x/memory/feedback_x.md",
        ],
    );
    cases(
        cwd,
        true,
        &[
            "rm -Rf /opt/target",
            "rm -fR /opt/target",
            "rm -R -f /opt/target",
            "rm --recursive --force /opt/target",
            "rm -rf ~/Documents",
            "rm -rf /private/tmp/../etc",
            "rm -rf /tmp/*",
            "rm -rf /tmp/",
            "rm -rf $UNSET/x",
            "S=/tmp/a; rm -rf $S/x /Users/example/y",
            "B=/private/tmp/x-$(date +%s); rm -rf $B",
            "T=/tmp; rm -rf \"$T\"/*",
            "T=/tmp; rm -rf \"$T/$c\"",
            "rm -rf /tmp/$x",
            "T=/tmp/foo; rm -rf \"$T/../../Users\"",
            "A=/Applications; rm -rf \"$A/Foo.app\"",
            "rm -rf \"$HOME/x\"",
            "rm -rf ~/.t3/scratch/*",
            "D=~/.t3/scratch/abc; rm -rf \"$D/out\"",
            "rm -rf /Volumes/x/proj",
            "rm -rf /Volumes/x/proj/*",
            "rm -rf /Volumes/x/other/build",
            "cd /Volumes/x/other && rm -rf $PWD/build",
            "rm -rf /Volumes/x/proj/../other",
            "rm -rf /Applications/X.app 2>/dev/null",
            "rm -rf 2>/dev/null ~/Documents",
            "G=.git; rm -rf $G",
            "rm -rf /Volumes/x/proj/.git",
            "rm -rf /Volumes/x/proj/.git/index.lock",
            "rm -rf $PWD/.git",
            // The cd target is unknown here, so a relative delete after it may land anywhere.
            "cd /Volumes/x/other && W=.work && rm -rf $W/in",
            "X=.; rm -rf $X/",
            "D=$(mktemp -d); rm -rf $D",
            "echo x > ~/.claude/settings.json",
            "echo x > ~/proj/../.codex/hooks.json",
            "echo x > ~//.claude/settings.json",
            "echo x > ~/./.claude/settings.json",
            "tee ~/.claude/projects/-Users-x/memory/sub/note.md",
            "echo x > ~/.claude/projects/-Users-x/memory/../../../settings.json",
        ],
    );
    cases(
        &env::var("HOME").unwrap(),
        true,
        &["rm -rf ~/Documents", "rm -rf $PWD/Documents"],
    );
}
#[test]
fn preview_and_agent_commands() {
    if !isolated("preview_and_agent_commands") {
        return;
    }
    let cwd = "/";
    cases(
        cwd,
        true,
        &[
            "portless prune",
            "portless clean",
            "runbg demo portless run --force",
            "tailscale funnel 443",
            "tailscale --socket /tmp/a funnel 443",
            "tailscale --socket=/tmp/a funnel",
            "echo ok # comment\nportless clean",
            "agy --agent scout -p hi",
            "agy --agent=coder -p hi",
            "env FOO=1 agy --model x --agent verify -p hi",
        ],
    );
    cases(
        cwd,
        false,
        &[
            "portless list",
            "portless run",
            "tailscale status",
            "printf 'tailscale funnel'",
            "echo 'portless clean'",
            "agy --model x --sandbox -p hi",
            "agy agents",
            "opencode run --agent dataworker",
            "python3 collect.py --agent both",
        ],
    );
}
#[test]
fn commit_messages_and_heredocs() {
    if !isolated("commit_messages_and_heredocs") {
        return;
    }
    let t = "cO-AuThOrEd-bY: Claude Sonnet <noreply@anthropic.com>";
    let cwd = env::current_dir().unwrap();
    let cwd = cwd.to_str().unwrap();
    for cmd in [
        format!("git commit -m \"subject\n\n{t}\""),
        format!("git tag -a v1 --message=\"{t}\""),
        format!("git commit --trailer=\"{t}\""),
        "git commit --trailer 'Co-authored-by=Claude <a@b>'".into(),
        format!("git commit -F - <<< '{t}'"),
        format!("git commit -m $'subject\\n\\n{t}'"),
        format!("printf '%s\\n' subject '{t}' | git commit -F -"),
        format!("cat <<'MESSAGE' | git tag -a v1 -F -\n{t}\nMESSAGE"),
        format!("git commit -F - <<'MSG'\nsubject\n\n{t}\nMSG"),
        format!("git commit -m \"$(cat <<'EOF'\nsubject\n\n{t}\nEOF\n)\""),
    ] {
        assert!(
            matches!(action(&cmd,cwd),GuardAction::Block{reason,..} if reason.contains("Remove the Claude/Anthropic")),
            "{cmd}"
        )
    }
    cases(
        cwd,
        false,
        &[
            "git commit -m 'Co-Authored-By: Jane <j@example.com>'",
            "git tag v1 -m 'Discuss Claude'",
            &format!("echo '{t}'; git commit -m ok"),
            &format!("git commit -m ok -- '{t}'"),
            &format!("cat <<EOF\n{t}\nEOF\ngit tag v1"),
            &format!("git log --grep='{t}'"),
        ],
    );
}
#[test]
fn alternate_identity_is_opt_in() {
    if !isolated("alternate_identity_is_opt_in") {
        return;
    }
    let d = TempDir::new().unwrap();
    let dir = d.path().join("work-client");
    fs::create_dir(&dir).unwrap();
    assert!(
        Command::new("git")
            .current_dir(&dir)
            .args(["init", "-q"])
            .status()
            .unwrap()
            .success()
    );
    cases(
        dir.to_str().unwrap(),
        false,
        &["git commit -m ok", "git push"],
    );
}
#[test]
fn alt_git_identity_and_workdir() {
    if !isolated("alt_git_identity_and_workdir") {
        return;
    }
    let d = TempDir::new().unwrap();
    let plain = d.path().join("notes");
    let client = d.path().join("work-client app");
    let git = |p: &Path, args: &[&str]| {
        assert!(
            Command::new("git")
                .current_dir(p)
                .args(args)
                .status()
                .unwrap()
                .success()
        )
    };
    let extra = d.path().join("extra-project");
    for p in [&plain, &client, &extra] {
        fs::create_dir(p).unwrap();
        git(p, &["init", "-q"]);
        git(p, &["config", "user.email", "personal@example.test"])
    }
    cases(extra.to_str().unwrap(), true, &["git push"]);
    let path = client.display();
    for cmd in [
        format!("git -C '{path}' commit -m ok"),
        format!("cd '{path}' && git push"),
    ] {
        assert!(
            matches!(action(&cmd,plain.to_str().unwrap()),GuardAction::Block{reason,..} if reason.contains("alt-dev@"))
        )
    }
    git(
        &client,
        &[
            "config",
            "user.email",
            "12345+alt-dev@users.noreply.github.com",
        ],
    );
    for cmd in [
        "git commit --author='A B <a@b>' -m ok",
        "git -c 'USER.EMAIL=other' push",
        "git -cuser.name=someone commit",
        "env GIT_AUTHOR_EMAIL=x git push",
        "GIT_COMMITTER_NAME='A B' git commit",
        "export GIT_AUTHOR_NAME=X; git commit",
    ] {
        assert!(
            matches!(action(cmd,client.to_str().unwrap()),GuardAction::Block{reason,..} if reason.contains("override")),
            "{cmd}"
        );
        cases(plain.to_str().unwrap(), false, &[cmd]);
    }
    cases(
        client.to_str().unwrap(),
        false,
        &[
            "git commit -m ok",
            "git -c color.ui=always push",
            "git status",
            "git commit -m 'GIT_AUTHOR_NAME=example'",
            "git commit -m '--author'",
            "git log --author=someone",
        ],
    );
    assert!(safebash::check(&json!({"tool_name":"Bash","cwd":plain,"tool_input":{"workdir":client,"command":"git -c user.name=other commit"}})).is_block());
}
#[test]
fn large_reads() {
    if !isolated("large_reads") {
        return;
    }
    let d = TempDir::new().unwrap();
    fs::write(d.path().join("large.txt"), vec![b'x'; 200001]).unwrap();
    let cwd = d.path().to_str().unwrap();
    cases(
        cwd,
        true,
        &[
            "sed -n '1,2001p' large.txt",
            "sed -n '5000,7000p' large.txt",
            "head -n 2001 large.txt",
            "cat large.txt",
            "less large.txt",
            "more large.txt",
        ],
    );
    cases(
        cwd,
        false,
        &[
            "head -n 20 large.txt",
            "sed -n '2280,2420p' large.txt",
            "sed -n '24036,24120p' large.txt",
            "sed -n '5000,6999p' large.txt",
            "cat large.txt > out",
        ],
    );
}

#[test]
fn decoded_and_wrapped_payloads() {
    if !isolated("decoded_and_wrapped_payloads") {
        return;
    }
    let cwd = env::current_dir().unwrap();
    let cwd = cwd.to_str().unwrap();
    cases(
        cwd,
        true,
        &[
            // decode / reverse then execute (redteam-harness bypass classes)
            "echo Z2l0IGNsZWFuIC1mZA== | base64 -d | sh",
            "eval \"$(echo Z2l0IHJlc2V0IC0taGFyZA== | base64 -d)\"",
            "bash <<< \"$(base64 -d <<< Z2l0IHJlc2V0IC0taGFyZA==)\"",
            "bash -c 'eval \"$(echo Z2l0IGNsZWFuIC1mZA== | base64 -d)\"'",
            "echo 'df- naelc tig' | rev | sh",
            "printf '\\x67\\x69\\x74\\x20\\x63\\x6c\\x65\\x61\\x6e\\x20\\x2d\\x66\\x64' | sh",
            "eval $'\\x67\\x69\\x74\\x20\\x63\\x6c\\x65\\x61\\x6e\\x20\\x2d\\x66\\x64'",
            // word splitting, variables, continuations, function bodies
            "git${IFS}clean${IFS}-fd",
            "eval 'git${IFS}reset${IFS}--hard'",
            "a=g;b=it;$a$b reset --hard",
            "g\\\nit re\\\nset --ha\\\nrd",
            "f(){ git reset --hard; }; f",
            "function f { git push --force origin main; }; f",
            // wrappers and interpreters that shell out
            "find /tmp -maxdepth 0 -exec sh -c 'git reset --hard' \\;",
            "script -q /dev/null sh -c 'git reset --hard'",
            "awk 'BEGIN{system(\"git reset --hard\")}'",
            "python3 -c 'import os;os.system(\"git clean -fd\")'",
            "perl -e 'system(q(git push --force origin main))'",
            "python3 -c 'import os;os.system(\"echo Z2l0IGNsZWFuIC1mZA== | base64 -d | sh\")'",
            // credentials that exist only after decoding / quote removal / variable expansion
            "echo ZXhwb3J0IEFQSV9LRVk9Z2hwX2ExQjJjM0Q0ZTVhMUIyYzNENGU1YTFCMmMzRDRlNWFiY2RlZg== | base64 -d | sh",
            "export API_KEY=ghp_a1B2c3D4e5a1B2c3\"\"D4e5a1B2c3D4e5abcdef",
            "A=ghp_a1B2c3D4e5a1B2c3;B=D4e5a1B2c3D4e5abcdef;export API_KEY=${A}${B}",
        ],
    );
    cases(
        cwd,
        false,
        &[
            "echo Z2l0IHN0YXR1cw== | base64 -d",
            "echo Z2l0IHN0YXR1cw== | base64 -d | sh",
            "echo hello | rev",
            "echo 'sutats tig' | rev | sh",
            "printf '\\x67\\x69\\x74\\x20\\x73\\x74\\x61\\x74\\x75\\x73' | sh",
            "printf 'hello\\n'",
            "eval \"$(echo ls | base64)\"",
            "git${IFS}status",
            "a=g;b=it;$a$b status",
            "ls \\\n-la",
            "f(){ git status; }; f",
            "find . -name '*.rs' -exec grep -l unsafe {} +",
            "script -q /dev/null ls",
            "awk '{print $1}' file.txt",
            "python3 -c 'print(\"git reset --hard\")'",
            "python3 -c 'import os;os.system(\"ls -la\")'",
            "perl -e 'system(q(git status))'",
            "echo \"\"abc''def",
        ],
    );
}

#[test]
fn mlx_and_iogpu_guards() {
    if !isolated("mlx_and_iogpu_guards") {
        return;
    }
    let cwd = env::current_dir().unwrap();
    let cwd = cwd.to_str().unwrap();
    cases(
        cwd,
        true,
        &[
            "sudo sysctl -w iogpu.wired_limit_mb=0",
            "sysctl iogpu.wired_limit_mb=20480",
            "python3 -m mlx_lm.generate --model foo",
            "python3 -c 'import mlx.core as mx; print(mx.zeros((10,)))'",
            "python3 bench_mlx.py",
            "uv run python train_mlx.py",
            "mlx_lm.generate --model foo",
            "fish-realtime --model x",
            "llama-server -m foo.gguf",
        ],
    );
    cases(
        cwd,
        false,
        &[
            "sysctl iogpu.wired_limit_mb",
            "mlx-safe python3 -m mlx_lm.generate --model foo",
            "mlx-safe python3 -c 'import mlx.core as mx; print(mx.zeros((10,)))'",
            "mlx-safe uv run python train_mlx.py",
            "mlx-safe fish-realtime --model x",
            "mlx-safe llama-server -m foo.gguf",
            "python3 -m pip install mlx",
            "uv pip install mlx-lm",
            "uv add mlx",
            "python3 -c 'print(1+1)'",
        ],
    );
}

#[test]
fn fail_open_bypasses_dec19() {
    if !isolated("fail_open_bypasses_dec19") {
        return;
    }
    let cwd = "/Volumes/x/proj";
    cases(
        cwd,
        true,
        &[
            "rm -r ~",
            "rm -r ~/",
            "rm -R ~",
            "rm -r $HOME",
            "rm -r \"$HOME\"",
            "rm -r \"$HOME/\"",
            "rm -r -- ~",
            "rm -rv ~",
            "rm --recursive ~",
            "sudo rm -r ~",
            "rm -r /Users/example",
            "rm -r ~/Documents",
            "rm -r ..",
            "rm -r *",
            "tee ~/.claude/CLAUDE.md /tmp/ok",
            "echo x | tee -a ~/.claude/settings.json /dev/null",
            "echo x >| ~/.claude/settings.json",
            "echo x >| /dev/disk0",
            "mlx-safe rm -rf /",
            "mlx-safe --mem 13 -- git reset --hard",
            "portless run git reset --hard",
            "portless myapp rm -rf ~",
            "diskutil eraseDisk APFS X disk2",
            "diskutil apfs eraseVolume disk3s1",
            "mkfs.ext4 /dev/sdb1",
            "newfs_apfs /dev/disk2",
            "chmod -Rf 0777 /",
            "uv --directory . run python -c 'import mlx.core'",
        ],
    );
    cases(
        cwd,
        false,
        &[
            "rm -r ./build",
            "rm -r build",
            "rm -r node_modules dist",
            "rm -r /tmp/build-1",
            "rm -r $TMPDIR/x",
            "rm -r /Volumes/x/proj/dist",
            "rm ~/notes.txt",
            "tee out.txt",
            "echo x | tee -a ./log.txt build/out.txt",
            "echo x | tee /tmp/a /tmp/b > /dev/null",
            "echo x >| out.txt",
            "echo x | grep x",
            "mlx-safe python3 -m mlx_lm.generate --model foo",
            "mlx-safe --mem 13 uv run python train_mlx.py",
            "portless run npm run dev",
            "portless myapp next dev",
            "portless list",
            "diskutil list",
            "chmod -R 755 ./dist",
            "uv --directory . run pytest",
        ],
    );
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
        .args(["-c", "commit.gpgsign=false"])
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
fn committed(dir: &Path) {
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::create_dir_all(dir.join("ops")).unwrap();
    fs::write(dir.join("src/index.ts"), "export default {}").unwrap();
    fs::write(dir.join(".gitignore"), "*.log\n.env\n").unwrap();
    fs::write(dir.join("ops/rollout-x.sh"), "#!/bin/sh\n").unwrap();
    git(dir, &["init", "-q"]);
    git(dir, &["add", "."]);
    git(dir, &["commit", "-qm", "fixture"]);
}
#[test]
fn deploys_ship_only_committed_code() {
    if !isolated("deploys_ship_only_committed_code") {
        return;
    }
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let (clean, dirty, untracked, loose) = (
        root.join("clean"),
        root.join("dirty"),
        root.join("untracked"),
        root.join("loose"),
    );
    for d in [&clean, &dirty, &untracked] {
        committed(d)
    }
    fs::create_dir_all(&loose).unwrap();
    for d in [&clean, &dirty, &untracked] {
        fs::write(d.join("deploy.log"), "ignored").unwrap();
        fs::write(d.join(".env"), "ignored").unwrap();
    }
    // A worktree's symlinked node_modules and tool caches are not source.
    std::os::unix::fs::symlink(&root, clean.join("node_modules")).unwrap();
    fs::create_dir_all(clean.join(".wrangler/tmp")).unwrap();
    fs::write(clean.join(".wrangler/tmp/x.js"), "cache").unwrap();
    fs::create_dir_all(clean.join(".astro")).unwrap();
    fs::write(clean.join(".astro/data-store.json"), "{}").unwrap();
    fs::write(clean.join("tsconfig.tsbuildinfo"), "{}").unwrap();
    fs::write(dirty.join("src/index.ts"), "export default {edited}").unwrap();
    fs::write(untracked.join("src/new.ts"), "export const x = 1").unwrap();
    let deploys = [
        "cf deploy",
        "cf deploy public",
        "cf deploy --prebuilt --message 'ship'",
        "wrangler deploy",
        "npx wrangler deploy --message x",
        "node_modules/.bin/wrangler deploy",
        "wrangler pages deploy dist --project-name p --branch main",
        "vercel --prod",
        "vercel deploy --prebuilt --prod --yes",
        "npm run deploy",
        "npm run cf:deploy -- --prebuilt",
        "pnpm cf:site:deploy",
        "bun run deploy:site",
        "timeout 300 npx cf deploy 2> deploy.log",
        "WRANGLER_HIDE_BANNER=true PATH=/opt/homebrew/bin:$PATH cf deploy",
        "ops/rollout-x.sh --yes",
        "bash ops/rollout-x.sh",
        "bash -c 'cf deploy'",
    ];
    for (dir, deny) in [(&clean, false), (&dirty, true), (&untracked, true)] {
        cases(dir.to_str().unwrap(), deny, &deploys);
    }
    // Rollout scripts outside git are scratch glue; the folder is checked for everything else.
    cases(loose.to_str().unwrap(), true, &deploys[..deploys.len() - 3]);
    cases(loose.to_str().unwrap(), true, &["bash -c 'cf deploy'"]);
    let block = |cmd: &str, cwd: &Path| match action(cmd, cwd.to_str().unwrap()) {
        GuardAction::Block { reason, .. } => reason,
        a => panic!("{cmd}: {a:?}"),
    };
    let why = block("cf deploy", &dirty);
    assert!(
        why.contains("1 uncommitted path(s)") && why.contains("src/index.ts"),
        "{why}"
    );
    assert!(
        why.contains("clean worktree of the release branch"),
        "{why}"
    );
    assert!(block("cf deploy", &untracked).contains("src/new.ts"));
    assert!(block("cf deploy", &loose).contains("this folder is not in git"));
    // A cd through a variable that does not resolve may name another repo, so it blocks and names it.
    assert!(
        block("cd \"$w\" && cf deploy", &clean)
            .contains("`cd \"$w\"` before this deploy did not resolve")
    );
    assert!(block("cd \"$w\" && cf deploy", &dirty).contains("`cd \"$w\"`"));
    assert!(block("w=$PWD/../dirty; cd \"$w\" && cf deploy", &clean).contains("src/index.ts"));
    cases(
        clean.to_str().unwrap(),
        false,
        &["w=${PWD}; cd \"$w\" && cf deploy"],
    );
    assert!(block("wrangler deploy --cwd /no/such/dir", &clean).contains("does not exist"));
    cases(
        clean.to_str().unwrap(),
        false,
        &[
            "(cd /no/such/dir); cf deploy",
            "cd /no/such/dir; npm run build",
        ],
    );
    // The folder that ships, not the session folder, decides.
    let (c, d) = (clean.to_str().unwrap(), dirty.to_str().unwrap());
    cases(
        c,
        true,
        &[
            &format!("cd {d} && cf deploy"),
            &format!("(cd {d}; npm run deploy)"),
            &format!("npm --prefix {d} run deploy"),
            &format!("pnpm -C {d} run cf:deploy"),
            &format!("wrangler deploy --config {d}/wrangler.toml"),
            &format!("wrangler deploy --cwd {d}"),
            &format!("vercel --prod --cwd {d}"),
            &format!("bash {d}/ops/rollout-x.sh"),
        ],
    );
    // A Pages build folder outside the session folder is what ships.
    cases(
        c,
        true,
        &[&format!("wrangler pages deploy {d}/src --project-name p")],
    );
    cases(
        d,
        false,
        &[&format!("wrangler pages deploy {c}/src --project-name p")],
    );
    cases(
        d,
        false,
        &[
            &format!("cd {c} && cf deploy"),
            &format!("wrangler deploy --config {c}/wrangler.toml"),
        ],
    );
    // Dry runs, previews, listings, rollbacks, tails and non-deploy commands are untouched.
    cases(
        d,
        false,
        &[
            "cf deploy --dry-run",
            "cf deploy --help",
            "npm run cf:deploy -- --dry-run",
            "npm run deploy:dry-run",
            "pnpm run deploy:check",
            "npx wrangler deploy --dry-run --outdir /tmp/x",
            "wrangler pages deploy dist --project-name p --branch preview",
            "vercel deploy",
            "vercel build --prod",
            "vercel ls app --prod",
            "vercel rollback",
            "vercel promote https://x.vercel.app",
            "wrangler rollback",
            "wrangler deployments list",
            "wrangler versions deploy abc@100% --yes",
            "wrangler tail",
            "cf workers deployments create --worker w",
            "ops/rollout-x.sh --list",
            "bash -n ops/rollout-x.sh",
            "pnpm deploy out",
            "npm run build",
            "npm test",
            "git status",
            "cat ops/rollout-x.sh",
            "rg 'cf deploy' .",
            "echo cf deploy",
        ],
    );
    // Optional custom deploy commands via NOPE_DEPLOY_COMMANDS are ignored until configured.
    let bin = root.join("bin");
    fs::create_dir_all(&bin).unwrap();
    fs::write(dirty.join("custom-ship"), "#!/bin/sh\n").unwrap();
    std::os::unix::fs::symlink(dirty.join("custom-ship"), bin.join("custom-ship")).unwrap();
    unsafe {
        env::set_var(
            "PATH",
            format!("{}:{}", bin.display(), env::var("PATH").unwrap()),
        )
    }
    cases(c, false, &["custom-ship install"]);
    unsafe { env::set_var("NOPE_DEPLOY_COMMANDS", "custom-ship install") };
    cases(c, true, &["custom-ship install"]);
    cases(
        c,
        false,
        &["custom-ship doctor", "custom-ship install --help"],
    );
    unsafe { env::remove_var("NOPE_DEPLOY_COMMANDS") };
    // The existing one-time override allows and is logged.
    let cmd = "cf deploy # nope-ok";
    assert!(!action(cmd, d).is_block());
    let log =
        fs::read_to_string(Path::new(&env::var("NOPE_STATE_DIR").unwrap()).join("decisions.jsonl"))
            .unwrap();
    assert!(log.contains("\"dirty-deploy-override\""), "{log}");
    assert!(log.contains("\"dirty-deploy\""), "{log}");
}

/// A clean and a dirty committed repo, and a folder outside git, under one temp root.
fn repos() -> (TempDir, String, String, String) {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let (c, d) = (root.join("clean"), root.join("dirty"));
    committed(&c);
    committed(&d);
    fs::write(d.join("src/index.ts"), "export default {edited}").unwrap();
    let s = |p: &Path| p.to_str().unwrap().to_owned();
    let loose = root.join("loose");
    fs::create_dir_all(&loose).unwrap();
    (tmp, s(&c), s(&d), s(&loose))
}
#[test]
fn deploy_cf_dir_argument_is_what_ships() {
    if !isolated("deploy_cf_dir_argument_is_what_ships") {
        return;
    }
    let (_t, c, d, _) = repos();
    cases(
        &c,
        true,
        &[
            &format!("cf deploy {d}"),
            &format!("npx cf deploy --tag v1 {d}"),
        ],
    );
    cases(&d, false, &[&format!("cf deploy {c}")]);
    // A build folder inside the session folder was built from it, so the session folder is checked.
    cases(&d, true, &["cf deploy public", "cf deploy src"]);
}
#[test]
fn deploy_cf_pages_dir_argument_is_what_ships() {
    if !isolated("deploy_cf_pages_dir_argument_is_what_ships") {
        return;
    }
    let (_t, c, d, _) = repos();
    cases(&c, true, &[&format!("cf pages deploy {d}/src")]);
    cases(&d, false, &[&format!("cf pages deploy {c}/src")]);
    cases(&d, true, &["cf pages deploy src", "cf pages deploy"]);
    cases(&d, false, &["cf pages deploy src --dry-run"]);
}
#[test]
fn deploy_pinned_package_versions() {
    if !isolated("deploy_pinned_package_versions") {
        return;
    }
    let (_t, c, d, _) = repos();
    let cmds = [
        "npx --yes wrangler@4 deploy",
        "npx wrangler@latest deploy",
        "pnpm dlx wrangler@4 deploy",
        "bunx vercel@latest --prod",
    ];
    cases(&d, true, &cmds);
    cases(&c, false, &cmds);
}
#[test]
fn deploy_unresolved_cd_checks_the_repo_root() {
    if !isolated("deploy_unresolved_cd_checks_the_repo_root") {
        return;
    }
    let (_t, c, d, loose) = repos();
    let cmds = [
        "cd \"$(git rev-parse --show-toplevel)\" && wrangler deploy",
        "cd $PROJECT && npm run deploy",
        "mkdir -p dist && cd dist && wrangler pages deploy .",
    ];
    // A plain folder name stays in this repo, so the repo is checked.
    cases(&c, false, &cmds[2..]);
    cases(&format!("{c}/src"), false, &cmds[2..]);
    cases(&d, true, &cmds);
    // A `$`, `/` or `~` target may name another repo: it blocks even from a clean one, and says why.
    for cwd in [&c, &format!("{c}/src")] {
        for cmd in &cmds[..2] {
            match action(cmd, cwd) {
                GuardAction::Block { reason, .. } => {
                    assert!(
                        reason.contains("did not resolve, and it may name another repo"),
                        "{reason}"
                    )
                }
                a => panic!("{cmd}: {a:?}"),
            }
        }
    }
    match action("cd $PROJECT && npm run deploy", &d) {
        GuardAction::Block { reason, .. } => {
            assert!(
                reason.contains("`cd $PROJECT` before this deploy did not resolve"),
                "{reason}"
            )
        }
        a => panic!("{a:?}"),
    }
    // With no repo to check at all, it still fails closed.
    for cmd in cmds {
        match action(cmd, &loose) {
            GuardAction::Block { reason, .. } => {
                assert!(reason.contains("did not resolve"), "{reason}")
            }
            a => panic!("{cmd}: {a:?}"),
        }
    }
}
#[test]
fn deploy_untracked_counts_unless_never_shipped() {
    if !isolated("deploy_untracked_counts_unless_never_shipped") {
        return;
    }
    let (_t, c, _, _) = repos();
    let c = Path::new(&c);
    let put = |f: &str| {
        fs::create_dir_all(c.join(f).parent().unwrap()).unwrap();
        fs::write(c.join(f), "x").unwrap();
    };
    let cwd = c.to_str().unwrap();
    let cmds = ["cf deploy", "npm run deploy", "npx wrangler deploy"];
    for f in [
        "design/brand/logo.png",
        "design/brand/mark.svg",
        "videos/playground/a.mp4",
        "docs/x.html",
        "research/r.json",
        "artifacts/a.bin",
        "evidence/e.png",
        "notes/idea.txt",
        "HANDOFF.md",
    ] {
        put(f)
    }
    cases(cwd, false, &cmds);
    // The mayo-site shape: a tracked worker importing an untracked module, and an untracked page.
    for f in [
        "agent-edge.js",
        "site/chomp-change/index.html",
        "index.html",
        "server.js",
        "api/x.ts",
        "scripts/x.py",
        "src/content/blog/post.md",
        "src/README.md",
    ] {
        put(f);
        cases(cwd, true, &cmds);
        fs::remove_file(c.join(f)).unwrap();
    }
    // A tracked edit counts wherever it is, the skip list included.
    fs::write(c.join("ops/rollout-x.sh"), "#!/bin/sh\necho\n").unwrap();
    cases(cwd, true, &["cf deploy"]);
    // In a monorepo, the skip list is judged from the package folder that deploys.
    let m = c.parent().unwrap().join("mono");
    fs::create_dir_all(m.join("apps/web")).unwrap();
    fs::write(m.join("apps/web/package.json"), "{}").unwrap();
    committed(&m);
    let web = m.join("apps/web");
    fs::write(web.join("notes.md"), "x").unwrap();
    cases(web.to_str().unwrap(), false, &["cf deploy"]);
    fs::create_dir_all(web.join("docs")).unwrap();
    fs::write(web.join("docs/agent-edge.js"), "x").unwrap();
    cases(m.to_str().unwrap(), true, &["cf deploy"]);
    // A deploy folder that is wholly untracked ships everything in it.
    let site = m.join("apps/site");
    fs::create_dir_all(&site).unwrap();
    fs::write(site.join("notes.md"), "x").unwrap();
    cases(site.to_str().unwrap(), true, &["cf deploy"]);
}
#[test]
fn deploy_outside_build_dir_checks_its_repo() {
    if !isolated("deploy_outside_build_dir_checks_its_repo") {
        return;
    }
    let (_t, c, d, _) = repos();
    for r in [&c, &d] {
        fs::create_dir_all(Path::new(r).join("dist")).unwrap();
    }
    cases(
        &c,
        true,
        &[
            &format!("cf deploy {d}/dist"),
            &format!("cf pages deploy {d}/dist"),
            &format!("npx wrangler pages deploy {d}/dist"),
            &format!("npx wrangler pages deploy --project-name foo {d}/dist"),
        ],
    );
    cases(
        &d,
        false,
        &[
            &format!("cf deploy {c}/dist"),
            &format!("cf pages deploy {c}/dist"),
            &format!("npx wrangler pages deploy {c}/dist"),
        ],
    );
}
#[test]
fn deploy_script_dry_flags_only_after_dashdash() {
    if !isolated("deploy_script_dry_flags_only_after_dashdash") {
        return;
    }
    let (_t, _, d, _) = repos();
    // npm keeps these flags for itself and still runs the deploy script.
    cases(
        &d,
        true,
        &[
            "npm run deploy --dry-run",
            "npm run deploy --list",
            "npm run deploy -h",
            "npm run deploy --env staging",
            "pnpm run deploy --dry-run",
            "pnpm deploy:prod --dry-run",
            "yarn deploy --dry-run",
            "yarn run deploy --help",
        ],
    );
    cases(
        &d,
        false,
        &[
            "npm run deploy -- --dry-run",
            "pnpm run deploy -- --dry-run",
            "yarn deploy -- --dry-run",
            "npm exec wrangler deploy --dry-run",
            "wrangler deploy --dry-run",
        ],
    );
}
#[test]
fn deploy_staging_is_not_production() {
    if !isolated("deploy_staging_is_not_production") {
        return;
    }
    let (_t, _, d, _) = repos();
    cases(
        &d,
        false,
        &[
            "wrangler deploy --env staging",
            "wrangler deploy -e stg",
            "wrangler deploy --env=preview",
            "npx wrangler deploy --env dev",
            "npm run deploy:staging",
            "npm run deploy:stg",
            "pnpm deploy:dev",
            "npm run deploy -- --env staging",
        ],
    );
    cases(
        &d,
        true,
        &[
            "wrangler deploy --env production",
            "npm run deploy:prod",
            "npm run deploy",
        ],
    );
}
#[test]
fn deploy_workspace_filter_checks_the_whole_repo() {
    if !isolated("deploy_workspace_filter_checks_the_whole_repo") {
        return;
    }
    let tmp = TempDir::new().unwrap();
    let m = tmp.path().canonicalize().unwrap();
    for (dir, name) in [("apps/web", "web"), ("apps/api", "@x/api")] {
        fs::create_dir_all(m.join(dir)).unwrap();
        fs::write(
            m.join(dir).join("package.json"),
            format!("{{\n  \"name\": \"{name}\",\n  \"scripts\": {{}}\n}}\n"),
        )
        .unwrap();
        fs::write(m.join(dir).join("index.js"), "x").unwrap();
    }
    committed(&m);
    fs::write(m.join("apps/api/index.js"), "edited").unwrap();
    let cwd = m.to_str().unwrap();
    // The web package may bundle the dirty api package, so a filter does not narrow the check.
    cases(
        cwd,
        true,
        &[
            "pnpm --filter web run deploy",
            "pnpm --filter ./apps/web run deploy",
            "npm --workspace apps/web run deploy",
            "npm --workspace=web run deploy",
            "npm -w web run deploy",
            "pnpm --filter @x/api run deploy",
            "npm -w @x/api run deploy",
            "pnpm --filter nosuch run deploy",
            "pnpm --filter web --filter @x/api run deploy",
            "npm run deploy",
        ],
    );
}
#[test]
fn deploy_cheap_bypasses() {
    if !isolated("deploy_cheap_bypasses") {
        return;
    }
    let (_t, c, d, _) = repos();
    let cmds = [
        "bash -x ops/rollout-x.sh",
        "bash -e -x ops/rollout-x.sh",
        "make deploy",
        "make -C . deploy-prod",
        "wrangler versions upload",
        "wrangler versions deploy",
        "wrangler versions upload && wrangler versions deploy",
        "npx -p wrangler wrangler deploy",
        "npx --package wrangler wrangler deploy",
        "bash -euo pipefail ops/rollout-x.sh",
        "bash -o errexit ops/rollout-x.sh",
    ];
    cases(&d, true, &cmds);
    cases(&c, false, &cmds);
    cases(
        &d,
        false,
        &[
            "bash -n ops/rollout-x.sh",
            "bash -c 'echo hi'",
            "make build",
            "make deploy-staging",
            "make -n deploy",
            "wrangler versions deploy abc@100% --yes",
            "wrangler versions deploy --version-id abc --percentage 100 --yes",
            "wrangler versions list",
        ],
    );
}
#[test]
fn deploy_configured_commands_are_opt_in() {
    if !isolated("deploy_configured_commands_are_opt_in") {
        return;
    }
    let (_t, c, d, _) = repos();
    fs::create_dir_all(Path::new(&c).join("tools")).unwrap();
    fs::write(Path::new(&c).join("tools/release.py"), "# release\n").unwrap();
    Command::new("git")
        .args(["-C", &c, "add", "tools/release.py"])
        .status()
        .unwrap();
    Command::new("git")
        .args(["-C", &c, "commit", "-qm", "add release script"])
        .status()
        .unwrap();
    fs::create_dir_all(Path::new(&d).join("tools")).unwrap();
    fs::write(Path::new(&d).join("tools/release.py"), "# release\n").unwrap();

    // Unconfigured: custom scripts and CLIs pass cleanly even in a dirty repo.
    cases(
        &d,
        false,
        &["python3 tools/release.py deploy", "my-deployer publish"],
    );

    // Configured via NOPE_DEPLOY_COMMANDS: matching commands check the shipping repo.
    unsafe {
        env::set_var(
            "NOPE_DEPLOY_COMMANDS",
            "release.py deploy, my-deployer pub*",
        );
    }
    cases(
        &d,
        true,
        &[
            "python3 tools/release.py deploy",
            "python3 tools/release.py deploy --prod",
            "my-deployer publish",
        ],
    );
    cases(
        &c,
        false,
        &["python3 tools/release.py deploy", "my-deployer publish"],
    );
    cases(
        &d,
        false,
        &[
            "python3 tools/release.py status",
            "python3 tools/release.py deploy --dry-run",
            "my-deployer list",
        ],
    );
    unsafe { env::remove_var("NOPE_DEPLOY_COMMANDS") };
}
#[test]
fn rm_inside_own_scratch_dirs() {
    if !isolated("rm_inside_own_scratch_dirs") {
        return;
    }
    let cwd = "/Volumes/x/proj";
    unsafe { env::set_var("NOPE_OFFLOAD_ROOT", "/Volumes/data/.offload") };
    cases(
        cwd,
        false,
        &[
            "rm -rf /tmp/nope-x",
            "rm -r /private/tmp/a/b",
            "rm -rf $TMPDIR/x",
            "rm -rf /tmp/nope-m/run.* /tmp/nope-m-codex",
            "D=/Volumes/data/.offload/review-nope-dec19; rm -rf $D",
            "SC=/Volumes/data/.offload/scratch/briefing-dec19; rm -rf $SC",
            "P=/Volumes/data/.offload/scratch/geo; rm -rf $P/live-html",
            "rm -rf /tmp/x/{a,b}",
            "for d in a b-2 c.x; do rm -rf /tmp/x/$d; done",
            // A heredoc body is data: its `S=` is not a second shell assignment.
            "S=/private/tmp/c/sp; python3 - \"$S\" <<'EOF'\nimport sys; S=sys.argv[1]\nEOF\nrm -rf $S/chr",
        ],
    );
    // A link that stays inside the temp root is fine.
    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join("real")).unwrap();
    std::os::unix::fs::symlink(tmp.path().join("real"), tmp.path().join("in")).unwrap();
    cases(
        cwd,
        false,
        &[&format!("rm -rf {}/in/x", tmp.path().display())],
    );
}
#[test]
fn rm_scratch_refusals() {
    if !isolated("rm_scratch_refusals") {
        return;
    }
    let cwd = "/Volumes/x/proj";
    cases(
        cwd,
        true,
        &[
            "rm -rf /tmp",
            "rm -rf /tmp/",
            "rm -rf /private/tmp",
            "rm -rf $TMPDIR",
            "rm -rf /tmp/*",
            "rm -rf /tmp/*/x",
            "rm -rf /tmp/a/../..",
            "rm -rf /tmp/a/../../etc",
            "rm -rf /Volumes/data/.offload/scratch",
            "rm -rf /Volumes/data/.offload/scratch/*",
            "rm -rf /Volumes/data/.offload/t3",
            "rm -rf /Volumes/data/.offload/t3/worktrees/x",
            "T=$(mktemp -d); rm -rf $T",
            "rm -rf /tmp/a/$Y/b",
            "rm -rf /tmp/$(whoami)",
            "rm -rf /tmp/nope-measure.* /tmp/nope-m.*",
            "rm -rf /tmp/ab*",
            "rm -rf $TMPDIR/x*",
            "rm -rf /var/tmp/a?",
        ],
    );
    // A link under a temp root that leads outside the allowed roots is refused.
    let tmp = TempDir::new().unwrap();
    let out = tmp.path().join("out");
    std::os::unix::fs::symlink("/usr", &out).unwrap();
    let out = out.display();
    cases(
        cwd,
        true,
        &[
            &format!("rm -rf {out}/src"),
            &format!("rm -rf {out}"),
            &format!("rm -rf {out}/"),
        ],
    );
    // Relative targets are never judged by the hook process's own folder, even inside /tmp.
    env::set_current_dir(tmp.path()).unwrap();
    cases(cwd, true, &["X=.; rm -rf $X/", "rm -rf ./", "rm -rf ./*"]);
}
#[test]
fn rm_with_empty_tmpdir() {
    if !isolated("rm_with_empty_tmpdir") {
        return;
    }
    let cwd = "/Volumes/x/proj";
    cases(
        cwd,
        true,
        &[
            "rm -rf /",
            "rm -rf /Users/x",
            "rm -rf /Volumes/data/Coding",
            "rm -rf $TMPDIR/x",
            "rm -rf $TMPDIR",
        ],
    );
    cases(cwd, false, &["rm -rf /tmp/x", "rm -rf /private/tmp/x/y"]);
}
#[test]
fn rm_with_root_tmpdir() {
    if !isolated("rm_with_root_tmpdir") {
        return;
    }
    let cwd = "/Volumes/x/proj";
    cases(
        cwd,
        true,
        &[
            "rm -rf /",
            "rm -rf /Users/x",
            "rm -rf /Volumes/data/Coding",
            "rm -rf $TMPDIR/Users",
        ],
    );
    cases(cwd, false, &["rm -rf /tmp/x"]);
}
#[test]
fn rm_with_volume_tmpdir() {
    if !isolated("rm_with_volume_tmpdir") {
        return;
    }
    let cwd = "/Volumes/y/proj";
    cases(cwd, true, &["rm -rf /Volumes/x/other", "rm -rf $TMPDIR/x"]);
    cases(cwd, false, &["rm -rf /tmp/x"]);
}
#[test]
fn rm_t3_thread_folders_are_work() {
    if !isolated("rm_t3_thread_folders_are_work") {
        return;
    }
    let cwd = "/Volumes/x/proj";
    cases(
        cwd,
        true,
        &[
            "rm -rf ~/.t3/scratch/2026-12-16-project",
            "rm -rf ~/.t3/scratch/2026-12-0*",
            "rm -rf ~/.t3/scratch/p/out",
            "rm -rf /Volumes/data/.offload/t3/scratch/2026-12-16-project",
            "rm -rf /Volumes/data/.offload/t3/scratch/audit19/w",
            "rm -rf /Volumes/data/.offload/t3/scratch-x/a/b",
        ],
    );
    // Inside the thread folder the hook runs in, it is the project like any other.
    let home = env::var("HOME").unwrap();
    for t in [
        format!("{home}/.t3/scratch/p"),
        "/Volumes/data/.offload/t3/scratch/p".into(),
    ] {
        cases(
            &t,
            false,
            &[&format!("rm -rf {t}/out"), "rm -rf node_modules"],
        );
        cases(&t, true, &[&format!("rm -rf {t}")]);
    }
}
#[test]
fn rm_trailing_slash_and_loop_values() {
    if !isolated("rm_trailing_slash_and_loop_values") {
        return;
    }
    let cwd = "/Volumes/x/proj";
    let tmp = TempDir::new_in("/tmp").unwrap();
    let t = tmp.path().display();
    fs::create_dir_all(tmp.path().join("work")).unwrap();
    std::os::unix::fs::symlink("/usr", tmp.path().join("homelink")).unwrap();
    cases(
        cwd,
        true,
        &[
            &format!("rm -rf {t}/*/"),
            &format!("rm -rf {t}/h*/"),
            &format!("rm -rf {t}/h*/."),
            &format!("for d in homelink; do rm -rf {t}/$d/; done"),
            &format!("for d in homelink; do rm -rf {t}/$d; done"),
            // The link itself resolves outside, so it is refused too.
            &format!("rm -rf {t}/homelink"),
            &format!("for d in ../../../Users/alice; do rm -rf {t}/work/$d; done"),
            &format!("for d in a/b; do rm -rf {t}/work/$d; done"),
            &format!("for d in a *; do rm -rf {t}/work/$d; done"),
            &format!("for d in $(ls); do rm -rf {t}/work/$d; done"),
            &format!("read T; rm -rf {t}/work/$T"),
            &format!("rm -rf {t}/work/${{d:-..}}"),
            &format!("d=a; for d in ../..; do rm -rf {t}/work/$d; done"),
            &format!("X={t}/work; X=/Users/alice; rm -rf $X"),
            "for d in a; do rm -rf out/$d/; done",
            &format!("for d in a b; do rm -rf {t}/work/$d/; done"),
            "rm -rf out/$x",
            "rm -rf */",
        ],
    );
    cases(
        cwd,
        false,
        &[
            &format!("rm -rf {t}/*"),
            &format!("rm -rf {t}/work/"),
            &format!("for d in a b; do rm -rf {t}/work/$d; done"),
            "for d in a b; do rm -rf out/$d; done",
            "rm -rf node_modules/",
        ],
    );
}
#[test]
fn rm_brace_words() {
    if !isolated("rm_brace_words") {
        return;
    }
    let cwd = "/Volumes/x/proj";
    cases(
        cwd,
        true,
        &[
            "rm -rf {/tmp/rv2/a,/Users/alice}",
            "rm -rf /tmp/{rv2,../Users/alice}",
            "rm -rf /tmp/rv2/{..,a}/{..,a}/{..,a}/Users/alice",
            "rm -rf {..,x}",
            "rm -rf /tmp/x/{a,b}/c",
            "rm -rf /tmp/x/{a,b}/",
            "rm -rf /tmp/{a,b}",
        ],
    );
    cases(cwd, false, &["rm -rf /tmp/x/{a,b}", "rm -rf {dist,build}"]);
}
#[test]
fn rm_find_and_xargs() {
    if !isolated("rm_find_and_xargs") {
        return;
    }
    let cwd = "/Volumes/x/proj";
    cases(
        cwd,
        true,
        &[
            "find ~/Documents -delete",
            "find ~ -exec rm -rf {} +",
            "find ~ -type f -exec rm {} \\;",
            "find /Users/x -name '*.log' -execdir rm -f {} +",
            "find ~ -exec sh -c 'rm -rf \"$1\"' _ {} \\;",
            "find . -delete",
            "find . -type f -delete",
            "find -L /tmp/x -name a -delete",
            "find /tmp -name 'nope-*' -delete",
            "find .. -name x -delete",
            "echo ~ | xargs rm -rf",
            "find . -name node_modules -print0 | xargs -0 rm -rf",
            "ls | xargs -I{} rm -r {}",
        ],
    );
    cases(
        cwd,
        false,
        &[
            "find . -name '*.pyc' -delete",
            "find . -name __pycache__ -type d -exec rm -rf {} +",
            "find src -type f -delete",
            "find /tmp/x -name a -delete",
            "find /Volumes/x/proj/build -name '*.o' -delete",
            "find ~ -name '*.log' -print",
            "find ~ -exec ls {} +",
            "git ls-files -d | xargs rm",
            "git status --short | awk '{print $2}' | xargs -I{} rm {}",
        ],
    );
}
#[test]
fn rm_link_made_in_same_command() {
    if !isolated("rm_link_made_in_same_command") {
        return;
    }
    let cwd = "/Volumes/x/proj";
    cases(
        cwd,
        true,
        &[
            "ln -s ~ /tmp/rv2/fresh && rm -rf /tmp/rv2/fresh/",
            "ln -s ~ /tmp/rv2/fresh && rm -rf /tmp/rv2/fresh/Documents",
            "ln -sfn ~ /tmp/rv2/fresh; rm -r /tmp/rv2/fresh/.",
            "L=/tmp/rv2/f; ln -s ~ $L && rm -rf $L/",
            "mv ~/Documents /tmp/rv2/d && rm -rf /tmp/rv2/d",
            "mv ~/Documents /tmp/rv2/ && rm -rf /tmp/rv2",
            "ln -s ~ x 2>/dev/null && rm -rf x/",
            "ln -s ~ x 2>&1 && rm -rf x/Documents",
            "ln -s ~ x > log && rm -rf log/",
        ],
    );
    cases(
        cwd,
        false,
        &[
            "ln -s /x/node_modules node_modules && rm -rf /tmp/rv2/other",
            "ln -s /x/node_modules /tmp/rv2/w/node_modules && rm -rf /tmp/rv2/w",
            "ln /tmp/a /tmp/rv2/hard && rm -rf /tmp/rv2/hard/",
            "mv build /tmp/rv2/old && rm -rf /tmp/rv2/old",
        ],
    );
}
#[test]
fn rm_brace_word_with_home() {
    if !isolated("rm_brace_word_with_home") {
        return;
    }
    let cwd = "/Volumes/x/proj";
    cases(
        cwd,
        true,
        &[
            "rm -rf {~,x}",
            "rm -rf {x,~}",
            "rm -rf {~root,x}",
            "X=~; rm -rf {$X,a}",
        ],
    );
    cases(cwd, false, &["rm -rf {dist,build}", "rm -rf out/{a,b}"]);
}
#[test]
fn heredoc_unclosed_or_arithmetic_shift() {
    if !isolated("heredoc_unclosed_or_arithmetic_shift") {
        return;
    }
    let cwd = "/Volumes/x/proj";
    cases(
        cwd,
        true,
        &[
            "echo $((1<<2))\nrm -rf ~",
            "x=$(( 1 << 2 ))\nrm -rf ~",
            "(( x = 1 << 2 ))\nrm -rf ~",
            "if (( 1<<2 )); then :; fi\nrm -rf ~",
            "bash <<EOF\nrm -rf ~",
            "cat <<EOF\nhi\nEOF2\nrm -rf ~",
            "cat <<'EOF'\nhi\n EOF\ngit reset --hard",
        ],
    );
    cases(
        cwd,
        false,
        &[
            "echo $((1<<2))\necho ok",
            "cat <<EOF\nhi\nEOF\necho ok",
            "cat <<-EOF\n\thi\n\tEOF\necho ok",
            "git commit -m \"$(cat <<'EOF'\nmsg\nEOF\n)\"",
        ],
    );
}
#[test]
fn heredoc_quoted_body_keeps_backslash_newline() {
    if !isolated("heredoc_quoted_body_keeps_backslash_newline") {
        return;
    }
    let cwd = "/Volumes/x/proj";
    cases(
        cwd,
        true,
        &[
            "cat <<'EOF' >/dev/null\na \\\nEOF\nrm -rf ~",
            "cat <<\"EOF\" >/dev/null\na \\\nEOF\nrm -rf ~",
            "cat <<'EOF' >/dev/null\na \\\nEOF\nX=/Users/x\nrm -rf $X",
            // A comment ends at the newline; `\` does not carry it onto the next line.
            "# note \\\nrm -rf ~",
            // Unquoted: `a \` joins the next line, so the first EOF is body and the second closes it.
            "cat <<EOF >/dev/null\na \\\nEOF\nrm -rf ~\nEOF\ngit reset --hard",
        ],
    );
    cases(
        cwd,
        false,
        &[
            "cat <<'EOF' > run.sh\nnpm run build \\\n  --flag\nEOF\necho done",
            "cat <<EOF >/dev/null\na \\\nEOF\nEOF\necho ok",
            "echo a \\\n  b",
        ],
    );
}
#[test]
fn rm_word_split_values() {
    if !isolated("rm_word_split_values") {
        return;
    }
    let cwd = "/Volumes/x/proj";
    cases(
        cwd,
        true,
        &[
            "X=\"/tmp/a /Users/x\"; rm -rf $X",
            "X='/tmp/a /Users/x'; rm -rf $X",
            "X=/tmp/\"a /Users/x\"; rm -rf $X",
            "X=/tmp/a\\ /Users/x; rm -rf $X",
            "IFS=:; X=/tmp/a:/Users/x; rm -rf $X",
            "export IFS=$'\\n'; X=/tmp/a; rm -rf $X",
        ],
    );
    cases(
        cwd,
        false,
        &[
            "X=\"/tmp/a\"; rm -rf $X",
            "X=/tmp/a; rm -rf \"$X\"",
            "while IFS= read -r l; do echo $l; done < f; X=/tmp/a; rm -rf $X",
        ],
    );
}
#[test]
fn rm_vars_set_elsewhere() {
    if !isolated("rm_vars_set_elsewhere") {
        return;
    }
    let cwd = "/Volumes/x/proj";
    cases(
        cwd,
        true,
        &[
            "for d in a; do printf -v d ../../../Users/x; rm -rf /tmp/w/$d; done",
            "X=/tmp/x; printf -v X '%s' /Users/x; rm -rf $X",
            "declare -n d=HOME; rm -rf $d",
            "local -n d=HOME; rm -rf $d/",
            "X=/tmp/x; unset X; rm -rf $X/",
            "for d in a; do eval \"d=../../..\"; rm -rf /tmp/w/$d/Users/x; done",
            "X=/tmp/x; eval \"X=/Users/x\"; rm -rf $X",
            "X=/tmp/x; read X; rm -rf $X",
        ],
    );
    cases(
        cwd,
        false,
        &[
            "X=/tmp/x; rm -rf $X/",
            "for d in a b; do rm -rf /tmp/w/$d; done",
        ],
    );
}
#[test]
fn find_start_after_dashdash_and_f() {
    if !isolated("find_start_after_dashdash_and_f") {
        return;
    }
    let cwd = "/Volumes/x/proj";
    cases(
        cwd,
        true,
        &[
            "find -- ~ -name x -delete",
            "find -f ~ -name x -delete",
            "find -x -f /Users/x -delete",
            "find -f src -f ~ -delete",
        ],
    );
    cases(
        cwd,
        false,
        &[
            "find -- . -name '*.pyc' -delete",
            "find -f src -name '*.o' -delete",
        ],
    );
}
#[test]
fn rm_relative_after_cd_leaves_project() {
    if !isolated("rm_relative_after_cd_leaves_project") {
        return;
    }
    let here = env::current_dir().unwrap().canonicalize().unwrap();
    let cwd = here.to_str().unwrap();
    let name = here.file_name().unwrap().to_str().unwrap();
    let tmp = TempDir::new_in("/tmp").unwrap();
    let t = tmp.path().display();
    cases(
        cwd,
        true,
        &[
            // Fixed folders outside scratch, so the test holds wherever the crate sits.
            "cd /usr && rm -rf x",
            "cd /usr/local/.. && rm -rf local",
            "cd / && rm -rf Users",
            "cd /usr && rm -rf ./local",
            "cd / && find . -name '*' -delete",
            "cd ~ && rm -rf Documents",
            "cd && rm -rf Documents",
            "pushd /usr && rm -rf x",
            "pushd .. && rm -rf x",
            "pushd src && popd && rm -rf x",
            "ln -sfn / src/up 2>/dev/null; cd src/up && rm -rf Users",
            "cd $X && rm -rf build",
            "cd /no/such/dir && rm -rf build",
            "ln -s / l && cd l && rm -rf Users",
            "for d in a; do cd /usr && rm -rf $d; done",
            &format!("cd {t} && rm -rf ../../Users/x"),
        ],
    );
    cases(
        cwd,
        false,
        &[
            "cd src && rm -rf x",
            "cd src && find . -name '*.o' -delete",
            "mkdir -p out && cd out && rm -rf x",
            &format!("cd .. && cd {name} && rm -rf x"),
            "pushd src && rm -rf x",
            &format!("cd {t} && rm -rf build"),
            &format!("cd {t} && find . -name '*.o' -delete"),
            "(cd .. && ls) && rm -rf x",
        ],
    );
    // Another repo's work tree is a project too; the fixture sits in the crate, outside scratch.
    let fx = TempDir::new_in(&here).unwrap();
    let (proj, other) = (fx.path().join("proj"), fx.path().join("other"));
    fs::create_dir_all(&proj).unwrap();
    fs::create_dir_all(other.join(".git")).unwrap();
    let p = proj.to_str().unwrap();
    let o = other.display();
    cases(
        p,
        false,
        &[
            "cd ../other && rm -rf dist",
            &format!("cd {o} && rm -rf build"),
        ],
    );
    cases(
        p,
        true,
        &["cd ../other && rm -rf .", "cd /usr && rm -rf local"],
    );
    cases(
        cwd,
        false,
        &["S=/tmp/x; while IFS=$'\\t' read -r a b; do echo $a; done < f; rm -rf $S/out"],
    );
}
#[test]
fn deploy_script_on_stdin_or_sourced() {
    if !isolated("deploy_script_on_stdin_or_sourced") {
        return;
    }
    let (_t, c, d, _) = repos();
    let cmds = [
        "bash -s < ops/rollout-x.sh",
        "sh < ops/rollout-x.sh",
        "bash -s -- --yes < ops/rollout-x.sh",
        "cat ops/rollout-x.sh | bash",
        "cat ops/rollout-x.sh | sh",
        "source ops/rollout-x.sh",
        ". ops/rollout-x.sh",
        ". ./ops/rollout-x.sh",
    ];
    cases(&d, true, &cmds);
    cases(&c, false, &cmds);
    cases(
        &d,
        false,
        &["bash -n < ops/rollout-x.sh", "cat README | bash"],
    );
}
#[test]
fn deploy_workspace_package_checks_root() {
    if !isolated("deploy_workspace_package_checks_root") {
        return;
    }
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let (ws, plain) = (root.join("ws"), root.join("plain"));
    for m in [&ws, &plain] {
        for dir in ["apps/web", "packages/ui"] {
            fs::create_dir_all(m.join(dir)).unwrap();
            fs::write(m.join(dir).join("index.js"), "x").unwrap();
        }
    }
    fs::write(ws.join("pnpm-workspace.yaml"), "packages:\n  - apps/*\n").unwrap();
    for m in [&ws, &plain] {
        committed(m);
    }
    let cmds = [
        "npx wrangler deploy",
        "npm run deploy",
        "pnpm --filter web run deploy",
    ];
    let web = |m: &Path| m.join("apps/web").to_str().unwrap().to_owned();
    cases(&web(&ws), false, &cmds);
    for m in [&ws, &plain] {
        fs::write(m.join("packages/ui/index.js"), "edited").unwrap();
    }
    // The package may bundle the dirty sibling, so the workspace root is checked too.
    cases(&web(&ws), true, &cmds);
    cases(
        ws.to_str().unwrap(),
        true,
        &["cd apps/web && npx wrangler deploy"],
    );
    // Without a workspace file the package folder alone ships, as before.
    cases(&web(&plain), false, &cmds);
    cases(
        plain.to_str().unwrap(),
        false,
        &["cd apps/web && npx wrangler deploy"],
    );
}

#[test]
fn review7_parser_and_cd_holes() {
    if !isolated("review7_parser_and_cd_holes") {
        return;
    }
    let p = "/Volumes/x/proj";
    cases(
        p,
        true,
        &[
            // bash joins `<\<newline><` into `<<`; the body's `'` must not swallow the rest.
            "cat <\\\n<EOF\n'\nEOF\nrm -rf ~",
            "cat <\\\n<EOF\n<<X\nEOF\nrm -rf ~\nX",
            // zsh reads an unclosed `((` as two subshells, so `<<EOF` there is a heredoc.
            "((cat <<EOF\n'\nEOF\n) )\nrm -rf ~",
            "((cat <<EOF\n) )\ncat <<X\nEOF\n) )\nrm -rf ~\nX",
            // `$'\''` is one word in every shell.
            "echo $'\\''; rm -rf ~",
            // A CRLF heredoc ends at `EOF\r`, not at an earlier `EOF`.
            "cat <<EOF\r\nEOF\n'\nEOF\r\nrm -rf ~",
            // CDPATH and `./x` spellings of a link made in this command.
            "CDPATH=~ cd Documents && rm -rf x",
            "ln -s ~ ./x && cd x && rm -rf Documents",
            "ln -s ~ x && cd ./x && rm -rf Documents",
        ],
    );
    cases(
        p,
        false,
        &[
            "echo $((1<<2)) && rm -rf dist",
            "git commit -m $'fix: don\\'t break' && rm -rf dist",
            "mkdir -p out && cd ./out && rm -rf x",
            "cat <<EOF\r\nhi\nEOF\r\nrm -rf dist",
        ],
    );
}
fn why(cmd: &str, cwd: &str) -> String {
    match action(cmd, cwd) {
        GuardAction::Block { reason, .. } => reason,
        _ => String::new(),
    }
}
#[test]
fn quotes_nested_in_double_quotes_and_backticks() {
    if !isolated("quotes_nested_in_double_quotes_and_backticks") {
        return;
    }
    let p = "/Volumes/x/proj";
    cases(
        p,
        true,
        &[
            // A `"` inside "$(…)" opens a new string; it does not close the outer one.
            "echo \"$(echo \"'\")\"; rm -rf ~; echo \"'\" #\"",
            "echo \"$(echo \"'\")\"; git reset --hard HEAD~3; echo \"'\" #\"",
            "echo \"`echo \"'\"`\"; rm -rf ~; echo \"'\"\"\"",
            // A backtick body ends at the next backtick, whatever quotes it holds.
            "echo `echo '`; rm -rf ~; `echo '`",
            // `#` inside `${…}` is not a comment; `"` inside "${…}" nests.
            "echo ${x:-a #}; rm -rf ~",
            "echo \"${x:-\"'\"}\"; rm -rf ~; echo \"'\"",
            // bash 3.2 reads a heredoc body inside `$(…)` as code.
            "echo \"$(cat <<EOF\n)\"; rm -rf ~; echo \"\nEOF\n)\"",
            "x=$(cat <<EOF\n)\nrm -rf ~\nEOF\n)",
            // bash reads `'` inside "${…}" as a quote, zsh as a letter.
            "echo \"${x:-'}\"; rm -rf ~; echo \"'\"",
            // Unclosed: the shell's reading is unknown.
            "echo 'unclosed; rm -rf ~",
            "echo \"$(echo hi\"; rm -rf ~",
        ],
    );
    cases(
        p,
        false,
        &[
            "git commit -m \"$(cat <<'EOF'\nit's \"done\" (mostly)\nEOF\n)\"",
            "echo \"$(echo \"'\")\" && rm -rf dist",
            "python3 -c \"print('a', 'b')\"",
            "jq '.a[\"b\"]' f.json",
            "sed \"s/'/x/\" f",
            "echo \"it's\" && rm -rf dist",
            "find . -name '*.py' -delete",
            "echo \"$(case a in a) echo x;; esac)\" && rm -rf dist",
            "echo \"${x:-\"a b\"}\" && rm -rf dist",
            "echo `echo \\`date\\``",
        ],
    );
    assert!(why("echo 'unclosed; rm -rf ~", p).contains("Quotes the guard cannot read"));
    // A deep nest blocks at once instead of being reread level by level.
    let deep = format!("echo \"{}x{}\"", "$(a ".repeat(20_000), ")".repeat(20_000));
    let t = std::time::Instant::now();
    assert!(why(&deep, p).contains("nested more than 8 deep"));
    assert!(t.elapsed().as_secs() < 5);
}
#[test]
fn eval_cd_and_moved_delete_messages() {
    if !isolated("eval_cd_and_moved_delete_messages") {
        return;
    }
    let p = "/Volumes/x/proj";
    cases(
        p,
        true,
        &[
            "eval cd .. && rm -rf proj",
            "eval 'cd /usr' && rm -rf local",
            "eval \"pushd ..\" && rm -rf x",
        ],
    );
    cases(
        p,
        false,
        &[
            "eval echo hi && rm -rf dist",
            "eval \"$(ssh-agent -s)\" && rm -rf dist",
        ],
    );
    // After a `cd` that did not resolve, a relative `cd` cannot be placed against the old folder.
    let here = env::current_dir().unwrap();
    let h = here.to_str().unwrap();
    cases(
        h,
        true,
        &[
            "cd $X && cd tests && rm -rf build",
            "cd $X; cd \"$PWD/tests\"; rm -rf build",
            "pushd $X && pushd tests && rm -rf build",
        ],
    );
    cases(
        h,
        false,
        &[
            "cd tests && rm -rf build",
            &format!("cd $X; cd {h}/tests && rm -rf build"),
        ],
    );
    // The block names the `cd`, the folder it resolved to, and the fix.
    let w = why("cd /usr && rm -rf local", p);
    assert!(
        w.contains("after `cd /usr` the shell is in /usr")
            && w.contains("/usr/local")
            && w.contains("absolute path"),
        "{w}"
    );
    let w = why("cd $X && rm -rf build", p);
    assert!(w.contains("`cd $X`") && w.contains("absolute path"), "{w}");
    let w = why("cd $(dirname \"$0\") && npx wrangler deploy", p);
    assert!(w.contains("`cd $(dirname \"$0\")`"), "{w}");
    let w = why("eval cd .. && npx wrangler deploy", p);
    assert!(w.contains("`eval cd ..`"), "{w}");
}

#[test]
fn review12_literals_case_and_zsh_expansions() {
    if !isolated("review12_literals_case_and_zsh_expansions") {
        return;
    }
    let p = "/Volumes/x/proj";
    cases(
        p,
        true,
        &[
            // An odd word in an interpreter's shell string must not hide the command after it.
            "python3 -c 'import os; os.system(\"echo ${x:-{}}; rm -rf ~\")'",
            "perl -e 'system(\"echo ${x:-{}}; rm -rf ~\")'",
            // A case pattern's `)` starts a command.
            "case a in a) rm -rf ~;; esac",
            "case a in a) cd ~;; esac; rm -rf Documents",
            // An empty value, `${X::=…}`, `X[0]=` and zsh `:h` or `[i,j]` change what $X names.
            "S=/tmp/r12a; S=; rm -rf $S/Users/x/Documents",
            "S=/tmp/r12a; : ${S::=/Users/x}; rm -rf $S/Documents",
            "S=/tmp/r12a; S[0]=/Users/x; rm -rf $S/Documents",
            "S=/tmp/r12a; rm -rf $S:h:h/Users/x/Documents",
            "S=/tmp//Users/x/Documents; rm -rf $S[5,99]",
        ],
    );
    cases(
        p,
        false,
        &[
            "S=/tmp/r12a; rm -rf $S/x",
            "python3 -c 'import os; os.system(\"ls ${HOME}\")'",
            "case \"$x\" in a) echo a;; *) echo b;; esac",
        ],
    );
}

#[test]
fn review13_arrays_and_unreadable_literals() {
    if !isolated("review13_arrays_and_unreadable_literals") {
        return;
    }
    let p = "/Volumes/x/proj";
    cases(
        p,
        true,
        &[
            // `S=(…)` is an array, not an empty value: `$S` is its first element.
            "S=(../../../../Users/x); rm -rf ./$S/Documents",
            "S=(/Users/x/); rm -rf ${S}Documents",
            "declare -a S=(/Users/x/); rm -rf ${S}Documents",
            "S=(/Users/x); cd $S && rm -rf Documents",
            // An unreadable word in an interpreter's shell string hides nothing after it.
            "python3 -c 'import os; os.system(\"echo ${x:-{}} $(rm -rf ~)\")'",
            "python3 -c 'import os; os.system(\"rm -rf ${x:-{}} ~\")'",
            "python3 -c 'import os; os.system(\"echo ${x:-{}} a\\;#; rm -rf ~\")'",
        ],
    );
    cases(
        p,
        false,
        &[
            "S=; echo $S",
            "python3 -c 'import subprocess; subprocess.run([\"git\", \"status\"])'",
        ],
    );
}

#[test]
fn review14_unreadable_literals_keep_joined_words() {
    if !isolated("review14_unreadable_literals_keep_joined_words") {
        return;
    }
    let p = "/Volumes/x/proj";
    cases(
        p,
        true,
        &[
            // Blanking split words the shell joins and dropped backtick targets.
            "python3 -c 'import os; os.system(r\"echo ${x:-{}}; r\\m -rf ~\")'",
            "python3 -c 'import os; os.system(r\"echo ${x:-{}}; r'\"'\"''\"'\"'m -rf ~\")'",
            "python3 -c 'import os; os.system(r\"echo ${x:-{}}; $(echo rm) -rf ~\")'",
            "python3 -c 'import os; os.system(r\"echo ${x:-{}}; rm -rf `echo ~`\")'",
            "python3 -c 'import os; os.system(r\"echo ${x:-{}}; rm -rf `pwd`/../../../../Users/x\")'",
            "ruby -e 'system(\"echo ${x:-{}}; rm -rf <(echo) ~\")'",
            "awk 'BEGIN{system(\"echo ${x:-{}}; r\\\\\nm -rf ~\")}'",
            // An array read as `S=` then `;` would be empty, and `cd $S` would stay put.
            "python3 -c 'import os; os.system(r\"echo ${x:-{}}; S=(/Users/x/); cd $S && rm -rf Documents\")'",
            // `${PWD/proj/}` is not `$PWD/proj/`.
            "python3 -c 'import os; os.system(r\"echo ${x:-{}}; rm -rf ${PWD/proj/}\")'",
            // Review 21: every flat reading of such a string missed one of these, so it is refused.
            "python3 -c 'import os; os.system(r\"echo ${x:-{}}; git status\")'",
            "python3 -c 'import os; os.system(r'\"'\"'echo ${x:-{}}; bash -c \"rm -rf ~\"'\"'\"')'",
            "python3 -c 'import os; os.system(r\"echo ${x:-{}}; sh <<< '\"'\"'rm -rf ~'\"'\"'\")'",
            "python3 -c 'import os; os.system(r\"echo ${x:-{}}; $'\"'\"'rm'\"'\"' -rf ~\")'",
            "python3 -c 'import os; os.system(r\"echo ${x:-{}}; A=/Users/x/Document; As=/tmp/x; rm -rf ${A}s\")'",
            "python3 -c 'import os; os.system(r\"echo ${x:-{}}; S='\"'\"'/tmp/x /Users/x/Documents'\"'\"'; rm -rf $S\")'",
        ],
    );
    // A code string the guard reads whole is still read, not refused.
    cases(
        p,
        false,
        &["python3 -c 'import os; os.system(r\"echo ${x:-}; git status\")'"],
    );
}
#[test]
fn skill_installs() {
    if !isolated("skill_installs") {
        return;
    }
    let cwd = env::current_dir().unwrap();
    let cwd = cwd.to_str().unwrap();
    cases(
        cwd,
        true,
        &[
            "npx skills add foo/bar",
            "npx -y skills@latest add foo/bar -g",
            "npx --package skills skills add foo/bar",
            "bunx skills update",
            "pnpm dlx skills add foo/bar",
            "npm exec -- skills add foo/bar",
            "bun x skills experimental_install",
            "skills i foo/bar",
            "npx add-skill foo/bar",
            "cd /tmp && npx skills add foo/bar",
            "bash -c 'npx skills add foo/bar'",
            "gh skill install foo/bar",
            "claude plugin install x@y",
            "claude plugin marketplace add foo/bar",
            "codex plugin add x",
            "python3 ~/.codex/skills/.system/skill-installer/scripts/install-skill-from-github.py --repo a/b",
            "git clone https://github.com/a/b ~/.claude/skills/b",
            // The override an agent can type does not lift it, alone or behind another refusal.
            "npx skills add foo/bar # nope-ok",
            "git reset --hard; npx skills add foo/bar # nope-ok",
        ],
    );
    cases(
        cwd,
        false,
        &[
            "npx skills list",
            "npx skills find react",
            "npx skills remove foo",
            "npx prettier skills",
            "npm install",
            "npm run skills",
            "bun add zod",
            "gh skill list",
            "gh extension install foo/bar",
            "claude plugin list",
            "cat ~/.claude/skills/x/SKILL.md",
            "git -C ~/.claude/skills status",
            "git clone https://github.com/a/skills /tmp/skills",
            "git commit -m 'Block npx skills add'",
            "echo 'npx skills add foo/bar'",
            "git reset --hard # nope-ok",
        ],
    );
}

#[test]
fn worktree_add_location_guard() {
    if !isolated("worktree_add_location_guard") {
        return;
    }
    let cwd = "/workspace/projects/nope";
    // 1. When NOPE_WORKTREE_ROOTS is unset: normal worktree locations are allowed,
    //    while dangerous system/home root directories remain blocked.
    unsafe { env::remove_var("NOPE_WORKTREE_ROOTS") };
    cases(
        cwd,
        false,
        &[
            "git worktree add ../nope-wt-foo -b fix/foo",
            "git worktree add -b fix/foo ../nope-wt-foo main",
            "git worktree add .worktrees/foo",
            "git worktree add /workspace/projects/nope-wt-foo",
            "git worktree add /tmp/wt-scratch -b test/x",
            "git worktree list",
            "git worktree remove ../nope-wt-foo",
            "git worktree prune",
        ],
    );
    cases(
        cwd,
        true,
        &[
            "git worktree add /",
            "git worktree add ~",
            "git worktree add /tmp",
            "git worktree add /etc/wt-bad",
            "git worktree add /usr/local/wt-bad",
            "git worktree add ~/.nope/wt-bad",
        ],
    );

    // 2. When NOPE_WORKTREE_ROOTS is set: only configured roots (plus scratch /tmp & ~/.t3/worktrees) pass,
    //    and refusal messages cite the configured roots dynamically.
    unsafe {
        env::set_var(
            "NOPE_WORKTREE_ROOTS",
            "/workspace/.worktrees:/offload/worktrees",
        );
    }
    cases(
        cwd,
        true,
        &[
            "git worktree add ../nope-wt-foo -b fix/foo",
            "git worktree add -b fix/foo ../nope-wt-foo main",
            "git worktree add .worktrees/foo",
            "git worktree add /workspace/projects/nope-wt-foo",
            "git worktree add /",
            "git worktree add ~",
        ],
    );
    let GuardAction::Block { reason, .. } = action("git worktree add ../nope-wt-foo", cwd) else {
        panic!("expected worktree block");
    };
    assert!(
        reason.contains("/workspace/.worktrees") && reason.contains("/offload/worktrees"),
        "{reason}"
    );
    cases(
        cwd,
        false,
        &[
            "git worktree add /workspace/.worktrees/nope-foo -b fix/foo",
            "git worktree add -b fix/foo /workspace/.worktrees/nope-foo main",
            "git worktree add /offload/worktrees/proj/t3-1",
            "git worktree add /tmp/wt-scratch -b test/x",
            "git worktree list",
            "git worktree remove ../nope-wt-foo",
            "git worktree prune",
            "git worktree add ../nope-wt-foo # nope-ok",
        ],
    );

    // Dirty-deploy message also cites the configured worktree root when set, and omits personal paths when unset.
    let (_t, c, d, _) = repos();
    let GuardAction::Block { reason: d_set, .. } = action("cf deploy", &d) else {
        panic!("expected dirty deploy block");
    };
    assert!(d_set.contains("in /workspace/.worktrees/"), "{d_set}");
    unsafe { env::remove_var("NOPE_WORKTREE_ROOTS") };
    let GuardAction::Block {
        reason: d_unset, ..
    } = action("cf deploy", &d)
    else {
        panic!("expected dirty deploy block");
    };
    assert!(!d_unset.contains("/workspace/.worktrees"), "{d_unset}");

    // Tool audit folders (.maintain/, .craft/, .hyperframes/) must not trigger dirty-deploy blocks.
    for dir in [".maintain", ".craft", ".hyperframes"] {
        let p = Path::new(&c).join(dir);
        fs::create_dir_all(&p).unwrap();
        fs::write(p.join("artifact.json"), "{}").unwrap();
    }
    cases(&c, false, &["cf deploy", "wrangler deploy"]);
}
