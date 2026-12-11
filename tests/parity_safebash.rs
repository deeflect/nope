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
        if k.to_string_lossy().starts_with("GIT_") {
            cmd.env_remove(k);
        }
    }
    cmd.env_remove("NOPE_ALT_GIT_EMAIL")
        .env_remove("NOPE_ALT_GIT_NAME")
        .env_remove("NOPE_ALT_GIT_PATHS");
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
        .env("TMPDIR", "/tmp")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    false
}
fn action(cmd: &str, cwd: &str) -> GuardAction {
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
            "D=~/.t3/scratch/abc; rm -rf \"$D/out\"",
            "W=$PWD/.work; rm -rf \"$W/in\" \"$W/frames\"",
            "cd /Volumes/x/other && W=.work && rm -rf $W/in",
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
