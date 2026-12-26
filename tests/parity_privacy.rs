use serde_json::{Value, json};
use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    path::Path,
    process::{Command, Stdio},
    thread,
};
use tempfile::TempDir;
const EMAIL: &str = "demo.person@example.test";
const TOKEN: &str = concat!("ghp_", "xxxxxxxxxxxxxxxxxxxxxxxxx");
const PEM: &str = concat!("-----BEGIN ", "PRIVATE KEY-----");

fn invoke(dir: &Path, mode: &str, input: &str) -> (i32, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_nope"))
        .args(["privacy", mode])
        .env("NOPE_DIR", dir)
        .env_remove("NOPE_STATE_DIR")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    thread::scope(|s| {
        s.spawn(move || {
            let _ = stdin.write_all(input.as_bytes());
        });
        let out = child.wait_with_output().unwrap();
        (
            out.status.code().unwrap(),
            String::from_utf8(out.stdout).unwrap(),
        )
    })
}
fn run(d: &Path, h: &str, tool: &str, args: Value) -> Value {
    let event = if h == "agy" {
        json!({"toolCall":{"name":tool,"args":args}})
    } else {
        json!({"tool_name":tool,"tool_input":args})
    };
    let (code, out) = invoke(d, h, &event.to_string());
    assert_eq!(code, 0);
    serde_json::from_str(&out).unwrap()
}
fn allow(h: &str) -> Value {
    match h {
        "agy" => json!({"decision":"allow"}),
        "cursor" => json!({"permission":"allow"}),
        _ => json!({}),
    }
}
fn denied(h: &str, out: &Value) -> bool {
    match h {
        "agy" => out["decision"] == "deny",
        "cursor" => out["permission"] == "deny",
        _ => out["hookSpecificOutput"]["permissionDecision"] == "deny",
    }
}
#[test]
fn standalone_redactor() {
    let d = TempDir::new().unwrap();
    let d = d.path();
    fs::create_dir(d.join("privacy")).unwrap();
    fs::write(
        d.join("privacy/config.json"),
        r#"{"literals":["violet-orchid-742"]}"#,
    )
    .unwrap();
    for (input, expected) in [
        (format!("Contact {EMAIL}"), "Contact [REDACTED]"),
        ("code violet-orchid-742".into(), "code [REDACTED]"),
        (format!("{PEM}x-----END PRIVATE KEY-----!"), "[REDACTED]!"),
        (format!("{}{EMAIL}", PEM.repeat(18000)), "[REDACTED]"),
        ("keep=%2526".into(), "keep=%2526"),
        ("demo.person%2540example.test".into(), "[REDACTED]"),
        (format!("id {TOKEN}"), "id [REDACTED]"),
    ] {
        assert_eq!(invoke(d, "redact", &input), (0, expected.to_owned()))
    }
    let punct = "a.".repeat(250000);
    assert_eq!(invoke(d, "redact", &punct), (0, punct));
    assert_eq!(
        invoke(d, "redact", &"x".repeat(1_000_001)),
        (2, "[REDACTED]".into())
    );
}
#[test]
fn malformed_events_and_config_fail_closed() {
    let d = TempDir::new().unwrap();
    let d = d.path();
    for h in ["claude", "cursor", "codex", "agy"] {
        for text in [
            "{oops",
            "{}",
            "[]",
            r#"{"tool_name":"Bash","tool_input":[]}"#,
            r#"{"toolCall":{"name":"","args":{}}}"#,
            &" ".repeat(1_000_001),
        ] {
            let (code, out) = invoke(d, h, text);
            assert_eq!(code, 0);
            assert!(denied(h, &serde_json::from_str(&out).unwrap()))
        }
    }
    let dir = d.join("privacy");
    fs::create_dir(&dir).unwrap();
    let cfg = dir.join("config.json");
    for malformed in [
        "invalid",
        r#"{"literals":"bad"}"#,
        r#"{"literals":[""]}"#,
        r#"{"literals":[],"extra":0}"#,
        &json!({"literals":["x".repeat(4097)]}).to_string(),
        &" ".repeat(1_000_001),
    ] {
        fs::write(&cfg, malformed).unwrap();
        for h in ["claude", "cursor", "codex", "agy"] {
            assert!(denied(h, &run(d, h, "Read", json!({}))))
        }
        assert_eq!(invoke(d, "redact", EMAIL), (2, "[REDACTED]".into()))
    }
    fs::remove_file(&cfg).unwrap();
    fs::create_dir(cfg).unwrap();
    assert!(denied("claude", &run(d, "claude", "Read", json!({}))));
}
#[test]
fn email_policy_and_shell_user_agents() {
    let d = TempDir::new().unwrap();
    for (h, t, f) in [
        ("claude", "Bash", "command"),
        ("cursor", "Shell", "command"),
        ("codex", "functions.exec_command", "cmd"),
        ("agy", "run_command", "CommandLine"),
    ] {
        for cmd in [
            format!("mail-cli send --to '{EMAIL}'"),
            format!("mail-cli list --account '{EMAIL}'"),
            format!("agent-browser fill @e1 '{EMAIL}'"),
            format!("curl -H 'From: {EMAIL}' 'https://example.test/?q={EMAIL}'"),
            format!("curl -u '{EMAIL}' --data-binary '{EMAIL}' https://example.test"),
            format!("echo curl -A '{EMAIL}' https://example.test"),
        ] {
            assert_eq!(
                run(d.path(), h, t, json!({(f):cmd,"other":EMAIL})),
                allow(h)
            )
        }
    }
    for flags in [
        "curl -A 'EMAIL'",
        "curl -A'EMAIL'",
        "curl -sSA'EMAIL'",
        "curl --user-agent='EMAIL'",
        "curl --user-agent 'Crawler (EMAIL)'",
        "curl -H 'uSeR-aGeNt: EMAIL'",
        "curl -H'User-Agent: EMAIL'",
        "curl --header='User-Agent: EMAIL'",
        "curl -A demo.person%40example.test",
        "wget -U 'EMAIL'",
        "wget --header='User-Agent: EMAIL'",
        "chromium --user-agent='EMAIL'",
        "agent-browser --user-agent 'EMAIL' open",
    ] {
        for prefix in ["", "echo safe && ", "echo safe\n", "X=1 /usr/bin/"] {
            let cmd = format!(
                "{prefix}{} https://example.test",
                flags.replace("EMAIL", EMAIL)
            );
            let v = run(d.path(), "codex", "exec_command", json!({"cmd":cmd}));
            assert!(denied("codex", &v), "{cmd}");
            assert!(!v.to_string().contains(EMAIL))
        }
    }
    fs::create_dir(d.path().join("privacy")).unwrap();
    fs::write(
        d.path().join("privacy/config.json"),
        json!({"literals":[EMAIL]}).to_string(),
    )
    .unwrap();
    for h in ["claude", "cursor", "codex", "agy"] {
        let v = run(d.path(), h, "form", json!({"value":EMAIL}));
        assert!(denied(h, &v));
        assert!(v.to_string().contains("personal literal"));
        assert!(!v.to_string().contains(EMAIL));
    }
}
#[test]
fn structured_headers_and_form_values() {
    let d = TempDir::new().unwrap();
    for opts in [
        json!({"userAgent":format!("Crawler ({EMAIL})")}),
        json!({"user_agent":EMAIL}),
        json!({"headers":{"USER-AGENT":EMAIL}}),
        json!({"headers":format!("Accept: text/html\nUser-Agent: {EMAIL}")}),
        json!({"headers":[format!("User-Agent: {EMAIL}")]}),
        json!({"headers":[["User-Agent",EMAIL]]}),
        json!({"headers":[{"name":"User-Agent","value":EMAIL}]}),
    ] {
        assert!(denied(
            "claude",
            &run(
                d.path(),
                "claude",
                "mcp__browser__open",
                json!({"options":[opts]})
            )
        ))
    }
    for args in [
        json!({"headers":{"From":EMAIL},"body":{(EMAIL):EMAIL}}),
        json!({"text":EMAIL,"url":format!("https://example.test/?q={EMAIL}")}),
    ] {
        assert_eq!(
            run(d.path(), "claude", "mcp__browser__type", args),
            json!({})
        )
    }
    for v in [TOKEN, PEM] {
        assert!(denied(
            "claude",
            &run(
                d.path(),
                "claude",
                "mcp__browser__type",
                json!({"text":format!("{EMAIL} {v}")})
            )
        ))
    }
}
#[test]
fn rewrite_only_allowed_fields_and_tools() {
    let d = TempDir::new().unwrap();
    let url = format!("https://example.test/?q=%67{}&next=%2526", &TOKEN[1..]);
    let v = run(d.path(), "claude", "WebSearch", json!({"url":url}));
    assert_eq!(
        v,
        json!({"hookSpecificOutput":{"hookEventName":"PreToolUse","updatedInput":{"url":"https://example.test/?q=%5BREDACTED%5D&next=%2526"}}})
    );
    assert!(denied(
        "codex",
        &run(d.path(), "codex", "WebSearch", json!({"url":url}))
    ));
    for (t, args) in [
        (
            "WebFetch",
            json!({"url":format!("https://{TOKEN}.example.test/"),"query":TOKEN}),
        ),
        (
            "WebFetch",
            json!({"authorization":format!("Bearer {TOKEN}"),"query":TOKEN}),
        ),
        ("mcp__unknown__search", json!({"query":TOKEN})),
        ("mcp__other__post", json!({"payload":[{"note":TOKEN}]})),
        ("mcp__other__post", json!({(TOKEN):"value"})),
    ] {
        let v = run(d.path(), "claude", t, args);
        assert!(denied("claude", &v));
        assert!(!v.to_string().contains(TOKEN))
    }
    for cmd in [
        format!("curl -A '{EMAIL}' $(echo https://example.test)"),
        format!("curl -H 'Authorization: {TOKEN}' https://example.test"),
        format!("curl -A '{EMAIL}' https://{EMAIL}/"),
        format!("curl -A '{EMAIL}' --data x https://example.test"),
    ] {
        let v = run(d.path(), "claude", "Bash", json!({"command":cmd}));
        assert!(denied("claude", &v));
        assert!(!v.to_string().contains("Re-send"));
    }
}
#[test]
fn curl_resend_reaches_server_sanitized() {
    let d = TempDir::new().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}/other@example.test?next=%2526");
    let out = run(
        d.path(),
        "claude",
        "Bash",
        json!({"command":format!("curl -s -A '{EMAIL}' '{url}'")}),
    );
    let reason = out["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap();
    let cmd = reason
        .split_once("Re-send this redacted command instead: ")
        .unwrap()
        .1;
    assert_eq!(cmd, format!("curl -q -s -A '[REDACTED]' '{url}'"));
    assert!(denied("claude", &out));
    assert!(!out.to_string().contains(EMAIL));
    let server = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        let mut request = vec![];
        let mut byte = [0];
        while !request.ends_with(b"\r\n\r\n") {
            s.read_exact(&mut byte).unwrap();
            request.push(byte[0])
        }
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
        String::from_utf8(request).unwrap()
    });
    assert!(
        Command::new("sh")
            .args(["-c", cmd])
            .env("NO_PROXY", "127.0.0.1")
            .status()
            .unwrap()
            .success()
    );
    let request = server.join().unwrap();
    assert!(request.contains("User-Agent: [REDACTED]"));
    assert!(request.contains("GET /other@example.test?next=%2526 "));
    assert!(!request.contains(EMAIL))
}
#[test]
fn local_tools_and_provider_contracts() {
    let d = TempDir::new().unwrap();
    for t in [
        "Read",
        "Glob",
        "Grep",
        "LS",
        "Edit",
        "Write",
        "MultiEdit",
        "NotebookEdit",
        "apply_patch",
        "Agent",
        "Task",
        "AskUserQuestion",
        "SendMessage",
        "SubagentHandback",
    ] {
        assert_eq!(
            run(d.path(), "claude", t, json!({"content":TOKEN})),
            allow("claude")
        )
    }
    for t in [
        "read_file",
        "view_file",
        "write_file",
        "edit_file",
        "write_to_file",
        "replace_file_content",
        "multi_replace_file_content",
    ] {
        assert_eq!(
            run(d.path(), "agy", t, json!({"content":TOKEN})),
            allow("agy")
        )
    }
    for t in ["mcp__other__read_file", "some_view_file", "Read"] {
        assert_eq!(
            run(d.path(), "agy", t, json!({"content":TOKEN})),
            json!({"decision":"deny","reason":"Privacy guard: token"})
        )
    }
    let cmd = format!("curl -H 'User-Agent: {EMAIL}' https://example.test");
    let reason = "Privacy guard: email";
    assert_eq!(
        run(d.path(), "cursor", "Shell", json!({"command":cmd})),
        json!({"permission":"deny","agent_message":reason,"user_message":reason})
    );
    assert_eq!(
        run(d.path(), "agy", "run_command", json!({"CommandLine":cmd})),
        json!({"decision":"deny","reason":reason})
    );
    let log = fs::read_to_string(d.path().join("state/decisions.jsonl")).unwrap();
    assert!(!log.contains(EMAIL));
    assert!(!log.contains(TOKEN))
}

#[test]
fn shell_ua_edge_cases_and_agy_unicode_escapes_denied() {
    let d = TempDir::new().unwrap();
    for cmd in [
        format!("curl https://example.test/a#b -A {EMAIL}"),
        format!("# setup comment\ncurl -A {EMAIL} https://example.test"),
        format!("sudo -u root curl -A {EMAIL} https://example.test"),
        format!("echo `curl -A {EMAIL} https://example.test`"),
    ] {
        assert!(
            denied(
                "claude",
                &run(d.path(), "claude", "Bash", json!({"command":cmd}))
            ),
            "expected deny for: {cmd}"
        );
    }
    let escaped = format!("\"{}\"", TOKEN.replacen("sk-", "sk\\u002d", 1));
    assert_eq!(
        run(
            d.path(),
            "agy",
            "run_command",
            json!({"CommandLine":escaped})
        ),
        json!({"decision":"deny","reason":"Privacy guard: token"})
    );
}
