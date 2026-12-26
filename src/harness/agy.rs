use super::claude::{checked_input, chunks, raw_input, session_start, truthy};
use crate::core::{
    ctx,
    event::{GuardAction, Harness, HookEvent},
    state::{DEFAULT_TTL_SECS, StateDb},
};
use crate::guards::{bigread, gitguard, post, prompt, quota, safebash, verify};
use regex::Regex;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::{Value, json};
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    fs,
    path::PathBuf,
    process::{Command, Stdio},
    sync::LazyLock,
};
use tree_sitter::Node;

const BUILTIN_SUBAGENTS: &[&str] = &["self", "research", "image-generator"];
const WRITER_ROLES: &[&str] = &["coder", "frontend", "simple"];
const TIERGUARD_ROLES: &[&str] = &["coder", "frontend", "reviewer", "simple"];
const CONTRACT_ROLES: &[&str] = &["coder", "frontend"];
const NANO_MODELS: &[&str] = &["flash", "flash_lite", "haiku"];
const READ_ONLY_ROLES: &[&str] = &[
    "research", "review", "scout", "explor", "audit", "inspect", "analy", "verif", "plan",
];
static BOUNDARY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(do\s+not\s+touch|don't\s+touch|must\s+not\s+(edit|modify|touch)|off[- ]limits|hands[- ]off|forbidden\s+(files?|paths?))\s*:").unwrap()
});
static OWNED_FILES_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?im)^[ \t]*owned files[ \t]*\((?:only edit these files|edit only these)(?:;[ \t]*do not touch any other files?[!.]?)?\):[ \t]*\r?\n[ \t]*[-*][ \t]+\S").unwrap()
});
const WRITER_HINT: &str = r#"One writer per checkout. In T3 use delegate_task with isolation:"worktree" per parallel writer. Otherwise serialize edits or use native Workspace="branch"."#;
const SELF_FOOTER: &str = "\n\n## Contract (auto-appended by nope)\n- Stay inside the files and scope named above. Do not touch adjacent code.\n- Run the smallest real check for what you changed before finishing.\n- Reply in <=150 words using only these sections:\n  - **Changed**: `file:line` — 1-line reason per file\n  - **Verified**: exact command -> pass/fail\n  - **Reasoned-only**: anything not actually executed\n  - **Blockers / Next**: empty if clean";

fn allow() -> Value {
    json!({"decision":"allow"})
}
fn deny(reason: impl AsRef<str>) -> Value {
    json!({"decision":"deny","reason":reason.as_ref()})
}
fn model_denial(tool: &str) -> Value {
    deny(format!(
        "BLOCKED by nope (model pin): {tool} cannot reliably enforce a worker model on this installation. Run the delegated packet with agy --model <exact catalog slug> -p '<packet>' --output-format json from the intended workspace without --agent (custom agents draw ~4x quota; put role rules in the prompt and pass --sandbox if read-only). Report an unavailable model without substituting. Inside T3 Code, use delegate_task with antigravity / gemini-helium (medium); outside T3 use gemini-helium-medium."
    ))
}
fn custom_denial(tool: &str, role: &str) -> Value {
    deny(format!(
        "BLOCKED by nope (custom-agent quota): {tool} requested custom agent '{role}', which Google bills at ~4x the standard quota rate. Use built-in 'research' (read-only) or 'self' (with Role + instructions in Prompt) for inherited models, or run `agy --model <exact catalog slug> -p '<packet>' --output-format json` without --agent (include 'nope-ok' in Prompt to override)."
    ))
}

fn string<'a>(obj: &'a Value, keys: &[&str]) -> Cow<'a, str> {
    let s = keys
        .iter()
        .find_map(|k| obj[k].as_str().filter(|s| !s.is_empty()))
        .unwrap_or("");
    if s.trim().starts_with('"')
        && let Ok(decoded) = serde_json::from_str::<String>(s)
    {
        return decoded.into();
    }
    s.into()
}
fn decoded(v: &Value) -> Value {
    let mut result = v.clone();
    for _ in 0..2 {
        let Some(next) = result.as_str().and_then(|s| serde_json::from_str(s).ok()) else {
            break;
        };
        result = next;
    }
    result
}
fn notify(event: &str) {
    if !ctx::is_headless()
        && let Ok(helper) = ctx::env_var("NOPE_AGY_NOTIFY")
        && !helper.trim().is_empty()
    {
        let _ = Command::new(ctx::expand_tilde(helper.trim()))
            .arg(event)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
}
fn inject(s: String) -> Value {
    if s.is_empty() {
        json!({})
    } else {
        json!({"injectSteps":[{"systemMessage":{"systemMessage":s}}]})
    }
}

fn writer_conn() -> rusqlite::Result<Connection> {
    let dir = ctx::state_dir();
    StateDb::open_in_dir(&dir)?;
    let conn = Connection::open(StateDb::db_path(&dir))?;
    conn.busy_timeout(std::time::Duration::from_secs(2))?;
    Ok(conn)
}

fn reserve_writer(p: &Value, role: &str) -> rusqlite::Result<Value> {
    let cwd = p["workspacePaths"][0]
        .as_str()
        .map(PathBuf::from)
        .unwrap_or_else(|| ctx::cwd(p));
    let cwd = cwd.canonicalize().unwrap_or(cwd);
    let display_cwd = cwd.display();
    let repo = ctx::find_git_root_fast(&cwd).unwrap_or_else(|| cwd.clone());
    let repo = repo.to_string_lossy();
    let holder = p["conversationId"].as_str().unwrap_or("default");
    let mut conn = writer_conn()?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let now = StateDb::now_secs();
    tx.execute(
        "DELETE FROM writers WHERE scope='agy' AND updated_at <= ?1",
        [now - 1800],
    )?;
    let busy: Option<String> = tx
        .query_row(
            "SELECT data FROM writers WHERE scope='agy' AND repo_key=?1 LIMIT 1",
            [repo.as_ref()],
            |r| r.get(0),
        )
        .optional()?;
    let out = if let Some(data) = busy {
        let data: Value = serde_json::from_str(&data).unwrap_or(Value::Null);
        let previous = data["role"].as_str().unwrap_or("writer");
        deny(format!(
            "BLOCKED by nope (worktreeguard): {WRITER_HINT} Active role '{previous}' in {display_cwd}."
        ))
    } else {
        let data = json!({"role":role,"stepIdx":p["stepIdx"]}).to_string();
        tx.execute("INSERT INTO writers(scope,repo_key,holder_id,data,updated_at) VALUES('agy',?1,?2,?3,?4)",
            params![repo,holder,data,now])?;
        allow()
    };
    tx.commit()?;
    Ok(out)
}

// invoke_subagent returns when the child starts. Bind the reservation to that child
// so an unrelated worker ending in the same parent cannot release it.
fn writer_result(p: &Value, name: &str, args: &Value) {
    let Some(holder) = p["conversationId"].as_str().filter(|s| !s.is_empty()) else {
        return;
    };
    let result = &p["result"];
    let output = result
        .as_str()
        .or_else(|| result["output"].as_str())
        .unwrap_or("")
        .trim();
    if name == "manage_subagents" {
        if !truthy(&p["error"])
            && string(args, &["Action"]) == "kill"
            && let Some(ids) = decoded(&args["ConversationIds"]).as_array()
            && !ids.is_empty()
            && output.starts_with(&format!("Successfully killed {} subagent(s)", ids.len()))
            && let Ok(conn) = writer_conn()
        {
            let _ = conn.execute(
                "DELETE FROM writers WHERE scope='agy' AND holder_id=?1
                 AND json_extract(data,'$.child') IN (SELECT value FROM json_each(?2))",
                params![holder, json!(ids).to_string()],
            );
        }
        return;
    }
    if p["stepIdx"].is_null() {
        return;
    }
    let step = p["stepIdx"].to_string();
    if truthy(&p["error"]) {
        if let Ok(conn) = writer_conn() {
            let _ = conn.execute("DELETE FROM writers WHERE scope='agy' AND holder_id=?1 AND json_extract(data,'$.stepIdx') = json_extract(?2,'$')",
                params![holder, step]);
        }
        return;
    }
    let body = output
        .strip_prefix("Created the following subagent:")
        .unwrap_or(output);
    let mut json = serde_json::Deserializer::from_str(body).into_iter::<Value>();
    let parsed = json.next().and_then(Result::ok);
    let child = parsed.as_ref().unwrap_or(result)["conversationId"].as_str();
    if let Some(child) = child.filter(|s| !s.is_empty() && *s != holder)
        && let Ok(conn) = writer_conn()
    {
        let _ = conn.execute(
            "UPDATE writers SET data=json_set(data,'$.child',?3) WHERE scope='agy'
             AND holder_id=?1 AND json_extract(data,'$.stepIdx')=json_extract(?2,'$')",
            params![holder, step, child],
        );
    }
}

fn clear_idle_writer(p: &Value) {
    if let Some(id) = p["conversationId"].as_str().filter(|s| !s.is_empty())
        && let Ok(conn) = writer_conn()
    {
        let _ = conn.execute(
            "DELETE FROM writers WHERE scope='agy' AND (holder_id=?1 OR
             (json_extract(data,'$.child')=?1 AND ?2 AND (?3 IS NULL OR holder_id=?3)))",
            params![
                id,
                p["continuationActive"] != true,
                p["rootConversationId"].as_str()
            ],
        );
    }
}

// `self` Role is free text: anything named and not clearly read-only edits files.
fn self_role(role: &str) -> &'static str {
    let role = role.trim().to_lowercase();
    TIERGUARD_ROLES
        .iter()
        .copied()
        .find(|r| role.contains(r))
        .unwrap_or(
            if role.is_empty() || READ_ONLY_ROLES.iter().any(|r| role.contains(r)) {
                "self"
            } else {
                "coder"
            },
        )
}

fn subagent(args: &Value, writer: &mut Option<String>) -> Value {
    if crate::core::ctx::env_var("NOPE_ALLOW").as_deref() == Ok("1") {
        return allow();
    }
    let kind = string(args, &["TypeName", "type"]).trim().to_lowercase();
    let prompt = string(args, &["Prompt", "prompt"]);
    let model = string(args, &["Model", "model"]).trim().to_lowercase();
    let ws = string(args, &["Workspace", "workspace"])
        .trim()
        .to_lowercase();
    let override_ok = {
        let l = prompt.to_lowercase();
        l.contains("nope-ok") || l.contains("agent-guard-ok")
    };
    if !override_ok && !kind.is_empty() && !BUILTIN_SUBAGENTS.contains(&kind.as_str()) {
        return custom_denial("invoke_subagent", &kind);
    }
    let role = if kind == "self" {
        self_role(&string(args, &["Role"]))
    } else {
        &kind
    };
    if !override_ok && TIERGUARD_ROLES.contains(&role) && NANO_MODELS.contains(&model.as_str()) {
        return deny(format!(
            "BLOCKED by nope (tierguard): Model='{model}' on subagent '{role}'. Flash/mini models in multi-step edit or review loops cause correction spirals. Keep the requested model and ask before changing the work or model. The tier-policy override is 'nope-ok' in Prompt. After an authorized override, use the exact-model `agy --model <exact catalog slug> -p '<packet>'` route without --agent."
        ));
    }
    if !override_ok
        && CONTRACT_ROLES.contains(&role)
        && !BOUNDARY_RE.is_match(&prompt)
        && !OWNED_FILES_RE.is_match(&prompt)
    {
        return deny(format!(
            "BLOCKED by nope (contract): add 'Do not touch: <paths>' to the {role} Prompt. {WRITER_HINT}"
        ));
    }
    if !matches!(model.as_str(), "" | "inherit") {
        return model_denial("invoke_subagent");
    }
    if override_ok {
        return allow();
    }
    if WRITER_ROLES.contains(&role) && !matches!(ws.as_str(), "branch" | "share") {
        if writer.is_some() {
            return deny(format!(
                "BLOCKED by nope (worktreeguard): batch has multiple unisolated writers. {WRITER_HINT}"
            ));
        }
        *writer = Some(role.to_owned());
    }
    if kind == "self" && !prompt.contains("## Contract") {
        return json!({"decision":"allow","overwrite":{"Prompt":format!("{}{SELF_FOOTER}",prompt.trim_end())}});
    }
    allow()
}

fn launch(p: &Value, args: &Value) -> Value {
    let mut writer = None;
    let batch = decoded(&args["Subagents"]);
    let reply = if let Some(items) = batch.as_array() {
        let mut batch_writers = 0;
        for item in items {
            let item = decoded(item);
            let result = subagent(&item, &mut writer);
            if result["decision"] == "deny" {
                return result;
            }
            let kind = string(&item, &["TypeName", "type"]).to_lowercase();
            let role = if kind == "self" {
                self_role(&string(&item, &["Role"]))
            } else {
                &kind
            };
            if WRITER_ROLES.contains(&role)
                && !matches!(
                    string(&item, &["Workspace"]).to_lowercase().as_str(),
                    "branch" | "share"
                )
            {
                batch_writers += 1;
            }
        }
        if batch_writers > 1 {
            return deny(format!(
                "BLOCKED by nope (worktreeguard): batch has multiple unisolated writers. {WRITER_HINT}"
            ));
        }
        allow()
    } else {
        subagent(args, &mut writer)
    };
    if reply["decision"] != "deny"
        && let Some(role) = writer
        && let Ok(result) = reserve_writer(p, &role)
        && result["decision"] == "deny"
    {
        return result;
    }
    reply
}

fn ast_children(n: Node<'_>) -> Vec<Node<'_>> {
    n.named_children(&mut n.walk())
        .filter(|c| c.kind() != "comment")
        .collect()
}
fn expression(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "parenthesized_expression" {
        let Some(inner) = ast_children(node).first().copied() else {
            break;
        };
        node = inner;
    }
    node
}

fn ast_text<'s>(n: Node<'_>, source: &'s [u8]) -> &'s str {
    n.utf8_text(source).unwrap_or("")
}
fn literal(n: Node<'_>, source: &[u8]) -> Option<String> {
    let n = expression(n);
    if n.kind() == "concatenated_string" {
        return ast_children(n)
            .into_iter()
            .map(|child| literal(child, source))
            .collect::<Option<String>>();
    }
    if n.kind() != "string" {
        return None;
    }
    let text = ast_text(n, source);
    let raw = text.starts_with(['r', 'R']);
    let text = text.strip_prefix(['u', 'U', 'r', 'R']).unwrap_or(text);
    let quote = if text.starts_with("\"\"\"") {
        "\"\"\""
    } else if text.starts_with("'''") {
        &text[..3]
    } else {
        text.get(..1)?
    };
    if !quote.starts_with(['\'', '"']) {
        return None;
    }
    let body = text.strip_prefix(quote)?.strip_suffix(quote)?;
    if raw || !body.contains('\\') {
        return Some(body.into());
    }
    let mut chars = body.chars().peekable();
    let mut out = String::new();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let c = chars.next()?;
        match c {
            '\n' => {}
            '\\' | '\'' | '"' => out.push(c),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'a' => out.push('\x07'),
            'b' => out.push('\x08'),
            'f' => out.push('\x0c'),
            'v' => out.push('\x0b'),
            'x' | 'u' | 'U' => {
                let count = match c {
                    'x' => 2,
                    'u' => 4,
                    _ => 8,
                };
                let mut code = 0u32;
                for _ in 0..count {
                    code = code
                        .checked_mul(16)?
                        .checked_add(chars.next()?.to_digit(16)?)?;
                }
                out.push(char::from_u32(code)?);
            }
            '0'..='7' => {
                let mut code = c.to_digit(8)?;
                for _ in 0..2 {
                    let Some(digit) = chars.peek().and_then(|c| c.to_digit(8)) else {
                        break;
                    };
                    chars.next();
                    code = code * 8 + digit;
                }
                out.push(char::from_u32(code)?);
            }
            'N' => return None,
            _ => {
                out.push('\\');
                out.push(c);
            }
        }
    }
    Some(out)
}

fn inspect_workflow(source: &[u8], requested: bool) -> Value {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_python::LANGUAGE.into())
        .expect("Python grammar");
    if source.is_empty() {
        return if requested {
            model_denial("run_workflow")
        } else {
            allow()
        };
    }
    let tree = parser.parse(source, None);
    let Some(root) = tree
        .as_ref()
        .map(|t| t.root_node())
        .filter(|n| !n.has_error())
    else {
        return if requested {
            model_denial("run_workflow")
        } else {
            allow()
        };
    };
    let mut stack = vec![root];
    let mut assignments = Vec::new();
    let mut bindings = HashMap::new();
    let mut calls = Vec::new();
    while let Some(node) = stack.pop() {
        stack.extend(ast_children(node));
        if node.kind() == "call" {
            calls.push(node);
        }
        let left = match node.kind() {
            "assignment" | "augmented_assignment" | "for_statement" | "for_in_clause" => {
                node.child_by_field_name("left")
            }
            "named_expression" => node.child_by_field_name("name"),
            "as_pattern" => node.child_by_field_name("alias"),
            _ => None,
        };
        if let Some(left) = left {
            let mut targets = vec![expression(left)];
            while let Some(target) = targets.pop() {
                match target.kind() {
                    "identifier" => {
                        let name = ast_text(target, source);
                        let mut right = node
                            .child_by_field_name("right")
                            .filter(|_| {
                                node.kind() == "assignment"
                                    && expression(left) == target
                                    && node.child_by_field_name("type").is_none()
                            })
                            .map(expression);
                        while let Some(value) = right.filter(|n| n.kind() == "assignment") {
                            right = value.child_by_field_name("right").map(expression);
                        }
                        if let Some(rhs) = right {
                            assignments.push((name, rhs));
                        }
                        bindings
                            .entry(name)
                            .and_modify(|v| *v = None)
                            .or_insert(right);
                    }
                    "pattern_list" | "list_pattern" | "tuple_pattern" | "list_splat_pattern"
                    | "as_pattern_target" => targets.extend(ast_children(target)),
                    _ => {}
                }
            }
        }
    }
    let mut aliases = HashSet::from(["agent"]);
    loop {
        let size = aliases.len();
        for &(name, node) in &assignments {
            if node.kind() == "identifier" && aliases.contains(ast_text(node, source)) {
                aliases.insert(name);
            }
        }
        if aliases.len() == size {
            break;
        }
    }
    let bound = |node| {
        let node = expression(node);
        bindings
            .get(ast_text(node, source))
            .copied()
            .flatten()
            .unwrap_or(node)
    };
    for call in calls {
        let Some(func) = call.child_by_field_name("function") else {
            continue;
        };
        if !aliases.contains(ast_text(expression(func), source)) {
            continue;
        }
        let Some(args) = call.child_by_field_name("arguments") else {
            continue;
        };
        let mut positional = Vec::new();
        let mut keywords = HashMap::new();
        for arg in ast_children(args) {
            match arg.kind() {
                "keyword_argument" => {
                    if let (Some(k), Some(v)) = (
                        arg.child_by_field_name("name"),
                        arg.child_by_field_name("value"),
                    ) {
                        keywords.insert(ast_text(k, source).to_string(), bound(v));
                    }
                }
                "list_splat" => {
                    let Some(items) = arg.named_child(0).map(bound) else {
                        return model_denial("run_workflow");
                    };
                    if !matches!(items.kind(), "list" | "tuple") {
                        return model_denial("run_workflow");
                    }
                    for n in ast_children(items) {
                        if n.kind() == "list_splat" {
                            return model_denial("run_workflow");
                        }
                        positional.push(bound(n));
                    }
                }
                "dictionary_splat" => {
                    let Some(items) = arg.named_child(0).map(bound) else {
                        return model_denial("run_workflow");
                    };
                    if items.kind() == "dictionary" {
                        for pair in ast_children(items) {
                            let Some(k) = pair
                                .child_by_field_name("key")
                                .and_then(|k| literal(k, source))
                            else {
                                return model_denial("run_workflow");
                            };
                            let Some(v) = pair.child_by_field_name("value") else {
                                return model_denial("run_workflow");
                            };
                            keywords.insert(k, bound(v));
                        }
                    } else if items.kind() == "call"
                        && items
                            .child_by_field_name("function")
                            .map(|n| ast_text(n, source))
                            == Some("dict")
                    {
                        for arg in items
                            .child_by_field_name("arguments")
                            .map(ast_children)
                            .unwrap_or_default()
                        {
                            if arg.kind() != "keyword_argument" {
                                return model_denial("run_workflow");
                            }
                            let (Some(k), Some(v)) = (
                                arg.child_by_field_name("name"),
                                arg.child_by_field_name("value"),
                            ) else {
                                return model_denial("run_workflow");
                            };
                            keywords.insert(ast_text(k, source).to_string(), bound(v));
                        }
                    } else {
                        return model_denial("run_workflow");
                    }
                }
                _ => positional.push(bound(arg)),
            }
        }
        if let Some(role) = keywords.get("type_name").or(positional.get(3)) {
            let kind = literal(*role, source)
                .unwrap_or_else(|| {
                    if role.kind() == "none" {
                        String::new()
                    } else {
                        "<dynamic>".into()
                    }
                })
                .trim()
                .to_lowercase();
            if !kind.is_empty() && !BUILTIN_SUBAGENTS.contains(&kind.as_str()) {
                return custom_denial("run_workflow", &kind);
            }
        }
        if let Some(model) = keywords.get("model").or(positional.get(5)) {
            let name = literal(*model, source)
                .unwrap_or_else(|| {
                    if model.kind() == "none" {
                        String::new()
                    } else {
                        "<dynamic>".into()
                    }
                })
                .trim()
                .to_lowercase();
            if !matches!(name.as_str(), "" | "inherit") {
                return model_denial("run_workflow");
            }
        }
    }
    allow()
}

fn workflow(p: &Value, args: &Value) -> Value {
    let options = decoded(&args["Args"]);
    let requested = !matches!(
        string(&options, &["model", "Model"])
            .trim()
            .to_lowercase()
            .as_str(),
        "" | "inherit"
    );
    let inline = string(args, &["Script"]);
    if !args["Script"].is_null() {
        return inspect_workflow(inline.as_bytes(), requested);
    }
    let file = string(args, &["File", "ScriptPath"]);
    let mut cwd = ctx::cwd(p);
    let workdir = string(args, &["Cwd"]);
    if !workdir.is_empty() {
        cwd = ctx::expand_tilde(&workdir);
    }
    let path = cwd.join(ctx::expand_tilde(&file));
    let bytes = if path.is_file() {
        fs::read(path).unwrap_or_default()
    } else {
        Vec::new()
    };
    if bytes.is_empty() && requested {
        return model_denial("run_workflow");
    }
    inspect_workflow(&bytes, requested)
}

fn delegate_args(name: &str, args: &Value) -> Option<Value> {
    match name {
        "mcp_t3-code_delegate_task"
        | "mcp_t3_code_delegate_task"
        | "mcp_t3-code_direct_delegate_task"
        | "mcp_t3_code_direct_delegate_task"
        | "delegate_task" => Some(args.clone()),
        "mcp_t3-code_tool_call"
        | "mcp_t3_code_tool_call"
        | "mcp_t3-code_direct_tool_call"
        | "mcp_t3_code_direct_tool_call"
            if string(args, &["name"])
                .trim()
                .eq_ignore_ascii_case("delegate_task") =>
        {
            Some(decoded(&args["arguments"]))
        }
        "call_mcp_tool" => {
            let server = string(args, &["ServerName", "serverName", "server"]);
            if !matches!(
                server.trim().to_ascii_lowercase().as_str(),
                "t3-code" | "t3_code" | "t3-code_direct" | "t3_code_direct"
            ) {
                return None;
            }
            let tool = string(args, &["ToolName", "toolName", "tool"]);
            let inner = decoded(args.get("Arguments").unwrap_or(&args["arguments"]));
            if tool.trim().eq_ignore_ascii_case("delegate_task") {
                Some(inner)
            } else if tool.trim().eq_ignore_ascii_case("tool_call")
                && string(&inner, &["name"])
                    .trim()
                    .eq_ignore_ascii_case("delegate_task")
            {
                Some(decoded(&inner["arguments"]))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn deny_tag(out: &Value) -> String {
    let reason = out["reason"].as_str().unwrap_or("");
    reason
        .split_once('(')
        .and_then(|(_, s)| s.split_once(')'))
        .map(|(s, _)| s)
        .unwrap_or("denied")
        .replace(' ', "-")
}

fn logged(out: Value, hook: &str, p: &Value) -> Value {
    if out["decision"] == "deny" {
        let tag = deny_tag(&out);
        ctx::log_decision(hook, "deny", &tag, Some(p), Some("agy"), None);
    }
    out
}
fn command_payload(mut p: Value, name: &str, args: &Value) -> Value {
    p["tool_name"] = json!(name);
    p["tool_input"] = args.clone();
    p["tool_input"]["command"] = json!(string(args, &["CommandLine", "command"]));
    p["tool_input"]["workdir"] = json!(string(
        args,
        &["Cwd", "WorkingDirectory", "working_directory", "workdir"]
    ));
    p
}
fn permission(a: GuardAction) -> Value {
    if let GuardAction::Block { reason, .. } = a {
        deny(reason)
    } else {
        allow()
    }
}
fn pre(p: Value, name: &str, args: &Value) -> Value {
    match name {
        "run_command" => {
            let p = command_payload(p, name, args);
            gitguard::baseline(&p);
            let r = permission(safebash::check(&p));
            if r["decision"] == "deny" {
                notify("notification");
            }
            r
        }
        "read_file" | "view_file" => {
            let mut p = p;
            let mut ti = json!({"file_path":string(args,&["Path","AbsolutePath","file_path"])});
            for key in ["offset", "limit"] {
                if !args[key].is_null() {
                    ti[key] = args[key].clone();
                }
            }
            let number = |v: &Value| v.as_i64().or_else(|| v.as_str()?.parse::<i64>().ok());
            if let (Some(first), Some(last)) =
                (number(&args["StartLine"]), number(&args["EndLine"]))
                && let Some(span) = last.checked_sub(first).and_then(|d| d.checked_add(1))
            {
                ti["limit"] = json!(span);
            }
            p["tool_name"] = json!(name);
            p["tool_input"] = ti;
            permission(bigread::check(&p))
        }
        "write_file"
        | "edit_file"
        | "write_to_file"
        | "replace_file_content"
        | "multi_replace_file_content" => {
            let mut p = p;
            p["tool_name"] = json!(name);
            p["tool_input"] = args.clone();
            p["tool_input"]["file_path"] = json!(string(
                args,
                &["Path", "TargetFile", "AbsolutePath", "file_path"]
            ));
            gitguard::baseline(&p);
            permission(gitguard::check(&p))
        }
        "invoke_subagent" => {
            let mut p = p;
            p["tool_name"] = json!(name);
            p["tool_input"] = args.clone();
            gitguard::baseline(&p);
            logged(launch(&p, args), "agy-subagent", &p)
        }
        "run_workflow" => logged(workflow(&p, args), "agy-workflow", &p),
        _ => {
            let Some(packet) = delegate_args(name, args) else {
                return allow();
            };
            let mut p = p;
            p["tool_name"] = json!("delegate_task");
            p["tool_input"] = packet.clone();

            let (mut reason, evidence) = quota::evaluate_delegate(&p, Harness::Agy);
            if reason.is_none()
                && string(&packet, &["role"]) == "design"
                && let Ok(terms) = ctx::env_var("NOPE_DESIGN_REQUIRED_TERMS")
            {
                let task = string(&packet, &["task"]);
                for term in terms
                    .split(',')
                    .map(str::trim)
                    .filter(|term| !term.is_empty())
                {
                    match regex::RegexBuilder::new(term)
                        .case_insensitive(true)
                        .build()
                    {
                        Ok(re) if re.is_match(&task) => continue,
                        Ok(_) => {
                            reason = Some(format!(
                                "Include the required design term in the task: {term}"
                            ))
                        }
                        Err(_) => {
                            reason = Some(format!(
                                "Invalid pattern in NOPE_DESIGN_REQUIRED_TERMS: {term}"
                            ))
                        }
                    }
                    break;
                }
            }
            let res = match reason {
                Some(r) => deny(&r),
                None => allow(),
            };
            let outcome = res["decision"].as_str().unwrap_or("allow");
            let tag = if outcome == "deny" {
                deny_tag(&res)
            } else {
                "allowed".to_string()
            };
            ctx::log_decision(
                "agy-delegate",
                outcome,
                &tag,
                Some(&p),
                Some("agy"),
                Some(&evidence),
            );
            res
        }
    }
}

// Merge / consume stop advisories under the same write lock so simultaneous turns cannot replay them.
fn advisory(p: &Value, message: Option<&str>) -> rusqlite::Result<Option<String>> {
    let Some(id) = p["conversationId"].as_str().filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let key = format!("verify-agy.{}", &ctx::sha256_hex(id)[..20]);
    let mut conn = writer_conn()?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let previous: Option<String> = tx
        .query_row(
            "SELECT value FROM kv WHERE key=?1 AND expires_at>?2",
            params![key, StateDb::now_secs()],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(msg) = message {
        let mut seen = HashSet::new();
        let s = previous
            .as_deref()
            .unwrap_or("")
            .lines()
            .chain(msg.lines())
            .filter(|s| seen.insert(*s))
            .collect::<Vec<_>>()
            .join("\n");
        let now = StateDb::now_secs();
        tx.execute(
            "INSERT OR REPLACE INTO kv(key,value,updated_at,expires_at) VALUES(?1,?2,?3,?4)",
            params![key, s, now, now + DEFAULT_TTL_SECS],
        )?;
    } else if previous.is_some() {
        tx.execute("DELETE FROM kv WHERE key=?1", [key])?;
    }
    tx.commit()?;
    Ok(previous)
}

fn context_json_sample(doc: &Value, sid: &str) -> Option<i64> {
    let agy_sid = format!("agy:{sid}");
    let tok = |v: &Value| v["prompt_tok_est"].as_i64().or_else(|| v.as_i64());
    let matches_sid = |v: &Value| {
        [
            "session_id",
            "sessionId",
            "conversation_id",
            "conversationId",
        ]
        .iter()
        .find_map(|k| v[k].as_str())
        .is_some_and(|s| s == sid || s == agy_sid)
    };
    if let Some(sessions) = doc["sessions"].as_object() {
        return sessions
            .get(&agy_sid)
            .or_else(|| sessions.get(sid))
            .and_then(tok);
    }
    if let Some(arr) = doc
        .as_array()
        .or_else(|| doc["sessions"].as_array())
        .or_else(|| doc["turns"].as_array())
    {
        return arr.iter().rev().find(|v| matches_sid(v)).and_then(tok);
    }
    if let Some(obj) = doc.as_object() {
        if let Some(entry) = obj.get(&agy_sid).or_else(|| obj.get(sid)) {
            return tok(entry);
        }
        let has_sid_key = [
            "session_id",
            "sessionId",
            "conversation_id",
            "conversationId",
        ]
        .iter()
        .any(|k| obj.contains_key(*k));
        if (!has_sid_key || matches_sid(doc))
            && let Some(t) = doc["prompt_tok_est"].as_i64()
        {
            return Some(t);
        }
    }
    None
}

fn context_tokens_estimate(sid: &str) -> Option<i64> {
    let ctx_path = ctx::agent_stack_state_dir().join("context.json");
    if let Ok(bytes) = fs::read(&ctx_path)
        && let Ok(doc) = serde_json::from_slice::<Value>(&bytes)
        && let Some(sample) = context_json_sample(&doc, sid)
    {
        return (sample >= 300_000).then_some(sample);
    }
    let db_path = if let Ok(v) = ctx::env_var("NOPE_TRAKA_DB")
        && !v.trim().is_empty()
    {
        ctx::expand_tilde(v.trim())
    } else {
        ctx::home_dir().join(".local/share/traka/trace.db")
    };
    if !db_path.is_file() {
        return None;
    }
    let trace =
        rusqlite::Connection::open_with_flags(db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .ok()?;
    trace
        .busy_timeout(std::time::Duration::from_millis(10))
        .ok()?;
    large_context(&trace, sid)
}

// Read agent-stack/context.json first, falling back to trace.db only if configured or present.
fn context_hint(p: &Value) -> Option<GuardAction> {
    let sid = p["conversationId"].as_str().filter(|s| !s.is_empty())?;
    let tokens = context_tokens_estimate(sid)?;
    if !ctx::open_state_db()?
        .claim_once(
            &format!("context-hint.{}", ctx::sha256_hex(sid)),
            DEFAULT_TTL_SECS,
        )
        .ok()?
    {
        return None;
    }
    ctx::log_decision(
        "context",
        "nudge",
        "phase-handoff",
        Some(p),
        Some("agy"),
        None,
    );
    Some(GuardAction::Context(format!(
        "Last indexed context ~{}k. At the next completed milestone, save decisions, changed paths, checks and next action for handoff. Continue active debugging.",
        tokens / 1000
    )))
}
fn large_context(trace: &rusqlite::Connection, sid: &str) -> Option<i64> {
    let tokens: i64 = trace
        .query_row(
            "SELECT prompt_tok_est FROM turns WHERE session_id=?1 ORDER BY seq DESC LIMIT 1",
            [format!("agy:{sid}")],
            |r| r.get(0),
        )
        .ok()?;
    (tokens >= 300_000).then_some(tokens)
}

fn dispatch(ev: HookEvent, p: Value) -> Value {
    match ev {
        HookEvent::SessionStart => {
            notify("sessionStart");
            inject(chunks([session_start(Harness::Agy, &p)]))
        }
        HookEvent::PreInvocation => {
            let mut actions = Vec::new();
            if let Ok(Some(msg)) = advisory(&p, None) {
                actions.push(GuardAction::Context(msg));
            }
            let trip = quota::trip_hook(&p);
            if !ctx::is_headless() {
                actions.push(trip);
                let call = p["invocationNum"].as_i64().unwrap_or(0);
                if call <= 1 {
                    actions.push(prompt::check_kick(&p));
                    actions.extend(context_hint(&p));
                }
                // PreInvocation fires before every model call; invocationNum is 0 at the
                // start of the turn, so prompt checks see each user message once.
                if call == 0 {
                    actions.extend([
                        prompt::check_dump(&p),
                        prompt::check_tail(&p),
                        prompt::check_translate(&p, Harness::Agy),
                    ]);
                }
            }
            inject(chunks(actions))
        }
        HookEvent::PreToolUse | HookEvent::PostToolUse => {
            let name = string(&p["toolCall"], &["name"]).to_lowercase();
            let args = decoded(&p["toolCall"]["args"]);
            if ev == HookEvent::PreToolUse {
                return pre(p, &name, &args);
            }
            let error = &p["error"];
            if matches!(name.as_str(), "invoke_subagent" | "manage_subagents") {
                writer_result(&p, &name, &args);
            }
            let post_payload = if name == "run_command" {
                command_payload(p.clone(), &name, &args)
            } else {
                let mut pp = p.clone();
                pp["tool_name"] = json!(&name);
                pp["tool_input"] = args.clone();
                pp
            };
            if name == "run_command"
                && !{
                    let daemon = decoded(&args["IsDaemon"]);
                    daemon == true || daemon == "true"
                }
            {
                verify::post_tool(&post_payload, Harness::Agy);
            } else if truthy(error)
                && let Some(packet) = delegate_args(&name, &args)
            {
                let target = decoded(&packet["target"]);
                let driver = string(&target, &["driverKind", "providerInstanceId"]);
                let model = string(&target, &["model"]);
                let instance = string(&target, &["providerInstanceId"]);

                let msg = error
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| error.to_string());
                quota::detect_and_record_quota_trip(
                    &msg,
                    (!driver.is_empty()).then_some(driver.as_ref()),
                    (!model.is_empty()).then_some(model.as_ref()),
                    (!instance.is_empty()).then_some(instance.as_ref()),
                );
            }
            inject(chunks([post::check(
                &post_payload,
                Harness::Agy,
                truthy(error),
            )]))
        }
        HookEvent::Stop => {
            notify("stop");
            if p["fullyIdle"] == true {
                clear_idle_writer(&p);
            }
            if p["continuationActive"] != true
                && matches!(
                    p["terminationReason"].as_str(),
                    None | Some("" | "NO_TOOL_CALL")
                )
            {
                match verify::check_stop(&p) {
                    GuardAction::Block { reason, .. } => {
                        return json!({"decision":"continue","reason":reason});
                    }
                    GuardAction::Context(s) if !s.is_empty() => {
                        let _ = advisory(&p, Some(&s));
                    }
                    _ => {}
                }
            }
            allow()
        }
        _ => json!({}),
    }
}

pub fn run(ev: HookEvent, _extra_args: &[String]) -> u8 {
    let out = match checked_input(Harness::Agy, ev, &raw_input(ev)) {
        Err(reason) => deny(reason),
        Ok((p, _)) => std::panic::catch_unwind(|| dispatch(ev, p)).unwrap_or_else(|_| {
            if matches!(ev, HookEvent::PreToolUse | HookEvent::Stop) {
                allow()
            } else {
                json!({})
            }
        }),
    };
    println!("{out}");
    0
}

#[cfg(test)]
mod context_tests {
    use super::*;

    #[test]
    fn only_large_traka_samples_trigger_a_handoff() {
        let trace = rusqlite::Connection::open_in_memory().unwrap();
        trace
            .execute_batch(
                "CREATE TABLE turns(session_id TEXT, seq INTEGER, prompt_tok_est INTEGER);
            INSERT INTO turns VALUES ('agy:a',1,300001),('agy:a',2,250000),('agy:b',1,300000)",
            )
            .unwrap();
        assert_eq!(large_context(&trace, "a"), None);
        assert_eq!(large_context(&trace, "other"), None);
        assert_eq!(large_context(&trace, "b"), Some(300000));
    }
}
