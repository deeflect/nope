use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Harness {
    Claude,
    Codex,
    Cursor,
    Agy,
}

impl Harness {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "claude" => Some(Self::Claude),
            "codex" => Some(Self::Codex),
            "cursor" => Some(Self::Cursor),
            "agy" | "antigravity" => Some(Self::Agy),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Cursor => "cursor",
            Self::Agy => "agy",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookEvent {
    SessionStart,
    PreInvocation,
    UserPromptSubmit,
    PreToolUse,
    PostToolUse,
    PostToolUseFailure,
    PermissionDenied,
    SubagentStart,
    SubagentStop,
    PostCompact,
    Stop,
    BeforeShell,
}

impl HookEvent {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "session-start" | "sessionstart" => Some(Self::SessionStart),
            "pre-invocation" | "preinvocation" => Some(Self::PreInvocation),
            "user-prompt-submit" | "user-prompt" | "userpromptsubmit" => {
                Some(Self::UserPromptSubmit)
            }
            "pre-tool-use" | "pretooluse" => Some(Self::PreToolUse),
            "post-tool-use" | "posttooluse" => Some(Self::PostToolUse),
            "post-tool-use-failure" | "posttoolusefailure" => Some(Self::PostToolUseFailure),
            "permission-denied" | "permissiondenied" => Some(Self::PermissionDenied),
            "subagent-start" | "subagentstart" => Some(Self::SubagentStart),
            "subagent-stop" | "subagentstop" => Some(Self::SubagentStop),
            "post-compact" | "postcompact" => Some(Self::PostCompact),
            "stop" => Some(Self::Stop),
            "before-shell" | "beforeshellexecution" => Some(Self::BeforeShell),
            _ => None,
        }
    }
}

/// Normalized result of running one guard check.
#[derive(Debug, Clone, PartialEq)]
pub enum GuardAction {
    /// No opinion / pass through.
    Allow,
    /// Block the tool call / prompt / stop with an agent-facing reason.
    Block {
        reason: String,
        user_message: Option<String>,
    },
    /// Mutate tool_input (e.g. privacy redaction or subagent contract footer).
    ModifyInput {
        updated_input: Value,
        context: Option<String>,
    },
    /// Inject system/additional context without blocking.
    Context(String),
}

impl GuardAction {
    pub fn block(reason: impl Into<String>) -> Self {
        Self::Block {
            reason: reason.into(),
            user_message: None,
        }
    }

    pub fn block_with_user(reason: impl Into<String>, user_msg: impl Into<String>) -> Self {
        Self::Block {
            reason: reason.into(),
            user_message: Some(user_msg.into()),
        }
    }

    pub fn is_block(&self) -> bool {
        matches!(self, Self::Block { .. })
    }
}
