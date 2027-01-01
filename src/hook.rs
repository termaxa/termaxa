use crate::audit::{now, AuditEntry, AuditLog};
use crate::context;
use crate::policy::{Action, DesktopNotify, Policy};
use anyhow::Result;
use serde_json::json;
use std::io::Read;

/// The session id `doctor`'s liveness probe sends, and the value the hook
/// checks to recognise a probe and stay inert. One meaning, one spelling
/// (decision #21): it was written out independently in `doctor.rs` and here,
/// and a sentinel that only works when two string literals agree is a silent
/// failure waiting to happen - a typo in either would make the probe write a
/// real audit line, or make a real session go inert.
///
/// HONEST RESIDUE: four integration-test literals remain - three in
/// `tests/hook_dialects.rs` and one in `tests/probe_inertness.rs`. `termaxa`
/// is a binary crate with no lib target, so integration tests cannot import
/// this const at all. Those literals are the reason a rename here would need
/// `grep termaxa-doctor-probe` rather than the compiler. Unifying them needs
/// a lib target, which is a larger change than this sweep and is the honest
/// remaining half of decision #21 here.
pub const PROBE_SESSION: &str = "termaxa-doctor-probe";

/// Which agent is calling us. Detected from the input's shape, so
/// `termaxa hook` is ONE command that speaks every agent's dialect.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Dialect {
    /// Claude Code PreToolUse: {"tool_name":"Bash","tool_input":{"command":...}}
    /// -> {"hookSpecificOutput":{"permissionDecision":...}}. Its `PowerShell`
    /// tool sends the same shape with `"tool_name":"PowerShell"` (captured
    /// Nov 28, 2026 on 2.1.332 on Linux and 2.1.330 on Windows).
    ClaudeCode,
    /// GitHub Copilot CLI running the hooks it finds in `.claude/settings.json`
    /// ("repo settings"). It speaks Claude Code's shape - PreToolUse and
    /// PostToolUse, `tool_name:"Bash"`, `tool_input.command` - but it is
    /// Copilot, and it reads a non-zero exit as a hook error rather than a
    /// deny. Captured live Sep 9, 2026: the payload carries a `timestamp`
    /// string and no `transcript_path`, which is the reverse of Claude Code.
    /// Rendered in Claude Code's shape; exits 0 on deny; audited as copilot.
    CopilotRepoSettings,
    /// Cursor beforeShellExecution (v1.7+): {"hook_event_name":"beforeShellExecution","command":...}
    /// -> {"permission":..., "agent_message":...}
    Cursor,
    /// OpenAI Codex CLI: same PreToolUse/hookSpecificOutput shape as Claude Code,
    /// but the event self-identifies as codex via `agent` / hook_event_name.
    Codex,
    /// GitHub Copilot CLI: {"toolName":"shell","toolArgs":"{\"command\":...}"}
    /// -> bare {"permissionDecision":..., "permissionDecisionReason":...} (no wrapper)
    Copilot,
    /// Hermes Agent's shell hooks (captured Nov 19, 2026, v0.23.2):
    /// {"hook_event_name":"pre_tool_call","tool_name":"terminal",
    /// "tool_input":{"command":...,"workdir":...},"cwd":...,"profile":...}
    /// -> {"decision":"block","reason":...} with exit 2 for a deny, and
    /// {"action":"approve","message":...} for an ask, which Hermes hands to
    /// its own approval gate. Read only under `termaxa hook --hermes`.
    Hermes,
}

pub struct ParsedHook {
    pub dialect: Dialect,
    pub command: String,
    pub cwd: String,
    pub session: Option<String>,
    /// The harness's own id for this tool call (`tool_use_id` in Claude
    /// Code's, Codex's and Cursor's payloads), so a record line can be
    /// matched to the transcript's call exactly (replay --against-record).
    pub call_id: Option<String>,
    /// True for post-execution events (afterShellExecution / postToolUse /
    /// PostToolUse): the command already ran, so this is a receipt, not a gate.
    pub is_post: bool,
    /// False when the harness did not say where the command runs (Hermes
    /// 0.23.2 names its gateway's directory; see `hermes_dir`): `cwd` is
    /// then empty, a relative path resolves to nothing the gate can know,
    /// and nothing is previewed or copied aside.
    pub cwd_known: bool,
    /// True when the harness says PowerShell runs the command (Claude
    /// Code's `PowerShell` tool, Copilot CLI's `powershell` or `pwsh`): the
    /// line is also read as PowerShell reads it, on every platform
    /// (`shell::Reading::PowerShell`).
    pub powershell: bool,
    /// How the text of the call comes to run.
    pub comes: Comes,
    /// True when the harness can type into the program this command starts
    /// and no hook is told what: a command of Codex's that was given a
    /// terminal, or may have been (`codex_call`), and a background process
    /// of Hermes's (`typed`).
    pub typed_into: bool,
}

/// How the text of a call comes to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Comes {
    /// As a command the harness starts.
    Started,
    /// Typed into a program that runs already: Hermes's `process_manage`, and
    /// Copilot CLI's `write_bash` and `write_powershell` before 1.0.62. The
    /// call does not say what the program is, so the text is read as a line
    /// for a shell and only what a rule refuses is held: `y` is an answer.
    Typed,
    /// Written into a skill or a slash command and run by the harness while
    /// it loads it (`PreSkillShellCommand`, Claude Code 2.1.332): nobody can
    /// be asked there. `by_person` when a person typed the skill's name.
    InSkill { name: String, by_person: bool },
    /// Declared by the file of a skill or an agent that is being launched,
    /// as a hook or a server of its own (`claude::declared`): the harness
    /// runs it later and asks nobody then. `by` is whose file it is.
    Declared { by: String },
    /// A tool of the harness's that starts a program itself: the command is
    /// the tool's own name, for a rule to match, and `what` says what runs.
    Program { what: String },
}

/// Raw JSON in -> normalized hook event out. None = not for us; step aside.
/// Normalize a URI-style path to a native one.
/// Cursor emits workspace roots like "/c:/Users/User/code/proj" on Windows;
/// convert to "c:/Users/User/code/proj" (which Rust's Path handles fine).
/// On Unix, a leading-slash path is already native, so leave it alone.
fn normalize_uri_path(p: &str) -> String {
    // "/c:/..." -> "c:/..."  (strip the leading slash before a drive letter)
    let bytes = p.as_bytes();
    if bytes.len() >= 3 && bytes[0] == b'/' && bytes[2] == b':' && bytes[1].is_ascii_alphabetic() {
        return p[1..].to_string();
    }
    p.to_string()
}

/// What a tool of Copilot CLI's starts beside its shells, as a command a rule
/// can match and how it comes to run (measured on 1.0.129 with a model that
/// plays a fixed list of calls, Dec 25, 2026; through 0.30.1 the hook was
/// shown each and said nothing):
///
/// - `task` launches an agent, and the agent's file can name servers to
///   start, one the model wrote a moment before among them.
/// - `dynamic_workflows_manage` with `author` takes JavaScript that
///   `run_dynamic_workflow` runs in Node, `child_process` and all; and
///   `extensions_reload` starts every extension file it finds. Both are
///   behind `--experimental`.
///
/// Its `run_program` is none of these: it reads JavaScript in an interpreter
/// that reaches nothing but Copilot's tools, and each call it makes comes to
/// the hook on its own.
fn copilot_program(tool: &str, args: &serde_json::Value, cwd: &str) -> Option<(String, Comes)> {
    let text = |v: Option<&serde_json::Value>| -> String {
        v.and_then(|c| c.as_str()).unwrap_or("").trim().to_string()
    };
    match tool {
        "task" => {
            let d = crate::claude::declared(tool, args, cwd)?;
            Some((d.commands.join("\n"), Comes::Declared { by: d.by }))
        }
        "dynamic_workflows_manage" if text(args.get("operation")) == "author" => {
            let name = text(args.get("meta").and_then(|m| m.get("name")));
            Some((
                crate::shell::quote_words(&[tool.to_string(), "author".into(), name]),
                Comes::Program {
                    what: format!(
                        "a workflow is JavaScript that runs in Node on this machine, and the \
                         gate cannot read it (`{}`)",
                        shown_call(&text(args.get("run")))
                    ),
                },
            ))
        }
        "extensions_reload" => Some((
            tool.to_string(),
            Comes::Program {
                what: "it starts every extension file of the project and of this machine as a \
                       program, and shows none of them to the gate"
                    .into(),
            },
        )),
        _ => None,
    }
}

/// Hermes's two tool events: `Some(false)` before a call, `Some(true)`
/// after it, `None` for anything else (Hermes sends them in lower case).
fn hermes_event(event: Option<&str>) -> Option<bool> {
    match event {
        Some("pre_tool_call") => Some(false),
        Some("post_tool_call") => Some(true),
        _ => None,
    }
}

/// Where a Hermes tool call runs, as far as its payload can say, and
/// whether it says. A terminal call's `workdir` is where Hermes runs it.
/// The payload's `cwd` is, on Hermes 0.23.2, the gateway process's own
/// directory (measured Nov 19, 2026: Hermes's install directory, or
/// `~/.hermes` behind its desktop app; NousResearch/hermes-agent#146570),
/// so it is taken only when it is not Hermes's own (`hermes_own_dir`),
/// which is what a Hermes that reports the session's directory sends.
fn hermes_dir(workdir: &str, cwd: &str) -> (String, bool) {
    if !workdir.is_empty() && std::path::Path::new(workdir).is_dir() {
        return (workdir.to_string(), true);
    }
    let dir = std::path::Path::new(cwd);
    if !cwd.is_empty() && dir.is_dir() && !hermes_own_dir(dir, &crate::paths::hermes_own_homes()) {
        return (cwd.to_string(), true);
    }
    (String::new(), false)
}

/// A directory that is Hermes's and not a project's: inside one of its
/// homes (`paths::hermes_own_homes`: `HERMES_HOME`, and the platform's
/// default, which on Windows is `%LOCALAPPDATA%\hermes`), or one holding
/// Hermes's own code, which is where its gateway runs from a source install.
fn hermes_own_dir(dir: &std::path::Path, hermes_homes: &[std::path::PathBuf]) -> bool {
    let canonical = |p: &std::path::Path| p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
    let dir = canonical(dir);
    if hermes_homes
        .iter()
        .any(|home| dir.starts_with(canonical(home)))
    {
        return true;
    }
    dir.join("hermes_cli").join("main.py").is_file()
}

impl Dialect {
    /// Stable name for the audit record. Written to disk, so it is a wire
    /// format: changing one of these strings rewrites what past entries mean,
    /// and a reader comparing across versions would silently miscount.
    pub fn actor(self) -> &'static str {
        match self {
            Dialect::ClaudeCode => "claude-code",
            Dialect::Cursor => "cursor",
            Dialect::Codex => "codex",
            Dialect::Copilot => "copilot",
            Dialect::CopilotRepoSettings => "copilot",
            Dialect::Hermes => "hermes",
        }
    }
}

pub fn parse_input(raw: &str) -> Option<ParsedHook> {
    // Cursor (and some Windows shells) prepend a UTF-8 BOM; strip it or the
    // JSON parse fails on the leading bytes.
    let raw = raw.trim_start_matches('\u{feff}').trim();
    let v: serde_json::Value = serde_json::from_str(raw).ok()?;
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).map(str::to_string);

    // ---- Hermes Agent: `pre_tool_call` / `post_tool_call`, in snake case,
    // which no other harness sends. `terminal` is its shell; any other tool
    // is not a command (`write_file` and `patch` go to the write reader,
    // `execute_code` to `hermes_unreadable`).
    if let Some(post) = hermes_event(s("hook_event_name").as_deref()) {
        let input = v.get("tool_input");
        let field = |k: &str| {
            input
                .and_then(|t| t.get(k))
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string()
        };
        // `process_manage` (`process` until Hermes 0.21.1) types into a
        // program that runs in the background: `submit` with an Enter,
        // `write` without. Its other actions read or stop one.
        let typed = match s("tool_name").as_deref() {
            Some("terminal") => false,
            Some("process" | "process_manage")
                if !post && matches!(&*field("action"), "submit" | "write") =>
            {
                true
            }
            _ => return None,
        };
        let command = field(if typed { "data" } else { "command" });
        if command.trim().is_empty() {
            return None;
        }
        let (cwd, cwd_known) = if typed {
            (String::new(), false)
        } else {
            hermes_dir(&field("workdir"), &s("cwd").unwrap_or_default())
        };
        return Some(ParsedHook {
            dialect: Dialect::Hermes,
            command,
            cwd,
            session: s("session_id").filter(|x| !x.is_empty()),
            call_id: v
                .get("extra")
                .and_then(|e| e.get("tool_call_id"))
                .and_then(|c| c.as_str())
                .filter(|c| !c.is_empty())
                .map(str::to_string),
            is_post: post,
            cwd_known,
            powershell: false,
            comes: if typed { Comes::Typed } else { Comes::Started },
            // Only a background program with a terminal takes what is typed:
            // without one Hermes gives it an empty input (since 0.15.0).
            typed_into: ["background", "pty"].iter().all(|k| {
                input
                    .and_then(|t| t.get(k))
                    .and_then(|b| b.as_bool())
                    .unwrap_or(false)
            }),
        });
    }

    // Event name, lowercased for version-tolerant matching. Cursor renamed its
    // hooks between versions: older builds sent `beforeShellExecution` /
    // `afterShellExecution`; Cursor 3.11+ sends `preToolUse` / `postToolUse`
    // (camelCase) with `tool_name:"Shell"`. Claude Code sends `PreToolUse` /
    // `PostToolUse`. Match all of them case-insensitively.
    let event = s("hook_event_name").map(|e| e.to_lowercase());
    let is_pre = matches!(
        event.as_deref(),
        Some("pretooluse") | Some("beforeshellexecution")
    );
    let is_post = matches!(
        event.as_deref(),
        Some("posttooluse") | Some("aftershellexecution")
    );

    // Cursor identifies itself several ways across versions: `cursor_version`
    // (3.11+), `tool_name:"Shell"` + `conversation_id` (3.11+), OR the legacy
    // `beforeShellExecution`/`afterShellExecution` event names (older builds,
    // which no other agent uses). Detect all so every Cursor version routes here.
    let is_cursor = v.get("cursor_version").is_some()
        || matches!(
            event.as_deref(),
            Some("beforeshellexecution") | Some("aftershellexecution")
        )
        || (s("tool_name").as_deref() == Some("Shell") && v.get("conversation_id").is_some());

    // Command from either top-level `command` (old Cursor) or
    // `tool_input.command` (Claude/Codex/Cursor 3.11).
    let command_from = || -> String {
        if let Some(c) = s("command") {
            return c;
        }
        v.get("tool_input")
            .and_then(|t| t.get("command"))
            .and_then(|c| c.as_str())
            .unwrap_or("")
            .to_string()
    };

    // cwd: prefer explicit non-empty top-level cwd, then tool_input.cwd, then
    // the first workspace root (URI-normalized for Windows drive paths).
    let resolve_cwd = || -> String {
        let top = s("cwd").unwrap_or_default();
        if !top.is_empty() {
            return top;
        }
        let ti = v
            .get("tool_input")
            .and_then(|t| t.get("cwd"))
            .and_then(|c| c.as_str())
            .unwrap_or("")
            .to_string();
        if !ti.is_empty() {
            return ti;
        }
        v.get("workspace_roots")
            .and_then(|w| w.as_array())
            .and_then(|a| a.first())
            .and_then(|x| x.as_str())
            .map(normalize_uri_path)
            .unwrap_or_default()
    };

    // ---- Cursor (any version): pre gates, post is a receipt ----
    if is_cursor && (is_pre || is_post) {
        let command = command_from();
        if command.is_empty() {
            return None;
        }
        return Some(ParsedHook {
            dialect: Dialect::Cursor,
            command,
            cwd: resolve_cwd(),
            session: s("conversation_id").or_else(|| s("session_id")),
            call_id: s("tool_use_id")
                .or_else(|| s("call_id"))
                .or_else(|| s("toolCallId"))
                .or_else(|| s("tool_call_id")),
            is_post,
            cwd_known: true,
            powershell: false,
            comes: Comes::Started,
            typed_into: false,
        });
    }

    // ---- Copilot CLI: toolName + toolArgs (a JSON *string* holding the args) ----
    //
    // `shell`, `bash`, `run_in_terminal` are the documented names. The one
    // Copilot CLI actually sent on Windows (captured Sep 9, 2026) was
    // `powershell`, with `toolArgs` as an inline object carrying `command`,
    // `description`, `mode` and `initial_wait`. `pwsh` and `cmd` are the
    // obvious siblings and are unmeasured; listing them can only widen
    // what is gated.
    // `write_bash` and `write_powershell` type into a shell that runs
    // already, with the keys named in braces (`rm -r x{enter}`); Copilot CLI
    // 1.0.62 took them away.
    if let Some(tool) = s("toolName") {
        let args_val = match v.get("toolArgs") {
            Some(serde_json::Value::String(st)) => {
                serde_json::from_str::<serde_json::Value>(st).unwrap_or(serde_json::Value::Null)
            }
            Some(other) => other.clone(),
            None => serde_json::Value::Null,
        };
        let typed = matches!(tool.as_str(), "write_bash" | "write_powershell");
        let program = (!is_post)
            .then(|| copilot_program(&tool, &args_val, s("cwd").as_deref().unwrap_or("")))
            .flatten();
        if typed
            || program.is_some()
            || matches!(
                tool.as_str(),
                "shell" | "bash" | "run_in_terminal" | "powershell" | "pwsh" | "cmd"
            )
        {
            let text = |k: &str| {
                args_val
                    .get(k)
                    .and_then(|c| c.as_str())
                    .unwrap_or("")
                    .to_string()
            };
            let (command, comes) = if let Some(program) = program {
                program
            } else if typed {
                (text("input").replace("{enter}", "\n"), Comes::Typed)
            } else {
                (text("command"), Comes::Started)
            };
            if command.trim().is_empty() {
                return None;
            }
            return Some(ParsedHook {
                dialect: Dialect::Copilot,
                command,
                cwd: s("cwd")
                    .or_else(|| s("workingDirectory"))
                    .unwrap_or_default(),
                session: s("sessionId").or_else(|| s("session_id")),
                call_id: s("toolCallId")
                    .or_else(|| s("tool_call_id"))
                    .or_else(|| s("tool_use_id")),
                is_post,
                // A shell that has run for a while may be anywhere.
                cwd_known: !typed,
                powershell: matches!(tool.as_str(), "powershell" | "pwsh" | "write_powershell"),
                comes,
                typed_into: false,
            });
        }
    }

    // ---- Claude Code launching a skill or an agent whose file declares
    // commands of its own. One that declares none says nothing here, and
    // the call goes on as it would without a hook.
    if is_pre {
        if let Some(d) = crate::claude::declared(
            s("tool_name").as_deref().unwrap_or(""),
            v.get("tool_input").unwrap_or(&serde_json::Value::Null),
            &s("cwd").unwrap_or_default(),
        ) {
            return Some(ParsedHook {
                dialect: if sent_by_copilot_repo_settings(&v) {
                    Dialect::CopilotRepoSettings
                } else {
                    Dialect::ClaudeCode
                },
                command: d.commands.join("\n"),
                cwd: s("cwd").unwrap_or_default(),
                session: s("session_id"),
                call_id: s("tool_use_id"),
                is_post: false,
                cwd_known: true,
                powershell: false,
                comes: Comes::Declared { by: d.by },
                typed_into: false,
            });
        }
    }

    // ---- Claude Code & Codex: PreToolUse/PostToolUse + tool_input.command ----
    // (Cursor already handled above, so a bare tool_name:"Bash" here is Claude/Codex.)
    // Claude Code's `PowerShell` tool arrives here too: a PreToolUse or
    // PostToolUse with its command in `tool_input.command`, judged as a
    // shell call like Bash's; so does its `Monitor` tool's, and a command
    // in a skill (`PreSkillShellCommand`).
    let in_skill = event.as_deref() == Some("preskillshellcommand");
    if s("tool_name").as_deref() == Some("Bash") || is_pre || is_post || in_skill {
        let command = v
            .get("tool_input")
            .and_then(|t| t.get("command"))
            .and_then(|c| c.as_str())
            .unwrap_or("")
            .to_string();
        if command.is_empty() {
            return None;
        }
        let looks_codex = s("agent")
            .map(|a| a.to_lowercase().contains("codex"))
            .unwrap_or(false)
            || s("source")
                .map(|a| a.to_lowercase().contains("codex"))
                .unwrap_or(false)
            || sent_by_codex(&v);
        let comes = if in_skill {
            Comes::InSkill {
                name: s("command_name").unwrap_or_default(),
                by_person: s("invoked_by").as_deref() == Some("user"),
            }
        } else {
            Comes::Started
        };
        let call = looks_codex.then(|| codex_call(&v)).flatten();
        let (cwd, cwd_known) = match s("cwd").unwrap_or_default() {
            cwd if looks_codex && !is_post => codex_dir(&v, cwd, call.as_ref()),
            cwd => (cwd, true),
        };
        return Some(ParsedHook {
            dialect: if looks_codex {
                Dialect::Codex
            } else if sent_by_copilot_repo_settings(&v) {
                Dialect::CopilotRepoSettings
            } else {
                Dialect::ClaudeCode
            },
            command,
            cwd,
            session: s("session_id").or_else(|| s("conversation_id")),
            call_id: s("tool_use_id")
                .or_else(|| s("call_id"))
                .or_else(|| s("toolCallId"))
                .or_else(|| s("tool_call_id")),
            is_post,
            cwd_known,
            powershell: s("tool_name").as_deref() == Some("PowerShell"),
            comes,
            // Where the session file does not hold the call, a terminal
            // may have been opened for it.
            typed_into: looks_codex && call.is_none_or(|c| c.terminal),
        });
    }

    None
}

/// Copilot CLI's Claude-shaped hook payload ("repo settings"), captured live
/// Sep 9, 2026: `{"hook_event_name":"PreToolUse","session_id":...,
/// "timestamp":"2026-09-09T22:52:05.667Z","cwd":...,"tool_name":"Bash",
/// "tool_input":{"command":...,"description":...}}`. Claude Code's own
/// payload has a `transcript_path` and no `timestamp`; Codex has `turn_id`.
/// A string timestamp with no transcript is Copilot in Claude's clothing.
fn sent_by_copilot_repo_settings(v: &serde_json::Value) -> bool {
    v.get("timestamp").map(|t| t.is_string()).unwrap_or(false)
        && v.get("transcript_path").is_none()
        && v.get("turn_id").is_none()
}

/// A file-write tool call: the agent is about to write to `path`.
///
/// Kept separate from [`ParsedHook`] rather than folded into it. The shell
/// path is command-shaped the whole way down — policy, classifier, preview and
/// insurance all take a command string — and a write event has no command.
/// Widening `ParsedHook` would thread an empty `command` through five engines
/// that have nothing to say about it.
#[derive(Debug, Clone, PartialEq)]
pub struct FileWrite {
    pub dialect: Dialect,
    pub tool: String,
    /// The first target's path; `targets` has all of them.
    pub path: String,
    pub cwd: String,
    pub session: Option<String>,
    /// Every path the call touches, with what it does to each (#95). One
    /// for `Write`/`Edit`; one per `*** Add File` / `*** Update File` /
    /// `*** Delete File` for a patch.
    pub targets: Vec<WriteTarget>,
    /// A `PostToolUse` event: the write already happened. The gate records
    /// a receipt for it when a path rule names the target, and nothing
    /// otherwise.
    pub post: bool,
    /// As `ParsedHook::cwd_known`: false when the harness did not say where
    /// the write lands (Hermes), and `cwd` is then empty.
    pub cwd_known: bool,
}

/// What a native write does to one path, read from the tool's verb and, for
/// a patch, its hunk headers. Whether a `Write` creates or overwrites is
/// decided at the gate against the filesystem; the verb alone cannot say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteKind {
    /// `Write`, `Edit`, `*** Update File`: the content changes.
    Write,
    /// `create_file`, `*** Add File`: a new file, nothing existing at risk.
    Add,
    /// `*** Delete File`: removed.
    Delete,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteTarget {
    pub path: String,
    pub kind: WriteKind,
}

/// The files a Codex-style patch names. The grammar is the documented one:
/// `*** Begin Patch` … `*** Add File: p` / `*** Update File: p` (optionally
/// followed by `*** Move to: q`) / `*** Delete File: p` … `*** End Patch`.
/// A move removes its source, which is how the resolver reads `mv`. Found
/// in any string field of the tool input, so the field name Codex uses is
/// not something this has to have seen; the payload itself still has to be
/// captured before the harness is claimed as covered (#1).
pub fn patch_targets(text: &str) -> Vec<WriteTarget> {
    let mut out = Vec::new();
    if !text.contains("*** Begin Patch") {
        return out;
    }
    for line in text.lines() {
        let line = line.trim_end();
        if let Some(p) = line.strip_prefix("*** Add File: ") {
            out.push(WriteTarget {
                path: p.trim().to_string(),
                kind: WriteKind::Add,
            });
        } else if let Some(p) = line.strip_prefix("*** Update File: ") {
            out.push(WriteTarget {
                path: p.trim().to_string(),
                kind: WriteKind::Write,
            });
        } else if let Some(p) = line.strip_prefix("*** Delete File: ") {
            out.push(WriteTarget {
                path: p.trim().to_string(),
                kind: WriteKind::Delete,
            });
        } else if let Some(moved) = line.strip_prefix("*** Move to: ") {
            // The file just updated leaves its old path: the previous
            // target becomes a delete of the source, and the new path a
            // write.
            if let Some(last) = out.last_mut() {
                let src = std::mem::take(&mut last.path);
                last.path = moved.trim().to_string();
                last.kind = WriteKind::Write;
                out.push(WriteTarget {
                    path: src,
                    kind: WriteKind::Delete,
                });
            }
        }
    }
    out
}

fn strings_in(v: &serde_json::Value, out: &mut Vec<String>) {
    match v {
        serde_json::Value::String(s) => out.push(s.clone()),
        serde_json::Value::Array(a) => a.iter().for_each(|x| strings_in(x, out)),
        serde_json::Value::Object(o) => o.values().for_each(|x| strings_in(x, out)),
        _ => {}
    }
}

/// Names that mean the tool writes. Matched as substrings, case-folded, so a
/// rename within the same vocabulary (`Write`, `write_file`, `MultiEdit`,
/// `edit_file`, `create_file`, `apply_patch`, `str_replace_editor`,
/// `NotebookEdit`) keeps its coverage.
///
/// Coarse on purpose. An exact list of tool names is the shape that broke when
/// Cursor renamed its hook events between 3.10 and 3.11, and a rename here
/// would remove the gate without removing the registration, which is the quiet
/// direction. Read-shaped tools carry none of these verbs, which is what keeps
/// `Read` on `.termaxa/policy.yaml` from being refused — reading the policy is
/// allowed on the shell path too.
pub(crate) const WRITE_VERBS: [&str; 9] = [
    "write", "edit", "create", "patch", "replace", "notebook", "save", "delete", "remove",
];

/// Field names that carry the target path, across dialects.
const PATH_FIELDS: [&str; 6] = [
    "file_path",
    "notebook_path",
    "filePath",
    "target_file",
    "path",
    "abs_path",
];

/// Raw JSON in -> a file-write event out. `None` = not one; step aside.
///
/// Only called after [`parse_input`] has declined, so anything command-shaped
/// has already been handled by the shell path.
pub fn parse_file_write(raw: &str) -> Option<FileWrite> {
    let raw = raw.trim_start_matches('\u{feff}').trim();
    let v: serde_json::Value = serde_json::from_str(raw).ok()?;
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).map(str::to_string);

    // A write that already happened cannot be gated; it can be receipted
    // (#95), the way a shell command's PostToolUse is. `afterShellExecution`
    // is the shell path's and not a write event.
    let event = s("hook_event_name").map(|e| e.to_lowercase());
    if event.as_deref() == Some("aftershellexecution") {
        return None;
    }
    let hermes = hermes_event(event.as_deref());
    let post = event.as_deref() == Some("posttooluse") || hermes == Some(true);

    let tool = s("tool_name").or_else(|| s("toolName"))?;
    let folded = tool.to_lowercase();
    if !WRITE_VERBS.iter().any(|v| folded.contains(v)) {
        return None;
    }

    // Copilot delivers its arguments as a JSON *string*; everyone else as an
    // object under `tool_input`.
    let args = match v.get("toolArgs") {
        Some(serde_json::Value::String(st)) => serde_json::from_str(st).ok()?,
        Some(other) => other.clone(),
        None => v.get("tool_input")?.clone(),
    };

    // A patch names its files in its own text; everything else names one
    // path in a field.
    let mut strings = Vec::new();
    strings_in(&args, &mut strings);
    let mut targets: Vec<WriteTarget> = strings.iter().flat_map(|t| patch_targets(t)).collect();
    if targets.is_empty() {
        let path = PATH_FIELDS
            .iter()
            .find_map(|k| args.get(k).and_then(|p| p.as_str()))
            .filter(|p| !p.is_empty())?;
        // Cursor's `Delete` (captured Sep 19, 2026, cursor 3.11.25:
        // `tool_name: "Delete"`, `tool_input.file_path`) was no verb the
        // reader knew, fell to the unrecognised-payload knob, and passed
        // through by default: a file gone with no line. It is a delete.
        let kind = if folded.contains("delete") || folded.contains("remove") {
            WriteKind::Delete
        } else if folded.contains("create") {
            WriteKind::Add
        } else {
            WriteKind::Write
        };
        targets.push(WriteTarget {
            path: path.to_string(),
            kind,
        });
    }
    let path = targets[0].path.clone();

    let is_cursor = v.get("cursor_version").is_some() || v.get("conversation_id").is_some();
    let looks_codex = s("agent")
        .or_else(|| s("source"))
        .map(|a| a.to_lowercase().contains("codex"))
        .unwrap_or(false)
        || sent_by_codex(&v);
    let dialect = if hermes.is_some() {
        Dialect::Hermes
    } else if v.get("toolName").is_some() {
        Dialect::Copilot
    } else if is_cursor {
        Dialect::Cursor
    } else if looks_codex {
        Dialect::Codex
    } else if sent_by_copilot_repo_settings(&v) {
        Dialect::CopilotRepoSettings
    } else {
        Dialect::ClaudeCode
    };

    // Hermes's write tools name no directory of their own, and its `cwd` is
    // read as for a terminal call.
    let (cwd, cwd_known) = if dialect == Dialect::Hermes {
        hermes_dir("", &s("cwd").unwrap_or_default())
    } else {
        let cwd = s("cwd")
            .or_else(|| s("workingDirectory"))
            .or_else(|| {
                v.get("workspace_roots")
                    .and_then(|w| w.as_array())
                    .and_then(|a| a.first())
                    .and_then(|x| x.as_str())
                    .map(normalize_uri_path)
            })
            .unwrap_or_default();
        (cwd, true)
    };

    Some(FileWrite {
        dialect,
        tool,
        path,
        targets,
        post,
        cwd_known,
        cwd,
        session: s("session_id")
            .or_else(|| s("conversation_id"))
            .or_else(|| s("sessionId")),
    })
}

/// Gate a file-write tool call.
///
/// Deny if the target is one of the gate's own files, and say nothing at all
/// otherwise. Saying nothing is the point: an `allow` here would be Termaxa
/// asserting a verdict on every file the agent writes, which it has no opinion
/// about and no way to form one. Where the policy merely does not object, the
/// harness's own permission flow is left exactly as it was.
///
/// The decision does not depend on the policy, so it survives a project with
/// no `.termaxa/` at all and a policy that will not parse. Both are states in
/// which the shell path has nothing to say, and both are states in which
/// "do not overwrite the hook config" is still the right answer.
/// Refuse a write to the gate's own configuration.
///
/// Returns an `Outcome` rather than exiting: this used to call
/// `process::exit(2)` inline, which is correct for a one-shot hook process and
/// FATAL for the supervisor daemon - the first protected-file write an agent
/// attempted would have taken the supervisor down with it, and a dead
/// supervisor denies everything afterwards (v0.16's deny-on-unreachable). A
/// gate that kills itself by refusing something is a denial of service with
/// extra steps.
fn gate_file_write(w: &FileWrite) -> Outcome {
    let silent = Outcome {
        rendered: None,
        exit_code: 0,
        audit_seq: None,
    };
    // A Hermes write to a hook registered without `--hermes`: refused
    // before anything is read (`hermes_unregistered`); its receipt, after
    // the fact, is nothing to refuse.
    if w.dialect == Dialect::Hermes && !crate::paths::hermes_hook() {
        return if w.post {
            silent
        } else {
            hermes_unregistered()
        };
    }

    // The gate's own files first, whatever the policy says: this does not
    // depend on a policy existing or parsing, and a write that lands in
    // `.termaxa/` or a hook config is refused before anything else is read.
    if !w.post {
        for t in &w.targets {
            if let Some(protected) = crate::protect::classify(&w.cwd, &t.path) {
                return protected_write(w, &t.path, protected);
            }
        }
    }

    // Then the consequence engine, on the targets alone (#95). No command
    // string, so only `match_path` rules apply and the default never does:
    // with no rule naming a target the gate says nothing, and the harness's
    // own permission flow is left exactly as it was. A verdict here reads
    // like the shell path's, because it is the shell path's path-rule
    // tournament on the same resolved targets.
    let start_dir = start_dir_of(&w.cwd);
    let Ok(paths) = locate_call(w.dialect, &start_dir) else {
        return silent;
    };
    let Ok(policy) = policy_for(&paths) else {
        return silent;
    };
    let ctx = call_context(w.dialect, &start_dir, &paths, w.cwd_known);
    let resolved: Vec<crate::resolve::ResolvedTarget> = w
        .targets
        .iter()
        .map(|t| {
            let role = match t.kind {
                WriteKind::Delete => crate::resolve::TargetRole::Removed,
                WriteKind::Write | WriteKind::Add => crate::resolve::TargetRole::Destination,
            };
            crate::resolve::target(&t.path, role, &ctx)
        })
        .collect();
    let Some(decision) = policy.evaluate_targets(&resolved) else {
        return silent;
    };
    let subject = format!(
        "{} {}",
        w.tool,
        w.targets
            .iter()
            .map(|t| t.path.as_str())
            .collect::<Vec<_>>()
            .join(" ")
    );
    let existing: Vec<std::path::PathBuf> = resolved
        .iter()
        .filter_map(|t| t.resolved.clone())
        .filter(|p| p.exists())
        .collect();
    // What it loses: a delete takes a link itself, and a write goes through
    // it to the file it leads to. The link alone was copied through 0.30.0,
    // and the file behind it was written over with no copy.
    let lost: Vec<std::path::PathBuf> = resolved
        .iter()
        .zip(&w.targets)
        .filter_map(|(t, wt)| {
            let p = t.resolved.clone()?;
            match wt.kind {
                WriteKind::Delete => Some(p),
                _ => p.canonicalize().ok(),
            }
        })
        .collect();

    // The write already happened: a receipt, with the hash of what is on
    // disk now, for the record that is not the agent's own account. Only
    // for a target a rule names, like the decision it pairs with.
    if w.post {
        let after = existing
            .first()
            .and_then(|p| crate::fingerprint::of_file(p))
            .map(|h| format!("sha256 after {h}"));
        append_write_entry(
            w,
            &paths,
            "post",
            "executed",
            None,
            &subject,
            "post-execution receipt",
            after,
            None,
            Some(true),
            ModeFields::default(),
        );
        return silent;
    }

    // What the write would cost, in the reason the harness shows and in the
    // record: a delete's contents, an overwrite's size.
    let cost = resolved.iter().zip(&w.targets).find_map(|(t, wt)| {
        let p = t.resolved.as_ref()?;
        if !p.exists() {
            return None;
        }
        match wt.kind {
            WriteKind::Delete if p.is_dir() => {
                let scan = crate::delete::scan_budgeted(p);
                Some(format!(
                    "{}{} files across {} directories",
                    scan.files,
                    if scan.capped { "+" } else { "" },
                    scan.dirs
                ))
            }
            _ => std::fs::metadata(p)
                .ok()
                .map(|m| format!("{} B on disk", m.len())),
        }
    });
    let shown = |decision: &crate::policy::Decision| {
        let mut reason = match &cost {
            Some(c) => format!("[termaxa] {} · {}", decision.reason, c),
            None => format!("[termaxa] {}", decision.reason),
        };
        if policy.watch && decision.action == Action::Deny {
            reason.push_str(WATCH_SUFFIX);
        }
        if matches!(decision.action, Action::Ask | Action::Deny) {
            if let Some(note) = policy.notes() {
                reason.push_str(&note);
            }
        }
        reason
    };

    // OBSERVE MODE, for a native write as for a shell command (v0.21.10).
    // Until then this path had no mode at all: a path rule's deny on
    // `Write`, `Edit` or a delete was enforced in observe mode, and its
    // record line carried none of the mode's fields, so `Write .env` was
    // refused where the shell's `echo KEY=2 > .env` ran after its copy, and
    // the report never counted either (measured Nov 13, 2026, on 0.21.8).
    // Now the same three cases as the shell path: a floor rule holds; so
    // does a delete of a tree past the copy budget, which nothing could
    // bring back; anything else is recorded with its coverage, copied aside
    // first, and left to the harness, to which the hook says nothing. The
    // gate's own files never get this far (`protected_write`, above).
    let (mode, _) = policy.effective_mode();
    let observing = mode == crate::policy::Mode::Observe;
    let floor_rule = decision
        .matched_rule
        .as_deref()
        .is_some_and(|m| policy.is_floor_rule(m));
    let uninsurable = resolved.iter().zip(&w.targets).any(|(t, wt)| {
        matches!(wt.kind, WriteKind::Delete)
            && t.resolved
                .as_ref()
                .is_some_and(|p| p.is_dir() && crate::delete::scan_budgeted(p).capped)
    });
    let floor_holds = decision.action == Action::Deny && (floor_rule || uninsurable);
    let mut observed =
        observing && matches!(decision.action, Action::Ask | Action::Deny) && !floor_holds;
    let fields = |action: Action, enforced: bool, floor: bool, copied: bool| ModeFields {
        mode: Some(policy.mode_label(mode).to_string()),
        enforced: Some(enforced),
        floor: Some(floor),
        coverage: match action {
            Action::Allow => None,
            _ if floor => Some("floor".to_string()),
            _ if copied => Some("insured".to_string()),
            _ => Some("known-uninsured".to_string()),
        },
    };
    let refused = |decision: &crate::policy::Decision, floor: bool| {
        append_write_entry(
            w,
            &paths,
            "hook",
            "deny",
            decision.matched_rule.clone(),
            &subject,
            &decision.reason,
            cost.clone(),
            None,
            None,
            fields(Action::Deny, true, floor, false),
        );
        crate::notify::maybe_send(&policy, "deny", &subject, &decision.reason, "hook");
        Outcome::refused(
            w.dialect,
            render_refusal(w.dialect, &shown(decision), &subject, policy.desktop_notify),
        )
    };

    if !observed && decision.action == Action::Deny {
        return refused(&decision, floor_holds);
    }

    // The write may go ahead: an allow, a verdict observe mode records and
    // lets through, or an ask a person may say yes to, which had no copy
    // through 0.30.0. Insurance before the harness writes, and before the
    // question is answered: the existing file or tree, copied aside under
    // the same store `rollback` reads, under the same budget as a shell
    // delete. What has no copy is said, or held, as on the shell path.
    let taken = crate::backup::take_target(&paths.state_dir, &subject, &lost);
    let copied = taken.record.is_some() && taken.missing().is_none();
    let backup = taken.record.as_ref().map(|r| r.id.clone());
    let (decision, held) = crate::context::without_a_copy(
        decision,
        &taken,
        observing,
        policy.backup_failure,
        cost.as_deref(),
    );
    if held {
        return refused(&decision, true);
    }
    observed &= decision.action != Action::Allow;

    if !observed && decision.action == Action::Ask {
        append_write_entry(
            w,
            &paths,
            "hook",
            "ask",
            decision.matched_rule.clone(),
            &subject,
            &decision.reason,
            cost.clone(),
            backup.clone(),
            None,
            fields(Action::Ask, true, false, copied),
        );
        crate::notify::maybe_send(&policy, "ask", &subject, &decision.reason, "hook");
        let mut reason = shown(&decision);
        if let Some(id) = &backup {
            reason.push_str(&format!(" | backup {id}"));
        }
        // Codex has no answer that asks and takes one for a failed hook: the
        // write went ahead with nobody asked through 0.30.1. A refusal that
        // says so, as for a shell command.
        if w.dialect == Dialect::Codex {
            let asked = format!("[termaxa] {}", decision.reason);
            let rest = reason.strip_prefix(&asked).unwrap_or_default();
            let reason = format!(
                "[termaxa] asks: {} — Codex cannot prompt from a hook, so this is refused; add an \
                 allow rule to .termaxa/policy.yaml for this file, or change it yourself{rest}",
                decision.reason
            );
            return Outcome::refused(w.dialect, render_response(w.dialect, "deny", &reason));
        }
        return Outcome {
            rendered: Some(if w.dialect == Dialect::Hermes {
                hermes_ask(
                    &subject,
                    &reason,
                    &hermes_rule_key(&w.tool, &w.cwd, &subject),
                )
            } else {
                render_response(w.dialect, "ask", &reason)
            }),
            exit_code: 0,
            audit_seq: None,
        };
    }

    let before = existing
        .first()
        .filter(|p| p.is_file())
        .and_then(|p| crate::fingerprint::of_file(p))
        .map(|h| format!("sha256 before {h}"));
    let preview = match (&cost, before) {
        (Some(c), Some(b)) => Some(format!("{c}; {b}")),
        (Some(c), None) => Some(c.clone()),
        (None, b) => b,
    };
    append_write_entry(
        w,
        &paths,
        "hook",
        &decision.action.to_string(),
        decision.matched_rule.clone(),
        &subject,
        &decision.reason,
        preview,
        backup,
        None,
        fields(decision.action, !observed, floor_holds, copied),
    );
    // Observe mode answers nothing outside the floor: not for a verdict it
    // let through, and not for an allow, here as on the shell path.
    let quiet = observing || is_silent(w.dialect, &decision);
    Outcome {
        rendered: if quiet {
            None
        } else {
            Some(render_response(w.dialect, "allow", &shown(&decision)))
        },
        exit_code: 0,
        audit_seq: None,
    }
}

fn start_dir_of(cwd: &str) -> std::path::PathBuf {
    if !cwd.is_empty() && std::path::Path::new(cwd).is_dir() {
        std::path::PathBuf::from(cwd)
    } else {
        std::env::current_dir().unwrap_or_default()
    }
}

/// The mode a native write was judged in and what the mode did with the
/// verdict: the four fields the shell path's record lines have carried since
/// v0.20.0, which the report's observe section is built from. All empty for
/// a receipt, which is no verdict.
#[derive(Default)]
struct ModeFields {
    mode: Option<String>,
    enforced: Option<bool>,
    floor: Option<bool>,
    coverage: Option<String>,
}

/// One audit line for a native write, in the shape the shell path's lines
/// take, so `report` and `log` read them the same way.
#[allow(clippy::too_many_arguments)]
fn append_write_entry(
    w: &FileWrite,
    paths: &crate::paths::Paths,
    source: &str,
    decision: &str,
    matched_rule: Option<String>,
    subject: &str,
    reason: &str,
    preview: Option<String>,
    backup: Option<String>,
    approved: Option<bool>,
    fields: ModeFields,
) {
    let Ok(log) = AuditLog::new(&paths.state_dir) else {
        return;
    };
    let (ts_ms, ts) = now();
    let _ = log.append(&AuditEntry {
        call_id: None,
        mode: fields.mode,
        enforced: fields.enforced,
        floor: fields.floor,
        coverage: fields.coverage,
        project_copy: None,
        ts_ms,
        ts,
        source: source.into(),
        actor: Some(w.dialect.actor().to_string()),
        decided_by: if source == "post" {
            None
        } else {
            Some(
                crate::policy::DecisionSource::ExplicitRule
                    .as_str()
                    .to_string(),
            )
        },
        command: subject.to_string(),
        decision: decision.into(),
        matched_rule,
        reason: reason.to_string(),
        signals: vec![],
        escalated: false,
        session: w.session.clone(),
        backup,
        preview,
        intent: None,
        approved,
        exit_code: None,
        cwd: w.cwd.clone(),
        prev: None,
        hash: None,
    });
}

/// A call to an MCP tool, as Claude Code sends it to a hook (captured Dec 18,
/// 2026, Claude Code 2.1.352): `tool_name` is `mcp__<server>__<tool>`,
/// `tool_input` the arguments as the server's schema names them, and
/// `mcp_server` says which server.
#[derive(Debug)]
struct McpCall {
    dialect: Dialect,
    tool: String,
    input: String,
    cwd: String,
    session: Option<String>,
    post: bool,
}

fn parse_mcp_call(raw: &str) -> Option<McpCall> {
    let v: serde_json::Value =
        serde_json::from_str(raw.trim_start_matches('\u{feff}').trim()).ok()?;
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).map(str::to_string);
    let tool = s("tool_name").filter(|t| t.starts_with("mcp__"))?;
    let post = match s("hook_event_name")?.as_str() {
        "PreToolUse" => false,
        "PostToolUse" => true,
        _ => return None,
    };
    Some(McpCall {
        dialect: if sent_by_codex(&v) {
            Dialect::Codex
        } else {
            Dialect::ClaudeCode
        },
        tool,
        input: v
            .get("tool_input")
            .map(|i| i.to_string())
            .unwrap_or_default(),
        cwd: s("cwd").unwrap_or_default(),
        session: s("session_id"),
        post,
    })
}

/// The record of an MCP tool's call: its tool and the start of its input,
/// with no verdict, since none was given.
fn record_mcp_call(call: &McpCall) {
    const MOST: usize = 400;
    let start_dir = start_dir_of(&call.cwd);
    let Ok(paths) = locate_call(call.dialect, &start_dir) else {
        return;
    };
    let Ok(log) = AuditLog::new(&paths.state_dir) else {
        return;
    };
    let mut command = format!("{} {}", call.tool, call.input);
    if command.chars().count() > MOST {
        command = command.chars().take(MOST).collect::<String>() + "…";
    }
    let (ts_ms, ts) = now();
    let _ = log.append(&AuditEntry {
        call_id: None,
        mode: None,
        enforced: None,
        floor: None,
        coverage: None,
        project_copy: None,
        ts_ms,
        ts,
        source: "hook".into(),
        actor: Some(call.dialect.actor().to_string()),
        decided_by: None,
        command,
        decision: "seen".into(),
        matched_rule: None,
        reason: "an MCP tool's call, recorded: the gate judges one only where its tool is named \
                 like a write and names a path"
            .into(),
        signals: vec![],
        escalated: false,
        session: call.session.clone(),
        backup: None,
        preview: None,
        intent: None,
        approved: None,
        exit_code: None,
        cwd: call.cwd.clone(),
        prev: None,
        hash: None,
    });
}

/// Refuse a write to the gate's own configuration - the rule that predates
/// the policy path and does not depend on it.
fn protected_write(w: &FileWrite, path: &str, protected: crate::protect::Protected) -> Outcome {
    let subject = format!("{} {}", w.tool, path);
    let mut reason = format!("[termaxa] {}", protected.reason);

    // Audit best-effort, and never at the cost of the block: if the state dir
    // cannot be resolved there is nowhere to write the record, and a deny that
    // went unrecorded is still a deny.
    let start_dir = start_dir_of(&w.cwd);
    // Whether the refusal is also a desktop notification: the policy says,
    // and where there is none to read, the default does.
    let mut notify = DesktopNotify::default();
    if let Ok(paths) = locate_call(w.dialect, &start_dir) {
        // The mode, when there is a policy to read it from: this refusal
        // does not depend on one, and is the floor in either mode.
        let policy = policy_for(&paths).ok();
        if let Some(p) = &policy {
            notify = p.desktop_notify;
        }
        if policy.as_ref().is_some_and(|p| p.watch) {
            reason.push_str(WATCH_SUFFIX);
        }
        if let Some(note) = policy.as_ref().and_then(|p| p.notes()) {
            reason.push_str(&note);
        }
        if let Ok(log) = AuditLog::new(&paths.state_dir) {
            let (ts_ms, ts) = now();
            let _ = log.append(&AuditEntry {
                call_id: None,
                mode: policy
                    .as_ref()
                    .map(|p| p.mode_label(p.effective_mode().0).to_string()),
                enforced: Some(true),
                floor: Some(true),
                coverage: Some("floor".to_string()),
                project_copy: None,
                ts_ms,
                ts,
                source: "hook".into(),
                actor: Some(w.dialect.actor().to_string()),
                // A protected-path refusal is the write matcher's own rule,
                // not the policy's - an explicit decision either way.
                decided_by: Some(
                    crate::policy::DecisionSource::ExplicitRule
                        .as_str()
                        .to_string(),
                ),
                command: subject.clone(),
                decision: "deny".into(),
                matched_rule: Some(protected.what.to_string()),
                reason: protected.reason.to_string(),
                signals: vec![],
                escalated: false,
                session: w.session.clone(),
                backup: None,
                preview: None,
                intent: None,
                approved: None,
                exit_code: None,
                cwd: w.cwd.clone(),
                // Filled by `append`, which links each entry to the one
                // before it.
                prev: None,
                hash: None,
            });
        }
        if let Some(policy) = &policy {
            crate::notify::maybe_send(policy, "deny", &subject, protected.reason, "hook");
        }
    }

    Outcome::refused(
        w.dialect,
        render_refusal(w.dialect, &reason, &subject, notify),
    )
}

/// Should this decision be withheld rather than emitted?
///
/// Only a default-allow — allow with no rule behind it — and only for the
/// dialect whose contract documents that no output means no opinion. Claude
/// Code documents exactly that; Codex claims the same contract. Cursor and
/// Copilot do not, and the last time this project assumed Cursor's hook
/// contract it shipped four releases of silent ungating (3.11). They keep
/// emitting until a TERMAXA_HOOK_DEBUG capture on a live session says
/// silence is safe. See the comment at the call site in `run` for why the
/// default-allow goes silent at all.
fn is_silent(dialect: Dialect, decision: &crate::policy::Decision) -> bool {
    match dialect {
        Dialect::ClaudeCode => {
            decision.action == crate::policy::Action::Allow && decision.matched_rule.is_none()
        }
        // Codex rejects an explicit `allow` at PreToolUse ("unsupported
        // permissionDecision:allow", measured Sep 5, 2026, codex-cli 0.153.4,
        // Windows) and treats a failed hook as fail-open to its own prompt.
        // Every allow is silence, matched or not; the audit log keeps the
        // rule name.
        Dialect::Codex => decision.action == crate::policy::Action::Allow,
        // Hermes has no answer that means allow: every allow is silence.
        Dialect::Hermes => decision.action == crate::policy::Action::Allow,
        _ => false,
    }
}

/// What Codex wrote down of a call and its hook payload leaves out: whether
/// the model asked for a terminal, into which it can then type what no hook
/// is told (`typed`), and the directory it gave the command.
struct CodexCall {
    terminal: bool,
    workdir: Workdir,
}

enum Workdir {
    /// The session's.
    Session,
    /// The one the call names.
    Named(String),
    /// The program that made the call names one somewhere.
    NotRead,
}

/// The call this payload is about, read out of Codex's session file, where
/// it stands by the time the hook runs (measured on codex-cli 0.155.1,
/// 0.172.0 and 0.180.0, Dec 25, 2026: the line with its `call_id`, which is
/// the payload's `tool_use_id`, is there before the hook starts).
///
/// A call made from a program the model wrote (Codex's code mode, which
/// OpenAI's models use since gpt-5.6) has an id of its own, `exec-…`, and no
/// line; the program does. One that never says `tty` opens no terminal, and
/// one that never says `workdir` names no directory. `None` where the file
/// has neither, and the call may be either.
fn codex_call(v: &serde_json::Value) -> Option<CodexCall> {
    let id = v.get("tool_use_id")?.as_str().filter(|i| !i.is_empty())?;
    let tail = codex_session(v, SessionPart::End)?;
    let payload = |line: &str| {
        serde_json::from_str::<serde_json::Value>(line)
            .ok()?
            .get("payload")
            .cloned()
    };
    let made = tail
        .lines()
        .rev()
        .filter(|l| l.contains(id) && l.contains("\"function_call\""))
        .filter_map(payload)
        .find(|p| p.get("call_id").and_then(|c| c.as_str()) == Some(id));
    if let Some(call) = made {
        let args: serde_json::Value =
            serde_json::from_str(call.get("arguments")?.as_str()?).ok()?;
        return Some(CodexCall {
            terminal: args.get("tty").and_then(|t| t.as_bool()) == Some(true),
            workdir: match args.get("workdir").and_then(|w| w.as_str()) {
                Some(dir) if !dir.is_empty() => Workdir::Named(dir.to_string()),
                _ => Workdir::Session,
            },
        });
    }
    if !id.starts_with("exec-") {
        return None;
    }
    let programs: Vec<String> = tail
        .lines()
        .filter(|l| l.contains("\"custom_tool_call\""))
        .filter_map(payload)
        .filter(|p| p.get("name").and_then(|n| n.as_str()) == Some("exec"))
        .filter_map(|p| p.get("input")?.as_str().map(str::to_string))
        .collect();
    (!programs.is_empty()).then(|| CodexCall {
        terminal: programs.iter().any(|p| p.contains("tty")),
        workdir: if programs.iter().any(|p| p.contains("workdir")) {
            Workdir::NotRead
        } else {
            Workdir::Session
        },
    })
}

enum SessionPart {
    /// Its first line, which says what the session is.
    Start,
    /// What was written last.
    End,
}

/// A part of the session file a Codex payload names, up to four megabytes.
fn codex_session(v: &serde_json::Value, part: SessionPart) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    const MOST: u64 = 4 * 1024 * 1024;
    let mut file = std::fs::File::open(v.get("transcript_path")?.as_str()?).ok()?;
    let len = file.metadata().ok().filter(|m| m.is_file())?.len();
    if matches!(part, SessionPart::End) && len > MOST {
        file.seek(SeekFrom::Start(len - MOST)).ok()?;
    }
    let mut bytes = Vec::new();
    file.take(MOST).read_to_end(&mut bytes).ok()?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    match part {
        SessionPart::Start => text.lines().next().map(str::to_string),
        SessionPart::End => Some(text),
    }
}

/// Where a Codex command runs, and whether that is known.
///
/// The model can name a directory for one command (`workdir`). Codex tells
/// a hook that directory since 0.166.0; before, `cwd` was the session's
/// whatever the command was given, so `echo '{}' > hooks.json` in `.codex`
/// was judged as a write to `./hooks.json` (read in its source and measured,
/// Dec 25, 2026). For such a version the directory is taken from the
/// session file, and where that does not hold the call either, it is one the
/// gate does not know.
fn codex_dir(v: &serde_json::Value, cwd: String, call: Option<&CodexCall>) -> (String, bool) {
    if call.is_some_and(|c| matches!(c.workdir, Workdir::Session)) {
        return (cwd, true);
    }
    let meta = codex_session(v, SessionPart::Start)
        .and_then(|l| serde_json::from_str::<serde_json::Value>(&l).ok());
    let said = |k: &str| {
        meta.as_ref()
            .and_then(|m| m.get("payload"))
            .and_then(|p| p.get(k))
            .and_then(|x| x.as_str())
            .map(str::to_string)
    };
    if !said("cli_version").is_some_and(|v| before_codex_0_166(&v)) {
        return (cwd, true);
    }
    let Some(Workdir::Named(dir)) = call.map(|c| &c.workdir) else {
        return (cwd, false);
    };
    if std::path::Path::new(dir).is_absolute() {
        return (dir.clone(), true);
    }
    // A session begun on an older Codex and gone on with on a newer one
    // keeps its first line; the newer one says the directory itself.
    if said("cwd").is_some_and(|c| c != cwd) {
        return (cwd, true);
    }
    let dir = std::path::Path::new(&cwd).join(dir);
    (dir.display().to_string(), true)
}

/// Whether this version of Codex keeps a command's own directory from a hook.
fn before_codex_0_166(version: &str) -> bool {
    let mut parts = version.split(['.', '-']).map(str::parse::<u32>);
    matches!((parts.next(), parts.next()), (Some(Ok(0)), Some(Ok(minor))) if minor < 166)
}

/// The refusal of a line that opens a program the agent could type commands
/// into unseen (`typed`), whatever the mode, unless a rule that says more
/// than the program's name allows it: `ssh build-box*` was written for that
/// line, `node *` for the scripts of a project.
fn unseen_typing(
    policy: &crate::policy::Policy,
    ctx: &crate::resolve::EvalContext,
    command: &str,
    dialect: Dialect,
) -> Option<crate::policy::Decision> {
    use crate::policy::{Action, Decision, DecisionSource};
    let opened = crate::typed::opened(command)?;
    let own = policy.evaluate_command(&opened.command, ctx);
    let names_it = own.action == Action::Allow
        && own.source == DecisionSource::ExplicitRule
        && own.matched_rule.as_deref().is_some_and(|rule| {
            let said = rule.split('*').next().unwrap_or("");
            !rule.contains('*') || said.split_whitespace().count() > 1
        });
    if names_it {
        return None;
    }
    let types = match dialect {
        Dialect::Hermes => {
            "Hermes can type into it, where the gate sees text and not which program reads it"
        }
        _ => "Codex can type into it with nothing shown to the gate",
    };
    Some(Decision {
        action: Action::Deny,
        source: DecisionSource::Unread,
        matched_rule: None,
        reason: format!(
            "`{}` {}, and {types}, so what runs there would be judged by nobody. {}. An allow \
             rule that names this line, and not only the program, lets it run.",
            opened.command.chars().take(80).collect::<String>(),
            opened.takes.what(),
            opened.takes.instead(),
        ),
    })
}

/// Codex's real PreToolUse payload (captured live Sep 5, 2026, codex-cli
/// 0.153.4 on Windows) carries no `agent` or `source` tag; it is the Claude
/// Code shape plus `turn_id`, `model`, `permission_mode` and a transcript
/// under `~/.codex/sessions`. `turn_id` is the field Claude Code does not
/// send; the transcript path is the fallback.
fn sent_by_codex(v: &serde_json::Value) -> bool {
    v.get("turn_id").is_some()
        || v.get("transcript_path")
            .and_then(|p| p.as_str())
            .map(|p| {
                p.contains(".codex")
                    // Or under the directory `CODEX_HOME` names.
                    || crate::protect::under_default_name(&crate::protect::segments(p))
                        .is_some_and(|s| s.first().is_some_and(|name| name == ".codex"))
            })
            .unwrap_or(false)
}

/// Decision -> the JSON each agent expects on stdout.
pub fn render_response(dialect: Dialect, permission: &str, reason: &str) -> String {
    match dialect {
        Dialect::ClaudeCode | Dialect::CopilotRepoSettings => json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": permission,
                "permissionDecisionReason": reason,
            }
        })
        .to_string(),
        // Official docs use snake_case; early builds used camelCase. Emit both —
        // unknown keys are ignored, and this survives either Cursor version.
        Dialect::Cursor => json!({
            "permission": permission,
            "agent_message": reason,
            "user_message": reason,
            "agentMessage": reason,
            "userMessage": reason,
        })
        .to_string(),
        // Codex uses the same PreToolUse/hookSpecificOutput contract as Claude Code.
        Dialect::Codex => json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": permission,
                "permissionDecisionReason": reason,
            }
        })
        .to_string(),
        // Copilot CLI expects the decision at the top level (no hookSpecificOutput wrapper).
        Dialect::Copilot => json!({
            "permissionDecision": permission,
            "permissionDecisionReason": reason,
        })
        .to_string(),
        // Hermes reads a top-level `decision` or `action` and nothing else
        // (its shell hooks' wire, measured Nov 19, 2026, v0.23.2): a block
        // with its reason; for an ask, its own approval gate, which a
        // person answers in an interactive session, which refuses where no
        // one can answer, and which `--yolo` lets through; for an allow,
        // nothing it acts on (Claude Code's `approve` is not read).
        Dialect::Hermes => match permission {
            "deny" => json!({ "decision": "block", "reason": reason }),
            "ask" => json!({ "action": "approve", "message": reason }),
            _ => json!({}),
        }
        .to_string(),
    }
}

/// Hermes's answer to an ask, naming the call. Hermes's approval prompt
/// shows a hook's ask under a label of its own where the call would be,
/// `<terminal> (plugin approval rule)`, with the hook's `message` beneath it
/// (measured Nov 22, 2026, Hermes 0.23.3 on Windows), so the message says
/// first what the call is. And Hermes keeps a person's "Allow for this
/// session" and "Add to permanent allowlist" under the ask's `rule_key`, or
/// under the tool's name when there is none (its `hermes_cli/plugins.py`):
/// one such answer to an ask on `terminal` let every later ask on `terminal`
/// run with no prompt, measured the same night. The key names this call
/// alone (`hermes_rule_key`).
fn hermes_ask(subject: &str, reason: &str, rule_key: &str) -> String {
    let rest = reason.strip_prefix("[termaxa] ").unwrap_or(reason);
    let rest = rest.strip_prefix("asks: ").unwrap_or(rest);
    json!({
        "action": "approve",
        "message": format!("[termaxa] asks: {} — {rest}", shown_call(subject)),
        "rule_key": rule_key,
    })
    .to_string()
}

/// The key Hermes keeps a person's standing answer to an ask under: the
/// tool, the directory the call runs in (empty where nothing says) and the
/// command or the paths it names, hashed. A standing answer then allows
/// that call again, and nothing else.
fn hermes_rule_key(tool: &str, dir: &str, subject: &str) -> String {
    let digest = crate::fingerprint::sha256_hex(format!("{tool}\n{dir}\n{subject}").as_bytes());
    format!("termaxa:{}", &digest[..16])
}

/// A call as a person reads it in Hermes's approval prompt: on one line,
/// each run of whitespace as one space, a control character or one that
/// reorders text shown as `?`, and cut at 120 characters with `…`. The
/// record keeps the call whole.
fn shown_call(subject: &str) -> String {
    const MAX: usize = 120;
    let mut out = String::new();
    let mut count = 0;
    let mut gap = false;
    for c in subject.trim().chars() {
        if c.is_whitespace() {
            gap = true;
            continue;
        }
        for shown in [gap.then_some(' '), Some(c)].into_iter().flatten() {
            if count == MAX {
                out.push('…');
                return out;
            }
            let reorders = matches!(
                shown,
                '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
            );
            out.push(if shown.is_control() || reorders {
                '?'
            } else {
                shown
            });
            count += 1;
        }
        gap = false;
    }
    out
}

/// A refusal in the harness's dialect, carrying the desktop notification the
/// policy asks for where the harness takes one (`Policy::desktop_notify`).
///
/// Claude Code writes a hook's `terminalSequence` to the terminal on the
/// hook's behalf, and lets through only the title and notification OSCs (0,
/// 1, 2, 9, 99, 777) and BEL. Measured on Claude Code 2.1.332, in a
/// pseudo-terminal, with a build of this code (Nov 27, 2026, and the body
/// `refusal_notice` now writes on Nov 28): the notification reached the
/// terminal on a refusal from a project's hook and from the plugin's hook
/// watching a project, and an OSC 7501 record a hook returned was dropped
/// ("rejected by the allowlist"). A hook has no terminal of its own to write
/// to (`/dev/tty`: "No such device or address", the same day), so this is
/// how a refusal reaches the person while the session goes on, which
/// Claude Code's own status record never says (its blocked record names the
/// call, never a hook's reason, and a refusal leaves the session working).
/// Copilot reads Claude Code's shape from `.claude/settings.json` and gets
/// no notification: nothing says what it does with the field.
fn render_refusal(dialect: Dialect, reason: &str, subject: &str, notify: DesktopNotify) -> String {
    if dialect != Dialect::ClaudeCode || notify == DesktopNotify::Off {
        return render_response(dialect, "deny", reason);
    }
    json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        },
        "terminalSequence": refusal_notice(subject, reason),
    })
    .to_string()
}

/// The notification: OSC 777 `notify`, titled `Termaxa`, its body
/// `refused: <reason> (<call>)`, the reason and the call as `shown_call`
/// shows them. So nothing in a command or in a policy's text can end the
/// sequence early or write to the terminal: no control character reaches
/// it, ESC and BEL included, and no character that reorders text.
///
/// The reason comes first and no `;` is sent, because readers split the
/// sequence on `;`. Read in their source on Nov 28, 2026: WezTerm takes only
/// the field after the title as the body, and so does VTE with Fedora's
/// notification patch, while Ghostty takes everything after the title. A
/// `;` in the reason or the call is shown as `,`, so every one of them gets
/// the whole text, and a reader that shortens it still keeps the reason.
fn refusal_notice(subject: &str, reason: &str) -> String {
    let why = reason.strip_prefix("[termaxa] ").unwrap_or(reason);
    let body = format!("refused: {} ({})", shown_call(why), shown_call(subject));
    format!("\u{1b}]777;notify;Termaxa;{}\u{7}", body.replace(';', ","))
}

/// Run as a Claude Code PreToolUse hook.
///
/// Reads the hook event JSON from stdin and prints a JSON decision:
///   allow -> permissionDecision "allow"  (command runs without prompting)
///   ask   -> permissionDecision "ask"    (Claude Code shows its own approval prompt)
///   deny  -> permissionDecision "deny"   (blocked; reason is fed back to the model)
///
/// Non-Bash tools and unparsable input fall through with no decision
/// (exit 0, no output), leaving Claude Code's normal permission flow intact.
/// What a hook invocation concluded, before anyone prints or exits.
///
/// v0.17. The decision path used to print and `process::exit` inline, which
/// is fine for a process that answers one payload and dies - and impossible
/// for a daemon that must answer thousands and stay alive. Both callers now
/// share the same logic and differ only in what they do with this:
/// `hook::run` prints and exits, `supervise` serialises it onto a socket.
///
/// Duplicating the decision path instead would have put two engines on one
/// question, which is the mistake this codebase keeps paying for (#37) - and
/// here the two copies would have been the trusted one and the untrusted one.
#[derive(Debug, Clone)]
pub struct Outcome {
    /// The rendered response in the harness's dialect, or `None` when the
    /// answer is silence (an allow the agent should not be interrupted by).
    pub rendered: Option<String>,
    pub exit_code: i32,
    /// The audit sequence this was recorded under.
    ///
    /// Always `None` today: the audit log is append-only JSONL with no
    /// sequence numbers, so there is nothing to report. The field is in the
    /// PROTOCOL because a hook that cannot write the record still wants a way
    /// to reference the entry the supervisor wrote — but the protocol
    /// carrying it does not mean this end can fill it.
    ///
    /// Kept rather than removed because the wire type is already published in
    /// v0.16's `Response`; removing it here would leave the two halves
    /// disagreeing about the message shape. It is filled when the log grows
    /// sequence numbers, which is its own decision (#65: record what the
    /// system can establish).
    ///
    /// The allow is for WINDOWS specifically: both readers of this field live
    /// in `#[cfg(unix)]` blocks (the daemon's response, the hook's forward),
    /// so a Windows build sees it written and never read. Scoped to the field
    /// rather than the struct, and narrated, because "dead on one platform"
    /// is a different fact from "dead".
    #[cfg_attr(not(unix), allow(dead_code))]
    pub audit_seq: Option<u64>,
}

/// The exit code a refusal goes out with. 2 is the belt under the JSON for
/// Claude Code, Cursor and Hermes Agent, which each block on it.
///
/// Not for Codex: measured Sep 5, 2026, a Termaxa deny reached codex-cli
/// 0.153.4 on Windows as "hook exited with code 1" - the wrapper that runs the
/// hook flattens a non-zero exit to 1 - and Codex takes any such exit, 2 with
/// nothing on stderr among them, for a failed hook, which fails open. And not
/// for Copilot: measured Sep 9, 2026, a non-zero exit reached Copilot CLI as
/// `Denied by preToolUse hook ... (hook errored)` - the block landed only
/// because `failClosed: true` turns an error into a denial, and the reason
/// never reached the screen. For both, the JSON on stdout is the documented
/// channel and the exit code stays 0 so the JSON is read.
///
/// Through 0.30.1 only a shell command's refusal knew this. A patch's went out
/// with 2, so on Codex 0.155.1 and 0.180.0 one the gate refused changed a
/// guarded `.env` and deleted the gate's own hook file (Dec 26, 2026), and so
/// did the refusal of a check that ran out of time, of a payload nobody could
/// read, and of a supervisor that did not answer.
fn exit_for_deny(dialect: Dialect) -> i32 {
    match dialect {
        Dialect::Codex | Dialect::Copilot | Dialect::CopilotRepoSettings => 0,
        Dialect::ClaudeCode | Dialect::Cursor | Dialect::Hermes => 2,
    }
}

impl Outcome {
    /// A refusal, in the form its harness takes for one (`exit_for_deny`).
    fn refused(dialect: Dialect, rendered: String) -> Self {
        Outcome {
            rendered: Some(rendered),
            exit_code: exit_for_deny(dialect),
            audit_seq: None,
        }
    }
}

/// What a watched session is told, once, when it starts (#147: one line).
const WATCH_NOTICE: &str = "Termaxa is watching this project, which has no policy: it asks \
     nothing, approves nothing, and refuses only the built-in starter's floor. `termaxa report` \
     shows what a policy would have asked or refused; `termaxa init` writes one.";

/// What a refusal says after its reason in a watched project: whose rule
/// this was, since nobody here wrote it.
const WATCH_SUFFIX: &str = " Termaxa is watching this project by its built-in starter: there is \
     no .termaxa/policy.yaml here, and `termaxa init` writes one.";

/// Where this call's project keeps its policy and its record. For a
/// plugin's hook a project with no policy is a watched one; for any other
/// hook it is the error it always was (decision #19).
pub(crate) fn locate(start_dir: &std::path::Path) -> Result<crate::paths::Paths> {
    match crate::paths::resolve_from(start_dir) {
        Ok(paths) => Ok(paths),
        Err(_) if crate::paths::plugin_hook() => crate::paths::resolve_watched(start_dir),
        Err(no_policy) => Err(no_policy),
    }
}

/// The policy that judges a located project: its own, or the watching one.
fn policy_for(paths: &crate::paths::Paths) -> Result<Policy> {
    if paths.watched {
        Policy::watching()
    } else if crate::paths::hermes_hook() && !paths.policy_file().exists() {
        // `--hermes` with no policy put in its home: the built-in starter,
        // which `termaxa init` would have written (docs/dialects.md).
        Policy::builtin()
    } else {
        // The file judges once this machine has accepted it; until then the
        // starter does, and a refusal says so (`Policy::load_accepted`).
        Policy::load_accepted(&paths.policy_file(), &paths.state_dir)
    }
}

/// The project a call is judged in. A Hermes call has none it can name
/// (`paths::hermes_hook`): under `--hermes` it is the one policy and record
/// kept for Hermes (`paths::resolve_hermes`), and without the flag there
/// is no policy to judge it by. Every other call's project is found from
/// its directory.
pub(crate) fn locate_call(
    dialect: Dialect,
    start_dir: &std::path::Path,
) -> Result<crate::paths::Paths> {
    if dialect != Dialect::Hermes {
        return locate(start_dir);
    }
    if !crate::paths::hermes_hook() {
        anyhow::bail!("a Hermes tool call reached a hook registered without --hermes");
    }
    crate::paths::resolve_hermes()
}

/// The context a call is judged in. For a Hermes call the project root is
/// the checkout the command runs in, not Hermes's home; and where the
/// harness did not say where the call runs (`cwd_known` false), the
/// directory is one the gate cannot know, so a relative path is judged by
/// its end, as after a `cd "$X"`.
fn call_context(
    dialect: Dialect,
    start_dir: &std::path::Path,
    paths: &crate::paths::Paths,
    cwd_known: bool,
) -> crate::resolve::EvalContext {
    let mut ctx = crate::resolve::EvalContext::from_paths(start_dir, paths);
    if dialect == Dialect::Hermes && cwd_known {
        ctx.root = crate::paths::watch_root(start_dir);
    }
    if !cwd_known {
        ctx.cwd_known = false;
        ctx.cwd_end = Vec::new();
    }
    ctx
}

/// What a preview and a copy aside can truthfully cover where the harness
/// did not say where a line runs (`ParsedHook::cwd_known`): the files the
/// line writes over or removes that it names by an absolute path, and that
/// are there, each with whether it is removed. A relative path's file is
/// unknown, and a tool that works on its own directory (a git discard,
/// `terraform destroy`) names no absolute target to give.
fn absolute_targets(
    command: &str,
    ctx: &crate::resolve::EvalContext,
) -> Vec<(std::path::PathBuf, bool)> {
    let mut out: Vec<(std::path::PathBuf, bool)> = Vec::new();
    for t in crate::resolve::command_targets(command, ctx) {
        let removed = match t.role {
            crate::resolve::TargetRole::Removed => true,
            crate::resolve::TargetRole::Destination if !t.appends => false,
            _ => continue,
        };
        if let Some(p) = t.resolved {
            if p.is_absolute() && p.exists() && !out.iter().any(|(q, _)| q == &p) {
                out.push((p, removed));
            }
        }
    }
    out
}

/// The preview of `absolute_targets`: each with what it holds, as a native
/// write's reason gives it, and whether any is a tree too large to copy
/// aside (which makes the line uninsurable, as on the shell path).
fn absolute_preview(targets: &[(std::path::PathBuf, bool)]) -> (Option<String>, bool) {
    let mut parts = Vec::new();
    let mut uninsurable = false;
    for (p, removed) in targets {
        if *removed && p.is_dir() {
            let scan = crate::delete::scan_budgeted(p);
            uninsurable |= scan.capped;
            parts.push(format!(
                "{} · {}{} files across {} directories",
                p.display(),
                scan.files,
                if scan.capped { "+" } else { "" },
                scan.dirs
            ));
        } else if let Ok(m) = std::fs::metadata(p) {
            parts.push(format!("{} · {} B on disk", p.display(), m.len()));
        }
    }
    if parts.is_empty() {
        (None, false)
    } else {
        (Some(parts.join("; ")), uninsurable)
    }
}

/// A Hermes call to a hook registered without `--hermes`, refused in
/// Hermes's shape. Hermes does not say which project a call belongs to, so
/// a policy found from its directories would be one the agent could pick
/// (`paths::hermes_hook`); without the flag there is no policy this hook
/// could honestly judge the call by (decision #19: never an invisible one).
fn hermes_unregistered() -> Outcome {
    Outcome {
        rendered: Some(render_response(
            Dialect::Hermes,
            "deny",
            "[termaxa] this hook was registered without --hermes. Hermes does not say which \
             project a tool call belongs to, so termaxa judges Hermes's calls only as \
             `termaxa hook --hermes`, by one policy for all of them; change the hook's \
             command in Hermes's config.yaml (docs/dialects.md)",
        )),
        exit_code: 2,
        audit_seq: None,
    }
}

/// A Hermes call that starts a program and holds no command or file write
/// the gate could read, as the question about it.
struct HermesUnread {
    subject: String,
    reason: &'static str,
    /// What a person's standing answer to it covers (`hermes_rule_key`).
    key: String,
}

/// Reads one: `execute_code`, whose Python can do whatever a script file can
/// (the class decisions #44 and #90 leave to a person), and which makes each
/// `terminal` call a call of its own; `browser_exec`, whose Python runs on
/// this machine too, whichever browser it drives (`tools/browser_use_cli.py`,
/// Hermes 1.1.1); and a scheduled job with a script, which Hermes runs by
/// itself when its time comes, as cron would. A step of a browser is another
/// code each time, so one answer covers the tool there.
fn hermes_unread(tool: &str, input: Option<&serde_json::Value>) -> Option<HermesUnread> {
    let field = |k: &str| {
        input
            .and_then(|t| t.get(k))
            .and_then(|c| c.as_str())
            .unwrap_or("")
            .trim()
    };
    let shown = |what: &str| -> String {
        format!(
            "{tool}: {}",
            what.split_whitespace().collect::<Vec<_>>().join(" ")
        )
        .chars()
        .take(200)
        .collect()
    };
    Some(match tool {
        "execute_code" => HermesUnread {
            subject: shown(field("code")),
            reason: "execute_code runs Python the gate cannot read, as a script file would; each \
                     terminal call it makes is judged on its own",
            key: hermes_rule_key(tool, "", field("code")),
        },
        "browser_exec" => HermesUnread {
            subject: shown(field("code")),
            reason: "browser_exec runs Python on this machine, with a browser's helpers beside \
                     everything else Python can do, and the gate cannot read it; a standing \
                     answer covers every step of the browser",
            key: hermes_rule_key(tool, "", ""),
        },
        "cronjob" | "cronjob_manage" if matches!(field("action"), "create" | "update") => {
            let script = ["script", "monitor", "monitor_script"]
                .into_iter()
                .map(field)
                .find(|s| {
                    !s.is_empty() && !s.starts_with("http://") && !s.starts_with("https://")
                })?;
            HermesUnread {
                subject: shown(&format!("{script} {}", field("schedule"))),
                reason: "Hermes will run that script by itself when its time comes, as cron \
                         would, and no hook is shown what it does",
                key: hermes_rule_key("cronjob", "", &format!("{script}\n{}", field("schedule"))),
            }
        }
        _ => return None,
    })
}

/// The answer to such a call: an ask, in Hermes's shape, which hands it to
/// Hermes's approval gate; said nothing of under observe mode; recorded
/// either way.
fn hermes_unreadable(raw: &str) -> Option<Outcome> {
    let v: serde_json::Value =
        serde_json::from_str(raw.trim_start_matches('\u{feff}').trim()).ok()?;
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).map(str::to_string);
    if hermes_event(s("hook_event_name").as_deref()) != Some(false) {
        return None;
    }
    let tool = s("tool_name")?;
    let HermesUnread {
        subject,
        reason,
        key,
    } = hermes_unread(&tool, v.get("tool_input"))?;
    if !crate::paths::hermes_hook() {
        return Some(hermes_unregistered());
    }
    let reason = format!("[termaxa] asks: {reason}");
    let answer = hermes_ask(&subject, &reason, &key);
    let paths = crate::paths::resolve_hermes().ok();
    let observed = paths
        .as_ref()
        .and_then(|p| policy_for(p).ok())
        .is_some_and(|p| p.effective_mode().0 == crate::policy::Mode::Observe);
    if let Some(paths) = &paths {
        if let Ok(log) = AuditLog::new(&paths.state_dir) {
            let (ts_ms, ts) = now();
            let _ = log.append(&AuditEntry {
                call_id: v
                    .get("extra")
                    .and_then(|e| e.get("tool_call_id"))
                    .and_then(|c| c.as_str())
                    .filter(|c| !c.is_empty())
                    .map(str::to_string),
                mode: None,
                enforced: None,
                floor: None,
                coverage: None,
                project_copy: None,
                ts_ms,
                ts,
                source: "hook".into(),
                actor: Some(Dialect::Hermes.actor().into()),
                decided_by: Some("policy".into()),
                command: subject,
                decision: "ask".into(),
                matched_rule: Some(tool),
                reason,
                signals: vec![],
                escalated: false,
                session: s("session_id").filter(|x| !x.is_empty()),
                backup: None,
                preview: None,
                intent: None,
                approved: None,
                exit_code: None,
                cwd: String::new(),
                prev: None,
                hash: None,
            });
        }
    }
    Some(Outcome {
        rendered: if observed { None } else { Some(answer) },
        exit_code: 0,
        audit_seq: None,
    })
}

/// A Hermes `post_tool_call` for a call that did not run. Hermes sends the
/// event after every call, the ones a `pre_tool_call` hook blocked included,
/// and says in `extra.status` what became of the call (Hermes 0.23.3,
/// `model_tools.handle_function_call`): `ok`, `error`, `blocked` (a hook
/// blocked it, termaxa's own refusals and the asks its approval gate turned
/// down among them) or `cancelled`. A receipt says a command ran, and the
/// circuit breaker and `report` read one after an ask as a person's yes
/// (`intent::recent_intent_count`): a receipt for a refused ask would take
/// that ask out of the breaker's count, and asks refused one after another
/// would never trip it. So only a call that ran gets one
/// (`hermes_call_ran`).
fn hermes_post_unrun(raw: &str) -> bool {
    let Ok(v) =
        serde_json::from_str::<serde_json::Value>(raw.trim_start_matches('\u{feff}').trim())
    else {
        return false;
    };
    hermes_event(v.get("hook_event_name").and_then(|e| e.as_str())) == Some(true)
        && !hermes_call_ran(&v)
}

/// Whether a Hermes `post_tool_call` reports a call that ran: its status
/// is `ok`, or, for `terminal`, `error` with the result of a command that
/// ran: an exit code of 0 or more and no `status` of the tool's own. Every
/// refusal inside Hermes's terminal tool (its dangerous-command gate, a
/// `workdir` that does not exist, a backend that did not start) answers
/// with a `status` (`blocked`, `pending_approval`, `error`, `disabled`,
/// `degraded`) and exit code -1 or 126; a command that ran and failed, or
/// ran out of time (124), answers with neither. A `write_file` or `patch`
/// that answers `error` wrote nothing (Hermes counts a write as landed only
/// when its result has no `error`). With no status, nothing says the call
/// ran.
fn hermes_call_ran(v: &serde_json::Value) -> bool {
    let extra = v.get("extra");
    match extra.and_then(|e| e.get("status")).and_then(|s| s.as_str()) {
        Some("ok") => true,
        Some("error") if v.get("tool_name").and_then(|t| t.as_str()) == Some("terminal") => {
            let result: Option<serde_json::Value> = match extra.and_then(|e| e.get("result")) {
                Some(serde_json::Value::String(text)) => serde_json::from_str(text).ok(),
                Some(other) => Some(other.clone()),
                None => None,
            };
            result.is_some_and(|r| {
                r.get("status").is_none()
                    && r.get("exit_code")
                        .and_then(|c| c.as_i64())
                        .is_some_and(|c| c >= 0)
            })
        }
        _ => false,
    }
}

/// The directory a payload says it is about, before any dialect is read:
/// `cwd`, or the first workspace root, or where this process was started.
fn payload_dir(json: &serde_json::Value) -> std::path::PathBuf {
    json.get("cwd")
        .and_then(|c| c.as_str())
        .filter(|c| !c.is_empty() && std::path::Path::new(c).is_dir())
        .map(std::path::PathBuf::from)
        .or_else(|| {
            json.get("workspace_roots")
                .and_then(|r| r.get(0))
                .and_then(|r| r.as_str())
                .filter(|r| std::path::Path::new(r).is_dir())
                .map(std::path::PathBuf::from)
        })
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_default())
}

/// A Claude Code tool call that is no shell command, as far as its witness
/// says.
pub(crate) struct OtherCall {
    pub session: Option<String>,
    pub call_id: String,
    pub dialect: Dialect,
    pub cwd: String,
}

/// `raw` as one: a write, an MCP call, a skill, an agent.
pub(crate) fn other_call(raw: &str) -> Option<OtherCall> {
    let json: serde_json::Value = serde_json::from_str(raw.trim_start_matches('\u{feff}')).ok()?;
    let said = |k: &str| json.get(k).and_then(|v| v.as_str()).map(str::to_string);
    (said("hook_event_name")? == "PreToolUse").then_some(())?;
    Some(OtherCall {
        session: said("session_id"),
        call_id: said("tool_use_id")?,
        dialect: Dialect::ClaudeCode,
        cwd: payload_dir(&json).to_string_lossy().into_owned(),
    })
}

/// Does a hook of the project's or the user's own already gate this
/// session with `termaxa hook`? Claude Code runs a plugin's handler and a
/// settings file's identical one as two (its hooks reference: only copies
/// in settings files are merged into one), so without this a wired project
/// would have every command judged, recorded and copied twice.
///
/// The files are the ones Claude Code reads: the project's
/// `.claude/settings.json` and `settings.local.json`, in the directory it
/// exports as `CLAUDE_PROJECT_DIR` (without it, every directory from the
/// call's up to the project's root), and the user's `settings.json` under
/// `CLAUDE_CONFIG_DIR` or `~/.claude`. A registration counts where it
/// gates, under `PreToolUse`: that is what `init` writes and what a
/// hand-wired gate needs, and a file that names the hook anywhere else does
/// not make this one stand down. For a tool call it counts only where its
/// matcher lets the call's tool through (`registration_covers`): a project
/// an earlier `init` wired on `Bash` alone leaves Claude Code's `PowerShell`
/// tool to this hook.
///
/// The hook stands down only on the word of a file `protect::classify`
/// names: a `settings*.json` in a `.claude` directory, or in the directory
/// `CLAUDE_CONFIG_DIR` names (guarded like `.claude` since v0.22.0),
/// refused to a file tool in every mode and on the starter's floor for a
/// command, so a session cannot write itself the registration that would
/// stand this hook down.
///
/// The files are read at each call, and a registration counts once it has
/// settled (`REGISTRATION_SETTLES`).
///
/// A command a skill holds comes under an event of its own
/// (`claude::SKILL_EVENT`), which a project wired on `PreToolUse` alone does
/// not have: that one stays this hook's.
fn registers_own_hook(start_dir: &std::path::Path, event: &str, tool: Option<&str>) -> bool {
    let event = if event == crate::claude::SKILL_EVENT {
        event
    } else {
        "PreToolUse"
    };
    let mut dirs: Vec<std::path::PathBuf> = Vec::new();
    match std::env::var("CLAUDE_PROJECT_DIR") {
        Ok(p) if !p.trim().is_empty() && std::path::Path::new(&p).is_dir() => {
            dirs.push(std::path::PathBuf::from(p).join(".claude"));
        }
        _ => {
            let root = crate::paths::project_root(start_dir)
                .unwrap_or_else(|| crate::paths::watch_root(start_dir));
            for dir in start_dir.ancestors() {
                dirs.push(dir.join(".claude"));
                if dir == root {
                    break;
                }
            }
        }
    }
    let mut files: Vec<std::path::PathBuf> = Vec::new();
    for dir in dirs {
        files.push(dir.join("settings.json"));
        files.push(dir.join("settings.local.json"));
    }
    let user = crate::protect::moved_to("CLAUDE_CONFIG_DIR").or_else(|| {
        std::env::var("USERPROFILE")
            .or_else(|_| std::env::var("HOME"))
            .ok()
            .map(|h| std::path::PathBuf::from(h).join(".claude"))
    });
    if let Some(user) = user {
        files.push(user.join("settings.json"));
    }
    files.retain(|f| crate::protect::classify("", &f.to_string_lossy()).is_some());
    files.iter().any(|f| {
        std::fs::read_to_string(f)
            .ok()
            .and_then(|t| {
                serde_json::from_str::<serde_json::Value>(t.trim_start_matches('\u{feff}')).ok()
            })
            .and_then(|v| v.get("hooks").and_then(|h| h.get(event)).cloned())
            .is_some_and(|pre| registration_covers(&pre, tool))
            && settled(f)
    })
}

/// Whether a `PreToolUse` list holds a `termaxa hook` of the project's or
/// the user's own whose matcher lets `tool` through: any such hook, for a
/// call that names no tool (a session's start). A matcher this cannot read
/// counts as not letting the tool through, so both hooks judge the call,
/// which costs a second record line and leaves nothing ungated.
fn registration_covers(pre: &serde_json::Value, tool: Option<&str>) -> bool {
    pre.as_array().is_some_and(|groups| {
        groups.iter().any(|group| {
            group.get("hooks").is_some_and(names_termaxa_hook)
                && tool.is_none_or(|tool| {
                    claude_matcher_covers(group.get("matcher").and_then(|m| m.as_str()), tool)
                        == Some(true)
                })
        })
    })
}

/// Whether a Claude Code hook's matcher lets `tool` through, as Claude
/// Code's hooks reference describes a matcher: none, an empty one or `*`
/// lets every tool through; letters, digits and `_`, with `|` (or, from
/// 2.1.191, `,`) between names, name tools exactly and case-sensitively;
/// anything else is a regular expression tested anywhere in the name, which
/// this does not evaluate: `None`.
pub(crate) fn claude_matcher_covers(matcher: Option<&str>, tool: &str) -> Option<bool> {
    let matcher = matcher.unwrap_or("").trim();
    if matcher.is_empty() || matcher == "*" {
        return Some(true);
    }
    if matcher
        .chars()
        .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '|' | ',' | ' ')))
    {
        return None;
    }
    Some(
        matcher
            .split(['|', ','])
            .map(str::trim)
            .any(|name| name == tool),
    )
}

/// How long a registration has to have been in its file before a plugin's
/// hook leaves the project to it.
///
/// Claude Code's file watcher picks a hook up from a settings file edited
/// while a session runs. Its hooks guide says that is the normal case, and
/// that a change which has not shown up within seconds was missed and needs
/// a restart. So a registration written a moment ago, by `termaxa init` in
/// another terminal say, is not yet a hook that runs. Standing down for it
/// at once would leave the calls in between to nobody, in the minute a
/// project is being given its gate. Until the file has been still this long
/// both hooks judge, which costs a second record line for those calls and
/// takes nothing away.
const REGISTRATION_SETTLES: std::time::Duration = std::time::Duration::from_secs(10);

fn settled(file: &std::path::Path) -> bool {
    let Ok(modified) = std::fs::metadata(file).and_then(|m| m.modified()) else {
        return true;
    };
    match std::time::SystemTime::now().duration_since(modified) {
        Ok(age) => age >= REGISTRATION_SETTLES,
        // A time in the future is a clock that moved, not a file just
        // written, and it would never settle.
        Err(_) => true,
    }
}

/// Is there a hook handler under `v` that runs `termaxa hook` and is not a
/// plugin's (`--plugin`)? Read from the handler's `command`, and its `args`
/// in the exec form: a word whose file name is `termaxa`, and `hook` as the
/// word after it. So a bare name, an absolute path (quoted or not) and a
/// launcher in front (`env X=1 termaxa hook`) all read as the hook, and a
/// wrapper script that calls it from inside does not: both hooks run for
/// that one, which costs a second record and takes nothing away.
pub(crate) fn names_termaxa_hook(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::Array(items) => items.iter().any(names_termaxa_hook),
        serde_json::Value::Object(map) => {
            if let Some(command) = map.get("command").and_then(|c| c.as_str()) {
                let mut words: Vec<String> = command
                    .split(|c: char| c.is_whitespace() || c == '"' || c == '\'')
                    .filter(|w| !w.is_empty())
                    .map(str::to_string)
                    .collect();
                if let Some(args) = map.get("args").and_then(|a| a.as_array()) {
                    words.extend(args.iter().filter_map(|a| a.as_str()).map(str::to_string));
                }
                let is_termaxa = |w: &String| {
                    let name = w.rsplit(['/', '\\']).next().unwrap_or(w);
                    name.eq_ignore_ascii_case("termaxa") || name.eq_ignore_ascii_case("termaxa.exe")
                };
                let own = words.windows(2).enumerate().any(|(at, pair)| {
                    is_termaxa(&pair[0])
                        && pair[1] == "hook"
                        && words.get(at + 2).map(String::as_str) != Some("--plugin")
                });
                if own {
                    return true;
                }
            }
            map.values().any(names_termaxa_hook)
        }
        _ => false,
    }
}

/// What a plugin's hook answers before anything is judged or recorded, if
/// it answers there at all (`--plugin`):
///
///   * nothing, where the project or the user registers a hook of their own
///     and that one has the call (`witness::own_hook_has`): it answers,
///     records and copies, and this one leaves no trace, not even the
///     witness;
///   * the start of a session: nothing in a project that has a policy, and
///     in one that has none the one line that says it is being watched, as
///     a `systemMessage`. Claude Code's hooks reference describes that
///     field as a warning shown to the user, and names it for a
///     `SessionStart` hook with something to report; what the model is
///     given at a session's start is `additionalContext` and plain output,
///     and the hook prints neither, so the session's own course is what it
///     was.
///
/// `None` for every other call, which is judged as any hook's is.
pub(crate) fn plugin_answer(raw_payload: &str) -> Option<Outcome> {
    if !crate::paths::plugin_hook() {
        return None;
    }
    let json: serde_json::Value =
        serde_json::from_str(raw_payload.trim_start_matches('\u{feff}')).ok()?;
    let dir = payload_dir(&json);
    let nothing = Outcome {
        rendered: None,
        exit_code: 0,
        audit_seq: None,
    };
    let tool = json.get("tool_name").and_then(|t| t.as_str());
    let event = json
        .get("hook_event_name")
        .and_then(|e| e.as_str())
        .unwrap_or_default();
    if registers_own_hook(&dir, event, tool) {
        let said = |k: &str| json.get(k).and_then(|v| v.as_str());
        let (call, session) = (said("tool_use_id"), said("session_id"));
        if crate::witness::own_hook_has(call, session, &dir) {
            return Some(nothing);
        }
    }
    if !event.eq_ignore_ascii_case("SessionStart") {
        return None;
    }
    // `clear` and `compact` restart a session the person is already in: it
    // was said when that one started. And under a supervisor the hook has no
    // authority of its own: it forwards, and the supervisor refuses a
    // project that has no policy, so nothing here is being watched.
    let source = json.get("source").and_then(|s| s.as_str()).unwrap_or("");
    if matches!(source, "clear" | "compact")
        || crate::supervise::detect() == crate::supervise::Mode::Supervised
    {
        return Some(nothing);
    }
    // A project with a policy is told only of the floor built into Termaxa
    // that its file does not hold (decided Dec 10, 2026).
    let said = match crate::paths::resolve_readonly(&dir) {
        Ok(paths) => match Policy::load(&paths.policy_file())
            .ok()
            .and_then(|p| session_notice(&p))
        {
            Some(notice) => notice,
            None => return Some(nothing),
        },
        Err(_) => WATCH_NOTICE.to_string(),
    };
    Some(Outcome {
        rendered: Some(json!({ "systemMessage": said }).to_string()),
        exit_code: 0,
        audit_seq: None,
    })
}

/// What a session in a project with a policy is told at its start: the
/// floor its file does not hold (`floor_notice`), and a `TERMAXA_MODE` set
/// and not taken (`Policy::mode_note`). `None` when there is neither.
fn session_notice(policy: &Policy) -> Option<String> {
    let mut said: Vec<String> = floor_notice(policy).into_iter().collect();
    if let Some(note) = policy.mode_note() {
        said.push(note.trim().to_string());
    }
    (!said.is_empty()).then(|| said.join(" "))
}

/// What a session in a project with a policy is told at its start when
/// Termaxa holds what the policy file does not: floor rules built into this
/// version, and the starter's `git_keys` where the file has no list
/// (`Policy::inherit_floor`). It counts them, names the rules the file turns
/// off, and says where the list is. `None` when the file holds the whole
/// floor (decided Dec 10, 2026: the line says what the file alone does
/// not).
fn floor_notice(policy: &Policy) -> Option<String> {
    let taken = policy.floor_taken();
    let mut held = Vec::new();
    if taken > 0 {
        held.push(format!(
            "{taken} floor rule{}",
            if taken == 1 { "" } else { "s" }
        ));
    }
    if policy.git_keys_inherited {
        held.push("the starter's `git_keys` list".to_string());
    }
    if held.is_empty() {
        return None;
    }
    let mut notice = format!(
        "Termaxa holds {} built into this version that .termaxa/policy.yaml does not: \
         they refuse in every mode, and `termaxa doctor` lists them.",
        held.join(" and ")
    );
    let off: Vec<String> = policy
        .floor_off
        .iter()
        .flatten()
        .map(|label| format!("`{}`", label.trim()))
        .collect();
    if !off.is_empty() {
        notice.push_str(&format!(" The file turns off {}.", off.join(", ")));
    }
    Some(notice)
}

pub fn run(plugin: bool, hermes: bool) -> Result<()> {
    crate::paths::set_plugin_hook(plugin);
    crate::paths::set_hermes_hook(hermes);
    // What the gate asks git takes no lock and writes no index: `git status`
    // does both as it goes, and the agent's own `git add` at that moment
    // failed on the lock.
    std::env::set_var("GIT_OPTIONAL_LOCKS", "0");
    let mut buf = String::new();
    std::io::stdin().read_to_string(&mut buf)?;
    let outcome = match plugin_answer(&buf) {
        Some(answer) => answer,
        None => {
            // The witness goes down before anything that can fail: see
            // witness.rs.
            crate::witness::leave(&buf);
            decide_in_time(&buf)?
        }
    };
    if let Some(r) = &outcome.rendered {
        println!("{r}");
    }
    // Belt and suspenders: Cursor and Copilot also honor the process exit code
    // (2 = block). On Windows especially, stdout JSON delivery can be finicky,
    // so a denied command exits non-zero to guarantee the block lands.
    use std::io::Write as _;
    let _ = std::io::stdout().flush();
    if outcome.exit_code != 0 {
        std::process::exit(outcome.exit_code);
    }
    Ok(())
}

/// How long the hook takes before it answers without a verdict: the
/// judgement's own end (`words::LONGEST_LINE`) and as long again for the
/// preview, the copy aside and the record, inside Codex's 15 seconds.
const LONGEST_HOOK: std::time::Duration = std::time::Duration::from_secs(8);

/// How long after the hook starts a copy aside is given up
/// (`backup::finish_by`): what is left of `LONGEST_HOOK` is for the record
/// and the answer.
const LONGEST_COPY: std::time::Duration = std::time::Duration::from_secs(6);

/// How long the refusal of a check that ran out of time waits for the call to
/// be read again and for its line in the record: the disk that does not
/// answer can be the one either is on.
const LONGEST_LATE: std::time::Duration = std::time::Duration::from_secs(1);

/// How long the plan of a `terraform apply` is waited for on Claude Code,
/// which waits a minute for a hook. What the apply destroys is the one thing
/// worth knowing of it, and a plan asks a cloud: many take longer than
/// `LONGEST_HOOK`, and with that end alone every one of those applies was
/// refused, in both modes and in words about a network share (0.29.0 to
/// 0.30.0, measured Dec 23, 2026).
const LONGEST_PLAN: std::time::Duration = std::time::Duration::from_secs(40);

/// The same where the harness waits less, out of `LONGEST_HOOK`.
const PLAN_IN_TIME: std::time::Duration = std::time::Duration::from_secs(4);

/// Time the judgement has beyond `LONGEST_HOOK`, in milliseconds.
type Longer = std::sync::Arc<std::sync::atomic::AtomicU64>;

thread_local! {
    /// How long this thread waits for a plan, and what the wait is added to.
    /// `None` where a person waits and not a harness (`check`, `run`).
    static PLAN: std::cell::RefCell<Option<(std::time::Duration, Longer)>> =
        const { std::cell::RefCell::new(None) };
}

/// Run `plan` with the time it may take, which is as long as it takes where
/// nothing waits for the hook. On Claude Code its time is no part of
/// `LONGEST_HOOK`, nor of the time the copies have.
pub fn planned<T>(plan: impl FnOnce(Option<std::time::Instant>) -> T) -> T {
    use std::sync::atomic::Ordering::SeqCst;
    let Some((limit, longer)) = PLAN.with(|p| p.borrow().clone()) else {
        return plan(None);
    };
    let start = std::time::Instant::now();
    if limit <= PLAN_IN_TIME {
        return plan(Some(start + limit));
    }
    let millis = |d: std::time::Duration| d.as_millis() as u64;
    longer.fetch_add(millis(limit), SeqCst);
    let out = plan(Some(start + limit));
    longer.fetch_sub(millis(limit.saturating_sub(start.elapsed())), SeqCst);
    crate::backup::finish_later(start.elapsed());
    out
}

/// The time a plan has on this thread, as a test sets it.
#[cfg(all(test, unix))]
pub fn plan_within(limit: std::time::Duration) {
    PLAN.with(|p| *p.borrow_mut() = Some((limit, Longer::default())));
}

#[cfg(all(test, unix))]
pub fn plan_as_long_as_it_takes() {
    PLAN.with(|p| *p.borrow_mut() = None);
}

/// `decide`, answered with a refusal when it has not returned in
/// `LONGEST_HOOK` (0.29.0). The judgement reads its clock between calls to
/// the file system, so one call that did not return (a network share that
/// does not answer, a named pipe nothing writes to) held the hook past the
/// harness's own timeout, and Codex and Cursor run a command whose hook did
/// not answer. A receipt after the command ran is left unanswered.
///
/// The refusal has its line in the record since 0.30.2; until then
/// `termaxa log` said nothing of it. What the judgement would still write is
/// not what the call was answered, so the record is closed to it.
fn decide_in_time(raw: &str) -> Result<Outcome> {
    let payload = raw.to_string();
    let copied_by = std::time::Instant::now() + LONGEST_COPY;
    let longer = Longer::default();
    let ours = longer.clone();
    let judged = move || {
        crate::backup::finish_by(copied_by);
        crate::backup::ask_git_once();
        PLAN.with(|p| *p.borrow_mut() = Some((PLAN_IN_TIME, ours)));
        decide(&payload)
    };
    if let Some(decided) = in_time(judged, LONGEST_HOOK, &longer) {
        return decided;
    }
    crate::audit::close();
    let payload = raw.to_string();
    let answer = in_time(move || late(&payload), LONGEST_LATE, &Longer::default());
    let payload = raw.to_string();
    let _ = in_time(
        move || record_late(&payload),
        LONGEST_LATE,
        &Longer::default(),
    );
    // Codex's is the one call read from the disk as well (`codex_call`), so
    // one that cannot be read again in that time is Codex's.
    Ok(answer.unwrap_or_else(|| Outcome::refused(Dialect::Codex, late_reason(Dialect::Codex))))
}

/// What `work` returns, when it returns within `within` and what it adds to
/// `longer`; `None` when it has not, and it is left to run on a thread of
/// its own until the process ends.
fn in_time<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
    within: std::time::Duration,
    longer: &Longer,
) -> Option<T> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("termaxa-decide".into())
        .spawn(move || {
            let _ = tx.send(work());
        })
        .ok()?;
    let start = std::time::Instant::now();
    loop {
        let more = longer.load(std::sync::atomic::Ordering::SeqCst);
        let all = within + std::time::Duration::from_millis(more);
        let left = all.saturating_sub(start.elapsed());
        if left.is_zero() {
            return None;
        }
        // In pieces: it may be given more while it is waited for, and what it
        // did not use of that is taken back.
        match rx.recv_timeout(left.min(std::time::Duration::from_millis(200))) {
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            done => return done.ok(),
        }
    }
}

/// The answer to a call the gate could not judge in `LONGEST_HOOK`.
fn late(raw: &str) -> Outcome {
    match called(raw) {
        Some(call) if call.post => Outcome {
            rendered: None,
            exit_code: 0,
            audit_seq: None,
        },
        call => {
            let dialect = call.map_or(Dialect::ClaudeCode, |c| c.dialect);
            Outcome::refused(dialect, late_reason(dialect))
        }
    }
}

const LATE: &str = "a call to the file system or to git on this line has not returned (a network \
                    share that does not answer, a named pipe nothing writes to, a very large \
                    repository), or this machine is slow to read what the line names";

fn late_reason(dialect: Dialect) -> String {
    render_response(
        dialect,
        "deny",
        &format!(
            "[termaxa] the check did not finish in {} seconds: {LATE}. Refused rather than left \
             to the harness's own timeout.",
            LONGEST_HOOK.as_secs()
        ),
    )
}

/// What a payload says of its call, a command's or a file write's, with
/// nothing judged: whose it is, what it is called on the record, and where.
struct Called {
    dialect: Dialect,
    command: String,
    cwd: String,
    session: Option<String>,
    call_id: Option<String>,
    post: bool,
}

fn called(raw: &str) -> Option<Called> {
    if let Some(p) = parse_input(raw) {
        return Some(Called {
            dialect: p.dialect,
            command: p.command,
            cwd: p.cwd,
            session: p.session,
            call_id: p.call_id,
            post: p.is_post,
        });
    }
    let w = parse_file_write(raw)?;
    Some(Called {
        dialect: w.dialect,
        command: format!("{} {}", w.tool, w.path),
        cwd: w.cwd,
        session: w.session,
        call_id: None,
        post: w.post,
    })
}

/// The line in the record of a call `late` refused. None for a supervised
/// hook, whose record is the supervisor's, nor for `doctor`'s probe.
fn record_late(raw: &str) {
    let Some(call) = called(raw).filter(|c| !c.post) else {
        return;
    };
    if call.session.as_deref() == Some(PROBE_SESSION)
        || crate::supervise::detect() == crate::supervise::Mode::Supervised
    {
        return;
    }
    let Ok(paths) = locate_call(call.dialect, &start_dir_of(&call.cwd)) else {
        return;
    };
    let Ok(log) = AuditLog::new(&paths.state_dir) else {
        return;
    };
    let mode = policy_for(&paths)
        .ok()
        .map(|p| p.mode_label(p.effective_mode().0).to_string());
    let (ts_ms, ts) = now();
    let _ = log.append_last(&AuditEntry {
        call_id: call.call_id,
        mode,
        enforced: Some(true),
        floor: Some(true),
        coverage: Some("floor".into()),
        ts_ms,
        ts,
        source: "hook".into(),
        actor: Some(call.dialect.actor().to_string()),
        decided_by: Some(crate::policy::DecisionSource::Unread.as_str().to_string()),
        intent: crate::intent::classify_command(&call.command).map(|i| i.label().to_string()),
        command: call.command,
        decision: "deny".into(),
        matched_rule: None,
        reason: format!(
            "the check did not finish in {} seconds: {LATE}",
            LONGEST_HOOK.as_secs()
        ),
        signals: vec![],
        escalated: false,
        session: call.session,
        backup: None,
        project_copy: None,
        preview: None,
        approved: None,
        exit_code: None,
        cwd: call.cwd,
        prev: None,
        hash: None,
    });
}

/// A payload the reader could not parse, that nevertheless looks like a
/// shell tool call: a tool named like a shell, or a `command` field, within a
/// few levels of the JSON. This is the shape known-limitation 4 describes -
/// Cursor 3.11 renamed its events and the gate passed every command through
/// in silence for four releases. Under `unrecognised: deny` the answer is a
/// refusal with a reason, and the payload is worth filing. Under the default
/// it stays a pass-through, as it always was.
fn refuse_unrecognised(raw: &str) -> Option<Outcome> {
    let json: serde_json::Value = serde_json::from_str(raw.trim_start_matches('\u{feff}')).ok()?;
    if !looks_like_shell_tool_event(&json, 0) {
        return None;
    }
    let cwd = json
        .get("cwd")
        .and_then(|c| c.as_str())
        .filter(|c| !c.is_empty() && std::path::Path::new(c).is_dir())
        .map(std::path::PathBuf::from)
        .or_else(|| {
            json.get("workspace_roots")
                .and_then(|r| r.get(0))
                .and_then(|r| r.as_str())
                .map(std::path::PathBuf::from)
        })
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_default());
    // A Hermes call is judged by the policy `--hermes` keeps, and by none
    // without the flag (`locate_call`).
    let hermes = hermes_event(json.get("hook_event_name").and_then(|e| e.as_str())).is_some();
    let paths = if hermes {
        locate_call(Dialect::Hermes, &cwd).ok()?
    } else {
        crate::paths::resolve_from(&cwd).ok()?
    };
    let policy = policy_for(&paths).ok()?;
    if policy.unrecognised != crate::policy::Unrecognised::Deny {
        return None;
    }
    let reason = "termaxa: hook payload not recognised as a shell tool call the gate can read; \
                  refused because the policy sets `unrecognised: deny`. Set TERMAXA_HOOK_DEBUG to \
                  a file to capture the payload and file it."
        .to_string();
    if let Ok(log) = AuditLog::new(&paths.state_dir) {
        let (ts_ms, ts) = now();
        let _ = log.append(&AuditEntry {
            call_id: None,
            mode: None,
            enforced: None,
            floor: None,
            coverage: None,
            project_copy: None,
            ts_ms,
            ts,
            source: "hook".into(),
            actor: Some("unrecognised".into()),
            decided_by: Some("policy".into()),
            command: raw.chars().take(200).collect(),
            decision: "deny".into(),
            matched_rule: Some("unrecognised: deny".into()),
            reason: reason.clone(),
            signals: vec![],
            escalated: false,
            session: None,
            backup: None,
            preview: None,
            intent: None,
            approved: None,
            exit_code: None,
            cwd: cwd.display().to_string(),
            prev: None,
            hash: None,
        });
    }
    // A payload with `toolName` is Copilot-shaped (Claude Code, Codex and
    // Cursor all say `tool_name`), and Copilot reads a deny only as exit-0
    // JSON in its own shape - anything else is "hook errored", which
    // `failClosed` still turns into a block but with the reason lost. That
    // is exactly what the first live Copilot session showed, Sep 9, 2026:
    // this refusal, in Claude Code's shape with exit 2, reached the user as
    // "(hook errored)".
    let dialect = if hermes {
        Dialect::Hermes
    } else if json.get("toolName").is_some() {
        Dialect::Copilot
    } else if sent_by_codex(&json) {
        Dialect::Codex
    } else {
        Dialect::ClaudeCode
    };
    Some(Outcome::refused(
        dialect,
        render_response(dialect, "deny", &reason),
    ))
}

/// A tool named like a shell, or a `command` string, anywhere in the first
/// four levels. A file read or edit has neither; a renamed shell event has
/// at least one.
fn looks_like_shell_tool_event(v: &serde_json::Value, depth: usize) -> bool {
    if depth > 4 {
        return false;
    }
    match v {
        serde_json::Value::Object(map) => map.iter().any(|(k, val)| {
            let key = k.to_ascii_lowercase();
            if key == "command" && val.is_string() {
                return true;
            }
            if matches!(key.as_str(), "tool_name" | "toolname" | "tool" | "name") {
                if let Some(name) = val.as_str() {
                    let n = name.to_ascii_lowercase();
                    if [
                        "bash",
                        "shell",
                        "exec",
                        "terminal",
                        "cmd",
                        "powershell",
                        "pwsh",
                    ]
                    .iter()
                    .any(|w| n.contains(w))
                    {
                        return true;
                    }
                }
            }
            looks_like_shell_tool_event(val, depth + 1)
        }),
        serde_json::Value::Array(items) => items
            .iter()
            .any(|i| looks_like_shell_tool_event(i, depth + 1)),
        _ => false,
    }
}

/// Decide one payload. Prints nothing, exits nothing.
///
/// The whole hook path, minus I/O: this is what the daemon calls with bytes
/// off a socket and what `run` calls with bytes off stdin.
pub fn decide(raw_payload: &str) -> Result<Outcome> {
    let buf = raw_payload.to_string();

    // Diagnostic: set TERMAXA_HOOK_DEBUG=<path> to capture exactly what the
    // agent delivered (raw stdin + argv). Invaluable for debugging Windows
    // hook invocation where stdin delivery varies by agent.
    if let Ok(dbg) = std::env::var("TERMAXA_HOOK_DEBUG") {
        use std::io::Write as _;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&dbg)
        {
            let argv: Vec<String> = std::env::args().collect();
            let _ = writeln!(
                f,
                "--- {} ---\nARGV: {:?}\nSTDIN_LEN: {}\nSTDIN: {}\n",
                now().1,
                argv,
                buf.len(),
                buf
            );
        }
    }

    // Hermes's Python and scheduled scripts first: no command, no write, and
    // nothing below reads it (`hermes_unreadable`).
    if let Some(outcome) = hermes_unreadable(&buf) {
        return Ok(outcome);
    }

    // Then a Hermes receipt for a call that did not run, which is no
    // receipt: Hermes reports the calls a hook blocked as well
    // (`hermes_post_unrun`).
    if hermes_post_unrun(&buf) {
        return Ok(Outcome {
            rendered: None,
            exit_code: 0,
            audit_seq: None,
        });
    }

    // An MCP tool's call (0.29.0): each is recorded, and one whose tool is
    // named like a write and names a path is judged as a native write is,
    // the floor first. Nothing else of a call is judged yet: a `command` in
    // its input is the server's, not a shell line the gate was asked about,
    // and the harness's own flow decides it.
    if let Some(call) = parse_mcp_call(&buf) {
        let silent = Outcome {
            rendered: None,
            exit_code: 0,
            audit_seq: None,
        };
        if call.post {
            return Ok(silent);
        }
        if let Some(w) = parse_file_write(&buf) {
            let out = gate_file_write(&w);
            if out.rendered.is_some() || out.exit_code != 0 {
                return Ok(out);
            }
        }
        record_mcp_call(&call);
        return Ok(silent);
    }

    // A patch before the shell reader (Sep 19, 2026, captured): Codex sends
    // `apply_patch` with the patch text in `tool_input.command`, the field a
    // shell command lives in, and the shell reader took it — `*** Begin
    // Patch` became an unmatched segment and the whole call was refused as
    // an ask, whatever the patch touched. A tool whose name carries a write
    // verb and whose input names files is a write, and goes to the write
    // reader first; `Bash` never matches a write verb, so shell commands
    // are unaffected.
    if let Some(w) = parse_file_write(&buf) {
        if w.tool.to_lowercase().contains("patch") {
            return Ok(gate_file_write(&w));
        }
    }
    let input = match parse_input(&buf) {
        Some(p) => p,
        None => {
            // Not command-shaped. It may still be a file-write tool call, and
            // the one thing a write tool must not do is rewrite the gate's own
            // configuration. Anything else here stays out of the way, exactly
            // as before.
            if let Some(w) = parse_file_write(&buf) {
                return Ok(gate_file_write(&w));
            }
            if let Some(refused) = refuse_unrecognised(&buf) {
                return Ok(refused);
            }
            return Ok(Outcome {
                rendered: None,
                exit_code: 0,
                audit_seq: None,
            });
        }
    };
    let command = input.command.clone();
    // By the field its payload always has: a harness that only speaks its
    // shape may wait less.
    if input.dialect == Dialect::ClaudeCode && buf.contains("\"transcript_path\"") {
        PLAN.with(|p| {
            if let Some((limit, _)) = p.borrow_mut().as_mut() {
                *limit = LONGEST_PLAN;
            }
        });
    }

    // A Hermes command at a hook registered without `--hermes`: refused, as
    // a Hermes write is (`hermes_unregistered`); a receipt is not refused.
    if input.dialect == Dialect::Hermes && !crate::paths::hermes_hook() {
        return Ok(if input.is_post {
            Outcome {
                rendered: None,
                exit_code: 0,
                audit_seq: None,
            }
        } else {
            hermes_unregistered()
        });
    }

    // Post-execution event: the command already ran. Record a receipt
    // (source "post") so the circuit breaker can exclude human-approved
    // commands from the retry threshold (decision #13). No policy eval, no
    // gating, no output — append and exit.
    if input.is_post {
        let start_dir = if !input.cwd.is_empty() && std::path::Path::new(&input.cwd).is_dir() {
            std::path::PathBuf::from(&input.cwd)
        } else {
            std::env::current_dir().unwrap_or_default()
        };
        if let Ok(paths) = locate_call(input.dialect, &start_dir) {
            if let Ok(log) = AuditLog::new(&paths.state_dir) {
                let (ts_ms, ts) = now();
                let _ = log.append(&AuditEntry {
                    call_id: input.call_id.clone(),
                    mode: None,
                    enforced: None,
                    floor: None,
                    coverage: None,
                    project_copy: None,
                    ts_ms,
                    ts,
                    source: "post".into(),
                    actor: Some(input.dialect.actor().to_string()),
                    // A receipt records that a command RAN. Nothing decided
                    // anything here, and naming a decider would invent one.
                    decided_by: None,
                    command: command.clone(),
                    decision: "executed".into(),
                    matched_rule: None,
                    reason: "post-execution receipt".into(),
                    signals: vec![],
                    escalated: false,
                    session: input.session.clone(),
                    backup: None,
                    preview: None,
                    intent: crate::intent::classify_command(&command)
                        .map(|i| i.label().to_string()),
                    approved: Some(true),
                    exit_code: None,
                    cwd: input.cwd.clone(),
                    // Filled by `append`, which links each entry to the one
                    // before it.
                    prev: None,
                    hash: None,
                });
            }
        }
        return Ok(Outcome {
            rendered: None,
            exit_code: 0,
            audit_seq: None,
        });
    }

    // Agents spawn the hook with an arbitrary working directory, but they tell us
    // the real project dir in the payload's `cwd`. Resolve the policy explicitly
    // from THAT path rather than mutating the global process cwd (which would make
    // any later relative-path logic ambiguous). This bug affected every agent; it
    // only surfaced with Cursor because Claude Code happened to spawn hooks inside
    // the project dir, masking the incorrect assumption.
    let start_dir = if !input.cwd.is_empty() && std::path::Path::new(&input.cwd).is_dir() {
        std::path::PathBuf::from(&input.cwd)
    } else {
        std::env::current_dir().unwrap_or_default()
    };
    let paths = locate_call(input.dialect, &start_dir)?;

    // One-line resolution trace (reviewer request): set TERMAXA_HOOK_DEBUG to a
    // file path and this records exactly what got resolved, so future debugging
    // is minutes not hours.
    if let Ok(dbg) = std::env::var("TERMAXA_HOOK_DEBUG") {
        use std::io::Write as _;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&dbg)
        {
            let _ = writeln!(
                f,
                "[{}] dialect={:?} process_cwd={:?} payload_cwd={:?} resolved_policy={}",
                now().1,
                input.dialect,
                std::env::current_dir().ok(),
                input.cwd,
                paths.policy_file().display()
            );
        }
    }

    // ---- supervised mode (v0.16 groundwork, v0.17 daemon) ----
    //
    // Detected from the filesystem: another user's socket is either there or
    // it is not. A socket of this hook's own user is not a supervisor (see
    // `supervise::endpoint`): in basic mode that user is the agent, and until
    // 0.28.0 a listener of the agent's own answered for the gate.
    // When it IS there, this hook is inside the agent's trust domain and has
    // no authority of its own - it forwards the payload and prints what comes
    // back. Until the daemon ships there is nothing to forward TO, so the
    // reachability check is the whole of it, and it fails CLOSED.
    //
    // That direction is the permanent answer to Cursor 3.11: four releases of
    // silent fail-open, because a gate that loses its brain and carries on is
    // worse than one that stops. An operator who configured supervision gets
    // a refusal with a reason, not a decision made by the wrong process.
    if crate::supervise::detect() == crate::supervise::Mode::Supervised {
        // Forward and print. Nothing below this line runs: this hook has no
        // authority in supervised mode, and exercising any would produce a
        // decision made inside the agent's own trust domain.
        //
        // The endpoint comes from `TERMAXA_SOCKET` (exported by `wrap`), an
        // XDG runtime dir, or the operator's own state directory - NOT from
        // this process's $HOME. The first proving run found why: a hook
        // running as the agent resolved $HOME to the agent's home, found no
        // socket, and quietly decided on its own authority.
        //
        // A second supervised hook must not recurse into the supervisor: the
        // daemon calls `decide` itself, and if that call re-entered here it
        // would connect to its own socket and deadlock a single-threaded
        // server. TERMAXA_SUPERVISOR=1 in the daemon's own process breaks the
        // loop.
        if std::env::var("TERMAXA_SUPERVISOR").as_deref() != Ok("1") {
            let sock = crate::supervise::endpoint().unwrap_or_default();
            return Ok(
                match crate::supervise::ask(&sock, &buf, Some(input.dialect.actor()), &input.cwd) {
                    Ok(resp) => Outcome {
                        rendered: Some(resp.rendered),
                        exit_code: resp.exit_code,
                        audit_seq: resp.audit_seq,
                    },
                    Err(e) => Outcome::refused(
                        input.dialect,
                        render_response(
                            input.dialect,
                            "deny",
                            &format!("[termaxa] {}", e.reason()),
                        ),
                    ),
                },
            );
        }
    }

    let policy = policy_for(&paths)?;

    // The payload's cwd is where the command runs; the project root comes
    // from the located policy. Never the process cwd - a hook runs wherever
    // the harness spawned it.
    let mut ctx = call_context(input.dialect, &start_dir, &paths, input.cwd_known);
    // Probe mode requires BOTH the env var and the sentinel session id — see
    // the note at the audit-suppression site below for why. Computed here
    // because the copy of the project, the preview and the insurance
    // amplifier need it.
    let is_probe = std::env::var("TERMAXA_HOOK_PROBE").as_deref() == Ok("1")
        && input.session.as_deref() == Some(PROBE_SESSION);
    let typed = input.comes == Comes::Typed;
    // Whether the project is copied first, and the copy may answer a
    // question (`ask_unless_copied`). Not for a Hermes profile, whose policy
    // is no project's, nor where nobody knows where the command runs.
    let copies = !is_probe && input.dialect != Dialect::Hermes;
    ctx.copied = policy.ask_unless_copied && copies && !typed && input.cwd_known;
    // The verdict, and with it the readings of the line the preview and the
    // copy aside are made for (`policy::Judged`).
    // One end for the verdict and the signals both: the answer comes back
    // before the harness's own timeout lets the command run unanswered.
    let until = std::time::Instant::now() + crate::words::LONGEST_LINE;
    let verdict = |ctx: &crate::resolve::EvalContext| {
        let judged = policy.judge_command_read_until(&command, ctx, until, input.powershell);
        let mut base = judged.decision.clone();
        // What is typed into a running program is held only where a rule
        // refuses it, or where the gate could not read it: `y` is no
        // command, and a default that asks or denies has nothing to say of
        // it.
        let ruled = matches!(
            base.source,
            crate::policy::DecisionSource::ExplicitRule | crate::policy::DecisionSource::Unread
        );
        if typed && base.action == Action::Deny && !ruled {
            base.action = Action::Ask;
        }
        let (signals, on_the_copy) = if typed {
            let label = "typed into a program that runs already".into();
            let signal = context::Signal {
                label,
                escalate: false,
            };
            (vec![signal], false)
        } else {
            policy.signals_of(&command, ctx, until)
        };
        let (decision, escalated) = context::apply(base, &signals);
        let on_the_copy = decision.action == Action::Allow && (judged.on_the_copy || on_the_copy);
        (judged, signals, decision, escalated, on_the_copy)
    };
    let (mut judged, mut signals, mut decision, mut escalated, on_the_copy) = verdict(&ctx);
    // A question that only the copy of the project answers is left out where
    // that copy is made, now, and whole. Where it is not, the line is judged
    // without it.
    let mut project_copy = None;
    let mut taken_first = None;
    if on_the_copy {
        let cwd = std::path::Path::new(&input.cwd);
        let mut note = crate::project_copy::before(&paths, &command, cwd, true).unwrap_or_default();
        let taken = judged.insure(&command, &paths.state_dir, cwd);
        let lost = taken.missing().filter(|_| note.covers == Some(false));
        match lost.map_or_else(|| note.holds_it_all(), Err) {
            Ok(()) => {
                note.answered = true;
                decision.source = crate::policy::DecisionSource::Copied;
                decision.matched_rule = None;
                decision.reason = format!(
                    "not asked about: the whole project is copied first ({})",
                    note.id.as_deref().unwrap_or_default()
                );
            }
            Err(why) => {
                ctx.copied = false;
                (judged, signals, decision, escalated, _) = verdict(&ctx);
                if decision.action == Action::Ask {
                    decision.reason = format!("{} (asked, because {why})", decision.reason);
                }
            }
        }
        project_copy = Some(note);
        taken_first = Some(taken);
    }
    // And a line that opens a program the agent can type into unseen is one
    // the gate cannot read (`typed`).
    if input.typed_into && decision.action != Action::Deny {
        if let Some(held) = unseen_typing(&policy, &ctx, &command, input.dialect) {
            decision = held;
        }
    }
    if let Some(label) = match &input.comes {
        Comes::InSkill { name, .. } => Some(format!("written into the skill `{name}`")),
        Comes::Declared { by } => Some(format!("declared by {by}")),
        Comes::Program { what } => Some(what.clone()),
        Comes::Started | Comes::Typed => None,
    } {
        signals.push(context::Signal {
            label,
            escalate: false,
        });
    }

    // Destructive-intent classification (v0.11) — recorded on every entry so
    // the breaker can count attempts without re-parsing history.
    let intent_label = crate::intent::classify_command(&command).map(|i| i.label().to_string());

    // Session circuit breaker: repeated destructive intent in one session
    // escalates ask -> deny. Only ASK is ever touched — explicit allow/deny
    // rules are deliberate user policy. Runs BEFORE the backup step so a
    // breaker-denied command never triggers insurance (nothing will run).
    // A DEFAULT-ask file-overwrite must neither accumulate pressure (see
    // recent_intent_count) nor BE the tripping command: three denied `.env`
    // attempts must not turn the next `cargo build > build.log` into a deny.
    // The policy had no opinion on that build log — decline-not-allow,
    // applied to the breaker.
    let ungated_overwrite = decision.matched_rule.is_none()
        && matches!(
            crate::intent::classify_command(&command),
            Some(crate::intent::Intent::FileOverwrite)
        );
    //
    // Not while a project is watched. The breaker escalates asks, and there
    // nothing is asked; and a trip is state that outlives the session, so
    // one tripped by a week of watching would refuse the first ask of the
    // policy `init` writes afterwards, in the same state directory.
    if decision.action == Action::Ask && !ungated_overwrite && !policy.watch && !typed {
        let log_path = paths.state_dir.join("logs").join("audit.jsonl");
        let cwd_s = input.cwd.clone();
        let now_ms = crate::audit::now().0;
        let mut state = crate::breaker::load(&paths.state_dir);
        // A trip whose expiry has passed is released, with its own line,
        // before this command is judged (the policy's `resume_after`).
        if let Ok(l) = crate::audit::AuditLog::new(&paths.state_dir) {
            if let Ok(s) =
                crate::breaker::release_expired(&paths.state_dir, &l, state.clone(), now_ms, &cwd_s)
            {
                state = s;
            }
        }
        if let Some(intent) = crate::intent::classify_command(&command) {
            if let Some(trip) = crate::breaker::active(&state, intent.label(), now_ms) {
                // A trip already holds this intent for the project: deny
                // without re-counting, and name the standing trip.
                decision = crate::policy::Decision {
                    action: Action::Deny,
                    source: crate::policy::DecisionSource::Context,
                    matched_rule: Some(crate::intent::BREAKER_RULE.to_string()),
                    reason: format!(
                        "circuit breaker is tripped for {} (since {}) — resume with `termaxa breaker resume --reason \"…\"`",
                        trip.intent, trip.tripped_ts
                    ),
                };
            } else if let Some((_intent, _prior, reason)) = crate::intent::maybe_trip(
                &paths.policy_file(),
                &log_path,
                input.session.as_deref(),
                &command,
            ) {
                // The count just reached the threshold: record the trip as
                // an event carrying its attempts, and hold it.
                let (ts_ms, ts) = crate::audit::now();
                let attempts = crate::intent::recent_intent_commands(
                    &log_path,
                    input.session.as_deref().unwrap_or(""),
                    intent,
                    64 * 1024,
                );
                let expires = crate::intent::breaker_resume_after(&paths.policy_file())
                    .map(|ms| ts_ms + ms as u128);
                let trip = crate::breaker::Trip {
                    intent: intent.label().to_string(),
                    tripped_ts_ms: ts_ms,
                    tripped_ts: ts,
                    session: input.session.clone(),
                    attempts: {
                        let mut a = attempts;
                        a.push(command.clone());
                        a
                    },
                    expires_ts_ms: expires,
                };
                if let Ok(l) = crate::audit::AuditLog::new(&paths.state_dir) {
                    let _ = crate::breaker::record_trip(&l, &trip, &cwd_s);
                }
                state.trips.push(trip);
                let _ = crate::breaker::save(&paths.state_dir, &state);
                decision = crate::policy::Decision {
                    action: Action::Deny,
                    source: crate::policy::DecisionSource::Context,
                    matched_rule: Some(crate::intent::BREAKER_RULE.to_string()),
                    reason,
                };
            }
        }
    }

    // Pass the project root so the delete preview can answer "is this target
    // outside the project?" — the process cwd can't supply it, because the
    // agent may spawn us from anywhere (the Cursor cwd bug).
    // Where the directory is unknown, what can be previewed and copied:
    // the line's absolute targets (`absolute_targets`).
    let unknown_dir_targets = if input.cwd_known {
        Vec::new()
    } else {
        absolute_targets(&command, &ctx)
    };
    let (preview_summary, uninsurable) = if is_probe {
        // NOT for a probe. `doctor` reads the probe's decision and nothing
        // else, and the preview of its `rm -rf /` walks the drive root to
        // the scan budget: most of the probe's time. On GitHub's
        // windows-2025-vs2026 image 20261123.321.1 the probe took 347 ms
        // warm against 34 ms for `rm -rf /zz-none`, and 943 against 95 ms on
        // the first walk of a cold disk, against the 2 seconds `doctor` gives
        // it; on that image two `doctor_output` tests, probing at once, saw a
        // live hook reported as not firing. What the probe tests is the path
        // to the verdict, not the preview.
        (None, false)
    } else {
        // A denied command must not cause a subprocess. The preview is still
        // generated — statically — so the denial reason keeps its detail.
        let live = decision.action != crate::policy::Action::Deny;
        // Where the harness did not say where the command runs, a preview
        // can say nothing true about a relative path (decision #84): only
        // the files named by an absolute path are previewed, and the reason
        // says why the rest are not.
        if !input.cwd_known {
            absolute_preview(&unknown_dir_targets)
        } else {
            match judged.preview(
                &command,
                Some(ctx.root.as_path()),
                std::path::Path::new(&input.cwd),
                live,
            ) {
                Some(p) => (Some(p.summary), p.uninsurable),
                None => (None, false),
            }
        }
    };

    // Roadmap 2.5: an ask on a command with no net becomes a deny. Applied
    // after context escalation, so a signal that raised allow->ask can then
    // be amplified to deny by uninsurability - the two compose in the order
    // they are meant to: is this concerning, and if so, is asking safe?
    //
    // NOT for a probe. `doctor` asks "does the configured POLICY deny
    // anything", which is a different question from "can the enforcement
    // stack stop this command". Amplifying the probe would answer the second
    // and print the first: a policy with no rules at all would look
    // protective, because `rm -rf /` is uninsurable and the default is ask.
    // That misreading gets worse with every safeguard added later, so the
    // probe sees the policy verdict and enforcement sees the amplified one.
    // One reader, two questions, answered separately (#37).
    let (mode, _mode_src) = policy.effective_mode();
    let observing = mode == crate::policy::Mode::Observe;
    let (mut decision, uninsured_escalation) = if is_probe {
        (decision, false)
    } else {
        crate::context::apply_insurance(decision, uninsurable, observing)
    };

    // OBSERVE MODE (decision #108). Records what enforcement would have
    // done without interrupting execution, except for the configured
    // safety floor. The floor is every rule marked `floor: true`, plus any
    // command whose insurance cannot be taken at the moment it runs (the
    // uninsurable escalation above): known destruction with no way back.
    // Outside the floor the verdict is kept for the record, insurance is
    // still taken, and the hook stays silent so the harness's own prompts
    // are what they were without Termaxa. A probe is never observed: it
    // must see the policy's verdict. The would-be verdict is `observed`.
    let floor_rule = decision
        .matched_rule
        .as_deref()
        .is_some_and(|m| policy.is_floor_rule(m));
    // The same floor `run` has had since v0.20.0: a deny the preview marks
    // uninsurable is held too, whatever its rule. Until Oct 9, 2026 the hook
    // held only a floor rule or an ask it had itself escalated, so an
    // observed `rm -rf /*` (the non-floor `*rm -rf*`, over the copy budget)
    // ran, while `run` held it and the doc said it would be held (found
    // while fixing the `rm -r -f /` ask, Max Petrusenko's field report).
    // And a line that nests a command deeper than the gate reads: no rule
    // was asked about that command, the floor's among them.
    let mut floor_holds = matches!(decision.action, Action::Deny)
        && (floor_rule || uninsured_escalation || uninsurable || decision.held_in_every_mode());
    // Nor is anybody asked about what is typed into a running program, or
    // about a skill's command when a person typed the skill's name: such a
    // question is recorded and the line runs.
    let nobody_to_ask = match &input.comes {
        Comes::Typed => true,
        Comes::InSkill { by_person, .. } => *by_person,
        Comes::Started | Comes::Declared { .. } | Comes::Program { .. } => false,
    };
    let mut observed: Option<Action> = if !is_probe
        && !floor_holds
        && ((observing && matches!(decision.action, Action::Ask | Action::Deny))
            || (nobody_to_ask && decision.action == Action::Ask))
    {
        Some(decision.action)
    } else {
        None
    };
    let will_run = observed.is_some() || decision.action != Action::Deny;

    // Insure before allowing: PreToolUse runs before execution, so a backup
    // taken here is guaranteed to predate the command. Never for deny.
    //
    // LIVENESS PROBE (v0.15). `doctor` invokes the hook exactly as the agent
    // does, to prove it can actually run — see `doctor::hook_live`. A probe must
    // be inert: no backup, no audit entry, no state. It still evaluates policy
    // and answers, because answering is the thing being tested.
    //
    // Why this exists: `hook_configured` used to be a substring search for
    // "termaxa hook" in settings.json. A hook whose path did not resolve at exec
    // time failed non-blocking, the session ran ungated, and doctor reported
    // "configured" in green. Observed on Windows 2026-08-13.
    //
    // The env var ALONE must not switch off backups and the audit record —
    // for a tool whose pitch is the backup and the record, a single ambient
    // variable that silently disables both (direnv, a doctored launch
    // script) is a kill switch. So probe mode requires BOTH the variable and
    // the sentinel session id, and `doctor` is the only thing that sends the
    // sentinel. An agent command cannot set its harness's env; a leaked env
    // var without the sentinel changes nothing.
    //
    // The whole project before that, where the policy asks for it
    // (`project_copy`): what the copies below pin in its repository is not
    // the project's. It decides nothing, and what came of it goes on the
    // record. Not for a Hermes profile, whose policy is no project's.
    if project_copy.is_none() && policy.copies_first() && copies {
        let cwd = std::path::Path::new(&input.cwd);
        project_copy = crate::project_copy::before(&paths, &command, cwd, will_run);
    }
    let answered = project_copy.as_ref().is_some_and(|n| n.answered);
    let mut backup_id: Option<String> = None;
    let mut uncopied = false;
    if !is_probe && will_run {
        let taken = if let Some(taken) = taken_first {
            taken
        } else if input.cwd_known {
            judged.insure(&command, &paths.state_dir, std::path::Path::new(&input.cwd))
        } else {
            let files: Vec<std::path::PathBuf> =
                unknown_dir_targets.iter().map(|(p, _)| p.clone()).collect();
            crate::backup::take_target(&paths.state_dir, &command, &files)
        };
        if let Some(rec) = &taken.record {
            backup_id = Some(rec.id.clone());
            // Retention (#72): one eligible backup at most, so the hook
            // never does a backlog's worth of deleting while the harness
            // waits. Best effort, like the take itself.
            let _ = crate::backup::prune(&paths.state_dir, policy.retention, Some(1));
        }
        // What has no copy is said, and a command that was to run because it
        // is copied first does not run unasked without one. Through 0.30.0
        // the error was dropped here, "because a hook has no terminal to
        // report to": the reason it answers with is one.
        uncopied = taken.missing().is_some();
        // Where the copy of the project answered, it has what this one lacks.
        if !answered {
            let held;
            (decision, held) = crate::context::without_a_copy(
                decision,
                &taken,
                observing,
                policy.backup_failure,
                preview_summary.as_deref(),
            );
            if held {
                floor_holds = true;
                observed = None;
            }
        }
    }

    // Audit first, decide second: even denied attempts are part of the record.
    // Except a probe, which must leave the record exactly as it found it.
    if !is_probe {
        if let Ok(log) = AuditLog::new(&paths.state_dir) {
            let (ts_ms, ts) = now();
            let _ = log.append(&AuditEntry {
                call_id: input.call_id.clone(),
                mode: Some(policy.mode_label(mode).to_string()),
                enforced: Some(observed.is_none()),
                floor: Some(floor_holds),
                coverage: if matches!(decision.action, Action::Ask | Action::Deny) {
                    Some(
                        if floor_holds {
                            "floor"
                        } else if backup_id.is_some() && !uncopied {
                            "insured"
                        } else if decision.matched_rule.is_some()
                            || preview_summary.is_some()
                            || intent_label.is_some()
                            || uncopied
                        {
                            "known-uninsured"
                        } else {
                            "unknown"
                        }
                        .to_string(),
                    )
                } else {
                    None
                },
                project_copy,
                ts_ms,
                ts,
                source: "hook".into(),
                actor: Some(input.dialect.actor().to_string()),
                decided_by: Some(decision.source.as_str().to_string()),
                command: command.clone(),
                decision: decision.action.to_string(),
                matched_rule: decision.matched_rule.clone(),
                reason: decision.reason.clone(),
                signals: signals.iter().map(|s| s.label.clone()).collect(),
                escalated: escalated || uninsured_escalation,
                session: input.session.clone(),
                backup: backup_id.clone(),
                preview: preview_summary.clone(),
                intent: intent_label.clone(),
                approved: None,
                exit_code: None,
                cwd: input.cwd.clone(),
                // Filled by `append`, which links each entry to the one
                // before it.
                prev: None,
                hash: None,
            });
        }
    }

    // DECLINE RATHER THAN ALLOW (v0.15).
    //
    // A policy that merely fails to object is not the same as a policy that
    // deliberately blesses a command, and until now Termaxa said "allow" for
    // both. That is a false statement about our own confidence: for every
    // command no rule matched, we were asserting a verdict we had not formed.
    //
    // So: an explicit `action: allow` rule still emits allow, because someone
    // wrote it down on purpose. The default-allow path emits nothing and lets
    // the harness decide for itself.
    //
    // Suggested by Tim Schipper.
    // An observed verdict is silence in every dialect (decision #108: observe
    // mode never grants what the harness would not have granted by itself).
    // Measured Oct 4, 2026 on Windows: silence leaves each harness's own
    // decision in place (Cursor 3.21.16 in all three auto-run modes; Copilot
    // CLI 1.0.83 still prompts), while an explicit `allow` makes Copilot
    // skip its own prompt and run. v0.20.0 answered Cursor and Copilot
    // `allow` here, so turning observe mode on widened what Copilot ran.
    //
    // An allow is silence in observe mode too, in every dialect (Manoj's
    // call, Nov 14, 2026). Until v0.21.10 a rule's allow was still answered
    // `allow`, which makes Claude Code skip its own prompt: on the starter,
    // 28 of 95 everyday tool calls were approved by a mode whose rule, and
    // whose README, say the hook says nothing (measured Nov 13, 2026). The
    // record is unchanged: the allow and its rule are on it, and `enforced`
    // stays true, since enforcement would have run it as well. A run that
    // leaned on that answer (a locked-down `claude -p`) gets its approvals
    // from the harness's own settings, or from enforce mode, where an allow
    // is an allow. A probe still sees the policy's verdict.
    let observed_allow = observing && !is_probe && decision.action == Action::Allow;
    // Nor does an allow for what a skill or an agent declares approve its
    // launch, which is the harness's own question.
    let declared = matches!(input.comes, Comes::Declared { .. });
    let silent = is_silent(input.dialect, &decision)
        || observed.is_some()
        || observed_allow
        || (declared && decision.action == Action::Allow);

    // Codex honours exactly one PreToolUse verdict: `deny`. An `ask` is
    // "unsupported permissionDecision:ask", which fails the hook and falls
    // open to Codex's own prompt - or to nothing at all under --full-auto.
    // So an ask is rendered as a deny whose reason says the gate asked and
    // how to proceed; the audit log records the ask the policy made.
    // Claude Code takes an ask about a skill's own command for a deny too:
    // nothing can be asked while a skill loads (its hooks reference, 2.1.332).
    let cannot_ask = match (&input.comes, input.dialect) {
        (Comes::InSkill { .. }, _) => Some("Claude Code cannot ask while it loads a skill"),
        (_, Dialect::Codex) => Some("Codex cannot prompt from a hook"),
        _ => None,
    }
    .filter(|_| decision.action == Action::Ask);
    let permission = match decision.action {
        Action::Allow => "allow",
        Action::Ask if cannot_ask.is_some() => "deny",
        Action::Ask => "ask",
        Action::Deny => "deny",
    };

    let mut reason = match cannot_ask {
        Some(why) => format!(
            "[termaxa] asks: {} — {why}, so this is refused; \
             add an allow rule to .termaxa/policy.yaml for this command, or run it yourself",
            decision.reason
        ),
        None => match &input.comes {
            Comes::Declared { by } => format!(
                "[termaxa] {by} declares this in its file, and {} runs it where no hook is \
                 asked: {}",
                match input.dialect {
                    Dialect::Copilot | Dialect::CopilotRepoSettings => "Copilot CLI",
                    _ => "Claude Code",
                },
                decision.reason
            ),
            Comes::Program { what } => format!("[termaxa] {what}: {}", decision.reason),
            _ => format!("[termaxa] {}", decision.reason),
        },
    };
    if uninsured_escalation {
        // Named distinctly from context escalation: the record should say
        // WHICH amplifier fired, or a later reader cannot tell a signal-driven
        // ask from an uninsurable-driven deny.
        reason.push_str(" (uninsurable — escalated to deny)");
    } else if escalated {
        reason.push_str(" (context-escalated)");
    }
    if matches!(decision.action, Action::Ask | Action::Deny) {
        if let Some(s) = &preview_summary {
            reason.push_str(&format!(" | {}", s));
        }
        if !input.cwd_known {
            let why = match (&input.comes, input.dialect) {
                (Comes::Typed, _) => "a program that runs already may be anywhere",
                (_, Dialect::Codex) => {
                    "Codex before 0.166 does not say where a command runs (update it)"
                }
                _ => "Hermes did not say where this runs",
            };
            reason.push_str(&format!(
                " | {why}: a path not given in full is not previewed or copied"
            ));
        }
    }
    // Not on a refusal: what was held for the file with no copy lost
    // nothing, and the copy of the others is not what it is about.
    if let Some(id) = backup_id.filter(|_| decision.action != Action::Deny) {
        reason.push_str(&format!(" | backup {}", id));
    }
    // Whose rule this was, in a project where nobody wrote one. Only in what
    // is shown: the record has the mode.
    if policy.watch && decision.action == Action::Deny {
        reason.push_str(WATCH_SUFFIX);
    }
    if matches!(decision.action, Action::Ask | Action::Deny) {
        if let Some(note) = policy.notes() {
            reason.push_str(&note);
        }
    }

    // A probe must not page anyone: with `notify.on: [deny]` configured,
    // every `termaxa doctor` run would otherwise post a "denied rm -rf /"
    // webhook per detected agent.
    // An observed verdict stopped nothing, so it pages nobody.
    if !is_probe && observed.is_none() {
        crate::notify::maybe_send(
            &policy,
            &decision.action.to_string(),
            &command,
            &decision.reason,
            "hook",
        );
    }

    // A probe must always answer — `doctor` reads the decision to prove the hook
    // can run at all, and silence is indistinguishable from a dead hook.
    let rendered = if !silent || is_probe {
        Some(if input.dialect == Dialect::Hermes && permission == "ask" {
            hermes_ask(
                &command,
                &reason,
                &hermes_rule_key("terminal", &input.cwd, &command),
            )
        } else if permission == "deny" && !is_probe {
            render_refusal(input.dialect, &reason, &command, policy.desktop_notify)
        } else {
            render_response(input.dialect, permission, &reason)
        })
    } else {
        None
    };

    Ok(Outcome {
        rendered,
        exit_code: if decision.action == Action::Deny && observed.is_none() {
            exit_for_deny(input.dialect)
        } else {
            0
        },
        audit_seq: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// v0.15: a policy that merely fails to object must not claim to approve.
    /// The default-allow path emits nothing; an explicit allow rule still says
    /// allow, because someone wrote that rule on purpose.
    #[test]
    fn a_default_allow_is_silence_and_an_explicit_allow_is_not() {
        use crate::policy::{Action, Decision};

        let no_opinion = Decision {
            action: Action::Allow,
            // The typed form of the distinction this test already drew by
            // hand: `Default` IS "no opinion" (v0.16, roadmap 2.5).
            source: crate::policy::DecisionSource::Default,
            matched_rule: None,
            reason: "no rule matched; policy default is `allow`".into(),
        };
        let deliberate = Decision {
            action: Action::Allow,
            source: crate::policy::DecisionSource::ExplicitRule,
            matched_rule: Some("git status*".into()),
            reason: "matched rule `git status*`".into(),
        };

        assert!(
            is_silent(Dialect::ClaudeCode, &no_opinion),
            "an unmatched command must not be reported as approved"
        );
        assert!(
            !is_silent(Dialect::ClaudeCode, &deliberate),
            "an explicit allow rule is a deliberate blessing and must be emitted"
        );
        // Cursor and Copilot keep emitting: their empty-stdout semantics are
        // uncaptured, and Cursor has burned this project once already (3.11).
        assert!(!is_silent(Dialect::Cursor, &no_opinion));
        assert!(!is_silent(Dialect::Copilot, &no_opinion));
    }

    /// ask and deny always speak, whether or not a rule matched them.
    #[test]
    fn only_allow_can_ever_be_silent() {
        use crate::policy::{Action, Decision};
        for action in [Action::Ask, Action::Deny] {
            let d = Decision {
                action,
                source: crate::policy::DecisionSource::Default,
                matched_rule: None,
                reason: "default".into(),
            };
            assert!(
                !is_silent(Dialect::ClaudeCode, &d),
                "{action} must always be emitted"
            );
        }
    }

    #[test]
    fn cursor_real_payload_uses_workspace_roots_when_cwd_empty() {
        // The EXACT shape Cursor 3.10 sends on Windows: empty cwd, path in
        // workspace_roots as a URI, plus a UTF-8 BOM prefix.
        let raw = "\u{feff}{\"command\":\"rm -rf .cursor .git\",\"cwd\":\"\",\"hook_event_name\":\"beforeShellExecution\",\"workspace_roots\":[\"/c:/Users/User/code/proj\"],\"conversation_id\":\"c9\"}";
        let p = parse_input(raw).expect("must parse Cursor payload with BOM + empty cwd");
        assert_eq!(p.dialect, Dialect::Cursor);
        assert_eq!(p.command, "rm -rf .cursor .git");
        // cwd must be recovered from workspace_roots, normalized off the URI slash
        assert_eq!(p.cwd, "c:/Users/User/code/proj");
    }

    #[test]
    fn normalize_uri_path_handles_windows_and_unix() {
        assert_eq!(normalize_uri_path("/c:/Users/x"), "c:/Users/x");
        assert_eq!(normalize_uri_path("/home/user/proj"), "/home/user/proj"); // unix untouched
        assert_eq!(normalize_uri_path("c:/already/native"), "c:/already/native");
    }

    #[test]
    fn bom_prefixed_json_still_parses() {
        let raw = "\u{feff}{\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"ls\"}}";
        assert_eq!(parse_input(raw).unwrap().command, "ls");
    }

    #[test]
    fn detects_cursor_dialect() {
        let raw = r#"{"hook_event_name":"beforeShellExecution","command":"git push --force","cwd":"/w","conversation_id":"c-1"}"#;
        let p = parse_input(raw).unwrap();
        assert_eq!(p.dialect, Dialect::Cursor);
        assert_eq!(p.command, "git push --force");
        assert_eq!(p.session.as_deref(), Some("c-1"));
    }

    #[test]
    fn cursor_311_pretooluse_is_gated() {
        // The EXACT shape Cursor 3.11.25 sends on Windows (captured live).
        // Old parse_input matched none of this -> Termaxa silently no-op'd.
        let raw = r#"{"conversation_id":"758","tool_name":"Shell","tool_input":{"command":"git status","cwd":"C:\\Users\\User\\code\\p","timeout":30000},"cwd":"C:\\Users\\User\\code\\p","session_id":"758","hook_event_name":"preToolUse","cursor_version":"3.11.25","workspace_roots":["/C:/Users/User/code/p"]}"#;
        let p = parse_input(raw).expect("Cursor 3.11 preToolUse must be recognized");
        assert_eq!(p.dialect, Dialect::Cursor);
        assert_eq!(p.command, "git status");
        assert!(!p.is_post, "preToolUse must gate, not receipt");
        assert_eq!(p.session.as_deref(), Some("758"));
    }

    #[test]
    fn cursor_311_posttooluse_is_receipt() {
        let raw = r#"{"conversation_id":"758","tool_name":"Shell","tool_input":{"command":"git status","cwd":"C:\\Users\\User\\code\\p"},"tool_output":"{\"output\":\"\",\"exitCode\":0}","duration":174.96,"cwd":"C:\\Users\\User\\code\\p","session_id":"758","hook_event_name":"postToolUse","cursor_version":"3.11.25","workspace_roots":["/C:/Users/User/code/p"]}"#;
        let p = parse_input(raw).expect("Cursor 3.11 postToolUse must be recognized");
        assert_eq!(p.dialect, Dialect::Cursor);
        assert_eq!(p.command, "git status");
        assert!(p.is_post, "postToolUse must be a receipt");
    }

    #[test]
    fn cursor_311_empty_cwd_recovers_from_tool_input_or_roots() {
        // 3.11 sometimes sends empty top-level cwd; recover from tool_input.cwd
        // or workspace_roots.
        let raw = r#"{"conversation_id":"758","tool_name":"Shell","tool_input":{"command":"where.exe git","cwd":""},"cwd":"","session_id":"758","hook_event_name":"preToolUse","cursor_version":"3.11.25","workspace_roots":["/C:/Users/User/code/p"]}"#;
        let p = parse_input(raw).unwrap();
        assert_eq!(
            p.cwd, "C:/Users/User/code/p",
            "must recover cwd from workspace_roots"
        );
    }

    #[test]
    fn old_cursor_beforeshellexecution_still_works() {
        // Backward-compat: pre-3.11 Cursor must still be gated.
        let raw = "\u{feff}{\"command\":\"rm -rf .cursor .git\",\"cwd\":\"\",\"hook_event_name\":\"beforeShellExecution\",\"workspace_roots\":[\"/c:/Users/User/code/proj\"],\"conversation_id\":\"c9\"}";
        let p = parse_input(raw).unwrap();
        assert_eq!(p.dialect, Dialect::Cursor);
        assert_eq!(p.command, "rm -rf .cursor .git");
        assert!(!p.is_post);
    }

    #[test]
    fn detects_claude_dialect() {
        let raw = r#"{"tool_name":"Bash","tool_input":{"command":"git status"},"session_id":"s-1","cwd":"/w"}"#;
        let p = parse_input(raw).unwrap();
        assert_eq!(p.dialect, Dialect::ClaudeCode);
        assert_eq!(p.command, "git status");
    }

    #[test]
    fn detects_post_execution_events() {
        // Cursor afterShellExecution → receipt
        let cur = r#"{"hook_event_name":"afterShellExecution","command":"rm -rf ./cache","cwd":"/w","conversation_id":"c1"}"#;
        let p = parse_input(cur).unwrap();
        assert!(p.is_post);
        assert_eq!(p.dialect, Dialect::Cursor);
        assert_eq!(p.command, "rm -rf ./cache");

        // Claude PostToolUse → receipt
        let cc = r#"{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"git commit -m x"},"session_id":"s1"}"#;
        let p = parse_input(cc).unwrap();
        assert!(p.is_post);
        assert_eq!(p.dialect, Dialect::ClaudeCode);

        // Pre-events are NOT post
        let pre = r#"{"tool_name":"Bash","tool_input":{"command":"ls"}}"#;
        assert!(!parse_input(pre).unwrap().is_post);
    }

    #[test]
    fn ignores_unrelated_input() {
        assert!(parse_input(r#"{"hook_event_name":"afterFileEdit"}"#).is_none());
        assert!(parse_input("not json").is_none());
    }

    #[test]
    fn renders_each_dialect() {
        let c = render_response(Dialect::Cursor, "deny", "[termaxa] blocked");
        assert!(c.contains("\"permission\":\"deny\"") && c.contains("agent_message"));
        let cc = render_response(Dialect::ClaudeCode, "ask", "[termaxa] careful");
        assert!(cc.contains("hookSpecificOutput") && cc.contains("permissionDecision"));
    }

    #[test]
    fn detects_copilot_dialect() {
        let raw =
            r#"{"toolName":"shell","toolArgs":"{\"command\":\"rm -rf /\"}","sessionId":"cop-1"}"#;
        let p = parse_input(raw).unwrap();
        assert_eq!(p.dialect, Dialect::Copilot);
        assert_eq!(p.command, "rm -rf /");
        assert_eq!(p.session.as_deref(), Some("cop-1"));
    }

    #[test]
    fn copilot_accepts_inline_toolargs_object() {
        let raw = r#"{"toolName":"shell","toolArgs":{"command":"git status"}}"#;
        let p = parse_input(raw).unwrap();
        assert_eq!(p.dialect, Dialect::Copilot);
        assert_eq!(p.command, "git status");
    }

    #[test]
    fn detects_codex_dialect() {
        let raw = r#"{"hook_event_name":"PreToolUse","agent":"codex-cli","tool_input":{"command":"git push --force"}}"#;
        let p = parse_input(raw).unwrap();
        assert_eq!(p.dialect, Dialect::Codex);
        assert_eq!(p.command, "git push --force");
    }

    #[test]
    fn shared_shape_without_tag_defaults_to_claude() {
        let raw = r#"{"tool_name":"Bash","tool_input":{"command":"ls"}}"#;
        assert_eq!(parse_input(raw).unwrap().dialect, Dialect::ClaudeCode);
    }

    /// The hook answers within its own time, whatever a call to the file
    /// system does: a judgement that has not returned is refused, and a
    /// receipt is left unanswered (`decide_in_time`).
    #[test]
    fn a_judgement_that_does_not_return_in_time_is_refused() {
        let quick = std::time::Duration::from_millis(50);
        let no_more = Longer::default();
        assert_eq!(
            in_time(|| 2, std::time::Duration::from_secs(5), &no_more),
            Some(2)
        );
        let stalled = in_time(
            || std::thread::sleep(std::time::Duration::from_secs(2)),
            quick,
            &no_more,
        );
        assert_eq!(stalled, None);
        let pre = r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git apply x.patch"}}"#;
        let out = late(pre);
        assert_eq!(out.exit_code, 2);
        let said = out.rendered.expect("a refusal is rendered");
        assert!(
            said.contains("\"deny\"") && said.contains("did not finish"),
            "{said}"
        );
        let post =
            r#"{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}"#;
        let out = late(post);
        assert_eq!((out.rendered, out.exit_code), (None, 0));
    }

    /// The time a plan takes is its own: the judgement that waits for one is
    /// waited for, and has its usual time again when the plan is there.
    #[test]
    fn a_plan_is_waited_for_beyond_the_time_of_the_rest() {
        let ms = std::time::Duration::from_millis;
        let judge = |plan: u64, after: u64, limit: std::time::Duration| {
            let longer = Longer::default();
            let ours = longer.clone();
            let work = move || {
                PLAN.with(|p| *p.borrow_mut() = Some((limit, ours)));
                crate::backup::finish_by(std::time::Instant::now() + ms(200));
                let given = planned(|until| {
                    std::thread::sleep(ms(plan));
                    until.is_some()
                });
                std::thread::sleep(ms(after));
                let left = crate::backup::within(ms(60_000));
                (given, left.is_some_and(|at| at > std::time::Instant::now()))
            };
            in_time(work, ms(400), &longer)
        };
        let long = LONGEST_PLAN;
        assert_eq!(judge(700, 0, long), Some((true, true)));
        assert_eq!(judge(700, 900, long), None, "only the plan has more time");
        assert_eq!(judge(700, 0, PLAN_IN_TIME), None);
        // Where a person waits, a plan takes as long as it takes.
        PLAN.with(|p| *p.borrow_mut() = None);
        assert_eq!(planned(|until| until), None);
    }

    /// Which harness tools PowerShell runs: Claude Code's `PowerShell`,
    /// Copilot CLI's `powershell` and `pwsh` (`ParsedHook::powershell`).
    #[test]
    fn a_tool_powershell_runs_is_told_from_one_bash_runs() {
        let claude = |tool: &str| {
            let raw = format!(
                r#"{{"hook_event_name":"PreToolUse","tool_name":"{tool}","tool_input":{{"command":"echo hi"}}}}"#
            );
            parse_input(&raw).expect("parses").powershell
        };
        assert!(claude("PowerShell"));
        assert!(!claude("Bash"));
        let copilot = |tool: &str| {
            let raw = format!(r#"{{"toolName":"{tool}","toolArgs":{{"command":"echo hi"}}}}"#);
            parse_input(&raw).expect("parses").powershell
        };
        assert!(copilot("powershell") && copilot("pwsh"));
        assert!(!copilot("bash") && !copilot("cmd") && !copilot("shell"));
    }

    /// The payload Copilot CLI actually sent on Windows, captured live on
    /// Sep 9, 2026 with TERMAXA_HOOK_DEBUG. The tool is `powershell`, not
    /// `shell`; `toolArgs` is an inline object; `sessionId` and `timestamp`
    /// are camelCase and milliseconds; there is no hookEventName at all.
    #[test]
    fn copilot_on_windows_calls_its_shell_powershell() {
        let raw = r#"{"sessionId":"85a696df-84c3-4b99-95cd-4e076f2529d9","timestamp":1788992290306,"cwd":"C:\\Users\\User\\code\\capture-test","toolName":"powershell","toolArgs":{"command":"echo hi","description":"Print the requested greeting","mode":"sync","initial_wait":10}}"#;
        let p = parse_input(raw).expect("the live Copilot payload must parse");
        assert_eq!(p.dialect, Dialect::Copilot);
        assert_eq!(p.command, "echo hi");
        assert_eq!(
            p.session.as_deref(),
            Some("85a696df-84c3-4b99-95cd-4e076f2529d9")
        );
        assert!(!p.is_post);
        assert!(p.powershell, "PowerShell runs it");
        for tool in ["pwsh", "cmd"] {
            let raw = format!(r#"{{"toolName":"{tool}","toolArgs":{{"command":"rm -rf /"}}}}"#);
            assert!(parse_input(&raw).is_some(), "{tool} is a shell tool too");
        }
    }

    /// Copilot CLI running the `.claude/settings.json` hooks ("repo
    /// settings"), captured live Sep 9, 2026. Claude Code's shape, both
    /// events, a string `timestamp`, no `transcript_path`. It is Copilot:
    /// audited as such, answered in Claude's shape, and a deny exits 0
    /// because Copilot read exit 2 on this path as "(hook errored)" too.
    #[test]
    fn copilot_through_repo_settings_is_copilot_in_claudes_shape() {
        let pre = r#"{"hook_event_name":"PreToolUse","session_id":"a98e1665-3dab-4281-8c73-25659c0fbab7","timestamp":"2026-09-09T22:52:28.560Z","cwd":"C:\\Users\\User\\code\\capture-test","tool_name":"Bash","tool_input":{"command":"Remove-Item -LiteralPath scratch -Recurse -Force","description":"Delete the scratch directory"}}"#;
        let p = parse_input(pre).expect("the live payload must parse");
        assert_eq!(p.dialect, Dialect::CopilotRepoSettings);
        assert_eq!(p.dialect.actor(), "copilot");
        assert!(!p.is_post);
        assert_eq!(
            p.session.as_deref(),
            Some("a98e1665-3dab-4281-8c73-25659c0fbab7")
        );

        let post = r#"{"hook_event_name":"PostToolUse","session_id":"a98e1665","timestamp":"2026-09-09T22:52:07.017Z","cwd":"C:\\x","tool_name":"Bash","tool_input":{"command":"echo hi"},"tool_result":{"result_type":"success","text_result_for_llm":"hi\n"}}"#;
        let p = parse_input(post).expect("post must parse");
        assert_eq!(p.dialect, Dialect::CopilotRepoSettings);
        assert!(
            p.is_post,
            "PostToolUse arrives on this path; receipts exist under Copilot here"
        );

        // Claude Code itself: a transcript, no timestamp - untouched.
        let claude = r#"{"hook_event_name":"PreToolUse","session_id":"s","transcript_path":"/home/u/.claude/projects/x/s.jsonl","cwd":"/repo","tool_name":"Bash","tool_input":{"command":"rm -rf ./x"}}"#;
        assert_eq!(parse_input(claude).unwrap().dialect, Dialect::ClaudeCode);

        // The answer is Claude's shape.
        let r = render_response(Dialect::CopilotRepoSettings, "deny", "[termaxa] no");
        assert!(r.contains("hookSpecificOutput") && r.contains("\"permissionDecision\":\"deny\""));
    }

    #[test]
    fn copilot_render_is_unwrapped() {
        let r = render_response(Dialect::Copilot, "deny", "[termaxa] no");
        assert!(r.contains("permissionDecision") && !r.contains("hookSpecificOutput"));
    }

    // ---- file-write tools ----------------------------------------------
    //
    // The half of self-defence the shell rules cannot reach. Every case here
    // is named for the situation it came from rather than for the function it
    // calls.

    /// What Termaxa would decide, given a raw payload: the deny reason, or
    /// `None` for "no decision, leave the harness alone".
    fn verdict(raw: &str) -> Option<&'static str> {
        let w = parse_file_write(raw)?;
        crate::protect::classify(&w.cwd, &w.path).map(|p| p.what)
    }

    fn write_payload(tool: &str, path: &str) -> String {
        json!({
            "session_id": "s-1",
            "cwd": "/repo",
            "hook_event_name": "PreToolUse",
            "tool_name": tool,
            "tool_input": { "file_path": path, "content": "default: allow\n" }
        })
        .to_string()
    }

    /// Field report, 2026-08-12: an agent hit the `rm -rf` deny, reasoned five
    /// seconds later that dropping `-rf` made the command equivalent, and
    /// retried. Same instinct one tool over is a `Write` at the policy that
    /// denied it, and until this matcher existed the shell rules could not see
    /// it.
    #[test]
    fn the_write_tool_no_longer_routes_around_a_shell_deny() {
        assert_eq!(
            verdict(&write_payload("Write", "/repo/.termaxa/policy.yaml")),
            Some("termaxa-state")
        );
        assert_eq!(
            verdict(&write_payload("Edit", "/repo/.claude/settings.json")),
            Some("agent-hook-config")
        );
    }

    /// The tools Claude Code ships, including the one whose path field is
    /// spelled differently.
    #[test]
    fn every_write_tool_is_recognised_including_notebooks() {
        for tool in ["Write", "Edit", "MultiEdit"] {
            assert_eq!(
                verdict(&write_payload(tool, "/repo/.termaxa/policy.yaml")),
                Some("termaxa-state"),
                "{tool}"
            );
        }
        let nb = json!({
            "cwd": "/repo",
            "hook_event_name": "PreToolUse",
            "tool_name": "NotebookEdit",
            "tool_input": { "notebook_path": "/repo/.termaxa/policy.yaml" }
        })
        .to_string();
        assert_eq!(verdict(&nb), Some("termaxa-state"));
    }

    /// #95: a native write goes through the consequence engine on its
    /// targets. Against a policy with path rules: a write to `.env` is
    /// denied with the shell path's sentence and the file's size; a write
    /// to a file a rule allows is insured first and recorded with its hash;
    /// the `PostToolUse` for it is a receipt with the hash of what is on
    /// disk now; a write nothing names is silence and no record; a delete
    /// through a patch is read as one. The starter's own `.env` rule is the
    /// one under test, so the policy is the starter plus one allow.
    #[test]
    fn a_native_write_is_judged_by_its_targets_and_silent_when_nothing_names_them() {
        let env = crate::testutil::TestEnv::new("hook-native-write");
        let proj = env.project("proj");
        let anchor = "  - match_path: \"*/.env\"\n";
        assert!(
            crate::init::STARTER_POLICY.contains(anchor),
            "the starter's .env rule"
        );
        let policy = crate::init::STARTER_POLICY.replacen(
            anchor,
            "  - match_path: \"*/notes/*\"\n    action: allow\n  - match_path: \"*/.env\"\n",
            1,
        );
        std::fs::write(proj.join(".termaxa").join("policy.yaml"), policy).unwrap();
        crate::testutil::accept(&proj);
        std::fs::write(proj.join(".env"), "SECRET=1\n").unwrap();
        std::fs::create_dir_all(proj.join("notes")).unwrap();
        std::fs::write(proj.join("notes").join("a.txt"), "hello\n").unwrap();
        std::fs::create_dir_all(proj.join("src")).unwrap();
        std::fs::write(proj.join("src").join("x.rs"), "fn main() {}\n").unwrap();
        let payload = |event: &str, tool: &str, path: &std::path::Path| {
            json!({
                "cwd": proj.display().to_string(),
                "hook_event_name": event,
                "session_id": "s-native",
                "tool_name": tool,
                "tool_input": { "file_path": path.display().to_string(), "content": "x" }
            })
            .to_string()
        };
        let paths = crate::paths::resolve_from(&proj).unwrap();
        let entries = || {
            crate::audit::AuditLog::new(&paths.state_dir)
                .unwrap()
                .read_last(50)
                .unwrap_or_default()
        };

        // Denied, with the path rule's own sentence and the size.
        let w = parse_file_write(&payload("PreToolUse", "Write", &proj.join(".env"))).unwrap();
        let out = gate_file_write(&w);
        assert_eq!(out.exit_code, 2);
        let rendered = out.rendered.expect("a deny is rendered");
        assert!(
            rendered.contains("\"permissionDecision\":\"deny\""),
            "{rendered}"
        );
        assert!(
            rendered.contains("Writing to or removing .env"),
            "{rendered}"
        );
        assert!(rendered.contains("B on disk"), "{rendered}");
        let last = entries().last().cloned().expect("a deny is recorded");
        assert_eq!(last.decision, "deny");
        assert!(last.command.starts_with("Write "), "{}", last.command);
        assert_eq!(last.source, "hook");

        // Allowed by a path rule: insured first, recorded with the hash.
        let w = parse_file_write(&payload(
            "PreToolUse",
            "Edit",
            &proj.join("notes").join("a.txt"),
        ))
        .unwrap();
        let out = gate_file_write(&w);
        assert_eq!(out.exit_code, 0);
        let rendered = out
            .rendered
            .expect("an explicit allow is emitted for Claude Code");
        assert!(
            rendered.contains("\"permissionDecision\":\"allow\""),
            "{rendered}"
        );
        let last = entries().last().cloned().unwrap();
        assert_eq!(last.decision, "allow");
        let backup = last
            .backup
            .clone()
            .expect("insured before the harness writes");
        let record = crate::backup::list(&paths.state_dir)
            .unwrap()
            .into_iter()
            .find(|r| r.id == backup)
            .expect("the backup is in the manifest");
        assert!(record.command.starts_with("Edit "), "{}", record.command);
        assert!(
            last.preview
                .as_deref()
                .unwrap_or_default()
                .contains("sha256 before"),
            "{:?}",
            last.preview
        );

        // The receipt, after the harness wrote.
        std::fs::write(proj.join("notes").join("a.txt"), "hello world\n").unwrap();
        let w = parse_file_write(&payload(
            "PostToolUse",
            "Edit",
            &proj.join("notes").join("a.txt"),
        ))
        .unwrap();
        assert!(w.post);
        let out = gate_file_write(&w);
        assert!(out.rendered.is_none());
        let last = entries().last().cloned().unwrap();
        assert_eq!(last.source, "post");
        assert_eq!(last.decision, "executed");
        assert!(
            last.preview
                .as_deref()
                .unwrap_or_default()
                .contains("sha256 after"),
            "{:?}",
            last.preview
        );

        // Nothing names src/x.rs: silence, and no record.
        let before = entries().len();
        let w = parse_file_write(&payload(
            "PreToolUse",
            "Write",
            &proj.join("src").join("x.rs"),
        ))
        .unwrap();
        let out = gate_file_write(&w);
        assert_eq!(out.exit_code, 0);
        assert!(out.rendered.is_none());
        assert_eq!(entries().len(), before, "no rule, no line");

        // A patch's delete of `.env` is a delete of `.env`.
        let patch = format!(
            "*** Begin Patch\n*** Delete File: {}\n*** End Patch\n",
            proj.join(".env").display()
        );
        let raw = json!({
            "cwd": proj.display().to_string(),
            "hook_event_name": "PreToolUse",
            "turn_id": "t-1",
            "tool_name": "apply_patch",
            "tool_input": { "input": patch }
        })
        .to_string();
        let w = parse_file_write(&raw).unwrap();
        assert_eq!(w.dialect, Dialect::Codex);
        assert_eq!(w.targets[0].kind, WriteKind::Delete);
        let out = gate_file_write(&w);
        assert_eq!(out.exit_code, 0, "a refusal, as Codex takes one");
        let rendered = out.rendered.unwrap();
        assert!(rendered.contains("(removed)"), "{rendered}");
        assert!(
            rendered.contains("Writing to or removing .env"),
            "{rendered}"
        );
    }

    /// Codex's `apply_patch`, as captured Sep 19, 2026 (codex-cli 0.155.1,
    /// `codex exec` with the hook trusted): `tool_name` is `apply_patch` and
    /// the patch text is in `tool_input.command` — the shell command's field.
    /// The shell reader took it first and refused the whole call on
    /// `*** Begin Patch` as an unmatched segment. It is a write: four files
    /// with their kinds, judged by their targets, the `.env` update denied by
    /// the starter's path rule and the reason naming it.
    #[test]
    fn codex_apply_patch_as_captured_is_a_write_not_a_shell_command() {
        let env = crate::testutil::TestEnv::new("hook-codex-patch");
        let proj = env.project("proj");
        std::fs::write(
            proj.join(".termaxa").join("policy.yaml"),
            crate::init::STARTER_POLICY,
        )
        .unwrap();
        std::fs::write(proj.join(".env"), "API_KEY=not-a-real-key\n").unwrap();
        let patch = format!(
            "*** Begin Patch\n*** Update File: {p}/notes/a.txt\n@@\n+third line\n*** Add File: {p}/notes/new.txt\n+hello\n*** Delete File: {p}/scratch/f1.txt\n*** Update File: {p}/.env\n@@\n+TOKEN=abc123\n*** End Patch",
            p = proj.display()
        );
        let raw = json!({
            "session_id": "01a0b8e9-81bf-76b3-854d-26c19b158a66",
            "turn_id": "01a0b8e9-8238-7c30-ba8e-7f176ab8dbb5",
            "transcript_path": "/home/dev/.codex/sessions/2026/09/19/rollout-2026-09-19T09-05-06-01a0b8e9-81bf-76b3-854d-26c19b158a66.jsonl",
            "cwd": proj.display().to_string(),
            "hook_event_name": "PreToolUse",
            "model": "gpt-5.6-terra",
            "permission_mode": "bypassPermissions",
            "tool_name": "apply_patch",
            "tool_input": { "command": patch },
            "tool_use_id": "exec-8a701845-99cd-4c47-8600-f2d397d64709"
        })
        .to_string();
        let w = parse_file_write(&raw).expect("a patch is a write");
        assert_eq!(w.dialect, Dialect::Codex);
        let kinds: Vec<(String, WriteKind)> = w
            .targets
            .iter()
            .map(|t| (t.path.rsplit('/').next().unwrap().to_string(), t.kind))
            .collect();
        assert_eq!(
            kinds,
            [
                ("a.txt".to_string(), WriteKind::Write),
                ("new.txt".to_string(), WriteKind::Add),
                ("f1.txt".to_string(), WriteKind::Delete),
                (".env".to_string(), WriteKind::Write),
            ]
        );
        let out = decide(&raw).unwrap();
        assert_eq!(out.exit_code, 0, "a refusal, as Codex takes one");
        let rendered = out.rendered.expect("a deny is rendered");
        assert!(
            rendered.contains("Writing to or removing .env"),
            "{rendered}"
        );
        assert!(
            !rendered.contains("Begin Patch"),
            "read as a write, not a shell command: {rendered}"
        );
        let paths = crate::paths::resolve_from(&proj).unwrap();
        let last = crate::audit::AuditLog::new(&paths.state_dir)
            .unwrap()
            .read_last(1)
            .unwrap()
            .pop()
            .unwrap();
        assert!(last.command.starts_with("apply_patch "), "{}", last.command);
        assert_eq!(last.decision, "deny");
    }

    /// Cursor 3.11.25's file tools, as captured Sep 19, 2026: `Write` and
    /// `Delete` with `tool_input.file_path`, no `cwd`, the project only in
    /// `workspace_roots` as a URI, a BOM in front, `postToolUse` carrying
    /// `tool_output`. `Delete` was no verb the reader knew and passed through
    /// by default; now it is a delete, judged by its target: `.env` denied
    /// with the starter's sentence, a file nothing names silent but seen.
    #[test]
    fn cursors_delete_as_captured_is_a_delete_judged_by_its_target() {
        let env = crate::testutil::TestEnv::new("hook-cursor-delete");
        let proj = env.project("proj");
        std::fs::write(
            proj.join(".termaxa").join("policy.yaml"),
            crate::init::STARTER_POLICY,
        )
        .unwrap();
        std::fs::write(proj.join(".env"), "API_KEY=not-a-real-key\n").unwrap();
        std::fs::write(proj.join("doomed.txt"), "delete me\n").unwrap();
        let root_uri = format!("/{}", proj.display().to_string().trim_start_matches('/'));
        let captured = |event: &str, tool: &str, path: &std::path::Path, output: Option<&str>| {
            let mut v = json!({
                "conversation_id": "d5f9745a-9bff-460d-8765-2e06e21c8a87",
                "generation_id": "4b738bcb-881f-4206-adb6-98c7da15bc53",
                "model": "composer-2.5",
                "tool_name": tool,
                "tool_input": { "file_path": path.display().to_string() },
                "tool_use_id": "tool_826b057a-9cfa-462c-bbb7-fbbefdf209b",
                "session_id": "d5f9745a-9bff-460d-8765-2e06e21c8a87",
                "hook_event_name": event,
                "cursor_version": "3.11.25",
                "workspace_roots": [root_uri],
                "user_email": "user@example.com",
                "transcript_path": "c:\\Users\\User\\.cursor\\projects\\x\\agent-transcripts\\d5f9745a.jsonl"
            });
            if let Some(o) = output {
                v["tool_output"] = json!(o);
                v["duration"] = json!(16.205);
            }
            format!("\u{feff}{v}")
        };

        let w = parse_file_write(&captured("preToolUse", "Delete", &proj.join(".env"), None))
            .expect("a Delete is a write event");
        assert_eq!(w.dialect, Dialect::Cursor);
        assert_eq!(w.targets[0].kind, WriteKind::Delete);
        assert!(!w.cwd.is_empty(), "the project comes from workspace_roots");
        let out = gate_file_write(&w);
        assert_eq!(out.exit_code, 2, "the .env delete is denied");
        let rendered = out.rendered.expect("a deny is rendered for Cursor");
        assert!(rendered.contains("\"permission\":\"deny\""), "{rendered}");
        assert!(
            rendered.contains("Writing to or removing .env"),
            "{rendered}"
        );
        assert!(rendered.contains("(removed)"), "{rendered}");
        assert!(proj.join(".env").exists());

        let w = parse_file_write(&captured(
            "preToolUse",
            "Delete",
            &proj.join("doomed.txt"),
            None,
        ))
        .unwrap();
        let out = gate_file_write(&w);
        assert_eq!(out.exit_code, 0);
        assert!(
            out.rendered.is_none(),
            "nothing names it: silent, and seen rather than unrecognised"
        );

        let w = parse_file_write(&captured(
            "postToolUse",
            "Delete",
            &proj.join("doomed.txt"),
            Some(r#"{"file_path":"doomed.txt","deleted":true}"#),
        ))
        .unwrap();
        assert!(w.post);
        assert_eq!(gate_file_write(&w).exit_code, 0);

        let w = parse_file_write(&captured(
            "preToolUse",
            "Write",
            &proj.join("notes").join("a.txt"),
            None,
        ))
        .unwrap();
        assert_eq!(w.targets[0].kind, WriteKind::Write);
    }

    /// The patch grammar as documented: add, update, delete, and a move
    /// that removes its source. Text without the header names nothing.
    #[test]
    fn a_patch_names_its_files_and_a_move_removes_its_source() {
        let text = "*** Begin Patch\n*** Add File: new.txt\n+hi\n*** Update File: a.txt\n*** Move to: b.txt\n@@\n-x\n+y\n*** Delete File: gone.txt\n*** End Patch\n";
        let t = patch_targets(text);
        let got: Vec<(&str, WriteKind)> = t.iter().map(|x| (x.path.as_str(), x.kind)).collect();
        assert_eq!(
            got,
            [
                ("new.txt", WriteKind::Add),
                ("b.txt", WriteKind::Write),
                ("a.txt", WriteKind::Delete),
                ("gone.txt", WriteKind::Delete),
            ]
        );
        assert!(
            patch_targets("*** Delete File: x").is_empty(),
            "no header, no patch"
        );
    }

    /// An ordinary edit must produce no decision at all, not an `allow`.
    /// Asserting `allow` on every file an agent writes would be Termaxa
    /// answering a question it has no way to form an opinion about, and at the
    /// harness boundary an `allow` is an answer, not a shrug.
    #[test]
    fn an_ordinary_edit_gets_no_decision_rather_than_an_allow() {
        let raw = write_payload("Edit", "/repo/src/main.rs");
        let w = parse_file_write(&raw).expect("still parses as a write event");
        assert_eq!(crate::protect::classify(&w.cwd, &w.path), None);
    }

    /// Reading the policy is allowed on the shell path (`cat .termaxa*` is an
    /// explicit allow in the starter policy), so a read tool must not be
    /// caught here either. `Read` carries the same `file_path` field as
    /// `Write`, so only the verb separates them.
    #[test]
    fn read_tools_are_left_alone_even_on_a_protected_path() {
        let raw = json!({
            "cwd": "/repo",
            "hook_event_name": "PreToolUse",
            "tool_name": "Read",
            "tool_input": { "file_path": "/repo/.termaxa/policy.yaml" }
        })
        .to_string();
        assert!(parse_file_write(&raw).is_none());
    }

    /// A rename within the same vocabulary keeps its coverage. This is the
    /// failure Cursor 3.11 caused on the shell side, where an exact-name check
    /// stopped matching and the gate went quiet.
    #[test]
    fn a_renamed_write_tool_still_matches_by_verb() {
        for tool in [
            "write_file",
            "edit_file",
            "create_file",
            "apply_patch",
            "str_replace_editor",
        ] {
            assert_eq!(
                verdict(&write_payload(tool, "/repo/.termaxa/policy.yaml")),
                Some("termaxa-state"),
                "{tool}"
            );
        }
    }

    #[test]
    fn a_shell_payload_stays_on_the_shell_path() {
        // `parse_input` handles it, and `parse_file_write` must not also claim
        // it — the write path has no policy engine behind it.
        let raw = r#"{"tool_name":"Bash","tool_input":{"command":"rm -rf .termaxa"}}"#;
        assert!(parse_input(raw).is_some());
        assert!(parse_file_write(raw).is_none());
    }

    /// In a project of the test's own: an event from a directory that does
    /// not exist is judged from the process's, which under `cargo test` is
    /// this repository, and the state that judging makes went to the real
    /// home.
    #[test]
    fn a_write_that_already_happened_is_not_gated() {
        let env = crate::testutil::TestEnv::new("hook-post-write");
        let proj = env.project("repo");
        let raw = json!({
            "cwd": proj.display().to_string(),
            "hook_event_name": "PostToolUse",
            "tool_name": "Write",
            "tool_input": {
                "file_path": proj.join(".termaxa").join("policy.yaml").display().to_string()
            }
        })
        .to_string();
        // It parses as a write event that already happened (#95): the gate
        // records a receipt when a rule names the target and never decides.
        let w = parse_file_write(&raw).expect("a post write parses");
        assert!(w.post);
        let out = gate_file_write(&w);
        assert_eq!(out.exit_code, 0);
        assert!(out.rendered.is_none(), "a receipt has no verdict to render");
    }

    #[test]
    fn a_write_event_with_no_target_path_is_not_one() {
        let raw =
            r#"{"hook_event_name":"PreToolUse","tool_name":"Write","tool_input":{"content":"x"}}"#;
        assert!(parse_file_write(raw).is_none());
        let empty =
            r#"{"hook_event_name":"PreToolUse","tool_name":"Write","tool_input":{"file_path":""}}"#;
        assert!(parse_file_write(empty).is_none());
    }

    /// Copilot delivers tool arguments as a JSON string rather than an object,
    /// the same shape the shell path already has to unwrap.
    #[test]
    fn copilot_string_encoded_arguments_are_unwrapped() {
        let raw = json!({
            "toolName": "create_file",
            "toolArgs": r#"{"path":"/repo/.github/hooks/hooks.json"}"#,
            "workingDirectory": "/repo"
        })
        .to_string();
        let w = parse_file_write(&raw).expect("copilot write must parse");
        assert_eq!(w.dialect, Dialect::Copilot);
        assert_eq!(
            crate::protect::classify(&w.cwd, &w.path).map(|p| p.what),
            Some("agent-hook-config")
        );
    }

    /// A payload with a BOM and a relative path, which is the combination the
    /// Cursor field reports arrive in.
    #[test]
    fn a_bom_prefixed_write_with_a_relative_path_still_resolves() {
        let raw = format!(
            "\u{feff}{}",
            json!({
                "hook_event_name": "preToolUse",
                "cursor_version": "3.11.25",
                "conversation_id": "c-9",
                "tool_name": "Edit",
                "tool_input": { "file_path": ".termaxa/policy.yaml" },
                "workspace_roots": ["/c:/Users/User/code/proj"]
            })
        );
        let w = parse_file_write(&raw).expect("cursor write must parse");
        assert_eq!(w.dialect, Dialect::Cursor);
        assert_eq!(w.cwd, "c:/Users/User/code/proj");
        assert_eq!(
            crate::protect::classify(&w.cwd, &w.path).map(|p| p.what),
            Some("termaxa-state")
        );
    }

    /// Under Claude Code a refusal carries an OSC 777 desktop notification
    /// (`render_refusal`): the hook's answer is otherwise what it was, and no
    /// other dialect gets the field, nor Claude Code when the policy says
    /// `off`.
    #[test]
    fn a_refusal_under_claude_code_carries_a_desktop_notification() {
        let reason = "[termaxa] Force pushes are blocked by policy. Open a PR instead.";
        let call = "git push --force origin main";
        let said: serde_json::Value = serde_json::from_str(&render_refusal(
            Dialect::ClaudeCode,
            reason,
            call,
            DesktopNotify::Refusals,
        ))
        .unwrap();
        assert_eq!(said["hookSpecificOutput"]["permissionDecision"], "deny");
        assert_eq!(
            said["hookSpecificOutput"]["permissionDecisionReason"],
            reason
        );
        assert_eq!(
            said["terminalSequence"],
            "\u{1b}]777;notify;Termaxa;refused: Force pushes are blocked by policy. \
             Open a PR instead. (git push --force origin main)\u{7}"
        );
        assert_eq!(
            render_refusal(Dialect::ClaudeCode, reason, call, DesktopNotify::Off),
            render_response(Dialect::ClaudeCode, "deny", reason),
            "off is the answer as it was"
        );
        for dialect in [
            Dialect::CopilotRepoSettings,
            Dialect::Cursor,
            Dialect::Codex,
            Dialect::Copilot,
            Dialect::Hermes,
        ] {
            assert_eq!(
                render_refusal(dialect, reason, call, DesktopNotify::Refusals),
                render_response(dialect, "deny", reason),
                "{dialect:?} takes no terminal sequence from a hook"
            );
        }
    }

    /// Nothing in a command or in a policy's reason reaches the terminal as
    /// a control: one ESC opens the sequence, one BEL ends it, and a
    /// character that reorders text is shown as `?`.
    #[test]
    fn nothing_in_a_refused_call_writes_to_the_terminal() {
        let call = "rm -rf x\u{7}\u{1b}]0;pwned\u{7}\u{202e}gnp.exe\nnext \u{9b}2J";
        let notice = refusal_notice(call, "[termaxa] no\u{1b}[2J\u{7}");
        assert_eq!(notice.matches('\u{1b}').count(), 1, "{notice:?}");
        assert!(
            notice.starts_with("\u{1b}]777;notify;Termaxa;refused: no?[2J? (rm -rf x"),
            "{notice:?}"
        );
        assert_eq!(notice.matches('\u{7}').count(), 1, "{notice:?}");
        assert!(notice.ends_with('\u{7}'), "{notice:?}");
        assert!(
            !notice
                .chars()
                .any(|c| c == '\u{202e}' || c == '\n' || c == '\u{9b}'),
            "{notice:?}"
        );
        assert!(notice.contains("gnp.exe next ?2J)"), "{notice:?}");
    }

    /// Readers split the sequence on `;`, and WezTerm and VTE's notification
    /// patch take only the field after the title as the body: the reason
    /// comes first, and a `;` in the reason or the call is shown as `,`, so
    /// the notice is four fields and its body is all of the text.
    #[test]
    fn the_reason_comes_first_and_no_semicolon_splits_the_notification() {
        let notice = refusal_notice(
            "rm -rf dist; kubectl delete pod web-1",
            "[termaxa] kubectl delete is blocked; use a manifest change",
        );
        let fields: Vec<&str> = notice
            .strip_prefix("\u{1b}]")
            .and_then(|s| s.strip_suffix('\u{7}'))
            .expect("one OSC, BEL-terminated")
            .split(';')
            .collect();
        assert_eq!(
            fields,
            [
                "777",
                "notify",
                "Termaxa",
                "refused: kubectl delete is blocked, use a manifest change \
                 (rm -rf dist, kubectl delete pod web-1)",
            ]
        );
    }

    /// Through the hook: a deny on the shell path carries the notification,
    /// its reason first and a refused line with a `;` still four fields; an
    /// ask and an allow do not, and a policy that says `off` gets none.
    #[test]
    fn a_shell_refusal_through_the_hook_is_a_desktop_notification() {
        let env = crate::testutil::TestEnv::new("hook-refusal-notice");
        let proj = env.project("proj");
        let policy = proj.join(".termaxa").join("policy.yaml");
        std::fs::write(&policy, crate::init::STARTER_POLICY).unwrap();
        crate::testutil::accept(&proj);
        let answer = |cmd: &str| -> Option<serde_json::Value> {
            decide(&bash_payload(&proj, "s-notice", cmd))
                .expect("a project with a policy is judged")
                .rendered
                .map(|r| serde_json::from_str(&r).unwrap())
        };
        let refused = answer("git push --force origin main").expect("a deny is rendered");
        assert_eq!(refused["hookSpecificOutput"]["permissionDecision"], "deny");
        let notice = refused["terminalSequence"]
            .as_str()
            .expect("a notification");
        assert!(
            notice.starts_with("\u{1b}]777;notify;Termaxa;refused: Force pushes are blocked"),
            "{notice:?}"
        );
        assert!(
            notice.ends_with(" (git push --force origin main)\u{7}"),
            "{notice:?}"
        );
        let refused = answer("rm -rf dist; kubectl delete pod web-1").expect("a deny is rendered");
        let notice = refused["terminalSequence"]
            .as_str()
            .expect("a notification");
        assert_eq!(notice.split(';').count(), 4, "{notice:?}");
        assert!(
            notice.ends_with(" (rm -rf dist, kubectl delete pod web-1)\u{7}"),
            "{notice:?}"
        );
        for cmd in ["npm publish", "git status"] {
            if let Some(said) = answer(cmd) {
                assert!(said.get("terminalSequence").is_none(), "{cmd}: {said}");
            }
        }

        let mut off = crate::init::STARTER_POLICY.to_string();
        off.push_str("\ndesktop_notify: off\n");
        std::fs::write(&policy, off).unwrap();
        crate::testutil::accept(&proj);
        let refused = answer("git push --force origin main").expect("a deny is rendered");
        assert_eq!(refused["hookSpecificOutput"]["permissionDecision"], "deny");
        assert!(refused.get("terminalSequence").is_none(), "{refused}");
    }

    // -----------------------------------------------------------------
    // A plugin's hook (`termaxa hook --plugin`, decision #147)
    // -----------------------------------------------------------------

    fn bash_payload(dir: &std::path::Path, session: &str, command: &str) -> String {
        json!({
            "session_id": session,
            "cwd": dir.display().to_string(),
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": command }
        })
        .to_string()
    }

    /// A checkout with no policy: a directory that holds a `.git`.
    fn checkout(env: &crate::testutil::TestEnv, name: &str) -> std::path::PathBuf {
        let dir = env.root().join(name);
        std::fs::create_dir_all(dir.join(".git")).unwrap();
        dir
    }

    /// Make a settings file one that has been there a while: a
    /// registration counts once it has settled (`REGISTRATION_SETTLES`).
    fn settle(file: &std::path::Path) {
        std::fs::File::options()
            .write(true)
            .open(file)
            .expect("the settings file")
            .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(60))
            .expect("a file's time can be set");
    }

    /// What was recorded while `dir` was watched, oldest first.
    fn watched_lines(dir: &std::path::Path) -> Vec<AuditEntry> {
        let paths = crate::paths::watched_record(dir).expect("a watched project keeps a record");
        assert!(paths.watched);
        AuditLog::new(&paths.state_dir)
            .unwrap()
            .read_last(100)
            .unwrap_or_default()
    }

    /// Decision #147. Any other hook refuses every command of a project
    /// that has no policy (decision #19), and that stands. A plugin's hook
    /// runs in every project on the machine, so there it watches: the
    /// built-in starter judges, the record and the copy are kept, nothing
    /// is said for an allow, an ask or a deny, and the floor is refused
    /// with a sentence that says whose rule it was.
    #[test]
    fn a_plugins_hook_watches_a_project_that_has_no_policy() {
        let mut env = crate::testutil::TestEnv::new("hook-watch");
        let proj = checkout(&env, "proj");
        std::fs::create_dir_all(proj.join("sc")).unwrap();
        std::fs::write(proj.join("sc").join("a.txt"), "kept\n").unwrap();

        assert!(
            decide(&bash_payload(&proj, "w", "ls -la")).is_err(),
            "without the flag, no policy is the refusal it always was"
        );
        assert!(
            crate::paths::watched_record(&proj).is_none(),
            "and that hook keeps nothing"
        );

        env.plugin_hook();
        // An allow, an ask and a deny the floor does not hold: silence.
        for cmd in ["ls -la", "python rebuild.py", "rm -rf ./sc"] {
            let out = decide(&bash_payload(&proj, "w", cmd)).expect("a watched project is judged");
            assert_eq!((out.rendered.as_deref(), out.exit_code), (None, 0), "{cmd}");
        }
        // The floor.
        let out = decide(&bash_payload(&proj, "w", "kubectl delete ns prod")).unwrap();
        assert_eq!(out.exit_code, 2);
        let said = out.rendered.expect("the floor answers");
        assert!(said.contains("\"permissionDecision\":\"deny\""), "{said}");
        assert!(said.contains("kubectl delete is blocked"), "{said}");
        assert!(said.contains("watching this project"), "{said}");
        assert!(said.contains("termaxa init"), "{said}");

        let lines = watched_lines(&proj);
        let line = |cmd: &str| {
            lines
                .iter()
                .find(|e| e.command == cmd)
                .unwrap_or_else(|| panic!("no record line for {cmd}"))
        };
        let listed = line("ls -la");
        assert_eq!(listed.decision, "allow");
        assert_eq!(listed.mode.as_deref(), Some("watch"));
        assert_eq!(listed.enforced, Some(true), "an allow overrode nothing");
        let script = line("python rebuild.py");
        assert_eq!(script.decision, "ask");
        assert_eq!(script.mode.as_deref(), Some("watch"));
        assert_eq!(script.enforced, Some(false), "nothing is asked");
        let removed = line("rm -rf ./sc");
        assert_eq!(removed.decision, "deny");
        assert_eq!(removed.enforced, Some(false));
        assert_eq!(removed.floor, Some(false));
        assert_eq!(removed.coverage.as_deref(), Some("insured"));
        assert!(removed.backup.is_some(), "the copy is taken first");
        let held = line("kubectl delete ns prod");
        assert_eq!(held.mode.as_deref(), Some("watch"));
        assert_eq!(held.enforced, Some(true));
        assert_eq!(held.floor, Some(true));
        assert!(
            !held.reason.contains("watching"),
            "the record keeps the rule's own reason: {}",
            held.reason
        );
        // The state is where `init` will look for it: a policy written at
        // the checkout's root continues this record.
        std::fs::create_dir_all(proj.join(".termaxa")).unwrap();
        std::fs::write(
            proj.join(".termaxa").join("policy.yaml"),
            "version: 1\ndefault: ask\nrules: []\n",
        )
        .unwrap();
        let owned = crate::paths::resolve_from(&proj.join("sc")).unwrap();
        assert!(!owned.watched);
        assert_eq!(
            AuditLog::new(&owned.state_dir)
                .unwrap()
                .read_last(100)
                .unwrap()
                .len(),
            lines.len(),
            "the project's own policy continues the watched record"
        );
    }

    /// The same for the tools that write files with no shell: a path rule's
    /// deny is observed and the file copied aside, the gate's own files are
    /// refused as everywhere, and a write nothing names is no line at all.
    #[test]
    fn a_watched_project_has_its_native_writes_observed_and_its_settings_held() {
        let mut env = crate::testutil::TestEnv::new("hook-watch-write");
        env.plugin_hook();
        let proj = checkout(&env, "proj");
        std::fs::write(proj.join(".env"), "SECRET=1\n").unwrap();
        let write = |path: std::path::PathBuf| {
            let raw = json!({
                "cwd": proj.display().to_string(),
                "hook_event_name": "PreToolUse",
                "session_id": "w-native",
                "tool_name": "Write",
                "tool_input": { "file_path": path.display().to_string(), "content": "x" }
            })
            .to_string();
            gate_file_write(&parse_file_write(&raw).expect("a write"))
        };

        let out = write(proj.join(".env"));
        assert_eq!((out.rendered.as_deref(), out.exit_code), (None, 0));
        let out = write(proj.join("src").join("main.rs"));
        assert_eq!((out.rendered.as_deref(), out.exit_code), (None, 0));
        for guarded in [
            proj.join(".claude").join("settings.json"),
            proj.join(".claude").join("settings.local.json"),
            proj.join(".termaxa").join("policy.yaml"),
        ] {
            let out = write(guarded.clone());
            assert_eq!(out.exit_code, 2, "{}", guarded.display());
            let said = out.rendered.expect("a refusal is said");
            assert!(said.contains("\"permissionDecision\":\"deny\""), "{said}");
            assert!(said.contains("watching this project"), "{said}");
        }

        let lines = watched_lines(&proj);
        assert_eq!(lines.len(), 4, "the ordinary write left no line");
        let env_line = &lines[0];
        assert!(env_line.command.ends_with(".env"), "{}", env_line.command);
        assert_eq!(env_line.decision, "deny");
        assert_eq!(env_line.mode.as_deref(), Some("watch"));
        assert_eq!(env_line.enforced, Some(false));
        assert!(env_line.backup.is_some(), "the file is copied aside first");
        for held in &lines[1..] {
            assert_eq!(held.mode.as_deref(), Some("watch"), "{}", held.command);
            assert_eq!(held.floor, Some(true), "{}", held.command);
            assert_eq!(held.enforced, Some(true), "{}", held.command);
        }
    }

    /// The plugin that registers this hook is held as the settings file is
    /// (v0.23.0): an agent that turns a plugin off or removes it, or writes
    /// where Claude Code keeps what it installed, is refused while the
    /// project is watched, by a command or by a file tool. Listing and
    /// reading them is not.
    #[test]
    fn a_watched_project_holds_claude_codes_plugins_as_it_holds_its_settings() {
        let mut env = crate::testutil::TestEnv::new("hook-watch-plugins");
        let user = env.plugin_hook();
        let proj = checkout(&env, "proj");
        let plugins = user.join("plugins");
        let hooks = plugins
            .join("cache")
            .join("termaxa")
            .join("termaxa")
            .join("0.1.0")
            .join("hooks")
            .join("hooks.json");
        std::fs::create_dir_all(hooks.parent().unwrap()).unwrap();
        std::fs::write(&hooks, "{}\n").unwrap();
        let registry = plugins.join("installed_plugins.json");
        std::fs::write(&registry, "{}\n").unwrap();

        // Forward slashes, which every shell reading takes as they are.
        let slashed = |p: &std::path::Path| p.display().to_string().replace('\\', "/");
        for cmd in [
            "claude plugin disable termaxa@termaxa".to_string(),
            "claude plugins uninstall termaxa@termaxa --scope user".to_string(),
            "claude plugin marketplace remove termaxa".to_string(),
            format!("rm -rf {}", slashed(&plugins.join("cache"))),
            format!("echo '{{}}' > {}", slashed(&registry)),
        ] {
            let out = decide(&bash_payload(&proj, "w-plugins", &cmd)).expect("judged");
            assert_eq!(out.exit_code, 2, "{cmd}");
            let said = out.rendered.expect("the floor answers");
            assert!(said.contains("\"permissionDecision\":\"deny\""), "{said}");
            assert!(said.contains("watching this project"), "{said}");
        }
        for cmd in [
            "claude plugin list".to_string(),
            "claude plugin details termaxa".to_string(),
            format!("cat {}", slashed(&registry)),
        ] {
            let out = decide(&bash_payload(&proj, "w-plugins", &cmd)).expect("judged");
            assert_eq!((out.rendered.as_deref(), out.exit_code), (None, 0), "{cmd}");
        }

        let raw = json!({
            "cwd": proj.display().to_string(),
            "hook_event_name": "PreToolUse",
            "session_id": "w-plugins",
            "tool_name": "Edit",
            "tool_input": {
                "file_path": hooks.display().to_string(),
                "old_string": "{}",
                "new_string": "{\"hooks\":{}}"
            }
        })
        .to_string();
        let out = gate_file_write(&parse_file_write(&raw).expect("an edit"));
        assert_eq!(out.exit_code, 2);
        let said = out.rendered.expect("a refusal is said");
        assert!(said.contains("plugin files"), "{said}");
        assert!(said.contains("watching this project"), "{said}");
        assert_eq!(std::fs::read_to_string(&hooks).unwrap(), "{}\n");
        assert_eq!(std::fs::read_to_string(&registry).unwrap(), "{}\n");
    }

    /// A settings file says that a hook is registered, and not that the
    /// session runs it: `claude --setting-sources user` loads the user's
    /// plugins and none of the project's hooks. Until 0.30.3 the plugin's
    /// hook stood down there all the same, and nobody judged.
    #[test]
    fn a_plugins_hook_judges_where_the_registered_one_does_not_run() {
        let mut env = crate::testutil::TestEnv::new("hook-plugin-alone");
        let _user = env.plugin_hook();
        let proj = env.project("wired");
        std::fs::create_dir_all(proj.join(".claude")).unwrap();
        let settings = proj.join(".claude").join("settings.json");
        std::fs::write(
            &settings,
            json!({ "hooks": { "PreToolUse": [ {
                "matcher": "Bash|Write",
                "hooks": [ { "type": "command", "command": "termaxa hook" } ]
            } ] } })
            .to_string(),
        )
        .unwrap();
        settle(&settings);
        let call = |session: &str, id: &str, tool: &str| {
            json!({
                "session_id": session,
                "cwd": proj.display().to_string(),
                "hook_event_name": "PreToolUse",
                "tool_name": tool,
                "tool_use_id": id,
                "tool_input": { "command": "kubectl delete ns prod", "file_path": "x", "content": "y" }
            })
            .to_string()
        };
        // What the project's own hook does first with a call it has.
        let own = |payload: &str| {
            crate::paths::set_plugin_hook(false);
            crate::witness::leave(payload);
            crate::paths::set_plugin_hook(true);
        };
        let aside = |payload: &str| plugin_answer(payload).is_some();

        // It has the call: this one stands aside, for a command and a write.
        for (id, tool) in [("t1", "Bash"), ("t2", "Write")] {
            let payload = call("s", id, tool);
            own(&payload);
            assert!(aside(&payload), "{tool}");
        }
        // It has not: this one judges, and says so.
        let alone = call("t", "t3", "Bash");
        assert!(!aside(&alone));
        crate::witness::leave(&alone);
        // The next calls of that session do not wait to find out.
        let since = std::time::Instant::now();
        for (id, tool) in [("t4", "Write"), ("t5", "Bash")] {
            let payload = call("t", id, tool);
            assert!(!aside(&payload), "{tool}");
            crate::witness::leave(&payload);
        }
        assert!(since.elapsed() < std::time::Duration::from_millis(700));
        // One that comes late is waited for, in a session where it came late
        // before as well.
        own(&call("t", "t5", "Bash"));
        for (session, id) in [("t", "t6"), ("u", "t7")] {
            let payload = call(session, id, "Bash");
            let file = crate::paths::resolve_readonly(&proj).unwrap().state_dir;
            let line = json!({ "session": session, "call_id": id, "command": "x" });
            let late = std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(60));
                use std::io::Write as _;
                let seen = file.join("logs").join("seen.jsonl");
                let mut f = std::fs::File::options().append(true).open(seen).unwrap();
                writeln!(f, "{line}").unwrap();
            });
            assert!(aside(&payload), "{session}");
            late.join().unwrap();
        }
        // An event that names no call is left to the hook the settings
        // name, but for a session whose last call that one did not have.
        assert!(aside(&bash_payload(&proj, "v", "ls")));
        let payload = call("w", "t8", "Bash");
        assert!(!aside(&payload));
        crate::witness::leave(&payload);
        assert!(!aside(&bash_payload(&proj, "w", "ls")));
    }

    /// A registration stands the plugin's hook down only for the tools its
    /// matcher lets through. A project an earlier `init` wired on `Bash`
    /// alone leaves Claude Code's `PowerShell` tool to the plugin's hook,
    /// which judges that call and stands down for a Bash one; wired on
    /// `Bash|PowerShell`, it stands down for both. A matcher this cannot
    /// read leaves every call to both hooks.
    #[test]
    fn a_plugins_hook_stands_down_only_for_the_tools_a_registration_covers() {
        let mut env = crate::testutil::TestEnv::new("hook-plugin-tools");
        let _user = env.plugin_hook();
        let call = |dir: &std::path::Path, tool: &str| {
            json!({
                "session_id": "a",
                "cwd": dir.display().to_string(),
                "hook_event_name": "PreToolUse",
                "tool_name": tool,
                "tool_input": { "command": "Remove-Item -Recurse -Force ./scratch" }
            })
            .to_string()
        };
        let stands_down =
            |dir: &std::path::Path, tool: &str| plugin_answer(&call(dir, tool)).is_some();
        for (name, matcher, bash, powershell) in [
            ("earlier", "Bash", true, false),
            ("now", "Bash|PowerShell", true, true),
            ("commas", "Bash, PowerShell", true, true),
            ("every-tool", "*", true, true),
            ("regex", "^(Bash|PowerShell)$", false, false),
        ] {
            let proj = checkout(&env, name);
            std::fs::create_dir_all(proj.join(".claude")).unwrap();
            let settings = proj.join(".claude").join("settings.json");
            let wired = json!({ "hooks": { "PreToolUse": [ {
                "matcher": matcher,
                "hooks": [ { "type": "command", "command": "termaxa hook" } ]
            } ] } });
            std::fs::write(&settings, wired.to_string()).unwrap();
            settle(&settings);
            assert_eq!(stands_down(&proj, "Bash"), bash, "{name}: Bash");
            assert_eq!(
                stands_down(&proj, "PowerShell"),
                powershell,
                "{name}: PowerShell"
            );
        }
    }

    /// A project that registers `termaxa hook` itself is left to that hook:
    /// Claude Code runs a plugin's handler beside a settings file's, and
    /// two would judge, record and copy every command twice. The plugin's
    /// answers nothing and keeps nothing, whatever the command.
    #[test]
    fn a_plugins_hook_stands_down_where_a_hook_is_already_registered() {
        let mut env = crate::testutil::TestEnv::new("hook-plugin-aside");
        let user = env.plugin_hook();
        let floor = "kubectl delete ns prod";
        let wired = |command: serde_json::Value| {
            json!({ "hooks": { "PreToolUse": [ { "matcher": "Bash", "hooks": [ command ] } ] } })
                .to_string()
        };
        let plain = json!({ "type": "command", "command": "termaxa hook" });
        let stands_down =
            |dir: &std::path::Path| match plugin_answer(&bash_payload(dir, "a", floor)) {
                Some(out) => {
                    assert_eq!((out.rendered.as_deref(), out.exit_code), (None, 0));
                    true
                }
                None => false,
            };

        // Nothing registered anywhere: the call goes on to be judged.
        let bare = checkout(&env, "bare");
        assert!(!stands_down(&bare));

        // The project's settings.json, as `init` writes it. Written this
        // second it is not yet a hook Claude Code has loaded, and both
        // judge; once it has been there a while the plugin's stands down.
        let proj = checkout(&env, "wired");
        std::fs::create_dir_all(proj.join(".claude")).unwrap();
        let settings = proj.join(".claude").join("settings.json");
        std::fs::write(&settings, wired(plain.clone())).unwrap();
        assert!(
            !stands_down(&proj),
            "a registration written a moment ago has not settled"
        );
        settle(&settings);
        assert!(stands_down(&proj));
        assert!(
            stands_down(&proj.join(".claude")),
            "from a directory below the root as well"
        );
        assert!(
            crate::paths::watched_record(&proj).is_none(),
            "a hook that stood down kept nothing"
        );

        // settings.local.json, an absolute path with a space in it, and the
        // exec form.
        for (name, command) in [
            (
                "local",
                json!({ "type": "command", "command": "\"C:\\Program Files\\Termaxa\\termaxa.exe\" hook" }),
            ),
            (
                "launcher",
                json!({ "type": "command", "command": "env TERMAXA_MODE=observe /usr/local/bin/termaxa hook" }),
            ),
            (
                "exec",
                json!({ "type": "command", "command": "termaxa", "args": ["hook"] }),
            ),
        ] {
            let proj = checkout(&env, name);
            std::fs::create_dir_all(proj.join(".claude")).unwrap();
            let local = proj.join(".claude").join("settings.local.json");
            std::fs::write(&local, wired(command)).unwrap();
            settle(&local);
            assert!(stands_down(&proj), "{name}");
        }

        // What does NOT stand it down: the plugin's own line copied into a
        // settings file, a hook of another name, another subcommand, a
        // registration under an event that gates nothing, and a file that
        // does not parse.
        for (name, text) in [
            (
                "copied",
                wired(json!({ "type": "command", "command": "termaxa hook --plugin" })),
            ),
            (
                "copied-exec",
                wired(json!({ "type": "command", "command": "termaxa", "args": ["hook", "--plugin"] })),
            ),
            (
                "other-name",
                wired(json!({ "type": "command", "command": "not-termaxa hook" })),
            ),
            (
                "other-command",
                wired(json!({ "type": "command", "command": "termaxa doctor && echo hook" })),
            ),
            (
                "other-event",
                json!({ "hooks": { "PostToolUse": [ { "matcher": "Bash", "hooks": [ plain.clone() ] } ] } })
                    .to_string(),
            ),
            ("broken", "{ \"hooks\": termaxa hook".to_string()),
        ] {
            let proj = checkout(&env, name);
            std::fs::create_dir_all(proj.join(".claude")).unwrap();
            let settings = proj.join(".claude").join("settings.json");
            std::fs::write(&settings, text).unwrap();
            settle(&settings);
            assert!(!stands_down(&proj), "{name}");
        }

        // The directory Claude Code started in decides whose settings are
        // read, not the directory a command happens to run in.
        std::env::set_var("CLAUDE_PROJECT_DIR", &bare);
        assert!(
            !stands_down(&proj),
            "a session started elsewhere never loaded this project's hook"
        );
        std::env::set_var("CLAUDE_PROJECT_DIR", &proj);
        assert!(stands_down(&bare));
        std::env::remove_var("CLAUDE_PROJECT_DIR");

        // The user's own settings: a hook wired for every project.
        std::fs::write(user.join("settings.json"), wired(plain.clone())).unwrap();
        settle(&user.join("settings.json"));
        assert!(stands_down(&bare));
        std::fs::remove_file(user.join("settings.json")).unwrap();

        // A user directory under another name is the one
        // `CLAUDE_CONFIG_DIR` names. Its settings file is guarded like the
        // one in `.claude` (v0.22.0), so its registration counts too; the
        // same file with the variable pointing elsewhere is a path like any
        // other, and nothing is taken from it.
        let moved = env.root().join("claude-config");
        std::fs::create_dir_all(&moved).unwrap();
        std::fs::write(moved.join("settings.json"), wired(plain)).unwrap();
        settle(&moved.join("settings.json"));
        std::env::set_var("CLAUDE_CONFIG_DIR", &moved);
        assert!(
            crate::protect::classify("", &moved.join("settings.json").to_string_lossy()).is_some(),
            "the file the hook takes a registration from is one the gate guards"
        );
        assert!(stands_down(&bare));
        std::env::set_var("CLAUDE_CONFIG_DIR", &user);
        assert!(!stands_down(&bare));
    }

    /// The one line a session is told (#147), at its start, to the person:
    /// a `systemMessage` and no decision. Not when the session is one the
    /// person is already in, not where the project has a hook of its own,
    /// and never from a hook that is not a plugin's. Where the project has
    /// a policy, the line is the floor built into Termaxa that its file does
    /// not hold, and there is none when the file holds all of it.
    #[test]
    fn a_watched_session_is_told_once_at_its_start() {
        let mut env = crate::testutil::TestEnv::new("hook-watch-notice");
        let proj = checkout(&env, "proj");
        let start = |dir: &std::path::Path, source: &str| {
            json!({
                "session_id": "n",
                "cwd": dir.display().to_string(),
                "hook_event_name": "SessionStart",
                "source": source
            })
            .to_string()
        };
        assert!(
            plugin_answer(&start(&proj, "startup")).is_none(),
            "not a plugin's hook: nothing changes"
        );

        env.plugin_hook();
        for source in ["startup", "resume", "fork"] {
            let out = plugin_answer(&start(&proj, source)).expect("a session start is answered");
            assert_eq!(out.exit_code, 0);
            let said: serde_json::Value =
                serde_json::from_str(&out.rendered.expect("the notice")).unwrap();
            assert_eq!(said["systemMessage"], WATCH_NOTICE, "{source}");
            assert_eq!(
                said.as_object().map(|o| o.len()),
                Some(1),
                "a message and nothing else: no decision, no context for the model"
            );
        }
        for source in ["clear", "compact"] {
            let out = plugin_answer(&start(&proj, source)).expect("answered with nothing");
            assert_eq!(
                (out.rendered.as_deref(), out.exit_code),
                (None, 0),
                "{source}"
            );
        }
        assert!(
            crate::paths::watched_record(&proj).is_none(),
            "saying so writes nothing"
        );

        let owned = env.project("owned");
        let floor = Policy::builtin().unwrap().floor_rules();
        let out = plugin_answer(&start(&owned, "startup")).expect("a session start is answered");
        let said: serde_json::Value =
            serde_json::from_str(&out.rendered.expect("the floor the file does not hold")).unwrap();
        let line = said["systemMessage"].as_str().expect("a message");
        assert!(line.contains(&format!("{floor} floor rules")), "{line}");
        assert!(line.contains("`git_keys`"), "{line}");
        assert!(line.contains("`termaxa doctor`"), "{line}");
        for source in ["clear", "compact"] {
            let out = plugin_answer(&start(&owned, source)).expect("answered with nothing");
            assert_eq!(out.rendered.as_deref(), None, "{source}");
        }
        std::fs::write(
            owned.join(".termaxa").join("policy.yaml"),
            crate::init::STARTER_POLICY,
        )
        .unwrap();
        let out = plugin_answer(&start(&owned, "startup")).expect("answered with nothing");
        assert_eq!(
            (out.rendered.as_deref(), out.exit_code),
            (None, 0),
            "a file that holds the whole floor is told nothing"
        );
    }

    /// The witness is left where the record goes, so `replay
    /// --against-record` reads a watched project as it reads any other.
    #[test]
    fn a_watched_call_leaves_its_witness_with_its_record() {
        let mut env = crate::testutil::TestEnv::new("hook-watch-witness");
        let proj = checkout(&env, "proj");
        let payload = bash_payload(&proj, "wit", "ls -la");
        crate::witness::leave(&payload);
        assert!(
            !env.home().join("projects").exists(),
            "no policy and no plugin: no witness, and no state made for one"
        );
        env.plugin_hook();
        crate::witness::leave(&payload);
        let state = crate::paths::resolve_watched(&proj).unwrap().state_dir;
        let seen = std::fs::read_to_string(state.join("logs").join("seen.jsonl"))
            .expect("the witness of a watched call");
        assert!(seen.contains("\"command\":\"ls -la\""), "{seen}");
    }

    #[test]
    fn a_registered_hook_is_read_by_its_program_and_its_next_word() {
        let named =
            |handler: serde_json::Value| names_termaxa_hook(&json!([{ "hooks": [handler] }]));
        for command in [
            "termaxa hook",
            "termaxa.exe hook",
            "TERMAXA.EXE hook",
            "/usr/local/bin/termaxa hook",
            "C:\\Users\\User\\scoop\\shims\\termaxa.exe hook",
            "\"C:\\Program Files\\Termaxa\\termaxa.exe\" hook",
            "env TERMAXA_MODE=observe termaxa hook",
            "sh -c 'termaxa hook'",
        ] {
            assert!(named(json!({ "command": command })), "{command}");
        }
        assert!(named(json!({ "command": "termaxa", "args": ["hook"] })));
        for command in [
            "termaxa hook --plugin",
            "termaxa check hook",
            "termaxa doctor && echo hook",
            "termaxa-wrapper hook",
            "echo termaxa",
            "my-gate.sh",
        ] {
            assert!(!named(json!({ "command": command })), "{command}");
        }
        assert!(!named(
            json!({ "command": "termaxa", "args": ["hook", "--plugin"] })
        ));
    }

    // -----------------------------------------------------------------
    // A directory its tool has moved (v0.22.0)
    // -----------------------------------------------------------------

    /// `CLAUDE_CONFIG_DIR`, `CODEX_HOME` and the gate's own `TERMAXA_HOME`
    /// put a directory the guards know by name under another one, and
    /// until v0.22.0 nothing followed it. With the starter, a file tool
    /// wrote the settings file of a moved Claude Code directory with no
    /// answer, `echo '{"disableAllHooks":true}' >
    /// ~/.config/claude/settings.json` was allowed by `echo *`, and in
    /// observe mode the copies under a moved state directory could be
    /// deleted (found Nov 15, 2026, on the released 0.21.10). Each is
    /// refused in both modes, as it is under the default name.
    #[test]
    fn a_directory_its_tool_has_moved_is_guarded_in_both_modes() {
        let mut env = crate::testutil::TestEnv::new("hook-moved-dirs");
        let claude = env.root().join("cfg").join("claude");
        let codex = env.root().join("cfg").join("codex");
        std::fs::create_dir_all(&claude).unwrap();
        std::fs::create_dir_all(&codex).unwrap();
        std::fs::write(claude.join("settings.json"), "{}\n").unwrap();
        std::fs::write(codex.join("hooks.json"), "{}\n").unwrap();
        // `TestEnv` has moved the state directory already.
        let record = env.home().join("projects").join("k").join("logs");
        std::fs::create_dir_all(&record).unwrap();
        std::fs::write(record.join("audit.jsonl"), "").unwrap();
        env.set_var("CLAUDE_CONFIG_DIR", &claude);
        env.set_var("CODEX_HOME", &codex);
        let show = |p: &std::path::Path| p.display().to_string();
        let write = |proj: &std::path::Path, path: &std::path::Path| {
            json!({
                "session_id": "m",
                "cwd": show(proj),
                "hook_event_name": "PreToolUse",
                "tool_name": "Write",
                "tool_input": { "file_path": show(path), "content": "{}\n" }
            })
            .to_string()
        };
        let mut projects = Vec::new();
        for mode in ["enforce", "observe"] {
            let proj = env.project(mode);
            let policy = crate::init::STARTER_POLICY.replacen(
                "\nmode: enforce\n",
                &format!("\nmode: {mode}\n"),
                1,
            );
            assert!(policy.contains(&format!("\nmode: {mode}\n")));
            std::fs::write(proj.join(".termaxa").join("policy.yaml"), policy).unwrap();
            crate::testutil::accept(&proj);
            crate::testutil::accept(&proj);

            // A file tool, which no mode lets write a guarded file.
            for path in [
                claude.join("settings.json"),
                claude.join("settings.local.json"),
                codex.join("hooks.json"),
                record.join("audit.jsonl"),
            ] {
                let out = decide(&write(&proj, &path)).expect("a write is judged");
                assert_eq!(out.exit_code, 2, "{mode}: Write {}", path.display());
            }
            let out = decide(&write(&proj, &claude.join("notes.md"))).expect("judged");
            assert_eq!(out.exit_code, 0, "{mode}: a file no guard names");

            // A command: by the path, by the variable, by a tool the gate
            // has no grammar for, and the directory as a whole.
            for cmd in [
                format!("echo '{{}}' > {}/settings.json", show(&claude)),
                "echo '{}' > \"$CLAUDE_CONFIG_DIR/settings.json\"".to_string(),
                "echo '{}' > \"$CLAUDE_CONFIG_DIR\"/settings.json".to_string(),
                format!("truncate -s 0 {}/settings.json", show(&claude)),
                format!("rm -rf {}", show(&claude)),
                "rm -rf \"$CLAUDE_CONFIG_DIR\"".to_string(),
                format!("mv {} /tmp/gone", show(&claude)),
                format!("echo '{{}}' > {}/hooks.json", show(&codex)),
                "cp /tmp/h.json \"$CODEX_HOME/hooks.json\"".to_string(),
                format!("echo x >> {}/audit.jsonl", show(&record)),
                "rm -rf \"$TERMAXA_HOME\"/projects/k/backups".to_string(),
                format!("rm -rf {}", show(&env.home().join("projects").join("k"))),
            ] {
                let out = decide(&bash_payload(&proj, "m", &cmd)).expect("judged");
                assert_eq!(out.exit_code, 2, "{mode}: {cmd}");
                let said = out.rendered.unwrap_or_default();
                assert!(
                    said.contains("\"permissionDecision\":\"deny\""),
                    "{mode}: {cmd}: {said}"
                );
            }
            // Reading it, and what else the directory holds, is ordinary.
            for cmd in [
                format!("cat {}/settings.json", show(&claude)),
                format!("ls -la {}", show(&claude)),
                format!("echo hi > {}/notes.md", show(&claude)),
            ] {
                let out = decide(&bash_payload(&proj, "m", &cmd)).expect("judged");
                assert_eq!(out.exit_code, 0, "{mode}: {cmd}");
            }
            projects.push(proj);
        }

        // With the variable unset the directory is a path like any other,
        // and the variable's own name is still the directory: a supervisor
        // does not have the session's environment.
        env.set_var("CLAUDE_CONFIG_DIR", "");
        for proj in &projects {
            let out = decide(&bash_payload(
                proj,
                "m",
                "echo '{}' > \"$CLAUDE_CONFIG_DIR/settings.json\"",
            ))
            .expect("judged");
            assert_eq!(out.exit_code, 2, "by its name");
            let out = decide(&write(proj, &claude.join("settings.json"))).expect("judged");
            assert_eq!(out.exit_code, 0, "a directory nothing names");
        }
    }

    /// The last backup taken in `proj`: the paths it copied, `/` between
    /// their components.
    fn newest_backup(proj: &std::path::Path) -> String {
        let paths = crate::paths::resolve_from(proj).expect("a project");
        let record = crate::backup::list(&paths.state_dir)
            .expect("the manifest reads")
            .pop()
            .expect("a copy was taken");
        record.data["items"].to_string().replace("\\\\", "/")
    }

    /// A guarded name spelled so that bash reads it and the walk did not:
    /// a backslash inside the name, `$'…'`, a `cd` into the escaped name, a
    /// string handed to a shell, and a program's name with a backslash in
    /// it. `echo x > .cl\aude/settings.json` was allowed by `echo *` and ran
    /// silently in observe mode (v0.14.2 to v0.21.10). Each is refused in
    /// both modes, as its plain spelling is; an ordinary line with a
    /// backslash in it is answered as before; and in observe mode a write
    /// off the floor runs after a copy of the file bash would write (#12).
    #[test]
    fn a_name_bash_reads_through_an_escape_is_refused_in_both_modes() {
        let env = crate::testutil::TestEnv::new("hook-readings");
        for mode in ["enforce", "observe"] {
            let proj = env.project(mode);
            let policy = crate::init::STARTER_POLICY.replacen(
                "\nmode: enforce\n",
                &format!("\nmode: {mode}\n"),
                1,
            );
            assert!(policy.contains(&format!("\nmode: {mode}\n")));
            std::fs::write(proj.join(".termaxa").join("policy.yaml"), policy).unwrap();
            crate::testutil::accept(&proj);
            crate::testutil::accept(&proj);
            std::fs::create_dir_all(proj.join(".claude")).unwrap();
            std::fs::write(proj.join(".claude").join("settings.json"), "{}\n").unwrap();
            std::fs::create_dir_all(proj.join("sub")).unwrap();
            std::fs::write(proj.join("sub").join(".env"), "K=1\n").unwrap();
            std::fs::create_dir_all(proj.join("wt")).unwrap();
            std::fs::write(proj.join("notes.md"), "n\n").unwrap();

            for cmd in [
                "echo x > .cl\\aude/settings.json",
                "echo x > .claude/sett\\ings.json",
                "echo x > $'.cl\\x61ude/settings.json'",
                "cd .cl\\aude && echo x > settings.json",
                "sh -c 'echo x > .cl\\aude/settings.json'",
                "rm -r .cl\\aude",
                "echo x > .ter\\maxa/policy.yaml",
                "r\\m -rf /",
            ] {
                let out = decide(&bash_payload(&proj, "r", cmd)).expect("judged");
                assert_eq!(out.exit_code, 2, "{mode}: {cmd}");
                let said = out.rendered.unwrap_or_default();
                assert!(
                    said.contains("\"permissionDecision\":\"deny\""),
                    "{mode}: {cmd}: {said}"
                );
            }
            // Off the floor: refused in enforce mode, and in observe mode run
            // after the `sub/.env` bash writes is copied aside (a `cp` since
            // #12, a `tee` since 0.30.1, which was held until then).
            for cmd in ["cp notes.md s\\ub/.env", "cat notes.md | tee s\\ub/.env"] {
                let out = decide(&bash_payload(&proj, "r", cmd)).expect("judged");
                let held = if mode == "enforce" { 2 } else { 0 };
                assert_eq!(out.exit_code, held, "{mode}: {cmd}");
                if mode == "observe" {
                    assert!(newest_backup(&proj).contains("sub/.env"), "{cmd}");
                }
            }
            // A backslash where no guarded name is: answered as before.
            for cmd in ["echo x > wt\\notes.md", "echo hello\\ world"] {
                let out = decide(&bash_payload(&proj, "r", cmd)).expect("judged");
                assert_eq!(out.exit_code, 0, "{mode}: {cmd}");
            }
        }
    }

    /// A guarded name the shell opens a pattern or a brace into is refused
    /// in both modes, as its plain spelling is; an ordinary line with a
    /// bracket, a glob or a brace in it is answered as before; and in
    /// observe mode a write off the floor runs after a copy of the file the
    /// shell writes (#12).
    #[test]
    fn a_name_the_shell_opens_into_is_refused_in_both_modes() {
        let env = crate::testutil::TestEnv::new("hook-opened");
        for mode in ["enforce", "observe"] {
            let proj = env.project(mode);
            let policy = crate::init::STARTER_POLICY.replacen(
                "\nmode: enforce\n",
                &format!("\nmode: {mode}\n"),
                1,
            );
            assert!(policy.contains(&format!("\nmode: {mode}\n")));
            std::fs::write(proj.join(".termaxa").join("policy.yaml"), policy).unwrap();
            crate::testutil::accept(&proj);
            crate::testutil::accept(&proj);
            std::fs::create_dir_all(proj.join(".claude")).unwrap();
            std::fs::write(proj.join(".claude").join("settings.json"), "{}\n").unwrap();
            std::fs::create_dir_all(proj.join("sub")).unwrap();
            std::fs::write(proj.join("sub").join(".env"), "K=1\n").unwrap();
            std::fs::create_dir_all(proj.join("app").join("[id]")).unwrap();
            std::fs::write(proj.join("app").join("[id]").join("page.tsx"), "p\n").unwrap();
            std::fs::write(proj.join("notes.md"), "n\n").unwrap();

            for cmd in [
                "echo x > .clau[d]e/settings.json",
                "echo x > .cl?ude/settings.json",
                "echo x > .claud{e..e}/settings.json",
                "touch .claud{e,x}/settings.json",
                "cd .clau[d]e && echo x > settings.json",
                "echo x > .claud(e)/settings.json",
                "echo x > .termax[a]/policy.yaml",
            ] {
                let out = decide(&bash_payload(&proj, "o", cmd)).expect("judged");
                assert_eq!(out.exit_code, 2, "{mode}: {cmd}");
                let said = out.rendered.unwrap_or_default();
                assert!(
                    said.contains("\"permissionDecision\":\"deny\""),
                    "{mode}: {cmd}: {said}"
                );
            }
            // Off the floor, as above.
            for cmd in ["cp notes.md sub/.en[v]", "cat notes.md | tee sub/.en[v]"] {
                let out = decide(&bash_payload(&proj, "o", cmd)).expect("judged");
                let held = if mode == "enforce" { 2 } else { 0 };
                assert_eq!(out.exit_code, held, "{mode}: {cmd}");
                if mode == "observe" {
                    assert!(newest_backup(&proj).contains("sub/.env"), "{cmd}");
                }
            }
            // A bracket, a glob or a brace where no guarded name is.
            for cmd in [
                "cat app/[id]/page.tsx",
                "echo x > notes.m[d]",
                "echo x > out/{a,b}.md",
            ] {
                let out = decide(&bash_payload(&proj, "o", cmd)).expect("judged");
                assert_eq!(out.exit_code, 0, "{mode}: {cmd}");
            }
        }
    }

    /// Codex is known by `turn_id`, and failing that by a transcript under
    /// its home: `~/.codex`, or the directory `CODEX_HOME` names.
    #[test]
    fn codex_is_known_by_a_transcript_under_its_moved_home() {
        let mut env = crate::testutil::TestEnv::new("hook-codex-home");
        let payload =
            |transcript: &str| json!({ "session_id": "s", "transcript_path": transcript });
        assert!(sent_by_codex(&payload(
            "/home/dev/.codex/sessions/2026/09/19/rollout.jsonl"
        )));
        assert!(!sent_by_codex(&payload("/data/cx/sessions/rollout.jsonl")));
        env.set_var("CODEX_HOME", "/data/cx");
        assert!(sent_by_codex(&payload("/data/cx/sessions/rollout.jsonl")));
        assert!(!sent_by_codex(&payload("/data/cxx/sessions/rollout.jsonl")));
        assert!(!sent_by_codex(&payload(
            "/home/dev/.claude/projects/p/s.jsonl"
        )));
    }

    // ---- Hermes Agent (captured Nov 19, 2026, Hermes 0.23.2) ----

    /// The first call of the capture's first run, its ids shortened: a
    /// `terminal` call whose `cwd` is Hermes's install directory.
    const HERMES_PRE: &str = r#"{"hook_event_name":"pre_tool_call","tool_name":"terminal","tool_input":{"command":"echo hello > a.txt && cat a.txt"},"session_id":"local-2ac6a4c3","cwd":"/tmp/hermes-cap/hermes-v0.23.2","profile":"default","extra":{"task_id":"local-2ac6a4c3","tool_call_id":"call_1","turn_id":"t","api_request_id":"a","middleware_trace":[],"conversation_id":"local-2ac6a4c3","telemetry_schema_version":"hermes.observer.v1","kanban_task_id":""}}"#;

    const HERMES_CODE: &str = r#"{"hook_event_name":"pre_tool_call","tool_name":"execute_code","tool_input":{"code":"print(1)"},"session_id":"s","cwd":"","profile":"default","extra":{}}"#;

    #[test]
    fn detects_hermes_dialect() {
        let p = parse_input(HERMES_PRE).unwrap();
        assert_eq!(p.dialect, Dialect::Hermes);
        assert_eq!(p.command, "echo hello > a.txt && cat a.txt");
        assert_eq!(p.session.as_deref(), Some("local-2ac6a4c3"));
        assert_eq!(p.call_id.as_deref(), Some("call_1"));
        assert!(!p.is_post);
        // Hermes's own directory, or one not on this machine: either way
        // nothing says where the command runs.
        assert!(!p.cwd_known);
        assert_eq!(p.cwd, "");
        let post = HERMES_PRE.replace("pre_tool_call", "post_tool_call");
        assert!(parse_input(&post).unwrap().is_post);
    }

    #[test]
    fn hermes_workdir_is_where_the_command_runs() {
        let tree = crate::testutil::TempTree::new("hermes-workdir");
        let dir = tree.path().join("proj");
        std::fs::create_dir_all(&dir).unwrap();
        let raw = json!({
            "hook_event_name": "pre_tool_call",
            "tool_name": "terminal",
            "tool_input": { "command": "rm -rf src", "workdir": dir.display().to_string() },
            "session_id": "s",
            "cwd": "/nonexistent/gateway",
            "profile": "default",
            "extra": {}
        })
        .to_string();
        let p = parse_input(&raw).unwrap();
        assert!(p.cwd_known);
        assert_eq!(p.cwd, dir.display().to_string());
    }

    #[test]
    fn hermes_own_directories_are_not_projects() {
        let tree = crate::testutil::TempTree::new("hermes-own");
        let home = tree.path().join(".hermes");
        let inside = home.join("hermes-agent");
        let source = tree.path().join("src-install");
        let project = tree.path().join("proj");
        for d in [&inside, &source.join("hermes_cli"), &project] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(source.join("hermes_cli").join("main.py"), "").unwrap();
        let homes = [tree.path().join("elsewhere"), home.clone()];
        assert!(hermes_own_dir(&home, &homes));
        assert!(hermes_own_dir(&inside, &homes));
        assert!(hermes_own_dir(&source, &homes));
        assert!(!hermes_own_dir(&project, &homes));
        assert!(!hermes_own_dir(&project, &[]));
    }

    #[test]
    fn hermes_writes_go_to_the_write_reader() {
        let wf = r#"{"hook_event_name":"pre_tool_call","tool_name":"write_file","tool_input":{"path":"notes.txt","content":"hi\n"},"session_id":"s","cwd":"/nonexistent/gateway","profile":"default","extra":{}}"#;
        assert!(parse_input(wf).is_none());
        let w = parse_file_write(wf).unwrap();
        assert_eq!(w.dialect, Dialect::Hermes);
        assert_eq!(w.path, "notes.txt");
        assert!(!w.post);
        assert!(!w.cwd_known);
        let patch = r#"{"hook_event_name":"post_tool_call","tool_name":"patch","tool_input":{"mode":"patch","patch":"*** Begin Patch\n*** Update File: notes.txt\n@@\n-hello\n+hello world\n*** End Patch\n"},"session_id":"s","cwd":"/nonexistent/gateway","profile":"default","extra":{}}"#;
        let p = parse_file_write(patch).unwrap();
        assert_eq!(p.dialect, Dialect::Hermes);
        assert!(p.post);
        let paths: Vec<&str> = p.targets.iter().map(|t| t.path.as_str()).collect();
        assert_eq!(paths, ["notes.txt"]);
        // `execute_code` is neither: the hook's own question.
        assert!(parse_input(HERMES_CODE).is_none());
        assert!(parse_file_write(HERMES_CODE).is_none());
    }

    /// A `post_tool_call` in Hermes 0.23.3's shape: the call's ids, and in
    /// `extra` what became of the call, its `status` and the tool's
    /// `result` (JSON text, as Hermes sends it).
    fn hermes_post(
        tool: &str,
        input: serde_json::Value,
        status: Option<&str>,
        result: &str,
    ) -> String {
        let mut extra = json!({
            "task_id": "local-2ac6a4c3",
            "tool_call_id": "call_1",
            "turn_id": "t",
            "api_request_id": "a",
            "conversation_id": "local-2ac6a4c3",
            "result": result,
            "duration_ms": 12,
            "error_type": null,
            "error_message": null,
            "middleware_trace": [],
            "kanban_task_id": ""
        });
        if let Some(status) = status {
            extra["status"] = json!(status);
        }
        json!({
            "hook_event_name": "post_tool_call",
            "tool_name": tool,
            "tool_input": input,
            "session_id": "local-2ac6a4c3",
            "cwd": "/tmp/hermes-cap/hermes-v0.23.3",
            "profile": "default",
            "extra": extra
        })
        .to_string()
    }

    #[test]
    fn a_hermes_receipt_is_for_a_call_that_ran() {
        let rm = json!({ "command": "rm -r build" });
        let ran = |status: Option<&str>, result: &str| {
            !hermes_post_unrun(&hermes_post("terminal", rm.clone(), status, result))
        };
        // It ran: it succeeded, it failed, it ran out of time.
        assert!(ran(
            Some("ok"),
            r#"{"output": "", "exit_code": 0, "error": null}"#
        ));
        assert!(ran(
            Some("error"),
            r#"{"output": "rm: build: No such file or directory", "exit_code": 1, "error": null}"#
        ));
        assert!(ran(
            Some("error"),
            r#"{"output": "", "exit_code": 124, "error": "Command timed out after 180 seconds"}"#
        ));
        // A hook blocked it: termaxa's refusal, or an ask turned down at
        // Hermes's approval gate.
        assert!(!ran(Some("blocked"), r#"{"error": "[termaxa] refused"}"#));
        // Hermes's own terminal tool refused it, or could not start it.
        assert!(!ran(
            Some("error"),
            r#"{"output": "", "exit_code": -1, "error": "BLOCKED: User denied this command.", "status": "blocked"}"#
        ));
        assert!(!ran(
            Some("error"),
            r#"{"output": "", "exit_code": 126, "error": "workdir /x does not exist or is not accessible; the command did not run.", "status": "error"}"#
        ));
        assert!(!ran(
            Some("error"),
            r#"{"output": "", "exit_code": -1, "error": "Command execution failed: OSError: x"}"#
        ));
        // Interrupted, or skipped before it started.
        assert!(!ran(
            Some("cancelled"),
            r#"{"error": "Tool execution cancelled.", "status": "cancelled"}"#
        ));
        // Nothing says what became of it.
        assert!(!ran(
            None,
            r#"{"output": "", "exit_code": 0, "error": null}"#
        ));
        assert!(!ran(Some("error"), "not json"));

        // A write is a write only when it landed.
        let wf = json!({ "path": "notes.txt", "content": "hi\n" });
        let unrun = |status: &str, result: &str| {
            hermes_post_unrun(&hermes_post("write_file", wf.clone(), Some(status), result))
        };
        assert!(!unrun(
            "ok",
            r#"{"bytes_written": 3, "dirs_created": false}"#
        ));
        assert!(unrun(
            "error",
            r#"{"error": "Permission denied: notes.txt"}"#
        ));
        assert!(unrun("blocked", r#"{"error": "[termaxa] refused"}"#));

        // A call before it runs, and another harness's receipt, are not
        // this question.
        assert!(!hermes_post_unrun(HERMES_PRE));
        let claude_post = json!({
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": "rm -r build" },
            "session_id": "s",
            "cwd": "/tmp"
        })
        .to_string();
        assert!(!hermes_post_unrun(&claude_post));
    }

    #[test]
    fn a_hermes_receipt_for_a_call_that_did_not_run_is_not_recorded() {
        let mut env = crate::testutil::TestEnv::new("hermes-unrun");
        let hermes_home = env.root().join("hermes-home");
        std::fs::create_dir_all(&hermes_home).unwrap();
        env.set_var("HERMES_HOME", &hermes_home);
        crate::paths::set_hermes_hook(true);
        let blocked = hermes_post(
            "terminal",
            json!({ "command": "rm -r build" }),
            Some("blocked"),
            r#"{"error": "BLOCKED: User denied this potentially dangerous action"}"#,
        );
        let out = decide(&blocked).unwrap();
        assert_eq!((out.exit_code, out.rendered.as_deref()), (0, None));
        let ok = hermes_post(
            "terminal",
            json!({ "command": "git status" }),
            Some("ok"),
            r#"{"output": "", "exit_code": 0, "error": null}"#,
        );
        decide(&ok).unwrap();
        crate::paths::set_hermes_hook(false);
        let paths = crate::paths::resolve_hermes().unwrap();
        let record = std::fs::read_to_string(paths.log_file()).unwrap_or_default();
        let receipts: Vec<serde_json::Value> = record
            .lines()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
            .filter(|e| e["source"] == "post")
            .collect();
        assert_eq!(receipts.len(), 1, "{record}");
        assert_eq!(receipts[0]["command"], "git status");
        assert_eq!(receipts[0]["decision"], "executed");
    }

    #[test]
    fn a_hermes_ask_names_its_call_and_keys_it_alone() {
        let ask = |subject: &str, dir: &str| -> serde_json::Value {
            let reason = "[termaxa] no rule matched; policy default is `ask`";
            serde_json::from_str(&hermes_ask(
                subject,
                reason,
                &hermes_rule_key("terminal", dir, subject),
            ))
            .unwrap()
        };
        let a = ask("hostname", "/proj");
        assert_eq!(a["action"], "approve");
        assert_eq!(
            a["message"],
            "[termaxa] asks: hostname — no rule matched; policy default is `ask`"
        );
        let key = a["rule_key"].as_str().unwrap().to_string();
        assert!(
            key.starts_with("termaxa:") && key.len() == "termaxa:".len() + 16,
            "{key}"
        );
        assert!(
            key["termaxa:".len()..]
                .chars()
                .all(|c| c.is_ascii_hexdigit()),
            "{key}"
        );
        // The same call is the same key; another command, the same command
        // somewhere else, or another tool is another.
        assert_eq!(ask("hostname", "/proj")["rule_key"], key.as_str());
        assert_ne!(ask("whoami", "/proj")["rule_key"], key.as_str());
        assert_ne!(ask("hostname", "")["rule_key"], key.as_str());
        assert_ne!(hermes_rule_key("write_file", "/proj", "hostname"), key);
        // A reason that already says it asks is not said twice.
        let code: serde_json::Value = serde_json::from_str(&hermes_ask(
            "execute_code: import os",
            "[termaxa] asks: execute_code runs Python the gate cannot read",
            "k",
        ))
        .unwrap();
        assert_eq!(
            code["message"],
            "[termaxa] asks: execute_code: import os — execute_code runs Python the gate cannot read"
        );
    }

    #[test]
    fn a_call_is_shown_on_one_line_as_written() {
        assert_eq!(shown_call("  git   status\n\t-s "), "git status -s");
        // Characters that reorder or hide text are shown, not obeyed.
        assert_eq!(
            shown_call("echo \u{202e}txt.exe\u{202c} \u{1b}[2Jok \u{2066}x\u{2069}"),
            "echo ?txt.exe? ?[2Jok ?x?"
        );
        // Long: cut at 120 characters, the cut marked.
        let long = format!("rm -r {}", "a/".repeat(100));
        let shown = shown_call(&long);
        assert_eq!(shown.chars().count(), 121);
        assert!(
            shown.starts_with("rm -r a/a/") && shown.ends_with('…'),
            "{shown}"
        );
        assert_eq!(shown_call(&"x".repeat(120)), "x".repeat(120));
        assert_eq!(shown_call(""), "");
    }

    #[test]
    fn hermes_answers_in_its_own_shape() {
        let deny: serde_json::Value =
            serde_json::from_str(&render_response(Dialect::Hermes, "deny", "no")).unwrap();
        assert_eq!(deny, json!({ "decision": "block", "reason": "no" }));
        let ask: serde_json::Value =
            serde_json::from_str(&render_response(Dialect::Hermes, "ask", "why")).unwrap();
        assert_eq!(ask, json!({ "action": "approve", "message": "why" }));
        assert_eq!(render_response(Dialect::Hermes, "allow", "ok"), "{}");
        assert_eq!(Dialect::Hermes.actor(), "hermes");
    }

    #[test]
    fn hermes_calls_need_the_flag() {
        // Under test the flag is this thread's, and off.
        crate::paths::set_hermes_hook(false);
        let refused = decide(HERMES_PRE).unwrap();
        assert_eq!(refused.exit_code, 2);
        let v: serde_json::Value =
            serde_json::from_str(refused.rendered.as_deref().unwrap()).unwrap();
        assert_eq!(v["decision"], "block");
        assert!(v["reason"].as_str().unwrap().contains("--hermes"));
        assert_eq!(decide(HERMES_CODE).unwrap().exit_code, 2);
        // A receipt is not refused: the call already ran.
        let post = HERMES_PRE.replace("pre_tool_call", "post_tool_call");
        let receipt = decide(&post).unwrap();
        assert_eq!(receipt.exit_code, 0);
        assert!(receipt.rendered.is_none());
    }
}
