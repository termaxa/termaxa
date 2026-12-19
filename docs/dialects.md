# Dialects: how each harness talks to the gate

A dialect is the shape a harness sends a hook and the shape it expects back.
Every one below was captured from a live session before it was written; the
capture is the fixture test. The rule for a new one is the same: capture,
then fixture, then code, and no coverage claimed until a session has been
watched end to end.

## Capturing

```
TERMAXA_HOOK_DEBUG=/tmp/hook-capture.txt
```

With that set, `termaxa hook` appends every payload it receives, verbatim,
before doing anything with it. Run the harness through the action you want
covered (a shell command, a file write, a delete), and the capture has the
fields, the event names and the tool names as they arrive. Redact anything
personal and paste it into the issue; the fixture test is built from those
bytes.

## What is wired

| Harness | `init` flag | File written | Events | Honours |
| --- | --- | --- | --- | --- |
| Claude Code | `--claude-code` | `.claude/settings.json` | `PreToolUse` and `PostToolUse` on `Bash\|PowerShell` and on `Write\|Edit\|MultiEdit\|NotebookEdit`; `PreToolUse` on `mcp__.*` (0.29.0) | `allow`, `ask`, `deny`; no output means no opinion; a hook that cannot start, fails or times out blocks the call where it sets `"onFailure": "block"`, as `init` does at `PreToolUse` (2.1.295 or later; an earlier version ignores it and runs the call) |
| Codex CLI | `--codex` | `.codex/hooks.json` | `PreToolUse` and `PostToolUse` on `Bash\|apply_patch` | `deny` only: an explicit `allow` is rejected, an `ask` is a refusal, a failed hook falls open to Codex's own prompt. Headless (`codex exec`) a hook runs only once trusted, or with `--dangerously-bypass-hook-trust` |
| Cursor | `--cursor` | `.cursor/hooks.json` | `beforeShellExecution` / `afterShellExecution` for the shell; `preToolUse` / `postToolUse` on `Write\|Delete` for the file tools (3.11) | `permission` in the JSON; exit 2 blocks; other non-zero exits fail open |
| Copilot CLI | `--copilot` | `.github/hooks/hooks.json`; also reads `.claude/settings.json` as repo settings | `toolName` / `toolArgs` (arguments as a JSON string) | top-level `permissionDecision`; a non-zero exit is a hook error, so a deny exits 0 |
| Hermes Agent | `--hermes` (the profile a bare `hermes` uses, not a project) | the profile's `config.yaml` (`hooks:`) and `shell-hooks-allowlist.json` (their approval); one policy for every Hermes call, `hermes/.termaxa/policy.yaml` in termaxa's home | `pre_tool_call` and `post_tool_call` on `terminal\|write_file\|patch\|execute_code` | a top-level `decision` or `action`: `block`, and `approve` for its approval gate; exit 2 blocks; a failure falls open unless the entry sets `fail_closed: true` |

A harness with no hooks runs under `termaxa wrap -- <agent>` (Unix), which
puts shims for `sh`, `bash` and `zsh` on `PATH` and hands the agent the shim
for the shell it would have chosen. Claude Code takes it from
`CLAUDE_CODE_SHELL`, which `wrap` sets; a harness that hardcodes its shell
and offers no such setting is outside this mechanism. Codex is one, measured
Sep 19, 2026 under `strace`: it runs the account's login shell by absolute
path (`/bin/bash -lc` here, `/bin/zsh -lc` on a Mac), ignores `$SHELL`, and
its configuration covers the environment and login-ness, not the binary.
`wrap` records nothing for Codex; its hooks are the way in.

## The response shapes

Claude Code, Codex and Copilot-through-repo-settings:

```json
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"[termaxa] …"}}
```

Under Claude Code a refusal also carries a desktop notification, unless the
policy says `desktop_notify: off`:

```json
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"[termaxa] …"},"terminalSequence":"\u001b]777;notify;Termaxa;refused: <the reason> (<the call>)\u0007"}
```

Claude Code writes a hook's `terminalSequence` to the terminal for it, and
lets through only the title and notification OSCs (0, 1, 2, 9, 99, 777) and
BEL. Measured on Claude Code 2.1.332 in a pseudo-terminal (Nov 27, 2026, and
this shape on Nov 28): the OSC 777 reached the terminal on a refusal from a
project's hook and from the plugin's hook watching a project with no policy,
four fields each, the refused `rm -rf dist; kubectl delete pod web-1`
included; an ask, and a refusal under `desktop_notify: off`, sent none; and
an OSC 7501 program-status record a hook returned was dropped ("rejected by
the allowlist"). The reason and the call are shown on one line each, cut at
120 characters, a control character or one that reorders text shown as `?`,
so nothing in a command or in a policy's text can end the sequence or write
to the terminal.

The reason comes first and a `;` is shown as `,`, because readers split the
sequence on `;`. Read in their source on Nov 28, 2026: WezTerm takes only the
field after the title as the body, and so does VTE with Fedora's
notification patch, while Ghostty takes everything after the title. With no
`;` in it, each of them gets the whole text, and a reader that shortens it
still keeps the reason. Which terminals show OSC 777 is theirs to say; none
was run here, and a terminal should pass over an OSC it does not handle.
Copilot reading `.claude/settings.json`, and every other harness, gets no
notification: nothing says any of them takes a terminal sequence from a
hook.

Cursor (both spellings, since both have shipped):

```json
{"permission":"deny","agent_message":"…","user_message":"…","agentMessage":"…","userMessage":"…"}
```

Copilot CLI:

```json
{"permissionDecision":"deny","permissionDecisionReason":"[termaxa] …"}
```

Hermes Agent: `{"decision":"block","reason":"[termaxa] …"}`, and for an ask
`{"action":"approve","message":"…"}` (below).

Silence - no output, exit 0 - is the answer for an allow no rule named, and
only where the harness documents that no output means no opinion (Claude
Code; Codex and Hermes for every allow). Cursor and Copilot always get an
answer in enforce mode. An observed verdict (observe mode) is silence in every
harness, measured below, and since v0.21.10 so is an allow in observe mode:
outside the floor the mode answers nothing, and each harness decides as it
would without the hook.

## Silence, `allow` and `ask`, as measured (Oct 4, 2026, Windows)

A probe hook answered each harness exactly one way per trial, keyed by a
token in the command, and logged every call; the harness's own prompt was
declined whenever it appeared, so a written file means it ran with no human
yes.

| | Cursor 3.21.16 | Copilot CLI 1.0.83 |
| --- | --- | --- |
| No output | the harness decides as it would alone: Allowlist asks, Auto-review's reviewer decides | Copilot asks |
| `allow` | Allowlist still asks; Auto-review and Run Everything run | **Copilot skips its own prompt and runs** |
| `ask` | asks in Allowlist and in Run Everything ("Hook requested approval"); **Auto-review's reviewer overrides it and runs** | asks in manual approval (1.0.91); under `--allow-all-tools` not yet measured |
| `deny` | blocked | blocked |

Cursor runs the hook before its own approval prompt, once per attempt, and
says whether the attempt is sandboxed (`"sandbox": true|false`). On Windows
its sandbox cannot enforce filesystem isolation, so every command reaches
the unsandboxed attempt. The payload's `cwd` is empty; the project is in
`workspace_roots`. Nothing in the payload names the auto-run mode.
Copilot's `toolArgs` arrives as an inline object on Windows (tool
`powershell`), which the reader has accepted since the Sep 9 capture.

### Claude Code's bypass mode

A `PreToolUse` hook's `ask` is honoured under `--dangerously-skip-permissions`,
where an `ask` rule in `settings.json` is not
([anthropics/claude-code#95741](https://github.com/anthropics/claude-code/issues/95741),
open). Measured on Claude Code 2.1.283 (Sep 29, 2026) and again on 2.1.302
(Oct 16, 2026), on Linux, with a probe hook answering `ask` for a command that
creates a file only if it runs. Interactively, with the footer showing "bypass
permissions on", the dialog appears ("Hook PreToolUse:Bash requires
confirmation for this command … Do you want to proceed?") and declining
interrupts the call; headless (`claude -p`), the call is refused with the
hook's reason, listed under `permission_denials` in the result, and the agent
reports that it did not run. In both, the file is not created. So in bypass
mode the gate's `ask` still stops for a human, or refuses unattended, and
`deny` holds as everywhere.

### Claude Code's PowerShell tool

Claude Code has a second shell tool, `PowerShell`. On Windows it has been
rolling out since 2.1.111, is the main shell where it is on (2.1.126), and is
the only one on a machine without Git Bash (2.1.120); on Linux and macOS it is
opt-in (`CLAUDE_CODE_USE_POWERSHELL_TOOL=1`, with `pwsh` on `PATH`). Its hook
input is Bash's: `tool_name: "PowerShell"` and the command in
`tool_input.command` (captured Nov 28, 2026, on 2.1.332 on Linux and 2.1.330
on Windows), and the hook judges it as a shell call.

Before this, `init` and the plugin registered the shell hook on `Bash` alone,
so Claude Code never ran it for a PowerShell call: measured on 2.1.332 with
the tool allowed in the project, `Remove-Item -Recurse -Force ./scratch` ran
with no verdict and no record line. Registered on `Bash|PowerShell`, as
Claude Code's tools reference tells a shell hook to match, it was refused
there, and on Windows through the real model. A settings file keeps the
matcher `init` wrote into it: running `termaxa init --claude-code` again
widens a `Bash` registration in place (an entry the person shares with hooks
of their own stays as it is, and `PowerShell` gets one of its own), `doctor`
names a registration that leaves the tool out, and `termaxa replay
--against-record` lists the PowerShell calls of a wired session that the gate
never saw. The plugin's hook stands down for a project's own registration
only for the tools its matcher covers, so a project wired on `Bash` alone has
its PowerShell calls judged by the plugin's.

On Linux and macOS a command the `Bash` tool sends is read as bash reads it,
as every command there is. Until 0.29.0 so was one the `PowerShell` tool
sends: a spelling only PowerShell reads, such as a backtick inside a name
(``Set-Content .c`laude/settings.json x``), matched no rule and fell to the
policy's default (an `ask` in the starter). Since 0.29.0 the hook takes the
tool from the payload, and a line the `PowerShell` tool sends, or Copilot
CLI's `powershell` or `pwsh`, is also read as PowerShell reads it, on every
platform. On Windows PowerShell's reading is one of the readings judged for
every line. GitHub Copilot CLI, which reads this file as repo settings,
maps both of its shell tools to `Bash` under a Claude-format matcher, so the
list still reaches them.

### Claude Code's MCP tools, as captured (Dec 18, 2026, 2.1.352)

Claude Code runs a `PreToolUse` hook for an MCP server's tool under the name
`mcp__<server>__<tool>`, with the tool's arguments in `tool_input` as the
server's schema names them and the server in `mcp_server` (its `name` and
`source`). `PostToolUse` carries the server's answer in `tool_response`, a
list of `{type, text}`. A hook's refusal (exit 2) stops the tool before the
server sees it: Claude Code reports `PreToolUse:mcp__<server>__<tool> hook
error` with the reason, lists the call among the session's permission
denials, and runs nothing. A matcher is a regular expression on that name, so
`mcp__.*` takes every server's tools.

Until 0.29.0 `init` and the plugin registered the hook for the shell tools
and the write tools only, so no MCP call reached the gate. Since then both
register it for `mcp__.*` at `PreToolUse`, failing closed as the others do,
and a settings file `init` wrote earlier gets it when `init` runs again. The
hook records each call, its tool and the first 400 characters of its input,
with no verdict, and judges one whose tool is named like a write and that
names a path as a native write (below). Nothing else of a call is judged: a
`command` in a tool's input is the server's to run, not a shell line, and
`unrecognised: deny` does not refuse it. A `PostToolUse` for an MCP tool gets
no answer and no record.

## Native writes

The write matcher delivers `Write`, `Edit`, `MultiEdit` and `NotebookEdit`
(and any tool whose name carries `write`, `edit`, `create`, `patch`,
`replace`, `notebook` or `save`). A write to the gate's own files is refused
regardless of policy. Everything else is judged by its target against the
`match_path` rules only, with no default: nothing named, nothing said. A
patch (`*** Begin Patch` … `*** Delete File:` …) is read by its file headers
from whatever field carries it.

## Codex, as captured (Sep 19, 2026, codex-cli 0.155.1)

`PreToolUse` and `PostToolUse` arrive in Claude Code's shape: `session_id`,
`turn_id`, `transcript_path`, `cwd`, `hook_event_name`, `model`,
`permission_mode`, `tool_name`, `tool_input`, `tool_use_id`, and on the post
event `tool_response`. `apply_patch` is `tool_name: "apply_patch"` with the
whole patch text in `tool_input.command` — the field a shell command lives
in, which is why the hook reads a tool with a write verb before it reads a
command. One patch can carry several files; it is one call and gets one
verdict, the most severe among its targets.

## Cursor's file tools, as captured (Sep 19, 2026, cursor 3.11.25)

`preToolUse` and `postToolUse` with `tool_name: "Write"` or `"Delete"`,
`tool_input.file_path` absolute, no `cwd` — the project is only in
`workspace_roots`, as a URI (`/C:/Users/…`), which the reader normalises —
plus `conversation_id`, `generation_id`, `model`, `tool_use_id`,
`session_id`, `cursor_version`, `user_email`, `transcript_path`, and a UTF-8
BOM in front of every payload. The post event adds `tool_output` (a JSON
string: `{"file_path":…,"success":true}` for a write,
`{"file_path":…,"deleted":true}` for a delete) and `duration`. `Delete` had
no verb the reader knew before this capture and passed through by default;
it is a delete, judged by its target.

## Hermes Agent, as captured (Nov 19, 2026, Hermes 0.23.2)

Hermes declares shell hooks in a profile's `config.yaml`, and they run for
every session the profile serves. A real session, driven by a scripted model
so that every step ran through Hermes's own code, sent `pre_tool_call` and
`post_tool_call` with `tool_name`, `tool_input`, `session_id`, `cwd`,
`profile` and an `extra` of ids (`post_tool_call` adds `result`, `status`,
`error_type`, `error_message` and `duration_ms` to it). Its shell is
`terminal` (`tool_input.command`, and a `workdir` when the model passes one);
`write_file` and `patch` write files (by `path`, or in a `*** Begin Patch`
text read by its headers); `execute_code` runs Python. A subagent's calls
arrive under the subagent's own session id, and a `terminal` call made from
inside `execute_code` arrives on its own.

Hermes reads a top-level `decision` or `action` and nothing else, so its
answers are:

```json
{"decision":"block","reason":"[termaxa] …"}
{"action":"approve","message":"[termaxa] asks: <the call> — …","rule_key":"termaxa:…"}
```

A deny also exits 2, which Hermes reads as a block by itself, in every mode.
An ask goes to Hermes's approval gate: a person answers it in an interactive
session; where no one can, as in `hermes chat -q`, Hermes refuses the call;
and `--yolo`, `hermes -z` or `approvals.single_query_mode: approve` lets it
through, so under any of them an ask is an allow. `-z` runs its turn as one
nobody can answer, and Hermes approves that turn's asks as `--yolo` does
(measured Nov 22, 2026, Hermes 0.23.3 on Windows: under `-z` an ask for
`hostname` ran with no prompt and kept its receipt, and `rm -rf` was still
refused; `hermes chat -q` refused the same ask). Every allow is silence.
`execute_code` is always an ask: its Python cannot be read, as a script file
cannot.

**The prompt.** Hermes shows a hook's ask under a label of its own,
`<terminal> (plugin approval rule)`, where the call would be, with the
hook's message beneath it, and offers "Allow once", "Allow for this
session", "Add to permanent allowlist" and "Deny" (measured Nov 22, 2026,
Hermes 0.23.3 on Windows). So the message says first what the call is: the
command, the paths a write names, or the start of the Python, on one line,
cut at 120 characters, with a control character or one that reorders text
shown as `?`. Hermes keeps a session or permanent answer under the ask's
`rule_key`, and under the tool's name when there is none: one "Allow for
this session" for `hostname` let `whoami` run with no prompt. termaxa's key
names the call alone (the tool, the directory where it is known, and the
command or paths), so a standing answer allows that call again and nothing
else, and it is kept by Hermes, not in termaxa's policy, whose record still
shows each ask.

**Receipts.** Hermes sends `post_tool_call` after every call, the ones a hook
blocked included, and says in `extra.status` what became of it: `ok`,
`error`, `blocked` (a hook refused it, or its approval gate did) or
`cancelled` (measured Nov 22, 2026, Hermes 0.23.3 on Windows). termaxa keeps
a receipt only for a call that ran: `ok`, or a terminal call's `error` whose
result carries the command's own exit code (a refusal inside Hermes's
terminal tool carries -1 or 126, and a `status` of its own); a `write_file`
or `patch` that failed wrote nothing. A receipt after an ask is read as a
person's yes by the circuit breaker and by `termaxa report`, so a refused
call keeps no receipt, and asks refused one after another add up to a trip,
as for every other agent.

**The directory.** Hermes 0.23.2 puts the gateway process's own directory in
`cwd` (its install directory, or `~/.hermes`), not the session's:
NousResearch/hermes-agent#146570 reports it, and #139555 would fix it. A
terminal call's `workdir` is where Hermes runs the command, but it is the
agent's to choose. So a Hermes call is never judged by a policy found from a
directory. `termaxa hook --hermes` judges every Hermes call by one policy,
`hermes/.termaxa/policy.yaml` under termaxa's home (`~/.termaxa`, or
`TERMAXA_HOME`), or by the built-in starter while that file does not exist,
and keeps one record of them. A directory is read only for where a command's
paths land: `workdir` when it is given, and `cwd` when it is not Hermes's own
(inside Hermes's home, the one `HERMES_HOME` names or the platform's
default, or a directory holding Hermes's code). With neither, the directory
is unknown: a path rule matches a path by its end, as after a `cd "$X"`, and
only a path given in full is previewed and copied aside; the reason says so. Without `--hermes`, a Hermes call is refused, and the reason
names the flag.

**Wiring it.** `termaxa init --hermes` wires the profile a bare `hermes`
uses: the one `HERMES_HOME` names, or else the default home (`~/.hermes`,
and `%LOCALAPPDATA%\hermes` on Windows) or the profile its `active_profile`
file names. It writes the policy above from the starter when there is none,
adds these hooks to the profile's `config.yaml` (the file as it was is kept
beside it, as `config.yaml.before-termaxa`), approves both, and sends the
command a test call:

```yaml
hooks:
  pre_tool_call:
    - matcher: "terminal|write_file|patch|execute_code"
      command: "termaxa hook --hermes"
      timeout: 30
      fail_closed: true
  post_tool_call:
    - matcher: "terminal|write_file|patch"
      command: "termaxa hook --hermes"
      timeout: 30
```

On Windows the command is the binary's full path, because Windows looks for
a bare name in the directory Hermes runs from before it looks on PATH, and a
`termaxa.exe` left there would run in the gate's place. Elsewhere it is
`termaxa` when PATH finds the binary that ran `init`, which an upgrade that
moves the binary does not break, and the full path when PATH finds another
or none. A `config.yaml` with a `hooks:` block of its own is not edited:
`init` prints the entries to add to it, and approves them when run again.

With `fail_closed: true`, a missing or crashing `termaxa` refuses those four
tools, in Hermes's own words; without it, every failure lets the call run.
Hermes runs a hook only once its event and its exact command are approved in
the profile's `shell-hooks-allowlist.json`: a foreground `hermes chat` asks
the first time, while the gateway, cron and the desktop app skip an
unapproved hook with a line in `agent.log` and nothing else. `init` writes
the approvals that `hermes --accept-hooks` would, without the binary's
modification time, which every upgrade changes. `termaxa doctor` reads all of
it back: the entry, its matcher, the approval, the command's answer to a test
call, and the policy's fingerprint. A policy `init --hermes` did not write
judges once `termaxa accept --hermes` has shown it and put it in force; until
then the built-in starter judges every Hermes call. `hermes hooks list` shows the hooks as
Hermes sees them; `hermes hooks doctor` looks for a bare `termaxa` as a file
in Hermes's own directory, so it reports one that PATH finds as missing.

**The wiring holds.** The floor holds Hermes's hook configuration as it holds
every other agent's. A profile's `config.yaml` and `shell-hooks-allowlist.json`,
in Hermes's home (`~/.hermes`, `%LOCALAPPDATA%\hermes` on Windows, or wherever
`HERMES_HOME` points) and in a named profile's (`profiles/<name>` inside it),
are not written by `write_file` or `patch`, nor by a command, in any mode; and
`hermes hooks revoke` (or `remove`, or `rm`) and `hermes config set`, `unset`
and `edit` are refused. Reading those files is ordinary work, and so is
writing the rest of the home: its skills, memories and sessions are Hermes's
own. A profile switch (`hermes profile use`) is asked like any command no rule
names; the profile it switches to runs the hooks it declares, and no others.

Not covered: a deferred tool reached through `tool_call` (an MCP server's),
the Python inside `execute_code`, and a terminal backend other than `local`
(Docker, SSH, Modal and the rest run the command elsewhere, where a preview or
a copy made on this machine means nothing). Supervised mode does not carry
`--hermes` to its daemon, so a Hermes call is refused there.

## What is not captured yet

- Copilot CLI's file tools, if it has hookable ones.

Each of those is one capture away. Send it.
