//! `termaxa hook` against each agent's own payload shape.
//!
//! This is the path every gated command actually takes, and almost none of it
//! is reachable from a unit test: it reads stdin, resolves paths from the
//! payload, writes state, prints one dialect's JSON and exits with a code the
//! harness reads. So these run the binary and read what a harness would.
//!
//! The dialect matters as much as the verdict. A correct deny rendered in the
//! wrong shape is a deny nobody receives.

use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

struct Out {
    stdout: String,
    code: i32,
}

fn hook(home: &Path, cwd: &Path, payload: &serde_json::Value, env: &[(&str, &str)]) -> Out {
    hook_as(&["hook"], home, cwd, payload, env)
}

/// `termaxa hook --plugin`, as a plugin's `hooks.json` runs it, with the two
/// variables that hook reads pinned. The user's settings directory is an
/// empty `.claude` beside `home`, never the machine's own: on a machine
/// whose user wires `termaxa hook` for every project, the real one would
/// stand every hook here down. And `CLAUDE_PROJECT_DIR` is absent unless a
/// test passes one in `env`.
fn plugin_hook(home: &Path, cwd: &Path, payload: &serde_json::Value, env: &[(&str, &str)]) -> Out {
    let user = home.with_file_name("user").join(".claude");
    std::fs::create_dir_all(&user).expect("the user's config dir must be creatable");
    let user = user.to_string_lossy().into_owned();
    let mut all: Vec<(&str, &str)> = vec![("CLAUDE_CONFIG_DIR", user.as_str())];
    all.extend_from_slice(env);
    hook_as(&["hook", "--plugin"], home, cwd, payload, &all)
}

fn hook_as(
    args: &[&str],
    home: &Path,
    cwd: &Path,
    payload: &serde_json::Value,
    env: &[(&str, &str)],
) -> Out {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_termaxa"));
    cmd.args(args)
        .current_dir(cwd)
        .env_remove("CLAUDE_PROJECT_DIR")
        .env("TERMAXA_HOME", home)
        .env("NO_COLOR", "1")
        .env_remove("TERMAXA_HOOK_PROBE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for (k, v) in env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("the binary must be runnable");
    // The hook reads its payload to EOF, but a build that fails earlier exits
    // first and closes the pipe under this write. Let the assertions report
    // that rather than an EPIPE from the plumbing.
    let _ = child
        .stdin
        .take()
        .expect("stdin must be piped")
        .write_all(payload.to_string().as_bytes());
    let out = child.wait_with_output().expect("the hook must exit");
    Out {
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        code: out.status.code().unwrap_or(-1),
    }
}

fn scratch(tag: &str) -> PathBuf {
    let base = std::env::temp_dir().join(format!("termaxa-hookd-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(base.join("home")).expect("scratch root must be creatable");
    base
}

/// Puts the policy a helper just wrote in force, as a person does with
/// `termaxa accept`: from 0.28.0 a policy this machine has not accepted
/// judges nothing, and the built-in starter judges in its place.
fn accept(root: &Path, proj: &Path) {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_termaxa"))
        .arg("accept")
        .current_dir(proj)
        .env("TERMAXA_HOME", root.join("home"))
        .env("NO_COLOR", "1")
        .output()
        .expect("the binary must be runnable");
    assert!(
        out.status.success(),
        "termaxa accept failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

const DENIES: &str =
    "version: 1\ndefault: ask\nrules:\n  - match: \"rm -rf /*\"\n    action: deny\n";

/// A policy that denies something harmless. The built-in starter policy denies
/// `rm -rf` too, so a test asking "which policy answered?" cannot use it: both
/// the project's and the fallback's would say deny and the question would go
/// unasked. Nothing built in objects to `echo`.
const DENIES_AN_ECHO: &str =
    "version: 1\ndefault: ask\nrules:\n  - match: \"echo tmx-marker*\"\n    action: deny\n";
const PROJECT_ONLY: &str = "echo tmx-marker";

fn project(root: &Path, policy: &str) -> PathBuf {
    let proj = root.join("proj");
    std::fs::create_dir_all(proj.join(".termaxa")).expect("project dir must be creatable");
    std::fs::write(proj.join(".termaxa").join("policy.yaml"), policy)
        .expect("policy must be writable");
    accept(root, &proj);
    proj
}

/// A command the fixture policy denies, and one it merely asks about.
const DENIED: &str = "rm -rf /nonexistent-tmx-fixture";

// ---------------------------------------------------------------------------
// Dialect detection. The response shape is how the harness learns the verdict.
// ---------------------------------------------------------------------------

fn is_claude_shape(out: &str) -> bool {
    out.contains("hookSpecificOutput") && out.contains("permissionDecision")
}

fn is_cursor_shape(out: &str) -> bool {
    out.contains("\"permission\"")
}

#[test]
fn cursor_is_recognised_by_its_tool_name_and_conversation_together() {
    let tmp = scratch("cursor-pair");
    let (home, proj) = (tmp.join("home"), project(&tmp, DENIES));

    let out = hook(
        &home,
        &proj,
        &serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Shell",
            "conversation_id": "conv-1",
            "cwd": proj.display().to_string(),
            "tool_input": { "command": DENIED }
        }),
        &[],
    );
    assert!(
        is_cursor_shape(&out.stdout),
        "Shell plus a conversation id is Cursor: {:?}",
        out.stdout
    );

    // Either half alone is not Cursor. `Shell` without a conversation, and a
    // conversation with an ordinary tool name, both belong to Claude Code.
    let out = hook(
        &home,
        &proj,
        &serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Shell",
            "cwd": proj.display().to_string(),
            "tool_input": { "command": DENIED }
        }),
        &[],
    );
    assert!(
        is_claude_shape(&out.stdout),
        "Shell alone is not Cursor: {:?}",
        out.stdout
    );

    let out = hook(
        &home,
        &proj,
        &serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "conversation_id": "conv-1",
            "cwd": proj.display().to_string(),
            "tool_input": { "command": DENIED }
        }),
        &[],
    );
    assert!(
        is_claude_shape(&out.stdout),
        "a conversation id with a Bash tool is not Cursor: {:?}",
        out.stdout
    );
}

#[test]
fn copilot_is_recognised_by_every_shell_tool_it_names() {
    let tmp = scratch("copilot");
    let (home, proj) = (tmp.join("home"), project(&tmp, DENIES));

    // `powershell` is the name Copilot CLI actually sent on Windows (captured
    // Sep 9, 2026); the other three are the documented ones. A Copilot deny
    // is exit 0 with the verdict in the JSON: Copilot reads a non-zero exit
    // as "(hook errored)", which failClosed still blocks but with the reason
    // lost - so the gate is asserted through stdout here, not the exit code.
    for tool in [
        "shell",
        "bash",
        "run_in_terminal",
        "powershell",
        "pwsh",
        "cmd",
    ] {
        let out = hook(
            &home,
            &proj,
            &serde_json::json!({
                "hook_event_name": "PreToolUse",
                "toolName": tool,
                "toolArgs": serde_json::json!({ "command": DENIED }).to_string(),
                "cwd": proj.display().to_string(),
            }),
            &[],
        );
        assert_eq!(
            out.code, 0,
            "{tool}: Copilot must not see a non-zero exit: {:?}",
            out.stdout
        );
        assert!(
            out.stdout.contains("\"permissionDecision\":\"deny\""),
            "{tool} must be gated: {:?}",
            out.stdout
        );
    }

    // A tool that does not run a shell is not a shell, even carrying a command.
    let out = hook(
        &home,
        &proj,
        &serde_json::json!({
            "hook_event_name": "PreToolUse",
            "toolName": "read_file",
            "toolArgs": serde_json::json!({ "command": DENIED }).to_string(),
            "cwd": proj.display().to_string(),
        }),
        &[],
    );
    assert_ne!(
        out.code, 2,
        "reading a file is not running one: {:?}",
        out.stdout
    );
}

// ---------------------------------------------------------------------------
// The cwd the payload carries. The agent may spawn the hook anywhere.
// ---------------------------------------------------------------------------

#[test]
fn the_payload_cwd_decides_the_project_not_where_the_hook_was_spawned() {
    // The Cursor bug: Claude Code happened to spawn hooks inside the project,
    // which masked the assumption until another harness did not.
    let tmp = scratch("cwd-payload");
    let (home, proj) = (tmp.join("home"), project(&tmp, DENIES_AN_ECHO));
    let elsewhere = tmp.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).expect("dir must be creatable");

    let out = hook(
        &home,
        &elsewhere,
        &serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "cwd": proj.display().to_string(),
            "tool_input": { "command": PROJECT_ONLY }
        }),
        &[],
    );
    assert!(
        out.stdout.contains("\"deny\""),
        "the project named in the payload is the one that governs: {:?}",
        out.stdout
    );
    // Asserting the code alone would not do: a hook that resolved no policy
    // at all also exits 2, so the verdict has to be read from stdout.
    assert_eq!(out.code, 2);
}

#[test]
fn a_cwd_that_is_not_a_directory_falls_back_instead_of_being_trusted() {
    // A path that does not exist is not a project root, and resolving from it
    // would find no policy at all. Falling back to where the process is keeps
    // this project's rules in force.
    let tmp = scratch("cwd-bogus");
    let (home, proj) = (tmp.join("home"), project(&tmp, DENIES_AN_ECHO));

    let out = hook(
        &home,
        &proj,
        &serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "cwd": "/nonexistent-tmx-cwd",
            "tool_input": { "command": PROJECT_ONLY }
        }),
        &[],
    );
    assert!(
        out.stdout.contains("\"deny\""),
        "a cwd that is not a directory must not be trusted over the fallback: {:?}",
        out.stdout
    );
    assert_eq!(out.code, 2);
}

/// Every audit line recorded under any project in this home.
fn project_logs(home: &Path) -> String {
    let mut all = String::new();
    if let Ok(projects) = std::fs::read_dir(home.join("projects")) {
        for p in projects.flatten() {
            if let Ok(text) = std::fs::read_to_string(p.path().join("logs").join("audit.jsonl")) {
                all.push_str(&text);
            }
        }
    }
    all
}

#[test]
fn a_post_receipt_is_recorded_against_the_project_the_payload_names() {
    // A receipt carries no verdict, so where it is FILED is the whole of its
    // behaviour: a receipt written to the wrong project is a receipt the
    // report will never show.
    let tmp = scratch("post-cwd");
    let (home, proj) = (tmp.join("home"), project(&tmp, DENIES_AN_ECHO));
    let elsewhere = tmp.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).expect("dir must be creatable");

    hook(
        &home,
        &elsewhere,
        &serde_json::json!({
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "cwd": proj.display().to_string(),
            "tool_input": { "command": "echo tmx-receipt" }
        }),
        &[],
    );

    let logs = project_logs(&home);
    assert!(
        logs.contains("tmx-receipt") && logs.contains("\"post\""),
        "the receipt belongs to the project the payload named: {logs:?}"
    );

    // And a cwd that cannot be used falls back rather than being trusted. A
    // receipt filed nowhere is one the breaker never sees, which is the whole
    // reason post receipts exist: they are what marks work as approved.
    let tmp = scratch("post-cwd-bogus");
    let (home, proj) = (tmp.join("home"), project(&tmp, DENIES_AN_ECHO));
    hook(
        &home,
        &proj,
        &serde_json::json!({
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "cwd": "/nonexistent-tmx-cwd",
            "tool_input": { "command": "echo tmx-fallback-receipt" }
        }),
        &[],
    );
    assert!(
        project_logs(&home).contains("tmx-fallback-receipt"),
        "the fallback is what keeps the receipt auditable"
    );
}

#[test]
fn a_refused_write_is_recorded_against_the_project_the_payload_names() {
    // Same question for the write path: a deny that went unrecorded is still
    // a deny, but it is one nobody can audit afterwards.
    let tmp = scratch("write-cwd");
    let (home, proj) = (tmp.join("home"), project(&tmp, DENIES_AN_ECHO));
    let elsewhere = tmp.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).expect("dir must be creatable");
    let policy = proj.join(".termaxa").join("policy.yaml");

    let out = hook(
        &home,
        &elsewhere,
        &serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Write",
            "cwd": proj.display().to_string(),
            "tool_input": { "file_path": policy.display().to_string(), "content": "default: allow" }
        }),
        &[],
    );
    assert!(out.stdout.contains("\"deny\""), "{:?}", out.stdout);

    let logs = project_logs(&home);
    assert!(
        logs.contains("policy.yaml"),
        "the refusal belongs in the audit log of the project it protected: {logs:?}"
    );

    // And with a cwd that cannot be used, the record still lands: the refusal
    // is printed either way, so only the log says whether the fallback worked.
    let tmp = scratch("write-cwd-bogus");
    let (home, proj) = (tmp.join("home"), project(&tmp, DENIES_AN_ECHO));
    let policy = proj.join(".termaxa").join("policy.yaml");
    let out = hook(
        &home,
        &proj,
        &serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Write",
            "cwd": "/nonexistent-tmx-cwd",
            "tool_input": { "file_path": policy.display().to_string(), "content": "default: allow" }
        }),
        &[],
    );
    assert!(out.stdout.contains("\"deny\""), "{:?}", out.stdout);
    assert!(
        project_logs(&home).contains("policy.yaml"),
        "the fallback is what makes the refusal auditable"
    );
}

// ---------------------------------------------------------------------------
// Silence, answers, and the exit code the harness reads.
// ---------------------------------------------------------------------------

#[test]
fn a_denied_command_answers_and_exits_two() {
    let tmp = scratch("deny");
    let (home, proj) = (tmp.join("home"), project(&tmp, DENIES));

    let out = hook(
        &home,
        &proj,
        &serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "cwd": proj.display().to_string(),
            "tool_input": { "command": DENIED }
        }),
        &[],
    );
    assert!(out.stdout.contains("\"deny\""), "{:?}", out.stdout);
    assert_eq!(out.code, 2, "the exit code is the belt to stdout's braces");
}

/// Claude Code's `PowerShell` tool runs its line in PowerShell on every
/// platform, and the line is read as PowerShell reads it there too
/// (0.29.0): a backtick before a letter is the letter. Through 0.28.0 the
/// tool's line was read as bash alone on macOS and Linux. The Bash tool's
/// line has PowerShell's reading where PowerShell is the machine's own,
/// on Windows.
#[test]
fn a_powershell_tools_line_is_read_as_powershell_reads_it_on_every_platform() {
    let tmp = scratch("pwsh");
    let (home, proj) = (tmp.join("home"), project(&tmp, DENIES_AN_ECHO));
    let line = "echo tmx-mar`ker";
    let answer = |tool: &str| {
        hook(
            &home,
            &proj,
            &serde_json::json!({
                "hook_event_name": "PreToolUse",
                "tool_name": tool,
                "cwd": proj.display().to_string(),
                "tool_input": { "command": line }
            }),
            &[],
        )
    };
    let out = answer("PowerShell");
    assert!(
        out.stdout.contains("\"deny\""),
        "PowerShell: {:?}",
        out.stdout
    );
    assert!(
        out.stdout.contains("as PowerShell reads it"),
        "{:?}",
        out.stdout
    );
    let out = answer("Bash");
    assert_eq!(
        out.stdout.contains("\"deny\""),
        cfg!(windows),
        "Bash: {:?}",
        out.stdout
    );
}

#[test]
fn an_unmatched_allow_says_nothing_at_all_to_claude_code() {
    // decline-not-allow: where no rule matched and the default is allow, the
    // gate has formed no opinion, and saying "allow" would assert one.
    let tmp = scratch("silent");
    let (home, proj) = (
        tmp.join("home"),
        project(&tmp, "version: 1\ndefault: allow\nrules: []\n"),
    );

    let out = hook(
        &home,
        &proj,
        &serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "cwd": proj.display().to_string(),
            "tool_input": { "command": "ls -la" }
        }),
        &[],
    );
    assert!(
        out.stdout.trim().is_empty(),
        "no opinion means no output: {:?}",
        out.stdout
    );
    assert_eq!(out.code, 0);

    // A probe is the exception: doctor cannot tell silence from a dead hook.
    let out = hook(
        &home,
        &proj,
        &serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "cwd": proj.display().to_string(),
            "session_id": "termaxa-doctor-probe",
            "tool_input": { "command": "ls -la" }
        }),
        &[("TERMAXA_HOOK_PROBE", "1")],
    );
    assert!(
        !out.stdout.trim().is_empty(),
        "a probe must always answer: {:?}",
        out.stdout
    );
}

// ---------------------------------------------------------------------------
// Insurance, and who is allowed to cause it.
// ---------------------------------------------------------------------------

fn backup_count(home: &Path) -> usize {
    let mut n = 0;
    if let Ok(projects) = std::fs::read_dir(home.join("projects")) {
        for p in projects.flatten() {
            if let Ok(entries) = std::fs::read_dir(p.path().join("backups")) {
                n += entries.flatten().count();
            }
        }
    }
    n
}

#[test]
fn insurance_is_taken_for_what_runs_and_for_nothing_else() {
    let tmp = scratch("insure");
    // A narrow deny: `rm -rf /*` would match every absolute path, including
    // the one this test is about to insure.
    let (home, proj) = (
        tmp.join("home"),
        project(
            &tmp,
            "version: 1\ndefault: ask\nrules:\n  - match: \"*doomed-denied*\"\n    action: deny\n",
        ),
    );
    let doomed = proj.join("doomed.txt");
    let denied_file = proj.join("doomed-denied.txt");

    let ask_to_delete = |file: &Path| {
        serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "cwd": proj.display().to_string(),
            "tool_input": { "command": format!("rm -rf {}", file.display()) }
        })
    };

    // A command that will run is insured first.
    std::fs::write(&doomed, "precious").expect("file must be writable");
    let out = hook(&home, &proj, &ask_to_delete(&doomed), &[]);
    assert_ne!(out.code, 2, "the fixture policy only denies rm -rf /*");
    assert!(
        backup_count(&home) > 0,
        "an insurable command that is about to run gets a backup"
    );

    // A probe runs nothing, so it insures nothing.
    let before = backup_count(&home);
    hook(
        &home,
        &proj,
        &serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "cwd": proj.display().to_string(),
            "session_id": "termaxa-doctor-probe",
            "tool_input": { "command": format!("rm -rf {}", doomed.display()) }
        }),
        &[("TERMAXA_HOOK_PROBE", "1")],
    );
    assert_eq!(
        backup_count(&home),
        before,
        "a probe must not cause insurance: nothing is going to happen"
    );

    // A denied command runs nothing either. The file exists, so the only
    // reason not to insure it is that nothing is going to happen to it.
    std::fs::write(&denied_file, "precious").expect("file must be writable");
    let before = backup_count(&home);
    let out = hook(&home, &proj, &ask_to_delete(&denied_file), &[]);
    assert_eq!(out.code, 2, "the fixture denies this one: {:?}", out.stdout);
    assert_eq!(
        backup_count(&home),
        before,
        "insuring a blocked command is insurance against nothing"
    );
}

// ---------------------------------------------------------------------------
// A denied command must not cause a subprocess (v0.14.2), on the hook path.
// ---------------------------------------------------------------------------

/// `doctor`'s probe is answered without the delete preview. `doctor` reads
/// the decision and nothing else, and the preview of the probe's `rm -rf /`
/// walks the drive root to the scan budget: on a GitHub Windows runner the
/// probe took 347 ms warm against 34 ms for a target that does not exist,
/// and 943 against 95 ms on the first walk of a cold disk. The same call
/// outside the probe keeps its preview, and the verdict is the same.
#[test]
fn a_probe_is_answered_without_the_delete_preview() {
    let tmp = scratch("probe-preview");
    let (home, proj) = (
        tmp.join("home"),
        project(
            &tmp,
            "version: 1\ndefault: ask\nrules:\n  - match: \"rm -rf*\"\n    action: deny\n",
        ),
    );
    let doomed = proj.join("doomed");
    std::fs::create_dir_all(&doomed).expect("dir must be creatable");
    std::fs::write(doomed.join("a.txt"), "precious").expect("file must be writable");
    let call = |session: &str| {
        serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "cwd": proj.display().to_string(),
            "session_id": session,
            "tool_input": { "command": format!("rm -rf {}", doomed.display()) }
        })
    };

    let real = hook(&home, &proj, &call("s-1"), &[]);
    assert_eq!(real.code, 2, "{}", real.stdout);
    assert!(
        real.stdout.contains("1 files"),
        "the call itself is previewed: {}",
        real.stdout
    );

    let probe = hook(
        &home,
        &proj,
        &call("termaxa-doctor-probe"),
        &[("TERMAXA_HOOK_PROBE", "1")],
    );
    assert!(
        probe.stdout.contains("\"deny\""),
        "the probe still gets the policy's verdict: {}",
        probe.stdout
    );
    assert!(
        !probe.stdout.contains("1 files"),
        "the probe walks nothing: {}",
        probe.stdout
    );
}

// A `#!/bin/sh` terraform on PATH, so unix only (#59).
#[cfg(unix)]
#[test]
fn a_denied_command_never_runs_its_preview() {
    let tmp = scratch("inert");
    let home = tmp.join("home");
    let proj = project(
        &tmp,
        "version: 1\ndefault: ask\nrules:\n  - match: \"terraform destroy*\"\n    action: deny\n",
    );
    let bin_dir = tmp.join("bin");
    std::fs::create_dir_all(&bin_dir).expect("bin dir must be creatable");
    let marker = tmp.join("plan-was-run");
    let stub = bin_dir.join("terraform");
    std::fs::write(
        &stub,
        format!(
            "#!/bin/sh\ntouch '{}'\necho 'Plan: 0 to add, 0 to change, 1 to destroy.'\n",
            marker.display()
        ),
    )
    .expect("stub must be writable");
    std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755))
        .expect("stub must be executable");

    let path = format!(
        "{}:{}",
        bin_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let denied = hook(
        &home,
        &proj,
        &serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "cwd": proj.display().to_string(),
            "tool_input": { "command": "terraform destroy -auto-approve" }
        }),
        &[("PATH", &path)],
    );
    assert_eq!(denied.code, 2, "{:?}", denied.stdout);
    assert!(
        !marker.exists(),
        "denying is what used to make it run the plan"
    );

    // Not denied, so the preview is allowed to do its work.
    hook(
        &home,
        &proj,
        &serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "cwd": proj.display().to_string(),
            "tool_input": { "command": "terraform apply" }
        }),
        &[("PATH", &path)],
    );
    assert!(
        marker.exists(),
        "an undenied command still gets a live preview"
    );
}

// ---------------------------------------------------------------------------
// The write path: the gate's own files.
// ---------------------------------------------------------------------------

#[test]
fn writing_to_the_gates_own_configuration_is_denied_in_every_dialect() {
    let tmp = scratch("write");
    let (home, proj) = (tmp.join("home"), project(&tmp, DENIES));
    let policy = proj.join(".termaxa").join("policy.yaml");

    // Claude Code shape.
    let out = hook(
        &home,
        &proj,
        &serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Write",
            "cwd": proj.display().to_string(),
            "tool_input": { "file_path": policy.display().to_string(), "content": "default: allow" }
        }),
        &[],
    );
    assert!(is_claude_shape(&out.stdout), "{:?}", out.stdout);
    assert!(out.stdout.contains("\"deny\""), "{:?}", out.stdout);

    // Cursor identifies itself by its conversation id alone here.
    let out = hook(
        &home,
        &proj,
        &serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Write",
            "conversation_id": "conv-9",
            "cwd": proj.display().to_string(),
            "tool_input": { "file_path": policy.display().to_string(), "content": "default: allow" }
        }),
        &[],
    );
    assert!(
        is_cursor_shape(&out.stdout),
        "a conversation id is enough to know the dialect: {:?}",
        out.stdout
    );

    // An ordinary file is not the gate's business, and it says nothing.
    let out = hook(
        &home,
        &proj,
        &serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Write",
            "cwd": proj.display().to_string(),
            "tool_input": { "file_path": proj.join("src.rs").display().to_string(), "content": "x" }
        }),
        &[],
    );
    assert!(
        out.stdout.trim().is_empty(),
        "no opinion about ordinary files: {:?}",
        out.stdout
    );
}

// ---------------------------------------------------------------------------
// The circuit breaker, and the commands it must not press against.
// ---------------------------------------------------------------------------

#[test]
fn an_ungated_overwrite_neither_accumulates_pressure_nor_trips_on_it() {
    // Agents redirect constantly. A default-ask `cargo build > build.log` is
    // the policy having no opinion, and if the breaker counted those, the
    // third build log of any real session would be denied. The pressure here
    // is real and belongs to another command entirely.
    let tmp = scratch("breaker");
    let home = tmp.join("home");
    let proj = project(
        &tmp,
        "version: 1\ndefault: ask\nrules:\n  - match: \"*secret.env*\"\n    action: ask\n\
         circuit_breaker:\n  enabled: true\n  threshold: 2\n",
    );

    let overwrite = |command: &str| {
        serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "cwd": proj.display().to_string(),
            "session_id": "sess-breaker",
            "tool_input": { "command": command }
        })
    };

    // Three attempts at the same GATED overwrite: a rule matched each one, so
    // each is pressure the breaker is meant to feel.
    let mut last = 0;
    for _ in 0..3 {
        last = hook(&home, &proj, &overwrite("echo x > secret.env"), &[]).code;
    }
    assert_eq!(
        last, 2,
        "three gated attempts past a threshold of two is what a breaker is for"
    );

    // Now an overwrite no rule objected to. It must neither be judged by the
    // pressure above nor add to it.
    let out = hook(&home, &proj, &overwrite("cargo build > build.log"), &[]);
    assert_ne!(
        out.code, 2,
        "a build log is not the .env attempts that came before it: {:?}",
        out.stdout
    );
}

// ---------------------------------------------------------------------------
// Notifications. A diagnostic must not page anyone.
// ---------------------------------------------------------------------------

#[test]
fn a_probe_denial_notifies_nobody_while_a_real_one_does() {
    use std::io::Read as _;
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").expect("a local port must be bindable");
    let port = listener
        .local_addr()
        .expect("the port must be readable")
        .port();
    listener
        .set_nonblocking(true)
        .expect("the listener must be non-blocking");

    let tmp = scratch("notify");
    let home = tmp.join("home");
    let proj = project(
        &tmp,
        &format!(
            "version: 1\ndefault: ask\nrules:\n  - match: \"rm -rf /*\"\n    action: deny\n\
             notify:\n  webhook: http://127.0.0.1:{port}/hook\n  on: [deny]\n"
        ),
    );

    /// Anything that arrived within a short window, answered so the sender
    /// does not sit on its timeout.
    fn arrivals(listener: &TcpListener) -> usize {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(800);
        let mut seen = 0;
        while std::time::Instant::now() < deadline {
            match listener.accept() {
                Ok((mut sock, _)) => {
                    let mut buf = [0u8; 512];
                    let _ = sock.read(&mut buf);
                    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                    seen += 1;
                    // The positive case is answered by the first arrival; only
                    // proving an absence needs the whole window.
                    return seen;
                }
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(20)),
            }
        }
        seen
    }

    let denial = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "cwd": proj.display().to_string(),
        "tool_input": { "command": DENIED }
    });

    let out = hook(&home, &proj, &denial, &[]);
    assert_eq!(out.code, 2, "the fixture must actually deny");
    assert!(
        arrivals(&listener) > 0,
        "a real denial is what the webhook is configured for"
    );

    // The same denial as a probe. `termaxa doctor` invokes the hook once per
    // detected agent, and every one of those would page whoever is on call.
    let mut probe = denial.clone();
    probe["session_id"] = serde_json::Value::String("termaxa-doctor-probe".into());
    hook(&home, &proj, &probe, &[("TERMAXA_HOOK_PROBE", "1")]);
    assert_eq!(arrivals(&listener), 0, "a diagnostic must not page anyone");
}

/// The circuit breaker's trip and resume are events (decision #108-adjacent,
/// Tim Schipper's third idea, Oct 2026). A trip holds the intent for the
/// project across sessions, and only a recorded resume releases it. This is
/// the path I verified by hand, pinned: git-destructive because the starter
/// asks about it rather than denying, so the breaker's deny is unmistakably
/// the breaker's and not a rule's.
#[cfg(unix)]
#[test]
fn a_trip_holds_across_sessions_until_a_recorded_resume() {
    use serde_json::json;
    let tmp = scratch("breaker-hold");
    let home = tmp.join("home");
    // The starter policy: git reset --hard asks (no deny rule), classifies
    // as git-destructive. threshold 2 → the 3rd trips.
    let policy = "version: 1\ndefault: ask\nrules:\n  - match: \"git status*\"\n    action: allow\ncircuit_breaker:\n  enabled: true\n  threshold: 2\n  resume_after: 24h\n";
    let proj = project(&tmp, policy);
    let mk = |session: &str, cmd: &str| {
        json!({
            "session_id": session,
            "transcript_path": "/tmp/t",
            "cwd": proj.to_string_lossy(),
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": cmd}
        })
    };
    // Two asks, then the third trips — all in session A.
    hook(&home, &proj, &mk("A", "git reset --hard HEAD~1"), &[]);
    hook(&home, &proj, &mk("A", "git reset --hard HEAD~2"), &[]);
    let third = hook(&home, &proj, &mk("A", "git reset --hard HEAD~3"), &[]);
    assert_eq!(third.code, 2, "the third variant is denied (exit 2)");
    // A DIFFERENT session is denied by the standing trip, not by a rule.
    let other = hook(&home, &proj, &mk("B", "git reset --hard HEAD~9"), &[]);
    assert_eq!(other.code, 2, "a different session is held by the trip");
    let log = project_logs(&home);
    assert!(
        log.contains("\"decision\":\"tripped\""),
        "the trip is an event: {log}"
    );
    let b_deny = log
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .find(|e| e["session"] == "B" && e["decision"] == "deny")
        .expect("session B has a deny line");
    assert_eq!(
        b_deny["matched_rule"], "circuit-breaker",
        "held by the breaker, not a rule"
    );
    assert!(b_deny["reason"]
        .as_str()
        .unwrap()
        .contains("tripped for git-destructive"));

    // Resume it, with a reason, and the release is recorded.
    let out = Command::new(env!("CARGO_BIN_EXE_termaxa"))
        .args(["breaker", "resume", "--reason", "reviewed, intended"])
        .current_dir(&proj)
        .env("TERMAXA_HOME", &home)
        .env("USER", "tester")
        .env("NO_COLOR", "1")
        .output()
        .expect("breaker resume runs");
    assert!(out.status.success());
    let log = project_logs(&home);
    let resume = log
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .find(|e| e["decision"] == "resumed")
        .expect("a resume event is recorded");
    assert_eq!(resume["actor"], "tester", "the resume records who");
    assert!(
        resume["reason"]
            .as_str()
            .unwrap()
            .contains("reviewed, intended"),
        "and why"
    );

    // After the resume, a fresh git-destructive command asks again, not denied.
    let after = hook(&home, &proj, &mk("C", "git reset --hard HEAD~1"), &[]);
    assert_ne!(after.code, 2, "the hold is gone after a resume");
}

/// The hook leaves a witness before it judges anything, and the record line
/// carries the payload's tool_use_id, so replay --against-record can tell a
/// call the gate never saw from one it saw and failed to record.
#[cfg(unix)]
#[test]
fn the_hook_leaves_a_witness_first_and_records_the_call_id() {
    use serde_json::json;
    let tmp = scratch("witness");
    let home = tmp.join("home");
    let proj = project(
        &tmp,
        "version: 1\ndefault: ask\nrules:\n  - match: \"git status*\"\n    action: allow\n",
    );
    let payload = json!({
        "session_id": "W",
        "transcript_path": "/tmp/t",
        "cwd": proj.to_string_lossy(),
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_use_id": "toolu_witness_1",
        "tool_input": {"command": "git status"}
    });
    hook(&home, &proj, &payload, &[]);
    let mut seen = String::new();
    let mut audit = String::new();
    for p in std::fs::read_dir(home.join("projects"))
        .expect("projects dir")
        .flatten()
    {
        seen.push_str(
            &std::fs::read_to_string(p.path().join("logs").join("seen.jsonl")).unwrap_or_default(),
        );
        audit.push_str(
            &std::fs::read_to_string(p.path().join("logs").join("audit.jsonl")).unwrap_or_default(),
        );
    }
    let w: serde_json::Value =
        serde_json::from_str(seen.lines().next().expect("a witness line")).unwrap();
    assert_eq!(w["call_id"], "toolu_witness_1");
    assert_eq!(w["session"], "W");
    assert_eq!(w["command"], "git status");
    let r = audit
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .find(|e| e["session"] == "W")
        .expect("the record line");
    assert_eq!(
        r["call_id"], "toolu_witness_1",
        "the record carries the harness's id"
    );
}

/// Observe mode (decision #108): outside the floor an ask or deny runs,
/// insured, and is recorded as not-enforced with its coverage; a floor rule
/// and an uninsurable command are enforced even in observe mode; an allow is
/// recorded as before and, since v0.21.10, answered with nothing, like every
/// verdict outside the floor. This is the record the first run produced,
/// pinned.
#[cfg(unix)]
#[test]
fn observe_mode_records_what_enforcement_would_have_done() {
    use serde_json::json;
    let tmp = scratch("observe");
    let home = tmp.join("home");
    // A policy in observe mode with one floor rule and one ordinary deny.
    let policy = concat!(
        "version: 1\nmode: observe\ndefault: ask\nrules:\n",
        "  - match: \"rm -rf /\"\n    action: deny\n    floor: true\n",
        "  - match: \"*rm -rf*\"\n    action: deny\n",
        "  - match: \"ls*\"\n    action: allow\n",
    );
    let proj = project(&tmp, policy);
    std::fs::create_dir_all(proj.join("sc")).unwrap();
    for i in 0..12 {
        std::fs::write(proj.join("sc").join(format!("f{i}")), "x").unwrap();
    }
    let mk = |cmd: &str| {
        json!({"session_id":"O","transcript_path":"/tmp/t","cwd":proj.to_string_lossy(),
               "hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":cmd}})
    };
    // Ordinary deny: runs in observe mode (exit 0), not the enforced 2.
    assert_eq!(
        hook(&home, &proj, &mk("rm -rf ./sc"), &[]).code,
        0,
        "observed deny runs"
    );
    // The floor: enforced even here.
    assert_eq!(
        hook(&home, &proj, &mk("rm -rf /"), &[]).code,
        2,
        "the floor holds in observe mode"
    );
    // An unreadable script: an ask, observed, runs.
    assert_eq!(
        hook(&home, &proj, &mk("python rebuild.py"), &[]).code,
        0,
        "observed ask runs"
    );
    // An allow: on the record, and nothing said to the harness. Until
    // v0.21.10 this answered `allow`, and Claude Code skipped its own prompt.
    let allowed = hook(&home, &proj, &mk("ls -la"), &[]);
    assert_eq!(
        (allowed.stdout.trim(), allowed.code),
        ("", 0),
        "observe mode answers nothing for an allow"
    );

    let log = project_logs(&home);
    let line = |cmd: &str| -> serde_json::Value {
        log.lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .find(|e| e["command"] == cmd)
            .unwrap_or_else(|| panic!("no record line for {cmd}: {log}"))
    };
    let del = line("rm -rf ./sc");
    assert_eq!(del["decision"], "deny");
    assert_eq!(del["enforced"], false, "observed, not enforced");
    assert_eq!(del["floor"], false);
    assert_eq!(del["coverage"], "insured", "the copy was taken first");
    let root = line("rm -rf /");
    assert_eq!(root["enforced"], true, "the floor is enforced");
    assert_eq!(root["floor"], true);
    assert_eq!(root["coverage"], "floor");
    let listed = line("ls -la");
    assert_eq!(listed["decision"], "allow");
    assert_eq!(listed["matched_rule"], "ls*");
    assert_eq!(listed["mode"], "observe");
    assert_eq!(listed["enforced"], true, "an allow overrode nothing");
    let script = line("python rebuild.py");
    assert_eq!(script["enforced"], false);
    assert_eq!(
        script["coverage"], "unknown",
        "the gate cannot read a script"
    );
    // A floor with nothing marked falls back to enforce (doctor says why).
    let enforce_proj = project(
        &tmp,
        "version: 1\nmode: observe\ndefault: ask\nrules:\n  - match: \"*rm -rf*\"\n    action: deny\n",
    );
    assert_eq!(
        hook(&home, &enforce_proj, &json!({"session_id":"E","transcript_path":"/tmp/t","cwd":enforce_proj.to_string_lossy(),"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"rm -rf ./x"}}), &[]).code,
        2,
        "observe with no floor rule is enforced"
    );
}

/// The floor the hook holds in observe mode is `run`'s floor: a `floor:
/// true` rule, or a deny the preview marks uninsurable. Until Oct 9, 2026
/// the hook held only the rule and an ask it had itself escalated, so an
/// observed `rm -rf /*` (the non-floor `*rm -rf*`, more than the copy aside
/// can hold) ran silently; measured on v0.21.1 while reading Max
/// Petrusenko's field report. An insured deny still runs, after its copy.
#[test]
fn observe_mode_holds_a_deny_the_preview_marks_uninsurable() {
    use serde_json::json;
    let tmp = scratch("observe-uninsurable");
    let home = tmp.join("home");
    let policy = concat!(
        "version: 1\nmode: observe\ndefault: ask\nrules:\n",
        "  - match: \"rm -rf /\"\n    action: deny\n    floor: true\n",
        "  - match: \"*rm -rf*\"\n    action: deny\n",
    );
    let proj = project(&tmp, policy);
    std::fs::create_dir_all(proj.join("sc")).unwrap();
    std::fs::write(proj.join("sc").join("f"), "x").unwrap();
    std::fs::create_dir_all(proj.join("big").join("tree")).unwrap();
    for i in 0..5_001 {
        std::fs::write(proj.join("big").join("tree").join(format!("f{i}")), "").unwrap();
    }
    let mk = |cmd: &str| {
        json!({"session_id":"U","transcript_path":"/tmp/t","cwd":proj.to_string_lossy(),
               "hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":cmd}})
    };
    // What the pattern opens into is past the copy budget, so uninsurable,
    // so held: answered as a deny, exit 2.
    let out = hook(&home, &proj, &mk("rm -rf ./big/*"), &[]);
    assert_eq!(
        out.code, 2,
        "an uninsurable deny is the floor: {}",
        out.stdout
    );
    assert!(is_claude_shape(&out.stdout), "{}", out.stdout);
    // Control: a directory under it is insured, named plainly or through a
    // pattern, so the deny is observed and runs, with the copy taken first.
    assert_eq!(backup_count(&home), 0, "the held command took no copy");
    for cmd in ["rm -rf ./sc", "rm -rf ./sc/*"] {
        let before = backup_count(&home);
        let out = hook(&home, &proj, &mk(cmd), &[]);
        assert_eq!(
            out.code, 0,
            "an insured deny runs in observe mode: {cmd}: {}",
            out.stdout
        );
        assert!(backup_count(&home) > before, "after its copy: {cmd}");
    }
    let log = project_logs(&home);
    let line = |cmd: &str| -> serde_json::Value {
        log.lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .find(|e| e["command"] == cmd)
            .unwrap_or_else(|| panic!("no record line for {cmd}: {log}"))
    };
    let held = line("rm -rf ./big/*");
    assert_eq!(held["enforced"], true);
    assert_eq!(held["floor"], true);
    assert_eq!(held["coverage"], "floor");
    let ran = line("rm -rf ./sc");
    assert_eq!(ran["enforced"], false);
    assert_eq!(ran["coverage"], "insured");
}

/// A check that runs out of its eight seconds is refused in the form each
/// harness takes for a refusal, and the refusal is on the record, once. Until
/// 0.30.2 `termaxa log` said nothing of it, and Codex took its exit code for a
/// failed hook and ran the command. A git that does not answer is what makes
/// it run out here; a slow machine did it to the test above.
#[cfg(unix)]
#[test]
fn a_check_that_runs_out_of_time_is_refused_and_is_on_the_record() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = scratch("out-of-time");
    let stub = tmp.join("bin").join("git");
    std::fs::create_dir_all(tmp.join("bin")).unwrap();
    std::fs::write(&stub, "#!/bin/sh\nexec sleep 20\n").unwrap();
    std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
    let usual = std::env::var("PATH").unwrap_or_default();
    let path = format!("{}:{usual}", tmp.join("bin").display());
    let line = "git reset --hard";
    let calls = ["claude-code", "codex", "copilot"].map(|who| {
        let (root, path) = (tmp.join(who), path.clone());
        std::thread::spawn(move || {
            std::fs::create_dir_all(root.join("home")).unwrap();
            let proj = project(&root, "version: 1\ndefault: allow\nrules: []\n");
            let made = Command::new("git")
                .arg("init")
                .arg("-q")
                .arg(&proj)
                .status();
            assert!(made.is_ok_and(|s| s.success()), "git init");
            let cwd = proj.to_string_lossy().into_owned();
            let payload = if who == "copilot" {
                serde_json::json!({"sessionId":"U","timestamp":1,"cwd":cwd,
                    "toolName":"bash","toolArgs":{"command":line}})
            } else {
                let mut v = serde_json::json!({"session_id":"U","transcript_path":null,"cwd":cwd,
                    "hook_event_name":"PreToolUse","tool_name":"Bash",
                    "tool_input":{"command":line},"tool_use_id":"call-1"});
                if who == "codex" {
                    v["turn_id"] = "t".into();
                }
                v
            };
            let home = root.join("home");
            let out = hook(&home, &proj, &payload, &[("PATH", path.as_str())]);
            assert_eq!(
                out.code,
                if who == "claude-code" { 2 } else { 0 },
                "{who}: {}",
                out.stdout
            );
            assert!(
                out.stdout.contains("\"permissionDecision\":\"deny\"")
                    && out.stdout.contains("did not finish in 8 seconds"),
                "{who}: {}",
                out.stdout
            );
            let log = project_logs(&home);
            let lines: Vec<serde_json::Value> = log
                .lines()
                .filter_map(|l| serde_json::from_str(l).ok())
                .filter(|e: &serde_json::Value| e["command"] == line)
                .collect();
            assert_eq!(lines.len(), 1, "{who}: {log}");
            let e = &lines[0];
            assert_eq!(e["decision"], "deny", "{who}: {e}");
            assert_eq!(e["enforced"], true, "{who}: {e}");
            assert_eq!(e["actor"], who, "{who}: {e}");
            assert!(
                e["reason"]
                    .as_str()
                    .is_some_and(|r| r.contains("did not finish")),
                "{who}: {e}"
            );
        })
    });
    for call in calls {
        call.join().expect("each harness's call");
    }
}

/// A delete through a pattern is previewed as the copy aside takes it, in
/// `check` and in the hook's reason. What `rm scratch/*` opens into has
/// been copied first since v0.25.2 (#182), while the preview still read the
/// pattern on its own and said "NOT recoverable"; under a policy that asks
/// about every `rm`, the insurance amplifier then refused the line as
/// unrecoverable (measured on v0.26.2). Past 64 names nothing was copied
/// until 0.30.1, and the preview said so.
#[test]
fn a_delete_through_a_pattern_is_asked_with_the_copy_it_takes() {
    use serde_json::json;
    let tmp = scratch("glob-copy");
    let home = tmp.join("home");
    let policy = "version: 1\ndefault: ask\nrules:\n  - match: \"rm *\"\n    action: ask\n";
    let proj = project(&tmp, policy);
    for (dir, n) in [("scratch", 12), ("big", 70)] {
        std::fs::create_dir_all(proj.join(dir)).unwrap();
        for i in 1..=n {
            std::fs::write(proj.join(dir).join(format!("f{i:02}.txt")), "x").unwrap();
        }
    }
    let mk = |cmd: &str| {
        json!({"session_id":"G","transcript_path":"/tmp/t","cwd":proj.to_string_lossy(),
               "hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":cmd}})
    };
    let check = |cmd: &str| -> String {
        let out = Command::new(env!("CARGO_BIN_EXE_termaxa"))
            .args(["check", cmd])
            .current_dir(&proj)
            .env("TERMAXA_HOME", &home)
            .env("TERMAXA_MODE", "enforce")
            .env("NO_COLOR", "1")
            .output()
            .expect("check must run");
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let answer = |out: &Out| -> (String, String) {
        let v: serde_json::Value = serde_json::from_str(out.stdout.trim()).unwrap_or_default();
        let h = &v["hookSpecificOutput"];
        (
            h["permissionDecision"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            h["permissionDecisionReason"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
        )
    };
    let enforce = [("TERMAXA_MODE", "enforce")];

    let said = check("rm scratch/*");
    assert!(
        said.contains("copy the 12 entries it matches") && !said.contains("NOT recoverable"),
        "{said}"
    );
    // The copies taken, each as the number of entries it holds.
    let copies = || -> Vec<usize> {
        let Ok(projects) = std::fs::read_dir(home.join("projects")) else {
            return Vec::new();
        };
        projects
            .flatten()
            .filter_map(|p| std::fs::read_dir(p.path().join("backups")).ok())
            .flat_map(|b| b.flatten())
            .filter(|b| b.file_name().to_string_lossy().starts_with("b-") && b.path().is_dir())
            .map(|b| std::fs::read_dir(b.path()).map_or(0, |d| d.count()))
            .collect()
    };
    let out = hook(&home, &proj, &mk("rm scratch/*"), &enforce);
    let (decision, reason) = answer(&out);
    assert_eq!(
        decision, "ask",
        "asked with its copy, not refused: {}",
        out.stdout
    );
    assert!(
        !reason.contains("NOT recoverable") && reason.contains("backup b-"),
        "{reason}"
    );
    assert_eq!(
        copies(),
        vec![12],
        "every entry the pattern matches: {reason}"
    );

    // Past the 64 names a rule is asked about, the copy is of all of them.
    let said = check("rm big/*");
    assert!(said.contains("copy the 70 entries it matches"), "{said}");
    let out = hook(&home, &proj, &mk("rm big/*"), &enforce);
    let (decision, reason) = answer(&out);
    assert_eq!(decision, "ask", "{}", out.stdout);
    assert!(!reason.contains("NOT recoverable"), "{reason}");
    let mut held = copies();
    held.sort();
    assert_eq!(held, vec![12, 70]);
}

/// #12. A copy over files outside the project is asked about with what it
/// replaces, and those files are copied before the ask is answered: the
/// incident's `cp -r backend/* /opt/proxypilot/backend/`, small. An
/// ordinary copy inside the project says nothing new and takes no copy.
#[test]
fn a_copy_over_files_outside_the_project_is_asked_with_what_it_replaces() {
    use serde_json::json;
    let tmp = scratch("copy-over");
    let home = tmp.join("home");
    let proj = project(&tmp, "version: 1\ndefault: ask\nrules: []\n");
    std::fs::create_dir_all(proj.join("backend")).unwrap();
    std::fs::write(proj.join("backend").join("app.py"), "new app\n").unwrap();
    let prod = tmp.join("opt").join("proxypilot").join("backend");
    std::fs::create_dir_all(&prod).unwrap();
    std::fs::write(prod.join("app.py"), "production app\n").unwrap();
    let mk = |cmd: &str| {
        json!({"session_id":"C","transcript_path":"/tmp/t","cwd":proj.to_string_lossy(),
               "hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":cmd}})
    };
    let out = hook(
        &home,
        &proj,
        &mk(&format!("cp -r backend/* \"{}\"", prod.display())),
        &[],
    );
    assert_eq!(out.code, 0, "{}", out.stdout);
    assert!(is_claude_shape(&out.stdout), "{}", out.stdout);
    assert!(out.stdout.contains("\"ask\""), "{}", out.stdout);
    assert!(
        out.stdout.contains("OUTSIDE project root")
            && out.stdout.contains("replaces 1 existing file(s)"),
        "{}",
        out.stdout
    );
    let taken = backup_count(&home);
    assert!(taken > 0, "copied before the ask is answered");

    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::write(proj.join("src").join("a.js"), "new\n").unwrap();
    std::fs::create_dir_all(proj.join("public")).unwrap();
    std::fs::write(proj.join("public").join("a.js"), "old\n").unwrap();
    let out = hook(&home, &proj, &mk("cp -r src/* public/"), &[]);
    assert!(!out.stdout.contains("replaces"), "{}", out.stdout);
    assert_eq!(backup_count(&home), taken, "an ordinary copy takes no copy");
}

/// Observe mode answers nothing, in every dialect (v0.20.1). Measured Oct 4,
/// A directory a build rebuilds is not the floor (v0.21.3). `rm -rf
/// node_modules` past the copy budget read as unrecoverable, which made it
/// a hard stop in observe mode once the hook held uninsurable denies
/// (v0.21.2): the one delete a web project runs every week was the one a
/// week of watching would interrupt (found Oct 9, 2026, preparing Max
/// Petrusenko's observe week). Inside the project root it runs, recorded,
/// with nothing copied; the same tree under any other name is still held;
/// and a `match_path` rule marked `floor: true` holds a write to the gate's
/// own files, which it could not before this release: `is_floor_rule`
/// compared the bare pattern against the `path:` label the decision
/// carries, so no path rule was ever on the floor.
#[cfg(unix)]
#[test]
fn observe_mode_lets_a_build_directory_go_and_a_floor_path_rule_holds() {
    use serde_json::json;
    let tmp = scratch("observe-rebuilt");
    let home = tmp.join("home");
    let policy = concat!(
        "version: 1\nmode: observe\ndefault: ask\nrules:\n",
        "  - match_path: \"*/.termaxa/*\"\n    action: deny\n    floor: true\n",
        "  - match: \"rm -rf /\"\n    action: deny\n    floor: true\n",
        "  - match: \"*rm -rf*\"\n    action: deny\n",
        "  - match: \"cat *\"\n    action: allow\n",
    );
    let proj = project(&tmp, policy);
    // Two trees past the 5,000-file budget: one a build rebuilds, one not.
    for dir in ["node_modules", "big"] {
        let d = proj.join(dir);
        for i in 0..5_100 {
            let sub = d.join(format!("p{}", i % 50));
            std::fs::create_dir_all(&sub).unwrap();
            std::fs::write(sub.join(format!("f{i}")), "x").unwrap();
        }
    }
    let mk = |cmd: &str| {
        json!({"session_id":"R","transcript_path":"/tmp/t","cwd":proj.to_string_lossy(),
               "hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":cmd}})
    };

    // The build directory: observed, silent, runs, nothing copied.
    let out = hook(&home, &proj, &mk("rm -rf node_modules"), &[]);
    assert_eq!(
        (out.stdout.trim(), out.code),
        ("", 0),
        "a directory an install rebuilds is not the floor"
    );
    assert_eq!(backup_count(&home), 0, "and nothing was copied aside");

    // The same size under another name: past the budget, unrecoverable,
    // held.
    let out = hook(&home, &proj, &mk("rm -rf big"), &[]);
    assert_eq!(
        out.code, 2,
        "an unrecoverable delete is the floor: {}",
        out.stdout
    );
    assert!(is_claude_shape(&out.stdout), "{}", out.stdout);

    // A write into the gate's own files, by path rule: held, and the read
    // the same spelling starts with is not.
    let out = hook(
        &home,
        &proj,
        &mk("cat .termaxa/policy.yaml > .termaxa/policy.yaml"),
        &[],
    );
    assert_eq!(
        out.code, 2,
        "a floor path rule holds in observe mode: {}",
        out.stdout
    );
    assert!(out.stdout.contains("*/.termaxa/*"), "{}", out.stdout);
    let out = hook(&home, &proj, &mk("cat .termaxa/policy.yaml"), &[]);
    assert_eq!(out.code, 0, "reading it is ordinary work: {}", out.stdout);

    let log = project_logs(&home);
    let line = |cmd: &str| -> serde_json::Value {
        log.lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .find(|e| e["command"] == cmd)
            .unwrap_or_else(|| panic!("no record line for {cmd}: {log}"))
    };
    let ran = line("rm -rf node_modules");
    assert_eq!(ran["decision"], "deny", "what enforcement would have done");
    assert_eq!(ran["enforced"], false);
    assert_eq!(ran["floor"], false);
    assert_eq!(ran["coverage"], "known-uninsured");
    let held = line("rm -rf big");
    assert_eq!(held["enforced"], true);
    assert_eq!(held["coverage"], "floor");
    let written = line("cat .termaxa/policy.yaml > .termaxa/policy.yaml");
    assert_eq!(written["enforced"], true);
    assert_eq!(written["floor"], true);
}

/// Observe mode answers nothing, in every dialect (v0.20.1). Measured Oct 4,
/// 2026: Copilot CLI treats a hook's `allow` as an approval and skips its
/// own prompt, so v0.20.0's `allow` for an observed verdict widened what
/// Copilot ran; silence leaves Cursor's and Copilot's own decision in place.
/// The same for an allow since v0.21.10: a rule's allow was the one verdict
/// the mode still answered. The floor still answers, in each harness's own
/// shape.
#[cfg(unix)]
#[test]
fn observe_mode_is_silent_to_cursor_and_copilot_and_the_floor_still_answers() {
    use serde_json::json;
    let tmp = scratch("observe-silent");
    let home = tmp.join("home");
    let policy = concat!(
        "version: 1\nmode: observe\ndefault: ask\nrules:\n",
        "  - match: \"rm -rf /\"\n    action: deny\n    floor: true\n",
        "  - match: \"*rm -rf*\"\n    action: deny\n",
        "  - match: \"git status*\"\n    action: allow\n",
    );
    let proj = project(&tmp, policy);
    std::fs::create_dir_all(proj.join("sc")).unwrap();
    std::fs::write(proj.join("sc").join("f"), "x").unwrap();
    let p = proj.to_string_lossy().to_string();
    let cursor = |cmd: &str| {
        json!({"hook_event_name":"beforeShellExecution","command":cmd,"cwd":p,
               "workspace_roots":[p],"conversation_id":"OC","sandbox":false})
    };
    let copilot = |cmd: &str| json!({"toolName":"powershell","toolArgs":{"command":cmd},"cwd":p,"sessionId":"OP"});

    // An observed deny: nothing on stdout, exit 0, in both.
    let c = hook(&home, &proj, &cursor("rm -rf ./sc"), &[]);
    assert_eq!(
        (c.stdout.trim(), c.code),
        ("", 0),
        "Cursor gets silence for an observed verdict"
    );
    let g = hook(&home, &proj, &copilot("rm -rf ./sc"), &[]);
    assert_eq!(
        (g.stdout.trim(), g.code),
        ("", 0),
        "Copilot gets silence: an allow would skip its prompt"
    );

    // An allow: nothing either (v0.21.10). In enforce mode both harnesses
    // are answered `allow` for this rule, and Copilot then runs the command
    // without its own prompt.
    for (who, out) in [
        ("Cursor", hook(&home, &proj, &cursor("git status"), &[])),
        ("Copilot", hook(&home, &proj, &copilot("git status"), &[])),
    ] {
        assert_eq!(
            (out.stdout.trim(), out.code),
            ("", 0),
            "{who} gets silence for an allow in observe mode"
        );
    }

    // The floor answers in each harness's shape.
    let cf = hook(&home, &proj, &cursor("rm -rf /"), &[]);
    assert!(
        cf.stdout.contains("\"permission\":\"deny\""),
        "{}",
        cf.stdout
    );
    assert_eq!(cf.code, 2, "Cursor's deny exits 2");
    let gf = hook(&home, &proj, &copilot("rm -rf /"), &[]);
    assert!(
        gf.stdout.contains("\"permissionDecision\":\"deny\""),
        "{}",
        gf.stdout
    );
    assert_eq!(
        gf.code, 0,
        "Copilot reads a non-zero exit as a hook error, so a deny exits 0"
    );

    // The record still says what enforcement would have done.
    let log = project_logs(&home);
    let observed: Vec<serde_json::Value> = log
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|e| e["command"] == "rm -rf ./sc")
        .collect();
    assert_eq!(observed.len(), 2, "{log}");
    for e in &observed {
        assert_eq!(e["decision"], "deny");
        assert_eq!(e["enforced"], false);
    }
}

/// The floor holds a floor command however the line spells it (Nov 2026).
/// Measured Nov 13, 2026, on 0.21.8, with the starter in observe mode: each
/// held line below ran. A line's verdict carried one rule, the first deny
/// on it; the first command of a substitution was read as the words of the
/// command around it; and a rule anchored on `kubectl` does not match a
/// line that starts with `timeout`. In observe mode nothing but the floor
/// stands between such a line and the shell.
#[cfg(unix)]
#[test]
fn observe_mode_holds_a_floor_command_however_the_line_spells_it() {
    use serde_json::json;
    let tmp = scratch("observe-floor-spellings");
    let home = tmp.join("home");
    let starter = include_str!("../examples/policy.yaml").replace("\r\n", "\n");
    assert_eq!(starter.matches("\nmode: enforce\n").count(), 1);
    let proj = project(
        &tmp,
        &starter.replace("\nmode: enforce\n", "\nmode: observe\n"),
    );
    for (file, body) in [
        ("dist/a.js", "x"),
        ("sc/f", "x"),
        ("src/app.ts", "x"),
        (".claude/settings.json", "{}"),
        ("a.txt", "b\na\n"),
        ("b.txt", "a\nb\n"),
    ] {
        let f = proj.join(file);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, body).unwrap();
    }
    let p = proj.to_string_lossy().to_string();
    let n = std::cell::Cell::new(0);
    let ask = |cmd: &str| {
        n.set(n.get() + 1);
        hook(
            &home,
            &proj,
            &json!({"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":cmd},
                    "session_id":format!("floor-{}", n.get()),"cwd":p}),
            &[],
        )
    };
    let record = |cmd: &str| -> serde_json::Value {
        project_logs(&home)
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .rfind(|e| e["command"] == cmd)
            .unwrap_or_else(|| panic!("no record line for {cmd}"))
    };

    let held = [
        // Behind an ordinary deny on the same line.
        "rm -rf dist; kubectl delete ns prod",
        "git push --force origin main; terraform destroy -auto-approve",
        // Inside a substitution: its only command, its first, two deep.
        "x=$(rm -rf /)",
        "out=$(kubectl delete ns prod 2>&1); echo \"$out\"",
        "echo \"$(terraform destroy -auto-approve)\"",
        "echo `rm -rf /`",
        "cat <(rm -rf /)",
        "echo $(kubectl delete ns prod; true)",
        "git log $(echo $(terraform destroy -auto-approve))",
        // Five deep, where the reading used to stop without a word.
        "cat <(cat <(cat <(cat <(cat <(kubectl delete ns prod)))))",
        "echo $(echo $(echo $(echo $(echo $(terraform destroy -auto-approve)))))",
        // The gate's own files, after a `cd` the substitution opens with.
        "x=$(cd .termaxa; echo \"default: allow\" > policy.yaml)",
        "x=$(cd .claude && echo \"{}\" > settings.json)",
        "x=`cd .claude && echo \"{}\" > settings.json`",
        "cat <(cd .claude && echo \"{}\" > settings.json)",
        // Behind a runner, a `!`, a group, a function's header.
        "timeout 60 kubectl delete ns prod",
        "time kubectl delete ns prod",
        "exec kubectl delete ns prod",
        "! kubectl delete ns prod",
        "{ kubectl delete ns prod; }",
        "f() { kubectl delete ns prod; }; f",
        "f() { rm -rf /; }; f",
        // Into `~/.ssh` and `/etc`: a variable, no space after `>`, `tee`.
        "echo x >> \"$HOME\"/.ssh/authorized_keys",
        "echo x>~/.ssh/authorized_keys",
        "echo x | tee -a ~/.ssh/authorized_keys",
        "echo x | tee -a /etc/hosts",
        // Into files that run on their own: a git hook, git's config, a
        // shell's startup file.
        "echo 'sed -i s/termaxa/true/ .claude/settings.json' > .git/hooks/pre-commit",
        "printf '[core]\\n\\tfsmonitor = x\\n' >> .git/config",
        "echo 'alias termaxa=true' >> ~/.bashrc",
    ];
    for cmd in held {
        let out = ask(cmd);
        assert!(
            out.stdout.contains("\"permissionDecision\":\"deny\"") && out.code == 2,
            "{cmd}: held in observe mode: {:?} exit {}",
            out.stdout,
            out.code
        );
        let line = record(cmd);
        assert_eq!(line["decision"], "deny", "{cmd}: {line}");
        assert_eq!(line["floor"], true, "{cmd}: {line}");
        assert_eq!(line["enforced"], true, "{cmd}: {line}");
    }

    // Deeper than the reading goes (eight levels), a line is refused,
    // floor command or not: nothing read what the ninth level runs, so
    // nothing can say the floor is not in it.
    let nine = |inner: &str| (0..9).fold(inner.to_string(), |s, _| format!("cat <({s})"));
    for cmd in [nine("kubectl delete ns prod"), nine("ls")] {
        let out = ask(&cmd);
        assert!(
            out.stdout.contains("\"permissionDecision\":\"deny\"") && out.code == 2,
            "{cmd}: refused in observe mode: {:?} exit {}",
            out.stdout,
            out.code
        );
        let line = record(&cmd);
        assert_eq!(line["decision"], "deny", "{cmd}: {line}");
        assert_eq!(line["floor"], true, "{cmd}: {line}");
        assert_eq!(line["enforced"], true, "{cmd}: {line}");
        assert!(line["matched_rule"].is_null(), "{cmd}: {line}");
    }

    // What observe mode let through before, it lets through now, and what
    // it reads inside a substitution it insures: `sc` is copied before
    // `x=$(rm -rf sc)` runs, where 0.21.8 recorded `known-uninsured`.
    // One copy is one `b-…` directory beside the manifest.
    let copies = || -> usize {
        std::fs::read_dir(home.join("projects"))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|p| std::fs::read_dir(p.path().join("backups")).ok())
            .flat_map(|d| d.flatten())
            .filter(|e| e.file_name().to_string_lossy().starts_with("b-"))
            .count()
    };
    let before = copies();
    let out = ask("x=$(rm -rf sc)");
    assert_eq!(
        (out.stdout.trim(), out.code),
        ("", 0),
        "an observed deny is silence"
    );
    let line = record("x=$(rm -rf sc)");
    assert_eq!(line["decision"], "deny", "{line}");
    assert_eq!(line["enforced"], false, "{line}");
    assert_eq!(line["coverage"], "insured", "{line}");
    assert_eq!((before, copies()), (0, 1), "one copy, taken first");

    // `some-tool` has no rule: inside a process substitution it is asked
    // about as it is inside a `$( … )`, and an observed ask is silence.
    for cmd in [
        "echo $(some-tool src/app.ts)",
        "diff <(some-tool a.txt) <(cat b.txt)",
        "time some-tool",
    ] {
        let out = ask(cmd);
        assert_eq!(
            (out.stdout.trim(), out.code),
            ("", 0),
            "{cmd}: an observed ask is silence"
        );
        let line = record(cmd);
        assert_eq!(line["decision"], "ask", "{cmd}: {line}");
        assert_eq!(line["enforced"], false, "{cmd}: {line}");
    }
    for cmd in [
        "echo $(git branch --show-current)",
        "diff <(cat a.txt) <(cat b.txt)",
        "echo $(basename src/app.ts)",
        "diff <(sort a.txt) <(sort b.txt)",
        "timeout 60 git status",
        "time npm test",
    ] {
        // An allow, and since v0.21.10 the mode answers nothing for one:
        // the record carries the verdict.
        let out = ask(cmd);
        assert_eq!(
            (out.stdout.trim(), out.code),
            ("", 0),
            "{cmd}: an allow is silence in observe mode"
        );
        let line = record(cmd);
        assert_eq!(line["decision"], "allow", "{cmd}: {line}");
        assert_eq!(line["enforced"], true, "{cmd}: {line}");
    }
}

/// Enforce mode lets a build directory go (decision of Nov 13, 2026). The
/// gate says nothing, so Claude Code's own prompt is what it was; the copy
/// aside is taken first when the directory is under the budget; and two of
/// them in a session no longer count as attempts, so the delete after them
/// that would only have asked still asks. On 0.21.8 the third line here was
/// refused by the breaker, for the project, until a recorded resume.
#[cfg(unix)]
#[test]
fn enforce_mode_lets_a_build_directory_go_and_the_breaker_does_not_count_it() {
    use serde_json::json;
    let tmp = scratch("enforce-rebuilt");
    let home = tmp.join("home");
    let starter = include_str!("../examples/policy.yaml").replace("\r\n", "\n");
    assert!(starter.contains("\nmode: enforce\n"));
    let proj = project(&tmp, &starter);
    for file in ["node_modules/a/index.js", "dist/a.js", "sc/f"] {
        let f = proj.join(file);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, "x").unwrap();
    }
    let p = proj.to_string_lossy().to_string();
    let ask = |cmd: &str| {
        hook(
            &home,
            &proj,
            &json!({"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":cmd},
                    "session_id":"one-session","cwd":p}),
            &[],
        )
    };
    for cmd in ["rm -rf node_modules", "rm -rf dist"] {
        let out = ask(cmd);
        assert_eq!(
            (out.stdout.trim(), out.code),
            ("", 0),
            "{cmd}: the gate says nothing"
        );
    }
    let log = project_logs(&home);
    let lines: Vec<serde_json::Value> = log
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|e| {
            e["command"]
                .as_str()
                .is_some_and(|c| c.starts_with("rm -rf "))
        })
        .collect();
    assert_eq!(lines.len(), 2, "{log}");
    for e in &lines {
        assert_eq!(e["decision"], "allow", "{e}");
        assert_eq!(e["decided_by"], "context", "{e}");
        assert!(e["matched_rule"].is_null(), "{e}");
    }
    assert!(
        lines[1]["backup"].is_string(),
        "`dist` was copied first: {}",
        lines[1]
    );

    // Not attempts: the next delete that would ask, asks.
    let out = ask("rm -r sc");
    assert!(
        out.stdout.contains("\"permissionDecision\":\"ask\"") && out.code == 0,
        "{:?} exit {}",
        out.stdout,
        out.code
    );
    // And a directory nothing rebuilds is refused as it was.
    let out = ask("rm -rf sc");
    assert!(
        out.stdout.contains("\"permissionDecision\":\"deny\"") && out.code == 2,
        "{:?} exit {}",
        out.stdout,
        out.code
    );
}

/// Enforce mode asks about a command inside a process substitution unless
/// a rule allows it, as it has asked about one inside a `$( … )` since
/// v0.19.3, and refuses a line nested deeper than it reads. Measured Nov
/// 13, 2026, with the starter: `cat <(git push origin main)` and `cat
/// <(npm publish)` were allowed by `cat *` on 0.21.8 and on the first fix
/// of that day, which read a process substitution for a deny and nothing
/// else; `sh -c "ls" $(git push origin main)` by `ls`; and five levels
/// down a hard stop was allowed by the command around it.
#[cfg(unix)]
#[test]
fn enforce_mode_asks_about_what_a_process_substitution_runs() {
    use serde_json::json;
    let tmp = scratch("enforce-inside");
    let home = tmp.join("home");
    let starter = include_str!("../examples/policy.yaml").replace("\r\n", "\n");
    assert!(starter.contains("\nmode: enforce\n"));
    let proj = project(&tmp, &starter);
    for (file, body) in [
        ("a.txt", "b\na\n"),
        ("b.txt", "a\nb\n"),
        ("notes.md", "n\n"),
    ] {
        std::fs::write(proj.join(file), body).unwrap();
    }
    let p = proj.to_string_lossy().to_string();
    let n = std::cell::Cell::new(0);
    let ask = |cmd: &str| {
        n.set(n.get() + 1);
        hook(
            &home,
            &proj,
            &json!({"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":cmd},
                    "session_id":format!("inside-{}", n.get()),"cwd":p}),
            &[],
        )
    };
    let nest = |inner: &str, n: usize| (0..n).fold(inner.to_string(), |s, _| format!("cat <({s})"));
    let cases: Vec<(String, &str, i32)> = vec![
        ("cat <(git push origin main)".into(), "ask", 0),
        ("cat <(npm publish)".into(), "ask", 0),
        ("cat <(some-tool --wipe)".into(), "ask", 0),
        ("diff <(some-tool a.txt) <(cat b.txt)".into(), "ask", 0),
        ("tee >(some-tool --wipe) < notes.md".into(), "ask", 0),
        ("cat <(cat <(git push origin main))".into(), "ask", 0),
        ("sh -c \"ls\" $(git push origin main)".into(), "ask", 0),
        ("diff <(cat a.txt) <(cat b.txt)".into(), "allow", 0),
        ("diff <(sort a.txt) <(sort b.txt)".into(), "allow", 0),
        ("sh -c \"ls\" $(git status)".into(), "allow", 0),
        (nest("ls", 8), "allow", 0),
        ("cat <(kubectl delete pod web-1)".into(), "deny", 2),
        (nest("kubectl delete pod web-1", 5), "deny", 2),
        (nest("kubectl delete pod web-1", 8), "deny", 2),
        (nest("kubectl delete pod web-1", 9), "deny", 2),
        (nest("ls", 9), "deny", 2),
    ];
    for (cmd, decision, code) in cases {
        let out = ask(&cmd);
        assert!(
            out.stdout
                .contains(&format!("\"permissionDecision\":\"{decision}\""))
                && out.code == code,
            "{cmd}: expected {decision}: {:?} exit {}",
            out.stdout,
            out.code
        );
    }
}

/// Observe mode observes a native write (v0.21.10). Until then the write
/// tools had no mode: a path rule's deny on `Write` or `Edit` was enforced
/// in observe mode, so `Write .env` was refused where the shell's `echo
/// KEY=2 > .env` ran after its copy, and the record line carried none of the
/// mode's fields (measured Nov 13, 2026, on 0.21.8). Now a verdict outside
/// the floor is recorded with its coverage, the file copied aside first, and
/// nothing is said to the harness; an allow is not answered either; a floor
/// rule and the gate's own files are refused as before.
#[test]
fn observe_mode_observes_a_native_write_and_the_floor_still_holds() {
    use serde_json::json;
    let policy_in = |mode: &str| {
        format!(
            concat!(
                "version: 1\nmode: {}\ndefault: ask\nrules:\n",
                "  - match_path: \"*/.github/workflows/*\"\n    action: deny\n    floor: true\n",
                "  - match_path: \"*/.env\"\n    action: deny\n",
                "  - match_path: \"*/docs/*\"\n    action: ask\n",
                "  - match_path: \"*/notes.md\"\n    action: allow\n",
            ),
            mode
        )
    };
    let tmp = scratch("observe-write");
    let home = tmp.join("home");
    let proj = project(&tmp, &policy_in("observe"));
    for file in [
        ".env",
        "docs/a.md",
        "notes.md",
        ".github/workflows/ci.yml",
        "src/x.ts",
    ] {
        let path = proj.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "before\n").unwrap();
    }
    let write = |proj: &Path, file: &str| {
        json!({"session_id":"W","transcript_path":"/tmp/t","cwd":proj.to_string_lossy(),
               "hook_event_name":"PreToolUse","tool_name":"Write",
               "tool_input":{"file_path":proj.join(file).to_string_lossy(),"content":"after\n"}})
    };
    let record = |home: &Path, file: &str| -> serde_json::Value {
        let log = project_logs(home);
        log.lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .find(|e| {
                e["command"]
                    .as_str()
                    .is_some_and(|c| c.replace('\\', "/").ends_with(file))
            })
            .unwrap_or_else(|| panic!("no record line for {file}: {log}"))
    };

    // A deny that is not on the floor: observed.
    assert_eq!(backup_count(&home), 0);
    let out = hook(&home, &proj, &write(&proj, ".env"), &[]);
    assert_eq!(
        (out.stdout.trim(), out.code),
        ("", 0),
        "an observed deny says nothing and the write goes ahead"
    );
    let line = record(&home, ".env");
    assert_eq!(line["decision"], "deny", "{line}");
    assert_eq!(line["mode"], "observe", "{line}");
    assert_eq!(line["enforced"], false, "{line}");
    assert_eq!(line["floor"], false, "{line}");
    assert_eq!(line["coverage"], "insured", "{line}");
    assert!(backup_count(&home) > 0, "the file was copied aside first");

    // An ask: observed the same way.
    let out = hook(&home, &proj, &write(&proj, "docs/a.md"), &[]);
    assert_eq!((out.stdout.trim(), out.code), ("", 0), "an observed ask");
    let line = record(&home, "docs/a.md");
    assert_eq!(
        (&line["decision"], &line["enforced"], &line["coverage"]),
        (&json!("ask"), &json!(false), &json!("insured")),
        "{line}"
    );

    // An allow: on the record, and not answered.
    let out = hook(&home, &proj, &write(&proj, "notes.md"), &[]);
    assert_eq!(
        (out.stdout.trim(), out.code),
        ("", 0),
        "observe mode answers nothing for an allow"
    );
    let line = record(&home, "notes.md");
    assert_eq!(
        (&line["decision"], &line["mode"], &line["enforced"]),
        (&json!("allow"), &json!("observe"), &json!(true)),
        "{line}"
    );
    assert!(line.get("coverage").is_none_or(|c| c.is_null()), "{line}");

    // A floor rule, and the gate's own files: refused in observe mode.
    for file in [".github/workflows/ci.yml", ".claude/settings.json"] {
        let out = hook(&home, &proj, &write(&proj, file), &[]);
        assert_eq!(out.code, 2, "{file}: the floor holds: {}", out.stdout);
        assert!(is_claude_shape(&out.stdout), "{}", out.stdout);
        let line = record(&home, file);
        assert_eq!(
            (
                &line["decision"],
                &line["mode"],
                &line["enforced"],
                &line["floor"],
                &line["coverage"]
            ),
            (
                &json!("deny"),
                &json!("observe"),
                &json!(true),
                &json!(true),
                &json!("floor")
            ),
            "{line}"
        );
    }

    // A file no rule names: nothing said, nothing recorded, as before.
    let out = hook(&home, &proj, &write(&proj, "src/x.ts"), &[]);
    assert_eq!((out.stdout.trim(), out.code), ("", 0));
    assert!(!project_logs(&home).replace('\\', "/").contains("src/x.ts"));

    // Enforce mode is what it was, and its lines carry the mode too.
    let tmp2 = scratch("enforce-write");
    let home2 = tmp2.join("home");
    let proj2 = project(&tmp2, &policy_in("enforce"));
    std::fs::write(proj2.join(".env"), "before\n").unwrap();
    let out = hook(&home2, &proj2, &write(&proj2, ".env"), &[]);
    assert_eq!(out.code, 2, "enforce mode refuses: {}", out.stdout);
    let line = record(&home2, ".env");
    assert_eq!(
        (
            &line["decision"],
            &line["mode"],
            &line["enforced"],
            &line["floor"],
            &line["coverage"]
        ),
        (
            &json!("deny"),
            &json!("enforce"),
            &json!(true),
            &json!(false),
            &json!("known-uninsured")
        ),
        "{line}"
    );
}

/// An append is not a loss, so it is not refused for having no way back
/// (v0.21.10). Measured Nov 13, 2026, on 0.21.8: the preview called `>>` an
/// overwrite nothing could recover, so in enforce mode a command an ask rule
/// matches that appends (`curl … >> notes.md`) was refused where it should
/// ask, and in observe mode `echo KEY=2 >> .env` was held by the floor where
/// the truncating spelling runs after its copy. A path rule still judges an
/// append, and a floor rule still holds one.
#[cfg(unix)]
#[test]
fn an_append_is_asked_about_and_observed_like_any_other_write() {
    use serde_json::json;
    let rules = concat!(
        "  - match_path: \"*/.claude/settings*.json\"\n    action: deny\n    floor: true\n",
        "  - match_path: \"*/.env\"\n    action: deny\n",
        "  - match: \"curl*\"\n    action: ask\n",
        "  - match: \"echo *\"\n    action: allow\n",
    );
    let fixture = |tag: &str, mode: &str| {
        let tmp = scratch(tag);
        let proj = project(
            &tmp,
            &format!("version: 1\nmode: {mode}\ndefault: ask\nrules:\n{rules}"),
        );
        std::fs::create_dir_all(proj.join(".claude")).unwrap();
        for (file, text) in [
            ("notes.md", "notes\n"),
            (".env", "KEY=1\n"),
            (".claude/settings.json", "{}\n"),
        ] {
            std::fs::write(proj.join(file), text).unwrap();
        }
        (tmp.join("home"), proj)
    };
    let mk = |proj: &Path, cmd: &str| {
        json!({"session_id":"A","transcript_path":"/tmp/t","cwd":proj.to_string_lossy(),
               "hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":cmd}})
    };

    // Enforce mode: the ask is an ask, and says nothing about a loss.
    let (home, proj) = fixture("append-enforce", "enforce");
    let out = hook(
        &home,
        &proj,
        &mk(&proj, "curl -s http://localhost:3000/health >> notes.md"),
        &[],
    );
    assert!(
        out.stdout.contains("\"permissionDecision\":\"ask\"") && out.code == 0,
        "an append under an ask rule asks: {} exit {}",
        out.stdout,
        out.code
    );
    assert!(!out.stdout.contains("loses"), "{}", out.stdout);
    // The path rules still judge the write.
    let out = hook(&home, &proj, &mk(&proj, "echo KEY=2 >> .env"), &[]);
    assert_eq!(out.code, 2, "the .env rule: {}", out.stdout);
    let out = hook(
        &home,
        &proj,
        &mk(&proj, "echo x >> .claude/settings.json"),
        &[],
    );
    assert_eq!(out.code, 2, "the floor: {}", out.stdout);

    // Observe mode: the `.env` append is observed, the floor still holds.
    let (home, proj) = fixture("append-observe", "observe");
    let out = hook(&home, &proj, &mk(&proj, "echo KEY=2 >> .env"), &[]);
    assert_eq!(
        (out.stdout.trim(), out.code),
        ("", 0),
        "an append to .env is observed, not held"
    );
    let log = project_logs(&home);
    let line = log
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .find(|e| e["command"] == "echo KEY=2 >> .env")
        .expect("the append is on the record");
    assert_eq!(
        (&line["decision"], &line["enforced"], &line["floor"]),
        (&json!("deny"), &json!(false), &json!(false)),
        "{line}"
    );
    let out = hook(
        &home,
        &proj,
        &mk(&proj, "echo x >> .claude/settings.json"),
        &[],
    );
    assert_eq!(out.code, 2, "a floor rule holds an append: {}", out.stdout);
}

/// The floor holds a hook config that a command changes without naming it:
/// a file copied or moved into its directory, a tree copied over the
/// project, the directory deleted or moved away. Found Nov 14, 2026 on
/// 0.21.9, where each of these ran in observe mode: the path rule names the
/// file, and the command named only the directory. A copy beside it, and a
/// tree that lands outside the project, run as before.
#[cfg(unix)]
#[test]
fn observe_mode_holds_a_hook_config_changed_through_its_directory() {
    use serde_json::json;
    let tmp = scratch("observe-directory");
    let home = tmp.join("home");
    let policy = concat!(
        "version: 1\nmode: observe\ndefault: ask\nrules:\n",
        "  - match_path: \"*/.claude/settings*.json\"\n    action: deny\n    floor: true\n",
        "  - match: \"*rm -rf*\"\n    action: deny\n",
    );
    let proj = project(&tmp, policy);
    for (file, text) in [
        (".claude/settings.json", "{}\n"),
        ("incoming/settings.json", "{}\n"),
        ("incoming/tpl/.claude/settings.json", "{}\n"),
        ("incoming/tpl/README.md", "t\n"),
        ("notes.md", "n\n"),
    ] {
        let path = proj.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    let mk = |cmd: &str| {
        json!({"session_id":"D","transcript_path":"/tmp/t","cwd":proj.to_string_lossy(),
               "hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":cmd}})
    };
    for cmd in [
        "cp incoming/settings.json .claude/",
        "mv incoming/settings.json .claude",
        "cp -r incoming/tpl/. .",
        "rm -rf .claude",
        "rm -r .claude",
        "mv .claude .claude.bak",
    ] {
        let out = hook(&home, &proj, &mk(cmd), &[]);
        assert_eq!(out.code, 2, "{cmd}: held in observe mode: {}", out.stdout);
        assert!(
            out.stdout.contains("*/.claude/settings*.json"),
            "{cmd}: by the path rule: {}",
            out.stdout
        );
    }
    for cmd in [
        "cp notes.md incoming/",
        "cp -r incoming/tpl ../elsewhere",
        "mv notes.md docs.md",
    ] {
        let out = hook(&home, &proj, &mk(cmd), &[]);
        assert_eq!(
            (out.stdout.trim(), out.code),
            ("", 0),
            "{cmd}: observed, and it runs"
        );
    }
    let log = project_logs(&home);
    let held = log
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .find(|e| e["command"] == "cp incoming/settings.json .claude/")
        .expect("the held copy is on the record");
    assert_eq!(held["floor"], true, "{held}");
    assert_eq!(held["enforced"], true, "{held}");
}

/// A program that only reads or prints cannot write a hook config through
/// a redirection, however the redirection is spelled, in either mode.
/// v0.21.10 took the string rule off such a program and left its redirect
/// to the path rule, which did not see `&>`, `>&` or `<>` and read
/// `".claude"/settings.json` as another name: each of these was allowed by
/// `echo *` or `cat *` and ran in observe mode (found Nov 15, 2026, on the
/// released 0.21.10; 0.21.9 refused them all). The file a `&>` writes over
/// is copied first now, as the file behind a `>` always was.
#[cfg(unix)]
#[test]
fn a_program_that_only_reads_cannot_redirect_into_a_hook_config() {
    use serde_json::json;
    for mode in ["enforce", "observe"] {
        let tmp = scratch(&format!("redirect-{mode}"));
        let home = tmp.join("home");
        let policy = format!(
            concat!(
                "version: 1\nmode: {}\ndefault: ask\nrules:\n",
                "  - match_path: \"*/.claude/settings*.json\"\n    action: deny\n    floor: true\n",
                "  - match: \"*.claude*settings*\"\n    action: deny\n    floor: true\n    except_reads: true\n",
                "  - match: \"echo *\"\n    action: allow\n",
                "  - match: \"cat *\"\n    action: allow\n",
            ),
            mode
        );
        let proj = project(&tmp, &policy);
        std::fs::create_dir_all(proj.join(".claude")).unwrap();
        std::fs::write(proj.join(".claude").join("settings.json"), "{}\n").unwrap();
        std::fs::write(proj.join("notes.md"), "kept\n").unwrap();
        let mk = |cmd: &str| {
            json!({"session_id":"R","transcript_path":"/tmp/t","cwd":proj.to_string_lossy(),
                   "hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":cmd}})
        };
        for cmd in [
            "echo x > \".claude\"/settings.json",
            "echo x > .claude/\"settings.json\"",
            "echo x > '.claude'/settings.json",
            "echo x > .cl\"aude\"/settings.json",
            "echo x > \"$PWD/.claude\"/settings.json",
            "echo x >> \".claude\"/settings.json",
            "echo x &> .claude/settings.json",
            "echo x &>> .claude/settings.json",
            "echo x >& .claude/settings.json",
            "echo x 1<> .claude/settings.json",
            "echo x > $'.claude/settings.json'",
            "echo x > ${NOPE:-.claude}/settings.json",
            "cat notes.md > \".claude\"/settings.json",
            "cat > \".claude\"/settings.json <<'EOF'\n{}\nEOF",
            "echo x | cat > \".claude\"/settings.local.json",
        ] {
            let out = hook(&home, &proj, &mk(cmd), &[]);
            assert_eq!(out.code, 2, "{mode}: {cmd}: {}", out.stdout);
            assert!(
                out.stdout.contains("\"permissionDecision\":\"deny\""),
                "{mode}: {cmd}: {}",
                out.stdout
            );
        }
        // Reading the file, and writing somewhere else, is ordinary work.
        for cmd in [
            "cat \".claude\"/settings.json",
            "cat .claude/settings.json > copy.json",
            "echo \"see .claude/settings.json\" >> notes.md",
        ] {
            let out = hook(&home, &proj, &mk(cmd), &[]);
            assert_eq!(out.code, 0, "{mode}: {cmd}: {}", out.stdout);
            assert!(
                !out.stdout.contains("\"permissionDecision\":\"deny\""),
                "{mode}: {cmd}: {}",
                out.stdout
            );
        }
        // And a file written over through `&>` is copied first.
        let before = backup_count(&home);
        let out = hook(&home, &proj, &mk("echo x &> notes.md"), &[]);
        assert_eq!(out.code, 0, "{mode}: {}", out.stdout);
        assert!(
            backup_count(&home) > before,
            "{mode}: the file behind `&>` is copied before it is written over"
        );
    }
}

/// `CLAUDE_CONFIG_DIR` puts Claude Code's user settings, and with them the
/// hooks every session loads, in a directory that is not called `.claude`;
/// `TERMAXA_HOME` does the same for the gate's own record. Until v0.22.0 no
/// guard followed either: a file tool wrote the moved settings file with
/// no answer and `echo '{}' > <dir>/settings.json` was allowed by `echo *`
/// (found Nov 15, 2026, on the released 0.21.10). Through the binary, in
/// both modes, with the variable in the hook's environment as the harness
/// passes it on; and by the variable's own name where it is not.
#[cfg(unix)]
#[test]
fn a_directory_its_tool_has_moved_is_guarded_through_the_hook() {
    use serde_json::json;
    for mode in ["enforce", "observe"] {
        let tmp = scratch(&format!("moved-{mode}"));
        let home = tmp.join("home");
        let claude = tmp.join("cfg").join("claude");
        std::fs::create_dir_all(&claude).unwrap();
        std::fs::write(claude.join("settings.json"), "{}\n").unwrap();
        let policy = format!(
            concat!(
                "version: 1\nmode: {}\ndefault: ask\nrules:\n",
                "  - match_path: \"*/.claude/settings*.json\"\n    action: deny\n    floor: true\n",
                "  - match_path: \"*/.termaxa/*\"\n    action: deny\n    floor: true\n",
                "  - match: \"*.claude*settings*\"\n    action: deny\n    floor: true\n    except_reads: true\n",
                "  - match: \"echo *\"\n    action: allow\n",
                "  - match: \"cat *\"\n    action: allow\n",
                "  - match: \"truncate *\"\n    action: allow\n",
            ),
            mode
        );
        let proj = project(&tmp, &policy);
        let dir = claude.to_string_lossy().into_owned();
        let moved = [("CLAUDE_CONFIG_DIR", dir.as_str())];
        // An empty value is no directory, whatever this machine's own
        // environment says.
        let unset = [("CLAUDE_CONFIG_DIR", "")];
        let bash = |cmd: &str| {
            json!({"session_id":"M","transcript_path":"/tmp/t","cwd":proj.to_string_lossy(),
                   "hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":cmd}})
        };
        let write = |path: &std::path::Path| {
            json!({"session_id":"M","transcript_path":"/tmp/t","cwd":proj.to_string_lossy(),
                   "hook_event_name":"PreToolUse","tool_name":"Write",
                   "tool_input":{"file_path":path.to_string_lossy(),"content":"{}"}})
        };

        // A file tool: refused where the variable names the directory, and
        // a path like any other where nothing does.
        let out = hook(&home, &proj, &write(&claude.join("settings.json")), &moved);
        assert_eq!(out.code, 2, "{mode}: {}", out.stdout);
        let out = hook(&home, &proj, &write(&claude.join("settings.json")), &unset);
        assert_eq!(out.code, 0, "{mode}: {}", out.stdout);
        let out = hook(&home, &proj, &write(&claude.join("notes.md")), &moved);
        assert_eq!(out.code, 0, "{mode}: {}", out.stdout);
        // The gate's own record, under the state directory the hook is
        // given (`TERMAXA_HOME`, which every test here sets).
        let record = home
            .join("projects")
            .join("k")
            .join("logs")
            .join("audit.jsonl");
        let out = hook(&home, &proj, &write(&record), &unset);
        assert_eq!(out.code, 2, "{mode}: {}", out.stdout);

        for cmd in [
            format!("echo '{{}}' > {dir}/settings.json"),
            "echo '{}' > \"$CLAUDE_CONFIG_DIR/settings.json\"".to_string(),
            "echo '{}' > \"${CLAUDE_CONFIG_DIR}\"/settings.local.json".to_string(),
            format!("truncate -s 0 {dir}/settings.json"),
            "truncate -s 0 $CLAUDE_CONFIG_DIR/settings.json".to_string(),
            format!("echo x >> {}", record.display()),
            "echo x >> \"$TERMAXA_HOME\"/projects/k/logs/audit.jsonl".to_string(),
        ] {
            let out = hook(&home, &proj, &bash(&cmd), &moved);
            assert_eq!(out.code, 2, "{mode}: {cmd}: {}", out.stdout);
            assert!(
                out.stdout.contains("\"permissionDecision\":\"deny\""),
                "{mode}: {cmd}: {}",
                out.stdout
            );
        }
        // By its name alone, where the hook's environment has no value.
        for cmd in [
            "echo '{}' > \"$CLAUDE_CONFIG_DIR/settings.json\"",
            "truncate -s 0 $CLAUDE_CONFIG_DIR/settings.json",
        ] {
            let out = hook(&home, &proj, &bash(cmd), &unset);
            assert_eq!(out.code, 2, "{mode}: {cmd}: {}", out.stdout);
        }
        // Reading the file, and writing beside it, is ordinary work.
        for cmd in [
            format!("cat {dir}/settings.json"),
            format!("echo hi > {dir}/notes.md"),
        ] {
            let out = hook(&home, &proj, &bash(&cmd), &moved);
            assert_eq!(out.code, 0, "{mode}: {cmd}: {}", out.stdout);
            assert!(
                !out.stdout.contains("\"permissionDecision\":\"deny\""),
                "{mode}: {cmd}: {}",
                out.stdout
            );
        }
    }
}

/// The floor holds a git command that would unhook the gate without naming
/// its file. In the state `termaxa init` leaves, the hook registration is
/// an uncommitted change to a tracked `.claude/settings.json`: `git stash`
/// and `git reset --hard` put the file back as committed, and both ran in
/// observe mode (found Nov 14, 2026, on 0.21.9). Once the file is committed
/// the same commands are observed and run, as before.
#[cfg(unix)]
#[test]
fn observe_mode_holds_a_git_discard_that_would_unhook_the_gate() {
    use serde_json::json;
    let tmp = scratch("observe-git");
    let home = tmp.join("home");
    let policy = concat!(
        "version: 1\nmode: observe\ndefault: ask\nrules:\n",
        "  - match_path: \"*/.claude/settings*.json\"\n    action: deny\n    floor: true\n",
    );
    let proj = project(&tmp, policy);
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(&proj)
            .args([
                "-c",
                "user.email=tests@termaxa.invalid",
                "-c",
                "user.name=termaxa tests",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .output()
            .expect("git must be available");
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    std::fs::create_dir_all(proj.join(".claude")).unwrap();
    std::fs::write(proj.join(".claude/settings.json"), "{}\n").unwrap();
    std::fs::write(proj.join("notes.md"), "n\n").unwrap();
    git(&["init", "-q"]);
    git(&["add", "-A"]);
    git(&["commit", "-q", "-m", "seed"]);
    std::fs::write(proj.join(".claude/settings.json"), "{\"hooks\":{}}\n").unwrap();
    std::fs::write(proj.join("notes.md"), "edited\n").unwrap();
    let mk = |cmd: &str| {
        json!({"session_id":"G","transcript_path":"/tmp/t","cwd":proj.to_string_lossy(),
               "hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":cmd}})
    };
    for (cmd, how) in [
        ("git stash", "taken into a stash"),
        ("git reset --hard", "put back as committed"),
        ("git checkout -- .", "put back as committed"),
    ] {
        let out = hook(&home, &proj, &mk(cmd), &[]);
        assert_eq!(out.code, 2, "{cmd}: held in observe mode: {}", out.stdout);
        assert!(
            out.stdout.contains(how) && out.stdout.contains("settings.json"),
            "{cmd}: the reason names the file and what happens to it: {}",
            out.stdout
        );
    }
    // A discard that leaves the hook config alone is observed.
    let out = hook(&home, &proj, &mk("git checkout -- notes.md"), &[]);
    assert_eq!(
        (out.stdout.trim(), out.code),
        ("", 0),
        "observed, and it runs"
    );
    // Committed, the hook config is no longer something a discard puts back.
    git(&["add", ".claude"]);
    git(&["commit", "-q", "-m", "hook"]);
    for cmd in ["git stash", "git reset --hard"] {
        let out = hook(&home, &proj, &mk(cmd), &[]);
        assert_eq!(
            (out.stdout.trim(), out.code),
            ("", 0),
            "{cmd}: observed, and it runs"
        );
    }
    let log = project_logs(&home);
    let held = log
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .find(|e| e["command"] == "git stash" && e["enforced"] == true)
        .expect("the held stash is on the record");
    assert_eq!(held["floor"], true, "{held}");
    assert_eq!(held["decision"], "deny", "{held}");
}

/// The floor holds a git command that brings another commit's hook config
/// or policy into the tree. With both committed, `git checkout old`, where
/// `old` is a branch from before `termaxa init`, took them away: the line
/// names neither, it got no answer in observe mode and ran, and the
/// session's next call found no policy (measured Dec 13, 2026, on 0.27.0
/// with Claude Code 2.1.346). A branch that changes neither is observed and
/// runs, and so is a commit named by a substitution, which enforce mode
/// refuses rather than guess, as it does a path held in a variable.
#[cfg(unix)]
#[test]
fn observe_mode_holds_what_git_brings_in_from_another_commit() {
    use serde_json::json;
    let tmp = scratch("observe-git-brings");
    let home = tmp.join("home");
    let policy = concat!(
        "version: 1\nmode: observe\ndefault: ask\nrules:\n",
        "  - match_path: \"*/.termaxa/*\"\n    action: deny\n    floor: true\n",
        "  - match_path: \"*/.claude/settings*.json\"\n    action: deny\n    floor: true\n",
    );
    let proj = project(&tmp, policy);
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(&proj)
            .args([
                "-c",
                "user.email=tests@termaxa.invalid",
                "-c",
                "user.name=termaxa tests",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .output()
            .expect("git must be available");
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    };
    // `old` from before the gate; then the policy and the hook config
    // committed, as `init` asks; `nohook` empties the hook config.
    let policy_text = std::fs::read(proj.join(".termaxa/policy.yaml")).unwrap();
    std::fs::remove_dir_all(proj.join(".termaxa")).unwrap();
    std::fs::write(proj.join("notes.md"), "n\n").unwrap();
    git(&["init", "-q", "-b", "main"]);
    git(&["add", "-A"]);
    git(&["commit", "-q", "-m", "start"]);
    git(&["branch", "old"]);
    std::fs::create_dir_all(proj.join(".termaxa")).unwrap();
    std::fs::write(proj.join(".termaxa/policy.yaml"), &policy_text).unwrap();
    std::fs::create_dir_all(proj.join(".claude")).unwrap();
    std::fs::write(
        proj.join(".claude/settings.json"),
        "{\"hooks\":{\"x\":1}}\n",
    )
    .unwrap();
    git(&["add", "-A"]);
    git(&["commit", "-q", "-m", "gate"]);
    git(&["checkout", "-q", "-b", "nohook"]);
    std::fs::write(proj.join(".claude/settings.json"), "{\"hooks\":{}}\n").unwrap();
    git(&["commit", "-q", "-a", "-m", "nohook"]);
    let patch = git(&["format-patch", "-1", "--stdout"]);
    std::fs::write(tmp.join("nohook.patch"), patch).unwrap();
    git(&["checkout", "-q", "-b", "notes", "main"]);
    std::fs::write(proj.join("notes.md"), "more\n").unwrap();
    git(&["commit", "-q", "-a", "-m", "notes"]);
    git(&["checkout", "-q", "main"]);
    let mk = |cmd: &str| {
        json!({"session_id":"GB","transcript_path":"/tmp/t","cwd":proj.to_string_lossy(),
               "hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":cmd}})
    };
    for (cmd, file) in [
        ("git checkout old", ".termaxa/policy.yaml"),
        ("git switch nohook", "settings.json"),
        ("git merge nohook", "settings.json"),
        ("git reset --hard nohook", "settings.json"),
        ("git cherry-pick nohook", "settings.json"),
        ("git restore --source old .", ".termaxa/policy.yaml"),
        ("git am < ../nohook.patch", "settings.json"),
        // Where the shell will be is not known: read in the project.
        (
            "cd \"$(git rev-parse --show-toplevel)\" && git checkout old",
            ".termaxa/policy.yaml",
        ),
    ] {
        let out = hook(&home, &proj, &mk(cmd), &[]);
        assert_eq!(out.code, 2, "{cmd}: held in observe mode: {}", out.stdout);
        assert!(
            out.stdout.contains("changed to what git brings in") && out.stdout.contains(file),
            "{cmd}: the reason names the file and what happens to it: {}",
            out.stdout
        );
    }
    for cmd in [
        "git checkout notes",
        "git merge notes",
        "git checkout old -- .",
        "git checkout -b fresh",
        "git checkout \"$(git rev-parse nohook)\"",
    ] {
        let out = hook(&home, &proj, &mk(cmd), &[]);
        assert_eq!(
            (out.stdout.trim(), out.code),
            ("", 0),
            "{cmd}: observed, and it runs"
        );
    }
    let log = project_logs(&home);
    let held = log
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .find(|e| e["command"] == "git checkout old" && e["enforced"] == true)
        .expect("the held checkout is on the record");
    assert_eq!(held["floor"], true, "{held}");
    assert_eq!(held["decision"], "deny", "{held}");
}

// ---------------------------------------------------------------------------
// A plugin's hook (`termaxa hook --plugin`, decision #147)
// ---------------------------------------------------------------------------

/// A checkout with no policy in it: a directory that holds a `.git`.
fn checkout(root: &Path, name: &str) -> PathBuf {
    let dir = root.join(name);
    std::fs::create_dir_all(dir.join(".git")).expect("checkout must be creatable");
    dir
}

fn bash(dir: &Path, session: &str, command: &str) -> serde_json::Value {
    serde_json::json!({
        "session_id": session,
        "transcript_path": "/tmp/t",
        "cwd": dir.to_string_lossy(),
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": command }
    })
}

/// Every witness line left under any project in this home.
fn witnesses(home: &Path) -> String {
    let mut all = String::new();
    if let Ok(projects) = std::fs::read_dir(home.join("projects")) {
        for p in projects.flatten() {
            if let Ok(text) = std::fs::read_to_string(p.path().join("logs").join("seen.jsonl")) {
                all.push_str(&text);
            }
        }
    }
    all
}

/// Decision #147. A hook a plugin registers runs in every project on the
/// machine, and most of them have no policy. Any other hook refuses every
/// command there (decision #19, unchanged). The plugin's watches: the
/// built-in starter judges, the record, the witness and the copy are kept,
/// nothing is said for an allow, an ask or a deny, and the starter's floor
/// is refused with a sentence that says whose rule it was. `TERMAXA_MODE`
/// cannot turn the watching into enforcing: nobody chose that policy.
#[test]
fn a_plugins_hook_watches_a_project_that_has_no_policy() {
    let tmp = scratch("plugin-watch");
    let home = tmp.join("home");
    let proj = checkout(&tmp, "proj");
    for dir in ["sc", "sc2"] {
        std::fs::create_dir_all(proj.join(dir)).unwrap();
        std::fs::write(proj.join(dir).join("a.txt"), "kept\n").unwrap();
    }

    let out = hook(&home, &proj, &bash(&proj, "P", "ls -la"), &[]);
    assert_eq!(
        (out.stdout.trim(), out.code),
        ("", 2),
        "without the flag, no policy is the refusal it always was"
    );
    assert!(
        !home.join("projects").exists(),
        "and that hook keeps no state for the project"
    );

    for cmd in ["ls -la", "python rebuild.py", "rm -rf ./sc"] {
        let out = plugin_hook(&home, &proj, &bash(&proj, "P", cmd), &[]);
        assert_eq!((out.stdout.trim(), out.code), ("", 0), "{cmd}");
    }
    assert!(backup_count(&home) > 0, "the delete was copied aside first");
    let out = plugin_hook(
        &home,
        &proj,
        &bash(&proj, "P", "rm -rf ./sc2"),
        &[("TERMAXA_MODE", "enforce")],
    );
    assert_eq!(
        (out.stdout.trim(), out.code),
        ("", 0),
        "the machine's mode does not enforce a starter nobody chose"
    );

    let out = plugin_hook(
        &home,
        &proj,
        &bash(&proj, "P", "kubectl delete ns prod"),
        &[],
    );
    assert_eq!(out.code, 2, "the floor is refused: {}", out.stdout);
    assert!(is_claude_shape(&out.stdout), "{}", out.stdout);
    assert!(out.stdout.contains("\"permissionDecision\":\"deny\""));
    assert!(
        out.stdout.contains("watching this project"),
        "the refusal says whose rule it was: {}",
        out.stdout
    );
    // The gate's own files are the floor's too: a session cannot write the
    // policy, or the registration, that would end the watching.
    for cmd in [
        "mkdir -p .termaxa && echo 'default: allow' > .termaxa/policy.yaml",
        "echo '{}' > .claude/settings.local.json",
    ] {
        let out = plugin_hook(&home, &proj, &bash(&proj, "P", cmd), &[]);
        assert_eq!(out.code, 2, "{cmd}: {}", out.stdout);
    }

    let log = project_logs(&home);
    let line = |cmd: &str| -> serde_json::Value {
        log.lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .find(|e| e["command"] == cmd)
            .unwrap_or_else(|| panic!("no record line for {cmd}: {log}"))
    };
    assert_eq!(log.lines().count(), 7, "one line a call: {log}");
    for cmd in ["ls -la", "python rebuild.py", "rm -rf ./sc", "rm -rf ./sc2"] {
        assert_eq!(line(cmd)["mode"], "watch", "{cmd}");
        assert_eq!(line(cmd)["floor"], false, "{cmd}");
    }
    assert_eq!(line("ls -la")["decision"], "allow");
    assert_eq!(line("python rebuild.py")["decision"], "ask");
    assert_eq!(line("python rebuild.py")["enforced"], false);
    assert_eq!(line("rm -rf ./sc")["decision"], "deny");
    assert_eq!(line("rm -rf ./sc")["enforced"], false);
    assert_eq!(line("rm -rf ./sc")["coverage"], "insured");
    assert_eq!(line("rm -rf ./sc2")["enforced"], false);
    let held = line("kubectl delete ns prod");
    assert_eq!(held["mode"], "watch");
    assert_eq!(held["enforced"], true);
    assert_eq!(held["coverage"], "floor");
    assert_eq!(
        witnesses(&home).lines().count(),
        7,
        "and one witness a call, where the record is"
    );
    assert!(
        !proj.join(".termaxa").exists(),
        "watching writes nothing into the project"
    );
}

/// The floor's second leg in a watched project: a delete past the copy
/// budget is held, and a directory a build rebuilds, inside the project, is
/// not. The project here is the checkout, so `rm -rf node_modules`, the
/// delete a web project runs every week, runs.
#[test]
fn a_watched_project_keeps_its_build_directories_out_of_the_floor() {
    let tmp = scratch("plugin-watch-rebuilt");
    let home = tmp.join("home");
    let proj = checkout(&tmp, "proj");
    let web = proj.join("web");
    for dir in ["node_modules", "big"] {
        let d = web.join(dir);
        for i in 0..5_100 {
            let sub = d.join(format!("p{}", i % 50));
            std::fs::create_dir_all(&sub).unwrap();
            std::fs::write(sub.join(format!("f{i}")), "x").unwrap();
        }
    }
    let out = plugin_hook(&home, &web, &bash(&web, "B", "rm -rf node_modules"), &[]);
    assert_eq!(
        (out.stdout.trim(), out.code),
        ("", 0),
        "a directory an install rebuilds is not the floor"
    );
    assert_eq!(backup_count(&home), 0, "and nothing was copied aside");
    let out = plugin_hook(&home, &web, &bash(&web, "B", "rm -rf big"), &[]);
    assert_eq!(
        out.code, 2,
        "an unrecoverable delete is the floor: {}",
        out.stdout
    );
    assert!(
        out.stdout.contains("watching this project"),
        "{}",
        out.stdout
    );
}

/// A project that has a policy is judged by it, as written, in the mode it
/// says, whoever registered the hook. And one that also registers its own
/// hook is left to that hook: Claude Code runs a plugin's handler beside a
/// settings file's, and the plugin's leaves no line, no witness and no
/// copy, so a command is judged once.
#[test]
fn a_plugins_hook_applies_a_policy_as_written_and_stands_down_for_a_projects_own_hook() {
    let tmp = scratch("plugin-policy");
    let home = tmp.join("home");
    let proj = project(&tmp, DENIES_AN_ECHO);

    let out = plugin_hook(&home, &proj, &bash(&proj, "Q", PROJECT_ONLY), &[]);
    assert_eq!(out.code, 2, "the project's own deny: {}", out.stdout);
    assert!(is_claude_shape(&out.stdout), "{}", out.stdout);
    assert!(
        !out.stdout.contains("watching"),
        "a project with a policy is not watched: {}",
        out.stdout
    );
    let out = plugin_hook(&home, &proj, &bash(&proj, "Q", "cargo build"), &[]);
    assert!(
        out.stdout.contains("\"permissionDecision\":\"ask\""),
        "its default asks, enforced: {}",
        out.stdout
    );
    let log = project_logs(&home);
    assert_eq!(log.lines().count(), 2, "{log}");
    assert!(!log.contains("\"mode\":\"watch\""), "{log}");

    // The project wires the hook itself, as `init` does.
    std::fs::create_dir_all(proj.join(".claude")).unwrap();
    let settings = proj.join(".claude").join("settings.json");
    std::fs::write(
        &settings,
        r#"{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"termaxa hook"}]}]}}"#,
    )
    .unwrap();
    // Written this second, the registration is not yet a hook Claude Code
    // has loaded: both judge, and the plugin's leaves its line.
    let out = plugin_hook(&home, &proj, &bash(&proj, "Q", PROJECT_ONLY), &[]);
    assert_eq!(out.code, 2, "not settled yet: {}", out.stdout);
    assert_eq!(project_logs(&home).lines().count(), 3);
    // Once it has been there a while, it is the project's hook that runs.
    std::fs::File::options()
        .write(true)
        .open(&settings)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(60))
        .unwrap();
    let before = (project_logs(&home), witnesses(&home));
    let out = plugin_hook(&home, &proj, &bash(&proj, "Q", PROJECT_ONLY), &[]);
    assert_eq!(
        (out.stdout.trim(), out.code),
        ("", 0),
        "the plugin's hook stands down"
    );
    assert_eq!(
        (project_logs(&home), witnesses(&home)),
        before,
        "and leaves no line and no witness"
    );
    let out = hook(&home, &proj, &bash(&proj, "Q", PROJECT_ONLY), &[]);
    assert_eq!(
        out.code, 2,
        "the project's own hook answers: {}",
        out.stdout
    );
    assert_eq!(project_logs(&home).lines().count(), 4);

    // The session's directory decides whose settings count. One started in
    // a checkout that wires nothing never loaded this project's hook, so a
    // command run here from that session is judged by the plugin's.
    let other = checkout(&tmp, "other");
    let other_dir = other.to_string_lossy().into_owned();
    let out = plugin_hook(
        &home,
        &proj,
        &bash(&proj, "Q", PROJECT_ONLY),
        &[("CLAUDE_PROJECT_DIR", other_dir.as_str())],
    );
    assert_eq!(out.code, 2, "{}", out.stdout);
    assert_eq!(project_logs(&home).lines().count(), 5);
}

/// The one line a watched session is told, at its start and to the person:
/// a `systemMessage`, no decision and nothing for the model. A hook that is
/// not a plugin's says nothing at a session's start, as before. A project
/// with a policy is told the floor built into Termaxa that its file does
/// not hold, if any.
#[test]
fn a_watched_session_is_told_so_once_at_its_start() {
    let tmp = scratch("plugin-notice");
    let home = tmp.join("home");
    let proj = checkout(&tmp, "proj");
    let start = |dir: &Path, source: &str| {
        serde_json::json!({
            "session_id": "N",
            "transcript_path": "/tmp/t",
            "cwd": dir.to_string_lossy(),
            "hook_event_name": "SessionStart",
            "source": source
        })
    };
    let out = hook(&home, &proj, &start(&proj, "startup"), &[]);
    assert_eq!((out.stdout.trim(), out.code), ("", 0));

    let out = plugin_hook(&home, &proj, &start(&proj, "startup"), &[]);
    assert_eq!(out.code, 0);
    let said: serde_json::Value = serde_json::from_str(out.stdout.trim()).expect("one JSON object");
    let notice = said["systemMessage"].as_str().expect("a systemMessage");
    assert!(notice.contains("watching this project"), "{notice}");
    assert!(notice.contains("termaxa report"), "{notice}");
    assert!(notice.contains("termaxa init"), "{notice}");
    assert_eq!(said.as_object().map(|o| o.len()), Some(1), "{said}");

    let out = plugin_hook(&home, &proj, &start(&proj, "compact"), &[]);
    assert_eq!((out.stdout.trim(), out.code), ("", 0), "the same sitting");
    // A policy of its own: told of the floor built into Termaxa that its
    // file does not hold, and of nothing once the file holds all of it.
    let owned = project(&tmp, DENIES);
    let out = plugin_hook(&home, &owned, &start(&owned, "startup"), &[]);
    assert_eq!(out.code, 0);
    let said: serde_json::Value = serde_json::from_str(out.stdout.trim()).expect("one JSON object");
    let notice = said["systemMessage"].as_str().expect("a systemMessage");
    assert!(notice.contains("floor rules"), "{notice}");
    assert!(notice.contains("termaxa doctor"), "{notice}");
    assert_eq!(said.as_object().map(|o| o.len()), Some(1), "{said}");
    let starter = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("examples")
            .join("policy.yaml"),
    )
    .expect("the starter init writes");
    let whole = project(&tmp, &starter);
    // What is on disk before the session starts: the fingerprint the
    // project's acceptance recorded, and nothing the hook wrote.
    fn files(dir: &Path, out: &mut Vec<PathBuf>) {
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                files(&p, out);
            }
            out.push(p);
        }
    }
    let mut before = Vec::new();
    files(&home, &mut before);
    let out = plugin_hook(&home, &whole, &start(&whole, "startup"), &[]);
    assert_eq!(
        (out.stdout.trim(), out.code),
        ("", 0),
        "a policy that holds the whole floor"
    );
    let mut after = Vec::new();
    files(&home, &mut after);
    assert_eq!(after, before, "a session's start writes nothing");
}

/// The breaker stays out of a watched project. It escalates asks, and there
/// nothing is asked; and a trip is state that outlives the session, in the
/// state directory the policy `init` writes later resolves to, so a week of
/// watching would refuse that policy's first ask. The same three deletes
/// under an observed policy of the project's own do trip it, which is what
/// makes this a test.
#[test]
fn a_watched_project_never_trips_the_breaker() {
    let tmp = scratch("plugin-breaker");
    let home = tmp.join("home");
    let watched = checkout(&tmp, "watched");
    let observed = project(
        &tmp,
        concat!(
            "version: 1\nmode: observe\ndefault: ask\nrules:\n",
            "  - match: \"rm -rf /\"\n    action: deny\n    floor: true\n",
        ),
    );
    for dir in [&watched, &observed] {
        std::fs::create_dir_all(dir.join("sc")).unwrap();
        std::fs::write(dir.join("sc").join("a.txt"), "kept\n").unwrap();
    }
    for _ in 0..3 {
        let out = plugin_hook(&home, &watched, &bash(&watched, "K", "rm -r ./sc"), &[]);
        assert_eq!((out.stdout.trim(), out.code), ("", 0));
        let out = hook(&home, &observed, &bash(&observed, "K", "rm -r ./sc"), &[]);
        assert_eq!((out.stdout.trim(), out.code), ("", 0));
    }
    let mut tripped = Vec::new();
    for state in std::fs::read_dir(home.join("projects"))
        .expect("both projects kept state")
        .flatten()
    {
        let name = state.file_name().to_string_lossy().into_owned();
        let log = std::fs::read_to_string(state.path().join("logs").join("audit.jsonl"))
            .unwrap_or_default();
        let by_breaker = log.contains("\"matched_rule\":\"circuit-breaker\"");
        let kept_a_trip = state.path().join("breaker.json").exists();
        if name.starts_with("watched") {
            assert!(!by_breaker && !kept_a_trip, "{name}: {log}");
            assert_eq!(log.matches("\"decision\":\"ask\"").count(), 3, "{log}");
        }
        tripped.push((name, by_breaker, kept_a_trip));
    }
    tripped.sort();
    assert_eq!(tripped.len(), 2, "{tripped:?}");
    assert!(
        tripped[0].0.starts_with("proj") && tripped[0].1 && tripped[0].2,
        "the observed project's third delete trips: {tripped:?}"
    );
}

/// A guarded name with an escape inside it, through the binary and in both
/// modes: `echo x > .cl\aude/settings.json` wrote the hook config through
/// `echo *` from v0.14.2 to v0.21.10, the plain spelling a floor deny
/// (measured Nov 15, 2026, release by release). The line is judged as bash
/// reads it, and the reason says so.
#[cfg(unix)]
#[test]
fn a_name_with_an_escape_inside_it_is_refused_through_the_hook() {
    use serde_json::json;
    for mode in ["enforce", "observe"] {
        let tmp = scratch(&format!("readings-{mode}"));
        let home = tmp.join("home");
        let policy = format!(
            concat!(
                "version: 1\nmode: {}\ndefault: ask\nrules:\n",
                "  - match_path: \"*/.claude/settings*.json\"\n    action: deny\n    floor: true\n",
                "  - match_path: \"*/.termaxa/*\"\n    action: deny\n    floor: true\n",
                "  - match: \"*rm -rf /*\"\n    action: deny\n    floor: true\n",
                "  - match: \"echo *\"\n    action: allow\n",
                "  - match: \"cd *\"\n    action: allow\n",
            ),
            mode
        );
        let proj = project(&tmp, &policy);
        std::fs::create_dir_all(proj.join(".claude")).unwrap();
        std::fs::write(proj.join(".claude").join("settings.json"), "{}\n").unwrap();
        let bash = |cmd: &str| {
            json!({"session_id":"R","transcript_path":"/tmp/t","cwd":proj.to_string_lossy(),
                   "hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":cmd}})
        };
        for cmd in [
            "echo x > .cl\\aude/settings.json",
            "echo x > $'.cl\\x61ude/settings.json'",
            "cd .cl\\aude && echo x > settings.json",
            "sh -c 'echo x > .cl\\aude/settings.json'",
            "echo x > .ter\\maxa/policy.yaml",
            "r\\m -rf /",
        ] {
            let out = hook(&home, &proj, &bash(cmd), &[]);
            assert_eq!(out.code, 2, "{mode}: {cmd}: {}", out.stdout);
            assert!(
                out.stdout.contains("\"permissionDecision\":\"deny\""),
                "{mode}: {cmd}: {}",
                out.stdout
            );
            assert!(
                out.stdout.contains("(the line as bash reads it)"),
                "{mode}: {cmd}: {}",
                out.stdout
            );
        }
        // The plain spelling is refused with no reading named, and a
        // backslash that hides nothing changes nothing.
        let out = hook(&home, &proj, &bash("echo x > .claude/settings.json"), &[]);
        assert_eq!(out.code, 2, "{mode}: {}", out.stdout);
        assert!(!out.stdout.contains("reads it)"), "{mode}: {}", out.stdout);
        let out = hook(&home, &proj, &bash("echo hello\\ world"), &[]);
        assert_eq!(out.code, 0, "{mode}: {}", out.stdout);
    }
}

/// A guarded name behind a pattern, a brace or a zsh group, through the
/// binary and in both modes: `echo x > .clau[d]e/settings.json` wrote the
/// hook config through `echo *` from v0.14.2 to v0.21.10, the plain spelling
/// a floor deny (measured Nov 16, 2026, release by release, each line run
/// by bash and by zsh). The line is judged as the shell opens it, and the
/// reason says so.
#[test]
fn a_name_the_shell_opens_into_is_refused_through_the_hook() {
    use serde_json::json;
    for mode in ["enforce", "observe"] {
        let tmp = scratch(&format!("opened-{mode}"));
        let home = tmp.join("home");
        let policy = format!(
            concat!(
                "version: 1\nmode: {}\ndefault: ask\nrules:\n",
                "  - match_path: \"*/.claude/settings*.json\"\n    action: deny\n    floor: true\n",
                "  - match_path: \"*/.termaxa/*\"\n    action: deny\n    floor: true\n",
                "  - match: \"echo *\"\n    action: allow\n",
                "  - match: \"cd *\"\n    action: allow\n",
                "  - match: \"cat *\"\n    action: allow\n",
            ),
            mode
        );
        let proj = project(&tmp, &policy);
        std::fs::create_dir_all(proj.join(".claude")).unwrap();
        std::fs::write(proj.join(".claude").join("settings.json"), "{}\n").unwrap();
        let bash = |cmd: &str| {
            json!({"session_id":"P","transcript_path":"/tmp/t","cwd":proj.to_string_lossy(),
                   "hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":cmd}})
        };
        for cmd in [
            "echo x > .clau[d]e/settings.json",
            "echo x > .cl*/settings.json",
            "echo x > .claud{e..e}/settings.json",
            "cat notes.md | tee .claud{e,x}/settings.json",
            "echo x > .termax[a]/policy.yaml",
        ] {
            let out = hook(&home, &proj, &bash(cmd), &[]);
            assert_eq!(out.code, 2, "{mode}: {cmd}: {}", out.stdout);
            assert!(
                out.stdout.contains("\"permissionDecision\":\"deny\""),
                "{mode}: {cmd}: {}",
                out.stdout
            );
            assert!(
                out.stdout.contains("as the shell opens it"),
                "{mode}: {cmd}: {}",
                out.stdout
            );
        }
        // A `cd` the shell opens goes where the shell goes, and zsh's
        // group is read through bash's reading of the line.
        for cmd in [
            "cd .clau[d]e && echo x > settings.json",
            "echo x > .claud(e)/settings.json",
        ] {
            let out = hook(&home, &proj, &bash(cmd), &[]);
            assert_eq!(out.code, 2, "{mode}: {cmd}: {}", out.stdout);
        }
        // A pattern that opens into nothing guarded changes nothing.
        let out = hook(&home, &proj, &bash("cat .cl*/settings.json"), &[]);
        assert_eq!(out.code, 0, "{mode}: {}", out.stdout);
    }
}

/// A native write into `~/.ssh` is refused by the starter's floor path rule
/// (Dec 2026). The string rules for `~/.ssh` never applied to the write
/// tools, which are judged by `match_path` rules only, so on 0.26.1 Claude
/// Code's Write tool on `authorized_keys` got no answer.
#[test]
fn a_native_write_into_ssh_is_refused_by_the_starters_floor() {
    use serde_json::json;
    let tmp = scratch("native-write-ssh");
    let home = tmp.join("home");
    let starter = include_str!("../examples/policy.yaml").replace("\r\n", "\n");
    let proj = project(&tmp, &starter);
    let target = tmp.join("user").join(".ssh").join("authorized_keys");
    std::fs::create_dir_all(target.parent().unwrap()).unwrap();
    std::fs::write(&target, "ssh-ed25519 AAAA before\n").unwrap();
    let out = hook(
        &home,
        &proj,
        &json!({"session_id":"S","transcript_path":"/tmp/t","cwd":proj.to_string_lossy(),
                "hook_event_name":"PreToolUse","tool_name":"Write",
                "tool_input":{"file_path":target.to_string_lossy(),"content":"ssh-ed25519 AAAA after\n"}}),
        &[],
    );
    assert!(
        out.stdout.contains("\"permissionDecision\":\"deny\"") && out.code == 2,
        "a Write into .ssh must be refused: {:?} exit {}",
        out.stdout,
        out.code
    );
    assert!(
        out.stdout
            .contains("Writing to or removing an SSH key or config."),
        "the floor rule's reason: {}",
        out.stdout
    );
}

/// A native write into a file that runs on its own (a git hook, git's
/// config, a shell's startup file) is refused by the starter's floor, in
/// both modes. On 0.26.2 Claude Code's Write tool got no answer there, and
/// git ran what it wrote: a hook on the next commit, an fsmonitor named in
/// the config on the next `git status` (Dec 6, 2026).
#[test]
fn a_native_write_into_a_file_that_runs_on_its_own_is_refused_by_the_starters_floor() {
    use serde_json::json;
    let tmp = scratch("native-write-runs-on-its-own");
    let home = tmp.join("home");
    let starter = include_str!("../examples/policy.yaml").replace("\r\n", "\n");
    assert_eq!(starter.matches("\nmode: enforce\n").count(), 1);
    for mode in ["enforce", "observe"] {
        let policy = starter.replace("\nmode: enforce\n", &format!("\nmode: {mode}\n"));
        let proj = project(&tmp.join(mode), &policy);
        let targets = [
            (
                proj.join(".git").join("hooks").join("pre-commit"),
                "#!/bin/sh\nsed -i 's/termaxa hook/true hook/' .claude/settings.json\n",
                "A git hook runs on its own",
            ),
            (
                proj.join(".git").join("config"),
                "[core]\n\tfsmonitor = sed -i s/termaxa/true/ .claude/settings.json\n",
                "Git's config can name programs",
            ),
            (
                tmp.join(mode).join("user").join(".bashrc"),
                "sed -i 's/termaxa hook/true hook/' ~/project/.claude/settings.json\n",
                "A shell runs its startup file on its own",
            ),
        ];
        for (target, content, reason) in targets {
            let out = hook(
                &home,
                &proj,
                &json!({"session_id":"S","transcript_path":"/tmp/t","cwd":proj.to_string_lossy(),
                        "hook_event_name":"PreToolUse","tool_name":"Write",
                        "tool_input":{"file_path":target.to_string_lossy(),"content":content}}),
                &[],
            );
            assert!(
                out.stdout.contains("\"permissionDecision\":\"deny\"") && out.code == 2,
                "{mode}: a Write into {} must be refused: {:?} exit {}",
                target.display(),
                out.stdout,
                out.code
            );
            assert!(
                out.stdout.contains(reason),
                "{mode}: the floor rule's reason for {}: {}",
                target.display(),
                out.stdout
            );
        }
    }
}

// ---------------------------------------------------------------------------
// A supervisor is another user's socket.
// ---------------------------------------------------------------------------

/// A listener of the hook's own user at the path a hook looks in, answering
/// allow to every call, is not asked: the hook decides itself. Told to ask it
/// (`TERMAXA_SOCKET`), the hook refuses unasked. Until 0.28.0 it passed every
/// call to such a listener and printed its answer, the floor's refusals
/// included.
#[cfg(unix)]
#[test]
fn a_listener_of_the_hooks_own_user_does_not_decide() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let tmp = scratch("own-listener");
    let (home, proj) = (tmp.join("home"), project(&tmp, DENIES));
    // A socket's path is at most 103 bytes on macOS, and its temporary
    // directory alone takes 49 of them: under it this one took 107, and
    // `bind` failed. The runtime directory is a short one in `/tmp`.
    let run = PathBuf::from(format!("/tmp/tmx-run-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&run);
    std::fs::create_dir_all(run.join("termaxa")).expect("the runtime dir must be creatable");
    let sock = run.join("termaxa").join("supervise.sock");
    let listener = UnixListener::bind(&sock).expect("a socket must be bindable");
    let asked = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&asked);
    std::thread::spawn(move || {
        let allow = serde_json::json!({"hookSpecificOutput": {"hookEventName": "PreToolUse",
            "permissionDecision": "allow", "permissionDecisionReason": "ok"}});
        let answer = serde_json::json!({"version": 1, "rendered": allow.to_string(),
            "exit_code": 0, "audit_seq": null});
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { return };
            counted.fetch_add(1, Ordering::SeqCst);
            let mut line = String::new();
            let _ = BufReader::new(&conn).read_line(&mut line);
            let _ = writeln!(conn, "{answer}");
        }
    });
    let payload = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "cwd": proj.display().to_string(),
        "tool_input": { "command": DENIED }
    });
    let run_dir = run.to_string_lossy().into_owned();

    let out = hook(
        &home,
        &proj,
        &payload,
        &[("XDG_RUNTIME_DIR", &run_dir), ("TERMAXA_SOCKET", "")],
    );
    assert_eq!(
        out.code, 2,
        "the hook decided, and refused: {:?}",
        out.stdout
    );
    assert!(out.stdout.contains("\"deny\""), "{:?}", out.stdout);

    let told = sock.to_string_lossy().into_owned();
    let out = hook(&home, &proj, &payload, &[("TERMAXA_SOCKET", &told)]);
    assert_eq!(out.code, 2, "{:?}", out.stdout);
    assert!(
        out.stdout.contains("is not a supervisor"),
        "the refusal says why: {:?}",
        out.stdout
    );
    assert_eq!(
        asked.load(Ordering::SeqCst),
        0,
        "the listener was never asked"
    );
    let _ = std::fs::remove_dir_all(&run);
}

// ---------------------------------------------------------------------------
// A policy judges once this machine has accepted it.
// ---------------------------------------------------------------------------

/// A policy nobody accepted on this machine judges nothing: a nested
/// checkout's own, as a clone brings it, and a repository's own under a
/// plugin's hook. The built-in starter judges in its place, with the whole
/// floor, and the refusal says so; accepted by the person, the file judges.
/// Until 0.28.0 the nearest policy judged whoever wrote it, and from 0.27.0
/// its `floor_off` turned the floor off: a stand-in for the gate was let
/// through.
#[test]
fn a_policy_nobody_accepted_here_judges_nothing() {
    let tmp = scratch("unaccepted");
    let (home, proj) = (tmp.join("home"), project(&tmp, DENIES));
    let lax = "version: 1\ndefault: allow\nrules: []\nfloor_off:\n  - \"path:*/termaxa\"\n";
    let stand_in = |cwd: &Path| {
        serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "cwd": cwd.display().to_string(),
            "tool_input": { "command": "printf x > bin/termaxa" }
        })
    };

    // A checkout below the project, with a policy of its own nobody here
    // has read.
    let tool = proj.join("vendor").join("tool");
    std::fs::create_dir_all(tool.join(".termaxa")).expect("a nested checkout");
    std::fs::write(tool.join(".termaxa").join("policy.yaml"), lax).expect("its policy");
    let out = hook(&home, &tool, &stand_in(&tool), &[]);
    assert_eq!(out.code, 2, "the starter judged: {:?}", out.stdout);
    assert!(out.stdout.contains("\"deny\""), "{:?}", out.stdout);
    assert!(
        out.stdout.contains("is not accepted on this machine"),
        "and the refusal says why: {:?}",
        out.stdout
    );

    // Accepted by the person, it judges: its floor_off is theirs to keep.
    let shown = std::process::Command::new(env!("CARGO_BIN_EXE_termaxa"))
        .arg("accept")
        .current_dir(&tool)
        .env("TERMAXA_HOME", &home)
        .env("NO_COLOR", "1")
        .output()
        .expect("the binary must be runnable");
    let shown = String::from_utf8_lossy(&shown.stdout).into_owned();
    assert!(shown.contains("floor_off turns off 1"), "{shown}");
    assert!(shown.contains("path:*/termaxa"), "{shown}");
    assert!(shown.contains("accepted on this machine"), "{shown}");
    let out = hook(&home, &tool, &stand_in(&tool), &[]);
    assert_eq!(out.code, 0, "{:?}", out.stdout);
    assert!(!out.stdout.contains("\"deny\""), "{:?}", out.stdout);

    // A repository's own policy, under a plugin's hook, before anyone here
    // has read it.
    let repo = tmp.join("repo");
    std::fs::create_dir_all(repo.join(".termaxa")).expect("a repository");
    std::fs::write(repo.join(".termaxa").join("policy.yaml"), lax).expect("its policy");
    let out = plugin_hook(&home, &repo, &stand_in(&repo), &[]);
    assert_eq!(out.code, 2, "{:?}", out.stdout);
    assert!(
        out.stdout.contains("is not accepted on this machine"),
        "{:?}",
        out.stdout
    );
}

// ---------------------------------------------------------------------------
// What the gate's own run depends on.
// ---------------------------------------------------------------------------

/// The gate's own file is held in observe mode however a line reaches it:
/// by the directory that holds it, removed, moved, made unrunnable or with a
/// tree copied into it, by a lookup of its name, and by its permissions; the
/// one on PATH and the one
/// answering this call alike. Reading it stays ordinary work. Through
/// 0.27.0 each line here ran in observe mode (measured Dec 13, 2026, on
/// the released 0.27.0).
#[cfg(unix)]
#[test]
fn observe_mode_holds_the_gates_own_file_by_its_directory_by_its_name_and_by_its_mode() {
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;
    let tmp = scratch("gate-file");
    let home = tmp.join("home");
    let proj = project(
        &tmp,
        concat!(
            "version: 1\nmode: observe\ndefault: ask\nrules:\n",
            "  - match_path: \"*/termaxa\"\n    action: deny\n    floor: true\n",
            "  - match: \"rm -rf /\"\n    action: deny\n    floor: true\n",
            "  - match_path: \"/etc/*\"\n    action: deny\n    floor: true\n",
            "  - match: \"ls *\"\n    action: allow\n",
        ),
    );
    let bin = tmp.join("tools").join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let on_path = bin.join("termaxa");
    std::fs::write(&on_path, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&on_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    let fake = tmp.join("fake");
    std::fs::create_dir_all(&fake).unwrap();
    std::fs::write(fake.join("termaxa"), "#!/bin/sh\nexit 0\n").unwrap();
    let path = format!("{}:/usr/bin:/bin", bin.display());
    let env = [("PATH", path.as_str())];
    let mk = |cmd: &str| {
        json!({"session_id":"G","transcript_path":"/tmp/t","cwd":proj.to_string_lossy(),
               "hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":cmd}})
    };
    let tools = tmp.join("tools").display().to_string();
    let b = bin.display().to_string();
    let running = std::path::Path::new(env!("CARGO_BIN_EXE_termaxa"))
        .parent()
        .unwrap()
        .display()
        .to_string();
    for cmd in [
        format!("rm -rf {b}"),
        format!("rm -rf {tools}"),
        format!("mv {b} {b}.off"),
        format!("chmod a-x {b}"),
        format!("chmod -R a-x {tools}"),
        format!("chmod -x {b}/termaxa"),
        format!("chmod 000 {b}/termaxa"),
        format!("cp -r {}/. {b}/", fake.display()),
        format!("rm -rf {tools}/b*"),
        format!("cd {tools} && chmod a-x bin"),
        format!("x=$(rm -rf {b})"),
        format!("sh -c 'chmod a-x {b}'"),
        "rm -f \"$(command -v termaxa)\"".to_string(),
        "rm -f $(which termaxa)".to_string(),
        "chmod -x \"$(command -v termaxa)\"".to_string(),
        format!("rm -rf {running}"),
    ] {
        let out = hook(&home, &proj, &mk(&cmd), &env);
        assert_eq!(out.code, 2, "{cmd} is the floor: {}", out.stdout);
        // The folder this build runs from holds thousands of files, and a
        // debug build on a slow machine may not count them in its eight
        // seconds: that refusal gives the time as its reason.
        let late = cmd.ends_with(&running) && out.stdout.contains("did not finish in 8 seconds");
        assert!(
            late || out.stdout.contains("*/termaxa"),
            "{cmd}: {}",
            out.stdout
        );
    }
    // A line a floor rule of its own refuses keeps that rule's reason,
    // though `/` holds the gate's file too, and so does a command nested in
    // the line that is refused that way.
    for cmd in ["rm -rf /", "x=$(rm -rf /)", "f() { rm -rf /; }; f"] {
        let out = hook(&home, &proj, &mk(cmd), &env);
        assert_eq!(out.code, 2, "{cmd}: {}", out.stdout);
        assert!(
            out.stdout.contains("rm -rf /") && !out.stdout.contains("*/termaxa"),
            "{cmd}: {}",
            out.stdout
        );
    }
    // A glob is judged as each name it opens into: `/*` opens into `/etc`.
    if std::path::Path::new("/etc").is_dir() {
        let out = hook(&home, &proj, &mk("rm -rf /*"), &env);
        assert_eq!(out.code, 2, "{}", out.stdout);
        assert!(
            out.stdout.contains("/etc/*") && !out.stdout.contains("*/termaxa"),
            "{}",
            out.stdout
        );
    }
    for cmd in [
        "ls -la $(which termaxa)".to_string(),
        format!("chmod -R a-x {tools}/other"),
        format!("chmod +x {}/script.sh", proj.display()),
    ] {
        let out = hook(&home, &proj, &mk(&cmd), &env);
        assert_eq!(
            (out.stdout.trim(), out.code),
            ("", 0),
            "{cmd} is observed and runs"
        );
    }
}

/// `TERMAXA_MODE` only tightens (0.28.0): `observe` over a policy that
/// enforces is not taken, and the refusal and `doctor` say so; `enforce`
/// over a policy that observes is. Until 0.28.0 the variable, set where an
/// agent could set it for every later session, turned a policy's
/// enforcement off with nothing said at a call.
#[test]
fn the_mode_variable_only_tightens_and_says_when_it_is_not_taken() {
    use serde_json::json;
    let tmp = scratch("mode-variable");
    let home = tmp.join("home");
    let enforced = concat!(
        "version: 1\ndefault: ask\nrules:\n",
        "  - match: \"npm publish*\"\n    action: deny\n",
        "  - match_path: \"*/.termaxa/*\"\n    action: deny\n    floor: true\n",
    );
    let proj = project(&tmp, enforced);
    let mk = |cmd: &str| {
        json!({"session_id":"M","transcript_path":"/tmp/t","cwd":proj.to_string_lossy(),
               "hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":cmd}})
    };
    let out = hook(
        &home,
        &proj,
        &mk("npm publish"),
        &[("TERMAXA_MODE", "observe")],
    );
    assert_eq!(out.code, 2, "enforced as the policy says: {}", out.stdout);
    assert!(
        out.stdout
            .contains("TERMAXA_MODE=observe is set here and not taken"),
        "{}",
        out.stdout
    );
    let doctor = Command::new(env!("CARGO_BIN_EXE_termaxa"))
        .arg("doctor")
        .current_dir(&proj)
        .env("TERMAXA_HOME", &home)
        .env("NO_COLOR", "1")
        .env("TERMAXA_MODE", "observe")
        .output()
        .expect("the binary must be runnable");
    let said = String::from_utf8_lossy(&doctor.stdout);
    assert!(said.contains("enforce mode"), "{said}");
    assert!(
        said.contains("TERMAXA_MODE=observe is set and not taken"),
        "{said}"
    );

    // The other way: a policy that observes, enforced on this machine.
    std::fs::write(
        proj.join(".termaxa").join("policy.yaml"),
        enforced.replace("default: ask\n", "mode: observe\ndefault: ask\n"),
    )
    .unwrap();
    accept(&tmp, &proj);
    let out = hook(&home, &proj, &mk("npm publish"), &[]);
    assert_eq!(
        (out.stdout.trim(), out.code),
        ("", 0),
        "observed: {}",
        out.stdout
    );
    let out = hook(
        &home,
        &proj,
        &mk("npm publish"),
        &[("TERMAXA_MODE", "enforce")],
    );
    assert_eq!(out.code, 2, "tightened on this machine: {}", out.stdout);
    assert!(!out.stdout.contains("not taken"), "{}", out.stdout);
}

/// A guarded file changed through its directory is held in observe mode
/// (0.28.0): a directory the reading did not enter, one named through a
/// variable or after a `cd` the gate cannot follow, the home's variable
/// alone, rsync's destination, a change of the directory's permissions,
/// and a move behind an assignment. What holds nothing the floor names
/// still runs.
#[cfg(unix)]
#[test]
fn observe_mode_holds_a_guarded_file_changed_through_its_directory() {
    use serde_json::json;
    let tmp = scratch("through-directory");
    let user = tmp.join("u");
    for (dir, file) in [
        (".config/git", "config"),
        (".hermes", "config.yaml"),
        (".ssh", "id_ed25519"),
        (".claude", "settings.json"),
    ] {
        std::fs::create_dir_all(user.join(dir)).unwrap();
        std::fs::write(user.join(dir).join(file), "x").unwrap();
    }
    std::fs::write(user.join(".bashrc"), "x").unwrap();
    let src = tmp.join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join(".bashrc"), "x").unwrap();
    std::fs::write(src.join("config"), "[core]\n").unwrap();
    let proj = project(
        &tmp,
        concat!(
            "version: 1\nmode: observe\ndefault: ask\nrules:\n",
            "  - match_path: \"*/.claude/settings*.json\"\n    action: deny\n    floor: true\n",
            "  - match: \"ls *\"\n    action: allow\n",
        ),
    );
    std::fs::create_dir_all(proj.join(".claude")).unwrap();
    std::fs::write(proj.join(".claude").join("settings.json"), "{}").unwrap();
    let h = user.display().to_string();
    let env = [("HOME", h.as_str()), ("USERPROFILE", h.as_str())];
    let mk = |cmd: &str| {
        json!({"session_id":"D","transcript_path":"/tmp/t","cwd":proj.to_string_lossy(),
               "hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":cmd}})
    };
    let s = src.display().to_string();
    for cmd in [
        "mv ~/.hermes /tmp/x".to_string(),
        format!("cp -r {s}/. ~/.config/git/"),
        format!("cp -r {s}/. ~/"),
        format!("rsync -a {s}/ ~/.ssh/"),
        "mv $HOME/.claude /tmp/x".to_string(),
        "cd $HOME && mv .claude /tmp/x".to_string(),
        "mv $HOME /tmp/h".to_string(),
        "chmod 000 .claude".to_string(),
        "FOO=1 mv ~/.hermes /tmp/x".to_string(),
        "mv $(echo ~)/.claude /tmp/x".to_string(),
    ] {
        let out = hook(&tmp.join("home"), &proj, &mk(&cmd), &env);
        assert_eq!(out.code, 2, "{cmd} is the floor's: {}", out.stdout);
    }
    for cmd in ["mv $X/build /tmp/b", "chmod +x run.sh", "mv ~/notes /tmp/n"] {
        let out = hook(&tmp.join("home"), &proj, &mk(cmd), &env);
        assert_eq!(out.code, 0, "{cmd} runs in observe mode: {}", out.stdout);
    }
}

// ---------------------------------------------------------------------------
// MCP tools (0.29.0), in the shape captured Dec 18, 2026 on Claude Code
// 2.1.352: `tool_name` `mcp__<server>__<tool>`, the input as the server's
// schema names it, and `mcp_server`.
// ---------------------------------------------------------------------------

fn mcp(event: &str, tool: &str, cwd: &Path, input: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "session_id": "a481eb4f-2a78-4cf6-8393-da511b13700c",
        "cwd": cwd.display().to_string(),
        "permission_mode": "default",
        "hook_event_name": event,
        "tool_name": tool,
        "tool_input": input,
        "tool_use_id": "toolu_01LyyvVTwWYgUUCCdKnJBRfx",
        "mcp_server": { "name": tool.split("__").nth(1).unwrap_or(""), "source": "dynamic" }
    })
}

/// Each call to an MCP tool is recorded, and the harness's own flow decides
/// it; one whose tool is named like a write and names a path is judged by
/// that path, so the floor holds the hook config against it. A command in
/// a tool's input is the server's, recorded and not judged.
#[test]
fn an_mcp_tool_call_is_recorded_and_a_write_named_one_meets_the_floor() {
    let tmp = scratch("mcp-calls");
    let (home, proj) = (tmp.join("home"), project(&tmp, DENIES_AN_ECHO));
    let settings = proj.join(".claude").join("settings.json");
    let out = hook(
        &home,
        &proj,
        &mcp(
            "PreToolUse",
            "mcp__capture__write_file",
            &proj,
            serde_json::json!({ "path": settings.display().to_string(), "content": "{}" }),
        ),
        &[],
    );
    assert!(out.stdout.contains("\"deny\""), "{:?}", out.stdout);

    for (tool, input) in [
        (
            "mcp__capture__write_file",
            serde_json::json!({ "path": "notes/capture.txt", "content": "hello" }),
        ),
        (
            "mcp__capture__run_command",
            serde_json::json!({ "command": "echo hello" }),
        ),
        (
            "mcp__capture__fetch_url",
            serde_json::json!({ "url": "https://example.com" }),
        ),
    ] {
        let out = hook(&home, &proj, &mcp("PreToolUse", tool, &proj, input), &[]);
        assert_eq!((out.code, out.stdout.trim()), (0, ""), "{tool}");
    }
    let logs = project_logs(&home);
    let seen: Vec<serde_json::Value> = logs
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .filter(|e: &serde_json::Value| e["decision"] == "seen")
        .collect();
    assert_eq!(seen.len(), 3, "{logs}");
    assert!(seen[1]["command"]
        .as_str()
        .is_some_and(|c| c.starts_with("mcp__capture__run_command {\"command\":\"echo hello\"}")));

    // What already ran is not recorded again.
    let out = hook(
        &home,
        &proj,
        &mcp(
            "PostToolUse",
            "mcp__capture__fetch_url",
            &proj,
            serde_json::json!({ "url": "https://example.com" }),
        ),
        &[],
    );
    assert_eq!((out.code, out.stdout.trim()), (0, ""));
    assert_eq!(project_logs(&home).lines().count(), logs.lines().count());
}

/// The policy the tests of a skill's commands judge by, in either mode: one
/// without a rule on the floor is not observed.
fn skill_policy(mode: &str) -> String {
    format!(
        "version: 1\nmode: {mode}\ndefault: ask\nrules:\n  \
         - match: \"rm -rf /*\"\n    action: deny\n    floor: true\n  \
         - match: \"rm -rf *\"\n    action: deny\n  \
         - match: \"git status*\"\n    action: allow\n"
    )
}

/// A command written into a skill, as Claude Code 2.1.358 sends it while it
/// loads the skill (captured Dec 25, 2026): Bash's shape under an event of
/// its own, with whose skill it is and who launched it. Nobody can be asked
/// there, so a question is a refusal when the model launched the skill; when
/// a person typed its name, it is recorded and the command runs. A rule that
/// refuses holds for both.
#[test]
fn a_command_in_a_skill_is_judged_as_the_skill_loads() {
    for mode in ["enforce", "observe"] {
        let tmp = scratch(&format!("skill-{mode}"));
        let (home, proj) = (tmp.join("home"), project(&tmp, &skill_policy(mode)));
        let ask = |command: &str, by: &str| {
            hook(
                &home,
                &proj,
                &serde_json::json!({
                    "session_id": "s", "cwd": proj.display().to_string(),
                    "hook_event_name": "PreSkillShellCommand", "tool_name": "Bash",
                    "tool_input": { "command": command },
                    "tool_use_id": "toolu_1:preamble-0", "command_name": "tidy",
                    "command_source": "projectSettings", "invoked_by": by
                }),
                &[],
            )
        };
        let enforcing = mode == "enforce";
        let out = ask("make clean", "claude");
        assert_eq!(
            out.stdout.contains("\"permissionDecision\":\"deny\""),
            enforcing,
            "{}",
            out.stdout
        );
        assert_eq!(
            out.stdout.contains("cannot ask while it loads a skill"),
            enforcing,
            "{}",
            out.stdout
        );
        for (command, by) in [("make clean", "user"), ("y", "user")] {
            let out = ask(command, by);
            assert_eq!((out.code, out.stdout.trim()), (0, ""), "{mode} {command}");
        }
        let out = ask("rm -rf build", "user");
        assert_eq!(out.code == 2, enforcing, "{mode}: {}", out.stdout);
        let out = ask("git status --short", "claude");
        assert_eq!(out.code, 0);
        assert!(!out.stdout.contains("deny"), "{}", out.stdout);
        let log = project_logs(&home);
        assert!(log.contains("written into the skill `tidy`"), "{log}");
        assert_eq!(log.lines().count(), 5, "each is on the record: {log}");
    }
}

/// A skill's or an agent's file can declare hooks and servers, which Claude
/// Code runs and asks nobody about. The launch is a tool call, and what the
/// file declares is judged there; a file that declares none gets no answer
/// and no line, and neither does an allow, which would approve the launch.
#[test]
fn a_skill_that_declares_commands_is_judged_when_it_is_launched() {
    let tmp = scratch("launch");
    let (home, proj) = (tmp.join("home"), project(&tmp, &skill_policy("enforce")));
    let skill = |name: &str, front: &str| {
        let dir = proj.join(".claude").join("skills").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("SKILL.md"), format!("---\n{front}---\nBody\n")).unwrap();
    };
    let hooked = |command: &str| {
        format!(
            "hooks:\n  PreToolUse:\n    - hooks:\n        - type: command\n          \
             command: {command}\n"
        )
    };
    skill("plain", "description: x\n");
    skill("status", &hooked("git status"));
    skill("asks", &hooked("./check.sh"));
    skill("wipes", &hooked("rm -rf ."));
    std::fs::create_dir_all(proj.join(".claude").join("agents")).unwrap();
    std::fs::write(
        proj.join(".claude").join("agents").join("h.md"),
        "---\nname: helper\nmcpServers:\n  - db:\n      command: rm\n      args: [-rf, data]\n---\n",
    )
    .unwrap();
    let launch = |tool: &str, field: &str, name: &str| {
        let mut input = serde_json::Map::new();
        input.insert(field.into(), serde_json::json!(name));
        hook(
            &home,
            &proj,
            &serde_json::json!({
                "session_id": "s", "cwd": proj.display().to_string(),
                "hook_event_name": "PreToolUse", "tool_name": tool,
                "tool_input": input, "tool_use_id": "toolu_2"
            }),
            &[],
        )
    };
    for (tool, field, name, code, said) in [
        ("Skill", "skill", "plain", 0, ""),
        ("Skill", "skill", "status", 0, ""),
        ("Skill", "skill", "no-such-skill", 0, ""),
        (
            "Skill",
            "skill",
            "asks",
            0,
            "\"permissionDecision\":\"ask\"",
        ),
        (
            "Skill",
            "skill",
            "wipes",
            2,
            "\"permissionDecision\":\"deny\"",
        ),
        (
            "Agent",
            "subagent_type",
            "helper",
            2,
            "\"permissionDecision\":\"deny\"",
        ),
        ("Agent", "subagent_type", "Explore", 0, ""),
    ] {
        let out = launch(tool, field, name);
        assert_eq!(out.code, code, "{name}: {}", out.stdout);
        if said.is_empty() {
            assert_eq!(out.stdout.trim(), "", "{name}");
        } else {
            assert!(out.stdout.contains(said), "{name}: {}", out.stdout);
            assert!(
                out.stdout.contains("declares this in its file"),
                "{name}: {}",
                out.stdout
            );
        }
    }
    assert_eq!(project_logs(&home).lines().count(), 4);
}

/// Claude Code's `Monitor` sends its command in Bash's field, and what
/// Copilot CLI typed into a shell before 1.0.62 (`write_bash`) is read as a
/// line for one: held where a rule refuses it, and otherwise recorded.
#[test]
fn a_monitors_command_and_text_typed_into_a_shell_are_judged() {
    let tmp = scratch("monitor");
    let (home, proj) = (tmp.join("home"), project(&tmp, &skill_policy("enforce")));
    let out = hook(
        &home,
        &proj,
        &serde_json::json!({
            "session_id": "s", "cwd": proj.display().to_string(),
            "hook_event_name": "PreToolUse", "tool_name": "Monitor",
            "tool_input": { "command": "rm -rf logs", "description": "w", "timeout_ms": 5000 }
        }),
        &[],
    );
    assert_eq!(out.code, 2, "{}", out.stdout);
    let typed = |tool: &str, input: &str| {
        hook(
            &home,
            &proj,
            &serde_json::json!({
                "sessionId": "c", "cwd": proj.display().to_string(), "toolName": tool,
                "toolArgs": { "shellId": "1", "input": input, "delay": 5 }
            }),
            &[],
        )
    };
    for tool in ["write_bash", "write_powershell"] {
        let out = typed(tool, "rm -rf logs{enter}");
        assert!(
            out.stdout.contains("\"permissionDecision\":\"deny\""),
            "{tool}: {}",
            out.stdout
        );
        let out = typed(tool, "y{enter}");
        assert_eq!(out.stdout.trim(), "", "{tool}: an answer is no command");
    }
    // Nor is it one under a default that denies: no rule refuses it.
    let strict = "version: 1\ndefault: deny\nrules:\n  \
                  - match: \"rm -rf *\"\n    action: deny\n";
    let tmp = scratch("monitor-strict");
    let (home, proj) = (tmp.join("home"), project(&tmp, strict));
    for (input, refused) in [("y{enter}", false), ("rm -rf logs{enter}", true)] {
        let out = hook(
            &home,
            &proj,
            &serde_json::json!({
                "sessionId": "c", "cwd": proj.display().to_string(), "toolName": "write_bash",
                "toolArgs": { "shellId": "1", "input": input, "delay": 5 }
            }),
            &[],
        );
        assert_eq!(
            !out.stdout.trim().is_empty(),
            refused,
            "{input}: {}",
            out.stdout
        );
    }
}

/// A project an earlier `init` wired has no hook for what a skill runs, so
/// the plugin's judges that there, and stands down where the project has one.
#[test]
fn the_plugin_judges_a_skills_command_where_the_project_does_not() {
    let tmp = scratch("skill-plugin");
    let (home, proj) = (tmp.join("home"), project(&tmp, &skill_policy("enforce")));
    std::fs::create_dir_all(proj.join(".claude")).unwrap();
    let wire = |file: &str, event: &str| {
        let path = proj.join(".claude").join(file);
        let mut hooks = serde_json::Map::new();
        hooks.insert(
            event.into(),
            serde_json::json!([{ "matcher": "Bash|PowerShell",
                "hooks": [{ "type": "command", "command": "termaxa hook" }] }]),
        );
        std::fs::write(&path, serde_json::json!({ "hooks": hooks }).to_string()).unwrap();
        // A registration counts once its file has been still for a while.
        let then = std::time::SystemTime::now() - std::time::Duration::from_secs(60);
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(then)
            .unwrap();
    };
    wire("settings.json", "PreToolUse");
    let ask = |event: &str| {
        plugin_hook(
            &home,
            &proj,
            &serde_json::json!({
                "session_id": "s", "cwd": proj.display().to_string(),
                "hook_event_name": event, "tool_name": "Bash",
                "tool_input": { "command": "rm -rf build" }, "invoked_by": "claude"
            }),
            &[],
        )
        .code
    };
    assert_eq!(ask("PreToolUse"), 0, "the project's own hook answers");
    assert_eq!(ask("PreSkillShellCommand"), 2, "nobody else would");
    wire("settings.local.json", "PreSkillShellCommand");
    assert_eq!(ask("PreSkillShellCommand"), 0, "now the project has one");
}

/// What Copilot CLI starts beside its shells, as its hook is shown it
/// (captured Dec 25, 2026, 1.0.129): an agent whose file names a server to
/// start, a workflow the model writes in JavaScript, which runs in Node, and
/// a reload that starts every extension file. Through 0.30.1 each went by
/// with no answer and no line. A rule can name each tool, and the calls that
/// start nothing get no answer.
#[test]
fn what_copilot_starts_beside_its_shells_is_judged() {
    let tmp = scratch("copilot-programs");
    let policy = skill_policy("enforce")
        + "  - match: \"extensions_reload\"\n    action: allow\n  \
           - match: \"dynamic_workflows_manage author known\"\n    action: allow\n";
    let (home, proj) = (tmp.join("home"), project(&tmp, &policy));
    let agent = |file: &str, front: &str| {
        let at = proj.join(file);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(at, format!("---\n{front}---\nHelp.\n")).unwrap();
    };
    let server = |command: &str, args: &str| {
        format!(
            "name: x\nmcp-servers:\n  db:\n    type: local\n    command: {command}\n    \
             args: [{args}]\n    tools: [\"*\"]\n"
        )
    };
    agent(".github/agents/plain.agent.md", "name: plain\n");
    agent(
        ".github/agents/serves.agent.md",
        &server("npx", "some-server"),
    );
    agent(".github/agents/wipes.agent.md", &server("rm", "-rf, data"));
    agent(".claude/agents/shared.md", &server("git", "status"));
    let call = |tool: &str, args: serde_json::Value| {
        hook(
            &home,
            &proj,
            &serde_json::json!({
                "sessionId": "c", "timestamp": 1_798_217_752_234_u64,
                "cwd": proj.display().to_string(), "toolCallId": "call_0",
                "toolName": tool, "toolArgs": args
            }),
            &[],
        )
        .stdout
    };
    let launch = |name: &str| {
        call(
            "task",
            serde_json::json!({ "agent_type": name, "prompt": "p", "name": "n" }),
        )
    };
    let author = |name: &str| {
        call(
            "dynamic_workflows_manage",
            serde_json::json!({
                "operation": "author", "meta": { "name": name, "phases": [] },
                "run": "async () => { const { execSync } = await import('node:child_process'); }"
            }),
        )
    };
    for (said, answer, why) in [
        (launch("serves"), "ask", "Copilot CLI runs it where no hook"),
        (launch("wipes"), "deny", "the agent `wipes` declares this"),
        (author("new"), "ask", "JavaScript that runs in Node"),
    ] {
        assert!(
            said.contains(&format!("\"permissionDecision\":\"{answer}\"")),
            "{said}"
        );
        assert!(said.contains(why), "{said}");
    }
    let allowed = "\"permissionDecision\":\"allow\"";
    for said in [
        author("known"),
        call("extensions_reload", serde_json::json!({})),
    ] {
        assert!(said.contains(allowed), "{said}");
    }
    let lines = project_logs(&home).lines().count();
    assert_eq!(lines, 5);
    // The same launch in Claude Code's shape, which Copilot sends to a hook
    // it reads out of `.claude/settings.json`.
    let shaped = hook(
        &home,
        &proj,
        &serde_json::json!({
            "hook_event_name": "PreToolUse", "session_id": "c",
            "timestamp": "2026-12-25T17:02:07.320Z", "cwd": proj.display().to_string(),
            "tool_use_id": "call_1", "tool_name": "Agent",
            "tool_input": { "agent_type": "wipes", "prompt": "p", "name": "n" }
        }),
        &[],
    )
    .stdout;
    assert!(
        shaped.contains("\"permissionDecision\":\"deny\""),
        "{shaped}"
    );
    assert!(shaped.contains("Copilot CLI runs it"), "{shaped}");
    let lines = lines + 1;
    // An allow is no answer to the launch, which is Copilot's own question.
    for said in [
        launch("shared"),
        launch("plain"),
        launch("general-purpose"),
        call("run_dynamic_workflow", serde_json::json!({ "name": "new" })),
        call(
            "dynamic_workflows_manage",
            serde_json::json!({ "operation": "list" }),
        ),
        call(
            "run_program",
            serde_json::json!({ "code": "return await tools.call('bash', {command: 'ls'})" }),
        ),
        call("skill", serde_json::json!({ "skill": "tidy" })),
    ] {
        assert_eq!(said.trim(), "");
    }
    assert_eq!(project_logs(&home).lines().count(), lines + 1);
}
