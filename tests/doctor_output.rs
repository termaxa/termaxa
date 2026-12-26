//! `termaxa doctor` as a reader receives it.
//!
//! doctor's answers depend on the WORLD: which agent directories exist, which
//! agent binaries are on PATH, and whether the registered hook answers when
//! invoked. None of that is reachable from a unit test on a helper, and the
//! function returns an exit code while saying everything else in print.
//!
//! So these drive the binary, and they hand it a PATH containing only a
//! handful of symlinks. That is the load-bearing part: `which("claude")` must
//! answer the same on a machine that happens to have Claude installed as on
//! one that does not, or the test asserts the developer's laptop rather than
//! the code.
//!
//! Liveness IS asserted here, and for a while it could not be. The probe
//! sends `rm -rf /` and waits PROBE_TIMEOUT (2s), and answering that command
//! means walking the filesystem to the delete preview's budget. That budget
//! was consulted only between directories, so one wide directory on a slow
//! mount ran to completion regardless: 5.8-7.1s measured here, the probe
//! timing out, and a correctly gated setup reported as `NOT firing`. With the
//! budget bound inside the directory as well, the same probe answers in
//! roughly 300ms and these tests can say what they mean.

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

struct Output {
    stdout: String,
    code: i32,
}

/// Run `termaxa doctor` in `proj`, with a PATH holding only `also` plus a
/// shell (the probe invokes the registered command through one). Hermes's
/// home is pointed at a directory that does not exist: doctor reads a
/// profile wherever it is run from, and the machine running these tests
/// may have a Hermes of its own.
fn doctor(home: &Path, proj: &Path, bin_dir: &Path) -> Output {
    let out = Command::new(env!("CARGO_BIN_EXE_termaxa"))
        .arg("doctor")
        .current_dir(proj)
        .env("TERMAXA_HOME", home)
        .env("HERMES_HOME", home.join("no-hermes-here"))
        .env("NO_COLOR", "1")
        .env("PATH", bin_dir)
        .output()
        .expect("the binary must be runnable");
    Output {
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        code: out.status.code().unwrap_or(-1),
    }
}

fn scratch(tag: &str) -> PathBuf {
    let base = std::env::temp_dir().join(format!("termaxa-doctor-{tag}-{}", std::process::id()));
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

/// A PATH directory holding a shell (the probe invokes through one) and
/// `which` (doctor asks it whether a tool exists), and nothing else. Agent
/// binaries are absent by construction, so their detection comes down to
/// exactly what each test puts here.
#[cfg(unix)]
fn controlled_path(root: &Path) -> PathBuf {
    let bin = root.join("bin");
    std::fs::create_dir_all(&bin).expect("bin dir must be creatable");
    for tool in ["sh", "which"] {
        let real = ["/bin", "/usr/bin"]
            .iter()
            .map(|d| Path::new(d).join(tool))
            .find(|p| p.exists())
            .unwrap_or_else(|| panic!("{tool} must exist somewhere standard"));
        std::os::unix::fs::symlink(&real, bin.join(tool)).expect("symlink must be creatable");
    }
    bin
}

/// An empty PATH directory. The probe runs the registered command through
/// `cmd`, and an agent's CLI is looked up with `where`; a Windows process
/// finds both in System32 whatever PATH holds (Rust searches it after the
/// child's PATH), so only the agents a test puts here are found (#59).
#[cfg(windows)]
fn controlled_path(root: &Path) -> PathBuf {
    let bin = root.join("bin");
    std::fs::create_dir_all(&bin).expect("bin dir must be creatable");
    bin
}

/// A stub executable on the controlled PATH, so "this agent's CLI is
/// installed" becomes a fact the test sets rather than one it inherits.
#[cfg(unix)]
fn stub_tool(bin: &Path, name: &str) {
    let path = bin.join(name);
    std::fs::write(&path, "#!/bin/sh\nexit 0\n").expect("stub must be writable");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
        .expect("stub must be executable");
}

/// A CLI `where` finds: `name.cmd`, which PATHEXT names, exiting 0.
#[cfg(windows)]
fn stub_tool(bin: &Path, name: &str) {
    std::fs::write(bin.join(format!("{name}.cmd")), "@exit /b 0\r\n")
        .expect("stub must be writable");
}

fn project(root: &Path, policy: &str) -> PathBuf {
    let proj = root.join("proj");
    std::fs::create_dir_all(proj.join(".termaxa")).expect("project dir must be creatable");
    std::fs::write(proj.join(".termaxa").join("policy.yaml"), policy)
        .expect("policy must be writable");
    accept(root, &proj);
    proj
}

const DENIES: &str =
    "version: 1\ndefault: ask\nrules:\n  - match: \"rm -rf /*\"\n    action: deny\n";

/// Register the real test binary as the hook, in each agent's own shape:
/// for Claude Code on both of its shell tools, failing closed, as `init`
/// writes it.
fn wire_claude(proj: &Path) {
    wire_claude_with(
        proj,
        &format!("{} hook", env!("CARGO_BIN_EXE_termaxa")),
        Some("block"),
    );
}

fn wire_claude_with(proj: &Path, command: &str, on_failure: Option<&str>) {
    let dir = proj.join(".claude");
    std::fs::create_dir_all(&dir).expect("agent dir must be creatable");
    let mut handler = serde_json::json!({ "type": "command", "command": command });
    if let Some(v) = on_failure {
        handler["onFailure"] = serde_json::json!(v);
    }
    std::fs::write(
        dir.join("settings.json"),
        serde_json::json!({
            "hooks": { "PreToolUse": [
                { "matcher": "Bash|PowerShell|Monitor", "hooks": [handler] },
                { "matcher": "Skill|Agent|Task", "hooks": [handler] }
            ] }
        })
        .to_string(),
    )
    .expect("settings must be writable");
    std::fs::write(
        dir.join("settings.local.json"),
        serde_json::json!({
            "hooks": { "PreSkillShellCommand": [
                { "matcher": "Bash|PowerShell", "hooks": [handler] }
            ] }
        })
        .to_string(),
    )
    .expect("settings must be writable");
}

fn wire_copilot(proj: &Path) {
    let dir = proj.join(".github").join("hooks");
    std::fs::create_dir_all(&dir).expect("agent dir must be creatable");
    std::fs::write(
        dir.join("hooks.json"),
        serde_json::json!({
            "version": 1,
            "hooks": { "preToolUse": [
                { "type": "command", "command": format!("{} hook", env!("CARGO_BIN_EXE_termaxa")),
                  "failClosed": true }
            ] }
        })
        .to_string(),
    )
    .expect("hooks must be writable");
}

#[test]
fn a_directory_with_nothing_in_it_is_reported_as_such() {
    let tmp = scratch("bare");
    let bin = controlled_path(&tmp);
    let empty = tmp.join("empty");
    std::fs::create_dir_all(&empty).expect("dir must be creatable");

    let out = doctor(&tmp.join("home"), &empty, &bin);
    assert_eq!(out.code, 1, "a missing policy is something to fix");
    assert!(
        out.stdout.contains("no .termaxa/policy.yaml"),
        "{:?}",
        out.stdout
    );
    assert!(
        out.stdout.contains("no agent harness detected"),
        "with no agent directory and no agent binary, there is no harness: {:?}",
        out.stdout
    );
    assert!(
        out.stdout.contains("run `termaxa init`"),
        "{:?}",
        out.stdout
    );
}

#[test]
fn an_initialised_project_without_an_agent_has_nothing_to_fix() {
    let tmp = scratch("clean");
    let bin = controlled_path(&tmp);
    let proj = project(&tmp, DENIES);
    // `init` records the policy baseline, which is the remaining problem in
    // an otherwise healthy tree. It runs on the same controlled PATH as
    // `doctor` below: with the developer's PATH it found a `claude` on a box
    // that has one, wired the hook, and `doctor`, which cannot see that
    // `claude`, reported the hook as not firing (roadmap §2d item 5).
    Command::new(env!("CARGO_BIN_EXE_termaxa"))
        .arg("init")
        .current_dir(&proj)
        .env("TERMAXA_HOME", tmp.join("home"))
        .env("NO_COLOR", "1")
        .env("PATH", &bin)
        .output()
        .expect("the binary must be runnable");

    let out = doctor(&tmp.join("home"), &proj, &bin);
    assert_eq!(out.code, 0, "nothing left to fix: {:?}", out.stdout);
    assert!(
        out.stdout.contains("Everything checks out"),
        "{:?}",
        out.stdout
    );
    assert!(
        out.stdout.contains("no agent harness detected"),
        "no agent directory and no agent binary means no harness: {:?}",
        out.stdout
    );
}

#[test]
fn a_wired_hook_reports_as_live_and_leaves_nothing_to_fix() {
    let tmp = scratch("live");
    let bin = controlled_path(&tmp);
    let proj = project(&tmp, DENIES);
    wire_claude(&proj);
    Command::new(env!("CARGO_BIN_EXE_termaxa"))
        .arg("init")
        .current_dir(&proj)
        .env("TERMAXA_HOME", tmp.join("home"))
        .env("NO_COLOR", "1")
        .output()
        .expect("the binary must be runnable");

    let out = doctor(&tmp.join("home"), &proj, &bin);
    assert!(
        out.stdout.contains("hook configured and live"),
        "the registered command answered when doctor invoked it: {:?}",
        out.stdout
    );
    // The policy denies `rm -rf /`, so the permissiveness note stays quiet,
    // and the hook fails closed, so that note does too.
    assert!(!out.stdout.contains("does not deny"), "{:?}", out.stdout);
    assert!(
        !out.stdout.contains("lets the call run"),
        "{:?}",
        out.stdout
    );
    assert_eq!(out.code, 0, "nothing to fix: {:?}", out.stdout);
}

#[test]
fn a_live_hook_that_fails_open_is_said_to() {
    // A registration from before `init` wrote `onFailure`: it answers, and a
    // termaxa that could not would let the call run under Claude Code. Said,
    // and not counted against the run, since nothing is wrong today.
    let tmp = scratch("fails-open");
    let bin = controlled_path(&tmp);
    let proj = project(&tmp, DENIES);
    wire_claude_with(
        &proj,
        &format!("{} hook", env!("CARGO_BIN_EXE_termaxa")),
        None,
    );

    let out = doctor(&tmp.join("home"), &proj, &bin);
    assert!(
        out.stdout.contains("hook configured and live"),
        "{:?}",
        out.stdout
    );
    assert!(
        out.stdout
            .contains("a termaxa that cannot start, fails or times out lets the call run"),
        "{:?}",
        out.stdout
    );
}

#[test]
fn a_dead_hook_that_fails_closed_is_said_to_refuse_rather_than_run() {
    // Registered, failing closed, and pointing at a termaxa that is not
    // there: Claude Code refuses every call (2.1.295 or later), so "commands
    // are ungated" would be the wrong thing to say.
    let tmp = scratch("dead-closed");
    let bin = controlled_path(&tmp);
    let proj = project(&tmp, DENIES);
    let gone = tmp.join("gone").join("termaxa");
    wire_claude_with(&proj, &format!("{} hook", gone.display()), Some("block"));

    let out = doctor(&tmp.join("home"), &proj, &bin);
    assert!(
        out.stdout
            .contains("NOT firing — Claude Code 2.1.295 or later refuses every call"),
        "{:?}",
        out.stdout
    );
    assert!(
        !out.stdout.contains("commands are ungated"),
        "{:?}",
        out.stdout
    );
    assert_eq!(out.code, 1, "a hook that does not run is something to fix");
}

#[test]
fn a_live_hook_over_a_policy_that_denies_nothing_is_flagged() {
    // Live means "answered when doctor invoked it", which is not the same as
    // "will stop anything". A green tick over a policy that denies nothing is
    // worth one more line. With the floor built into Termaxa, a policy
    // denies `rm -rf /` unless it turns that rule of the floor off, and
    // since 0.28.0 the rules on the gate's own file, which `/` holds.
    let tmp = scratch("permissive");
    let bin = controlled_path(&tmp);
    let proj = project(
        &tmp,
        concat!(
            "version: 1\ndefault: allow\nrules: []\n",
            "floor_off: [\"rm -rf /\", \"path:*/termaxa\", \"path:*/termaxa.exe\"]\n",
        ),
    );
    wire_claude(&proj);

    let out = doctor(&tmp.join("home"), &proj, &bin);
    assert!(
        out.stdout.contains("hook configured and live"),
        "{:?}",
        out.stdout
    );
    assert!(
        out.stdout.contains("does not deny `rm -rf /`"),
        "a gate that stops nothing has to say so next to its tick: {:?}",
        out.stdout
    );
}

#[test]
fn each_agent_is_detected_by_its_own_evidence() {
    // Claude Code and Cursor by their directories; Copilot by its CLI being
    // on PATH together with a registration. None of those binaries exist on
    // this PATH unless the test puts them there, so what is asserted is the
    // detection rule rather than the machine the suite runs on.
    let tmp = scratch("agents");
    let bin = controlled_path(&tmp);
    let proj = project(&tmp, DENIES);
    // Directories only for the two that are detected by one: a registration
    // would add a liveness probe, and each probe costs its whole timeout.
    std::fs::create_dir_all(proj.join(".claude")).expect("agent dir must be creatable");
    std::fs::create_dir_all(proj.join(".cursor")).expect("agent dir must be creatable");
    wire_copilot(&proj);
    stub_tool(&bin, "gh");

    let out = doctor(&tmp.join("home"), &proj, &bin);
    // The agent LINE and its state, not the bare name: every name also appears
    // in the list of things to fix, so `contains("Cursor")` is satisfied by the
    // output of NOT detecting it. Each agent here is detected a different way
    // and lands in a different state, and the assertion says which.
    for agent in ["Claude Code", "Cursor"] {
        assert!(
            out.stdout
                .contains(&format!("{agent:<13}detected, hook NOT configured")),
            "{agent} is detected by its directory alone, and is not wired: {:?}",
            out.stdout
        );
    }
    assert!(
        out.stdout
            .contains(&format!("{:<13}hook configured and live", "Copilot CLI")),
        "Copilot is detected by gh on PATH plus a registration, and that \
         registration answers: {:?}",
        out.stdout
    );
    assert!(
        !out.stdout.contains("no agent harness detected"),
        "{:?}",
        out.stdout
    );
    // Cursor is detected here but not registered, and the restart advice
    // only makes sense once there is a registration to restart into.
    assert!(
        !out.stdout.contains("restart Cursor"),
        "nothing was wired, so there is nothing to restart for: {:?}",
        out.stdout
    );
}

#[test]
fn a_wired_cursor_is_told_to_restart() {
    // The counterpart to the silence asserted above. Without this, deleting
    // the hint from doctor entirely would break no test: an absence is only
    // meaningful next to a presence.
    let tmp = scratch("cursor-wired");
    let bin = controlled_path(&tmp);
    let proj = project(&tmp, DENIES);
    let dir = proj.join(".cursor");
    std::fs::create_dir_all(&dir).expect("agent dir must be creatable");
    std::fs::write(
        dir.join("hooks.json"),
        serde_json::json!({
            "beforeShellExecution": [
                { "command": format!("{} hook", env!("CARGO_BIN_EXE_termaxa")) }
            ]
        })
        .to_string(),
    )
    .expect("hooks must be writable");

    let out = doctor(&tmp.join("home"), &proj, &bin);
    assert!(
        out.stdout.contains("restart Cursor"),
        "a registration Cursor has not reloaded is a hook that does not fire: {:?}",
        out.stdout
    );
}

#[test]
fn a_hook_that_has_already_run_silences_the_warning() {
    // The warning pairs "an agent is present" with "the gate has never seen
    // one of its commands". Once an agent has actually reached the gate,
    // repeating it would be noise on a healthy install.
    let tmp = scratch("hooked");
    let bin = controlled_path(&tmp);
    let home = tmp.join("home");
    let proj = project(&tmp, DENIES);
    std::fs::create_dir_all(proj.join(".claude")).expect("agent dir must be creatable");

    let payload = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "cwd": proj.display().to_string(),
        "session_id": "sess-doctor",
        "tool_input": { "command": "ls -la" }
    })
    .to_string();
    let mut child = Command::new(env!("CARGO_BIN_EXE_termaxa"))
        .arg("hook")
        .current_dir(&proj)
        .env("TERMAXA_HOME", &home)
        .env("NO_COLOR", "1")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("the binary must be runnable");
    {
        use std::io::Write as _;
        child
            .stdin
            .take()
            .expect("stdin must be piped")
            .write_all(payload.as_bytes())
            .expect("the payload must be writable");
    }
    child.wait().expect("the hook must exit");

    let out = doctor(&home, &proj, &bin);
    assert!(
        out.stdout.contains("audit entries (1 from hooks)"),
        "the entry came from a hook, and the count says which: {:?}",
        out.stdout
    );
    assert!(
        !out.stdout.contains("no hook entries yet"),
        "the gate has seen an agent command, so the warning must stop: {:?}",
        out.stdout
    );
}

#[test]
fn an_unregistered_agent_directory_is_reported_as_not_wired() {
    // The directory is evidence the harness exists; the registration is a
    // separate question, and conflating them is how a green tick ends up
    // over an ungated session.
    let tmp = scratch("unwired");
    let bin = controlled_path(&tmp);
    let proj = project(&tmp, DENIES);
    std::fs::create_dir_all(proj.join(".claude")).expect("agent dir must be creatable");

    let out = doctor(&tmp.join("home"), &proj, &bin);
    assert!(
        out.stdout.contains(&format!(
            "{:<13}detected, hook NOT configured",
            "Claude Code"
        )),
        "{:?}",
        out.stdout
    );
    assert!(
        !out.stdout.contains("no agent harness detected"),
        "the directory alone is enough to detect the harness: {:?}",
        out.stdout
    );
    assert_eq!(out.code, 1, "an unwired agent is something to fix");
}

#[test]
fn the_log_line_separates_hook_entries_from_the_rest() {
    let tmp = scratch("log");
    let bin = controlled_path(&tmp);
    let home = tmp.join("home");
    let proj = project(&tmp, DENIES);
    wire_claude(&proj);

    // A `check` is an audit entry, but it is not an agent reaching the gate.
    Command::new(env!("CARGO_BIN_EXE_termaxa"))
        .args(["check", "rm -rf /nonexistent-tmx-fixture"])
        .current_dir(&proj)
        .env("TERMAXA_HOME", &home)
        .env("NO_COLOR", "1")
        .output()
        .expect("the binary must be runnable");

    let out = doctor(&home, &proj, &bin);
    assert!(
        out.stdout.contains("audit entries (0 from hooks)"),
        "a check is not a hook entry: {:?}",
        out.stdout
    );
    assert!(
        out.stdout.contains("no hook entries yet"),
        "an agent is wired and has never reached the gate, which is the \
         pairing worth warning about: {:?}",
        out.stdout
    );
}

/// A project with no policy that a plugin's hook has watched (`termaxa hook
/// --plugin`): `init` is still the thing to do, and doctor says the project
/// is watched and where the record of that is, which a directory nobody
/// watched does not get said about it.
#[test]
fn a_watched_project_is_said_to_be_watched() {
    use std::io::Write as _;
    let tmp = scratch("watched");
    let bin = controlled_path(&tmp);
    let home = tmp.join("home");
    let proj = tmp.join("proj");
    std::fs::create_dir_all(proj.join(".git")).expect("checkout must be creatable");

    let before = doctor(&home, &proj, &bin);
    assert_eq!(before.code, 1);
    assert!(!before.stdout.contains("watched"), "{:?}", before.stdout);

    let user = tmp.join("user").join(".claude");
    std::fs::create_dir_all(&user).expect("the user's config dir must be creatable");
    let mut hook = Command::new(env!("CARGO_BIN_EXE_termaxa"))
        .args(["hook", "--plugin"])
        .current_dir(&proj)
        .env("TERMAXA_HOME", &home)
        .env("CLAUDE_CONFIG_DIR", &user)
        .env_remove("CLAUDE_PROJECT_DIR")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("the binary must be runnable");
    let _ = hook.stdin.take().expect("stdin must be piped").write_all(
        serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "cwd": proj.display().to_string(),
            "session_id": "D",
            "tool_input": { "command": "ls -la" }
        })
        .to_string()
        .as_bytes(),
    );
    hook.wait().expect("the hook must exit");

    let out = doctor(&home, &proj, &bin);
    assert_eq!(out.code, 1, "no policy is still something to fix");
    assert!(
        out.stdout
            .contains("watched: a plugin's hook keeps a record of this project"),
        "{:?}",
        out.stdout
    );
    assert!(out.stdout.contains("audit.jsonl"), "{:?}", out.stdout);
    assert!(
        out.stdout.contains("termaxa report --all"),
        "{:?}",
        out.stdout
    );
    assert!(
        out.stdout.contains("run `termaxa init`"),
        "{:?}",
        out.stdout
    );
}
