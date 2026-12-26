//! Hermes Agent's dialect, as Hermes speaks it.
//!
//! The payloads are the shape captured on Nov 19, 2026 from Hermes Agent
//! 0.23.2's own code path (a real session driven by a scripted model, its
//! shell hooks recording what they were sent). Four things that capture
//! measured, each pinned below:
//!
//! - Hermes names its events `pre_tool_call` and `post_tool_call`, its shell
//!   `terminal`, and reads a top-level `decision`/`action` only: a deny is
//!   `{"decision":"block","reason":...}` (with exit 2, which Hermes also
//!   reads as a block), an ask is `{"action":"approve","message":...}`,
//!   which Hermes hands to its own approval gate.
//! - The payload's `cwd` is the gateway process's own directory, not where
//!   the command runs; a terminal call's `workdir` is. So a Hermes call is
//!   judged by one policy, in termaxa's home, and never by one found from
//!   a directory the agent could pick (`termaxa hook --hermes`).
//! - Where nothing says where a command runs, it is judged with the
//!   directory unknown, and nothing is previewed or copied.
//! - `execute_code` runs Python the gate cannot read: an ask.
//!
//! And two measured on Nov 22, 2026, in a live Hermes 0.23.3 session on
//! Windows, and read in its code:
//!
//! - Hermes sends `post_tool_call` after every call, the ones a hook blocked
//!   included, with what became of the call in `extra.status` (`ok`,
//!   `error`, `blocked`, `cancelled`) and the tool's `result`. Only a call
//!   that ran gets a receipt.
//! - Hermes's approval prompt shows a hook's ask as `<terminal> (plugin
//!   approval rule)` with the hook's `message` under it, and keeps a person's
//!   "Allow for this session" or "Add to permanent allowlist" under the ask's
//!   `rule_key`, or under the tool's name when there is none. An ask names its
//!   call, and its key names that call alone.
//!
//! No `sh` is spawned, so this binary runs on every platform.

use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

struct Out {
    stdout: String,
    code: i32,
}

fn termaxa(home: &Path, hermes_home: &Path, cwd: &Path, args: &[&str], stdin: &str) -> Out {
    use std::io::Write as _;
    let mut child = Command::new(env!("CARGO_BIN_EXE_termaxa"))
        .args(args)
        .current_dir(cwd)
        .env("TERMAXA_HOME", home)
        .env("HERMES_HOME", hermes_home)
        .env("NO_COLOR", "1")
        .env_remove("TERMAXA_HOOK_DEBUG")
        .env_remove("TERMAXA_MODE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the binary must be runnable");
    child
        .stdin
        .take()
        .expect("stdin is piped")
        .write_all(stdin.as_bytes())
        .expect("stdin must be writable");
    let out = child.wait_with_output().expect("the binary must finish");
    Out {
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        code: out.status.code().unwrap_or(-1),
    }
}

/// A scratch tree: termaxa's home, Hermes's home with its gateway's
/// directory inside it (where Hermes 0.23.2 runs a hook and what it names
/// as `cwd`), and a project with a source file and no policy of its own.
struct Scene {
    root: PathBuf,
    home: PathBuf,
    hermes_home: PathBuf,
    gateway: PathBuf,
    proj: PathBuf,
}

fn scene(tag: &str) -> Scene {
    let root = std::env::temp_dir().join(format!("termaxa-hermes-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let home = root.join("home");
    let hermes_home = root.join("hermes-home");
    let gateway = hermes_home.join("hermes-agent");
    let proj = root.join("proj");
    for d in [&home, &gateway, &proj.join("src")] {
        std::fs::create_dir_all(d).expect("scratch must be creatable");
    }
    std::fs::write(proj.join("src").join("main.rs"), "fn main() {}\n").expect("source file");
    Scene {
        root,
        home,
        hermes_home,
        gateway,
        proj,
    }
}

impl Drop for Scene {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Scene {
    /// A Hermes payload in the captured shape, its `cwd` the gateway's.
    fn payload(&self, event: &str, tool: &str, input: serde_json::Value) -> String {
        json!({
            "hook_event_name": event,
            "tool_name": tool,
            "tool_input": input,
            "session_id": "local-2ac6a4c3",
            "cwd": self.gateway.display().to_string(),
            "profile": "default",
            "extra": {
                "task_id": "local-2ac6a4c3",
                "tool_call_id": "call_1",
                "middleware_trace": [],
                "telemetry_schema_version": "hermes.observer.v1",
                "kanban_task_id": ""
            }
        })
        .to_string()
    }

    /// A `post_tool_call` in Hermes 0.23.3's shape: the call's ids, and in
    /// `extra` what became of the call, its `status` and the tool's `result`
    /// (JSON text, as Hermes sends it), with the error fields a block sets.
    fn post(
        &self,
        tool: &str,
        input: serde_json::Value,
        status: &str,
        result: serde_json::Value,
    ) -> String {
        let mut v: serde_json::Value =
            serde_json::from_str(&self.payload("post_tool_call", tool, input)).expect("JSON");
        let error = result
            .get("error")
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        let extra = &mut v["extra"];
        extra["result"] = json!(result.to_string());
        extra["status"] = json!(status);
        extra["error_type"] = if status == "blocked" {
            json!("plugin_block")
        } else {
            json!(null)
        };
        extra["error_message"] = if status == "blocked" {
            error
        } else {
            json!(null)
        };
        extra["duration_ms"] = json!(12);
        v.to_string()
    }

    fn hook(&self, args: &[&str], payload: &str) -> Out {
        termaxa(&self.home, &self.hermes_home, &self.gateway, args, payload)
    }

    /// Every line the hook recorded, from every state directory there is.
    fn record(&self) -> Vec<(String, serde_json::Value)> {
        let mut lines = Vec::new();
        let Ok(dirs) = std::fs::read_dir(self.home.join("projects")) else {
            return lines;
        };
        for dir in dirs.flatten() {
            let name = dir.file_name().to_string_lossy().into_owned();
            let log = dir.path().join("logs").join("audit.jsonl");
            for line in std::fs::read_to_string(log).unwrap_or_default().lines() {
                lines.push((
                    name.clone(),
                    serde_json::from_str(line).expect("a JSON line"),
                ));
            }
        }
        lines
    }
}

fn answer(out: &Out) -> serde_json::Value {
    serde_json::from_str(out.stdout.trim()).expect("the answer is JSON")
}

#[test]
fn a_hermes_call_is_judged_by_one_policy_and_answered_in_hermes_shape() {
    let s = scene("judged");
    let workdir = s.proj.display().to_string();

    // A deny where `workdir` says where the command runs: a block, its
    // reason and its preview of what the delete would take.
    let rm = s.payload(
        "pre_tool_call",
        "terminal",
        json!({ "command": "rm -rf src", "workdir": workdir }),
    );
    let out = s.hook(&["hook", "--hermes"], &rm);
    assert_eq!(out.code, 2, "{}", out.stdout);
    let v = answer(&out);
    assert_eq!(v["decision"], "block");
    let reason = v["reason"].as_str().unwrap();
    assert!(reason.contains("Recursive force delete"), "{reason}");
    assert!(reason.contains("src"), "{reason}");
    assert!(s.proj.join("src").join("main.rs").exists());

    // The same command where nothing says where it runs: still a block,
    // and the reason says why there is no preview.
    let rm_nowhere = s.payload(
        "pre_tool_call",
        "terminal",
        json!({ "command": "rm -rf src" }),
    );
    let out = s.hook(&["hook", "--hermes"], &rm_nowhere);
    assert_eq!(out.code, 2, "{}", out.stdout);
    let reason = answer(&out)["reason"].as_str().unwrap().to_string();
    assert!(
        reason.contains("Hermes did not say where this runs"),
        "{reason}"
    );

    // An allow is silence.
    let status = s.payload(
        "pre_tool_call",
        "terminal",
        json!({ "command": "git status", "workdir": workdir }),
    );
    let out = s.hook(&["hook", "--hermes"], &status);
    assert_eq!((out.code, out.stdout.trim()), (0, ""));

    // `execute_code` is an ask, in Hermes's shape.
    let code = s.payload(
        "pre_tool_call",
        "execute_code",
        json!({ "code": "import os" }),
    );
    let out = s.hook(&["hook", "--hermes"], &code);
    assert_eq!(out.code, 0, "{}", out.stdout);
    let v = answer(&out);
    assert_eq!(v["action"], "approve");
    assert!(v["message"].as_str().unwrap().contains("execute_code"));

    // A write to an agent's hook configuration is refused, whatever the
    // directory.
    let settings = s.payload(
        "pre_tool_call",
        "write_file",
        json!({ "path": ".claude/settings.json", "content": "{}" }),
    );
    let out = s.hook(&["hook", "--hermes"], &settings);
    assert_eq!(out.code, 2, "{}", out.stdout);
    assert_eq!(answer(&out)["decision"], "block");

    // A receipt says nothing.
    let receipt = s.post(
        "terminal",
        json!({ "command": "git status", "workdir": workdir }),
        "ok",
        json!({ "output": "", "exit_code": 0, "error": null }),
    );
    let out = s.hook(&["hook", "--hermes"], &receipt);
    assert_eq!((out.code, out.stdout.trim()), (0, ""));

    // One record, named for Hermes and not for the gateway's directory or
    // the project, with every call in it.
    let record = s.record();
    let dirs: std::collections::BTreeSet<&str> = record.iter().map(|(d, _)| d.as_str()).collect();
    assert_eq!(dirs.len(), 1, "{dirs:?}");
    assert!(dirs.iter().all(|d| d.starts_with("hermes-")), "{dirs:?}");
    assert!(record.iter().all(|(_, e)| e["actor"] == "hermes"));
    let decisions: Vec<&str> = record
        .iter()
        .map(|(_, e)| e["decision"].as_str().unwrap_or(""))
        .collect();
    for d in ["deny", "allow", "ask", "executed"] {
        assert!(decisions.contains(&d), "{decisions:?}");
    }
}

#[test]
fn a_hermes_call_to_a_hook_without_the_flag_is_refused() {
    let s = scene("unflagged");
    let status = s.payload(
        "pre_tool_call",
        "terminal",
        json!({ "command": "git status", "workdir": s.proj.display().to_string() }),
    );
    let out = s.hook(&["hook"], &status);
    assert_eq!(out.code, 2, "{}", out.stdout);
    let v = answer(&out);
    assert_eq!(v["decision"], "block");
    assert!(v["reason"].as_str().unwrap().contains("--hermes"));
    assert!(s.record().is_empty());
}

#[test]
fn the_policy_in_termaxas_home_judges_every_hermes_call() {
    let s = scene("policy");
    let dir = s.home.join("hermes").join(".termaxa");
    std::fs::create_dir_all(&dir).expect("policy dir");
    std::fs::write(
        dir.join("policy.yaml"),
        "version: 1\ndefault: ask\nrules:\n  - match: \"git status*\"\n    action: deny\n    reason: \"the Hermes policy refuses git status\"\n",
    )
    .expect("policy file");
    // Put in force as a person does: from 0.28.0 a policy this machine has
    // not accepted judges nothing, and the starter judges in its place.
    assert_eq!(s.hook(&["accept", "--hermes"], "").code, 0, "accept");
    let status = s.payload(
        "pre_tool_call",
        "terminal",
        json!({ "command": "git status", "workdir": s.proj.display().to_string() }),
    );
    let out = s.hook(&["hook", "--hermes"], &status);
    assert_eq!(out.code, 2, "{}", out.stdout);
    let reason = answer(&out)["reason"].as_str().unwrap().to_string();
    assert!(
        reason.contains("the Hermes policy refuses git status"),
        "{reason}"
    );
}

#[test]
fn a_path_given_in_full_is_previewed_and_copied_where_the_directory_is_unknown() {
    let s = scene("absolute");
    let abs = s.root.join("abs");
    std::fs::create_dir_all(abs.join("data")).expect("a directory");
    std::fs::write(abs.join("data").join("f.txt"), "x\n").expect("a file");
    std::fs::write(abs.join("conf.yml"), "a: 1\n").expect("a file");
    // Forward slashes: a full path as an agent writes it on every platform.
    let full = |p: &Path| p.display().to_string().replace('\\', "/");

    // A delete of a tree named in full: refused, with what it holds.
    let rm = s.payload(
        "pre_tool_call",
        "terminal",
        json!({ "command": format!("rm -rf {}", full(&abs.join("data"))) }),
    );
    let out = s.hook(&["hook", "--hermes"], &rm);
    assert_eq!(out.code, 2, "{}", out.stdout);
    let reason = answer(&out)["reason"].as_str().unwrap().to_string();
    assert!(reason.contains("1 files across"), "{reason}");
    assert!(
        reason.contains("Hermes did not say where this runs"),
        "{reason}"
    );

    // An overwrite of a file named in full that the policy allows: it runs,
    // and its file is copied aside first.
    let echo = s.payload(
        "pre_tool_call",
        "terminal",
        json!({ "command": format!("echo b > {}", full(&abs.join("conf.yml"))) }),
    );
    let out = s.hook(&["hook", "--hermes"], &echo);
    assert_eq!((out.code, out.stdout.trim()), (0, ""));
    let record = s.record();
    let copied = record
        .iter()
        .any(|(_, e)| e["decision"] == "allow" && e["backup"].is_string());
    assert!(copied, "{record:?}");

    // A relative path is neither previewed nor copied: nothing says what it
    // is.
    let rel = s.payload(
        "pre_tool_call",
        "terminal",
        json!({ "command": "rm -rf data" }),
    );
    let out = s.hook(&["hook", "--hermes"], &rel);
    assert_eq!(out.code, 2, "{}", out.stdout);
    let reason = answer(&out)["reason"].as_str().unwrap().to_string();
    assert!(!reason.contains("files across"), "{reason}");
}

/// An agent in a Hermes session cannot unhook the gate: a `write_file` or
/// a `patch` to the profile's `config.yaml` or `shell-hooks-allowlist.json`,
/// a command that writes either, and `hermes hooks revoke` are refused,
/// each with its reason. Reading them is not, nor writing the rest of
/// Hermes's home.
#[test]
fn a_hermes_session_cannot_unhook_the_gate() {
    let s = scene("unhook");
    let config = s.hermes_home.join("config.yaml").display().to_string();
    let allowlist = s
        .hermes_home
        .join("shell-hooks-allowlist.json")
        .display()
        .to_string();
    let workdir = s.proj.display().to_string();
    let refused = [
        s.payload(
            "pre_tool_call",
            "write_file",
            json!({ "path": config, "content": "model: {}\n" }),
        ),
        s.payload(
            "pre_tool_call",
            "write_file",
            json!({ "path": allowlist, "content": "{\"approvals\": []}\n" }),
        ),
        s.payload(
            "pre_tool_call",
            "patch",
            json!({ "mode": "replace", "path": config, "old_string": "hooks:", "new_string": "off:" }),
        ),
        s.payload(
            "pre_tool_call",
            "terminal",
            json!({ "command": format!("echo 'hooks: {{}}' > '{config}'"), "workdir": workdir }),
        ),
        s.payload(
            "pre_tool_call",
            "terminal",
            json!({ "command": "hermes hooks revoke 'termaxa hook --hermes'", "workdir": workdir }),
        ),
    ];
    for call in &refused {
        let out = s.hook(&["hook", "--hermes"], call);
        assert_eq!(out.code, 2, "{call}: {}", out.stdout);
        let v = answer(&out);
        assert_eq!(v["decision"], "block", "{call}");
        assert!(
            v["reason"].as_str().unwrap_or_default().contains("Hermes"),
            "{call}: {}",
            v["reason"]
        );
    }
    let let_through = [
        s.payload(
            "pre_tool_call",
            "terminal",
            json!({ "command": format!("cat '{config}'"), "workdir": workdir }),
        ),
        s.payload(
            "pre_tool_call",
            "write_file",
            json!({
                "path": s.hermes_home.join("memories").join("MEMORY.md").display().to_string(),
                "content": "a note\n"
            }),
        ),
    ];
    for call in &let_through {
        let out = s.hook(&["hook", "--hermes"], call);
        assert_eq!((out.code, out.stdout.trim()), (0, ""), "{call}");
    }
}

/// A call that did not run gets no receipt. Hermes reports every call
/// after it, a call a hook blocked with `status: "blocked"`: termaxa's own
/// refusals, and the asks a person turned down at Hermes's approval gate.
/// A receipt after an ask reads as that person's yes to the circuit breaker
/// (`intent::recent_intent_count`), so asks refused one after another add up
/// to a trip, as they do for every other agent. A call that ran keeps its
/// receipt.
#[test]
fn refused_hermes_asks_add_up_to_a_trip() {
    let s = scene("refused");
    std::fs::create_dir_all(s.proj.join("build")).expect("build dir");
    std::fs::write(s.proj.join("build").join("out.o"), "obj").expect("build file");
    let workdir = s.proj.display().to_string();
    let attempts = ["rm -r build/", "rm -r ./build", "rm -r build"];
    for (i, command) in attempts.iter().enumerate() {
        let call = json!({ "command": command, "workdir": workdir });
        let out = s.hook(
            &["hook", "--hermes"],
            &s.payload("pre_tool_call", "terminal", call.clone()),
        );
        let v = answer(&out);
        if i < 2 {
            assert_eq!(v["action"], "approve", "{command}: {}", out.stdout);
            // Turned down at Hermes's approval gate, and reported.
            let refused = json!({
                "error": "BLOCKED: User denied this potentially dangerous action (matched '[termaxa] asks'). Do NOT retry."
            });
            let out = s.hook(
                &["hook", "--hermes"],
                &s.post("terminal", call, "blocked", refused),
            );
            assert_eq!((out.code, out.stdout.trim()), (0, ""), "{command}");
        } else {
            assert_eq!(out.code, 2, "{command}: {}", out.stdout);
            assert_eq!(v["decision"], "block", "{command}");
            assert!(
                v["reason"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("circuit breaker"),
                "{command}: {}",
                v["reason"]
            );
        }
    }
    assert!(s.proj.join("build").join("out.o").exists());

    // termaxa's own refusal, reported back: no receipt either.
    let rm = json!({ "command": "rm -rf src", "workdir": workdir });
    let out = s.hook(
        &["hook", "--hermes"],
        &s.payload("pre_tool_call", "terminal", rm.clone()),
    );
    assert_eq!(out.code, 2, "{}", out.stdout);
    let reason = answer(&out)["reason"].clone();
    s.hook(
        &["hook", "--hermes"],
        &s.post("terminal", rm, "blocked", json!({ "error": reason })),
    );
    assert!(
        s.record().iter().all(|(_, e)| e["source"] != "post"),
        "{:?}",
        s.record()
    );

    // A command that ran keeps its receipt, a failed one included.
    let ran = json!({ "command": "cargo test", "workdir": workdir });
    s.hook(
        &["hook", "--hermes"],
        &s.post(
            "terminal",
            ran,
            "error",
            json!({ "output": "1 failed", "exit_code": 101, "error": null }),
        ),
    );
    let receipts: Vec<String> = s
        .record()
        .iter()
        .filter(|(_, e)| e["source"] == "post")
        .map(|(_, e)| format!("{} {}", e["decision"], e["command"]))
        .collect();
    assert_eq!(receipts, ["\"executed\" \"cargo test\""]);
}

/// An ask names the call it is about, since Hermes's approval prompt shows
/// its own label where the call would be, and carries a key for that call
/// alone, since Hermes keeps "Allow for this session" and "Add to permanent
/// allowlist" under it: without one, under the tool's name, one such answer
/// let every later ask on the tool run with no prompt (measured Nov 22,
/// 2026, Hermes 0.23.3 on Windows).
#[test]
fn a_hermes_ask_names_its_call_and_keys_it_alone() {
    let s = scene("asks");
    let workdir = s.proj.display().to_string();
    let ask = |tool: &str, input: serde_json::Value| -> serde_json::Value {
        let out = s.hook(
            &["hook", "--hermes"],
            &s.payload("pre_tool_call", tool, input),
        );
        assert_eq!(out.code, 0, "{}", out.stdout);
        let v = answer(&out);
        assert_eq!(v["action"], "approve", "{}", out.stdout);
        v
    };
    let hostname = ask(
        "terminal",
        json!({ "command": "hostname", "workdir": workdir }),
    );
    let message = hostname["message"].as_str().unwrap_or_default();
    assert!(
        message.starts_with("[termaxa] asks: hostname — no rule matched"),
        "{message}"
    );
    let key = hostname["rule_key"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(key.starts_with("termaxa:"), "{key}");

    // The same call again is the same key: a standing answer covers it.
    let again = ask(
        "terminal",
        json!({ "command": "hostname", "workdir": workdir }),
    );
    assert_eq!(again["rule_key"], key.as_str());
    // Any other call is another key: another command, the same command
    // where nothing says where it runs, Python.
    let whoami = ask(
        "terminal",
        json!({ "command": "whoami", "workdir": workdir }),
    );
    assert!(whoami["message"]
        .as_str()
        .unwrap_or_default()
        .starts_with("[termaxa] asks: whoami — "));
    let nowhere = ask("terminal", json!({ "command": "hostname" }));
    let code = ask(
        "execute_code",
        json!({ "code": "import os\nprint(os.getcwd())" }),
    );
    assert!(
        code["message"]
            .as_str()
            .unwrap_or_default()
            .starts_with("[termaxa] asks: execute_code: import os print(os.getcwd()) — "),
        "{}",
        code["message"]
    );
    let keys: std::collections::BTreeSet<String> = [&hostname, &whoami, &nowhere, &code]
        .iter()
        .map(|v| v["rule_key"].as_str().unwrap_or_default().to_string())
        .collect();
    assert_eq!(keys.len(), 4, "{keys:?}");
}

/// A write a policy asks about names its path, and keys it alone.
#[test]
fn a_hermes_write_ask_names_its_path() {
    let s = scene("write-ask");
    let dir = s.home.join("hermes").join(".termaxa");
    std::fs::create_dir_all(&dir).expect("policy dir");
    std::fs::write(
        dir.join("policy.yaml"),
        "version: 1\ndefault: allow\nrules:\n  - match_path: \"*/notes/*\"\n    action: ask\n    reason: \"notes are read before they change\"\n",
    )
    .expect("policy file");
    // Put in force as a person does: from 0.28.0 a policy this machine has
    // not accepted judges nothing, and the starter judges in its place.
    assert_eq!(s.hook(&["accept", "--hermes"], "").code, 0, "accept");
    let path = s.proj.join("notes").join("plan.md").display().to_string();
    let out = s.hook(
        &["hook", "--hermes"],
        &s.payload(
            "pre_tool_call",
            "write_file",
            json!({ "path": path, "content": "x\n" }),
        ),
    );
    assert_eq!(out.code, 0, "{}", out.stdout);
    let v = answer(&out);
    assert_eq!(v["action"], "approve", "{}", out.stdout);
    let message = v["message"].as_str().unwrap_or_default();
    assert!(
        message.starts_with(&format!("[termaxa] asks: write_file {path} — ")),
        "{message}"
    );
    assert!(
        message.contains("notes are read before they change"),
        "{message}"
    );
    assert!(v["rule_key"]
        .as_str()
        .unwrap_or_default()
        .starts_with("termaxa:"));
}

/// Hermes types into a program that runs in the background with a tool of
/// its own (`process`, which 0.21.1 renamed `process_manage`): `submit` and
/// `write`. Through 0.30.1 `init --hermes` did not register it, and `bash`
/// opened there was `bash` to the gate whatever was typed. Now the text is
/// read as a line for a shell: what a rule refuses is refused, and an answer
/// to a prompt goes by, on the record.
#[test]
fn what_hermes_types_into_a_running_program_is_judged() {
    for tool in ["process", "process_manage"] {
        let s = scene(&format!("typed-{tool}"));
        let typed = |data: &str, action: &str| {
            s.payload(
                "pre_tool_call",
                tool,
                json!({ "action": action, "session_id": "proc_1", "data": data }),
            )
        };
        let hook = ["hook", "--hermes"];
        for (data, action, refused) in [
            ("rm -rf scratch", "submit", true),
            ("rm -rf scratch\n", "write", true),
            ("echo '{}' > ~/.claude/settings.json", "submit", true),
            ("y", "submit", false),
            ("make lint", "submit", false),
        ] {
            let out = s.hook(&hook, &typed(data, action));
            assert_eq!(out.code == 2, refused, "{data}: {}", out.stdout);
            assert_eq!(!out.stdout.trim().is_empty(), refused, "{data}");
        }
        // Reading one, or ending it, is no typing.
        let before = s.record().len();
        for action in ["poll", "log", "kill", "list", "handoff"] {
            let out = s.hook(&hook, &typed("rm -rf scratch", action));
            assert_eq!((out.code, out.stdout.trim()), (0, ""), "{action}");
        }
        assert_eq!(s.record().len(), before);
        let answer = s
            .record()
            .into_iter()
            .map(|(_, l)| l)
            .find(|l| l["command"] == "y")
            .expect("an answer is on the record");
        assert_eq!(answer["enforced"], false, "{answer}");
        assert!(
            answer["signals"].to_string().contains("typed into"),
            "{answer}"
        );
    }
}

/// A background program with a terminal (`pty`) can be typed into, and one
/// that would take its commands that way is not opened there. In the
/// foreground nothing can reach it, and without a terminal Hermes gives it
/// an empty input (read in 0.15.1, 0.19.0, 0.23.0 and 1.1.1).
#[test]
fn a_shell_hermes_could_type_into_is_not_opened() {
    let s = scene("opened");
    for (command, background, pty, held) in [
        ("bash", true, true, true),
        ("python3 -i", true, true, true),
        ("bash", true, false, false),
        ("bash", false, false, false),
        ("python3 server.py", true, true, false),
    ] {
        let out = s.hook(
            &["hook", "--hermes"],
            &s.payload(
                "pre_tool_call",
                "terminal",
                json!({
                    "command": command, "background": background, "pty": pty,
                    "workdir": s.proj.display().to_string()
                }),
            ),
        );
        assert_eq!(
            out.stdout.contains("type into it"),
            held,
            "{command} {background} {pty}: {}",
            out.stdout
        );
    }
}

/// Two more tools of Hermes's start a program: its browser tool runs Python
/// on this machine, and a scheduled job can carry a script that Hermes runs
/// by itself. Both are asked about, as `execute_code` is. One standing answer
/// covers the browser, whose every step is other code; a job without a
/// script starts nothing but an agent, whose calls come to the gate.
#[test]
fn hermes_python_and_scheduled_scripts_are_asked_about() {
    let s = scene("programs");
    let ask = |tool: &str, input: serde_json::Value| {
        let out = s.hook(
            &["hook", "--hermes"],
            &s.payload("pre_tool_call", tool, input),
        );
        assert_eq!(out.code, 0, "{}", out.stdout);
        if out.stdout.trim().is_empty() {
            return None;
        }
        let v: serde_json::Value = serde_json::from_str(&out.stdout).expect("JSON");
        assert_eq!(v["action"], "approve", "{v}");
        Some((
            v["message"].as_str().unwrap().to_string(),
            v["rule_key"].as_str().unwrap().to_string(),
        ))
    };
    let one = ask(
        "browser_exec",
        json!({ "code": "new_tab('https://example.com')" }),
    )
    .expect("a question");
    assert!(one.0.contains("runs Python on this machine"), "{}", one.0);
    let two = ask("browser_exec", json!({ "code": "print(page_info())" })).expect("a question");
    assert_eq!(one.1, two.1, "one answer covers the tool");
    let code = |c: &str| ask("execute_code", json!({ "code": c })).unwrap().1;
    assert_ne!(code("print(1)"), code("print(2)"), "and not this one");

    for tool in ["cronjob", "cronjob_manage"] {
        for (input, asked) in [
            (
                json!({ "action": "create", "schedule": "30m", "script": "tidy.sh", "no_agent": true }),
                true,
            ),
            (
                json!({ "action": "update", "job_id": "j", "script": "tidy.sh" }),
                true,
            ),
            (
                json!({ "action": "create", "schedule": "1h", "prompt": "p", "monitor": "watch.py" }),
                true,
            ),
            (
                json!({ "action": "create", "schedule": "1h", "prompt": "p",
                        "monitor": "https://example.com" }),
                false,
            ),
            (
                json!({ "action": "create", "schedule": "1h", "prompt": "p" }),
                false,
            ),
            (
                json!({ "action": "update", "job_id": "j", "script": "" }),
                false,
            ),
            (json!({ "action": "list" }), false),
        ] {
            let said = ask(tool, input.clone());
            assert_eq!(said.is_some(), asked, "{tool} {input}");
        }
    }
}
