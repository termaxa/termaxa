//! Codex CLI's wiring: the hooks and the one setting `termaxa init --codex`
//! writes into a project's `.codex/`, and what `termaxa doctor` reads back,
//! Codex's own record of which hooks a person said yes to among it.
//!
//! Read in Codex's source and measured on codex-cli 0.155.1, 0.172.0 and
//! 0.180.0 with a model that plays a fixed list of calls (Dec 25, 2026):
//!
//! - Codex can open a terminal for a command and type into it while it runs
//!   (`write_stdin`), and runs no hook for what it types, by design. With
//!   `unified_exec_tty = false` under `[features]` it opens none and refuses
//!   a call that asks for one; commands still run, in the background too. A
//!   project's `.codex/config.toml` sets it.
//! - A hook that cannot start or fails lets the command run, unless it says
//!   `"onFailure": "block"` (0.173.0 or later; an earlier version reads past
//!   the key and runs the hook).
//! - A hook runs only once a person has said yes to it in Codex's own
//!   window. Codex keeps the hook's fingerprint in its `config.toml`, and a
//!   hook that has changed since waits for another yes. Until then a session
//!   with nobody at it (`codex exec`) runs its commands without the hook and
//!   says nothing.

use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

/// The tools whose calls the gate judges: the shell under the name Codex
/// gives a hook, and patches.
const TOOLS: &str = "Bash|apply_patch";
/// Every MCP server's tools, each of which is recorded.
const MCP: &str = "mcp__.*";
const TIMEOUT_SECS: u32 = 15;
/// The setting that keeps Codex from opening a terminal it could type into.
pub const TERMINAL_SETTING: &str = "unified_exec_tty";

/// What `install` did to one of the two files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Done {
    Wrote,
    /// It says already what `init` would write.
    Present,
    /// The person's own setting says otherwise and is left as it is.
    TheirsSaysOn,
    /// A `config.toml` whose `features` this does not edit.
    LeftAlone,
}

/// Writes the hooks and the setting for the project at `dir`, each into the
/// file that is there and beside what the person has in it.
pub fn install(dir: &Path) -> Result<(Done, Done)> {
    let home = dir.join(".codex");
    fs::create_dir_all(&home)?;
    let path = home.join("hooks.json");
    let before = match fs::read_to_string(&path) {
        Ok(text) => {
            let text = text.trim_start_matches('\u{feff}').to_string();
            Some(
                serde_json::from_str::<Value>(&text)
                    .context("existing .codex/hooks.json is not valid JSON")?,
            )
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e).context("cannot read .codex/hooks.json"),
    };
    let after = with_hooks(before.clone().unwrap_or_else(|| json!({})))?;
    let hooks = if before.as_ref() == Some(&after) {
        Done::Present
    } else {
        fs::write(&path, serde_json::to_string_pretty(&after)?)?;
        Done::Wrote
    };
    let path = home.join("config.toml");
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e).context("cannot read .codex/config.toml"),
    };
    let setting = match with_terminals_off(&text) {
        Edit::To(after) => {
            fs::write(&path, after)?;
            Done::Wrote
        }
        Edit::Off => Done::Present,
        Edit::On => Done::TheirsSaysOn,
        Edit::NotRead => Done::LeftAlone,
    };
    Ok((hooks, setting))
}

/// `file`, a `hooks.json`, with the gate's hooks in it: before a command, a
/// patch or an MCP tool's call, refusing it where the hook cannot answer,
/// and after a command or a patch, for the receipt. An entry an earlier
/// `init` wrote is brought up to date in place; whatever else the file
/// holds stays.
fn with_hooks(mut file: Value) -> Result<Value> {
    let handler = |blocks: bool| {
        let mut h =
            json!({ "type": "command", "command": "termaxa hook", "timeout": TIMEOUT_SECS });
        if blocks {
            h["onFailure"] = json!("block");
        }
        h
    };
    let hooks = file
        .as_object_mut()
        .context(".codex/hooks.json must be an object")?
        .entry("hooks")
        .or_insert(json!({}));
    for (event, matcher, blocks) in [
        ("PreToolUse", TOOLS, true),
        ("PreToolUse", MCP, true),
        ("PostToolUse", TOOLS, false),
    ] {
        let groups = hooks
            .as_object_mut()
            .context("`hooks` in .codex/hooks.json must be an object")?
            .entry(event)
            .or_insert(json!([]))
            .as_array_mut()
            .with_context(|| format!("`{event}` in .codex/hooks.json must be a list"))?;
        let ours = groups.iter_mut().find(|g| {
            g.get("matcher").and_then(|m| m.as_str()) == Some(matcher)
                && g.get("hooks").is_some_and(crate::hook::names_termaxa_hook)
        });
        let Some(group) = ours else {
            groups.push(json!({ "matcher": matcher, "hooks": [handler(blocks)] }));
            continue;
        };
        // What a person wrote into the handler, a path or another timeout,
        // is theirs; what refuses a call the hook cannot answer is added.
        for h in group
            .get_mut("hooks")
            .and_then(|h| h.as_array_mut())
            .into_iter()
            .flatten()
            .filter(|h| crate::hook::names_termaxa_hook(h))
        {
            if let Some(fields) = h.as_object_mut().filter(|_| blocks) {
                fields.entry("onFailure").or_insert(json!("block"));
            }
        }
    }
    Ok(file)
}

/// What adding the setting to a `config.toml` comes to.
#[derive(Debug, PartialEq, Eq)]
enum Edit {
    /// The file with the setting, and nothing else changed.
    To(String),
    Off,
    On,
    /// `features` is written in a way this does not add to.
    NotRead,
}

fn with_terminals_off(text: &str) -> Edit {
    match terminals(text) {
        Some(true) => return Edit::On,
        Some(false) => return Edit::Off,
        None => {}
    }
    let line = format!("{TERMINAL_SETTING} = false");
    let why = "# Added by `termaxa init --codex`: what Codex types into a terminal it has opened\n\
               # reaches no hook, so it opens none. Commands run as before.\n";
    let eol = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let own = |s: String| s.replace('\n', eol);
    let entries = scan(text);
    if let Some(at) = entries.iter().find_map(|e| match e {
        Entry::Table { name, end, .. } if *name == ["features"] => Some(*end),
        _ => None,
    }) {
        let mut out = text[..at].to_string();
        if !out.ends_with('\n') {
            out.push_str(eol);
        }
        out.push_str(&own(format!("{why}{line}\n")));
        out.push_str(&text[at..]);
        return Edit::To(out);
    }
    // `features.x = true` at the top, or `features = { … }`: a `[features]`
    // table beside it would not be TOML.
    let inline = entries.iter().any(|e| match e {
        Entry::Key { path, .. } => path.first().is_some_and(|p| p == "features"),
        _ => false,
    });
    if inline {
        return Edit::NotRead;
    }
    let mut out = text.to_string();
    if !out.is_empty() {
        if !out.ends_with('\n') {
            out.push_str(eol);
        }
        out.push_str(eol);
    }
    out.push_str(&own(format!("{why}[features]\n{line}\n")));
    Edit::To(out)
}

/// What a `config.toml` says of terminals for a command: whether Codex may
/// open them, or `None` where it does not say, which lets it.
fn terminals(text: &str) -> Option<bool> {
    scan(text).into_iter().rev().find_map(|e| match e {
        Entry::Key { path, value } if path == ["features", TERMINAL_SETTING] => match &*value {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        },
        _ => None,
    })
}

/// Whether Codex, started in `dir`, opens terminals it could type into:
/// the project's file speaks before the person's own.
pub fn opens_terminals(dir: &Path) -> bool {
    [Some(dir.join(".codex")), home()]
        .into_iter()
        .flatten()
        .filter_map(|d| fs::read_to_string(d.join("config.toml")).ok())
        .find_map(|t| terminals(&t))
        .unwrap_or(true)
}

/// Codex's own directory: the one `CODEX_HOME` names, or `~/.codex`.
pub fn home() -> Option<PathBuf> {
    crate::protect::moved_to("CODEX_HOME").or_else(|| {
        std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(|h| PathBuf::from(h).join(".codex"))
    })
}

/// Whether Codex runs the gate's hook in `hooks`, a `hooks.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust {
    /// A person said yes to it as it is.
    Yes,
    /// They said yes to what it was, and it has changed.
    ToAnEarlierOne,
    /// Nobody has.
    No,
    /// It is switched off in Codex.
    SwitchedOff,
}

/// Reads Codex's record of the `PreToolUse` hook that judges a command, as
/// the Codex of this `version` would, or the newest where it is not known.
/// `None` when the file has no such hook, or cannot be read.
pub fn trust(hooks: &Path, codex_home: &Path, version: Option<[u32; 3]>) -> Option<Trust> {
    let file: Value = serde_json::from_str(
        fs::read_to_string(hooks)
            .ok()?
            .trim_start_matches('\u{feff}'),
    )
    .ok()?;
    let config = fs::read_to_string(codex_home.join("config.toml")).unwrap_or_default();
    let groups = file.get("hooks")?.get("PreToolUse")?.as_array()?;
    let (g, group) = groups.iter().enumerate().find(|(_, g)| {
        g.get("hooks").is_some_and(crate::hook::names_termaxa_hook)
            && g.get("matcher")
                .and_then(|m| m.as_str())
                .is_none_or(|m| m.contains("Bash") || m.contains('*'))
    })?;
    let handlers = group.get("hooks")?.as_array()?;
    let (h, handler) = handlers
        .iter()
        .enumerate()
        .find(|(_, h)| crate::hook::names_termaxa_hook(h))?;
    let end = format!(":pre_tool_use:{g}:{h}");
    let same = |a: &str| {
        let (a, b) = (Path::new(a), hooks);
        a == b || matches!((a.canonicalize(), b.canonicalize()), (Ok(a), Ok(b)) if a == b)
    };
    let mut said = None;
    let mut enabled = None;
    for e in scan(&config) {
        let Entry::Key { path, value } = e else {
            continue;
        };
        let [top, state, key, field] = &path[..] else {
            continue;
        };
        if top != "hooks" || state != "state" || !key.strip_suffix(&end).is_some_and(same) {
            continue;
        }
        match field.as_str() {
            "trusted_hash" => said = Some(value),
            "enabled" => enabled = Some(value),
            _ => {}
        }
    }
    if enabled.as_deref() == Some("false") {
        return Some(Trust::SwitchedOff);
    }
    Some(match said {
        None => Trust::No,
        Some(hash) if fingerprint(group, handler, version) == hash => Trust::Yes,
        Some(_) => Trust::ToAnEarlierOne,
    })
}

/// The first Codex that reads `onFailure`.
const READS_ON_FAILURE: [u32; 3] = [0, 173, 0];

/// The fingerprint Codex keeps of a hook a person said yes to: the SHA-256
/// of its event, its matcher and its handler as Codex reads them, as JSON
/// with its keys in order. An older Codex passes over `onFailure`, and so
/// does its fingerprint.
fn fingerprint(group: &Value, handler: &Value, version: Option<[u32; 3]>) -> String {
    let mut read = json!({ "async": false, "timeout": 600 });
    for field in [
        "type",
        "command",
        "timeout",
        "async",
        "commandWindows",
        "statusMessage",
        "onFailure",
    ] {
        if field == "onFailure" && version.is_some_and(|v| v < READS_ON_FAILURE) {
            continue;
        }
        if let Some(v) = handler.get(field) {
            read[field] = v.clone();
        }
    }
    let mut identity = json!({ "event_name": "pre_tool_use", "hooks": [read] });
    if let Some(m) = group.get("matcher") {
        identity["matcher"] = m.clone();
    }
    format!(
        "sha256:{}",
        crate::fingerprint::sha256_hex(identity.to_string().as_bytes())
    )
}

/// A line of a TOML file this has a use for.
#[derive(Debug, PartialEq, Eq)]
enum Entry {
    /// `[a.b]`, and where the lines under its header begin.
    Table { name: Vec<String>, end: usize },
    /// `key = value`, its whole path, and the value without its quotes and
    /// the comment behind it.
    Key { path: Vec<String>, value: String },
}

/// The tables and the one-line keys of a TOML file, in order. No crate for
/// it: two settings are read and one is added, and a file Codex can read is
/// all this is given. A string over several lines is stepped over, so that a
/// line in it is not taken for a header.
fn scan(text: &str) -> Vec<Entry> {
    let mut out = Vec::new();
    let mut table: Vec<String> = Vec::new();
    let mut inside: Option<&str> = None;
    let mut at = 0;
    for raw in text.split_inclusive('\n') {
        at += raw.len();
        let line = raw.trim().trim_start_matches('\u{feff}');
        if let Some(quote) = inside {
            if line.contains(quote) {
                inside = None;
            }
            continue;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            // `[[a]]` is a list of tables: its keys are under no one path.
            let listed = rest.starts_with('[');
            let (name, _) = dotted(rest.trim_start_matches('['), ']');
            if !listed {
                out.push(Entry::Table {
                    name: name.clone(),
                    end: at,
                });
            }
            table = name;
            if listed {
                table.push("[]".into());
            }
            continue;
        }
        let (key, rest) = dotted(line, '=');
        let value = rest.trim();
        for quote in ["\"\"\"", "'''"] {
            if value.starts_with(quote) && !value[3..].contains(quote) {
                inside = Some(quote);
            }
        }
        if key.is_empty() || inside.is_some() {
            continue;
        }
        out.push(Entry::Key {
            path: table.iter().cloned().chain(key).collect(),
            value: scalar(value),
        });
    }
    out
}

/// The parts of a dotted key, quoted ones without their quotes, up to
/// `end`, and what follows it.
fn dotted(text: &str, end: char) -> (Vec<String>, &str) {
    let mut parts = Vec::new();
    let mut part = String::new();
    let mut chars = text.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            c if c == end => {
                parts.push(std::mem::take(&mut part).trim().to_string());
                return (parts, &text[i + c.len_utf8()..]);
            }
            '.' => parts.push(std::mem::take(&mut part).trim().to_string()),
            '\'' | '"' => {
                while let Some((_, q)) = chars.next() {
                    match q {
                        q if q == c => break,
                        '\\' if c == '"' => {
                            if let Some((_, e)) = chars.next() {
                                part.push(e);
                            }
                        }
                        q => part.push(q),
                    }
                }
            }
            c => part.push(c),
        }
    }
    (Vec::new(), "")
}

/// A one-line value without its quotes, or the comment behind it.
fn scalar(value: &str) -> String {
    match value.chars().next() {
        Some(q @ ('"' | '\'')) => value[1..].split(q).next().unwrap_or_default().to_string(),
        _ => value
            .split('#')
            .next()
            .unwrap_or_default()
            .trim()
            .to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The two hashes are the ones Codex 0.180.0 wrote into its own
    /// `config.toml` when the hook `init` wrote through 0.30.1 was approved
    /// in its window (Dec 25, 2026).
    #[test]
    fn the_fingerprint_is_the_one_codex_keeps() {
        let group = json!({
            "matcher": "Bash|apply_patch",
            "hooks": [{ "type": "command", "command": "termaxa hook", "timeout": 15 }]
        });
        const KEPT: &str =
            "sha256:1ed8561d65a01454a5eed822c24a7250a7d2e1029aeeb6d5d17e675588113391";
        let of = |group: &Value, v| fingerprint(group, &group["hooks"][0], v);
        assert_eq!(of(&group, None), KEPT);
        // The same hook, now failing closed, is another one to a Codex that
        // reads that, and the same to one that does not.
        let mut closed = group.clone();
        closed["hooks"][0]["onFailure"] = json!("block");
        assert_ne!(of(&closed, None), KEPT);
        assert_ne!(of(&closed, Some([0, 180, 0])), KEPT);
        assert_eq!(of(&closed, Some([0, 172, 0])), KEPT);
    }

    #[test]
    fn a_hooks_file_keeps_what_the_person_has_in_it() {
        let theirs = json!({ "type": "command", "command": "./audit.sh" });
        let before = json!({
            "description": "ours and theirs",
            "hooks": {
                "Stop": [{ "hooks": [theirs] }],
                "PreToolUse": [
                    { "matcher": "Bash", "hooks": [theirs] },
                    { "matcher": "Bash|apply_patch", "hooks": [
                        { "type": "command", "command": "/opt/termaxa hook", "timeout": 40 }
                    ]}
                ]
            }
        });
        let after = with_hooks(before.clone()).unwrap();
        assert_eq!(after["description"], before["description"]);
        assert_eq!(after["hooks"]["Stop"], before["hooks"]["Stop"]);
        let pre = after["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(pre.len(), 3, "{after:#}");
        assert_eq!(pre[0], before["hooks"]["PreToolUse"][0]);
        assert_eq!(
            pre[1]["hooks"][0],
            json!({ "type": "command", "command": "/opt/termaxa hook", "timeout": 40,
                    "onFailure": "block" })
        );
        assert_eq!(pre[2]["matcher"], "mcp__.*");
        assert_eq!(pre[2]["hooks"][0]["onFailure"], "block");
        // A receipt is for a call that ran: nothing is left to refuse.
        assert!(after["hooks"]["PostToolUse"][0]["hooks"][0]
            .get("onFailure")
            .is_none());
        // Twice is once.
        assert_eq!(with_hooks(after.clone()).unwrap(), after);
        // A person's "continue" is theirs.
        let mut loose = after.clone();
        loose["hooks"]["PreToolUse"][1]["hooks"][0]["onFailure"] = json!("continue");
        assert_eq!(with_hooks(loose.clone()).unwrap(), loose);
        assert!(with_hooks(json!([])).is_err());
        assert!(with_hooks(json!({ "hooks": { "PreToolUse": {} } })).is_err());
    }

    #[test]
    fn the_setting_is_added_where_the_file_has_room_for_it() {
        let to = |text: &str| match with_terminals_off(text) {
            Edit::To(after) => {
                assert_eq!(terminals(&after), Some(false), "{after}");
                after
            }
            other => panic!("{text}: {other:?}"),
        };
        assert!(to("").ends_with("[features]\nunified_exec_tty = false\n"));
        // Beside what is there, with nothing of it changed.
        let kept = "model = \"gpt-5.6-sol\"\n\n[mcp_servers.files]\ncommand = \"npx\"\n";
        let after = to(kept);
        assert!(after.starts_with(kept), "{after}");
        // Under a `[features]` that is there: a second one is no TOML.
        let has = "[features] # mine\nhooks = true\n\n[tui]\ntheme = \"dark\"\n";
        let after = to(has);
        assert_eq!(after.matches("[features]").count(), 1, "{after}");
        assert!(
            after.contains("hooks = true\n\n[tui]\ntheme = \"dark\"\n"),
            "{after}"
        );
        assert!(to("[features]").contains("[features]\n#"));
        assert!(to("a = 1\r\n").contains("[features]\r\nunified_exec_tty = false\r\n"));
        // Said already, either way, and in either spelling.
        for (text, edit) in [
            ("[features]\nunified_exec_tty = false\n", Edit::Off),
            (
                "[features]\nunified_exec_tty = true # I need it\n",
                Edit::On,
            ),
            ("features.unified_exec_tty = false\n", Edit::Off),
            ("features.hooks = true\n", Edit::NotRead),
            ("features = { hooks = true }\n", Edit::NotRead),
        ] {
            assert_eq!(with_terminals_off(text), edit, "{text}");
        }
        // Not a header, a line of a string, and not this table's key.
        let hidden = "notes = \"\"\"\n[features]\nunified_exec_tty = false\n\"\"\"\n\
                      [profiles.x]\nunified_exec_tty = false\n";
        assert_eq!(terminals(hidden), None);
        assert!(to(hidden).ends_with("[features]\nunified_exec_tty = false\n"));
    }

    #[test]
    fn codex_is_asked_whether_it_runs_the_hook() {
        let tmp = crate::testutil::TempTree::new("codex-trust");
        let (dir, home) = (tmp.path().join("app"), tmp.path().join("home"));
        fs::create_dir_all(dir.join(".codex")).unwrap();
        fs::create_dir_all(&home).unwrap();
        let hooks = dir.join(".codex").join("hooks.json");
        assert_eq!(trust(&hooks, &home, None), None, "no file, no hook");
        let file = with_hooks(json!({})).unwrap();
        fs::write(&hooks, file.to_string()).unwrap();
        assert_eq!(trust(&hooks, &home, None), Some(Trust::No));

        let group = &file["hooks"]["PreToolUse"][0];
        let now = fingerprint(group, &group["hooks"][0], None);
        let earlier = fingerprint(group, &group["hooks"][0], Some([0, 172, 0]));
        assert_ne!(now, earlier);
        let write = |quote: char, hash: &str, more: &str| {
            let key = hooks.display().to_string();
            let key = if quote == '"' {
                key.replace('\\', "\\\\")
            } else {
                key
            };
            fs::write(
                home.join("config.toml"),
                format!(
                    "[projects.\"/x\"]\ntrust_level = \"trusted\"\n\n[hooks.state]\n\n\
                     [hooks.state.{quote}{key}:pre_tool_use:0:0{quote}]\n\
                     trusted_hash = \"{hash}\"\n{more}"
                ),
            )
            .unwrap();
        };
        let (new, old) = (Some([0, 180, 0]), Some([0, 172, 0]));
        for (quote, hash, more, version, said) in [
            ('"', now.as_str(), "", new, Trust::Yes),
            ('\'', now.as_str(), "", None, Trust::Yes),
            ('"', now.as_str(), "", old, Trust::ToAnEarlierOne),
            ('"', earlier.as_str(), "", old, Trust::Yes),
            // What a person said yes to before `init` made it fail closed.
            ('"', earlier.as_str(), "", new, Trust::ToAnEarlierOne),
            (
                '"',
                now.as_str(),
                "enabled = false\n",
                new,
                Trust::SwitchedOff,
            ),
        ] {
            write(quote, hash, more);
            assert_eq!(
                trust(&hooks, &home, version),
                Some(said),
                "{quote} {hash} {more} {version:?}"
            );
        }
        // Another project's yes is not this one's.
        let text = fs::read_to_string(home.join("config.toml")).unwrap();
        fs::write(
            home.join("config.toml"),
            text.replace("hooks.json:pre", "other.json:pre"),
        )
        .unwrap();
        assert_eq!(trust(&hooks, &home, None), Some(Trust::No));
    }
}
