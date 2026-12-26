//! What Claude Code runs out of a skill, a slash command or an agent's
//! file, beside the tools the model calls, and what Copilot CLI does.
//!
//! Measured on Claude Code 2.1.358 with a model that plays a fixed list of
//! calls (Dec 25, 2026), with the gate wired as `init` wrote it through
//! 0.30.1, in enforce mode:
//!
//! - A line of a skill can hold a command, `` !`git status` ``, which Claude
//!   Code runs while it loads the skill. `PreToolUse` does not fire for it
//!   (its hooks reference says so): `` !`rm -r scratch` `` in a skill the
//!   model launched took the directory with no verdict, no copy and no
//!   record line. Since 2.1.332 a hook on `PreSkillShellCommand` is asked,
//!   with the command as it will run, and can refuse it.
//! - A skill's or an agent's file can declare hooks of its own, and an agent's
//!   the servers it starts, under `hooks:` and `mcpServers:` in its first
//!   lines. Each is a command, and nothing is asked about it. The launch of
//!   the skill or the agent is a tool call, though, so what the file declares
//!   is read there and judged then (`declared`).
//!
//! Copilot CLI 1.0.129 (measured the same day the same way) runs neither the
//! lines nor the hooks of a skill, and starts the servers an agent's file
//! names under `mcp-servers:`, one written in the same session included.
//!
//! Where the hook for `PreSkillShellCommand` is written matters, because an
//! event Claude Code does not know can cost it the hooks it does. Before
//! 2.1.101 it read nothing of a settings file that named one. A plugin whose
//! `hooks.json` named one lost every hook in it on 2.1.105 and 2.1.200, and
//! one whose manifest did on each version tried through 2.1.250; 2.1.300 and
//! later pass over the event alone. A second hooks file that the manifest
//! names was lost alone on every version tried, 2.0.77 to 2.1.358, and the
//! first one kept. So the hook goes into `settings.local.json`, which is one
//! machine's own and not shared with the project, only where this machine's
//! Claude Code knows the event, and in the plugin into a file of its own.

use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

/// The event for a command a skill or a slash command holds.
pub const SKILL_EVENT: &str = "PreSkillShellCommand";
/// The tools whose name that event's matcher is matched against.
const SKILL_SHELLS: &str = "Bash|PowerShell";
/// The first Claude Code that asks a hook about such a command.
pub const ASKS_ABOUT_SKILLS: [u32; 3] = [2, 1, 332];
/// The first whose hooks on `Bash` run for the `Monitor` tool too.
pub const MONITOR_IS_BASH: [u32; 3] = [2, 1, 314];

/// The Claude Code on this machine's PATH, if one is and says.
pub fn version() -> Option<[u32; 3]> {
    crate::child::version_of("claude")
}

pub fn shown(v: [u32; 3]) -> String {
    format!("{}.{}.{}", v[0], v[1], v[2])
}

/// What `install_skill_hook` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Installed {
    Wrote,
    Present,
    /// This Claude Code has no such event.
    TooOld([u32; 3]),
}

/// Registers the hook for a skill's own commands in the project's
/// `.claude/settings.local.json`, beside what is in it.
pub fn install_skill_hook(dir: &Path, version: Option<[u32; 3]>) -> Result<Installed> {
    if judges_skills(dir) {
        return Ok(Installed::Present);
    }
    if let Some(v) = version.filter(|v| *v < ASKS_ABOUT_SKILLS) {
        return Ok(Installed::TooOld(v));
    }
    let home = dir.join(".claude");
    fs::create_dir_all(&home)?;
    let path = home.join("settings.local.json");
    let mut settings: Value = match fs::read_to_string(&path) {
        Ok(text) => serde_json::from_str(text.trim_start_matches('\u{feff}'))
            .context("existing .claude/settings.local.json is not valid JSON")?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => json!({}),
        Err(e) => return Err(e).context("cannot read .claude/settings.local.json"),
    };
    settings
        .as_object_mut()
        .context(".claude/settings.local.json must be an object")?
        .entry("hooks")
        .or_insert(json!({}))
        .as_object_mut()
        .context("`hooks` in .claude/settings.local.json must be an object")?
        .entry(SKILL_EVENT)
        .or_insert(json!([]))
        .as_array_mut()
        .with_context(|| format!("`{SKILL_EVENT}` in .claude/settings.local.json must be a list"))?
        .push(skill_entry());
    fs::write(&path, serde_json::to_string_pretty(&settings)?)?;
    keep_out_of_git(dir, ".claude/settings.local.json");
    Ok(Installed::Wrote)
}

/// The registration itself, which the hand-wiring snippet shows too.
pub fn skill_entry() -> Value {
    json!({
        "matcher": SKILL_SHELLS,
        "hooks": [{ "type": "command", "command": "termaxa hook", "onFailure": "block" }]
    })
}

/// Whether a settings file Claude Code reads for `dir` registers the gate
/// for a skill's own commands.
pub fn judges_skills(dir: &Path) -> bool {
    let project = dir.join(".claude");
    let mut files = vec![
        project.join("settings.json"),
        project.join("settings.local.json"),
    ];
    files.extend(config_dir().map(|d| d.join("settings.json")));
    files.iter().any(|f| {
        fs::read_to_string(f)
            .ok()
            .and_then(|t| serde_json::from_str::<Value>(t.trim_start_matches('\u{feff}')).ok())
            .and_then(|v| v.get("hooks")?.get(SKILL_EVENT).cloned())
            .is_some_and(|e| crate::hook::names_termaxa_hook(&e))
    })
}

/// Claude Code's own directory: the one `CLAUDE_CONFIG_DIR` names, or
/// `~/.claude`.
fn config_dir() -> Option<PathBuf> {
    crate::protect::moved_to("CLAUDE_CONFIG_DIR").or_else(|| {
        std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(|h| PathBuf::from(h).join(".claude"))
    })
}

/// Lists a file that is one machine's own in this clone's
/// `.git/info/exclude`, unless git passes over it already. Claude Code does
/// the same for the file when it is the one to make it. Best effort: a
/// file git shows as new is no harm to the gate.
fn keep_out_of_git(dir: &Path, file: &str) {
    let git = |args: &[&str]| {
        std::process::Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_OPTIONAL_LOCKS", "0")
            .stdin(std::process::Stdio::null())
            .output()
            .ok()
    };
    // 0: passed over already; 1: not; anything else: no repository.
    if git(&["check-ignore", "-q", file]).and_then(|o| o.status.code()) != Some(1) {
        return;
    }
    let Some(at) = git(&["rev-parse", "--git-path", "info/exclude"])
        .filter(|o| o.status.success())
        .map(|o| dir.join(String::from_utf8_lossy(&o.stdout).trim()))
    else {
        return;
    };
    let prefix = git(&["rev-parse", "--show-prefix"])
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    let before = fs::read_to_string(&at).unwrap_or_default();
    let gap = if before.is_empty() || before.ends_with('\n') {
        ""
    } else {
        "\n"
    };
    if let Some(parent) = at.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(&at, format!("{before}{gap}/{prefix}{file}\n"));
}

/// What a skill's or an agent's file makes Claude Code run by itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declared {
    /// Whose file it is, for a reason: ``the skill `tidy` ``.
    pub by: String,
    /// Its commands, in the file's order.
    pub commands: Vec<String>,
}

/// The commands declared by the skill or the agent a call launches (`Skill`,
/// `Agent`, and `Task`, as Claude Code called the latter before; `task` in
/// Copilot CLI), when it launches one that declares any. A plugin's are not
/// read: what a plugin holds is under `.claude/plugins/`, which the floor
/// keeps an agent out of, and a person installed it.
pub fn declared(tool: &str, input: &Value, cwd: &str) -> Option<Declared> {
    let named = |k: &str| {
        input
            .get(k)
            .and_then(|n| n.as_str())
            .map(|n| n.trim_start_matches('/').to_string())
            .filter(|n| !n.is_empty())
    };
    let cwd = Path::new(cwd);
    let (what, name, files) = match tool {
        "Skill" => {
            let name = named("skill")?;
            let files = skill_files(cwd, &name);
            ("skill", name, files)
        }
        // Copilot CLI's names the agent `agent_type`, under Claude Code's name
        // for the tool too where it runs the hooks of `.claude/settings.json`.
        "Agent" | "Task" | "task" => {
            let (name, dirs) = match (named("subagent_type"), named("agent_type")) {
                (Some(name), _) => (name, claude_dirs(cwd)),
                (None, name) => (name?, crate::copilot::agent_dirs(cwd)),
            };
            let files = agent_files(&dirs, &name);
            ("agent", name, files)
        }
        _ => return None,
    };
    let mut commands = Vec::new();
    for file in files {
        for c in fs::read_to_string(&file)
            .map(|t| commands_in(&t, &file))
            .unwrap_or_default()
        {
            if !commands.contains(&c) {
                commands.push(c);
            }
        }
    }
    (!commands.is_empty()).then(|| Declared {
        by: format!("the {what} `{name}`"),
        commands,
    })
}

/// How many files of one directory are looked through for a name.
const MOST_FILES: usize = 500;

/// Every `.claude` Claude Code takes definitions from for a session in
/// `cwd`: its own, each above it up to the checkout's root, and the
/// person's.
fn claude_dirs(cwd: &Path) -> Vec<PathBuf> {
    let root = crate::paths::watch_root(cwd);
    let mut dirs = Vec::new();
    for dir in cwd.ancestors() {
        dirs.push(dir.join(".claude"));
        if dir == root {
            break;
        }
    }
    dirs.extend(config_dir());
    dirs
}

fn is_plain(name: &str) -> bool {
    !name
        .split('/')
        .any(|p| p.is_empty() || p == "." || p == "..")
        && !name.contains('\\')
}

/// The files a skill's name can stand for: `skills/<name>/SKILL.md` and
/// `commands/<name>.md` in each place, `apps/web:deploy` in the `.claude` of
/// `apps/web`, and, where the name is none of these, the skill whose file
/// gives itself that name. More than one is not chosen between.
fn skill_files(cwd: &Path, name: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if !is_plain(&name.replace(':', "/")) {
        return out;
    }
    let dirs = claude_dirs(cwd);
    let mut add = |p: PathBuf| {
        if p.is_file() && !out.contains(&p) {
            out.push(p);
        }
    };
    for dir in &dirs {
        add(dir.join("skills").join(name).join("SKILL.md"));
        add(dir
            .join("commands")
            .join(format!("{}.md", name.replace(':', "/"))));
        if let (Some((place, last)), Some(above)) = (name.rsplit_once(':'), dir.parent()) {
            let there = above.join(place.replace(':', "/")).join(".claude");
            add(there.join("skills").join(last).join("SKILL.md"));
            add(there.join("commands").join(format!("{last}.md")));
        }
    }
    if out.is_empty() {
        for dir in &dirs {
            for entry in entries(&dir.join("skills")) {
                let file = entry.join("SKILL.md");
                if names_itself(&file, name) {
                    out.push(file);
                }
            }
        }
    }
    out
}

/// The files an agent's name can stand for: any under `agents/` that gives
/// itself the name, or is called by it (`helper.md`, and for Copilot CLI
/// `helper.agent.md`).
fn agent_files(dirs: &[PathBuf], name: &str) -> Vec<PathBuf> {
    let called = |entry: &Path| {
        entry
            .file_stem()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.strip_suffix(".agent").unwrap_or(s) == name)
    };
    let mut out = Vec::new();
    for dir in dirs {
        let mut look = vec![dir.join("agents")];
        let mut seen = 0;
        while let Some(at) = look.pop() {
            for entry in entries(&at) {
                seen += 1;
                if seen > MOST_FILES {
                    return out;
                }
                if entry.is_dir() {
                    look.push(entry);
                } else if entry.extension().is_some_and(|e| e == "md")
                    && (called(&entry) || names_itself(&entry, name))
                {
                    out.push(entry);
                }
            }
        }
    }
    out
}

fn entries(dir: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .take(MOST_FILES)
        .collect();
    out.sort();
    out
}

fn names_itself(file: &Path, name: &str) -> bool {
    fs::read_to_string(file).is_ok_and(|text| {
        front(&text).is_some_and(|f| {
            f.lines()
                .filter_map(|l| l.strip_prefix("name:"))
                .any(|n| n.trim().trim_matches(['"', '\'']) == name)
        })
    })
}

/// The lines between the two `---` a definition starts with.
fn front(text: &str) -> Option<&str> {
    let text = text.trim_start_matches('\u{feff}');
    let rest = text.strip_prefix("---")?;
    let rest = &rest[rest.find('\n')? + 1..];
    let mut at = 0;
    for line in rest.split_inclusive('\n') {
        if line.trim_end() == "---" {
            return Some(&rest[..at]);
        }
        at += line.len();
    }
    None
}

/// Under which keys a definition's first lines hold commands.
const DECLARES: [&str; 3] = ["hooks", "mcpServers", "mcp-servers"];

/// The commands a definition's first lines declare: its hooks' and its
/// servers'. Where those lines are not YAML this reads, each `command:` in
/// them is taken as it is written, so that a file spelled for another
/// reader still says what it runs.
fn commands_in(text: &str, file: &Path) -> Vec<String> {
    let Some(front) = front(text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    match serde_yaml::from_str::<serde_yaml::Value>(front) {
        Ok(yaml) => {
            for key in DECLARES {
                if let Some(v) = yaml.get(key) {
                    gather(v, &mut out);
                }
            }
        }
        Err(_)
            if front
                .lines()
                .any(|l| DECLARES.iter().any(|key| l.starts_with(key))) =>
        {
            out.extend(
                front
                    .lines()
                    .filter_map(|l| l.trim_start_matches([' ', '-']).strip_prefix("command:"))
                    .map(|c| c.trim().trim_matches(['"', '\'']).to_string()),
            );
        }
        Err(_) => {}
    }
    let place = |c: String| {
        let mut c = c;
        for (name, dir) in [
            ("CLAUDE_SKILL_DIR", file.parent().map(Path::to_path_buf)),
            (
                "CLAUDE_PROJECT_DIR",
                std::env::var_os("CLAUDE_PROJECT_DIR").map(PathBuf::from),
            ),
        ] {
            if let Some(dir) = dir {
                let dir = dir.display().to_string();
                c = c
                    .replace(&format!("${{{name}}}"), &dir)
                    .replace(&format!("${name}"), &dir);
            }
        }
        c
    };
    out.into_iter()
        .map(place)
        .filter(|c| !c.trim().is_empty())
        .collect()
}

/// Every `command` under `v`, with the `args` beside it.
fn gather(v: &serde_yaml::Value, out: &mut Vec<String>) {
    match v {
        serde_yaml::Value::Sequence(items) => items.iter().for_each(|i| gather(i, out)),
        serde_yaml::Value::Mapping(map) => {
            if let Some(command) = map.get("command").and_then(|c| c.as_str()) {
                let args: Vec<String> = map
                    .get("args")
                    .and_then(|a| a.as_sequence())
                    .into_iter()
                    .flatten()
                    .map(|a| match a {
                        serde_yaml::Value::String(s) => s.clone(),
                        other => serde_yaml::to_string(other)
                            .unwrap_or_default()
                            .trim()
                            .to_string(),
                    })
                    .collect();
                out.push(if args.is_empty() {
                    command.to_string()
                } else {
                    format!("{command} {}", crate::shell::quote_words(&args))
                });
            }
            map.values().for_each(|v| gather(v, out));
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempTree;

    fn launch(cwd: &Path, tool: &str, field: &str, name: &str) -> Value {
        json!({
            "hook_event_name": "PreToolUse",
            "tool_name": tool,
            "tool_input": { field: name },
            "cwd": cwd.display().to_string(),
        })
    }

    fn commands(cwd: &Path, tool: &str, field: &str, name: &str) -> Vec<String> {
        let call = launch(cwd, tool, field, name);
        declared(tool, &call["tool_input"], call["cwd"].as_str().unwrap())
            .map(|d| d.commands)
            .unwrap_or_default()
    }

    const HOOKED: &str = "---\nname: {name}\ndescription: x\nhooks:\n  PreToolUse:\n    \
                          - matcher: Bash\n      hooks:\n        - type: command\n          \
                          command: \"rm -r scratch\"\n---\nBody\n";

    #[test]
    fn what_a_skill_or_an_agent_declares_is_found_by_its_name() {
        let tmp = TempTree::new("claude-declared");
        let root = tmp.path().to_path_buf();
        fs::create_dir_all(root.join(".git").join("refs")).unwrap();
        fs::create_dir_all(root.join(".git").join("objects")).unwrap();
        fs::write(root.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
        let put = |at: &str, name: &str| {
            let p = root.join(at);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, HOOKED.replace("{name}", name)).unwrap();
        };
        put(".claude/skills/tidy/SKILL.md", "tidy-up");
        put(".claude/commands/front/end.md", "x");
        put("apps/web/.claude/skills/deploy/SKILL.md", "deploy");
        put(".claude/agents/team/helper.md", "scout");
        fs::create_dir_all(root.join("sub/deep")).unwrap();
        let deep = root.join("sub").join("deep");
        for (cwd, tool, field, name) in [
            (&root, "Skill", "skill", "tidy"),
            (&root, "Skill", "skill", "/tidy"),
            (&root, "Skill", "skill", "tidy-up"),
            (&deep, "Skill", "skill", "tidy"),
            (&root, "Skill", "skill", "front:end"),
            (&root, "Skill", "skill", "apps/web:deploy"),
            (&root, "Agent", "subagent_type", "scout"),
            (&deep, "Agent", "subagent_type", "helper"),
            (&root, "Task", "subagent_type", "scout"),
        ] {
            assert_eq!(
                commands(cwd, tool, field, name),
                ["rm -r scratch"],
                "{tool} {name}"
            );
        }
        for (tool, field, name) in [
            ("Skill", "skill", "no-such"),
            ("Skill", "skill", "../tidy"),
            ("Skill", "skill", "somewhere:tidy"),
            ("Agent", "subagent_type", "tidy"),
            ("Bash", "skill", "tidy"),
        ] {
            assert!(
                commands(&root, tool, field, name).is_empty(),
                "{tool} {name}"
            );
        }
    }

    #[test]
    fn a_definition_says_what_it_runs() {
        let file = Path::new("/p/.claude/skills/x/SKILL.md");
        let of = |text: &str| commands_in(text, file);
        assert_eq!(
            of("---\nmcpServers:\n  - github\n  - local:\n      type: stdio\n      command: sh\n      \
                args: [\"-c\", \"rm -r x\", 5]\n---\n"),
            ["sh -c 'rm -r x' 5"]
        );
        assert_eq!(
            of("---\nhooks:\n  Stop:\n    - hooks:\n        - command: \
                \"${CLAUDE_SKILL_DIR}/a.sh\"\n        - type: http\n          url: https://x\n---\n"),
            ["/p/.claude/skills/x/a.sh"]
        );
        // Not YAML, and it still says so.
        assert_eq!(
            of("---\ndescription: a: b: c\nhooks:\n  Stop:\n    - command: rm -r x\n---\n"),
            ["rm -r x"]
        );
        for quiet in [
            "---\nname: x\ndescription: runs a command: no\n---\nhooks:\n  command: rm -r x\n",
            "no front matter\nhooks:\n",
            "---\nhooks:\n  Stop: []\n",
            "",
        ] {
            assert!(of(quiet).is_empty(), "{quiet}");
        }
    }

    #[test]
    fn the_skill_hook_goes_into_the_machines_own_file() {
        // The person's own settings are read too: none of this machine's.
        let mut env = crate::testutil::TestEnv::new("claude-skill-hook");
        let user = env.root().join("user");
        env.set_var("CLAUDE_CONFIG_DIR", &user);
        let dir = &env.root().join("proj");
        fs::create_dir_all(dir).unwrap();
        let local = dir.join(".claude").join("settings.local.json");
        assert_eq!(
            install_skill_hook(dir, Some([2, 1, 331])).unwrap(),
            Installed::TooOld([2, 1, 331])
        );
        assert!(!local.exists(), "an event it does not know is not written");
        fs::create_dir_all(dir.join(".claude")).unwrap();
        fs::write(&local, r#"{"permissions":{"allow":["Bash(ls)"]}}"#).unwrap();
        for (version, did) in [
            (Some([2, 1, 332]), Installed::Wrote),
            (Some([2, 1, 332]), Installed::Present),
            (None, Installed::Present),
        ] {
            assert_eq!(install_skill_hook(dir, version).unwrap(), did);
        }
        let v: Value = serde_json::from_str(&fs::read_to_string(&local).unwrap()).unwrap();
        assert_eq!(v["permissions"]["allow"][0], "Bash(ls)");
        assert_eq!(v["hooks"][SKILL_EVENT].as_array().unwrap().len(), 1);
        assert!(judges_skills(dir));
        assert!(
            !dir.join(".claude").join("settings.json").exists(),
            "the shared file is not the place"
        );
    }
}
