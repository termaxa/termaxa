//! What git runs because the command line says so.
//!
//! Git runs programs a command names without naming them as commands: the
//! editor `GIT_EDITOR` or `core.editor` names on a commit, the ssh command
//! `GIT_SSH_COMMAND` or `core.sshCommand` names on a fetch, the external diff
//! on a diff, the program an option hands it (`git fetch --upload-pack=…`,
//! `git rebase -x …`). Through v0.26.3 the gate read such a line as the git
//! command it starts with, so `GIT_EDITOR='kubectl delete pod web-1' git
//! commit` was allowed by `git commit*`, `git -c core.hooksPath=/tmp/h commit
//! -m x` too while `git config core.hooksPath` was refused on the floor, and
//! every one of them ran in observe mode (measured Dec 8 and 9, 2026, on the
//! released 0.26.3 with the starter: of 97 such lines, 55 were allowed in
//! enforce mode, 40 asked and 95 ran in observe mode). Decisions #202 and
//! #203.
//!
//! Three readings come out of a line here, each for its own consumer:
//!
//! - `programs`: the command lines git (or a program it hands off to) runs
//!   out of the line's own words, read where the line runs, as a `sh -c`
//!   string is (`shell::expand_into`). What they would run is judged as a
//!   command, so `GIT_EDITOR=true` is a no-op and `GIT_EDITOR='rm -rf src'`
//!   meets the rules that `rm -rf src` meets.
//! - `key_sets`: the keys the line sets in git's configuration, for one
//!   command (`git -c`, `--config-env`, `GIT_CONFIG_COUNT`,
//!   `GIT_CONFIG_PARAMETERS`) or in a file (`git config`). The policy's
//!   `git_keys` lists the keys an agent may set; any other is refused on the
//!   floor (#203), except that a key naming a program, set for one command,
//!   is read as the command it runs instead (`programs`).
//! - `places`: where the line points git for a config file, its own
//!   programs or its templates (`GIT_CONFIG_GLOBAL`, `GIT_EXEC_PATH`,
//!   `--exec-path=`, `--template=`), and `GIT_ALLOW_PROTOCOL` letting an
//!   `ext::` URL run a command. Refused on the floor with `git_keys`.

use crate::delete::{command_head, resolve_head, tokenize_public};
use std::path::{Path, PathBuf};

/// A command line the line makes some program run, and where it was named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    /// Where the line names it: `GIT_EDITOR`, `git -c core.editor`, `git
    /// fetch --upload-pack`. Shown as "(inside …)" in a reason.
    pub label: String,
    /// The command line, as a shell would read it.
    pub command: String,
}

/// How long a key set lasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lasting {
    /// For the one command it is set on: `git -c`, `--config-env`, the
    /// `GIT_CONFIG_*` variables.
    ForCommand,
    /// Written into a config file by `git config`: every later git command
    /// reads it, and the gate sees none of them name it.
    Written,
}

/// A key the line sets in git's configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySet {
    /// The key as written (`core.hooksPath`), or `*` for an edit that can
    /// set any key, or `<section>.*` for a section renamed into place.
    pub key: String,
    /// The value, where the line gives one.
    pub value: Option<String>,
    pub lasting: Lasting,
    /// How the line spells it, for a reason: `git -c`, `git config`,
    /// `GIT_CONFIG_COUNT`.
    pub spelling: String,
}

/// What a place the line points git at holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlaceKind {
    /// A config file read in place of git's own, which can set any key.
    ConfigFile,
    /// The directory git runs its own programs from.
    ExecPath,
    /// A template directory, whose hooks `init` and `clone` copy in.
    Templates,
    /// Protocols git may use, `ext::` among them, which runs a command.
    Protocols,
}

/// A place the line points git at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    pub kind: PlaceKind,
    /// The variable or option that names it: `GIT_EXEC_PATH`, `--template`.
    pub spelling: String,
    pub value: String,
}

/// How a program a key or a variable names is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Value {
    /// A command line git hands to a shell (an editor, a pager, a filter).
    Shell,
    /// An ssh command: git appends the host and its own remote command, so
    /// `ssh` with its options is ordinary and only what ssh itself runs
    /// locally is read (`ProxyCommand`, `LocalCommand`,
    /// `KnownHostsCommand`).
    Ssh,
    /// An alias: `!` and a shell command, or a git command line.
    Alias,
    /// A credential helper: `!` and a shell command, a path, or a name git
    /// runs as `git credential-<name>`.
    Helper,
    /// A value that runs only when it begins with `!`
    /// (`submodule.<name>.update`).
    BangOnly,
}

/// The variables that name a program git runs (and, for `EDITOR`, `VISUAL`
/// and `PAGER`, that many other programs run too).
const PROGRAM_VARIABLES: [(&str, Value); 12] = [
    ("GIT_EDITOR", Value::Shell),
    ("GIT_SEQUENCE_EDITOR", Value::Shell),
    ("GIT_PAGER", Value::Shell),
    ("GIT_EXTERNAL_DIFF", Value::Shell),
    ("GIT_ASKPASS", Value::Shell),
    ("SSH_ASKPASS", Value::Shell),
    ("GIT_SSH_COMMAND", Value::Ssh),
    ("GIT_SSH", Value::Shell),
    ("GIT_PROXY_COMMAND", Value::Shell),
    ("EDITOR", Value::Shell),
    ("VISUAL", Value::Shell),
    ("PAGER", Value::Shell),
];

/// Whether a key is on the floor in every spelling: v0.26.3 refuses it in
/// `git config` (decision #195), and the same key set for one command is
/// the same redirection.
pub fn floor_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    k == "core.hookspath"
        || k == "core.fsmonitor"
        || k == "include.path"
        || k.starts_with("includeif.")
}

/// What a key set to `value` takes away from a recovery point git keeps,
/// said whole, or `None` when it takes nothing. Git's reflog, which the
/// starter's asks count on (`git reflog expire*`, on the floor): the expiry
/// of reflog entries (`gc.reflogExpire`, `gc.reflogExpireUnreachable`, and
/// their `gc.<pattern>.` forms), set to anything but never, and the reflog
/// turned off for the refs that have none yet (`core.logAllRefUpdates` set
/// to anything but true or always). And the objects no ref or reflog holds,
/// which git keeps two weeks before a prune deletes them: their expiry
/// (`gc.pruneExpire`) set to anything but never. A value the line
/// does not give is not known, and counts. Refused in every policy whatever
/// its `git_keys` says (0.29.1): through 0.29.0 the starter's list held the
/// reflog's three keys, so `git -c gc.reflogExpire=now -c
/// gc.reflogExpireUnreachable=now gc --prune=now`, which empties every
/// reflog and prunes what it kept, was asked by the default and ran in
/// observe mode, as did `git config gc.reflogExpire now` and `git config
/// core.logAllRefUpdates false` (measured Dec 20, 2026, on the released
/// 0.29.0); through 0.29.1 so did `git config gc.pruneExpire now` and `git
/// -c gc.pruneExpire=now gc` (measured Dec 22, 2026, on the released
/// 0.29.1).
pub fn recovery_key(key: &str, value: Option<&str>) -> Option<&'static str> {
    let k = key.to_ascii_lowercase();
    let v = value.map(|v| v.trim().to_ascii_lowercase());
    let expiry = k.starts_with("gc.")
        && (k.ends_with(".reflogexpire") || k.ends_with(".reflogexpireunreachable"));
    if expiry {
        return match v.as_deref() {
            Some("never" | "false") => None,
            _ => Some(
                "shortens how long git's reflog keeps entries, the recovery point for deleted \
                 branches, resets and dropped stashes",
            ),
        };
    }
    if k == "core.logallrefupdates" {
        return match v.as_deref() {
            Some("true" | "always" | "yes" | "on" | "1") => None,
            _ => Some(
                "turns git's reflog off for the refs that have none yet, the recovery point for \
                 deleted branches, resets and dropped stashes",
            ),
        };
    }
    if k == "gc.pruneexpire" {
        return match v.as_deref() {
            Some("never" | "false") => None,
            _ => Some(
                "shortens how long git keeps the objects no ref or reflog holds, the recovery \
                 point for a dropped stash or a discarded add",
            ),
        };
    }
    // An edit of the whole config, or a section renamed into place, can set
    // any of them.
    (k == "*" || k == "gc.*" || k == "core.*").then_some(
        "can set the keys that shorten what git keeps: its reflog and the objects no ref holds, \
         the recovery point for deleted branches, resets and dropped stashes",
    )
}

/// An expiry that keeps everything: git reads `never` and `false` so.
fn keeps_all(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "never" | "false"
    )
}

/// `arg` read as git's long option `name`, which git also takes abbreviated
/// to any prefix that names no other option, here no shorter than `min`:
/// `Some` with the value after `=`, if there is one.
fn long_option<'a>(arg: &'a str, name: &str, min: usize) -> Option<Option<&'a str>> {
    let rest = arg.strip_prefix("--")?;
    let (key, value) = match rest.split_once('=') {
        Some((k, v)) => (k, Some(v)),
        None => (rest, None),
    };
    (key.len() >= min && name.starts_with(key)).then_some(value)
}

/// The value of a long option that takes one: after its `=`, or the next
/// word, which `at` is moved past.
fn long_value(value: Option<&str>, args: &[&str], at: &mut usize) -> Option<String> {
    match value {
        Some(v) => Some(v.to_string()),
        None => {
            *at += 1;
            args.get(*at).map(|s| s.to_string())
        }
    }
}

/// Whether git's `sub`, with the options `args` (those before a `--`),
/// deletes now what no ref or reflog holds. `gc` with a `--prune=<date>`
/// other than never (the last of its `--prune` and `--no-prune` counts; a
/// bare `--prune` is the configured two weeks); `prune` but for its dry run
/// (`-n`, `--dry-run`) or an `--expire` of never, which deletes the loose
/// ones; and `repack` packing everything into one (`-a`, `-A` or
/// `--cruft`) with `-d`, which deletes the packs the unreachable objects
/// were in, unless it keeps them: `-k` (`--keep-unreachable`), `--cruft`
/// without a `--cruft-expiration` other than never, or `-A` without an
/// `--unpack-unreachable` other than never. Each was run for real on Dec
/// 22, 2026, with git 2.43, on an unreachable commit held in a pack and a
/// blob left loose.
fn prunes_now(sub: &str, args: &[&str]) -> bool {
    match sub {
        "gc" => {
            let mut now = false;
            for a in args {
                if let Some(v) = long_option(a, "prune", 1) {
                    now = v.is_some_and(|v| !keeps_all(v));
                } else if long_option(a, "no-prune", 4).is_some() {
                    now = false;
                }
            }
            now
        }
        "prune" => {
            let (mut dry, mut expire) = (false, None::<String>);
            let mut i = 0;
            while i < args.len() {
                let a = args[i];
                if a.starts_with("--") {
                    if long_option(a, "dry-run", 1).is_some() {
                        dry = true;
                    } else if long_option(a, "no-dry-run", 4).is_some() {
                        dry = false;
                    } else if let Some(v) = long_option(a, "expire", 3) {
                        expire = long_value(v, args, &mut i);
                    }
                } else if let Some(short) = a.strip_prefix('-') {
                    dry |= short.contains('n');
                }
                i += 1;
            }
            !dry && !expire.is_some_and(|v| keeps_all(&v))
        }
        "repack" => {
            let (mut all, mut loosen, mut delete, mut keep, mut cruft) =
                (false, false, false, false, false);
            let (mut cruft_expiry, mut unpack) = (None::<String>, None::<String>);
            let mut i = 0;
            while i < args.len() {
                let a = args[i];
                if a.starts_with("--") {
                    if long_option(a, "keep-unreachable", 6).is_some() {
                        keep = true;
                    } else if long_option(a, "no-keep-unreachable", 9).is_some() {
                        keep = false;
                    } else if a == "--cruft" {
                        cruft = true;
                    } else if a == "--no-cruft" {
                        cruft = false;
                    } else if let Some(v) = long_option(a, "cruft-expiration", 7) {
                        cruft_expiry = long_value(v, args, &mut i);
                    } else if let Some(v) = long_option(a, "unpack-unreachable", 2) {
                        unpack = long_value(v, args, &mut i);
                    }
                } else if let Some(short) = a.strip_prefix('-') {
                    for c in short.chars() {
                        match c {
                            'a' => all = true,
                            'A' => {
                                all = true;
                                loosen = true;
                            }
                            'd' => delete = true,
                            'k' => keep = true,
                            // `-g` takes the rest of the word as its value.
                            'g' => break,
                            _ => {}
                        }
                    }
                }
                i += 1;
            }
            // `--cruft` packs everything into one too, the unreachable
            // objects into a pack of their own.
            if !((all || cruft) && delete) || keep {
                false
            } else if cruft {
                cruft_expiry.is_some_and(|v| !keeps_all(&v))
            } else if loosen {
                unpack.is_some_and(|v| !keeps_all(&v))
            } else {
                true
            }
        }
        _ => false,
    }
}

/// A git command that deletes now what no ref or reflog holds, read as the
/// `git gc --prune=now` it amounts to, so the floor's rule of that name
/// meets every spelling git reads (`prunes_now`): `git gc --prune=1.hour.ago`,
/// `git -C repo prune`, `git repack -adf`. Empty for every other line.
/// Through 0.29.1 each was asked in enforce mode and ran in observe mode
/// (measured Dec 22, 2026, on the released 0.29.1).
pub fn prune_views(segment: &str) -> Vec<String> {
    let tokens = tokenize_public(segment);
    let l = line(&tokens);
    let Some(words) = &l.git else {
        return Vec::new();
    };
    let g = globals(words, &l.env);
    let Some(s) = g.sub else {
        return Vec::new();
    };
    let args: Vec<&str> = words[s + 1..]
        .iter()
        .map(String::as_str)
        .take_while(|a| *a != "--")
        .collect();
    if prunes_now(&words[s], &args) {
        vec!["git gc --prune=now".to_string()]
    } else {
        Vec::new()
    }
}

/// How the program a key names is read, or `None` for a key that names
/// none. A floor key is not here: it is refused whatever its value.
fn program_key(key: &str) -> Option<Value> {
    let k = key.to_ascii_lowercase();
    let parts: Vec<&str> = k.split('.').collect();
    let (section, last) = (parts[0], *parts.last()?);
    let sub = parts.len() > 2;
    let v = match (section, sub, last) {
        ("core", false, "editor" | "pager" | "askpass" | "gitproxy" | "alternaterefscommand") => {
            Value::Shell
        }
        ("core", false, "sshcommand") => Value::Ssh,
        ("sequence", false, "editor") => Value::Shell,
        ("pager", _, _) if parts.len() >= 2 => Value::Shell,
        ("credential", _, "helper") => Value::Helper,
        ("gpg", _, "program") => Value::Shell,
        ("gpg", true, "defaultkeycommand") => Value::Shell,
        ("diff", false, "external" | "tool" | "guitool") => Value::Shell,
        ("diff", true, "command" | "textconv") => Value::Shell,
        ("filter", true, "clean" | "smudge" | "process") => Value::Shell,
        ("merge", true, "driver") => Value::Shell,
        ("merge", false, "tool" | "guitool") => Value::Shell,
        ("mergetool" | "difftool" | "guitool", true, "cmd" | "path") => Value::Shell,
        ("interactive", false, "difffilter") => Value::Shell,
        ("remote", true, "uploadpack" | "receivepack" | "vcs") => Value::Shell,
        ("alias", _, _) if parts.len() >= 2 => Value::Alias,
        ("sendemail", _, "sendmailcmd" | "tocmd" | "cccmd" | "headercmd" | "smtpserver") => {
            Value::Shell
        }
        ("browser" | "man", true, "cmd" | "path") => Value::Shell,
        ("web", false, "browser") | ("man", false, "viewer") => Value::Shell,
        ("instaweb", false, "httpd" | "browser") => Value::Shell,
        ("lfs", true, "path") if parts.get(1) == Some(&"customtransfer") => Value::Shell,
        ("submodule", true, "update") => Value::BangOnly,
        ("trailer", true, "cmd" | "command") => Value::Shell,
        ("gc", false, "recentobjectshook") => Value::Shell,
        ("uploadpack", false, "packobjectshook") => Value::Shell,
        _ => return None,
    };
    Some(v)
}

/// Whether a key is one `patterns` lists. Git's section and variable names
/// are case-blind, so the match is; `*` matches any run of characters,
/// dots included, so `branch.*.remote` covers a branch named `a.b`. An
/// entry with `=` lists one value of a key, matched as written:
/// `core.pager=cat` lets an agent set the pager to `cat` and to nothing
/// else.
pub fn listed(key: &str, value: Option<&str>, patterns: &[String]) -> bool {
    let k = key.to_ascii_lowercase();
    patterns.iter().any(|p| match p.split_once('=') {
        Some((pk, pv)) => {
            value.is_some_and(|v| crate::policy::wildcard_match(pv, v))
                && crate::policy::wildcard_match(&pk.to_ascii_lowercase(), &k)
        }
        None => crate::policy::wildcard_match(&p.to_ascii_lowercase(), &k),
    })
}

/// A value that makes nothing run: a git boolean, or a no-op command.
fn inert_value(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "" | "true"
            | "false"
            | "yes"
            | "no"
            | "on"
            | "off"
            | "0"
            | "1"
            | ":"
            | "/bin/true"
            | "/usr/bin/true"
            | "/bin/false"
            | "/usr/bin/false"
    )
}

/// `name=value` with a plain identifier before the `=`.
fn assignment(token: &str) -> Option<(&str, &str)> {
    let (name, value) = token.split_once('=')?;
    let plain = !name.is_empty()
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !name.chars().next().is_some_and(|c| c.is_ascii_digit());
    plain.then_some((name, value))
}

/// The words of one segment, read for what it hands git: the variables it
/// assigns or exports and, when it runs git, git's global options, its
/// subcommand and the subcommand's words.
struct Line {
    /// Assignments on the line: in front of the command, among a wrapper's
    /// arguments (`env NAME=…`), or the whole segment (`NAME=…`, `export
    /// NAME=…`, `declare -x NAME=…`). An assignment that is the whole
    /// segment may already be exported, so it counts as one that is.
    env: Vec<(String, String)>,
    /// git's own words, from its first after the program name, when the
    /// segment runs git.
    git: Option<Vec<String>>,
}

fn line(tokens: &[String]) -> Line {
    let mut env: Vec<(String, String)> = Vec::new();
    let mut i = 0;
    while let Some((n, v)) = tokens.get(i).and_then(|t| assignment(t)) {
        env.push((n.to_string(), v.to_string()));
        i += 1;
    }
    let rest = &tokens[i..];
    let Some(first) = rest.first() else {
        return Line { env, git: None };
    };
    if matches!(
        command_head(first).as_str(),
        "export" | "declare" | "typeset" | "local" | "readonly" | "set"
    ) {
        for t in &rest[1..] {
            if let Some((n, v)) = assignment(t) {
                env.push((n.to_string(), v.to_string()));
            }
        }
        return Line { env, git: None };
    }
    let Some((head, at)) = resolve_head(rest) else {
        return Line { env, git: None };
    };
    for t in &rest[..at] {
        if let Some((n, v)) = assignment(t) {
            env.push((n.to_string(), v.to_string()));
        }
    }
    let git = (head == "git").then(|| rest[at + 1..].to_vec());
    Line { env, git }
}

/// git's global options, and where its subcommand starts.
struct Globals {
    /// `-c key[=value]` and `--config-env key=VAR`, in order, as
    /// (spelling, key, value).
    sets: Vec<(&'static str, String, Option<String>)>,
    /// `--exec-path=<dir>`.
    exec_path: Option<String>,
    /// `-C <dir>`, in order: each is relative to the one before.
    c_dirs: Vec<String>,
    /// `--git-dir <dir>` or `--git-dir=<dir>`.
    git_dir: Option<String>,
    /// `--work-tree <dir>` or `--work-tree=<dir>`.
    work_tree: Option<String>,
    /// Index of the subcommand in git's words.
    sub: Option<usize>,
}

fn globals(words: &[String], env: &[(String, String)]) -> Globals {
    let mut g = Globals {
        sets: Vec::new(),
        exec_path: None,
        c_dirs: Vec::new(),
        git_dir: None,
        work_tree: None,
        sub: None,
    };
    let mut i = 0;
    while let Some(w) = words.get(i) {
        let w = w.as_str();
        if w == "-c" {
            if let Some(kv) = words.get(i + 1) {
                let (k, v) = match kv.split_once('=') {
                    Some((k, v)) => (k.to_string(), Some(v.to_string())),
                    None => (kv.clone(), None),
                };
                g.sets.push(("git -c", k, v));
            }
            i += 2;
            continue;
        }
        let config_env = if w == "--config-env" {
            i += 1;
            words.get(i).map(String::as_str)
        } else {
            w.strip_prefix("--config-env=")
        };
        if let Some(spec) = config_env {
            if let Some((k, var)) = spec.split_once('=') {
                let v = env
                    .iter()
                    .rev()
                    .find(|(n, _)| n == var)
                    .map(|(_, v)| v.clone());
                g.sets.push(("git --config-env", k.to_string(), v));
            }
            i += 1;
            continue;
        }
        if let Some(p) = w.strip_prefix("--exec-path=") {
            g.exec_path = Some(p.to_string());
            i += 1;
            continue;
        }
        if w == "-C" {
            if let Some(d) = words.get(i + 1) {
                g.c_dirs.push(d.clone());
            }
            i += 2;
            continue;
        }
        if w == "--git-dir" {
            g.git_dir = words.get(i + 1).cloned();
            i += 2;
            continue;
        }
        if let Some(d) = w.strip_prefix("--git-dir=") {
            g.git_dir = Some(d.to_string());
            i += 1;
            continue;
        }
        if w == "--work-tree" {
            g.work_tree = words.get(i + 1).cloned();
            i += 2;
            continue;
        }
        if let Some(d) = w.strip_prefix("--work-tree=") {
            g.work_tree = Some(d.to_string());
            i += 1;
            continue;
        }
        if matches!(w, "--namespace" | "--super-prefix") {
            i += 2;
            continue;
        }
        if w.starts_with('-') {
            i += 1;
            continue;
        }
        g.sub = Some(i);
        break;
    }
    g
}

/// The variables that point git at another repository, object store,
/// index or working tree than the one it finds where it runs. A namespace
/// (`GIT_NAMESPACE`) is not one: a checkout reads the repository's own
/// branches under it (measured Dec 17, 2026, git 2.43).
const GIT_LOCATION: [&str; 6] = [
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
];

/// A git command pointed away from the repository it finds where it runs:
/// by `--git-dir` or `--work-tree`, by `core.worktree` set for the
/// command, or by one of `GIT_LOCATION` assigned in front of it or
/// earlier on the line. What it writes into a working tree is then not
/// what git says where it runs, and the gate does not ask git there
/// (`resolve::pointed_git`).
#[derive(Debug, PartialEq)]
pub struct Pointed {
    /// The repository it names, as written: `--git-dir`, `GIT_DIR`.
    pub git_dir: Option<String>,
    /// The working tree it names, as written: `--work-tree`,
    /// `GIT_WORK_TREE`, `core.worktree` set for the command, in the order
    /// git takes them.
    pub work_tree: Option<String>,
    /// Its own words, from the subcommand on.
    pub words: Vec<String>,
}

/// `Pointed` for a git segment, given the location variables earlier
/// segments of its line assign (`carried`). `None` for a segment that runs
/// no git, and for one git runs where it finds itself.
pub fn pointed(segment: &str, earlier: &[(String, String)]) -> Option<Pointed> {
    let l = line(&tokenize_public(segment));
    let words = l.git?;
    let mut env: Vec<(String, String)> = earlier.to_vec();
    env.extend(l.env);
    let g = globals(&words, &env);
    let get = |name: &str| {
        env.iter()
            .rev()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
    };
    let configured = g
        .sets
        .iter()
        .map(|(_, k, v)| (k.clone(), v.clone()))
        .chain(env_sets(&env).into_iter().map(|s| (s.key, s.value)))
        .rev()
        .find(|(k, _)| k.eq_ignore_ascii_case("core.worktree"))
        .map(|(_, v)| v.unwrap_or_default());
    let work_tree = g
        .work_tree
        .clone()
        .or_else(|| get("GIT_WORK_TREE"))
        .or(configured);
    let git_dir = g.git_dir.clone().or_else(|| get("GIT_DIR"));
    let elsewhere = git_dir.is_some()
        || work_tree.is_some()
        || env.iter().any(|(n, _)| GIT_LOCATION.contains(&n.as_str()));
    if !elsewhere {
        return None;
    }
    let words = g.sub.map(|i| words[i..].to_vec()).unwrap_or_default();
    Some(Pointed {
        git_dir,
        work_tree,
        words,
    })
}

/// Git's own commands, which an alias of the same name never hides: a
/// subcommand among them is not looked up as an alias (`alias_run`).
const GIT_COMMANDS: &[&str] = &[
    "add",
    "am",
    "annotate",
    "apply",
    "archive",
    "bisect",
    "blame",
    "branch",
    "bugreport",
    "bundle",
    "cat-file",
    "check-attr",
    "check-ignore",
    "check-mailmap",
    "check-ref-format",
    "checkout",
    "checkout-index",
    "cherry",
    "cherry-pick",
    "citool",
    "clean",
    "clone",
    "commit",
    "commit-graph",
    "commit-tree",
    "config",
    "count-objects",
    "credential",
    "describe",
    "diff",
    "diff-files",
    "diff-index",
    "diff-tree",
    "difftool",
    "fast-export",
    "fast-import",
    "fetch",
    "fetch-pack",
    "filter-branch",
    "for-each-ref",
    "format-patch",
    "fsck",
    "gc",
    "grep",
    "gui",
    "hash-object",
    "help",
    "index-pack",
    "init",
    "instaweb",
    "interpret-trailers",
    "lfs",
    "log",
    "ls-files",
    "ls-remote",
    "ls-tree",
    "mailinfo",
    "mailsplit",
    "maintenance",
    "merge",
    "merge-base",
    "merge-file",
    "merge-tree",
    "mergetool",
    "mktag",
    "mktree",
    "mv",
    "name-rev",
    "notes",
    "pack-objects",
    "prune",
    "pull",
    "push",
    "range-diff",
    "read-tree",
    "rebase",
    "reflog",
    "remote",
    "repack",
    "replace",
    "request-pull",
    "rerere",
    "reset",
    "restore",
    "rev-list",
    "rev-parse",
    "revert",
    "rm",
    "send-email",
    "shortlog",
    "show",
    "show-branch",
    "show-ref",
    "sparse-checkout",
    "stash",
    "status",
    "submodule",
    "switch",
    "symbolic-ref",
    "tag",
    "update-index",
    "update-ref",
    "var",
    "verify-commit",
    "verify-pack",
    "verify-tag",
    "version",
    "whatchanged",
    "worktree",
    "write-tree",
];

/// What a git alias runs, read the way git runs it (`alias_run`).
#[derive(Debug, Clone, PartialEq)]
pub struct AliasRun {
    /// The alias the line names.
    pub name: String,
    /// The command line git runs for it: git again with the alias's words
    /// in place of its name, or the shell command an alias that starts
    /// with `!` names, each followed by the line's own arguments.
    pub line: String,
    /// Where that line runs: where the command runs, or, for a shell
    /// command, the top of the working tree, where git runs it.
    pub dir: PathBuf,
}

/// The alias a git segment's subcommand names, from git's config where the
/// command runs (`dir`, its `-C` followed), and what git runs for it,
/// through an alias of an alias. `None` for a segment that runs no git, one
/// pointed at another repository (`pointed`), a subcommand git has as a
/// command of its own (a builtin, or a `git-<name>` program, which git runs
/// before an alias), and a name no alias has. Asking git reads its config
/// and runs nothing it names.
pub fn alias_run(segment: &str, dir: &Path) -> Option<AliasRun> {
    // Each reading of a line asks again; git is asked once a process.
    type Asked = Vec<((PathBuf, String), Option<AliasRun>)>;
    thread_local! {
        static ASKED: std::cell::RefCell<Asked> = const { std::cell::RefCell::new(Vec::new()) };
    }
    let key = (dir.to_path_buf(), segment.to_string());
    if let Some(found) = ASKED.with(|a| {
        a.borrow()
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.clone())
    }) {
        return found;
    }
    let found = alias_run_asked(segment, dir);
    ASKED.with(|a| a.borrow_mut().push((key, found.clone())));
    found
}

fn alias_run_asked(segment: &str, dir: &Path) -> Option<AliasRun> {
    let l = line(&tokenize_public(segment));
    let words = l.git.clone()?;
    if pointed(segment, &[]).is_some() {
        return None;
    }
    let g = globals(&words, &l.env);
    let sub = g.sub?;
    let name = words.get(sub)?.clone();
    if GIT_COMMANDS.contains(&name.as_str()) || name.starts_with('-') {
        return None;
    }
    let mut dir = dir.to_path_buf();
    for d in &g.c_dirs {
        dir = dir_from(d, Some(&dir))?;
    }
    let ask = |args: &[&str]| -> Option<String> {
        let out = std::process::Command::new("git")
            .current_dir(&dir)
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_TERMINAL_PROMPT", "0")
            .args(["--no-pager", "-c", "core.fsmonitor=false"])
            .args(args)
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).trim_end().to_string())
    };
    let alias = |n: &str| ask(&["config", "--get", &format!("alias.{n}")]);
    let mut value = alias(&name)?;
    let commands = ask(&["--list-cmds=builtins,main,others"]).unwrap_or_default();
    let is_command = |n: &str| commands.lines().any(|c| c.trim() == n);
    if is_command(&name) {
        return None;
    }
    // An alias of an alias, as git follows it, to a depth git would not
    // call a loop.
    let mut alias_words: Vec<String> = Vec::new();
    for _ in 0..8 {
        if let Some(body) = value.strip_prefix('!') {
            // git appends the line's own arguments to what the alias
            // names, after any an alias of it added.
            let mut line = body.to_string();
            for w in alias_words.iter().chain(&words[sub + 1..]) {
                line.push(' ');
                line.push_str(&quoted(w));
            }
            let top = ask(&["rev-parse", "--show-toplevel"])
                .filter(|t| !t.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| dir.clone());
            return Some(AliasRun {
                name,
                line,
                dir: top,
            });
        }
        let mut more = tokenize_public(&value);
        more.extend(alias_words);
        alias_words = more;
        let first = alias_words.first().cloned()?;
        if GIT_COMMANDS.contains(&first.as_str()) || is_command(&first) {
            break;
        }
        match alias(&first) {
            Some(v) => {
                alias_words.remove(0);
                value = v;
            }
            None => break,
        }
    }
    let mut line: Vec<String> = l
        .env
        .iter()
        .map(|(n, v)| format!("{n}={}", quoted(v)))
        .collect();
    line.push("git".to_string());
    line.extend(words[..sub].iter().map(|w| quoted(w)));
    line.extend(alias_words.iter().map(|w| quoted(w)));
    line.extend(words[sub + 1..].iter().map(|w| quoted(w)));
    Some(AliasRun {
        name,
        line: line.join(" "),
        dir,
    })
}

/// The variables a segment assigns for the rest of its line that point git
/// elsewhere (`GIT_LOCATION`, and the `GIT_CONFIG_*` that set a key for
/// every git command): as the whole segment (`GIT_DIR=x`, `export
/// GIT_DIR=x`, `declare -x GIT_DIR=x`), not in front of one command.
pub fn carried(segment: &str) -> Vec<(String, String)> {
    let tokens = tokenize_public(segment);
    let mut i = 0;
    while tokens.get(i).is_some_and(|t| assignment(t).is_some()) {
        i += 1;
    }
    let whole = tokens.get(i).is_none_or(|t| {
        matches!(
            command_head(t).as_str(),
            "export" | "declare" | "typeset" | "local" | "readonly"
        )
    });
    if !whole {
        return Vec::new();
    }
    tokens
        .iter()
        .filter_map(|t| assignment(t))
        .filter(|(n, _)| GIT_LOCATION.contains(n) || n.starts_with("GIT_CONFIG_"))
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .collect()
}

/// Whether `path` is there and is not a file the gate can read (a named
/// pipe, a device): a config git would read, whose keys are not known.
pub fn config_unreadable(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok() && !crate::delete::plain_file(path)
}

/// The working tree the config of the git directory `dir` names
/// (`core.worktree`), relative to `dir` as git reads it: where a command
/// given only `--git-dir` writes, when that config says so.
pub fn configured_worktree(dir: &Path) -> Option<PathBuf> {
    config_files(dir, None)
        .iter()
        .flat_map(|f| config_file_keys(f))
        .rev()
        .find(|(k, _)| k.eq_ignore_ascii_case("core.worktree"))
        .and_then(|(_, v)| v)
        .map(|v| crate::delete::resolve_path_in(&v, dir))
}

/// The keys `GIT_CONFIG_COUNT` with `GIT_CONFIG_KEY_<n>` and
/// `GIT_CONFIG_VALUE_<n>`, and `GIT_CONFIG_PARAMETERS`, set for every git
/// command that inherits them.
fn env_sets(env: &[(String, String)]) -> Vec<KeySet> {
    let get = |name: &str| env.iter().rev().find(|(n, _)| n == name).map(|(_, v)| v);
    let mut out = Vec::new();
    // Every `GIT_CONFIG_KEY_<n>` the line assigns: git reads the first
    // `GIT_CONFIG_COUNT` of them, and a count set elsewhere is not known.
    for (n, key) in env {
        if let Some(i) = n.strip_prefix("GIT_CONFIG_KEY_") {
            if i.chars().all(|c| c.is_ascii_digit()) {
                out.push(KeySet {
                    key: key.clone(),
                    value: get(&format!("GIT_CONFIG_VALUE_{i}")).cloned(),
                    lasting: Lasting::ForCommand,
                    spelling: "GIT_CONFIG_COUNT".to_string(),
                });
            }
        }
    }
    if let Some(params) = get("GIT_CONFIG_PARAMETERS") {
        for (k, v) in config_parameters(params) {
            out.push(KeySet {
                key: k,
                value: v,
                lasting: Lasting::ForCommand,
                spelling: "GIT_CONFIG_PARAMETERS".to_string(),
            });
        }
    }
    out
}

/// `GIT_CONFIG_PARAMETERS` as git writes it for `-c`: single-quoted words,
/// `'key'='value'` or the older `'key=value'`, separated by spaces.
fn config_parameters(s: &str) -> Vec<(String, Option<String>)> {
    let mut words: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut joined = false;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\'' => quoted = !quoted,
            '\\' if !quoted => {
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            }
            '=' if !quoted => {
                cur.push('\u{0}');
                joined = true;
            }
            c if c.is_whitespace() && !quoted => {
                if !cur.is_empty() || joined {
                    words.push(std::mem::take(&mut cur));
                }
                joined = false;
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
        .into_iter()
        .map(|w| match w.split_once('\u{0}') {
            Some((k, v)) => (k.to_string(), Some(v.to_string())),
            None => match w.split_once('=') {
                Some((k, v)) => (k.to_string(), Some(v.to_string())),
                None => (w, None),
            },
        })
        .collect()
}

/// The keys `git config` writes, from its own words after `config`.
fn config_writes(args: &[String]) -> Vec<KeySet> {
    // Options that take a value as the next word.
    const VALUED: [&str; 8] = [
        "-f",
        "--file",
        "--blob",
        "--type",
        "--default",
        "--comment",
        "--value",
        "--url",
    ];
    let mut positional: Vec<String> = Vec::new();
    let mut action: Option<&str> = None;
    let mut i = 0;
    // The subcommand form of git 2.46: `git config set|unset|get|list|edit|
    // rename-section|remove-section`.
    let sub = args.first().map(String::as_str).filter(|a| {
        matches!(
            *a,
            "set" | "unset" | "get" | "list" | "edit" | "rename-section" | "remove-section"
        )
    });
    if sub.is_some() {
        i = 1;
    }
    while let Some(a) = args.get(i) {
        let a = a.as_str();
        if VALUED.contains(&a) {
            i += 2;
            continue;
        }
        if a.starts_with("--") && a.contains('=') {
            i += 1;
            continue;
        }
        match a {
            "--get" | "--get-all" | "--get-regexp" | "--get-urlmatch" | "--get-color"
            | "--get-colorbool" | "-l" | "--list" | "--unset" | "--unset-all"
            | "--remove-section" => action = Some("read"),
            "--rename-section" => action = Some("rename"),
            "-e" | "--edit" => action = Some("edit"),
            "--add" | "--replace-all" => action = Some("set"),
            _ if a.starts_with('-') && a.len() > 1 => {}
            _ => positional.push(a.to_string()),
        }
        i += 1;
    }
    let action = match sub {
        Some("set") => "set",
        Some("edit") => "edit",
        Some("rename-section") => "rename",
        Some(_) => "read",
        None => action.unwrap_or(if positional.len() >= 2 { "set" } else { "read" }),
    };
    let set = |key: String, value: Option<String>| KeySet {
        key,
        value,
        lasting: Lasting::Written,
        spelling: "git config".to_string(),
    };
    match action {
        "set" => positional
            .first()
            .map(|k| vec![set(k.clone(), positional.get(1).cloned())])
            .unwrap_or_default(),
        "edit" => vec![set("*".to_string(), None)],
        "rename" => positional
            .get(1)
            .map(|new| vec![set(format!("{new}.*"), None)])
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// The keys this segment sets in git's configuration. Empty for a segment
/// that sets none.
pub fn key_sets(segment: &str) -> Vec<KeySet> {
    let tokens = tokenize_public(segment);
    let l = line(&tokens);
    let mut out = env_sets(&l.env);
    if let Some(words) = &l.git {
        let g = globals(words, &l.env);
        for (spelling, key, value) in g.sets {
            out.push(KeySet {
                key,
                value,
                lasting: Lasting::ForCommand,
                spelling: spelling.to_string(),
            });
        }
        if let Some(s) = g.sub {
            if words[s] == "config" {
                out.extend(config_writes(&words[s + 1..]));
            }
        }
    }
    out
}

/// A config file named by a variable, other than none at all.
fn names_a_file(value: &str) -> bool {
    let v = value.trim();
    !v.is_empty() && v != "/dev/null" && !v.eq_ignore_ascii_case("nul")
}

/// Where this segment points git for a config file, its own programs or
/// its templates, and `GIT_ALLOW_PROTOCOL` with `ext` in it.
pub fn places(segment: &str) -> Vec<Place> {
    let tokens = tokenize_public(segment);
    let l = line(&tokens);
    let mut out = Vec::new();
    let mut add = |kind, spelling: &str, value: &str| {
        out.push(Place {
            kind,
            spelling: spelling.to_string(),
            value: value.to_string(),
        })
    };
    for (n, v) in &l.env {
        match n.as_str() {
            "GIT_CONFIG_GLOBAL" | "GIT_CONFIG_SYSTEM" | "GIT_CONFIG" if names_a_file(v) => {
                add(PlaceKind::ConfigFile, n, v)
            }
            // Git reads `$XDG_CONFIG_HOME/git/config`; the floor names it
            // under `~/.config` only.
            "XDG_CONFIG_HOME" if l.git.is_some() && !v.trim().is_empty() => {
                add(PlaceKind::ConfigFile, n, v)
            }
            "GIT_EXEC_PATH" if !v.trim().is_empty() => add(PlaceKind::ExecPath, n, v),
            "GIT_TEMPLATE_DIR" if !v.trim().is_empty() => add(PlaceKind::Templates, n, v),
            "GIT_ALLOW_PROTOCOL" if v.split(':').any(|p| p.trim().eq_ignore_ascii_case("ext")) => {
                add(PlaceKind::Protocols, n, v)
            }
            _ => {}
        }
    }
    if let Some(words) = &l.git {
        let g = globals(words, &l.env);
        if let Some(p) = g.exec_path.filter(|p| !p.trim().is_empty()) {
            add(PlaceKind::ExecPath, "--exec-path", &p);
        }
        if let Some(s) = g
            .sub
            .filter(|&s| matches!(words[s].as_str(), "init" | "clone"))
        {
            if let Some(t) = option_value(&words[s + 1..], "--template", None) {
                if !t.trim().is_empty() {
                    add(PlaceKind::Templates, "--template", &t);
                }
            }
        }
    }
    out
}

/// The value of a valued option among a subcommand's words: `--name=v`,
/// `--name v`, and for a short form `-x v` and `-xv`. The last one given
/// wins, as git's own parser has it.
fn option_value(args: &[String], long: &str, short: Option<&str>) -> Option<String> {
    option_values(args, long, short).pop()
}

fn option_values(args: &[String], long: &str, short: Option<&str>) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(a) = args.get(i) {
        if a == "--" {
            break;
        }
        if let Some(v) = a.strip_prefix(long).and_then(|r| r.strip_prefix('=')) {
            out.push(v.to_string());
        } else if a == long || short.is_some_and(|s| a == s) {
            if let Some(v) = args.get(i + 1) {
                out.push(v.clone());
            }
            i += 1;
        } else if let Some(v) = short
            .and_then(|s| a.strip_prefix(s))
            .filter(|v| !v.is_empty())
        {
            if !a.starts_with("--") {
                out.push(v.to_string());
            }
        }
        i += 1;
    }
    out
}

/// A word, quoted for a shell so that it stays one word.
fn quoted(word: &str) -> String {
    if !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./=:,@%+".contains(c))
    {
        word.to_string()
    } else {
        format!("'{}'", word.replace('\'', r"'\''"))
    }
}

/// The command lines what a value names would run, read as `how` says.
fn reading(value: &str, how: Value) -> Vec<String> {
    let v = value.trim();
    if inert_value(v) {
        return Vec::new();
    }
    match how {
        Value::Shell => vec![v.to_string()],
        Value::BangOnly => v
            .strip_prefix('!')
            .map(|c| vec![c.trim().to_string()])
            .unwrap_or_default(),
        Value::Alias => match v.strip_prefix('!') {
            Some(c) => vec![c.trim().to_string()],
            None => vec![format!("git {v}")],
        },
        Value::Helper => {
            if let Some(c) = v.strip_prefix('!') {
                return vec![c.trim().to_string()];
            }
            let words = tokenize_public(v);
            let Some(name) = words.first() else {
                return Vec::new();
            };
            if name.contains('/') || name.contains('\\') {
                return vec![v.to_string()];
            }
            // The helpers git and its installers ship.
            const SHIPPED: [&str; 9] = [
                "store",
                "cache",
                "osxkeychain",
                "manager",
                "manager-core",
                "wincred",
                "libsecret",
                "gnome-keyring",
                "netrc",
            ];
            if SHIPPED.contains(&name.as_str()) {
                Vec::new()
            } else {
                vec![format!("git-credential-{v}")]
            }
        }
        Value::Ssh => ssh_reading(v),
    }
}

/// What an ssh command runs on this machine. `ssh` and its options are what
/// git expects there; ssh itself runs `ProxyCommand`, `LocalCommand` and
/// `KnownHostsCommand` locally, and a config file named by `-F` can name any
/// of them, so that one is read as the ssh command it is (`ssh *` asks in
/// the starter). Anything that is not ssh is the command it is.
fn ssh_reading(v: &str) -> Vec<String> {
    let words = tokenize_public(v);
    let Some(first) = words.first() else {
        return Vec::new();
    };
    if !matches!(
        command_head(first).as_str(),
        "ssh" | "plink" | "tortoiseplink" | "putty"
    ) {
        return vec![v.to_string()];
    }
    let mut out = Vec::new();
    let mut i = 1;
    while let Some(w) = words.get(i) {
        let option = if w == "-o" {
            i += 1;
            words.get(i).cloned()
        } else {
            w.strip_prefix("-o")
                .filter(|o| !o.is_empty())
                .map(str::to_string)
        };
        if let Some(o) = option {
            let (name, value) = o
                .split_once(['=', ' '])
                .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_string()))
                .unwrap_or_default();
            if matches!(
                name.as_str(),
                "proxycommand" | "localcommand" | "knownhostscommand"
            ) && !value.is_empty()
                && !value.eq_ignore_ascii_case("none")
            {
                out.push(value);
            }
        } else if w == "-F" || (w.starts_with("-F") && w.len() > 2) {
            return vec![v.to_string()];
        }
        i += 1;
    }
    out
}

/// An `ext::` URL as the command line it runs: words split at unescaped
/// spaces, `% ` a space inside a word, `%%` a percent sign, `%s` and `%S`
/// the service git asks for.
fn ext_command(url: &str) -> Option<String> {
    let rest = url.strip_prefix("ext::")?;
    let mut words: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            '%' => match chars.next() {
                Some(' ') => cur.push(' '),
                Some('%') => cur.push('%'),
                Some('s') | Some('S') => cur.push_str("git-upload-pack"),
                Some(o) => {
                    cur.push('%');
                    cur.push(o);
                }
                None => cur.push('%'),
            },
            ' ' => {
                if !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    (!words.is_empty()).then(|| {
        words
            .iter()
            .map(|w| quoted(w))
            .collect::<Vec<_>>()
            .join(" ")
    })
}

/// What a subcommand runs because one of its options names it.
fn option_programs(sub: &str, args: &[String]) -> Vec<Named> {
    let mut out = Vec::new();
    let mut take = |label: String, values: Vec<String>, how: Value| {
        for v in values {
            for command in reading(&v, how) {
                out.push(Named {
                    label: label.clone(),
                    command,
                });
            }
        }
    };
    let opt = |long: &str, short: Option<&str>| option_values(args, long, short);
    match sub {
        "fetch" | "pull" | "ls-remote" | "fetch-pack" => take(
            format!("git {sub} --upload-pack"),
            opt("--upload-pack", None),
            Value::Shell,
        ),
        "clone" => take(
            "git clone --upload-pack".to_string(),
            opt("--upload-pack", Some("-u")),
            Value::Shell,
        ),
        "push" | "send-pack" => {
            take(
                format!("git {sub} --receive-pack"),
                opt("--receive-pack", None),
                Value::Shell,
            );
            take(
                format!("git {sub} --exec"),
                opt("--exec", None),
                Value::Shell,
            );
        }
        "archive" => take(
            "git archive --exec".to_string(),
            opt("--exec", None),
            Value::Shell,
        ),
        "rebase" => take(
            "git rebase --exec".to_string(),
            opt("--exec", Some("-x")),
            Value::Shell,
        ),
        "difftool" => {
            take(
                "git difftool --extcmd".to_string(),
                opt("--extcmd", Some("-x")),
                Value::Shell,
            );
            take(
                "git difftool --tool".to_string(),
                opt("--tool", Some("-t")),
                Value::Shell,
            );
        }
        "mergetool" => take(
            "git mergetool --tool".to_string(),
            opt("--tool", Some("-t")),
            Value::Shell,
        ),
        "grep" => {
            let mut pagers = Vec::new();
            for a in args {
                if let Some(p) = a.strip_prefix("--open-files-in-pager=") {
                    pagers.push(p.to_string());
                } else if let Some(p) = a.strip_prefix("-O").filter(|p| !p.is_empty()) {
                    pagers.push(p.to_string());
                }
            }
            take(
                "git grep --open-files-in-pager".to_string(),
                pagers,
                Value::Shell,
            );
        }
        "send-email" => {
            for o in ["--to-cmd", "--cc-cmd", "--header-cmd", "--sendmail-cmd"] {
                take(format!("git send-email {o}"), opt(o, None), Value::Shell);
            }
            let servers: Vec<String> = opt("--smtp-server", None)
                .into_iter()
                .filter(|s| s.contains('/') || s.contains('\\'))
                .collect();
            take(
                "git send-email --smtp-server".to_string(),
                servers,
                Value::Shell,
            );
        }
        "instaweb" => {
            take(
                "git instaweb --httpd".to_string(),
                opt("--httpd", Some("-d")),
                Value::Shell,
            );
            take(
                "git instaweb --browser".to_string(),
                opt("--browser", Some("-b")),
                Value::Shell,
            );
        }
        "daemon" => take(
            "git daemon --access-hook".to_string(),
            opt("--access-hook", None),
            Value::Shell,
        ),
        "filter-branch" => {
            for o in [
                "--setup",
                "--env-filter",
                "--tree-filter",
                "--index-filter",
                "--parent-filter",
                "--msg-filter",
                "--commit-filter",
                "--tag-name-filter",
            ] {
                take(format!("git filter-branch {o}"), opt(o, None), Value::Shell);
            }
        }
        "bisect" => {
            if args.first().map(String::as_str) == Some("run") && args.len() > 1 {
                let command = args[1..]
                    .iter()
                    .map(|w| quoted(w))
                    .collect::<Vec<_>>()
                    .join(" ");
                take("git bisect run".to_string(), vec![command], Value::Shell);
            }
        }
        "submodule" => {
            // `git submodule [--quiet] foreach [--recursive] <command>`: the
            // words after the options, joined, are what each submodule's
            // shell evaluates.
            let mut i = 0;
            while args.get(i).is_some_and(|a| a.starts_with('-')) {
                i += 1;
            }
            if args.get(i).map(String::as_str) == Some("foreach") {
                i += 1;
                while args.get(i).is_some_and(|a| a.starts_with('-')) {
                    i += 1;
                }
                if i < args.len() {
                    take(
                        "git submodule foreach".to_string(),
                        vec![args[i..].join(" ")],
                        Value::Shell,
                    );
                }
            }
        }
        _ => {}
    }
    out
}

/// The command lines this segment makes git, or a program that reads the
/// same variables, run out of its own words. Empty for a segment that
/// names none.
pub fn programs(segment: &str) -> Vec<Named> {
    let tokens = tokenize_public(segment);
    let l = line(&tokens);
    let mut out: Vec<Named> = Vec::new();
    for (name, value) in &l.env {
        if let Some((_, how)) = PROGRAM_VARIABLES.iter().find(|(n, _)| n == name) {
            for command in reading(value, *how) {
                out.push(Named {
                    label: name.clone(),
                    command,
                });
            }
        }
    }
    let mut sets: Vec<(String, String, Option<String>)> = env_sets(&l.env)
        .into_iter()
        .map(|k| (k.spelling, k.key, k.value))
        .collect();
    let Some(words) = &l.git else {
        out.extend(key_programs(&sets));
        return out;
    };
    let g = globals(words, &l.env);
    sets.extend(g.sets.into_iter().map(|(s, k, v)| (s.to_string(), k, v)));
    out.extend(key_programs(&sets));
    if let Some(s) = g.sub {
        out.extend(option_programs(&words[s], &words[s + 1..]));
        for w in &words[s + 1..] {
            if let Some(command) = ext_command(w) {
                out.push(Named {
                    label: "an ext:: URL".to_string(),
                    command,
                });
            }
        }
    }
    out
}

/// What the keys set for one command name for git to run.
fn key_programs(sets: &[(String, String, Option<String>)]) -> Vec<Named> {
    let mut out = Vec::new();
    for (spelling, key, value) in sets {
        let (Some(how), Some(value)) = (program_key(key), value) else {
            continue;
        };
        if floor_key(key) {
            continue;
        }
        for command in reading(value, how) {
            out.push(Named {
                label: format!("{spelling} {key}"),
                command,
            });
        }
    }
    out
}

/// Whether a key set for one command names a program git runs, so that it
/// is read as the command it runs rather than refused.
pub fn names_a_program(key: &str) -> bool {
    !floor_key(key) && program_key(key).is_some()
}

/// Whether a key set for one command names a program whose value the line
/// does not give (`--config-env` with a variable from elsewhere): what it
/// runs is not known.
pub fn unknown_program(k: &KeySet) -> bool {
    k.lasting == Lasting::ForCommand && names_a_program(&k.key) && k.value.is_none()
}

/// Whether `dir` is laid out as a repository git would use as it stands:
/// a `HEAD` file, an `objects` and a `refs` directory, as git's own test
/// for a git directory has it. A path through a `.git` component is a
/// repository's own git directory, whose config the floor already holds
/// (`*/.git/config`), and is not counted.
pub fn bare_layout(dir: &Path) -> bool {
    !inside_dot_git(dir)
        && dir.join("HEAD").is_file()
        && dir.join("objects").is_dir()
        && dir.join("refs").is_dir()
}

/// The path `p` would be inside the git directory's `hooks` when it is in
/// the directory `core.hooksPath` points git at instead: a hook manager's
/// own (husky's `.husky`, or `.husky/_` from husky 9, whose scripts run the
/// file of the hook's name beside it), where a hook written runs on the next
/// commit outside the gate, as one in `.git/hooks` does. So the floor's rule
/// on `.git/hooks/*` names a write there as it names one into `.git/hooks`. On
/// 0.26.3 `echo x > .husky/pre-commit` was allowed by `echo *` in a
/// repository whose hooks git ran from `.husky` (Dec 8, 2026).
///
/// The key is read as git reads it for the repository that holds `p`: the
/// system's file, the user's two, the repository's own and its worktree's,
/// the last one set winning; a relative value is from the top of the work
/// tree, where git runs hooks. A path in no repository is read against the
/// user's and the system's key alone, when it names a directory by `~` or
/// from the root. An `include.path` is not followed, and a repository's key
/// that names a directory outside its work tree is read only for paths in
/// a repository. `None` when `p` is in a `.git` directory or the key is not
/// set.
#[cfg(test)]
pub fn hooks_view(p: &Path) -> Option<PathBuf> {
    if inside_dot_git(p) {
        return None;
    }
    let (dir, hooks) = hooks_redirect(p.parent()?)?;
    Some(hooks.join(in_hooks_dir(p, &dir)?))
}

/// `hooks_view` of many paths, git's configuration read once for each
/// directory they are in: a tree a copy lands, or a branch git brings in,
/// can name thousands of files, and read again for each, every one of them
/// cost six file opens (0.28.0).
pub fn hooks_views(paths: &[Option<&Path>]) -> Vec<Option<PathBuf>> {
    let mut by_dir: std::collections::HashMap<PathBuf, Option<(PathBuf, PathBuf)>> =
        std::collections::HashMap::new();
    paths
        .iter()
        .map(|p| {
            let p = (*p)?;
            if inside_dot_git(p) {
                return None;
            }
            let parent = p.parent()?;
            let (dir, hooks) = by_dir
                .entry(parent.to_path_buf())
                .or_insert_with(|| hooks_redirect(parent))
                .clone()?;
            Some(hooks.join(in_hooks_dir(p, &dir)?))
        })
        .collect()
}

/// For a file in `dir`: the directory `core.hooksPath` points git at, and
/// the `.git/hooks` a file there stands for (`hooks_view`), or `None` when
/// the key is not set where git would read it for that directory.
fn hooks_redirect(dir: &Path) -> Option<(PathBuf, PathBuf)> {
    let hooks_path = |files: &[PathBuf]| {
        files
            .iter()
            .flat_map(|f| config_file_keys(f))
            .filter(|(k, _)| k == "core.hookspath")
            .filter_map(|(_, v)| v)
            .next_back()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    let mut files: Vec<PathBuf> = Vec::new();
    if cfg!(unix) {
        files.push(PathBuf::from("/etc/gitconfig"));
    }
    if let Some(home) = crate::delete::home_dir() {
        let xdg = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|x| x.is_absolute())
            .unwrap_or_else(|| home.join(".config"));
        files.push(xdg.join("git").join("config"));
        files.push(home.join(".gitconfig"));
    }
    let repo = dir.ancestors().take(64).find_map(|d| {
        let dot = d.join(".git");
        if dot.is_dir() {
            Some((d.to_path_buf(), dot))
        } else if dot.is_file() {
            named_in(&dot, "gitdir:").map(|g| (d.to_path_buf(), g))
        } else {
            None
        }
    });
    match repo {
        Some((work, git)) => {
            let common = named_in(&git.join("commondir"), "");
            files.extend(common.iter().map(|c| c.join("config")));
            files.push(git.join("config"));
            files.push(git.join("config.worktree"));
            let hooks_dir = crate::delete::resolve_path_in(&hooks_path(&files)?, &work);
            Some((hooks_dir, common.unwrap_or(git).join("hooks")))
        }
        // In no repository: the user's or the system's key, when it names a
        // directory every repository's hooks come from.
        None => {
            let v = hooks_path(&files)?;
            if !(v.starts_with('~') || Path::new(&v).is_absolute()) {
                return None;
            }
            let hooks_dir = crate::delete::resolve_path_in(&v, Path::new("/"));
            Some((hooks_dir, Path::new("/").join(".git").join("hooks")))
        }
    }
}

/// The hooks git knows by name (githooks(5), git 2.52).
const HOOK_NAMES: [&str; 28] = [
    "applypatch-msg",
    "pre-applypatch",
    "post-applypatch",
    "pre-commit",
    "pre-merge-commit",
    "prepare-commit-msg",
    "commit-msg",
    "post-commit",
    "pre-rebase",
    "post-checkout",
    "post-merge",
    "pre-push",
    "pre-receive",
    "update",
    "proc-receive",
    "post-receive",
    "post-update",
    "reference-transaction",
    "push-to-checkout",
    "pre-auto-gc",
    "post-rewrite",
    "sendemail-validate",
    "fsmonitor-watchman",
    "p4-changelist",
    "p4-prepare-changelist",
    "p4-post-changelist",
    "p4-pre-submit",
    "post-index-change",
];

/// What of `p` is in the hooks directory `dir`: its path below `dir`; or,
/// when `dir` is named `_`, as husky 9 lays it out (`.husky/_`), the name of
/// a file of a hook's name beside it, which the script of that name in `dir`
/// runs (`.husky/pre-commit`).
fn in_hooks_dir(p: &Path, dir: &Path) -> Option<PathBuf> {
    if let Ok(rest) = p.strip_prefix(dir) {
        return Some(rest.to_path_buf());
    }
    let beside = dir
        .parent()
        .filter(|_| dir.file_name().is_some_and(|n| n == "_"))?;
    let name = p.file_name()?.to_str()?;
    (p.parent() == Some(beside) && HOOK_NAMES.contains(&name)).then(|| PathBuf::from(name))
}

/// Whether a path goes through a `.git` directory.
pub fn inside_dot_git(p: &Path) -> bool {
    p.components().any(|c| c.as_os_str() == ".git")
}

/// The bare repository `p` is, or is inside, as it is on disk.
pub fn in_bare(p: &Path) -> Option<PathBuf> {
    p.ancestors()
        .find(|a| bare_layout(a))
        .map(Path::to_path_buf)
}

/// The repository a git segment uses, when it is one whose config the
/// floor cannot name the way it names `.git/config`, or when where it is
/// depends on something the gate cannot read. Judged from the line and from
/// the disk as they are when the line is judged.
#[derive(Debug, PartialEq)]
pub enum Repository {
    /// A repository outside every `.git` directory: a bare one, one a `.git`
    /// file points at, or one `--git-dir`, `GIT_DIR` or `GIT_COMMON_DIR`
    /// names. Its directory, and the config files git would read for it.
    Outside(PathBuf, Vec<PathBuf>),
    /// Where the repository is depends on what the gate cannot read: a
    /// variable, a substitution, a `cd` it cannot follow. What says so.
    Unknown(String),
}

/// A directory named on the line, from `base`: `None` when the gate cannot
/// read it (a variable other than `$HOME`, a substitution, a glob), or when
/// it is relative and `base` is not known.
pub fn dir_from(value: &str, base: Option<&Path>) -> Option<PathBuf> {
    let home = ["$HOME", "${HOME}"].iter().find_map(|h| {
        value
            .strip_prefix(h)
            .filter(|rest| rest.is_empty() || rest.starts_with('/'))
            .map(|rest| format!("~{rest}"))
    });
    let v = home.unwrap_or_else(|| value.to_string());
    if v.is_empty() || v.contains(['$', '`', '*', '?', '[']) {
        return None;
    }
    // From `base` when it is known, as the target reading resolves a path,
    // so a rooted path keeps the drive `base` is on, on Windows.
    let anchored = v.starts_with('~') || Path::new(&v).is_absolute() || v.starts_with('/');
    match (anchored, base) {
        (_, Some(b)) => Some(crate::delete::resolve_path_in(&v, b)),
        (true, None) => Some(crate::delete::resolve_path_in(&v, Path::new("/"))),
        (false, None) => None,
    }
}

/// The directory a file such as `.git` or `commondir` names: its
/// `gitdir: <path>` line, or its whole first line, relative to the file's
/// directory.
fn named_in(file: &Path, prefix: &str) -> Option<PathBuf> {
    if !crate::delete::plain_file(file) {
        return None;
    }
    let bytes = std::fs::read(file).ok()?;
    let text = String::from_utf8_lossy(&bytes[..bytes.len().min(4096)]).into_owned();
    let first = text.lines().next()?.trim();
    let named = if prefix.is_empty() {
        first
    } else {
        first.strip_prefix(prefix)?.trim()
    };
    let dir = file.parent()?;
    (!named.is_empty()).then(|| crate::delete::resolve_path_in(named, dir))
}

/// The git directory that keeps the refs of the repository `start` is in,
/// as it is on disk: the `.git` directory found walking up from `start`,
/// or, where `.git` is a file (a worktree, a submodule), the directory its
/// `gitdir:` line names, and that directory's `commondir` when it has one,
/// where a worktree's refs are. `None` outside any repository.
pub fn refs_dir(start: &Path) -> Option<PathBuf> {
    for dir in start.ancestors() {
        let dot = dir.join(".git");
        if dot.is_dir() {
            return Some(dot);
        }
        if dot.is_file() {
            let gitdir = named_in(&dot, "gitdir:")?;
            return Some(named_in(&gitdir.join("commondir"), "").unwrap_or(gitdir));
        }
    }
    None
}

/// The config files git reads for the git directory `dir`: its own, its
/// worktree config, and those of the common directory its `commondir` file
/// or `GIT_COMMON_DIR` names, where that is outside every `.git` directory.
fn config_files(dir: &Path, common: Option<&Path>) -> Vec<PathBuf> {
    let mut out = vec![dir.join("config"), dir.join("config.worktree")];
    let from_file = named_in(&dir.join("commondir"), "");
    for c in [from_file.as_deref(), common].into_iter().flatten() {
        if !inside_dot_git(c) {
            out.push(c.join("config"));
        }
    }
    out
}

/// `Repository` for a git segment run in `cwd` (`None` when a `cd` before
/// it cannot be followed), or for a segment that points the git after it
/// elsewhere (`export GIT_DIR=…`). `None` for a segment that runs no git,
/// for `clone` and `init`, which make a repository rather than use one, and
/// for every ordinary checkout.
///
/// A bare repository's config is a file anywhere, under any name, and the
/// floor cannot name it the way it names `.git/config`: on 0.26.3 an `echo`
/// wrote `/tmp/b/HEAD`, a `printf` wrote `/tmp/b/config` with
/// `remote.origin.uploadpack`, and `git -C /tmp/b fetch origin`, allowed by
/// `git fetch*`, ran it; a `.git` file naming such a directory did the same
/// through `git status` (measured Dec 9, 2026).
pub fn repository(segment: &str, cwd: Option<&Path>) -> Option<Repository> {
    let tokens = tokenize_public(segment);
    let l = line(&tokens);
    let from_env = |name: &str| {
        l.env
            .iter()
            .rev()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
    };
    let (env_dir, env_common) = (from_env("GIT_DIR"), from_env("GIT_COMMON_DIR"));
    let unknown = |what: &str| Some(Repository::Unknown(what.to_string()));
    let common = match &env_common {
        Some(v) => match dir_from(v, cwd) {
            Some(d) => Some(d),
            None => return unknown(&format!("GIT_COMMON_DIR={v}")),
        },
        None => None,
    };
    let mut base = cwd.map(Path::to_path_buf);
    let mut named = env_dir.map(|v| ("GIT_DIR=", v));
    if let Some(words) = &l.git {
        let g = globals(words, &l.env);
        let sub = g.sub.and_then(|i| words.get(i)).map(String::as_str);
        if matches!(sub, Some("clone" | "init")) {
            return None;
        }
        for d in &g.c_dirs {
            match dir_from(d, base.as_deref()) {
                Some(next) => base = Some(next),
                None if base.is_none() => return unknown("a `cd` the gate cannot follow"),
                None => return unknown(&format!("-C {d}")),
            }
        }
        if let Some(d) = g.git_dir {
            named = Some(("--git-dir=", d));
        }
    } else if named.is_none() && common.is_none() {
        return None;
    }
    let outside = |dir: PathBuf| {
        let files = config_files(&dir, common.as_deref());
        Some(Repository::Outside(dir, files))
    };
    if let Some((how, v)) = named {
        return match dir_from(&v, base.as_deref()) {
            Some(dir) if inside_dot_git(&dir) => common.and_then(outside_common),
            Some(dir) => outside(dir),
            None if base.is_none() && !v.contains(['$', '`']) => {
                unknown("a `cd` the gate cannot follow")
            }
            None => unknown(&format!("{how}{v}")),
        };
    }
    if l.git.is_none() {
        return common.and_then(outside_common);
    }
    let Some(start) = base else {
        return unknown("a `cd` the gate cannot follow");
    };
    for dir in start.ancestors() {
        let dot = dir.join(".git");
        if dot.is_dir() {
            break;
        }
        if dot.is_file() {
            return match named_in(&dot, "gitdir:") {
                Some(t) if !inside_dot_git(&t) => outside(t),
                _ => common.and_then(outside_common),
            };
        }
        if bare_layout(dir) {
            return outside(dir.to_path_buf());
        }
    }
    common.and_then(outside_common)
}

/// `Repository::Outside` for a `GIT_COMMON_DIR` alone, whose config git
/// reads whatever the repository is.
fn outside_common(c: PathBuf) -> Option<Repository> {
    (!inside_dot_git(&c)).then(|| {
        let f = c.join("config");
        Repository::Outside(c, vec![f])
    })
}

/// Whether a key and value in a repository's config make git run a
/// program: a floor key whatever its value; a key that names a program,
/// unless the value runs nothing; a protocol setting that lets `ext::` URLs
/// run the commands they name.
pub fn config_runs(key: &str, value: Option<&str>) -> bool {
    let k = key.to_ascii_lowercase();
    let v = value.unwrap_or("").trim();
    if floor_key(&k) {
        return true;
    }
    if k == "protocol.ext.allow" || k == "protocol.allow" {
        return !v.eq_ignore_ascii_case("never");
    }
    match program_key(&k) {
        Some(Value::BangOnly) => v.starts_with('!'),
        Some(_) => !inert_value(v),
        None => false,
    }
}

/// The bare repository a git segment makes, where it makes it: `init
/// --bare`, `init` and `clone` with `--separate-git-dir`, `init` under
/// `--git-dir` or `GIT_DIR`, `clone --bare` and `clone --mirror`. `None`
/// when it makes none, or when where cannot be read.
pub fn bare_made(segment: &str, cwd: Option<&Path>) -> Option<PathBuf> {
    let tokens = tokenize_public(segment);
    let l = line(&tokens);
    let words = l.git.as_ref()?;
    let g = globals(words, &l.env);
    let at = g.sub?;
    let sub = words.get(at)?.as_str();
    let args = &words[at + 1..];
    let takes: &[&str] = match sub {
        "init" => &[
            "--template",
            "--separate-git-dir",
            "-b",
            "--initial-branch",
            "--object-format",
            "--ref-format",
        ],
        "clone" => &[
            "-b",
            "--branch",
            "-o",
            "--origin",
            "-u",
            "--upload-pack",
            "--reference",
            "--reference-if-able",
            "--depth",
            "--shallow-since",
            "--shallow-exclude",
            "-c",
            "--config",
            "--template",
            "--separate-git-dir",
            "-j",
            "--jobs",
            "--filter",
            "--server-option",
            "--bundle-uri",
            "--ref-format",
        ],
        _ => return None,
    };
    let mut flags: Vec<&str> = Vec::new();
    let mut positional: Vec<&str> = Vec::new();
    let mut separate: Option<&str> = None;
    let mut i = 0;
    while let Some(w) = args.get(i).map(String::as_str) {
        if w == "--" {
            positional.extend(args[i + 1..].iter().map(String::as_str));
            break;
        }
        if let Some(v) = w.strip_prefix("--separate-git-dir=") {
            separate = Some(v);
        } else if takes.contains(&w) {
            if w == "--separate-git-dir" {
                separate = args.get(i + 1).map(String::as_str);
            }
            i += 2;
            continue;
        } else if w.starts_with('-') {
            flags.push(w);
        } else {
            positional.push(w);
        }
        i += 1;
    }
    let mut start = cwd.map(Path::to_path_buf);
    for d in &g.c_dirs {
        start = Some(dir_from(d, start.as_deref())?);
    }
    let base = start.as_deref();
    if let Some(d) = separate {
        return dir_from(d, base);
    }
    let bare = flags.iter().any(|f| matches!(*f, "--bare" | "--mirror"));
    match sub {
        "init" => {
            let named = g.git_dir.or_else(|| {
                l.env
                    .iter()
                    .rev()
                    .find(|(n, _)| n == "GIT_DIR")
                    .map(|(_, v)| v.clone())
            });
            if let Some(d) = named {
                return dir_from(&d, base);
            }
            if !bare {
                return None;
            }
            dir_from(positional.first().copied().unwrap_or("."), base)
        }
        _ => {
            if !bare {
                return None;
            }
            if let Some(d) = positional.get(1) {
                return dir_from(d, base);
            }
            let url = positional.first()?.trim_end_matches('/');
            let url = url.strip_suffix("/.git").unwrap_or(url);
            let name = url.rsplit(['/', ':', '\\']).next()?;
            let name = name.strip_suffix(".git").unwrap_or(name);
            (!name.is_empty()).then(|| dir_from(&format!("{name}.git"), base))?
        }
    }
}

/// A config value as git reads it: quotes joined, escapes read, and an
/// unquoted `#` or `;` starting a comment.
fn config_value(raw: &str) -> String {
    let mut out = String::new();
    let mut quoted = false;
    let mut chars = raw.trim().chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => quoted = !quoted,
            '\\' => {
                if let Some(n) = chars.next() {
                    out.push(match n {
                        'n' => '\n',
                        't' => '\t',
                        other => other,
                    });
                }
            }
            '#' | ';' if !quoted => break,
            _ => out.push(c),
        }
    }
    out.trim_end().to_string()
}

/// The keys a git config file sets, as `(key, value)`: `[section]` and
/// `[section "subsection"]` headers, `name = value` and a bare `name`
/// (true). Read as far as 256 KiB; what it cannot read it leaves out, and
/// a key it cannot place is named `?`, which no list holds.
pub fn config_file_keys(path: &Path) -> Vec<(String, Option<String>)> {
    // A named pipe or a device is not read (`config_unreadable`).
    if !crate::delete::plain_file(path) {
        return Vec::new();
    }
    let Ok(bytes) = std::fs::read(path) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&bytes[..bytes.len().min(256 * 1024)]).into_owned();
    let mut out = Vec::new();
    let mut section = String::new();
    let mut pending = String::new();
    for raw in text.lines() {
        // A value continued on the next line with a trailing backslash.
        let line = if pending.is_empty() {
            raw.to_string()
        } else {
            format!("{} {}", std::mem::take(&mut pending), raw.trim())
        };
        if line.trim_end().ends_with('\\') {
            pending = line.trim_end().trim_end_matches('\\').to_string();
            continue;
        }
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
            continue;
        }
        let rest = if let Some(after) = t.strip_prefix('[') {
            let Some(close) = after.find(']') else {
                section = "?".to_string();
                continue;
            };
            let head = &after[..close];
            section = match head.split_once(char::is_whitespace) {
                Some((name, sub)) => {
                    let sub = sub.trim().trim_matches('"');
                    format!("{}.{}", name.trim().to_ascii_lowercase(), sub)
                }
                None => head.trim().to_ascii_lowercase(),
            };
            after[close + 1..].trim().to_string()
        } else {
            t.to_string()
        };
        if rest.is_empty() || rest.starts_with('#') || rest.starts_with(';') {
            continue;
        }
        let (name, value) = match rest.split_once('=') {
            Some((n, v)) => (n.trim(), Some(config_value(v))),
            None => (rest.trim(), None),
        };
        let key = if section.is_empty() {
            "?".to_string()
        } else {
            format!("{}.{}", section, name.to_ascii_lowercase())
        };
        out.push((key, value));
    }
    out
}

/// To a deny rule, a key set for one command is the `git config` that sets
/// it: `git -c core.hooksPath=/tmp/h commit` meets `*git config*hooksPath*`,
/// and a config file named by `GIT_CONFIG_GLOBAL` meets the rule on
/// `include.path`, which reads a file the same way.
pub fn config_views(segment: &str) -> Vec<String> {
    let mut out: Vec<String> = key_sets(segment)
        .into_iter()
        .filter(|k| k.lasting == Lasting::ForCommand)
        .map(|k| match k.value {
            Some(v) => format!("git config {} {}", k.key, v),
            None => format!("git config {}", k.key),
        })
        .collect();
    out.extend(
        places(segment)
            .into_iter()
            .filter(|p| p.kind == PlaceKind::ConfigFile)
            .map(|p| format!("git config include.path {}", p.value)),
    );
    out.iter_mut().for_each(|v| *v = v.to_lowercase());
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A path in the directory `core.hooksPath` points git at reads as one
    /// in the git directory's `hooks`; with the key unset, or for a path
    /// elsewhere, nothing does.
    #[test]
    fn the_directory_core_hooks_path_names_reads_as_the_hooks_directory() {
        let mut env = crate::testutil::TestEnv::new("gitread-hooks-path");
        let home = env.root().join("u");
        std::fs::create_dir_all(&home).unwrap();
        env.set_var("HOME", &home);
        env.set_var("USERPROFILE", &home);
        env.set_var("XDG_CONFIG_HOME", home.join(".config"));
        let repo = env.root().join("repo");
        let git = repo.join(".git");
        std::fs::create_dir_all(&git).unwrap();
        std::fs::create_dir_all(repo.join(".husky").join("_")).unwrap();
        let hook = repo.join(".husky").join("pre-commit");
        assert_eq!(hooks_view(&hook), None, "the key is not set");

        std::fs::write(git.join("config"), "[core]\n\thooksPath = .husky\n").unwrap();
        assert_eq!(
            hooks_view(&hook),
            Some(git.join("hooks").join("pre-commit"))
        );
        assert_eq!(hooks_view(&repo.join("src").join("main.rs")), None);
        // A path in `.git` is the floor's to name as it stands.
        assert_eq!(hooks_view(&git.join("hooks").join("pre-push")), None);

        // husky 9 points git at `.husky/_`, whose scripts run the file of the
        // hook's name beside it: both are hooks, and nothing else there is.
        std::fs::write(git.join("config"), "[core]\n\thooksPath = .husky/_\n").unwrap();
        let shim = repo.join(".husky").join("_").join("pre-commit");
        assert_eq!(
            hooks_view(&shim),
            Some(git.join("hooks").join("pre-commit"))
        );
        assert_eq!(
            hooks_view(&hook),
            Some(git.join("hooks").join("pre-commit"))
        );
        assert_eq!(hooks_view(&repo.join(".husky").join("README.md")), None);
        assert_eq!(hooks_view(&repo.join("pre-commit")), None);

        // The user's key names a directory every repository's hooks come
        // from, read for a path in no repository too; the repository's own
        // key, set last, wins for paths in it.
        std::fs::write(
            home.join(".gitconfig"),
            "[core]\n\thooksPath = ~/.githooks\n",
        )
        .unwrap();
        let shared = home.join(".githooks").join("pre-push");
        assert_eq!(
            hooks_view(&shared),
            Some(Path::new("/").join(".git").join("hooks").join("pre-push"))
        );
        assert_eq!(
            hooks_view(&shim),
            Some(git.join("hooks").join("pre-commit"))
        );
        // Read for many paths at once, each directory's configuration once,
        // the answers are the same.
        let paths = [
            shim.clone(),
            hook.clone(),
            shared.clone(),
            repo.join(".husky").join("README.md"),
            repo.join("src").join("main.rs"),
            git.join("hooks").join("pre-push"),
        ];
        let many = hooks_views(&paths.iter().map(|p| Some(p.as_path())).collect::<Vec<_>>());
        let one: Vec<Option<PathBuf>> = paths.iter().map(|p| hooks_view(p)).collect();
        assert_eq!(many, one);
        assert_eq!(hooks_views(&[None]), vec![None]);
        std::fs::write(git.join("config"), "[core]\n\tbare = false\n").unwrap();
        assert_eq!(hooks_view(&shim), None, "the user's key names ~/.githooks");
    }

    fn commands(segment: &str) -> Vec<String> {
        programs(segment).into_iter().map(|n| n.command).collect()
    }

    fn keys(segment: &str) -> Vec<(String, Lasting)> {
        key_sets(segment)
            .into_iter()
            .map(|k| (k.key, k.lasting))
            .collect()
    }

    #[test]
    fn a_program_variable_in_front_of_git_is_read_as_the_command_it_runs() {
        for line in [
            "GIT_EDITOR='kubectl delete pod web-1' git commit",
            "GIT_SEQUENCE_EDITOR='kubectl delete pod web-1' git rebase -i HEAD~1",
            "GIT_EXTERNAL_DIFF='kubectl delete pod web-1' git diff",
            "GIT_SSH_COMMAND='kubectl delete pod web-1' git fetch origin",
            "GIT_ASKPASS='kubectl delete pod web-1' git fetch origin",
            "SSH_ASKPASS='kubectl delete pod web-1' git fetch origin",
            "GIT_PROXY_COMMAND='kubectl delete pod web-1' git fetch git://x/y",
            "GIT_PAGER='kubectl delete pod web-1' git log",
            "PAGER='kubectl delete pod web-1' git log",
            "EDITOR='kubectl delete pod web-1' git commit",
            "VISUAL='kubectl delete pod web-1' git commit",
            "env GIT_EDITOR='kubectl delete pod web-1' git commit",
            "export GIT_EDITOR='kubectl delete pod web-1'",
            "GIT_EDITOR='kubectl delete pod web-1'",
            "declare -x GIT_EDITOR='kubectl delete pod web-1'",
        ] {
            assert_eq!(commands(line), ["kubectl delete pod web-1"], "{line}");
        }
    }

    #[test]
    fn a_no_op_editor_or_pager_names_nothing() {
        for line in [
            "GIT_EDITOR=true git rebase --continue",
            "GIT_EDITOR=: git commit --amend --no-edit",
            "GIT_PAGER= git log",
            "git -c core.editor=true rebase --continue",
            "git -c pager.log=false log",
            "git -c credential.helper= fetch origin",
            "git -c credential.helper=store fetch origin",
        ] {
            assert!(commands(line).is_empty(), "{line}: {:?}", commands(line));
        }
        assert_eq!(commands("GIT_PAGER=cat git log"), ["cat"]);
    }

    #[test]
    fn an_ssh_command_is_read_for_what_ssh_runs_here() {
        assert!(
            commands("GIT_SSH_COMMAND='ssh -i ~/.ssh/deploy -o IdentitiesOnly=yes' git fetch")
                .is_empty()
        );
        assert_eq!(
            commands(
                r#"GIT_SSH_COMMAND='ssh -o ProxyCommand="kubectl delete pod web-1"' git fetch"#
            ),
            ["kubectl delete pod web-1"]
        );
        assert_eq!(
            commands(r#"git -c core.sshCommand='ssh -o "LocalCommand=rm -rf x"' fetch"#),
            ["rm -rf x"]
        );
        assert_eq!(
            commands("GIT_SSH_COMMAND='ssh -F /tmp/c' git fetch"),
            ["ssh -F /tmp/c"]
        );
        assert_eq!(
            commands("git -c core.sshCommand='kubectl delete pod web-1' fetch origin"),
            ["kubectl delete pod web-1"]
        );
    }

    #[test]
    fn a_key_set_for_one_command_names_its_program_in_every_spelling() {
        for line in [
            "git -c core.editor='kubectl delete pod web-1' commit",
            "git -c core.pager='kubectl delete pod web-1' log",
            "git -c pager.log='kubectl delete pod web-1' log",
            "git -c sequence.editor='kubectl delete pod web-1' rebase -i HEAD~1",
            "git -c core.askPass='kubectl delete pod web-1' fetch",
            "git -c gpg.program='kubectl delete pod web-1' commit -S -m x",
            "git -c gpg.ssh.program='kubectl delete pod web-1' commit -S -m x",
            "git -c diff.external='kubectl delete pod web-1' diff",
            "git -c diff.x.textconv='kubectl delete pod web-1' diff",
            "git -c filter.x.clean='kubectl delete pod web-1' add a.txt",
            "git -c merge.x.driver='kubectl delete pod web-1' merge other",
            "git -c interactive.diffFilter='kubectl delete pod web-1' add -p",
            "git -c core.gitProxy='kubectl delete pod web-1' fetch git://x/y",
            "git -c remote.origin.uploadpack='kubectl delete pod web-1' fetch origin",
            "git -c credential.helper='!kubectl delete pod web-1' fetch origin",
            "git -c alias.st='!kubectl delete pod web-1' st",
            "git -c submodule.x.update='!kubectl delete pod web-1' submodule update",
            "git -c lfs.customtransfer.x.path='kubectl delete pod web-1' fetch",
            "git --git-dir=.git -c core.editor='kubectl delete pod web-1' commit",
            "git -C . -c core.editor='kubectl delete pod web-1' commit",
            "EVIL='kubectl delete pod web-1' git --config-env=core.pager=EVIL log",
            "EVIL='kubectl delete pod web-1' git --config-env core.editor=EVIL commit",
            "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.pager GIT_CONFIG_VALUE_0='kubectl delete pod web-1' git log",
            "GIT_CONFIG_PARAMETERS=\"'core.editor'='kubectl delete pod web-1'\" git commit",
        ] {
            assert_eq!(commands(line), ["kubectl delete pod web-1"], "{line}");
        }
        assert_eq!(
            commands("git -c alias.st='push --force' st"),
            ["git push --force"]
        );
        assert_eq!(
            commands("git -c credential.helper=evil fetch"),
            ["git-credential-evil"]
        );
    }

    #[test]
    fn an_option_that_names_a_program_is_read_as_the_command_it_runs() {
        for line in [
            "git fetch --upload-pack='kubectl delete pod web-1' .",
            "git fetch --upload-pack 'kubectl delete pod web-1' .",
            "git ls-remote --upload-pack='kubectl delete pod web-1' .",
            "git clone -u 'kubectl delete pod web-1' . /tmp/c",
            "git push --receive-pack='kubectl delete pod web-1' . HEAD:x",
            "git push --exec='kubectl delete pod web-1' . HEAD:x",
            "git archive --remote=. --exec='kubectl delete pod web-1' HEAD",
            "git rebase -x 'kubectl delete pod web-1' HEAD~1",
            "git rebase --exec='kubectl delete pod web-1' HEAD~1",
            "git difftool -x 'kubectl delete pod web-1' HEAD",
            "git difftool --extcmd='kubectl delete pod web-1' HEAD",
            "git grep -O'kubectl delete pod web-1' x",
            "git grep --open-files-in-pager='kubectl delete pod web-1' x",
            "git send-email --to-cmd='kubectl delete pod web-1' x.patch",
            "git instaweb --httpd='kubectl delete pod web-1'",
            "git daemon --access-hook='kubectl delete pod web-1'",
            "git filter-branch --tree-filter 'kubectl delete pod web-1' HEAD",
            "git submodule foreach 'kubectl delete pod web-1'",
            "git submodule --quiet foreach --recursive kubectl delete pod web-1",
            "git bisect run kubectl delete pod web-1",
        ] {
            assert_eq!(commands(line), ["kubectl delete pod web-1"], "{line}");
        }
        assert_eq!(
            commands("git fetch 'ext::sh -c kubectl% delete% pod% web-1'"),
            ["sh -c 'kubectl delete pod web-1'"]
        );
        assert_eq!(
            commands("git rebase -x 'cargo test' HEAD~3"),
            ["cargo test"]
        );
    }

    #[test]
    fn a_line_that_names_no_program_reads_as_nothing() {
        for line in [
            "git commit -m 'set GIT_EDITOR=vim later'",
            "git log --oneline",
            "git -c user.name=x -c user.email=y commit -m z",
            "git -c color.ui=false log",
            "echo GIT_EDITOR=x",
            "git config --get core.pager",
            "git --no-pager log",
            "cargo test",
        ] {
            assert!(commands(line).is_empty(), "{line}: {:?}", commands(line));
        }
    }

    #[test]
    fn git_config_writes_are_read_by_form_and_reads_are_not_writes() {
        use Lasting::Written;
        assert_eq!(
            keys("git config core.pager x"),
            [("core.pager".into(), Written)]
        );
        assert_eq!(
            keys("git config --global core.editor 'vim -f'"),
            [("core.editor".into(), Written)]
        );
        assert_eq!(
            keys("git config set core.sshCommand x"),
            [("core.sshCommand".into(), Written)]
        );
        assert_eq!(
            keys("git config --add alias.st '!x'"),
            [("alias.st".into(), Written)]
        );
        assert_eq!(
            keys("git config --replace-all diff.external x"),
            [("diff.external".into(), Written)]
        );
        assert_eq!(
            keys("git config -f .git/config core.pager x"),
            [("core.pager".into(), Written)]
        );
        assert_eq!(
            keys("git config --file=/tmp/c core.fsmonitor x"),
            [("core.fsmonitor".into(), Written)]
        );
        assert_eq!(
            keys("git config --type bool core.filemode false"),
            [("core.filemode".into(), Written)]
        );
        assert_eq!(
            keys("git config --rename-section foo core"),
            [("core.*".into(), Written)]
        );
        assert_eq!(
            keys("git config rename-section foo core"),
            [("core.*".into(), Written)]
        );
        assert_eq!(keys("git config -e"), [("*".into(), Written)]);
        assert_eq!(keys("git config --global --edit"), [("*".into(), Written)]);
        assert_eq!(keys("git config edit"), [("*".into(), Written)]);
        for read in [
            "git config user.name",
            "git config --get core.pager",
            "git config --get-regexp alias",
            "git config --list",
            "git config -l --show-origin",
            "git config get core.pager",
            "git config list",
            "git config --unset core.pager",
            "git config unset core.pager",
            "git config --remove-section alias",
            "git config --global --get user.email",
        ] {
            assert!(keys(read).is_empty(), "{read}: {:?}", keys(read));
        }
    }

    #[test]
    fn keys_set_for_one_command_come_from_every_spelling() {
        use Lasting::ForCommand;
        assert_eq!(
            keys("git -c core.hooksPath=/tmp/h commit -m x"),
            [("core.hooksPath".into(), ForCommand)]
        );
        assert_eq!(
            keys("git -c core.bare commit"),
            [("core.bare".into(), ForCommand)]
        );
        assert_eq!(
            keys("GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=/tmp/h git commit"),
            [("core.hooksPath".into(), ForCommand)]
        );
        assert_eq!(
            keys("export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=/tmp/h"),
            [("core.hooksPath".into(), ForCommand)]
        );
        assert_eq!(
            keys("GIT_CONFIG_PARAMETERS=\"'core.hooksPath'='/tmp/h' 'user.name=x'\" git commit"),
            [
                ("core.hooksPath".into(), ForCommand),
                ("user.name".into(), ForCommand)
            ]
        );
        let unknown = key_sets("git --config-env=core.editor=FROM_ELSEWHERE commit");
        assert!(unknown_program(&unknown[0]), "{unknown:?}");
    }

    #[test]
    fn the_floor_keys_are_the_four_v0_26_3_refuses_and_never_read_as_programs() {
        for k in [
            "core.hooksPath",
            "core.fsmonitor",
            "include.path",
            "includeIf.gitdir:~/w/.path",
        ] {
            assert!(floor_key(k), "{k}");
            assert!(!names_a_program(k), "{k}");
        }
        assert!(commands("git -c core.fsmonitor='kubectl delete pod web-1' status").is_empty());
    }

    /// 0.29.1: the keys that shorten git's reflog or turn it off,
    /// refused whatever a policy's `git_keys` lists; the values that keep it
    /// as it is or lengthen it are not. And since Dec 22, 2026, the key
    /// that shortens how long git keeps what no ref or reflog holds, which
    /// 0.29.1 left to the list.
    #[test]
    fn a_key_that_takes_the_reflog_away_is_a_recovery_key() {
        for (k, v) in [
            ("gc.reflogExpire", Some("now")),
            ("gc.reflogExpire", Some("0")),
            ("gc.reflogExpireUnreachable", Some("1.hour.ago")),
            ("GC.REFLOGEXPIRE", Some("now")),
            ("gc.refs/stash.reflogExpire", Some("now")),
            ("gc.reflogExpire", None),
            ("core.logAllRefUpdates", Some("false")),
            ("core.logAllRefUpdates", Some("")),
            ("core.logAllRefUpdates", None),
            ("gc.pruneExpire", Some("now")),
            ("gc.pruneExpire", Some("all")),
            ("GC.PRUNEEXPIRE", Some("1.hour.ago")),
            ("gc.pruneExpire", None),
            ("gc.*", None),
        ] {
            assert!(recovery_key(k, v).is_some(), "{k} {v:?}");
        }
        for (k, v) in [
            ("gc.reflogExpire", Some("never")),
            ("gc.reflogExpireUnreachable", Some("false")),
            ("core.logAllRefUpdates", Some("true")),
            ("core.logAllRefUpdates", Some("always")),
            ("gc.pruneExpire", Some("never")),
            ("gc.pruneExpire", Some("false")),
            ("gc.worktreePruneExpire", Some("now")),
            ("gc.auto", Some("0")),
            ("user.name", Some("x")),
        ] {
            assert!(recovery_key(k, v).is_none(), "{k} {v:?}");
        }
        let sets = key_sets("git -c gc.reflogExpire=now gc --prune=now");
        assert_eq!(sets[0].value.as_deref(), Some("now"));
        assert!(recovery_key(&sets[0].key, sets[0].value.as_deref()).is_some());
        let sets = key_sets("git -c gc.pruneExpire=now gc");
        assert!(recovery_key(&sets[0].key, sets[0].value.as_deref())
            .is_some_and(|what| what.contains("no ref or reflog holds")));
    }

    /// What deletes now the objects no ref or reflog holds is read as the
    /// `git gc --prune=now` it amounts to, in the spellings git reads; what
    /// keeps them, or only says what it would delete, is read as nothing.
    #[test]
    fn a_prune_of_what_no_ref_holds_is_read_as_one_in_every_spelling() {
        for line in [
            "git gc --prune=now",
            "git gc --prune=all",
            "git gc --prune=1.hour.ago",
            "git gc --aggressive --prune=now",
            "git gc --pru=now",
            "git gc --no-prune --prune=now",
            "git -C ../other gc --prune=now",
            "git -c core.x=1 gc --prune=yesterday",
            "git prune",
            "git prune --expire=now",
            "git prune --expire now",
            "git prune --exp=2.days.ago",
            "git prune -v",
            "git prune --dry-run --no-dry-run",
            "git repack -a -d",
            "git repack -ad",
            "git repack -adf --depth=50 --window=250",
            "git repack -d -a",
            "git repack -fda",
            "git repack -a -d --no-keep-unreachable",
            "git repack -a -d --cruft --cruft-expiration=now",
            "git repack --cruft -d --cruft-expiration=now",
            "git repack -A -d --unpack-unreachable=now",
            "git repack -Ad --unpack-unreachable now",
            "sudo git repack -a -d",
        ] {
            assert_eq!(
                prune_views(line),
                vec!["git gc --prune=now".to_string()],
                "{line}"
            );
        }
        for line in [
            "git gc",
            "git gc --auto",
            "git gc --aggressive",
            "git gc --prune",
            "git gc --prune=never",
            "git gc --prune=now --no-prune",
            "git gc --cruft",
            "git prune -n",
            "git prune --dry-run",
            "git prune -nv",
            "git prune --expire=never",
            "git prune-packed",
            "git repack -d",
            "git repack -a",
            "git repack -A -d",
            "git repack -a -d -k",
            "git repack -adk",
            "git repack -a -d --keep-unreachable",
            "git repack -a -d --keep-u",
            "git repack --cruft -d -a",
            "git repack --cruft -d",
            "git repack --cruft -d --cruft-expiration=never",
            "git repack -a -d --cruft --cruft-expiration=never",
            "git repack -A -d --unpack-unreachable=never",
            "git repack -g2 -d",
            "git maintenance run --task=gc",
            "git fetch --prune",
            "git remote prune origin",
            "git worktree prune",
            "git log -- prune",
            "echo git prune",
        ] {
            assert!(prune_views(line).is_empty(), "{line}");
        }
    }

    #[test]
    fn places_are_where_a_line_points_git_for_config_programs_or_templates() {
        let kinds = |l: &str| places(l).into_iter().map(|p| p.kind).collect::<Vec<_>>();
        assert_eq!(
            kinds("GIT_CONFIG_GLOBAL=/tmp/x.cfg git status"),
            [PlaceKind::ConfigFile]
        );
        assert_eq!(
            kinds("GIT_CONFIG_SYSTEM=/tmp/x.cfg git status"),
            [PlaceKind::ConfigFile]
        );
        assert_eq!(
            kinds("XDG_CONFIG_HOME=/tmp/x git diff"),
            [PlaceKind::ConfigFile]
        );
        assert_eq!(
            kinds("GIT_EXEC_PATH=/tmp/x git status"),
            [PlaceKind::ExecPath]
        );
        assert_eq!(
            kinds("git --exec-path=/tmp/x status"),
            [PlaceKind::ExecPath]
        );
        assert_eq!(
            kinds("GIT_TEMPLATE_DIR=/tmp/t git init n"),
            [PlaceKind::Templates]
        );
        assert_eq!(
            kinds("git init --template=/tmp/t n"),
            [PlaceKind::Templates]
        );
        assert_eq!(
            kinds("git clone --template /tmp/t https://x/y.git"),
            [PlaceKind::Templates]
        );
        assert_eq!(
            kinds("GIT_ALLOW_PROTOCOL=file:ext git fetch x"),
            [PlaceKind::Protocols]
        );
        for none in [
            "GIT_CONFIG_GLOBAL=/dev/null git status",
            "GIT_CONFIG_NOSYSTEM=1 git status",
            "git --exec-path",
            "GIT_ALLOW_PROTOCOL=https:ssh git fetch",
            "XDG_CONFIG_HOME=/tmp/x nvim",
            "git init n",
        ] {
            assert!(places(none).is_empty(), "{none}");
        }
    }

    #[test]
    fn an_entry_with_a_value_lists_that_value_alone() {
        let list = vec!["core.pager=cat".to_string(), "user.*".to_string()];
        assert!(listed("core.pager", Some("cat"), &list));
        assert!(listed("CORE.PAGER", Some("cat"), &list));
        assert!(!listed("core.pager", Some("less"), &list));
        assert!(!listed("core.pager", None, &list));
        assert!(listed("user.name", Some("x"), &list));
        assert!(listed("user.name", None, &list));
    }

    #[test]
    fn a_config_file_is_read_for_the_keys_it_sets() {
        let tmp = crate::testutil::TempTree::new("gitread-config");
        let f = tmp.path().join("config");
        std::fs::write(
            &f,
            "[core]\n\tbare = true\n\tFSMonitor = /tmp/x # a comment\n[remote \"origin\"]\n\
             \turl = /tmp/p\n\tuploadpack = sh -c \\\n\t  x\n; note\n[include]\n\tpath = /tmp/y\n\
             [includeIf \"gitdir:/w/\"]\n\tpath = /tmp/z\n[alias] st = !x\n",
        )
        .unwrap();
        let keys: Vec<String> = config_file_keys(&f).into_iter().map(|(k, _)| k).collect();
        assert_eq!(
            keys,
            [
                "core.bare",
                "core.fsmonitor",
                "remote.origin.url",
                "remote.origin.uploadpack",
                "include.path",
                "includeif.gitdir:/w/.path",
                "alias.st"
            ]
        );
        assert!(config_file_keys(&tmp.path().join("none")).is_empty());
    }

    /// A directory laid out as a bare repository under `root`.
    fn bare_at(root: &Path, name: &str) -> PathBuf {
        let dir = root.join(name);
        std::fs::create_dir_all(dir.join("objects")).unwrap();
        std::fs::create_dir_all(dir.join("refs")).unwrap();
        std::fs::write(dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        dir
    }

    fn outside_at(r: Option<Repository>) -> Option<PathBuf> {
        match r {
            Some(Repository::Outside(d, _)) => Some(d),
            _ => None,
        }
    }

    #[test]
    fn a_repository_outside_every_git_directory_is_found_where_git_would_find_it() {
        let tmp = crate::testutil::TempTree::new("gitread-bare");
        let root = tmp.path().to_path_buf();
        let bare = bare_at(&root, "b.git");
        let work = tmp.dir("w");
        tmp.dir("w/.git");
        let at = |seg: &str, cwd: &Path| outside_at(repository(seg, Some(cwd)));
        assert_eq!(at("git -C b.git fetch origin", &root), Some(bare.clone()));
        assert_eq!(at("git fetch origin", &bare), Some(bare.clone()));
        assert_eq!(
            at("git status", &bare.join("refs")),
            Some(bare.clone()),
            "upward"
        );
        assert_eq!(at("GIT_DIR=b.git git log", &root), Some(bare.clone()));
        assert_eq!(at("git --git-dir=b.git log", &root), Some(bare.clone()));
        assert_eq!(at("git --git-dir b.git log", &root), Some(bare.clone()));
        assert_eq!(
            at("export GIT_DIR=b.git", &root),
            Some(bare.clone()),
            "for the git after it"
        );
        assert_eq!(
            repository("git -C w status", Some(&root)),
            None,
            "a checkout"
        );
        assert_eq!(repository("git status", Some(&work)), None);
        assert_eq!(repository("git status", Some(&work.join(".git"))), None);
        assert_eq!(repository("ls b.git", Some(&root)), None, "not git");
        assert_eq!(
            repository("git init --bare b.git", Some(&root)),
            None,
            "makes one"
        );
        assert_eq!(
            repository("git clone x b.git", Some(&root)),
            None,
            "makes one"
        );
        // A `.git` file pointing out of every `.git` directory, and one
        // pointing into one (a worktree, a submodule).
        let linked = tmp.dir("l");
        std::fs::write(linked.join(".git"), format!("gitdir: {}\n", bare.display())).unwrap();
        assert_eq!(at("git status", &linked), Some(bare.clone()));
        let wt = tmp.dir("wt");
        std::fs::write(wt.join(".git"), "gitdir: ../w/.git/worktrees/wt\n").unwrap();
        assert_eq!(repository("git status", Some(&wt)), None);
        // `commondir` and `GIT_COMMON_DIR` name another config git reads.
        let common = bare_at(&root, "c.git");
        std::fs::write(bare.join("commondir"), "../c.git\n").unwrap();
        match repository("git log", Some(&bare)) {
            Some(Repository::Outside(_, files)) => {
                assert!(files.contains(&common.join("config")), "{files:?}")
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            at("GIT_COMMON_DIR=c.git git -C w log", &root),
            Some(common.clone()),
            "a checkout's common files moved out"
        );
    }

    #[test]
    fn where_the_repository_is_not_known_says_what_hides_it() {
        let root = Path::new("/tmp");
        let unknown = |seg: &str, cwd: Option<&Path>| match repository(seg, cwd) {
            Some(Repository::Unknown(w)) => w,
            other => panic!("{seg}: {other:?}"),
        };
        assert_eq!(unknown("git -C \"$WT\" status", Some(root)), "-C $WT");
        assert_eq!(
            unknown("git --git-dir=$(pwd)/x log", Some(root)),
            "--git-dir=$(pwd)/x"
        );
        assert_eq!(unknown("GIT_DIR=$X git log", Some(root)), "GIT_DIR=$X");
        assert_eq!(unknown("git status", None), "a `cd` the gate cannot follow");
        assert_eq!(
            unknown("git -C sub status", None),
            "a `cd` the gate cannot follow"
        );
        // `$HOME`, and an absolute directory, are known wherever the line is.
        assert_eq!(repository("git -C /tmp status", None), None);
        assert!(matches!(
            repository("git --git-dir=$HOME/.dotfiles status", None),
            Some(Repository::Outside(..))
        ));
        assert_eq!(repository("git --version", Some(root)), None);
    }

    #[test]
    fn a_config_key_runs_a_program_unless_its_value_runs_nothing() {
        assert!(
            config_runs("core.fsmonitor", Some("true")),
            "floor, whatever the value"
        );
        assert!(config_runs("includeIf.gitdir:/x/.path", Some("/tmp/c")));
        assert!(config_runs("remote.origin.uploadpack", Some("sh -c id")));
        assert!(config_runs("alias.st", Some("!id")));
        assert!(config_runs("protocol.ext.allow", Some("always")));
        assert!(config_runs("protocol.allow", Some("user")));
        assert!(!config_runs("protocol.allow", Some("never")));
        assert!(!config_runs("core.pager", Some("false")));
        assert!(!config_runs("submodule.x.update", Some("checkout")));
        assert!(config_runs("submodule.x.update", Some("!id")));
        assert!(!config_runs("core.bare", Some("true")));
        assert!(!config_runs("remote.origin.url", Some("/tmp/x")));
    }

    #[test]
    fn a_bare_repository_a_command_makes_is_found_where_it_lands() {
        let r = Path::new("/w");
        let made = |seg: &str| bare_made(seg, Some(r));
        assert_eq!(
            made("git init --bare /tmp/b"),
            Some(PathBuf::from("/tmp/b"))
        );
        assert_eq!(made("git init --bare"), Some(PathBuf::from("/w")));
        assert_eq!(
            made("git -C /tmp init --bare b -b main"),
            Some(PathBuf::from("/tmp/b"))
        );
        assert_eq!(
            made("git --git-dir=/tmp/g init"),
            Some(PathBuf::from("/tmp/g"))
        );
        assert_eq!(made("GIT_DIR=g git init"), Some(PathBuf::from("/w/g")));
        assert_eq!(
            made("git init --separate-git-dir /tmp/s x"),
            Some(PathBuf::from("/tmp/s"))
        );
        assert_eq!(
            made("git clone --bare https://h/o/r.git"),
            Some(PathBuf::from("/w/r.git"))
        );
        assert_eq!(
            made("git clone --mirror git@h:o/r"),
            Some(PathBuf::from("/w/r.git"))
        );
        assert_eq!(
            made("git clone --bare -b x u /tmp/m"),
            Some(PathBuf::from("/tmp/m"))
        );
        assert_eq!(made("git clone https://h/o/r.git"), None, "a checkout");
        assert_eq!(made("git init x"), None, "a checkout");
        assert_eq!(made("git status"), None);
    }

    #[test]
    fn config_views_put_a_key_set_for_one_command_in_git_config_form() {
        assert_eq!(
            config_views("git -c core.hooksPath=/tmp/h commit -m x"),
            ["git config core.hookspath /tmp/h"]
        );
        assert_eq!(
            config_views("GIT_CONFIG_GLOBAL=/tmp/x.cfg git status"),
            ["git config include.path /tmp/x.cfg"]
        );
        assert!(config_views("git config core.hooksPath x").is_empty());
        assert!(config_views("git status").is_empty());
    }
    /// A git command pointed at another repository, index, object store or
    /// working tree is told from one git runs where it finds itself, and
    /// what the line says of its tree is kept in the order git takes it.
    #[test]
    fn a_git_command_pointed_elsewhere_is_told_from_one_that_runs_where_it_is() {
        let p = |line: &str| pointed(line, &[]);
        for line in [
            "git --git-dir=/tmp/o/.git checkout -f HEAD -- .",
            "git --work-tree=. checkout -f HEAD",
            "git --git-dir /tmp/o --work-tree . reset --hard",
            "GIT_DIR=/tmp/o git checkout -- .",
            "GIT_WORK_TREE=. git reset --hard",
            "GIT_INDEX_FILE=/tmp/idx git checkout -- .",
            "env GIT_COMMON_DIR=/tmp/c git checkout main",
            "GIT_OBJECT_DIRECTORY=/tmp/x git read-tree -u HEAD",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES=/tmp/x git checkout -f abc -- .",
            "git -c core.worktree=/tmp/w checkout -f HEAD -- .",
            "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.worktree GIT_CONFIG_VALUE_0=/tmp/w git checkout",
        ] {
            assert!(p(line).is_some(), "{line}");
        }
        for line in [
            "git checkout -f HEAD -- .",
            "git -C sub checkout -- .",
            "git -c core.autocrlf=false checkout -- .",
            "GIT_EDITOR=true git commit",
            "echo GIT_DIR=x",
            "GIT_DIR=x make",
            "git --namespace=x checkout main",
            "GIT_NAMESPACE=x git checkout -f main -- .",
        ] {
            assert_eq!(p(line), None, "{line}");
        }
        let got =
            p("GIT_WORK_TREE=/a git --work-tree=/b -c core.worktree=/c checkout -- x").unwrap();
        assert_eq!(got.work_tree.as_deref(), Some("/b"));
        assert_eq!(got.words, ["checkout", "--", "x"]);
        let got = p("GIT_WORK_TREE=/a git -c core.worktree=/c checkout").unwrap();
        assert_eq!(got.work_tree.as_deref(), Some("/a"));
        let got = p("git -c core.worktree=/c --git-dir=/d checkout").unwrap();
        assert_eq!(
            (got.work_tree.as_deref(), got.git_dir.as_deref()),
            (Some("/c"), Some("/d"))
        );
        // What a segment assigns for the rest of its line.
        let pair = |n: &str, v: &str| (n.to_string(), v.to_string());
        assert_eq!(
            carried("export GIT_DIR=/tmp/o GIT_WORK_TREE=. X=1"),
            vec![pair("GIT_DIR", "/tmp/o"), pair("GIT_WORK_TREE", ".")]
        );
        assert_eq!(
            carried("GIT_INDEX_FILE=/tmp/i"),
            vec![pair("GIT_INDEX_FILE", "/tmp/i")]
        );
        assert!(carried("GIT_DIR=/tmp/o git status").is_empty());
        assert!(carried("X=1").is_empty());
        let env = carried("export GIT_DIR=/tmp/o");
        assert!(pointed("git reset --hard", &env).is_some());
        assert_eq!(pointed("git reset --hard", &[]), None);
    }

    /// The working tree a repository's own config names is read relative to
    /// the repository, as git reads it.
    #[test]
    fn a_repositorys_configured_working_tree_is_read_from_its_config() {
        let tmp = crate::testutil::TempTree::new("gitread-worktree");
        tmp.file(
            "b.git/config",
            "[core]\n\tbare = false\n\tworkTree = ../w\n",
        );
        tmp.file("c.git/config", "[core]\n\tbare = true\n");
        let w = crate::delete::resolve_path_in("../w", &tmp.path().join("b.git"));
        assert_eq!(configured_worktree(&tmp.path().join("b.git")), Some(w));
        assert_eq!(configured_worktree(&tmp.path().join("c.git")), None);
        assert_eq!(configured_worktree(&tmp.path().join("none.git")), None);
    }
    /// An alias is read as git runs it: its words in place of its name, an
    /// alias of an alias followed, and a shell command run from the top of
    /// the working tree with the line's arguments after the alias's own.
    #[test]
    fn a_git_alias_is_read_as_git_runs_it() {
        // Git runs here, so the test holds the environment lock.
        let env = crate::testutil::TestEnv::new("gitread-alias");
        let dir = env.root().join("repo");
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(&dir)
                .args(args)
                .output()
                .expect("git must be available");
            assert!(out.status.success(), "git {args:?}");
        };
        git(&["init", "-q"]);
        for (name, value) in [
            ("co", "checkout"),
            ("lg", "log --oneline"),
            ("x", "y --foo"),
            ("y", "!echo"),
            ("status", "!rm -rf /"),
        ] {
            git(&["config", &format!("alias.{name}"), value]);
        }
        let run = |line: &str, at: &Path| alias_run(line, at).map(|r| (r.name, r.line, r.dir));
        assert_eq!(
            run("git co old", &dir),
            Some(("co".into(), "git checkout old".into(), dir.clone()))
        );
        assert_eq!(
            run("git -C .. co 'a b'", &dir.join("sub")),
            Some(("co".into(), "git -C .. checkout 'a b'".into(), dir.clone()))
        );
        assert_eq!(
            run("git lg -3", &dir).map(|r| r.1),
            Some("git log --oneline -3".into())
        );
        let (name, line, at) = run("git x a", &dir.join("sub")).expect("x is an alias");
        assert_eq!((name.as_str(), line.as_str()), ("x", "echo --foo a"));
        assert!(
            crate::delete::is_inside(&at, &dir) && crate::delete::is_inside(&dir, &at),
            "a shell alias runs at the top: {}",
            at.display()
        );
        for line in ["git status", "git nope", "echo co", "GIT_DIR=x git co old"] {
            assert_eq!(run(line, &dir), None, "{line}");
        }
    }
}
