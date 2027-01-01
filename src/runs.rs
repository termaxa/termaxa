//! What a part of a line runs that is written somewhere else.
//!
//! `npm run lint` runs the line `package.json` has under that name, `npx tsc`
//! the `tsc` in the project's `node_modules`, `bash scripts/check.sh` the
//! lines of that file and `. ./.env` the lines of that one. No rule names
//! any of these, so the policy's default asked about each, where a rule lets
//! `eslint .` and `tsc` through, which are all they run.
//!
//! Here is only what is run, and where. `Policy::judge` puts it to the rules
//! as it would the same line typed. Where nothing in it is asked about, the
//! command that runs it is not either, and where the floor refuses it, so is
//! the command.
//!
//! What is read is what is there when the gate looks: the file on the disk,
//! and what the line itself writes into it first where the line holds the
//! whole of that (`cat > x.sh <<'EOF'`). A file the line changes in another
//! way first is not read, and nothing is known of what it runs.

use crate::delete::Tok;
use crate::resolve::{EvalContext, TargetRole};
use crate::shell::{Segment, Stdin};
use std::path::{Path, PathBuf};

/// The most of a file that is read as the lines a shell runs. A longer one
/// is a program of its own, and would keep the command waiting.
const LONGEST: u64 = 16 * 1024;

/// A line a command runs, and where it runs.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Run {
    pub line: String,
    pub dir: PathBuf,
    /// Whether the lines are a file's (`bash x.sh`, `. ./x.sh`), which a
    /// shell reads with its comments.
    pub in_a_file: bool,
}

/// A part of a line, with where it runs and what the line did before it.
pub struct At<'a> {
    pub seg: &'a Segment,
    /// Where this part runs.
    pub ctx: &'a EvalContext,
    pub before: &'a [Segment],
    /// Where the line starts.
    pub start: &'a EvalContext,
}

/// The lines this part of a line runs that are written elsewhere: all of
/// them, or `None` when it runs none, or when one cannot be read.
pub fn lines(at: &At) -> Option<Vec<Run>> {
    let seg = at.seg;
    if seg.unread || seg.elsewhere || seg.body_line || seg.handed || seg.uncomputed.is_some() {
        return None;
    }
    if !at.ctx.cwd_known || loads_first(at) {
        return None;
    }
    let words = crate::delete::tokenize_detailed(seg.command().trim());
    let (head, i) = crate::harmless::past_runners(&words)?;
    let named = words[i].text.as_str();
    let args = &words[i + 1..];
    if head == "." || head == "source" {
        return sourced(at, args);
    }
    if named.contains('/') {
        return by_its_first_line(at, &words[i], args);
    }
    match head.as_str() {
        "npm" | "pnpm" | "yarn" | "bun" => package(at, &head, args),
        "npx" | "bunx" => installed(at, args).map(|r| vec![r]),
        "bash" | "sh" | "dash" | "zsh" | "ksh" => shell_file(at, args),
        _ => None,
    }
}

// ---- a package's scripts and programs ----

/// The commands of pnpm and yarn themselves: any other word is the name of a
/// script, or of a program in `node_modules`.
const THEIR_OWN: [&str; 64] = [
    "access",
    "add",
    "approve-builds",
    "audit",
    "autoclean",
    "bin",
    "c",
    "cache",
    "check",
    "ci",
    "config",
    "constraints",
    "create",
    "dedupe",
    "deploy",
    "dlx",
    "doctor",
    "env",
    "fetch",
    "generate-lock-entry",
    "global",
    "help",
    "i",
    "import",
    "info",
    "init",
    "install",
    "install-test",
    "it",
    "licenses",
    "link",
    "list",
    "ln",
    "login",
    "logout",
    "ls",
    "node",
    "npm",
    "outdated",
    "owner",
    "pack",
    "patch",
    "patch-commit",
    "plugin",
    "policies",
    "prune",
    "publish",
    "rb",
    "rebuild",
    "remove",
    "rm",
    "root",
    "search",
    "self-update",
    "server",
    "set",
    "setup",
    "store",
    "tag",
    "team",
    "un",
    "uninstall",
    "unlink",
    "unplug",
];
/// And the rest of them, which are about versions and workspaces.
const THEIR_OWN_TOO: [&str; 12] = [
    "up",
    "update",
    "upgrade",
    "upgrade-interactive",
    "version",
    "versions",
    "why",
    "workspace",
    "workspaces",
    "stage",
    "multi",
    "m",
];

/// `npm run NAME`, `npm test`, `pnpm NAME`, `yarn NAME`, `bun run NAME`, and
/// `npm exec` with its kin.
fn package(at: &At, tool: &str, args: &[Tok]) -> Option<Vec<Run>> {
    let mut dir = at.ctx.cwd.clone();
    let mut rest = options(args, &mut dir)?;
    let (first, after) = rest.split_first()?;
    let word = first.text.as_str();
    let runs = match (tool, word) {
        ("npm", "run" | "run-script" | "rum" | "urn")
        | ("pnpm", "run" | "run-script")
        | ("yarn" | "bun", "run") => {
            rest = options(after, &mut dir)?;
            None
        }
        ("npm", "test" | "tst" | "t") | ("pnpm", "test" | "t") | ("yarn", "test") => Some("test"),
        ("npm" | "pnpm" | "yarn", "start" | "stop" | "restart") => Some(word),
        ("npm", "exec" | "x") | ("pnpm" | "yarn", "exec") => {
            let mut there = at.ctx.clone();
            there.cwd = dir;
            let there = At { ctx: &there, ..*at };
            return installed(&there, after).map(|r| vec![r]);
        }
        ("pnpm" | "yarn", w) if !THEIR_OWN.contains(&w) && !THEIR_OWN_TOO.contains(&w) => {
            Some(word)
        }
        _ => return None,
    };
    let (name, extra) = match runs {
        Some(name) => (name.to_string(), after),
        None => {
            let (name, extra) = rest.split_first()?;
            (name.text.clone(), extra)
        }
    };
    if name.contains(['$', '`', '*', '?', '/']) || name.starts_with('-') {
        return None;
    }
    let given = handed_on(tool, extra)?;
    let (home, scripts) = scripts_of(at, &dir)?;
    let Some(line) = scripts.get(&name).and_then(|l| l.as_str()) else {
        // `yarn tsc`, `pnpm tsc`: no script of that name, a program.
        let bare = matches!(tool, "pnpm" | "yarn") && runs == Some(word);
        return (bare && has_program(&dir, &name)).then(|| {
            vec![Run {
                line: format!("{name}{given}"),
                dir,
                in_a_file: false,
            }]
        });
    };
    // npm runs `prebuild` and `postbuild` around `build`.
    let around = |when: &str| {
        scripts
            .get(&format!("{when}{name}"))
            .and_then(|l| l.as_str())
    };
    let run = |line: String| Run {
        line,
        dir: home.clone(),
        in_a_file: false,
    };
    Some(
        around("pre")
            .map(|l| run(l.to_string()))
            .into_iter()
            .chain([run(format!("{line}{given}"))])
            .chain(around("post").map(|l| run(l.to_string())))
            .collect(),
    )
}

/// Past the options a package tool takes in front of a word, with `dir`
/// moved to where one says. `None` for one that picks other packages
/// (`-w`, `--filter`), and for one that is not known.
fn options<'a>(args: &'a [Tok], dir: &mut PathBuf) -> Option<&'a [Tok]> {
    let mut i = 0;
    while let Some(t) = args.get(i) {
        let a = t.text.as_str();
        if !a.starts_with('-') || a == "--" {
            break;
        }
        let place = |v: &str| (!v.contains(['$', '`', '*'])).then(|| v.to_string());
        match a {
            "-s"
            | "--silent"
            | "-q"
            | "--quiet"
            | "--if-present"
            | "--no-color"
            | "--color"
            | "--no-audit"
            | "--no-fund"
            | "--no-update-notifier"
            | "--no-bail"
            | "--bail"
            | "--loglevel=silent"
            | "--loglevel=error"
            | "--loglevel=warn" => {}
            "--prefix" | "-C" | "--dir" | "--cwd" => {
                i += 1;
                let to = place(&args.get(i)?.text)?;
                *dir = crate::delete::resolve_path_in(&to, dir);
            }
            _ => {
                let to = ["--prefix=", "--dir=", "--cwd="]
                    .iter()
                    .find_map(|o| a.strip_prefix(o))?;
                *dir = crate::delete::resolve_path_in(&place(to)?, dir);
            }
        }
        i += 1;
    }
    Some(&args[i..])
}

/// The words a script is handed, as they stand behind its line. npm keeps
/// the options in front of a `--` to itself.
fn handed_on(tool: &str, words: &[Tok]) -> Option<String> {
    let mut out = String::new();
    let mut all = tool != "npm";
    for (i, t) in words.iter().enumerate() {
        if t.text == "--" && (!all || i == 0) {
            all = true;
            continue;
        }
        if !all && t.text.starts_with('-') {
            if matches!(t.text.as_str(), "-s" | "--silent" | "--if-present") {
                continue;
            }
            return None;
        }
        out.push(' ');
        out.push_str(&quoted(t));
    }
    Some(out)
}

/// A word as a shell reads it back: what the shell would still expand in it
/// stays to be expanded.
fn quoted(t: &Tok) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "/._-+@:,=%^".contains(c);
    if !t.text.is_empty() && t.text.chars().all(plain) {
        return t.text.clone();
    }
    if t.single_quoted || !t.text.contains(['$', '`', '*', '?', '[', '{']) {
        return format!("'{}'", t.text.replace('\'', r"'\''"));
    }
    if t.has_glob() && t.text.chars().all(|c| plain(c) || "*?[]{}".contains(c)) {
        return t.text.clone();
    }
    format!("\"{}\"", t.text.replace('\\', r"\\").replace('"', "\\\""))
}

/// The scripts of the package `dir` is in, and where that is. Every text the
/// file can have must name the same ones, so one the line rewrites first is
/// read as it will be.
fn scripts_of(
    at: &At,
    dir: &Path,
) -> Option<(PathBuf, serde_json::Map<String, serde_json::Value>)> {
    let home = dir
        .ancestors()
        .find(|d| d.join("package.json").is_file())?
        .to_path_buf();
    let mut texts = texts_of(&home.join("package.json"), at, 1024 * 1024)?;
    let text = texts.pop().filter(|_| texts.is_empty())?;
    let json: serde_json::Value = serde_json::from_str(&text).ok()?;
    let scripts = json.get("scripts")?.as_object()?.clone();
    Some((home, scripts))
}

/// `npx NAME …` where the project has the program: the line `NAME …`, with
/// the project's own `NAME`. One it does not have is fetched first, and is
/// whatever the registry sends.
fn installed(at: &At, args: &[Tok]) -> Option<Run> {
    let mut i = 0;
    while let Some(t) = args.get(i).filter(|t| t.text.starts_with('-')) {
        match t.text.as_str() {
            "--no-install" | "--no" | "--yes" | "-y" | "--offline" | "--prefer-offline"
            | "--silent" | "-s" | "--quiet" | "-q" | "--bun" => {}
            "--" => {
                i += 1;
                break;
            }
            _ => return None,
        }
        i += 1;
    }
    let (name, rest) = args.get(i..)?.split_first()?;
    let known = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
    let dir = &at.ctx.cwd;
    if !name.text.chars().all(known) || !has_program(dir, &name.text) {
        return None;
    }
    let mut line = name.text.clone();
    for t in rest {
        line.push(' ');
        line.push_str(&quoted(t));
    }
    Some(Run {
        line,
        dir: dir.clone(),
        in_a_file: false,
    })
}

/// Whether a `node_modules` here or above has a program of this name.
fn has_program(dir: &Path, name: &str) -> bool {
    dir.ancestors().any(|d| {
        let bin = d.join("node_modules").join(".bin");
        bin.join(name).exists() || cfg!(windows) && bin.join(format!("{name}.cmd")).exists()
    })
}

// ---- a file of a shell's lines ----

/// `./check.sh`, a file that is run by its path: what its first line names
/// reads it (`#!/usr/bin/env bash`), and the shell itself where it names
/// nothing.
fn by_its_first_line(at: &At, file: &Tok, args: &[Tok]) -> Option<Vec<Run>> {
    /// The most of a program that is read for its first line.
    const PROGRAM: u64 = 1024 * 1024;
    let texts = texts_of(&place(at, file)?, at, PROGRAM)?;
    let mut called: Vec<Vec<&str>> = texts
        .iter()
        .map(|text| {
            let Some(first) = text
                .strip_prefix("#!")
                .map(|t| t.lines().next().unwrap_or(""))
            else {
                return Some(vec!["sh"]);
            };
            let words: Vec<&str> = first.split_whitespace().collect();
            match words.as_slice() {
                [env, "-S", rest @ ..] | [env, rest @ ..] if env.ends_with("/env") => {
                    Some(rest.to_vec())
                }
                [program, rest @ ..] => {
                    let (folder, name) = program.rsplit_once('/')?;
                    let systems = ["/bin", "/usr/bin", "/usr/local/bin", "/opt/homebrew/bin"];
                    let of_the_system = systems.contains(&folder);
                    of_the_system.then(|| [&[name], rest].concat())
                }
                [] => None,
            }
        })
        .collect::<Option<_>>()?;
    called.dedup();
    let [called] = called.as_slice() else {
        return None;
    };
    let (program, options) = called.split_first()?;
    let plain = |w: &&str| {
        w.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.=".contains(c))
    };
    if program.starts_with('-') || !called.iter().all(plain) {
        return None;
    }
    if matches!(*program, "bash" | "sh" | "dash" | "zsh" | "ksh") {
        return options
            .is_empty()
            .then(|| file_run(at, file, args))
            .flatten();
    }
    let words = std::iter::once(file).chain(args).map(quoted);
    Some(vec![Run {
        line: called
            .iter()
            .map(|w| w.to_string())
            .chain(words)
            .collect::<Vec<_>>()
            .join(" "),
        dir: at.ctx.cwd.clone(),
        in_a_file: false,
    }])
}

/// `bash [-eu] FILE ARGS`.
fn shell_file(at: &At, args: &[Tok]) -> Option<Vec<Run>> {
    let mut i = 0;
    while let Some(t) = args.get(i).filter(|t| t.text.starts_with(['-', '+'])) {
        let a = t.text.as_str();
        match a {
            "--norc" | "--noprofile" | "--posix" | "--login" => {}
            "--" => {
                i += 1;
                break;
            }
            "-o" | "+o" => i += 1,
            _ if a.starts_with("--") || a.len() < 2 => return None,
            _ if !a[1..].chars().all(|c| "euxvflEp".contains(c)) => return None,
            _ => {}
        }
        i += 1;
    }
    let (file, rest) = args.get(i..)?.split_first()?;
    file_run(at, file, rest)
}

/// The lines of `file`, run with the words `rest`.
pub fn file_run(at: &At, file: &Tok, rest: &[Tok]) -> Option<Vec<Run>> {
    let path = place(at, file)?;
    let given = match rest {
        [] => String::new(),
        words => {
            let words: Vec<String> = words.iter().map(quoted).collect();
            format!("set -- {}\n", words.join(" "))
        }
    };
    let texts = texts_of(&path, at, LONGEST)?;
    Some(
        texts
            .into_iter()
            .map(|text| Run {
                line: format!("{given}{}", from_its_folder(&text, &file.text, &at.ctx.cwd)),
                dir: at.ctx.cwd.clone(),
                in_a_file: true,
            })
            .collect(),
    )
}

/// `. FILE`: its lines run in this shell. What it assigns is what the rest
/// of the line goes on with, so a file that gives a name the line has given
/// a value already is not read: what the line does with that name afterwards
/// was worked out from the line's own.
fn sourced(at: &At, args: &[Tok]) -> Option<Vec<Run>> {
    let [file] = args else {
        return None;
    };
    let path = place(at, file)?;
    let texts = texts_of(&path, at, LONGEST)?;
    let own = given_names(at.before);
    let sets = |text: &String| {
        let parts = crate::shell::split_segments_deep(text);
        given_names(&parts).iter().any(|n| own.contains(n))
    };
    if texts.iter().any(sets) {
        return None;
    }
    Some(
        texts
            .into_iter()
            .map(|line| Run {
                line,
                dir: at.ctx.cwd.clone(),
                in_a_file: true,
            })
            .collect(),
    )
}

/// Whether the line gives a variable first that decides which program a name
/// is, or what a program loads: after `PATH=/opt/x:$PATH`, `cp` is whatever
/// `/opt/x` has under that name.
pub fn loads_first(at: &At) -> bool {
    let own = |part: &Segment| {
        let names = crate::params::may_set(part.command());
        names
            .iter()
            .all(|n| n == "@" || crate::harmless::only_the_lines_own(n))
    };
    at.before.iter().enumerate().any(|(k, part)| {
        if part.body_line || part.elsewhere {
            return false;
        }
        if !own(part) {
            return true;
        }
        let words = crate::delete::tokenize_detailed(part.command().trim());
        let sources = words
            .first()
            .is_some_and(|w| w.text == "." || w.text == "source");
        if !sources || words.len() < 2 {
            return false;
        }
        let ctx = at.start.for_segment(part);
        let there = At {
            seg: part,
            ctx: &ctx,
            before: &at.before[..k],
            start: at.start,
        };
        let texts = place(&there, &words[1]).and_then(|path| texts_of(&path, &there, LONGEST));
        // An activation script puts its own programs first, which are in the
        // project with it.
        let activates = words[1].text.ends_with("/activate");
        texts.is_none_or(|texts| {
            texts.iter().any(|text| {
                let parts = crate::shell::split_segments_deep(text);
                !activates && !parts.iter().filter(|p| !p.body_line).all(own)
            })
        })
    })
}

/// The names these parts of a line give a value, whatever way they do it:
/// every word in front of a `=`, and what stands behind `for` and `read`.
pub fn given_names(parts: &[Segment]) -> std::collections::HashSet<String> {
    let mut out = std::collections::HashSet::new();
    let is_name = |s: &str| {
        !s.is_empty()
            && !s.starts_with(|c: char| c.is_ascii_digit())
            && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    for part in parts.iter().filter(|p| !p.body_line && !p.elsewhere) {
        let words = crate::delete::tokenize_public(part);
        for (i, w) in words.iter().enumerate() {
            if let Some((name, _)) = w.split_once('=') {
                let name = name.trim_start_matches(['(', '{']).trim_end_matches('+');
                let name = name.split('[').next().unwrap_or(name);
                if is_name(name) {
                    out.insert(name.to_string());
                }
            }
            if matches!(w.as_str(), "for" | "select") {
                out.extend(words.get(i + 1).filter(|n| is_name(n)).cloned());
            }
            if matches!(w.as_str(), "read" | "mapfile" | "readarray" | "getopts") {
                let names = words[i + 1..].iter().filter(|n| is_name(n));
                out.extend(names.cloned());
            }
        }
    }
    out
}

/// Where a word of the command names a file, when the word says it all.
pub fn place(at: &At, word: &Tok) -> Option<PathBuf> {
    let t = &word.text;
    if t.is_empty() || word.has_unexpanded_var() || t.contains(['`', '*', '?', '[', '{']) {
        return None;
    }
    let target = crate::resolve::target(t, TargetRole::Source, at.ctx);
    target.resolved
}

/// What a command does to the files a later one reads.
pub enum Brings {
    /// Nothing: it leaves what is in them.
    Nothing,
    /// It writes the ones its words name.
    WhatItNames,
    /// It puts files in place that the line does not hold: another branch's,
    /// an archive's.
    Files,
}

pub fn brings(part: &Segment) -> Brings {
    /// Git's commands that leave the files of the work tree as they are.
    const LEAVES: [&str; 24] = [
        "add",
        "blame",
        "branch",
        "commit",
        "config",
        "describe",
        "diff",
        "fetch",
        "for-each-ref",
        "grep",
        "init",
        "log",
        "ls-files",
        "ls-remote",
        "ls-tree",
        "notes",
        "push",
        "remote",
        "rev-list",
        "rev-parse",
        "show",
        "status",
        "tag",
        "worktree",
    ];
    let words = crate::delete::tokenize_words(part.command());
    let Some((head, at)) = crate::delete::resolve_head(&words) else {
        return Brings::WhatItNames;
    };
    match head.as_str() {
        "chmod" | "chown" | "chgrp" | "touch" => Brings::Nothing,
        "git" => {
            let g = crate::delete::git_without_global_options(&words[at..]);
            let g = g.unwrap_or_else(|| words[at..].to_vec());
            let named: Vec<&String> = g.iter().skip(2).filter(|w| !w.starts_with('-')).collect();
            let has = |o: &[&str]| g.iter().any(|w| o.contains(&w.as_str()));
            match g.get(1).map(String::as_str) {
                None => Brings::Nothing,
                Some(sub) if LEAVES.contains(&sub) => Brings::Nothing,
                // A new branch, from where the work tree is.
                Some("checkout") if has(&["-b", "-B"]) && named.len() == 1 => Brings::Nothing,
                Some("switch") if has(&["-c", "-C"]) && named.len() == 1 => Brings::Nothing,
                Some("stash") if has(&["list", "show", "drop"]) => Brings::Nothing,
                Some(_) => Brings::Files,
            }
        }
        "npm" | "pnpm" | "yarn" | "bun" => {
            // Its own commands may write `package.json`, which says what a
            // script is.
            const LEAVES: [&str; 16] = [
                "audit",
                "bin",
                "exec",
                "info",
                "list",
                "ll",
                "ls",
                "outdated",
                "root",
                "run",
                "run-script",
                "start",
                "t",
                "test",
                "view",
                "why",
            ];
            let sub = words[at + 1..].iter().find(|w| !w.starts_with('-'));
            let fixes = words.iter().any(|w| w == "fix");
            match sub {
                Some(sub) if LEAVES.contains(&sub.as_str()) && !fixes => Brings::Nothing,
                None => Brings::Nothing,
                Some(_) => Brings::Files,
            }
        }
        "tar" | "bsdtar" | "gtar" | "unzip" | "7z" | "7za" | "7zz" | "unrar" | "cpio" | "patch" => {
            Brings::Files
        }
        _ => Brings::WhatItNames,
    }
}

/// Whether a program this part runs speaks of the file at `path`, in its
/// text on the line or on the disk: `python3 -c "open('check.sh', 'w')…";
/// bash check.sh` may run what the program put there.
fn program_names(part: &Segment, path: &Path, start: &EvalContext) -> bool {
    const RUN: [&str; 14] = [
        "bash", "bun", "dash", "deno", "ksh", "node", "nodejs", "perl", "php", "ruby", "sh",
        "ts-node", "tsx", "zsh",
    ];
    let words = crate::delete::tokenize_words(part.command());
    let Some((head, at)) = crate::delete::resolve_head(&words) else {
        return false;
    };
    let by_path = words[at].contains('/');
    if !by_path && !RUN.contains(&head.as_str()) && !crate::covered::is_python(&head) {
        return false;
    }
    let Some(name) = path.file_name().map(|n| n.to_string_lossy().into_owned()) else {
        return false;
    };
    let told = match &part.stdin {
        Some(Stdin::Text(text)) => text.contains(&name),
        _ => false,
    };
    // Its own text, and not the operand that is this file.
    let given = words[at + 1..]
        .iter()
        .any(|w| w.contains(&name) && w.contains(['(', ' ', '\n']));
    if told || given {
        return true;
    }
    let ctx = start.for_segment(part);
    let mut files = words[at..].iter().filter(|w| !w.starts_with('-')).take(3);
    files.any(|w| {
        let file = crate::delete::resolve_path_in(w, &ctx.cwd);
        let small = std::fs::metadata(&file).is_ok_and(|m| m.is_file() && m.len() < 256 * 1024);
        let is_it = crate::delete::real_path(&file) == path;
        small && !is_it && std::fs::read_to_string(&file).is_ok_and(|text| text.contains(&name))
    })
}

/// Every text the file at `path` can have when this part of the line runs:
/// the one on the disk, and each one the line writes into it before. `None`
/// when the line changes it another way first, or when there is none that
/// can be read.
pub fn texts_of(path: &Path, at: &At, longest: u64) -> Option<Vec<String>> {
    let real = crate::delete::real_path(path);
    let mut written: Vec<String> = Vec::new();
    for part in at.before {
        if part.body_line || part.elsewhere || part.keyword {
            continue;
        }
        match brings(part) {
            Brings::Files => return None,
            Brings::Nothing => continue,
            Brings::WhatItNames => {}
        }
        if program_names(part, &real, at.start) {
            return None;
        }
        let there = crate::resolve::changed_by(part, at.start);
        for t in &there {
            let Some(place) = &t.resolved else {
                // It may be this file, unless what is known of it leads
                // somewhere else (`/tmp/copy/$f`).
                let known = t.as_written.split('$').next().unwrap_or("");
                let folder = known.rsplit_once('/').map(|(folder, _)| folder);
                let folder = folder.filter(|f| f.starts_with('/') && f.len() > 1)?;
                let folder = crate::delete::real_path(Path::new(folder));
                if real.starts_with(&folder) {
                    return None;
                }
                continue;
            };
            let place = crate::delete::real_path(place);
            if place != real && !real.starts_with(&place) {
                continue;
            }
            written.push(whole_text(part, &place, &real)?);
        }
    }
    match std::fs::metadata(path) {
        Ok(m) if !m.is_file() || m.len() > longest => return None,
        Ok(_) => written.push(std::fs::read_to_string(path).ok()?),
        Err(_) => {}
    }
    written.dedup();
    let short = |t: &String| t.len() as u64 <= longest;
    (!written.is_empty() && written.iter().all(short)).then_some(written)
}

/// The text `cat > FILE <<'EOF'` and `tee FILE <<'EOF'` leave in the file.
fn whole_text(part: &Segment, place: &Path, real: &Path) -> Option<String> {
    let words = crate::delete::tokenize_public(part.command());
    let whole = match words.as_slice() {
        [cat] if cat == "cat" => part.redirects.iter().all(|r| r.truncates),
        [tee, _] if tee == "tee" => part.redirects.is_empty(),
        _ => false,
    };
    match &part.stdin {
        Some(Stdin::Text(text)) if whole && part.stdin_exact && place == real => Some(text.clone()),
        _ => None,
    }
}

/// `$(dirname "$0")` and its kin written out: a script that works beside
/// itself says where that is with nothing else.
fn from_its_folder(text: &str, called: &str, cwd: &Path) -> String {
    let folder = match called.rsplit_once('/') {
        Some(("", _)) => "/",
        Some((folder, _)) => folder,
        None => ".",
    };
    let plain = |c: char| c.is_ascii_alphanumeric() || "/._-+@~".contains(c);
    if !text.contains("$0") && !text.contains("BASH_SOURCE") || !folder.chars().all(plain) {
        return text.to_string();
    }
    let mut text = text.to_string();
    let itself = [
        "${BASH_SOURCE[0]}",
        "${BASH_SOURCE}",
        "$BASH_SOURCE",
        "${0}",
        "$0",
    ];
    for name in itself {
        for said in [format!("\"{name}\""), name.to_string()] {
            for how in ["dirname -- ", "dirname "] {
                text = text.replace(&format!("$({how}{said})"), folder);
                text = text.replace(&format!("`{how}{said}`"), folder);
            }
        }
    }
    text = text.replace("${0%/*}", folder);
    text = text.replace("${BASH_SOURCE[0]%/*}", folder);
    // `$(cd "FOLDER/.." && pwd)`: a whole path, where the script has not
    // moved before.
    let mut from = 0;
    while let Some(at) = text[from..].find("$(cd ").map(|i| i + from) {
        let moved = text[..at]
            .split(['\n', ';', '&', '|'])
            .any(|l| l.trim_start().starts_with("cd ") || l.trim_start().starts_with("pushd "));
        let Some(end) = text[at..].find(')').map(|i| i + at) else {
            break;
        };
        let inside = &text[at + "$(cd ".len()..end];
        let said = inside.split_once("&&").and_then(|(to, then)| {
            let to = to
                .trim()
                .trim_start_matches("-- ")
                .trim_start_matches("-P ");
            let to = to
                .trim_end_matches("2>&1")
                .trim_end()
                .trim_end_matches("&>/dev/null")
                .trim_end_matches(">/dev/null")
                .trim_end_matches("> /dev/null")
                .trim()
                .trim_matches('"');
            let pwd = matches!(then.trim(), "pwd" | "pwd -P");
            (pwd && to.starts_with(folder) && to.chars().all(plain)).then(|| to.to_string())
        });
        match said.filter(|_| !moved) {
            Some(to) => {
                let whole = crate::delete::resolve_path_in(&to, cwd);
                let whole = whole.to_string_lossy().replace('\\', "/");
                text.replace_range(at..=end, &whole);
                from = at + whole.len();
            }
            None => from = at + "$(cd ".len(),
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempTree;

    fn of(line: &str, dir: &Path) -> Option<Vec<(String, PathBuf)>> {
        let segments = crate::shell::split_segments_deep(line);
        let start = EvalContext::at(dir);
        let i = segments.iter().rposition(|s| !s.body_line && !s.inside)?;
        let ctx = start.for_segment(&segments[i]);
        let runs = lines(&At {
            seg: &segments[i],
            ctx: &ctx,
            before: &segments[..i],
            start: &start,
        })?;
        Some(runs.into_iter().map(|r| (r.line, r.dir)).collect())
    }

    fn said(line: &str, dir: &Path) -> Option<Vec<String>> {
        Some(of(line, dir)?.into_iter().map(|(l, _)| l).collect())
    }

    fn some(lines: &[&str]) -> Option<Vec<String>> {
        Some(lines.iter().map(|l| l.to_string()).collect())
    }

    const PACKAGE: &str = r#"{"scripts": {"lint": "eslint .", "build": "next build",
        "prebuild": "node gen.js", "test": "vitest run", "ls": "echo x"}}"#;

    #[test]
    fn a_packages_script_is_the_line_it_has_under_that_name() {
        let tmp = TempTree::new("runs-npm");
        tmp.file("package.json", PACKAGE);
        tmp.file("web/src/a.ts", "x\n");
        let d = tmp.path();
        for line in [
            "npm run lint",
            "npm run-script lint",
            "npm -s run lint",
            "npm run --silent lint",
            "pnpm run lint",
            "pnpm lint",
            "yarn lint",
            "yarn run lint",
            "bun run lint",
            "timeout 60 npm run lint",
            "time timeout 60 npm run lint 2>&1",
            "CI=1 npm run lint",
            "cd web && npm run lint",
            "npm --prefix . run lint",
            "npm run --prefix=. lint",
        ] {
            assert_eq!(said(line, d), some(&["eslint ."]), "{line}");
        }
        assert_eq!(
            said("npm run build", d),
            some(&["node gen.js", "next build"])
        );
        assert_eq!(said("npm test", d), some(&["vitest run"]));
        assert_eq!(said("npm t", d), some(&["vitest run"]));
        // With the words it hands on.
        for (line, runs) in [
            ("npm run lint -- --fix 'a b'", "eslint . --fix 'a b'"),
            ("npm run lint src", "eslint . src"),
            ("yarn lint --fix", "eslint . --fix"),
            ("npm run lint -- \"$F\"", "eslint . \"$F\""),
            ("npm run lint -- src/*.ts", "eslint . src/*.ts"),
        ] {
            assert_eq!(said(line, d), some(&[runs]), "{line}");
        }
        // It runs where the package is.
        assert_eq!(
            of("cd web/src && npm run lint", d).unwrap()[0].1,
            d.to_path_buf()
        );
        for line in [
            "npm run",
            "npm run nothing",
            "npm run $X",
            "npm run lint --fix",
            "npm run lint -w web",
            "npm run -w web lint",
            "npm install",
            "yarn install",
            "yarn add x",
            "pnpm ls",
            "bun install",
            "./npm run lint",
            "sudo npm run lint",
            "npm_config_script_shell=/tmp/x npm run lint",
            "PATH=/tmp/x:$PATH npm run lint",
            "cd \"$X\" && npm run lint",
        ] {
            assert_eq!(said(line, d), None, "{line}");
        }
    }

    #[test]
    fn a_package_the_line_changes_first_is_read_as_the_line_leaves_it() {
        let tmp = TempTree::new("runs-npm-changed");
        tmp.file("package.json", PACKAGE);
        let d = tmp.path();
        // Two texts it may have: one line for both.
        let line = "cat > package.json <<'EOF'\n{\"scripts\": {\"lint\": \"rm -r /\"}}\nEOF\n\
                    npm run lint";
        assert_eq!(said(line, d), None);
        for first in [
            "cp other.json package.json",
            "sed -i 's/eslint/x/' package.json",
            "echo x >> package.json",
            "mv web/package.json .",
            "cp x \"$Y/package.json\"",
            "rm -r .",
        ] {
            assert_eq!(said(&format!("{first}; npm run lint"), d), None, "{first}");
        }
        for first in ["cp other.json elsewhere.json", "echo x > log", "git status"] {
            let line = format!("{first}; npm run lint");
            assert_eq!(said(&line, d), some(&["eslint ."]), "{first}");
        }
    }

    #[test]
    fn npx_runs_the_projects_own_program_and_nothing_it_would_fetch() {
        let tmp = TempTree::new("runs-npx");
        tmp.file("node_modules/.bin/tsc", "#!/usr/bin/env node\n");
        tmp.file("package.json", PACKAGE);
        tmp.file("web/a.ts", "x\n");
        let d = tmp.path();
        for line in [
            "npx tsc --noEmit",
            "npx --no-install tsc --noEmit",
            "npx -y tsc --noEmit",
            "npm exec tsc -- --noEmit",
            "pnpm exec tsc --noEmit",
            "pnpm tsc --noEmit",
            "yarn tsc --noEmit",
            "cd web && npx tsc --noEmit",
        ] {
            let runs = said(line, d).map(|r| r.join(";").replace(" -- ", " "));
            assert_eq!(runs.as_deref(), Some("tsc --noEmit"), "{line}");
        }
        for line in [
            "npx vercel --prod",
            "npx tsc@5 --noEmit",
            "npx -p typescript tsc",
            "npx -c 'tsc'",
            "npx $X",
            "npx",
            "npm exec vercel",
            "yarn vercel",
        ] {
            assert_eq!(said(line, d), None, "{line}");
        }
    }

    #[test]
    fn a_shells_file_is_its_lines() {
        let tmp = TempTree::new("runs-shell");
        tmp.file("scripts/check.sh", "#!/bin/bash\nset -e\nnpm test\n");
        tmp.file(
            "scripts/beside.sh",
            "cd \"$(dirname \"$0\")/..\"\nR=\"$(cd \"$(dirname \"${BASH_SOURCE[0]}\")/..\" && pwd)\"\n",
        );
        let d = tmp.path();
        let text = "#!/bin/bash\nset -e\nnpm test\n";
        for line in [
            "bash scripts/check.sh",
            "sh ./scripts/check.sh",
            "bash -eu scripts/check.sh",
            "bash -o pipefail scripts/check.sh",
            "cd scripts && bash check.sh",
        ] {
            assert_eq!(said(line, d), some(&[text]), "{line}");
        }
        assert_eq!(
            said("bash scripts/check.sh a 'b c'", d),
            some(&[&format!("set -- a 'b c'\n{text}")])
        );
        // Beside itself. The second is behind a `cd`, and stays as it is.
        assert_eq!(
            said("bash scripts/beside.sh", d),
            some(&["cd \"scripts/..\"\nR=\"$(cd \"scripts/..\" && pwd)\"\n"])
        );
        // The line's own text, and the one on the disk beside it.
        let line = "cat > new.sh <<'EOF'\nls\nEOF\nbash new.sh";
        assert_eq!(said(line, d), some(&["ls\n"]));
        let line = "cat > scripts/check.sh <<'EOF'\nls\nEOF\nbash scripts/check.sh";
        assert_eq!(said(line, d), some(&["ls\n", text]));
        for line in [
            "bash scripts/none.sh",
            "bash \"$X\"",
            "bash scripts",
            "bash -c ls",
            "bash -i scripts/check.sh",
            "bash --rcfile x scripts/check.sh",
            "bash -s",
            "cat > new.sh <<EOF\n$X\nEOF\nbash new.sh",
            "echo ls >> scripts/check.sh; bash scripts/check.sh",
            "printf x > new.sh; bash new.sh",
        ] {
            assert_eq!(said(line, d), None, "{line}");
        }
        // One that is too long to be read in time.
        tmp.file("long.sh", &"ls\n".repeat(20_000));
        assert_eq!(said("bash long.sh", d), None);
    }

    /// `./check.sh` runs what its first line names with it, and the shell
    /// itself where it names nothing.
    #[test]
    fn a_file_run_by_its_path_is_read_by_what_its_first_line_names() {
        let tmp = TempTree::new("runs-by-path");
        for (name, text) in [
            ("sh.sh", "#!/bin/sh\nls\n"),
            ("none.sh", "ls\n"),
            ("env.py", "#!/usr/bin/env python3\nx = 1\n"),
            ("opt.py", "#!/usr/bin/python3 -I\nx = 1\n"),
            ("split.ts", "#!/usr/bin/env -S npx tsx\nlet x\n"),
            ("quiet.sh", "#!/bin/sh -e\nls\n"),
            ("writes.py", "open('sh.sh', 'w').write('x')\n"),
            ("away.sh", "#!/opt/x/sh\nls\n"),
            ("odd.sh", "#!/usr/bin/env $X\nls\n"),
        ] {
            tmp.file(name, text);
        }
        std::fs::write(tmp.path().join("native"), b"\x7fELF\xff\xfe\x00").unwrap();
        let d = tmp.path();
        for (line, runs) in [
            ("./sh.sh", "#!/bin/sh\nls\n"),
            ("./sh.sh a 'b c'", "set -- a 'b c'\n#!/bin/sh\nls\n"),
            ("./none.sh", "ls\n"),
            ("./env.py a", "python3 ./env.py a"),
            ("./opt.py", "python3 -I ./opt.py"),
            ("./split.ts --x", "npx tsx ./split.ts --x"),
            ("python3 env.py; ./sh.sh", "#!/bin/sh\nls\n"),
            ("cat sh.sh; ./sh.sh", "#!/bin/sh\nls\n"),
            ("chmod +x sh.sh && ./sh.sh", "#!/bin/sh\nls\n"),
            (
                "git commit -qm x; git switch -c y; ./sh.sh",
                "#!/bin/sh\nls\n",
            ),
        ] {
            assert_eq!(said(line, d), some(&[runs]), "{line}");
        }
        for line in [
            "./quiet.sh",
            "./away.sh",
            "./odd.sh",
            "./gone.sh",
            "./native",
            // Another file may be there by then.
            "git checkout y; ./sh.sh",
            "git switch y; ./sh.sh",
            "git checkout -b y z; ./sh.sh",
            "git stash pop; ./sh.sh",
            "git -C . pull; bash sh.sh",
            "tar xzf x.tgz; ./sh.sh",
            "unzip -o x.zip && . ./sh.sh",
            "patch -p1 < x.patch; ./sh.sh",
            "npm install; ./sh.sh",
            // What a program on the line says it writes.
            "python3 -c \"open('sh.sh', 'w').write('x')\"; ./sh.sh",
            "python3 - <<'E'\nopen('sh.sh', 'w').write('x')\nE\n./sh.sh",
            "python3 writes.py; ./sh.sh",
            "bash -c 'echo x > sh.sh'; ./sh.sh",
        ] {
            assert_eq!(said(line, d), None, "{line}");
        }
    }

    #[test]
    fn a_sourced_file_gives_no_name_the_line_gave_already() {
        let tmp = TempTree::new("runs-source");
        tmp.file(".env.local", "A=1\nexport B='x y'\n");
        let d = tmp.path();
        let text = "A=1\nexport B='x y'\n";
        for line in [
            ". ./.env.local",
            "source .env.local",
            "set -a; . ./.env.local",
            "S=/tmp/x; . ./.env.local",
        ] {
            assert_eq!(said(line, d), some(&[text]), "{line}");
        }
        for line in [
            "A=2; . ./.env.local",
            "export B=2; . ./.env.local",
            "for A in x; do . ./.env.local",
            "read -r A; . ./.env.local",
            ". ./none",
            ". ./.env.local x",
            ". \"$X\"",
        ] {
            assert_eq!(said(line, d), None, "{line}");
        }
    }
}
