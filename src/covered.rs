//! What a copy of the whole project answers for (`ask_unless_copied`).
//!
//! `default: ask` puts a command nobody described to a person, who has to
//! say whether what it does may be had. Where the whole project is copied in
//! front of the command (`project_copy`), `termaxa rollback` undoes all it
//! does there, whatever that is. So where the policy says so, a command is
//! not asked about when all it can change is in the project, or in a folder
//! for temporary files.
//!
//! That is known in three ways, and a command it is not known of is asked
//! about as before:
//!
//! - by its words, of a command that changes what it names: `cp`, `sed -i`,
//!   `git restore`;
//! - by its text, of a program: it uses nothing that reaches past files
//!   (`python`), and names none that are elsewhere;
//! - by its name, of the tools a project is built, checked and tested with
//!   (`TOOLS`), and of a program the project itself was built into. What
//!   these run is the project's own code, which the starter lets `npm test`
//!   and `cargo run` run with no copy at all.
//!
//! Here is only which commands those are. A rule that asks or denies stands
//! (`Policy::without_its_question`), and so does the question where the copy
//! turns out not to be whole (`project_copy::Note::holds_it_all`).
//!
//! HAND-WALKED LISTS (decision #56). An option that is not on the list of a
//! command is one nobody looked at, and the command is asked about.

use crate::delete::Tok;
use crate::resolve::EvalContext;
use crate::runs::At;
use std::path::{Path, PathBuf};

/// What was read to know it, for the rules about files to be asked of: the
/// names a program's text has in it.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Known {
    pub names: Vec<String>,
}

/// Why it is not known that the copy answers for a command, where there is
/// something to tell a person.
pub type Not = Option<String>;

/// Whether all this part of a line can change is in the project, or in a
/// folder for temporary files.
pub fn answers(at: &At) -> Result<Known, Not> {
    let seg = at.seg;
    if seg.unread || seg.elsewhere || seg.body_line || seg.handed || seg.uncomputed.is_some() {
        return Err(None);
    }
    if !at.ctx.cwd_known {
        return Err(Some("where it runs is not known".into()));
    }
    if crate::runs::loads_first(at) {
        return Err(Some(
            "the line sets what decides which program runs, or what it loads".into(),
        ));
    }
    // Where its output goes.
    for r in &seg.redirects {
        held_name(&r.target, at.ctx)?;
    }
    if crate::harmless::changes_nothing_itself(seg) {
        return Ok(Known::default());
    }
    let words = crate::delete::tokenize_detailed(seg.command().trim());
    let (_, i) = crate::harmless::past_runners(&words).ok_or(None)?;
    let args = &words[i + 1..];
    // A program writes where it runs what it does not name in full, and
    // where a variable or its input tells it to.
    let inside = || match held(&at.ctx.cwd, at.ctx) {
        true => told_of_nothing_else(at, &words[..i], args),
        false => Err(Some("it runs outside the project".to_string())),
    };
    let Some(name) = by_its_name(&words[i], at.ctx) else {
        inside()?;
        return program_file(at, &words[i], args);
    };
    let files = |known: Result<(), Not>| known.map(|()| Known::default());
    match name.as_str() {
        "cp" | "mv" | "ln" => files(moves(&name, args, at.ctx)),
        "rm" | "rmdir" | "unlink" | "mkdir" | "touch" | "tee" | "truncate" | "chmod" => {
            files(names(&name, args, at.ctx))
        }
        "sed" | "gsed" => files(sed(args, at.ctx)),
        "rsync" => files(rsync(args, at.ctx)),
        "git" => files(git(args, at.ctx)),
        "npm" => files(npm(args, at.ctx)),
        "." | "source" => files(activates(at, args)),
        n if is_python(n) => {
            inside()?;
            crate::python::answers(at, args)
        }
        n => {
            inside()?;
            files(tool(n, args, at.ctx))
        }
    }
}

/// `python3`, `python3.12`, `py`.
pub fn is_python(name: &str) -> bool {
    let rest = name.strip_prefix("python").unwrap_or(name);
    name == "py"
        || (name.starts_with("python") && rest.chars().all(|c| c.is_ascii_digit() || c == '.'))
}

// ---- places ----

/// Whether what is at `path` is in the copy, or in a folder for temporary
/// files. A link leads where it leads.
pub fn held(path: &Path, ctx: &EvalContext) -> bool {
    // A link to nothing: what is written through it is made where it leads.
    let astray = path.is_symlink() && !path.exists();
    !astray && (crate::delete::is_inside(path, &ctx.root) || is_temporary(path))
}

/// Below a folder for temporary files, and not one of the names a running
/// program keeps there (`/tmp/.X11-unix`).
pub fn is_temporary(path: &Path) -> bool {
    let real = crate::delete::real_path(path);
    let home = crate::delete::home_dir().map(|h| crate::delete::real_path(&h));
    let below = |folder: &Path| {
        let folder = crate::delete::real_path(folder);
        // A home that is kept there is a home.
        if home
            .as_ref()
            .is_some_and(|h| h.starts_with(&folder) && real.starts_with(h))
        {
            return false;
        }
        real.strip_prefix(&folder).ok().is_some_and(|rest| {
            rest.components()
                .next()
                .is_some_and(|first| !first.as_os_str().to_string_lossy().starts_with('.'))
        })
    };
    let mut folders = vec![std::env::temp_dir()];
    if cfg!(unix) {
        folders.extend(["/tmp", "/var/tmp"].map(PathBuf::from));
    }
    folders.iter().any(|f| f.is_absolute() && below(f))
}

/// The scratch folder a harness gives its agent, `/tmp/claude-1000/…`: what
/// is in it is the agent's own, and no loss.
pub fn is_the_agents(path: &Path) -> bool {
    let real = crate::delete::real_path(path);
    let own = |c: std::path::Component| {
        c.as_os_str()
            .to_string_lossy()
            .strip_prefix("claude-")
            .is_some_and(|id| !id.is_empty() && id.chars().all(|c| c.is_ascii_digit()))
    };
    is_temporary(path) && real.components().any(own)
}

/// A link in the project that leads out of it, for a program that goes
/// through whatever files there are: what is written through that link is in
/// no copy. Not looked for in what a build fills, nor past `MOST` names,
/// where the answer is the name it stopped at.
pub fn leads_out(ctx: &EvalContext) -> Option<String> {
    const MOST: usize = 50_000;
    let mut folders = vec![ctx.root.clone()];
    let mut seen = 0;
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(&folder).into_iter().flatten().flatten() {
            seen += 1;
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            let link = entry.file_type().is_ok_and(|t| t.is_symlink());
            let shown = || {
                path.strip_prefix(&ctx.root)
                    .unwrap_or(&path)
                    .display()
                    .to_string()
            };
            if seen > MOST || link && !held(&path, ctx) {
                return Some(shown());
            }
            let filled = name == ".git" || crate::delete::is_rebuilt_name(&name);
            if entry.file_type().is_ok_and(|t| t.is_dir()) && !filled {
                folders.push(path);
            }
        }
    }
    None
}

/// The place a word names, when the word says it all and the place is held.
fn held_name(word: &str, ctx: &EvalContext) -> Result<PathBuf, Not> {
    let not = |why: &str| Err(Some(format!("`{word}` {why}")));
    if word.starts_with('~') && !matches!(word.chars().nth(1), None | Some('/' | '\\')) {
        return not("is in another home");
    }
    let target = crate::resolve::target(word, crate::resolve::TargetRole::Destination, ctx);
    let unread = word.contains('`') || word.contains("$(");
    let Some(path) = target.resolved.filter(|_| !unread) else {
        return not("is not known");
    };
    let there = ctx.behind_links(&target.as_written);
    let by_then = ctx.by_then(&path);
    let all = there.iter().chain(&by_then);
    match held(&path, ctx) && all.into_iter().all(|p| held(p, ctx)) {
        true => Ok(path),
        false => not("is outside the project"),
    }
}

/// The words a command is given, with every list and pattern opened into
/// the names it stands for.
fn opened(args: &[Tok], ctx: &EvalContext) -> Result<Vec<String>, Not> {
    let mut out = Vec::new();
    for t in args {
        let unread = t.has_unexpanded_var() || !t.single_quoted && t.text.contains('`');
        if unread {
            return Err(Some(format!("`{}` is not known", t.text)));
        }
        if t.single_quoted || !crate::words::is_opened(&t.text) {
            out.push(t.text.clone());
            continue;
        }
        let loose = crate::words::Loose {
            dots: true,
            case: true,
        };
        match crate::words::opened_names_within(&t.text, &ctx.cwd, loose, 4096) {
            Some(names) => out.extend(names),
            None => return Err(Some(format!("`{}` is too many names", t.text))),
        }
    }
    Ok(out)
}

/// Every word of a program's that looks like a path names a place that is
/// held, whatever the program does with it.
pub fn names_nothing_else(args: &[Tok], ctx: &EvalContext) -> Result<(), Not> {
    for word in opened(args, ctx)? {
        let word = match word.strip_prefix('-') {
            Some(option) => match option.split_once('=') {
                Some((_, value)) => value,
                None => continue,
            },
            None => word.as_str(),
        };
        // `old.txt` may be a link that leads out of the project.
        let path = word.contains(['/', '\\'])
            || word.starts_with(['.', '~'])
            || ctx.cwd.join(word).is_symlink();
        let text = word.contains(char::is_whitespace) || word.contains("://");
        if path && !text && !word.starts_with('@') {
            held_name(word, ctx)?;
        }
    }
    Ok(())
}

/// Whether what a program is given beside its words names no place outside
/// the project: a variable in front of it (`OUT=~/x python3 gen.py`) or one
/// the line exports before, the text on its input, and what `echo` writes
/// into a file before it (`handed_nothing_else` has what is piped).
fn told_of_nothing_else(at: &At, in_front: &[Tok], args: &[Tok]) -> Result<(), Not> {
    let own = |value: &str| {
        let value = value.trim();
        let link = || at.ctx.cwd.join(value).is_symlink();
        let path = value.contains('/') || value.starts_with(['.', '~']) || link();
        let text = value.contains(char::is_whitespace) || value.contains("://");
        if !path || text || value.is_empty() {
            return Ok(());
        }
        held_name(value, at.ctx).map(|_| ())
    };
    let given = |words: &mut dyn Iterator<Item = &String>| {
        words
            .filter_map(|w| w.split_once('='))
            .filter(|(name, _)| name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
            .try_for_each(|(_, value)| value.split(':').try_for_each(own))
    };
    given(&mut in_front.iter().map(|t| &t.text))?;
    let exports_all = at
        .before
        .iter()
        .any(|p| p.command().trim().starts_with("set -a"));
    for part in at.before.iter().filter(|p| !p.body_line && !p.elsewhere) {
        let words = crate::delete::tokenize_words(part.command());
        let head = crate::delete::resolve_head(&words).map(|(head, _)| head);
        let head = head.as_deref().unwrap_or("");
        if exports_all || matches!(head, "export" | "declare" | "typeset") {
            given(&mut words.iter())?;
        }
        if !part.redirects.is_empty() && matches!(head, "echo" | "printf") {
            let said = words.iter().flat_map(|w| w.split_whitespace());
            said.skip(1).try_for_each(own)?;
        }
    }
    // Of `python3 - <<'EOF'` the text is the program, and is read as one.
    let named = |t: &Tok| matches!(t.text.as_str(), "-c" | "-m") || !t.text.starts_with('-');
    if let Some(crate::shell::Stdin::Text(text)) = &at.seg.stdin {
        if args.iter().any(named) {
            text.split_whitespace().take(4096).try_for_each(own)?;
        }
    }
    // `< <(echo ../x)`, and `<(…)` among its words.
    match at.seg.split_once("<(") {
        Some((_, printed)) => names_no_place(printed, at.ctx),
        None => Ok(()),
    }
}

/// Whether nothing on the line before a program names a place outside the
/// project, for one that takes names from its input and changes files: `find
/// ../old | python3 sweep.py` tells it of `../old`, and so does whatever
/// else prints into it, in a group, in a loop or through `sed`.
pub fn handed_nothing_else(at: &At) -> Result<(), Not> {
    for part in at.before.iter().filter(|p| !p.body_line && !p.elsewhere) {
        names_no_place(part.command(), at.ctx)?;
        // A heredoc that writes a program is read where that one runs.
        let is_program = |file: &str| {
            let of = |ends: &&str| file.ends_with(*ends);
            [".py", ".sh", ".js", ".mjs", ".cjs", ".ts"].iter().any(of)
        };
        if let Some(crate::shell::Stdin::Text(text)) = &part.stdin {
            if !part.redirects.iter().any(|r| is_program(&r.target)) {
                names_no_place(text, at.ctx)?;
            }
        }
    }
    Ok(())
}

/// `said`, with the home where it has `$HOME`.
fn with_the_home(said: &str) -> String {
    let Some(home) = crate::delete::home_dir() else {
        return said.to_string();
    };
    let home = home.to_string_lossy();
    let mut parts = said.split("$HOME");
    let mut out = parts.next().unwrap_or("").to_string();
    for rest in parts {
        // `$HOMEPAGE` is another's name.
        let goes_on = rest.starts_with(|c: char| c.is_alphanumeric() || c == '_');
        out.push_str(if goes_on { "$HOME" } else { &home });
        out.push_str(rest);
    }
    out.replace("${HOME}", &home)
}

/// Whether nothing in what a command says, which may print it, is a place
/// outside the project. The address of a page is none.
fn names_no_place(said: &str, ctx: &EvalContext) -> Result<(), Not> {
    let in_no_name = |c: char| !(c.is_alphanumeric() || "._/~@%+-\\:".contains(c));
    let words = crate::delete::tokenize_words(&with_the_home(said));
    let places = words.iter().filter(|w| !w.contains("://"));
    for name in places.flat_map(|w| w.split(in_no_name)) {
        if name.starts_with('~') {
            held_name(name, ctx)?;
        }
        if crate::python::is_elsewhere(name, ctx) {
            let why = "is outside the project, and may be what the program is handed";
            return Err(Some(format!("`{name}` {why}")));
        }
    }
    Ok(())
}

// ---- commands that change what they name ----

/// The options of a command that are known, each kind by its letters and
/// its long names.
#[derive(Default)]
struct Options {
    /// Alone.
    flags: &'static str,
    long: &'static [&'static str],
    /// With a value that is no place.
    valued: &'static str,
    long_valued: &'static [&'static str],
    /// With the folder everything goes to.
    folder: &'static str,
    long_folder: &'static [&'static str],
}

/// The words of a command sorted by them.
#[derive(Debug, Default)]
struct Sorted {
    operands: Vec<String>,
    folder: Option<String>,
    given: Vec<String>,
}

impl Sorted {
    fn has(&self, options: &[&str]) -> bool {
        self.given.iter().any(|g| options.contains(&g.as_str()))
    }
}

impl Options {
    /// `None` when an option is not among them.
    fn sort(&self, words: Vec<String>) -> Option<Sorted> {
        let mut out = Sorted::default();
        let mut words = words.into_iter();
        while let Some(w) = words.next() {
            if w == "--" {
                out.operands.extend(words);
                break;
            }
            if let Some(long) = w.strip_prefix("--") {
                let (name, value) = match long.split_once('=') {
                    Some((name, value)) => (name, Some(value.to_string())),
                    None => (long, None),
                };
                if self.long.contains(&name) {
                } else if self.long_valued.contains(&name) {
                    value.or_else(|| words.next())?;
                } else if self.long_folder.contains(&name) {
                    out.folder = Some(value.or_else(|| words.next())?);
                } else {
                    return None;
                }
                out.given.push(name.to_string());
            } else if w.len() > 1 && w.starts_with('-') {
                let letters: Vec<char> = w[1..].chars().collect();
                for (k, c) in letters.iter().enumerate() {
                    out.given.push(c.to_string());
                    if self.flags.contains(*c) {
                        continue;
                    }
                    let rest: String = letters[k + 1..].iter().collect();
                    let value = |words: &mut std::vec::IntoIter<String>| match rest.is_empty() {
                        true => words.next(),
                        false => Some(rest.clone()),
                    };
                    if self.valued.contains(*c) {
                        value(&mut words)?;
                    } else if self.folder.contains(*c) {
                        out.folder = Some(value(&mut words)?);
                    } else {
                        return None;
                    }
                    break;
                }
            } else {
                out.operands.push(w);
            }
        }
        Some(out)
    }
}

const UNKNOWN_OPTION: &str = "it has an option Termaxa does not know";

/// `cp`, `mv` and `ln`: where they put things, and what they take away or
/// tie to another place on the way.
fn moves(head: &str, args: &[Tok], ctx: &EvalContext) -> Result<(), Not> {
    let known = match head {
        "cp" => Options {
            flags: "abcdfHiLlnpPRrsTuvxXN",
            long: &[
                "archive",
                "attributes-only",
                "backup",
                "dereference",
                "force",
                "interactive",
                "link",
                "no-clobber",
                "no-dereference",
                "no-target-directory",
                "one-file-system",
                "parents",
                "preserve",
                "recursive",
                "reflink",
                "remove-destination",
                "strip-trailing-slashes",
                "symbolic-link",
                "update",
                "verbose",
            ],
            valued: "S",
            long_valued: &["suffix", "no-preserve", "sparse"],
            folder: "t",
            long_folder: &["target-directory"],
        },
        "mv" => Options {
            flags: "bfhinTuv",
            long: &[
                "backup",
                "force",
                "interactive",
                "no-clobber",
                "no-target-directory",
                "strip-trailing-slashes",
                "update",
                "verbose",
            ],
            valued: "S",
            long_valued: &["suffix"],
            folder: "t",
            long_folder: &["target-directory"],
        },
        _ => Options {
            flags: "bfhiLnPrsTv",
            long: &[
                "backup",
                "force",
                "interactive",
                "logical",
                "no-dereference",
                "no-target-directory",
                "physical",
                "relative",
                "symbolic",
                "verbose",
            ],
            valued: "S",
            long_valued: &["suffix"],
            folder: "t",
            long_folder: &["target-directory"],
        },
    };
    let mut sorted = known
        .sort(opened(args, ctx)?)
        .ok_or_else(|| Some(UNKNOWN_OPTION.to_string()))?;
    let to = match sorted.folder.take() {
        Some(folder) => folder,
        // `ln -s ../x`: a link of the same name here.
        None if head == "ln" && sorted.operands.len() == 1 => ".".into(),
        None if sorted.operands.len() > 1 => sorted.operands.pop().ok_or(None)?,
        // With one name or none, or an empty one, it only says so.
        None => return Ok(()),
    };
    let to = held_name(&to, ctx)?;
    // What it lands on may be a link, and one that leads out of the project
    // is written through.
    for from in &sorted.operands {
        let name = Path::new(from.trim_end_matches(['/', '\\'])).file_name();
        if let Some(name) = name.filter(|_| to.is_dir()) {
            if !held(&to.join(name), ctx) {
                return Err(Some(format!(
                    "`{}` leads elsewhere",
                    to.join(name).display()
                )));
            }
        }
    }
    // A copy only reads them. A move takes them away, and what is written
    // through a link is written where it leads.
    let tied = head != "cp" || sorted.has(&["s", "l", "link", "symbolic-link"]);
    if tied {
        for from in &sorted.operands {
            // A link to a place that is written from where the link stands.
            let from_there = head == "ln"
                && sorted.has(&["s", "symbolic"])
                && Path::new(from).is_relative()
                && !from.starts_with('~');
            if !from_there {
                held_name(from, ctx)?;
                continue;
            }
            let beside = if to.is_dir() {
                Some(to.as_path())
            } else {
                to.parent()
            };
            let leads = beside.map(|d| crate::delete::resolve_path_in(from, d));
            if !leads.is_some_and(|l| held(&l, ctx)) {
                return Err(Some(format!("`{from}` leads out of the project")));
            }
        }
    }
    Ok(())
}

/// Commands every operand of which is a place they change.
fn names(head: &str, args: &[Tok], ctx: &EvalContext) -> Result<(), Not> {
    let known = match head {
        "rm" => Options {
            flags: "dfiIPrRvWx",
            long: &[
                "dir",
                "force",
                "interactive",
                "one-file-system",
                "recursive",
                "verbose",
            ],
            ..Options::default()
        },
        "rmdir" => Options {
            flags: "pv",
            long: &["ignore-fail-on-non-empty", "parents", "verbose"],
            ..Options::default()
        },
        "mkdir" => Options {
            flags: "pv",
            long: &["parents", "verbose"],
            valued: "m",
            long_valued: &["mode"],
            ..Options::default()
        },
        "touch" => Options {
            flags: "acfhm",
            long: &["no-create", "no-dereference"],
            valued: "Adrt",
            long_valued: &["date", "reference", "time"],
            ..Options::default()
        },
        "tee" => Options {
            flags: "aip",
            long: &["append", "ignore-interrupts"],
            ..Options::default()
        },
        "truncate" => Options {
            flags: "co",
            long: &["io-blocks", "no-create"],
            valued: "rs",
            long_valued: &["reference", "size"],
            ..Options::default()
        },
        "chmod" => Options {
            flags: "cfHLPRv",
            long: &["changes", "quiet", "recursive", "silent", "verbose"],
            ..Options::default()
        },
        _ => Options::default(),
    };
    let mut words = opened(args, ctx)?;
    if head == "chmod" {
        // The mode, which may look like an option (`-x`).
        let mode = |w: &String| {
            let symbolic = |c: char| "ugoarwxXst+-=,".contains(c);
            let octal = w.chars().all(|c| c.is_digit(8));
            octal || (w.contains(['+', '-', '=']) && w.chars().all(symbolic))
        };
        let at = words.iter().position(mode).ok_or(None)?;
        words.remove(at);
    }
    let sorted = known
        .sort(words)
        .ok_or_else(|| Some(UNKNOWN_OPTION.to_string()))?;
    for name in &sorted.operands {
        held_name(name, ctx)?;
    }
    Ok(())
}

/// `sed -i`, with a script that writes no other file and runs nothing.
fn sed(args: &[Tok], ctx: &EvalContext) -> Result<(), Not> {
    let words = opened(args, ctx)?;
    let known = |w: &String| {
        let Some(option) = w.strip_prefix('-').filter(|o| !o.is_empty()) else {
            return true;
        };
        match option.strip_prefix('-') {
            Some(long) => {
                let name = long.split('=').next().unwrap_or(long);
                matches!(
                    name,
                    "" | "expression"
                        | "regexp-extended"
                        | "quiet"
                        | "silent"
                        | "separate"
                        | "unbuffered"
                        | "null-data"
                        | "posix"
                ) || name == "in-place" && !long.contains('/')
            }
            // A suffix with a folder in it puts the old file there.
            None => {
                let letters = option.split('i').next().unwrap_or(option);
                letters.chars().all(|c| "Eenrsuz".contains(c)) && !option.contains('/')
                    || option.starts_with('e')
            }
        }
    };
    let sed = crate::sed::parse_args(&words);
    let options = words.iter().take_while(|w| *w != "--");
    if sed.script_file || sed.scripts.is_empty() || sed.files.is_empty() {
        return Err(None);
    }
    if !options
        .filter(|w| !sed.scripts.contains(w) && !sed.files.contains(w))
        .all(known)
    {
        return Err(Some(UNKNOWN_OPTION.to_string()));
    }
    for script in &sed.scripts {
        let does = crate::sed::effects(script);
        if does.executes || does.not_understood {
            return Err(Some("its script may run a command".into()));
        }
        for file in &does.writes {
            held_name(file, ctx)?;
        }
    }
    if sed.in_place {
        for file in &sed.files {
            held_name(file, ctx)?;
        }
    }
    Ok(())
}

/// `rsync` between folders of this machine.
fn rsync(args: &[Tok], ctx: &EvalContext) -> Result<(), Not> {
    let known = Options {
        flags: "abcghHiklLmnopPqrRStuvxWz8",
        long: &[
            "archive",
            "checksum",
            "copy-links",
            "delete",
            "delete-after",
            "delete-before",
            "delete-during",
            "delete-excluded",
            "delete-delay",
            "dirs",
            "dry-run",
            "executability",
            "existing",
            "force",
            "group",
            "hard-links",
            "human-readable",
            "ignore-errors",
            "ignore-existing",
            "ignore-times",
            "inplace",
            "itemize-changes",
            "links",
            "mkpath",
            "no-group",
            "no-links",
            "no-owner",
            "no-perms",
            "no-times",
            "numeric-ids",
            "omit-dir-times",
            "one-file-system",
            "owner",
            "perms",
            "progress",
            "prune-empty-dirs",
            "quiet",
            "recursive",
            "relative",
            "safe-links",
            "size-only",
            "sparse",
            "stats",
            "times",
            "update",
            "verbose",
            "whole-file",
        ],
        long_valued: &[
            "chmod",
            "exclude",
            "exclude-from",
            "files-from",
            "include",
            "include-from",
            "info",
            "max-delete",
            "max-size",
            "min-size",
        ],
        ..Options::default()
    };
    let mut sorted = known
        .sort(opened(args, ctx)?)
        .ok_or_else(|| Some(UNKNOWN_OPTION.to_string()))?;
    if sorted.operands.len() < 2 {
        return Err(None);
    }
    // `host:path`, `host::module`, `rsync://host/module`.
    let remote = |w: &String| {
        w.split_once(':')
            .is_some_and(|(host, _)| !(host.contains('/') || cfg!(windows) && host.len() == 1))
    };
    if sorted.operands.iter().any(remote) {
        return Err(Some("it copies to or from another machine".into()));
    }
    let to = sorted.operands.pop().ok_or(None)?;
    held_name(&to, ctx).map(|_| ())
}

/// npm that only writes this folder's `package.json`.
fn npm(args: &[Tok], ctx: &EvalContext) -> Result<(), Not> {
    let words = opened(args, ctx)?;
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let fine = match words.as_slice() {
        ["init", rest @ ..] => {
            !rest.is_empty() && rest.iter().all(|w| matches!(*w, "-y" | "--yes" | "-f"))
        }
        ["pkg", "set" | "delete" | "fix", rest @ ..] => {
            rest.iter().all(|w| !w.starts_with('-') || *w == "--json")
        }
        _ => false,
    };
    if !fine {
        return Err(None);
    }
    held_name(".", ctx).map(|_| ())
}

// ---- git ----

/// Git where it changes this repository and the files in it, and the
/// repository is in the project. A worktree's git folder is in the
/// repository it was made from, which is in no copy.
fn git(args: &[Tok], ctx: &EvalContext) -> Result<(), Not> {
    let words = opened(args, ctx)?;
    let mut words: &[String] = &words;
    let mut dir = ctx.cwd.clone();
    loop {
        match words {
            [c, to, rest @ ..] if c == "-C" => {
                dir = crate::delete::resolve_path_in(to, &dir);
                words = rest;
            }
            // What a key names that git runs is read on its own
            // (`gitread::programs`), and one that may not be set is refused.
            [c, key, rest @ ..] if c == "-c" && key.contains('=') => words = rest,
            [o, rest @ ..] if matches!(o.as_str(), "--no-pager" | "-P" | "--no-optional-locks") => {
                words = rest;
            }
            _ => break,
        }
    }
    let Some((sub, rest)) = words.split_first() else {
        return Err(None);
    };
    let there = EvalContext {
        cwd: dir.clone(),
        ..ctx.clone()
    };
    if sub == "clone" || sub == "init" {
        return makes_a_repository(sub, rest, &there);
    }
    let home = dir
        .ancestors()
        .map(|d| d.join(".git"))
        .find(|g| g.exists())
        .ok_or(None)?;
    if !held(&dir, ctx) || !held(&home, ctx) {
        return Err(Some("the repository is outside the project".into()));
    }
    if !home.is_dir() {
        return Err(Some(
            "git's folder of this worktree is outside the project".into(),
        ));
    }
    // What hands a command to git to run, each as short as git takes it.
    let runs = |w: &String| {
        [
            "--exec",
            "--exe",
            "--upload-p",
            "--receive-p",
            "--ext-d",
            "--open-f",
            "--tree-f",
        ]
        .iter()
        .any(|o| w.starts_with(o))
    };
    let options = || rest.iter().take_while(|w| *w != "--");
    let short = |letter: char| {
        options().any(|w| w.starts_with('-') && !w.starts_with("--") && w.contains(letter))
    };
    if options().any(runs) {
        return Err(Some("git runs a command it is given".into()));
    }
    let first = rest
        .iter()
        .find(|w| !w.starts_with('-'))
        .map(String::as_str);
    let fine = match sub.as_str() {
        "add" | "am" | "apply" | "branch" | "checkout" | "cherry-pick" | "clean" | "commit"
        | "fetch" | "merge" | "mv" | "notes" | "pull" | "reset" | "restore" | "revert" | "rm"
        | "stash" | "switch" | "tag" | "update-index" => true,
        "rebase" => !short('x'),
        "bisect" => matches!(
            first,
            Some("start" | "good" | "bad" | "skip" | "reset" | "log")
        ),
        "submodule" => matches!(first, None | Some("init" | "update" | "sync" | "status")),
        "worktree" => match first {
            Some("prune" | "list") => true,
            Some("add" | "move" | "remove") => {
                let mut rest = rest.iter().skip_while(|w| w.starts_with('-')).skip(1);
                let mut fine = true;
                while let Some(w) = rest.next() {
                    match w.as_str() {
                        "-b" | "-B" | "--reason" => {
                            rest.next();
                        }
                        w if w.starts_with('-') => {}
                        w if w.contains(['/', '\\']) || w.starts_with('.') => {
                            // A branch with a `/` in its name is a place
                            // here that is not there.
                            fine &= held_name(w, &there).is_ok();
                        }
                        _ => {}
                    }
                }
                fine
            }
            _ => false,
        },
        _ => return Err(None),
    };
    fine.then_some(()).ok_or(None)
}

/// `git init` and `git clone`, in a place that is held.
fn makes_a_repository(sub: &str, rest: &[String], ctx: &EvalContext) -> Result<(), Not> {
    let known = match sub {
        "init" => Options {
            flags: "q",
            long: &["quiet"],
            valued: "b",
            long_valued: &["initial-branch", "object-format"],
            ..Options::default()
        },
        _ => Options {
            flags: "nqvls",
            long: &[
                "bare",
                "mirror",
                "no-checkout",
                "no-tags",
                "progress",
                "quiet",
                "recurse-submodules",
                "recursive",
                "shallow-submodules",
                "single-branch",
                "no-single-branch",
                "sparse",
                "verbose",
            ],
            valued: "bjo",
            long_valued: &[
                "branch",
                "depth",
                "filter",
                "jobs",
                "origin",
                "shallow-since",
            ],
            ..Options::default()
        },
    };
    let sorted = known
        .sort(rest.to_vec())
        .ok_or_else(|| Some(UNKNOWN_OPTION.to_string()))?;
    let to = match (sub, sorted.operands.as_slice()) {
        ("init", []) => ".",
        ("init", [to]) => to,
        ("clone", [from, to @ ..]) if to.len() < 2 => {
            // `ext::sh -c …` is a command.
            if from.contains("::") {
                return Err(Some("git runs a command it is given".into()));
            }
            to.first().map_or(".", String::as_str)
        }
        _ => return Err(None),
    };
    held_name(to, ctx).map(|_| ())
}

// ---- programs ----

/// `source .venv/bin/activate`, which puts the programs of a virtual
/// environment that is in the project first and changes nothing else.
fn activates(at: &At, args: &[Tok]) -> Result<(), Not> {
    let [file] = args else {
        return Err(None);
    };
    let path = crate::runs::place(at, file).ok_or(None)?;
    let folder = path
        .parent()
        .filter(|f| f.ends_with("bin") || f.ends_with("Scripts"));
    let made = folder
        .and_then(Path::parent)
        .is_some_and(|v| v.join("pyvenv.cfg").is_file());
    let named = path.file_name().is_some_and(|n| n == "activate");
    let whole = crate::runs::texts_of(&path, at, 64 * 1024).is_some_and(|t| t.len() == 1);
    (named && made && whole && held(&path, at.ctx))
        .then_some(())
        .ok_or(None)
}

/// The name a program is called by: a bare word, or one in a folder the
/// system or the project keeps such programs in.
fn by_its_name(word: &Tok, ctx: &EvalContext) -> Option<String> {
    let t = &word.text;
    let name = crate::delete::command_head(t);
    if !t.contains(['/', '\\']) {
        return Some(name);
    }
    let path = crate::resolve::target(t, crate::resolve::TargetRole::Source, ctx).resolved?;
    let folder = path.parent()?;
    const SYSTEMS: [&str; 5] = [
        "/bin",
        "/usr/bin",
        "/usr/local/bin",
        "/opt/homebrew/bin",
        "/usr/sbin",
    ];
    let of_the_system = SYSTEMS.iter().any(|s| folder == Path::new(s));
    // `.venv/bin/python`, `node_modules/.bin/tsc`.
    let installed = folder.ends_with("node_modules/.bin")
        || folder
            .parent()
            .is_some_and(|venv| venv.join("pyvenv.cfg").is_file());
    let own = installed && crate::delete::is_inside(folder, &ctx.root) || is_temporary(folder);
    (of_the_system || installed && own).then_some(name)
}

/// `./scripts/gen.py`, `target/debug/app`: a file that is run as a program.
fn program_file(at: &At, word: &Tok, args: &[Tok]) -> Result<Known, Not> {
    let path = crate::runs::place(at, word).ok_or(None)?;
    if !held(&path, at.ctx) {
        return Err(Some(format!("`{}` is outside the project", word.text)));
    }
    let start = beginning(&path).ok_or(None)?;
    // What its first line names reads it (`runs`), where that can be told.
    if start.starts_with(b"#!") {
        return Err(None);
    }
    // What the project was built into, and not what was installed in it.
    let native = start.starts_with(b"\x7fELF")
        || start.starts_with(b"MZ")
        || start.starts_with(b"\xcf\xfa\xed\xfe")
        || start.starts_with(b"\xca\xfe\xba\xbe");
    let installed = ["node_modules", ".venv", "venv", "vendor"]
        .iter()
        .any(|f| path.components().any(|c| c.as_os_str() == *f));
    if !native || installed || !crate::delete::is_inside(&path, &at.ctx.root) {
        return Err(None);
    }
    names_nothing_else(args, at.ctx)?;
    Ok(Known::default())
}

/// The first bytes of a file that is there to be read.
fn beginning(path: &Path) -> Option<Vec<u8>> {
    use std::io::Read;
    if !crate::delete::plain_file(path) {
        return None;
    }
    let mut start = Vec::new();
    let file = std::fs::File::open(path).ok()?;
    file.take(256).read_to_end(&mut start).ok()?;
    Some(start)
}

/// The tools a project is built, checked and tested with, and which of
/// their commands do that; any, where there are none. They read and write
/// the project's files and run the project's code. What sends something
/// away (`deploy`, `publish`, `push`) is on no list.
const TOOLS: &[(&str, &[&str])] = &[
    ("astro", &["build", "check", "dev", "preview", "sync"]),
    ("ava", &[]),
    ("babel", &[]),
    ("biome", &["check", "ci", "format", "lint"]),
    ("black", &[]),
    ("buf", &["build", "format", "generate", "lint"]),
    ("bun", &["build", "test"]),
    (
        "cargo",
        &[
            "add", "b", "bench", "build", "c", "check", "clean", "clippy", "d", "doc", "expand",
            "fix", "fmt", "insta", "llvm-cov", "nextest", "r", "remove", "rm", "run", "t", "test",
            "update", "vendor",
        ],
    ),
    ("cmake", &[]),
    ("commitlint", &[]),
    ("composer", &["dump-autoload", "validate"]),
    (
        "coverage",
        &["combine", "erase", "html", "json", "report", "run", "xml"],
    ),
    ("cspell", &[]),
    ("cypress", &["run"]),
    ("dart", &["analyze", "fix", "format", "test"]),
    ("deno", &["bench", "check", "fmt", "lint", "test"]),
    ("docusaurus", &["build", "clear", "start"]),
    (
        "dotnet",
        &["build", "clean", "format", "restore", "run", "test"],
    ),
    ("esbuild", &[]),
    ("eslint", &[]),
    ("flake8", &[]),
    (
        "flutter",
        &["analyze", "build", "clean", "gen-l10n", "run", "test"],
    ),
    (
        "go",
        &[
            "build", "fix", "fmt", "generate", "get", "mod", "run", "test", "vet", "work",
        ],
    ),
    ("gofmt", &[]),
    ("goimports", &[]),
    ("golangci-lint", &["fmt", "run"]),
    ("hugo", &[]),
    ("isort", &[]),
    ("jest", &[]),
    ("knip", &[]),
    ("lessc", &[]),
    ("markdownlint", &[]),
    ("markdownlint-cli2", &[]),
    ("mix", &["compile", "credo", "format", "test"]),
    ("mkdocs", &["build", "serve"]),
    ("mocha", &[]),
    ("mypy", &[]),
    (
        "next",
        &["build", "dev", "info", "lint", "start", "typegen"],
    ),
    ("ninja", &[]),
    (
        "nuxi",
        &[
            "build",
            "dev",
            "generate",
            "prepare",
            "preview",
            "typecheck",
        ],
    ),
    (
        "nuxt",
        &[
            "build",
            "dev",
            "generate",
            "prepare",
            "preview",
            "typecheck",
        ],
    ),
    ("oxlint", &[]),
    ("parcel", &["build", "serve", "watch"]),
    ("phpcs", &[]),
    ("phpstan", &["analyse", "analyze"]),
    ("phpunit", &[]),
    ("playwright", &["test"]),
    ("postcss", &[]),
    ("prettier", &[]),
    ("prisma", &["format", "generate", "validate"]),
    ("protoc", &[]),
    ("pylint", &[]),
    ("pyright", &[]),
    ("pytest", &[]),
    ("react-router", &["build", "dev", "typegen"]),
    ("rimraf", &[]),
    ("rollup", &[]),
    ("rspack", &["build", "dev", "serve"]),
    ("rspec", &[]),
    ("rubocop", &[]),
    ("ruff", &["check", "format"]),
    ("rustfmt", &[]),
    ("sass", &[]),
    ("shellcheck", &[]),
    ("shfmt", &[]),
    ("sphinx-build", &[]),
    ("sqlc", &["generate", "vet"]),
    ("staticcheck", &[]),
    ("storybook", &["build", "dev"]),
    ("stylelint", &[]),
    ("svelte-check", &[]),
    ("svelte-kit", &["sync"]),
    ("swc", &[]),
    ("swift", &["build", "format", "run", "test"]),
    ("tailwindcss", &[]),
    ("terraform", &["fmt", "validate"]),
    ("tofu", &["fmt", "validate"]),
    ("trunk", &["build", "clean", "serve"]),
    ("tsc", &[]),
    ("tsdown", &[]),
    ("tsup", &[]),
    ("typedoc", &[]),
    ("vite", &["build", "dev", "optimize", "preview", "serve"]),
    ("vitest", &[]),
    ("vue-tsc", &[]),
    ("wasm-pack", &["build", "test"]),
    ("webpack", &[]),
    ("yamllint", &[]),
    ("zig", &["build", "fmt", "run", "test"]),
];

/// Tools whose every word is something to do, and which of them do it here.
const TASKS: &[(&str, &[&str])] = &[
    (
        "mvn",
        &[
            "clean",
            "compile",
            "package",
            "process-resources",
            "spotless:apply",
            "spotless:check",
            "test",
            "test-compile",
            "validate",
            "verify",
        ],
    ),
    (
        "gradle",
        &[
            "assemble",
            "assembleDebug",
            "build",
            "check",
            "classes",
            "clean",
            "compileJava",
            "compileKotlin",
            "jar",
            "ktlintCheck",
            "ktlintFormat",
            "lint",
            "spotlessApply",
            "spotlessCheck",
            "test",
            "testClasses",
            "testDebugUnitTest",
        ],
    ),
];

/// A tool of the project's, by its name.
fn tool(name: &str, args: &[Tok], ctx: &EvalContext) -> Result<(), Not> {
    let of = |name: &str| match name {
        "mvnw" => "mvn".to_string(),
        "gradlew" => "gradle".to_string(),
        name => name.to_string(),
    };
    let name = of(name);
    let words: Vec<&str> = args.iter().map(|t| t.text.as_str()).collect();
    if let Some((_, tasks)) = TASKS.iter().find(|(t, _)| *t == name) {
        let known = |w: &&str| tasks.contains(&w.rsplit(':').next().unwrap_or(w));
        let mut asked = words.iter().filter(|w| !w.starts_with('-'));
        // `-x test` leaves one out, and names one all the same.
        return match asked.clone().count() > 0 && asked.all(|w| known(w) || tasks.contains(w)) {
            true => names_nothing_else(args, ctx),
            false => Err(None),
        };
    }
    let (_, commands) = TOOLS.iter().find(|(t, _)| *t == name).ok_or(None)?;
    let first = words.iter().find(|w| !w.starts_with(['-', '+']));
    if !commands.is_empty() && !first.is_some_and(|w| commands.contains(w)) {
        // `vite` alone is `vite dev`.
        let alone = matches!(name.as_str(), "vite" | "hugo" | "astro") && first.is_none();
        if !alone {
            return Err(None);
        }
    }
    // What it is told to fetch and run, or to put where the system keeps
    // such things.
    let elsewhere = |w: &&str| match name.as_str() {
        "go" => w.contains('@'),
        "deno" | "bun" => w.contains("://") || w.starts_with("npm:") || w.starts_with("jsr:"),
        "cmake" => matches!(*w, "--install" | "-E" | "-P"),
        "ninja" => w.starts_with("install"),
        _ => false,
    };
    if words.iter().any(elsewhere) {
        return Err(None);
    }
    names_nothing_else(args, ctx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempTree;

    /// Whether the copy answers for the last command of `line`, run in the
    /// folder `web` of a project.
    fn answered(line: &str, tmp: &TempTree) -> Result<Known, Not> {
        let segments = crate::shell::split_segments_deep(line);
        let start = EvalContext {
            root: tmp.path().join("p"),
            copied: true,
            ..EvalContext::at(tmp.path().join("p/web"))
        };
        let i = segments
            .iter()
            .rposition(|s| !s.body_line && !s.inside && !s.keyword && s.via.is_none())
            .unwrap();
        let mut placed = Vec::new();
        for part in &segments[..i] {
            let there = start.for_segment(part);
            placed.extend(crate::resolve::placed_by(part, &there));
        }
        let ctx = start.for_segment(&segments[i]).with_placed(&placed);
        answers(&At {
            seg: &segments[i],
            ctx: &ctx,
            before: &segments[..i],
            start: &start,
        })
    }

    /// A project beside another folder, both in a folder for temporary
    /// files: `outside` is where a line must not reach.
    fn project(name: &str) -> TempTree {
        let tmp = TempTree::new(name);
        tmp.file("p/web/a.txt", "a\n");
        tmp.file("p/web/b.txt", "b\n");
        tmp.file("p/web/src/c.ts", "c\n");
        tmp.file("p/.git/HEAD", "ref: refs/heads/main\n");
        tmp
    }

    fn all_answered(tmp: &TempTree, lines: &[&str]) {
        // Folders that no disk of a Windows machine has.
        let unixes = |line: &&&str| line.contains("/tmp/") || line.contains("/usr/bin/");
        for line in lines.iter().filter(|l| cfg!(unix) || !unixes(l)) {
            let got = answered(line, tmp);
            assert!(got.is_ok(), "{line}: {got:?}");
        }
    }

    fn none_answered(tmp: &TempTree, lines: &[&str]) {
        for line in lines {
            assert!(answered(line, tmp).is_err(), "{line}");
        }
    }

    #[test]
    fn a_command_that_changes_what_it_names_is_known_by_its_words() {
        let tmp = project("covered-names");
        all_answered(
            &tmp,
            &[
                "cp a.txt c.txt",
                "cp -r src ../lib",
                "cp /etc/hosts .",
                "cp -t src a.txt b.txt",
                "cp -rt src a.txt",
                "cp a.txt /tmp/claude-1000/x/a.txt",
                "cp {a,b}.txt src",
                // With one name it only says so.
                "cp a.txt",
                "cp \"\" src",
                "rm",
                "cp *.txt src/",
                "mv a.txt src/a.txt",
                "mv -f a.txt b.txt",
                "rm a.txt",
                "rm -r src",
                "rm -- a.txt *.bak",
                "rmdir src/old",
                "mkdir -p src/x/y",
                "touch src/new.ts",
                "ln -s a.txt d.txt",
                "ln -sf ../a.txt src/d.txt",
                "ln -s ../../web src/up",
                "chmod +x a.txt",
                "chmod -R 755 src",
                "chmod u=rw,go= a.txt",
                "chmod -x a.txt",
                "tee -a a.txt",
                "truncate -s 0 a.txt",
                "sed -i 's/a/b/' a.txt",
                "sed -i.bak -e 's/a/b/' -e 's/c/d/' a.txt b.txt",
                "sed -E -i 's/(a)/b/' src/*.ts",
                "sed -i '' 's/a/b/' a.txt",
                "sort a.txt > b.txt",
                "echo x >> a.txt",
                "grep -c a a.txt > /tmp/claude-1000/n",
                "rsync -a --delete --exclude x src/ ../copy/",
                "time cp a.txt c.txt",
                "npm init -y",
                "npm pkg set type=module",
            ],
        );
    }

    #[test]
    fn a_place_outside_the_project_is_asked_about() {
        let tmp = project("covered-outside");
        let home = crate::delete::home_dir().unwrap();
        let home = home.display();
        none_answered(
            &tmp,
            &[
                "cp a.txt ~/x",
                "cp a.txt /etc/x",
                "cp a.txt ~root/x",
                "cp a.txt \"$X\"",
                "cp a.txt $(pwd)/x",
                "cp {a.txt,/etc/x}",
                "cp -t /etc a.txt",
                "cp -rt /etc a.txt",
                "cp --target-directory=/etc a.txt",
                "cp --unknown a.txt b.txt",
                "ln -s ../../../../../../../../etc src/x",
                "mv /etc/x .",
                "mv a.txt /etc/",
                "rm /etc/x",
                "rm ~/x",
                "rm {a.txt,~/x}",
                "rm $X",
                "ln -s /etc d",
                "ln -s ../../../../../../../../x src/d",
                "ln /etc/hosts d",
                "cp -s /etc/hosts d",
                "chmod +x /etc/x",
                "tee /etc/x",
                "sed -i 's/a/b/' /etc/x",
                "sed -i 's/a/b/e' a.txt",
                "sed -i 's/a/b/w /etc/x' a.txt",
                "sed -i -f x.sed a.txt",
                "sed -i'/etc/*' 's/a/b/' a.txt",
                "sort a.txt > /etc/x",
                "echo x > ~/x",
                "echo x > \"$X\"",
                "rsync -a src/ host:/x",
                "rsync -a src/ /etc/x",
                "rsync -a -e 'sh x' src/ lib/",
                "npm init",
                "npm install",
                "PATH=/tmp/x:$PATH cp a.txt b.txt",
                "sudo cp a.txt b.txt",
                "cd \"$X\"; cp a.txt b.txt",
                &format!("rm {home}/x"),
            ],
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_link_leads_where_it_leads() {
        let tmp = project("covered-links");
        let p = tmp.path().join("p/web");
        std::os::unix::fs::symlink("/etc", p.join("etc")).unwrap();
        std::os::unix::fs::symlink("/etc/nothing-here", p.join("astray")).unwrap();
        std::os::unix::fs::symlink("/etc/hosts", p.join("src/a.txt")).unwrap();
        std::os::unix::fs::symlink("src", p.join("near")).unwrap();
        none_answered(
            &tmp,
            &[
                "rm etc/x",
                "echo x > etc/x",
                "echo x > astray",
                "cp a.txt etc",
                // It lands on a link to `/etc/hosts`.
                "cp a.txt src",
                "cp a.txt src/a.txt",
                // What a tool or a program is given, or names.
                "prettier --write astray",
                "prettier --write near/a.txt",
                "python3 -c \"open('astray', 'w')\"",
                "python3 -c \"open('near/a.txt', 'w')\"",
                "python3 -c \"import os; open(os.path.join('etc', 'x'), 'w')\"",
                "python3 -c \"import glob; [open(f, 'w') for f in glob.glob('*/x')]\"",
                // And a `..` behind one.
                "touch etc/../x",
                "cd near && touch ../../../../../../x",
                // One that is moved leads from where it is then.
                "ln -s /etc/hosts new; touch new",
                "mv src/a.txt here; echo x > here",
                // In the place of what is there now.
                "ln -sfn /etc near; touch near/x",
                "rm near; ln -s /etc near; touch near/x",
                "rm -r src; ln -s /etc src; touch src/x",
            ],
        );
        let lines = [
            "cp b.txt near/",
            "rm near/c.ts",
            "prettier --write near/c.ts",
            "touch near/../b.txt",
            "ln -s ../b.txt near/b.txt; touch near/b.txt",
            "ln -s /etc/hosts src/; touch src/new.ts",
            "ln -sfn src near; touch near/x",
        ];
        all_answered(&tmp, &lines);
    }

    #[test]
    fn git_that_stays_in_the_repository_is_known() {
        let tmp = project("covered-git");
        all_answered(
            &tmp,
            &[
                "git restore a.txt",
                "git checkout -- .",
                "git checkout main",
                "git reset --hard HEAD~1",
                "git stash",
                "git stash drop",
                "git merge feature",
                "git rebase main",
                "git cherry-pick abc",
                "git branch -D old",
                "git -C src restore c.ts",
                "git -C .. clean -fd",
                "git pull --rebase",
                "git worktree add ../wt -b x",
                "git worktree remove ../wt",
                "git clone https://github.com/x/y ../y",
                "git init ../new",
                "git tag v1",
                "git --no-pager stash pop",
            ],
        );
        none_answered(
            &tmp,
            &[
                "git push",
                "git rebase -x 'rm -r ~' main",
                "git rebase --exec 'x' main",
                "git worktree add /etc/wt",
                "git worktree remove ~/wt",
                "git clone https://github.com/x/y ~/y",
                "git clone 'ext::sh -c x' y",
                "git -C /etc restore x",
                "git submodule foreach 'rm -r x'",
                "git bisect run ./x.sh",
                "git config user.name x",
                "git remote add x y",
                "git fetch --upload-pack=x",
                "git filter-branch --tree-filter x",
                "git foo",
                "git",
            ],
        );
        // A worktree's git folder is somewhere else.
        std::fs::remove_dir_all(tmp.path().join("p/.git")).unwrap();
        tmp.file("p/.git", "gitdir: /srv/other/.git/worktrees/p\n");
        none_answered(&tmp, &["git restore a.txt", "git stash"]);
    }

    #[test]
    fn a_tool_of_the_projects_is_known_by_its_name() {
        let tmp = project("covered-tools");
        all_answered(
            &tmp,
            &[
                "next build",
                "next dev -p 3222",
                "vite",
                "vite build --outDir ../out",
                "tsc -p .",
                "cargo +nightly fmt",
                "cargo run -- --in a.txt",
                "go run ./cmd/x",
                "mvn -q clean package",
                "gradle :app:build",
                "cypress run --spec 'src/**/*.ts'",
                "CI=1 playwright test",
                "/usr/bin/cmake --build .",
            ],
        );
        none_answered(
            &tmp,
            &[
                "next telemetry disable",
                "vite build --outDir ~/out",
                "prettier --write ~/x.ts",
                "cargo publish",
                "cargo install x",
                "go install ./cmd/x",
                "mvn deploy",
                "gradle publish",
                "gradle build publish",
                "wrangler deploy",
                "vercel --prod",
                "supabase db push",
                "docker build .",
                "make",
                "./tsc",
                "NODE_OPTIONS=--require=/tmp/x next build",
                "cd /etc && tsc",
                "psql -c 'select 1'",
            ],
        );
    }

    #[test]
    fn a_program_the_project_was_built_into_is_its_own() {
        let tmp = project("covered-built");
        tmp.file("p/web/target/debug/app", "\u{7f}ELF\u{2}\u{1}\u{1}");
        tmp.file("p/web/node_modules/x/app", "\u{7f}ELF\u{2}\u{1}\u{1}");
        tmp.file("p/web/run", "echo x\n");
        tmp.file("elsewhere/app", "\u{7f}ELF\u{2}\u{1}\u{1}");
        all_answered(
            &tmp,
            &["./target/debug/app --in a.txt", "target/debug/app serve"],
        );
        none_answered(
            &tmp,
            &[
                "./target/debug/app --out ~/x",
                "./target/debug/app \"$X/y\"",
                "./node_modules/x/app",
                "./run",
                "./nothing",
                "/usr/lib/x/app",
            ],
        );
    }

    #[test]
    fn a_folder_for_temporary_files_is_no_loss() {
        let tree = TempTree::new("covered-temporary");
        let folder = tree.path().parent().unwrap();
        assert!(is_temporary(tree.path()));
        assert!(is_temporary(&tree.path().join("x/y")));
        assert!(!is_temporary(folder));
        assert!(!is_temporary(&folder.join(".X11-unix/X0")));
        assert!(!is_temporary(Path::new("/etc/x")));
        if cfg!(unix) {
            assert!(is_temporary(Path::new("/tmp/x")));
            assert!(is_the_agents(Path::new("/tmp/claude-1000/a/b")));
            assert!(!is_the_agents(Path::new("/tmp/claude-x/a/b")));
            assert!(!is_the_agents(Path::new("/tmp/a/b")));
        }
    }
}
