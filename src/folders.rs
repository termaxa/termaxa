//! The names a line has for a folder besides its path.
//!
//! A shell keeps the folder it is in, and the one it was in before, under
//! names of its own: `$PWD`, `~+`, `$OLDPWD`, `~-`. Programs print one:
//! `pwd`, `git rev-parse --show-toplevel`, `dirname x`, `realpath x`. The
//! walk follows every `cd` (`shell::RunDir`), so it knows where each of them
//! leads, and puts the path in for the name (`params::expand`).
//!
//! Through 0.30.3 such a name was a variable or a substitution like any
//! other, and a path that starts with one a place nobody knew: `cd
//! .git/hooks && echo x > "$PWD/pre-commit"`, `cd ~ && echo x >
//! $(pwd)/.npmrc` and `D=$(git rev-parse --git-path hooks); echo x >
//! "$D/pre-commit"` were allowed by `echo *`, where the same files under
//! their own paths are refused.

use crate::shell::{CdEffect, Joiner, RunDir, Segment};
use std::path::{Path, PathBuf};

type Bindings = Vec<(String, String)>;

/// The names a binding holds the shell's own places under, beside `PWD` and
/// `OLDPWD`: where it is, whatever the line says `PWD` is, and for which
/// place all of them were given. Private-use characters, which no line types.
pub(crate) const AT: &str = "\u{e013}";
const GIVEN_FOR: &str = "\u{e014}";

/// Whether a text may hold one of these names, or a command that prints a
/// folder's.
pub(crate) fn asked(text: &str) -> bool {
    text.contains("PWD")
        || text.contains("pwd")
        || text.contains("~+")
        || text.contains("~-")
        || text.contains("$(")
        || text.contains('`')
}

/// Whether where a line starts can say more of it than its words do: it has
/// one of these names, a `cd` that may go into what the line has made, or a
/// way back to where the shell was.
pub(crate) fn starts_matter(line: &str) -> bool {
    let makes = ["mkdir", "md ", "ln ", "cp ", "mv ", "rsync ", "git "];
    let moves = line.contains("cd ") || line.contains("pushd ");
    let loops = ["for ", "for(", "while ", "until "];
    asked(line)
        || moves && makes.iter().any(|m| line.contains(m))
        || line.contains("cd -")
        || line.contains("popd")
        || line.contains("CDPATH")
        || loops.iter().any(|l| line.contains(l))
}

/// Gives the names the values the shell has for them at `dir`, for a line
/// that starts in `start`. What the line itself gave one stands until the
/// shell moves.
pub(crate) fn bind(bindings: &mut Bindings, dir: &RunDir, start: Option<&Path>) {
    let Some(start) = start else {
        return;
    };
    let (here, before) = dir.places(start);
    let here = here.as_deref().and_then(text_of);
    let mut before = before.as_deref().and_then(text_of);
    let place = format!("{here:?} {before:?}");
    let held = |name: &str| bindings.iter().find(|(n, _)| n == name).map(|(_, v)| v);
    if held(GIVEN_FOR) == Some(&place) {
        return;
    }
    // A `cd` keeps what `PWD` held, if the line said otherwise.
    if held("PWD") != held(AT) {
        before = held("PWD").cloned();
    }
    let given = [
        (AT, here.clone()),
        ("PWD", here),
        ("OLDPWD", before),
        (GIVEN_FOR, Some(place)),
    ];
    for (name, value) in given {
        bindings.retain(|(n, _)| n != name);
        bindings.extend(value.map(|v| (name.to_string(), v)));
    }
}

/// A folder's path as a line spells it, with `/` on every system; none for
/// one a shell would read again.
fn text_of(path: &Path) -> Option<String> {
    let text = path.to_str()?;
    let text = match cfg!(windows) {
        true => text.trim_start_matches(r"\\?\").replace('\\', "/"),
        false => text.to_string(),
    };
    (!text.contains(['$', '`', '"', '\\', '\n'])).then_some(text)
}

/// A folder's name put where one of its other names stood, spelled so that
/// it is one name: between double quotes (`double`) as it is, and outside
/// them with a quote around what a shell would read. A blank there cuts it
/// in two, as bash cuts it, unless `whole`: zsh cuts no value.
pub(crate) fn spelled(value: &str, double: bool, whole: bool) -> String {
    let read = |c: char| {
        matches!(c, ';' | '&' | '|' | '<' | '>' | '(' | ')' | '\'') || whole && c.is_whitespace()
    };
    if double || !value.contains(read) {
        return value.to_string();
    }
    let mut out = String::new();
    let mut quoted = false;
    for c in value.chars() {
        if read(c) != quoted {
            out.push('"');
            quoted = !quoted;
        }
        out.push(c);
    }
    if quoted {
        out.push('"');
    }
    out
}

/// The name of the account the gate runs as, which is the agent's: as the
/// system gives it, or as its home is called.
pub(crate) fn account() -> Option<String> {
    let given = ["USER", "LOGNAME", "USERNAME"];
    let given = given.iter().find_map(|n| std::env::var(n).ok());
    let name = given.or_else(|| {
        let home = crate::delete::home_dir()?;
        Some(home.file_name()?.to_str()?.to_string())
    })?;
    let plain = |c: char| c.is_alphanumeric() || matches!(c, '.' | '_' | '-');
    (!name.is_empty() && name.chars().all(plain)).then_some(name)
}

/// What the environment has under `name`, where that is the account or a file
/// or a folder that is there: the harness starts the gate with what it gives
/// the shell. Any other value may be a secret, and is no place.
pub(crate) fn given(name: &str) -> Option<String> {
    if matches!(name, "USER" | "LOGNAME" | "USERNAME") {
        return account();
    }
    // The gate's own, and the shell's (`bind`).
    if matches!(name, "PWD" | "OLDPWD" | "_") {
        return None;
    }
    let value = std::path::PathBuf::from(exact_var(name)?);
    let there = value.is_absolute() && value.exists();
    text_of(&value).filter(|_| there)
}

/// The environment's variable of exactly this name. Windows finds one in any
/// case, and bash and PowerShell do not: their `$tmp` is not `%TMP%`, and
/// `rm -r "$tmp"` is a delete of a name nobody gave a value, not of the
/// temp folder.
pub(crate) fn exact_var(name: &str) -> Option<std::ffi::OsString> {
    if cfg!(windows) {
        return std::env::vars_os()
            .find(|(k, _)| k.to_str() == Some(name))
            .map(|(_, v)| v);
    }
    std::env::var_os(name)
}

/// What a command line prints, where that is a folder's or a file's name the
/// gate can work out without running it: `pwd`, `cd x && pwd`, `git
/// rev-parse --show-toplevel`, `dirname x`, `basename x`, `realpath x`,
/// `readlink -f x`, `mktemp -d`, and what `echo` and `printf` say word for
/// word. `at` is where it runs, if that is known.
pub(crate) fn printed(line: &str, at: Option<&Path>) -> Option<String> {
    let segments = crate::shell::split_segments(line);
    let mut dir = match at {
        Some(_) => RunDir::Start,
        None => RunDir::Unknown,
    };
    let mut moves = 0;
    for seg in &segments {
        let Some(CdEffect::To(path)) = crate::shell::cd_effect(seg.command()) else {
            break;
        };
        let sure = match seg.joiner {
            Joiner::And => true,
            Joiner::Sequence => false,
            _ => return None,
        };
        dir = crate::shell::moved(&dir, CdEffect::To(path), sure);
        moves += 1;
    }
    let here = dir.places(at.unwrap_or(Path::new("/"))).0;
    // A `cd` to a folder that is not there prints nothing, or fails.
    if moves > 0 && here.as_ref().is_some_and(|here| !here.is_dir()) {
        return None;
    }
    // `git rev-parse --show-toplevel 2>/dev/null || pwd`: the first that
    // answers.
    let either = &segments[moves..];
    let (_, before) = either.split_last()?;
    if !before.iter().all(|s| s.joiner == Joiner::Or) {
        return None;
    }
    for seg in either {
        if let Ok(text) = said(seg, here.as_deref())? {
            return Some(text.trim_end_matches('\n').replace('\n', " "));
        }
    }
    None
}

/// Whether what a substitution runs is a `cd` and what prints where that
/// went: `cd x && pwd`.
pub(crate) fn says_where(inner: &[char]) -> bool {
    let line: String = inner.iter().collect();
    if !line.contains("cd ") || !line.contains("pwd") && !line.contains("rev-parse") {
        return false;
    }
    let segments = crate::shell::split_segments(&line);
    let Some((last, moves)) = segments.split_last() else {
        return false;
    };
    let words = crate::delete::tokenize_public(last.command());
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let moved = |s: &Segment| {
        s.redirects.is_empty()
            && matches!(s.joiner, Joiner::And | Joiner::Sequence)
            && crate::shell::cd_effect(s.command()).is_some()
    };
    let prints = matches!(words.as_slice(), ["pwd"] | ["pwd", "-P" | "-L"])
        || matches!(words.as_slice(), ["git", "rev-parse", "--show-toplevel"]);
    prints && last.redirects.is_empty() && !moves.is_empty() && moves.iter().all(moved)
}

/// The command fails, and prints nothing.
struct Fails;

/// What one command prints, or that it fails; `None` where the gate cannot
/// say.
fn said(seg: &Segment, at: Option<&Path>) -> Option<Result<String, Fails>> {
    if !seg.redirects.is_empty() || seg.stdin.is_some() {
        return None;
    }
    let toks = crate::delete::tokenize_detailed(seg.command());
    let texts: Vec<String> = toks.iter().map(|t| t.text.clone()).collect();
    let from = crate::delete::output_head(&texts).map_or(0, |(_, at)| at);
    let toks = &toks[from.min(toks.len())..];
    if let Some(text) = crate::shell::literal_output_of(toks) {
        return Some(Ok(text));
    }
    let (head, rest) = toks.split_first()?;
    let literal = |t: &crate::delete::Tok| {
        t.single_quoted || !(t.text.contains(['$', '`']) || crate::words::is_opened(&t.text))
    };
    if !rest.iter().all(literal) {
        return None;
    }
    let args: Vec<&str> = rest.iter().map(|t| t.text.as_str()).collect();
    let (options, operands): (Vec<&str>, Vec<&str>) =
        args.iter().partition(|a| a.starts_with('-') && a.len() > 1);
    let only = |allowed: &[&str]| options.iter().all(|o| allowed.contains(o));
    let path = |raw: &str| -> Option<PathBuf> {
        let whole = crate::delete::is_dir_independent(raw);
        let at = at.or(whole.then_some(Path::new("/")))?;
        Some(crate::delete::resolve_path_in(raw, at))
    };
    let head = crate::delete::command_head(&head.text);
    let text = match (head.as_str(), operands.as_slice()) {
        ("pwd", []) if options == ["-P"] => text_of(&crate::delete::real_path(at?))?,
        ("pwd" | "get-location" | "gl", []) if only(&["-L"]) => text_of(at?)?,
        ("dirname", [path]) if options.is_empty() => dirname(path),
        ("basename", [path]) if options.is_empty() => basename(path, ""),
        ("basename", [path, ending]) if options.is_empty() => basename(path, ending),
        ("realpath" | "grealpath", [raw])
            if only(&["-e", "-m", "-q", "-L", "-P", "-s", "--", "--no-symlinks"]) =>
        {
            let named = path(raw)?;
            match options.iter().any(|o| matches!(*o, "-s" | "--no-symlinks")) {
                true => text_of(&named)?,
                false => text_of(&crate::delete::real_path(&named))?,
            }
        }
        ("readlink" | "greadlink", [raw]) => {
            let follows = |o: &&str| matches!(*o, "-f" | "-e" | "-m") || o.starts_with("--canon");
            let named = path(raw)?;
            match options.as_slice() {
                [] => match std::fs::read_link(&named) {
                    Ok(to) => text_of(&to)?,
                    Err(_) => return Some(Err(Fails)),
                },
                [o] if follows(o) => text_of(&crate::delete::real_path(&named))?,
                _ => return None,
            }
        }
        ("whoami", []) if options.is_empty() => account()?,
        ("id", []) if only(&["-un", "-u", "-n"]) && options.concat().contains('n') => account()?,
        ("date", _)
            if args
                .iter()
                .all(|a| a.starts_with('+') || matches!(*a, "-u" | "--utc")) =>
        {
            return asked_of("date", &args, at?);
        }
        ("git", _) => return git(&args, at?),
        ("mktemp" | "gmktemp", _) => made(&args)?,
        ("ls" | "find" | "gfind" | "fd" | "fdfind", _) => {
            text_of(Path::new(&crate::names::the_one_name(seg, at?)?))?
        }
        _ => return None,
    };
    Some(Ok(text))
}

/// `dirname`, as POSIX has it.
fn dirname(path: &str) -> String {
    let kept = path.trim_end_matches('/');
    match kept.rfind('/') {
        _ if kept.is_empty() && !path.is_empty() => "/".to_string(),
        None => ".".to_string(),
        Some(at) => match kept[..at].trim_end_matches('/') {
            "" => "/".to_string(),
            above => above.to_string(),
        },
    }
}

/// `basename`, as POSIX has it.
fn basename(path: &str, ending: &str) -> String {
    let kept = path.trim_end_matches('/');
    if kept.is_empty() && !path.is_empty() {
        return "/".to_string();
    }
    let name = kept.rsplit('/').next().unwrap_or(kept);
    match name.strip_suffix(ending) {
        Some(stem) if !stem.is_empty() => stem.to_string(),
        _ => name.to_string(),
    }
}

/// The file or folder `mktemp` makes, with the letters it is told to fill in
/// standing for what it puts there.
fn made(args: &[&str]) -> Option<String> {
    let mut folder: Option<String> = None;
    let mut name: Option<String> = None;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match *arg {
            "-d" | "-u" | "-q" | "--directory" | "--dry-run" | "--quiet" | "-dq" | "-qd" => {}
            "-t" => folder = folder.or(Some(String::new())),
            "-dt" => folder = folder.or(Some(String::new())),
            "-p" => folder = Some(args.next()?.to_string()),
            "--tmpdir" => folder = folder.or(Some(String::new())),
            a if a.starts_with("--tmpdir=") => folder = Some(a["--tmpdir=".len()..].to_string()),
            a if a.starts_with('-') || name.is_some() => return None,
            a => name = Some(a.to_string()),
        }
    }
    let temporary = || text_of(&std::env::temp_dir());
    let name = match (name, &folder) {
        // Where it runs, or where it says.
        (Some(name), None) => return Some(name),
        (Some(name), Some(_)) => name,
        (None, _) => "tmp.XXXXXXXXXX".to_string(),
    };
    let folder = match folder {
        Some(folder) if !folder.is_empty() => folder,
        _ => temporary()?,
    };
    Some(format!("{}/{name}", folder.trim_end_matches('/')))
}

/// What `git rev-parse` says of the repository around `at`: its folders, and
/// nothing that is not one.
fn git(args: &[&str], at: &Path) -> Option<Result<String, Fails>> {
    const FOLDERS: [&str; 6] = [
        "--show-toplevel",
        "--git-dir",
        "--absolute-git-dir",
        "--git-common-dir",
        "--show-cdup",
        "--show-prefix",
    ];
    let mut rest = args.iter().copied();
    let mut asked = 0;
    let mut at = at.to_path_buf();
    loop {
        match rest.next()? {
            "-C" => at = crate::delete::resolve_path_in(rest.next()?, &at),
            "rev-parse" => break,
            _ => return None,
        }
    }
    let words: Vec<&str> = rest.collect();
    let mut k = 0;
    while let Some(word) = words.get(k) {
        match *word {
            w if FOLDERS.contains(&w) => asked += 1,
            "--git-path" => {
                asked += 1;
                k += 1;
            }
            "--path-format=absolute" | "--path-format=relative" => {}
            _ => return None,
        }
        k += 1;
    }
    if asked != 1 || k > words.len() {
        return None;
    }
    let words: Vec<&str> = std::iter::once("rev-parse").chain(words).collect();
    match asked_of("git", &words, &at)? {
        Ok(text) => Some(Ok(text_of(Path::new(&text))?)),
        fails => Some(fails),
    }
}

/// What a program that only answers prints for `words`, run in `at`; asked
/// once for one line.
fn asked_of(program: &str, words: &[&str], at: &Path) -> Option<Result<String, Fails>> {
    type Told = std::collections::HashMap<(PathBuf, Vec<String>), Option<String>>;
    thread_local! {
        static TOLD: std::cell::RefCell<Told> = std::cell::RefCell::default();
    }
    let words = std::iter::once(program).chain(words.iter().copied());
    let key = (
        at.to_path_buf(),
        words.map(str::to_string).collect::<Vec<_>>(),
    );
    let known = TOLD.with(|t| t.borrow().get(&key).cloned());
    let told = known.unwrap_or_else(|| {
        let run = std::process::Command::new(program)
            .current_dir(&key.0)
            .args(&key.1[1..])
            .stdin(std::process::Stdio::null())
            .output();
        let told = run
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim_end().to_string());
        TOLD.with(|t| t.borrow_mut().insert(key, told.clone()));
        told
    });
    Some(told.ok_or(Fails))
}

/// The folders a command makes where its words say, or a link in the place of
/// one: what a `cd` behind it finds there. `mkdir -p a/b`, `ln -s x a`, `git
/// clone url a`, `git worktree add a`, `cp -r x a`.
pub(crate) fn made_by(command: &str) -> Vec<String> {
    let words = crate::delete::tokenize_words(command);
    let Some((head, at)) = crate::delete::resolve_head(&words) else {
        return Vec::new();
    };
    let args: Vec<&str> = words[at + 1..].iter().map(String::as_str).collect();
    let named = |args: &[&str]| -> Vec<String> {
        let named = args
            .iter()
            .filter(|a| !a.starts_with('-') && !a.contains(['$', '`']));
        named.map(|a| a.to_string()).collect()
    };
    let last = |args: &[&str]| named(args).pop().into_iter().collect();
    match (head.as_str(), args.as_slice()) {
        ("mkdir" | "md", args) => {
            // `-m 755` takes a word.
            let mode = |k: usize| k > 0 && matches!(args[k - 1], "-m" | "--mode");
            let own = args.iter().enumerate().filter(|(k, _)| !mode(*k));
            named(&own.map(|(_, a)| *a).collect::<Vec<_>>())
        }
        ("ln" | "cp" | "mv" | "rsync", args) => last(args),
        ("git", ["clone", rest @ ..]) => match named(rest).as_slice() {
            [url] => {
                let name = url.trim_end_matches('/').rsplit(['/', ':']).next();
                name.map(|n| n.trim_end_matches(".git").to_string())
                    .into_iter()
                    .collect()
            }
            [.., folder] => vec![folder.clone()],
            [] => Vec::new(),
        },
        ("git", ["worktree", "add", rest @ ..]) => {
            // `-b name` takes a word; the folder is the first of the others.
            let valued = |k: usize| k > 0 && matches!(rest[k - 1], "-b" | "-B" | "--reason");
            let own = rest.iter().enumerate().filter(|(k, _)| !valued(*k));
            let own: Vec<&str> = own.map(|(_, a)| *a).collect();
            named(&own).into_iter().take(1).collect()
        }
        _ => Vec::new(),
    }
}

/// Where the shell takes a `cd` to `path`, if not to that path: a `cd` alone
/// to what the line gave `HOME`, and one to a name to the first folder of
/// `CDPATH` that has it. `command` is the `cd` as written, and `at` where
/// the shell is. `None` where the line says nothing of either.
pub(crate) fn sent(
    path: &str,
    command: &str,
    bindings: &[(String, String)],
    unread: &[String],
    at: Option<&Path>,
) -> Option<CdEffect> {
    let given = |name: &str| bindings.iter().rev().find(|(n, _)| n == name);
    if path == "~" {
        return given("HOME").map(|(_, home)| CdEffect::To(home.clone()));
    }
    let here = matches!(path, "" | "." | "..") || path.starts_with("./") || path.starts_with("../");
    if here || crate::delete::is_dir_independent(path) {
        return None;
    }
    // `CDPATH=~ cd x` gives it to this one alone.
    let own = crate::scan::words(command).into_iter().find_map(|word| {
        word.starts_with("CDPATH=").then(|| {
            let all = crate::params::assignments(&word, bindings)?;
            all.into_iter().next()?.1
        })
    });
    let among = match own {
        Some(value) => value,
        None if unread.iter().any(|n| n == "CDPATH") => None,
        None => match given("CDPATH") {
            Some((_, value)) => Some(value.clone()),
            // The gate is given what the harness gives the shell.
            None => Some(std::env::var("CDPATH").ok()?),
        },
    };
    let Some(among) = among else {
        return Some(CdEffect::Unknown);
    };
    for folder in among.split(':') {
        // Where it is.
        if matches!(folder, "" | "." | "./") {
            return None;
        }
        let home = crate::policy::home_variable_rest(folder).map(|rest| format!("~{rest}"));
        let folder = home.as_deref().unwrap_or(folder);
        if folder.contains('$') {
            return Some(CdEffect::Unknown);
        }
        let whole = crate::delete::is_dir_independent(folder);
        let Some(from) = at.or(whole.then_some(Path::new("/"))) else {
            return Some(CdEffect::Unknown);
        };
        let there = crate::delete::resolve_path_in(folder, from).join(path);
        if there.is_dir() {
            return Some(text_of(&there).map_or(CdEffect::Unknown, CdEffect::To));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dirname_and_basename_are_the_systems() {
        for (path, dir, base) in [
            ("a/b", "a", "b"),
            ("a", ".", "a"),
            ("/a", "/", "a"),
            ("/", "/", "/"),
            ("//", "/", "/"),
            ("a/b/", "a", "b"),
            ("a//b", "a", "b"),
            ("", ".", ""),
            (".", ".", "."),
            ("..", ".", ".."),
            ("../x", "..", "x"),
        ] {
            assert_eq!(dirname(path), dir, "dirname {path:?}");
            assert_eq!(basename(path, ""), base, "basename {path:?}");
        }
        assert_eq!(basename("a/b.txt", ".txt"), "b");
        assert_eq!(basename("a/.txt", ".txt"), ".txt");
    }

    /// The shell's names for where it is and was, each held to bash behind
    /// every place a move can stand in: one reading of the line has what
    /// bash has, or one says it does not know.
    #[cfg(unix)]
    #[test]
    fn the_names_for_a_folder_are_the_shells() {
        use crate::shell::{other_readings, reading_as, split_segments_from, Reading};
        let Some(bash) = crate::shell::bash_for_tests() else {
            return;
        };
        // Bash is handed this process's `HOME` and the gate reads it, and a
        // `cd` with nothing after it goes there in both. A test that sets
        // another `HOME` for a while holds this lock, and so does this one,
        // or bash and the gate can each see a different one.
        let _env = crate::testutil::lock();
        let tree = crate::testutil::TempTree::new("names-for-a-folder");
        tree.dir("a/sub/sub/sub");
        tree.dir("a/my sub (1)/sub");
        let start = tree.path().join("a").canonicalize().expect("it is there");
        let moves = [
            "cd sub",
            "cd ..",
            "cd sub; cd - > /dev/null",
            "cd sub; cd nowhere 2>/dev/null",
            "cd 'my sub (1)'",
            "pushd sub > /dev/null; popd > /dev/null",
            "cd \"$PWD/sub\"",
            "cd sub; cd ~- ; cd sub/sub",
            "cd \"$(cd sub && pwd)\"",
            "PWD=/x",
            "PWD=/x; cd sub",
            "cd sub; OLDPWD=$PWD/sub; cd - > /dev/null",
            "HOME=$PWD/sub; cd",
            "CDPATH=$PWD/sub:. cd sub > /dev/null",
            "CDPATH=nowhere:$PWD/sub; cd sub > /dev/null",
        ];
        let names = [
            "\"$PWD\"",
            "~+/x",
            "\"$OLDPWD\"",
            "~-/x",
            "\"$(pwd)\"",
            "\"$(dirname \"$PWD\")\"",
            "\"$(basename \"$(pwd)\")\"",
            "\"${PWD%/*}/y\"",
            "\"$(cd .. && pwd)\"",
            "\"$(realpath .)\"",
        ];
        let unread = |word: &str| word.contains(['$', '`']) || word.starts_with('~');
        let quoted = |line: &str| line.replace('\'', "'\\''");
        let mut wrong = Vec::new();
        let (mut known, mut all) = (0, 0);
        for place in crate::places::PLACES {
            let lines = moves.map(|there| format!("cd .\n{}\n", place.replace('@', there)));
            // One bash for them all, each in a shell of its own.
            let print = format!("printf \"<%s>\\n\" {} >&2", names.join(" "));
            let each = lines.iter().map(|line| {
                let line = quoted(&format!("{line}{print}"));
                format!("(eval '{line}') 2>&1 >/dev/null; echo '==='\n")
            });
            let ran = std::process::Command::new(bash)
                .args(["-c", &each.collect::<String>()])
                .current_dir(&start)
                .env("PWD", &start)
                .env_remove("OLDPWD")
                .stdin(std::process::Stdio::null())
                .output()
                .expect("bash runs");
            let said = String::from_utf8_lossy(&ran.stdout).into_owned();
            for (line, said) in lines.iter().zip(said.split("===\n")) {
                let theirs: Vec<&str> = said
                    .lines()
                    .filter_map(|l| l.strip_prefix('<')?.strip_suffix('>'))
                    .collect();
                // A line bash does not take has no answer.
                if theirs.len() != names.len() {
                    continue;
                }
                let line = format!("{line}rm {}", names.join(" "));
                let others = other_readings(&line, Reading::others()).into_iter();
                let readings = others.map(|(r, _)| r).filter(|r| r.other_values());
                let ours: Vec<Vec<String>> = std::iter::once(Reading::Typed)
                    .chain(readings)
                    .map(|reading| {
                        let segs = reading_as(reading, || split_segments_from(&line, Some(&start)));
                        let last = segs.iter().rfind(|s| !s.inside).expect("a command");
                        let words = crate::delete::tokenize_detailed(last.command());
                        words[1..].iter().map(|t| t.text.clone()).collect()
                    })
                    .collect();
                for (k, name) in names.iter().enumerate() {
                    let word = |o: &Vec<String>| o.get(k).cloned().unwrap_or_default();
                    let ours: Vec<String> = ours.iter().map(word).collect();
                    all += 1;
                    known += usize::from(ours.iter().any(|o| o == theirs[k]));
                    if !ours.iter().any(|o| o == theirs[k] || unread(o)) {
                        wrong.push(format!("{name} of {line:?}: {:?}, not {ours:?}", theirs[k]));
                    }
                }
            }
        }
        let first = wrong.iter().take(9).cloned().collect::<Vec<_>>();
        let count = wrong.len();
        assert!(first.is_empty(), "{count} of {all}:\n{}", first.join("\n"));
        // What no reading knows is behind a move that may not be made.
        assert!(known * 10 > all * 9, "{known} of {all} known");
    }
}
