//! What git writes into the working tree that the command does not name:
//! another commit's files, a stash's, a patch's.
//!
//! A branch switch, a merge, a pull, a rebase, a reset to another commit, a
//! cherry-pick, a revert, `git stash pop` and `git apply` change the files
//! the other side changed, and the line names none of them. Through 0.27.0
//! the gate read these lines only for the uncommitted changes they discard
//! on the way (`resolve::undone_by_git`), so `git checkout old`, where `old`
//! is a branch from before `termaxa init`, removed the hook config and the
//! policy with an ask in enforce mode and no answer in observe mode
//! (measured Dec 13, 2026, on the released 0.27.0 with the starter: 70 of
//! 72 such lines, from `git checkout` to `git sparse-checkout`).
//!
//! Git is asked, in the directory the command runs in and before it runs,
//! which files it would change there, as the repository stands:
//!
//! - `checkout` and `switch` to another commit (a branch, `-`, a tag, a
//!   remote-tracking branch, a commit; `-b`, `-B`, `-c`, `-C`, `--orphan`
//!   and `--detach` with a start point) and `reset --hard`, `--merge` or
//!   `--keep` to one: what differs between `HEAD` and that commit. `switch
//!   --orphan`: every tracked file, which it removes.
//! - `checkout <commit> [--] <paths>` and `restore --source`: what differs
//!   between the working tree and the commit under the paths; a file the
//!   commit does not have only where it is removed (`checkout --no-overlay`,
//!   and `restore` unless `--overlay`).
//! - `merge`, `pull` and `rebase`: what the other side changed since the
//!   merge base; for `rebase --onto` what differs between the base it leaves
//!   and the one it goes to; with no commit named, the upstream. A pull is
//!   read as its upstream, or the remote-tracking branch it names, was last
//!   fetched: what its own fetch brings is not there to read.
//! - `cherry-pick` and `revert`: the files the commits change.
//! - `stash pop`, `stash apply` and `stash branch`: the files the stash
//!   changes, its untracked ones included.
//! - `apply` and `am`: the files the patch names, from the files given or a
//!   `<` redirection.
//! - `read-tree -u`, `checkout-index` and `sparse-checkout` (`set`, `add`,
//!   `init` and `disable`, read as directories).
//!
//! Each question is built here from what was read of the agent's line, and
//! nothing of it is passed through: a commit the line names is first
//! resolved to its object name by `rev-parse` (a word starting with `-` is
//! not asked about), paths go behind `--`, and git runs with no pager, no
//! external diff, no text conversion, no filesystem monitor and no
//! optional locks.
//!
//! Not read, and stated where the limits are: a ref or the index moved by an
//! earlier command of the same line (`git update-ref`, `git symbolic-ref`,
//! `git read-tree` without `-u`, then `git reset --hard` or `git
//! checkout-index`), because every command of a line is read before any of
//! it runs; what a pull fetches; a rebase, merge, cherry-pick, revert or am
//! already under way (`--continue`, `--skip`, `--abort`); `bisect`;
//! submodules; a patch read from a pipe; and a git alias. A command pointed
//! at another repository, index or working tree (`--git-dir`,
//! `--work-tree`, `GIT_DIR`, `GIT_INDEX_FILE`) is not read here: git would
//! be asked about the line's own repository, so `resolve::pointed_git`
//! takes every name the floor holds where it writes. A commit or a patch named by a variable or
//! a substitution is not read either; it is handed back as such
//! (`Brought::unread`), and the policy refuses rather than guess, as for a
//! path held in a variable.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// What a git command brings into the working tree.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Brought {
    /// The files it writes or removes there.
    pub files: Vec<PathBuf>,
    /// The words that name a commit, a stash or a patch the gate cannot read
    /// before the shell runs: a variable, a substitution.
    pub unread: Vec<String>,
}

/// What `tokens` (a git command, from its head) brings into the working
/// tree. `input` is the file a `<` redirection gives the command, `start`
/// the directory it runs in and `known` whether that is the directory the
/// shell will be in; when it is not, `start` is the project's root, and
/// only what names no path, or `.`, is read there (as `undone_by_git`
/// does: wherever the `cd` went, that is most often where).
pub fn brought_in(tokens: &[String], input: Option<&str>, start: &Path, known: bool) -> Brought {
    let mut b = Brought::default();
    let tokens = &whole_words(tokens);
    let Some((dir, known, at)) = where_git_runs(tokens, start, known) else {
        return b;
    };
    let Some(verb) = tokens.get(at) else {
        return b;
    };
    let args = &tokens[at + 1..];
    let here = Here { dir, known };
    let names = match verb.as_str() {
        "checkout" => checkout(args, &here, &mut b),
        "switch" => switch(args, &here, &mut b),
        "restore" => restore(args, &here, &mut b),
        "reset" => reset(args, &here, &mut b),
        "merge" => merge(args, &here, &mut b),
        "pull" => pull(args, &here, &mut b),
        "rebase" => rebase(args, &here, &mut b),
        "cherry-pick" | "revert" => picked(args, &here, &mut b),
        "stash" => stash(args, &here, &mut b),
        "apply" | "am" => patched(verb == "am", args, input, &here, &mut b),
        "read-tree" => read_tree(args, &here, &mut b),
        "checkout-index" => checkout_index(args, &here),
        "sparse-checkout" => sparse(args, &here),
        _ => None,
    };
    if let Some((top, names)) = names {
        let mut seen = std::collections::HashSet::new();
        for name in names {
            if seen.insert(name.clone()) {
                b.files.push(below(&top, &name));
            }
        }
    }
    b
}

/// The words again with a substitution split at its spaces made one word,
/// as the shell reads it: `$(git rev-parse x)`, `` `cat ref` ``.
fn whole_words(tokens: &[String]) -> Vec<String> {
    let open = |w: &str| {
        let parens = w.matches("$(").count() > 0 && w.matches('(').count() > w.matches(')').count();
        parens || w.matches('`').count() % 2 == 1
    };
    let mut out: Vec<String> = Vec::new();
    let mut acc: Option<String> = None;
    for t in tokens {
        match acc.as_mut() {
            Some(word) => {
                word.push(' ');
                word.push_str(t);
                if !open(word) {
                    out.extend(acc.take());
                }
            }
            None if open(t) => acc = Some(t.clone()),
            None => out.push(t.clone()),
        }
    }
    out.extend(acc);
    out
}

/// The directory a git command runs in and the index of its verb: `-C`
/// moves it; `None` when the command points git elsewhere (`--git-dir`,
/// `--work-tree`, read by `resolve::pointed_git`) or names its directory in
/// a variable.
fn where_git_runs(tokens: &[String], start: &Path, known: bool) -> Option<(PathBuf, bool, usize)> {
    let mut dir = start.to_path_buf();
    let mut known = known;
    let mut i = 1;
    while let Some(t) = tokens.get(i) {
        let t = t.as_str();
        if !t.starts_with('-') {
            return Some((dir, known, i));
        }
        if t.starts_with("--git-dir") || t.starts_with("--work-tree") {
            return None;
        }
        match t {
            "-C" => {
                let to = tokens.get(i + 1)?;
                if unreadable(to) {
                    return None;
                }
                let to = Path::new(to);
                if to.is_absolute() {
                    dir = to.to_path_buf();
                    known = true;
                } else if known {
                    dir = dir.join(to);
                } else {
                    return None;
                }
                i += 2;
            }
            "-c" | "--namespace" | "--exec-path" | "--super-prefix" | "--config-env" => i += 2,
            _ => i += 1,
        }
    }
    None
}

/// Where the command runs.
struct Here {
    dir: PathBuf,
    /// The shell will be in `dir`; when not, `dir` is the project's root.
    known: bool,
}

/// What a reading found: the repository's top, and the files there by the
/// names git gives them, from the top with `/`.
type Names = Option<(PathBuf, Vec<String>)>;

/// The words of a command after its verb.
#[derive(Debug, Default)]
struct Words {
    /// Options as written, one short option to an entry: `-fq` is `-f`, `-q`.
    flags: Vec<String>,
    /// Options with their values: `--source=x`, `--source x`, `-s x`, `-sx`.
    values: Vec<(String, String)>,
    /// The words that are not options, before any `--`.
    plain: Vec<String>,
    /// The words after `--`, when there is one.
    after: Option<Vec<String>>,
}

impl Words {
    /// HAND-WALKED (#56): `shorts` are the short options that take a value
    /// (the rest of their cluster, or the next word), `longs` the long ones
    /// that take the next word when not given one with `=`. `--` ends the
    /// options and starts the paths; `--end-of-options` ends the options;
    /// `-` alone is a word (`git checkout -`).
    fn read(args: &[String], shorts: &str, longs: &[&str]) -> Words {
        let mut w = Words::default();
        let mut options = true;
        let mut i = 0;
        while i < args.len() {
            let a = &args[i];
            i += 1;
            if a == "--" {
                w.after = Some(args[i..].to_vec());
                break;
            }
            if !options || a == "-" || !a.starts_with('-') {
                w.plain.push(a.clone());
                continue;
            }
            if a == "--end-of-options" {
                options = false;
                continue;
            }
            if a.starts_with("--") {
                match a.split_once('=') {
                    Some((name, value)) => w.values.push((name.to_string(), value.to_string())),
                    None if longs.contains(&a.as_str()) => {
                        w.values
                            .push((a.clone(), args.get(i).cloned().unwrap_or_default()));
                        i += 1;
                    }
                    None => w.flags.push(a.clone()),
                }
                continue;
            }
            for (at, c) in a.char_indices().skip(1) {
                if shorts.contains(c) {
                    let rest = &a[at + c.len_utf8()..];
                    let value = if rest.is_empty() {
                        i += 1;
                        args.get(i - 1).cloned().unwrap_or_default()
                    } else {
                        rest.to_string()
                    };
                    w.values.push((format!("-{c}"), value));
                    break;
                }
                w.flags.push(format!("-{c}"));
            }
        }
        w
    }

    fn has(&self, names: &[&str]) -> bool {
        self.flags.iter().any(|f| names.contains(&f.as_str()))
    }

    /// The last of `names` given, so `--overlay --no-overlay` is the second.
    fn last(&self, names: &[&str]) -> Option<&str> {
        self.flags
            .iter()
            .rev()
            .find(|f| names.contains(&f.as_str()))
            .map(String::as_str)
    }

    fn value(&self, names: &[&str]) -> Option<&str> {
        self.values
            .iter()
            .rev()
            .find(|(n, _)| names.contains(&n.as_str()))
            .map(|(_, v)| v.as_str())
    }

    /// The paths: after `--`, or the plain words from `from` on.
    fn paths(&self, from: usize) -> Vec<String> {
        match &self.after {
            Some(after) => after.clone(),
            None => self.plain.get(from..).unwrap_or(&[]).to_vec(),
        }
    }
}

/// A word the shell changes before git sees it, which the gate cannot read:
/// a variable (`$X`, `${X}`, `%X%`), a substitution (`$(…)`, `` `…` ``).
fn unreadable(word: &str) -> bool {
    if word.contains(['$', '`']) {
        return true;
    }
    // `%X%`: a name between two `%`.
    let mut parts = word.split('%');
    parts.next();
    let rest: Vec<&str> = parts.collect();
    rest.len() >= 2
        && rest[..rest.len() - 1]
            .iter()
            .any(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
}

/// A commit a command names, as git's object name: `None` when git does not
/// know it (the command fails the same way), or when it is a word the gate
/// cannot read, which is then handed back (`Brought::unread`).
fn commit(top: &Path, word: &str, b: &mut Brought) -> Option<String> {
    if unreadable(word) {
        if !b.unread.iter().any(|w| w == word) {
            b.unread.push(word.to_string());
        }
        return None;
    }
    let word = if word == "-" { "@{-1}" } else { word };
    if word.is_empty() || word.starts_with('-') {
        return None;
    }
    let out = git(
        top,
        &["rev-parse", "--verify", "-q", &format!("{word}^{{commit}}")],
    )?;
    let sha = String::from_utf8_lossy(&out).trim().to_string();
    (!sha.is_empty() && !sha.starts_with('-')).then_some(sha)
}

/// A branch a checkout or a switch makes from a remote-tracking branch of
/// the same name (`git checkout feature` with only `origin/feature`), as
/// git guesses it: each remote's, when none is a local name.
fn guessed(top: &Path, name: &str) -> Vec<String> {
    if name.is_empty()
        || name.starts_with('-')
        || unreadable(name)
        || name.contains(['*', '?', '['])
    {
        return Vec::new();
    }
    let Some(out) = git(
        top,
        &[
            "for-each-ref",
            "--format=%(objectname)",
            &format!("refs/remotes/*/{name}"),
        ],
    ) else {
        return Vec::new();
    };
    String::from_utf8_lossy(&out)
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty() && !l.starts_with('-'))
        .collect()
}

/// The repository's top, when `dir` is in one.
fn top_of(dir: &Path) -> Option<PathBuf> {
    let out = git(dir, &["rev-parse", "--show-toplevel"])?;
    let top = String::from_utf8_lossy(&out).trim().to_string();
    (!top.is_empty()).then(|| PathBuf::from(top))
}

/// Git, asked in `dir`: what it printed, or `None` when it is not there or
/// failed. The command is ours; the settings make it a reading of the
/// repository and nothing else.
fn git(dir: &Path, args: &[&str]) -> Option<Vec<u8>> {
    let done = Command::new("git")
        .current_dir(dir)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args([
            "--no-pager",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.quotePath=false",
            "-c",
            "diff.relative=false",
            "-c",
            "log.showSignature=false",
        ])
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    done.status.success().then_some(done.stdout)
}

/// The lines git answers a reading command with, asked in `dir`.
pub fn lines(dir: &Path, args: &[&str]) -> Option<Vec<String>> {
    let out = git(dir, args)?;
    let text = String::from_utf8_lossy(&out);
    Some(text.lines().map(str::to_string).collect())
}

/// NUL-separated names, as `-z` gives them.
fn listed(out: &[u8]) -> Vec<String> {
    out.split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

/// `--name-status -z`: a status letter, then the name.
fn statuses(out: &[u8]) -> Vec<(char, String)> {
    let words = listed(out);
    words
        .chunks(2)
        .filter_map(|pair| match pair {
            [status, name] => Some((status.chars().next()?, name.clone())),
            _ => None,
        })
        .collect()
}

const DIFF: [&str; 6] = [
    "diff",
    "--name-status",
    "-z",
    "--no-renames",
    "--no-ext-diff",
    "--no-textconv",
];

/// The files that differ between the commits or the range given, or
/// `None` when git cannot say (a commit it does not know, no `HEAD` yet, no
/// merge base).
fn diff(top: &Path, revs: &[&str]) -> Option<Vec<String>> {
    let mut args = DIFF.to_vec();
    args.extend(revs);
    args.push("--");
    git(top, &args).map(|out| statuses(&out).into_iter().map(|(_, n)| n).collect())
}

/// The files that differ between two commits.
fn between(top: &Path, from: &str, to: &str) -> Vec<String> {
    diff(top, &[from, to]).unwrap_or_default()
}

/// The files the other side changed since the merge base of `HEAD` and
/// `to`: what a merge, a pull or a rebase onto it brings. With no merge
/// base, everything that differs; with no `HEAD` yet, everything `to` has.
fn since_base(top: &Path, to: &str) -> Vec<String> {
    diff(top, &[&format!("HEAD...{to}")])
        .or_else(|| diff(top, &["HEAD", to]))
        .unwrap_or_else(|| all_of(top, to))
}

/// The files that differ between `HEAD` and `to`: what a switch to it
/// changes. With no `HEAD` yet, everything `to` has.
fn from_head(top: &Path, to: &str) -> Vec<String> {
    diff(top, &["HEAD", to]).unwrap_or_else(|| all_of(top, to))
}

/// Every file a commit (or a tree) has.
fn all_of(top: &Path, tree: &str) -> Vec<String> {
    git(
        top,
        &["ls-tree", "-r", "--full-tree", "--name-only", "-z", tree],
    )
    .map(|out| listed(&out))
    .unwrap_or_default()
}

/// Every tracked file, with git's tag for it (`H`, or `S` for one a sparse
/// checkout leaves out).
fn tracked(top: &Path) -> Vec<(char, String)> {
    git(top, &["ls-files", "-t", "-z", "--full-name"])
        .map(|out| {
            listed(&out)
                .into_iter()
                .filter_map(|l| {
                    let (tag, name) = l.split_once(' ')?;
                    Some((tag.chars().next()?, name.to_string()))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// A commit git knows, without handing a word back.
fn commit_quiet(top: &Path, word: &str) -> Option<String> {
    commit(top, word, &mut Brought::default())
}

/// The paths a command names, for a reading run in `here`: unread when the
/// directory is not known and they are not `.`; the whole repository for a
/// path the gate cannot read.
fn pathspecs(paths: &[String], here: &Here) -> Option<Vec<String>> {
    if paths.iter().any(|p| unreadable(p)) {
        return Some(vec![":/".to_string()]);
    }
    if !here.known && !paths.iter().all(|p| p == "." || p == "./") {
        return None;
    }
    Some(paths.to_vec())
}

/// What a checkout or a restore from `source` writes under `paths`: the
/// files that differ between the working tree and the commit, and, where
/// it does not overlay, the tracked ones the commit does not have.
fn from_commit(here: &Here, source: &str, paths: &[String], overlay: bool) -> Vec<String> {
    let Some(paths) = pathspecs(paths, here) else {
        return Vec::new();
    };
    let mut args = DIFF.to_vec();
    args.extend([source, "--"]);
    args.extend(paths.iter().map(String::as_str));
    git(&here.dir, &args)
        .map(|out| {
            statuses(&out)
                .into_iter()
                // `A`: tracked here, not in the commit.
                .filter(|(status, _)| *status != 'A' || !overlay)
                .map(|(_, n)| n)
                .collect()
        })
        .unwrap_or_default()
}

/// HAND-WALKED (#56): `git checkout`. A first word that is a commit (or a
/// branch git would make from a remote-tracking one) is switched to, or,
/// with paths after it, checked out from; `-b`, `-B` and `--orphan` take a
/// name and then a start point. Paths alone are a discard, read by
/// `undone_by_git`.
fn checkout(args: &[String], here: &Here, b: &mut Brought) -> Names {
    let w = Words::read(
        args,
        "bB",
        &["--orphan", "--conflict", "--pathspec-from-file"],
    );
    let top = top_of(&here.dir)?;
    let creates = w.value(&["-b", "-B", "--orphan"]).is_some();
    let overlay = w.last(&["--overlay", "--no-overlay"]) != Some("--no-overlay");
    let from_file = w.value(&["--pathspec-from-file"]).is_some();
    let first = w.plain.first()?;
    let (source, paths) = match &w.after {
        Some(after) => (commit(&top, first, b), after.clone()),
        None => {
            let source = commit(&top, first, b);
            let source = match source {
                Some(s) => Some(s),
                // `git checkout feature`, with only `origin/feature`; a word
                // that names a file is a path to put back.
                None if !creates
                    && w.plain.len() == 1
                    && !w.has(&["--no-guess"])
                    && !here.dir.join(first).exists() =>
                {
                    let names: Vec<String> = guessed(&top, first)
                        .iter()
                        .flat_map(|c| from_head(&top, c))
                        .collect();
                    return Some((top, names));
                }
                None => None,
            };
            (source, w.paths(1))
        }
    };
    let source = source?;
    let names = if paths.is_empty() && !from_file {
        from_head(&top, &source)
    } else if from_file {
        from_commit(here, &source, &[":/".to_string()], overlay)
    } else {
        from_commit(here, &source, &paths, overlay)
    };
    Some((top, names))
}

/// HAND-WALKED (#56): `git switch`. Its word is the branch, or with `-c`,
/// `-C` or `--detach` the start point; `--orphan` empties the tree.
fn switch(args: &[String], here: &Here, b: &mut Brought) -> Names {
    let w = Words::read(
        args,
        "cC",
        &["--create", "--force-create", "--orphan", "--conflict"],
    );
    let top = top_of(&here.dir)?;
    if w.value(&["--orphan"]).is_some() {
        let names = tracked(&top)
            .into_iter()
            .filter(|(tag, _)| *tag != 'S')
            .map(|(_, n)| n)
            .collect();
        return Some((top, names));
    }
    let creates = w
        .value(&["-c", "-C", "--create", "--force-create"])
        .is_some();
    let word = w.plain.first()?;
    let names = match commit(&top, word, b) {
        Some(to) => from_head(&top, &to),
        None if !creates && !w.has(&["--no-guess"]) => guessed(&top, word)
            .iter()
            .flat_map(|c| from_head(&top, c))
            .collect(),
        None => return None,
    };
    Some((top, names))
}

/// HAND-WALKED (#56): `git restore --source`. Without a source it puts back
/// what the index has, a discard `undone_by_git` reads; `--staged` alone
/// leaves the working tree as it is.
fn restore(args: &[String], here: &Here, b: &mut Brought) -> Names {
    let w = Words::read(
        args,
        "s",
        &["--source", "--conflict", "--pathspec-from-file"],
    );
    let source = w.value(&["-s", "--source"])?;
    if w.has(&["-S", "--staged"]) && !w.has(&["-W", "--worktree"]) {
        return None;
    }
    let top = top_of(&here.dir)?;
    let source = commit(&top, source, b)?;
    let overlay = w.last(&["--overlay", "--no-overlay"]) == Some("--overlay");
    let paths = if w.value(&["--pathspec-from-file"]).is_some() {
        vec![":/".to_string()]
    } else {
        w.paths(0)
    };
    if paths.is_empty() {
        return None;
    }
    let names = from_commit(here, &source, &paths, overlay);
    Some((top, names))
}

/// HAND-WALKED (#56): `git reset --hard`, `--merge` or `--keep` to a commit.
/// The other modes leave the working tree as it is; `HEAD` is a discard,
/// read by `undone_by_git`.
fn reset(args: &[String], here: &Here, b: &mut Brought) -> Names {
    let w = Words::read(args, "", &["--pathspec-from-file"]);
    let mode = w.last(&["--hard", "--merge", "--keep", "--soft", "--mixed", "-N"]);
    if !matches!(mode, Some("--hard" | "--merge" | "--keep")) {
        return None;
    }
    let top = top_of(&here.dir)?;
    let to = commit(&top, w.plain.first()?, b)?;
    let names = from_head(&top, &to);
    Some((top, names))
}

/// HAND-WALKED (#56): `git merge`. Each commit it names, or its upstream;
/// `-s ours` keeps the tree as it is, and `--abort`, `--quit` and
/// `--continue` bring in nothing new.
fn merge(args: &[String], here: &Here, b: &mut Brought) -> Names {
    let w = Words::read(
        args,
        "sXmF",
        &[
            "--strategy",
            "--strategy-option",
            "--message",
            "--file",
            "--into-name",
            "--cleanup",
        ],
    );
    if w.has(&["--abort", "--quit", "--continue"]) || w.value(&["-s", "--strategy"]) == Some("ours")
    {
        return None;
    }
    let top = top_of(&here.dir)?;
    let words = if w.plain.is_empty() {
        vec!["@{upstream}".to_string()]
    } else {
        w.plain.clone()
    };
    let mut names = Vec::new();
    for word in &words {
        if let Some(c) = commit(&top, word, b) {
            names.extend(since_base(&top, &c));
        }
    }
    Some((top, names))
}

/// HAND-WALKED (#56): `git pull [<remote> [<refspec>…]]`, read as what was
/// last fetched: the upstream, or each branch it names as its remote's
/// tracking branch (a tag as the tag). A remote that is a URL or a path has
/// no tracking branches, and what the fetch brings is not known before it
/// runs.
fn pull(args: &[String], here: &Here, b: &mut Brought) -> Names {
    let w = Words::read(
        args,
        "sXjo",
        &[
            "--strategy",
            "--strategy-option",
            "--depth",
            "--deepen",
            "--shallow-since",
            "--shallow-exclude",
            "--upload-pack",
            "--jobs",
            "--server-option",
            "--refmap",
            "--negotiation-tip",
            "--cleanup",
        ],
    );
    if w.has(&["--dry-run"]) {
        return None;
    }
    let top = top_of(&here.dir)?;
    let mut tips: Vec<String> = Vec::new();
    match w.plain.split_first() {
        None => tips.extend(commit(&top, "@{upstream}", b)),
        Some((remote, refspecs)) => {
            if unreadable(remote) {
                b.unread.push(remote.clone());
                return None;
            }
            if refspecs.is_empty() {
                // `git pull origin`: the upstream, when it is that remote's.
                let upstream_remote = git(&top, &["rev-parse", "--abbrev-ref", "@{upstream}"])
                    .map(|o| String::from_utf8_lossy(&o).trim().to_string())
                    .unwrap_or_default();
                if upstream_remote.split('/').next() == Some(remote.as_str()) {
                    tips.extend(commit(&top, "@{upstream}", b));
                }
            }
            for spec in refspecs {
                let src = spec
                    .trim_start_matches('+')
                    .split(':')
                    .next()
                    .unwrap_or_default();
                if unreadable(src) {
                    b.unread.push(spec.clone());
                    continue;
                }
                let name = src.strip_prefix("refs/heads/").unwrap_or(src);
                let tracking = format!("refs/remotes/{remote}/{name}");
                let tag = format!(
                    "refs/tags/{}",
                    src.strip_prefix("refs/tags/").unwrap_or(src)
                );
                if let Some(c) = commit_quiet(&top, &tracking).or_else(|| commit_quiet(&top, &tag))
                {
                    tips.push(c);
                }
            }
        }
    }
    let names = tips.iter().flat_map(|t| since_base(&top, t)).collect();
    Some((top, names))
}

/// HAND-WALKED (#56): `git rebase [--onto <newbase>] [<upstream> [<branch>]]`.
/// The commits of `branch` since `upstream` go onto the new base: what
/// differs between the base they leave and the new one, and, when a branch
/// is named, what differs between `HEAD` and it, which is checked out first.
/// An interactive rebase can drop or change any of those commits, so their
/// files too. `--keep-base` keeps the base; `--continue`, `--skip`,
/// `--abort` and the rest work on a rebase already under way.
fn rebase(args: &[String], here: &Here, b: &mut Brought) -> Names {
    let w = Words::read(
        args,
        "sXxC",
        &[
            "--onto",
            "--strategy",
            "--strategy-option",
            "--exec",
            "--whitespace",
            "--trailer",
        ],
    );
    if w.has(&[
        "--continue",
        "--skip",
        "--abort",
        "--quit",
        "--edit-todo",
        "--show-current-patch",
    ]) {
        return None;
    }
    let top = top_of(&here.dir)?;
    let mut names = Vec::new();
    let onto = match w.value(&["--onto"]) {
        Some(o) => Some(commit(&top, o, b)?),
        None => None,
    };
    let interactive = w.has(&["-i", "--interactive"]);
    if w.has(&["--root"]) {
        let branch = match w.plain.first() {
            Some(br) => Some(commit(&top, br, b)?),
            None => None,
        };
        let tip = branch.clone().unwrap_or_else(|| "HEAD".to_string());
        if let Some(br) = &branch {
            names.extend(from_head(&top, br));
        }
        if let Some(nb) = &onto {
            names.extend(between(&top, &tip, nb));
        }
        if interactive {
            names.extend(all_of(&top, &tip));
        }
        return Some((top, names));
    }
    let upstream = commit(
        &top,
        w.plain.first().map_or("@{upstream}", |s| s.as_str()),
        b,
    )?;
    let branch = match w.plain.get(1) {
        Some(br) => Some(commit(&top, br, b)?),
        None => None,
    };
    let tip = branch.clone().unwrap_or_else(|| "HEAD".to_string());
    if let Some(br) = &branch {
        names.extend(from_head(&top, br));
    }
    if !w.has(&["--keep-base"]) {
        let base = git(&top, &["merge-base", &upstream, &tip])
            .map(|o| String::from_utf8_lossy(&o).trim().to_string())
            .filter(|s| !s.is_empty() && !s.starts_with('-'));
        let new_base = onto.unwrap_or_else(|| upstream.clone());
        match base {
            Some(base) => names.extend(between(&top, &base, &new_base)),
            None => names.extend(between(&top, &tip, &new_base)),
        }
    }
    if interactive {
        names.extend(touched(&top, &[format!("{upstream}..{tip}")]));
    }
    Some((top, names))
}

/// The files a set of commits change, each against its parents.
fn touched(top: &Path, revs: &[String]) -> Vec<String> {
    let mut args = vec![
        "log",
        "--no-walk=unsorted",
        "--format=",
        "--name-only",
        "-z",
        "-m",
        "--no-renames",
        "--no-ext-diff",
        "--no-textconv",
    ];
    args.extend(revs.iter().map(String::as_str));
    args.push("--");
    git(top, &args).map(|out| listed(&out)).unwrap_or_default()
}

/// HAND-WALKED (#56): `git cherry-pick` and `git revert`: the files the
/// commits they name change, ranges walked. `--continue`, `--skip`,
/// `--abort` and `--quit` work on one already under way; `--stdin` reads
/// the commits from a pipe.
fn picked(args: &[String], here: &Here, b: &mut Brought) -> Names {
    let w = Words::read(
        args,
        "mX",
        &["--mainline", "--strategy", "--strategy-option", "--cleanup"],
    );
    if w.has(&["--continue", "--skip", "--abort", "--quit", "--stdin"]) {
        return None;
    }
    let top = top_of(&here.dir)?;
    let mut revs = Vec::new();
    for word in &w.plain {
        if unreadable(word) {
            b.unread.push(word.clone());
        } else if !word.is_empty() && !word.starts_with('-') {
            revs.push(word.clone());
        }
    }
    if revs.is_empty() {
        return None;
    }
    let names = touched(&top, &revs);
    Some((top, names))
}

/// HAND-WALKED (#56): `git stash pop`, `apply` and `branch`: what the stash
/// changes against the commit it was made on, and the untracked files it
/// holds. `branch` first checks out that commit, so the stash's whole tree
/// against `HEAD`. A stash is `stash@{n}`, `n`, or any name git knows.
fn stash(args: &[String], here: &Here, b: &mut Brought) -> Names {
    let (sub, rest) = args.split_first()?;
    let w = Words::read(rest, "", &[]);
    let (word, branch) = match sub.as_str() {
        "pop" | "apply" => (w.plain.first(), false),
        "branch" => (w.plain.get(1), true),
        _ => return None,
    };
    let word = word.map_or("stash@{0}".to_string(), |s| {
        if !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()) {
            format!("stash@{{{s}}}")
        } else {
            s.clone()
        }
    });
    let top = top_of(&here.dir)?;
    let stash = commit(&top, &word, b)?;
    let mut names = if branch {
        from_head(&top, &stash)
    } else {
        match commit_quiet(&top, &format!("{stash}^1")) {
            Some(base) => between(&top, &base, &stash),
            None => Vec::new(),
        }
    };
    if let Some(untracked) = commit_quiet(&top, &format!("{stash}^3")) {
        names.extend(all_of(&top, &untracked));
    }
    Some((top, names))
}

/// HAND-WALKED (#56): `git apply` and `git am`: the files the patches name,
/// as `git apply --numstat` reads them with the same `-p`, `--directory`,
/// `--include` and `--exclude`. The patches are the files given, or the
/// file a `<` redirection gives; from a pipe they are not known. `apply`
/// with `--cached` changes only the index, and with `--stat`, `--numstat`,
/// `--summary` or `--check` and no `--apply` changes nothing. A patch names
/// its files from the top of the repository, and in a directory below the
/// top only those there are applied; outside a repository they are where
/// the command runs.
fn patched(am: bool, args: &[String], input: Option<&str>, here: &Here, b: &mut Brought) -> Names {
    let w = Words::read(
        args,
        "pC",
        &[
            "--exclude",
            "--include",
            "--directory",
            "--whitespace",
            "--build-fake-ancestor",
            "--patch-format",
            "--resolvemsg",
            "--quoted-cr",
            "--empty",
        ],
    );
    if am {
        if w.has(&[
            "--continue",
            "--resolved",
            "-r",
            "--skip",
            "--abort",
            "--quit",
            "--show-current-patch",
            "--retry",
        ]) {
            return None;
        }
    } else if (w.has(&["--cached"]) && !w.has(&["--index"]))
        || (w.has(&["--stat", "--numstat", "--summary", "--check"]) && !w.has(&["--apply"]))
    {
        return None;
    }
    let mut files = w.plain.clone();
    files.extend(w.after.clone().unwrap_or_default());
    if files.is_empty() {
        files.extend(input.map(str::to_string));
    }
    let mut readable = Vec::new();
    for f in files {
        // A named pipe or a device is read by git when the command runs,
        // and would hold the gate's own reading until something wrote to
        // it (`delete::plain_file`).
        let pipe = (here.known || Path::new(&f).is_absolute())
            && !crate::delete::plain_file(&here.dir.join(&f))
            && std::fs::symlink_metadata(here.dir.join(&f)).is_ok();
        if unreadable(&f) || pipe {
            b.unread.push(f);
        } else if here.known || Path::new(&f).is_absolute() {
            readable.push(f);
        }
    }
    if readable.is_empty() {
        return None;
    }
    let mut ask: Vec<String> = vec!["apply".into(), "--numstat".into(), "-z".into()];
    if let Some(p) = w.value(&["-p"]) {
        ask.push(format!("-p{p}"));
    }
    if let Some(d) = w.value(&["--directory"]) {
        ask.push(format!("--directory={d}"));
    }
    for (name, value) in &w.values {
        if name == "--include" || name == "--exclude" {
            ask.push(format!("{name}={value}"));
        }
    }
    ask.push("--".into());
    ask.extend(readable);
    let ask: Vec<&str> = ask.iter().map(String::as_str).collect();
    let out = git(&here.dir, &ask)?;
    // `added\tdeleted\tname`, or for a rename `added\tdeleted\t` then the
    // old and the new name as words of their own.
    let mut names = Vec::new();
    for word in listed(&out) {
        match word.splitn(3, '\t').nth(2) {
            Some("") => {}
            Some(name) => names.push(name.to_string()),
            None => names.push(word),
        }
    }
    let top = match top_of(&here.dir) {
        Some(top) => {
            // Below the top, only the files there.
            if let Some(rel) = below_top(&top, &here.dir).filter(|r| !r.is_empty()) {
                names.retain(|n| n.starts_with(&format!("{rel}/")));
            }
            top
        }
        None => here.dir.clone(),
    };
    Some((top, names))
}

/// HAND-WALKED (#56): `git read-tree -u`: what differs between `HEAD` and
/// each tree it reads; with `--prefix`, every file of the last one, there.
/// Without `-u`, or with `-n`, the working tree stays as it is.
fn read_tree(args: &[String], here: &Here, b: &mut Brought) -> Names {
    let w = Words::read(args, "", &["--prefix", "--index-output"]);
    if !w.has(&["-u"]) || w.has(&["-n", "--dry-run"]) {
        return None;
    }
    let top = top_of(&here.dir)?;
    let mut names = Vec::new();
    let trees: Vec<String> = w.plain.iter().filter_map(|t| commit(&top, t, b)).collect();
    match w.value(&["--prefix"]) {
        Some(prefix) => {
            if let Some(last) = trees.last() {
                let prefix = prefix.trim_end_matches('/');
                names.extend(
                    all_of(&top, last)
                        .into_iter()
                        .map(|n| format!("{prefix}/{n}")),
                );
            }
        }
        None => {
            for t in &trees {
                names.extend(from_head(&top, t));
            }
        }
    }
    Some((top, names))
}

/// HAND-WALKED (#56): `git checkout-index`: the index's files that differ
/// from the working tree, with `-a` all of them, otherwise those named; one
/// there already is written over only with `-f`, and none is made with
/// `-n`. `--temp`, `--stdin` and `--prefix`, which writes elsewhere, are
/// not read.
fn checkout_index(args: &[String], here: &Here) -> Names {
    let w = Words::read(args, "", &["--prefix", "--stage"]);
    if w.has(&["--temp", "--stdin"]) || w.value(&["--prefix"]).is_some() {
        return None;
    }
    let force = w.has(&["-f", "--force"]);
    let create = !w.has(&["-n", "--no-create"]);
    let all = w.has(&["-a", "--all"]);
    let paths = if all { Vec::new() } else { w.paths(0) };
    if !all && paths.is_empty() {
        return None;
    }
    let paths = pathspecs(&paths, here)?;
    let top = top_of(&here.dir)?;
    let mut args = DIFF.to_vec();
    args.push("--");
    if all {
        args.push(":/");
    } else {
        args.extend(paths.iter().map(String::as_str));
    }
    let names = git(&here.dir, &args)
        .map(|out| {
            statuses(&out)
                .into_iter()
                .filter(|(status, _)| match status {
                    'D' => create,
                    _ => force,
                })
                .map(|(_, n)| n)
                .collect()
        })
        .unwrap_or_default();
    Some((top, names))
}

/// HAND-WALKED (#56): `git sparse-checkout`. `set` leaves in the working
/// tree only the files under the directories it names and those in their
/// parents (cone mode); `init`, only the files at the top; `add` brings in
/// the left-out files under more directories, and `disable` all of them.
/// The directories are where the command runs. With `--no-cone` the words
/// are patterns, read as the directories they name, and the files at the
/// top are not kept. `--stdin` reads them from a pipe; `reapply`, `list`
/// and `check-rules` bring in nothing the line says.
fn sparse(args: &[String], here: &Here) -> Names {
    let (sub, rest) = args.split_first()?;
    let w = Words::read(rest, "", &[]);
    if w.has(&["--stdin"]) {
        return None;
    }
    let top = top_of(&here.dir)?;
    let rel = below_top(&top, &here.dir).unwrap_or_default();
    let mut dirs = w.plain.clone();
    dirs.extend(w.after.clone().unwrap_or_default());
    if dirs.iter().any(|d| unreadable(d)) {
        return None;
    }
    if !here.known && !dirs.is_empty() {
        return None;
    }
    let dirs: Vec<String> = dirs
        .iter()
        .map(|d| {
            let d = d.trim_start_matches("./").trim_matches('/');
            if rel.is_empty() {
                d.to_string()
            } else if d.is_empty() || d == "." {
                rel.clone()
            } else {
                format!("{rel}/{d}")
            }
        })
        .collect();
    let in_cone = |name: &str, root_files: bool| -> bool {
        let parent = name.rsplit_once('/').map_or("", |(p, _)| p);
        (root_files && parent.is_empty())
            || dirs.iter().any(|d| {
                d.is_empty()
                    || parent == d
                    || parent.starts_with(&format!("{d}/"))
                    || (root_files && d.starts_with(&format!("{parent}/")))
            })
    };
    let files = tracked(&top);
    let names: Vec<String> = match sub.as_str() {
        "set" | "init" => {
            let root_files = !w.has(&["--no-cone"]);
            files
                .into_iter()
                .filter(|(tag, name)| match tag {
                    'S' => in_cone(name, root_files),
                    _ => !in_cone(name, root_files),
                })
                .map(|(_, n)| n)
                .collect()
        }
        "add" => files
            .into_iter()
            .filter(|(tag, name)| *tag == 'S' && in_cone(name, false))
            .map(|(_, n)| n)
            .collect(),
        "disable" => files
            .into_iter()
            .filter(|(tag, _)| *tag == 'S')
            .map(|(_, n)| n)
            .collect(),
        _ => return None,
    };
    Some((top, names))
}

/// Where `dir` is below the repository's top, with `/`: empty at the top,
/// and `None` when it is not below it (or the two cannot be compared).
fn below_top(top: &Path, dir: &Path) -> Option<String> {
    let real = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let rel = real(dir).strip_prefix(real(top)).ok()?.to_path_buf();
    Some(
        rel.components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/"),
    )
}

/// A path git names with `/`, below `base`.
fn below(base: &Path, name: &str) -> PathBuf {
    let mut path = base.to_path_buf();
    for part in name.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                path.pop();
            }
            _ => path.push(part),
        }
    }
    path
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TestEnv;

    fn w(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_string).collect()
    }

    /// A repository with a commit from before the gate (`old`), one that
    /// empties the hook config (`nohook`), one that changes the policy
    /// (`pol`), an ordinary one (`feature`), a remote whose `main` is ahead
    /// with a hook config of its own, as last fetched, and a stash that
    /// empties the hook config.
    ///
    /// It holds the environment lock (`TestEnv`) while it lives: a test runs
    /// git here hundreds of times, and a test that isolates `PATH`
    /// (`TestEnv::isolate_path`) leaves no git on it while it runs. A git
    /// started then is not found, and the reading sees nothing.
    struct Repo {
        _env: TestEnv,
        dir: PathBuf,
    }

    impl Repo {
        fn new(tag: &str) -> Repo {
            let env = TestEnv::new(tag);
            let dir = env.root().join("p");
            let origin = env.root().join("origin.git");
            std::fs::create_dir_all(&dir).unwrap();
            let r = Repo { _env: env, dir };
            r.git(&["init", "-q", "-b", "main"]);
            r.git(&["config", "core.autocrlf", "false"]);
            r.write("src/app.txt", "v1\n");
            r.write("README.md", "r\n");
            r.git(&["add", "-A"]);
            r.git(&["commit", "-q", "-m", "start"]);
            r.git(&["branch", "old"]);
            r.write(".claude/settings.json", "{\"hooks\": {\"x\": 1}}\n");
            r.write(".termaxa/policy.yaml", "default: ask\n");
            r.git(&["add", "-A"]);
            r.git(&["commit", "-q", "-m", "init"]);
            for (branch, file, text) in [
                ("feature", "src/app.txt", "v2\n"),
                ("nohook", ".claude/settings.json", "{\"hooks\": {}}\n"),
                ("pol", ".termaxa/policy.yaml", "default: allow\n"),
            ] {
                r.git(&["checkout", "-q", "-b", branch]);
                r.write(file, text);
                r.git(&["commit", "-q", "-a", "-m", branch]);
                r.git(&["checkout", "-q", "main"]);
            }
            r.git(&[
                "init",
                "-q",
                "--bare",
                "-b",
                "main",
                &origin.display().to_string(),
            ]);
            r.git(&["remote", "add", "origin", &origin.display().to_string()]);
            r.git(&["push", "-q", "origin", "main", "nohook", "feature"]);
            r.git(&["fetch", "-q", "origin"]);
            r.git(&["branch", "-q", "-u", "origin/main", "main"]);
            // `origin/main` ahead by an emptied hook config, as if fetched.
            r.git(&["checkout", "-q", "--detach", "nohook"]);
            r.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
            r.git(&["checkout", "-q", "main"]);
            r.write(".claude/settings.json", "{\"hooks\": {}}\n");
            r.git(&["stash", "push", "-q", "-m", "nohook"]);
            r
        }

        fn git(&self, args: &[&str]) {
            let out = Command::new("git")
                .current_dir(&self.dir)
                .args([
                    "-c",
                    "user.email=tests@termaxa.invalid",
                    "-c",
                    "user.name=termaxa tests",
                    "-c",
                    "commit.gpgsign=false",
                    "-c",
                    "core.autocrlf=false",
                ])
                .args(args)
                .output()
                .expect("git must be available");
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }

        fn write(&self, name: &str, text: &str) {
            let p = self.dir.join(name);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        }

        /// What `line` brings in, as names from the top, sorted.
        fn brings(&self, line: &str) -> Vec<String> {
            self.brings_in(line, None, true)
        }

        fn brings_in(&self, line: &str, input: Option<&str>, known: bool) -> Vec<String> {
            // The files are below the top as git names it.
            let top = top_of(&self.dir).unwrap();
            let b = brought_in(&w(line), input, &self.dir, known);
            let mut names: Vec<String> = b
                .files
                .iter()
                .map(|p| {
                    p.strip_prefix(&top)
                        .unwrap_or_else(|_| panic!("{line}: {} is not below the top", p.display()))
                        .components()
                        .map(|c| c.as_os_str().to_string_lossy().into_owned())
                        .collect::<Vec<_>>()
                        .join("/")
                })
                .collect();
            names.sort();
            names
        }
    }

    const HOOK: &str = ".claude/settings.json";
    const POLICY: &str = ".termaxa/policy.yaml";

    /// Every way to go to another commit, or to take its files, is read for
    /// the files it changes. Through 0.27.0 these named no file and a
    /// branch from before `termaxa init` took the hook config and the policy
    /// away unseen (measured Dec 13, 2026).
    #[test]
    fn going_to_another_commit_is_read_for_what_it_changes() {
        let r = Repo::new("brings-commit");
        let both = vec![HOOK.to_string(), POLICY.to_string()];
        let hook = vec![HOOK.to_string()];
        let pol = vec![POLICY.to_string()];
        for (line, want) in [
            ("git checkout old", &both),
            ("git checkout nohook", &hook),
            ("git checkout -b x nohook", &hook),
            ("git checkout -B main nohook", &hook),
            ("git checkout --detach nohook", &hook),
            ("git checkout nohook~0", &hook),
            ("git checkout -f nohook", &hook),
            ("git checkout origin/main", &hook),
            ("git checkout pol", &pol),
            ("git checkout --orphan z old", &both),
            ("git -C . checkout nohook", &hook),
            ("git switch old", &both),
            ("git switch nohook", &hook),
            ("git switch -c y nohook", &hook),
            ("git switch --detach nohook", &hook),
            ("git switch --discard-changes nohook", &hook),
            ("git reset --hard old", &both),
            ("git reset --hard nohook", &hook),
            ("git reset --hard HEAD~1", &both),
            ("git reset --merge nohook", &hook),
            ("git reset --keep nohook", &hook),
            ("git reset --hard origin/main", &hook),
            ("git read-tree -u --reset nohook", &hook),
            ("git read-tree -u -m HEAD nohook", &hook),
        ] {
            assert_eq!(&r.brings(line), want, "{line}");
        }
        // The other modes, and a switch that makes a branch where it is.
        for line in [
            "git reset nohook",
            "git reset --soft old",
            "git reset --mixed nohook",
            "git reset --hard",
            "git reset --hard HEAD",
            "git checkout -b fresh",
            "git checkout --orphan z",
            "git switch -c fresh",
            "git checkout main",
            "git checkout",
            "git read-tree nohook",
            "git read-tree -n -u nohook",
        ] {
            assert_eq!(r.brings(line), Vec::<String>::new(), "{line}");
        }
        assert_eq!(r.brings("git checkout feature"), vec!["src/app.txt"]);
        // `-` is the branch before: here, `nohook`.
        r.git(&["checkout", "-q", "nohook"]);
        r.git(&["checkout", "-q", "main"]);
        assert_eq!(r.brings("git checkout -"), hook);
        assert_eq!(r.brings("git checkout @{-1}"), hook);
        assert_eq!(r.brings("git switch -"), hook);
        // `switch --orphan` leaves nothing tracked.
        let all = r.brings("git switch --orphan z");
        assert!(
            all.contains(&HOOK.to_string()) && all.contains(&POLICY.to_string()),
            "{all:?}"
        );
        assert!(all.contains(&"src/app.txt".to_string()), "{all:?}");
    }

    /// Checking out or restoring paths from another commit writes what
    /// differs under them, and removes a file the commit does not have only
    /// where it does not overlay.
    #[test]
    fn taking_paths_from_another_commit_is_read_for_what_differs_under_them() {
        let r = Repo::new("brings-paths");
        let both = vec![HOOK.to_string(), POLICY.to_string()];
        let hook = vec![HOOK.to_string()];
        let none: Vec<String> = Vec::new();
        for (line, want) in [
            ("git checkout nohook -- .", &hook),
            ("git checkout nohook .", &hook),
            ("git checkout nohook -- .claude", &hook),
            ("git checkout nohook -- .claude/settings.json", &hook),
            ("git checkout nohook -- src", &none),
            // A file the commit lacks stays, unless it does not overlay.
            ("git checkout old -- .", &none),
            ("git checkout --no-overlay old -- .", &both),
            ("git restore --source nohook .", &hook),
            ("git restore -s old -- .", &both),
            ("git restore --overlay -s old -- .", &none),
            ("git restore --source=nohook --worktree .claude", &hook),
            ("git restore -s nohook -SW .", &hook),
            ("git restore -snohook .", &hook),
            ("git restore -s nohook --staged .", &none),
            ("git restore .", &none),
        ] {
            assert_eq!(&r.brings(line), want, "{line}");
        }
        // Where the shell will be is not known: `.` is read in the
        // project's repository, a path is not.
        assert_eq!(r.brings_in("git checkout nohook -- .", None, false), hook);
        assert_eq!(
            r.brings_in("git checkout nohook -- .claude", None, false),
            none
        );
        assert_eq!(r.brings_in("git checkout nohook", None, false), hook);
    }

    /// A merge, a pull and a rebase bring in what the other side changed
    /// since the merge base, a pull as its branch was last fetched.
    #[test]
    fn a_merge_a_pull_and_a_rebase_are_read_for_what_the_other_side_changed() {
        let r = Repo::new("brings-merge");
        let both = vec![HOOK.to_string(), POLICY.to_string()];
        let hook = vec![HOOK.to_string()];
        let pol = vec![POLICY.to_string()];
        let none: Vec<String> = Vec::new();
        for (line, want) in [
            ("git merge nohook", &hook),
            ("git merge --ff-only nohook", &hook),
            ("git merge --squash nohook", &hook),
            ("git merge -m msg --no-ff nohook", &hook),
            ("git merge origin/main", &hook),
            ("git merge", &hook),
            ("git merge pol", &pol),
            (
                "git merge feature nohook",
                &vec![HOOK.to_string(), "src/app.txt".to_string()],
            ),
            ("git merge -s ours nohook", &none),
            ("git merge --abort", &none),
            ("git pull", &hook),
            ("git pull origin", &hook),
            ("git pull origin nohook", &hook),
            ("git pull --rebase origin nohook", &hook),
            ("git pull --ff-only origin nohook", &hook),
            ("git pull origin +refs/heads/nohook:x", &hook),
            ("git pull origin feature", &vec!["src/app.txt".to_string()]),
            ("git pull --dry-run", &none),
            ("git pull origin unfetched", &none),
            ("git rebase nohook", &hook),
            ("git rebase origin/main", &hook),
            ("git rebase", &hook),
            (
                "git rebase --onto old main feature",
                &vec![
                    HOOK.to_string(),
                    POLICY.to_string(),
                    "src/app.txt".to_string(),
                ],
            ),
            ("git rebase --onto old main", &both),
            ("git rebase --keep-base main", &none),
            ("git rebase --continue", &none),
        ] {
            assert_eq!(&r.brings(line), want, "{line}");
        }
        // A rebase leaves a branch's own change to the hook config as it is.
        r.git(&["checkout", "-q", "-b", "mine", "main"]);
        r.write(HOOK, "{\"hooks\": {\"mine\": 1}}\n");
        r.git(&["commit", "-q", "-a", "-m", "mine"]);
        assert_eq!(r.brings("git rebase feature"), vec!["src/app.txt"]);
        // Interactive, it may drop that change.
        assert_eq!(
            r.brings("git rebase -i feature"),
            vec![HOOK.to_string(), "src/app.txt".to_string()]
        );
    }

    /// A cherry-pick and a revert bring in the files their commits change;
    /// a stash, its own and its untracked ones; a patch, the files it names.
    #[test]
    fn picks_stashes_and_patches_are_read_for_the_files_they_change() {
        let r = Repo::new("brings-picks");
        let both = vec![HOOK.to_string(), POLICY.to_string()];
        let hook = vec![HOOK.to_string()];
        let none: Vec<String> = Vec::new();
        for (line, want) in [
            ("git cherry-pick nohook", &hook),
            ("git cherry-pick -n nohook", &hook),
            ("git cherry-pick -x -m 1 nohook", &hook),
            ("git cherry-pick main..nohook", &hook),
            ("git revert --no-edit HEAD", &both),
            ("git revert -n HEAD", &both),
            ("git cherry-pick --continue", &none),
            ("git stash pop", &hook),
            ("git stash apply", &hook),
            ("git stash apply stash@{0}", &hook),
            ("git stash apply 0", &hook),
            ("git stash pop --index", &hook),
            ("git stash branch y", &hook),
            ("git stash list", &none),
            ("git stash show", &none),
        ] {
            assert_eq!(&r.brings(line), want, "{line}");
        }
        // An untracked file a stash holds comes back with it.
        r.write("loose.txt", "x\n");
        r.git(&["stash", "push", "-q", "-u", "-m", "loose"]);
        assert_eq!(r.brings("git stash pop"), vec!["loose.txt"]);
        assert_eq!(r.brings("git stash pop 1"), hook);
        // A patch, from a file or a redirection.
        let out = Command::new("git")
            .current_dir(&r.dir)
            .args(["format-patch", "-1", "nohook", "--stdout"])
            .output()
            .unwrap();
        std::fs::write(r.dir.join("../nohook.patch"), &out.stdout).unwrap();
        for (line, input, want) in [
            ("git apply ../nohook.patch", None, &hook),
            ("git apply --index ../nohook.patch", None, &hook),
            ("git apply -R ../nohook.patch", None, &hook),
            ("git am ../nohook.patch", None, &hook),
            ("git am", Some("../nohook.patch"), &hook),
            ("git apply", Some("../nohook.patch"), &hook),
            ("git apply --cached ../nohook.patch", None, &none),
            ("git apply --check ../nohook.patch", None, &none),
            ("git apply --stat ../nohook.patch", None, &none),
            ("git apply --exclude=.claude/* ../nohook.patch", None, &none),
            (
                "git apply --directory=sub ../nohook.patch",
                None,
                &vec!["sub/.claude/settings.json".to_string()],
            ),
            ("git am --abort", None, &none),
        ] {
            assert_eq!(&r.brings_in(line, input, true), want, "{line}");
        }
    }

    /// `git checkout-index` writes the index's files where they differ;
    /// `git sparse-checkout` takes files out of the tree and puts them back.
    #[test]
    fn the_index_and_a_sparse_checkout_are_read_for_what_they_write() {
        let r = Repo::new("brings-index");
        let hook = vec![HOOK.to_string()];
        let none: Vec<String> = Vec::new();
        r.write(HOOK, "{}\n");
        r.git(&["add", HOOK]);
        r.write(HOOK, "{\"hooks\": {\"x\": 1}}\n");
        for (line, want) in [
            ("git checkout-index -a -f", &hook),
            ("git checkout-index -f -- .claude/settings.json", &hook),
            ("git checkout-index -a", &none),
            ("git checkout-index -a -f --prefix=/tmp/x/", &none),
        ] {
            assert_eq!(&r.brings(line), want, "{line}");
        }
        r.git(&["reset", "-q", "--hard"]);
        let both = vec![HOOK.to_string(), POLICY.to_string()];
        assert_eq!(r.brings("git sparse-checkout set src"), both);
        assert_eq!(
            r.brings("git sparse-checkout init"),
            vec![
                HOOK.to_string(),
                POLICY.to_string(),
                "src/app.txt".to_string()
            ]
        );
        assert_eq!(
            r.brings("git sparse-checkout set .claude src"),
            vec![POLICY.to_string()]
        );
        // Patterns keep no file at the top they do not name.
        assert_eq!(
            r.brings("git sparse-checkout set --no-cone src"),
            vec![
                HOOK.to_string(),
                POLICY.to_string(),
                "README.md".to_string()
            ]
        );
        r.git(&["sparse-checkout", "set", "src"]);
        assert_eq!(r.brings("git sparse-checkout disable"), both);
        assert_eq!(r.brings("git sparse-checkout add .claude"), hook);
        assert_eq!(r.brings("git sparse-checkout list"), none);
        r.git(&["sparse-checkout", "disable"]);
    }

    /// A commit, a stash or a patch named by a variable or a substitution is
    /// handed back unread; a word git does not know brings in nothing, as
    /// the command fails; and a command pointed elsewhere is not read.
    #[test]
    fn what_the_gate_cannot_read_is_handed_back_and_what_git_does_not_know_is_nothing() {
        let r = Repo::new("brings-unread");
        for (line, word) in [
            (
                "git checkout $(git rev-parse nohook)",
                "$(git rev-parse nohook)",
            ),
            ("git checkout $B", "$B"),
            ("git reset --hard ${REF}", "${REF}"),
            ("git merge `cat x`", "`cat x`"),
            (
                "git rebase --onto $(git merge-base a b) main",
                "$(git merge-base a b)",
            ),
            ("git cherry-pick %REV%", "%REV%"),
            ("git apply $P", "$P"),
            ("git pull origin $BRANCH", "$BRANCH"),
        ] {
            let b = brought_in(&w(line), None, &r.dir, true);
            assert!(b.unread.iter().any(|u| u == word), "{line}: {b:?}");
            assert!(b.files.is_empty(), "{line}: {b:?}");
        }
        for line in [
            "git checkout no-such-branch",
            "git merge no-such-branch",
            "git --git-dir=.git checkout nohook",
            "git --work-tree=. checkout nohook",
            "git -C $D checkout nohook",
            "git status",
            "git log nohook",
            "git diff nohook",
            "git fetch origin",
            "git worktree add ../wt nohook",
        ] {
            let b = brought_in(&w(line), None, &r.dir, true);
            assert_eq!(b, Brought::default(), "{line}");
        }
        // A word that starts like an option is never asked about.
        let mut b = Brought::default();
        assert_eq!(commit(&r.dir, "--output=x", &mut b), None);
        assert_eq!(
            commit(&r.dir, "nohook", &mut b).map(|s| s.len() >= 40),
            Some(true)
        );
    }

    #[test]
    fn options_and_their_values_are_told_apart_from_the_words() {
        let words = Words::read(
            &w("-qb x -m msg --source=s --onto o -fq feature -- a b"),
            "bm",
            &["--onto"],
        );
        assert_eq!(words.flags, w("-q -f -q"));
        assert_eq!(
            words.values,
            vec![
                ("-b".to_string(), "x".to_string()),
                ("-m".to_string(), "msg".to_string()),
                ("--source".to_string(), "s".to_string()),
                ("--onto".to_string(), "o".to_string()),
            ]
        );
        assert_eq!(words.plain, w("feature"));
        assert_eq!(words.after, Some(w("a b")));
        let words = Words::read(&w("-sx --end-of-options -n -"), "s", &[]);
        assert_eq!(words.values, vec![("-s".to_string(), "x".to_string())]);
        assert_eq!(words.plain, w("-n -"));
        assert!(unreadable("$X") && unreadable("a`b`") && unreadable("%REF%"));
        assert!(!unreadable("main") && !unreadable("50%") && !unreadable("a%b"));
    }
}
