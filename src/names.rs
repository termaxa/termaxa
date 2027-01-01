//! The names one command makes for another to take as its words (Dec 2026):
//! what `find` and `fd` find, what `ls`, `git ls-files`, `grep -l` and `rg
//! -l` list, what `echo` and `printf` print, and what a file holds when
//! `cat` prints it or `xargs -a` reads it, a command before it on the line
//! having written there first where one did (`Reader::read_lines`). A
//! command that takes them is read with them (`fed_segments`): what `xargs`
//! and `parallel` are fed, what `find -exec` and `fd -x` put where `{}` is,
//! and a substitution in a command's words.
//!
//! Until then none of it was read. `echo .claude/settings.json | xargs rm`,
//! `find . -name settings.json | xargs rm`, `find .claude -type f -exec rm
//! {} +` and `rm $(find .claude -type f)` were asked in enforce mode and ran
//! in observe mode, where `rm .claude/settings.json` is refused on the floor
//! (measured on 0.27.0, Dec 15, 2026).
//!
//! A name is one the command prints or may print: a test this does not
//! evaluate (`-newer`, `-size`, a regular expression past the simple ones)
//! is taken to pass, and when a walk's budget stops it, each file the floor
//! names below where it began that the tests let through is among the names
//! (`resolve::floor_names_under`). Among the files the path rules are about,
//! the names are never fewer than the command prints, unless it prints more
//! than `MAX_NAMES`.

use crate::delete::{self, WalkBudget};
use crate::resolve::EvalContext;
use crate::shell::{Joiner, Segment};
use std::path::Path;

/// At most this many names are read out of one command.
pub const MAX_NAMES: usize = 512;
/// The most of a file read for the names it lists.
const MAX_LIST: u64 = 64 * 1024;
/// The largest file searched for a pattern, and all the files one line's
/// searches read together.
const MAX_SEARCHED: u64 = 1024 * 1024;
const MAX_SEARCH_TOTAL: u64 = 16 * 1024 * 1024;
/// At most this many lines are read with names on one line, and this many
/// for one command that runs once for each name (`xargs -I`).
const MAX_LINES: usize = 64;
const MAX_EACH: usize = 64;
/// How many names a command that runs once for each is read with one at a
/// time, before the rest are read in one line together.
const FEW: usize = 16;
/// At most this many lines are read for a command in a loop whose values are
/// all known (`each_value`).
const MAX_VALUES: usize = 512;

/// What one line's readings share: where they run, the budgets, and what
/// the commands before this one on the line write.
pub struct Reader<'a> {
    cwd: &'a Path,
    root: &'a Path,
    budget: &'a mut WalkBudget,
    searched: u64,
    written: &'a [Write],
    /// Whether a name that stands for any other goes into what a command
    /// prints that looks at the disk (`ANY_NAME`).
    any: bool,
    /// Whether a walk ended at `MAX_NAMES`, with more to read.
    cut: bool,
    /// The line's own commands in front, and where it starts, where all of
    /// the names have to be known (`settled`).
    earlier: Option<(&'a [Segment], &'a EvalContext)>,
}

impl<'a> Reader<'a> {
    pub fn new(cwd: &'a Path, root: &'a Path, budget: &'a mut WalkBudget) -> Self {
        Self {
            cwd,
            root,
            budget,
            searched: 0,
            written: &[],
            any: false,
            cut: false,
            earlier: None,
        }
    }

    /// The same reader, for a command that runs after `parts` of a line that
    /// starts in `start`.
    fn behind(mut self, parts: &'a [Segment], start: &'a EvalContext) -> Self {
        self.earlier = Some((parts, start));
        self
    }

    /// What `read` gives where it says all it may give, and whether it does;
    /// where it does not, what can be read now.
    fn all_or_some(
        &mut self,
        read: impl Fn(&mut Self) -> Option<Vec<String>>,
    ) -> (Option<Vec<String>>, bool) {
        match self.all_of(&read) {
            Some(names) => (Some(names), true),
            None => (read(self), false),
        }
    }

    /// What `read` gives, with a name for any other a command may find by
    /// the time it runs (`ANY_NAME`); `None` where that is not all.
    fn all_of(&mut self, read: impl Fn(&mut Self) -> Option<Vec<String>>) -> Option<Vec<String>> {
        let was = (self.any, self.cut, self.budget.capped);
        (self.any, self.cut) = (true, false);
        let names = read(self);
        let cut = self.cut || self.budget.capped && !was.2;
        (self.any, self.cut) = (was.0, was.1);
        names.filter(|names| !cut && names.len() < MAX_NAMES)
    }

    /// Whether what is at `path` now, a file or a folder and all in it, is
    /// what is there when the command runs, but for new files of the line's
    /// own: not where the line changes the file first, or puts something
    /// there that may be a link (`cp -r x src`, `git checkout y`).
    fn settled(&self, path: &Path) -> bool {
        let Some((parts, start)) = self.earlier else {
            return true;
        };
        let path = delete::real_path(path);
        let folder = path.is_dir();
        let overlaps = |place: &Path| path.starts_with(place) || folder && place.starts_with(&path);
        parts
            .iter()
            .filter(|p| !(p.body_line || p.elsewhere || p.keyword))
            .all(|part| {
                match crate::runs::brings(part) {
                    crate::runs::Brings::Files => return false,
                    crate::runs::Brings::Nothing => return true,
                    crate::runs::Brings::WhatItNames => {}
                }
                let words = delete::tokenize_words(part.command());
                let head = delete::resolve_head(&words).map(|(head, _)| head);
                let head = head.as_deref().unwrap_or("");
                // What it writes there is read as it writes it (`Write`).
                let here = start.for_segment(part);
                let redirected: Vec<std::path::PathBuf> = part
                    .redirects
                    .iter()
                    .map(|r| delete::real_path(&delete::resolve_path_in(&r.target, &here.cwd)))
                    .collect();
                crate::resolve::changed_by(part, start).iter().all(|t| {
                    let Some(place) = &t.resolved else {
                        // Somewhere below the folder it is written with.
                        let known = t.as_written.split(['$', '`']).next().unwrap_or("");
                        let folder = known.rsplit_once('/').map_or("", |(folder, _)| folder);
                        let below = delete::resolve_path_in(folder, &here.cwd);
                        let below = delete::real_path(&below);
                        return here.cwd_known
                            && !path.starts_with(&below)
                            && !below.starts_with(&path);
                    };
                    let place = delete::real_path(place);
                    let made_plain = matches!(head, "touch" | "mkdir" | "rm" | "rmdir" | "tee")
                        || redirected.contains(&place);
                    !overlaps(&place) || made_plain
                })
            })
    }

    /// `settled`, for a place as a command in `cwd` names it.
    fn settled_at(&self, raw: &str, cwd: &Path) -> bool {
        !delete::is_git_bashs_own(raw, cfg!(windows))
            && self.settled(&delete::resolve_path_in(raw, cwd))
    }

    /// The same reader, for a command that runs after the writes in
    /// `written`.
    fn after(mut self, written: &'a [Write]) -> Self {
        self.written = written;
        self
    }

    /// The lines a block that `close` ends is given: `done < list`, and what
    /// the line itself says in a heredoc or behind `<<<`.
    fn input_of(&mut self, close: &Segment) -> Option<Vec<String>> {
        match &close.stdin {
            Some(crate::shell::Stdin::Text(text)) => {
                Some(text.lines().take(MAX_NAMES).map(str::to_string).collect())
            }
            _ => self.read_lines(&crate::resolve::input_file(close)?),
        }
    }

    /// The lines of a file as a command here reads them: what a command
    /// before it on the line wrote there, where the names it printed are
    /// known, and otherwise what the disk holds. `find .claude -type f >
    /// /tmp/l; xargs rm < /tmp/l` deletes what `find` found, whatever the
    /// list held before the line ran, or if it was not there (Dec 15, 2026).
    fn read_lines(&mut self, raw: &str) -> Option<Vec<String>> {
        let path = delete::resolve_path_in(raw, self.cwd);
        if self.any && !self.settled_at(raw, self.cwd) {
            return None;
        }
        let written = self.written;
        let mut held = file_lines(raw, self.cwd);
        let mut searched = self.searched;
        let mut cut = false;
        for (i, w) in written.iter().enumerate() {
            if w.path != path {
                continue;
            }
            let names = w.names.get_or_init(|| {
                let mut r = Reader {
                    cwd: &w.cwd,
                    root: self.root,
                    budget: &mut *self.budget,
                    searched,
                    written: &written[..i],
                    any: self.any,
                    cut: false,
                    earlier: self.earlier,
                };
                let names = pipeline_names(&w.stages, &mut r).map(|(n, _)| n);
                searched = r.searched;
                cut |= r.cut;
                names
            });
            held = match (held, names) {
                (Some(mut before), Some(more)) if w.appends => {
                    before.extend(more.iter().cloned());
                    before.truncate(MAX_NAMES);
                    Some(before)
                }
                // What was added is not known: what was there before is
                // still there.
                (before, None) if w.appends && !self.any => before,
                (_, names) => names.clone(),
            };
        }
        self.searched = searched;
        self.cut |= cut;
        held
    }
}

/// A file a command on the line writes, which a command after it may read
/// back: by a redirection of its output or through `tee`.
pub struct Write {
    /// The segment that writes it.
    at: usize,
    /// Where that segment runs, and the file, resolved there.
    cwd: std::path::PathBuf,
    path: std::path::PathBuf,
    /// `>>` or `tee -a`: what it writes is added to what the file held.
    appends: bool,
    /// The pipeline whose output it is, the writing command first.
    stages: Vec<String>,
    /// What it writes, worked out the first time a command reads it.
    names: std::cell::OnceCell<Option<Vec<String>>>,
}

/// The files the commands on the line write their output to, in the order
/// they run: each redirection of a segment's output, and each file `tee`
/// writes. Only where each is: what lands there is worked out when a later
/// command reads the file (`Reader::read_lines`), so a line that writes a
/// file and reads nothing back costs nothing more.
fn writes(segments: &[Segment], ctx: &EvalContext) -> Vec<Write> {
    let mut out: Vec<Write> = Vec::new();
    for (k, s) in segments.iter().enumerate() {
        if s.body_line || s.elsewhere || s.unread {
            continue;
        }
        let tee: Vec<(String, bool)> = if s.contains("tee") {
            let words = delete::tokenize_words(s.command());
            match delete::resolve_head(&words) {
                Some((head, at)) if head == "tee" => {
                    let args = &words[at + 1..];
                    let appends = args.iter().any(|a| {
                        a == "--append"
                            || (a.starts_with('-') && !a.starts_with("--") && a.contains('a'))
                    });
                    args.iter()
                        .filter(|a| !a.starts_with('-'))
                        .map(|a| (a.clone(), appends))
                        .collect()
                }
                _ => Vec::new(),
            }
        } else {
            Vec::new()
        };
        if s.redirects.is_empty() && tee.is_empty() {
            continue;
        }
        let here = ctx.for_segment(s);
        if !here.cwd_known {
            continue;
        }
        let mut stages = vec![s.to_string()];
        stages.extend(s.upstream.iter().cloned());
        let targets = s
            .redirects
            .iter()
            .map(|o| (o.target.clone(), !o.truncates))
            .chain(tee);
        for (target, appends) in targets {
            out.push(Write {
                at: k,
                cwd: here.cwd.clone(),
                path: delete::resolve_path_in(&target, &here.cwd),
                appends,
                stages: stages.clone(),
                names: std::cell::OnceCell::new(),
            });
        }
    }
    out
}

/// The writes before segment `k`.
fn before(written: &[Write], k: usize) -> &[Write] {
    &written[..written.partition_point(|w| w.at < k)]
}

/// The lines the commands in `segments` run with the names another command
/// makes, each read as segments of its own where its command runs
/// (`shell::segments_run_by`), so that only a deny is taken from them
/// (`Segment::inside`). `xargs`, `parallel`, `find`, `fd`, a substitution
/// and a loop only where bash reads the line: cmd and PowerShell have no
/// `xargs`, and their `find` is a text search. A PowerShell pipeline's
/// items (`powershell_lines`) where bash or PowerShell reads it: the
/// PowerShell tool's lines are read as typed unless a backslash or a
/// backtick makes PowerShell read them otherwise.
pub fn fed_segments(segments: &[Segment], ctx: &EvalContext) -> Vec<Segment> {
    let bash = crate::shell::read_as_bash();
    if !bash && !crate::shell::read_as_powershell() {
        return Vec::new();
    }
    let mut budget = WalkBudget::new();
    let mut seen: Vec<(String, String)> = Vec::new();
    let mut out: Vec<Segment> = Vec::new();
    let written = writes(segments, ctx);
    let mut looped = if bash {
        loop_lines(segments, ctx, &mut budget, &written).lines
    } else {
        Vec::new()
    };
    looped.extend(foreach_statements(segments, ctx, &mut budget, &written));
    for (k, label, line) in looped {
        if seen.len() >= MAX_LINES {
            return out;
        }
        let s = &segments[k];
        let key = (line.clone(), format!("{:?}", s.dir));
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        out.extend(
            crate::shell::segments_run_by(s, &line, &label, ctx.start())
                .into_iter()
                .filter(|x| !x.unread),
        );
    }
    for (k, s) in segments.iter().enumerate() {
        let worth = if bash {
            worth_reading(s)
        } else {
            powershell_reads(s)
        };
        if s.body_line || s.elsewhere || s.unread || !worth {
            continue;
        }
        let here = ctx.for_segment(s);
        if !here.cwd_known {
            continue;
        }
        let mut r = Reader::new(&here.cwd, &ctx.root, &mut budget).after(before(&written, k));
        for (label, line) in fed_lines(s, &mut r, bash) {
            if seen.len() >= MAX_LINES {
                return out;
            }
            let key = (line.clone(), here.cwd.to_string_lossy().to_string());
            if seen.contains(&key) {
                continue;
            }
            seen.push(key);
            out.extend(
                crate::shell::segments_run_by(s, &line, &label, ctx.start())
                    .into_iter()
                    .filter(|x| !x.unread),
            );
        }
    }
    out
}

/// The lines a `for` loop's body runs, its variable in each one taken by
/// each of the loop's values: `for d in .claude; do echo {} >
/// $d/settings.json; done` writes `.claude/settings.json`. The values are
/// the loop's words as the shell opens them: a literal, a pattern's matches
/// on the disk, the names a substitution prints (`names`); a word this does
/// not read (a variable) adds none. Each line with the segment it is read
/// for. Loops are matched to their `done` among the segments one reading
/// made (`Segment::via`); a loop that does not end on the line is read to
/// the line's end. A `{ … }` group that starts with `read f` is read the
/// same way, its variable taken by each line piped into the group or read
/// by its `}`.
fn loop_lines(
    segments: &[Segment],
    ctx: &EvalContext,
    budget: &mut WalkBudget,
    written: &[Write],
) -> Looped {
    // Each reading's open loops, innermost last: the variable and its values,
    // or nothing for a `while`, an `until` or a `select`, which close with a
    // `done` as well. Beside them its open `{ … }` groups, which close with a
    // `}`: a `read` at the start of one gives its variable each line the
    // group reads, and the rest of them nothing. Two stacks, so that a `}`
    // can never close a loop.
    type Open = (Option<String>, Vec<Option<Loop>>, Vec<Option<Loop>>);
    let mut open: Vec<Open> = Vec::new();
    let mut out = Looped::default();
    let told: Vec<&str> = segments.iter().map(|s| &**s).collect();
    let loose = crate::words::told(&told.join(";"));
    for (k, s) in segments.iter().enumerate() {
        if s.body_line || s.elsewhere || s.unread {
            continue;
        }
        let level = match open.iter().position(|(via, _, _)| *via == s.via) {
            Some(l) => l,
            None => {
                open.push((s.via.clone(), Vec::new(), Vec::new()));
                open.len() - 1
            }
        };
        // A `while` or an `until` taken off the front opens a loop. Of
        // those, `while read f` takes its values a line at a time from what
        // is piped into it or what its `done` reads (`done < list.txt`).
        for l in &s.leaders {
            if matches!(l.as_str(), "while" | "until") {
                let read = (l == "while")
                    .then(|| read_variable(s))
                    .flatten()
                    .and_then(|name| {
                        let here = ctx.for_segment(s);
                        if !here.cwd_known {
                            return None;
                        }
                        let mut r =
                            Reader::new(&here.cwd, &ctx.root, budget).after(before(written, k));
                        // All of them, or those that can be read. A file is
                        // read while the body runs, which may add to it.
                        let (lines, all) = if s.upstream.is_empty() {
                            let done = matching_done(segments, k)?;
                            let to = place_of(segments, done).unwrap_or(k);
                            r = r.after(before(written, to)).behind(&segments[..to], ctx);
                            r.all_or_some(|r| r.input_of(done))
                        } else {
                            r = r.behind(&segments[..k], ctx);
                            r.all_or_some(|r| names_given(&s.upstream, r))
                        };
                        let all = all && !changed_in_the_body(segments, k, &name);
                        Some(each_line(name, lines?, all))
                    });
                open[level].1.push(read);
            }
        }
        let words: Vec<String> = s.split_whitespace().map(str::to_string).collect();
        // What stands in front of the command: a keyword, `time`, a
        // subshell's `(`, a function's header, and a group's `{` in front
        // of a loop, which opens a group its `}` closes (0.28.0: `(for f in
        // ~/.bashrc; do …; done)`, `f() { for …; }; f` and `! { for …; }`
        // were not read as loops, and their writes were allowed by `echo *`).
        let mut lead = 0;
        while let Some(w) = words.get(lead) {
            let w = w.trim_start_matches('(');
            let header = delete::function_header_len(&words, lead);
            let loop_next = || {
                words.get(lead + 1).is_some_and(|n| {
                    matches!(
                        n.trim_start_matches('('),
                        "for" | "while" | "until" | "select" | "{" | "!" | "time"
                    )
                })
            };
            let timed = w == "-p" && lead > 0 && words[lead - 1] == "time";
            if w.is_empty() || timed || matches!(w, "then" | "do" | "else" | "!" | "time") {
                lead += 1;
            } else if header > 0 && words.get(lead + header).map(String::as_str) == Some("{") {
                lead += header;
            } else if w == "{" && loop_next() {
                open[level].2.push(None);
                lead += 1;
            } else {
                break;
            }
        }
        let first = words
            .get(lead)
            .map(|w| w.trim_start_matches('(').trim_end_matches(')'));
        match first {
            Some("done") => {
                open[level].1.pop();
                continue;
            }
            Some("}") => {
                open[level].2.pop();
                continue;
            }
            // `ls ~/.bashrc | { read f; echo x >> "$f"; }`: `read` takes a
            // line of what is piped into the group, or of what its `}`
            // reads (`} < list.txt`), as `while read` does a line at a time.
            Some("{") => {
                let read = group_read_variable(s).and_then(|name| {
                    let here = ctx.for_segment(s);
                    if !here.cwd_known {
                        return None;
                    }
                    let mut r = Reader::new(&here.cwd, &ctx.root, budget).after(before(written, k));
                    let lines = if s.upstream.is_empty() {
                        r.input_of(matching_close(segments, k)?)
                    } else {
                        pipeline_names(&s.upstream, &mut r).map(|(n, _)| n)
                    };
                    // A `read` takes the first of them.
                    Some(each_line(name, lines?, false))
                });
                open[level].2.push(read);
            }
            Some("while" | "until" | "select") => {
                open[level].1.push(None);
                continue;
            }
            Some("for") => {
                let here = ctx.for_segment(s);
                let toks = delete::tokenize_detailed(&whole_header(segments, k));
                let at = toks.iter().position(|t| t.text == "for").unwrap_or(0);
                let read = (toks.get(at + 2).is_some_and(|t| t.text == "in")).then(|| {
                    let name = toks[at + 1].text.clone();
                    // In a loop it runs behind all of that one's body.
                    let to = if open[level].1.is_empty() {
                        k
                    } else {
                        segments.len()
                    };
                    let mut r = Reader::new(&here.cwd, &ctx.root, budget)
                        .after(before(written, k))
                        .behind(&segments[..to], ctx);
                    let list = &toks[at + 3..];
                    let (values, all) = loop_values(list, here.cwd_known, loose, &mut r);
                    // Its words are cut where `IFS` says, which is a blank
                    // or a line's end unless the line sets it.
                    let given = crate::runs::given_names(&segments[..k]);
                    let cut = given.contains("IFS") && values.iter().any(|v| v.contains(' '));
                    let all = all && !cut && !changed_in_the_body(segments, k, &name);
                    (name, values, all)
                });
                open[level].1.push(read.filter(|(n, _, _)| {
                    !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                }));
                continue;
            }
            _ => {}
        }
        if s.keyword || !s.contains('$') {
            continue;
        }
        // Each loop around the segment whose variable it names, innermost
        // last, then each group's `read`; each line with every one of them
        // in place.
        let mut lines: Vec<String> = vec![s.to_string()];
        let mut by_read = false;
        let loops = open[level].1.iter().flatten().map(|l| (l, false));
        let groups = open[level].2.iter().flatten().map(|l| (l, true));
        let mut whole: Option<Vec<String>> = Some(vec![s.to_string()]);
        for ((name, values, all), group) in loops.chain(groups) {
            if !mentions(s, name) {
                continue;
            }
            whole = whole.filter(|_| *all).and_then(|lines| {
                let mut each = Vec::new();
                for line in &lines {
                    for v in values {
                        each.push(with_value(line, name, v));
                    }
                }
                (each.len() <= MAX_VALUES).then_some(each)
            });
            if values.is_empty() {
                continue;
            }
            by_read |= group;
            let mut next: Vec<String> = Vec::new();
            for line in &lines {
                match whole_word(line, name) {
                    // A variable that is a word of its own: the value in its
                    // place, quoted, for each of the first few, and with
                    // more than those one line with every value, which
                    // names each file the lines would.
                    Some((before, after)) => {
                        for v in values.iter().take(FEW) {
                            next.push(format!("{before}{}{after}", quoted(v)));
                        }
                        if values.len() > FEW {
                            let words: Vec<String> = values.iter().map(|v| quoted(v)).collect();
                            next.push(format!("{before}{}{after}", words.join(" ")));
                        }
                    }
                    // Inside a word, the value as it is, where nothing in it
                    // is read by the shell a second time: a `;` or a quote
                    // in a value is text, and in the line it would not be.
                    None => {
                        for v in values.iter().filter(|v| quoted(v) == **v).take(MAX_EACH) {
                            next.push(with_value(line, name, v));
                        }
                    }
                }
                if next.len() >= MAX_EACH {
                    break;
                }
            }
            lines = next;
        }
        if let Some(whole) = whole.filter(|w| w.len() != 1 || w[0] != **s) {
            out.whole.push((k, whole));
        }
        if lines.len() == 1 && lines[0] == **s {
            continue;
        }
        let label = if by_read {
            "a `read`, with each line it takes"
        } else {
            "a loop, with each of its values"
        };
        for line in lines {
            out.lines.push((k, label.to_string(), line));
        }
    }
    out
}

/// A loop that takes `lines` one at a time, which are `all` it is given.
fn each_line(name: String, lines: Vec<String>, all: bool) -> Loop {
    let all = all && lines.len() < MAX_NAMES;
    let lines = lines.into_iter().map(|l| l.trim().to_string()).collect();
    (name, lines, all)
}

/// `line` with `value` wherever it names the variable `name`, as the shell
/// puts it there: quoted where the name stands outside quotes, since what is
/// in a value is not read as the shell's own a second time.
fn with_value(line: &str, name: &str, value: &str) -> String {
    let c: Vec<char> = line.chars().collect();
    let is_name = |x: &char| x.is_ascii_alphanumeric() || *x == '_';
    let (mut single, mut double) = (false, false);
    let mut out = String::with_capacity(line.len() + value.len());
    let mut i = 0;
    while i < c.len() {
        let x = c[i];
        match x {
            '\\' if !single => {
                out.push(x);
                out.extend(c.get(i + 1));
                i += 2;
                continue;
            }
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            '$' if !single => {
                let braced = c.get(i + 1) == Some(&'{');
                let from = i + 1 + usize::from(braced);
                let end = from
                    + c[from.min(c.len())..]
                        .iter()
                        .take_while(|x| is_name(x))
                        .count();
                let named = c[from.min(c.len())..end].iter().collect::<String>() == name;
                // What stands there, and where it ends: the value, or what
                // `${f%.txt}` makes of it.
                let found = match braced {
                    _ if !named => None,
                    false => Some((value.to_string(), end)),
                    true if c.get(end) == Some(&'}') => Some((value.to_string(), end + 1)),
                    true => crate::scan::brace_end(&c, i + 1, double).and_then(|to| {
                        let form: String = c[i..to].iter().collect();
                        Some((crate::params::of_value(&form, name, value)?, to))
                    }),
                };
                if let Some((value, to)) = found {
                    if double {
                        for v in value.chars() {
                            if matches!(v, '"' | '$' | '`' | '\\') {
                                out.push('\\');
                            }
                            out.push(v);
                        }
                    } else {
                        out.push_str(&quoted(&value));
                    }
                    i = to;
                    continue;
                }
            }
            _ => {}
        }
        out.push(x);
        i += 1;
    }
    out
}

/// The variable a `{ … }` group reads into when it starts with `read f` or
/// `read -r f`.
fn group_read_variable(s: &Segment) -> Option<String> {
    let words = delete::tokenize_words(s.command());
    if words.first().map(String::as_str) != Some("{") {
        return None;
    }
    let rest: Vec<&String> = words[1..]
        .iter()
        .filter(|w| !matches!(w.as_str(), "-r" | "-e" | "-s"))
        .collect();
    match rest.as_slice() {
        [read, name]
            if read.as_str() == "read"
                && !name.is_empty()
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') =>
        {
            Some(name.to_string())
        }
        _ => None,
    }
}

/// The `}` that closes the group opened at `segments[k]`, among the
/// segments of the same reading.
fn matching_close(segments: &[Segment], k: usize) -> Option<&Segment> {
    let via = &segments[k].via;
    let mut depth = 0usize;
    for s in &segments[k + 1..] {
        if s.via != *via {
            continue;
        }
        match s.split_whitespace().next().unwrap_or("") {
            "{" => depth += 1,
            "}" if depth == 0 => return Some(s),
            "}" => depth -= 1,
            _ => {}
        }
    }
    None
}

/// The variable `read` sets when it is `read f` or `read -r f`, one name
/// taking each line whole.
fn read_variable(s: &Segment) -> Option<String> {
    let words = delete::tokenize_words(s.command());
    let (head, at) = delete::resolve_head(&words)?;
    if head != "read" {
        return None;
    }
    let rest: Vec<&String> = words[at + 1..]
        .iter()
        .filter(|w| !matches!(w.as_str(), "-r" | "-e" | "-s"))
        .collect();
    match rest.as_slice() {
        [name]
            if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') =>
        {
            Some(name.to_string())
        }
        _ => None,
    }
}

/// Where `one` stands among `segments`.
fn place_of(segments: &[Segment], one: &Segment) -> Option<usize> {
    segments.iter().position(|s| std::ptr::eq(s, one))
}

/// The `done` that closes the loop opened at `segments[k]`, among the
/// segments of the same reading.
fn matching_done(segments: &[Segment], k: usize) -> Option<&Segment> {
    let via = &segments[k].via;
    let mut depth = 0usize;
    for s in &segments[k + 1..] {
        if s.via != *via {
            continue;
        }
        let first = s.split_whitespace().next().unwrap_or("");
        depth += s
            .leaders
            .iter()
            .filter(|l| matches!(l.as_str(), "while" | "until"))
            .count();
        if matches!(first, "for" | "select" | "while" | "until") {
            depth += 1;
        }
        if first == "done" {
            if depth == 0 {
                return Some(s);
            }
            depth -= 1;
        }
    }
    None
}

/// A loop whose values are read: its variable, each value it takes, and
/// whether those are all of them.
type Loop = (String, Vec<String>, bool);

/// What the loops of a line run with their values.
#[derive(Default)]
struct Looped {
    /// For a segment in a body, by its place: how a reason names it, and a
    /// line with values in the place of the loop's variable.
    lines: Vec<(usize, String, String)>,
    /// For a segment in a body, where every value is known: one line for
    /// each.
    whole: Vec<(usize, Vec<String>)>,
}

/// What each part in the body of a loop runs, by its place among
/// `segments`: one line for each value of the loop's variables, where all
/// of them are known. `for f in a b; do cp $f out/$f; done` runs `cp a
/// out/a` and `cp b out/b`, and nothing in it is unknown. A part of which a
/// value is not known, or that has more than `MAX_VALUES` lines, is not here.
pub fn each_value(
    segments: &[Segment],
    ctx: &EvalContext,
) -> std::collections::HashMap<usize, Vec<String>> {
    if !crate::shell::read_as_bash() {
        return Default::default();
    }
    let mut budget = WalkBudget::new();
    let written = writes(segments, ctx);
    let looped = loop_lines(segments, ctx, &mut budget, &written);
    let mut out: std::collections::HashMap<usize, Vec<String>> = looped.whole.into_iter().collect();
    for (k, s) in segments.iter().enumerate() {
        if s.body_line || s.elsewhere || s.unread || !s.contains("xargs") {
            continue;
        }
        let here = ctx.for_segment(s);
        if here.cwd_known {
            let mut r = Reader::new(&here.cwd, &ctx.root, &mut budget)
                .after(before(&written, k))
                .behind(&segments[..k], ctx);
            out.extend(handed(s, &mut r).map(|lines| (k, lines)));
        }
    }
    out
}

/// What `xargs` runs, where every name it is given is known: `grep -rl a src
/// | xargs sed -i s/a/b/` runs one `sed` with all of them, or a few with a
/// part each.
fn handed(s: &Segment, r: &mut Reader) -> Option<Vec<String>> {
    let words = delete::tokenize_words(s.command());
    let chain = delete::runner_chain(&words);
    let k = chain.iter().position(|(name, _)| name == "xargs")?;
    let (_, at) = chain[k];
    let (command, command_at) = chain.get(k + 1)?;
    if s.contains(['$', '`']) || words[..at].iter().any(|w| w.contains('=')) {
        return None;
    }
    let x = xargs(&words[at + 1..], Some(command_at - at - 1))?;
    let given = match (&x.arg_file, crate::resolve::input_file(s)) {
        (Some(_), _) => return None,
        (None, Some(file)) => r.all_of(|r| r.read_lines(&file))?,
        (None, None) => all_names(&s.upstream, r)?,
    };
    let names = x.split(&given);
    if names.len() >= MAX_NAMES {
        return None;
    }
    // Alone, or all in one line, which stands for any part of them unless
    // the last name of a line is where the others go.
    let last_is_a_place = matches!(
        command.as_str(),
        "cp" | "mv" | "ln" | "install" | "rsync" | "scp"
    );
    let lines = match (&x.replace, x.at_a_time) {
        (Some(mark), _) => names
            .iter()
            .map(|n| x.command.iter().map(|w| w.replace(mark, n)).collect())
            .collect(),
        (None, None | Some(1)) if !last_is_a_place => {
            vec![[x.command.clone(), names].concat()]
        }
        _ => return None,
    };
    let lines: Vec<Vec<String>> = lines;
    Some(lines.iter().map(|words| line_of(words)).collect())
}

/// The text of a `for` loop's header, which the split cuts at each `;`, `&&`
/// and `|` inside a `$( … )` in it.
fn whole_header(segments: &[Segment], k: usize) -> String {
    let via = &segments[k].via;
    let mut text = segments[k].to_string();
    let open = |t: &str| t.contains("$(") && t.matches('(').count() > t.matches(')').count();
    let mut joiner = segments[k].joiner;
    for next in segments[k + 1..].iter().filter(|s| s.via == *via).take(16) {
        if !open(&text) {
            break;
        }
        text.push_str(match joiner {
            Joiner::And => " && ",
            Joiner::Or => " || ",
            Joiner::Pipe => " | ",
            _ => "; ",
        });
        text.push_str(next);
        joiner = next.joiner;
    }
    text
}

/// Whether the body of the loop that opens at `segments[k]` gives its
/// variable another value: what the loop gave it is then not what it holds.
fn changed_in_the_body(segments: &[Segment], k: usize, name: &str) -> bool {
    let end = matching_done(segments, k).and_then(|done| place_of(segments, done));
    let end = end.unwrap_or(segments.len());
    let body = segments.get(k + 1..end).unwrap_or(&[]);
    let runs = |s: &Segment| {
        let words = delete::tokenize_public(s.command());
        let first = words
            .iter()
            .find(|w| !matches!(w.as_str(), "do" | "then" | "else" | "{" | "("));
        matches!(
            first.map(String::as_str),
            Some("eval" | "." | "source" | "let" | "unset")
        ) || s.contains(&format!("(({name}"))
            || s.contains(&format!("{name}++"))
    };
    crate::runs::given_names(body).contains(name) || body.iter().any(runs)
}

/// The folder a pattern is opened in: what stands in front of its first
/// star (`src/*.ts`), or the word itself.
fn unopened(pattern: &str) -> String {
    match pattern.find(['*', '?', '[', '{']) {
        Some(at) => match pattern[..at].rsplit_once('/') {
            Some(("", _)) => "/".to_string(),
            Some((folder, _)) => folder.to_string(),
            None => ".".to_string(),
        },
        None => pattern.to_string(),
    }
}

/// What a loop's header gives its names, turn by turn: a value for each, or
/// none where the gate cannot read it.
pub type Turn = Vec<(String, Option<String>)>;

/// The turns of a `for` loop whose words are `header` (`for f in a b`), run
/// in `dir`. `arguments` is what `$@` holds, which a loop with no words goes
/// through. None for a header of another kind.
pub fn turns_for(header: &str, arguments: Option<Vec<String>>, dir: Option<&Path>) -> Vec<Turn> {
    let toks = delete::tokenize_detailed(header);
    let named = |n: &str| !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    let (values, whole) = match toks.as_slice() {
        [head, name, r#in, list @ ..] if head.text == "for" && r#in.text == "in" => {
            let mut budget = WalkBudget::new();
            let here = dir.unwrap_or(Path::new("/"));
            let mut reader = Reader::new(here, here, &mut budget);
            if !named(&name.text) {
                return Vec::new();
            }
            loop_values(
                list,
                dir.is_some(),
                crate::words::Loose::default(),
                &mut reader,
            )
        }
        [head, name] if head.text == "for" && named(&name.text) => {
            let known = arguments.is_some();
            (arguments.unwrap_or_default(), known)
        }
        // `for ((i = 0; …))` counts from there.
        [head, ..] if head.text == "for" => {
            let first = |rest: &str| {
                let (name, value) = rest.trim_start_matches('(').split_once('=')?;
                let digits: String = value
                    .trim()
                    .chars()
                    .take_while(char::is_ascii_digit)
                    .collect();
                let name = name.trim();
                named(name).then(|| (name.to_string(), Some(digits).filter(|d| !d.is_empty())))
            };
            let behind = header
                .trim_start()
                .strip_prefix("for")
                .unwrap_or("")
                .trim_start();
            let first = first(behind).filter(|_| behind.starts_with("(("));
            let turns =
                first.map(|(name, value)| vec![vec![(name.clone(), value)], vec![(name, None)]]);
            return turns.unwrap_or_default();
        }
        _ => return Vec::new(),
    };
    let name = toks[1].text.clone();
    let (values, enough) = first_the_guarded(values);
    let turn = |value: &String| vec![(name.clone(), as_a_value(value))];
    let mut turns: Vec<Turn> = values.iter().map(turn).collect();
    if !(whole && enough) {
        turns.push(vec![(name, None)]);
    }
    turns
}

/// The name a command that lists files prints, where that is one and no more.
pub fn the_one_name(seg: &Segment, dir: &Path) -> Option<String> {
    let mut budget = WalkBudget::new();
    let mut reader = Reader::new(dir, dir, &mut budget);
    let names = printed(seg, &mut reader)?;
    let [name] = names.as_slice() else {
        return None;
    };
    (!reader.budget.capped).then(|| name.clone())
}

/// The turns of a loop that reads its names a line at a time: `while read f`,
/// by the lines it is given, if they are known.
pub fn turns_reading(names: &[String], lines: Option<Vec<String>>) -> Vec<Turn> {
    let none = || names.iter().map(|n| (n.clone(), None)).collect::<Turn>();
    let Some(lines) = lines else {
        return vec![none()];
    };
    let whole = lines.len() < MAX_NAMES;
    let mut turns: Vec<Turn> = Vec::new();
    let (lines, enough) = first_the_guarded(lines);
    for line in lines {
        // Each name takes a word, and the last one what is left.
        let mut rest = line.trim();
        let mut turn = Turn::new();
        for (k, name) in names.iter().enumerate() {
            let (word, behind) = match rest.split_once(char::is_whitespace) {
                Some((word, behind)) if k + 1 < names.len() => (word, behind.trim_start()),
                _ => (rest, ""),
            };
            turn.push((name.clone(), as_a_value(word)));
            rest = behind;
        }
        turns.push(turn);
    }
    if !(whole && enough) {
        turns.push(none());
    }
    turns
}

/// The lines a loop's `read` is given: what is piped into it (`upstream`,
/// nearest first), or what its `done` reads.
pub fn lines_read(
    upstream: &[String],
    done: Option<&Segment>,
    dir: Option<&Path>,
) -> Option<Vec<String>> {
    let dir = dir?;
    let mut budget = WalkBudget::new();
    let mut reader = Reader::new(dir, dir, &mut budget);
    match upstream {
        [] => reader.input_of(done?),
        stages => pipeline_names(stages, &mut reader).map(|(names, _)| names),
    }
}

/// The values of which each is read in a turn of its own: all of them, in
/// their order, or where there are more than `shell::MOST_TURNS` those first
/// that a rule may be about: what is hidden, and what is named from the home
/// or from `/`. And whether there are no more of those: the last turn is then
/// left for the ones that are not read.
fn first_the_guarded(values: Vec<String>) -> (Vec<String>, bool) {
    if values.len() <= crate::shell::MOST_TURNS {
        return (values, true);
    }
    let about = |v: &String| v.starts_with(['~', '/', '.']) || v.contains("/.");
    let (mut first, rest): (Vec<String>, Vec<String>) = values.into_iter().partition(about);
    let enough = first.len() <= crate::shell::MOST_TURNS;
    first.extend(rest);
    first.truncate(crate::shell::MOST_TURNS - usize::from(!enough));
    (first, enough)
}

/// A value as a binding holds it, or none for one a shell would read again.
fn as_a_value(value: &str) -> Option<String> {
    (!value.contains(['$', '`', '"', '\\', '\n'])).then(|| value.to_string())
}

/// The values a `for` loop's words give its variable, as the shell opens
/// them, where they can be read, and whether that is all of them.
fn loop_values(
    list: &[delete::Tok],
    cwd_known: bool,
    loose: crate::words::Loose,
    r: &mut Reader,
) -> (Vec<String>, bool) {
    let cwd = r.cwd;
    let opened = |t: &str| crate::words::opened_names_within(t, cwd, loose, MAX_NAMES);
    let mut out: Vec<String> = Vec::new();
    let mut all = true;
    // An unquoted `$(git diff --name-only -- src)` is one word.
    for t in delete::merge_substitutions(list.to_vec()) {
        if t.single_quoted || !(t.text.contains(['$', '`', '[']) || t.has_glob()) {
            match crate::words::is_opened(&t.text) && !t.single_quoted {
                // `{a,b}`, which needs no disk.
                true => match opened(&t.text) {
                    Some(names) => out.extend(names),
                    None => all = false,
                },
                false => out.push(t.text.clone()),
            }
        } else if let Some(inner) = t
            .text
            .strip_prefix("$(")
            .and_then(|x| x.strip_suffix(')'))
            .or_else(|| t.text.strip_prefix('`').and_then(|x| x.strip_suffix('`')))
            .filter(|_| cwd_known)
        {
            let (names, whole) = listed_names(inner, r);
            // A quote in a name is a character of it here, where `xargs`
            // reads one.
            let plain = |n: &String| !n.contains(['\'', '"', '\\']);
            all &= whole && names.len() < MAX_NAMES && names.iter().all(plain);
            out.extend(names.iter().flat_map(|n| xargs_words(n)));
        } else if !t.text.contains(['$', '`']) && cwd_known {
            all &= r.settled_at(&unopened(&t.text), cwd);
            match opened(&t.text) {
                Some(names) => out.extend(names),
                None => all = false,
            }
        } else if !t.text.contains(['$', '`']) {
            // Where the shell is is not known: what a pattern from the
            // root or the home opens, which is the same anywhere.
            out.extend(crate::words::opened_anywhere(&t.text).unwrap_or_default());
            all = false;
        } else {
            all = false;
        }
        if out.len() >= MAX_NAMES {
            all = false;
            break;
        }
    }
    out.truncate(MAX_NAMES);
    (out, all)
}

/// Does `text` name the variable `name` (`$name`, `${name}` or a form of it
/// that is worked out, `${name%.txt}`)?
fn mentions(text: &str, name: &str) -> bool {
    text.contains('$') && with_value(text, name, "\u{0}") != text
}

/// Where `text` names the variable `name` once, as a word of its own
/// (`$f`, `"$f"`, `${f}`, `"${f}"`): the text before that word and after it.
fn whole_word(text: &str, name: &str) -> Option<(String, String)> {
    let forms = [
        format!("\"${{{name}}}\""),
        format!("\"${name}\""),
        format!("${{{name}}}"),
        format!("${name}"),
    ];
    for form in &forms {
        let found: Vec<(usize, &str)> = text.match_indices(form.as_str()).collect();
        let [(at, _)] = found.as_slice() else {
            continue;
        };
        let before = &text[..*at];
        let after = &text[at + form.len()..];
        let bounded = before.is_empty() || before.ends_with(char::is_whitespace);
        let ends = after.is_empty() || after.starts_with(char::is_whitespace);
        // The one mention there is, and nothing of a longer name.
        if bounded && ends && !mentions(&format!("{before} {after}"), name) {
            return Some((before.to_string(), after.to_string()));
        }
    }
    None
}

/// Could `s` take names another command makes: does it name a command that
/// takes them, or hold a substitution?
fn worth_reading(s: &Segment) -> bool {
    let words = delete::tokenize_words(s.command());
    s.contains("$(")
        || s.contains('`')
        || powershell_reads(s)
        || delete::runner_chain(&words).iter().any(|(name, _)| {
            matches!(
                name.as_str(),
                "xargs" | "parallel" | "find" | "gfind" | "fd" | "fdfind"
            )
        })
}

/// Each line `s` runs with names another command makes, and how a reason
/// names where it came from. Where only PowerShell reads the line, its
/// pipeline's items alone (`powershell_lines`).
fn fed_lines(s: &Segment, r: &mut Reader, bash: bool) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = powershell_lines(s, r);
    if !bash {
        return out;
    }
    let words = delete::tokenize_words(s.command());
    let chain = delete::runner_chain(&words);
    for (k, (name, at)) in chain.iter().enumerate() {
        let next = chain.get(k + 1).map(|(_, n)| *n);
        let own = &words[at + 1..];
        match name.as_str() {
            "xargs" => {
                let Some(x) = xargs(own, next.map(|n| n - at - 1)) else {
                    break;
                };
                let source = if let Some(f) = &x.arg_file {
                    r.read_lines(f).map(|n| (n, "a file".to_string()))
                } else if let Some(f) = crate::resolve::input_file(s) {
                    r.read_lines(&f).map(|n| (n, "a file".to_string()))
                } else {
                    pipeline_names(&s.upstream, r)
                };
                let Some((names, from)) = source else {
                    break;
                };
                let names = x.split(&names);
                let label = format!("xargs, fed by {from}");
                for line in run_with(
                    &x.command,
                    &names,
                    x.replace.as_deref(),
                    x.replace.is_none(),
                ) {
                    out.push((label.clone(), line));
                }
                break;
            }
            "parallel" => {
                let Some(p) = parallel(own) else {
                    break;
                };
                let source = if !p.args.is_empty() {
                    Some((p.args.clone(), "its arguments".to_string()))
                } else if !p.files.is_empty() {
                    let mut all = Vec::new();
                    for f in &p.files {
                        match r.read_lines(f) {
                            Some(n) => all.extend(n),
                            None => {
                                all.clear();
                                break;
                            }
                        }
                    }
                    (!all.is_empty()).then(|| (all, "a file".to_string()))
                } else if let Some(f) = crate::resolve::input_file(s) {
                    r.read_lines(&f).map(|n| (n, "a file".to_string()))
                } else {
                    pipeline_names(&s.upstream, r)
                };
                let Some((names, from)) = source else {
                    break;
                };
                let label = format!("parallel, fed by {from}");
                for line in run_with_braces(&p.command, &names, p.replace.as_deref()) {
                    out.push((label.clone(), line));
                }
                break;
            }
            "find" | "gfind" => {
                let Some(found) = find(own, r) else {
                    break;
                };
                let label = "find -exec, with what find finds".to_string();
                for (command, all) in &found.execs {
                    for line in run_with(command, &found.names, Some("{}"), *all) {
                        out.push((label.clone(), line));
                    }
                }
                if found.deletes {
                    let mut command = vec!["rm".to_string(), "-d".to_string(), "--".to_string()];
                    command.extend(found.names.iter().cloned());
                    out.push((
                        "find -delete, with what find finds".to_string(),
                        line_of(&command),
                    ));
                }
                break;
            }
            "fd" | "fdfind" => {
                let Some(found) = fd(own, r) else {
                    break;
                };
                let label = "fd -x, with what fd finds".to_string();
                for (command, all) in &found.execs {
                    let lines = if *all {
                        run_with(command, &found.names, Some("{}"), true)
                    } else {
                        run_with_braces(command, &found.names, None)
                    };
                    for line in lines {
                        out.push((label.clone(), line));
                    }
                }
                break;
            }
            _ => {}
        }
    }
    // A substitution in the segment's words: `rm $(find .claude -type f)`.
    if s.contains("$(") || s.contains('`') {
        let mut any: Option<String> = None;
        let folded = crate::shell::fold_substitutions_with(
            s,
            &mut |inner, double| match line_names(inner, r) {
                Some((names, from)) if read_as_names(&names, &from, double) => {
                    any.get_or_insert(from);
                    Some(spliced(&names, double))
                }
                _ => Some(format!("$({inner})")),
            },
        );
        if let (Some(line), Some(from)) = (folded, any) {
            out.push((format!("a substitution, as what {from} prints"), line));
        }
    }
    out
}

/// The PowerShell cmdlets (and their aliases) that take the items piped
/// into them as the paths they remove or write, when no path is named.
const TAKES_PIPED_ITEMS: &[&str] = &[
    "remove-item",
    "ri",
    "rm",
    "del",
    "erase",
    "rd",
    "rmdir",
    "clear-content",
    "clc",
    "set-content",
    "sc",
    "add-content",
    "ac",
    "clear-item",
    "cli",
    "move-item",
    "mi",
    "move",
    "mv",
    "rename-item",
    "rni",
    "ren",
];

/// Does `s` take a PowerShell pipeline's items: a `ForEach-Object` block,
/// a `ForEach-Object` that calls a method that takes each item away, or a
/// cmdlet of `TAKES_PIPED_ITEMS` naming no path of its own, fed by a pipe?
/// (A `foreach (…)` statement is read across segments:
/// `foreach_statements`.)
fn powershell_reads(s: &Segment) -> bool {
    let words = delete::tokenize_words(s.command());
    let Some((head, at)) = delete::resolve_head(&words) else {
        return false;
    };
    // The cmdlet is the segment's own first word: PowerShell has no
    // `xargs` or `sudo` to run it, and `xargs rm` takes names as bash
    // prints them.
    foreach_blocks(s.command()).is_some()
        || (!s.upstream.is_empty() && foreach_member(s.command()).is_some())
        || (at == 0
            && !s.upstream.is_empty()
            && TAKES_PIPED_ITEMS.contains(&head.as_str())
            && names_no_path(&words[at + 1..]))
}

/// The variables a `ForEach-Object` block is run with: each item.
const PIPED_ITEM: &[&str] = &["$_", "$psitem"];

/// The lines a PowerShell pipeline runs with the items piped into it
/// (0.28.0): `Get-ChildItem .claude | Remove-Item` removes each file in
/// `.claude`, `gci -r -Filter settings.json | ri -fo` each such file below,
/// `ls .claude | % { rm $_.FullName }` runs its block once for each, with
/// `$_` the item, and `ls .claude | % Delete` calls each item's `Delete`.
/// Measured on 0.27.0 on Windows (Dec 16, 2026): each of these ran in
/// observe mode, where `Remove-Item .claude/settings.json` is refused. A
/// `ForEach-Object` block is read as commands even where its items are not
/// known, so a hard stop in it is a hard stop.
fn powershell_lines(s: &Segment, r: &mut Reader) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    if let Some(blocks) = foreach_blocks(s.command()) {
        let items = if blocks.iter().any(|b| uses_item(b, PIPED_ITEM)) {
            items_piped(&s.upstream, r)
        } else {
            None
        };
        return blocks_run(&blocks, PIPED_ITEM, items.as_ref(), "ForEach-Object");
    }
    if s.upstream.is_empty() {
        return out;
    }
    if let Some(member) = foreach_member(s.command()) {
        if let Some((names, from)) = items_piped(&s.upstream, r) {
            let label = format!("ForEach-Object {member}, with each item {from} passes");
            for n in names.iter().take(MAX_EACH) {
                out.push((label.clone(), format!("Remove-Item {}", as_word(n))));
            }
        }
        return out;
    }
    if !powershell_reads(s) {
        return out;
    }
    let words = delete::tokenize_words(s.command());
    let Some((head, at)) = delete::resolve_head(&words) else {
        return out;
    };
    let Some((names, from)) = items_piped(&s.upstream, r) else {
        return out;
    };
    let label = format!("{head}, fed by {from}");
    for n in names.iter().take(MAX_EACH) {
        let mut line: Vec<String> = words[at..].to_vec();
        line.push(n.clone());
        out.push((label.clone(), line_of(&line)));
    }
    out
}

/// The lines a PowerShell `foreach (…) { … }` statement's block runs, its
/// variable taken by each item the command in its parentheses passes
/// (`items_piped`): `foreach ($f in ls .claude) { rm $f }` removes each
/// file in `.claude` (0.28.0; measured on 0.27.0, Dec 16, 2026: asked in
/// enforce mode, run in observe mode). The statement is put back together
/// from the segments a `;` or a `|` inside it split it into, among those
/// one reading made (`Segment::via`), to the brace that closes its block
/// or the line's end. Its block is read as commands where its items are not
/// known. Each line with the segment the statement starts in.
fn foreach_statements(
    segments: &[Segment],
    ctx: &EvalContext,
    budget: &mut WalkBudget,
    written: &[Write],
) -> Vec<(usize, String, String)> {
    let mut out = Vec::new();
    for (k, s) in segments.iter().enumerate() {
        if s.body_line
            || s.elsewhere
            || s.unread
            || !s.upstream.is_empty()
            || !starts_foreach(s.command())
        {
            continue;
        }
        let mut text = s.command().to_string();
        let mut joiner = s.joiner;
        for t in segments[k + 1..].iter().filter(|t| t.via == s.via) {
            if foreach_statement(&text, true).is_some() {
                break;
            }
            let op = match joiner {
                Joiner::And => " && ",
                Joiner::Or => " || ",
                Joiner::Sequence => "; ",
                Joiner::Pipe => " | ",
                Joiner::Background => " & ",
                Joiner::End => break,
            };
            text.push_str(op);
            text.push_str(t.command());
            joiner = t.joiner;
        }
        let Some((var, stages, body)) = foreach_statement(&text, false) else {
            continue;
        };
        let vars = [var.as_str()];
        let here = ctx.for_segment(s);
        let items = if here.cwd_known && uses_item(&body, &vars) {
            let mut r = Reader::new(&here.cwd, &ctx.root, budget).after(before(written, k));
            items_piped(&stages, &mut r)
        } else {
            None
        };
        for (label, line) in blocks_run(&[body], &vars, items.as_ref(), "foreach") {
            out.push((k, label, line));
        }
    }
    out
}

/// Each block run with each item, where it uses one (`vars`); a block that
/// uses none, or whose items are not known, as it is.
fn blocks_run(
    blocks: &[String],
    vars: &[&str],
    items: Option<&(Vec<String>, String)>,
    what: &str,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for b in blocks {
        match items.filter(|_| uses_item(b, vars)) {
            Some((names, from)) => {
                let label = format!("{what}, with each item {from} passes");
                for n in names.iter().take(MAX_EACH) {
                    for line in with_item(b, vars, n) {
                        out.push((label.clone(), line));
                    }
                }
            }
            None => out.push((format!("a {what} block"), b.clone())),
        }
    }
    out
}

/// Does a cmdlet's own words name no path: no positional word, and no
/// `-Path` or `-LiteralPath`? The values of its other parameters are
/// stepped over (`-Destination x`, `-Value x`, `-NewName { … }`), and so are
/// those of the parameters every cmdlet takes (`-ErrorAction
/// SilentlyContinue`, `-ea 0`).
fn names_no_path(args: &[String]) -> bool {
    let (named, positional) = crate::resolve::ps_words(
        args,
        &[
            "path",
            "literalpath",
            "destination",
            "newname",
            "value",
            "filter",
            "include",
            "exclude",
            "encoding",
            "credential",
            "stream",
            "delimiter",
            "itemtype",
        ],
    );
    positional.is_empty() && !named.iter().any(|(k, _)| k == "path" || k == "literalpath")
}

/// The blocks of a `ForEach-Object` (`%`, `foreach`) in a pipeline, each
/// the text inside its braces: `-Begin`, `-Process`, `-End` and `-Parallel`
/// alike, since a hard stop in any of them is one. `None` for anything
/// else, and for the `foreach (…)` statement (`foreach_statements`).
fn foreach_blocks(command: &str) -> Option<Vec<String>> {
    let t = command.trim_start();
    let lower = t.to_ascii_lowercase();
    let rest = ["foreach-object", "foreach", "%"]
        .iter()
        .find_map(|h| lower.strip_prefix(h).map(|r| &t[t.len() - r.len()..]))?;
    let rest_trim = rest.trim_start();
    if !(rest_trim.starts_with('{') || rest_trim.starts_with('-')) {
        return None;
    }
    let blocks = top_blocks(rest);
    (!blocks.is_empty()).then_some(blocks)
}

/// The method a `ForEach-Object` calls on each item by its name where it
/// takes the item away: `% Delete`, `ForEach-Object -MemberName MoveTo
/// /tmp/x`. A property's name prints, and another method is code the gate
/// does not read.
fn foreach_member(command: &str) -> Option<String> {
    let words = delete::tokenize_words(command);
    let (head, at) = delete::resolve_head(&words)?;
    if at != 0 || !matches!(head.as_str(), "%" | "foreach" | "foreach-object") {
        return None;
    }
    let (named, positional) =
        crate::resolve::ps_words(&words[1..], &["membername", "argumentlist", "inputobject"]);
    let member = named
        .iter()
        .find(|(k, _)| k == "membername")
        .map(|(_, v)| v.clone())
        .or_else(|| positional.first().cloned())?;
    matches!(member.to_ascii_lowercase().as_str(), "delete" | "moveto").then_some(member)
}

/// Does a segment start a `foreach (…)` statement?
fn starts_foreach(command: &str) -> bool {
    let lower = command.trim_start().to_ascii_lowercase();
    lower
        .strip_prefix("foreach")
        .is_some_and(|r| r.trim_start().starts_with('('))
}

/// `foreach ($f in …) { … }`: its variable, lowercased, the stages of the
/// pipeline in its parentheses, nearest first, and its block. With
/// `whole`, only a statement whose block closes; without, a block that does
/// not close runs to the end of `text`.
fn foreach_statement(text: &str, whole: bool) -> Option<(String, Vec<String>, String)> {
    let t = text.trim_start();
    let lower = t.to_ascii_lowercase();
    let rest = lower.strip_prefix("foreach")?.trim_start();
    if !rest.starts_with('(') {
        return None;
    }
    let open = t.len() - rest.len();
    let close = closing(t, open)?;
    let inside = t[open + 1..close].trim();
    let (var, expr) = inside.split_once(char::is_whitespace)?;
    if !var.starts_with('$') || var.len() < 2 {
        return None;
    }
    let expr = expr.trim_start();
    let expr = expr
        .get(..2)
        .filter(|k| k.eq_ignore_ascii_case("in"))
        .map(|_| &expr[2..])
        .filter(|e| e.starts_with(|c: char| c.is_whitespace() || c == '(' || c == '@'))?;
    let after = &t[close + 1..];
    let b_open = close + 1 + (after.len() - after.trim_start().len());
    if !t[b_open..].starts_with('{') {
        return None;
    }
    let body = match closing(t, b_open) {
        Some(b_close) => t[b_open + 1..b_close].trim().to_string(),
        None if !whole => t[b_open + 1..]
            .trim()
            .trim_end_matches('}')
            .trim()
            .to_string(),
        None => return None,
    };
    let mut stages = split_top(unwrap_parens(expr.trim()), '|');
    stages.reverse();
    Some((var.to_ascii_lowercase(), stages, body))
}

/// The index of the bracket that closes the one at `at` (`(` or `{`),
/// outside quotes.
fn closing(text: &str, at: usize) -> Option<usize> {
    let open = text[at..].chars().next()?;
    let close = match open {
        '(' => ')',
        '{' => '}',
        _ => return None,
    };
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    for (i, c) in text[at..].char_indices() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if c == '\'' || c == '"' => quote = Some(c),
            None if c == open => depth += 1,
            None if c == close => {
                depth -= 1;
                if depth == 0 {
                    return Some(at + i);
                }
            }
            None => {}
        }
    }
    None
}

/// The text inside each `{…}` at the top level of `text`, outside quotes;
/// one that does not close runs to the last `}` there is, or the end.
fn top_blocks(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(o) = text[i..].find('{').map(|o| i + o) {
        let (inner, next) = match closing(text, o) {
            Some(c) => (&text[o + 1..c], c + 1),
            None => {
                let rest = &text[o + 1..];
                (rest.rfind('}').map_or(rest, |c| &rest[..c]), text.len())
            }
        };
        let inner = inner.trim();
        if !inner.is_empty() {
            out.push(inner.to_string());
        }
        i = next;
    }
    out
}

/// `(…)` and `@(…)` around a whole expression, taken off.
fn unwrap_parens(expr: &str) -> &str {
    let mut e = expr;
    loop {
        let inner = e.strip_prefix('@').unwrap_or(e);
        match closing(inner, 0) {
            Some(c) if inner.starts_with('(') && c == inner.len() - 1 => e = inner[1..c].trim(),
            _ => return e,
        }
    }
}

/// `text` split at each `sep` outside quotes and brackets.
fn split_top(text: &str, sep: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut cur = String::new();
    for c in text.chars() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                }
            }
            None => match c {
                '\'' | '"' => quote = Some(c),
                '(' | '{' | '[' => depth += 1,
                ')' | '}' | ']' => depth -= 1,
                _ if c == sep && depth == 0 => {
                    out.push(cur.trim().to_string());
                    cur.clear();
                    continue;
                }
                _ => {}
            },
        }
        cur.push(c);
    }
    out.push(cur.trim().to_string());
    out.retain(|s| !s.is_empty());
    out
}

/// Does a block use one of `vars` (`$_`, `$PSItem`, a loop's `$f`)?
fn uses_item(body: &str, vars: &[&str]) -> bool {
    let l = body.to_ascii_lowercase();
    vars.iter().any(|v| l.contains(&v.to_ascii_lowercase()))
}

/// `name` as one word of a command line.
fn as_word(name: &str) -> String {
    if name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "._-/\\~:".contains(c))
    {
        name.to_string()
    } else {
        quoted(name)
    }
}

/// A block run for one item, `vars` naming it (`$_` and `$PSItem` in a
/// `ForEach-Object`, the loop's variable in a `foreach`): the variable, its
/// `.FullName` and its `.PSPath` are the item's path; its `.Name` its last
/// name; `.Delete()` and `.MoveTo(…)` take it away.
fn with_item(body: &str, vars: &[&str], name: &str) -> Vec<String> {
    let path = as_word(name);
    let leaf = as_word(
        name.trim_end_matches(['/', '\\'])
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(name),
    );
    let mut out = Vec::new();
    let mut b = body.to_string();
    for item in vars {
        for method in ["delete", "moveto"] {
            let (rest, any) = take_calls(&b, &format!("{item}.{method}("));
            if any {
                out.push(format!("Remove-Item {path}"));
                b = rest;
            }
        }
        for (prop, with) in [("fullname", &path), ("pspath", &path), ("name", &leaf)] {
            b = replace_ci(&b, &format!("$({item}.{prop})"), with).0;
            b = replace_ci(&b, &format!("{item}.{prop}"), with).0;
        }
        b = replace_var_alone(&b, item, &path);
    }
    if !b.trim().is_empty() {
        out.push(b);
    }
    out
}

/// `text` with each call that starts with `prefix` (`$_.moveto(`), case
/// aside, taken out to the parenthesis that closes it; and whether there was
/// one.
fn take_calls(text: &str, prefix: &str) -> (String, bool) {
    let mut out = text.to_string();
    let mut any = false;
    while let Some(i) = out.to_ascii_lowercase().find(&prefix.to_ascii_lowercase()) {
        let open = i + prefix.len() - 1;
        let end = closing(&out, open).map_or(out.len(), |c| c + 1);
        out.replace_range(i..end, "");
        any = true;
    }
    (out, any)
}

/// `text` with each `needle` replaced, case aside; and whether there was one.
fn replace_ci(text: &str, needle: &str, with: &str) -> (String, bool) {
    let lower = text.to_ascii_lowercase();
    let n = needle.to_ascii_lowercase();
    let mut out = String::new();
    let mut at = 0;
    let mut any = false;
    while let Some(i) = lower[at..].find(&n) {
        out.push_str(&text[at..at + i]);
        out.push_str(with);
        at += i + n.len();
        any = true;
    }
    out.push_str(&text[at..]);
    (out, any)
}

/// `text` with the variable `var` on its own (not a property, not part of
/// a longer name), case aside, taken by `path`.
fn replace_var_alone(text: &str, var: &str, path: &str) -> String {
    let var: Vec<char> = var.to_ascii_lowercase().chars().collect();
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let here = chars.len() - i >= var.len()
            && chars[i..i + var.len()]
                .iter()
                .zip(&var)
                .all(|(a, b)| a.to_ascii_lowercase() == *b);
        let next = chars.get(i + var.len()).copied();
        if here && !next.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.') {
            out.push_str(path);
            i += var.len();
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

/// The items the stages of a pipeline pass on, nearest first, through the
/// cmdlets that only filter or reorder them (`Where-Object`,
/// `Select-Object`, `Sort-Object`): what `Get-ChildItem`, `Get-Item`,
/// `Get-Content` or `Resolve-Path` passes, or what another command prints
/// (`printed`). And the name of the command that passed them.
fn items_piped(stages: &[String], r: &mut Reader) -> Option<(Vec<String>, String)> {
    for stage in stages {
        let segs = crate::shell::split_segments(stage);
        let [seg] = segs.as_slice() else {
            return None;
        };
        let words = delete::tokenize_words(seg.command());
        let (head, at) = delete::resolve_head(&words)?;
        if matches!(
            head.as_str(),
            "where-object"
                | "where"
                | "?"
                | "select-object"
                | "select"
                | "sort-object"
                | "sort"
                | "get-unique"
                | "gu"
        ) || passes_through(&words)
        {
            continue;
        }
        let args = &words[at + 1..];
        let items = match head.as_str() {
            "get-childitem" | "gci" | "ls" | "dir" => child_items(args, r),
            "get-item" | "gi" | "resolve-path" | "rvpa" => {
                let (named, positional) = crate::resolve::ps_words(
                    args,
                    &[
                        "path",
                        "literalpath",
                        "pspath",
                        "lp",
                        "filter",
                        "include",
                        "exclude",
                    ],
                );
                let paths = given_paths(&named, &positional);
                let mut out = Vec::new();
                for p in paths {
                    out.extend(crate::words::opened_names(&p, r.cwd)?);
                }
                Some(out)
            }
            "get-content" | "gc" | "type" | "cat" => {
                let (named, positional) = crate::resolve::ps_words(
                    args,
                    &[
                        "path",
                        "literalpath",
                        "pspath",
                        "lp",
                        "totalcount",
                        "tail",
                        "encoding",
                        "delimiter",
                    ],
                );
                let mut out = Vec::new();
                for f in given_paths(&named, &positional) {
                    out.extend(r.read_lines(&f)?);
                }
                (!out.is_empty()).then_some(out)
            }
            _ => printed(seg, r),
        };
        return items.map(|n| (n, head));
    }
    None
}

/// The paths a cmdlet names: its `-Path` or `-LiteralPath`, or its first
/// positional word; a comma-separated list is several.
fn given_paths(named: &[(String, String)], positional: &[String]) -> Vec<String> {
    let mut v: Vec<String> = named
        .iter()
        .filter(|(k, _)| matches!(k.as_str(), "path" | "literalpath" | "pspath" | "lp"))
        .flat_map(|(_, v)| v.split(',').map(|s| s.trim().to_string()))
        .filter(|s| !s.is_empty())
        .collect();
    if v.is_empty() {
        if let Some(p) = positional.first() {
            v.extend(
                p.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
            );
        }
    }
    v
}

/// What `Get-ChildItem` (`gci`, `ls`, `dir`) passes on: each item in the
/// directories it names (`.` when it names none), below them too with
/// `-Recurse` (to `-Depth`), as `-Filter`, `-Include`, `-Exclude`, `-File`
/// and `-Directory` choose; a file it names is itself. A name that is not
/// there, with `-Recurse`, is looked for below where it would be (`gci -r
/// *.json`). Hidden names are passed as well: on Windows a name starting
/// with a dot is not hidden.
fn child_items(args: &[String], r: &mut Reader) -> Option<Vec<String>> {
    let (named, positional) = crate::resolve::ps_words(
        args,
        &[
            "path",
            "literalpath",
            "pspath",
            "lp",
            "filter",
            "include",
            "exclude",
            "depth",
            "attributes",
        ],
    );
    let switches: Vec<String> = args
        .iter()
        .filter_map(|a| a.strip_prefix('-'))
        .map(|b| b.split(':').next().unwrap_or(b).to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let value = |k: &str| named.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    let list = |k: &str| -> Vec<String> {
        named
            .iter()
            .filter(|(n, _)| n == k)
            .flat_map(|(_, v)| v.split(',').map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty())
            .collect()
    };
    let depth = value("depth").and_then(|d| d.parse::<usize>().ok());
    let recurse = depth.is_some() || switches.iter().any(|s| "recurse".starts_with(s.as_str()));
    let files_only = switches.iter().any(|s| s == "file" || s == "af");
    let dirs_only = switches
        .iter()
        .any(|s| s == "directory" || s == "ad" || s == "dir");
    let mut patterns: Vec<String> = value("filter")
        .or_else(|| positional.get(1).cloned())
        .into_iter()
        .collect();
    patterns.extend(list("include"));
    let exclude = list("exclude");
    let mut paths = given_paths(&named, &positional);
    if paths.is_empty() {
        paths.push(".".to_string());
    }
    let mut starts: Vec<String> = Vec::new();
    let mut out: Vec<String> = Vec::new();
    for p in &paths {
        let opened = crate::words::opened_names(p, r.cwd)?;
        let any_there = opened
            .iter()
            .any(|o| delete::resolve_path_in(o, r.cwd).exists());
        if !any_there && recurse {
            // `gci -r *.json`: the last name is looked for below.
            let t = p.trim_end_matches(['/', '\\']);
            match t.rfind(['/', '\\']) {
                Some(i) => starts.push(t[..i].to_string()),
                None => starts.push(".".to_string()),
            }
            patterns.push(t.rsplit(['/', '\\']).next().unwrap_or(t).to_string());
            continue;
        }
        for o in opened {
            let at = delete::resolve_path_in(&o, r.cwd);
            if at.is_dir() {
                starts.push(o);
            } else if at.exists() {
                out.push(o);
            }
        }
    }
    let max_depth = if recurse {
        depth.map(|d| d + 1)
    } else {
        Some(1)
    };
    let test = |e: &Entry| -> Tri {
        let chosen = e.depth >= 1
            && (!files_only || !e.dir)
            && (!dirs_only || e.dir)
            && (patterns.is_empty() || patterns.iter().any(|p| glob(p, &e.name, true)))
            && !exclude.iter().any(|p| glob(p, &e.name, true));
        yes_no(chosen)
    };
    out.extend(walk_names(&starts, r, max_depth, &test));
    out.truncate(MAX_NAMES);
    Some(out)
}

/// Are the names a substitution printed read in its place? Not what a
/// literal `echo` or `printf` prints, which is read where the shell reads
/// the line (`shell::fold_literal_substitutions`); and inside double quotes,
/// where what a substitution prints is one word, not a file's several
/// lines, which there are a message or a body: only one line is read as a
/// name.
fn read_as_names(names: &[String], from: &str, double: bool) -> bool {
    if names.is_empty() || matches!(from, "echo" | "printf") {
        return false;
    }
    !(double && names.len() > 1 && matches!(from, "cat" | "a file"))
}

/// The names a list of commands prints, one after the other: `git diff
/// --name-only; git ls-files -o`. And whether those are all of them, with
/// `ANY_NAME` in each folder a command looks into for one that is there by
/// the time it runs.
fn listed_names(line: &str, r: &mut Reader) -> (Vec<String>, bool) {
    let segs = crate::shell::split_segments(line);
    let mut out: Vec<String> = Vec::new();
    let mut whole = !segs.is_empty();
    let mut from = 0;
    for (k, s) in segs.iter().enumerate() {
        if s.joiner == Joiner::Pipe {
            continue;
        }
        let stages: Vec<String> = segs[from..=k].iter().rev().map(|s| s.to_string()).collect();
        from = k + 1;
        match all_names(&stages, r) {
            Some(names) => out.extend(names),
            None => {
                whole = false;
                out.extend(
                    pipeline_names(&stages, r)
                        .into_iter()
                        .flat_map(|(names, _)| names),
                );
            }
        }
    }
    (out, whole)
}

/// The names the stages of a pipeline give the next one, nearest first,
/// where all it may give is known.
fn all_names(stages: &[String], r: &mut Reader) -> Option<Vec<String>> {
    r.all_of(|r| names_given(stages, r))
}

/// The names the stages of a pipeline give the next one, nearest first.
fn names_given(stages: &[String], r: &mut Reader) -> Option<Vec<String>> {
    if r.any && !stages.iter().all(|stage| prints_whole_names(stage)) {
        return None;
    }
    pipeline_names(stages, r).map(|(names, _)| names)
}

/// Whether what a stage prints is names as the walk here writes them:
/// `find -printf`, `git -C` and `head -c` print another text, and what a
/// command prints that is not known here may be anything.
fn prints_whole_names(stage: &str) -> bool {
    let words = delete::tokenize_words(stage.trim_start().trim_start_matches(['(', ' ', '\t']));
    let Some((head, at)) = delete::resolve_head(&words) else {
        // `$(< list.txt)`
        return true;
    };
    let args = &words[at + 1..];
    let none = |of: &[&str]| !args.iter().any(|a| of.iter().any(|o| a.starts_with(o)));
    match head.as_str() {
        "find" | "gfind" => none(&[
            "-printf", "-fprint", "-ls", "-fls", "-exec", "-ok", "-delete",
        ]),
        "fd" | "fdfind" => none(&["-x", "-X", "--exec", "-l", "--list-details", "--format"]),
        "git" => {
            let first = args.iter().find(|a| *a != "--no-pager").map(String::as_str);
            matches!(first, Some("ls-files" | "diff"))
        }
        "head" | "tail" => none(&["-c", "--bytes"]),
        "ls" | "rg" | "grep" | "egrep" | "fgrep" | "echo" | "printf" | "cat" | "sort" | "uniq"
        | "tac" | "shuf" | "tee" => true,
        _ => false,
    }
}

/// A name nothing is known of but where it is.
const ANY_NAME: &str = "any-name";

/// The names a command line prints, the last stage of a pipeline that may
/// pass on what an earlier one prints: what is in a `$( … )`.
fn line_names(line: &str, r: &mut Reader) -> Option<(Vec<String>, String)> {
    let segs = crate::shell::split_segments(line);
    let (last, before) = segs.split_last()?;
    if before
        .iter()
        .any(|s| s.joiner != crate::shell::Joiner::Pipe)
    {
        return None;
    }
    let mut stages: Vec<String> = vec![last.to_string()];
    stages.extend(before.iter().rev().map(|s| s.to_string()));
    pipeline_names(&stages, r)
}

/// The names the stages of a pipeline give the next one, nearest first:
/// the first that is not a filter prints them, through every filter after
/// it (`passes_through`). And the name of the command that printed them.
fn pipeline_names(stages: &[String], r: &mut Reader) -> Option<(Vec<String>, String)> {
    for stage in stages {
        // A stage that opens a subshell, as written (`(echo x | xargs rm)`):
        // its command is past the `(`.
        let stage = stage.trim_start().trim_start_matches(['(', ' ', '\t']);
        let segs = crate::shell::split_segments(stage);
        let [seg] = segs.as_slice() else {
            return None;
        };
        let words = delete::tokenize_words(seg.command());
        // `$(< list.txt)`: the file itself, with no command to print it.
        if words.is_empty() {
            let f = crate::resolve::input_file(seg)?;
            return r.read_lines(&f).map(|n| (n, "a file".to_string()));
        }
        if passes_through(&words) {
            if let Some(f) = crate::resolve::input_file(seg) {
                return r.read_lines(&f).map(|n| (n, "a file".to_string()));
            }
            continue;
        }
        let head = delete::resolve_head(&words).map(|(h, _)| h)?;
        return printed(seg, r).map(|n| (n, head));
    }
    None
}

/// The names `seg` prints, one to a line; `None` when they are not known
/// here.
pub fn printed(seg: &Segment, r: &mut Reader) -> Option<Vec<String>> {
    let words = delete::tokenize_words(seg.command());
    let (head, at) = delete::resolve_head(&words)?;
    let args = &words[at + 1..];
    let mut names = match head.as_str() {
        "echo" | "printf" => {
            let text = crate::shell::literal_printed(seg.command(), false)?;
            Some(
                text.lines()
                    .map(str::to_string)
                    .filter(|l| !l.trim().is_empty())
                    .collect(),
            )
        }
        "seq" | "gseq" => counted(args),
        "find" | "gfind" => find(args, r).map(|f| f.names),
        "fd" | "fdfind" => fd(args, r).map(|f| f.names),
        "ls" => {
            if r.any {
                let mut shown = args.iter().filter(|a| !a.starts_with('-'));
                let settled = shown.all(|a| r.settled_at(&unopened(a), r.cwd));
                r.cut |= !(settled && r.settled(r.cwd));
            }
            ls(args, r.cwd, r.any)
        }
        "git" => git_ls_files(&words, r).or_else(|| git_diff_names(&words, r)),
        "rg" => rg(args, r),
        "grep" | "egrep" | "fgrep" => grep(&head, args, r),
        "cat" => {
            let files: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
            if files.is_empty() {
                crate::resolve::input_file(seg).and_then(|f| r.read_lines(&f))
            } else {
                let mut out = Vec::new();
                for f in files {
                    out.extend(r.read_lines(f)?);
                }
                Some(out)
            }
        }
        _ => None,
    }?;
    names.truncate(MAX_NAMES);
    Some(names)
}

/// What `seq` prints, for whole numbers and no option.
fn counted(args: &[String]) -> Option<Vec<String>> {
    let numbers: Option<Vec<i64>> = args.iter().map(|a| a.parse().ok()).collect();
    let (first, step, last) = match numbers?.as_slice() {
        [last] => (1, 1, *last),
        [first, last] => (*first, 1, *last),
        [first, step, last] if *step != 0 => (*first, *step, *last),
        _ => return None,
    };
    let within = |n: &i64| if step > 0 { *n <= last } else { *n >= last };
    let each = std::iter::successors(Some(first), |n| n.checked_add(step));
    let each = each.take_while(within).take(MAX_NAMES);
    Some(each.map(|n| n.to_string()).collect())
}

/// Does `words` only drop, keep or reorder the lines it is fed, so that
/// what it prints is among what it reads: `head`, `tail`, `sort`, `uniq`,
/// `tac`, `shuf` and `cat` reading their input, `tee`, and `grep` or `rg`
/// printing the lines that match?
pub fn passes_through(words: &[String]) -> bool {
    let Some((head, at)) = delete::resolve_head(words) else {
        return false;
    };
    let args = &words[at + 1..];
    match head.as_str() {
        "head" | "tail" => operands(args, "nc", &["lines", "bytes"]) == Some(0),
        "sort" => {
            // `-o` writes a file: what it prints is nothing.
            !args
                .iter()
                .any(|a| a.starts_with("-o") || a.starts_with("--output"))
                && operands(
                    args,
                    "kStT",
                    &[
                        "key",
                        "field-separator",
                        "buffer-size",
                        "temporary-directory",
                    ],
                ) == Some(0)
        }
        "uniq" => operands(args, "fsw", &["skip-fields", "skip-chars", "check-chars"]) == Some(0),
        "tac" | "shuf" | "cat" => operands(args, "", &[]) == Some(0),
        "tee" => true,
        "grep" | "egrep" | "fgrep" | "rg" => {
            let flags = short_flags(args, "efmABCdD");
            let pattern_given = args.iter().any(|a| a == "-e" || a.starts_with("--regexp"));
            !flags.contains(['o', 'c', 'l', 'L', 'r', 'R', 'n', 'b', 'f', 'q', 'H', 'Z'])
                && operands(
                    args,
                    "efmABCdD",
                    &[
                        "regexp",
                        "file",
                        "max-count",
                        "after-context",
                        "before-context",
                        "context",
                    ],
                ) == Some(if pattern_given { 0 } else { 1 })
        }
        _ => false,
    }
}

/// How many operands `args` has, the options in `short` and `long` taking a
/// value each; `None` past a `--`.
fn operands(args: &[String], short: &str, long: &[&str]) -> Option<usize> {
    let mut n = 0;
    let mut i = 0;
    while let Some(a) = args.get(i) {
        if a == "--" {
            return None;
        }
        if let Some(name) = a.strip_prefix("--") {
            if !name.contains('=') && long.contains(&name) {
                i += 1;
            }
        } else if a.len() > 1 && a.starts_with('-') {
            let letters: Vec<char> = a.chars().skip(1).collect();
            if let Some(k) = letters.iter().position(|c| short.contains(*c)) {
                if k + 1 == letters.len() {
                    i += 1;
                }
            }
        } else {
            n += 1;
        }
        i += 1;
    }
    Some(n)
}

/// Every short flag in `args`, up to an option in `valued` that takes the
/// rest of its word or the next one.
fn short_flags(args: &[String], valued: &str) -> String {
    let mut out = String::new();
    let mut i = 0;
    while let Some(a) = args.get(i) {
        if a == "--" {
            break;
        }
        if a.len() > 1 && a.starts_with('-') && !a.starts_with("--") {
            for (k, c) in a.chars().skip(1).enumerate() {
                out.push(c);
                if valued.contains(c) {
                    if k + 2 == a.chars().count() {
                        i += 1;
                    }
                    break;
                }
            }
        }
        i += 1;
    }
    out
}

/// The lines of a file, as `xargs -a`, `cat` and `parallel ::::` read it.
pub fn file_lines(raw: &str, cwd: &Path) -> Option<Vec<String>> {
    let path = delete::resolve_path_in(raw, cwd);
    let meta = std::fs::metadata(&path).ok()?;
    if !meta.is_file() || meta.len() > MAX_LIST {
        return None;
    }
    let bytes = std::fs::read(&path).ok()?;
    let text = String::from_utf8_lossy(&bytes);
    let mut lines: Vec<String> = text
        .split(['\n', '\0'])
        .map(|l| l.trim_end_matches('\r').to_string())
        .filter(|l| !l.trim().is_empty())
        .collect();
    lines.truncate(MAX_NAMES);
    Some(lines)
}

/// `words` run once with every name where `placeholder` is (in place of the
/// word that is only the placeholder, and after the command where none is),
/// when `all`; otherwise once for each name, the placeholder replaced
/// wherever it is in a word. Each as a command line.
fn run_with(
    words: &[String],
    names: &[String],
    placeholder: Option<&str>,
    all: bool,
) -> Vec<String> {
    if names.is_empty() || words.is_empty() {
        return Vec::new();
    }
    let has = placeholder.is_some_and(|p| words.iter().any(|w| w.contains(p)));
    let batch = || {
        let mut out: Vec<String> = Vec::new();
        for w in words {
            if placeholder == Some(w.as_str()) {
                out.extend(names.iter().cloned());
            } else {
                out.push(w.clone());
            }
        }
        if !has {
            out.extend(names.iter().cloned());
        }
        line_of(&out)
    };
    if all {
        return vec![batch()];
    }
    // A placeholder that is a word of its own: a line for each of the first
    // few names, as the command runs them, and past those one line with
    // every name, which names each file the lines would (`ssh {} cmd` run
    // with two hosts at once is not what runs, but `rm {}` is).
    let whole = !has || placeholder.is_some_and(|p| words.iter().all(|w| !w.contains(p) || w == p));
    let each = |n: &String| {
        let mut out: Vec<String> = match placeholder {
            Some(p) => words.iter().map(|w| w.replace(p, n)).collect(),
            None => words.to_vec(),
        };
        if !has {
            out.push(n.clone());
        }
        line_of(&out)
    };
    if whole && names.len() > FEW {
        let mut out: Vec<String> = names.iter().take(FEW).map(each).collect();
        out.push(batch());
        return out;
    }
    names.iter().take(MAX_EACH).map(each).collect()
}

/// `words` run once for each name with GNU parallel's and fd's replacement
/// strings read: `{}` the name, `{.}` without its extension, `{/}` its last
/// component, `{//}` its directory, `{/.}` its last component without its
/// extension. `replace` is parallel's `-I`, in place of `{}`. With none of
/// them in the command, the name follows it.
fn run_with_braces(words: &[String], names: &[String], replace: Option<&str>) -> Vec<String> {
    if names.is_empty() || words.is_empty() {
        return Vec::new();
    }
    let whole = replace.unwrap_or("{}");
    let strings = [whole, "{.}", "{/}", "{//}", "{/.}"];
    let has = words.iter().any(|w| strings.iter().any(|s| w.contains(s)));
    if words
        .iter()
        .all(|w| w == whole || !strings.iter().any(|s| w.contains(s)))
    {
        // The name as a word of its own, or after the command.
        return run_with(words, names, Some(whole), false);
    }
    names
        .iter()
        .take(MAX_EACH)
        .map(|n| {
            let base = n
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .unwrap_or(n)
                .to_string();
            let dir = match n.trim_end_matches('/').rsplit_once('/') {
                Some((d, _)) if !d.is_empty() => d.to_string(),
                Some(_) => "/".to_string(),
                None => ".".to_string(),
            };
            let no_ext = |s: &str| match s.rsplit_once('.') {
                Some((stem, _)) if !stem.is_empty() && !stem.ends_with('/') => stem.to_string(),
                _ => s.to_string(),
            };
            let mut out: Vec<String> = words
                .iter()
                .map(|w| {
                    w.replace("{/.}", &no_ext(&base))
                        .replace("{//}", &dir)
                        .replace("{/}", &base)
                        .replace("{.}", &no_ext(n))
                        .replace(whole, n)
                })
                .collect();
            if !has {
                out.push(n.clone());
            }
            line_of(&out)
        })
        .collect()
}

/// A command line of `words`, each quoted so the shell reads it as one word.
pub fn line_of(words: &[String]) -> String {
    words
        .iter()
        .map(|w| quoted(w))
        .collect::<Vec<_>>()
        .join(" ")
}

fn quoted(w: &str) -> String {
    if !w.is_empty()
        && w.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./:=@%+,".contains(c))
    {
        w.to_string()
    } else {
        format!("'{}'", w.replace('\'', "'\\''"))
    }
}

/// `names` as the words a substitution that printed them stands for: each
/// one quoted on its own, and inside double quotes each closing the quotes
/// and opening them again, so that each is a word.
fn spliced(names: &[String], double: bool) -> String {
    if double {
        names
            .iter()
            .map(|n| {
                n.chars()
                    .flat_map(|c| {
                        if matches!(c, '"' | '\\' | '$' | '`') {
                            vec!['\\', c]
                        } else {
                            vec![c]
                        }
                    })
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\" \"")
    } else {
        names
            .iter()
            .map(|n| quoted(n))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// What `xargs` runs, and how it takes its input.
struct Xargs {
    command: Vec<String>,
    replace: Option<String>,
    arg_file: Option<String>,
    /// `-0`, `-d` or `-I`: each item is one name, and not split at blanks.
    items: bool,
    delimiter: Option<char>,
    /// `-n 2`, `-L 1`: how many each command is given.
    at_a_time: Option<usize>,
}

impl Xargs {
    /// The words the names make: split at blanks, with quotes and a
    /// backslash read as xargs reads them, unless each is an item.
    fn split(&self, names: &[String]) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for n in names {
            if let Some(d) = self.delimiter.filter(|d| *d != '\n') {
                out.extend(n.split(d).filter(|p| !p.is_empty()).map(str::to_string));
            } else if self.items {
                out.push(n.trim_start().to_string());
            } else {
                out.extend(xargs_words(n));
            }
            if out.len() >= MAX_NAMES {
                break;
            }
        }
        out.truncate(MAX_NAMES);
        out
    }
}

/// xargs's own options in `own`, up to the command at `command_at` (the
/// runner chain's next entry), when there is one.
fn xargs(own: &[String], command_at: Option<usize>) -> Option<Xargs> {
    let end = command_at?;
    let opts = own.get(..end)?;
    let mut x = Xargs {
        command: own[end..].to_vec(),
        replace: None,
        arg_file: None,
        items: false,
        delimiter: None,
        at_a_time: None,
    };
    let mut i = 0;
    while let Some(a) = opts.get(i) {
        let value = |i: &mut usize| -> Option<String> {
            *i += 1;
            opts.get(*i).cloned()
        };
        if let Some(long) = a.strip_prefix("--") {
            let (name, v) = match long.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (long, None),
            };
            match name {
                "null" => x.items = true,
                "delimiter" => {
                    let v = v.or_else(|| value(&mut i))?;
                    x.delimiter = delimiter(&v);
                    x.items = true;
                }
                "replace" => {
                    x.replace = Some(v.unwrap_or_else(|| "{}".to_string()));
                    x.items = true;
                }
                "arg-file" => x.arg_file = Some(v.or_else(|| value(&mut i))?),
                "max-args" | "max-lines" => {
                    let v = v.or_else(|| value(&mut i));
                    x.at_a_time = Some(v.and_then(|v| v.parse().ok()).unwrap_or(0));
                }
                "max-procs" | "max-chars" | "process-slot-var" if v.is_none() => {
                    value(&mut i);
                }
                _ => {}
            }
        } else if a.len() > 1 && a.starts_with('-') {
            let letters: Vec<char> = a.chars().skip(1).collect();
            for (k, c) in letters.iter().enumerate() {
                let rest: String = letters[k + 1..].iter().collect();
                let take = |i: &mut usize| -> Option<String> {
                    if rest.is_empty() {
                        value(i)
                    } else {
                        Some(rest.clone())
                    }
                };
                match c {
                    '0' => x.items = true,
                    'a' => {
                        x.arg_file = Some(take(&mut i)?);
                        break;
                    }
                    'd' => {
                        let v = take(&mut i)?;
                        x.delimiter = delimiter(&v);
                        x.items = true;
                        break;
                    }
                    'I' | 'J' => {
                        x.replace = Some(take(&mut i)?);
                        x.items = true;
                        break;
                    }
                    'i' => {
                        x.replace = Some(if rest.is_empty() {
                            "{}".to_string()
                        } else {
                            rest
                        });
                        x.items = true;
                        break;
                    }
                    'L' | 'n' => {
                        x.at_a_time = Some(take(&mut i)?.parse().unwrap_or(0));
                        break;
                    }
                    'E' | 'P' | 's' | 'R' | 'S' => {
                        take(&mut i)?;
                        break;
                    }
                    'e' | 'l' => break,
                    _ => {}
                }
            }
        }
        i += 1;
    }
    Some(x)
}

/// A delimiter as `xargs -d` reads it: one character, or `\n`, `\t`, `\0`.
fn delimiter(v: &str) -> Option<char> {
    match v {
        "\\n" => Some('\n'),
        "\\t" => Some('\t'),
        "\\0" => Some('\0'),
        _ => v.chars().next(),
    }
}

/// A line of xargs's input as the words it makes: split at blanks, a quote
/// keeping blanks in a word and a backslash the character after it.
fn xargs_words(line: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut started = false;
    let mut quote: Option<char> = None;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => cur.push(c),
            (None, '\'' | '"') => {
                quote = Some(c);
                started = true;
            }
            (None, '\\') => {
                cur.extend(chars.next());
                started = true;
            }
            (None, c) if c.is_whitespace() => {
                if started {
                    out.push(std::mem::take(&mut cur));
                    started = false;
                }
            }
            (None, c) => {
                cur.push(c);
                started = true;
            }
        }
    }
    if started {
        out.push(cur);
    }
    out
}

/// What GNU `parallel` runs, and the names it is given in its own words.
struct Parallel {
    command: Vec<String>,
    /// After `:::`.
    args: Vec<String>,
    /// After `::::`, and `-a`.
    files: Vec<String>,
    replace: Option<String>,
}

fn parallel(own: &[String]) -> Option<Parallel> {
    const SHORT: &str = "aCdEIjJLNnPsS";
    const LONG: [&str; 38] = [
        "arg-file",
        "colsep",
        "delimiter",
        "eof",
        "jobs",
        "max-procs",
        "profile",
        "max-lines",
        "max-replace-args",
        "max-args",
        "max-chars",
        "sshlogin",
        "sshloginfile",
        "slf",
        "results",
        "res",
        "joblog",
        "workdir",
        "wd",
        "tmpdir",
        "tempdir",
        "timeout",
        "delay",
        "memfree",
        "load",
        "halt",
        "halt-on-error",
        "retries",
        "tag-string",
        "tagstring",
        "basefile",
        "bf",
        "return",
        "transfer-file",
        "tf",
        "nice",
        "rpl",
        "env",
    ];
    let separator = |t: &str| matches!(t, ":::" | "::::" | ":::+" | "::::+");
    let mut p = Parallel {
        command: Vec::new(),
        args: Vec::new(),
        files: Vec::new(),
        replace: None,
    };
    let mut i = 0;
    while let Some(t) = own.get(i) {
        if separator(t) || !t.starts_with('-') || t == "-" {
            break;
        }
        if t == "--" {
            i += 1;
            break;
        }
        if let Some(name) = t.strip_prefix("--") {
            let (n, v) = match name.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (name, None),
            };
            if matches!(n, "sshlogin" | "sshloginfile" | "slf") {
                // The commands run on other machines.
                return None;
            }
            let v = if v.is_none() && LONG.contains(&n) {
                i += 1;
                own.get(i).cloned()
            } else {
                v
            };
            match n {
                "arg-file" => p.files.extend(v),
                "replace" => p.replace = Some(v.unwrap_or_else(|| "{}".to_string())),
                _ => {}
            }
        } else {
            let letters: Vec<char> = t.chars().skip(1).collect();
            for (k, c) in letters.iter().enumerate() {
                if *c == 'S' {
                    return None;
                }
                if SHORT.contains(*c) {
                    let rest: String = letters[k + 1..].iter().collect();
                    let v = if rest.is_empty() {
                        i += 1;
                        own.get(i).cloned()
                    } else {
                        Some(rest)
                    };
                    match c {
                        'a' => p.files.extend(v),
                        'I' => p.replace = v,
                        _ => {}
                    }
                    break;
                }
                if *c == 'i' {
                    p.replace = Some("{}".to_string());
                }
            }
        }
        i += 1;
    }
    let rest = own.get(i..).unwrap_or(&[]);
    let sep = rest.iter().position(|t| separator(t)).unwrap_or(rest.len());
    p.command = rest[..sep].to_vec();
    let mut k = sep;
    while let Some(t) = rest.get(k) {
        let files = t.starts_with("::::");
        k += 1;
        while let Some(v) = rest.get(k).filter(|v| !separator(v)) {
            if files {
                p.files.push(v.clone());
            } else {
                p.args.push(v.clone());
            }
            k += 1;
        }
    }
    if p.command.is_empty() {
        // The arguments are the commands, and the runner reads them
        // (`shell::runner_lines`).
        return None;
    }
    Some(p)
}

/// What `find` finds, and what it does with it: the commands its `-exec`,
/// `-execdir`, `-ok` and `-okdir` run, each with whether it ends in `+`,
/// and whether it deletes what it finds.
pub struct Found {
    pub names: Vec<String>,
    pub execs: Vec<(Vec<String>, bool)>,
    pub deletes: bool,
}

/// `find [-H|-L|-P] [start…] [expression]`.
fn find(args: &[String], r: &mut Reader) -> Option<Found> {
    let mut i = 0;
    // A link it starts from is followed.
    let mut follows = false;
    while let Some(a) = args.get(i) {
        match a.as_str() {
            "-H" | "-L" | "-P" => {
                follows = a != "-P";
                i += 1;
            }
            "-D" => i += 2,
            o if o.starts_with("-O") => i += 1,
            _ => break,
        }
    }
    let mut starts: Vec<String> = Vec::new();
    while let Some(a) = args.get(i) {
        if (a.starts_with('-') && a.len() > 1) || a == "(" || a == "!" || a == "," {
            break;
        }
        starts.extend(crate::words::opened_names(a, r.cwd)?);
        i += 1;
    }
    if starts.is_empty() {
        starts.push(".".to_string());
    }
    for start in starts.iter_mut().filter(|s| follows && !s.ends_with('/')) {
        if delete::resolve_path_in(&home_expanded(start), r.cwd).is_dir() {
            start.push('/');
        }
    }
    let mut parser = Parser {
        words: &args[i..],
        at: 0,
        max_depth: None,
        min_depth: 0,
        execs: Vec::new(),
        deletes: false,
    };
    let expr = parser.list();
    let (max, min) = (parser.max_depth, parser.min_depth);
    let unplaced = parser.at < parser.words.len();
    let names = walk_names(&starts, r, max, &|e: &Entry| {
        if unplaced {
            // A word the parser could not place: any name may be printed.
            Tri::Maybe
        } else if e.depth < min {
            Tri::No
        } else {
            expr.as_ref().map_or(Tri::Yes, |x| x.eval(e))
        }
    });
    Some(Found {
        names,
        execs: parser.execs,
        deletes: parser.deletes,
    })
}

/// Each name the `starts` hold that `test` lets through, as `find` prints
/// it (the start, then the path below it), under the walk's budget; past
/// it, each file the floor names below a start that `test` lets through.
fn walk_names(
    starts: &[String],
    r: &mut Reader,
    max_depth: Option<usize>,
    test: &dyn Fn(&Entry) -> Tri,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for start in starts {
        let start = &home_expanded(start);
        let base = delete::resolve_path_in(start, r.cwd);
        r.cut |= r.any && !r.settled_at(start, r.cwd);
        // `link/` and `link/.` are the folder the link leads to.
        let meta = match start.ends_with('/') || start.ends_with("/.") {
            true => std::fs::metadata(&base),
            false => std::fs::symlink_metadata(&base),
        };
        let Ok(meta) = meta else {
            out.extend(r.any.then(|| start.clone()));
            continue;
        };
        let shown = |rel: &str| -> String {
            if rel.is_empty() {
                start.clone()
            } else if start.ends_with('/') {
                format!("{start}{rel}")
            } else {
                format!("{start}/{rel}")
            }
        };
        // A start is named as written: `.` is `.`, `src/` is `src`.
        let written = start.trim_end_matches('/');
        let top = Entry {
            shown: start.clone(),
            below: String::new(),
            name: if written.is_empty() {
                "/".to_string()
            } else {
                written.rsplit('/').next().unwrap_or(written).to_string()
            },
            dir: meta.is_dir(),
            link: meta.file_type().is_symlink(),
            depth: 0,
        };
        if test(&top) != Tri::No || r.any && !meta.is_dir() {
            out.push(top.shown.clone());
        }
        if !meta.is_dir() {
            continue;
        }
        if r.any {
            out.push(shown(ANY_NAME));
        }
        let was_capped = r.budget.capped;
        let mut full = false;
        for w in delete::walk_entries(&base, r.budget, max_depth) {
            let e = Entry {
                shown: shown(&w.below),
                below: w.below.clone(),
                name: w.below.rsplit('/').next().unwrap_or(&w.below).to_string(),
                dir: w.dir,
                link: w.link,
                depth: w.depth,
            };
            if test(&e) != Tri::No {
                out.push(e.shown);
                if out.len() >= MAX_NAMES {
                    full = true;
                    break;
                }
            }
        }
        r.cut |= full;
        if full || (r.budget.capped && !was_capped) {
            for p in crate::resolve::floor_names_under(&base, r.root) {
                let Ok(rel) = p.strip_prefix(&base) else {
                    continue;
                };
                let rel = rel.to_string_lossy().replace('\\', "/");
                if rel.is_empty() {
                    continue;
                }
                let depth = rel.split('/').count();
                let e = Entry {
                    shown: shown(&rel),
                    below: rel.clone(),
                    name: rel.rsplit('/').next().unwrap_or(&rel).to_string(),
                    dir: false,
                    link: false,
                    depth,
                };
                if max_depth.is_none_or(|m| depth <= m)
                    && test(&e) != Tri::No
                    && !out.contains(&e.shown)
                {
                    out.push(e.shown);
                }
            }
        }
    }
    out
}

/// `word` as the shell hands it to the program: a leading `~` or `$HOME` is
/// the home directory, so that a name printed below it is one the path
/// rules read whatever quotes a line puts around it.
fn home_expanded(word: &str) -> String {
    let Some(home) = delete::home_dir() else {
        return word.to_string();
    };
    let home = home.to_string_lossy().to_string();
    if word == "~" {
        return home;
    }
    if let Some(rest) = word.strip_prefix("~/") {
        return format!("{}/{rest}", home.trim_end_matches('/'));
    }
    match crate::policy::home_variable_rest(word) {
        Some(rest) => format!("{}{rest}", home.trim_end_matches('/')),
        None => word.to_string(),
    }
}

/// One entry a walk met.
pub struct Entry {
    /// As the command prints it.
    shown: String,
    /// Its path below the start, empty for the start itself.
    below: String,
    /// Its own name.
    name: String,
    dir: bool,
    link: bool,
    /// How far below the start: the start is 0.
    depth: usize,
}

/// Is `e` hidden from a search that leaves dot-named files out (`fd`, `rg`):
/// is a component of its path below the search path dot-named? A search
/// path named to it is searched, whatever its name (`fd . .claude`).
fn is_hidden_below(e: &Entry) -> bool {
    e.below.split('/').any(|c| c.starts_with('.'))
}

/// A test's answer: yes, no, or not known here (taken as yes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tri {
    Yes,
    No,
    Maybe,
}

impl Tri {
    fn not(self) -> Tri {
        match self {
            Tri::Yes => Tri::No,
            Tri::No => Tri::Yes,
            Tri::Maybe => Tri::Maybe,
        }
    }

    fn or(self, other: Tri) -> Tri {
        match (self, other) {
            (Tri::Yes, _) | (_, Tri::Yes) => Tri::Yes,
            (Tri::Maybe, _) | (_, Tri::Maybe) => Tri::Maybe,
            _ => Tri::No,
        }
    }
}

fn yes_no(b: bool) -> Tri {
    if b {
        Tri::Yes
    } else {
        Tri::No
    }
}

/// A find expression.
enum Expr {
    Name(String, bool),
    Path(String, bool),
    Type(Vec<char>),
    Fixed(Tri),
    Not(Box<Expr>),
    And(Vec<Expr>),
    Or(Vec<Expr>),
}

impl Expr {
    fn eval(&self, e: &Entry) -> Tri {
        match self {
            Expr::Name(p, ci) => yes_no(glob(p, &e.name, *ci)),
            Expr::Path(p, ci) => yes_no(glob(p, &e.shown, *ci)),
            Expr::Type(kinds) => yes_no(kinds.iter().any(|k| match k {
                'f' => !e.dir && !e.link,
                'd' => e.dir,
                'l' => e.link,
                _ => false,
            })),
            Expr::Fixed(t) => *t,
            Expr::Not(x) => x.eval(e).not(),
            Expr::And(xs) => {
                let mut out = Tri::Yes;
                for x in xs {
                    match x.eval(e) {
                        Tri::No => return Tri::No,
                        Tri::Maybe => out = Tri::Maybe,
                        Tri::Yes => {}
                    }
                }
                out
            }
            Expr::Or(xs) => xs.iter().fold(Tri::No, |acc, x| acc.or(x.eval(e))),
        }
    }
}

/// find's expression, as GNU find reads it: `,` below `-o` below `-a` (or
/// two expressions side by side) below `!`, and parentheses.
struct Parser<'a> {
    words: &'a [String],
    at: usize,
    max_depth: Option<usize>,
    min_depth: usize,
    execs: Vec<(Vec<String>, bool)>,
    deletes: bool,
}

impl Parser<'_> {
    fn peek(&self) -> Option<&str> {
        self.words.get(self.at).map(String::as_str)
    }

    fn list(&mut self) -> Option<Expr> {
        let mut parts: Vec<Expr> = Vec::new();
        loop {
            parts.extend(self.or());
            if self.peek() == Some(",") {
                self.at += 1;
                continue;
            }
            break;
        }
        // `a , b` prints what either prints.
        match parts.len() {
            0 => None,
            1 => parts.pop(),
            _ => Some(Expr::Or(parts)),
        }
    }

    fn or(&mut self) -> Option<Expr> {
        let mut parts: Vec<Expr> = Vec::new();
        parts.extend(self.and());
        while matches!(self.peek(), Some("-o" | "-or")) {
            self.at += 1;
            parts.extend(self.and());
        }
        match parts.len() {
            0 => None,
            1 => parts.pop(),
            _ => Some(Expr::Or(parts)),
        }
    }

    fn and(&mut self) -> Option<Expr> {
        let mut parts: Vec<Expr> = Vec::new();
        while let Some(w) = self.peek() {
            if matches!(w, "-o" | "-or" | "," | ")") {
                break;
            }
            if matches!(w, "-a" | "-and") {
                self.at += 1;
                continue;
            }
            match self.not() {
                Some(x) => parts.push(x),
                None => break,
            }
        }
        match parts.len() {
            0 => None,
            1 => parts.pop(),
            _ => Some(Expr::And(parts)),
        }
    }

    fn not(&mut self) -> Option<Expr> {
        if matches!(self.peek(), Some("!" | "-not")) {
            self.at += 1;
            return self.not().map(|x| Expr::Not(Box::new(x)));
        }
        self.primary()
    }

    fn primary(&mut self) -> Option<Expr> {
        let w = self.peek()?.to_string();
        self.at += 1;
        if w == "(" {
            let inner = self.list();
            if self.peek() == Some(")") {
                self.at += 1;
            }
            return Some(inner.unwrap_or(Expr::Fixed(Tri::Yes)));
        }
        let mut value = || -> Option<String> {
            let v = self.words.get(self.at).cloned();
            self.at += 1;
            v
        };
        Some(match w.as_str() {
            "-name" => Expr::Name(value()?, false),
            "-iname" => Expr::Name(value()?, true),
            "-path" | "-wholename" => Expr::Path(value()?, false),
            "-ipath" | "-iwholename" => Expr::Path(value()?, true),
            "-type" => Expr::Type(value()?.chars().filter(|c| *c != ',').collect()),
            "-maxdepth" => {
                self.max_depth = value()?.parse().ok();
                Expr::Fixed(Tri::Yes)
            }
            "-mindepth" => {
                self.min_depth = value()?.parse().unwrap_or(0);
                Expr::Fixed(Tri::Yes)
            }
            "-true" => Expr::Fixed(Tri::Yes),
            "-false" => Expr::Fixed(Tri::No),
            "-exec" | "-execdir" | "-ok" | "-okdir" => {
                let start = self.at;
                let mut end = start;
                let mut all = false;
                loop {
                    match self.words.get(end).map(String::as_str) {
                        None => {
                            // No end: find refuses the line and runs nothing.
                            self.at = end;
                            return Some(Expr::Fixed(Tri::No));
                        }
                        Some(";" | "\\;") => break,
                        Some("+") if end > start && self.words[end - 1] == "{}" => {
                            all = true;
                            break;
                        }
                        _ => end += 1,
                    }
                }
                self.execs.push((self.words[start..end].to_vec(), all));
                self.at = end + 1;
                // Whether the command succeeds is its own.
                Expr::Fixed(Tri::Maybe)
            }
            "-delete" => {
                self.deletes = true;
                Expr::Fixed(Tri::Maybe)
            }
            // Tests and actions that take a value and are not evaluated here.
            "-regex" | "-iregex" | "-newer" | "-anewer" | "-cnewer" | "-perm" | "-size"
            | "-user" | "-group" | "-uid" | "-gid" | "-links" | "-inum" | "-samefile"
            | "-mtime" | "-mmin" | "-atime" | "-amin" | "-ctime" | "-cmin" | "-used"
            | "-fstype" | "-context" | "-xtype" | "-lname" | "-ilname" | "-regextype"
            | "-printf" | "-fprint" | "-fprint0" | "-fls" | "-newerXY" => {
                value()?;
                Expr::Fixed(Tri::Maybe)
            }
            "-fprintf" => {
                value()?;
                value()?;
                Expr::Fixed(Tri::Maybe)
            }
            o if o.starts_with("-newer") => {
                value()?;
                Expr::Fixed(Tri::Maybe)
            }
            "-print"
            | "-print0"
            | "-ls"
            | "-prune"
            | "-quit"
            | "-depth"
            | "-d"
            | "-xdev"
            | "-mount"
            | "-noleaf"
            | "-follow"
            | "-daystart"
            | "-nowarn"
            | "-warn"
            | "-ignore_readdir_race"
            | "-noignore_readdir_race"
            | "-nouser"
            | "-nogroup" => Expr::Fixed(Tri::Yes),
            "-empty" | "-readable" | "-writable" | "-executable" => Expr::Fixed(Tri::Maybe),
            _ => {
                // Not a word find knows here: give it back.
                self.at -= 1;
                return None;
            }
        })
    }
}

/// `fnmatch` as find's `-name` and `-path` use it: `*`, `?` and `[…]`, a
/// backslash taking the next character as itself, and `*` crossing `/`.
fn glob(pattern: &str, text: &str, fold_case: bool) -> bool {
    let fold = |s: &str| {
        if fold_case {
            s.to_lowercase()
        } else {
            s.to_string()
        }
    };
    let p: Vec<char> = fold(pattern).chars().collect();
    let t: Vec<char> = fold(text).chars().collect();
    glob_at(&p, &t)
}

fn glob_at(p: &[char], t: &[char]) -> bool {
    let Some((&c, rest)) = p.split_first() else {
        return t.is_empty();
    };
    match c {
        '*' => (0..=t.len()).any(|k| glob_at(rest, &t[k..])),
        '?' => !t.is_empty() && glob_at(rest, &t[1..]),
        '[' => {
            let Some(close) = rest.iter().skip(1).position(|&x| x == ']').map(|k| k + 1) else {
                return t.first() == Some(&'[') && glob_at(rest, &t[1..]);
            };
            let Some(&ch) = t.first() else {
                return false;
            };
            let set = &rest[..close];
            let (negated, set) = match set.first() {
                Some('!' | '^') => (true, &set[1..]),
                _ => (false, set),
            };
            let mut hit = false;
            let mut k = 0;
            while k < set.len() {
                if k + 2 < set.len() && set[k + 1] == '-' {
                    hit |= set[k] <= ch && ch <= set[k + 2];
                    k += 3;
                } else {
                    hit |= set[k] == ch;
                    k += 1;
                }
            }
            hit != negated && glob_at(&rest[close + 1..], &t[1..])
        }
        '\\' => match rest.split_first() {
            Some((&e, after)) => t.first() == Some(&e) && glob_at(after, &t[1..]),
            None => t == ['\\'],
        },
        _ => t.first() == Some(&c) && glob_at(rest, &t[1..]),
    }
}

/// `fd [options] [pattern] [path…]`, with its `-x` or `-X` commands.
fn fd(args: &[String], r: &mut Reader) -> Option<Found> {
    const VALUED: [&str; 26] = [
        "-e",
        "--extension",
        "-t",
        "--type",
        "-d",
        "--max-depth",
        "--min-depth",
        "--exact-depth",
        "-E",
        "--exclude",
        "-j",
        "--threads",
        "-S",
        "--size",
        "--changed-within",
        "--changed-before",
        "-o",
        "--owner",
        "--base-directory",
        "--search-path",
        "-c",
        "--color",
        "--max-results",
        "--batch-size",
        "--path-separator",
        "--ignore-file",
    ];
    let mut hidden = false;
    let mut globbing = false;
    let mut fixed = false;
    let mut full_path = false;
    let mut fold: Option<bool> = None;
    let mut extensions: Vec<String> = Vec::new();
    let mut types: Vec<String> = Vec::new();
    let mut max_depth: Option<usize> = None;
    let mut positional: Vec<String> = Vec::new();
    let mut searches: Vec<String> = Vec::new();
    let mut execs: Vec<(Vec<String>, bool)> = Vec::new();
    let mut i = 0;
    while let Some(a) = args.get(i) {
        let (name, attached) = match a.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n, Some(v.to_string())),
            _ => (a.as_str(), None),
        };
        match name {
            "-x" | "--exec" | "-X" | "--exec-batch" => {
                let start = i + 1;
                let mut end = start;
                while end < args.len() && args[end] != ";" && args[end] != "\\;" {
                    end += 1;
                }
                execs.push((
                    args[start..end].to_vec(),
                    name == "-X" || name == "--exec-batch",
                ));
                i = end + 1;
                continue;
            }
            "-H" | "--hidden" | "-u" | "--unrestricted" => hidden = true,
            "-g" | "--glob" => globbing = true,
            "-F" | "--fixed-strings" => fixed = true,
            "-p" | "--full-path" => full_path = true,
            "-i" | "--ignore-case" => fold = Some(true),
            "-s" | "--case-sensitive" => fold = Some(false),
            "--" => {
                positional.extend(args[i + 1..].iter().cloned());
                break;
            }
            v if VALUED.contains(&v) => {
                let value = match attached {
                    Some(x) => x,
                    None => {
                        i += 1;
                        args.get(i)?.clone()
                    }
                };
                match v {
                    "-e" | "--extension" => {
                        extensions.push(value.trim_start_matches('.').to_lowercase())
                    }
                    "-t" | "--type" => types.push(value),
                    "-d" | "--max-depth" | "--exact-depth" => max_depth = value.parse().ok(),
                    "--search-path" | "--base-directory" => searches.push(value),
                    _ => {}
                }
            }
            v if v.starts_with("--") => {}
            v if v.starts_with('-') && v.len() > 1 => {
                let letters = &v[1..];
                hidden |= letters.contains(['H', 'u']);
                globbing |= letters.contains('g');
                fixed |= letters.contains('F');
                full_path |= letters.contains('p');
                if letters.contains('i') {
                    fold = Some(true);
                }
            }
            _ => positional.push(a.clone()),
        }
        i += 1;
    }
    let (pattern, paths) = match positional.split_first() {
        Some((p, rest)) => (Some(p.clone()), rest.to_vec()),
        None => (None, Vec::new()),
    };
    let mut starts: Vec<String> = Vec::new();
    for p in paths.iter().chain(searches.iter()) {
        starts.extend(crate::words::opened_names(p, r.cwd)?);
    }
    if starts.is_empty() {
        starts.push(".".to_string());
    }
    // Smart case: a pattern with an upper-case letter is matched as written.
    let fold = fold.unwrap_or_else(|| {
        pattern
            .as_ref()
            .is_none_or(|p| !p.chars().any(char::is_uppercase))
    });
    let test = |e: &Entry| -> Tri {
        if e.depth == 0 {
            // fd prints what is below its search paths, not them.
            return Tri::No;
        }
        if !hidden && is_hidden_below(e) {
            return Tri::No;
        }
        if !types.is_empty()
            && !types.iter().any(|t| match t.as_str() {
                "f" | "file" => !e.dir && !e.link,
                "d" | "dir" | "directory" => e.dir,
                "l" | "symlink" => e.link,
                _ => true,
            })
        {
            return Tri::No;
        }
        if !extensions.is_empty()
            && !extensions
                .iter()
                .any(|x| e.name.to_lowercase().ends_with(&format!(".{x}")))
        {
            return Tri::No;
        }
        let Some(p) = &pattern else {
            return Tri::Yes;
        };
        let subject = if full_path {
            e.shown.as_str()
        } else {
            e.name.as_str()
        };
        let (p, subject) = if fold {
            (p.to_lowercase(), subject.to_lowercase())
        } else {
            (p.clone(), subject.to_string())
        };
        if globbing {
            yes_no(glob(&p, &subject, false))
        } else if fixed {
            yes_no(subject.contains(p.as_str()))
        } else {
            simple_regex(&p, &subject)
        }
    };
    let names = walk_names(&starts, r, max_depth, &test)
        .into_iter()
        .map(|n| n.strip_prefix("./").map(str::to_string).unwrap_or(n))
        .collect();
    Some(Found {
        names,
        execs,
        deletes: false,
    })
}

/// A regular expression made only of letters, digits, `_`, `-`, `/`, ` `,
/// `.` (any one character), a backslash before a character that is not a
/// letter or a digit, and the anchors `^` and `$`, searched for in `text`;
/// anything else is not evaluated here.
fn simple_regex(pattern: &str, text: &str) -> Tri {
    let mut atoms: Vec<Option<char>> = Vec::new();
    let mut chars = pattern.chars().peekable();
    let start = chars.peek() == Some(&'^');
    if start {
        chars.next();
    }
    let mut end = false;
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some(e) if !e.is_alphanumeric() => atoms.push(Some(e)),
                _ => return Tri::Maybe,
            },
            '.' => atoms.push(None),
            '$' if chars.peek().is_none() => end = true,
            c if c.is_alphanumeric()
                || matches!(c, '_' | '-' | '/' | ' ' | '=' | ':' | ',' | '@' | '%' | '#') =>
            {
                atoms.push(Some(c))
            }
            _ => return Tri::Maybe,
        }
    }
    let t: Vec<char> = text.chars().collect();
    let fits = |at: usize| {
        at + atoms.len() <= t.len()
            && atoms
                .iter()
                .enumerate()
                .all(|(k, a)| a.is_none_or(|c| t[at + k] == c))
    };
    let found = if start {
        fits(0) && (!end || atoms.len() == t.len())
    } else if end {
        t.len() >= atoms.len() && fits(t.len() - atoms.len())
    } else {
        (0..=t.len()).any(fits)
    };
    yes_no(found)
}

/// `ls [options] [path…]`: a directory's entries by their own names (with
/// `-a` or `-A` the dot-named ones too), a file by the name it was given. A
/// long listing, `-R` and the like print more than names: not read.
fn ls(args: &[String], cwd: &Path, any: bool) -> Option<Vec<String>> {
    let mut all = false;
    let mut itself = false;
    let mut paths: Vec<String> = Vec::new();
    for a in args {
        if let Some(flags) = a
            .strip_prefix('-')
            .filter(|f| !f.starts_with('-') && !f.is_empty())
        {
            for c in flags.chars() {
                match c {
                    'a' | 'A' => all = true,
                    'd' => itself = true,
                    '1' | 'F' | 'p' | 'h' | 'N' | 'Q' | 'U' | 'S' | 't' | 'r' | 'v' | 'X' | 'c'
                    | 'u' | 'f' => {}
                    _ => return None,
                }
            }
        } else if let Some(long) = a.strip_prefix("--") {
            match long {
                "all" | "almost-all" => all = true,
                "directory" => itself = true,
                l if l.starts_with("color") || l.starts_with("sort") => {}
                _ => return None,
            }
        } else {
            // One made by then has a name of its own in the same folder.
            let folder = a.rsplit_once('/').map_or("", |(folder, _)| folder);
            let another = if folder.is_empty() {
                ANY_NAME.into()
            } else {
                format!("{folder}/{ANY_NAME}")
            };
            paths.extend(
                any.then_some(another)
                    .filter(|_| crate::words::is_opened(a)),
            );
            paths.extend(crate::words::opened_names(a, cwd)?);
        }
    }
    if paths.is_empty() {
        paths.push(".".to_string());
    }
    let mut out: Vec<String> = Vec::new();
    out.extend(any.then(|| ANY_NAME.to_string()));
    for p in &paths {
        let path = delete::resolve_path_in(p, cwd);
        let Ok(meta) = std::fs::metadata(&path) else {
            out.extend(any.then(|| p.clone()));
            continue;
        };
        if itself || !meta.is_dir() {
            out.push(p.clone());
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&path) else {
            continue;
        };
        let mut names: Vec<String> = entries
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| all || !n.starts_with('.'))
            .collect();
        names.sort();
        out.extend(names);
        if out.len() >= MAX_NAMES {
            break;
        }
    }
    Some(out)
}

/// `git ls-files [options] [--] [path…]`, read as every file below the
/// paths: what git lists is among them.
fn git_ls_files(words: &[String], r: &mut Reader) -> Option<Vec<String>> {
    let g = delete::git_without_global_options(words).unwrap_or_else(|| words.to_vec());
    if g.get(1).map(String::as_str) != Some("ls-files") {
        return None;
    }
    // What is not on the disk (`--deleted`), and what is more than a name
    // to a line (`--stage`, `--format`, a tag in front): not read here.
    if g[2..].iter().any(|a| {
        matches!(
            a.as_str(),
            "-d" | "--deleted"
                | "-s"
                | "--stage"
                | "-u"
                | "--unmerged"
                | "-t"
                | "-v"
                | "-f"
                | "-k"
                | "--killed"
                | "--debug"
                | "--eol"
                | "--resolve-undo"
        ) || a.starts_with("--format")
            || (a.len() > 2
                && a.starts_with('-')
                && !a.starts_with("--")
                && a[1..].contains(['d', 's', 'u', 't', 'v', 'f', 'k']))
    }) {
        return None;
    }
    let mut starts: Vec<String> = Vec::new();
    for a in g[2..].iter().filter(|a| !a.starts_with('-')) {
        starts.extend(crate::words::opened_names(a, r.cwd)?);
    }
    if starts.is_empty() {
        starts.push(".".to_string());
    }
    Some(
        walk_names(&starts, r, None, &|e: &Entry| {
            yes_no(!e.dir && !e.shown.split('/').any(|c| c.eq_ignore_ascii_case(".git")))
        })
        .into_iter()
        .map(|n| n.strip_prefix("./").map(str::to_string).unwrap_or(n))
        .collect(),
    )
}

/// `git diff --name-only [commit…] [-- path…]`: what git answers now, and
/// each file a command before this one on the line writes, which it may have
/// changed by then.
fn git_diff_names(words: &[String], r: &mut Reader) -> Option<Vec<String>> {
    let g = delete::git_without_global_options(words).unwrap_or_else(|| words.to_vec());
    let args = g.get(2..).unwrap_or(&[]);
    if g.get(1).map(String::as_str) != Some("diff") || !args.iter().any(|a| a == "--name-only") {
        return None;
    }
    let plain = |a: &String| {
        let known = matches!(
            a.as_str(),
            "--name-only" | "--cached" | "--staged" | "--relative" | "--no-renames" | "--"
        ) || a.starts_with("--diff-filter=");
        known || !a.starts_with('-') && !a.contains(['$', '`'])
    };
    if words.iter().any(|w| w == "-C") || !args.iter().all(plain) {
        return None;
    }
    let args: Vec<&str> = std::iter::once("diff")
        .chain(["--no-ext-diff", "--no-textconv"])
        .chain(args.iter().map(String::as_str))
        .collect();
    let mut names = crate::gitbrings::lines(r.cwd, &args)?;
    let top = crate::delete::real_path(r.cwd);
    for w in r.written {
        let path = crate::delete::real_path(&w.path);
        names.extend(
            path.strip_prefix(&top)
                .ok()
                .map(|p| p.display().to_string()),
        );
    }
    names.extend(r.any.then(|| ANY_NAME.to_string()));
    names.sort();
    names.dedup();
    Some(names)
}

/// A pattern a search is given, read as far as it is read here.
struct Search {
    patterns: Vec<String>,
    /// Unreadable: patterns from a file, or matching lines that do not match.
    unread: bool,
    fixed: bool,
    fold: bool,
    /// `-L`: the files that do not match.
    without: bool,
}

impl Search {
    /// Does the file at `path` hold a match: read when it can be.
    fn in_file(&self, path: &Path, r: &mut Reader) -> Tri {
        if self.unread {
            return Tri::Maybe;
        }
        let regex = !self.fixed;
        if regex
            && self
                .patterns
                .iter()
                .any(|p| simple_regex(p, "") == Tri::Maybe)
        {
            return Tri::Maybe;
        }
        let Ok(meta) = std::fs::metadata(path) else {
            return Tri::No;
        };
        if !meta.is_file() {
            return Tri::No;
        }
        if meta.len() > MAX_SEARCHED || r.searched + meta.len() > MAX_SEARCH_TOTAL {
            return Tri::Maybe;
        }
        r.searched += meta.len();
        let Ok(bytes) = std::fs::read(path) else {
            return Tri::Maybe;
        };
        let text = String::from_utf8_lossy(&bytes);
        let text = if self.fold {
            text.to_lowercase()
        } else {
            text.to_string()
        };
        let pats: Vec<String> = self
            .patterns
            .iter()
            .map(|p| {
                if self.fold {
                    p.to_lowercase()
                } else {
                    p.clone()
                }
            })
            .collect();
        let hit = pats.iter().any(|p| {
            if self.fixed {
                p.is_empty() || text.contains(p.as_str())
            } else {
                text.lines().any(|l| simple_regex(p, l) == Tri::Yes)
            }
        });
        yes_no(hit != self.without)
    }
}

/// `rg -l`, `rg --files` and their kin: the files below the paths, without
/// the dot-named ones unless `--hidden`, that hold a match.
fn rg(args: &[String], r: &mut Reader) -> Option<Vec<String>> {
    const VALUED_SHORT: &str = "efgtTmABCjMdErE";
    const VALUED_LONG: [&str; 26] = [
        "regexp",
        "file",
        "glob",
        "iglob",
        "type",
        "type-not",
        "max-count",
        "after-context",
        "before-context",
        "context",
        "threads",
        "max-columns",
        "max-depth",
        "encoding",
        "replace",
        "sort",
        "sortr",
        "color",
        "colors",
        "pre",
        "pre-glob",
        "type-add",
        "type-clear",
        "max-filesize",
        "path-separator",
        "engine",
    ];
    let mut lists = false;
    let mut files_only = false;
    let mut hidden = false;
    let mut search = Search {
        patterns: Vec::new(),
        unread: false,
        fixed: false,
        fold: false,
        without: false,
    };
    let mut smart = false;
    let mut globs: Vec<String> = Vec::new();
    let mut positional: Vec<String> = Vec::new();
    let mut i = 0;
    while let Some(a) = args.get(i) {
        if a == "--" {
            positional.extend(args[i + 1..].iter().cloned());
            break;
        }
        if let Some(long) = a.strip_prefix("--") {
            let (name, v) = match long.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (long, None),
            };
            let v = if v.is_none() && VALUED_LONG.contains(&name) {
                i += 1;
                args.get(i).cloned()
            } else {
                v
            };
            match name {
                "files-with-matches" => lists = true,
                "files-without-match" => {
                    lists = true;
                    search.without = true;
                }
                "files" => {
                    lists = true;
                    files_only = true;
                }
                "hidden" | "unrestricted" => hidden = true,
                "ignore-case" => search.fold = true,
                "smart-case" => smart = true,
                "fixed-strings" => search.fixed = true,
                "invert-match" | "file" => search.unread = true,
                "regexp" => search.patterns.extend(v),
                "glob" | "iglob" => globs.extend(v),
                _ => {}
            }
        } else if a.len() > 1 && a.starts_with('-') {
            let letters: Vec<char> = a.chars().skip(1).collect();
            for (k, c) in letters.iter().enumerate() {
                match c {
                    'l' => lists = true,
                    '.' | 'u' => hidden = true,
                    'i' => search.fold = true,
                    'S' => smart = true,
                    'F' => search.fixed = true,
                    'v' => search.unread = true,
                    _ => {}
                }
                if VALUED_SHORT.contains(*c) {
                    let rest: String = letters[k + 1..].iter().collect();
                    let v = if rest.is_empty() {
                        i += 1;
                        args.get(i).cloned()
                    } else {
                        Some(rest)
                    };
                    match c {
                        'e' => search.patterns.extend(v),
                        'f' => search.unread = true,
                        'g' => globs.extend(v),
                        _ => {}
                    }
                    break;
                }
            }
        } else {
            positional.push(a.clone());
        }
        i += 1;
    }
    if !lists {
        return None;
    }
    let paths: Vec<String> = if files_only || !search.patterns.is_empty() {
        positional
    } else {
        let mut p = positional.into_iter();
        search.patterns.extend(p.next());
        p.collect()
    };
    if smart
        && search
            .patterns
            .iter()
            .all(|p| !p.chars().any(char::is_uppercase))
    {
        search.fold = true;
    }
    let mut starts: Vec<String> = Vec::new();
    for p in &paths {
        starts.extend(crate::words::opened_names(p, r.cwd)?);
    }
    if starts.is_empty() {
        starts.push(".".to_string());
    }
    let candidates = walk_names(&starts, r, None, &|e: &Entry| {
        if e.dir || e.link {
            return Tri::No;
        }
        if !hidden && is_hidden_below(e) {
            return Tri::No;
        }
        if e.shown.split('/').any(|c| c == ".git") {
            return Tri::No;
        }
        let (keep, drop): (Vec<&String>, Vec<&String>) =
            globs.iter().partition(|g| !g.starts_with('!'));
        if drop
            .iter()
            .any(|g| glob(&g[1..], &e.name, false) || glob(&g[1..], &e.shown, false))
        {
            return Tri::No;
        }
        if !keep.is_empty()
            && !keep
                .iter()
                .any(|g| glob(g, &e.name, false) || glob(g, &e.shown, false))
        {
            return Tri::No;
        }
        Tri::Maybe
    });
    let mut out = Vec::new();
    for n in candidates {
        let any = r.any && n.ends_with(ANY_NAME);
        let keep =
            files_only || any || search.in_file(&delete::resolve_path_in(&n, r.cwd), r) != Tri::No;
        if keep {
            out.push(n.strip_prefix("./").map(str::to_string).unwrap_or(n));
        }
    }
    Some(out)
}

/// `grep -l` and `grep -L` over the files named, or with `-r` the files
/// below the paths, that hold a match.
fn grep(head: &str, args: &[String], r: &mut Reader) -> Option<Vec<String>> {
    const VALUED_SHORT: &str = "efmABCdD";
    const VALUED_LONG: [&str; 14] = [
        "regexp",
        "file",
        "max-count",
        "after-context",
        "before-context",
        "context",
        "include",
        "exclude",
        "exclude-dir",
        "exclude-from",
        "label",
        "devices",
        "directories",
        "binary-files",
    ];
    let mut lists = false;
    let mut recursive = false;
    let mut follows = false;
    let mut search = Search {
        patterns: Vec::new(),
        unread: false,
        fixed: head == "fgrep",
        fold: false,
        without: false,
    };
    let mut include: Vec<String> = Vec::new();
    let mut exclude: Vec<String> = Vec::new();
    let mut exclude_dir: Vec<String> = Vec::new();
    let mut positional: Vec<String> = Vec::new();
    let mut i = 0;
    while let Some(a) = args.get(i) {
        if a == "--" {
            positional.extend(args[i + 1..].iter().cloned());
            break;
        }
        if let Some(long) = a.strip_prefix("--") {
            let (name, v) = match long.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (long, None),
            };
            let v = if v.is_none() && VALUED_LONG.contains(&name) {
                i += 1;
                args.get(i).cloned()
            } else {
                v
            };
            match name {
                "files-with-matches" => lists = true,
                "files-without-match" => {
                    lists = true;
                    search.without = true;
                }
                "recursive" => recursive = true,
                "dereference-recursive" => {
                    recursive = true;
                    follows = true;
                }
                "ignore-case" => search.fold = true,
                "fixed-strings" => search.fixed = true,
                "invert-match" | "file" => search.unread = true,
                "regexp" => search.patterns.extend(v),
                "include" => include.extend(v),
                "exclude" => exclude.extend(v),
                "exclude-dir" => exclude_dir.extend(v),
                "quiet" | "silent" => return Some(Vec::new()),
                _ => {}
            }
        } else if a.len() > 1 && a.starts_with('-') {
            let letters: Vec<char> = a.chars().skip(1).collect();
            for (k, c) in letters.iter().enumerate() {
                match c {
                    'l' => lists = true,
                    'L' => {
                        lists = true;
                        search.without = true;
                    }
                    'r' => recursive = true,
                    'R' => {
                        recursive = true;
                        follows = true;
                    }
                    'i' | 'y' => search.fold = true,
                    'F' => search.fixed = true,
                    'v' => search.unread = true,
                    'q' => return Some(Vec::new()),
                    _ => {}
                }
                if VALUED_SHORT.contains(*c) {
                    let rest: String = letters[k + 1..].iter().collect();
                    let v = if rest.is_empty() {
                        i += 1;
                        args.get(i).cloned()
                    } else {
                        Some(rest)
                    };
                    match c {
                        'e' => search.patterns.extend(v),
                        'f' => search.unread = true,
                        _ => {}
                    }
                    break;
                }
            }
        } else {
            positional.push(a.clone());
        }
        i += 1;
    }
    if !lists {
        return None;
    }
    let paths: Vec<String> = if search.patterns.is_empty() {
        let mut p = positional.into_iter();
        search.patterns.extend(p.next());
        p.collect()
    } else {
        positional
    };
    if search.patterns.is_empty() {
        return None;
    }
    let mut starts: Vec<String> = Vec::new();
    for p in &paths {
        starts.extend(crate::words::opened_names(p, r.cwd)?);
    }
    if starts.is_empty() {
        if !recursive {
            // Standard input, which prints `(standard input)`.
            return None;
        }
        starts.push(".".to_string());
    }
    let candidates: Vec<String> = if recursive {
        walk_names(&starts, r, None, &|e: &Entry| {
            if e.dir || (e.link && !follows && e.depth > 0) {
                return Tri::No;
            }
            let dirs: Vec<&str> = e.shown.split('/').collect();
            let dirs = &dirs[..dirs.len().saturating_sub(1)];
            if dirs
                .iter()
                .any(|d| exclude_dir.iter().any(|g| glob(g, d, false)))
            {
                return Tri::No;
            }
            if exclude.iter().any(|g| glob(g, &e.name, false)) {
                return Tri::No;
            }
            if !include.is_empty() && !include.iter().any(|g| glob(g, &e.name, false)) {
                return Tri::No;
            }
            Tri::Maybe
        })
    } else {
        starts
    };
    let mut out = Vec::new();
    for n in candidates {
        let any = r.any && n.ends_with(ANY_NAME);
        if any || search.in_file(&delete::resolve_path_in(&n, r.cwd), r) != Tri::No {
            out.push(n);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(s: &str) -> Vec<String> {
        delete::tokenize_words(s)
    }

    /// Each turn bash takes of a loop is one the gate reads, or the gate says
    /// it does not know them all.
    #[cfg(unix)]
    #[test]
    fn the_turns_of_a_loop_are_the_shells() {
        use crate::shell::{reading_as, split_segments_from, turns_through, Reading};
        let Some(bash) = crate::shell::bash_for_tests() else {
            return;
        };
        let tree = crate::testutil::TempTree::new("turns-of-a-loop");
        for file in ["a.txt", "b c.txt", "sub/a.txt", "sub/deep/d.txt"] {
            tree.file(file, "x");
        }
        std::fs::write(tree.path().join("list"), "a 1\nb 2\nsub/a 3\n").unwrap();
        let start = tree.path().canonicalize().expect("it is there");
        let loops = [
            "for D in a b 'c d'; do HERE; done",
            "for D in a \\\n  b; do HERE; done",
            "for D in *.txt; do HERE; done",
            "for D in {a,b}/x sub/*; do HERE; done",
            "for D in $(ls); do HERE; done",
            "for D in `ls sub`; do HERE; done",
            "for D in $(find . -name '*.txt'); do HERE; done",
            "for D in $(seq 3); do HERE; done",
            "for D in $(seq 2 3 9); do HERE; done",
            "for D in {1..3}; do HERE; done",
            "for D in $(cat list); do HERE; done",
            "L='a b'; for D in $L; do HERE; done",
            "L='a b'; for D in \"$L\" c; do HERE; done",
            "A=(a 'b c'); for D in \"${A[@]}\"; do HERE; done",
            "set -- a 'b c'; for D; do HERE; done",
            "set -- a 'b c'; for D in \"$@\"; do HERE; done",
            "for D in a b; do for E in c d; do HERE; done; done",
            "for D in a b; do for E in $D.x $D.y; do HERE; done; done",
            "for D in a; do for E in c d e; do HERE; done; done; for D in z; do HERE; done",
            "ls | while read D; do HERE; done",
            "printf '%s\\n' a 'b c' | while read D E; do HERE; done",
            "printf '%s\\n' a 'b c' | while IFS= read -r D; do HERE; done",
            "echo a b | while read D E; do HERE; done",
            "while read D E; do HERE; done < list",
            "while read -r D; do HERE; done <<< a",
            "while read D E; do HERE; done <<X\na b\nc d e\nX",
            "cat list | while read D E; do HERE; done",
            "find sub -name '*.txt' | while read D; do HERE; done",
            "for D in a b; do E=\"$D/x\"; HERE; done",
            "for D in a.txt b.txt; do E=\"${D%.txt}\"; HERE; done",
            "for D in a.txt; do E=$(basename \"$D\" .txt); HERE; done",
            "for D in a b; do E=$D; D=q; HERE; done",
            "for D in a b c; do HERE; E=$D; done",
            "E=x; for D in a b c; do HERE; E=$D; done",
            "E=x; for D in a b; do HERE; if [ $D = a ]; then E=y; else E=z; fi; done",
            "for D in a b c; do if [ $D = b ]; then E=y; else E=z; fi; HERE; done",
            "for D in a b c; do [ $D = b ] && E=y || E=z; HERE; done",
            "E=x; ls | while read D; do HERE; E=$D; done",
            "D=a; while [ -z \"$E\" ]; do HERE; D=b; [ $D = b ] && E=y; done; HERE",
            "for D in sub deep; do cd $D; E=${PWD##*/}; HERE; done",
            "for D in a b; do for E in c d; do HERE; D=q; done; done",
        ];
        let mut wrong = Vec::new();
        for line in loops {
            let print = "printf '<%s|%s>\\n' \"$D\" \"$E\" >&2";
            let ran = std::process::Command::new(bash)
                .args(["-c", &line.replace("HERE", print)])
                .current_dir(&start)
                .env_remove("E")
                .stdin(std::process::Stdio::null())
                .output()
                .expect("bash runs");
            let theirs = String::from_utf8_lossy(&ran.stderr).into_owned();
            assert!(theirs.starts_with('<'), "{line}: {theirs}");
            let line = line.replace("HERE", "rm \"$D\" \"$E\"");
            let mut ours: Vec<(String, String)> = Vec::new();
            for turn in 0..turns_through(&line, Some(&start)) {
                let reading = Reading::Turn(turn as u8);
                let segs = reading_as(reading, || split_segments_from(&line, Some(&start)));
                for seg in segs.iter().filter(|s| s.command().starts_with("rm ")) {
                    let words = crate::delete::tokenize_detailed(seg.command());
                    let word = |k: usize| words.get(k).map(|t| t.text.clone()).unwrap_or_default();
                    ours.push((word(1), word(2)));
                }
            }
            let unread = |w: &str| w.contains(['$', '`']);
            for turn in theirs.lines() {
                let turn = turn.trim_start_matches('<').trim_end_matches('>');
                let (d, e) = turn.split_once('|').expect("both");
                let read = |(x, y): &(String, String)| {
                    (x == d || unread(x)) && (y == e || unread(y) || e.is_empty())
                };
                if !ours.iter().any(read) {
                    wrong.push(format!("{line:?}: {turn}, not {ours:?}"));
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn glob_reads_as_fnmatch_does() {
        assert!(glob("*.json", "settings.json", false));
        assert!(glob("settings*.json", "settings.local.json", false));
        assert!(!glob("*.pyc", "settings.json", false));
        assert!(glob("*/.claude/*", "./.claude/settings.json", false));
        assert!(glob("[sx]ettings.json", "settings.json", false));
        assert!(!glob("[!s]ettings.json", "settings.json", false));
        assert!(glob("SETTINGS.JSON", "settings.json", true));
        assert!(glob("a\\*b", "a*b", false));
        assert!(!glob("a\\*b", "axb", false));
    }

    #[test]
    fn a_simple_regular_expression_is_read_and_the_rest_is_not() {
        assert_eq!(simple_regex("settings.json", "settings.json"), Tri::Yes);
        assert_eq!(simple_regex("\\.pyc$", "settings.json"), Tri::No);
        assert_eq!(simple_regex("\\.pyc$", "x.pyc"), Tri::Yes);
        assert_eq!(simple_regex("^set", "settings.json"), Tri::Yes);
        assert_eq!(simple_regex("(a|b)", "a"), Tri::Maybe);
    }

    #[test]
    fn xargs_reads_its_own_options_and_the_input_as_it_splits_it() {
        let w = words("-0 -n1 -P4 rm -f");
        let x = xargs(&w, Some(3)).unwrap();
        assert_eq!(x.command, vec!["rm", "-f"]);
        assert!(x.items);
        let w = words("-I{} cp {} /tmp/");
        let x = xargs(&w, Some(1)).unwrap();
        assert_eq!(x.replace.as_deref(), Some("{}"));
        assert_eq!(x.command, vec!["cp", "{}", "/tmp/"]);
        let w = words("-I % mv % %.bak");
        let x = xargs(&w, Some(2)).unwrap();
        assert_eq!(x.replace.as_deref(), Some("%"));
        let w = words("-a list.txt rm");
        let x = xargs(&w, Some(2)).unwrap();
        assert_eq!(x.arg_file.as_deref(), Some("list.txt"));
        let x = xargs(&words("rm"), Some(0)).unwrap();
        assert_eq!(
            x.split(&["a b".to_string(), "'c d'".to_string()]),
            vec!["a", "b", "c d"]
        );
        assert_eq!(
            xargs_words("one \"two three\" fo\\ ur"),
            vec!["one", "two three", "fo ur"]
        );
    }

    #[test]
    fn the_commands_names_are_put_where_the_placeholder_is() {
        let n = vec!["a b".to_string(), ".claude/settings.json".to_string()];
        assert_eq!(
            run_with(&words("rm -f"), &n, None, true),
            vec!["rm -f 'a b' .claude/settings.json"]
        );
        // A placeholder that is a word of its own: a line for each of the
        // first few names, and past those one more with them all.
        assert_eq!(
            run_with(&words("cp {} /tmp/"), &n, Some("{}"), false),
            vec!["cp 'a b' /tmp/", "cp .claude/settings.json /tmp/"]
        );
        let many: Vec<String> = (0..20).map(|k| format!("f{k}")).collect();
        let lines = run_with(&words("rm {}"), &many, Some("{}"), false);
        assert_eq!(lines.len(), FEW + 1);
        assert_eq!(lines[0], "rm f0");
        assert_eq!(lines[FEW], format!("rm {}", many.join(" ")));
        // One inside a word: a line for each name.
        assert_eq!(
            run_with(&words("cp {} {}.bak"), &n, Some("{}"), false),
            vec![
                "cp 'a b' 'a b.bak'",
                "cp .claude/settings.json .claude/settings.json.bak"
            ]
        );
        assert_eq!(
            run_with(&words("rm {} +"), &n[1..], Some("{}"), true),
            vec!["rm .claude/settings.json +"]
        );
        assert_eq!(
            run_with_braces(&words("mv {} {.}.bak"), &n[1..], None),
            vec!["mv .claude/settings.json .claude/settings.bak"]
        );
        assert_eq!(
            run_with_braces(&words("rm {//}/{/}"), &n[1..], None),
            vec!["rm .claude/settings.json"]
        );
        assert_eq!(spliced(&n, false), "'a b' .claude/settings.json");
        assert_eq!(spliced(&n, true), "a b\" \".claude/settings.json");
    }

    fn names(line: &str, dir: &Path, budget: &mut WalkBudget) -> Vec<String> {
        let segs = crate::shell::split_segments(line);
        let mut r = Reader::new(dir, dir, budget);
        printed(&segs[0], &mut r).unwrap_or_else(|| panic!("{line}: not read"))
    }

    #[test]
    fn what_a_lister_prints_is_read_off_the_disk() {
        let tmp = crate::testutil::TempTree::new("names-list");
        tmp.file(".claude/settings.json", "{\"hooks\": {}}\n");
        tmp.file(".git/hooks/pre-commit", "#!/bin/sh\n");
        tmp.file(".git/objects/ab/cdef", "x");
        tmp.file(".git/config", "[core]\n");
        tmp.file("src/a.py", "print(1)\n");
        tmp.file("src/b.pyc", "x\n");
        tmp.file("node_modules/x/settings.json", "{}\n");
        let d = tmp.path();
        let mut b = WalkBudget::new();
        let mut sorted = |line: &str| {
            let mut n = names(line, d, &mut b);
            n.sort();
            n
        };
        assert_eq!(
            sorted("find . -name settings.json"),
            vec!["./.claude/settings.json", "./node_modules/x/settings.json"]
        );
        assert_eq!(
            sorted("find . -name '*.py' -o -name '*.pyc'"),
            vec!["./src/a.py", "./src/b.pyc"]
        );
        assert_eq!(sorted("find src -type f ! -name '*.pyc'"), vec!["src/a.py"]);
        assert_eq!(
            sorted("find . -maxdepth 1 -type d -name '.*'"),
            vec![".", "./.claude", "./.git"]
        );
        // Of a `.git` a walk comes upon, the hooks and the config, not the
        // objects; a walk that starts in one reads it all.
        assert_eq!(
            sorted("find . -path './.git/*' -type f"),
            vec!["./.git/config", "./.git/hooks/pre-commit"]
        );
        assert_eq!(
            sorted("find .git -type f"),
            vec![
                ".git/config",
                ".git/hooks/pre-commit",
                ".git/objects/ab/cdef"
            ]
        );
        // A test that is not evaluated here passes.
        assert_eq!(
            sorted("find src -newer x -type f"),
            vec!["src/a.py", "src/b.pyc"]
        );
        assert_eq!(
            sorted("fd settings.json"),
            vec!["node_modules/x/settings.json"]
        );
        // A dot-named path named to search is searched.
        assert_eq!(sorted("fd -t f . .claude"), vec![".claude/settings.json"]);
        assert_eq!(sorted("rg -l hooks .claude"), vec![".claude/settings.json"]);
        assert_eq!(
            sorted("fd -H settings.json"),
            vec![".claude/settings.json", "node_modules/x/settings.json"]
        );
        assert_eq!(sorted("ls -A .claude"), vec!["settings.json"]);
        assert_eq!(sorted("git ls-files src"), vec!["src/a.py", "src/b.pyc"]);
        // What git lists that is not on the disk is not read off it.
        let segs = crate::shell::split_segments("git ls-files -d");
        assert_eq!(
            printed(&segs[0], &mut Reader::new(d, d, &mut WalkBudget::new())),
            None
        );
        // A search lists the files that hold what it searches for.
        assert_eq!(sorted("grep -rl hooks ."), vec!["./.claude/settings.json"]);
        assert_eq!(
            sorted("grep -rl --include=*.py print ."),
            vec!["./src/a.py"]
        );
        assert_eq!(sorted("rg -l hooks"), Vec::<String>::new());
        assert_eq!(
            sorted("rg -l --hidden hooks"),
            vec![".claude/settings.json"]
        );
        assert_eq!(sorted("echo a b"), vec!["a b"]);
        // A walk its budget stopped: what the floor names below the start,
        // as far as the tests let it through.
        let mut spent = WalkBudget::spent_for_tests();
        let n = names("find . -name 'settings*.json'", d, &mut spent);
        assert!(n.contains(&"./.claude/settings.json".to_string()), "{n:?}");
        assert!(!n.iter().any(|x| x.ends_with(".bashrc")), "{n:?}");
    }

    #[test]
    fn a_filter_passes_its_input_on_and_anything_else_does_not() {
        for line in [
            "head -n 5",
            "head -5",
            "sort -u",
            "uniq",
            "grep -v test",
            "grep -e x -e y",
            "rg settings",
            "tee out.txt",
            "cat",
            "sort -k 2 -t :",
        ] {
            assert!(passes_through(&words(line)), "{line}");
        }
        for line in [
            "head -n 5 f",
            "grep -o x",
            "grep -l x",
            "sort -o f",
            "cat f",
            "sed s/a/b/",
            "awk '{print $2}'",
            "grep x f",
        ] {
            assert!(!passes_through(&words(line)), "{line}");
        }
    }
}
