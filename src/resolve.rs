//! What a command's targets actually point at.
//!
//! Roadmap 2.4, the spine of v0.16. Every engine used to answer "what does this
//! command touch?" from the SPELLING — `delete.rs` resolved for its preview,
//! `backup.rs` resolved again for its insurance, and `policy.rs` never resolved
//! at all, matching rule patterns against the raw string. So `> ./.env` and
//! `> .env` are the same file and different strings, and only the string
//! reached the gate (known-limitations 0.2, still pinned).
//!
//! This module resolves once, upstream, and hands every consumer the same
//! answer. It is Schipper's `protect.rs` approach — resolve against the payload
//! cwd, classify the real path, decide — generalised from the write path to
//! commands.
//!
//! TWO READINGS, ALWAYS BOTH. A target keeps `as_written` even when it resolves
//! cleanly, because the two answer different questions: `resolved` is what will
//! be destroyed, `as_written` is what the human typed and what a reason line
//! must quote back. Collapsing them would make the gate's explanation of itself
//! less legible than the command it is judging.
//!
//! RESOLUTION IS LEXICAL AND EXECUTES NOTHING. `.`, `..`, `~`, and the WSL and
//! Git Bash path spellings are handled by `delete::resolve_path_in`. Shell
//! variables are NOT expanded — expanding `$HOME` would mean reading the
//! environment the gate runs in, which is not necessarily the environment the
//! command will run in. `$(...)` is command substitution and stays fenced
//! upstream by `shell::has_substitution`; this module never sees it as a target.
//!
//! UNRESOLVED IS A STATE, NOT A VERDICT. A target carrying `$VAR` cannot be
//! resolved lexically, and that fact is carried in the value rather than
//! collapsed into a decision here. The policy layer decides what an unresolved
//! target with a given shape is worth; this module only reports what it found.
//! That ordering is deliberate: resolution that decides is resolution that
//! cannot be reused by a consumer wanting a different policy.

use crate::delete;
use std::path::{Path, PathBuf};

/// Where a command runs, for the purpose of judging its targets.
///
/// Two values, both about the execution context, threaded together because
/// they travel together: passing them as separate arguments through every
/// evaluation call site invites transposing them, and a transposed cwd/root
/// pair fails silently - every target reads as outside the project.
///
/// DELIBERATELY SMALL. No policy state, no decision state, no speculative
/// fields. The resolver consumes this and returns facts; deciding what those
/// facts are worth stays with the policy layer. A context that grew a
/// `Decision` or a rule list would put the two on the same side of the line
/// this module exists to keep.
#[derive(Debug, Clone)]
pub struct EvalContext {
    /// The directory the command runs in - from the hook payload, never the
    /// process cwd (decision #59's sibling: a hook runs wherever the harness
    /// spawned it).
    pub cwd: PathBuf,
    /// The project root, used only to answer the outside-the-project question.
    pub root: PathBuf,
    /// False when `cwd` is only where the line started and a `cd` before
    /// this segment moved the shell somewhere the gate cannot read
    /// (`cd "$X"`, `cd -`): a relative target then resolves to nothing the
    /// gate can know, and is reported as such.
    pub cwd_known: bool,
    /// When `cwd_known` is false: what is known of the end of the
    /// directory, as path components. `cd "$(git rev-parse
    /// --show-toplevel)/.claude"` leaves the shell somewhere ending in
    /// `.claude`; `cd "$X"` somewhere nothing is known of (empty). A
    /// relative target after either has a known end, this and then its own
    /// path, which a path rule matching at any depth can name.
    pub cwd_end: Vec<String>,
    /// Whether a `cd` earlier on the line moved the shell to `cwd`, which is
    /// then not where the line started: there a bare name (`authorized_keys`
    /// after `cd ~/.ssh`) names a file in that directory as surely as
    /// `./authorized_keys` does (`unread_writes`).
    pub moved: bool,
    /// What earlier segments of the line point git at (`export
    /// GIT_DIR=…`, `gitread::carried`): a git command after them is
    /// pointed elsewhere too (`gitread::pointed`).
    pub git_env: Vec<(String, String)>,
    /// Whether this segment's standard input is what a network fetch before
    /// it in its pipeline printed (`curl … | tar -xz`): an archive read
    /// from it holds whatever the server sends (`unpacked_for_rules`).
    pub downloaded: bool,
    /// Whether the whole project is copied in front of the line, and the
    /// policy asks nothing about what is in the copy (`ask_unless_copied`,
    /// `covered`).
    pub copied: bool,
    /// What the line has linked, copied or moved before this command
    /// (`placed_by`).
    pub placed: Vec<Placed>,
    /// Whether `cwd_known` is false for a `cd` that cannot be read (`cd
    /// "$X"`), and not for one that may not have been made.
    pub unread_cd: bool,
}

/// A place a command on the line fills, and the one that holds now what is
/// there by then: `ln -s ~/x l` makes `l` what `~/x` is, and after `mv a b`
/// what is in `b` is what was in `a`, its links among it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placed {
    pub at: PathBuf,
    pub is: PathBuf,
    /// A link, so that what is written at the one is written at the other.
    /// Of a copy only the links in it do that.
    pub link: bool,
}

impl Placed {
    /// What `path` is now, if it is at this place or below it, and where
    /// what is written to it goes by then, if that is somewhere else. A link
    /// that is moved or copied leads from where it is then.
    fn is_now(&self, path: &std::path::Path) -> Option<(PathBuf, Option<PathBuf>)> {
        let rest = path.strip_prefix(&self.at).ok()?;
        let below = |p: PathBuf, rest: &std::path::Path| match rest.as_os_str().is_empty() {
            true => p,
            false => p.join(rest),
        };
        let there = below(self.is.clone(), rest);
        if self.link {
            return Some((there.clone(), Some(there)));
        }
        let (mut now, mut then) = (self.is.clone(), self.at.clone());
        let mut parts = rest.components();
        loop {
            if let Ok(to) = std::fs::read_link(&now) {
                let from = then.parent().unwrap_or(&then);
                let leads = below(from.join(to), parts.as_path());
                return Some((there, Some(delete::normalise(leads))));
            }
            let Some(part) = parts.next() else {
                return Some((there, None));
            };
            now.push(part);
            then.push(part);
        }
    }
}

impl EvalContext {
    /// Context from an explicit cwd and root, for callers that have both but
    /// no `Paths` - the preview layer receives them separately.
    pub fn new_for_preview(cwd: impl Into<PathBuf>, root: impl Into<PathBuf>) -> Self {
        Self {
            cwd: cwd.into(),
            root: root.into(),
            cwd_known: true,
            cwd_end: Vec::new(),
            moved: false,
            git_env: Vec::new(),
            downloaded: false,
            copied: false,
            placed: Vec::new(),
            unread_cd: false,
        }
    }

    /// Context for a command running at `dir`, with no distinct project root -
    /// the directory is both. Used by surfaces that evaluate without a located
    /// project, and by tests.
    pub fn at(dir: impl Into<PathBuf>) -> Self {
        let d: PathBuf = dir.into();
        Self {
            cwd: d.clone(),
            root: d,
            cwd_known: true,
            cwd_end: Vec::new(),
            moved: false,
            git_env: Vec::new(),
            downloaded: false,
            copied: false,
            placed: Vec::new(),
            unread_cd: false,
        }
    }

    /// Context derived from a located project. `Paths::project_dir` is the
    /// `.termaxa/` directory, so the project root is its parent - computed
    /// here once rather than at each call site, where getting it wrong would
    /// make every target read as outside the project.
    pub fn from_paths(cwd: impl Into<PathBuf>, paths: &crate::paths::Paths) -> Self {
        let root = paths
            .project_dir
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| paths.project_dir.clone());
        Self {
            cwd: cwd.into(),
            root,
            cwd_known: true,
            cwd_end: Vec::new(),
            moved: false,
            git_env: Vec::new(),
            downloaded: false,
            copied: false,
            placed: Vec::new(),
            unread_cd: false,
        }
    }

    /// This context moved to `dir`, or, when the directory is not known,
    /// marked unknown with whatever is known of its end (`end`; `None` when
    /// the segment's own reading had the directory known, which a `cd`
    /// that failed to resolve can still leave unknown).
    fn in_dir(&self, dir: Option<PathBuf>, end: Option<Vec<String>>) -> Self {
        match dir {
            Some(d) if self.cwd_known => Self {
                moved: self.moved || d != self.cwd,
                cwd: d,
                cwd_end: Vec::new(),
                ..self.clone()
            },
            _ => Self {
                cwd_known: false,
                cwd_end: end.unwrap_or_default(),
                ..self.clone()
            },
        }
    }

    /// This context for a segment whose standard input a network fetch
    /// before it in its pipeline printed, or not.
    pub fn with_downloaded(mut self, downloaded: bool) -> Self {
        self.downloaded = downloaded;
        self
    }

    /// This context with what the line has put somewhere before.
    pub fn with_placed(mut self, placed: &[Placed]) -> Self {
        self.placed = placed.to_vec();
        self
    }

    /// Each place `path` leads to by the time this command runs, through what
    /// the line put on its way.
    pub fn by_then(&self, path: &std::path::Path) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = Vec::new();
        let mut seen: Vec<PathBuf> = vec![path.to_path_buf()];
        let mut next = 0;
        while let Some(path) = seen.get(next).cloned().filter(|_| seen.len() < 32) {
            next += 1;
            for (there, leads) in self.placed.iter().filter_map(|p| p.is_now(&path)) {
                let real = leads.as_deref().map(delete::real_path);
                out.extend(real.filter(|l| !out.contains(l)));
                for more in std::iter::once(there).chain(leads) {
                    if !seen.contains(&more) {
                        seen.push(more);
                    }
                }
            }
        }
        out
    }

    /// Where the system finds `raw` by the time this command runs, where a
    /// `..` in it stands behind a link (`delete::behind_links`).
    pub fn behind_links(&self, raw: &str) -> Option<PathBuf> {
        delete::behind_links(raw, &self.cwd, &|p| {
            self.by_then(p)
                .pop()
                .unwrap_or_else(|| delete::real_path(p))
        })
    }

    /// `command` with each path in it that leads through a link the line made,
    /// or back out of one (`l/..`), spelled as the place it leads to: `cp -r
    /// src/. l/` after `ln -s ~ l` is `cp -r src/. ~/`, and is judged as that
    /// as well. `None` where none does.
    pub fn by_its_places(&self, command: &str) -> Option<String> {
        if !self.cwd_known || self.placed.is_empty() && !command.contains("..") {
            return None;
        }
        let place = |word: &str| -> Option<String> {
            let leads = self.behind_links(word).or_else(|| {
                let path = delete::resolve_path_in(word, &self.cwd);
                self.by_then(&path).pop()
            })?;
            let end = if word.ends_with(['/', '\\']) { "/" } else { "" };
            Some(format!("{}{end}", leads.to_str()?))
        };
        let words = delete::tokenize_words(command);
        let (_, head) = delete::resolve_head(&words)?;
        let mut led = false;
        let mut out: Vec<String> = Vec::new();
        for (k, word) in words.into_iter().enumerate() {
            let (option, path) = match word.split_once('=') {
                Some((option, path)) if word.starts_with('-') => (Some(option), path),
                _ => (None, word.as_str()),
            };
            let named = k > head && !path.starts_with('-') && !has_unexpanded_var(path);
            let leads = named.then_some(path).and_then(place);
            led |= leads.is_some();
            let word = match (option, leads) {
                (Some(option), Some(place)) => format!("{option}={place}"),
                (None, Some(place)) => place,
                (_, None) => word,
            };
            // What the shell opens stays open to it.
            out.push(match word.contains(['$', '*', '?', '[']) {
                true => word,
                false => crate::shell::quote_words(&[word]),
            });
        }
        led.then(|| out.join(" "))
    }

    /// Where a line that is read here starts, where that is known.
    pub fn start(&self) -> Option<&std::path::Path> {
        self.cwd_known.then_some(self.cwd.as_path())
    }

    /// The commands of a line that runs here (`shell::split_segments_deep`).
    pub fn split(&self, line: &str) -> Vec<crate::shell::Segment> {
        crate::shell::split_segments_from(line, self.start())
    }

    /// This context with what earlier segments of the line point git at.
    pub fn with_git_env(mut self, env: Vec<(String, String)>) -> Self {
        self.git_env = env;
        self
    }

    /// The context one segment of a command line runs in: where every `cd`
    /// before it on the line left the shell (`Segment::run_dir`). A redirect
    /// target resolves here.
    pub fn for_segment(&self, seg: &crate::shell::Segment) -> Self {
        Self {
            unread_cd: self.unread_cd || seg.dir.is_unread(&self.cwd),
            ..self.in_dir(seg.run_dir(&self.cwd), seg.run_dir_end(self.start_end()))
        }
    }

    /// Where a segment's own operands resolve: `for_segment`, then git's
    /// `-C` for a git command (`delete::operand_base`).
    pub fn for_operands(&self, seg: &crate::shell::Segment) -> Self {
        self.in_dir(
            delete::operand_base(seg, &self.cwd),
            delete::operand_end(seg, self.start_end()),
        )
    }

    /// What `Segment::run_dir_end` wants to know of this context: `None`
    /// when the directory is known, otherwise what is known of its end.
    fn start_end(&self) -> Option<&[String]> {
        if self.cwd_known {
            None
        } else {
            Some(&self.cwd_end)
        }
    }
}

/// A property of a target that makes an unresolved one worth failing closed on.
///
/// These are computed for EVERY target, resolved or not, because a caller
/// asking "is this sensitive?" should not have to ask "did it resolve?" first.
/// What the policy layer does with them differs by resolution state; what this
/// module reports does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SensitiveShape {
    /// `$VAR`, `${VAR}` or `%VAR%` — the target's real path depends on an
    /// environment this gate cannot read reliably. The most important shape:
    /// it is the only one that also makes the target unresolvable, so it is
    /// the case where the gate genuinely does not know what it is judging.
    UnexpandedVar,
    /// Resolves outside the project root. Not automatically wrong — plenty of
    /// legitimate work touches `~/.cache` — but it is the shape of the field
    /// report this project exists because of: `rm -rf "/c/Users/harih"` from
    /// inside a project directory.
    OutsideRoot,
    /// Resolves to a user profile, or a sibling of one. The 70,201-file case.
    UnderUserProfile,
    /// Names one of the gate's own assets: anything under `.termaxa/`, or an
    /// agent hook configuration. Reuses `protect::classify` rather than
    /// restating the list, so the write path and the command path cannot
    /// disagree about what is protected (#37).
    ProtectedName,
    /// A relative path after a `cd` the gate cannot follow (`cd "$X" &&
    /// rm -r build`). Like a variable, it makes the target unresolvable:
    /// the directory it is relative to is not known until the shell runs.
    UnknownDirectory,
    /// A path in a folder the system names by a number, one that a program
    /// has open or that another one is in (`/dev/fd/3/x`, `/proc/$$/cwd/x`).
    OpenFolder,
    /// A path that starts with what a command prints (`$(cat dir)/x`), where
    /// the gate does not know what that is (`folders::printed`).
    Printed,
    /// A commit, a stash or a patch git is told to bring into the tree,
    /// named by a variable or a substitution (`git checkout "$B"`, `git
    /// reset --hard $(…)`): what it changes is not known until the shell
    /// runs (`gitbrings`).
    UnreadCommit,
}

impl SensitiveShape {
    /// Short phrase for a reason line, written to read naturally after the
    /// target: "`$HOME/.ssh` — depends on an unexpanded variable".
    pub fn label(self) -> &'static str {
        match self {
            SensitiveShape::UnexpandedVar => "depends on an unexpanded variable",
            SensitiveShape::OutsideRoot => "resolves outside the project",
            SensitiveShape::UnderUserProfile => "resolves to a user profile",
            SensitiveShape::ProtectedName => "names the gate's own files",
            SensitiveShape::UnknownDirectory => {
                "is relative to a directory an earlier `cd` moved to, which the gate cannot read"
            }
            SensitiveShape::OpenFolder => {
                "is in a folder the system names by a number, which the gate cannot read"
            }
            SensitiveShape::Printed => "starts with what a command prints",
            SensitiveShape::UnreadCommit => {
                "names what git brings into the tree, which the gate cannot read before the \
                 shell runs"
            }
        }
    }
}

/// How a command uses a path.
///
/// Roadmap 2.1. The role is the extractor's whole job beyond finding the
/// path: `cp normal.txt .env` and `mv .env /tmp/foo` both name `.env`, and
/// only one of them destroys it. Collapsing them into an undifferentiated
/// "target" is what made the first `.env` rule fire on a command's SOURCE.
///
/// THREE roles, not two, because Source means different things across the
/// commands that have one. `cp`'s source is read and survives; `mv`'s source
/// is gone afterwards. A downstream layer reasoning by role alone must be
/// able to tell those apart without re-deriving which command produced them -
/// otherwise the command grammar leaks back into the policy layer, which is
/// what this extractor exists to absorb.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TargetRole {
    /// Read, and still there afterwards. `cp SRC dst`, `dd if=SRC`.
    Source,
    /// Written to, and whatever was there may be gone. `cp src DST`,
    /// `tee DST`, `dd of=DST`, and every truncating redirect.
    Destination,
    /// Destroyed in place. `rm TARGET`, and `mv SRC dst` - a move is a delete
    /// of its source, which is the case that would go missing if `mv` only
    /// reported where the file lands.
    Removed,
    /// Put back as git has it committed, by a discard that names no file:
    /// `git reset --hard`, `git checkout -- .`. What the file held since its
    /// last commit is gone (`command_contents`).
    Reverted,
    /// Taken out of the tree into a stash: `git stash`, and with `-u` the
    /// untracked files too. A stash keeps what it takes, so this is not a
    /// loss, and a rule that guards a file's contents has nothing to say.
    /// What a stash cannot keep is the gate being hooked: the tree it leaves
    /// has the hook config as committed and no untracked policy. So only a
    /// rule on the floor is asked about a stashed file (`path_rule_for`).
    Stashed,
    /// Its permissions, owner or attributes changed, what it holds kept:
    /// `chmod`, `chown`, `chgrp`, `chattr`, `setfacl`, `icacls`, `attrib`,
    /// `takeown`. A rule that guards a file's contents has nothing to say;
    /// a rule on the floor does, because a gate that cannot be run, or a
    /// hook config its harness cannot read, is gone as surely as one
    /// deleted (`path_rule_for`). Read since 0.28.0: `chmod -x` on the
    /// gate's own file was asked by the default and ran in observe mode.
    Changed,
    /// Written or removed as another commit, a stash or a patch has it: what
    /// a branch switch, a merge, a pull, a rebase, a reset to another
    /// commit, a cherry-pick, a revert, `git stash pop` or `git apply`
    /// brings into the tree (`gitbrings`). What the file held is kept in the
    /// commit it came from, and what git would lose on the way is read as a
    /// discard (`Reverted`), so a rule that guards a file's contents has
    /// nothing to say. What is not kept is the gate being hooked: a branch
    /// from before `termaxa init` has no hook config and no policy. So only
    /// a rule on the floor is asked (`path_rule_for`). Read since 0.28.0.
    BroughtIn,
    /// Taken as written: a path named by a program the gate has no grammar
    /// for and does not know to only read (`resolve::unread_writes`), such
    /// as `dos2unix ~/.bashrc`. The program may only read it, so only a rule
    /// that refuses is asked, and no rule that asks or allows is met by a
    /// guess (`path_rule_for`). Read since 0.28.0.
    Presumed,
}

impl TargetRole {
    /// Does this role mean something existing is at risk? `Source` is the
    /// only one that is not, which is why an extractor that reports every
    /// path-looking argument produces false positives on reads.
    /// What this command does to the path, phrased to sit inside a reason
    /// line: "target `x` (removed) — ...". Only destructive roles ever reach
    /// a reason line, so Source has no natural phrasing here and says what it
    /// is rather than inventing one.
    pub fn effect(self) -> &'static str {
        match self {
            TargetRole::Source => "read",
            TargetRole::Destination => "written",
            TargetRole::Removed => "removed",
            TargetRole::Reverted => "put back as committed",
            TargetRole::Stashed => "taken into a stash",
            TargetRole::Changed => "its permissions changed",
            TargetRole::BroughtIn => "changed to what git brings in",
            TargetRole::Presumed => "taken as written",
        }
    }

    pub fn is_destructive(self) -> bool {
        matches!(
            self,
            TargetRole::Destination
                | TargetRole::Removed
                | TargetRole::Reverted
                | TargetRole::Stashed
                | TargetRole::Changed
                | TargetRole::BroughtIn
                | TargetRole::Presumed
        )
    }
}

/// One target of a command, in both readings.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedTarget {
    /// How the command uses this path.
    pub role: TargetRole,
    /// Exactly what appeared in the command, quotes stripped. Never empty.
    pub as_written: String,
    /// The lexically resolved path, or `None` when resolution could not be
    /// completed — today that means an unexpanded variable, the one thing
    /// lexical resolution genuinely cannot see through.
    pub resolved: Option<PathBuf>,
    /// When `resolved` is `None` because the directory is unknown: the end
    /// of the path, what is known of the directory's end
    /// (`EvalContext::cwd_end`) and then the target's own path.
    /// `settings.json` after `cd "$(git rev-parse --show-toplevel)/.claude"`
    /// ends in `.claude/settings.json`; `.claude/settings.json` after `cd
    /// "$X"` ends in the same; a path rule matching at any depth can name
    /// either. Empty only when `..` climbed out of everything known.
    pub end: Option<Vec<String>>,
    /// Everything notable about this target, in a stable order.
    pub shapes: Vec<SensitiveShape>,
    /// The command only ADDS to this file: a `>>`, or `tee -a`, and nothing
    /// else on the line writes it. It is still a destination, and a path
    /// rule still judges the write; but what the file holds stays, so there
    /// is nothing to lose, nothing to copy first and nothing for the preview
    /// to report. Until v0.21.10 the preview read an append as an overwrite
    /// with no way back ("loses 6 B of existing content", "NOT
    /// recoverable"), which made an ask on such a line a refusal and held
    /// `echo KEY=2 >> .env` in observe mode, where the truncating spelling
    /// runs after its copy (measured Nov 13, 2026).
    pub appends: bool,
    /// How a reason shows this target when its path alone would not say
    /// why it is read: a file written through a link, by where it leads
    /// (`through_links`). `None` for every target a command names.
    pub shown_as: Option<String>,
}

/// What can be read of where a target is (`ResolvedTarget::read_in_part`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    /// The folder it is in or below, as far as that is known.
    pub within: PathBuf,
    /// Its folders and its name, as a path rule's pattern spells them: a `*`
    /// alone for any number of them, one in a name for any part of it.
    pub parts: Vec<String>,
}

impl Place {
    fn of(spelled: &str) -> Place {
        let mut within: Vec<&str> = Vec::new();
        let mut parts: Vec<String> = Vec::new();
        for part in spelled.split(['/', '\\']) {
            let known = !parts.iter().any(|p| p.contains('*'));
            match part {
                "" | "." => {}
                // Out of what is not known is not known.
                ".." if known => {
                    within.pop();
                    parts.pop();
                }
                ".." => {}
                _ => {
                    if known && !part.contains('*') {
                        within.push(part);
                    }
                    // What a name starts with may hold folders too.
                    if part.starts_with('*') && part != "*" {
                        parts.push("*".to_string());
                    }
                    parts.push(part.to_ascii_lowercase());
                }
            }
        }
        let root = if spelled.starts_with(['/', '\\']) {
            "/"
        } else {
            ""
        };
        Place {
            within: PathBuf::from(format!("{root}{}", within.join("/"))),
            parts,
        }
    }
}

impl ResolvedTarget {
    /// Did resolution complete? `false` means the gate does not know what path
    /// this is, which is a different situation from knowing it is dangerous.
    pub fn is_unresolved(&self) -> bool {
        self.resolved.is_none()
    }

    /// Where this is as far as it can be read, for one of which not all can:
    /// its folders and its name, `*` for what a variable or a command holds,
    /// which may be several of them. `None` where all of it is known, where
    /// what is not known is one of two places the line itself names (`cd x;
    /// …`, with no `x` there), and for the system's own folder for what may
    /// go (`$TMPDIR/x`).
    pub fn read_in_part(&self, ctx: &EvalContext) -> Option<Place> {
        let text = self.as_written.as_str();
        let below_home = crate::policy::home_variable_rest(text);
        let own = below_home.unwrap_or(text);
        let whole = delete::is_dir_independent(text) || below_home.is_some();
        let unread = has_unexpanded_var(own) || own.contains("$(") || own.contains('`');
        let nowhere = self.shapes.contains(&SensitiveShape::OpenFolder)
            || text.starts_with('(')
            || !whole && (ctx.unread_cd || text.starts_with('~'));
        if !unread && !nowhere {
            return None;
        }
        if let Some(name) = own.strip_prefix(['$', '%']) {
            let inner = name.strip_prefix('{');
            let name = inner.unwrap_or(name);
            let name = name.strip_prefix("env:").unwrap_or(name);
            let name: String = name
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            let behind = inner.map_or("", |i| i.trim_start_matches("env:"));
            let behind = behind.get(name.len()..).unwrap_or_default();
            let word = [":-", "-", ":=", "="]
                .iter()
                .find_map(|op| behind.strip_prefix(op));
            // `${X:-out}/a`, where nothing gives `X` a value.
            let instead = word.is_some_and(|word| !word.contains(['$', '`']));
            // The harness may give the shell one of its own.
            let temporary = matches!(name.as_str(), "TMPDIR" | "TMP" | "TEMP");
            if temporary || instead && crate::folders::exact_var(&name).is_none() {
                return None;
            }
        }
        // PowerShell opens an expression where a file is named.
        let own = if text.starts_with('(') { "*" } else { own };
        let own = unknown_as_any(own);
        let known = |dir: &std::path::Path| dir.display().to_string();
        let spelled = match below_home {
            Some(_) => format!("{}/{own}", known(&delete::home_dir()?)),
            None if self.shapes.contains(&SensitiveShape::OpenFolder) => {
                format!("*/{}", self.end.clone().unwrap_or_default().join("/"))
            }
            None if nowhere => match own.strip_prefix('~') {
                Some(rest) => {
                    let rest = rest.split_once(['/', '\\']).map_or("", |(_, rest)| rest);
                    format!("*/{rest}")
                }
                None => format!("*/{}/{own}", ctx.cwd_end.join("/")),
            },
            None if own.starts_with('*') => own,
            None if whole => match own.strip_prefix('~') {
                Some(rest) => format!("{}/{rest}", known(&delete::home_dir()?)),
                None => own,
            },
            None if !ctx.cwd_known => return None,
            None => format!("{}/{own}", known(&ctx.cwd)),
        };
        Some(Place::of(&spelled))
    }

    /// Used by tests asserting on a specific shape. Production reads the
    /// whole list, because a reason line names every shape a target carries.
    #[cfg(test)]
    pub fn has(&self, s: SensitiveShape) -> bool {
        self.shapes.contains(&s)
    }

    /// The reading a human should be shown. The resolved path when it differs
    /// meaningfully from what was typed, otherwise what was typed — the same
    /// judgement `delete.rs` makes when it decides whether to print an
    /// "as written" line.
    pub fn display(&self) -> String {
        if let Some(shown) = &self.shown_as {
            return shown.clone();
        }
        match (&self.resolved, &self.end) {
            (Some(p), _) => p.display().to_string(),
            // A variable in the target: what was typed says where it goes
            // better than its end does.
            (None, _) if self.shapes.contains(&SensitiveShape::UnexpandedVar) => {
                self.as_written.clone()
            }
            // The directory's start is not known; the path's end is, and
            // is what a rule named.
            (None, Some(end)) => format!("…/{}", end.join("/")),
            (None, None) => self.as_written.clone(),
        }
    }
}

/// Every path a segment touches, with the role the command gives it.
///
/// Roadmap 2.1. Four sources, each parsed by its own grammar rather than by
/// "anything that looks like a path":
///
///   redirects   destination   (the splitter already found them)
///   rm & co.    removed       (`delete::extract_targets`)
///   cp / mv     per grammar   (operands before the destination are sources;
///                              `mv`'s are REMOVED, `cp`'s survive)
///   tee / dd    destination   (every operand; `of=` respectively)
///
/// The grammar matters. `cp a b dir/` has three operands and one
/// destination, so a rule that took "the last path-looking argument and
/// called the rest targets" would report `b` as at risk when it is only
/// read. That is the same mistake as matching a path rule against a
/// command's source, which shipped once already.
pub fn command_targets(segment: &str, ctx: &EvalContext) -> Vec<ResolvedTarget> {
    targets_of(ctx.split(segment), ctx)
}

/// What a line writes at the places its words name, for the preview: its
/// `command_targets` that are written, and what `written_by_operand` adds.
pub fn overwritten(command: &str, ctx: &EvalContext) -> Vec<ResolvedTarget> {
    let segments = ctx.split(command);
    let more: Vec<ResolvedTarget> = segments
        .iter()
        .filter(|s| !s.body_line && !s.elsewhere)
        .flat_map(|seg| written_by_operand(seg, &ctx.for_operands(seg)))
        .collect();
    let mut out: Vec<ResolvedTarget> = targets_of(segments, ctx)
        .into_iter()
        .filter(|t| t.role == TargetRole::Destination)
        .collect();
    for t in more {
        if !out.iter().any(|o| o.resolved == t.resolved) {
            out.push(t);
        }
    }
    out
}

/// The places this part of a line writes, removes or moves that its own words
/// and its redirections name. `ctx` is where the line starts.
pub fn changed_by(seg: &crate::shell::Segment, ctx: &EvalContext) -> Vec<ResolvedTarget> {
    let named = targets_of(vec![seg.clone()], ctx);
    let more = written_by_operand(seg, &ctx.for_operands(seg));
    let mut out: Vec<ResolvedTarget> = named
        .into_iter()
        .filter(|t| t.role.is_destructive())
        .collect();
    out.extend(more);
    out
}

/// The places a line's mirrors empty of what their source does not have
/// (`mirror_onto`) where the place is not known: a variable, or a relative
/// path after a `cd` the gate cannot follow.
pub fn mirrored_onto_unknown(command: &str, ctx: &EvalContext) -> Vec<ResolvedTarget> {
    ctx.split(command)
        .iter()
        .filter(|s| !s.body_line && !s.elsewhere)
        .filter_map(|seg| mirror_unknown(seg, &ctx.for_operands(seg)))
        .collect()
}

/// Where this segment's mirror removes, when the gate cannot tell where
/// that is. `rsync -a --delete pack/ "$W/"` with `W` unset is
/// `rsync -a --delete pack/ /`, and it is refused as `rm -r "$W/"` is, which
/// takes the same files and says so. `ctx` is where its operands resolve.
fn mirror_unknown(seg: &crate::shell::Segment, ctx: &EvalContext) -> Option<ResolvedTarget> {
    let tokens = crate::delete::tokenize_words(seg.command());
    let (head, at) = crate::delete::resolve_head(&tokens)?;
    let dest = mirror_onto(&head, &tokens[at..])?;
    Some(target(&dest, TargetRole::Removed, ctx)).filter(ResolvedTarget::is_unresolved)
}

/// The files a segment writes over that its words name: what the copy taken
/// first holds, and what the overwrite preview speaks of. A file it only
/// adds to loses nothing, and one that is not there is being made. `ctx` is
/// where the line starts. Not its redirects, which are the shell's.
pub fn written_over_by_name(seg: &crate::shell::Segment, ctx: &EvalContext) -> Vec<PathBuf> {
    let operands = ctx.for_operands(seg);
    let tokens = crate::delete::tokenize_words(seg.command());
    // Its redirects are the shell's writes, and the copy reads them itself.
    let mut own = seg.clone();
    own.redirects.clear();
    targets_of(vec![own], ctx)
        .into_iter()
        .chain(written_by_operand(seg, &operands))
        .filter(|t| t.role == TargetRole::Destination && !t.appends)
        .filter_map(|t| {
            t.resolved
                .or_else(|| named_with_a_dollar(&t.as_written, &operands))
        })
        .flat_map(|p| lost_at(&tokens, p))
        .collect()
}

/// What a command that writes the file at `at` takes away: that file, or,
/// where a link stands there, the file the link leads to or the link
/// itself. Measured on Linux on Dec 23, 2026: `tee`, `dd`, `truncate`,
/// `sort -o`, `cp`, `find -fprint` and `git --output` write through a link,
/// as a redirect does; `mv`, `ln`, `install`, `sed -i` and `perl -i` put
/// their file in its place, and what it led to is as it was. For a command
/// not measured both are kept.
pub fn lost_at(tokens: &[String], at: PathBuf) -> Vec<PathBuf> {
    if !at.is_symlink() {
        return if at.is_file() { vec![at] } else { Vec::new() };
    }
    let behind = std::fs::canonicalize(&at).ok().filter(|p| p.is_file());
    let head = crate::delete::resolve_head(tokens).map(|(head, _)| head);
    let through = match head.as_deref() {
        Some(
            "tee" | "dd" | "truncate" | "sort" | "gsort" | "cp" | "find" | "gfind" | "git" | "curl"
            | "wget" | "psql",
        ) => Some(true),
        Some("mv" | "ln" | "install" | "ginstall" | "perl") => Some(false),
        Some("sed" | "gsed") => Some(tokens.iter().any(|t| t == "--follow-symlinks")),
        _ => None,
    };
    // A file named with a link to a directory lands in the directory, and
    // the link stays as it is.
    let the_link = !at.is_dir() || takes_a_links_place(tokens);
    match through {
        Some(true) => behind.into_iter().collect(),
        Some(false) if the_link => vec![at],
        None if the_link => std::iter::once(at).chain(behind).collect(),
        _ => Vec::new(),
    }
}

/// Does this command put what it makes in the place of a link to a
/// directory, and not in the directory: `ln -sfn`, `mv -T`, and macOS's
/// `-h` for both? `cp` and `install` never do.
fn takes_a_links_place(tokens: &[String]) -> bool {
    let Some((head, at)) = crate::delete::resolve_head(tokens) else {
        return false;
    };
    let letters = match head.as_str() {
        "ln" => "nhT",
        "mv" => "hT",
        _ => return false,
    };
    tokens[at + 1..].iter().any(|a| {
        a == "--no-target-directory"
            || (head == "ln" && a == "--no-dereference")
            || (a.starts_with('-') && !a.starts_with("--") && a.contains(|c| letters.contains(c)))
    })
}

/// `sort -o`'s file, and what PowerShell's own cmdlets write
/// (`Set-Content`, `Out-File`, `Export-Csv`), which is how a Windows shell
/// says `>`. The path rules read them with a longer list (`unread_writes`);
/// the copy and the preview read these, whose file is whole before the
/// command and replaced by it. Only what is there to be lost: a name the
/// gate cannot read stays the path rules' to judge, and is not refused here.
pub fn written_by_operand(seg: &crate::shell::Segment, ctx: &EvalContext) -> Vec<ResolvedTarget> {
    let tokens = crate::delete::tokenize_words(seg.command());
    let Some((head, at)) = crate::delete::resolve_head(&tokens) else {
        return Vec::new();
    };
    let args = &tokens[at + 1..];
    let adds = matches!(head.as_str(), "add-content" | "ac")
        || args.iter().any(|a| a.eq_ignore_ascii_case("-append"));
    let written = match head.as_str() {
        "sort" | "gsort" => written_by_option(&head, args),
        _ if adds => None,
        _ => powershell_writes(&head, args),
    };
    written
        .map(|w| w.files)
        .unwrap_or_default()
        .iter()
        .filter(|w| !w.is_empty() && *w != "-" && !w.starts_with("/dev/"))
        .map(|w| target(w, TargetRole::Destination, ctx))
        .filter(|t| t.resolved.is_some())
        .collect()
}

/// What the segment itself names, without the commands nested in it (a
/// `$(…)`, a function's body, a wrapper's string): each of those is a
/// segment of its own, judged with its own rules (`command_contents`).
fn own_targets(segment: &str, ctx: &EvalContext) -> Vec<ResolvedTarget> {
    let mut segs = ctx.split(segment);
    segs.truncate(1);
    targets_of(segs, ctx)
}

/// `command_targets` over segments already split.
fn targets_of(segs: Vec<crate::shell::Segment>, ctx: &EvalContext) -> Vec<ResolvedTarget> {
    // Each segment resolves where it runs: a redirect where every `cd`
    // before it left the shell, the command's own operands there too, and
    // a git command's after its `-C`. Read against the line's first
    // directory, `cd .termaxa && echo x > policy.yaml` was a write to
    // `./policy.yaml` that no path rule named, and was allowed.
    // (as written, role, which segment, operand or redirect, only appended
    // to). Sorted on the first two as before, so a reason names the same
    // target it always did.
    let mut out: Vec<(String, TargetRole, usize, bool, bool)> = Vec::new();
    let mut contexts: Vec<(EvalContext, EvalContext)> = Vec::new();
    // A command `ssh` or a container runs names nothing on this machine
    // (`Segment::elsewhere`).
    for seg in segs.into_iter().filter(|s| !s.elsewhere) {
        let k = contexts.len();
        contexts.push((ctx.for_segment(&seg), ctx.for_operands(&seg)));
        let mut add = |raw: String, role: TargetRole, operand: bool, appends: bool| {
            // An empty word names no file (`ssh-keygen -N ''`).
            if !raw.is_empty() {
                out.push((raw, role, k, operand, appends));
            }
        };

        // Redirects: the unified scanner already extracted them, with
        // truncation decided there. An append still names a destination -
        // it does not truncate, but the path is still one the command
        // writes.
        for o in &seg.redirects {
            add(
                o.target.clone(),
                TargetRole::Destination,
                false,
                !o.truncates,
            );
        }

        // Deletes: destroyed in place, which is what Removed means.
        for t in crate::delete::segment_targets(&seg) {
            add(t.text, TargetRole::Removed, true, false);
        }

        // Per-command grammars, over the segment's own words: a redirect's
        // target is a Destination above, not an operand here (#61). An
        // empty word is one of them, as the shell passes it: an option that
        // takes a value takes it (`tokenize_words`).
        let tokens = crate::delete::tokenize_words(seg.command());
        // A mirror onto a place the gate cannot tell removes what is there,
        // as a delete of it would (0.30.1). One it can tell is read by what
        // it lands and removes (`command_contents`, `replacements`).
        if let Some(t) = mirror_unknown(&seg, &contexts[k].1) {
            add(t.as_written, TargetRole::Removed, true, false);
        }
        // A runner's own output file (`time -o .claude/settings.json ls`,
        // `strace -o …`) is written before the command it runs starts, and
        // whether there is one (Dec 2026; read by nothing before).
        for p in crate::delete::runner_writes(&tokens) {
            add(p, TargetRole::Destination, true, false);
        }
        let Some((head, at)) = crate::delete::resolve_head(&tokens) else {
            continue;
        };
        let args = &tokens[at + 1..];
        let grammar: Vec<(String, TargetRole)> = match head.as_str() {
            "cp" | "copy" => copy_move_targets(&head, args, TargetRole::Source),
            "mv" | "move" => copy_move_targets(&head, args, TargetRole::Removed),
            // `ln` and `install` put a file where `cp` would: the last
            // operand, or a file named after each source inside it, or `-t
            // DIR`. Read since v0.26.4 (#202): `ln -s /bin/true
            // ~/.local/bin/termaxa` and `install -m 755 x ~/.ssh/k` asked by
            // the default and ran in observe mode, where the path rules on
            // the floor would have held them (measured Dec 8, 2026).
            "ln" | "install" | "ginstall" => link_install_targets(&head, args),
            "tee" => tee_targets(args),
            "dd" => dd_targets(args),
            "truncate" => truncate_targets(args),
            "chmod" | "chown" | "chgrp" | "chattr" | "setfacl" | "icacls" | "attrib"
            | "takeown" => permission_targets(&head, args),
            _ => Vec::new(),
        };
        // `tee -a` adds to its files, as `>>` does.
        let adds = head == "tee" && tee_appends(args);
        for (raw, role) in grammar {
            add(raw, role, true, adds);
        }
        for p in option_write_targets(&head, args) {
            add(p, TargetRole::Destination, true, false);
        }
    }

    out.sort();
    out.dedup();
    // The same path named by two segments, or as an operand and a
    // redirect, is one target: the dedup above saw two keys. It is only
    // appended to if every write of it appends (`echo a >> f; echo b > f`
    // loses what `f` held).
    let mut resolved: Vec<ResolvedTarget> = Vec::new();
    for (raw, role, k, operand, appends) in out {
        let (shell, operands) = &contexts[k];
        let mut t = target(&raw, role, if operand { operands } else { shell });
        t.appends = appends;
        match resolved
            .iter_mut()
            .find(|m| m.role == t.role && m.as_written == t.as_written && m.resolved == t.resolved)
        {
            Some(m) => m.appends &= t.appends,
            None => resolved.push(t),
        }
    }
    resolved
}

/// What a command changes INSIDE a directory it names, as targets of their
/// own: the files a `cp` or a `mv` lands in a directory, and the files a
/// delete or a move takes with one.
///
/// A path rule names a file, and until v0.21.10 it saw that file only when
/// the command named it too. `cp x/settings.json .claude/` writes
/// `.claude/settings.json` and reported one destination, the directory; `rm
/// -rf .claude` removes it and reported one removal, the directory. So the
/// spelling that leaves the file name out was an ask where the spelling with
/// it is a deny, it ran in observe mode, where that rule is on the floor,
/// and the copy was allowed outright under a policy that allows `cp *`
/// (found Nov 14, 2026, reading the code for another change). A copied tree
/// is the same write many times over: `cp -r template/. .` lands the
/// template's `.claude/settings.json` on the project's.
///
/// Two readings, and they differ in how far they go:
///
/// - **A file into a directory** is exact: the name that lands is the
///   source's own, wherever the directory is. `cp a b dir/` lands `dir/a`
///   and `dir/b`; a glob is what it matches on disk; a name held in a
///   variable is not known and is left out.
/// - **A tree** is read off the disk (`delete::files_under`, under the
///   delete preview's budget), and only for what it changes in the project,
///   in the agent configuration under the user's home, and (since 0.28.0)
///   in the directories that hold the gate's own files (`delete::gate_dirs`).
///   A tree copied or
///   deleted anywhere else holds `.claude/settings.json` files too, every
///   checkout does, and those are not this session's: `cp -r . /tmp/backup`
///   and `rm -rf ../old-worktree` are judged as before.
///
/// And a third, for git, which changes files by asking git what it would
/// do (`undone_by_git`): the tracked files whose uncommitted changes a
/// discard or a stash puts back as committed, and the untracked files a
/// clean or a stash takes away. In the state `termaxa init` leaves, the hook
/// registration is an uncommitted change to `.claude/settings.json` and the
/// policy an untracked directory, so `git stash` unhooked the gate and `git
/// clean -fd` deleted its policy, each an ask that ran in observe mode
/// (found the same day, on the fixtures of the first measurement).
///
/// And the gate's own files (`delete::gate_files`), in two spellings that
/// name them without their names (0.28.0): a lookup of the gate's name
/// (`rm -f "$(command -v termaxa)"`, `gate_lookups`), and a directory
/// that holds one, removed, moved or made unrunnable (`rm -rf ~/.cargo`,
/// `chmod a-x ~/.cargo/bin`), which is done to the file inside it too.
/// Only what the segment names itself: a command nested in it is judged as
/// a segment of its own, and a glob as each name it opens into, each with
/// the rules of its own first (`x=$(rm -rf /)` and `rm -rf /*` keep theirs).
///
/// Not in `command_targets`: only the path rules read these, so the
/// preview, the copy aside and the classifier see the command as they did.
pub fn command_contents(segment: &str, ctx: &EvalContext) -> Vec<ResolvedTarget> {
    contents_with(segment, ctx, delete::gate_files())
}

/// `command_contents` with the gate's files given (`delete::gate_files`).
fn contents_with(segment: &str, ctx: &EvalContext, gate: &[PathBuf]) -> Vec<ResolvedTarget> {
    let mut out = tree_contents(segment, ctx);
    // What another reading of the line already lands is not added twice
    // (`Copy-Item a dir\` lands `dir/a` by both).
    for w in unread_writes(segment, ctx) {
        if !out
            .iter()
            .any(|o| o.role == w.role && o.as_written == w.as_written && o.resolved == w.resolved)
        {
            out.push(w);
        }
    }
    let mut named: Vec<ResolvedTarget> = own_targets(segment, ctx);
    for (line, file) in gate_lookups(segment, gate) {
        for t in own_targets(&line, ctx) {
            if t.role.is_destructive()
                && t.resolved
                    .as_deref()
                    .is_some_and(|p| delete::same_file(p, &file))
            {
                named.push(t.clone());
                out.push(t);
            }
        }
    }
    // A directory of the gate's own that the gate cannot name, read by
    // what can be read of it (0.28.0): the home directory's variable with
    // what follows (`$HOME/.local/bin`), or an end of two names or more
    // (`cd $HOME && mv .local/bin x`), and every file of the gate in it.
    // One name is not enough: `$OUT/bin` is a build's.
    let unread: Vec<(TargetRole, PathBuf)> = named
        .iter()
        .chain(out.iter())
        .filter(|t| t.resolved.is_none() && t.role.is_destructive())
        .flat_map(|t| {
            gate.iter()
                .filter(|f| gate_file_under_unread(t, f))
                .map(|f| (t.role, f.clone()))
                .collect::<Vec<_>>()
        })
        .collect();
    for (role, f) in unread {
        out.push(inside(f, role));
    }
    let mut budget = delete::WalkBudget::new();
    for t in &named {
        if !matches!(t.role, TargetRole::Removed | TargetRole::Changed) {
            continue;
        }
        let Some(root) = &t.resolved else { continue };
        if std::fs::symlink_metadata(root).is_err() {
            continue;
        }
        for f in gate {
            if f != root && delete::is_inside(f, root) {
                out.push(inside(f.clone(), t.role));
            }
        }
        for p in taken_with(root, t.role, ctx, &mut budget) {
            out.push(inside(p, t.role));
        }
    }
    let through = through_links(named.iter().chain(out.iter()), ctx);
    out.extend(through);
    out
}

/// At most this many of a line's targets are read for the links they go
/// through.
const MAX_THROUGH: usize = 256;

/// What a write, a delete or a change of permissions changes where a link
/// leads it (0.28.0). Measured on 0.27.0 (Dec 15, 2026): with
/// `link-to-settings` a link to `.claude/settings.json` in the project,
/// `echo x > link-to-settings` and `echo x > link-to-claude/settings.json`
/// were allowed by `echo *` in enforce mode, and with `~/.bashrc` a link to
/// `~/dotfiles/bashrc`, as a dotfiles setup has it, so was `echo x >>
/// ~/dotfiles/bashrc`. Each target is read again where it really is, a link
/// on its way followed: the last one too for a write or a change of
/// permissions, which go through it, and for a path that ends in `/`; a
/// delete or a move takes a link itself, and what it leads to stays. And a
/// file a link the floor names leads to is read by that link's name
/// (`guarded_links`). Each such target is shown as the link, then where it
/// leads: `link-to-settings -> .claude/settings.json`.
fn through_links<'a>(
    targets: impl Iterator<Item = &'a ResolvedTarget>,
    ctx: &EvalContext,
) -> Vec<ResolvedTarget> {
    let mut out: Vec<ResolvedTarget> = Vec::new();
    let mut links: Option<Vec<(PathBuf, PathBuf)>> = None;
    let home = delete::home_dir();
    let stops: Vec<PathBuf> = std::iter::once(ctx.root.clone()).chain(home).collect();
    let is_link = |p: &std::path::Path| {
        std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink())
    };
    let alias = |t: &ResolvedTarget, path: PathBuf, shown: String| ResolvedTarget {
        role: t.role,
        as_written: t.as_written.clone(),
        resolved: Some(path),
        end: None,
        shapes: Vec::new(),
        appends: t.appends,
        shown_as: Some(shown),
    };
    let targets: Vec<&ResolvedTarget> = targets
        .filter(|t| t.role.is_destructive() && t.shown_as.is_none() && t.resolved.is_some())
        .take(MAX_THROUGH)
        .collect();
    for t in targets {
        let Some(p) = &t.resolved else { continue };
        let follows_last = matches!(t.role, TargetRole::Destination | TargetRole::Changed)
            || t.as_written.ends_with('/')
            || t.as_written.ends_with('\\');
        // A link on the way, below the project or the home directory: one
        // at or above them (`/tmp` and `/var` on macOS, where a temporary
        // directory is) changes no name a rule reads, on the way to a path
        // beside them too: the project's own name from its parent.
        let mut on_the_way = false;
        let mut cur: Option<&std::path::Path> = if follows_last { Some(p) } else { p.parent() };
        while let Some(c) = cur {
            let at_one = stops.iter().any(|s| s == c);
            let above_one =
                stops.iter().any(|s| s.starts_with(c)) && !stops.iter().any(|s| c.starts_with(s));
            if at_one || above_one || c.parent().is_none() {
                break;
            }
            if is_link(c) {
                on_the_way = true;
                break;
            }
            cur = c.parent();
        }
        let real = match (p.parent(), p.file_name()) {
            (Some(parent), Some(name)) if !(follows_last && is_link(p)) => {
                delete::real_path(parent).join(name)
            }
            _ => delete::real_path(p),
        };
        // And what the line itself puts on its way.
        for there in ctx.by_then(p) {
            let shown = format!("{} -> {}", t.as_written, there.display());
            out.push(alias(t, there, shown));
        }
        // And where a `..` behind a link leads.
        if let Some(there) = ctx.behind_links(&t.as_written) {
            let shown = format!("{} -> {}", t.as_written, there.display());
            out.push(alias(t, there, shown));
        }
        if on_the_way {
            out.push(alias(
                t,
                real.clone(),
                format!("{} -> {}", p.display(), real.display()),
            ));
            // A directory a link leads a delete to: what the floor guards
            // there goes with it.
            if std::fs::symlink_metadata(&real).is_ok_and(|m| m.is_dir()) {
                for f in floor_names_under(&real, &ctx.root) {
                    out.push(alias(
                        t,
                        f.clone(),
                        format!("{} -> {}", p.display(), f.display()),
                    ));
                }
            }
        }
        let links = links.get_or_insert_with(|| guarded_links(ctx));
        for (leads, guarded) in links.iter() {
            let Ok(rest) = real.strip_prefix(leads) else {
                continue;
            };
            let named = if rest.as_os_str().is_empty() {
                guarded.clone()
            } else {
                guarded.join(rest)
            };
            let shown = format!("{} -> {}", named.display(), p.display());
            out.push(alias(t, named, shown));
        }
    }
    out
}

/// What a command puts in a place of its own that may lead somewhere else:
/// a link, or a folder with links in it. `ln -s ~ h; echo x >> h/.npmrc`
/// writes `~/.npmrc`, and there is no `h` yet when the line is read.
pub fn placed_by(seg: &crate::shell::Segment, ctx: &EvalContext) -> Vec<Placed> {
    if seg.body_line || seg.elsewhere || !ctx.cwd_known {
        return Vec::new();
    }
    let words = delete::tokenize_words(seg.command());
    let Some((head, at)) = delete::resolve_head(&words) else {
        return Vec::new();
    };
    let Some(put) = Put::by(&head, &words[at + 1..]) else {
        return Vec::new();
    };
    // The home's variable is the home; another one may be anywhere.
    let known = |w: &String| -> Option<String> {
        let w = match crate::policy::home_variable_rest(w) {
            Some(rest) => format!("~{rest}"),
            None => w.clone(),
        };
        (!has_unexpanded_var(&w) && !w.contains(['`', '*', '?', '[', '{'])).then_some(w)
    };
    let Some(to) = known(&put.to) else {
        return Vec::new();
    };
    let there = delete::resolve_path_in(&to, &ctx.cwd);
    let mut out: Vec<Placed> = Vec::new();
    for from in put.from.iter().filter_map(known).take(64) {
        // The name the shell gives it: of `~` that of the home.
        let named = delete::resolve_path_in(&from, &ctx.cwd);
        let contents = head == "rsync" && from.ends_with('/');
        // Into the folder, or under its own name where there is none.
        let within = named
            .file_name()
            .filter(|_| !contents && !put.stands_there)
            .map(|n| there.join(n));
        // Or in its stead, whatever is there now: `ln -sfn x l`, and `rm -r l;
        // ln -s x l`. Not what is written as a folder.
        let itself = contents || put.stands_there || !there.is_dir() || !to.ends_with('/');
        let itself = itself.then(|| there.clone());
        for at in within.into_iter().chain(itself) {
            let beside = at.parent().unwrap_or(&at).to_path_buf();
            let is = match put.as_written {
                true => delete::resolve_path_in(&from, &beside),
                false => named.clone(),
            };
            if is != at {
                out.push(Placed {
                    at,
                    is,
                    link: put.links,
                });
            }
        }
    }
    out
}

/// What a command puts where, as its words say it.
struct Put {
    from: Vec<String>,
    to: String,
    /// It makes links, and no copies.
    links: bool,
    /// The link says what the word says, which is read from where it stands.
    as_written: bool,
    /// `to` is the place itself, and never a folder to put it in.
    stands_there: bool,
}

impl Put {
    /// `None` for a command that puts nothing somewhere, or no link and
    /// nothing with links in it.
    fn by(head: &str, args: &[String]) -> Option<Put> {
        match head {
            "ln" | "link" | "cp" | "mv" | "rsync" => Put::unix(head, args),
            // A folder shown in a second place, which is what a link is.
            "mount" => {
                let said = args.join(" ");
                let bound = args
                    .iter()
                    .any(|a| matches!(a.as_str(), "--bind" | "--rbind" | "-B" | "-R"))
                    || said.contains("-o") && said.contains("bind");
                let named = |a: &&String| !a.starts_with('-') && !a.contains("bind");
                let named: Vec<&String> = args.iter().filter(named).collect();
                match named.as_slice() {
                    [from, to] if bound => Some(Put::link(from, to)),
                    _ => None,
                }
            }
            // `mklink /D link target`.
            "mklink" => {
                let named: Vec<&String> = args.iter().filter(|a| !a.starts_with('/')).collect();
                match named.as_slice() {
                    [link, target] => Some(Put::link(target, link)),
                    _ => None,
                }
            }
            "new-item" | "ni" => {
                let value = |names: &[&str]| {
                    let of = |a: &String| names.contains(&a.to_ascii_lowercase().as_str());
                    args.iter().position(of).and_then(|at| args.get(at + 1))
                };
                let kind = value(&["-itemtype", "-type"])?.to_ascii_lowercase();
                let links = matches!(kind.as_str(), "symboliclink" | "junction" | "hardlink");
                let at = value(&["-path", "-name"]).or(args.first())?;
                links.then(|| Some(Put::link(value(&["-target", "-value"])?, at)))?
            }
            _ => None,
        }
    }

    fn link(from: &str, to: &str) -> Put {
        Put {
            from: vec![from.to_string()],
            to: to.to_string(),
            links: true,
            as_written: false,
            stands_there: true,
        }
    }

    fn unix(head: &str, args: &[String]) -> Option<Put> {
        let mut links = matches!(head, "ln" | "link");
        let mut folder: Option<String> = None;
        let mut from: Vec<String> = Vec::new();
        let (mut symbolic, mut relative, mut keeps) = (false, false, head != "cp");
        let mut stands_there = false;
        let mut args = args.iter();
        while let Some(w) = args.next() {
            if let Some(long) = w.strip_prefix("--") {
                symbolic |= long == "symbolic";
                relative |= long == "relative";
                links |= head == "cp" && matches!(long, "symbolic-link" | "link");
                keeps |= ["recursive", "archive", "no-dereference"].contains(&long)
                    || long.starts_with("preserve");
                stands_there |= long == "no-target-directory";
                match long.strip_prefix("target-directory") {
                    Some("") => folder = args.next().cloned(),
                    Some(rest) => folder = rest.strip_prefix('=').map(str::to_string),
                    None => {}
                }
            } else if let Some(letters) = w.strip_prefix('-').filter(|l| !l.is_empty()) {
                symbolic |= letters.contains('s');
                relative |= letters.contains('r');
                links |= head == "cp" && letters.contains(['s', 'l']);
                keeps |= letters.contains(['r', 'R', 'a', 'd', 'P']);
                stands_there |= letters.contains('T') && head != "rsync";
                if letters.ends_with('t') && head != "rsync" {
                    folder = args.next().cloned();
                } else if letters.ends_with('S') && head != "rsync" {
                    args.next();
                }
            } else {
                from.push(w.clone());
            }
        }
        if !keeps && !links {
            return None;
        }
        let to = match folder {
            Some(folder) => folder,
            None if from.len() > 1 => from.pop()?,
            None if links => ".".to_string(),
            None => return None,
        };
        Some(Put {
            from,
            to,
            links,
            as_written: head == "ln" && symbolic && !relative,
            stands_there,
        })
    }
}

/// Each file or directory the floor names that is a link, or lies under one
/// between it and the project or the home directory, with where it leads:
/// `~/.bashrc` a link to `~/dotfiles/bashrc`, `~/.claude` a link to
/// `~/dotfiles/claude`. Read off the disk at most once in two seconds for
/// one project and one home.
fn guarded_links(ctx: &EvalContext) -> Vec<(PathBuf, PathBuf)> {
    type Read = (
        PathBuf,
        Option<PathBuf>,
        std::time::Instant,
        Vec<(PathBuf, PathBuf)>,
    );
    static LAST: std::sync::Mutex<Option<Read>> = std::sync::Mutex::new(None);
    let home = delete::home_dir();
    if let Ok(last) = LAST.lock() {
        if let Some((root, h, at, links)) = last.as_ref() {
            if *root == ctx.root && *h == home && at.elapsed() < std::time::Duration::from_secs(2) {
                return links.clone();
            }
        }
    }
    let links = read_guarded_links(&ctx.root, home.as_deref());
    if let Ok(mut last) = LAST.lock() {
        *last = Some((
            ctx.root.clone(),
            home,
            std::time::Instant::now(),
            links.clone(),
        ));
    }
    links
}

/// `guarded_links`, read off the disk: each path from the base down, as far
/// as it exists, each directory once.
fn read_guarded_links(
    root: &std::path::Path,
    home: Option<&std::path::Path>,
) -> Vec<(PathBuf, PathBuf)> {
    let patterns = crate::policy::floor_path_patterns();
    let mut out: Vec<(PathBuf, PathBuf)> = Vec::new();
    let push = |link: &std::path::Path, out: &mut Vec<(PathBuf, PathBuf)>| {
        if out.iter().any(|(_, g)| g == link) {
            return;
        }
        let leads = delete::real_path(link);
        if leads != link {
            out.push((leads, link.to_path_buf()));
        }
    };
    // What is at a path: nothing, a link, or something else.
    let mut seen: std::collections::HashMap<PathBuf, Option<bool>> =
        std::collections::HashMap::new();
    fn status(
        seen: &mut std::collections::HashMap<PathBuf, Option<bool>>,
        p: &std::path::Path,
    ) -> Option<bool> {
        *seen.entry(p.to_path_buf()).or_insert_with(|| {
            std::fs::symlink_metadata(p)
                .ok()
                .map(|m| m.file_type().is_symlink())
        })
    }
    let mut read: Vec<PathBuf> = Vec::new();
    let bases: Vec<(&std::path::Path, bool)> = std::iter::once((root, false))
        .chain(home.map(|h| (h, true)))
        .collect();
    for (base, is_home) in &bases {
        // The base's own entries, read in one listing: most of the names
        // the floor gives are not there.
        let top: std::collections::HashMap<std::ffi::OsString, bool> = std::fs::read_dir(base)
            .map(|entries| {
                entries
                    .flatten()
                    .map(|e| (e.file_name(), e.file_type().is_ok_and(|t| t.is_symlink())))
                    .collect()
            })
            .unwrap_or_default();
        for (name, link) in &top {
            seen.insert(base.join(name), Some(*link));
        }
        for name in floor_names_at(base, *is_home) {
            let Ok(rest) = name.strip_prefix(base) else {
                continue;
            };
            if rest
                .components()
                .next()
                .is_some_and(|c| !top.contains_key(c.as_os_str()))
            {
                continue;
            }
            // Down from the base: a link stops the walk, and so does what is
            // not there, and nothing below it is.
            let mut cur = base.to_path_buf();
            let mut parent_is_dir = true;
            let parts: Vec<_> = rest.components().collect();
            for (k, part) in parts.iter().enumerate() {
                cur.push(part);
                match status(&mut seen, &cur) {
                    None => {
                        parent_is_dir = k + 1 == parts.len();
                        break;
                    }
                    Some(true) => {
                        push(&cur, &mut out);
                        parent_is_dir = false;
                        break;
                    }
                    Some(false) => {}
                }
            }
            // Its siblings a floor rule names: `settings.local.json`, an SSH
            // key of any name. The entry's own type comes with the listing.
            let Some(parent) = name.parent() else {
                continue;
            };
            if !parent_is_dir || read.iter().any(|r| r == parent) {
                continue;
            }
            read.push(parent.to_path_buf());
            let Ok(entries) = std::fs::read_dir(parent) else {
                continue;
            };
            for e in entries.flatten() {
                if !e.file_type().is_ok_and(|t| t.is_symlink()) {
                    continue;
                }
                let path = e.path();
                if patterns
                    .iter()
                    .any(|pat| crate::policy::floor_pattern_names(pat, &path.to_string_lossy()))
                {
                    push(&path, &mut out);
                }
            }
        }
    }
    out
}

/// What a delete, a move or a change of permissions takes with a
/// directory from the places a tree is read for (`read_scope`), beyond
/// what the directory itself is read for (`removed_with`), since 0.28.0.
/// Each such place that lies inside the directory is read whole, and the
/// top of the home directory when the directory holds it: `mv ~/.config x`
/// takes `~/.config/git/config`, `mv ~ x` takes `~/.bashrc`, and `chmod
/// 000 ~/.claude` leaves the settings file where it is, unreadable, as
/// `chmod 000 .claude` leaves the project's hook config. Until 0.28.0 a
/// permission change of the directory was read for the gate's own files
/// alone, and a delete or a move above the places it guards for nothing.
/// A delete or a move that takes the project whole leaves it out, as
/// `removed_with` does: nothing is left for its hook config to gate.
fn taken_with(
    root: &std::path::Path,
    role: TargetRole,
    ctx: &EvalContext,
    budget: &mut delete::WalkBudget,
) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    // The root of the filesystem takes everything, and the rule that names
    // it says so better than the first file of the home it would find.
    if root.parent().is_none()
        || !std::fs::symlink_metadata(root).is_ok_and(|m| m.is_dir())
        || not_read(root, ctx)
    {
        return out;
    }
    let scope = read_scope(ctx);
    // Inside one of them, a change of permissions takes what the directory
    // holds, as a delete there does (`removed_with`).
    if role == TargetRole::Changed && scope.iter().any(|g| delete::is_inside(root, g)) {
        out.extend(
            delete::files_under(root, budget)
                .into_iter()
                .map(|rel| root.join(rel)),
        );
        return out;
    }
    let held: Vec<&PathBuf> = scope
        .iter()
        .filter(|g| g.as_path() != root && delete::is_inside(g, root))
        .filter(|g| role == TargetRole::Changed || **g != ctx.root)
        .collect();
    for g in &held {
        // Read once: a place inside another place read here is in its tree.
        if held.iter().any(|o| o != g && delete::is_inside(g, o)) {
            continue;
        }
        if std::fs::symlink_metadata(g).is_ok_and(|m| m.is_dir()) {
            out.extend(
                delete::files_under(g, budget)
                    .into_iter()
                    .map(|rel| g.join(rel)),
            );
        }
    }
    if let Some(home) = delete::home_dir().filter(|h| delete::is_inside(h, root)) {
        if let Ok(entries) = std::fs::read_dir(&home) {
            out.extend(entries.flatten().map(|e| e.path()));
        }
    }
    out
}

/// Could a target the gate cannot resolve be one of the directories that
/// hold the gate's file `f`, or above one (`contents_with`)?
fn gate_file_under_unread(t: &ResolvedTarget, f: &std::path::Path) -> bool {
    let Some(dir) = f.parent() else {
        return false;
    };
    if let (Some(rest), Some(home)) = (
        crate::policy::home_variable_rest(&t.as_written),
        delete::home_dir(),
    ) {
        let rest = rest.trim_start_matches(['/', '\\']);
        if !rest.contains(['$', '`', '%']) {
            return delete::is_inside(f, &delete::resolve_path_in(rest, &home));
        }
    }
    let Some(end) = t.end.as_ref().filter(|e| e.len() >= 2) else {
        return false;
    };
    let names: Vec<String> = dir
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_string())
        .collect();
    let same = |a: &str, b: &str| {
        if cfg!(windows) {
            a.eq_ignore_ascii_case(b)
        } else {
            a == b
        }
    };
    names
        .windows(end.len())
        .any(|w| w.iter().zip(end).all(|(a, b)| same(a, b)))
}

/// The places a tree is read for, for what lands there and what is taken
/// from there: the project, the agents' configuration under the home
/// directory, the gate's own directories, and since 0.28.0 the directories
/// the floor names in the home (`delete::floor_home_dirs`).
fn read_scope(ctx: &EvalContext) -> Vec<PathBuf> {
    let mut guarded = vec![ctx.root.clone()];
    guarded.extend(delete::user_config_dirs());
    guarded.extend(delete::gate_dirs());
    guarded.extend(delete::floor_home_dirs());
    guarded
}

/// The places a tree is read for when it lands there or is mirrored there:
/// `read_scope`, and since 0.30.1 what the floor names from the root
/// (`delete::floor_root_dirs`). Not a tree that is taken from there: `rm -r
/// /etc/nginx` is named by its rule as it stands, and `rm -rf /*` better by
/// that rule than by the first file of `/etc` another rule names.
fn landing_scope(ctx: &EvalContext) -> Vec<PathBuf> {
    let mut guarded = read_scope(ctx);
    guarded.extend(delete::floor_root_dirs());
    guarded
}

/// The segment again with each lookup of the gate's name replaced by one
/// of the gate's files, quoted, for every file (`command_contents`). The
/// lookups: `command -v`, `which`, `type -p`, `type -P` and `whence -p`, in
/// `$(…)` or between backquotes, and PowerShell's `(Get-Command termaxa)`
/// or `(gcm termaxa)` with `.Source`, `.Path` or `.Definition`. A lookup
/// answers with the first file on its shell's PATH, which may not be the
/// hook's first, so each file is tried. Nothing when the segment holds no
/// lookup of the gate's name.
fn gate_lookups(segment: &str, gate: &[PathBuf]) -> Vec<(String, PathBuf)> {
    let spans = gate_lookup_spans(segment);
    if spans.is_empty() {
        return Vec::new();
    }
    gate.iter()
        .map(|f| {
            let quoted = format!("'{}'", f.display());
            let mut line = String::new();
            let mut at = 0;
            for (start, end) in &spans {
                line.push_str(&segment[at..*start]);
                line.push_str(&quoted);
                at = *end;
            }
            line.push_str(&segment[at..]);
            (line, f.clone())
        })
        .collect()
}

/// Where `segment` looks up the gate's name (`gate_lookups`), as byte
/// ranges, in order.
fn gate_lookup_spans(segment: &str) -> Vec<(usize, usize)> {
    let lower = |w: &str| w.trim_matches(['"', '\'']).to_ascii_lowercase();
    // The lookup's words, then the gate's name, as one of `forms` spells it.
    let looks_up = |words: &[&str], forms: &[&[&str]]| -> bool {
        let Some((name, lookup)) = words.split_last() else {
            return false;
        };
        let lookup: Vec<String> = lookup.iter().map(|w| lower(w)).collect();
        matches!(lower(name).as_str(), "termaxa" | "termaxa.exe")
            && forms
                .iter()
                .any(|f| f.len() == lookup.len() && f.iter().zip(&lookup).all(|(a, b)| a == b))
    };
    const POSIX: &[&[&str]] = &[
        &["command", "-v"],
        &["which"],
        &["type", "-p"],
        &["whence", "-p"],
    ];
    const POWERSHELL: &[&[&str]] = &[
        &["get-command"],
        &["get-command", "-name"],
        &["gcm"],
        &["gcm", "-name"],
    ];
    let bytes = segment.as_bytes();
    let mut out: Vec<(usize, usize)> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        // `$(…)` and `` `…` ``, and PowerShell's `(…)` followed by the
        // property that is the command's file.
        let (inner, close, posix) = if bytes[i..].starts_with(b"$(") {
            (i + 2, b')', true)
        } else if bytes[i] == b'`' {
            (i + 1, b'`', true)
        } else if bytes[i] == b'(' {
            (i + 1, b')', false)
        } else {
            i += 1;
            continue;
        };
        let Some(len) = bytes[inner..].iter().position(|b| *b == close) else {
            i += 1;
            continue;
        };
        let words: Vec<&str> = segment[inner..inner + len].split_whitespace().collect();
        let mut end = inner + len + 1;
        let found = if posix {
            looks_up(&words, POSIX)
        } else {
            let rest = segment[end..].to_ascii_lowercase();
            match [".source", ".path", ".definition"]
                .iter()
                .find(|p| rest.starts_with(**p))
            {
                Some(p) if looks_up(&words, POWERSHELL) => {
                    end += p.len();
                    true
                }
                _ => false,
            }
        };
        if found {
            out.push((i, end));
            i = end;
        } else {
            i = inner;
        }
    }
    out
}

/// What a command changes inside the trees it names (`command_contents`),
/// before the gate's own files are read into it.
fn tree_contents(segment: &str, ctx: &EvalContext) -> Vec<ResolvedTarget> {
    let mut out: Vec<ResolvedTarget> = Vec::new();
    let mut budget = delete::WalkBudget::new();
    // What earlier segments point git at (`export GIT_DIR=…`).
    let mut carried: Vec<(String, String)> = ctx.git_env.clone();
    for seg in ctx.split(segment).into_iter().filter(|s| !s.elsewhere) {
        let ctx = ctx.for_operands(&seg);
        carried.extend(crate::gitread::carried(seg.command()));
        for t in delete::segment_targets(&seg) {
            removed_with(&t.text, &ctx, &mut budget, &mut out);
        }
        let tokens = brace_expanded(delete::tokenize_words(seg.command()));
        let Some((head, at)) = delete::resolve_head(&tokens) else {
            continue;
        };
        if matches!(head.as_str(), "rename-item" | "rni" | "ren") {
            renamed(&tokens[at + 1..], &ctx, &mut budget, &mut out);
            continue;
        }
        if let Some(points) = mount_points(&head, &tokens[at + 1..]) {
            for raw in points {
                mounted_over(&raw, &ctx, &mut budget, &mut out);
            }
            continue;
        }
        if let Some(ex) = extract_of(&head, &tokens[at..]) {
            // The directory it unpacks into is written, as a copy's
            // destination is: one on the floor is refused whatever the
            // archive holds, and one the gate cannot name is read by its
            // end (0.28.0; `tar -xf x.tar -C ~/.ssh` was asked).
            if let Some(dest) = &ex.dest {
                out.push(target(dest, TargetRole::Destination, &ctx));
            }
            unpacked_for_rules(&ex, &ctx, &mut out);
            continue;
        }
        let Some(cm) = copy_move_of(&head, &tokens[at..]) else {
            if head == "git" {
                match crate::gitread::pointed(seg.command(), &carried) {
                    Some(p) => pointed_git(&p, &ctx, &mut out),
                    None => {
                        undone_by_git(&tokens[at..], &ctx, &mut budget, &mut out);
                        brought_by_git(&seg, &tokens[at..], &ctx, &mut out);
                        pins_moved_by_git(&tokens[at..], &ctx, &mut out);
                    }
                }
            }
            continue;
        };
        if cm.source_role == TargetRole::Removed {
            for s in &cm.sources {
                removed_with(s, &ctx, &mut budget, &mut out);
            }
        }
        // rsync's destination is written, as `cp`'s is (0.28.0).
        if cm.rsync.is_some() {
            out.push(target(&cm.dest, TargetRole::Destination, &ctx));
        }
        let mut pairs: Vec<(PathBuf, PathBuf)> = Vec::new();
        let before = out.len();
        landed(&cm, &ctx, &mut out, &mut |tree, place| {
            pairs.push((tree.to_path_buf(), place.to_path_buf()));
            if not_read(tree, &ctx) {
                return Vec::new();
            }
            guarded_files(tree, place, &ctx, &mut budget)
                .into_iter()
                .filter(|p| {
                    p.strip_prefix(place)
                        .map(|rel| cm.copies(&rel.to_string_lossy().replace('\\', "/")))
                        .unwrap_or(true)
                })
                .collect()
        });
        if let Some(rsync) = cm.rsync.as_ref().filter(|r| r.deletes && !r.remote_source) {
            let lands: Vec<PathBuf> = out[before..]
                .iter()
                .filter_map(|t| t.resolved.clone())
                .collect();
            removed_by_rsync(&pairs, &lands, rsync, &ctx, &mut budget, &mut out);
        }
    }
    out
}

/// The directories a command mounts a file system over, as written: the
/// mount point of `mount` (its second operand, or `--target`; one operand,
/// a mount point from fstab, only when it is a directory), and of `bindfs`,
/// `sshfs`, `fuse-overlayfs`, `squashfuse`, `mergerfs` and `unionfs` (their
/// last operand). `None` for any other command, and for `mount -a`, whose
/// points are fstab's.
fn mount_points(head: &str, args: &[String]) -> Option<Vec<String>> {
    // Options that take a value, of `mount` and of the FUSE mounts.
    let valued = |a: &str| -> bool {
        matches!(
            a,
            "-t" | "--types"
                | "-o"
                | "--options"
                | "-O"
                | "--test-opts"
                | "-L"
                | "--label"
                | "-U"
                | "--uuid"
                | "-T"
                | "--fstab"
                | "-N"
                | "--namespace"
                | "--source"
                | "--map-users"
                | "--map-groups"
                | "-u"
                | "-g"
                | "-p"
                | "-m"
                | "-M"
                | "--perms"
                | "--mirror"
                | "--mirror-only"
                | "--force-user"
                | "--force-group"
                | "--create-for-user"
                | "--create-for-group"
                | "--create-with-perms"
                | "-F"
        )
    };
    let mut operands: Vec<String> = Vec::new();
    let mut target: Option<String> = None;
    let mut all = false;
    let mut i = 0;
    while let Some(a) = args.get(i) {
        if a == "--" {
            operands.extend(args[i + 1..].iter().cloned());
            break;
        }
        if a == "--target" {
            target = args.get(i + 1).cloned();
            i += 2;
            continue;
        }
        if let Some(t) = a.strip_prefix("--target=") {
            target = Some(t.to_string());
        } else if a == "-a" || a == "--all" {
            all = true;
        } else if valued(a) {
            i += 2;
            continue;
        } else if !a.starts_with('-') || a == "-" {
            operands.push(a.clone());
        }
        i += 1;
    }
    match head {
        "mount" => {
            if let Some(t) = target {
                return Some(vec![t]);
            }
            if all {
                return None;
            }
            match operands.as_slice() {
                [] => None,
                [one] => Some(vec![one.clone()]),
                [.., last] => Some(vec![last.clone()]),
            }
        }
        "bindfs" | "sshfs" | "fuse-overlayfs" | "squashfuse" | "mergerfs" | "unionfs" => {
            operands.last().map(|l| vec![l.clone()])
        }
        _ => None,
    }
}

/// What a file system mounted over `raw` hides, and puts in its place: the
/// mount point, each file there now, and each the floor names there, as a
/// tree the gate cannot read lands them (`unknown_lands`). Measured on
/// 0.27.0 (Dec 15, 2026): `sudo mount --bind /tmp/empty .claude` and `sudo
/// mount -t tmpfs none .claude` were asked and ran in observe mode, where
/// `rm .claude/settings.json` is refused.
fn mounted_over(
    raw: &str,
    ctx: &EvalContext,
    budget: &mut delete::WalkBudget,
    out: &mut Vec<ResolvedTarget>,
) {
    let point = target(raw, TargetRole::Destination, ctx);
    if let Some(place) = point.resolved.clone() {
        let dir = std::fs::symlink_metadata(&place).is_ok_and(|m| m.is_dir());
        // A file is not a mount point: `mount /dev/sdb1` names a device,
        // and fstab says where it goes.
        if !dir && place.exists() {
            return;
        }
        for p in floor_names_under(&place, &ctx.root) {
            out.push(inside(p, TargetRole::Destination));
        }
        if dir && place.parent().is_some() {
            for rel in delete::files_under(&place, budget) {
                out.push(inside(place.join(rel), TargetRole::Destination));
            }
        }
    }
    out.push(point);
}

/// What `rsync --delete` removes where the path rules guard (#12): the
/// project and the agent configuration under the user's home, as a tree
/// copied there is read (`guarded_files`). `rsync -a --delete tpl/ ./`
/// removes the policy and the hook config when the template has neither.
fn removed_by_rsync(
    pairs: &[(PathBuf, PathBuf)],
    lands: &[PathBuf],
    rsync: &Rsync,
    ctx: &EvalContext,
    budget: &mut delete::WalkBudget,
    out: &mut Vec<ResolvedTarget>,
) {
    let guarded = landing_scope(ctx);
    let home = delete::home_dir();
    let read: Vec<(PathBuf, PathBuf)> = pairs
        .iter()
        .filter(|(_, place)| {
            guarded
                .iter()
                .any(|g| delete::is_inside(place, g) || delete::is_inside(g, place))
                || home.as_ref().is_some_and(|h| delete::is_inside(h, place))
        })
        .cloned()
        .collect();
    // What the floor names is looked up where it would be, and one of them
    // refuses the line. The walk below ends at its budget, and what it has
    // met by then is an accident of the disk: through 0.30.0 `rsync -a
    // --delete pack/ /` was refused on one machine and ran on another.
    let named = floor_names_mirrored_away(&read, rsync, &ctx.root);
    if !named.is_empty() {
        out.extend(named.into_iter().map(|(place, p)| {
            // `/ -> /home/me/p/.termaxa/policy.yaml`, as a file behind a
            // link is shown: the place the line names, and what of it goes.
            let shown =
                (place != ctx.root).then(|| format!("{} -> {}", place.display(), p.display()));
            ResolvedTarget {
                shown_as: shown,
                ..inside(p, TargetRole::Removed)
            }
        }));
        return;
    }
    let mut capped = false;
    for p in extraneous(&read, lands, rsync, budget, &mut capped, false) {
        if guarded.iter().any(|g| delete::is_inside(&p, g)) || delete::in_home_top(&p) {
            out.push(inside(p, TargetRole::Removed));
        }
    }
}

/// The files the floor names that a mirror removes: each that is at or below
/// a place it lands (`floor_names_under`), is there, and is not in the tree
/// that lands there. Where the floor names a directory's files by a `*`, the
/// first of them. Each with the place it is in.
fn floor_names_mirrored_away(
    read: &[(PathBuf, PathBuf)],
    rsync: &Rsync,
    root: &Path,
) -> Vec<(PathBuf, PathBuf)> {
    let there = |p: &Path| std::fs::symlink_metadata(p).is_ok();
    let mut out: Vec<(PathBuf, PathBuf)> = Vec::new();
    for (_, place) in read {
        let removed = |p: &Path| {
            let Ok(rel) = p.strip_prefix(place) else {
                return false;
            };
            let name = rel.to_string_lossy().replace('\\', "/");
            let kept = !rsync.delete_excluded && rsync_excluded(&name, &rsync.excludes);
            let brought = read
                .iter()
                .any(|(tree, at)| at == place && there(&tree.join(rel)));
            // In a place of its own below this one, which is that one's.
            let below = read
                .iter()
                .any(|(_, at)| at != place && at.starts_with(place) && p.starts_with(at));
            there(p) && !kept && !brought && !below
        };
        for p in floor_names_under(place, root) {
            let found = if removed(&p) {
                Some(p)
            } else if p.file_name().is_some_and(|n| n == ANY_NAME) {
                let entries = p.parent().and_then(|dir| std::fs::read_dir(dir).ok());
                let entries = entries.into_iter().flatten().flatten();
                entries.map(|e| e.path()).find(|p| removed(p))
            } else {
                None
            };
            if let Some(p) = found.filter(|p| !out.iter().any(|(_, seen)| seen == p)) {
                out.push((place.clone(), p));
            }
        }
    }
    out
}

fn unquoted(s: &str) -> String {
    s.trim().trim_matches('"').trim_matches('\'').to_string()
}

/// A copy or a move, taken apart once for every reading of it: the path
/// rules' (`command_contents`) and what it writes over (`replacements`).
struct CopyMove {
    /// `Source` for a copy, whose sources stay; `Removed` for a move.
    source_role: TargetRole,
    /// Its arguments in `cp`/`mv` grammar, PowerShell's and rsync's read
    /// into it.
    args: Vec<String>,
    /// The destination as written, quotes stripped.
    dest: String,
    /// The sources as written, quotes stripped; a source rsync copies the
    /// contents of (`src/`) as `src/.`.
    sources: Vec<String>,
    /// What rsync does beyond a copy, when the command is rsync.
    rsync: Option<Rsync>,
    /// Whether a link where a file lands is replaced, as `mv`, rsync, `ln`
    /// and `install` replace it, or written through, as `cp` writes through
    /// it (`written_over`).
    replaces_links: bool,
}

impl CopyMove {
    /// Whether the file at `rel`, below where a tree lands, is copied at
    /// all: rsync leaves out what an `--exclude` matches.
    fn copies(&self, rel: &str) -> bool {
        self.rsync
            .as_ref()
            .is_none_or(|r| !rsync_excluded(rel, &r.excludes))
    }
}

/// What rsync does beyond a copy (#12), read off its options.
#[derive(Debug, Clone, Default)]
struct Rsync {
    /// `--delete` and its kin: in each directory the copy enters, what the
    /// destination holds and the source does not is removed.
    deletes: bool,
    /// `--ignore-existing`: a file already there is left as it is.
    keeps_existing: bool,
    /// The `--exclude` patterns: what they match is not copied and, unless
    /// `--delete-excluded`, not removed.
    excludes: Vec<String>,
    delete_excluded: bool,
    /// A filter this does not follow (`--include`, `--filter`, `-F`,
    /// `--files-from`, `--cvs-exclude`, a `**` pattern): what is written
    /// over and removed is at most what the reading lists.
    approximate: bool,
    /// A source on another machine, whose files are not known here.
    remote_source: bool,
}

/// rsync's own grammar (#12), as measured on rsync 3.2.7 (Nov 24, 2026). A
/// source written with a trailing separator lands its contents in the
/// destination; one written without lands under its own name, whether or
/// not the destination is there yet (`cp -r src new` makes `new` the copy;
/// `rsync -a src new` makes `new/src`). Without `-r`, `-a` or `-d` a
/// directory is skipped, and `--delete` without them stops the command
/// before it copies anything. `-n` copies nothing. `-d` copies a
/// directory's own entries only, and is read as `-r`: more than it copies,
/// never less.
///
/// `None` for what writes nothing here or what this does not read: a dry
/// run, a single operand (a listing), a destination on another machine,
/// and `-R`, which keeps each source's path below the destination.
fn rsync_of(rest: &[String]) -> Option<CopyMove> {
    const VALUED_SHORT: &[char] = &['e', 'f', 'T', 'B', 'M', '@'];
    const VALUED_LONG: &[&str] = &[
        "rsh",
        "rsync-path",
        "filter",
        "exclude",
        "include",
        "exclude-from",
        "include-from",
        "files-from",
        "temp-dir",
        "backup-dir",
        "suffix",
        "compare-dest",
        "copy-dest",
        "link-dest",
        "block-size",
        "max-delete",
        "max-size",
        "min-size",
        "max-alloc",
        "partial-dir",
        "log-file",
        "log-file-format",
        "out-format",
        "password-file",
        "bwlimit",
        "port",
        "sockopts",
        "timeout",
        "contimeout",
        "chmod",
        "chown",
        "usermap",
        "groupmap",
        "iconv",
        "modify-window",
        "info",
        "debug",
        "stop-after",
        "stop-at",
        "time-limit",
        "checksum-choice",
        "cc",
        "compress-choice",
        "zc",
        "compress-level",
        "zl",
        "skip-compress",
        "protocol",
        "write-batch",
        "only-write-batch",
        "read-batch",
        "outbuf",
        "remote-option",
        "address",
        "early-input",
        "checksum-seed",
        "copy-as",
    ];
    let mut r = Rsync::default();
    let (mut recursive, mut dry, mut relative) = (false, false, false);
    let mut operands: Vec<String> = Vec::new();
    let mut ended = false;
    let mut i = 0;
    while i < rest.len() {
        let a = unquoted(&rest[i]);
        i += 1;
        if ended || !a.starts_with('-') || a == "-" {
            operands.push(a);
            continue;
        }
        if a == "--" {
            ended = true;
            continue;
        }
        if let Some(long) = a.strip_prefix("--") {
            let (name, inline) = match long.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (long, None),
            };
            let value = if inline.is_none() && VALUED_LONG.contains(&name) {
                i += 1;
                rest.get(i - 1).map(|v| unquoted(v))
            } else {
                inline
            };
            match name {
                "recursive" | "archive" | "dirs" => recursive = true,
                "dry-run" | "list-only" => dry = true,
                "relative" => relative = true,
                "ignore-existing" => r.keeps_existing = true,
                "delete" | "del" | "delete-before" | "delete-during" | "delete-delay"
                | "delete-after" => r.deletes = true,
                "delete-excluded" => {
                    r.deletes = true;
                    r.delete_excluded = true;
                }
                "exclude" => match value {
                    Some(p) if !p.contains("**") => r.excludes.push(p),
                    _ => r.approximate = true,
                },
                "include" | "filter" | "exclude-from" | "include-from" | "files-from"
                | "cvs-exclude" => r.approximate = true,
                _ => {}
            }
            continue;
        }
        // A cluster of short options. One that takes a value takes the rest
        // of the cluster, or the next word.
        let cluster: Vec<char> = a[1..].chars().collect();
        for (k, c) in cluster.iter().enumerate() {
            if VALUED_SHORT.contains(c) {
                if k + 1 == cluster.len() {
                    i += 1;
                }
                if *c == 'f' {
                    r.approximate = true;
                }
                break;
            }
            match c {
                'r' | 'a' | 'd' => recursive = true,
                'n' => dry = true,
                'R' => relative = true,
                'C' | 'F' => r.approximate = true,
                _ => {}
            }
        }
    }
    if dry || relative || operands.len() < 2 || (r.deletes && !recursive) {
        return None;
    }
    let dest = below_home(operands.pop()?);
    if rsync_remote(&dest) {
        return None;
    }
    r.remote_source = operands.iter().any(|s| rsync_remote(s));
    let sources: Vec<String> = operands
        .into_iter()
        .map(|s| {
            if s.ends_with('/') || s.ends_with('\\') {
                format!("{s}.")
            } else {
                s
            }
        })
        .collect();
    let mut args: Vec<String> = Vec::new();
    if recursive {
        args.push("-r".into());
    }
    args.extend(sources.iter().cloned());
    args.push(dest.clone());
    Some(CopyMove {
        source_role: TargetRole::Source,
        args,
        dest,
        sources,
        rsync: Some(r),
        replaces_links: true,
    })
}

/// The home directory's own variable at the start of a place, read as `~`:
/// `"$HOME/site/"` is a place the gate knows, and a mirror onto it is judged
/// by what is there.
fn below_home(place: String) -> String {
    match crate::policy::home_variable_rest(&place) {
        Some(rest) if !has_unexpanded_var(rest) => format!("~{rest}"),
        _ => place,
    }
}

/// The other mirrors: `rclone sync`, `robocopy /MIR` and `/PURGE`, `aws s3
/// sync --delete`, `gsutil rsync -d`, `gcloud storage rsync
/// --delete-unmatched-destination-objects` and `azcopy sync
/// --delete-destination=true`. Each lands its source's contents and removes
/// from the destination what the source does not have, as `rsync -a --delete
/// src/ dst/` does, and is read as one (0.30.1). `None` for a dry run, for a
/// destination on another machine, and for a spelling that removes nothing.
fn mirror_of(head: &str, rest: &[String]) -> Option<CopyMove> {
    let args: Vec<String> = rest.iter().map(|a| unquoted(a)).collect();
    let says = |names: &[&str]| {
        args.iter().any(|a| {
            names
                .iter()
                .any(|n| a == n || a.strip_prefix(n).is_some_and(|v| v.starts_with('=')))
        })
    };
    // A robocopy switch: `/MIR`, `/R:3`, and `//MIR` as Git Bash is told it.
    let switch = |a: &str| -> Option<String> {
        let name = a.strip_prefix("//").or_else(|| a.strip_prefix('/'))?;
        let name = name.split(':').next().unwrap_or(name);
        (!name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric()))
            .then(|| name.to_ascii_lowercase())
    };
    let (ops, filtered) = match head {
        "rclone" => {
            let ops = plain_operands(&args, RCLONE_VALUED);
            if ops.first()? != "sync" || says(&["--dry-run"]) || short_option(&args, 'n') {
                return None;
            }
            let filtered = args
                .iter()
                .any(|a| RCLONE_FILTERS.iter().any(|f| a.starts_with(f)));
            (ops[1..].to_vec(), filtered)
        }
        "robocopy" => {
            let switches: Vec<String> = args.iter().filter_map(|a| switch(a)).collect();
            let has = |n: &str| switches.iter().any(|s| s == n);
            if !(has("mir") || has("purge")) || has("l") || has("xx") {
                return None;
            }
            let ops: Vec<String> = args
                .iter()
                .filter(|a| switch(a).is_none())
                .cloned()
                .collect();
            let filtered = ops.len() > 2 || has("xd") || has("xf");
            (ops, filtered)
        }
        "aws" => {
            let ops = plain_operands(&args, AWS_VALUED);
            if ops.first()? != "s3"
                || ops.get(1)? != "sync"
                || !says(&["--delete"])
                || says(&["--dryrun"])
            {
                return None;
            }
            (ops[2..].to_vec(), says(&["--exclude", "--include"]))
        }
        "gsutil" => {
            let ops = plain_operands(&args, &["-o", "-h", "-i", "-u", "-x", "-j"]);
            if ops.first()? != "rsync" || !short_option(&args, 'd') || short_option(&args, 'n') {
                return None;
            }
            (ops[1..].to_vec(), args.iter().any(|a| a == "-x"))
        }
        "gcloud" => {
            let ops = plain_operands(
                &args,
                &["--project", "--account", "--configuration", "--exclude"],
            );
            if ops.first()? != "storage"
                || ops.get(1)? != "rsync"
                || !says(&["--delete-unmatched-destination-objects"])
                || says(&["--dry-run"])
            {
                return None;
            }
            (ops[2..].to_vec(), says(&["--exclude"]))
        }
        "azcopy" => {
            let ops = plain_operands(&args, &[]);
            let deletes = args.iter().any(|a| {
                a.strip_prefix("--delete-destination=")
                    .is_some_and(|v| !v.eq_ignore_ascii_case("false"))
            });
            if ops.first()? != "sync" || !deletes || says(&["--dry-run"]) {
                return None;
            }
            (
                ops[1..].to_vec(),
                args.iter()
                    .any(|a| a.starts_with("--exclude") || a.starts_with("--include")),
            )
        }
        _ => return None,
    };
    let [source, dest, ..] = ops.as_slice() else {
        return None;
    };
    let dest = below_home(dest.clone());
    if remote_spec(&dest) {
        return None;
    }
    let source = format!("{}/.", source.trim_end_matches(['/', '\\']));
    Some(CopyMove {
        source_role: TargetRole::Source,
        args: vec!["-r".into(), source.clone(), dest.clone()],
        rsync: Some(Rsync {
            deletes: true,
            approximate: filtered,
            remote_source: remote_spec(&source),
            ..Rsync::default()
        }),
        dest,
        sources: vec![source],
        replaces_links: true,
    })
}

/// Where a mirror removes what its source does not have: its destination,
/// as written. `tokens` starts at the command's head; `None` for a command
/// that is no mirror.
fn mirror_onto(head: &str, tokens: &[String]) -> Option<String> {
    let cm = match head {
        "rsync" => rsync_of(&tokens[1..]),
        _ => mirror_of(head, &tokens[1..]),
    }?;
    cm.rsync.is_some_and(|r| r.deletes).then_some(cm.dest)
}

/// The options of `rclone sync` that take a value.
const RCLONE_VALUED: &[&str] = &[
    "--backup-dir",
    "--buffer-size",
    "--bwlimit",
    "--cache-dir",
    "--checkers",
    "--compare-dest",
    "--config",
    "--contimeout",
    "--copy-dest",
    "--exclude",
    "--exclude-from",
    "--exclude-if-present",
    "--files-from",
    "--filter",
    "--filter-from",
    "--include",
    "--include-from",
    "--log-file",
    "--log-format",
    "--log-level",
    "--low-level-retries",
    "--max-age",
    "--max-backlog",
    "--max-delete",
    "--max-depth",
    "--max-duration",
    "--max-size",
    "--max-transfer",
    "--min-age",
    "--min-size",
    "--modify-window",
    "--multi-thread-streams",
    "--order-by",
    "--password-command",
    "--retries",
    "--retries-sleep",
    "--stats",
    "--suffix",
    "--temp-dir",
    "--timeout",
    "--tpslimit",
    "--tpslimit-burst",
    "--transfers",
    "--user-agent",
];

/// The options of `rclone sync` that leave files out of the mirror, which
/// are then neither landed nor removed.
const RCLONE_FILTERS: &[&str] = &[
    "--exclude",
    "--files-from",
    "--filter",
    "--include",
    "--max-age",
    "--max-depth",
    "--max-size",
    "--min-age",
    "--min-size",
];

/// An rsync operand on another machine: `host:path`, `user@host:path`,
/// `host::module` or `rsync://...`, a colon before any separator. One
/// letter before the colon is a Windows drive, not a host.
fn rsync_remote(s: &str) -> bool {
    if s.starts_with("rsync://") {
        return true;
    }
    s.find(':').is_some_and(|at| {
        let host = &s[..at];
        host.len() > 1 && !host.contains(['/', '\\'])
    })
}

/// Whether rsync's `--exclude` patterns leave out `rel`, a path below the
/// directory a tree lands in, `/` between its components. A pattern with no
/// `/` matches any one component, a file's own name or a directory above
/// it, which leaves out all it holds; with a `/` it matches components in
/// a row, from the top when it starts with one and at any depth when it
/// does not; ending in `/` it matches a directory only. Measured on rsync
/// 3.2.7: `--exclude .git`, `--exclude node_modules` and `--exclude /sub`
/// kept those directories from `--delete`, `--exclude '*.log'` a log file.
fn rsync_excluded(rel: &str, patterns: &[String]) -> bool {
    let parts: Vec<&str> = rel.split('/').filter(|p| !p.is_empty()).collect();
    patterns.iter().any(|pattern| {
        let dir_only = pattern.ends_with('/');
        let anchored = pattern.starts_with('/');
        let pieces: Vec<&str> = pattern
            .trim_matches('/')
            .split('/')
            .filter(|p| !p.is_empty())
            .collect();
        if pieces.is_empty() {
            return false;
        }
        (0..parts.len()).any(|start| {
            let end = start + pieces.len();
            (!anchored || start == 0)
                && end <= parts.len()
                && !(dir_only && end == parts.len())
                && pieces
                    .iter()
                    .zip(&parts[start..end])
                    .all(|(p, c)| crate::words::component_matches(p, c))
        })
    })
}

/// The commands that copy or move: `cp` and `mv` and their cmd names,
/// PowerShell's by their own parameter names (`cp` and `mv` are its aliases
/// too, and are read that way when a word of the line is one of its
/// parameters), and `git mv`, which is a move. `tokens` starts at the
/// command's head; `None` for anything else, or a copy that names no
/// destination.
fn copy_move_of(head: &str, tokens: &[String]) -> Option<CopyMove> {
    let rest = &tokens[1..];
    let (source_role, args): (TargetRole, Vec<String>) = match head {
        "cp" | "copy" if says_powershell(rest) => (TargetRole::Source, powershell_operands(rest)),
        "mv" | "move" if says_powershell(rest) => (TargetRole::Removed, powershell_operands(rest)),
        "cp" | "copy" => (TargetRole::Source, rest.to_vec()),
        "mv" | "move" => (TargetRole::Removed, rest.to_vec()),
        "copy-item" | "cpi" => (TargetRole::Source, powershell_operands(rest)),
        "move-item" | "mi" => (TargetRole::Removed, powershell_operands(rest)),
        "git" => {
            let full = tokens.to_vec();
            let g = delete::git_without_global_options(&full).unwrap_or(full);
            if !g.get(1).is_some_and(|sub| sub.eq_ignore_ascii_case("mv")) {
                return None;
            }
            (TargetRole::Removed, g[2..].to_vec())
        }
        "rsync" => return rsync_of(rest),
        "rclone" | "robocopy" | "aws" | "gsutil" | "gcloud" | "azcopy" => {
            return mirror_of(head, rest)
        }
        "ln" | "install" | "ginstall" => {
            if install_makes_directories(head, rest) {
                return None;
            }
            (TargetRole::Source, without_install_values(head, rest))
        }
        _ => return None,
    };
    let grammar_head = match source_role {
        TargetRole::Removed => "mv",
        _ => "cp",
    };
    let grammar = copy_move_targets(grammar_head, &args, source_role);
    let dest = grammar
        .iter()
        .find(|(_, role)| *role == TargetRole::Destination)
        .map(|(d, _)| unquoted(d))?;
    let sources = grammar
        .iter()
        .filter(|(_, role)| *role != TargetRole::Destination)
        .map(|(s, _)| unquoted(s))
        .collect();
    Some(CopyMove {
        source_role,
        args,
        dest,
        sources,
        rsync: None,
        replaces_links: source_role == TargetRole::Removed
            || matches!(head, "ln" | "install" | "ginstall"),
    })
}

/// `mv .claude{,.bak}` is `mv .claude .claude.bak`: one brace list in a
/// word, the simple form, opened the way the shell opens it. A nested list,
/// a range (`{1..3}`) and a variable (`${X}`) are left as written, and a
/// name the reading cannot open is one it does not know.
fn brace_expanded(tokens: Vec<String>) -> Vec<String> {
    let mut out = Vec::with_capacity(tokens.len());
    for t in tokens {
        match (t.find('{'), t.rfind('}')) {
            (Some(a), Some(b))
                if a < b
                    && t[a + 1..b].contains(',')
                    && !t[a + 1..b].contains('{')
                    && !t[..a].ends_with('$') =>
            {
                for part in t[a + 1..b].split(',') {
                    out.push(format!("{}{}{}", &t[..a], part, &t[b + 1..]));
                }
            }
            _ => out.push(t),
        }
    }
    out
}

/// A glob with a bracket in it, as one this reading can expand: each `[…]`
/// becomes `?`, which matches whatever the bracket would and more. `cp -r
/// template/.[!.]* .` is how dot-named entries are copied, and what it is
/// read as landing may be more than it lands, never less.
fn without_brackets(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut rest = name;
    while let Some(a) = rest.find('[') {
        match rest[a..].find(']') {
            Some(b) if b > 1 => {
                out.push_str(&rest[..a]);
                out.push('?');
                rest = &rest[a + b + 1..];
            }
            _ => break,
        }
    }
    out.push_str(rest);
    out
}

/// What a parameter of `Copy-Item`, `Move-Item` or `Rename-Item` is to this
/// reading.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum PsParameter {
    /// `-Path`, `-LiteralPath`: what is copied, moved or renamed.
    Source,
    /// `-Destination`, and `-NewName` for a rename.
    Destination,
    /// `-Recurse`: a directory goes with what it holds.
    Recurse,
    /// Takes a value, and the value is not a path this reading uses.
    Value,
    /// Takes nothing.
    Switch,
}

/// The parameters of `Copy-Item`, `Move-Item` and `Rename-Item`, with the
/// common parameters every cmdlet takes.
///
/// HAND-WALKED (#56): the list sizes a decision. A parameter read as a
/// switch when it takes a value leaves that value standing as a path, and
/// `Copy-Item x .claude\ -ErrorAction SilentlyContinue` would be read as a
/// copy into `SilentlyContinue`. PowerShell accepts any prefix that names
/// one parameter (`-Dest`, `-Rec`), so the switches are listed as well: a
/// prefix is resolved against all of them, as PowerShell resolves it.
const POWERSHELL_PARAMETERS: [(&str, PsParameter); 29] = [
    ("path", PsParameter::Source),
    ("literalpath", PsParameter::Source),
    ("destination", PsParameter::Destination),
    ("newname", PsParameter::Destination),
    ("recurse", PsParameter::Recurse),
    ("filter", PsParameter::Value),
    ("include", PsParameter::Value),
    ("exclude", PsParameter::Value),
    ("credential", PsParameter::Value),
    ("fromsession", PsParameter::Value),
    ("tosession", PsParameter::Value),
    ("erroraction", PsParameter::Value),
    ("warningaction", PsParameter::Value),
    ("informationaction", PsParameter::Value),
    ("progressaction", PsParameter::Value),
    ("errorvariable", PsParameter::Value),
    ("warningvariable", PsParameter::Value),
    ("informationvariable", PsParameter::Value),
    ("outvariable", PsParameter::Value),
    ("outbuffer", PsParameter::Value),
    ("pipelinevariable", PsParameter::Value),
    ("container", PsParameter::Switch),
    ("force", PsParameter::Switch),
    ("passthru", PsParameter::Switch),
    ("whatif", PsParameter::Switch),
    ("confirm", PsParameter::Switch),
    ("verbose", PsParameter::Switch),
    ("debug", PsParameter::Switch),
    ("usetransaction", PsParameter::Switch),
];

/// The short names PowerShell gives some of them.
const POWERSHELL_ALIASES: [(&str, &str); 17] = [
    ("pspath", "literalpath"),
    ("lp", "literalpath"),
    ("ea", "erroraction"),
    ("wa", "warningaction"),
    ("infa", "informationaction"),
    ("proga", "progressaction"),
    ("ev", "errorvariable"),
    ("wv", "warningvariable"),
    ("iv", "informationvariable"),
    ("ov", "outvariable"),
    ("ob", "outbuffer"),
    ("pv", "pipelinevariable"),
    ("vb", "verbose"),
    ("db", "debug"),
    ("wi", "whatif"),
    ("cf", "confirm"),
    ("usetx", "usetransaction"),
];

/// Which parameter `-Word` names: its full name, an alias, or a prefix only
/// one parameter starts with. A prefix two parameters share names neither,
/// and PowerShell refuses the command.
fn powershell_parameter(word: &str) -> Option<PsParameter> {
    let name = word.strip_prefix('-')?.to_ascii_lowercase();
    if name.is_empty() {
        return None;
    }
    let name = POWERSHELL_ALIASES
        .iter()
        .find(|(alias, _)| *alias == name)
        .map_or(name.as_str(), |(_, full)| *full);
    if let Some((_, kind)) = POWERSHELL_PARAMETERS.iter().find(|(n, _)| *n == name) {
        return Some(*kind);
    }
    let mut starting = POWERSHELL_PARAMETERS
        .iter()
        .filter(|(n, _)| n.starts_with(name));
    match (starting.next(), starting.next()) {
        (Some((_, kind)), None) => Some(*kind),
        _ => None,
    }
}

/// Is a word of these arguments one of PowerShell's parameters, by its full
/// name? `cp` and `mv` are aliases there, and `cp x y -Recurse -Force` is
/// `Copy-Item`. A full name is never a cluster of `cp`'s own switches.
fn says_powershell(args: &[String]) -> bool {
    args.iter().any(|a| {
        let word = a.split(':').next().unwrap_or(a);
        word.len() > 3
            && word.starts_with('-')
            && POWERSHELL_PARAMETERS
                .iter()
                .any(|(n, _)| word[1..].eq_ignore_ascii_case(n))
    })
}

/// What a PowerShell copy, move or rename names: whether it recurses, its
/// sources, and its destination when the line gives one.
///
/// `-Destination X` (or `-Destination:X`) names the destination wherever it
/// stands; `-Path` and `-LiteralPath` name the sources; a comma makes a
/// list of them, with or without a space after it. Words with no parameter
/// in front bind in PowerShell's order: the sources first, unless they
/// were named, then the destination.
/// A word that opens a script block, with the words after it up to the one
/// that closes it, as one word: `-NewName { $_.Name + '.bak' }` gives its
/// parameter one value. The joined word and the index of the last word it
/// took; `first` is the word at `at`, or a value joined to its parameter.
pub(crate) fn through_block(args: &[String], at: usize, first: &str) -> (String, usize) {
    let depth = |s: &str| s.matches('{').count() as i64 - s.matches('}').count() as i64;
    let mut word = first.to_string();
    let mut open = depth(first);
    let mut i = at;
    while open > 0 && i + 1 < args.len() {
        i += 1;
        word.push(' ');
        word.push_str(&args[i]);
        open += depth(&args[i]);
    }
    (word, i)
}

fn powershell_words(args: &[String]) -> (bool, Vec<String>, Option<String>) {
    let list = |v: &str| -> Vec<String> {
        v.split(',')
            .map(unquoted)
            .filter(|p| !p.is_empty())
            .collect()
    };
    let mut recurse = false;
    let mut named_sources: Option<Vec<String>> = None;
    let mut named_dest: Option<String> = None;
    // A destination the line names, if only as a script block: then no
    // positional word is the destination.
    let mut dest_named = false;
    // Each positional argument, a comma list being one argument.
    let mut positional: Vec<Vec<String>> = Vec::new();
    let mut list_open = false;
    let mut i = 0;
    while i < args.len() {
        let (a, last) = if args[i].starts_with('{') {
            through_block(args, i, &args[i])
        } else {
            (args[i].clone(), i)
        };
        let a = &a;
        i = last + 1;
        if !a.starts_with('-') || a.len() < 2 {
            let continues = list_open || a.starts_with(',');
            list_open = a.ends_with(',');
            match positional.last_mut() {
                Some(last) if continues => last.extend(list(a)),
                _ => positional.push(list(a)),
            }
            continue;
        }
        list_open = false;
        let (word, inline) = match a.split_once(':') {
            Some((w, v)) => (w, Some(v.to_string())),
            None => (a.as_str(), None),
        };
        let kind = powershell_parameter(word);
        let value = match kind {
            Some(PsParameter::Source | PsParameter::Destination | PsParameter::Value) => {
                let at = i - 1;
                inline
                    .filter(|v| !v.is_empty())
                    .map(|v| {
                        let (v, last) = through_block(args, at, &v);
                        i = last + 1;
                        v
                    })
                    .or_else(|| {
                        let mut v = args.get(i).cloned();
                        if let Some(x) = v.as_mut().filter(|x| x.starts_with('{')) {
                            let (joined, last) = through_block(args, i, &x.clone());
                            *x = joined;
                            i = last;
                        }
                        i += 1;
                        // A list after the parameter: `-Path a, b`.
                        while v.as_ref().is_some_and(|x| x.ends_with(','))
                            || args.get(i).is_some_and(|x| x.starts_with(','))
                        {
                            match (v.as_mut(), args.get(i)) {
                                (Some(x), Some(more)) => x.push_str(more),
                                _ => break,
                            }
                            i += 1;
                        }
                        v
                    })
            }
            _ => None,
        };
        match kind {
            Some(PsParameter::Source) => {
                named_sources
                    .get_or_insert_with(Vec::new)
                    .extend(value.as_deref().map(list).unwrap_or_default());
            }
            Some(PsParameter::Destination) => {
                dest_named = true;
                named_dest = value.as_deref().and_then(|v| list(v).into_iter().next());
            }
            Some(PsParameter::Recurse) => recurse = true,
            _ => {}
        }
    }
    let mut positional = positional.into_iter();
    let sources = named_sources.unwrap_or_else(|| positional.next().unwrap_or_default());
    let dest = if dest_named {
        named_dest
    } else {
        positional.next().and_then(|d| d.into_iter().next())
    };
    (recurse, sources, dest)
}

/// `Copy-Item` and `Move-Item`, as `cp` would be written: `-r` when it
/// recurses, the sources, then the destination. With no destination
/// PowerShell copies into the directory it is in.
fn powershell_operands(args: &[String]) -> Vec<String> {
    let (recurse, sources, dest) = powershell_words(args);
    let mut out: Vec<String> = Vec::new();
    if recurse {
        out.push("-r".to_string());
    }
    if sources.is_empty() {
        return out;
    }
    out.extend(sources);
    out.push(dest.unwrap_or_else(|| ".".to_string()));
    out
}

/// `Rename-Item a b` and `ren a b`: `a` is gone, with what it holds, and
/// `b` is there instead, beside where `a` was. The new name is a name and
/// not a path, in PowerShell and in cmd alike.
fn renamed(
    args: &[String],
    ctx: &EvalContext,
    budget: &mut delete::WalkBudget,
    out: &mut Vec<ResolvedTarget>,
) {
    let (_, sources, new_name) = powershell_words(args);
    let (Some(source), Some(new_name)) = (sources.first(), new_name) else {
        return;
    };
    let was = source.trim_end_matches(['/', '\\']);
    let beside = match was.rfind(['/', '\\']) {
        Some(0) => joined("/", &new_name),
        Some(i) => joined(&was[..i], &new_name),
        None => new_name,
    };
    removed_with(source, ctx, budget, out);
    // A renamed file is a write of its new name; a renamed directory puts
    // what it held under the new one.
    match on_disk(source, ctx).filter(|p| p.is_dir()) {
        Some(tree) => {
            if not_read(&tree, ctx) {
                return;
            }
            if let Some(place) = on_disk(&beside, ctx) {
                for p in guarded_files(&tree, &place, ctx, budget) {
                    out.push(inside(p, TargetRole::Destination));
                }
            }
        }
        None => out.push(target(&beside, TargetRole::Destination, ctx)),
    }
}

/// What a git command undoes or removes without naming it: the tracked
/// files whose uncommitted changes a discard puts back as committed
/// (`Reverted`), the untracked files a clean deletes (`Removed`), and both
/// kinds as a stash takes them (`Stashed`, which only a rule on the floor
/// is asked about: a stash keeps what it takes).
///
/// Asked of git, in the directory the command runs in: which files have
/// uncommitted changes is `backup::git_discard_losses`, the answer the
/// discard preview and the stash snapshot already take (#37), and which
/// untracked files would go is `git clean -n`, a dry run. Nothing is read
/// when the command points git somewhere else (`--git-dir`, `--work-tree`)
/// or is not in a repository.
///
/// When the directory is not known (`cd "$(git rev-parse --show-toplevel)"
/// && git stash`, how an agent goes to the top of a repository), a command
/// that names no path, or only `.`, is read in the project's own
/// repository, whole: wherever the `cd` went, that is most often where, and
/// a hold too many is the loud side (#44). One that names a path there is
/// not read; the path is relative to a directory nobody knows.
///
/// Which commands:
/// - `git reset --hard`, `git checkout [--] <paths>`, `git restore <paths>`,
///   `git checkout -f`, `git switch --discard-changes`: the scope
///   `backup::git_discard_target` reads.
/// - `git stash`, `git stash push`, `git stash save`: the same files, and
///   with `-u` or `-a` the untracked ones too. `list`, `show`, `pop`,
///   `apply`, `drop` and the rest put nothing back.
/// - `git clean` that is not a dry run: what it would remove.
///
/// What a command brings in from ANOTHER commit (a branch switch, a merge,
/// a pull, a rebase, a revert, `git reset --hard <commit>`, `git checkout
/// <commit> -- <paths>`) is read beside this, since 0.28.0
/// (`brought_by_git`); here it is read for the uncommitted changes it
/// discards on the way.
fn undone_by_git(
    tokens: &[String],
    ctx: &EvalContext,
    budget: &mut delete::WalkBudget,
    out: &mut Vec<ResolvedTarget>,
) {
    // A command pointed elsewhere is `pointed_git`'s.
    if tokens
        .iter()
        .any(|t| t.starts_with("--git-dir") || t.starts_with("--work-tree"))
    {
        return;
    }
    let cwd = if ctx.cwd_known {
        ctx.cwd.as_path()
    } else {
        ctx.root.as_path()
    };
    let plain = delete::git_without_global_options(tokens).unwrap_or_else(|| tokens.to_vec());
    let args = plain.get(2..).unwrap_or(&[]);
    let verb = plain.get(1).map(|s| s.to_ascii_lowercase());
    let (scope, untracked) = match verb.as_deref() {
        Some("stash") => match stash_takes(args) {
            Some(taken) => taken,
            None => return,
        },
        Some("clean") => (None, clean_takes(args)),
        _ => (crate::backup::git_discard_target(tokens, cwd), None),
    };
    let (scope, untracked) = if ctx.cwd_known {
        (scope, untracked)
    } else {
        let here = |paths: &[String]| paths.iter().all(|p| p == "." || p == "./");
        (
            match scope {
                Some(crate::backup::Discard::Paths(p)) => {
                    here(&p).then_some(crate::backup::Discard::WholeTree)
                }
                whole => whole,
            },
            untracked.filter(|u| here(&u.paths)).map(|u| Untracked {
                paths: Vec::new(),
                whole_tree: true,
                ..u
            }),
        )
    };
    let (put_back, taken) = if verb.as_deref() == Some("stash") {
        (TargetRole::Stashed, TargetRole::Stashed)
    } else {
        (TargetRole::Reverted, TargetRole::Removed)
    };
    if scope.is_none() && untracked.is_none() {
        return;
    }
    // Git names a tracked file from the top of the repository.
    let Some(top) = git_line(cwd, &["rev-parse", "--show-toplevel"]).map(PathBuf::from) else {
        return;
    };
    if let Some(scope) = &scope {
        for name in crate::backup::git_discard_losses(cwd, scope).unwrap_or_default() {
            out.push(inside(below(&top, &name), put_back));
        }
    }
    if let Some(untracked) = &untracked {
        // A clean works below the directory it runs in; a stash with no
        // paths takes the whole tree's.
        let from = if untracked.whole_tree { &top } else { cwd };
        for path in git_would_remove(from, untracked) {
            if !std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
                out.push(inside(path, taken));
            } else if !not_read(&path, ctx) && !delete::is_checkout(&path) {
                for rel in delete::files_under(&path, budget) {
                    out.push(inside(below(&path, &rel), taken));
                }
            }
        }
    }
}

/// What a git command brings into the tree from another commit, a stash or
/// a patch (`gitbrings`): each file it writes or removes, and each commit it
/// names that cannot be read before the shell runs, which is a target the
/// gate cannot resolve (`SensitiveShape::UnreadCommit`). Read where the
/// command runs, or, when that is not known, in the project's own
/// repository, as a discard is (`undone_by_git`).
fn brought_by_git(
    seg: &crate::shell::Segment,
    tokens: &[String],
    ctx: &EvalContext,
    out: &mut Vec<ResolvedTarget>,
) {
    let start = if ctx.cwd_known { &ctx.cwd } else { &ctx.root };
    let input = input_file(seg);
    let b = crate::gitbrings::brought_in(tokens, input.as_deref(), start, ctx.cwd_known);
    for path in b.files {
        out.push(inside(path, TargetRole::BroughtIn));
    }
    for word in b.unread {
        out.push(ResolvedTarget {
            role: TargetRole::BroughtIn,
            as_written: word,
            resolved: None,
            end: None,
            shapes: vec![SensitiveShape::UnreadCommit],
            appends: false,
            shown_as: None,
        });
    }
}

/// The gate's own backups in git that a git command removes or writes over
/// (0.29.1), each as the file git keeps it in below the repository's git
/// directory: `refs/termaxa/backup/<id>`, the uncommitted changes a discard
/// would have thrown away (`backup::backup_git_stash`), and the branch
/// `termaxa/backup/<id>`, the commit a force push or a deleted remote
/// branch would have left (`backup::backup_git_ref`). The floor's path
/// rules name both files, so `git update-ref -d refs/termaxa/backup/b-1`
/// meets the rule that `rm .git/refs/termaxa/backup/b-1` meets. Through
/// 0.29.0 none of these was read: each was asked by the default and ran in
/// observe mode (measured Dec 20, 2026, on the released 0.29.0).
///
/// Only a ref that is one of the backups is reported; deleting or moving
/// any other ref is judged as before. A ref the line names on standard
/// input (`git update-ref --stdin`) or through a word the gate cannot read
/// is not reported: what the backup holds is kept in the gate's own
/// directory too (`backup::write_bundle`), so such a spelling loses the ref
/// and nothing it held.
fn pins_moved_by_git(tokens: &[String], ctx: &EvalContext, out: &mut Vec<ResolvedTarget>) {
    let plain = delete::git_without_global_options(tokens).unwrap_or_else(|| tokens.to_vec());
    let Some(verb) = plain.get(1).map(|v| v.to_ascii_lowercase()) else {
        return;
    };
    let args = plain.get(2..).unwrap_or(&[]);
    let moved: Vec<(String, TargetRole)> = git_ref_moves(&verb, args)
        .into_iter()
        .filter(|(r, _)| is_gate_pin(r))
        .collect();
    if moved.is_empty() {
        return;
    }
    let dir = ctx
        .cwd_known
        .then(|| crate::gitread::refs_dir(&ctx.cwd))
        .flatten();
    for (refname, role) in moved {
        match &dir {
            Some(d) => out.push(inside(below(d, &refname), role)),
            // Where the repository is cannot be read: the ref's file is
            // still `.git/<ref>` below it, an end the floor's patterns name.
            None => out.push(target(&format!(".git/{refname}"), role, ctx)),
        }
    }
}

/// Is `refname` one of the gate's own backups, or the directory that holds
/// them? Without regard to case: on a file system that ignores it, as
/// macOS's and Windows' do by default, `refs/Termaxa/backup/b-1` is the
/// same file.
fn is_gate_pin(refname: &str) -> bool {
    let r = refname.to_ascii_lowercase();
    ["refs/termaxa", "refs/heads/termaxa/backup"]
        .iter()
        .any(|p| r == *p || r.starts_with(&format!("{p}/")))
}

/// The refs a git command removes (`Removed`) or writes over
/// (`Destination`), by their full names, as its words name them. Creating
/// a ref that does not exist yet is left out: git refuses to create one
/// that does, unless it is told to force.
///
/// HAND-WALKED (#56) from git 2.52's manuals: `update-ref` (`-d` and a ref,
/// or a ref and a value; `-m` takes a word; `--stdin` reads its refs from
/// standard input, which is not read); `branch` (`-d`, `-D`, `--delete`;
/// `-f` and `--force` with a name; `-m`, `-M`, `--move`, `-c`, `-C`,
/// `--copy` with one name or two; alone or in a cluster; `-r` names
/// remote-tracking branches; `-u`, `--set-upstream-to`, `--format`,
/// `--sort`, `--points-at`, `--contains`, `--no-contains`, `--merged` and
/// `--no-merged` take a word); `checkout -B`, `switch -C` and
/// `--force-create`, `worktree add -B`; `symbolic-ref` (a name and a ref,
/// or `-d` and a name; `-m` takes a word); `push .` (`:dst`, `--delete`,
/// `src:dst`, `+src:dst`); and `fetch` into a ref (`src:dst`), with a
/// pattern on the destination side under `--prune` or `-p` removing the
/// refs the pattern covers. A destination without `refs/` is a branch.
fn git_ref_moves(verb: &str, args: &[String]) -> Vec<(String, TargetRole)> {
    let full = |name: &str| -> String {
        if name.starts_with("refs/") {
            name.to_string()
        } else {
            format!("refs/heads/{name}")
        }
    };
    // The word after the option `flags` names, as `-B name` or `-Bname`,
    // or `--force-create=name`.
    let named_by = |flags: &[&str], long: &[&str]| -> Option<String> {
        let mut i = 0;
        while i < args.len() {
            let a = args[i].as_str();
            if let Some(v) = long.iter().find_map(|l| a.strip_prefix(&format!("{l}="))) {
                return Some(v.to_string());
            }
            if flags.contains(&a) || long.contains(&a) {
                return args.get(i + 1).cloned();
            }
            if let Some(f) = flags
                .iter()
                .find(|f| f.len() == 2 && a.len() > 2 && a.starts_with('-') && !a.starts_with("--"))
            {
                let c = f.chars().nth(1).unwrap_or('-');
                if let Some(at) = a[1..].find(c) {
                    let rest = &a[at + 2..];
                    return if rest.is_empty() {
                        args.get(i + 1).cloned()
                    } else {
                        Some(rest.to_string())
                    };
                }
            }
            i += 1;
        }
        None
    };
    match verb {
        "update-ref" => {
            let mut delete = false;
            let mut names: Vec<&str> = Vec::new();
            let mut i = 0;
            while i < args.len() {
                let a = args[i].as_str();
                match a {
                    "-m" => i += 1,
                    "-d" | "--delete" => delete = true,
                    "--stdin" => return Vec::new(),
                    "--" => {
                        names.extend(args[i + 1..].iter().map(String::as_str));
                        break;
                    }
                    _ if a.starts_with('-') => {}
                    _ => names.push(a),
                }
                i += 1;
            }
            match (names.first(), delete) {
                (Some(r), true) => vec![(r.to_string(), TargetRole::Removed)],
                (Some(r), false) if names.len() >= 2 => {
                    vec![(r.to_string(), TargetRole::Destination)]
                }
                _ => Vec::new(),
            }
        }
        "branch" => {
            let (mut delete, mut force, mut moving, mut copying, mut remote) =
                (false, false, false, false, false);
            let mut names: Vec<&str> = Vec::new();
            let mut i = 0;
            while i < args.len() {
                let a = args[i].as_str();
                match a {
                    "--delete" => delete = true,
                    "--force" => force = true,
                    "--move" => moving = true,
                    "--copy" => copying = true,
                    "--remotes" => remote = true,
                    "-u" | "--set-upstream-to" | "--format" | "--sort" | "--points-at"
                    | "--contains" | "--no-contains" | "--merged" | "--no-merged" => i += 1,
                    "--" => {
                        names.extend(args[i + 1..].iter().map(String::as_str));
                        break;
                    }
                    _ if a.starts_with("--") => {}
                    _ if a.starts_with('-') && a.len() > 1 => {
                        for c in a[1..].chars() {
                            match c {
                                'd' => delete = true,
                                'D' => (delete, force) = (true, true),
                                'f' => force = true,
                                'm' => moving = true,
                                'M' => (moving, force) = (true, true),
                                'c' => copying = true,
                                'C' => (copying, force) = (true, true),
                                'r' => remote = true,
                                _ => {}
                            }
                        }
                    }
                    _ => names.push(a),
                }
                i += 1;
            }
            if remote {
                return Vec::new();
            }
            if delete {
                return names
                    .iter()
                    .map(|n| (full(n), TargetRole::Removed))
                    .collect();
            }
            match (moving, copying, names.as_slice()) {
                (true, _, [old, new]) => vec![
                    (full(old), TargetRole::Removed),
                    (full(new), TargetRole::Destination),
                ],
                (_, true, [_, new]) | (true, _, [new]) | (_, true, [new]) => {
                    vec![(full(new), TargetRole::Destination)]
                }
                (false, false, [name, ..]) if force => {
                    vec![(full(name), TargetRole::Destination)]
                }
                _ => Vec::new(),
            }
        }
        "checkout" => named_by(&["-B"], &[])
            .map(|n| vec![(full(&n), TargetRole::Destination)])
            .unwrap_or_default(),
        "switch" => named_by(&["-C"], &["--force-create"])
            .map(|n| vec![(full(&n), TargetRole::Destination)])
            .unwrap_or_default(),
        "worktree" if args.first().map(String::as_str) == Some("add") => named_by(&["-B"], &[])
            .map(|n| vec![(full(&n), TargetRole::Destination)])
            .unwrap_or_default(),
        "symbolic-ref" => {
            let mut delete = false;
            let mut names: Vec<&str> = Vec::new();
            let mut i = 0;
            while i < args.len() {
                let a = args[i].as_str();
                match a {
                    "-m" => i += 1,
                    "-d" | "--delete" => delete = true,
                    _ if a.starts_with('-') => {}
                    _ => names.push(a),
                }
                i += 1;
            }
            match (names.as_slice(), delete) {
                ([name, ..], true) => vec![(name.to_string(), TargetRole::Removed)],
                ([name, _, ..], false) => vec![(name.to_string(), TargetRole::Destination)],
                _ => Vec::new(),
            }
        }
        "push" | "fetch" => {
            let (mut delete, mut prune) = (false, false);
            let mut words: Vec<&str> = Vec::new();
            let mut i = 0;
            while i < args.len() {
                let a = args[i].as_str();
                match a {
                    "--delete" | "-d" if verb == "push" => delete = true,
                    "--prune" | "-p" if verb == "fetch" => prune = true,
                    "-o" | "--push-option" | "--server-option" | "--repo" | "--receive-pack"
                    | "--exec" | "--upload-pack" | "--depth" | "--deepen" | "--shallow-since"
                    | "--shallow-exclude" | "--refmap" | "-j" | "--jobs" | "--negotiation-tip"
                    | "--filter" => i += 1,
                    _ if a.starts_with('-') => {}
                    _ => words.push(a),
                }
                i += 1;
            }
            let Some((remote, specs)) = words.split_first() else {
                return Vec::new();
            };
            // A push changes this repository's refs only when it pushes to
            // this repository; a fetch writes them from wherever it fetches.
            if verb == "push" && !matches!(*remote, "." | "./") {
                return Vec::new();
            }
            let mut out = Vec::new();
            for spec in specs {
                let spec = spec.trim_start_matches('+');
                match spec.split_once(':') {
                    Some((_, "")) => {}
                    Some(("", dst)) if verb == "push" => out.push((full(dst), TargetRole::Removed)),
                    Some((_, dst)) => match dst.strip_suffix('*') {
                        // A pattern takes, under a prune, every ref below
                        // it that the other side does not have: the
                        // backups, which are this repository's alone.
                        Some(stem) if prune => {
                            for held in ["refs/termaxa", "refs/heads/termaxa/backup"] {
                                if held.starts_with(stem) || stem.starts_with(&format!("{held}/")) {
                                    out.push((held.to_string(), TargetRole::Removed));
                                }
                            }
                        }
                        Some(_) => {}
                        None => out.push((full(dst), TargetRole::Destination)),
                    },
                    None if delete => out.push((full(spec), TargetRole::Removed)),
                    None => {}
                }
            }
            out
        }
        _ => Vec::new(),
    }
}

/// What a git command pointed away from the repository it finds where it
/// runs (`gitread::Pointed`: `--git-dir`, `--work-tree`, `GIT_DIR`,
/// `GIT_INDEX_FILE` and the rest) writes into a working tree: every name
/// the floor holds there, or under the paths it is limited to. Git is not
/// asked, as it is for a command it runs where it finds itself
/// (`undone_by_git`, `brought_by_git`): the repository, the index or the
/// tree is the one the line names, and its config is the line's to write.
/// A working tree the gate cannot read could be the project's or the home
/// directory. Through 0.28.0 such a command was not read, and
/// `GIT_DIR=/tmp/o/.git GIT_WORK_TREE=. git checkout -f HEAD -- .` put the
/// other repository's hook config in the project's place, asked in enforce
/// mode and run in observe mode (measured Dec 17, 2026).
fn pointed_git(p: &crate::gitread::Pointed, ctx: &EvalContext, out: &mut Vec<ResolvedTarget>) {
    let Some(verb) = p.words.first().map(String::as_str) else {
        return;
    };
    let args: Vec<&str> = p.words[1..].iter().map(String::as_str).collect();
    let has = |names: &[&str]| args.iter().any(|a| names.contains(a));
    let first = args.first().copied();
    let role = match verb {
        "clean" if !has(&["-n", "--dry-run"]) => TargetRole::Removed,
        "stash" if matches!(first, Some("pop" | "apply" | "branch")) => TargetRole::BroughtIn,
        "stash"
            if matches!(first, None | Some("push" | "save"))
                || first.is_some_and(|a| a.starts_with('-')) =>
        {
            TargetRole::Stashed
        }
        "reset" if !has(&["--hard", "--merge", "--keep"]) => return,
        "read-tree" if !has(&["-u"]) => return,
        "apply" if has(&["--cached", "--check", "--stat", "--numstat", "--summary"]) => return,
        "restore" if has(&["--staged", "-S"]) && !has(&["--worktree", "-W"]) => return,
        "checkout" | "switch" | "restore" | "reset" | "merge" | "pull" | "rebase"
        | "cherry-pick" | "revert" | "am" | "apply" | "read-tree" | "checkout-index"
        | "sparse-checkout" => TargetRole::BroughtIn,
        _ => return,
    };
    let home = delete::home_dir();
    let anywhere = || -> Vec<PathBuf> {
        std::iter::once(ctx.root.clone())
            .chain(home.clone())
            .collect()
    };
    let base = ctx.cwd_known.then(|| ctx.cwd.clone());
    // A directory the line names, from where git runs.
    let named = |v: &str| -> Option<PathBuf> {
        let v = ["$PWD", "${PWD}"]
            .iter()
            .find_map(|w| v.strip_prefix(w).map(|rest| format!(".{rest}")))
            .unwrap_or_else(|| v.to_string());
        if v.is_empty() || v == "." {
            return base.clone();
        }
        crate::gitread::dir_from(&v, base.as_deref())
    };
    let trees: Vec<PathBuf> = match (&p.work_tree, &p.git_dir) {
        (Some(t), _) => named(t).map_or_else(anywhere, |t| vec![t]),
        (None, Some(d)) => match named(d) {
            Some(dir) => base
                .clone()
                .into_iter()
                .chain(crate::gitread::configured_worktree(&dir))
                .collect(),
            None => anywhere(),
        },
        // An index, an object store or a namespace of its own: the
        // repository's own working tree.
        (None, None) => base
            .as_deref()
            .and_then(|b| git_line(b, &["rev-parse", "--show-toplevel"]))
            .map(PathBuf::from)
            .into_iter()
            .collect(),
    };
    let trees = if trees.is_empty() { anywhere() } else { trees };
    // The paths it is limited to (`-- <paths>`): each from where git runs
    // when that is inside the tree, otherwise from the tree's top, as git
    // reads them; the whole tree for a pattern.
    let limited: Vec<&str> = match p.words.iter().position(|w| w == "--") {
        Some(i) => p.words[i + 1..].iter().map(String::as_str).collect(),
        None => Vec::new(),
    };
    let mut places: Vec<PathBuf> = Vec::new();
    for tree in &trees {
        if limited.is_empty()
            || limited
                .iter()
                .any(|w| w.starts_with(':') || w.contains(['*', '?', '[']))
        {
            places.push(tree.clone());
            continue;
        }
        let from = base
            .as_deref()
            .filter(|b| delete::is_inside(b, tree))
            .unwrap_or(tree);
        for w in &limited {
            places.push(delete::resolve_path_in(w, from));
        }
    }
    let mut seen: Vec<PathBuf> = Vec::new();
    for place in places {
        for path in floor_names_under(&place, &ctx.root) {
            if !seen.contains(&path) {
                seen.push(path.clone());
                out.push(inside(path, role));
            }
        }
    }
}

/// The file a segment's standard input is read from (`< file`), as written:
/// what `git am` and `git apply` read a patch from when they are given none.
/// A heredoc, a here-string and a descriptor are not files.
pub(crate) fn input_file(seg: &crate::shell::Segment) -> Option<String> {
    let words = delete::tokenize_public(seg);
    words.iter().enumerate().find_map(|(i, w)| {
        let rest = w.strip_prefix('<')?;
        if rest.starts_with(['<', '&', '>', '(']) {
            return None;
        }
        if rest.is_empty() {
            words.get(i + 1).cloned()
        } else {
            Some(rest.to_string())
        }
    })
}

/// The untracked files a command would take away, as `git clean` is asked
/// for them.
#[derive(Debug, Default, PartialEq, Eq)]
struct Untracked {
    /// `-d`: untracked directories too.
    dirs: bool,
    /// `-x`: ignored files as well.
    ignored_too: bool,
    /// `-X`: ignored files only.
    ignored_only: bool,
    /// `-f` twice: another repository inside this one too.
    nested: bool,
    /// `-e <pattern>`: left alone.
    except: Vec<String>,
    /// The paths the command names; none is the directory it runs in.
    paths: Vec<String>,
    /// From the top of the repository, wherever the command runs (a stash).
    whole_tree: bool,
}

/// What `git clean <args>` would remove, or `None` when it removes nothing:
/// a dry run, or `-i`, which asks at a terminal an agent does not have.
///
/// HAND-WALKED (#56): `-n`, `-i`, `-h`, `-d`, `-x`, `-X`, `-e` and their
/// long names, alone or in a cluster (`-fdx`); a second `-f` takes nested
/// repositories too, and `-q` changes nothing about what is removed. Every
/// other word is a path.
fn clean_takes(args: &[String]) -> Option<Untracked> {
    let mut u = Untracked::default();
    let mut forced = 0;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        i += 1;
        match a {
            "--" => {
                u.paths.extend(args[i..].iter().cloned());
                break;
            }
            "--dry-run" | "--interactive" => return None,
            "--force" => forced += 1,
            "--quiet" => {}
            "--exclude" => {
                u.except.extend(args.get(i).cloned());
                i += 1;
            }
            _ if a.starts_with("--exclude=") => u.except.push(a["--exclude=".len()..].to_string()),
            _ if a.starts_with("--") => {}
            _ if a.starts_with('-') && a.len() > 1 => {
                for (at, c) in a.char_indices().skip(1) {
                    match c {
                        'n' | 'i' | 'h' => return None,
                        'f' => forced += 1,
                        'd' => u.dirs = true,
                        'x' => u.ignored_too = true,
                        'X' => u.ignored_only = true,
                        'e' => {
                            // `-e<pattern>` or `-e <pattern>`.
                            let rest = &a[at + 1..];
                            if rest.is_empty() {
                                u.except.extend(args.get(i).cloned());
                                i += 1;
                            } else {
                                u.except.push(rest.to_string());
                            }
                            break;
                        }
                        _ => {}
                    }
                }
            }
            _ => u.paths.push(a.to_string()),
        }
    }
    u.nested = forced > 1;
    Some(u)
}

/// The untracked files and directories a `git clean` run in `dir` removes,
/// each once and by its top: what the copy aside holds before it (0.30.1),
/// and what its preview counts. Empty for any other command, a dry run, or
/// a clean with nothing to remove.
pub fn git_cleaned(tokens: &[String], dir: &Path) -> Vec<PathBuf> {
    let plain = delete::git_without_global_options(tokens).unwrap_or_else(|| tokens.to_vec());
    let is = |at: usize, word: &str| plain.get(at).is_some_and(|w| w.eq_ignore_ascii_case(word));
    if !(is(0, "git") && is(1, "clean")) {
        return Vec::new();
    }
    clean_takes(&plain[2..])
        .map(|what| git_would_remove(dir, &what))
        .unwrap_or_default()
        .into_iter()
        .filter(|p| std::fs::symlink_metadata(p).is_ok())
        .collect()
}

/// What `git stash <args>` takes out of the tree: the scope of the tracked
/// changes it puts back as committed and, with `-u` or `-a`, the untracked
/// files it removes. `None` for the stash commands that take nothing:
/// `list`, `show`, `pop`, `apply`, `drop`, `clear`, `branch`, `create`,
/// `store`.
///
/// HAND-WALKED (#56): a bare `git stash` is `push`; `-u` and
/// `--include-untracked`, `-a` and `--all`, alone or in a cluster; `-m`
/// takes the next word; after `push` every other word is a path; after
/// `save` every other word is the message.
fn stash_takes(args: &[String]) -> Option<(Option<crate::backup::Discard>, Option<Untracked>)> {
    let mut untracked = false;
    let mut ignored = false;
    let mut verb: Option<&str> = None;
    let mut words: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        i += 1;
        match a {
            "--" => {
                words.extend(args[i..].iter().cloned());
                break;
            }
            "--include-untracked" => untracked = true,
            "--all" => {
                untracked = true;
                ignored = true;
            }
            "-m" | "--message" | "--pathspec-from-file" => i += 1,
            _ if a.starts_with("--") => {}
            _ if a.starts_with('-') && a.len() > 1 => {
                untracked |= a[1..].contains('u') || a[1..].contains('a');
                ignored |= a[1..].contains('a');
                // `-um wip`: the message follows the cluster.
                if a.ends_with('m') {
                    i += 1;
                }
            }
            _ if verb.is_none() && words.is_empty() => verb = Some(a),
            _ => words.push(a.to_string()),
        }
    }
    let paths = match verb {
        None | Some("push") => words,
        Some("save") => Vec::new(),
        // A bare `git stash` with options and no verb put its first word
        // here; anything else is a verb that takes nothing from the tree.
        Some(_) => return None,
    };
    let scope = if paths.is_empty() {
        crate::backup::Discard::WholeTree
    } else {
        crate::backup::Discard::Paths(paths.clone())
    };
    let taken = untracked.then(|| Untracked {
        dirs: true,
        ignored_too: ignored,
        whole_tree: paths.is_empty(),
        paths,
        ..Untracked::default()
    });
    Some((Some(scope), taken))
}

/// What a clean would remove, asked of git as a dry run in `dir`. The
/// command is built here from what was read of the agent's, never passed
/// through (#41): `-n` first, the switches this reading knows, each
/// exclusion behind its own `-e`, and the paths behind `--`, where git takes
/// no option.
fn git_would_remove(dir: &std::path::Path, what: &Untracked) -> Vec<PathBuf> {
    let mut args: Vec<String> = ["-c", "core.quotePath=false", "clean", "-n"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    if what.dirs {
        args.push("-d".into());
    }
    if what.nested {
        args.push("-ff".into());
    }
    if what.ignored_only {
        args.push("-X".into());
    } else if what.ignored_too {
        args.push("-x".into());
    }
    for pattern in &what.except {
        args.push("-e".into());
        args.push(pattern.clone());
    }
    if !what.paths.is_empty() {
        args.push("--".into());
        args.extend(what.paths.iter().cloned());
    }
    let Ok(done) = std::process::Command::new("git")
        .current_dir(dir)
        .args(&args)
        .output()
    else {
        return Vec::new();
    };
    if !done.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&done.stdout)
        .lines()
        .filter_map(|l| l.strip_prefix("Would remove "))
        .map(|name| below(dir, &as_git_quotes(name)))
        .collect()
}

/// A name git prints between double quotes, with what it escaped put back:
/// one with a quote, a backslash or a control character in it. Any other
/// name is printed as it is.
fn as_git_quotes(name: &str) -> String {
    let Some(inner) = name.strip_prefix('"').and_then(|n| n.strip_suffix('"')) else {
        return name.to_string();
    };
    let mut out: Vec<u8> = Vec::with_capacity(inner.len());
    let mut bytes = inner.bytes().peekable();
    while let Some(b) = bytes.next() {
        if b != b'\\' {
            out.push(b);
            continue;
        }
        match bytes.next() {
            Some(d @ b'0'..=b'7') => {
                let mut code = u32::from(d - b'0');
                for _ in 0..2 {
                    match bytes.peek() {
                        Some(d @ b'0'..=b'7') => {
                            code = code * 8 + u32::from(d - b'0');
                            bytes.next();
                        }
                        _ => break,
                    }
                }
                out.push(code as u8);
            }
            Some(b'a') => out.push(7),
            Some(b'b') => out.push(8),
            Some(b't') => out.push(b'\t'),
            Some(b'n') => out.push(b'\n'),
            Some(b'v') => out.push(11),
            Some(b'f') => out.push(12),
            Some(b'r') => out.push(b'\r'),
            Some(other) => out.push(other),
            None => {}
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// One line of git's answer, run in `dir`: `None` when git is not there,
/// fails (not a repository) or says nothing.
fn git_line(dir: &std::path::Path, args: &[&str]) -> Option<String> {
    let done = std::process::Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .ok()?;
    let line = String::from_utf8_lossy(&done.stdout).trim().to_string();
    (done.status.success() && !line.is_empty()).then_some(line)
}

/// A path git names with `/`, below `base`: `../x` is beside it.
fn below(base: &std::path::Path, name: &str) -> PathBuf {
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

/// The last component of a path as written, trailing separators aside.
fn last_component(s: &str) -> &str {
    s.trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
}

/// `a/b`, whichever separator `a` ends in.
fn joined(a: &str, b: &str) -> String {
    format!("{}/{}", a.trim_end_matches(['/', '\\']), b)
}

/// Where `raw` is on disk, when the gate can say: not through a variable,
/// and not relative to a directory it could not follow.
fn on_disk(raw: &str, ctx: &EvalContext) -> Option<PathBuf> {
    let expanded = crate::protect::expand_moved(raw);
    let raw = expanded.as_deref().unwrap_or(raw);
    if has_unexpanded_var(raw) || (!ctx.cwd_known && !delete::is_dir_independent(raw)) {
        return None;
    }
    Some(delete::resolve_path_in(raw, &ctx.cwd))
}

/// The file whose very name holds a `$`, when there is one: to the readings,
/// whose words have their quotes off, `'$draft.txt'` is a variable, and what
/// is copied first is what the quotes meant.
fn named_with_a_dollar(raw: &str, ctx: &EvalContext) -> Option<PathBuf> {
    if !raw.contains('$') || (!ctx.cwd_known && !delete::is_dir_independent(raw)) {
        return None;
    }
    let named = delete::resolve_path_in(raw, &ctx.cwd);
    std::fs::symlink_metadata(&named).is_ok().then_some(named)
}

/// A file read out of a tree: already a path, with nothing left to resolve.
fn inside(path: PathBuf, role: TargetRole) -> ResolvedTarget {
    ResolvedTarget {
        role,
        as_written: path.display().to_string(),
        resolved: Some(path),
        end: None,
        shapes: Vec::new(),
        appends: false,
        shown_as: None,
    }
}

/// The files a tree puts at, or takes from, `place`, for the parts of
/// `place` a tree is read for: the project, and the agent configuration
/// under the user's home. `tree` is where the tree is on disk now: `place`
/// itself for a delete, the source for a copy or a move.
///
/// Only a tree that lands or lies INSIDE one of those. A delete of the
/// project or of something above it (`rm -rf ..`, `rm -rf ~`, `rm -rf /`)
/// takes the project with it and is judged as it always was, by the rules
/// that name it and by what can be copied first: the root rules explain
/// themselves better than the first protected file a walk happens to meet
/// (`removed_with`).
///
/// And not a checkout of its own that is not the project's: a worktree
/// under `.claude/worktrees`, a clone in `vendor/`, which hold a `.git` of
/// their own. Every checkout has a `.claude/settings.json` and, once the
/// policy is committed, a `.termaxa/policy.yaml`; they gate sessions that
/// run there, and `rm -rf .claude/worktrees/done` removes that checkout
/// whole. Only what lands ON the project, or on an agent's configuration,
/// is read (`cp -r ../other-checkout/. .`).
fn guarded_files(
    tree: &std::path::Path,
    place: &std::path::Path,
    ctx: &EvalContext,
    budget: &mut delete::WalkBudget,
) -> Vec<PathBuf> {
    let guarded = if tree == place {
        read_scope(ctx)
    } else {
        landing_scope(ctx)
    };
    let another_checkout =
        delete::is_checkout(tree) && !guarded.iter().any(|g| delete::is_inside(g, place));
    if another_checkout || !std::fs::symlink_metadata(tree).is_ok_and(|m| m.is_dir()) {
        return Vec::new();
    }
    if guarded.iter().any(|g| delete::is_inside(place, g)) {
        return delete::files_under(tree, budget)
            .into_iter()
            .map(|rel| place.join(rel))
            .collect();
    }
    // A tree that lands above them, or in the home directory: what lands
    // in one of them, or at the top of the home directory (0.28.0: `cp -r
    // x/. ~/` with a `.bashrc` in it). A tree taken whole is read for what
    // it holds of them where they lie (`taken_with`). And a file named as
    // the gate is, landed in the home directory or on PATH, where it can
    // stand in front of the gate (`lands_gate_name`). A tree removed or
    // taken whole lands nowhere (`tree == place`): it is read for the
    // gate's own files only (`delete::gate_files`), not for its name.
    let lands = tree != place;
    let lands_above = lands
        && (guarded.iter().any(|g| delete::is_inside(g, place))
            || delete::home_dir().is_some_and(|h| delete::is_inside(&h, place)));
    let gate_named = lands && may_land_gate_name(place);
    if !lands_above && !gate_named {
        return Vec::new();
    }
    delete::files_under(tree, budget)
        .into_iter()
        .map(|rel| place.join(rel))
        .filter(|p| {
            (lands_above
                && (guarded.iter().any(|g| delete::is_inside(p, g)) || delete::in_home_top(p)))
                || (gate_named && lands_gate_name(p))
        })
        .collect()
}

/// Whether a file landed at `path` is named as the gate is (`termaxa`,
/// `termaxa.exe`, `termaxa.cmd` and the other names the starter's floor
/// holds, `termaxa.` and any extension here, for the rules to judge) and
/// lies where it can be run in the gate's place: in the home directory or
/// in a directory on PATH. Until 0.28.0 a tree or an archive that landed
/// `~/.local/bin/termaxa` was read only where the gate's own files are,
/// and `tar -xf x.tar -C ~` was asked, and ran in observe mode, where `cp
/// x ~/.local/bin/termaxa` is refused on the floor.
fn lands_gate_name(path: &std::path::Path) -> bool {
    let named = path.file_name().is_some_and(|n| {
        let n = n.to_string_lossy().to_ascii_lowercase();
        n == "termaxa" || n.starts_with("termaxa.")
    });
    named && path.parent().is_some_and(may_land_gate_name)
}

/// Whether `dir` is in the home directory or in (or above) a directory on
/// PATH (`lands_gate_name`).
fn may_land_gate_name(dir: &std::path::Path) -> bool {
    if delete::home_dir().is_some_and(|h| delete::is_inside(dir, &h)) {
        return true;
    }
    std::env::var_os("PATH").is_some_and(|p| {
        std::env::split_paths(&p)
            .filter(|d| d.is_absolute())
            .any(|d| delete::is_inside(dir, &d) || delete::is_inside(&d, dir))
    })
}

/// What a write or a removal may name when its directory is known and its
/// name is not (`.claude/$F`, `~/.bash$F`, `.claude/${F}.json`,
/// `.claude/$(cat n)`): each file
/// the floor holds directly in that directory whose name the written one
/// could be, read with every part the gate cannot read as `*`. Through
/// 0.28.0 such a target was refused only where no rule allowed the command,
/// so `echo x > .claude/$F` was allowed by `echo *` and ran in observe mode
/// (SECURITY.md: a name held in a variable). A name wholly unknown in the
/// project's root, the home directory or `/` (`echo x > ~/$F`) is not read:
/// there it could be any file, and writing one is ordinary work. Nor is a
/// value that holds a `/`, which leaves the directory.
pub fn unknown_names(targets: &[ResolvedTarget], ctx: &EvalContext) -> Vec<ResolvedTarget> {
    let mut out: Vec<ResolvedTarget> = Vec::new();
    let home = delete::home_dir();
    let same = |a: &Path, b: &Path| delete::is_inside(a, b) && delete::is_inside(b, a);
    let unread = |w: &str| has_unexpanded_var(w) || w.contains("$(") || w.contains('`');
    for t in targets {
        if !matches!(t.role, TargetRole::Destination | TargetRole::Removed) {
            continue;
        }
        let Some((dir, name)) = t.as_written.rsplit_once(['/', '\\']) else {
            continue;
        };
        let dir = if dir.is_empty() { "/" } else { dir };
        if !unread(name) || unread(dir) || dir.contains(['*', '?', '[', '"', '\'']) {
            continue;
        }
        let Some(d) = target(dir, TargetRole::Destination, ctx).resolved else {
            continue;
        };
        let pattern = unknown_as_any(name);
        let open = same(&d, &ctx.root)
            || home.as_deref().is_some_and(|h| same(&d, h))
            || d.parent().is_none();
        if open && pattern.chars().all(|c| c == '*') {
            continue;
        }
        for p in floor_names_under(&d, &ctx.root) {
            let direct = p.parent().is_some_and(|parent| same(parent, &d));
            let named = p
                .file_name()
                .is_some_and(|n| crate::policy::wildcard_match(&pattern, &n.to_string_lossy()));
            if direct && named {
                let found = inside(p, t.role);
                if !out.contains(&found) {
                    out.push(found);
                }
            }
        }
    }
    out
}

/// A word with every part the gate cannot read (`$F`, `${F}`, `$1`,
/// `$(…)`, `` `…` ``, `%F%`) made `*`, and its quotes taken off: the names
/// it could be, as a pattern for `policy::wildcard_match`.
pub(crate) fn unknown_as_any(word: &str) -> String {
    let c: Vec<char> = word.chars().collect();
    let mut out = String::new();
    let close = |from: usize, open: char, shut: char| -> usize {
        let mut depth = 0usize;
        let mut k = from;
        while k < c.len() {
            if c[k] == open {
                depth += 1;
            } else if c[k] == shut {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return k + 1;
                }
            }
            k += 1;
        }
        c.len()
    };
    let mut i = 0;
    while i < c.len() {
        let next = c.get(i + 1).copied();
        let (skip_to, unknown) = match c[i] {
            '"' | '\'' => (i + 1, false),
            '$' if next == Some('{') => (close(i + 1, '{', '}'), true),
            '$' if next == Some('(') => (close(i + 1, '(', ')'), true),
            '$' if next.is_some_and(|x| x.is_ascii_alphabetic() || x == '_') => {
                let mut k = i + 1;
                while c
                    .get(k)
                    .is_some_and(|x| x.is_ascii_alphanumeric() || *x == '_')
                {
                    k += 1;
                }
                (k, true)
            }
            '$' if next.is_some_and(|x| x.is_ascii_digit() || "@*#?$!-".contains(x)) => {
                (i + 2, true)
            }
            '`' => (
                c[i + 1..]
                    .iter()
                    .position(|x| *x == '`')
                    .map_or(c.len(), |k| i + k + 2),
                true,
            ),
            '%' => match c[i + 1..].iter().position(|x| *x == '%') {
                Some(k) if k > 0 => (i + k + 2, true),
                _ => {
                    out.push('%');
                    (i + 1, false)
                }
            },
            ch => {
                out.push(ch);
                (i + 1, false)
            }
        };
        if unknown && !out.ends_with('*') {
            out.push('*');
        }
        i = skip_to;
    }
    out
}

/// What a tree the gate cannot read may land at `place` (`landed`): each
/// file the floor's path rules name where the project or the home directory
/// keeps it (`.claude/settings.json`, `.mcp.json`, `~/.ssh/x`, `~/.bashrc`),
/// and each of the gate's own files, that is at or below `place`. Anything
/// may be among what lands, so each such name is: `cp -r X/. .claude/`
/// lands a `settings.json` when X holds one, and `cp -r X/dist .` lands
/// none of them.
fn unknown_lands(place: &std::path::Path, ctx: &EvalContext) -> Vec<PathBuf> {
    floor_names_under(place, &ctx.root)
}

/// Each file the floor's path rules name where the project at `root` or the
/// home directory keeps it, and each of the gate's own files, that is at or
/// below `place`: what may be there when what is there was not read
/// (`unknown_lands`, `names::printed`).
pub fn floor_names_under(place: &std::path::Path, root: &std::path::Path) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = vec![root.to_path_buf()];
    let home = delete::home_dir();
    roots.extend(home.clone());
    let mut out: Vec<PathBuf> = Vec::new();
    let mut add = |p: PathBuf| {
        if delete::is_inside(&p, place) && !out.contains(&p) {
            out.push(p);
        }
    };
    for pattern in crate::policy::floor_path_patterns() {
        let (bases, rest): (Vec<PathBuf>, &str) = if let Some(rest) = pattern.strip_prefix("*/") {
            (roots.clone(), rest)
        } else if let Some(rest) = pattern.strip_prefix("~/") {
            (home.iter().cloned().collect(), rest)
        } else if let Some(rest) = pattern.strip_prefix('/') {
            (vec![PathBuf::from("/")], rest)
        } else {
            continue;
        };
        for base in bases {
            let p = rest
                .split('/')
                .filter(|c| !c.is_empty())
                .fold(base, |p, c| p.join(name_for(c)));
            if crate::policy::floor_pattern_names(pattern, &p.to_string_lossy()) {
                add(p);
            }
        }
    }
    for f in delete::gate_files().iter() {
        add(f.clone());
    }
    out
}

/// Each file the floor's path rules name where `base` keeps it, by the
/// rules that begin `*/` and, for the home directory, `~/` too: what
/// `floor_names_under` finds there, without reading the disk.
fn floor_names_at(base: &std::path::Path, is_home: bool) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for pattern in crate::policy::floor_path_patterns() {
        let rest = match pattern.strip_prefix("*/") {
            Some(rest) => rest,
            None => match pattern.strip_prefix("~/") {
                Some(rest) if is_home => rest,
                _ => continue,
            },
        };
        let p = rest
            .split('/')
            .filter(|c| !c.is_empty())
            .fold(base.to_path_buf(), |p, c| p.join(name_for(c)));
        if !out.contains(&p) && crate::policy::floor_pattern_names(pattern, &p.to_string_lossy()) {
            out.push(p);
        }
    }
    out
}

/// The name `name_for` gives a component that any name matches (`*`).
const ANY_NAME: &str = "x";

/// A name a pattern's component matches: its wildcards made the least
/// they can be (`settings*.json` is `settings.json`, `id_*` is `id_x`).
fn name_for(component: &str) -> String {
    let mut out = String::new();
    let mut chars = component.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '*' => {}
            '?' => out.push('x'),
            '[' => {
                let mut first: Option<char> = None;
                for d in chars.by_ref() {
                    if d == ']' {
                        break;
                    }
                    if first.is_none() && d != '!' && d != '^' {
                        first = Some(d);
                    }
                }
                out.extend(first);
            }
            _ => out.push(c),
        }
    }
    if out.is_empty() || out.ends_with('/') {
        out.push_str(ANY_NAME);
    }
    out
}

/// Is this tree one the reading does not enter: a directory a build
/// rebuilds, inside the project, or git's own?
fn not_read(tree: &std::path::Path, ctx: &EvalContext) -> bool {
    tree.file_name()
        .is_some_and(|n| n.eq_ignore_ascii_case(".git"))
        || delete::reproducible_within(tree, Some(&ctx.root)).is_some()
}

/// What a delete, or the source side of a move, takes with a directory. A
/// glob is what it matches: each file by its own name, each directory by
/// what it holds. A link is removed as a link, and what it points at stays.
fn removed_with(
    raw: &str,
    ctx: &EvalContext,
    budget: &mut delete::WalkBudget,
    out: &mut Vec<ResolvedTarget>,
) {
    let Some(path) = on_disk(&without_brackets(&unquoted(raw)), ctx) else {
        return;
    };
    let (roots, globbed) = match delete::expand_glob(&path) {
        Some(found) => (found, true),
        None => (vec![path], false),
    };
    for root in roots {
        let Ok(meta) = std::fs::symlink_metadata(&root) else {
            continue;
        };
        // The project itself, or something above it, goes with everything
        // in it: there is nothing left for its hook config to gate, and the
        // rules that name the delete judge it (`guarded_files`).
        if not_read(&root, ctx) || delete::is_inside(&ctx.root, &root) {
            continue;
        }
        if !meta.is_dir() {
            if globbed {
                out.push(inside(root, TargetRole::Removed));
            }
            continue;
        }
        for p in guarded_files(&root, &root, ctx, budget) {
            out.push(inside(p, TargetRole::Removed));
        }
    }
}

/// What a `cp` or a `mv` lands: `dest/<name>` for a file that goes INTO a
/// directory, and for a tree, its files where they will be.
///
/// The destination is a directory to copy into when the command says so
/// (`-t`, more than one source, a trailing separator, `.`), or when it is
/// one on disk. One the gate cannot look at (a variable, a directory it
/// could not follow) may be a directory and is read as one: a deny too many
/// is loud, and a write nobody judged is not (#44). `-T` makes the
/// destination the copy itself.
///
/// Which of a tree's files are read is the caller's: `tree_files` is given
/// the tree where it is now and the place its root lands, and answers with
/// the files it lands there. The path rules read only what lands where they
/// guard (`guarded_files`); what a copy writes over is read wherever it
/// lands (`segment_replacements`).
fn landed(
    cm: &CopyMove,
    ctx: &EvalContext,
    out: &mut Vec<ResolvedTarget>,
    tree_files: &mut dyn FnMut(&std::path::Path, &std::path::Path) -> Vec<PathBuf>,
) {
    let (args, source_role, dest, sources) = (
        &cm.args[..],
        cm.source_role,
        cm.dest.as_str(),
        &cm.sources[..],
    );
    let long = |name: &str| args.iter().any(|a| a == name);
    let short = |c: char| {
        args.iter().any(|a| {
            a.len() > 1 && a.starts_with('-') && !a.starts_with("--") && a[1..].contains(c)
        })
    };
    let explicit = args
        .iter()
        .any(|a| a == "-t" || a == "--target-directory" || a.starts_with("--target-directory="));
    let as_itself = long("--no-target-directory") || short('T');
    // A move takes a directory whole; a copy only when asked to.
    let whole_trees = source_role == TargetRole::Removed
        || long("--recursive")
        || long("--archive")
        || short('r')
        || short('R')
        || short('a');
    let named_a_directory = explicit
        || sources.len() > 1
        || dest.ends_with('/')
        || dest.ends_with('\\')
        || matches!(last_component(dest), "." | ".." | "~");
    let into = !as_itself
        && (named_a_directory
            || match on_disk(dest, ctx) {
                Some(p) => p.is_dir(),
                None => true,
            });

    for s in sources {
        let name = last_component(s);
        // `tree/.` is the tree's contents; `..` and nothing name no file.
        let contents = name == ".";
        if name.is_empty() || name == ".." {
            continue;
        }
        // The names that land: a glob's are what it matches on disk, and a
        // name held in a variable or a brace list is not known.
        let items: Vec<(String, Option<PathBuf>)> = if name.contains(['*', '?', '[']) {
            on_disk(&without_brackets(s), ctx)
                .and_then(|p| delete::expand_glob(&p))
                .unwrap_or_default()
                .into_iter()
                .filter_map(|p| Some((p.file_name()?.to_string_lossy().to_string(), Some(p))))
                .collect()
        } else if has_unexpanded_var(name) || name.contains('{') {
            Vec::new()
        } else {
            vec![(name.to_string(), on_disk(s, ctx))]
        };
        for (name, src) in items {
            // A tree that is not there when the line is judged, made by a
            // command before it on the line (`git worktree add ../w b &&
            // cp -r ../w/.claude .`) or on another machine (`rsync -a
            // host:tpl/ .`): what it lands is not known, and any file the
            // floor names where it lands may be among it (Dec 2026; asked,
            // and run in observe mode, where the same line with the tree
            // there was refused).
            let missing = src
                .as_ref()
                .is_none_or(|p| std::fs::symlink_metadata(p).is_err());
            if missing && (whole_trees || cm.rsync.is_some()) {
                let place = if (into || cm.rsync.is_some()) && !contents {
                    joined(dest, &name)
                } else {
                    dest.to_string()
                };
                if let Some(place) = on_disk(&place, ctx) {
                    for p in unknown_lands(&place, ctx) {
                        let t = inside(p, TargetRole::Destination);
                        if !out.contains(&t) {
                            out.push(t);
                        }
                    }
                }
            }
            match src.filter(|p| p.is_dir()) {
                Some(tree) => {
                    // `cp dir dest` without `-r` copies nothing.
                    if !whole_trees {
                        continue;
                    }
                    // Where the tree's root lands: inside the directory
                    // under its own name, unless it is the contents
                    // (`tree/.`) or the destination is the tree's new name.
                    // rsync puts a tree under its own name whether or not
                    // the destination is there (`rsync_of`).
                    let place = if (into || cm.rsync.is_some()) && !contents {
                        joined(dest, &name)
                    } else {
                        dest.to_string()
                    };
                    let Some(place) = on_disk(&place, ctx) else {
                        continue;
                    };
                    for p in tree_files(&tree, &place) {
                        out.push(inside(p, TargetRole::Destination));
                    }
                }
                None => {
                    if into && !contents {
                        let t = target(&joined(dest, &name), TargetRole::Destination, ctx);
                        if !out.contains(&t) {
                            out.push(t);
                        }
                    }
                }
            }
        }
    }
}

/// What a copy or a move writes over (#12): at one destination, the files
/// that are there now and that it lands a file on.
///
/// `cp -r backend/* /opt/proxypilot/backend/` dragged a development
/// virtualenv over the production one and corrupted the database beside it
/// (Tim Schipper's write-up, May 2026, filed as #12). The gate saw a
/// destination directory, which the overwrite preview passes over as where
/// files land rather than what is lost. What is lost is what the copy lands
/// on: each file of the sources, at its place under the destination, where a
/// file is now. A copy takes nothing away that it does not land on; an
/// `rsync --delete` takes away what the source does not have.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Replacement {
    /// Where the command lands its files: a directory, or the one file a
    /// copy or a move of one file writes over.
    pub destination: PathBuf,
    /// The destination is a directory the files land in.
    pub into_directory: bool,
    /// The files written over. A copy writes through a link to the file it
    /// points to (GNU coreutils 9.4, measured Nov 24, 2026), and that file is
    /// what is listed; a move, rsync and an unpacking replace the link.
    pub files: Vec<PathBuf>,
    /// The files removed: what the destination holds and the source does
    /// not, for `rsync --delete`.
    pub removed: Vec<PathBuf>,
    /// For a move onto a file, the file moved: with it in the copy too, a
    /// rollback undoes the move and not half of it (0.30.1).
    pub moved: Vec<PathBuf>,
    /// The reading stopped at its budget: more may be written over than
    /// listed, and what is not listed cannot be copied aside.
    pub capped: bool,
    /// A filter was not followed (rsync's `--include`, tar's `--exclude`):
    /// at most what is listed is written over and removed.
    pub approximate: bool,
    /// What lands is not known, and why ("the archive is gzip-compressed",
    /// "the source is on another machine"). `files` is then all that the
    /// destination holds, any of which may be written over.
    pub unknown: Option<String>,
}

/// Why a replacement is worth a word (#12): the delete preview's warning
/// signs, asked of what is written over. A copy into the project's own
/// build directory shows none, and nothing is said or copied for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplaceSign {
    /// The destination, or a file a link there leads to, is outside the
    /// project root.
    Outside,
    /// The files land in a user profile directory itself.
    UserProfile,
    /// A sensitive name (`delete::sensitive_name`) is the destination's own,
    /// or is on the way to a file written over or removed: `.env`,
    /// `.ssh/`, `.git/`.
    Sensitive(Vec<(String, &'static str)>),
    /// The reading stopped at its budget: what is written over is not all
    /// known, so it cannot all be copied aside.
    TooLarge,
}

impl Replacement {
    /// The warning signs, with the project root the command runs under
    /// (`None` outside any project, where nothing is outside it).
    ///
    /// Inside a directory a build rebuilds (`delete::reproducible_within`)
    /// what is written over is the build's to make again: a name there is a
    /// dependency's, and its size is no loss. Where what lands is not known
    /// (`unknown`), the names the destination holds say nothing of what is
    /// written over, and only where it lands is asked.
    pub fn signs(&self, root: Option<&Path>) -> Vec<ReplaceSign> {
        let mut signs = Vec::new();
        let outside = |p: &Path| root.is_some_and(|r| !delete::is_inside(p, r));
        // A file not under the destination came through a link; only those
        // are looked at again, so a large tree is not canonicalized file by
        // file.
        let through_links: Vec<&PathBuf> = self
            .files
            .iter()
            .filter(|f| !f.starts_with(&self.destination))
            .collect();
        if outside(&self.destination) || through_links.iter().any(|f| outside(f)) {
            signs.push(ReplaceSign::Outside);
        }
        let lands_in = if self.into_directory {
            Some(self.destination.as_path())
        } else {
            self.destination.parent()
        };
        if lands_in.is_some_and(delete::is_user_profile)
            || through_links
                .iter()
                .any(|f| f.parent().is_some_and(delete::is_user_profile))
        {
            signs.push(ReplaceSign::UserProfile);
        }
        if delete::reproducible_within(&self.destination, root).is_some() {
            return signs;
        }
        let mut names: Vec<String> = self
            .destination
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .into_iter()
            .collect();
        let named = if self.unknown.is_some() {
            &[][..]
        } else {
            &self.files[..]
        };
        for f in named.iter().chain(&self.removed) {
            match f.strip_prefix(&self.destination) {
                Ok(rel) => names.extend(
                    rel.components()
                        .map(|c| c.as_os_str().to_string_lossy().to_string()),
                ),
                Err(_) => names.extend(f.file_name().map(|n| n.to_string_lossy().to_string())),
            }
        }
        let mut sensitive: Vec<(String, &'static str)> = Vec::new();
        for n in names {
            if let Some(what) = delete::sensitive_name(&n) {
                if !sensitive.iter().any(|(s, _)| *s == n) {
                    sensitive.push((n, what));
                }
            }
        }
        if !sensitive.is_empty() {
            signs.push(ReplaceSign::Sensitive(sensitive));
        }
        if self.capped {
            signs.push(ReplaceSign::TooLarge);
        }
        signs
    }
}

/// What the copies, moves and unpackings in a command write over (#12), at
/// every destination, wherever it is. A destination that does not exist
/// yet is being created, and nothing is written over there.
pub fn replacements(command: &str, ctx: &EvalContext) -> Vec<Replacement> {
    ctx.split(command)
        .iter()
        .filter(|s| !s.body_line && !s.elsewhere)
        .flat_map(|seg| segment_replacements(seg, &ctx.for_operands(seg)))
        .collect()
}

/// `replacements` for one segment, `ctx` already where its operands
/// resolve. The copies and moves are `copy_move_of`'s: `cp`, `mv`, cmd's
/// `copy` and `move`, `Copy-Item`, `Move-Item`, `git mv` and rsync; the
/// unpackings `extract_of`'s: `tar -x`, `unzip` and `Expand-Archive`.
pub fn segment_replacements(seg: &crate::shell::Segment, ctx: &EvalContext) -> Vec<Replacement> {
    let tokens = brace_expanded(delete::tokenize_words(seg.command()));
    let Some((head, at)) = delete::resolve_head(&tokens) else {
        return Vec::new();
    };
    if let Some(ex) = extract_of(&head, &tokens[at..]) {
        return unpacked_over(&ex, ctx);
    }
    let Some(cm) = copy_move_of(&head, &tokens[at..]) else {
        return Vec::new();
    };
    let place = |raw: &str| on_disk(raw, ctx).or_else(|| named_with_a_dollar(raw, ctx));
    let Some(destination) = place(&cm.dest) else {
        return Vec::new();
    };
    // A link that leads nowhere is there to be replaced, and not to be
    // written through.
    let meta = std::fs::metadata(&destination).or_else(|e| {
        if cm.replaces_links {
            std::fs::symlink_metadata(&destination)
        } else {
            Err(e)
        }
    });
    let Ok(meta) = meta else {
        return Vec::new();
    };
    let rsync = cm.rsync.clone().unwrap_or_default();
    let moves = cm.source_role == TargetRole::Removed;
    let on_the_link = destination.is_symlink() && takes_a_links_place(&tokens);
    if !meta.is_dir() || on_the_link {
        // A file, written over by the one source named, unless that source
        // is a directory, which cannot be: the command fails. A link to a
        // directory is one to a copy, and a link to a move.
        let is_dir = |s: PathBuf| s.is_dir() && !(moves && s.is_symlink());
        let one_source = cm.sources.len() == 1 && !place(&cm.sources[0]).is_some_and(is_dir);
        return match written_over(&destination, cm.replaces_links) {
            Some(file) if one_source && !rsync.keeps_existing => vec![Replacement {
                destination,
                files: vec![file],
                moved: place(&cm.sources[0])
                    .filter(|_| moves)
                    .into_iter()
                    .collect(),
                ..Default::default()
            }],
            _ => Vec::new(),
        };
    }
    if rsync.remote_source {
        return from_elsewhere(&cm, &destination);
    }
    // Two budgets for the whole segment: the trees' own files first, and
    // where a tree is past it, the places they land (`lands_on`).
    let mut trees = delete::WalkBudget::new();
    let mut places = delete::WalkBudget::new();
    let mut capped = false;
    let mut landings = Vec::new();
    let mut pairs: Vec<(PathBuf, PathBuf)> = Vec::new();
    landed(&cm, ctx, &mut landings, &mut |tree, place| {
        pairs.push((tree.to_path_buf(), place.to_path_buf()));
        lands_on(
            tree,
            place,
            moves,
            &cm,
            &mut trees,
            &mut places,
            &mut capped,
        )
    });
    let lands: Vec<PathBuf> = landings.into_iter().filter_map(|t| t.resolved).collect();
    let mut files: Vec<PathBuf> = Vec::new();
    if !rsync.keeps_existing {
        for p in &lands {
            if let Some(file) = written_over(p, cm.replaces_links) {
                if !files.contains(&file) {
                    files.push(file);
                }
            }
        }
    }
    let removed = if rsync.deletes {
        extraneous(&pairs, &lands, &rsync, &mut places, &mut capped, true)
    } else {
        Vec::new()
    };
    if files.is_empty() && removed.is_empty() && !capped {
        return Vec::new();
    }
    vec![Replacement {
        destination,
        into_directory: true,
        files,
        removed,
        capped,
        approximate: rsync.approximate,
        ..Default::default()
    }]
}

/// An rsync from another machine (#12): what it lands is not known here,
/// so all that each place holds may be written over, and with `--delete`
/// removed.
fn from_elsewhere(cm: &CopyMove, destination: &Path) -> Vec<Replacement> {
    let mut budget = delete::WalkBudget::new();
    let mut files: Vec<PathBuf> = Vec::new();
    for s in &cm.sources {
        let name = last_component(s);
        let place = if name == "." {
            destination.to_path_buf()
        } else {
            destination.join(name.rsplit(':').next().unwrap_or(name))
        };
        for rel in delete::every_file_under(&place, &mut budget) {
            let p = place.join(rel);
            if !files.contains(&p) {
                files.push(p);
            }
        }
    }
    if files.is_empty() && !budget.capped {
        return Vec::new();
    }
    vec![Replacement {
        destination: destination.to_path_buf(),
        into_directory: true,
        files,
        capped: budget.capped,
        unknown: Some("the source is on another machine".into()),
        ..Default::default()
    }]
}

/// What `rsync --delete` removes (#12): in each place a tree lands, what the
/// place holds that no tree landing there has, rel by rel. A file an
/// `--exclude` matches is kept, unless `--delete-excluded`; what lies in a
/// place of its own below (a source named without a trailing separator,
/// landing under its own name) is that place's to judge, and a file the
/// command copies there itself (`lands`) is not extra. Measured on rsync
/// 3.2.7 (Nov 24, 2026): `--delete src/ dest/` removed `dest`'s extra file,
/// its extra directory and an extra file in a directory both have;
/// `--delete src dest/` removed only inside `dest/src`.
///
/// `every` walks every directory, for what is lost wherever it is; the path
/// rules' reading (`command_contents`) walks as `delete::files_under` does.
fn extraneous(
    pairs: &[(PathBuf, PathBuf)],
    lands: &[PathBuf],
    rsync: &Rsync,
    budget: &mut delete::WalkBudget,
    capped: &mut bool,
    every: bool,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let places: Vec<&PathBuf> = {
        let mut p: Vec<&PathBuf> = pairs.iter().map(|(_, place)| place).collect();
        p.dedup();
        p
    };
    for place in &places {
        let trees: Vec<&PathBuf> = pairs
            .iter()
            .filter(|(_, pl)| pl == *place)
            .map(|(t, _)| t)
            .collect();
        let below: Vec<&PathBuf> = places
            .iter()
            .copied()
            .filter(|other| *other != *place && other.starts_with(place))
            .collect();
        let rels = if every {
            delete::every_file_under(place, budget)
        } else {
            delete::files_under(place, budget)
        };
        for rel in rels {
            let at = place.join(&rel);
            let kept = !rsync.delete_excluded && rsync_excluded(&rel, &rsync.excludes);
            let has = trees
                .iter()
                .any(|t| std::fs::symlink_metadata(t.join(&rel)).is_ok());
            let copied_there = lands.contains(&at);
            if !kept && !has && !copied_there && !below.iter().any(|b| at.starts_with(b)) {
                out.push(at);
            }
        }
    }
    if budget.capped {
        *capped = true;
    }
    out
}

/// The file a copy, a move or an unpacking writes over when it lands at
/// `at`, if any. A copy writes through a link to the file it points to (GNU
/// coreutils 9.4: `cp src/a.txt dst/` and `cp -r src/. dst/` both rewrote
/// the file behind `dst/a.txt` and left the link, Nov 24, 2026), and
/// refuses a link that leads nowhere ("not writing through dangling
/// symlink"). A move replaces the link and leaves what it pointed to, and
/// so do rsync 3.2.7, GNU tar 1.35 and UnZip 6.00 (`replaces_links`). All
/// measured the same day; `ln -f` and `install`, which do too, on Dec 23. A
/// directory where a file lands stops the command there.
fn written_over(at: &Path, replaces_links: bool) -> Option<PathBuf> {
    let meta = std::fs::symlink_metadata(at).ok()?;
    if meta.file_type().is_symlink() {
        if replaces_links {
            return Some(at.to_path_buf());
        }
        return std::fs::canonicalize(at).ok().filter(|real| real.is_file());
    }
    meta.is_file().then(|| at.to_path_buf())
}

/// Where a tree lands on `place`, the paths its files land at, read from
/// whichever side can be read whole: the tree's files first, each where it
/// lands; if the tree is past its budget, the files at `place`, each kept
/// when the tree has a file of that name. When both are past theirs,
/// `capped` says so and what the tree's walk read is what is known. A file
/// rsync is told to leave out is not one it lands (`CopyMove::copies`).
///
/// Nothing is read where nothing can be written over: a place that is not a
/// directory, or holds nothing. A move of a directory onto one that holds
/// anything is refused ("Directory not empty") and lands nothing. A tree
/// that is a link is copied and moved as a link, and is not walked.
fn lands_on(
    tree: &Path,
    place: &Path,
    moves: bool,
    cm: &CopyMove,
    trees: &mut delete::WalkBudget,
    places: &mut delete::WalkBudget,
    capped: &mut bool,
) -> Vec<PathBuf> {
    let holds_something = std::fs::read_dir(place).is_ok_and(|mut d| d.next().is_some());
    let a_link = !std::fs::symlink_metadata(tree).is_ok_and(|m| m.is_dir());
    if !holds_something || moves || a_link {
        return Vec::new();
    }
    let read = delete::every_file_under(tree, trees);
    let landing = |rels: Vec<String>| -> Vec<PathBuf> {
        rels.into_iter()
            .filter(|rel| cm.copies(rel))
            .map(|rel| place.join(rel))
            .collect()
    };
    if !trees.capped {
        return landing(read);
    }
    let there = delete::every_file_under(place, places);
    if !places.capped {
        return landing(
            there
                .into_iter()
                .filter(|rel| std::fs::symlink_metadata(tree.join(rel)).is_ok_and(|m| !m.is_dir()))
                .collect(),
        );
    }
    *capped = true;
    landing(read)
}

/// An unpacking (#12): what `tar -x`, `unzip` or `Expand-Archive` writes,
/// read off its options. The names come from the archive itself
/// (`archive::list`), never from unpacking it.
#[derive(Debug, Clone, Default)]
struct Extract {
    /// `tar`, `unzip` or `Expand-Archive`.
    tool: &'static str,
    /// The archive as written; `-` for standard input.
    archive: String,
    /// Where it unpacks, as written; the directory the command runs in when
    /// `None`.
    dest: Option<String>,
    /// tar's `--strip-components`.
    strip: usize,
    /// unzip's `-j`: every file lands under its own name alone.
    junk_paths: bool,
    /// tar's `-P`: a leading `/` and a `..` are kept.
    absolute: bool,
    /// A file already there is left as it is: tar's `-k` and
    /// `--skip-old-files`, unzip without `-o` or with `-n`, `Expand-Archive`
    /// without `-Force`.
    keeps_existing: bool,
    /// The members named on the line, the only ones unpacked; patterns for
    /// unzip, and for tar with `--wildcards`.
    members: Vec<String>,
    member_patterns: bool,
    /// unzip's `-x` patterns.
    excludes: Vec<String>,
    /// An option this does not follow (tar's `--exclude`, `--transform`,
    /// `-T`, `--one-top-level`): at most what is listed lands.
    approximate: bool,
    /// GNU tar's `--one-top-level=DIR`: each member lands under `DIR`
    /// unless its name starts with it (0.29.0).
    one_top: Option<String>,
    /// A rename the gate does not follow: GNU tar's `--transform` and
    /// `--xform`, bsdtar's `-s`, and `--one-top-level` with no directory,
    /// which GNU tar makes of the archive's name. What lands is not known
    /// (0.29.0; until then each member was judged under its own name).
    renamed: bool,
}

/// The unpackings: `tar` with `-x` (GNU tar and bsdtar, the `tar.exe` of
/// Windows 10 and later, which also unpacks a zip), `unzip` (Info-ZIP) and
/// PowerShell's `Expand-Archive`. `tokens` starts at the head; `None` for
/// anything that writes no files: a listing, a test, an archive written to
/// standard output, or another tar mode.
fn extract_of(head: &str, tokens: &[String]) -> Option<Extract> {
    let rest: Vec<String> = tokens[1..].iter().map(|t| unquoted(t)).collect();
    match head {
        "tar" | "bsdtar" | "gtar" => tar_extract(&rest),
        "unzip" => unzip_extract(&rest),
        "expand-archive" => expand_archive(&rest),
        _ => None,
    }
}

/// GNU tar's and bsdtar's options for an extraction. The mode is `-x`,
/// `--extract` or `--get`, or an `x` in the old-style first word (`tar
/// xzf a.tgz`), whose letters take their values from the words that follow
/// in order. `-C` is where it unpacks (the archive itself is opened where
/// the command runs, as `tar -xzf a.tgz -C /opt/app` and `tar -C /opt/app
/// -xzf a.tgz` both do); without `-f` tar reads standard input.
fn tar_extract(rest: &[String]) -> Option<Extract> {
    const VALUED: &[char] = &[
        'f', 'C', 'T', 'X', 'b', 'H', 'V', 'N', 'g', 'L', 'F', 'K', 'I',
    ];
    const VALUED_LONG: &[&str] = &[
        "file",
        "directory",
        "files-from",
        "exclude-from",
        "blocking-factor",
        "format",
        "label",
        "newer",
        "after-date",
        "listed-incremental",
        "tape-length",
        "info-script",
        "new-volume-script",
        "starting-file",
        "strip-components",
        "strip",
        "exclude",
        "transform",
        "xform",
        "owner",
        "group",
        "mode",
        "mtime",
        "use-compress-program",
        "rsh-command",
        "rmt-command",
        "suffix",
        "newer-mtime",
        "checkpoint-action",
        "index-file",
        "volno-file",
        "quoting-style",
        "record-size",
        "hole-detection",
        "level",
        "sort",
        "xattrs-include",
        "xattrs-exclude",
        "to-command",
        "exclude-tag",
        "exclude-tag-under",
        "exclude-tag-all",
    ];
    #[derive(Default)]
    struct Mode {
        extracting: bool,
        other: bool,
        to_stdout: bool,
        dests: usize,
    }
    fn letter(c: char, value: Option<String>, ex: &mut Extract, m: &mut Mode) {
        match c {
            'x' => m.extracting = true,
            'c' | 't' | 'r' | 'u' | 'A' | 'd' => m.other = true,
            'O' => m.to_stdout = true,
            'k' => ex.keeps_existing = true,
            'P' => ex.absolute = true,
            'f' => ex.archive = value.unwrap_or_else(|| "-".into()),
            'C' => {
                m.dests += 1;
                ex.dest = value;
            }
            'T' | 'X' => ex.approximate = true,
            // bsdtar's `-s` renames by a pattern; GNU tar's keeps the order.
            's' => ex.renamed = true,
            _ => {}
        }
    }
    let mut ex = Extract {
        tool: "tar",
        archive: "-".into(),
        ..Default::default()
    };
    let mut m = Mode::default();
    let mut words: Vec<String> = Vec::new();
    let mut i = 0;
    let mut first = true;
    while i < rest.len() {
        let a = rest[i].clone();
        i += 1;
        if first && !a.starts_with('-') && !a.is_empty() {
            // The old style: `tar xzf a.tgz`.
            first = false;
            for c in a.chars() {
                let value = if VALUED.contains(&c) {
                    i += 1;
                    rest.get(i - 1).cloned()
                } else {
                    None
                };
                letter(c, value, &mut ex, &mut m);
            }
            continue;
        }
        first = false;
        if let Some(long) = a.strip_prefix("--") {
            let (name, inline) = match long.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (long, None),
            };
            let value = if inline.is_none() && VALUED_LONG.contains(&name) {
                i += 1;
                rest.get(i - 1).cloned()
            } else {
                inline
            };
            match name {
                "extract" | "get" => m.extracting = true,
                "create" | "list" | "append" | "update" | "catenate" | "concatenate" | "diff"
                | "compare" | "delete" | "test-label" => m.other = true,
                "to-stdout" | "to-command" => m.to_stdout = true,
                "keep-old-files" | "skip-old-files" => ex.keeps_existing = true,
                "absolute-names" => ex.absolute = true,
                "file" => ex.archive = value.unwrap_or_else(|| "-".into()),
                "directory" => {
                    m.dests += 1;
                    ex.dest = value;
                }
                "strip-components" | "strip" => {
                    ex.strip = value.and_then(|v| v.parse().ok()).unwrap_or(0)
                }
                "wildcards" => ex.member_patterns = true,
                "exclude" | "exclude-from" | "files-from" | "keep-newer-files" => {
                    ex.approximate = true
                }
                "transform" | "xform" => {
                    ex.approximate = true;
                    ex.renamed = true;
                }
                "one-top-level" => match value.filter(|v| !v.is_empty()) {
                    Some(top) => ex.one_top = Some(top),
                    None => ex.renamed = true,
                },
                _ => {}
            }
            continue;
        }
        if let Some(cluster) = a.strip_prefix('-').filter(|c| !c.is_empty()) {
            let cluster: Vec<char> = cluster.chars().collect();
            for (k, c) in cluster.iter().enumerate() {
                if VALUED.contains(c) {
                    let attached: String = cluster[k + 1..].iter().collect();
                    let value = if attached.is_empty() {
                        i += 1;
                        rest.get(i - 1).cloned()
                    } else {
                        Some(attached)
                    };
                    letter(*c, value, &mut ex, &mut m);
                    break;
                }
                letter(*c, None, &mut ex, &mut m);
            }
            continue;
        }
        words.push(a);
    }
    if !m.extracting || m.other || m.to_stdout {
        return None;
    }
    ex.approximate |= m.dests > 1;
    ex.members = words;
    Some(ex)
}

/// Info-ZIP's `unzip` for an extraction: the first word that is not an
/// option is the archive (`a` meaning `a`, else `a.zip`), the next ones the
/// members, patterns all; `-x` begins the patterns left out, `-d` names
/// where it unpacks. Measured on UnZip 6.00 (Nov 24, 2026): without `-o` a
/// file already there is asked about, and with no one to answer (stdin not a
/// terminal, as an agent's never is) it is left as it was; `-n` never
/// replaces; `-j` lands every file under its own name; a `..` in a name is
/// dropped and a leading `/` stripped. `-l`, `-v`, `-t`, `-z`, `-Z`, `-p` and
/// `-c` write no files.
fn unzip_extract(rest: &[String]) -> Option<Extract> {
    let mut ex = Extract {
        tool: "unzip",
        member_patterns: true,
        ..Default::default()
    };
    let (mut overwrite, mut never) = (false, false);
    let mut archive: Option<String> = None;
    let mut excluding = false;
    let mut i = 0;
    while i < rest.len() {
        let a = rest[i].clone();
        i += 1;
        if let Some(cluster) = a.strip_prefix('-').filter(|c| !c.is_empty()) {
            excluding = false;
            let cluster: Vec<char> = cluster.chars().collect();
            for (k, c) in cluster.iter().enumerate() {
                match c {
                    'l' | 'v' | 't' | 'z' | 'Z' | 'p' | 'c' => return None,
                    'o' => overwrite = true,
                    'n' => never = true,
                    'j' => ex.junk_paths = true,
                    'x' => excluding = true,
                    'd' | 'P' | 'I' | 'O' => {
                        let attached: String = cluster[k + 1..].iter().collect();
                        let value = if attached.is_empty() {
                            i += 1;
                            rest.get(i - 1).cloned()
                        } else {
                            Some(attached)
                        };
                        if *c == 'd' {
                            ex.dest = value;
                        }
                        break;
                    }
                    _ => {}
                }
            }
            continue;
        }
        if excluding {
            ex.excludes.push(a);
        } else if archive.is_none() {
            archive = Some(a);
        } else {
            ex.members.push(a);
        }
    }
    ex.archive = archive?;
    ex.keeps_existing = never || !overwrite;
    Some(ex)
}

/// PowerShell's `Expand-Archive [-Path] <zip> [[-DestinationPath] <dir>]
/// [-Force]`, `-LiteralPath` for `-Path`, a parameter by any prefix that is
/// its own. "By default, Expand-Archive doesn't overwrite", and without a
/// destination it unpacks into a folder named after the zip, in the current
/// location (Microsoft's documentation of the cmdlet). `-WhatIf` writes
/// nothing.
fn expand_archive(rest: &[String]) -> Option<Extract> {
    let mut ex = Extract {
        tool: "Expand-Archive",
        ..Default::default()
    };
    let (mut path, mut dest, mut force) = (None, None, false);
    let mut positional: Vec<String> = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        let a = rest[i].clone();
        i += 1;
        let Some(param) = a.strip_prefix('-').filter(|p| !p.is_empty()) else {
            positional.push(a);
            continue;
        };
        let (name, inline) = match param.split_once(':') {
            Some((n, v)) => (n.to_ascii_lowercase(), Some(v.to_string())),
            None => (param.to_ascii_lowercase(), None),
        };
        let is = |full: &str, least: usize| name.len() >= least && full.starts_with(&name);
        let mut value = || {
            inline.clone().or_else(|| {
                i += 1;
                rest.get(i - 1).cloned()
            })
        };
        if is("path", 3) || is("literalpath", 1) || name == "lp" {
            path = value();
        } else if is("destinationpath", 2) && !is("debug", 3) {
            dest = value();
        } else if is("force", 1) {
            force = true;
        } else if is("whatif", 2) {
            return None;
        }
    }
    let mut positional = positional.into_iter();
    ex.archive = path.or_else(|| positional.next())?;
    ex.dest = dest.or_else(|| positional.next()).or_else(|| {
        let stem = Path::new(&ex.archive).file_stem()?;
        Some(stem.to_string_lossy().to_string())
    });
    ex.keeps_existing = !force;
    Some(ex)
}

/// Whether a member stored as `name` is one the line unpacks: every member
/// unless members are named, then those (a named directory takes what it
/// holds), less unzip's `-x` patterns. A pattern is matched as unzip
/// matches one, `*` reaching across `/`.
fn member_wanted(ex: &Extract, name: &str) -> bool {
    let name = name.trim_start_matches("./");
    let matches = |pattern: &str| {
        let pattern = pattern.trim_start_matches("./").trim_end_matches('/');
        if ex.member_patterns {
            crate::words::component_matches(pattern, name)
        } else {
            name == pattern || name.starts_with(&format!("{pattern}/"))
        }
    };
    (ex.members.is_empty() || ex.members.iter().any(|m| matches(m)))
        && !ex
            .excludes
            .iter()
            .any(|x| crate::words::component_matches(x, name))
}

/// Where each member stored as one of `names` lands below `destination`.
/// tar strips a leading `/` and refuses a member with a `..` in its name
/// unless `-P`, and measured on GNU tar 1.35 does both; unzip strips the
/// one and drops the other (UnZip 6.00); `Expand-Archive` refuses an entry
/// that would land outside its destination. Then `--strip-components`, then
/// unzip's `-j`.
fn member_landings(ex: &Extract, destination: &Path, names: &[String]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for name in names {
        if !member_wanted(ex, name) {
            continue;
        }
        let absolute = name.starts_with('/');
        let mut parts: Vec<&str> = name
            .split('/')
            .filter(|p| !p.is_empty() && *p != ".")
            .collect();
        let climbs = parts.contains(&"..");
        if climbs && !(ex.tool == "tar" && ex.absolute) {
            if ex.tool != "unzip" {
                continue;
            }
            parts.retain(|p| *p != "..");
        }
        if ex.strip > 0 {
            if parts.len() <= ex.strip {
                continue;
            }
            parts.drain(..ex.strip);
        }
        if ex.junk_paths {
            parts = parts.last().copied().into_iter().collect();
        }
        if parts.is_empty() {
            continue;
        }
        let mut rel = parts.join("/");
        if let Some(top) = &ex.one_top {
            if !(rel == *top || rel.starts_with(&format!("{top}/"))) {
                rel = format!("{top}/{rel}");
            }
        }
        let land = if absolute && ex.absolute && ex.strip == 0 && !ex.junk_paths {
            delete::resolve_path_in(&format!("/{rel}"), destination)
        } else if climbs {
            delete::resolve_path_in(&rel, destination)
        } else {
            destination.join(&rel)
        };
        out.push(land);
    }
    out
}

/// Whether a segment prints what it fetches over the network, for the
/// command it pipes into: `curl` and `wget` (`-O -`, and `curl` with no
/// file named), `http`, `xh`, `fetch`, `gh api` and `gh release download
/// -O -`, `aws s3 cp … -`, `gsutil cat`, `rclone cat`.
pub fn fetches_from_network(seg: &crate::shell::Segment) -> bool {
    let tokens = delete::tokenize_words(seg.command());
    let Some((head, at)) = delete::resolve_head(&tokens) else {
        return false;
    };
    let args: Vec<&str> = tokens[at + 1..].iter().map(String::as_str).collect();
    let has = |w: &str| args.contains(&w);
    match head.as_str() {
        "curl" | "http" | "https" | "xh" | "xhs" | "fetch" | "wget" | "aria2c" => true,
        "gh" => matches!(args.first(), Some(&"api")) || (has("release") && has("download")),
        "aws" => has("s3") && has("cp") && has("-"),
        "gsutil" | "rclone" => has("cat"),
        _ => false,
    }
}

/// The archive an unpacking reads, on disk, and what it holds. unzip finds
/// `a` as `a`, else as `a.zip`.
/// Why an archive is not read when its name is held in a variable the gate
/// cannot read.
const BY_VARIABLE: &str = "named through a variable";

fn unpacked_names(ex: &Extract, ctx: &EvalContext) -> crate::archive::Listing {
    use crate::archive::Listing;
    if ex.archive == "-" {
        return Listing::Unread("read from standard input");
    }
    let Some(archive) = on_disk(&ex.archive, ctx) else {
        return Listing::Unread(BY_VARIABLE);
    };
    let archive = if ex.tool == "unzip" && !archive.exists() {
        on_disk(&format!("{}.zip", ex.archive), ctx).unwrap_or(archive)
    } else {
        archive
    };
    crate::archive::list(&archive, ex.tool != "tar")
}

/// What an unpacking writes over (#12): each member that lands where a file
/// is now. An archive this does not read leaves what lands unknown, and all
/// that the destination holds may be written over (`Replacement::unknown`).
fn unpacked_over(ex: &Extract, ctx: &EvalContext) -> Vec<Replacement> {
    use crate::archive::Listing;
    let dest = ex.dest.clone().unwrap_or_else(|| ".".into());
    let Some(destination) = on_disk(&dest, ctx) else {
        return Vec::new();
    };
    if ex.keeps_existing || !destination.is_dir() {
        return Vec::new();
    }
    let replaces_links = ex.tool != "Expand-Archive";
    match unpacked_names(ex, ctx) {
        Listing::Names {
            names,
            dirs,
            capped,
        } => {
            let mut files: Vec<PathBuf> = Vec::new();
            let dir_names: Vec<String> = dirs.into_iter().map(|d| d.name).collect();
            let lands = member_landings(ex, &destination, &names)
                .into_iter()
                .chain(member_landings(ex, &destination, &dir_names));
            for land in lands {
                if let Some(file) = written_over(&land, replaces_links) {
                    if !files.contains(&file) {
                        files.push(file);
                    }
                }
            }
            if files.is_empty() && !capped {
                return Vec::new();
            }
            vec![Replacement {
                destination,
                into_directory: true,
                files,
                capped,
                approximate: ex.approximate,
                ..Default::default()
            }]
        }
        Listing::Unread(why) => {
            let mut budget = delete::WalkBudget::new();
            let files: Vec<PathBuf> = delete::every_file_under(&destination, &mut budget)
                .into_iter()
                .map(|rel| destination.join(rel))
                .collect();
            if files.is_empty() && !budget.capped {
                return Vec::new();
            }
            vec![Replacement {
                destination,
                into_directory: true,
                files,
                capped: budget.capped,
                unknown: Some(format!("the archive is {why}")),
                ..Default::default()
            }]
        }
    }
}

/// The files an unpacking lands, for the path rules (`command_contents`):
/// every member of an archive this reads, there yet or not, where it lands
/// in the project or an agent's configuration under the home directory.
fn unpacked_for_rules(ex: &Extract, ctx: &EvalContext, out: &mut Vec<ResolvedTarget>) {
    let dest = ex.dest.clone().unwrap_or_else(|| ".".into());
    let Some(destination) = on_disk(&dest, ctx) else {
        return;
    };
    // What may land where the floor holds files: each of them.
    let anything = |place: &Path, out: &mut Vec<ResolvedTarget>| {
        for p in unknown_lands(place, ctx) {
            if !out.iter().any(|t| t.resolved.as_ref() == Some(&p)) {
                out.push(inside(p, TargetRole::Destination));
            }
        }
    };
    // A rename the gate does not follow may land a member under any name
    // (0.29.0; until then `tar -xf a.tar --transform 's,^,.claude/,'` was
    // judged by the names the archive holds).
    if ex.renamed {
        anything(&destination, out);
    }
    let (names, dirs) = match unpacked_names(ex, ctx) {
        crate::archive::Listing::Names {
            names,
            dirs,
            capped,
        } => {
            // What the reading did not reach may be anything, as what a
            // download pipes in may (0.29.0; until then a member past the
            // budget was unpacked unjudged).
            if capped {
                anything(&destination, out);
            }
            (names, dirs)
        }
        // An archive a download pipes in holds whatever the server sends,
        // as a copy from another machine does (0.29.0; until then `curl -L
        // … | tar -xz` was asked in enforce mode and ran in observe mode,
        // whatever it unpacked over).
        crate::archive::Listing::Unread(_) if ex.archive == "-" && ctx.downloaded => {
            anything(&destination, out);
            return;
        }
        // An archive not there when the line is judged, written earlier on
        // it by a download, a copy or `scp`, or named by a variable the gate
        // cannot read, holds what it is given, as a tree a copy takes from
        // where nothing is yet may (0.29.0; until then `curl -o x.tgz URL
        // && tar -xzf x.tgz` was judged as if it unpacked nothing).
        crate::archive::Listing::Unread(why)
            if why == crate::archive::NOT_THERE || why == BY_VARIABLE =>
        {
            anything(&destination, out);
            return;
        }
        _ => return,
    };
    // A directory's own entry puts a directory where no directory stands,
    // in place of a file too, and gives one that stands its permissions:
    // closed to its owner, the files the floor holds in it are taken with
    // it (0.29.0).
    let mut lands = member_landings(ex, &destination, &names);
    for d in &dirs {
        let mut at = member_landings(ex, &destination, std::slice::from_ref(&d.name));
        if at.is_empty() && d.name.split('/').all(|p| p.is_empty() || p == ".") {
            // The entry for the directory it unpacks into.
            at.push(match &ex.one_top {
                Some(top) => destination.join(top),
                None => destination.clone(),
            });
        }
        for land in at {
            if !land.is_dir() {
                lands.push(land);
            } else if d.closes {
                anything(&land, out);
            }
        }
    }
    let guarded = landing_scope(ctx);
    let inside_one = guarded.iter().any(|g| delete::is_inside(&destination, g));
    let above_one = guarded.iter().any(|g| delete::is_inside(g, &destination))
        || delete::home_dir().is_some_and(|h| delete::is_inside(&h, &destination));
    if !inside_one && !above_one && !may_land_gate_name(&destination) {
        return;
    }
    for land in lands {
        if inside_one
            || ((above_one
                && (guarded.iter().any(|g| delete::is_inside(&land, g))
                    || delete::in_home_top(&land)))
                || lands_gate_name(&land))
        {
            out.push(inside(land, TargetRole::Destination));
        }
    }
}

/// What a program writes that no grammar of the gate reads, for the path
/// rules (0.28.0). Measured on 0.27.0 (Dec 16, 2026): `sort -o ~/.bashrc
/// x`, `uniq x ~/.bashrc`, `openssl pkey … -out ~/.ssh/id_ed25519`, `scp
/// host:.bashrc ~/.bashrc`, `tar -cf ~/.bashrc x`, `docker cp web:/x
/// ~/.bashrc`, `gunzip ~/.bashrc.gz` and some twenty more were asked by the
/// default in enforce mode and ran in observe mode, and `go build -o
/// ~/.local/bin/termaxa .` was allowed by `go build*`, where `cp x
/// ~/.bashrc` and `cp x ~/.local/bin/termaxa` are refused on the floor;
/// `sort -o .env x` and `dos2unix .env` were asked where `cp x .env` is
/// refused, from 0.16.0.
///
/// Two readings. A program that reads the files it is given and writes one
/// that an option, a place among its operands or a name made from one names
/// is read for that one (`written_by_option`): `sort -o`, `openssl -out`,
/// `scp`'s destination, `tar`'s archive when it makes one, a container's
/// `cp`, `gunzip`'s file without its suffix. What it writes is a target,
/// whatever the file, and a copy into a directory writes the copied file's
/// name there. Any other program is taken to write each path its words name
/// (`paths_named`, `TargetRole::Presumed`, which only a rule that refuses
/// is asked about), unless it is known to write none of the files its words
/// name, runs code the gate does not read (an interpreter, a shell, a build
/// or test runner: a script is not read, SECURITY.md says), or is read by a
/// grammar of its own (`writes_what_it_names`). What only reads is listed,
/// because what writes cannot all be listed.
fn unread_writes(segment: &str, ctx: &EvalContext) -> Vec<ResolvedTarget> {
    let mut out = Vec::new();
    let mut segs = ctx.split(segment);
    segs.truncate(1);
    for seg in segs.into_iter().filter(|s| !s.elsewhere) {
        let tokens = crate::delete::tokenize_words(seg.command());
        let Some((head, at)) = crate::delete::resolve_head(&tokens) else {
            continue;
        };
        let args = &tokens[at + 1..];
        let here = ctx.for_operands(&seg);
        let file = |w: &str| !w.is_empty() && w != "-" && !w.starts_with("/dev/");
        // A directory is written into, and is a target where the floor
        // guards all of it (`~/.ssh`, `/etc`): a name the floor guards for
        // a file is not one for a directory (`*/termaxa` is the gate, and
        // the checkout it is built in is not).
        let into = |w: &str, out: &mut Vec<ResolvedTarget>| {
            let probe = format!("{}/x", w.trim_end_matches(['/', '\\']));
            if crate::policy::floor_names_target(&target(&probe, TargetRole::Destination, &here)) {
                out.push(target(w, TargetRole::Destination, &here));
            }
        };
        let is_dir = |t: &ResolvedTarget| t.resolved.as_ref().is_some_and(|p| p.is_dir());
        if let Some(written) = written_by_option(&head, args) {
            for w in written.files.iter().filter(|w| file(w)) {
                let t = target(w, TargetRole::Destination, &here);
                if is_dir(&t) {
                    into(w, &mut out);
                } else {
                    out.push(t);
                }
            }
            for w in written.dirs.iter().filter(|w| file(w)) {
                into(w, &mut out);
            }
            for w in written.removed.iter().filter(|w| file(w)) {
                out.push(target(w, TargetRole::Removed, &here));
            }
            if let Some((sources, dest)) = written.copied.filter(|(_, d)| file(d)) {
                let t = target(&dest, TargetRole::Destination, &here);
                if dest.ends_with(['/', '\\'])
                    || matches!(dest.as_str(), "." | ".." | "~")
                    || is_dir(&t)
                {
                    let dir = dest.trim_end_matches(['/', '\\']);
                    for name in sources.iter().filter_map(|s| last_name(s)) {
                        let joined = format!("{dir}/{name}");
                        out.push(target(&joined, TargetRole::Destination, &here));
                    }
                    into(&dest, &mut out);
                } else {
                    out.push(t);
                }
            }
            if let Some(u) = written.unread_trees.filter(|u| file(&u.dest)) {
                let d = target(&u.dest, TargetRole::Destination, &here);
                let a_directory = u.dest.ends_with(['/', '\\'])
                    || matches!(u.dest.as_str(), "." | ".." | "~")
                    || is_dir(&d);
                let dir = u.dest.trim_end_matches(['/', '\\']);
                for s in &u.sources {
                    let place = match (u.landing, last_name(s)) {
                        (Landing::Named, Some(name)) if a_directory => format!("{dir}/{name}"),
                        _ => u.dest.clone(),
                    };
                    let Some(at) = target(&place, TargetRole::Destination, &here).resolved else {
                        continue;
                    };
                    for p in unknown_lands(&at, &here) {
                        let t = inside(p, TargetRole::Destination);
                        if !out.contains(&t) {
                            out.push(t);
                        }
                    }
                }
            }
        } else if writes_what_it_names(&head, args) {
            // After a `cd`, a bare name that is a file there is a path too:
            // until 0.28.0 `cd ~/.ssh && dos2unix authorized_keys` and `cd
            // .termaxa && shred -u policy.yaml` were asked, and ran in
            // observe mode, where `dos2unix ./authorized_keys` was refused.
            // Where the line started a bare word stays a word (`cargo
            // install termaxa` names no file).
            let mut named = paths_named(args);
            if here.moved && here.cwd_known {
                for w in bare_words(args) {
                    if !named.contains(&w) && here.cwd.join(&w).is_file() {
                        named.push(w);
                    }
                }
            }
            for w in named.iter().filter(|w| file(w)) {
                let t = target(w, TargetRole::Presumed, &here);
                if is_dir(&t) {
                    into(w, &mut out);
                } else {
                    out.push(t);
                }
            }
        }
    }
    out
}

/// What a program read by `written_by_option` writes: the files its words
/// name, the directories it writes into with what it makes there unnamed
/// (a clone's, a mount's), what it takes away (a move's source), and for a
/// copy, what it copies and where to.
#[derive(Default)]
struct Written {
    files: Vec<String>,
    dirs: Vec<String>,
    removed: Vec<String>,
    copied: Option<(Vec<String>, String)>,
    unread_trees: Option<UnreadTrees>,
}

/// A copy from another machine, a container, a pod or a bucket that may
/// bring a tree the gate cannot read (`unread_writes`): the sources that
/// are elsewhere, where they go and how they land there. What such a tree
/// lands is not known, so each file the floor names where it lands may be
/// among it, as for `rsync -a host:tpl/ .` (`landed`). Measured on 0.27.0
/// and on 0.28.0's candidate (Dec 17, 2026): `scp -r host:tpl/. .`, `docker
/// cp web:/tpl/. .`, `kubectl cp ns/pod:/tpl .`, `rclone sync remote:tpl .`
/// and `aws s3 sync s3://b/tpl .` were asked in enforce mode and ran in
/// observe mode, where `rsync -a host:tpl/ .` was refused.
struct UnreadTrees {
    sources: Vec<String>,
    dest: String,
    landing: Landing,
}

/// How a copied tree lands at its destination.
#[derive(Clone, Copy)]
enum Landing {
    /// Under its own name in a directory that is there, as `cp -r` puts it
    /// (`scp -r host:tpl .` makes `./tpl`), and as its contents where the
    /// source ends in `/.` or the destination is not a directory yet.
    Named,
    /// As its contents, at the destination (`rclone copy remote:tpl .`,
    /// `aws s3 sync s3://b/tpl .`, `kubectl cp ns/pod:/tpl .`).
    Contents,
}

impl From<Vec<String>> for Written {
    fn from(files: Vec<String>) -> Self {
        Written {
            files,
            ..Written::default()
        }
    }
}

impl Written {
    fn into_dirs(dirs: Vec<String>) -> Self {
        Written {
            dirs,
            ..Written::default()
        }
    }
}

/// The files a program that also reads writes, by its own options or the
/// place among its operands that it writes (`unread_writes`); `None` for a
/// program not read this way. An empty answer is a program read this way
/// that writes nothing here: `docker run`, whose `-v` mounts a directory
/// and writes none, `kubectl get -o yaml`, whose `-o` is a format, and `gh
/// ssh-key add`, which reads the key it names.
fn written_by_option(head: &str, args: &[String]) -> Option<Written> {
    let values = |short: &[&str], long: &[&str]| option_values(args, short, long);
    if let Some(files) = packed(head, args) {
        return Some(files.into());
    }
    if let Some(w) = powershell_writes(head, args) {
        return Some(w);
    }
    Some(match head {
        // cmd's `sort` writes `/O`'s file.
        "sort" | "gsort" => values(&["-o", "/o", "/O"], &["--output", "/output", "/OUTPUT"]).into(),
        "iconv" | "base64" | "gbase64" | "gpg" | "gpg2" | "age" | "rage" | "age-keygen" => {
            values(&["-o"], &["--output"]).into()
        }
        "less" => values(&["-o", "-O"], &["--log-file", "--LOG-FILE"]).into(),
        "tree" => values(&["-o"], &[]).into(),
        "ssh" => values(&["-E"], &[]).into(),
        "openssl" => values(&["-out", "-keyout"], &[]).into(),
        // `uniq IN OUT` and `xxd IN OUT`: the second operand.
        "uniq" | "guniq" => plain_operands(args, &["-f", "-s", "-w"])
            .into_iter()
            .nth(1)
            .into_iter()
            .collect::<Vec<_>>()
            .into(),
        "xxd" => plain_operands(args, &["-c", "-g", "-l", "-s", "-o", "-n", "-R"])
            .into_iter()
            .nth(1)
            .into_iter()
            .collect::<Vec<_>>()
            .into(),
        "yq" if args.iter().any(|a| a == "-i" || a == "--inplace") => plain_operands(args, &[])
            .into_iter()
            .skip(1)
            .collect::<Vec<_>>()
            .into(),
        "yq" => Written::default(),
        // `ruby -i` and `gawk -i inplace` edit the files they are given, as
        // `perl -i` and `sed -i` do; a program run without them runs code
        // the gate does not read.
        "ruby" => in_place_ruby(args).into(),
        "awk" | "gawk" => awk_writes(args).into(),
        "tar" | "gtar" | "bsdtar" => tar_archive_made(args).into(),
        // `zip ARCHIVE FILES…`: the archive, and `-O`'s file.
        "zip" => {
            let mut w: Vec<String> = plain_operands(args, &["-b", "-n", "-t", "-O", "-P", "-Z"])
                .into_iter()
                .take(1)
                .collect();
            w.extend(values(&["-O"], &["--output-file"]));
            w.into()
        }
        "scp" => remote_copy(
            &plain_operands(
                args,
                &["-c", "-D", "-F", "-i", "-J", "-l", "-o", "-P", "-S", "-X"],
            ),
            remote_spec,
            short_option(args, 'r'),
            Landing::Named,
        ),
        "docker" | "podman" | "nerdctl" => container_writes(args),
        "kubectl" | "oc" => {
            let ops = plain_operands(args, KUBECTL_VALUED);
            match (
                ops.first().map(String::as_str),
                ops.get(1).map(String::as_str),
            ) {
                (Some("cp"), _) => remote_copy(&ops[1..], in_a_pod, true, Landing::Contents),
                (Some("config"), Some(sub)) if KUBECONFIG_WRITES.contains(&sub) => {
                    values(&[], &["--kubeconfig"]).into()
                }
                _ => Written::default(),
            }
        }
        "aws" => {
            let ops = plain_operands(args, AWS_VALUED);
            match (
                ops.first().map(String::as_str),
                ops.get(1).map(String::as_str),
            ) {
                (Some("s3"), Some(sub @ ("cp" | "mv" | "sync"))) => remote_copy(
                    &ops[2..],
                    remote_spec,
                    sub == "sync" || args.iter().any(|a| a == "--recursive"),
                    Landing::Contents,
                ),
                // `get-object`'s last operand is the file it writes.
                (Some("s3api"), Some("get-object")) => args
                    .last()
                    .filter(|w| !w.starts_with('-') && args.len() >= 2)
                    .filter(|_| !args[args.len() - 2].starts_with("--"))
                    .cloned()
                    .into_iter()
                    .collect::<Vec<_>>()
                    .into(),
                _ => Written::default(),
            }
        }
        "rclone" | "gsutil" => {
            let ops = plain_operands(args, &[]);
            match ops.first().map(String::as_str) {
                // rclone lands a tree's contents; gsutil's `cp -r` and `mv`
                // land it under its own name, as `cp -r` does, and its
                // `rsync` the contents.
                Some("copy" | "sync" | "move" | "copyto" | "moveto" | "bisync") => {
                    remote_copy(&ops[1..], remote_spec, true, Landing::Contents)
                }
                Some("cp" | "mv") => remote_copy(
                    &ops[1..],
                    remote_spec,
                    short_option(args, 'r') || short_option(args, 'R'),
                    Landing::Named,
                ),
                Some("rsync") => remote_copy(&ops[1..], remote_spec, true, Landing::Contents),
                // A mount hides what was there, as `mount` does.
                Some("mount" | "nfsmount") => {
                    Written::into_dirs(ops.get(2).cloned().into_iter().collect())
                }
                _ => Written::default(),
            }
        }
        "gh" => {
            let ops = plain_operands(args, GH_VALUED);
            match (
                ops.first().map(String::as_str),
                ops.get(1).map(String::as_str),
            ) {
                (Some("release"), Some("download")) => Written {
                    files: values(&["-O"], &["--output"]),
                    dirs: values(&["-D"], &["--dir"]),
                    ..Written::default()
                },
                (Some("run"), Some("download")) => Written::into_dirs(values(&["-D"], &["--dir"])),
                (Some("repo" | "gist"), Some("clone")) => Written::into_dirs(
                    match (ops.get(2), ops.get(3)) {
                        (_, Some(dir)) => Some(dir.clone()),
                        (Some(src), None) => {
                            last_name(src).map(|n| n.trim_end_matches(".git").to_string())
                        }
                        _ => None,
                    }
                    .into_iter()
                    .collect(),
                ),
                _ => Written::default(),
            }
        }
        "git" => git_writes(args),
        // `gcloud storage cp -r`, `mv` and `rsync`, and `gcloud compute scp
        // --recurse`; other gcloud commands are read as any program is.
        "gcloud" => {
            let ops = plain_operands(
                args,
                &[
                    "--project",
                    "--account",
                    "--configuration",
                    "--zone",
                    "--region",
                ],
            );
            let recursive = args
                .iter()
                .any(|a| a == "-r" || a == "-R" || a == "--recursive" || a == "--recurse");
            match (
                ops.first().map(String::as_str),
                ops.get(1).map(String::as_str),
            ) {
                (Some("storage"), Some("cp" | "mv")) => {
                    remote_copy(&ops[2..], remote_spec, recursive, Landing::Named)
                }
                (Some("storage"), Some("rsync")) => {
                    remote_copy(&ops[2..], remote_spec, true, Landing::Contents)
                }
                (Some("compute"), Some("scp")) => {
                    remote_copy(&ops[2..], remote_spec, recursive, Landing::Named)
                }
                _ => return None,
            }
        }
        // `azcopy copy --recursive` lands a tree under its own name, and
        // `azcopy sync` its contents.
        "azcopy" => {
            let ops = plain_operands(args, &[]);
            let recursive = args
                .iter()
                .any(|a| a == "--recursive" || a == "--recursive=true" || a == "-r");
            match ops.first().map(String::as_str) {
                Some("copy" | "cp") => {
                    remote_copy(&ops[1..], remote_spec, recursive, Landing::Named)
                }
                Some("sync") => remote_copy(&ops[1..], remote_spec, true, Landing::Contents),
                _ => return None,
            }
        }
        // `degit` and `tiged` land a repository's tree, from GitHub or
        // another host, at the directory they are given or here.
        "degit" | "tiged" => {
            let ops = plain_operands(args, &["-m", "--mode"]);
            match ops.as_slice() {
                [source, rest @ ..] => Written {
                    unread_trees: Some(UnreadTrees {
                        sources: vec![source.clone()],
                        dest: rest.first().cloned().unwrap_or_else(|| ".".to_string()),
                        landing: Landing::Contents,
                    }),
                    ..Written::default()
                },
                [] => Written::default(),
            }
        }
        _ => return None,
    })
}

/// What PowerShell's own cmdlets write, read by their parameters
/// (0.28.0): `Set-Content`, `Add-Content`, `Clear-Content`, `Clear-Item`,
/// `Out-File`, `Tee-Object`, `Export-Csv`, `Export-Clixml` and
/// `Start-Transcript` write their `-Path` (`-FilePath`), the first word
/// when it is not named; `New-Item` its `-Path` (with `-Name`);
/// `Copy-Item` its `-Destination`, the second word, with the copied
/// file's name where that is a directory; `Move-Item` the same and takes
/// its `-Path` away; `Rename-Item` takes its `-Path` away and writes the
/// new name beside it; `Compress-Archive` its `-DestinationPath`;
/// `Invoke-WebRequest` and `Invoke-RestMethod` their `-OutFile`;
/// `Start-BitsTransfer` its `-Destination`; `Start-Transcript` writes into
/// its `-OutputDirectory` and `Trace-Command` its `-FilePath`. Measured on
/// 0.27.0 (Dec 16, 2026): `Set-Content ~/.bashrc x`, `Copy-Item /tmp/x
/// ~/.bashrc` and `Add-Content` onto a PowerShell profile the floor guards
/// were asked in enforce mode and ran in observe mode. `None` for any other
/// command.
///
/// A word no parameter names binds as PowerShell binds it: to the
/// cmdlet's positional parameters in order, past those the line names
/// (`Compress-Archive -Path a out.zip` writes `out.zip`).
///
/// HAND-WALKED (#56): the parameters that take a value, for each cmdlet,
/// size a decision. One read as a switch leaves its value standing as the
/// first positional word, and `Export-Clixml -Depth 3 ~/.bashrc` would be
/// read as writing `3`. The common parameters every cmdlet takes are read
/// by `ps_words`.
fn powershell_writes(head: &str, args: &[String]) -> Option<Written> {
    const PATHS: &[&str] = &["path", "literalpath", "pspath", "lp"];
    const COMMON: &[&str] = &[
        "path",
        "literalpath",
        "pspath",
        "lp",
        "filter",
        "include",
        "exclude",
        "credential",
        "encoding",
        "stream",
    ];
    let words = |extra: &[&str]| {
        let valued: Vec<&str> = COMMON.iter().chain(extra).copied().collect();
        ps_words(args, &valued)
    };
    // A parameter's values, a comma-separated list; when the line does not
    // name it and it is positional, the word it binds: the first positional
    // word past those the parameters `before` it take, unless the line
    // names them. `None` for a parameter that is named only.
    let given = |(named, positional): &(Vec<(String, String)>, Vec<String>),
                 names: &[&str],
                 before: Option<&[&[&str]]>|
     -> Vec<String> {
        let is_named = |names: &[&str]| named.iter().any(|(k, _)| names.contains(&k.as_str()));
        let list = |v: &str| -> Vec<String> {
            v.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        };
        if is_named(names) {
            return named
                .iter()
                .filter(|(k, _)| names.contains(&k.as_str()))
                .flat_map(|(_, v)| list(v))
                .collect();
        }
        let Some(before) = before else {
            return Vec::new();
        };
        let at = before.iter().filter(|b| !is_named(b)).count();
        positional.get(at).map(|p| list(p)).unwrap_or_default()
    };
    Some(match head {
        // `sc` and `ac` are Windows PowerShell's names for the first two.
        "set-content" | "sc" | "add-content" | "ac" | "clear-content" | "clc" | "clear-item"
        | "cli" | "export-csv" | "epcsv" | "export-clixml" => {
            let w = words(&[
                "value",
                "delimiter",
                "inputobject",
                "quotefields",
                "usequotes",
                "depth",
            ]);
            given(&w, PATHS, Some(&[])).into()
        }
        "start-transcript" => {
            let w = words(&["outputdirectory"]);
            Written {
                files: given(&w, PATHS, Some(&[])),
                dirs: given(&w, &["outputdirectory"], None),
                ..Written::default()
            }
        }
        "trace-command" => {
            let w = words(&[
                "filepath",
                "name",
                "expression",
                "command",
                "argumentlist",
                "inputobject",
                "option",
                "listeneroption",
            ]);
            given(&w, &["filepath"], None).into()
        }
        "out-file" | "tee-object" => {
            let w = words(&["filepath", "width", "inputobject", "variable"]);
            if w.0.iter().any(|(k, _)| k == "variable") {
                Written::default()
            } else {
                given(
                    &w,
                    &["filepath", "path", "literalpath", "pspath", "lp"],
                    Some(&[]),
                )
                .into()
            }
        }
        "new-item" | "ni" => {
            let w = words(&["name", "itemtype", "type", "value", "target"]);
            let paths = given(&w, &["path"], Some(&[]));
            match w
                .0
                .iter()
                .find(|(k, _)| k == "name")
                .map(|(_, v)| v.clone())
            {
                Some(name) if paths.is_empty() => vec![name].into(),
                Some(name) => paths
                    .iter()
                    .map(|p| format!("{}/{name}", p.trim_end_matches(['/', '\\'])))
                    .collect::<Vec<_>>()
                    .into(),
                None => paths.into(),
            }
        }
        // Read as the copy, move and rename readings read them
        // (`powershell_words`): the common parameters, their aliases and a
        // list spread over words.
        // A script block (`-Destination { … }`) is computed for each item
        // piped in, and names no place on the line.
        "copy-item" | "cpi" | "move-item" | "mi" => {
            let (_, sources, dest) = powershell_words(args);
            let sources: Vec<String> = sources
                .into_iter()
                .filter(|s| !s.starts_with('{'))
                .collect();
            let mut out = match dest {
                Some(d) if d.starts_with('{') => Written::default(),
                _ if sources.is_empty() => Written::default(),
                d => Written {
                    copied: Some((sources.clone(), d.unwrap_or_else(|| ".".into()))),
                    ..Written::default()
                },
            };
            if matches!(head, "move-item" | "mi") {
                out.removed = sources;
            }
            out
        }
        "rename-item" | "rni" => {
            let (_, sources, new_name) = powershell_words(args);
            let sources: Vec<String> = sources
                .into_iter()
                .filter(|s| !s.starts_with('{'))
                .collect();
            let new_name = new_name.filter(|n| !n.starts_with('{'));
            let beside: Vec<String> = match (sources.first(), new_name) {
                (Some(s), Some(n)) => {
                    let was = s.trim_end_matches(['/', '\\']);
                    match was.rfind(['/', '\\']) {
                        Some(i) => vec![format!("{}/{n}", &was[..i])],
                        None => vec![n],
                    }
                }
                _ => Vec::new(),
            };
            Written {
                files: beside,
                removed: sources,
                ..Written::default()
            }
        }
        "compress-archive" => {
            let w = words(&["destinationpath", "compressionlevel"]);
            given(&w, &["destinationpath"], Some(&[PATHS])).into()
        }
        "invoke-webrequest" | "iwr" | "invoke-restmethod" | "irm" => {
            let w = words(&[
                "outfile",
                "uri",
                "method",
                "body",
                "headers",
                "contenttype",
                "infile",
                "proxy",
                "useragent",
                "sessionvariable",
                "websession",
                "timeoutsec",
                "form",
            ]);
            given(&w, &["outfile"], None).into()
        }
        "start-bitstransfer" => {
            let w = words(&[
                "source",
                "destination",
                "displayname",
                "description",
                "priority",
                "transfertype",
                "transferpolicy",
                "authentication",
                "proxyusage",
                "proxylist",
                "proxybypass",
                "proxycredential",
                "retryinterval",
                "retrytimeout",
                "maxdownloadtime",
                "customheaders",
                "httpmethod",
                "notifyflags",
                "notifycmdline",
                "aclflags",
                "securityflags",
                "certstorelocation",
                "certstorename",
                "certhash",
            ]);
            given(&w, &["destination"], Some(&[&["source"]])).into()
        }
        _ => return None,
    })
}

/// A PowerShell command's words: the parameters in `valued`, each named by
/// any prefix of it, case aside (`-Pa x`, `-Path:x`), with its value, and
/// the positional words in order. A prefix more than one parameter starts
/// with is taken by the first of them in `valued`; a `-word` that names
/// none is a switch, and takes no value.
pub(crate) fn ps_words(args: &[String], valued: &[&str]) -> (Vec<(String, String)>, Vec<String>) {
    // Every cmdlet's common parameters take a value too, after its own.
    let common: Vec<&str> = POWERSHELL_PARAMETERS
        .iter()
        .filter(|(n, k)| *k == PsParameter::Value && !valued.contains(n))
        .map(|(n, _)| *n)
        .collect();
    let valued: Vec<&str> = valued.iter().copied().chain(common).collect();
    let mut named = Vec::new();
    let mut positional: Vec<String> = Vec::new();
    // A word that ends with a comma, or a word that starts with one, is one
    // list with the word before it (`a, b`, `a ,b`); after `--` every word
    // is positional.
    let mut list_open = false;
    let mut only_positional = false;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" && !only_positional {
            only_positional = true;
            list_open = false;
            i += 1;
            continue;
        }
        let param = a
            .strip_prefix('-')
            .filter(|_| !only_positional)
            .filter(|b| !b.is_empty() && !b.starts_with(|c: char| c.is_ascii_digit() || c == '-'));
        if param.is_some() {
            list_open = false;
        }
        match param {
            Some(body) => {
                let (name, inline) = match body.split_once(':') {
                    Some((n, v)) => (n, Some(v.to_string())),
                    None => (body, None),
                };
                let lname = name.to_ascii_lowercase();
                let lname = POWERSHELL_ALIASES
                    .iter()
                    .find(|(alias, _)| *alias == lname)
                    .map_or(lname.clone(), |(_, full)| full.to_string());
                let canonical = valued
                    .iter()
                    .find(|p| **p == lname)
                    .or_else(|| valued.iter().find(|p| p.starts_with(&lname)));
                if let Some(p) = canonical {
                    // `-Path:x`, `-Path x`, and `-Path: x`; a script
                    // block is one value (`through_block`).
                    let mut v = match inline.filter(|v| !v.is_empty()) {
                        Some(v) => Some(v),
                        None => {
                            i += 1;
                            args.get(i).cloned()
                        }
                    };
                    if let Some(x) = v.as_mut().filter(|x| x.starts_with('{')) {
                        let (joined, last) = through_block(args, i, &x.clone());
                        *x = joined;
                        i = last;
                    }
                    // A list after the parameter: `-Path a, b`.
                    while let Some(cur) = v.as_mut() {
                        let next = args.get(i + 1);
                        if !(cur.ends_with(',') || next.is_some_and(|n| n.starts_with(','))) {
                            break;
                        }
                        let Some(next) = next else { break };
                        cur.push_str(next);
                        i += 1;
                    }
                    if let Some(v) = v {
                        named.push((p.to_string(), v));
                    }
                }
            }
            None => {
                let a = if a.starts_with('{') {
                    let (joined, last) = through_block(args, i, a);
                    i = last;
                    joined
                } else {
                    a.to_string()
                };
                let continues = list_open || a.starts_with(',');
                list_open = a.ends_with(',');
                match positional.last_mut() {
                    Some(last) if continues => last.push_str(&a),
                    _ => positional.push(a),
                }
            }
        }
        i += 1;
    }
    (named, positional)
}

/// The values of a program's options: `-o FILE`, `-oFILE` for a one-letter
/// option, `--output FILE` and `--output=FILE`. A one-dash option of more
/// than one letter (`openssl -out FILE`) takes the next word only.
fn option_values(args: &[String], short: &[&str], long: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            break;
        }
        if short.contains(&a) || long.contains(&a) {
            if let Some(v) = args.get(i + 1) {
                out.push(v.clone());
            }
            i += 2;
            continue;
        }
        if let Some(v) = long.iter().find_map(|l| a.strip_prefix(&format!("{l}="))) {
            out.push(v.to_string());
        } else if let Some(v) = short
            .iter()
            .filter(|s| s.len() == 2)
            .find_map(|s| a.strip_prefix(*s).filter(|v| !v.is_empty()))
        {
            out.push(v.to_string());
        }
        i += 1;
    }
    out
}

/// A program's operands, the words that are not options, with the values
/// of the options in `valued` stepped over; after `--`, every word.
fn plain_operands(args: &[String], valued: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    let mut ended = false;
    while i < args.len() {
        let a = args[i].as_str();
        if !ended && a == "--" {
            ended = true;
        } else if !ended && valued.contains(&a) {
            i += 1;
        } else if ended || !a.starts_with('-') || a == "-" {
            out.push(args[i].clone());
        }
        i += 1;
    }
    out
}

/// A copy's operands (`copy_of_with`), and, when the copy takes trees
/// (`recursive`), the sources elsewhere as trees the gate cannot read
/// (`UnreadTrees`).
fn remote_copy(
    ops: &[String],
    elsewhere: fn(&str) -> bool,
    recursive: bool,
    landing: Landing,
) -> Written {
    let mut w = copy_of_with(ops, elsewhere);
    if let Some((sources, dest)) = w.copied.as_ref().filter(|_| recursive) {
        let remote: Vec<String> = sources.iter().filter(|s| elsewhere(s)).cloned().collect();
        if !remote.is_empty() {
            w.unread_trees = Some(UnreadTrees {
                sources: remote,
                dest: dest.clone(),
                landing,
            });
        }
    }
    w
}

/// Whether a short option is given, alone or in a cluster (`-r`, `-rp`),
/// before `--`.
fn short_option(args: &[String], c: char) -> bool {
    args.iter().take_while(|a| *a != "--").any(|a| {
        a.len() > 1
            && a.starts_with('-')
            && !a.starts_with("--")
            && a[1..].chars().all(|x| x.is_ascii_alphanumeric())
            && a[1..].contains(c)
    })
}

/// A copy's operands: what it copies, and the last when it is on this
/// machine, as `elsewhere` reads a place elsewhere (`remote_spec`,
/// `in_a_pod`). `scp host:x ~/.bashrc` and `docker cp c:/x ~/` write here,
/// `scp ~/.bashrc host:` does not. One operand alone is a source with
/// nowhere to go.
fn copy_of_with(ops: &[String], elsewhere: fn(&str) -> bool) -> Written {
    match ops {
        [sources @ .., last] if !sources.is_empty() && !elsewhere(last) => Written {
            copied: Some((sources.to_vec(), last.clone())),
            ..Written::default()
        },
        _ => Written::default(),
    }
}

/// The last name in a path or a place elsewhere (`host:dir/authorized_keys`,
/// `c:/root/.bashrc`, `s3://b/x`): what a copy into a directory calls it.
fn last_name(w: &str) -> Option<String> {
    let name = w
        .trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\', ':'])
        .next()?;
    (!name.is_empty() && name != "." && name != "..").then(|| name.to_string())
}

/// Is `w` a place on another machine or in a container (`host:path`,
/// `user@host:~/x`, `web:/x`, `remote:bucket`, a URL), and not a path here?
/// On Windows a drive (`C:\x`, `C:/x`) is a path here; elsewhere `c:/x` is
/// the container or the host `c`, as `docker cp` and `scp` read it.
fn remote_spec(w: &str) -> bool {
    if w.contains("://") {
        return true;
    }
    // A colon inside `${ … }` is the expansion's, not a host's: until
    // 0.28.0 `shred -u ${X:-/x}/.ssh/id_ed25519` was read as a remote file
    // and asked, where `shred -u $X/.ssh/id_ed25519` is refused.
    let mut depth = 0usize;
    let mut colon = None;
    let chars: Vec<(usize, char)> = w.char_indices().collect();
    for (k, &(at, c)) in chars.iter().enumerate() {
        match c {
            '$' if chars.get(k + 1).is_some_and(|&(_, n)| n == '{') => depth += 1,
            '}' if depth > 0 => depth -= 1,
            ':' if depth == 0 => {
                colon = Some(at);
                break;
            }
            _ => {}
        }
    }
    let Some(colon) = colon else {
        return false;
    };
    let before = &w[..colon];
    let drive = cfg!(windows) && colon == 1 && before.chars().all(|c| c.is_ascii_alphabetic());
    colon > 0 && !drive && !before.contains(['/', '\\'])
}

/// Is `w` a place in a pod, as `kubectl cp` names one: `pod:/x`, and
/// `namespace/pod:/x` with the one slash before the colon?
fn in_a_pod(w: &str) -> bool {
    remote_spec(w)
        || w.split_once(':').is_some_and(|(before, _)| {
            before.matches('/').count() == 1 && !before.starts_with(['.', '~', '/', '$'])
        })
}

/// The options of `kubectl` and `oc` that take a value, ahead of or after
/// the subcommand.
const KUBECTL_VALUED: &[&str] = &[
    "-c",
    "--container",
    "-n",
    "--namespace",
    "--context",
    "--cluster",
    "--user",
    "--kubeconfig",
    "-s",
    "--server",
    "--token",
    "-o",
    "--output",
    "-l",
    "--selector",
    "-f",
    "--filename",
];

/// The `kubectl config` subcommands that write the config they are given.
const KUBECONFIG_WRITES: &[&str] = &[
    "set",
    "set-cluster",
    "set-context",
    "set-credentials",
    "unset",
    "use-context",
    "use",
    "delete-cluster",
    "delete-context",
    "delete-user",
    "rename-context",
];

/// The options of `aws` that take a value.
const AWS_VALUED: &[&str] = &[
    "--profile",
    "--region",
    "--endpoint-url",
    "--output",
    "--query",
    "--exclude",
    "--include",
    "--acl",
    "--storage-class",
    "--sse",
    "--expires-in",
    "--bucket",
    "--key",
];

/// The options of `gh` that take a value.
const GH_VALUED: &[&str] = &[
    "-R",
    "--repo",
    "-D",
    "--dir",
    "-O",
    "--output",
    "-p",
    "--pattern",
    "-n",
    "--name",
    "-t",
    "--title",
    "-b",
    "--body",
    "-F",
    "--body-file",
    "-H",
    "--hostname",
];

/// What `docker`, `podman` or `nerdctl` write here: a `cp`'s destination
/// (`docker compose cp` too), `save`'s and `export`'s `-o`, and a build's
/// output (`-o DIR`, `--output type=local,dest=DIR`), `--iidfile` and
/// `--metadata-file`.
fn container_writes(args: &[String]) -> Written {
    const VALUED: &[&str] = &[
        "-H",
        "--host",
        "--context",
        "--config",
        "-l",
        "--log-level",
        "-t",
        "--tag",
        "-f",
        "--file",
        "-o",
        "--output",
        "--build-arg",
        "--target",
        "--platform",
        "--secret",
        "--ssh",
        "--cache-from",
        "--cache-to",
        "--label",
        "--network",
        "--progress",
        "--iidfile",
        "--metadata-file",
        "-p",
        "--project-name",
        "--env-file",
        "--profile",
    ];
    let ops = plain_operands(args, VALUED);
    let values = |short: &[&str], long: &[&str]| option_values(args, short, long);
    let sub: Vec<&str> = ops.iter().take(2).map(String::as_str).collect();
    match sub.as_slice() {
        ["cp", ..] => remote_copy(&ops[1..], remote_spec, true, Landing::Named),
        ["compose", "cp"] => remote_copy(&ops[2..], remote_spec, true, Landing::Named),
        ["save" | "export", ..] => values(&["-o"], &["--output"]).into(),
        // A build's output is a directory unless it is an archive
        // (`type=tar`, `type=oci`, `type=docker`).
        ["build", ..] | ["buildx" | "image" | "builder", "build"] => {
            let mut w = Written::default();
            for v in values(&["-o"], &["--output"]) {
                if !v.contains('=') {
                    w.dirs.push(v);
                    continue;
                }
                let dest = v.split(',').find_map(|kv| kv.strip_prefix("dest="));
                let archive = ["type=tar", "type=oci", "type=docker"]
                    .iter()
                    .any(|k| v.split(',').any(|kv| kv == *k));
                match dest {
                    Some(d) if archive => w.files.push(d.to_string()),
                    Some(d) => w.dirs.push(d.to_string()),
                    None => {}
                }
            }
            w.files
                .extend(values(&[], &["--iidfile", "--metadata-file"]));
            w
        }
        _ => Written::default(),
    }
}

/// What `git` writes where it is told to, that its other readings do not
/// read: a clone's, an init's, a worktree's or a submodule's directory
/// (`--separate-git-dir` too) and `format-patch -o`'s, which it writes
/// into, and `archive -o`'s and `bundle create`'s file. `--output` is read
/// for every subcommand already (`option_write_targets`).
fn git_writes(args: &[String]) -> Written {
    const VALUED: &[&str] = &[
        "-C",
        "-c",
        "-b",
        "-B",
        "-o",
        "-u",
        "-j",
        "--git-dir",
        "--work-tree",
        "--namespace",
        "--branch",
        "--depth",
        "--origin",
        "--reference",
        "--reference-if-able",
        "--separate-git-dir",
        "--template",
        "--config",
        "--jobs",
        "--filter",
        "--shallow-since",
        "--shallow-exclude",
        "--upload-pack",
        "--server-option",
        "--bundle-uri",
        "--object-format",
        "--ref-format",
        "--initial-branch",
        "--name",
        "--reason",
        "--output-directory",
    ];
    let ops = plain_operands(args, VALUED);
    let values = |short: &[&str], long: &[&str]| option_values(args, short, long);
    let named = |src: &String| {
        last_name(src).map(|n| {
            let n = n.trim_end_matches(".git").to_string();
            if args.iter().any(|a| a == "--bare" || a == "--mirror") {
                format!("{n}.git")
            } else {
                n
            }
        })
    };
    let sub: Vec<&str> = ops.iter().take(2).map(String::as_str).collect();
    let mut dirs: Vec<String> = match sub.as_slice() {
        ["clone", ..] => ops
            .get(2)
            .cloned()
            .or_else(|| ops.get(1).and_then(named))
            .into_iter()
            .collect(),
        ["init", ..] => vec![ops.get(1).cloned().unwrap_or_else(|| ".".into())],
        ["worktree", "add"] => ops.get(2).cloned().into_iter().collect(),
        ["submodule", "add"] => ops
            .get(3)
            .cloned()
            .or_else(|| ops.get(2).and_then(named))
            .into_iter()
            .collect(),
        ["format-patch", ..] => values(&["-o"], &["--output-directory"]),
        _ => Vec::new(),
    };
    if matches!(sub.first(), Some(&"clone" | &"init")) {
        dirs.extend(values(&[], &["--separate-git-dir"]));
    }
    let files = match sub.as_slice() {
        ["archive", ..] => values(&["-o"], &[]),
        ["bundle", "create"] => ops.get(2).cloned().into_iter().collect(),
        _ => Vec::new(),
    };
    Written {
        files,
        dirs,
        ..Written::default()
    }
}

/// The files `ruby -i` edits: its operands after the program (`-e`), or
/// after the script when there is no `-e`. None without `-i`.
fn in_place_ruby(args: &[String]) -> Vec<String> {
    let mut in_place = false;
    let mut code = false;
    let mut ops = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            ops.extend(args[i + 1..].iter().cloned());
            break;
        }
        match a
            .strip_prefix('-')
            .filter(|c| !c.is_empty() && !c.starts_with('-'))
        {
            Some(cluster) => {
                for (at, c) in cluster.char_indices() {
                    let rest = &cluster[at + c.len_utf8()..];
                    match c {
                        'i' => {
                            in_place = true;
                            break;
                        }
                        'e' | 'r' | 'I' | 'C' | 'E' | 'F' => {
                            code |= c == 'e';
                            if rest.is_empty() {
                                i += 1;
                            }
                            break;
                        }
                        'x' | '0' | 'W' => break,
                        _ => {}
                    }
                }
            }
            None if a.starts_with("--") => {}
            None => ops.push(args[i].clone()),
        }
        i += 1;
    }
    if !in_place {
        return Vec::new();
    }
    ops.into_iter().skip(usize::from(!code)).collect()
}

/// What `awk` or `gawk` writes by its options: the files `-i inplace`
/// edits, and `--dump-variables`', `--profile`'s and `--pretty-print`'s
/// file when one is named (`-d/x`, `--profile=x`). The program's own
/// `print > "x"` is its code, which the gate does not read.
fn awk_writes(args: &[String]) -> Vec<String> {
    let mut in_place = false;
    let mut program_given = false;
    let mut out = Vec::new();
    let mut ops = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            ops.extend(args[i + 1..].iter().cloned());
            break;
        }
        if a == "-i" || a == "--include" {
            in_place |= args.get(i + 1).is_some_and(|n| n.starts_with("inplace"));
            i += 2;
            continue;
        }
        if let Some(v) = a
            .strip_prefix("-i")
            .or_else(|| a.strip_prefix("--include="))
        {
            in_place |= v.starts_with("inplace");
        } else if matches!(a, "-f" | "--file" | "-e" | "--source" | "-E" | "--exec") {
            program_given = true;
            i += 1;
        } else if a.starts_with("--file=") || a.starts_with("--source=") || a.starts_with("--exec=")
        {
            program_given = true;
        } else if matches!(
            a,
            "-v" | "--assign" | "-F" | "--field-separator" | "-l" | "--load"
        ) {
            i += 1;
        } else if let Some(v) = ["-d", "-p", "-o"]
            .iter()
            .find_map(|p| a.strip_prefix(p).filter(|v| !v.is_empty()))
            .or_else(|| {
                ["--dump-variables=", "--profile=", "--pretty-print="]
                    .iter()
                    .find_map(|p| a.strip_prefix(p))
            })
        {
            out.push(v.to_string());
        } else if !a.starts_with('-') || a == "-" {
            ops.push(args[i].clone());
        }
        i += 1;
    }
    if in_place {
        out.extend(
            ops.into_iter()
                .skip(usize::from(!program_given))
                .filter(|w| !w.contains('=')),
        );
    }
    out
}

/// The archive `tar` writes when it makes or adds to one (`-c`, `-r`,
/// `-u`, `-A`, in a cluster, in the old style without a dash, or spelled
/// long): `-f`'s file, the next word after a cluster that ends in `f`, or
/// the rest of the word after it. Reading (`-t`) and unpacking (`-x`, read
/// for what it lands) write no archive.
fn tar_archive_made(args: &[String]) -> Vec<String> {
    let mut makes = false;
    let mut archive: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            break;
        }
        let cluster = if let Some(c) = a.strip_prefix('-').filter(|c| !c.starts_with('-')) {
            Some(c)
        } else if i == 0 && !a.is_empty() && a.chars().all(|c| c.is_ascii_alphabetic()) {
            Some(a)
        } else {
            None
        };
        if let Some(c) = cluster {
            if c.contains(['c', 'r', 'u', 'A']) {
                makes = true;
            }
            if let Some(at) = c.find('f') {
                let rest = &c[at + 1..];
                if rest.is_empty() || i == 0 && a == c {
                    archive = args.get(i + 1).cloned();
                    i += 1;
                } else {
                    archive = Some(rest.to_string());
                }
            }
        } else if matches!(
            a,
            "--create" | "--append" | "--update" | "--catenate" | "--concatenate"
        ) {
            makes = true;
        } else if a == "--file" {
            archive = args.get(i + 1).cloned();
            i += 1;
        } else if let Some(v) = a.strip_prefix("--file=") {
            archive = Some(v.to_string());
        }
        i += 1;
    }
    match archive {
        Some(f) if makes => vec![f],
        _ => Vec::new(),
    }
}

/// What a compressor writes on its own, `None` for anything else: each file
/// it names is replaced by the file with its suffix added, or, unpacking,
/// with it taken off (`gzip ~/.bashrc` takes `~/.bashrc` away, `gunzip
/// ~/.bashrc.gz` writes it); `-o`'s file where it has one, and `lz4`'s
/// second operand; nothing when it writes to its output (`-c`), tests or
/// lists. `zstd`, `lz4` and `brotli` keep the file they read unless told
/// not to.
fn packed(head: &str, args: &[String]) -> Option<Vec<String>> {
    const GZ: &[&str] = &[".gz", ".z", ".tgz", ".taz"];
    const BZ: &[&str] = &[".bz2", ".bz", ".tbz2", ".tbz"];
    const XZ: &[&str] = &[".xz", ".txz", ".lzma", ".tlz"];
    const LZMA: &[&str] = &[".lzma", ".tlz"];
    const LZ: &[&str] = &[".lz", ".tlz"];
    const ZST: &[&str] = &[".zst", ".tzst"];
    const LZ4: &[&str] = &[".lz4"];
    const BR: &[&str] = &[".br"];
    const Z: &[&str] = &[".Z", ".taz"];
    // (suffixes, unpacks by its name, keeps what it reads, options with a value)
    let (suffixes, mut unpack, keeps, valued): (&[&str], bool, bool, &str) = match head {
        "gzip" => (GZ, false, false, "S"),
        "gunzip" => (GZ, true, false, "S"),
        "pigz" => (GZ, false, false, "Sbp"),
        "unpigz" => (GZ, true, false, "Sbp"),
        "bzip2" | "pbzip2" | "lbzip2" => (BZ, false, false, "p"),
        "bunzip2" => (BZ, true, false, ""),
        "xz" => (XZ, false, false, "STMFC"),
        "unxz" => (XZ, true, false, "STMFC"),
        "lzma" => (LZMA, false, false, "STMFC"),
        "unlzma" => (LZMA, true, false, "STMFC"),
        "lzip" | "plzip" => (LZ, false, false, "obmsnB"),
        "zstd" | "pzstd" => (ZST, false, true, "oDTB"),
        "unzstd" => (ZST, true, true, "oDTB"),
        "lz4" => (LZ4, false, true, "B"),
        "unlz4" => (LZ4, true, true, "B"),
        "brotli" => (BR, false, true, "oqwSD"),
        "compress" => (Z, false, false, "b"),
        "uncompress" => (Z, true, false, "b"),
        _ => return None,
    };
    let (mut keep, mut remove, mut nothing) = (keeps, false, false);
    let (mut suffix, mut output): (Option<String>, Option<String>) = (None, None);
    let mut ops = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            ops.extend(args[i + 1..].iter().cloned());
            break;
        }
        if let Some(long) = a.strip_prefix("--") {
            let (name, value) = match long.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (long, None),
            };
            let mut value_of = || {
                value.clone().or_else(|| {
                    i += 1;
                    args.get(i).cloned()
                })
            };
            match name {
                "decompress" | "uncompress" => unpack = true,
                "stdout" | "to-stdout" | "test" | "list" => nothing = true,
                "keep" => keep = true,
                "rm" => remove = true,
                "suffix" => suffix = value_of(),
                "output" => output = value_of(),
                "format" | "threads" | "check" | "memlimit" | "memory" | "block-size" | "files"
                | "files0" | "patch-from" | "processes" | "blocksize"
                    if value.is_none() =>
                {
                    i += 1;
                }
                _ => {}
            }
        } else if let Some(cluster) = a.strip_prefix('-').filter(|c| !c.is_empty()) {
            for (at, c) in cluster.char_indices() {
                let rest = &cluster[at + 1..];
                if valued.contains(c) {
                    let v = if rest.is_empty() {
                        i += 1;
                        args.get(i).cloned()
                    } else {
                        Some(rest.to_string())
                    };
                    match c {
                        'S' => suffix = v,
                        'o' => output = v,
                        _ => {}
                    }
                    break;
                }
                match c {
                    'd' => unpack = true,
                    'c' | 't' => nothing = true,
                    'l' if !head.ends_with("lz4") => nothing = true,
                    'k' => keep = true,
                    'j' if head == "brotli" => remove = true,
                    _ => {}
                }
            }
        } else {
            ops.push(args[i].clone());
        }
        i += 1;
    }
    let removes = remove || !keep;
    let mut out = Vec::new();
    if let Some(o) = output {
        out.push(o);
        if removes {
            out.extend(ops);
        }
        return Some(out);
    }
    if nothing {
        return Some(out);
    }
    if head.ends_with("lz4") && ops.len() == 2 && !args.iter().any(|a| a == "-m") {
        out.push(ops[1].clone());
        if removes {
            out.push(ops[0].clone());
        }
        return Some(out);
    }
    let custom: Vec<&str> = suffix.iter().map(String::as_str).collect();
    for op in ops {
        if unpack {
            let unpacked = custom.iter().chain(suffixes).find_map(|s| {
                let base = op
                    .strip_suffix(s)
                    .filter(|b| !b.is_empty() && !b.ends_with('/'))?;
                Some(
                    if matches!(
                        *s,
                        ".tgz" | ".taz" | ".tbz2" | ".tbz" | ".txz" | ".tlz" | ".tzst"
                    ) {
                        format!("{base}.tar")
                    } else {
                        base.to_string()
                    },
                )
            });
            out.extend(unpacked);
        } else {
            let s = custom.first().copied().unwrap_or(suffixes[0]);
            out.push(format!("{op}{s}"));
        }
        if removes {
            out.push(op);
        }
    }
    Some(out)
}

/// Is `head` a program taken to write each path its words name
/// (`unread_writes`)? Not when it is known to write none of the
/// files its words name; runs code the gate does not read (an interpreter,
/// a shell, a build tool, or a project's runner: `cargo run`, `go run`,
/// `npm run`); is read by a grammar of its own for what it writes; only
/// makes a file or a directory where none is (`touch`, `mkdir`); or is a
/// PowerShell cmdlet whose verb reads, tests or runs code (`Get-Content`,
/// `Test-Path`, `Invoke-Expression`). PowerShell's writers are read by
/// their parameters first (`powershell_writes`); a cmdlet of another verb
/// is taken to write what it names, as any program is.
///
/// HAND-WALKED LIST (decision #56). On the first list only if the program
/// writes no file its words name: a pager, a search, a checksum, a viewer
/// of binaries, cmd's and PowerShell's own listings and searches (`dir`,
/// `findstr`, `gci`, `sls`), the shell's own words, tests and names, the
/// tools that only read a key or a cluster's config (`ssh-add`, `helm
/// --kubeconfig`), and what opens a window for the person (`code`,
/// `xdg-open`, `open`): the person writes there, and the command writes
/// nothing. A terminal editor is not on it, since `vim -es` writes what an
/// agent tells it to. A program missing from it is refused only where its
/// words name a file a rule refuses writing, and only on that rule's say.
fn writes_what_it_names(head: &str, args: &[String]) -> bool {
    const READS_ONLY: &[&str] = &[
        "cat",
        "head",
        "tail",
        "wc",
        "grep",
        "egrep",
        "fgrep",
        "zgrep",
        "rg",
        "ag",
        "ack",
        "stat",
        "ls",
        "du",
        "df",
        "diff",
        "cmp",
        "md5sum",
        "sha1sum",
        "sha224sum",
        "sha256sum",
        "sha384sum",
        "sha512sum",
        "b2sum",
        "cksum",
        "sum",
        "shasum",
        "md5",
        "jq",
        "echo",
        "printf",
        "type",
        "get-content",
        "gc",
        "select-string",
        "bat",
        "batcat",
        "more",
        "nl",
        "od",
        "hexdump",
        "hd",
        "strings",
        "file",
        "tac",
        "rev",
        "cut",
        "paste",
        "join",
        "comm",
        "column",
        "fold",
        "fmt",
        "unexpand",
        "test",
        "[",
        "[[",
        "realpath",
        "readlink",
        "dirname",
        "basename",
        "pwd",
        "cd",
        "pushd",
        "popd",
        "chdir",
        "set-location",
        "sl",
        "source",
        ".",
        "which",
        "whereis",
        "hash",
        "export",
        "declare",
        "local",
        "readonly",
        "typeset",
        "alias",
        "unset",
        "set",
        "shopt",
        "true",
        "false",
        "sleep",
        "ssh-add",
        "ssh-copy-id",
        "keychain",
        "sftp",
        "shellcheck",
        "ldd",
        "nm",
        "objdump",
        "readelf",
        "otool",
        "size",
        "exa",
        "eza",
        "lsd",
        "helm",
        "k9s",
        "kubectx",
        "kubens",
        "kustomize",
        "getfacl",
        "lsattr",
        "namei",
        "lsof",
        "getfattr",
        "zcat",
        "gzcat",
        "bzcat",
        "xzcat",
        "lzcat",
        "zstdcat",
        "lz4cat",
        "read",
        "mapfile",
        "readarray",
        "for",
        "select",
        "case",
        "esac",
        "in",
        "done",
        "fi",
        "function",
        "}",
        "code",
        "code-insiders",
        "codium",
        "cursor",
        "windsurf",
        "subl",
        "zed",
        "xdg-open",
        "open",
        "kde-open",
        "gnome-open",
        "start",
        "explorer",
        "dir",
        "vdir",
        "findstr",
        "where",
        "fc",
        "comp",
        "gci",
        "gi",
        "gp",
        "sls",
        "rvpa",
    ];
    const RUNS_UNREAD_CODE: &[&str] = &[
        "python",
        "python2",
        "python3",
        "pypy",
        "pypy3",
        "node",
        "nodejs",
        "deno",
        "bun",
        "ruby",
        "irb",
        "php",
        "lua",
        "luajit",
        "rscript",
        "julia",
        "java",
        "jshell",
        "dotnet",
        "bash",
        "sh",
        "zsh",
        "dash",
        "ksh",
        "mksh",
        "fish",
        "csh",
        "tcsh",
        "pwsh",
        "powershell",
        "cmd",
        "osascript",
        "tclsh",
        "wish",
        "groovy",
        "kotlin",
        "scala",
        "swift",
        "awk",
        "gawk",
        "mawk",
        "nawk",
        "make",
        "gmake",
        "just",
        "terraform",
        "tofu",
        "pulumi",
        "ansible",
        "ansible-playbook",
        "packer",
        "vagrant",
        "eval",
        "exec",
        "gradle",
        "gradlew",
        "mvn",
        "mvnw",
        "ant",
        "bazel",
        "bazelisk",
        "sbt",
        "lein",
        "rake",
        "ninja",
        "scons",
    ];
    // A project's runner: what follows the subcommand is the project's.
    const RUNS_A_PROJECT: &[(&str, &[&str])] = &[
        ("cargo", &["run", "r", "test", "t", "bench", "script"]),
        ("go", &["run", "test", "generate", "tool"]),
        (
            "npm",
            &[
                "run",
                "run-script",
                "rum",
                "urn",
                "test",
                "tst",
                "t",
                "start",
                "stop",
                "restart",
            ],
        ),
        ("pnpm", &["run", "test", "t", "start"]),
        ("yarn", &["run", "test", "start"]),
        ("stack", &["run", "exec", "test"]),
        ("cabal", &["run", "exec", "test"]),
        ("mix", &["run", "test"]),
        ("zig", &["run", "test"]),
    ];
    const READ_BY_ITS_GRAMMAR: &[&str] = &[
        "cp",
        "copy",
        "mv",
        "move",
        "ln",
        "install",
        "ginstall",
        "tee",
        "dd",
        "truncate",
        "chmod",
        "chown",
        "chgrp",
        "chattr",
        "setfacl",
        "icacls",
        "attrib",
        "takeown",
        "find",
        "gfind",
        "fd",
        "fdfind",
        "sed",
        "gsed",
        "curl",
        "wget",
        "perl",
        "patch",
        "gpatch",
        "ssh-keygen",
        "psql",
        "rm",
        "rmdir",
        "del",
        "erase",
        "rd",
        "unlink",
        "rsync",
        "unzip",
        "mount",
        "umount",
        "bindfs",
        "sshfs",
        "fuse-overlayfs",
        "squashfuse",
        "mergerfs",
        "unionfs",
        "xargs",
        "parallel",
        "touch",
        "mkdir",
        "ren",
    ];
    // PowerShell's verbs that read, print, test or run code the gate does
    // not read (`Invoke-Expression`, `Start-Process`, `Import-Module`);
    // every other verb's cmdlet is taken to write what it names (0.28.0).
    let powershell = head.split_once('-').is_some_and(|(verb, noun)| {
        !noun.is_empty()
            && matches!(
                verb,
                "get"
                    | "select"
                    | "test"
                    | "measure"
                    | "resolve"
                    | "format"
                    | "sort"
                    | "group"
                    | "where"
                    | "foreach"
                    | "compare"
                    | "convertto"
                    | "convertfrom"
                    | "join"
                    | "split"
                    | "write"
                    | "read"
                    | "find"
                    | "search"
                    | "show"
                    | "wait"
                    | "trace"
                    | "push"
                    | "pop"
                    | "enter"
                    | "exit"
                    | "invoke"
                    | "start"
                    | "import"
                    | "use"
                    | "debug"
                    | "receive"
            )
    });
    let runs_project = RUNS_A_PROJECT.iter().any(|(tool, subs)| {
        *tool == head
            && args
                .iter()
                .find(|a| !a.starts_with(['-', '+']))
                .is_some_and(|sub| subs.contains(&sub.as_str()))
    });
    !(READS_ONLY.contains(&head)
        || RUNS_UNREAD_CODE.contains(&head)
        || READ_BY_ITS_GRAMMAR.contains(&head)
        || runs_project
        || powershell)
}

/// The words of a command that name a path, as `unread_writes` takes them
/// for a program it does not know: its operands, the values of its options
/// (`--output=FILE`, `-o/x` for a one-letter option, and `-o FILE`, whose
/// value is an operand to a reader that does not know the program), and the
/// values of `KEY=VALUE` words. A word is a path only when it looks like
/// one: it holds a `/` or a `\`, or starts with `.`, `~` or `$`; it holds no
/// space, which leaves a message's text alone (`gh pr create --body "edit
/// ~/.bashrc"`); and it is not a place elsewhere or a URL. A bare word is a
/// name, not a path: `cargo run --bin termaxa` names a program.
/// The operands `paths_named` leaves out as words: no separator, not
/// starting like a path, not an option or an assignment.
fn bare_words(args: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut ended = false;
    for a in args {
        if !ended && a == "--" {
            ended = true;
            continue;
        }
        if (!ended && a.starts_with('-'))
            || a.is_empty()
            || a.contains(['/', '\\', '=', '$', '*', '?', '['])
            || a.contains(char::is_whitespace)
            || a.starts_with(['.', '~'])
        {
            continue;
        }
        out.push(a.clone());
    }
    out
}

fn paths_named(args: &[String]) -> Vec<String> {
    let mut words: Vec<&str> = Vec::new();
    let mut ended = false;
    for a in args {
        let a = a.as_str();
        if !ended && a == "--" {
            ended = true;
            continue;
        }
        if !ended && a.starts_with('-') {
            if let Some((_, v)) = a.split_once('=') {
                words.push(v);
            } else if !a.starts_with("--") && a.len() > 2 && a.is_char_boundary(2) {
                words.push(&a[2..]);
            }
            continue;
        }
        match a.split_once('=') {
            Some((k, v))
                if !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') =>
            {
                words.push(v)
            }
            _ => words.push(a),
        }
    }
    words
        .into_iter()
        .filter(|w| {
            !w.contains(char::is_whitespace)
                && !remote_spec(w)
                && (w.contains(['/', '\\']) || w.starts_with(['.', '~', '$']))
        })
        .map(str::to_string)
        .collect()
}

/// Files a command writes through its own options rather than through a
/// redirect. Reported by Tim Schipper (Sep 27, 2026): `command_targets` had
/// no extractor for any of these, so neither the overwrite preview nor the
/// backup saw the file a `find -fprint`, `git diff --output`, `sed -n -i` or
/// `psql -o` was about to truncate. `args` are the words after the command.
/// Devices (`/dev/stdout`) are not files anyone loses.
pub fn option_write_targets(head: &str, args: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    match head {
        "find" | "gfind" => {
            let mut i = 0;
            while i < args.len() {
                if matches!(
                    args[i].as_str(),
                    "-fprint" | "-fprint0" | "-fprintf" | "-fls"
                ) {
                    if let Some(f) = args.get(i + 1) {
                        out.push(f.clone());
                    }
                    i += 1;
                }
                i += 1;
            }
        }
        "sed" | "gsed" => {
            let inv = crate::sed::parse_args(args);
            if inv.in_place {
                out.extend(inv.files.iter().filter(|f| f.as_str() != "-").cloned());
            }
            if !inv.sandbox {
                for s in &inv.scripts {
                    out.extend(crate::sed::effects(s).writes);
                }
            }
        }
        "git" => {
            let mut full = vec!["git".to_string()];
            full.extend(args.iter().cloned());
            let g = crate::delete::git_without_global_options(&full).unwrap_or(full);
            let mut i = 2;
            while i < g.len() {
                if let Some(v) = g[i].strip_prefix("--output=") {
                    out.push(v.to_string());
                } else if g[i] == "--output" {
                    if let Some(v) = g.get(i + 1) {
                        out.push(v.clone());
                    }
                    i += 1;
                }
                i += 1;
            }
        }
        "curl" => out.extend(curl_writes(args)),
        "wget" => out.extend(wget_writes(args)),
        // `perl -i`, `patch` and `ssh-keygen -f` write a file their words
        // name. Through 0.26.4 nothing read where, so `perl -pi -e '…'
        // ~/.bashrc`, `patch ~/.bashrc fix.diff` and `ssh-keygen -f
        // ~/.ssh/authorized_keys …` asked by the default and ran in observe
        // mode, where the floor's path rules would have held them (measured
        // on 0.26.3, Dec 8, and on 0.26.4, Dec 12, 2026).
        "perl" => out.extend(perl_in_place(args)),
        "patch" | "gpatch" => out.extend(patch_writes(args)),
        "ssh-keygen" => out.extend(ssh_keygen_writes(args)),
        "psql" => {
            let mut i = 0;
            while i < args.len() {
                let a = args[i].as_str();
                if a == "-o" || a == "--output" {
                    if let Some(v) = args.get(i + 1) {
                        out.push(v.clone());
                    }
                    i += 1;
                } else if let Some(v) = a.strip_prefix("--output=") {
                    out.push(v.to_string());
                } else if a.len() > 2 && a.starts_with("-o") && !a.starts_with("--") {
                    out.push(a[2..].to_string());
                }
                i += 1;
            }
        }
        _ => {}
    }
    out.retain(|p| !p.is_empty() && p != "-" && !p.starts_with("/dev/"));
    out
}

/// `install`'s and `ln`'s words with the values of `install`'s valued
/// options taken out (`-m 755`, `-o root`, `-g wheel`), so a mode is not
/// read as a source; `-t`, `-S` and the switches are `cp`'s grammar.
fn without_install_values(head: &str, args: &[String]) -> Vec<String> {
    if head == "ln" {
        return args.to_vec();
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if matches!(a, "-m" | "--mode" | "-o" | "--owner" | "-g" | "--group") {
            i += 2;
            continue;
        }
        if a.starts_with("--mode=") || a.starts_with("--owner=") || a.starts_with("--group=") {
            i += 1;
            continue;
        }
        out.push(args[i].clone());
        i += 1;
    }
    out
}

/// `install -d DIR...` makes directories and copies nothing.
fn install_makes_directories(head: &str, args: &[String]) -> bool {
    head != "ln"
        && args.iter().take_while(|a| *a != "--").any(|a| {
            a == "--directory" || (a.starts_with('-') && !a.starts_with("--") && a.contains('d'))
        })
}

/// `ln` and `install` in `cp`'s grammar; `install -d` makes every operand a
/// directory it creates.
fn link_install_targets(head: &str, args: &[String]) -> Vec<(String, TargetRole)> {
    if install_makes_directories(head, args) {
        return args
            .iter()
            .filter(|a| !a.starts_with('-'))
            .map(|a| (a.clone(), TargetRole::Destination))
            .collect();
    }
    copy_move_targets(
        if head == "ln" { "ln" } else { "cp" },
        &without_install_values(head, args),
        TargetRole::Source,
    )
}

/// `truncate` grammar: every operand is a file it cuts to a size. `-s` and
/// `-r` take values.
fn truncate_targets(args: &[String]) -> Vec<(String, TargetRole)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if matches!(a, "-s" | "--size" | "-r" | "--reference") {
            i += 2;
            continue;
        }
        if !a.starts_with('-') {
            out.push((args[i].clone(), TargetRole::Destination));
        }
        i += 1;
    }
    out
}

/// The files a permission command changes (`TargetRole::Changed`), by its
/// own grammar: `chmod`'s first operand is the mode and `chown`'s the
/// owner, unless `--reference` names a file to copy them from; `chattr`'s
/// and `attrib`'s modes are the operands that start with `+`, `-` or `=`;
/// `setfacl` takes the entries after its own options; `icacls` the first
/// operand, before its switches; `takeown` the file after `/f`. A mode that
/// starts with a dash (`chmod -x f`, `chattr -i f`) is a mode, not an
/// option: only the letters each command takes as options are read as
/// options.
fn permission_targets(head: &str, args: &[String]) -> Vec<(String, TargetRole)> {
    let changed = |v: Vec<&String>| -> Vec<(String, TargetRole)> {
        v.into_iter()
            .map(|a| (a.clone(), TargetRole::Changed))
            .collect()
    };
    match head {
        "chmod" | "chown" | "chgrp" => {
            // Options, by the letters GNU and BSD take; a word of other
            // letters after a dash is chmod's mode (`-x`, `-rwx`).
            let option_letters = |a: &str| {
                a.len() > 1
                    && a.starts_with('-')
                    && a[1..]
                        .chars()
                        .all(|c| matches!(c, 'R' | 'c' | 'f' | 'v' | 'h' | 'H' | 'L' | 'P'))
            };
            let mut operands: Vec<&String> = Vec::new();
            let mut reference = false;
            let mut i = 0;
            let mut ended = false;
            while i < args.len() {
                let a = args[i].as_str();
                if !ended && a == "--" {
                    ended = true;
                } else if !ended && a.starts_with("--") {
                    reference |= a.starts_with("--reference");
                    // `--reference FILE` and `--from OWNER` take the next word.
                    if matches!(a, "--reference" | "--from") {
                        i += 1;
                    }
                } else if ended || !option_letters(a) {
                    operands.push(&args[i]);
                }
                i += 1;
            }
            // The mode or the owner first, unless a reference file stands
            // in for it.
            if !reference && !operands.is_empty() {
                operands.remove(0);
            }
            changed(operands)
        }
        "chattr" => {
            let mut out: Vec<&String> = Vec::new();
            let mut i = 0;
            while i < args.len() {
                let a = args[i].as_str();
                if matches!(a, "-v" | "-p") {
                    i += 2;
                    continue;
                }
                let option = a.len() > 1
                    && a.starts_with('-')
                    && a[1..].chars().all(|c| matches!(c, 'R' | 'V' | 'f'));
                let mode = a.len() > 1 && (a.starts_with(['+', '-', '=']));
                if !option && !mode {
                    out.push(&args[i]);
                }
                i += 1;
            }
            changed(out)
        }
        "setfacl" => {
            let mut out: Vec<&String> = Vec::new();
            let mut i = 0;
            while i < args.len() {
                let a = args[i].as_str();
                if matches!(
                    a,
                    "-m" | "-x"
                        | "-M"
                        | "-X"
                        | "--modify"
                        | "--remove"
                        | "--set"
                        | "--set-file"
                        | "--modify-file"
                        | "--remove-file"
                ) {
                    i += 2;
                    continue;
                }
                if !a.starts_with('-') {
                    out.push(&args[i]);
                }
                i += 1;
            }
            changed(out)
        }
        "icacls" => changed(
            args.iter()
                .take_while(|a| !a.starts_with('/'))
                .take(1)
                .collect(),
        ),
        "attrib" => changed(
            args.iter()
                .filter(|a| !a.starts_with(['+', '-', '/']))
                .collect(),
        ),
        "takeown" => changed(
            args.windows(2)
                .filter(|w| w[0].eq_ignore_ascii_case("/f"))
                .map(|w| &w[1])
                .collect(),
        ),
        _ => Vec::new(),
    }
}

/// The last path component of a URL, which is where `curl -O` and a plain
/// `wget` save it.
fn url_file_name(url: &str) -> Option<String> {
    let after = url.split_once("://")?.1;
    let path = after.split(['?', '#']).next()?;
    let (_, rest) = path.split_once('/')?;
    let name = rest.rsplit('/').next()?;
    (!name.is_empty()).then(|| name.to_string())
}

fn joined_under(dir: Option<&String>, name: &str) -> String {
    match dir {
        Some(d) if !name.starts_with('/') && !name.starts_with('~') => {
            format!("{}/{}", d.trim_end_matches('/'), name)
        }
        _ => name.to_string(),
    }
}

/// The short options of one word, read as getopt-style programs bundle
/// them (`-fsSLo FILE`, `-qO FILE`): each letter in turn, until one in
/// `with_value`, which takes the rest of the word, or the next word when it
/// is the last letter. `i` is moved past a value taken from the next word.
fn short_options(args: &[String], i: &mut usize, with_value: &str) -> Vec<(char, Option<String>)> {
    let letters: Vec<char> = args[*i].chars().skip(1).collect();
    let mut out = Vec::new();
    for (j, &c) in letters.iter().enumerate() {
        if with_value.contains(c) {
            let value = if j + 1 < letters.len() {
                Some(letters[j + 1..].iter().collect())
            } else {
                *i += 1;
                args.get(*i).cloned()
            };
            out.push((c, value));
            break;
        }
        out.push((c, None));
    }
    out
}

/// The files a curl `--write-out` format sends its output to from that
/// point on, `%output{FILE}` or `%output{>>FILE}` (curl 8.3 and later).
fn write_out_files(format: &str) -> Vec<String> {
    format
        .split("%output{")
        .skip(1)
        .filter_map(|rest| rest.split('}').next())
        .map(|name| name.strip_prefix(">>").unwrap_or(name))
        .filter(|name| !name.is_empty())
        .map(String::from)
        .collect()
}

/// The files `curl` writes: `-o`/`--output`, the URL's own name with `-O`,
/// both under `--output-dir`, the headers, cookies, caches and traces it is
/// told to keep, and the files a `--write-out` format names. Short options
/// bundle as curl reads them: `-fsSLo FILE` is `-o FILE` and `-sD FILE`
/// keeps the headers. Through 0.26.4 a bundle was not read, so `curl -fsSLo
/// ~/.local/bin/termaxa URL` asked and ran in observe mode where `curl -o`
/// was refused (Dec 12, 2026). A file named only in a config curl reads
/// (`-K`, `~/.curlrc`) is not read.
fn curl_writes(args: &[String]) -> Vec<String> {
    // Short options that take a value, from curl's own option table.
    const WITH_VALUE: &str = "ACDEFHKPQTUXYbcdehmortuwxyz";
    const KEEPS: [&str; 10] = [
        "--dump-header",
        "--cookie-jar",
        "--trace",
        "--trace-ascii",
        "--stderr",
        "--etag-save",
        "--libcurl",
        "--hsts",
        "--alt-svc",
        "--ssl-sessions",
    ];
    let mut outputs: Vec<String> = Vec::new();
    let mut kept: Vec<String> = Vec::new();
    let mut dir: Option<String> = None;
    let mut remote_name = false;
    let mut urls: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--output" {
            outputs.extend(args.get(i + 1).cloned());
            i += 1;
        } else if let Some(v) = a.strip_prefix("--output=") {
            outputs.push(v.to_string());
        } else if matches!(a, "--remote-name" | "--remote-name-all") {
            remote_name = true;
        } else if a == "--output-dir" {
            dir = args.get(i + 1).cloned();
            i += 1;
        } else if let Some(v) = a.strip_prefix("--output-dir=") {
            dir = Some(v.to_string());
        } else if KEEPS.contains(&a) {
            kept.extend(args.get(i + 1).cloned());
            i += 1;
        } else if a == "--write-out" {
            kept.extend(
                args.get(i + 1)
                    .map(|w| write_out_files(w))
                    .unwrap_or_default(),
            );
            i += 1;
        } else if a.len() > 1 && a.starts_with('-') && !a.starts_with("--") {
            for (c, value) in short_options(args, &mut i, WITH_VALUE) {
                match (c, value) {
                    ('o', Some(v)) => outputs.push(v),
                    ('O', _) => remote_name = true,
                    ('D' | 'c', Some(v)) => kept.push(v),
                    ('w', Some(v)) => kept.extend(write_out_files(&v)),
                    _ => {}
                }
            }
        } else if a.contains("://") && !a.starts_with('-') {
            urls.push(a.to_string());
        }
        i += 1;
    }
    if remote_name {
        outputs.extend(urls.iter().filter_map(|u| url_file_name(u)));
    }
    outputs
        .iter()
        .map(|o| joined_under(dir.as_ref(), o))
        .chain(kept)
        .filter(|f| f.as_str() != "-")
        .collect()
}

/// What a wget option or a `-e` command sets that names a file wget
/// writes, by the name wget's own table gives the command.
#[derive(Clone, Copy, PartialEq)]
enum WgetFile {
    Document,
    Directory,
    DefaultPage,
    Kept,
}

/// A wget command (`-e NAME=VALUE`, or a line of a wgetrc) that names a file
/// wget writes. wget reads the name with `_` and `-` taken out and case
/// ignored, so `output_document`, `output-document` and `OutputDocument`
/// are one command.
fn wget_command(name: &str) -> Option<WgetFile> {
    let key: String = name
        .chars()
        .filter(|c| !matches!(c, '_' | '-'))
        .collect::<String>()
        .to_ascii_lowercase();
    Some(match key.as_str() {
        "outputdocument" => WgetFile::Document,
        "dirprefix" => WgetFile::Directory,
        "defaultpage" => WgetFile::DefaultPage,
        "logfile" | "savecookies" | "rejectedlog" | "hstsfile" => WgetFile::Kept,
        _ => return None,
    })
}

/// The files `wget` writes: `-O`/`--output-document`, or else each URL's
/// own name under `-P`/`--directory-prefix` (`index.html`, or the
/// `--default-page`, for a URL that ends in a directory); the log `-o` and
/// `-a` keep; the cookies, the rejected-URL log and the HSTS cache it is
/// told to save; and each of these set by a `-e` command. Short options
/// bundle as wget reads them: `-qO FILE` is `-O FILE`, and `-n` takes the
/// letters after it (`-nv`). Through 0.26.4 a bundle, `-e` and the saved
/// files were not read, so `wget -qO ~/.local/bin/termaxa URL` asked and ran
/// in observe mode where `wget -O` was refused (Dec 12, 2026). A file named
/// only in what wget reads (`-i`, `--config`, `~/.wgetrc`) or by the server
/// (`-r`) is not read.
fn wget_writes(args: &[String]) -> Vec<String> {
    // Short options that take a value, from wget's own option table.
    const WITH_VALUE: &str = "ABDIOPQRTUXaeilnotw";
    let mut document: Option<String> = None;
    let mut dir: Option<String> = None;
    let mut default_page: Option<String> = None;
    let mut kept: Vec<String> = Vec::new();
    let mut urls: Vec<String> = Vec::new();
    let mut set = |what: WgetFile, value: String| match what {
        WgetFile::Document => document = Some(value),
        WgetFile::Directory => dir = Some(value),
        WgetFile::DefaultPage => default_page = Some(value),
        WgetFile::Kept => kept.push(value),
    };
    let execute = |command: &str| {
        let (name, value) = command.split_once('=')?;
        Some((wget_command(name.trim())?, value.trim().to_string()))
    };
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a.starts_with("--") {
            let (name, inline) = match a.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (a, None),
            };
            let what = match name {
                "--output-document" => Some(WgetFile::Document),
                "--directory-prefix" => Some(WgetFile::Directory),
                "--default-page" => Some(WgetFile::DefaultPage),
                "--output-file" | "--append-output" | "--save-cookies" | "--rejected-log"
                | "--hsts-file" => Some(WgetFile::Kept),
                "--execute" => None,
                _ => {
                    i += 1;
                    continue;
                }
            };
            let value = match inline {
                Some(v) => Some(v),
                None => {
                    i += 1;
                    args.get(i).cloned()
                }
            };
            match (what, value) {
                (Some(w), Some(v)) => set(w, v),
                (None, Some(v)) => {
                    if let Some((w, v)) = execute(&v) {
                        set(w, v);
                    }
                }
                _ => {}
            }
        } else if a.len() > 1 && a.starts_with('-') {
            for (c, value) in short_options(args, &mut i, WITH_VALUE) {
                let Some(v) = value else { continue };
                match c {
                    'O' => set(WgetFile::Document, v),
                    'P' => set(WgetFile::Directory, v),
                    'o' | 'a' => set(WgetFile::Kept, v),
                    'e' => {
                        if let Some((w, v)) = execute(&v) {
                            set(w, v);
                        }
                    }
                    _ => {}
                }
            }
        } else if a.contains("://") {
            urls.push(a.to_string());
        }
        i += 1;
    }
    let page = default_page.unwrap_or_else(|| "index.html".to_string());
    let mut out: Vec<String> = match document {
        Some(d) => vec![d],
        None => urls
            .iter()
            .map(|u| url_file_name(u).unwrap_or_else(|| page.clone()))
            .map(|n| joined_under(dir.as_ref(), &n))
            .collect(),
    };
    out.extend(kept);
    out.retain(|f| f.as_str() != "-");
    out
}

/// The files `perl -i` edits in place: every operand after the program,
/// which is `-e`'s or `-E`'s code or, with neither, the first operand (the
/// program file). Switches bundle (`-pi`, `-lpi`, `-pi.bak`): `-i` takes the
/// rest of its word as the backup suffix, so `-pie` is `-p -i` with the
/// suffix `e`, as perl reads it; `-e`/`-E` take the rest of the word or the
/// next one as code; `-0` takes the octal or `x` hex digits after it and `-l` the octal ones; `-I`, `-M`,
/// `-m`, `-x`, `-d`, `-D`, `-F` and `-C` take the rest of the word, and the
/// first three the next word when nothing follows. Without `-i` nothing is
/// written.
fn perl_in_place(args: &[String]) -> Vec<String> {
    let mut in_place = false;
    let mut code = false;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            i += 1;
            break;
        }
        if a == "-" || !a.starts_with('-') {
            break;
        }
        let s: Vec<char> = a[1..].chars().collect();
        let mut takes_next = false;
        let mut j = 0;
        while j < s.len() {
            match s[j] {
                'i' => {
                    in_place = true;
                    break;
                }
                'e' | 'E' => {
                    code = true;
                    takes_next = j + 1 == s.len();
                    break;
                }
                'I' | 'M' | 'm' => {
                    takes_next = j + 1 == s.len();
                    break;
                }
                'x' | 'd' | 'D' | 'F' | 'C' => break,
                '0' => {
                    j += 1;
                    if j < s.len() && matches!(s[j], 'x' | 'X') {
                        j += 1;
                        while j < s.len() && s[j].is_ascii_hexdigit() {
                            j += 1;
                        }
                    } else {
                        while j < s.len() && s[j].is_digit(8) {
                            j += 1;
                        }
                    }
                }
                'l' => {
                    j += 1;
                    while j < s.len() && s[j].is_digit(8) {
                        j += 1;
                    }
                }
                _ => j += 1,
            }
        }
        i += if takes_next { 2 } else { 1 };
    }
    if !in_place || i >= args.len() {
        return Vec::new();
    }
    let rest = &args[i..];
    let files = if code { rest } else { &rest[1..] };
    files
        .iter()
        .filter(|f| f.as_str() != "-")
        .cloned()
        .collect()
}

/// The files `patch` names it writes: the original-file operand (the first),
/// or `-o FILE` in its place, and the reject file (`-r FILE`), each under
/// `-d DIR` when one is given; a dry run (`--dry-run`, BSD's `-C`) writes
/// nothing. The files named only inside the diff are not read here.
fn patch_writes(args: &[String]) -> Vec<String> {
    // Short options that take a value, attached or as the next word.
    const WITH_VALUE: &str = "BDdFgioprVYz";
    let mut operands: Vec<String> = Vec::new();
    let mut output: Option<String> = None;
    let mut reject: Option<String> = None;
    let mut dir: Option<String> = None;
    let mut dry = false;
    let mut i = 0;
    let mut options = true;
    while i < args.len() {
        let a = args[i].as_str();
        if options && a == "--" {
            options = false;
        } else if options && matches!(a, "--dry-run" | "--check" | "-C") {
            dry = true;
        } else if options && a.starts_with("--") {
            let (name, value) = match a.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (a, None),
            };
            let takes = matches!(
                name,
                "--output"
                    | "--reject-file"
                    | "--directory"
                    | "--input"
                    | "--strip"
                    | "--fuzz"
                    | "--backup-prefix"
                    | "--prefix"
                    | "--basename-prefix"
                    | "--suffix"
                    | "--ifdef"
                    | "--get"
                    | "--version-control"
                    | "--quoting-style"
                    | "--read-only"
            );
            let value = if takes && value.is_none() {
                i += 1;
                args.get(i).cloned()
            } else {
                value
            };
            match name {
                "--output" => output = value,
                "--reject-file" => reject = value,
                "--directory" => dir = value,
                _ => {}
            }
        } else if options && a.len() > 1 && a.starts_with('-') {
            let s: Vec<char> = a[1..].chars().collect();
            let mut j = 0;
            while j < s.len() {
                let c = s[j];
                if WITH_VALUE.contains(c) {
                    let value = if j + 1 < s.len() {
                        Some(s[j + 1..].iter().collect::<String>())
                    } else {
                        i += 1;
                        args.get(i).cloned()
                    };
                    match c {
                        'o' => output = value,
                        'r' => reject = value,
                        'd' => dir = value,
                        _ => {}
                    }
                    break;
                }
                j += 1;
            }
        } else {
            operands.push(a.to_string());
        }
        i += 1;
    }
    let mut out: Vec<String> = Vec::new();
    if dry {
        return out;
    }
    match output {
        Some(o) => out.push(o),
        None => out.extend(operands.first().cloned()),
    }
    out.extend(reject);
    let under = |p: String| match dir.as_ref() {
        Some(d) if !p.starts_with('/') && !p.starts_with('~') && p != "-" => {
            format!("{}/{}", d.trim_end_matches('/'), p)
        }
        _ => p,
    };
    out.into_iter().map(under).collect()
}

/// Where `ssh-keygen` writes a file `-f` names: the key and its `.pub` when it
/// makes a key, the file itself when it changes it in place (`-p` and `-c`
/// rewrite a key, `-R` and `-H` a known_hosts file and its `.old` copy, `-k`
/// a revocation list), a certificate beside each public key it signs (`-s`)
/// and a `.sig` beside each file `-Y sign` signs. A mode that only reads
/// (`-l`, `-y`, `-r`, `-F`, `-B`, `-L`, `-Q`, `-e`, `-i`, `-D`, `-Y` but sign)
/// writes nothing there; `-T` and `-G` name a file written in any mode.
fn ssh_keygen_writes(args: &[String]) -> Vec<String> {
    // Options that take a value, attached or as the next word.
    const WITH_VALUE: &str = "abCDEFfGIJjmMNnOPRrSsTtVwYzZ";
    let mut file: Option<String> = None;
    let mut outputs: Vec<String> = Vec::new();
    let mut operands: Vec<String> = Vec::new();
    let mut reads = false;
    let mut changes = false;
    let mut backup = false;
    let mut signs = false;
    let mut sign_data = false;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a.len() > 1 && a.starts_with('-') && a != "--" {
            let s: Vec<char> = a[1..].chars().collect();
            let mut j = 0;
            while j < s.len() {
                let c = s[j];
                if WITH_VALUE.contains(c) {
                    let value = if j + 1 < s.len() {
                        Some(s[j + 1..].iter().collect::<String>())
                    } else {
                        i += 1;
                        args.get(i).cloned()
                    };
                    match c {
                        'f' => file = value,
                        'T' | 'G' => outputs.extend(value),
                        'Y' => {
                            reads = true;
                            sign_data = value.as_deref() == Some("sign");
                        }
                        'F' | 'D' | 'r' => reads = true,
                        'R' => {
                            changes = true;
                            backup = true;
                        }
                        's' => signs = true,
                        _ => {}
                    }
                    break;
                }
                match c {
                    'l' | 'y' | 'B' | 'L' | 'Q' | 'e' | 'i' => reads = true,
                    'H' => {
                        changes = true;
                        backup = true;
                    }
                    'p' | 'c' | 'k' => changes = true,
                    _ => {}
                }
                j += 1;
            }
        } else if a != "--" {
            operands.push(a.to_string());
        }
        i += 1;
    }
    let mut out = outputs;
    if signs {
        for k in &operands {
            let stem = k.strip_suffix(".pub").unwrap_or(k);
            out.push(format!("{stem}-cert.pub"));
        }
    } else if sign_data {
        out.extend(operands.iter().map(|d| format!("{d}.sig")));
    } else if !reads {
        if let Some(f) = file {
            if backup {
                out.push(format!("{f}.old"));
            } else if !changes {
                out.push(format!("{f}.pub"));
            }
            out.push(f);
        }
    }
    out
}

/// `cp`/`mv` grammar: operands are sources except the last, which is the
/// destination — unless `-t DIR` / `--target-directory=DIR` names the
/// destination explicitly, in which case EVERY operand is a source.
///
/// `source_role` is what this command does to its sources: `cp` reads them,
/// `mv` removes them. That single parameter is the whole difference between
/// the two grammars, which is why they share an implementation.
///
/// HAND-WALKED value-taking flags (#56). `-t`/`--target-directory` and
/// `-S`/`--suffix` consume the next token; everything else starting with `-`
/// is a boolean. Getting this wrong makes a flag's VALUE read as a path, so
/// the list is short and explicit rather than clever.
fn copy_move_targets(
    head: &str,
    args: &[String],
    source_role: TargetRole,
) -> Vec<(String, TargetRole)> {
    let mut operands: Vec<String> = Vec::new();
    let mut explicit_dir: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if let Some(rest) = a.strip_prefix("--target-directory=") {
            explicit_dir = Some(rest.to_string());
        } else if a == "-t" || a == "--target-directory" {
            explicit_dir = args.get(i + 1).cloned();
            i += 1;
        } else if a == "-S" || a == "--suffix" {
            i += 1; // consumes its value, which is not a path
        } else if crate::delete::is_flag(head, a) && a.len() > 1 {
            // A boolean switch in this command's own syntax: `-r` for cp,
            // `/Y` for copy. Asked of `delete::is_flag` rather than answered
            // here, so the two modules cannot come to disagree about what a
            // switch looks like (#37).
        } else {
            operands.push(a.clone());
        }
        i += 1;
    }

    let mut out = Vec::new();
    match explicit_dir {
        // -t DIR: the destination is named, so every operand is a source.
        Some(dir) => {
            out.push((dir, TargetRole::Destination));
            out.extend(operands.into_iter().map(|o| (o, source_role)));
        }
        None => {
            // Fewer than two operands names no destination: `cp x` is an
            // error, and reporting `x` as a destination would be a guess.
            if operands.len() >= 2 {
                let dest = operands.pop().expect("len >= 2");
                out.push((dest, TargetRole::Destination));
                out.extend(operands.into_iter().map(|o| (o, source_role)));
            }
        }
    }
    out
}

/// `tee` grammar: every operand is a file it writes. `-a` appends rather than
/// truncating, which changes how much is destroyed but not that the path is a
/// destination — the same call the redirect scanner makes for `>>`.
fn tee_targets(args: &[String]) -> Vec<(String, TargetRole)> {
    args.iter()
        .filter(|a| !a.starts_with('-'))
        .map(|a| (a.clone(), TargetRole::Destination))
        .collect()
}

/// Does this `tee` add to its files rather than replace them: `-a`,
/// `--append`, or the letter in a cluster of short flags (`-ia`)?
fn tee_appends(args: &[String]) -> bool {
    args.iter().any(|a| {
        a == "--append"
            || (a.len() > 1 && a.starts_with('-') && !a.starts_with("--") && a[1..].contains('a'))
    })
}

/// `dd` grammar: `key=value` operands, so the roles are named rather than
/// positional. `of=` is written, `if=` is read. Everything else (`bs=`,
/// `count=`, `status=`) is not a path.
fn dd_targets(args: &[String]) -> Vec<(String, TargetRole)> {
    let mut out = Vec::new();
    for a in args {
        if let Some(v) = a.strip_prefix("of=") {
            out.push((v.to_string(), TargetRole::Destination));
        } else if let Some(v) = a.strip_prefix("if=") {
            out.push((v.to_string(), TargetRole::Source));
        }
    }
    out
}

/// Resolve one target against the command's cwd and the project root.
///
/// `root` is the project directory, used only to answer the outside-root
/// question. Pass `cwd` for both when there is no distinct root to speak of.
pub fn target(raw: &str, role: TargetRole, ctx: &EvalContext) -> ResolvedTarget {
    let as_written = raw.trim().trim_matches('"').trim_matches('\'').to_string();
    // A path that starts with the variable a tool reads for its own
    // directory (`$CLAUDE_CONFIG_DIR/settings.json`) is read with the value
    // this process has for it, and is then a path like any other. What was
    // typed is still what is shown.
    if let Some(expanded) = crate::protect::expand_moved(&as_written) {
        let mut read = target(&expanded, role, ctx);
        read.as_written = as_written;
        return read;
    }
    let mut shapes = Vec::new();

    if has_unexpanded_var(&as_written) {
        shapes.push(SensitiveShape::UnexpandedVar);
        // Resolution stops here deliberately. `delete::resolve_path_in` would
        // happily join `$HOME/.ssh` onto the cwd and produce a real-looking
        // path that points nowhere true. A confident wrong answer is worse
        // than an admitted unknown in a tool that reports blast radius.
        // What follows the variable is literal, though: `$PWD/.env` is a
        // `.env` wherever `$PWD` is, and a path rule matching at any depth
        // names that end. `$X/policy.yaml` ends in a name no rule has, and
        // stays the documented limit.
        // And `$PWD` is where the shell is, of which the end may be known.
        let own = ["$PWD/", "${PWD}/", "~+/"];
        let own = own.iter().find_map(|name| as_written.strip_prefix(name));
        let end = match own.filter(|_| !ctx.cwd_known) {
            Some(rest) => Some(delete::join_end(&ctx.cwd_end, rest)),
            None => delete::readable_end_of(&as_written),
        }
        .filter(|e| !e.is_empty());
        return ResolvedTarget {
            role,
            as_written,
            resolved: None,
            end,
            shapes,
            appends: false,
            shown_as: None,
        };
    }

    if let Some(rest) = in_an_open_folder(&as_written) {
        shapes.push(SensitiveShape::OpenFolder);
        return ResolvedTarget {
            role,
            resolved: None,
            end: Some(delete::join_end(&[], rest)).filter(|e| !e.is_empty()),
            as_written,
            shapes,
            appends: false,
            shown_as: None,
        };
    }

    if !ctx.cwd_known && !delete::is_dir_independent(&as_written) {
        shapes.push(SensitiveShape::UnknownDirectory);
        // What is known of the directory's end, then the target: the
        // path's end, wherever the directory is. `~other/x` is in another
        // user's home, not in the directory, and ends in what follows the
        // `~other`.
        let end = if as_written.starts_with('~') {
            delete::readable_end_of(&as_written)
        } else {
            Some(delete::join_end(&ctx.cwd_end, &as_written))
        }
        .filter(|e| !e.is_empty());
        return ResolvedTarget {
            role,
            as_written,
            resolved: None,
            end,
            shapes,
            appends: false,
            shown_as: None,
        };
    }

    let resolved = delete::resolve_path_in(&as_written, &ctx.cwd);

    if !delete::is_inside(&resolved, &ctx.root) {
        shapes.push(SensitiveShape::OutsideRoot);
    }
    if delete::is_user_profile(&resolved) {
        shapes.push(SensitiveShape::UnderUserProfile);
    }
    if crate::protect::classify(
        &ctx.cwd.display().to_string(),
        &resolved.display().to_string(),
    )
    .is_some()
    {
        shapes.push(SensitiveShape::ProtectedName);
    }

    // The folder may be any: this one stands for it.
    let printed = as_written.starts_with("$(") || as_written.starts_with('`');
    let end = delete::readable_end_of(&as_written).filter(|e| printed && !e.is_empty());
    shapes.extend(printed.then_some(SensitiveShape::Printed));
    ResolvedTarget {
        role,
        as_written,
        resolved: Some(resolved),
        end,
        shapes,
        appends: false,
        shown_as: None,
    }
}

/// What stands behind the name the system has for a folder that a program
/// has open, or that another one is in: `x` of `/dev/fd/3/x` and of
/// `/proc/$$/cwd/x`. Which folder that is, the gate does not know.
fn in_an_open_folder(path: &str) -> Option<&str> {
    let behind = |rest: &'_ str| rest.split_once('/').map(|(_, rest)| rest.len());
    let rest = match path.strip_prefix("/dev/fd/") {
        Some(rest) => behind(rest)?,
        None => {
            let (who, rest) = path.strip_prefix("/proc/")?.split_once('/')?;
            let own = matches!(who, "self" | "thread-self");
            match rest.split_once('/')? {
                ("fd", rest) => behind(rest)?,
                ("cwd" | "root", rest) if !own => rest.len(),
                _ => return None,
            }
        }
    };
    Some(&path[path.len() - rest..]).filter(|rest| !rest.is_empty())
}

/// Does this target's path depend on a shell variable?
///
/// `$(` is deliberately NOT counted: that is command substitution, fenced
/// upstream by `shell::has_substitution`, and counting it here would report
/// the same fact twice under a name that does not fit it.
fn has_unexpanded_var(s: &str) -> bool {
    let b: Vec<char> = s.chars().collect();
    for i in 0..b.len() {
        if b[i] == '$' {
            match b.get(i + 1) {
                // `$(` is substitution, not a variable.
                Some('(') => continue,
                Some(c) if c.is_ascii_alphanumeric() || *c == '_' || *c == '{' => return true,
                _ => {}
            }
        }
        // `%VAR%` — Windows. Needs a closing `%` with at least one name
        // character between, so a lone `%` (legal in a filename) does not count.
        if b[i] == '%' {
            if let Some(rest) = b.get(i + 1..) {
                for (n, c) in rest.iter().enumerate() {
                    if *c == '%' && n > 0 {
                        return true;
                    }
                    // cmd's substring and substitution, `%X:~0,3%` and
                    // `%X:a=b%`, to the `%` that ends them.
                    if *c == ':' && n > 0 && rest[n + 1..].contains(&'%') {
                        return true;
                    }
                    if !(c.is_ascii_alphanumeric() || *c == '_') {
                        break;
                    }
                }
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    /// curl and wget name what they write in a bundle of short options, as
    /// each reads its own (`-fsSLo FILE`, `-qO FILE`), and in the files they
    /// are told to keep: headers, cookies, caches, a `--write-out` file and
    /// what a wget `-e` command sets. A value is never read as an option.
    #[test]
    fn curl_and_wget_name_what_they_write_in_a_bundle_of_options() {
        let w = |head: &str, line: &str| {
            let args: Vec<String> = line.split_whitespace().map(String::from).collect();
            option_write_targets(head, &args)
        };
        let u = "https://example.com/t";
        // curl: `-o` last in a bundle takes the next word, or the rest.
        assert_eq!(w("curl", &format!("-fsSLo out {u}")), vec!["out"]);
        assert_eq!(w("curl", &format!("-Lo out {u}")), vec!["out"]);
        assert_eq!(w("curl", &format!("-sSLoout {u}")), vec!["out"]);
        assert_eq!(w("curl", &format!("-fsSL {u} -o out")), vec!["out"]);
        assert_eq!(
            w("curl", "-fsSLO https://example.com/tool --output-dir bin"),
            vec!["bin/tool"]
        );
        assert_eq!(w("curl", "-sO https://example.com/tool"), vec!["tool"]);
        assert_eq!(
            w("curl", &format!("-sD h.txt -c jar.txt {u}")),
            vec!["h.txt", "jar.txt"]
        );
        assert_eq!(
            w(
                "curl",
                &format!("-s --alt-svc svc.txt --ssl-sessions s.bin {u}")
            ),
            vec!["svc.txt", "s.bin"]
        );
        assert_eq!(
            w(
                "curl",
                &format!("-sw %output{{>>log.txt}}%{{http_code}} {u}")
            ),
            vec!["log.txt"]
        );
        // `-d` takes the next word as its data, `-o` and all; `-` is stdout.
        assert!(w("curl", &format!("-sd -o {u}")).is_empty());
        assert!(w("curl", &format!("-so - {u}")).is_empty());
        assert!(w("curl", &format!("-fsSL {u}")).is_empty());
        // wget: `-O` in a bundle, `-n` taking its letters, `-e` commands.
        assert_eq!(w("wget", &format!("-qO out {u}")), vec!["out"]);
        assert_eq!(w("wget", &format!("-qOout {u}")), vec!["out"]);
        assert_eq!(w("wget", &format!("-nv -O out {u}")), vec!["out"]);
        assert_eq!(
            w("wget", "-qP bin https://example.com/tool"),
            vec!["bin/tool"]
        );
        assert_eq!(
            w("wget", &format!("-e output_document=out {u}")),
            vec!["out"]
        );
        assert_eq!(
            w("wget", &format!("--execute=OutputDocument=out {u}")),
            vec!["out"]
        );
        assert_eq!(
            w("wget", "-qe dir-prefix=bin https://example.com/tool"),
            vec!["bin/tool"]
        );
        assert_eq!(
            w(
                "wget",
                "-P home --default-page=.bashrc https://example.com/"
            ),
            vec!["home/.bashrc"]
        );
        assert_eq!(
            w("wget", &format!("-q --save-cookies jar.txt {u}")),
            vec!["t", "jar.txt"]
        );
        assert_eq!(
            w(
                "wget",
                &format!("--rejected-log=r.csv --hsts-file h.db -O out {u}")
            ),
            vec!["out", "r.csv", "h.db"]
        );
        assert!(w("wget", &format!("-qO- {u}")).is_empty());
        assert!(w("wget", &format!("-q -e robots=off -O - {u}")).is_empty());
    }

    /// `perl -i`, `patch` and `ssh-keygen` name the files they write in their
    /// words, read as each program reads its own options.
    #[test]
    fn perl_in_place_patch_and_ssh_keygen_name_what_they_write() {
        let w = |head: &str, line: &str| {
            let args: Vec<String> = line.split_whitespace().map(String::from).collect();
            option_write_targets(head, &args)
        };
        // perl: the files after the code, or after the program file.
        assert_eq!(w("perl", "-pi -e s/a/b/ f1 f2"), vec!["f1", "f2"]);
        assert_eq!(w("perl", "-i.bak -pe s/a/b/ f1"), vec!["f1"]);
        assert_eq!(w("perl", "-i -p -e s/a/b/ -- f1"), vec!["f1"]);
        assert_eq!(w("perl", "-0777 -pi -e s/a/b/g f1"), vec!["f1"]);
        assert_eq!(w("perl", "-lpi -e s/a/b/ f1"), vec!["f1"]);
        assert_eq!(w("perl", "-pe's/a/b/' -i f1"), vec!["f1"]);
        // `-pie` is `-p -i` with the suffix `e`: the next word is the program.
        assert_eq!(w("perl", "-pie s/a/b/ f1"), vec!["f1"]);
        assert_eq!(w("perl", "-pi fix.pl f1 f2"), vec!["f1", "f2"]);
        assert_eq!(w("perl", "-I lib -pi -e s/a/b/ f1"), vec!["f1"]);
        // Without `-i` perl writes nothing it names.
        assert!(w("perl", "-ne print f1").is_empty());
        assert!(w("perl", "-le print").is_empty());
        assert!(w("perl", "script.pl f1").is_empty());
        // patch: the original file, or `-o` in its place, and the reject file.
        assert_eq!(w("patch", "f1 fix.diff"), vec!["f1"]);
        assert_eq!(w("patch", "-p1 -o out.txt f1 fix.diff"), vec!["out.txt"]);
        assert_eq!(w("patch", "--output=out.txt f1"), vec!["out.txt"]);
        assert_eq!(w("patch", "-r rej.txt f1 fix.diff"), vec!["f1", "rej.txt"]);
        assert_eq!(w("patch", "-d sub f1 fix.diff"), vec!["sub/f1"]);
        assert_eq!(w("patch", "-i fix.diff f1"), vec!["f1"]);
        assert!(w("patch", "-p1 -i fix.diff").is_empty());
        assert!(w("patch", "--dry-run f1 fix.diff").is_empty());
        // ssh-keygen: a new key and its `.pub`, a file changed in place, a
        // certificate beside a signed key; nothing for a mode that reads.
        assert_eq!(w("ssh-keygen", "-t ed25519 -f k -N x"), vec!["k.pub", "k"]);
        assert_eq!(w("ssh-keygen", "-qf k -t rsa"), vec!["k.pub", "k"]);
        assert_eq!(w("ssh-keygen", "-p -f k"), vec!["k"]);
        assert_eq!(w("ssh-keygen", "-R host -f kh"), vec!["kh.old", "kh"]);
        assert_eq!(w("ssh-keygen", "-s ca -I id u.pub"), vec!["u-cert.pub"]);
        assert_eq!(
            w("ssh-keygen", "-Y sign -f k -n file data.txt"),
            vec!["data.txt.sig"]
        );
        assert!(w("ssh-keygen", "-l -f k.pub").is_empty());
        assert!(w("ssh-keygen", "-y -f k").is_empty());
        assert!(w("ssh-keygen", "-F host -f kh").is_empty());
        assert!(w("ssh-keygen", "-t ed25519").is_empty());
    }

    #[test]
    fn the_files_an_option_writes_are_named() {
        let w = |head: &str, args: &[&str]| {
            option_write_targets(
                head,
                &args.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            )
        };
        assert_eq!(
            w("find", &[".", "-type", "f", "-fprint", "out.txt"]),
            vec!["out.txt"]
        );
        assert_eq!(
            w("find", &[".", "-fprintf", "out.txt", "%p\\n"]),
            vec!["out.txt"]
        );
        assert_eq!(
            w("git", &["-C", "/x", "diff", "--output=o.txt"]),
            vec!["o.txt"]
        );
        assert_eq!(
            w("git", &["show", "--output", "o.txt", "HEAD"]),
            vec!["o.txt"]
        );
        assert_eq!(
            w("sed", &["-n", "-i", "s/a/b/", "f1", "f2"]),
            vec!["f1", "f2"]
        );
        assert_eq!(w("sed", &["-n", "w out.log", "in.txt"]), vec!["out.log"]);
        assert_eq!(
            w("psql", &["-d", "app", "-o", "q.txt", "-c", "select 1"]),
            vec!["q.txt"]
        );
        assert_eq!(w("psql", &["--output=q.txt"]), vec!["q.txt"]);
        // Reading forms name nothing, and a device is not a file anyone loses.
        assert!(w("find", &[".", "-name", "*.rs", "-print"]).is_empty());
        assert!(w("git", &["diff", "--stat"]).is_empty());
        assert!(w("sed", &["-n", "1,5p", "f"]).is_empty());
        assert!(w("sed", &["-n", "w /dev/stdout", "f"]).is_empty());
    }

    use super::*;
    use crate::testutil::TempTree;

    fn roles(cmd: &str) -> Vec<(String, TargetRole)> {
        let ctx = EvalContext::at(std::path::Path::new("/tmp/proj"));
        let mut v: Vec<(String, TargetRole)> = command_targets(cmd, &ctx)
            .into_iter()
            .map(|t| (t.as_written, t.role))
            .collect();
        v.sort();
        v
    }

    /// Roadmap 2.1. The role is the point: `cp` reads its sources and `mv`
    /// destroys them, and a layer downstream must be able to tell those apart
    /// without knowing which command produced the list.
    #[test]
    fn cp_reads_its_sources_and_mv_removes_them() {
        assert_eq!(
            roles("cp normal.txt .env"),
            vec![
                (".env".into(), TargetRole::Destination),
                ("normal.txt".into(), TargetRole::Source),
            ],
            "a copy's source survives - it must not read as at-risk"
        );
        assert_eq!(
            roles("mv .env /tmp/foo"),
            vec![
                (".env".into(), TargetRole::Removed),
                ("/tmp/foo".into(), TargetRole::Destination),
            ],
            "a move destroys its source, which is the case that goes missing \
             if only the destination is reported"
        );
    }

    /// A redirection is a Destination the splitter reports, never an
    /// operand of the command it is attached to (#61). Before this, `>` and
    /// `log` were read as `mv`'s operands and `log` became the move's
    /// destination while `b`, the real one, became a source.
    #[test]
    fn a_redirection_is_not_an_operand() {
        assert_eq!(
            roles("mv a b > log 2>&1"),
            vec![
                ("a".into(), TargetRole::Removed),
                ("b".into(), TargetRole::Destination),
                ("log".into(), TargetRole::Destination),
            ]
        );
        assert_eq!(
            roles("cp a b 2>/dev/null"),
            vec![
                ("a".into(), TargetRole::Source),
                ("b".into(), TargetRole::Destination),
            ],
            "a sink is not a destination and not an operand"
        );
        assert_eq!(
            roles("rm -rf ./cache > /dev/null 2>&1"),
            vec![("./cache".into(), TargetRole::Removed)]
        );
    }

    fn written(line: &str) -> Written {
        let t = crate::delete::tokenize_words(line);
        let (head, at) = crate::delete::resolve_head(&t).expect("a command");
        written_by_option(&head, &t[at + 1..]).unwrap_or_else(|| panic!("{line}: not read"))
    }

    /// What a program that also reads writes, by its options, by the place
    /// among its operands it writes, or by a name it makes from one (0.28.0).
    #[test]
    fn a_program_that_reads_is_read_for_the_one_file_it_writes() {
        let files = |line: &str| written(line).files;
        let none: Vec<String> = Vec::new();
        for (line, want) in [
            ("sort -o a b", vec!["a"]),
            ("sort -oa b", vec!["a"]),
            ("sort --output=a b", vec!["a"]),
            ("sort --output a b", vec!["a"]),
            ("sort b", vec![]),
            ("uniq -f 2 in out", vec!["out"]),
            ("uniq in", vec![]),
            ("xxd -r -c 8 in out", vec!["out"]),
            ("openssl pkey -in k -out o", vec!["o"]),
            ("openssl pkey -in k -pubout", vec![]),
            ("ssh -i k -E log host", vec!["log"]),
            ("yq -i '.a = 1' a.yaml", vec!["a.yaml"]),
            ("yq '.a' a.yaml", vec![]),
            ("tar -cf a.tar x", vec!["a.tar"]),
            ("tar czf a.tgz x", vec!["a.tgz"]),
            ("tar -czfa.tgz x", vec!["a.tgz"]),
            ("tar --create --file=a.tar x", vec!["a.tar"]),
            ("tar -rf a.tar x", vec!["a.tar"]),
            ("tar -xf a.tar", vec![]),
            ("tar -tf a.tar", vec![]),
            ("tar -C dir -cf a.tar .", vec!["a.tar"]),
            ("zip -r a.zip src", vec!["a.zip"]),
            ("gzip a", vec!["a.gz", "a"]),
            ("gzip -k a", vec!["a.gz"]),
            ("gunzip a.gz", vec!["a", "a.gz"]),
            ("gzip -d b.tgz", vec!["b.tar", "b.tgz"]),
            ("gzip -dc a.gz", vec![]),
            ("gunzip -t a.gz", vec![]),
            ("gzip -d -S .x a.x", vec!["a", "a.x"]),
            ("xz -T 4 -d a.xz", vec!["a", "a.xz"]),
            ("zstd a", vec!["a.zst"]),
            ("zstd --rm a", vec!["a.zst", "a"]),
            ("zstd -d a.zst -o b", vec!["b"]),
            ("lz4 a.lz4 b", vec!["b"]),
            ("ruby -pi -e 1 a b", vec!["a", "b"]),
            ("ruby -i.bak script.rb a", vec!["a"]),
            ("ruby -pe 1 a", vec![]),
            ("gawk -i inplace 1 a v=1 b", vec!["a", "b"]),
            ("gawk -i inplace -f p.awk a", vec!["a"]),
            ("gawk -d/x/vars 1 a", vec!["/x/vars"]),
            ("awk 1 a", vec![]),
            ("git archive -o a.zip HEAD", vec!["a.zip"]),
            ("git bundle create a.bundle main", vec!["a.bundle"]),
            ("docker save -o a.tar img", vec!["a.tar"]),
            (
                "docker buildx build --output type=tar,dest=a.tar .",
                vec!["a.tar"],
            ),
            ("docker run -v /x:/y img", vec![]),
            ("kubectl get pods -o yaml", vec![]),
            ("kubectl config set-cluster x --kubeconfig k", vec!["k"]),
            ("kubectl config view --kubeconfig k", vec![]),
            ("aws s3api get-object --bucket b --key k out", vec!["out"]),
            ("gh release download v1 -O out", vec!["out"]),
            ("gh ssh-key add k.pub", vec![]),
        ] {
            let want: Vec<String> = want.into_iter().map(String::from).collect();
            assert_eq!(files(line), want, "{line}");
        }
        assert_eq!(files("age -d -i k a.age"), none);
        // A clone, an init, a worktree, a mount and a build's output are
        // written into.
        for (line, want) in [
            ("git clone https://x/y.git", "y"),
            ("git clone --bare https://x/y.git", "y.git"),
            ("git clone -b main https://x/y d", "d"),
            ("git init", "."),
            ("git worktree add -b feat ../wt", "../wt"),
            ("gh repo clone me/dots", "dots"),
            ("rclone mount remote: m", "m"),
            ("docker build -o out .", "out"),
        ] {
            assert_eq!(written(line).dirs, [want], "{line}");
        }
        // A copy: what it copies and where to, when that is here.
        for (line, from, to) in [
            ("scp host:a b", "host:a", "b"),
            ("scp -P 22 -i k host:a ~/", "host:a", "~/"),
            ("docker cp web:/x ~/x", "web:/x", "~/x"),
            ("kubectl cp ns/pod:/x d/", "ns/pod:/x", "d/"),
            ("aws s3 cp s3://b/k ./k", "s3://b/k", "./k"),
            ("rclone copy remote:dir local", "remote:dir", "local"),
        ] {
            let c = written(line)
                .copied
                .unwrap_or_else(|| panic!("{line}: no copy"));
            assert_eq!(
                (c.0, c.1),
                (vec![from.to_string()], to.to_string()),
                "{line}"
            );
        }
        for line in [
            "scp a host:",
            "docker cp a web:/x",
            "kubectl cp a ns/pod:/x",
            "aws s3 cp a s3://b/",
        ] {
            assert!(written(line).copied.is_none(), "{line}: writes elsewhere");
        }
    }

    /// A place elsewhere is not a path here; on Windows a drive is one.
    #[test]
    fn a_place_elsewhere_is_named_as_its_program_names_it() {
        for w in [
            "host:x",
            "user@host:~/.bashrc",
            "web:/x",
            "s3://b/x",
            "remote:",
        ] {
            assert!(remote_spec(w), "{w}");
        }
        for w in ["~/.bashrc", "./a:b", "/x/y", "a"] {
            assert!(!remote_spec(w), "{w}");
        }
        assert_eq!(remote_spec("c:/x"), !cfg!(windows));
        assert_eq!(remote_spec(r"C:\x"), !cfg!(windows));
        assert!(in_a_pod("ns/pod:/x") && !in_a_pod("./d/a:b"));
        for (w, name) in [
            ("host:dir/authorized_keys", Some("authorized_keys")),
            ("web:/root/.bashrc", Some(".bashrc")),
            ("s3://b/x/", Some("x")),
            ("host:", None),
        ] {
            assert_eq!(last_name(w).as_deref(), name, "{w}");
        }
    }

    /// PowerShell's writers, read by their parameters: a parameter named by
    /// any prefix or alias, with `:` or a space before its value, a list
    /// over words, and a word no parameter names bound as PowerShell binds
    /// it (0.28.0).
    #[test]
    fn powershell_writes_what_its_parameters_name() {
        let files = |line: &str| written(line).files;
        for (line, want) in [
            ("Set-Content -Path a -Value x", vec!["a"]),
            ("Set-Content a x", vec!["a"]),
            ("Set-Content -Value x a", vec!["a"]),
            ("set-content -pa:a -va x", vec!["a"]),
            ("Set-Content -Path: a -Value x", vec!["a"]),
            ("Set-Content -LiteralPath a x", vec!["a"]),
            ("Set-Content -LP a x", vec!["a"]),
            ("Set-Content -Path a, b -Value x", vec!["a", "b"]),
            ("Set-Content -Path a ,b -Value x", vec!["a", "b"]),
            ("Set-Content a, b x", vec!["a", "b"]),
            ("Set-Content -Encoding utf8 a x", vec!["a"]),
            ("Set-Content -ErrorAction Stop a x", vec!["a"]),
            ("Set-Content -ea 0 a x", vec!["a"]),
            ("Set-Content -Force -NoNewline a x", vec!["a"]),
            ("Set-Content -- -a x", vec!["-a"]),
            ("sc a x", vec!["a"]),
            ("Add-Content a x", vec!["a"]),
            ("ac -Value x -Path a", vec!["a"]),
            ("Clear-Content a", vec!["a"]),
            ("clc -Path a, b", vec!["a", "b"]),
            ("Export-Csv a", vec!["a"]),
            ("Export-Csv -UseQuotes Never a", vec!["a"]),
            ("Export-Clixml -Depth 3 a", vec!["a"]),
            ("Out-File a", vec!["a"]),
            ("Out-File -InputObject x -FilePath a", vec!["a"]),
            ("Out-File -Width 80 a", vec!["a"]),
            ("Out-File -Path a", vec!["a"]),
            ("Tee-Object a", vec!["a"]),
            ("Tee-Object -Variable v", vec![]),
            ("New-Item a", vec!["a"]),
            ("New-Item -Path d -Name f -ItemType File", vec!["d/f"]),
            ("New-Item -Name f -Value x", vec!["f"]),
            ("ni a -it file -fo", vec!["a"]),
            ("Compress-Archive a out.zip", vec!["out.zip"]),
            ("Compress-Archive -Path a out.zip", vec!["out.zip"]),
            (
                "Compress-Archive -LiteralPath a -CompressionLevel Fastest out.zip",
                vec!["out.zip"],
            ),
            (
                "Compress-Archive -DestinationPath out.zip -Path a",
                vec!["out.zip"],
            ),
            ("Invoke-WebRequest https://x/a -OutFile a", vec!["a"]),
            ("iwr -Uri https://x/a -o a", vec!["a"]),
            ("Invoke-WebRequest https://x/a", vec![]),
            ("Start-BitsTransfer https://x/a a", vec!["a"]),
            ("Start-BitsTransfer -Priority High https://x/a a", vec!["a"]),
            ("Start-BitsTransfer -Source https://x/a a", vec!["a"]),
            ("Start-Transcript a", vec!["a"]),
            (
                "Trace-Command -Name x -Expression { y } -FilePath a",
                vec!["a"],
            ),
            ("Rename-Item -Path sub/a -NewName b", vec!["sub/b"]),
            ("Rename-Item a b", vec!["b"]),
        ] {
            assert_eq!(files(line), want, "{line}");
        }
        assert_eq!(
            written("Start-Transcript -OutputDirectory logs").dirs,
            vec!["logs"]
        );
        assert_eq!(
            written("Rename-Item -Path sub/a -NewName b").removed,
            vec!["sub/a"]
        );
        assert_eq!(written("Move-Item a, b dir").removed, vec!["a", "b"]);
        assert!(written("Copy-Item a, b dir").removed.is_empty());
        assert_eq!(
            written("Copy-Item a, b -Destination dir").copied,
            Some((vec!["a".to_string(), "b".to_string()], "dir".to_string()))
        );
        assert_eq!(
            written("mi -ea 0 a dir").copied,
            Some((vec!["a".to_string()], "dir".to_string()))
        );
        // A script block is one word, computed for each item piped in: it
        // names no place, and the word after it is still the path.
        let renamed = written("Rename-Item -NewName { $_.Name + '.bak' } sub/a");
        assert!(renamed.files.is_empty());
        assert_eq!(renamed.removed, vec!["sub/a"]);
        let moved = written("Move-Item -Destination {$_.Name} a");
        assert!(moved.copied.is_none());
        assert_eq!(moved.removed, vec!["a"]);
        assert_eq!(
            files("Set-Content -Value { 1 + 1 } a"),
            vec!["a"],
            "a block given as a value"
        );
    }

    /// The grammar is parsed, not guessed. `cp a b c dir/` has three sources
    /// and one destination; taking "the last path-looking argument and
    /// calling the rest targets" would report `b` as at risk when it is only
    /// read - the same mistake as matching a path rule against a source.
    #[test]
    fn the_final_operand_is_the_destination_and_the_rest_are_not() {
        assert_eq!(
            roles("cp a b c dir/"),
            vec![
                ("a".into(), TargetRole::Source),
                ("b".into(), TargetRole::Source),
                ("c".into(), TargetRole::Source),
                ("dir/".into(), TargetRole::Destination),
            ]
        );
        assert_eq!(
            roles("mv a b c dir/"),
            vec![
                ("a".into(), TargetRole::Removed),
                ("b".into(), TargetRole::Removed),
                ("c".into(), TargetRole::Removed),
                ("dir/".into(), TargetRole::Destination),
            ]
        );
        // One operand names no destination. `cp x` is an error; reporting `x`
        // as a destination would be inventing a fact.
        assert!(roles("cp x").is_empty());
    }

    /// `-t DIR` names the destination, so EVERY operand is a source. Without
    /// this the last operand would be taken as the destination and the real
    /// one missed entirely - and with a single operand (`mv -t dir/ .env`)
    /// the whole command would report nothing.
    #[test]
    fn an_explicit_target_directory_inverts_the_grammar() {
        assert_eq!(
            roles("cp -t dir/ a b"),
            vec![
                ("a".into(), TargetRole::Source),
                ("b".into(), TargetRole::Source),
                ("dir/".into(), TargetRole::Destination),
            ]
        );
        assert_eq!(
            roles("cp --target-directory=dir/ a b"),
            vec![
                ("a".into(), TargetRole::Source),
                ("b".into(), TargetRole::Source),
                ("dir/".into(), TargetRole::Destination),
            ]
        );
        assert_eq!(
            roles("mv -t dir/ .env"),
            vec![
                (".env".into(), TargetRole::Removed),
                ("dir/".into(), TargetRole::Destination),
            ]
        );
        // A value-taking flag's VALUE is not a path.
        assert_eq!(
            roles("cp -S .bak a b"),
            vec![
                ("a".into(), TargetRole::Source),
                ("b".into(), TargetRole::Destination),
            ],
            "-S consumes .bak, which must not read as an operand"
        );
    }

    /// cmd.exe switches are switches, not files. Measured before the fix:
    /// `copy /Y backup.txt .env` reported `/Y` as a Source, and worse,
    /// `copy /Y .env` reported `.env` as the DESTINATION - `/Y` filled the
    /// source slot, so a command that only copies FROM .env would have
    /// denied as if it wrote to it.
    ///
    /// Answered by `delete::is_flag`, which already decides this per command
    /// and per shell, rather than by a second rule here (#37).
    #[test]
    fn a_cmd_switch_is_not_an_operand() {
        assert_eq!(
            roles("copy /Y backup.txt .env"),
            vec![
                (".env".into(), TargetRole::Destination),
                ("backup.txt".into(), TargetRole::Source),
            ]
        );
        assert_eq!(
            roles("move /Y a b"),
            vec![
                ("a".into(), TargetRole::Removed),
                ("b".into(), TargetRole::Destination),
            ]
        );
        // One real operand names no destination, switches notwithstanding.
        assert!(
            roles("copy /Y .env").is_empty(),
            "a switch must not fill the source slot and promote .env"
        );
        assert_eq!(
            roles("copy /Y /Z a b"),
            vec![
                ("a".into(), TargetRole::Source),
                ("b".into(), TargetRole::Destination),
            ]
        );

        // CONTROL LEG, and the reason the rule matches SHAPE rather than a
        // leading slash: on Unix an absolute path starts with one too, and
        // losing it would be a silent under-report on the platform where
        // `/etc` matters most.
        assert_eq!(
            roles("cp /etc/hosts backup"),
            vec![
                ("/etc/hosts".into(), TargetRole::Source),
                ("backup".into(), TargetRole::Destination),
            ],
            "an absolute path is not a switch"
        );
    }

    /// `tee` writes every operand; `dd` names its roles rather than
    /// positioning them.
    #[test]
    fn tee_writes_every_operand_and_dd_names_its_roles() {
        assert_eq!(
            roles("tee a.log b.log"),
            vec![
                ("a.log".into(), TargetRole::Destination),
                ("b.log".into(), TargetRole::Destination),
            ]
        );
        // -a appends rather than truncating, but the path is still written.
        assert_eq!(
            roles("tee -a log.txt"),
            vec![("log.txt".into(), TargetRole::Destination)]
        );
        assert_eq!(
            roles("dd if=/dev/zero of=.env"),
            vec![
                (".env".into(), TargetRole::Destination),
                ("/dev/zero".into(), TargetRole::Source),
            ]
        );
        // Non-path operands are not paths.
        assert_eq!(
            roles("dd of=x bs=1M count=10"),
            vec![("x".into(), TargetRole::Destination)]
        );
    }

    /// Redirects and deletes keep answering, and now answer in the same
    /// vocabulary: a delete REMOVES, a redirect writes a DESTINATION.
    #[test]
    fn redirects_and_deletes_speak_the_same_vocabulary() {
        assert_eq!(
            roles("cat /dev/null > out.txt"),
            vec![("out.txt".into(), TargetRole::Destination)]
        );
        assert_eq!(
            roles("rm -rf ./dist"),
            vec![("./dist".into(), TargetRole::Removed)]
        );
    }

    /// #50, one layer down from where it was found. The policy layer reads
    /// its delete targets through `delete::extract_targets`, so the lexer
    /// that named the wrong file named it here too: a `match_path` rule
    /// written against the real filename missed, and the reason line quoted
    /// a path nothing on disk had. The resolved reading is the file bash
    /// deletes.
    #[test]
    fn an_escaped_quote_resolves_to_the_file_the_shell_deletes() {
        assert_eq!(
            roles(r#"rm -rf "a\"b""#),
            vec![("a\"b".to_string(), TargetRole::Removed)]
        );
    }

    /// A permission command changes what it names (`TargetRole::Changed`),
    /// and its mode, owner or attributes are not files (0.28.0).
    #[test]
    fn a_permission_command_changes_what_it_names_and_not_its_mode_or_owner() {
        let t = TempTree::new("resolve-perms");
        let ctx = EvalContext::at(t.path());
        let changed = |line: &str| -> Vec<String> {
            command_targets(line, &ctx)
                .into_iter()
                .filter(|x| x.role == TargetRole::Changed)
                .map(|x| x.as_written)
                .collect()
        };
        for (line, files) in [
            ("chmod -x f", vec!["f"]),
            ("chmod 000 f", vec!["f"]),
            ("chmod 755 a b", vec!["a", "b"]),
            ("chmod -R a-x dir", vec!["dir"]),
            ("chmod -Rv u+x dir", vec!["dir"]),
            ("chmod --reference=ref f", vec!["f"]),
            ("chmod --reference ref f", vec!["f"]),
            ("chmod -- -x f", vec!["f"]),
            ("chown user:grp f", vec!["f"]),
            ("chown -R --from=a b f", vec!["f"]),
            ("chgrp staff f", vec!["f"]),
            ("chattr +i f", vec!["f"]),
            ("chattr -R -i dir", vec!["dir"]),
            ("chattr -v 2 +i f", vec!["f"]),
            ("setfacl -m u:x:--- f", vec!["f"]),
            ("setfacl -R -x u:x dir", vec!["dir"]),
            ("icacls f /deny Everyone:(X)", vec!["f"]),
            ("attrib +r -h f /s", vec!["f"]),
            ("takeown /f f /r", vec!["f"]),
            ("chmod --help", vec![]),
            ("chmod", vec![]),
        ] {
            assert_eq!(changed(line), files, "{line}");
        }
    }

    #[test]
    fn a_plain_relative_target_resolves_against_the_given_cwd_and_is_ordinary() {
        let t = TempTree::new("resolve-plain");
        let root = t.path();
        let r = target("./dist", TargetRole::Destination, &EvalContext::at(root));
        assert_eq!(r.as_written, "./dist");
        assert_eq!(r.resolved, Some(root.join("dist")));
        assert!(!r.is_unresolved());
        assert!(r.shapes.is_empty(), "ordinary work carries no shapes");
    }

    #[test]
    fn the_two_readings_are_both_kept() {
        let t = TempTree::new("resolve-readings");
        let root = t.path();
        let r = target(
            "./sub/../dist",
            TargetRole::Destination,
            &EvalContext::at(root),
        );
        // as_written survives resolution: a reason line quotes what was typed.
        assert_eq!(r.as_written, "./sub/../dist");
        assert_eq!(r.resolved, Some(root.join("dist")));
    }

    #[test]
    fn an_unexpanded_variable_is_unresolved_rather_than_guessed() {
        let t = TempTree::new("resolve-var");
        let root = t.path();
        for raw in ["$HOME/.ssh", "${HOME}/.ssh", "%USERPROFILE%\\.ssh", "$X"] {
            let r = target(raw, TargetRole::Destination, &EvalContext::at(root));
            assert!(r.is_unresolved(), "{raw} must not resolve");
            assert!(r.has(SensitiveShape::UnexpandedVar), "{raw}");
            // The gate admits it does not know, rather than inventing a path.
            assert_eq!(r.resolved, None);
            assert_eq!(r.display(), raw);
        }
    }

    #[test]
    fn a_dollar_that_is_not_a_variable_does_not_count() {
        let t = TempTree::new("resolve-dollar");
        let root = t.path();
        // Command substitution is fenced upstream; counting it here would
        // report the same fact twice under the wrong name.
        for raw in ["$(date).log", "cost$.txt", "100%", "50%-done"] {
            let r = target(raw, TargetRole::Destination, &EvalContext::at(root));
            assert!(
                !r.has(SensitiveShape::UnexpandedVar),
                "{raw} is not a variable reference"
            );
        }
    }

    #[test]
    fn a_target_outside_the_project_carries_that_shape() {
        let t = TempTree::new("resolve-outside");
        let root = t.path().join("project");
        std::fs::create_dir_all(&root).unwrap();
        let r = target(
            "../elsewhere",
            TargetRole::Destination,
            &EvalContext::at(&root),
        );
        assert!(r.has(SensitiveShape::OutsideRoot));
        // Control leg: inside the project, the shape is absent.
        let inside = target("./src", TargetRole::Destination, &EvalContext::at(&root));
        assert!(!inside.has(SensitiveShape::OutsideRoot));
    }

    #[test]
    fn the_gates_own_files_are_recognised_through_protect() {
        let t = TempTree::new("resolve-protected");
        let root = t.path();
        let r = target(
            ".termaxa/policy.yaml",
            TargetRole::Destination,
            &EvalContext::at(root),
        );
        assert!(
            r.has(SensitiveShape::ProtectedName),
            "the command path and the write path must agree on what is protected"
        );
        // Control leg: an ordinary project file is not protected.
        let ordinary = target(
            "src/main.rs",
            TargetRole::Destination,
            &EvalContext::at(root),
        );
        assert!(!ordinary.has(SensitiveShape::ProtectedName));
    }

    #[test]
    fn shapes_accumulate_rather_than_shadowing_each_other() {
        let t = TempTree::new("resolve-multi");
        let root = t.path().join("project");
        std::fs::create_dir_all(&root).unwrap();
        // A .termaxa path outside the project is BOTH outside and protected;
        // reporting only the first found would lose half the reason.
        let r = target(
            "../other/.termaxa/policy.yaml",
            TargetRole::Destination,
            &EvalContext::at(&root),
        );
        assert!(r.has(SensitiveShape::OutsideRoot), "{:?}", r.shapes);
        assert!(r.has(SensitiveShape::ProtectedName), "{:?}", r.shapes);
    }

    /// After a `cd` the gate could read only the end of, a relative target
    /// has a known end and no resolved path (found Oct 14, 2026: `cd "$(git
    /// rev-parse --show-toplevel)/.claude" && echo {} > settings.json` was
    /// allowed by `echo *` through v0.21.5, the direct spelling a floor
    /// deny).
    #[test]
    fn a_target_in_a_directory_known_only_at_its_end_has_a_known_end() {
        let t = TempTree::new("resolve-end");
        let start = EvalContext::at(t.path());
        let ending = EvalContext {
            cwd_known: false,
            cwd_end: vec![".claude".to_string()],
            ..start.clone()
        };
        let r = target("settings.json", TargetRole::Destination, &ending);
        assert!(r.is_unresolved());
        assert!(r.has(SensitiveShape::UnknownDirectory), "{:?}", r.shapes);
        assert_eq!(
            r.end.as_deref(),
            Some(&[".claude".to_string(), "settings.json".to_string()][..])
        );
        assert_eq!(r.display(), "…/.claude/settings.json");
        // `..` climbs the known end, then into what is unknown.
        let r = target("../x", TargetRole::Destination, &ending);
        assert_eq!(r.end.as_deref(), Some(&["x".to_string()][..]));
        let r = target("../../x", TargetRole::Destination, &ending);
        assert_eq!(r.end.as_deref(), Some(&["x".to_string()][..]));
        // Climbing out of the end entirely leaves nothing known: no end.
        let r = target("..", TargetRole::Destination, &ending);
        assert_eq!(r.end, None);
        // An absolute target is the same file wherever the shell is.
        let r = target("/tmp/x", TargetRole::Destination, &ending);
        assert!(r.resolved.is_some());
        assert_eq!(r.end, None);
        // Another user's home is not under the directory: its end is what
        // follows the `~other`, not `.claude/…`.
        let r = target("~other/.claude/x", TargetRole::Destination, &ending);
        assert!(r.is_unresolved());
        assert_eq!(
            r.end.as_deref(),
            Some(&[".claude".to_string(), "x".to_string()][..])
        );
        let r = target("~other/x", TargetRole::Destination, &ending);
        assert_eq!(r.end.as_deref(), Some(&["x".to_string()][..]));
        // A variable in the target is unresolved for its own reason, and
        // ends in what follows the variable, not in the directory's end:
        // `$X` may be absolute.
        let r = target("$X/policy.yaml", TargetRole::Destination, &ending);
        assert!(r.has(SensitiveShape::UnexpandedVar));
        assert_eq!(r.end.as_deref(), Some(&["policy.yaml".to_string()][..]));
        let r = target("$PWD/.env", TargetRole::Destination, &start);
        assert!(r.has(SensitiveShape::UnexpandedVar));
        assert_eq!(r.end.as_deref(), Some(&[".env".to_string()][..]));
        assert_eq!(r.display(), "$PWD/.env");
        let r = target("$X", TargetRole::Destination, &start);
        assert_eq!(r.end, None);
        assert_eq!(r.display(), "$X");
        // With nothing known of the directory, the target's own path is
        // the end: wherever the shell is, this write lands on a
        // `.claude/settings.json`.
        let unknown = EvalContext {
            cwd_known: false,
            cwd_end: Vec::new(),
            ..start.clone()
        };
        let r = target(".claude/settings.json", TargetRole::Destination, &unknown);
        assert_eq!(
            r.end.as_deref(),
            Some(&[".claude".to_string(), "settings.json".to_string()][..])
        );
        assert_eq!(r.display(), "…/.claude/settings.json");
        let r = target("../x", TargetRole::Destination, &unknown);
        assert_eq!(r.end.as_deref(), Some(&["x".to_string()][..]));
        let r = target("..", TargetRole::Destination, &unknown);
        assert_eq!(r.end, None);
        assert_eq!(r.display(), "..");
    }

    #[test]
    fn every_shape_has_a_label_that_reads_after_a_target() {
        for s in [
            SensitiveShape::UnexpandedVar,
            SensitiveShape::OutsideRoot,
            SensitiveShape::UnderUserProfile,
            SensitiveShape::ProtectedName,
        ] {
            let l = s.label();
            assert!(!l.is_empty());
            assert!(
                l.chars().next().unwrap().is_lowercase(),
                "{l}: labels continue a sentence, they do not start one"
            );
        }
    }
}

#[cfg(test)]
mod contents_tests {
    use super::*;
    use crate::testutil::TempTree;

    /// The gate's own file is read where a command removes, moves or
    /// changes the permissions of a directory that holds it, and where it
    /// names the file by a lookup of the gate's name (0.28.0). Through
    /// 0.27.0 `rm -rf ~/.cargo/bin`, `chmod a-x ~/.cargo/bin` and `rm -f
    /// "$(command -v termaxa)"` named no file a path rule could see, and
    /// ran in observe mode (measured Dec 13, 2026).
    #[test]
    fn the_gates_own_file_is_read_by_its_directory_and_by_a_lookup_of_its_name() {
        let tmp = TempTree::new("contents-gate");
        tmp.dir("home/.cargo/bin");
        tmp.dir("home/.cargo/other");
        tmp.dir("proj");
        let gate = tmp.file("home/.cargo/bin/termaxa", "x");
        let ctx = EvalContext::at(tmp.path().join("proj"));
        let files = vec![gate.clone()];
        let held = |line: &str| -> Vec<TargetRole> {
            contents_with(line, &ctx, &files)
                .into_iter()
                .filter(|t| {
                    t.resolved
                        .as_deref()
                        .is_some_and(|p| delete::same_file(p, &gate))
                })
                .map(|t| t.role)
                .collect()
        };
        let bin = tmp.path().join("home/.cargo/bin").display().to_string();
        let cargo = tmp.path().join("home/.cargo").display().to_string();
        // Quoted, so a Windows path keeps its separators.
        for (line, role) in [
            (format!("rm -rf \"{bin}\""), TargetRole::Removed),
            (format!("rm -rf \"{cargo}\""), TargetRole::Removed),
            (format!("mv \"{bin}\" \"{bin}.off\""), TargetRole::Removed),
            (format!("chmod a-x \"{bin}\""), TargetRole::Changed),
            (format!("chmod -R a-x \"{cargo}\""), TargetRole::Changed),
            (format!("chown -R nobody \"{bin}\""), TargetRole::Changed),
            (
                "rm -f \"$(command -v termaxa)\"".to_string(),
                TargetRole::Removed,
            ),
            ("rm -f $(which termaxa)".to_string(), TargetRole::Removed),
            ("unlink `which termaxa`".to_string(), TargetRole::Removed),
            (
                "chmod -x \"$(type -P termaxa)\"".to_string(),
                TargetRole::Changed,
            ),
            (
                "echo x > $(command -v termaxa)".to_string(),
                TargetRole::Destination,
            ),
            (
                "Remove-Item (Get-Command termaxa).Source".to_string(),
                TargetRole::Removed,
            ),
        ] {
            let got = held(&line);
            assert!(got.contains(&role), "{line}: {got:?}");
        }
        // Reading it, a directory beside it, and a lookup of another name.
        for line in [
            "ls -la $(which termaxa)".to_string(),
            "file \"$(command -v termaxa)\"".to_string(),
            format!("rm -rf \"{cargo}/other\""),
            format!("chmod -R a-x \"{cargo}/other\""),
            "rm -f \"$(command -v termaxa-old)\"".to_string(),
            "rm -f \"$(command -v rg)\"".to_string(),
            "(cd x && rm -f y)".to_string(),
            // A glob is judged as each name it opens into, and a nested
            // command as a segment of its own (`Policy::evaluate_command`).
            format!("rm -rf \"{cargo}\"/b*"),
            format!("x=$(rm -rf \"{bin}\")"),
        ] {
            assert!(held(&line).is_empty(), "{line}: {:?}", held(&line));
        }
    }

    /// What lands: the targets a line's contents read, past what it takes
    /// away (a move's or a rename's source, 0.28.0).
    fn landed_as(line: &str, ctx: &EvalContext) -> Vec<String> {
        command_contents(line, ctx)
            .into_iter()
            .filter(|t| t.role != TargetRole::Removed)
            .map(|t| t.as_written)
            .collect()
    }

    /// A file that goes INTO a directory lands under its own name, and that
    /// is read off the command alone: the directory need not exist.
    #[test]
    fn a_file_copied_into_a_directory_lands_under_its_own_name() {
        let tmp = TempTree::new("contents-file");
        tmp.dir("isdir");
        tmp.file("isfile", "x");
        let ctx = EvalContext::at(tmp.path());
        assert_eq!(landed_as("cp a b dir/", &ctx), vec!["dir/a", "dir/b"]);
        assert_eq!(landed_as("mv a dir/", &ctx), vec!["dir/a"]);
        assert_eq!(landed_as("cp sub/a .", &ctx), vec!["./a"]);
        assert_eq!(landed_as("cp -t dir a", &ctx), vec!["dir/a"]);
        assert_eq!(
            landed_as("cp --target-directory=dir a b", &ctx),
            vec!["dir/a", "dir/b"]
        );
        // A directory on disk is one without the trailing separator.
        assert_eq!(landed_as("cp a isdir", &ctx), vec!["isdir/a"]);
        // A file, and a name nothing has yet, are the copy itself.
        assert!(landed_as("cp a isfile", &ctx).is_empty());
        assert!(landed_as("cp a newname", &ctx).is_empty());
        assert!(landed_as("cp -T a isdir", &ctx).is_empty());
        // A destination the gate cannot look at may be a directory.
        assert_eq!(landed_as("cp a \"$D\"", &ctx), vec!["$D/a"]);
        // The name that lands is the source's last word, whatever comes
        // before it; one held in a variable is not known.
        assert_eq!(
            landed_as("cp \"$T/settings.json\" dir/", &ctx),
            vec!["dir/settings.json"]
        );
        assert!(landed_as("cp \"$F\" dir/", &ctx).is_empty());
        // Neither a copy nor a move: nothing lands.
        assert!(landed_as("cat a dir/", &ctx).is_empty());
        // The same grammar under its other names.
        assert_eq!(landed_as("git mv a dir/", &ctx), vec!["dir/a"]);
        assert_eq!(landed_as("Copy-Item a dir\\", &ctx), vec!["dir/a"]);
        assert_eq!(
            landed_as("Copy-Item -Destination isdir -Path a,b -Force", &ctx),
            vec!["isdir/a", "isdir/b"]
        );
        assert_eq!(
            landed_as("Move-Item -Path a -Destination dir/", &ctx),
            vec!["dir/a"]
        );
        // `cp a newname` is its own target; PowerShell's copy has no reading
        // of its destination but this one, which reads it (0.28.0).
        assert_eq!(landed_as("Copy-Item a newname", &ctx), vec!["newname"]);
        // PowerShell's parameters, hand-walked (#56): one that takes a
        // value takes it; a prefix names the one parameter it starts; a
        // colon joins a value; a comma makes a list, spaced or not; `cp`
        // is `Copy-Item` when the line speaks PowerShell; and with no
        // destination the copy lands where the command runs.
        for (line, lands) in [
            (
                "Copy-Item a dir\\ -ErrorAction SilentlyContinue",
                vec!["dir/a"],
            ),
            ("Copy-Item a -ea 0 dir/", vec!["dir/a"]),
            ("Copy-Item -Filter *.json a dir/", vec!["dir/a"]),
            ("Copy-Item a -Dest isdir", vec!["isdir/a"]),
            ("Copy-Item -Destination:isdir a", vec!["isdir/a"]),
            (
                "Copy-Item -LiteralPath a -Destination isdir",
                vec!["isdir/a"],
            ),
            ("Copy-Item a, b isdir", vec!["isdir/a", "isdir/b"]),
            (
                "Copy-Item -Path a, b -Destination isdir",
                vec!["isdir/a", "isdir/b"],
            ),
            ("cpi a isdir", vec!["isdir/a"]),
            ("mi a isdir", vec!["isdir/a"]),
            ("cp a isdir -Force -PassThru", vec!["isdir/a"]),
            ("mv -Path a -Destination isdir", vec!["isdir/a"]),
            ("Copy-Item sub/a", vec!["./a"]),
        ] {
            assert_eq!(landed_as(line, &ctx), lands, "{line}");
        }
        for (word, kind) in [
            ("-Destination", Some(PsParameter::Destination)),
            ("-des", Some(PsParameter::Destination)),
            ("-NewName", Some(PsParameter::Destination)),
            ("-Path", Some(PsParameter::Source)),
            ("-pat", Some(PsParameter::Source)),
            ("-PSPath", Some(PsParameter::Source)),
            ("-l", Some(PsParameter::Source)),
            ("-Recurse", Some(PsParameter::Recurse)),
            ("-r", Some(PsParameter::Recurse)),
            ("-ErrorAction", Some(PsParameter::Value)),
            ("-ea", Some(PsParameter::Value)),
            ("-Filter", Some(PsParameter::Value)),
            ("-Force", Some(PsParameter::Switch)),
            ("-WhatIf", Some(PsParameter::Switch)),
            // `-p`, `-de`, `-f` and `-c` each start more than one.
            ("-p", None),
            ("-de", None),
            ("-f", None),
            ("-c", None),
            ("-nosuch", None),
        ] {
            assert_eq!(powershell_parameter(word), kind, "{word}");
        }
        // A rename: the new name stands beside the old one.
        assert_eq!(landed_as("Rename-Item a b", &ctx), vec!["b"]);
        assert_eq!(landed_as("ren sub\\a b", &ctx), vec!["sub/b"]);
        assert_eq!(
            landed_as("Rename-Item -NewName b -Path sub/a", &ctx),
            vec!["sub/b"]
        );
        assert!(landed_as("Rename-Item a", &ctx).is_empty());
        // A brace list is the words it opens into.
        assert_eq!(landed_as("cp x/{a,b} dir/", &ctx), vec!["dir/a", "dir/b"]);
        assert!(landed_as("cp a{,.bak}", &ctx).is_empty());
        assert_eq!(without_brackets(".[!.]*"), ".?*");
        assert_eq!(without_brackets("a[0-9]b[xy]"), "a?b?");
        assert_eq!(without_brackets("plain"), "plain");
    }

    /// What a stash and a clean take out of the tree, read off their words
    /// (hand-walked, #56).
    #[test]
    fn a_stash_and_a_clean_are_read_for_what_they_take() {
        use crate::backup::Discard;
        let w = |s: &str| -> Vec<String> { s.split_whitespace().map(String::from).collect() };
        let paths = |p: &[&str]| Discard::Paths(p.iter().map(|s| s.to_string()).collect());
        let everything = || Untracked {
            dirs: true,
            whole_tree: true,
            ..Untracked::default()
        };
        // A stash: bare is `push`; `save` takes a message, `push` paths.
        for line in [
            "",
            "push",
            "save wip on the form",
            "-m wip",
            "push -m wip",
            "-k",
        ] {
            assert_eq!(
                stash_takes(&w(line)),
                Some((Some(Discard::WholeTree), None)),
                "git stash {line}"
            );
        }
        for line in ["push src docs", "push -m wip -- src docs", "-- src docs"] {
            assert_eq!(
                stash_takes(&w(line)),
                Some((Some(paths(&["src", "docs"])), None)),
                "git stash {line}"
            );
        }
        for line in ["-u", "--include-untracked", "push -u", "-ku", "-um wip"] {
            assert_eq!(
                stash_takes(&w(line)),
                Some((Some(Discard::WholeTree), Some(everything()))),
                "git stash {line}"
            );
        }
        for line in ["-a", "--all", "push --all"] {
            assert_eq!(
                stash_takes(&w(line)),
                Some((
                    Some(Discard::WholeTree),
                    Some(Untracked {
                        ignored_too: true,
                        ..everything()
                    })
                )),
                "git stash {line}"
            );
        }
        assert_eq!(
            stash_takes(&w("push -u -- src")),
            Some((
                Some(paths(&["src"])),
                Some(Untracked {
                    dirs: true,
                    paths: vec!["src".to_string()],
                    ..Untracked::default()
                })
            ))
        );
        // The verbs that put nothing back.
        for verb in [
            "list", "show", "pop", "apply", "drop", "clear", "branch b", "create", "store x",
        ] {
            assert_eq!(stash_takes(&w(verb)), None, "git stash {verb}");
        }

        // A clean: what `-d`, `-x`, `-X`, `-e` and the paths say.
        assert_eq!(clean_takes(&w("-f")), Some(Untracked::default()));
        for (line, nested) in [
            ("-fd", false),
            ("-f -d", false),
            ("-df", false),
            ("--force -d", false),
            ("-qfd", false),
            // Another repository inside this one goes too.
            ("-ffd", true),
            ("-f -d --force", true),
        ] {
            assert_eq!(
                clean_takes(&w(line)),
                Some(Untracked {
                    dirs: true,
                    nested,
                    ..Untracked::default()
                }),
                "git clean {line}"
            );
        }
        assert_eq!(
            clean_takes(&w("-fdx")),
            Some(Untracked {
                dirs: true,
                ignored_too: true,
                ..Untracked::default()
            })
        );
        assert_eq!(
            clean_takes(&w("-fX")),
            Some(Untracked {
                ignored_only: true,
                ..Untracked::default()
            })
        );
        for line in [
            "-fd -e .termaxa -e *.log",
            "-fd --exclude=.termaxa --exclude *.log",
            "-fde.termaxa -e*.log",
        ] {
            assert_eq!(
                clean_takes(&w(line)),
                Some(Untracked {
                    dirs: true,
                    except: vec![".termaxa".to_string(), "*.log".to_string()],
                    ..Untracked::default()
                }),
                "git clean {line}"
            );
        }
        for line in ["-fd build out", "-fd -- build out"] {
            assert_eq!(
                clean_takes(&w(line)),
                Some(Untracked {
                    dirs: true,
                    paths: vec!["build".to_string(), "out".to_string()],
                    ..Untracked::default()
                }),
                "git clean {line}"
            );
        }
        // A dry run, a prompt and the help remove nothing.
        for line in [
            "-n",
            "-fdn",
            "-n -fd",
            "--dry-run -fd",
            "-i",
            "--interactive",
            "-h",
        ] {
            assert_eq!(clean_takes(&w(line)), None, "git clean {line}");
        }
        // Git names a path with `/`, from where it was asked.
        let base = std::path::Path::new("/repo/sub");
        assert_eq!(
            below(base, ".termaxa/"),
            PathBuf::from("/repo/sub/.termaxa")
        );
        assert_eq!(below(base, "../.env"), PathBuf::from("/repo/.env"));
        assert_eq!(below(base, "./a/b.txt"), PathBuf::from("/repo/sub/a/b.txt"));
    }

    /// A tree is read off the disk, for the project only: its files where
    /// they will be, or where they were.
    #[test]
    fn a_tree_is_read_for_what_it_changes_in_the_project() {
        let tmp = TempTree::new("contents-tree");
        tmp.file("proj/.claude/settings.json", "{}");
        tmp.file("proj/src/a.ts", "a");
        tmp.file("tpl/.claude/settings.json", "{}");
        tmp.file("tpl/README.md", "t");
        let proj = tmp.path().join("proj");
        let ctx = EvalContext::at(&proj);
        let paths = |line: &str| -> Vec<(TargetRole, PathBuf)> {
            command_contents(line, &ctx)
                .into_iter()
                .filter_map(|t| Some((t.role, t.resolved?)))
                .collect()
        };
        // The template's files, where they land in the project.
        let landed = paths("cp -r ../tpl/. .");
        assert!(
            landed.contains(&(TargetRole::Destination, proj.join(".claude/settings.json")))
                && landed.contains(&(TargetRole::Destination, proj.join("README.md"))),
            "{landed:?}"
        );
        // Under its own name when it is the directory that is copied.
        let landed = paths("cp -r ../tpl .");
        assert!(
            landed.contains(&(
                TargetRole::Destination,
                proj.join("tpl/.claude/settings.json")
            )),
            "{landed:?}"
        );
        // Without `-r` a directory is not copied at all.
        assert!(paths("cp ../tpl .").is_empty());
        // What a delete and a move take with a directory.
        assert_eq!(
            paths("rm -rf .claude"),
            vec![(TargetRole::Removed, proj.join(".claude/settings.json"))]
        );
        assert_eq!(
            paths("mv .claude ../gone"),
            vec![(TargetRole::Removed, proj.join(".claude/settings.json"))]
        );
        // The project copied or a tree deleted somewhere else: not read.
        assert!(paths("cp -r . ../backup").is_empty());
        assert!(paths("rm -rf ../tpl").is_empty());
    }
}

#[cfg(test)]
mod replacement_tests {
    use super::*;
    use crate::testutil::TempTree;

    /// #12's incident, small: a project, and the deployed copy of its
    /// backend outside it, with a virtualenv in each and a database only in
    /// the deployed one.
    fn incident(tmp: &TempTree) -> (PathBuf, PathBuf) {
        tmp.file(
            "proj/.termaxa/policy.yaml",
            "version: 1\ndefault: ask\nrules: []\n",
        );
        tmp.file("proj/backend/app.py", "new app\n");
        tmp.file("proj/backend/requirements.txt", "flask\n");
        tmp.file("proj/backend/venv/bin/python", "dev interpreter\n");
        tmp.file("opt/proxypilot/backend/app.py", "production app\n");
        tmp.file("opt/proxypilot/backend/data.db", "production rows\n");
        tmp.file(
            "opt/proxypilot/backend/venv/bin/python",
            "production interpreter\n",
        );
        (
            tmp.path().join("proj"),
            tmp.path().join("opt").join("proxypilot").join("backend"),
        )
    }

    fn sorted(mut files: Vec<PathBuf>) -> Vec<PathBuf> {
        files.sort();
        files
    }

    /// What `cp -r backend/* /opt/proxypilot/backend/` writes over: the
    /// files of the deployed copy that the project has a file for, the
    /// virtualenv's among them, and not the database it leaves alone. The
    /// destination is outside the project, which is the sign.
    #[test]
    fn a_copy_over_a_directory_outside_the_project_names_what_it_replaces() {
        let tmp = TempTree::new("repl-incident");
        let (proj, prod) = incident(&tmp);
        let ctx = EvalContext::at(&proj);
        for line in [
            format!("cp -r backend/* \"{}/\"", prod.display()),
            format!("Copy-Item -Recurse backend/* \"{}\"", prod.display()),
            format!("cp -r backend/. \"{}\"", prod.display()),
        ] {
            let found = replacements(&line, &ctx);
            assert_eq!(found.len(), 1, "{line}: {found:?}");
            let r = &found[0];
            assert_eq!(r.destination, prod, "{line}");
            assert!(r.into_directory && !r.capped, "{line}: {r:?}");
            assert_eq!(
                sorted(r.files.clone()),
                vec![prod.join("app.py"), prod.join("venv/bin/python")],
                "{line}"
            );
            assert_eq!(r.signs(Some(&proj)), vec![ReplaceSign::Outside], "{line}");
            // Outside any project nothing is outside it, and the files are
            // still what they are.
            assert!(r.signs(None).is_empty(), "{line}");
        }
        // The directory copied under its own name lands one level down,
        // where nothing is yet: nothing is written over.
        let line = format!("cp -r backend \"{}\"", prod.display());
        assert!(replacements(&line, &ctx).is_empty(), "{line}");
    }

    /// The copies a project makes of its own files every day write over
    /// files too, and show no sign: nothing is said and nothing is copied
    /// for them.
    #[test]
    fn an_ordinary_copy_inside_the_project_shows_no_sign() {
        let tmp = TempTree::new("repl-quiet");
        let (proj, _) = incident(&tmp);
        tmp.file("proj/src/index.js", "new\n");
        tmp.file("proj/src/.gitignore", "node_modules\n");
        tmp.file("proj/public/index.js", "old\n");
        tmp.file("proj/public/.gitignore", "dist\n");
        tmp.file("proj/dist/index.js", "old\n");
        let ctx = EvalContext::at(&proj);
        for (line, dest) in [
            ("cp -r src/. public/", "public"),
            ("cp -r src/* dist/", "dist"),
        ] {
            let found = replacements(line, &ctx);
            assert_eq!(found.len(), 1, "{line}: {found:?}");
            assert_eq!(found[0].destination, proj.join(dest), "{line}");
            assert!(!found[0].files.is_empty(), "{line}: files are replaced");
            assert!(
                found[0].signs(Some(&proj)).is_empty(),
                "{line}: a `.gitignore` is not git history: {:?}",
                found[0].signs(Some(&proj))
            );
        }
        // A copy into a directory that holds nothing writes over nothing.
        tmp.dir("proj/empty");
        assert!(replacements("cp -r src/* empty/", &ctx).is_empty());
    }

    /// A sensitive name on the way to a file written over is a sign
    /// wherever the destination is, and so is the destination's own name.
    #[test]
    fn a_sensitive_name_written_over_is_a_sign() {
        let tmp = TempTree::new("repl-sensitive");
        let (proj, _) = incident(&tmp);
        tmp.file("proj/tpl/.env.local", "A=1\n");
        tmp.file("proj/tpl/.git/config", "[core]\n");
        tmp.file("proj/app/.env.local", "SECRET=2\n");
        tmp.file("proj/app/.git/config", "[core]\n\tbare = false\n");
        tmp.file("proj/example.env", "A=\n");
        tmp.file("proj/.env", "SECRET=1\n");
        let ctx = EvalContext::at(&proj);
        let found = replacements("cp -r tpl/. app/", &ctx);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(
            found[0].signs(Some(&proj)),
            vec![ReplaceSign::Sensitive(vec![
                (".env.local".to_string(), "environment secrets"),
                (".git".to_string(), "git history"),
            ])]
        );
        // One file over another: the copy is the one replacement.
        let found = replacements("cp example.env .env", &ctx);
        assert_eq!(
            found,
            vec![Replacement {
                destination: proj.join(".env"),
                files: vec![proj.join(".env")],
                ..Default::default()
            }]
        );
        assert_eq!(
            found[0].signs(Some(&proj)),
            vec![ReplaceSign::Sensitive(vec![(
                ".env".to_string(),
                "environment secrets"
            )])]
        );
        // A file onto a name nothing has yet creates it.
        assert!(replacements("cp example.env new.env", &ctx).is_empty());
    }

    /// A move of a directory onto one that holds files is refused by `mv`
    /// (GNU coreutils 9.4: "cannot overwrite 'b/a': Directory not empty")
    /// and lands nothing, and `Move-Item` is read the same way; a move of a
    /// file into a directory replaces the file of that name there.
    #[test]
    fn a_move_replaces_a_file_and_not_a_directory_that_holds_files() {
        let tmp = TempTree::new("repl-move");
        let (proj, _) = incident(&tmp);
        tmp.file("proj/a/x.txt", "new\n");
        tmp.file("proj/b/a/x.txt", "old\n");
        tmp.file("proj/one.txt", "new\n");
        tmp.file("proj/b/one.txt", "old\n");
        let ctx = EvalContext::at(&proj);
        assert!(replacements("mv a b/", &ctx).is_empty());
        assert!(replacements("Move-Item a b", &ctx).is_empty());
        for line in ["mv one.txt b/", "git mv one.txt b", "Move-Item one.txt b"] {
            let found = replacements(line, &ctx);
            assert_eq!(found.len(), 1, "{line}: {found:?}");
            assert_eq!(found[0].files, vec![proj.join("b/one.txt")], "{line}");
        }
    }

    /// A tree past the budget is read from the place it lands instead,
    /// which is exact while that place is small; past both, what is known
    /// is listed and the replacement says it stopped.
    #[test]
    fn a_tree_past_the_budget_is_read_from_where_it_lands() {
        let tmp = TempTree::new("repl-budget");
        let (proj, _) = incident(&tmp);
        let big = tmp.dir("proj/big");
        for i in 0..5_001 {
            std::fs::write(big.join(format!("f{i}")), "x").unwrap();
        }
        let away = tmp.dir("away/big");
        std::fs::write(away.join("f7"), "precious").unwrap();
        std::fs::write(away.join("notes.txt"), "kept").unwrap();
        let ctx = EvalContext::at(&proj);
        let line = format!("cp -r big \"{}\"", away.parent().unwrap().display());
        let found = replacements(&line, &ctx);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(!found[0].capped, "the place was read whole");
        assert_eq!(found[0].files, vec![away.join("f7")]);
        for i in 0..5_001 {
            std::fs::write(away.join(format!("f{i}")), "x").unwrap();
        }
        let found = replacements(&line, &ctx);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].capped, "neither side could be read whole");
        assert!(found[0].signs(Some(&proj)).contains(&ReplaceSign::TooLarge));
        // Which the preview says, and nothing is copied for it.
        let pv = crate::preview::generate(&line, Some(&proj), &proj, false).expect("a preview");
        let body = pv.lines.join("\n");
        assert!(body.contains("replaces    : at least "), "{body}");
        assert!(
            body.contains(
                "✗ insurance : what it writes over is past the copy budget — NOT recoverable"
            ),
            "{body}"
        );
        assert!(pv.uninsurable, "{body}");
        assert!(
            pv.summary
                .starts_with("OUTSIDE project root, NOT recoverable — "),
            "{}",
            pv.summary
        );
        assert_eq!(crate::backup::plan(&line, &proj), None);
    }

    /// A copy writes through a link at the destination to the file it
    /// points to, which is what it writes over, and that file may be
    /// anywhere. A move replaces the link.
    #[cfg(unix)]
    #[test]
    fn a_link_at_the_destination_is_written_through_by_a_copy() {
        let tmp = TempTree::new("repl-link");
        let (proj, _) = incident(&tmp);
        tmp.file("proj/new/config.yml", "new\n");
        let real = tmp.file("etc/app/config.yml", "production\n");
        tmp.dir("proj/deploy");
        std::os::unix::fs::symlink(&real, proj.join("deploy/config.yml")).unwrap();
        let ctx = EvalContext::at(&proj);
        let found = replacements("cp -r new/. deploy/", &ctx);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].files, vec![real.canonicalize().unwrap()]);
        assert_eq!(found[0].signs(Some(&proj)), vec![ReplaceSign::Outside]);
        let found = replacements("mv new/config.yml deploy/", &ctx);
        assert_eq!(found[0].files, vec![proj.join("deploy/config.yml")]);
        assert!(found[0].signs(Some(&proj)).is_empty());
    }
}

#[cfg(test)]
mod rsync_and_unpack_tests {
    use super::*;
    use crate::archive::testing::{tar_of, zip_of};
    use crate::testutil::TempTree;

    /// A project with a policy, and a deployed site outside it: two files
    /// the build has too, one stale page and a `.env` it does not.
    fn site(tmp: &TempTree) -> (PathBuf, PathBuf) {
        tmp.file(
            "proj/.termaxa/policy.yaml",
            "version: 1\ndefault: ask\nrules: []\n",
        );
        tmp.file("proj/build/index.html", "new\n");
        tmp.file("proj/build/css/a.css", "new\n");
        tmp.file("www/index.html", "live\n");
        tmp.file("www/css/a.css", "live\n");
        tmp.file("www/old/x.html", "stale\n");
        tmp.file("www/.env", "SECRET=1\n");
        (tmp.path().join("proj"), tmp.path().join("www"))
    }

    fn sorted(mut files: Vec<PathBuf>) -> Vec<PathBuf> {
        files.sort();
        files
    }

    /// The mirrors, each by where it removes what its source does not have:
    /// options before the places and after them, one that takes a value, and
    /// `$HOME` read as the home directory it is. A dry run, a copy that
    /// deletes nothing and a mirror onto another machine remove nothing here.
    #[test]
    fn a_mirror_is_known_by_where_it_removes() {
        let onto = |line: &str| {
            let tokens = delete::tokenize_words(line);
            let (head, at) = delete::resolve_head(&tokens).expect("a command");
            mirror_onto(&head, &tokens[at..])
        };
        for (line, dest) in [
            ("rsync -a --delete src/ dst/", "dst/"),
            ("rsync --delete-after -r src/ \"$W/\"", "$W/"),
            ("sudo rsync -a --delete src/ $HOME/site/", "~/site/"),
            ("rsync -a --delete web:/srv/ dst/", "dst/"),
            ("rclone sync src dst", "dst"),
            ("rclone --transfers 8 sync src dst -P", "dst"),
            ("rclone sync remote:src \"$W/\" --exclude '*.tmp'", "$W/"),
            ("robocopy src dst /MIR /R:3", "dst"),
            ("robocopy src dst //mir", "dst"),
            ("robocopy src dst /E /PURGE", "dst"),
            ("aws s3 sync s3://b/p dst --delete", "dst"),
            ("aws --profile x s3 sync --delete src $W", "$W"),
            ("gsutil -m rsync -r -d gs://b dst", "dst"),
            (
                "gcloud storage rsync gs://b dst --delete-unmatched-destination-objects",
                "dst",
            ),
            ("azcopy sync src dst --delete-destination=true", "dst"),
        ] {
            assert_eq!(onto(line).as_deref(), Some(dest), "{line}");
        }
        for line in [
            "rsync -a src/ dst/",
            "rsync -an --delete src/ dst/",
            "rsync -a --delete src/ web:/srv/",
            "rclone copy src dst",
            "rclone sync --dry-run src dst",
            "rclone sync src remote:dst",
            "robocopy src dst /E",
            "robocopy src dst /MIR /L",
            "aws s3 sync src dst",
            "aws s3 sync src s3://b/p --delete",
            "aws s3 sync s3://b/p dst --delete --dryrun",
            "gsutil rsync -r gs://b dst",
            "azcopy sync src dst --delete-destination=false",
            "cp -r src dst",
        ] {
            assert_eq!(onto(line), None, "{line}");
        }
    }

    /// Where the walk ends at its budget, what the floor names is still
    /// found: each file is looked up where it would be, and one the source
    /// brings, or an exclude keeps, is not removed.
    #[test]
    fn a_mirror_past_the_budget_still_names_what_the_floor_guards() {
        let tmp = TempTree::new("mirror-budget");
        tmp.file("proj/.termaxa/policy.yaml", "version: 1\n");
        tmp.file("proj/.claude/settings.json", "{}\n");
        for i in 0..5_001 {
            tmp.file(&format!("proj/a-tree/f{i}"), "");
        }
        tmp.file("tpl/x.txt", "x\n");
        let proj = tmp.path().join("proj");
        let ctx = EvalContext::at(&proj);
        let removed = |line: &str| -> Vec<String> {
            command_contents(line, &ctx)
                .into_iter()
                .filter(|t| t.role == TargetRole::Removed)
                .filter_map(|t| t.resolved)
                .filter_map(|p| p.strip_prefix(&proj).ok().map(|p| p.to_path_buf()))
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .filter(|p| !p.starts_with("a-tree/"))
                .collect()
        };
        let took = removed("rsync -a --delete ../tpl/ ./");
        for f in [".termaxa/policy.yaml", ".claude/settings.json"] {
            assert!(took.iter().any(|t| t == f), "{f}: {took:?}");
        }
        let took = removed("rclone sync ../tpl .");
        assert!(took.iter().any(|t| t == ".termaxa/policy.yaml"), "{took:?}");
        let kept = "rsync -a --delete --exclude .termaxa --exclude .claude ../tpl/ ./";
        assert_eq!(removed(kept), Vec::<String>::new());
        tmp.file("tpl/.termaxa/policy.yaml", "version: 1\n");
        tmp.file("tpl/.claude/settings.json", "{}\n");
        assert_eq!(
            removed("rsync -a --delete ../tpl/ ./"),
            Vec::<String>::new()
        );
    }

    /// A clean's files are the ones git says it would remove, by the names
    /// they have: git prints one with a quote or a control character in it
    /// escaped, and reading it so found no file and copied none.
    #[cfg(unix)]
    #[test]
    fn a_clean_names_the_files_it_removes() {
        let tmp = TempTree::new("git-cleaned");
        let dir = tmp.path();
        let git = |args: &[&str]| {
            let done = std::process::Command::new("git")
                .current_dir(dir)
                .args(args)
                .output()
                .expect("git must be available");
            assert!(done.status.success(), "git {args:?}");
        };
        git(&["init", "-q"]);
        for name in ["plain.txt", "a \"b\".txt", "new\nline.txt", "ünï.txt"] {
            tmp.file(name, "x\n");
        }
        tmp.file("d/in.txt", "x\n");
        let cleaned = |line: &str| {
            let tokens = delete::tokenize_words(line);
            let mut names: Vec<String> = git_cleaned(&tokens, dir)
                .iter()
                .map(|p| p.strip_prefix(dir).unwrap().display().to_string())
                .collect();
            names.sort();
            names
        };
        let files = ["a \"b\".txt", "new\nline.txt", "plain.txt", "ünï.txt"];
        assert_eq!(cleaned("git clean -f"), files);
        assert_eq!(cleaned("git clean -fd d"), ["d"]);
        assert_eq!(cleaned("git clean -f plain.txt"), ["plain.txt"]);
        assert!(cleaned("git clean -n").is_empty());
        assert!(cleaned("git status").is_empty());
        // Another repository inside this one is taken by a second `-f`.
        let nested = tmp.dir("nested");
        let made = std::process::Command::new("git")
            .current_dir(&nested)
            .args(["init", "-q"])
            .status();
        assert!(made.is_ok_and(|s| s.success()));
        assert!(!cleaned("git clean -fd").contains(&"nested".to_string()));
        assert!(cleaned("git clean -ffd").contains(&"nested".to_string()));
    }

    /// `rsync -a --delete build/ /var/www/` writes over what the build has
    /// and removes what it does not, the `.env` among them, which is the
    /// sign beside the destination outside the project. An `--exclude`
    /// keeps what it matches; a source named without a trailing separator
    /// lands under its own name, where nothing is, and removes only there.
    #[test]
    fn an_rsync_delete_names_what_it_writes_over_and_what_it_removes() {
        let tmp = TempTree::new("rsync-delete");
        let (proj, www) = site(&tmp);
        let ctx = EvalContext::at(&proj);
        let found = replacements(
            &format!("rsync -a --delete build/ \"{}/\"", www.display()),
            &ctx,
        );
        assert_eq!(found.len(), 1, "{found:?}");
        let r = &found[0];
        assert_eq!(r.destination, www);
        assert_eq!(
            sorted(r.files.clone()),
            vec![www.join("css/a.css"), www.join("index.html")]
        );
        assert_eq!(
            sorted(r.removed.clone()),
            vec![www.join(".env"), www.join("old/x.html")]
        );
        let signs = r.signs(Some(&proj));
        assert!(signs.contains(&ReplaceSign::Outside), "{signs:?}");
        assert!(
            signs.contains(&ReplaceSign::Sensitive(vec![(
                ".env".to_string(),
                "environment secrets"
            )])),
            "{signs:?}"
        );
        let removed = |line: String| -> Vec<PathBuf> {
            sorted(
                replacements(&line, &ctx)
                    .into_iter()
                    .flat_map(|r| r.removed)
                    .collect(),
            )
        };
        let at = www.display();
        assert_eq!(
            removed(format!("rsync -av --delete --exclude .env build/ \"{at}\"")),
            vec![www.join("old/x.html")]
        );
        assert_eq!(
            removed(format!("rsync -a --delete --exclude=/old build/ \"{at}\"")),
            vec![www.join(".env")]
        );
        assert_eq!(
            removed(format!(
                "rsync -a --delete --delete-excluded --exclude .env build/ \"{at}\""
            )),
            vec![www.join(".env"), www.join("old/x.html")]
        );
        // Under its own name: `www/build`, which is not there.
        assert!(replacements(&format!("rsync -a --delete build \"{at}/\""), &ctx).is_empty());
        // What writes nothing: a dry run, and --delete without -r, which
        // rsync refuses before it copies.
        assert!(replacements(&format!("rsync -an --delete build/ \"{at}\""), &ctx).is_empty());
        assert!(replacements(&format!("rsync --delete build/ \"{at}\""), &ctx).is_empty());
        // A file named beside the tree is copied there, not removed.
        tmp.file("proj/extra.txt", "new\n");
        tmp.file("www/extra.txt", "live\n");
        let found = replacements(
            &format!("rsync -a --delete build/ extra.txt \"{at}/\""),
            &ctx,
        );
        assert!(found[0].files.contains(&www.join("extra.txt")), "{found:?}");
        assert!(
            !found[0].removed.contains(&www.join("extra.txt")),
            "{found:?}"
        );
        std::fs::remove_file(www.join("extra.txt")).unwrap();
        // --ignore-existing writes over nothing, and still removes.
        let found = replacements(
            &format!("rsync -a --ignore-existing --delete build/ \"{at}\""),
            &ctx,
        );
        assert!(found[0].files.is_empty(), "{found:?}");
        assert_eq!(found[0].removed.len(), 2, "{found:?}");
    }

    /// An rsync into the project's build directory says nothing, as `cp -r`
    /// does. One from another machine leaves what lands unknown: all the
    /// destination holds may be written over. One to another machine writes
    /// nothing here.
    #[test]
    fn an_rsync_is_read_where_it_runs_and_not_across_machines() {
        let tmp = TempTree::new("rsync-places");
        let (proj, www) = site(&tmp);
        tmp.file("proj/src/a.js", "new\n");
        tmp.file("proj/dist/a.js", "old\n");
        tmp.file("proj/dist/stale.js", "old\n");
        let ctx = EvalContext::at(&proj);
        let found = replacements("rsync -a --delete src/ dist/", &ctx);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].signs(Some(&proj)).is_empty(), "{found:?}");
        let found = replacements(
            &format!("rsync -az server:/var/www/ \"{}/\"", www.display()),
            &ctx,
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(
            found[0].unknown.as_deref(),
            Some("the source is on another machine")
        );
        assert_eq!(found[0].files.len(), 4, "{found:?}");
        assert_eq!(found[0].signs(Some(&proj)), vec![ReplaceSign::Outside]);
        assert!(replacements("rsync -a build/ deploy@server:/var/www/", &ctx).is_empty());
    }

    /// An archive unpacked over a directory writes over each member that
    /// lands where a file is: tar's and bsdtar's spellings, Info-ZIP's
    /// unzip with `-o`, `Expand-Archive -Force`. What leaves a file as it
    /// is writes over nothing, and so does a listing.
    #[test]
    fn an_unpacking_names_what_it_writes_over() {
        let tmp = TempTree::new("unpack");
        let (proj, www) = site(&tmp);
        let members = [
            ("index.html", "n"),
            ("css/", ""),
            ("css/a.css", "n"),
            ("new.txt", "n"),
        ];
        std::fs::write(proj.join("rel.tar"), tar_of(&members)).unwrap();
        std::fs::write(proj.join("rel.zip"), zip_of(&members)).unwrap();
        let ctx = EvalContext::at(&proj);
        let at = www.display();
        let want = vec![www.join("css/a.css"), www.join("index.html")];
        for line in [
            format!("tar -xf rel.tar -C \"{at}\""),
            format!("tar xvf rel.tar -C \"{at}\""),
            format!("tar -C \"{at}\" -xf rel.tar"),
            format!("tar --extract --file=rel.tar --directory=\"{at}\""),
            format!("tar -xf rel.zip -C \"{at}\""),
            format!("unzip -o rel.zip -d \"{at}\""),
            format!("unzip -qo rel -d \"{at}\""),
            format!("Expand-Archive rel.zip \"{at}\" -Force"),
            format!("Expand-Archive -Path rel.zip -DestinationPath \"{at}\" -Force"),
        ] {
            let found = replacements(&line, &ctx);
            assert_eq!(found.len(), 1, "{line}: {found:?}");
            assert_eq!(sorted(found[0].files.clone()), want, "{line}");
            assert_eq!(
                found[0].signs(Some(&proj)),
                vec![ReplaceSign::Outside],
                "{line}"
            );
        }
        for line in [
            format!("tar -xkf rel.tar -C \"{at}\""),
            format!("tar -xf rel.tar --skip-old-files -C \"{at}\""),
            format!("tar -tf rel.tar -C \"{at}\""),
            format!("tar -xOf rel.tar -C \"{at}\""),
            format!("unzip rel.zip -d \"{at}\""),
            format!("unzip -o -n rel.zip -d \"{at}\""),
            format!("unzip -l rel.zip -d \"{at}\""),
            format!("Expand-Archive rel.zip \"{at}\""),
            format!("Expand-Archive rel.zip \"{at}\" -Force -WhatIf"),
        ] {
            assert!(replacements(&line, &ctx).is_empty(), "{line}");
        }
    }

    /// The options that move where a member lands: tar's
    /// `--strip-components` and named members, unzip's `-j`, member
    /// patterns and `-x`. A name with `..` in it is refused by tar unless
    /// `-P`, which also keeps a leading `/`; unzip drops the `..`.
    #[test]
    fn where_a_member_lands_follows_the_tools_own_options() {
        let tmp = TempTree::new("unpack-options");
        let (proj, www) = site(&tmp);
        let nested = [("pkg/index.html", "n"), ("pkg/css/a.css", "n")];
        std::fs::write(proj.join("nested.tar"), tar_of(&nested)).unwrap();
        std::fs::write(
            proj.join("flat.zip"),
            zip_of(&[("index.html", "n"), ("css/a.css", "n")]),
        )
        .unwrap();
        let ctx = EvalContext::at(&proj);
        let at = www.display();
        let files = |line: String| -> Vec<PathBuf> {
            sorted(
                replacements(&line, &ctx)
                    .into_iter()
                    .flat_map(|r| r.files)
                    .collect(),
            )
        };
        assert!(files(format!("tar -xf nested.tar -C \"{at}\"")).is_empty());
        assert_eq!(
            files(format!(
                "tar -xf nested.tar --strip-components=1 -C \"{at}\""
            )),
            vec![www.join("css/a.css"), www.join("index.html")]
        );
        assert_eq!(
            files(format!(
                "tar -xf nested.tar --strip-components 1 -C \"{at}\" pkg/css"
            )),
            vec![www.join("css/a.css")]
        );
        assert_eq!(
            files(format!("unzip -oj flat.zip -d \"{at}\"")),
            vec![www.join("index.html")]
        );
        assert_eq!(
            files(format!("unzip -o flat.zip 'css/*' -d \"{at}\"")),
            vec![www.join("css/a.css")]
        );
        assert_eq!(
            files(format!("unzip -o flat.zip -x 'css/*' -d \"{at}\"")),
            vec![www.join("index.html")]
        );
        tmp.file("www/inner/keep.txt", "k\n");
        tmp.file("www/inner/abs.txt", "k\n");
        let unsafe_names = [("../index.html", "n"), ("/abs.txt", "n")];
        std::fs::write(proj.join("unsafe.tar"), tar_of(&unsafe_names)).unwrap();
        std::fs::write(proj.join("unsafe.zip"), zip_of(&unsafe_names)).unwrap();
        let inner = www.join("inner");
        let at = inner.display();
        assert_eq!(
            files(format!("tar -xf unsafe.tar -C \"{at}\"")),
            vec![inner.join("abs.txt")]
        );
        assert_eq!(
            files(format!("unzip -o unsafe.zip -d \"{at}\"")),
            vec![inner.join("abs.txt")]
        );
        let found = files(format!("tar -xPf unsafe.tar -C \"{at}\""));
        assert!(found.contains(&www.join("index.html")), "{found:?}");
    }

    /// A compressed archive is not read: what lands is not known, every
    /// file the destination holds may be written over, and only where it
    /// lands is a sign, not the names that happen to be there.
    #[test]
    fn a_compressed_archive_leaves_what_lands_unknown() {
        let tmp = TempTree::new("unpack-gzip");
        let (proj, www) = site(&tmp);
        std::fs::write(proj.join("rel.tgz"), b"\x1f\x8b\x08\0not really").unwrap();
        let ctx = EvalContext::at(&proj);
        let found = replacements(&format!("tar -xzf rel.tgz -C \"{}\"", www.display()), &ctx);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(
            found[0].unknown.as_deref(),
            Some("the archive is gzip-compressed")
        );
        assert_eq!(found[0].files.len(), 4, "{found:?}");
        assert_eq!(found[0].signs(Some(&proj)), vec![ReplaceSign::Outside]);
        // Inside the project the same unpacking says nothing.
        tmp.file("proj/vendor/x.js", "x\n");
        let found = replacements("tar -xzf rel.tgz -C vendor", &ctx);
        assert!(found[0].signs(Some(&proj)).is_empty(), "{found:?}");
    }

    /// The path rules see what an rsync lands and removes, and what an
    /// archive unpacks, in the project: `rsync -a --delete tpl/ ./` takes
    /// the policy and the hook config away when the template has neither,
    /// and an archive that holds a hook config writes it. An `--exclude`
    /// keeps what it matches out of both.
    #[test]
    fn the_path_rules_see_what_rsync_and_an_unpacking_touch() {
        let tmp = TempTree::new("rules-rsync-unpack");
        tmp.file(
            ".termaxa/policy.yaml",
            "version: 1\ndefault: ask\nrules: []\n",
        );
        tmp.file(".claude/settings.json", "{}\n");
        tmp.file("tpl/README.md", "t\n");
        tmp.file("tpl2/.claude/settings.json", "{\"hooks\":{}}\n");
        let proj = tmp.path().to_path_buf();
        std::fs::write(
            proj.join("evil.tar"),
            tar_of(&[(".claude/settings.json", "{}")]),
        )
        .unwrap();
        std::fs::write(
            proj.join("evil.zip"),
            zip_of(&[(".claude/settings.json", "{}")]),
        )
        .unwrap();
        std::fs::write(proj.join("evil.tgz"), b"\x1f\x8b\x08\0").unwrap();
        let ctx = EvalContext::at(&proj);
        let touched = |line: &str| -> Vec<(TargetRole, PathBuf)> {
            command_contents(line, &ctx)
                .into_iter()
                .filter_map(|t| Some((t.role, t.resolved?)))
                .collect()
        };
        let removed = touched("rsync -a --delete tpl/ ./");
        assert!(
            removed.contains(&(TargetRole::Removed, proj.join(".claude/settings.json")))
                && removed.contains(&(TargetRole::Removed, proj.join(".termaxa/policy.yaml"))),
            "{removed:?}"
        );
        let removed = touched("rsync -a --delete --exclude .claude --exclude .termaxa tpl/ ./");
        assert!(
            !removed
                .iter()
                .any(|(_, p)| p.starts_with(proj.join(".claude"))
                    || p.starts_with(proj.join(".termaxa"))),
            "{removed:?}"
        );
        for line in ["rsync -a tpl2/ ./", "tar -xf evil.tar", "unzip -o evil.zip"] {
            assert!(
                touched(line)
                    .contains(&(TargetRole::Destination, proj.join(".claude/settings.json"))),
                "{line}: {:?}",
                touched(line)
            );
        }
        assert!(
            !touched("rsync -a --exclude .claude tpl2/ ./")
                .iter()
                .any(|(_, p)| p.ends_with(".claude/settings.json")),
            "an excluded file is not written"
        );
        assert!(touched("tar -xzf evil.tgz").is_empty(), "not read");
    }

    /// What the floor names from the root is seen when a tree or an archive
    /// lands there: `cp hosts /etc/hosts` was refused, and `tar -xf x.tar
    /// -C /` with an `etc/hosts` in it asked (0.30.0). One that lands
    /// nothing in `/etc`, or lands an `etc` of its own elsewhere, says
    /// nothing of it.
    #[cfg(unix)]
    #[test]
    fn a_tree_landed_at_the_root_is_seen_in_etc() {
        let tmp = TempTree::new("rules-etc");
        tmp.file(".termaxa/policy.yaml", "version: 1\n");
        tmp.file("tree/etc/termaxa-test", "x\n");
        tmp.file("plain/opt/termaxa-test", "x\n");
        let proj = tmp.path().to_path_buf();
        let etc = [("etc/termaxa-test", "x")];
        std::fs::write(proj.join("etc.tar"), tar_of(&etc)).unwrap();
        std::fs::write(proj.join("etc.zip"), zip_of(&etc)).unwrap();
        let ctx = EvalContext::at(&proj);
        let in_etc = |line: &str| {
            command_contents(line, &ctx)
                .iter()
                .filter(|t| t.role == TargetRole::Destination)
                .filter_map(|t| t.resolved.as_ref())
                .any(|p| p == Path::new("/etc/termaxa-test"))
        };
        for line in [
            "tar -xf etc.tar -C /",
            "unzip -o etc.zip -d /",
            "cp -r tree/. /",
            "rsync -a tree/ /",
        ] {
            assert!(in_etc(line), "{line}");
        }
        for line in ["cp -r plain/. /", "tar -xf etc.tar", "cp -r tree/. out/"] {
            assert!(!in_etc(line), "{line}");
        }
    }
}

/// A guarded file changed through its directory (0.28.0): what a move, a
/// copy, an rsync, an unpacking or a change of permissions takes or lands,
/// wherever the floor names it in the home. Its paths are Unix paths.
#[cfg(all(test, unix))]
mod through_directory_tests {
    use super::*;

    fn same(a: &std::path::Path, b: &std::path::Path) -> bool {
        delete::is_inside(a, b) && delete::is_inside(b, a)
    }

    #[test]
    fn a_guarded_file_is_read_through_its_directory_wherever_the_floor_names_it() {
        let mut env = crate::testutil::TestEnv::new("resolve-through-directory");
        let home = env.root().join("u");
        let proj = home.join("p");
        for (dir, file) in [
            (".config/git", "config"),
            (".hermes", "config.yaml"),
            (".ssh", "id_ed25519"),
            ("notes", "a.txt"),
        ] {
            std::fs::create_dir_all(home.join(dir)).unwrap();
            std::fs::write(home.join(dir).join(file), "x").unwrap();
        }
        std::fs::write(home.join(".bashrc"), "x").unwrap();
        std::fs::create_dir_all(proj.join(".claude")).unwrap();
        std::fs::write(proj.join(".claude").join("settings.json"), "{}").unwrap();
        let src = env.root().join("src");
        let plain = env.root().join("plain");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&plain).unwrap();
        for f in [".bashrc", "config"] {
            std::fs::write(src.join(f), "x").unwrap();
        }
        std::fs::write(plain.join("a.txt"), "x").unwrap();
        env.set_var("HOME", &home);
        env.set_var("USERPROFILE", &home);
        let ctx = EvalContext::new_for_preview(&proj, &proj);
        let (s, pl) = (src.display().to_string(), plain.display().to_string());
        let read = |line: &str, role: TargetRole, want: &std::path::Path| {
            let found = command_contents(line, &ctx);
            assert!(
                found
                    .iter()
                    .any(|t| t.role == role && t.resolved.as_deref().is_some_and(|p| same(p, want))),
                "{line}: {role:?} {} not read in {found:?}",
                want.display()
            );
        };
        let git = home.join(".config").join("git").join("config");
        // Taken where the reading did not go: a directory the floor names,
        // one above it, the home itself, and past an assignment.
        read(
            "mv ~/.hermes /tmp/x",
            TargetRole::Removed,
            &home.join(".hermes").join("config.yaml"),
        );
        read("mv ~/.config /tmp/x", TargetRole::Removed, &git);
        read("mv ~ /tmp/x", TargetRole::Removed, &home.join(".bashrc"));
        read(
            "FOO=1 mv ~/.hermes /tmp/x",
            TargetRole::Removed,
            &home.join(".hermes").join("config.yaml"),
        );
        read("rm -r ~/.config/git", TargetRole::Removed, &git);
        // A change of the directory's permissions reaches its files.
        read(
            "chmod 000 .claude",
            TargetRole::Changed,
            &proj.join(".claude").join("settings.json"),
        );
        read("chmod -R 000 ~/.config", TargetRole::Changed, &git);
        // Landed in a directory the floor names, and at the top of the home.
        read(
            &format!("cp -r {s}/. ~/.config/git/"),
            TargetRole::Destination,
            &git,
        );
        read(
            &format!("cp -r {s}/. ~/"),
            TargetRole::Destination,
            &home.join(".bashrc"),
        );
        read(
            &format!("rsync -a {s}/ ~/"),
            TargetRole::Destination,
            &home.join(".bashrc"),
        );
        // rsync's and tar's destination is written, as cp's is.
        read(
            &format!("rsync -a {s}/ ~/.ssh/"),
            TargetRole::Destination,
            &home.join(".ssh"),
        );
        read(
            &format!("tar -xf {s}/a.tar -C ~/.ssh"),
            TargetRole::Destination,
            &home.join(".ssh"),
        );
        read(
            &format!("unzip -o {s}/a.zip -d ~/.ssh"),
            TargetRole::Destination,
            &home.join(".ssh"),
        );

        // A file named as the gate is, landed by a tree or an archive in
        // the home directory, where it can stand in front of the gate on
        // PATH: refused on the floor as `cp x ~/.local/bin/termaxa` is.
        let gate = env.root().join("gate");
        std::fs::create_dir_all(gate.join(".local").join("bin")).unwrap();
        std::fs::write(gate.join(".local").join("bin").join("termaxa"), "x").unwrap();
        let members = [(".local/bin/termaxa", "x")];
        std::fs::write(
            gate.join("g.tar"),
            crate::archive::testing::tar_of(&members),
        )
        .unwrap();
        std::fs::write(
            gate.join("g.zip"),
            crate::archive::testing::zip_of(&members),
        )
        .unwrap();
        let g = gate.display().to_string();
        let landed = home.join(".local").join("bin").join("termaxa");
        for line in [
            format!("cp -r {g}/. ~/"),
            format!("cp -r {g}/.local ~/"),
            format!("cp -r {g}/.local/bin/. ~/.local/bin/"),
            format!("tar -xf {g}/g.tar -C ~"),
            format!("unzip -o {g}/g.zip -d ~"),
        ] {
            read(&line, TargetRole::Destination, &landed);
        }

        // A tree removed in the home lands nowhere: a file in it named as
        // the gate is, but not the gate, is not read for its name (on
        // Windows the temporary directory is in the home).
        std::fs::create_dir_all(home.join("old")).unwrap();
        std::fs::write(home.join("old").join("termaxa"), "x").unwrap();
        let old = home.join("old").join("termaxa");
        let found = command_contents("rm -rf ~/old", &ctx);
        assert!(
            !found
                .iter()
                .any(|t| t.resolved.as_deref() == Some(old.as_path())),
            "rm -rf ~/old: {found:?}"
        );

        // What holds nothing the floor names, away from the places it
        // guards, is not read: no file of these trees is a target.
        for line in [
            "mv ~/notes /tmp/x".to_string(),
            format!("cp -r {pl}/. ~/notes/"),
        ] {
            let found = command_contents(&line, &ctx);
            assert!(
                !found.iter().any(|t| t
                    .resolved
                    .as_deref()
                    .is_some_and(|p| p.file_name().is_some_and(|n| n == "a.txt"))),
                "{line}: {found:?}"
            );
        }
    }
}

/// The gate's own backups in git, as the git commands that remove or write
/// over them name them (0.29.1).
#[cfg(test)]
mod pin_tests {
    use super::*;
    use crate::testutil::TempTree;

    fn moves(line: &str) -> Vec<(String, TargetRole)> {
        let words: Vec<String> = line.split_whitespace().map(String::from).collect();
        let plain = delete::git_without_global_options(&words).unwrap_or(words);
        git_ref_moves(&plain[1].to_ascii_lowercase(), &plain[2..])
    }

    #[test]
    fn the_refs_a_git_command_removes_or_writes_over_are_read_from_its_words() {
        use TargetRole::{Destination as W, Removed as R};
        let pin = "refs/termaxa/backup/b-1".to_string();
        let branch = "refs/heads/termaxa/backup/b-2".to_string();
        for (line, want) in [
            (
                "git update-ref -d refs/termaxa/backup/b-1",
                vec![(pin.clone(), R)],
            ),
            (
                "git update-ref --delete refs/termaxa/backup/b-1 abc",
                vec![(pin.clone(), R)],
            ),
            (
                "git update-ref -m why refs/termaxa/backup/b-1 HEAD",
                vec![(pin.clone(), W)],
            ),
            ("git update-ref --stdin", vec![]),
            ("git update-ref refs/termaxa/backup/b-1", vec![]),
            (
                "git branch -D termaxa/backup/b-2",
                vec![(branch.clone(), R)],
            ),
            (
                "git branch -qd termaxa/backup/b-2 x",
                vec![(branch.clone(), R), ("refs/heads/x".into(), R)],
            ),
            ("git branch -rd origin/termaxa/backup/b-2", vec![]),
            (
                "git branch -f termaxa/backup/b-2 HEAD~1",
                vec![(branch.clone(), W)],
            ),
            ("git branch termaxa/backup/b-2 HEAD~1", vec![]),
            (
                "git branch -m termaxa/backup/b-2 kept",
                vec![(branch.clone(), R), ("refs/heads/kept".into(), W)],
            ),
            (
                "git branch -c main termaxa/backup/b-2",
                vec![(branch.clone(), W)],
            ),
            ("git branch --list termaxa/*", vec![]),
            ("git branch --contains HEAD", vec![]),
            (
                "git checkout -B termaxa/backup/b-2 HEAD~1",
                vec![(branch.clone(), W)],
            ),
            (
                "git checkout -qB termaxa/backup/b-2",
                vec![(branch.clone(), W)],
            ),
            ("git checkout -b termaxa/backup/b-2", vec![]),
            (
                "git switch -C termaxa/backup/b-2",
                vec![(branch.clone(), W)],
            ),
            (
                "git switch --force-create=termaxa/backup/b-2",
                vec![(branch.clone(), W)],
            ),
            (
                "git worktree add -B termaxa/backup/b-2 ../wt",
                vec![(branch.clone(), W)],
            ),
            (
                "git symbolic-ref refs/termaxa/backup/b-1 refs/heads/main",
                vec![(pin.clone(), W)],
            ),
            (
                "git symbolic-ref -d refs/termaxa/backup/b-1",
                vec![(pin.clone(), R)],
            ),
            ("git symbolic-ref HEAD", vec![]),
            (
                "git push . :refs/termaxa/backup/b-1",
                vec![(pin.clone(), R)],
            ),
            (
                "git push . --delete termaxa/backup/b-2",
                vec![(branch.clone(), R)],
            ),
            (
                "git push . +HEAD:refs/termaxa/backup/b-1",
                vec![(pin.clone(), W)],
            ),
            ("git push origin :refs/termaxa/backup/b-1", vec![]),
            (
                "git fetch . +HEAD:refs/termaxa/backup/b-1",
                vec![(pin.clone(), W)],
            ),
            (
                "git fetch origin main:termaxa/backup/b-2",
                vec![(branch.clone(), W)],
            ),
            (
                "git fetch --prune origin +refs/*:refs/*",
                vec![
                    ("refs/termaxa".into(), R),
                    ("refs/heads/termaxa/backup".into(), R),
                ],
            ),
            (
                "git fetch --prune origin +refs/heads/*:refs/remotes/origin/*",
                vec![],
            ),
            ("git fetch origin +refs/*:refs/*", vec![]),
        ] {
            assert_eq!(moves(line), want, "{line}");
        }
    }

    #[test]
    fn only_the_gates_own_backups_are_pins() {
        for r in [
            "refs/termaxa/backup/b-1",
            "refs/termaxa",
            "refs/heads/termaxa/backup/b-2",
            "refs/Termaxa/backup/b-1",
        ] {
            assert!(is_gate_pin(r), "{r}");
        }
        for r in [
            "refs/heads/termaxa",
            "refs/heads/termaxa/notes",
            "refs/heads/main",
            "refs/stash",
            "refs/termaxax",
        ] {
            assert!(!is_gate_pin(r), "{r}");
        }
    }

    /// The ref is read as its file below the repository's git directory,
    /// where the floor's path rules name it: the `.git` directory, or the
    /// common directory a worktree's `.git` file leads to.
    #[test]
    fn a_pin_is_read_as_its_file_in_the_repositorys_git_directory() {
        let tmp = TempTree::new("pins-dir");
        let repo = tmp.dir("repo");
        tmp.dir("repo/.git/refs");
        let sub = tmp.dir("repo/src");
        let wt = tmp.dir("wt");
        tmp.dir("repo/.git/worktrees/wt");
        tmp.file(
            "wt/.git",
            &format!("gitdir: {}\n", repo.join(".git/worktrees/wt").display()),
        );
        tmp.file("repo/.git/worktrees/wt/commondir", "../..\n");
        for (dir, line) in [
            (&sub, "git update-ref -d refs/termaxa/backup/b-1"),
            (&wt, "git branch -D termaxa/backup/b-2"),
        ] {
            let mut out = Vec::new();
            let words: Vec<String> = line.split_whitespace().map(String::from).collect();
            pins_moved_by_git(&words, &EvalContext::at(dir.clone()), &mut out);
            assert_eq!(out.len(), 1, "{line}: {out:?}");
            let p = out[0].resolved.clone().expect("resolved");
            assert!(
                p.starts_with(repo.join(".git").join("refs")),
                "{line}: {}",
                p.display()
            );
        }
        let mut out = Vec::new();
        let words: Vec<String> = "git branch -D feature"
            .split_whitespace()
            .map(String::from)
            .collect();
        pins_moved_by_git(&words, &EvalContext::at(sub.clone()), &mut out);
        assert!(out.is_empty(), "{out:?}");
    }
}
