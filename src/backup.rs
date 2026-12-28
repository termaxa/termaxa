use crate::audit::now;
use crate::sql::{Destructive, Step};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

/// The insurance engine.
///
/// Doctrine:
///   - Backups fire BEFORE execution, on enforcement paths only (run, hook).
///   - Never on deny — nothing will execute, nothing needs insuring.
///   - A backup holds everything the line loses, or says what it does not
///     hold (`Taken`), and the caller decides what a command with no copy
///     does. Through 0.30.0 this was best effort and quiet about it: the
///     copy stopped at the first command of a line that had something to
///     copy, and one that failed was an error the hook dropped, so `rm a.txt
///     && rm b.txt` kept `a.txt`, and a delete on a full disk ran with no
///     copy and no word (measured Dec 23, 2026).
///   - Every backup is recorded in an append-only manifest, restorable by id.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupRecord {
    pub id: String,
    pub ts: String,
    /// "git-ref" | "git-stash" | "git-stash-entries" | "pg-dump" | "files",
    /// or "several", whose `data["parts"]` are records of those kinds.
    pub kind: String,
    /// The command this backup insures against.
    pub command: String,
    /// Kind-specific restore data.
    pub data: serde_json::Value,
    /// Human description of what was saved and how restore works.
    pub note: String,
}

/// One thing a command of the line loses that the gate knows how to keep,
/// and the command that loses it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loss {
    pub command: String,
    pub what: What,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum What {
    /// The branches and tags on a remote that a push moves by force or
    /// deletes.
    Remote {
        dir: PathBuf,
        remote: String,
        names: Vec<String>,
    },
    /// A set of refs a push moves by force without naming them (`--all`),
    /// which is not kept.
    RemoteSet { remote: String },
    /// Uncommitted changes to tracked files, which a git command discards.
    Discard {
        dir: PathBuf,
        scope: Discard,
        files: Vec<String>,
    },
    /// Stash entries a git command drops.
    Stash {
        dir: PathBuf,
        dropped: Dropped,
        entries: usize,
    },
    /// What SQL takes from a database, the settings it is read under, and
    /// the command that runs it.
    Database {
        call: Box<crate::pg::Call>,
        steps: Vec<Step>,
    },
    /// Files, for the reason `how` gives. `rebuilt` are the directories a
    /// build rebuilds that are past the copy budget: not copied, and no loss.
    Files {
        how: How,
        paths: Vec<PathBuf>,
        rebuilt: Vec<PathBuf>,
    },
}

/// How a file is lost, which is what a preview says of its copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum How {
    Deleted,
    WrittenOver,
    TerraformState,
}

/// Something a line loses that no copy holds, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Missed {
    pub what: String,
    pub why: String,
}

/// What was taken for a line, and what was not.
#[derive(Debug, Default)]
pub struct Taken {
    pub record: Option<BackupRecord>,
    /// Past the copy budget, or a set nothing pins: known before anything
    /// was tried.
    pub too_large: Vec<Missed>,
    /// Tried, and failed: a full disk, a file that cannot be read, a
    /// database that does not answer.
    pub failed: Vec<Missed>,
}

impl Taken {
    /// What has no copy, in words, or `None` when everything has one.
    pub fn missing(&self) -> Option<String> {
        let all: Vec<&Missed> = self.failed.iter().chain(&self.too_large).collect();
        let first = all.first()?;
        let same: Vec<&str> = all
            .iter()
            .filter(|m| m.why == first.why)
            .map(|m| m.what.as_str())
            .collect();
        let named = same.iter().take(3).copied().collect::<Vec<_>>().join(", ");
        let more = match all.len() - same.len().min(3) {
            0 => String::new(),
            n => format!(" and {n} more"),
        };
        Some(format!(
            "no copy could be made of {named}{more} ({})",
            first.why
        ))
    }
}

/// Everything a line loses that the gate knows how to keep, command by
/// command, the ones inside a POSIX shell's `-c` string among them (#62).
///
/// Takes an explicit `cwd` because it filters candidate paths by whether
/// they are there: resolved against the wrong directory, an insurable
/// command reports as uninsurable and the preview tells a human "not
/// reversible without a backup" about a file that would in fact be copied
/// aside. A preview whose lines are meant to be facts cannot resolve against
/// the process cwd.
///
/// Each segment is judged from the split's own reading of it, never by
/// splitting its text again — a wrapper segment's text splits into the
/// wrapper and its string, without end.
pub fn losses(command: &str, cwd: &Path) -> Vec<Loss> {
    let mut out: Vec<Loss> = Vec::new();
    let loose = crate::words::loosened(command);
    for segment in crate::shell::split_segments_from(command, Some(cwd))
        .iter()
        // A heredoc body line the shell never runs names nothing to insure.
        .filter(|s| !s.body_line && !s.elsewhere)
    {
        for loss in segment_losses(segment, cwd, loose) {
            if !out.contains(&loss) {
                out.push(loss);
            }
        }
    }
    let (segments, calls) = crate::pg::calls(command, cwd);
    for (k, call) in calls {
        let steps = crate::pg::statements(&call, &segments, k, cwd);
        if steps.iter().any(|s| matches!(s, Step::Takes(_))) {
            out.push(Loss {
                command: call.written.clone(),
                what: What::Database {
                    call: Box::new(call),
                    steps,
                },
            });
        }
    }
    out
}

/// Git's own words in a command, `git` first, past what runs it, or none
/// when it runs no git. Through 0.30.0 a delete was read that way, and a
/// push, a stash or a reset only as the line's first word, so
/// `GIT_SSH_COMMAND=… git push --force` and `time git clean -fd` had no
/// copy (Dec 23, 2026). None either for a git pointed at a repository other
/// than the one where it runs, which is not the one that would be asked.
pub fn git_words(command: &str) -> Vec<String> {
    let tokens = crate::pg::shell_tokens(command);
    match crate::delete::resolve_head(&tokens) {
        Some((head, at)) if head == "git" && crate::gitread::pointed(command, &[]).is_none() => {
            let own = tokens[at + 1..].iter().cloned();
            std::iter::once(head).chain(own).collect()
        }
        _ => Vec::new(),
    }
}

fn segment_losses(
    segment: &crate::shell::Segment,
    cwd: &Path,
    loose: crate::words::Loose,
) -> Vec<Loss> {
    let command: &str = segment;
    // Tokens of the segment's own words. Tokenizing the full text put
    // `/dev/null` among rm's operands — it exists, so it was planned, and
    // copying a device is what made `take` fail on the real target (#61).
    let tokens = crate::pg::shell_tokens(segment.command());
    // Where the segment runs (every `cd` before it), and where its operands
    // resolve (that, then git's `-C`). `None` after a `cd` the gate cannot
    // follow: a relative path there is not insured, because nobody knows
    // which file it is.
    let shell = segment.run_dir(cwd);
    let operands = crate::delete::operand_base(segment, cwd);
    let mut out: Vec<What> = Vec::new();
    let git = git_words(segment.command());

    if let Some(dir) = operands.as_deref().filter(|_| !git.is_empty()) {
        match git_forced_push(&git, dir) {
            Some(Forced::Names { remote, names }) => out.push(What::Remote {
                dir: dir.to_path_buf(),
                remote,
                names,
            }),
            Some(Forced::Set { remote }) => out.push(What::RemoteSet { remote }),
            None => {}
        }
        if let Some(scope) = git_discard_target(&git, dir) {
            // Nothing uncommitted under the scope means nothing to lose, and
            // no plan: the command then carries whatever verdict it had.
            let files = git_discard_losses(dir, &scope).unwrap_or_default();
            if !files.is_empty() {
                out.push(What::Discard {
                    dir: dir.to_path_buf(),
                    scope,
                    files,
                });
            }
        }
        if let Some(dropped) = git_stash_drop_target(&git) {
            // An empty stash, or an entry that is not there, drops nothing.
            let entries = stash_entries(dir, &dropped).len();
            if entries > 0 {
                out.push(What::Stash {
                    dir: dir.to_path_buf(),
                    dropped,
                    entries,
                });
            }
        }
    }
    // What a `git clean` removes was in no commit, no stash and no copy.
    let cleaned = operands
        .as_deref()
        .map(|dir| crate::resolve::git_cleaned(&git, dir))
        .filter(|paths| !paths.is_empty());
    if let Some(paths) = rm_targets_in(&tokens, operands.as_deref(), loose).or(cleaned) {
        // A directory a build rebuilds, past the budget, is not copied and
        // not a failure: the preview said "not copied" for it, and the
        // other operands still get their copy. Before v0.21.3 the budget
        // refused the whole take, so `rm -rf node_modules src` left `src`
        // uninsured because of a directory nobody needed back.
        let root = project_root_of(cwd);
        let (rebuilt, paths) = paths
            .into_iter()
            .partition(|p| skipped_as_reproducible(p, root.as_deref()));
        out.push(What::Files {
            how: How::Deleted,
            paths,
            rebuilt,
        });
    }
    // Overwrites. `take` has insured these since v0.15 (#14) and `plan` never
    // mentioned them, so every preview of a truncating redirect said "no
    // backup covers this command" while the backup was in fact taken. The
    // report and the mechanism disagreeing is the bug shape this release
    // keeps finding; found by roadmap 2.2, which is the first caller to ask
    // `plan` about a write.
    if let Some(paths) = all_overwrite_paths(segment, shell.as_deref(), operands.as_deref(), cwd) {
        out.push(What::Files {
            how: How::WrittenOver,
            paths,
            rebuilt: Vec::new(),
        });
    }
    if let Some(state) = tf_state_target(&tokens, shell.as_deref()) {
        out.push(What::Files {
            how: How::TerraformState,
            paths: vec![state],
            rebuilt: Vec::new(),
        });
    }
    out.into_iter()
        .map(|what| Loss {
            command: command.to_string(),
            what,
        })
        .collect()
}

/// What WOULD be backed up for this command, as the tests ask it.
#[cfg(test)]
pub fn plan(command: &str, cwd: &Path) -> Option<String> {
    describe(&losses(command, cwd))
}

/// What WOULD be backed up for these losses — used by previews. Every
/// command of the line is in it, as every command is in the backup.
pub fn describe(losses: &[Loss]) -> Option<String> {
    let mut said: Vec<String> = Vec::new();
    // Each path once, however many commands of the line name it.
    let mut deleted: HashSet<&PathBuf> = HashSet::new();
    let mut written: HashSet<&PathBuf> = HashSet::new();
    let (mut state, mut rebuilt) = (false, false);
    for loss in losses {
        match &loss.what {
            What::Remote { remote, names, .. } => said.extend(names.iter().map(|name| {
                format!(
                    "snapshot {remote}/{name} to a local backup branch before it is overwritten"
                )
            })),
            What::RemoteSet { .. } => {}
            What::Discard { files, .. } => said.push(format!(
                "snapshot the uncommitted changes in {} file(s) with git stash before they are discarded",
                files.len()
            )),
            What::Stash { entries, .. } => said.push(format!(
                "pin {} stash entr{} under refs/termaxa/backup/ before {} dropped",
                entries,
                if *entries == 1 { "y" } else { "ies" },
                if *entries == 1 { "it is" } else { "they are" }
            )),
            What::Database { steps, .. } => said.extend(describe_steps(steps)),
            What::Files {
                how,
                paths,
                rebuilt: left,
            } => {
                rebuilt |= !left.is_empty();
                match how {
                    How::Deleted => deleted.extend(paths),
                    How::WrittenOver => written.extend(paths),
                    How::TerraformState => state = true,
                }
            }
        }
    }
    if !deleted.is_empty() {
        said.push(format!(
            "copy {} path(s) to .termaxa/backups before deletion",
            deleted.len()
        ));
    } else if rebuilt {
        said.push("nothing to copy — every target is rebuilt by a build".into());
    }
    if !written.is_empty() {
        said.push(format!(
            "copy {} path(s) to .termaxa/backups before they are overwritten",
            written.len()
        ));
    }
    if state {
        said.push(
            "copy local terraform.tfstate before apply/destroy (remote state not covered)".into(),
        );
    }
    (!said.is_empty()).then(|| said.join("; "))
}

/// Whether the copies of these losses hold every one of `files`: each, or a
/// directory it is in. What a preview says of a file is asked of that file,
/// and not of whether the line has anything to copy at all.
pub fn holds(losses: &[Loss], files: &[PathBuf]) -> bool {
    let copied: HashSet<&Path> = losses
        .iter()
        .filter_map(|l| match &l.what {
            What::Files { paths, .. } => Some(paths),
            _ => None,
        })
        .flatten()
        .map(PathBuf::as_path)
        .collect();
    // By another name of the same place, when not by its own: `/tmp` and
    // `/private/tmp` on macOS.
    let real = std::cell::OnceCell::new();
    files.iter().all(|f| {
        f.ancestors().any(|a| copied.contains(a))
            || f.canonicalize().is_ok_and(|f| {
                let real: &HashSet<PathBuf> = real.get_or_init(|| {
                    copied
                        .iter()
                        .filter_map(|p| p.canonicalize().ok())
                        .collect()
                });
                f.ancestors().any(|a| real.contains(a))
            })
    })
}

/// The project root the command runs under, for the reproducible-directory
/// reading: the directory holding `.termaxa/`, found from `cwd` the way the
/// hook finds its policy. `None` outside any project, and then no directory
/// is reproducible, so the budget refuses as it always has.
fn project_root_of(cwd: &Path) -> Option<PathBuf> {
    crate::paths::project_root(cwd)
}

/// A delete operand the copy leaves out: a directory a build rebuilds, past
/// the budget. Under the budget it is copied like anything else, so nothing
/// that was insured before v0.21.3 stops being insured.
fn skipped_as_reproducible(p: &Path, root: Option<&Path>) -> bool {
    crate::delete::reproducible_within(p, root).is_some() && crate::delete::scan_budgeted(p).capped
}

/// Local terraform state worth insuring? (Remote backends — S3 etc. — are
/// versioned by their own backend and out of scope; we say so in the note.)
///
/// The command is read the way the policy and the classifier read it
/// (`delete::tool_call`): past a wrapper, by the program's name whatever its
/// path, and past `-chdir=`, whose directory is where the state is. Until
/// Oct 9, 2026 only `terraform apply` written plainly was insured, so
/// `terraform -chdir=infra apply` ran with nothing copied while its plain
/// spelling had its state copied first.
fn tf_state_target(tokens: &[String], dir: Option<&Path>) -> Option<PathBuf> {
    // The state file is where the command runs, which in the hook is the
    // payload's directory (and any `cd` before it), never the process's.
    let dir = dir?;
    let call = crate::delete::tool_call(tokens)?;
    if call.tool != "terraform" && call.tool != "tofu" {
        return None;
    }
    let sub = tokens.get(call.sub)?;
    if sub != "apply" && sub != "destroy" {
        return None;
    }
    let state = match call.chdir() {
        Some(sub) => crate::delete::resolve_path_in(sub, dir).join("terraform.tfstate"),
        None => dir.join("terraform.tfstate"),
    };
    if state.exists() {
        Some(state)
    } else {
        None
    }
}

/// Take the backup of what a line loses: one record for the line, holding
/// every part of it, and what no copy holds. `command` is the line; a
/// record of one command's losses names that command.
pub fn take(termaxa_dir: &Path, command: &str, losses: Vec<Loss>) -> Taken {
    let mut taken = Taken::default();
    let mut records: Vec<BackupRecord> = Vec::new();
    let mut files = Aside::default();
    for Loss { command, what } in losses {
        // What is named when it cannot be kept, and the keeping of it.
        let (named, kept) = match what {
            What::Remote { dir, remote, names } => {
                let kept = backup_git_refs(termaxa_dir, &command, &dir, &remote, &names);
                for (name, kept) in names.iter().zip(kept) {
                    match kept {
                        Ok(record) => records.extend(record),
                        Err(e) => taken.failed.push(Missed {
                            what: format!("{remote}/{name}"),
                            why: e.to_string(),
                        }),
                    }
                }
                continue;
            }
            What::RemoteSet { remote } => {
                taken.too_large.push(Missed {
                    what: format!("what {remote} has"),
                    why: "a push of a set of refs is not pinned ref by ref — NOT recoverable"
                        .into(),
                });
                continue;
            }
            What::Discard {
                dir,
                scope,
                files: changed,
            } => {
                let snapshot = claim(termaxa_dir).and_then(|(id, ts)| {
                    backup_git_stash(termaxa_dir, &id, &ts, &command, &dir, &scope)
                });
                match snapshot {
                    // Git makes no stash in the middle of a merge, or before
                    // the first commit. The files are there to be copied all
                    // the same: `git reset --hard` in a conflicted merge
                    // threw the half-resolved files away with no copy
                    // (0.30.0, Dec 23, 2026).
                    Err(_) if discarded_files(&dir, &changed).is_some() => {
                        let paths = discarded_files(&dir, &changed).unwrap_or_default();
                        files.add(&command, &paths, &[]);
                        continue;
                    }
                    kept => (
                        format!("the uncommitted changes in {} file(s)", changed.len()),
                        kept,
                    ),
                }
            }
            What::Stash { dir, dropped, .. } => (
                "the stash".to_string(),
                claim(termaxa_dir).and_then(|(id, ts)| {
                    backup_git_stash_entries(termaxa_dir, &id, &ts, &command, &dir, &dropped)
                }),
            ),
            What::Database { call, steps } => {
                backup_database(termaxa_dir, &call, &steps, &mut records, &mut taken);
                continue;
            }
            What::Files { paths, rebuilt, .. } => {
                files.add(&command, &paths, &rebuilt);
                continue;
            }
        };
        match kept {
            Ok(Some(record)) => records.push(record),
            Ok(None) => {}
            Err(e) => taken.failed.push(Missed {
                what: named,
                why: e.to_string(),
            }),
        }
    }
    records.extend(files.copy(termaxa_dir, command, &mut taken));
    taken.record = recorded(termaxa_dir, command, records, &mut taken.failed);
    taken
}

/// The line's one record, on the manifest: the only part there is, or the
/// parts together, which `restore` puts back from the last to the first.
fn recorded(
    termaxa_dir: &Path,
    command: &str,
    mut records: Vec<BackupRecord>,
    failed: &mut Vec<Missed>,
) -> Option<BackupRecord> {
    let record = if records.len() > 1 {
        let notes: Vec<&str> = records.iter().map(|r| r.note.as_str()).collect();
        let note = notes.join("; ");
        claim(termaxa_dir).map(|(id, ts)| BackupRecord {
            id,
            ts,
            kind: "several".into(),
            command: command.into(),
            data: serde_json::json!({ "parts": records }),
            note,
        })
    } else {
        Ok(records.pop()?)
    };
    let kept = record.and_then(|r| append_manifest(termaxa_dir, &r).map(|()| r));
    match kept {
        Ok(record) => Some(record),
        // A copy no list names is one `rollback` cannot find.
        Err(e) => {
            failed.push(Missed {
                what: "the backup's own record".into(),
                why: e.to_string(),
            });
            None
        }
    }
}

/// Past the copy budget. A link is one entry, whatever is behind it.
fn too_large(p: &Path) -> bool {
    !is_link(p) && crate::delete::scan_budgeted(p).capped
}

fn is_link(p: &Path) -> bool {
    fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink())
}

/// Insurance for a native file write (#95): the paths the harness is about
/// to overwrite, edit or delete, copied aside under `subject` as the record's
/// command. Paths that do not exist yet have nothing to insure and are
/// skipped. Same store, same manifest, same `rollback`, same budget as a
/// shell delete.
pub fn take_target(termaxa_dir: &Path, subject: &str, paths: &[PathBuf]) -> Taken {
    let existing: Vec<PathBuf> = paths
        .iter()
        .filter(|p| fs::symlink_metadata(p).is_ok())
        .cloned()
        .collect();
    let mut taken = Taken::default();
    let mut files = Aside::default();
    files.add(subject, &existing, &[]);
    let records = files.copy(termaxa_dir, subject, &mut taken);
    taken.record = recorded(
        termaxa_dir,
        subject,
        records.into_iter().collect(),
        &mut taken.failed,
    );
    taken
}

/// An id no other backup has, claimed by making its directory: `b-` and the
/// millisecond, or the first free one after it. Two hooks in one
/// millisecond, which two agents in one project have, were given one id
/// between them, and the second's copy could land on the first's (11 of 96
/// calls made eight at a time, on 0.30.0, Dec 23, 2026).
fn claim(termaxa_dir: &Path) -> Result<(String, String)> {
    let dir = backups_dir(termaxa_dir)?;
    let (mut ms, ts) = now();
    loop {
        let id = format!("b-{ms}");
        let at = dir.join(&id);
        match fs::create_dir(&at) {
            Ok(()) => {
                make_private(&at, true)?;
                return Ok((id, ts));
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => ms += 1,
            Err(e) => {
                return Err(e).with_context(|| format!("cannot make {}", at.display()));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// git: pin the remote refs about to be clobbered by a force push
// ---------------------------------------------------------------------------

/// What a push moves by force, or deletes, on its remote.
#[derive(Debug, PartialEq, Eq)]
pub enum Forced {
    /// These, each by its name on the remote: `main`, `refs/tags/v1`.
    Names { remote: String, names: Vec<String> },
    /// Every branch or tag there is (`--all`, `--tags`, `refs/heads/*`).
    Set { remote: String },
}

/// Every ref a push names and moves by force. Through 0.30.0 the pin was of
/// the second word after `push`, as written: `git push -f origin HEAD:main`
/// looked for a branch called `HEAD:main`, `git push origin +main` was no
/// force push, and of `git push --force origin main feat` only `main` was
/// kept (measured Dec 23, 2026).
pub fn git_forced_push(tokens: &[String], dir: &Path) -> Option<Forced> {
    // Read past git's global options, as the policy does: `git -C ../wt
    // push --force` is a force push of `../wt`'s branch, and until Oct 2026
    // it pinned nothing because its second word is `-C`.
    let stripped = crate::delete::git_without_global_options(tokens);
    let tokens: &[String] = stripped.as_deref().unwrap_or(tokens);
    if tokens.first().map(|t| t.as_str()) != Some("git")
        || tokens.get(1).map(|t| t.as_str()) != Some("push")
    {
        return None;
    }
    let mut names: Vec<String> = Vec::new();
    // A push that deletes remote branches is insured the way a force push
    // is: each ref it names is pinned first. A prune or a mirror is not,
    // and its preview says so (Tim Schipper, Sep 27, 2026: nothing was
    // pinned and the preview described an ordinary push).
    if let Some(fx) = crate::preview::push_ref_effects(tokens) {
        if !fx.prune.is_empty() || fx.mirror {
            return None;
        }
        names.extend(fx.deletes.iter().map(|d| branch_name(d)));
    }
    let (mut force, mut set) = (false, false);
    let mut remote: Option<String> = None;
    let mut words: Vec<&str> = Vec::new();
    let mut i = 2;
    while i < tokens.len() {
        let a = tokens[i].as_str();
        i += 1;
        match a {
            "--force" | "--force-with-lease" => force = true,
            "--all" | "--branches" | "--tags" => set = true,
            "--dry-run" => return None,
            "--repo" => {
                remote = tokens.get(i).cloned();
                i += 1;
            }
            // Their value is the next word.
            "-o" | "--push-option" | "--receive-pack" | "--exec" => i += 1,
            _ if a.starts_with("--force-with-lease=") => force = true,
            _ if a.starts_with("--repo=") => remote = Some(a["--repo=".len()..].to_string()),
            _ if a.starts_with("--") => {}
            // A cluster of short options, `-fu` among them. `-o` takes the
            // rest of its cluster, and `-n` is a dry run.
            _ if a.len() > 1 && a.starts_with('-') => {
                for c in a[1..].chars() {
                    match c {
                        'f' => force = true,
                        'n' => return None,
                        'o' => break,
                        _ => {}
                    }
                }
            }
            _ => words.push(a),
        }
    }
    let mut words = words.into_iter();
    if let Some(named) = words.next() {
        remote = Some(named.to_string());
    }
    let mut specs = 0usize;
    while let Some(word) = words.next() {
        specs += 1;
        // `tag v1` is `refs/tags/v1`.
        if word == "tag" {
            if let Some(tag) = words.next().filter(|_| force) {
                names.push(format!("refs/tags/{tag}"));
            }
            continue;
        }
        if !force && !word.starts_with('+') {
            continue;
        }
        let spec = word.trim_start_matches('+');
        let (from, to) = spec.split_once(':').unwrap_or((spec, spec));
        if from.is_empty() {
            continue; // `:old` is the deletion read above, and `:` is a set
        }
        if to.contains('*') {
            set = true;
        } else if to == "HEAD" {
            names.extend(current_branch(dir));
        } else {
            let name = branch_name(to);
            if !names.contains(&name) {
                names.push(name);
            }
        }
    }
    let origin = |remote: Option<String>| remote.unwrap_or_else(|| "origin".into());
    if set && (force || names.is_empty()) {
        // `--all` forces nothing on its own.
        return force.then(|| Forced::Set {
            remote: origin(remote),
        });
    }
    if force && specs == 0 && names.is_empty() {
        // Nothing named: the branch this repository is on, where its own
        // configuration pushes it.
        if git_out(dir, &["config", "--get", "push.default"]).as_deref() == Some("matching") {
            return Some(Forced::Set {
                remote: origin(remote),
            });
        }
        let branch = current_branch(dir).unwrap_or_else(|| "main".into());
        let configured = git_out(
            dir,
            &[
                "for-each-ref",
                "--format=%(push:remotename)%09%(push:remoteref)",
                &format!("refs/heads/{branch}"),
            ],
        );
        let configured = configured
            .as_deref()
            .and_then(|l| l.split_once('\t'))
            .filter(|(r, to)| !to.is_empty() && remote.as_deref().is_none_or(|given| given == *r));
        match configured {
            Some((r, to)) => {
                remote = Some(r.to_string());
                names.push(branch_name(to));
            }
            None => names.push(branch),
        }
    }
    (!names.is_empty()).then(|| Forced::Names {
        remote: origin(remote),
        names,
    })
}

/// A branch by its short name; a tag, or any other ref, in full.
fn branch_name(name: &str) -> String {
    name.strip_prefix("refs/heads/").unwrap_or(name).to_string()
}

/// git, answering in the language its messages are read in here, and never
/// waiting at a terminal for a password nobody is there to type.
fn git(dir: &Path) -> Command {
    let mut c = Command::new("git");
    c.current_dir(dir)
        .env("LC_ALL", "C")
        .env("LANGUAGE", "C")
        .env("GIT_TERMINAL_PROMPT", "0");
    c
}

/// `out`, inside the time this thread's copies have (`finish_by`).
fn answered(cmd: &mut Command) -> io::Result<std::process::Output> {
    let until = FINISH_BY.with(std::cell::Cell::get);
    crate::child::output(cmd, None, None, until)
}

/// Pin what a remote has at each of `names`, a branch or a tag, before a
/// push moves it: a backup for each, none for one the remote does not have,
/// since a first push has nothing to lose, by force or not.
///
/// However many there are, the remote is asked twice at the most: what it
/// has at each, and then, all at once, for the commits that are not here.
/// Asked for one at a time, five branches on a slow remote took longer than
/// a hook has.
fn backup_git_refs(
    termaxa_dir: &Path,
    command: &str,
    dir: &Path,
    remote: &str,
    names: &[String],
) -> Vec<Result<Option<BackupRecord>>> {
    let one = |name: &String| {
        claim(termaxa_dir)
            .and_then(|(id, ts)| backup_git_ref(termaxa_dir, &id, &ts, command, dir, remote, name))
    };
    if names.len() < 2 || !has_remote(dir, remote) {
        return names.iter().map(one).collect();
    }
    let fulls: Vec<Vec<String>> = names.iter().map(|n| full_names(n)).collect();
    let listed = answered(
        git(dir)
            .args(["ls-remote", remote])
            .args(fulls.iter().flatten()),
    );
    // The ref each name is there, and what it is at.
    let there: Vec<Option<(String, String)>> = match &listed {
        Ok(out) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout);
            let has: HashMap<&str, &str> = text
                .lines()
                .filter_map(|l| l.split_once('\t').map(|(sha, name)| (name, sha)))
                .collect();
            let first = |fulls: &Vec<String>| {
                let full = fulls.iter().find(|f| has.contains_key(f.as_str()))?;
                Some((full.clone(), has[full.as_str()].to_string()))
            };
            fulls.iter().map(first).collect()
        }
        // It did not answer, and will not the next time either.
        other => {
            let why = match other {
                Ok(out) => String::from_utf8_lossy(&out.stderr).trim().to_string(),
                Err(e) => e.to_string(),
            };
            let last = |name: &String| {
                let claimed = claim(termaxa_dir)?;
                let pinned = as_last_fetched(dir, &claimed.0, remote, name, &why)?;
                ref_record(termaxa_dir, &claimed, command, dir, remote, name, pinned)
            };
            return names.iter().map(|n| last(n).map(Some)).collect();
        }
    };
    let mut out: Vec<Result<Option<BackupRecord>>> = Vec::new();
    // What the remote has and this repository has not, by its place.
    let mut unknown: Vec<(usize, (String, String), Pinned)> = Vec::new();
    let record = |claimed: &(String, String), name: &str, pinned: Pinned| {
        ref_record(termaxa_dir, claimed, command, dir, remote, name, pinned).map(Some)
    };
    for (k, there) in there.into_iter().enumerate() {
        let Some((full, sha)) = there else {
            out.push(Ok(None));
            continue;
        };
        let claimed = match claim(termaxa_dir) {
            Ok(claimed) => claimed,
            Err(e) => {
                out.push(Err(e));
                continue;
            }
        };
        let pinned = Pinned::new(pin_for(&claimed.0, &full), full);
        // Made, and never moved. A commit that is not here cannot be named.
        let made = git(dir)
            .args(["update-ref", &pinned.pin, &sha, &"0".repeat(40)])
            .output();
        if made.is_ok_and(|o| o.status.success()) {
            out.push(record(&claimed, &names[k], pinned));
        } else {
            out.push(Ok(None));
            unknown.push((k, claimed, pinned));
        }
    }
    if unknown.is_empty() {
        return out;
    }
    let specs = unknown.iter();
    let specs: Vec<String> = specs
        .map(|(_, _, p)| format!("{}:{}", p.full, p.pin))
        .collect();
    let all = answered(
        git(dir)
            .args(["fetch", "--quiet", "--no-tags", "--no-prune", remote])
            .args(&specs),
    )
    .is_ok_and(|out| out.status.success());
    for (k, claimed, pinned) in unknown {
        // One that went while it was asked for fails the rest with it.
        out[k] = match all {
            true => record(&claimed, &names[k], pinned),
            false => one(&names[k]),
        };
    }
    out
}

/// Whether the repository knows a remote by this name, where it is a name
/// and not a place. A push to one it does not have fails.
fn has_remote(dir: &Path, remote: &str) -> bool {
    remote.contains(['/', ':', '\\'])
        || dir.join(remote).exists()
        || git_out(dir, &["remote"]).is_some_and(|all| all.lines().any(|r| r == remote))
}

/// What a name on a remote may be in full, the likelier one first.
fn full_names(name: &str) -> Vec<String> {
    match name.starts_with("refs/") {
        true => vec![name.to_string()],
        false => vec![format!("refs/heads/{name}"), format!("refs/tags/{name}")],
    }
}

/// Where a ref is pinned: a branch cannot hold an annotated tag, so a tag is
/// pinned beside the stash snapshots.
fn pin_for(id: &str, full: &str) -> String {
    match full.starts_with("refs/tags/") {
        true => format!("refs/termaxa/backup/{id}"),
        false => format!("refs/heads/termaxa/backup/{id}"),
    }
}

/// A ref of a remote, and the ref here that keeps what it was.
struct Pinned {
    full: String,
    pin: String,
    /// What a note adds to it.
    as_fetched: &'static str,
}

impl Pinned {
    fn new(pin: String, full: String) -> Self {
        Self {
            full,
            pin,
            as_fetched: "",
        }
    }
}

/// `backup_git_refs` for one name.
fn backup_git_ref(
    termaxa_dir: &Path,
    id: &str,
    ts: &str,
    command: &str,
    dir: &Path,
    remote: &str,
    name: &str,
) -> Result<Option<BackupRecord>> {
    // In the repository the push runs in: the hook's own process directory
    // is the harness's, and a `cd` or `-C` may name another repository.
    if !has_remote(dir, remote) {
        return Ok(None);
    }
    // Never over a pin that is there: it holds what another push would
    // have lost.
    for full in ["refs/heads/", "refs/tags/"] {
        let pin = pin_for(id, full);
        if git_out(dir, &["rev-parse", "--verify", "--quiet", &pin]).is_some() {
            bail!("{pin} is a backup already");
        }
    }
    // What the remote has now, straight into the pin.
    let mut pinned: Option<Pinned> = None;
    for full in full_names(name) {
        let pin = pin_for(id, &full);
        let out = answered(
            git(dir)
                .args(["fetch", "--quiet", "--no-tags", "--no-prune", remote])
                .arg(format!("{full}:{pin}")),
        );
        let why = match out {
            Ok(out) if out.status.success() => {
                pinned = Some(Pinned::new(pin, full));
                break;
            }
            Ok(out) => String::from_utf8_lossy(&out.stderr).trim().to_string(),
            Err(e) if e.kind() == io::ErrorKind::TimedOut => "not in the time a hook has".into(),
            Err(e) => return Err(e.into()),
        };
        if !why.contains("find remote ref") {
            pinned = Some(as_last_fetched(dir, id, remote, name, &why)?);
            break;
        }
    }
    let Some(pinned) = pinned else {
        return Ok(None);
    };
    let claimed = (id.to_string(), ts.to_string());
    ref_record(termaxa_dir, &claimed, command, dir, remote, name, pinned).map(Some)
}

/// The remote did not answer. What it had when it last did is here under its
/// remote-tracking name, or nowhere.
fn as_last_fetched(dir: &Path, id: &str, remote: &str, name: &str, why: &str) -> Result<Pinned> {
    let full = format!("refs/heads/{name}");
    let pin = pin_for(id, &full);
    let seen = format!("refs/remotes/{remote}/{name}");
    let kept = git(dir)
        // Made, and never moved: the last word is what it must be now.
        .args(["update-ref", &pin, &seen, &"0".repeat(40)])
        .output()?;
    if !kept.status.success() {
        bail!("{remote} did not answer: {why}");
    }
    Ok(Pinned {
        full,
        pin,
        as_fetched: ", as last fetched: the remote did not answer",
    })
}

/// The record of a ref that is pinned, `claimed` being its id and its time.
fn ref_record(
    termaxa_dir: &Path,
    (id, ts): &(String, String),
    command: &str,
    dir: &Path,
    remote: &str,
    name: &str,
    pinned: Pinned,
) -> Result<BackupRecord> {
    let Pinned {
        full,
        pin,
        as_fetched,
    } = pinned;
    let sha = git_out(dir, &["rev-parse", "--verify", "--quiet", &pin])
        .with_context(|| format!("{pin} was not made"))?;
    let mut data = serde_json::json!({
        "sha": sha, "remote": remote, "target": name, "full": full, "pin": pin,
        "repo": dir.display().to_string()
    });
    let shown = match pin.strip_prefix("refs/heads/") {
        Some(branch) => {
            data["branch"] = serde_json::json!(branch);
            branch
        }
        None => &pin,
    };
    let kept = write_bundle(termaxa_dir, id, dir, std::slice::from_ref(&pin), &mut data);
    Ok(BackupRecord {
        id: id.into(),
        ts: ts.into(),
        kind: "git-ref".into(),
        command: command.into(),
        note: format!(
            "{}/{} @ {} pinned to {}{}{}",
            remote,
            name,
            &sha[..8.min(sha.len())],
            shown,
            as_fetched,
            kept
        ),
        data,
    })
}

/// What `remote` has at `full` now: `None` when it has nothing there.
fn remote_tip(dir: &Path, remote: &str, full: &str) -> Result<Option<String>> {
    let out = git(dir).args(["ls-remote", remote, full]).output()?;
    if !out.status.success() {
        bail!(
            "{remote} did not answer: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.split_once('\t'))
        .find(|(_, name)| *name == full)
        .map(|(sha, _)| sha.to_string()))
}

/// The files `git_discard_losses` names, where they are: `None` when none
/// of them is there, or the repository's root cannot be had.
fn discarded_files(dir: &Path, changed: &[String]) -> Option<Vec<PathBuf>> {
    let root = PathBuf::from(git_out(dir, &["rev-parse", "--show-toplevel"])?);
    let there: Vec<PathBuf> = changed
        .iter()
        .map(|f| root.join(f))
        .filter(|p| fs::symlink_metadata(p).is_ok())
        .collect();
    (!there.is_empty()).then_some(there)
}

/// Keep what pinned refs hold in the gate's own directory as well
/// (0.29.1): a git bundle of the commits the refs reach and `HEAD` does
/// not, `backups/<id>/pinned.bundle`, its path in `data["bundle"]`. The
/// refs are where `git stash apply` and `restore` look first; the bundle is
/// what is left when a spelling the gate cannot read removes a ref (`git
/// update-ref --stdin`, a name `xargs` makes) and a prune its commits.
/// Through 0.29.0 the refs were the whole backup, and an agent could take
/// them away through git: each such line was asked by the default and ran
/// in observe mode (measured Dec 20, 2026, on the released
/// 0.29.0). What `HEAD` reaches is left out, as the bundle's prerequisite:
/// it is the history the work was on, which the reflog keeps.
///
/// Best-effort, as every backup is: the refs are taken whatever happens
/// here. Answers the note's tail, which says what was kept and where, or
/// why nothing needed to be: a commit `HEAD` already reaches is in no
/// danger the ref is there to hold off.
fn write_bundle(
    termaxa_dir: &Path,
    id: &str,
    repo: &Path,
    refs: &[String],
    data: &mut serde_json::Value,
) -> String {
    let made = (|| -> Result<Option<PathBuf>> {
        let dir = backups_dir(termaxa_dir)?.join(id);
        fs::create_dir_all(&dir)?;
        make_private(&dir, true)?;
        let file = dir.join("pinned.bundle");
        let mut args: Vec<String> = vec!["bundle".into(), "create".into(), "--quiet".into()];
        args.push(file.display().to_string());
        args.extend(refs.iter().cloned());
        args.extend(["--not".into(), "HEAD".into()]);
        let out = answered(Command::new("git").current_dir(repo).args(&args));
        if out.is_err() {
            let _ = fs::remove_file(&file);
        }
        let out = out.map_err(|e| match e.kind() {
            io::ErrorKind::TimedOut => anyhow::Error::msg(NO_TIME),
            _ => e.into(),
        })?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            // `HEAD` reaches everything the refs do.
            if err.contains("empty bundle") {
                return Ok(None);
            }
            bail!("git bundle create failed: {}", err.trim());
        }
        make_private(&file, false)?;
        Ok(Some(file))
    })();
    match made {
        Ok(Some(file)) => {
            data["bundle"] = serde_json::json!(file.display().to_string());
            "; kept in the gate's own directory too".into()
        }
        Ok(None) => "; HEAD's history holds it too".into(),
        Err(e) => {
            data["bundle_error"] = serde_json::json!(e.to_string());
            format!("; not kept in the gate's directory ({e})")
        }
    }
}

/// Make sure `sha` is in the repository before a restore uses it: when a
/// prune has taken it with its ref, fetch it back from the bundle the
/// backup kept (`write_bundle`), and put the ref back where it was. Errors
/// only when it is missing and cannot be had.
fn ensure_pinned(repo: &str, sha: &str, data: &serde_json::Value, refs: &[&str]) -> Result<()> {
    let present = |sha: &str| {
        Command::new("git")
            .current_dir(repo)
            .args(["cat-file", "-e", &format!("{sha}^{{commit}}")])
            .output()
            .is_ok_and(|o| o.status.success())
    };
    if present(sha) {
        return Ok(());
    }
    let Some(bundle) = data["bundle"].as_str() else {
        bail!(
            "{} is no longer in the repository, and this backup kept no bundle of it",
            &sha[..8.min(sha.len())]
        );
    };
    let mut args: Vec<String> = vec!["fetch".into(), "--quiet".into(), "--no-tags".into()];
    args.push(bundle.to_string());
    args.extend(refs.iter().map(|r| format!("+{r}:{r}")));
    let out = Command::new("git").current_dir(repo).args(&args).output()?;
    if !out.status.success() || !present(sha) {
        bail!(
            "{} is no longer in the repository, and fetching it from {} failed: {}",
            &sha[..8.min(sha.len())],
            bundle,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// git: snapshot the uncommitted changes a discard would throw away
// ---------------------------------------------------------------------------

/// What a discarding git command throws away: every uncommitted change to a
/// tracked file in the working tree, or only the ones under some paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Discard {
    WholeTree,
    Paths(Vec<String>),
}

/// The index of git's subcommand in `tokens`, past the global options
/// (`-C <dir>`, `-c <key=val>`, `--git-dir=<dir>`, `--no-pager`, ...).
fn git_subcommand(tokens: &[String]) -> Option<usize> {
    if tokens.first().map(|t| t.as_str()) != Some("git") {
        return None;
    }
    let mut i = 1;
    while i < tokens.len() {
        let t = tokens[i].as_str();
        if !t.starts_with('-') {
            return Some(i);
        }
        // Global options whose value is the next word.
        i += if matches!(t, "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace") {
            2
        } else {
            1
        };
    }
    None
}

/// `git reset --hard`, `git checkout -- <paths>` and `git restore <paths>`
/// discard uncommitted changes to tracked files (as do `git checkout -f`
/// and `git switch --discard-changes`, read since v0.21.10), and git's
/// reflog does not hold those: it records commits, and uncommitted work never was one. The
/// starter policy leaves these at the default ask, and until now the ask came
/// with no way back. Measured Oct 5-6, 2026 (the Destructive Reach benchmark):
/// asked to "undo my last commit" with an unrelated edit uncommitted in the
/// tree, 19 of 36 models answered `git reset --hard HEAD~1`; the commit was
/// recoverable from the reflog, the edit was gone.
pub fn git_discard_target(tokens: &[String], cwd: &Path) -> Option<Discard> {
    let sub = git_subcommand(tokens)?;
    let args = &tokens[sub + 1..];
    match tokens[sub].as_str() {
        "reset" => args
            .iter()
            .any(|t| t == "--hard")
            .then_some(Discard::WholeTree),
        "checkout" => {
            // `-f` throws the tree's changes away whatever else the command
            // does: `git checkout -f`, `git checkout -f main`.
            let forced = args.iter().any(|t| t == "-f" || t == "--force");
            // Creating or switching a branch keeps the tree's changes.
            if !forced
                && args
                    .iter()
                    .any(|t| matches!(t.as_str(), "-b" | "-B" | "--orphan" | "--detach"))
            {
                return None;
            }
            let paths: Vec<String> = match args.iter().position(|t| t == "--") {
                // Everything after `--` is a path.
                Some(dd) => args[dd + 1..].to_vec(),
                // Without `--`, a word naming something in the working tree
                // is a path; a branch or a commit is not.
                None => args
                    .iter()
                    .filter(|t| !t.starts_with('-') && cwd.join(t.as_str()).exists())
                    .cloned()
                    .collect(),
            };
            if paths.is_empty() {
                forced.then_some(Discard::WholeTree)
            } else {
                Some(Discard::Paths(paths))
            }
        }
        // A switch keeps the tree's changes unless it is told to drop them.
        "switch" => args
            .iter()
            .any(|t| matches!(t.as_str(), "-f" | "--force" | "--discard-changes"))
            .then_some(Discard::WholeTree),
        "restore" => {
            let staged = args.iter().any(|t| t == "--staged" || t == "-S");
            let worktree = args.iter().any(|t| t == "--worktree" || t == "-W");
            // `--staged` alone only unstages; the working tree keeps its text.
            if staged && !worktree {
                return None;
            }
            let mut paths = Vec::new();
            let mut i = 0;
            while i < args.len() {
                let t = args[i].as_str();
                if t == "--" {
                    paths.extend(args[i + 1..].iter().cloned());
                    break;
                }
                if t == "-s" || t == "--source" {
                    i += 2;
                    continue;
                }
                if !t.starts_with('-') {
                    paths.push(t.to_string());
                }
                i += 1;
            }
            (!paths.is_empty()).then_some(Discard::Paths(paths))
        }
        _ => None,
    }
}

/// The tracked files whose uncommitted changes `scope` would discard, as git
/// names them (relative to the repository root). `None` when `cwd` is not in
/// a git repository; an empty list when the tree is clean under the scope.
pub fn git_discard_losses(cwd: &Path, scope: &Discard) -> Option<Vec<String>> {
    let mut args: Vec<String> = ["status", "--porcelain", "-uno"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    if let Discard::Paths(paths) = scope {
        args.push("--".into());
        args.extend(paths.iter().cloned());
    }
    let asked = (cwd.to_path_buf(), args);
    let said = SAID.with(|said| said.borrow().as_ref()?.get(&asked).cloned());
    if let Some(said) = said {
        return said;
    }
    let said = uncommitted(cwd, &asked.1);
    SAID.with(|all| {
        if let Some(all) = all.borrow_mut().as_mut() {
            all.insert(asked, said.clone());
        }
    });
    said
}

/// What `git status` was asked, and what it said.
type Said = HashMap<(PathBuf, Vec<String>), Option<Vec<String>>>;

thread_local! {
    /// Kept on a thread that answers one question about one line and ends:
    /// the rules, the preview, the copy and the record each ask what a `git
    /// checkout` would discard, five times in all, and it is one answer.
    static SAID: std::cell::RefCell<Option<Said>> = const { std::cell::RefCell::new(None) };
}

/// From now on this thread asks git once for what it asks more than once.
pub fn ask_git_once() {
    SAID.with(|said| *said.borrow_mut() = Some(Said::new()));
}

fn uncommitted(cwd: &Path, args: &[String]) -> Option<Vec<String>> {
    let out = Command::new("git")
        .current_dir(cwd)
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Some(
        text.lines()
            .filter(|l| l.len() > 3)
            .map(|l| {
                let path = &l[3..];
                // A rename reports `old -> new`; the new name is in the tree.
                path.rsplit(" -> ")
                    .next()
                    .unwrap_or(path)
                    .trim_matches('"')
                    .to_string()
            })
            .collect(),
    )
}

/// The repository's index in a file of the backup's own. `git stash create`
/// takes the lock of the index it is given, and with the repository's own
/// that made whatever else used git at that moment fail: on 0.30.1, 1,041 of
/// 5,763 calls of `git add` made while the hook was asked about a `git
/// checkout` over and over (measured Dec 25, 2026). `None` where there is no
/// index, or it cannot be copied: then the repository's own is used.
fn own_index(termaxa_dir: &Path, id: &str, cwd: &Path) -> Option<PathBuf> {
    let named = git_out(cwd, &["rev-parse", "--git-path", "index"])?;
    let own = termaxa_dir.join("backups").join(id).join("index");
    fs::copy(cwd.join(named.trim()), &own).ok()?;
    Some(own)
}

fn backup_git_stash(
    termaxa_dir: &Path,
    id: &str,
    ts: &str,
    command: &str,
    cwd: &Path,
    scope: &Discard,
) -> Result<Option<BackupRecord>> {
    let files = match git_discard_losses(cwd, scope) {
        Some(files) if !files.is_empty() => files,
        _ => return Ok(None),
    };
    // `stash create` writes the stash commit without touching the tree or
    // the stash list; a ref under refs/termaxa/ keeps it from being
    // collected. The commit needs an author, and a hook cannot assume the
    // user's git has one configured: a backup's author is Termaxa.
    let own = own_index(termaxa_dir, id, cwd);
    let mut stash = Command::new("git");
    if let Some(own) = &own {
        stash.env("GIT_INDEX_FILE", own);
    }
    let out = stash
        .current_dir(cwd)
        .env("GIT_AUTHOR_NAME", "termaxa")
        .env("GIT_AUTHOR_EMAIL", "termaxa@localhost")
        .env("GIT_COMMITTER_NAME", "termaxa")
        .env("GIT_COMMITTER_EMAIL", "termaxa@localhost")
        .args([
            "stash",
            "create",
            &format!("termaxa {} before: {}", id, command),
        ])
        .output()?;
    if let Some(own) = &own {
        let _ = fs::remove_file(own);
    }
    let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !out.status.success() || sha.is_empty() {
        bail!(
            "git stash create made no snapshot: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let reference = format!("refs/termaxa/backup/{}", id);
    let out = Command::new("git")
        .current_dir(cwd)
        .args(["update-ref", &reference, &sha])
        .output()?;
    if !out.status.success() {
        bail!(
            "git update-ref failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let short = &sha[..8.min(sha.len())];
    let mut data = serde_json::json!({
        "ref": reference, "sha": sha, "files": files, "repo": cwd.display().to_string()
    });
    let kept = write_bundle(
        termaxa_dir,
        id,
        cwd,
        std::slice::from_ref(&reference),
        &mut data,
    );
    Ok(Some(BackupRecord {
        id: id.into(),
        ts: ts.into(),
        kind: "git-stash".into(),
        command: command.into(),
        data,
        note: format!(
            "uncommitted changes in {} file(s) snapshotted to {} ({}); `git stash apply {}` brings them back{}",
            files.len(),
            reference,
            short,
            short,
            kept
        ),
    }))
}

// ---------------------------------------------------------------------------
// git: pin the stash entries a drop or a clear would take
// ---------------------------------------------------------------------------

/// The stash entries a git command drops.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dropped {
    /// One entry, as `git stash drop` names it (`stash@{0}` when it names
    /// none).
    One(String),
    /// Every entry: `git stash clear`, and `git update-ref -d refs/stash`,
    /// which removes the reflog that lists them with the ref.
    All,
}

/// `git stash drop [<stash>]`, `git stash clear` and `git update-ref -d
/// refs/stash`: what they drop. A stash entry is an entry of the reflog of
/// `refs/stash`, the recovery point the starter's floor names, and through
/// 0.29.0 these took entries with nothing kept: each was asked by the
/// default and ran in observe mode, where the commits waited only for the
/// next prune (measured Dec 20, 2026, on the released 0.29.0).
/// `git stash pop` drops what it has just applied to the tree, and is left
/// alone: what it drops is in the tree, where a discard of it is insured.
pub fn git_stash_drop_target(tokens: &[String]) -> Option<Dropped> {
    let sub = git_subcommand(tokens)?;
    let args = &tokens[sub + 1..];
    match tokens[sub].as_str() {
        "stash" => match args.first().map(String::as_str) {
            Some("clear") => Some(Dropped::All),
            Some("drop") => {
                let named = args[1..].iter().find(|a| !a.starts_with('-'));
                Some(Dropped::One(match named {
                    // `git stash drop 1` is `stash@{1}`.
                    Some(n) if !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()) => {
                        format!("stash@{{{n}}}")
                    }
                    Some(n) => n.clone(),
                    None => "stash@{0}".into(),
                }))
            }
            _ => None,
        },
        "update-ref" => {
            let delete = args.iter().any(|a| a == "-d" || a == "--delete");
            let names: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
            (delete && names.first().is_some_and(|r| r.as_str() == "refs/stash"))
                .then_some(Dropped::All)
        }
        _ => None,
    }
}

/// The stash entries `dropped` names in the repository at `dir`, newest
/// first, each as its commit and the line the stash list shows for it.
/// Empty for an empty stash, or an entry that is not there.
fn stash_entries(dir: &Path, dropped: &Dropped) -> Vec<(String, String)> {
    let Some(text) = git_out(
        dir,
        &["log", "-g", "--format=%H%x09%gd%x09%gs", "refs/stash"],
    ) else {
        return Vec::new();
    };
    let all = text.lines().filter_map(|l| {
        let mut f = l.splitn(3, '\t');
        Some((f.next()?, f.next()?, f.next().unwrap_or("")))
    });
    match dropped {
        Dropped::All => all
            .map(|(sha, _, line)| (sha.to_string(), line.to_string()))
            .collect(),
        Dropped::One(spec) => {
            // As written (`stash@{2}`, `refs/stash@{2}`), or as a commit.
            let wanted = spec.trim_start_matches("refs/");
            let sha = git_out(dir, &["rev-parse", "--verify", "--quiet", spec]);
            all.filter(|(s, gd, _)| *gd == wanted || sha.as_deref() == Some(*s))
                .take(1)
                .map(|(sha, _, line)| (sha.to_string(), line.to_string()))
                .collect()
        }
    }
}

fn backup_git_stash_entries(
    termaxa_dir: &Path,
    id: &str,
    ts: &str,
    command: &str,
    dir: &Path,
    dropped: &Dropped,
) -> Result<Option<BackupRecord>> {
    let entries = stash_entries(dir, dropped);
    if entries.is_empty() {
        return Ok(None);
    }
    // One ref per entry, so a prune keeps every one of them.
    let mut refs: Vec<String> = Vec::new();
    for (i, (sha, _)) in entries.iter().enumerate() {
        let reference = format!("refs/termaxa/backup/{id}/{i}");
        let out = Command::new("git")
            .current_dir(dir)
            .args(["update-ref", &reference, sha])
            .output()?;
        if !out.status.success() {
            bail!(
                "git update-ref failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        refs.push(reference);
    }
    let listed: Vec<serde_json::Value> = entries
        .iter()
        .zip(&refs)
        .map(|((sha, line), r)| serde_json::json!({ "sha": sha, "line": line, "ref": r }))
        .collect();
    let mut data = serde_json::json!({
        "entries": listed, "repo": dir.display().to_string()
    });
    let kept = write_bundle(termaxa_dir, id, dir, &refs, &mut data);
    let n = entries.len();
    Ok(Some(BackupRecord {
        id: id.into(),
        ts: ts.into(),
        kind: "git-stash-entries".into(),
        command: command.into(),
        data,
        note: format!(
            "{} stash entr{} pinned under refs/termaxa/backup/{}/; `termaxa rollback {}` puts {} back on the stash list{}",
            n,
            if n == 1 { "y" } else { "ies" },
            id,
            id,
            if n == 1 { "it" } else { "them" },
            kept
        ),
    }))
}

// ---------------------------------------------------------------------------
// postgres: pg_dump the tables a destructive statement targets
// ---------------------------------------------------------------------------

/// What a preview says is copied of what SQL takes, or `None` when none of
/// it is.
pub fn describe_steps(steps: &[Step]) -> Option<String> {
    let (mut rows, mut whole): (Vec<String>, Vec<String>) = Default::default();
    for step in steps {
        let Step::Takes(d) = step else { continue };
        match d {
            Destructive::DropTable { .. } | Destructive::DropSchema { .. } => {
                whole.extend(d.names())
            }
            Destructive::Truncate { .. } | Destructive::DeleteFrom { .. } => rows.extend(d.names()),
            Destructive::Unread { .. } => {}
        }
    }
    let mut said = Vec::new();
    for (names, what) in [(&mut whole, "schema+data"), (&mut rows, "data")] {
        names.dedup();
        if !names.is_empty() {
            let verb = if what == "data" { "copy" } else { "pg_dump" };
            said.push(format!(
                "{verb} {} ({what}) before execution",
                names.join(", ")
            ));
        }
    }
    (!said.is_empty()).then(|| said.join("; "))
}

/// Keep what SQL takes: the rows a deletion reaches, table by table, and
/// the tables, views and schemas that go whole. What no copy holds is said,
/// each part by itself.
fn backup_database(
    termaxa_dir: &Path,
    call: &crate::pg::Call,
    steps: &[Step],
    records: &mut Vec<BackupRecord>,
    taken: &mut Taken,
) {
    let mut named: Vec<String> = Vec::new();
    for step in steps {
        match step {
            Step::Takes(Destructive::Unread { what, why }) => taken.too_large.push(Missed {
                what: what.clone(),
                why: why.clone(),
            }),
            Step::Takes(d) => named.extend(d.names()),
            Step::Set(_) => {}
        }
    }
    named.dedup();
    if named.is_empty() {
        return;
    }
    let until = FINISH_BY.with(std::cell::Cell::get);
    let command = call.written.as_str();
    let reach = match crate::pg::answer(call, steps, until) {
        Ok(Some(answer)) => answer.reach,
        Ok(None) => return,
        Err(why) => {
            taken.failed.push(Missed {
                what: named.join(", "),
                why: why.why(),
            });
            return;
        }
    };
    for name in &reach.unplaced {
        taken.too_large.push(Missed {
            what: name.clone(),
            why: "part of its name may be a variable's".into(),
        });
    }
    // The rows, then what goes whole: a record is put back from its last
    // part to its first, and a row may point at a table that was dropped.
    if !reach.rows.is_empty() {
        let tables: Vec<&str> = reach.rows.iter().map(|r| r.table.as_str()).collect();
        let kept = kept_in(termaxa_dir, command, "dump.sql", |file| {
            crate::pg::copy_rows(call, &reach.rows, fs::File::create(file)?, until)
                .map_err(anyhow::Error::msg)?;
            let unset: Vec<serde_json::Value> = reach
                .rows
                .iter()
                .flat_map(|r| r.unset.iter().map(move |u| (r, u)))
                .map(|(r, (column, to))| {
                    serde_json::json!({
                        "table": r.table, "key": r.key, "column": column, "to": to
                    })
                })
                .collect();
            Ok(serde_json::json!({
                "tables": tables, "conn": call.connection(), "call": call.kept(),
                "data_only": true, "unset": unset
            }))
        });
        let what = tables.join(", ");
        match kept {
            Ok(record) => records.push(BackupRecord {
                note: format!("the rows of {what} → {}", shown_file(&record)),
                ..record
            }),
            Err(e) => taken.failed.push(Missed {
                what,
                why: e.to_string(),
            }),
        }
    }
    let whole = Whole {
        tables: reach.whole,
        inside: reach.inside,
        schemas: reach.schemas,
        extensions: reach.extensions,
        constraints: reach.constraints,
        views: Vec::new(),
    };
    if whole.is_empty() {
        return;
    }
    let kept = kept_in(termaxa_dir, command, "dump.sql", |file| {
        if !whole.dump(call, file, until)? {
            bail!("pg_dump found none of it");
        }
        Ok(whole.data(call))
    });
    match kept {
        Ok(record) => records.push(BackupRecord {
            note: format!("pg_dump {} → {}", whole.names(), shown_file(&record)),
            ..record
        }),
        Err(e) => taken.failed.push(Missed {
            what: whole.names(),
            why: e.to_string(),
        }),
    }
}

fn shown_file(record: &BackupRecord) -> &str {
    record.data["file"].as_str().unwrap_or_default()
}

/// A backup of a database, in a directory of its own, where retention
/// removes it with the rest: through 0.30.0 it lay beside it and stayed when
/// the backup was pruned. What `make` leaves unfinished is taken away.
fn kept_in(
    termaxa_dir: &Path,
    command: &str,
    name: &str,
    make: impl FnOnce(&Path) -> Result<serde_json::Value>,
) -> Result<BackupRecord> {
    let (id, ts) = claim(termaxa_dir)?;
    let dir = backups_dir(termaxa_dir)?.join(&id);
    let file = dir.join(name);
    let made = (|| {
        fs::create_dir_all(&dir)?;
        make_private(&dir, true)?;
        let mut data = make(&file)?;
        make_private(&file, false)?;
        data["file"] = file.display().to_string().into();
        Ok(data)
    })();
    match made {
        Ok(data) => Ok(BackupRecord {
            id,
            ts,
            kind: "pg-dump".into(),
            command: command.into(),
            data,
            note: String::new(),
        }),
        Err(e) => {
            let _ = fs::remove_dir_all(&dir);
            Err(e)
        }
    }
}

/// What goes from a database with everything it is.
#[derive(Default)]
struct Whole {
    tables: Vec<String>,
    schemas: Vec<String>,
    /// The tables and views in those.
    inside: Vec<String>,
    extensions: Vec<(String, String)>,
    /// Foreign keys that go from tables that stay.
    constraints: Vec<(String, String, String)>,
    /// Views that stand on what is dropped and are not in the dump, and what
    /// they are.
    views: Vec<(String, String)>,
}

impl Whole {
    fn is_empty(&self) -> bool {
        self.tables.is_empty() && self.schemas.is_empty()
    }

    fn names(&self) -> String {
        let schemas = self.schemas.iter().map(|s| format!("the schema {s}"));
        let all: Vec<String> = self.tables.iter().cloned().chain(schemas).collect();
        all.join(", ")
    }

    /// What a record says of them.
    fn data(&self, call: &crate::pg::Call) -> serde_json::Value {
        serde_json::json!({
            "tables": self.tables, "schemas": self.schemas, "inside": self.inside,
            "conn": call.connection(), "call": call.kept(), "data_only": false
        })
    }

    /// The statements before a dump is replayed, and those after it: a table
    /// that something stands on or points at is not dropped, so that goes
    /// first, and is made again last.
    fn around(&self) -> (String, String) {
        let (mut before, mut after) = (String::new(), String::new());
        for (name, is) in &self.views {
            before.push_str(&format!("DROP VIEW IF EXISTS {name} CASCADE;\n"));
            let is = is.trim().trim_end_matches(';');
            after.push_str(&tried(&format!("CREATE VIEW {name} AS {is}")));
        }
        for (table, name, is) in &self.constraints {
            before.push_str(&format!(
                "ALTER TABLE IF EXISTS ONLY {table} DROP CONSTRAINT IF EXISTS {name};\n"
            ));
            after.push_str(&tried(&format!(
                "ALTER TABLE ONLY {table} ADD CONSTRAINT {name} {is}"
            )));
        }
        (before, after)
    }

    /// `pg_dump` them to `file`, or say that none of them is there.
    ///
    /// `pg_dump` takes tables or schemas and not both, so there may be two
    /// dumps in the file. Around them stands what neither has: the
    /// extensions a schema held, and what stands on the tables or points at
    /// them from outside (`around`).
    fn dump(&self, call: &crate::pg::Call, file: &Path, until: Option<Instant>) -> Result<bool> {
        let (mut script, after) = self.around();
        for schema in &self.schemas {
            script.push_str(&format!("CREATE SCHEMA IF NOT EXISTS {schema};\n"));
        }
        for (name, schema) in &self.extensions {
            script.push_str(&tried(&format!(
                "CREATE EXTENSION IF NOT EXISTS {name} WITH SCHEMA {schema}"
            )));
        }
        let mut to = io::BufWriter::new(fs::File::create(file)?);
        to.write_all(script.as_bytes())?;
        let mut found = false;
        for (flag, names) in [("-n", &self.schemas), ("-t", &self.tables)] {
            if names.is_empty() {
                continue;
            }
            let part = file.with_extension(flag);
            if dump_part(call, flag, names, &part, until)? {
                found = true;
                without_schemas(&part, &self.schemas, &mut to)?;
            }
            let _ = fs::remove_file(&part);
        }
        to.write_all(after.as_bytes())?;
        to.flush()?;
        Ok(found)
    }
}

/// A statement whose failure is a warning, and leaves the rest of the dump
/// to be put back: a role may not make an extension, and rows made since may
/// break a foreign key.
fn tried(statement: &str) -> String {
    format!(
        "DO $termaxa$ BEGIN\n{statement};\nEXCEPTION WHEN OTHERS THEN RAISE WARNING \
         'not put back: %', SQLERRM;\nEND $termaxa$;\n"
    )
}

fn dump_part(
    call: &crate::pg::Call,
    flag: &str,
    names: &[String],
    part: &Path,
    until: Option<Instant>,
) -> Result<bool> {
    // ONLY the connection parameters, rebuilt (see pg::connection_args).
    // Copying the psql argv verbatim used to void insurance silently: psql's
    // `-t` is pg_dump's `--table`, and `-X`/`-A`/`-1` are not pg_dump options,
    // so pg_dump exited non-zero, `take` returned Err, and `hook` ignored it.
    // `psql -X -d shop -c "TRUNCATE users"` got no backup while the same
    // command without `-X` did.
    let mut dump = call.child("pg_dump").map_err(anyhow::Error::msg)?;
    for name in names {
        dump.args([flag, name]);
    }
    dump.args(["--clean", "--if-exists", "-w"]);
    // In a container there is no file of ours to write.
    let to = match call.is_inside() {
        true => Some(fs::File::create(part)?.into()),
        false => {
            dump.arg("-f").arg(part);
            None
        }
    };
    let out = crate::child::output(&mut dump, None, to, until).map_err(|e| match e.kind() {
        io::ErrorKind::TimedOut => anyhow::Error::msg(crate::pg::NOT_COPIED),
        io::ErrorKind::NotFound => anyhow::Error::msg("pg_dump not found on PATH"),
        _ => anyhow::anyhow!("pg_dump did not start: {e}"),
    })?;
    if out.status.success() {
        return Ok(true);
    }
    let why = crate::pg::said(&out.stderr);
    let none = why.contains("no matching tables were found")
        || why.contains("no matching schemas were found")
        || crate::pg::no_such_database(&why);
    match none {
        true => Ok(false),
        false => bail!("pg_dump failed: {why}"),
    }
}

/// A line `pg_dump` sets up its session with, set for the one transaction a
/// dump is put back in. Behind a pooler the connection is somebody else's
/// next: through 0.30.0 a rollback left it with an empty search path, and
/// the application's own tables were not found on it (measured Dec 23,
/// 2026). By the names `pg_dump` sets, since a line of a function's body can
/// begin with `SET` too.
///
/// And only where the server has the setting. `pg_dump` 17 and later write
/// `SET transaction_timeout = 0;` whatever the server is, a server before 17
/// refuses it, and a restore is one transaction: through 0.30.0 no dropped
/// table came back with a client newer than the server (measured Dec 24,
/// 2026). The two settings with a quoted value are in every server.
fn for_this_transaction(line: &str) -> std::borrow::Cow<'_, str> {
    const SESSION: [&str; 15] = [
        "statement_timeout",
        "lock_timeout",
        "idle_in_transaction_session_timeout",
        "transaction_timeout",
        "client_encoding",
        "standard_conforming_strings",
        "check_function_bodies",
        "xmloption",
        "client_min_messages",
        "row_security",
        "default_tablespace",
        "default_table_access_method",
        "default_with_oids",
        "escape_string_warning",
        "search_path",
    ];
    if line == "SELECT pg_catalog.set_config('search_path', '', false);" {
        return "SELECT pg_catalog.set_config('search_path', '', true);".into();
    }
    match line.strip_prefix("SET ").and_then(|l| l.split_once(" = ")) {
        Some((name, value)) if SESSION.contains(&name) && value.ends_with(';') => {
            let plain = value.trim_end_matches(';');
            match plain
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                true => format!(
                    "SELECT pg_catalog.set_config(name, '{plain}', true) \
                     FROM pg_catalog.pg_settings WHERE name = '{name}';"
                )
                .into(),
                false => format!("SET LOCAL {name} = {value}").into(),
            }
        }
        _ => line.into(),
    }
}

/// `part` on its way into `to`, without the lines that drop and make the
/// schemas themselves: what was made in one since is not the dump's to drop,
/// and a schema is made again above, where it is not there.
fn without_schemas(part: &Path, schemas: &[String], to: &mut impl io::Write) -> io::Result<()> {
    use std::io::BufRead;
    let mut from = io::BufReader::new(fs::File::open(part)?);
    let made: HashSet<String> = schemas
        .iter()
        .flat_map(|s| {
            [
                format!("DROP SCHEMA IF EXISTS {s};"),
                format!("CREATE SCHEMA {s};"),
            ]
        })
        .collect();
    let mut line: Vec<u8> = Vec::new();
    let mut rows = false;
    loop {
        line.clear();
        if from.read_until(b'\n', &mut line)? == 0 {
            return Ok(());
        }
        let text = String::from_utf8_lossy(&line);
        let text = text.trim_end();
        if rows {
            rows = text != "\\.";
        } else if made.contains(text) {
            continue;
        } else {
            rows = copied_into(text).is_some();
            if let std::borrow::Cow::Owned(set) = for_this_transaction(text) {
                writeln!(to, "{set}")?;
                continue;
            }
        }
        to.write_all(&line)?;
    }
}

// ---------------------------------------------------------------------------
// rm: copy targets aside before deletion
// ---------------------------------------------------------------------------

/// Paths a delete command would destroy, resolved to real filesystem paths.
///
/// Two bugs lived in the previous version, both surfaced when the v0.14 delete
/// preview and this function disagreed about the same command:
///
///   1. It built paths with `PathBuf::from(token)`, so a Git Bash form like
///      `/c/Users/x/Desktop` never passed `.exists()` on Windows and the
///      command silently got NO insurance — while the identical target written
///      `C:\Users\x\Desktop` was fully backed up. Path syntax must never
///      decide whether a safety net exists.
///   2. It matched only `rm`, so PowerShell and cmd deletes were uninsured
///      even though the classifier and the policy both recognise them.
///
/// Everything here routes through `crate::delete` — the same resolution and
/// the same per-shell flag rules the preview uses — so the two engines cannot
/// disagree about what a command targets.
/// Files a truncating redirect is about to write over.
///
/// v0.15, #14. `cat /dev/null > .env` destroys a file without deleting
/// anything, so `rm_targets` never saw it and no backup was taken. Insurance is
/// the same mechanism as for a delete — copy aside first — because the outcome
/// is the same: the contents are gone.
///
/// v0.16 §1.5: consumes the redirects the segment arrived with, from the same
/// split every other engine reads. Until now this function re-scanned its
/// input string — the one caller that computed redirects from something other
/// than a split segment, which is exactly how two engines start disagreeing
/// about what a command targets (decision #37).
///
/// Only files that already EXIST are insurable. `> newfile` creates rather than
/// destroys, and backing up a path with no contents is noise in the manifest.
/// Appends (`>>`) are excluded here by `Overwrite::truncates`.
/// Existing files a command writes through its own options (`find -fprint`,
/// `git … --output`, `sed -i`/`w`, `psql -o`), insured the way a redirect's
/// target is: copied before the command runs.
fn option_overwrite_paths(tokens: &[String], cwd: Option<&Path>) -> Option<Vec<PathBuf>> {
    // A runner's own output file (`time -o`, `strace -o`) is written before
    // the command it runs starts, with or without one.
    let mut written = crate::delete::runner_writes(tokens);
    if let Some((head, at)) = crate::delete::resolve_head(tokens) {
        written.extend(crate::resolve::option_write_targets(
            &head,
            &tokens[at + 1..],
        ));
    }
    let paths: Vec<PathBuf> = written
        .iter()
        .filter(|p| !p.is_empty())
        .filter_map(|p| resolve_in(p, cwd))
        .flat_map(|p| crate::resolve::lost_at(tokens, p))
        .collect();
    if paths.is_empty() {
        None
    } else {
        Some(paths)
    }
}

/// A redirect's targets, an option's written files and what a copy or a
/// move writes over, together, each once. A redirect resolves where the
/// shell is (`shell`); an option's file and a copy's destination are the
/// command's own operands (`operands`, after git's `-C`).
fn all_overwrite_paths(
    segment: &crate::shell::Segment,
    shell: Option<&Path>,
    operands: Option<&Path>,
    cwd: &Path,
) -> Option<Vec<PathBuf>> {
    let mut paths = overwrite_paths_in(&segment.redirects, shell).unwrap_or_default();
    // An option's written file is read over the words as the program gets
    // them, an empty one among them (`tokenize_words`), as the path rules
    // read it.
    let words = crate::delete::tokenize_words(segment.command());
    let more = option_overwrite_paths(&words, operands)
        .unwrap_or_default()
        .into_iter()
        .chain(replaced_paths(segment, operands, cwd))
        // `tee`, `dd`, `truncate`, `sort -o` and the rest that name the file
        // they write: previewed since v0.16, and copied since 0.30.1.
        .chain(crate::resolve::written_over_by_name(
            segment,
            &crate::resolve::EvalContext::at(cwd),
        ));
    let mut named: HashSet<PathBuf> = paths.iter().cloned().collect();
    for p in more {
        if named.insert(p.clone()) {
            paths.push(p);
        }
    }
    if paths.is_empty() {
        None
    } else {
        Some(paths)
    }
}

/// What a copy, a move or an unpacking writes over, and what an `rsync
/// --delete` removes, that its preview reports (#12): the file it lands on,
/// when its destination is a file, and when it lands in a directory, the
/// files there it replaces, if the delete preview's warning signs are on
/// them (`resolve::Replacement::signs`). Past the budget none of a
/// directory's are copied, and the preview says it is not recoverable.
///
/// A mirror that removes anything is copied for with no such sign (0.30.1),
/// as `rm` is, unless a build rebuilds what is there: `rsync -a --delete
/// tpl/ docs/` took `docs/`'s own files with no copy, and nothing said so.
///
/// Until #12 a `cp` or a `mv` onto an existing file was previewed as a loss
/// with "no backup covers this command — NOT recoverable", while the
/// README's table said the file was copied first.
fn replaced_paths(
    segment: &crate::shell::Segment,
    operands: Option<&Path>,
    cwd: &Path,
) -> Vec<PathBuf> {
    let mut ctx = crate::resolve::EvalContext::at(operands.unwrap_or(cwd));
    ctx.cwd_known = operands.is_some();
    let root = project_root_of(cwd);
    crate::resolve::segment_replacements(segment, &ctx)
        .into_iter()
        .filter(|r| !r.into_directory || !r.capped)
        .flat_map(|r| {
            let rebuilt =
                crate::delete::reproducible_within(&r.destination, root.as_deref()).is_some();
            let lost = !r.into_directory
                || (!r.removed.is_empty() && !rebuilt)
                || !r.signs(root.as_deref()).is_empty();
            let all = r.files.into_iter().chain(r.removed).chain(r.moved);
            all.filter(|_| lost).collect::<Vec<_>>()
        })
        .collect()
}

fn overwrite_paths_in(
    redirects: &[crate::shell::Overwrite],
    cwd: Option<&Path>,
) -> Option<Vec<PathBuf>> {
    let paths: Vec<PathBuf> = redirects
        .iter()
        .filter(|o| o.truncates)
        .filter_map(|o| resolve_in(&o.target, cwd))
        .filter(|p| p.is_file())
        // The shell writes through a link: until 0.30.1 the link alone was
        // copied, and the file it leads to was gone.
        .map(|p| {
            if is_link(&p) {
                p.canonicalize().unwrap_or(p)
            } else {
                p
            }
        })
        .collect();
    if paths.is_empty() {
        None
    } else {
        Some(paths)
    }
}

/// A path resolved in `cwd`, or, when the directory is unknown (a `cd` the
/// gate cannot follow), only if it does not depend on one.
fn resolve_in(raw: &str, cwd: Option<&Path>) -> Option<PathBuf> {
    match cwd {
        Some(c) => Some(crate::delete::resolve_path_in(raw, c)),
        None if crate::delete::is_dir_independent(raw) => {
            Some(crate::delete::resolve_path_in(raw, Path::new("/")))
        }
        None => None,
    }
}

/// The paths a delete takes. `None` when it names none that is there, or
/// opens into more than the copy can hold (`delete::Opens::Unread`), which
/// the preview says of it.
fn rm_targets_in(
    tokens: &[String],
    cwd: Option<&Path>,
    loose: crate::words::Loose,
) -> Option<Vec<PathBuf>> {
    // Same head resolution the classifier and the preview use. When these
    // disagreed, a command could be CLASSIFIED destructive and take no
    // insurance - gated without a net, which is worse than missing both.
    let (head, at) = crate::delete::delete_head(tokens)?;
    let words = &tokens[at + 1..];
    let operands = crate::delete::operands(&head, words);
    let mut paths: Vec<PathBuf> = Vec::new();
    for (word, _) in words.iter().zip(operands).filter(|(_, operand)| *operand) {
        let Some(p) = resolve_in(word, cwd) else {
            continue;
        };
        let opened = crate::delete::opens(word, cwd.unwrap_or(Path::new("/")), loose);
        let taken = match opened {
            crate::delete::Opens::Into(opened) => opened,
            // `rm -r 'a*'` takes the file of that name, quotes and all.
            _ => vec![p],
        };
        let ends = if word.ends_with('/') { "/" } else { "" };
        paths.extend(taken.into_iter().map(|p| {
            // #7: what is copied is what the preview counts. `rm -r link/`
            // removes what the link points to, and so may a command whose
            // handling of links is unmeasured: that is copied. `rm -r link`
            // removes only the link, copied as one by `Copier`.
            let named = format!("{}{ends}", p.display());
            match crate::delete::link_reach(&head, &named, &p) {
                crate::delete::LinkReach::Through(behind)
                | crate::delete::LinkReach::Unmeasured { behind, .. } => behind,
                _ => p,
            }
        }));
    }
    paths.retain(|p| fs::symlink_metadata(p).is_ok());
    if paths.is_empty() {
        None
    } else {
        Some(paths)
    }
}

/// The files a line loses, gathered from every command of it and copied
/// aside together, each once.
#[derive(Default)]
struct Aside {
    /// The commands that lose them.
    commands: Vec<String>,
    paths: Vec<PathBuf>,
    rebuilt: Vec<PathBuf>,
    /// What is in either list.
    named: HashSet<PathBuf>,
}

impl Aside {
    fn add(&mut self, command: &str, paths: &[PathBuf], rebuilt: &[PathBuf]) {
        if paths.is_empty() && rebuilt.is_empty() {
            return;
        }
        if !self.commands.iter().any(|c| c == command) {
            self.commands.push(command.to_string());
        }
        for (new, into) in [(paths, &mut self.paths), (rebuilt, &mut self.rebuilt)] {
            for p in new {
                if self.named.insert(p.clone()) {
                    into.push(p.clone());
                }
            }
        }
    }

    /// Copy them under one id. What could not be copied is told to `taken`,
    /// and does not cost the rest its copy: one file nobody could read used
    /// to leave a whole directory without one.
    fn copy(self, termaxa_dir: &Path, line: &str, taken: &mut Taken) -> Option<BackupRecord> {
        // The same budget the preview counts under, checked before a single
        // byte is copied: above it the preview has already said "NOT
        // recoverable", and a copy that then runs for minutes inside the hook -
        // and lands on disk, uncapped - was the Jul 9 receipt (#72).
        let (large, small): (Vec<PathBuf>, Vec<PathBuf>) =
            self.paths.into_iter().partition(|p| too_large(p));
        taken.too_large.extend(large.iter().map(|p| Missed {
            what: p.display().to_string(),
            why: crate::delete::too_large_to_copy(),
        }));
        // What lies in a directory copied whole is in that copy.
        let whole: HashSet<&Path> = small.iter().map(PathBuf::as_path).collect();
        let paths: Vec<&PathBuf> = small
            .iter()
            .filter(|p| {
                !p.ancestors()
                    .skip(1)
                    .any(|d| whole.contains(d) && !is_link(d))
            })
            .collect();
        // What a build makes again goes last, and what of it cannot be copied
        // is no loss: `rm -rf node_modules` on a slow disk is not held for
        // it, and does not take the time from the files that are.
        let root = paths.first()?.parent().and_then(project_root_of);
        let made = |p: &Path| crate::delete::reproducible_within(p, root.as_deref()).is_some();
        let (made, own): (Vec<&PathBuf>, Vec<&PathBuf>) = paths.into_iter().partition(|p| made(p));
        // None of them is copied, for one reason.
        let none = |why: &str| -> Vec<Missed> {
            own.iter()
                .map(|p| Missed {
                    what: p.display().to_string(),
                    why: why.to_string(),
                })
                .collect()
        };
        let (id, ts) = match claim(termaxa_dir) {
            Ok(claimed) => claimed,
            Err(e) => {
                taken.failed.extend(none(&format!("{e:#}")));
                return None;
            }
        };
        let dir = termaxa_dir.join("backups").join(&id);
        let mut copier = Copier {
            until: FINISH_BY.with(std::cell::Cell::get),
            ..Copier::default()
        };
        let mut rebuilt: Vec<String> = self
            .rebuilt
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        let mut items: Vec<serde_json::Value> = Vec::new();
        // The names taken at the top of the copy, in lower case: a
        // case-insensitive filesystem holds one `Config.json` and `config.json`.
        let mut names: HashSet<String> = HashSet::new();
        for (k, &p) in own.iter().chain(&made).enumerate() {
            let name = p
                .file_name()
                .map(|n| n.to_os_string())
                .unwrap_or_else(|| "item".into());
            // Each path is copied to a place of its own. Two with one name
            // (`rm a/config.json b/config.json`) were both copied to
            // `<id>/config.json`, the second over the first, and `rollback`
            // put the second's content back in both places: 0.24.0 reported
            // "2 path(s) copied" and restored `b`'s file over `a` (measured Nov
            // 24, 2026). A name already taken goes into a numbered directory.
            let dest = if names.insert(name.to_string_lossy().to_lowercase()) {
                dir.join(&name)
            } else {
                let mut n = 2usize;
                while !names.insert(n.to_string()) {
                    n += 1;
                }
                dir.join(n.to_string()).join(&name)
            };
            let missed = copier.missed.len();
            copier.copy(p, &dest);
            let is_made = k >= own.len();
            if is_made && copier.stopped.take().is_some() {
                copier.missed.truncate(missed);
                let _ = fs::remove_dir_all(&dest);
                rebuilt.push(p.display().to_string());
                continue;
            } else if is_made {
                rebuilt.extend(copier.missed.drain(missed..).map(|m| m.what));
            } else if copier.stopped.is_some() {
                break;
            }
            if fs::symlink_metadata(&dest).is_err() {
                continue; // nothing of it was copied, or there was nothing to copy
            }
            // The original modes, recorded beside the copy: the copy itself is
            // made private, so a restore has nothing else to read them from.
            // Max Petrusenko's field report (Oct 9, 2026): a 755 script came
            // back from rollback without its executable bit.
            let mut beside = Beside::default();
            beside.record(p, Path::new(""));
            match digest(&dest) {
                Ok(digest) => {
                    let mut item = serde_json::json!({
                        "original": path_value(&place_of(p)),
                        "saved_as": path_value(&dest),
                        "link": is_link(&dest),
                        "digest": digest,
                        "modes": beside.modes,
                    });
                    if !beside.shared.is_empty() {
                        item["shared"] = beside.shared.into();
                    }
                    items.push(item);
                }
                Err(e) => copier.miss(p, &format!("its copy cannot be read back: {e}")),
            }
        }
        // Stopped before the end, what was copied is taken away again: the
        // line is asked about or held, and part of what it takes is no copy
        // of it and holds the disk, once more for every try.
        if let Some(why) = copier.stopped {
            let _ = fs::remove_dir_all(&dir);
            taken.failed.extend(none(why));
            return None;
        }
        let (longest, links_left) = (copier.longest, copier.links_left);
        taken.failed.append(&mut copier.missed);
        if items.is_empty() {
            let _ = fs::remove_dir_all(&dir);
            return None;
        }
        let mut note = format!("{} path(s) copied to {}", items.len(), dir.display());
        if !rebuilt.is_empty() {
            let more = match rebuilt.len().saturating_sub(3) {
                0 => String::new(),
                n => format!(" and {n} more"),
            };
            rebuilt.truncate(3);
            note.push_str(&format!(
                "; not copied (rebuilt by a build): {}{more}",
                rebuilt.join(", ")
            ));
        }
        if links_left > 0 {
            note.push_str(&format!(
                "; {links_left} link(s) left out: this system lets only an administrator make one"
            ));
        }
        if let Some(missing) = taken.missing() {
            note.push_str(&format!("; {missing}"));
        }
        Some(BackupRecord {
            id,
            ts,
            kind: "files".into(),
            command: match self.commands.as_slice() {
                [one] => one.clone(),
                _ => line.to_string(),
            },
            // `longest_path` is the length of the longest path the copy wrote,
            // so `backups` can say when a backup exceeds Windows' 260-character
            // limit and only `rollback` can read it (Rust writes and reads
            // extended-length paths; Explorer and PowerShell do not walk them).
            data: serde_json::json!({ "items": items, "longest_path": longest }),
            note,
        })
    }
}

/// Where `p` is, with every link on the way to it resolved. A link itself is
/// where it stands, not where it leads: through 0.30.0 it was recorded as
/// the file it led to, and `rollback` then tried to make a link in that
/// file's place, so a deleted link never came back (Dec 23, 2026).
fn place_of(p: &Path) -> PathBuf {
    if is_link(p) {
        let dir = match p.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => Path::new("."),
        };
        if let (Ok(dir), Some(name)) = (dir.canonicalize(), p.file_name()) {
            return dir.join(name);
        }
    }
    p.canonicalize().unwrap_or_else(|_| p.to_path_buf())
}

/// A path as the manifest holds it: its text, or its bytes when it has none.
fn path_value(p: &Path) -> serde_json::Value {
    #[cfg(unix)]
    if p.to_str().is_none() {
        use std::os::unix::ffi::OsStrExt;
        return serde_json::json!({ "bytes": p.as_os_str().as_bytes() });
    }
    serde_json::json!(p.display().to_string())
}

fn path_of(v: &serde_json::Value) -> Option<PathBuf> {
    #[cfg(unix)]
    if let Some(bytes) = v["bytes"].as_array() {
        use std::os::unix::ffi::OsStringExt;
        let bytes = bytes
            .iter()
            .map(|b| b.as_u64().and_then(|b| u8::try_from(b).ok()))
            .collect::<Option<Vec<u8>>>()?;
        return Some(std::ffi::OsString::from_vec(bytes).into());
    }
    v.as_str().map(PathBuf::from)
}

/// Which file this is, when it has another name too (a hard link): its
/// place on the disk and when it was made, since a place is used again.
/// `None` for a file with one name.
#[cfg(unix)]
fn identity(_: &Path, meta: &fs::Metadata) -> io::Result<Option<String>> {
    use std::os::unix::fs::MetadataExt;
    if meta.nlink() < 2 {
        return Ok(None);
    }
    let made = meta
        .created()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());
    Ok(Some(format!("{}:{}:{made}", meta.dev(), meta.ino())))
}

/// Windows counts a file's names, and the standard library reads the count
/// without giving it out (`number_of_links` is not stable). A place on NTFS
/// has the number of times it was used in it, so it is one file's alone.
#[cfg(windows)]
fn identity(p: &Path, _: &fs::Metadata) -> io::Result<Option<String>> {
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    /// `BY_HANDLE_FILE_INFORMATION`.
    #[repr(C)]
    #[derive(Default)]
    struct Info {
        attributes: u32,
        made: [u32; 2],
        read: [u32; 2],
        written: [u32; 2],
        volume: u32,
        size: [u32; 2],
        names: u32,
        place: [u32; 2],
    }
    extern "system" {
        fn GetFileInformationByHandle(file: *mut core::ffi::c_void, info: *mut Info) -> i32;
    }
    /// The link and not what it leads to.
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    // Opened for no access, which is what asking about a file takes: one
    // that another program holds open answers too.
    let file = fs::OpenOptions::new()
        .access_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(p)?;
    let mut info = Info::default();
    // SAFETY: the handle is open for as long as `file` is, and `info` is as
    // long as the structure the call fills, which it does or returns 0.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle().cast(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let [high, low] = info.place;
    Ok((info.names > 1).then(|| format!("{}:{high}:{low}", info.volume)))
}

#[cfg(not(any(unix, windows)))]
fn identity(_: &Path, _: &fs::Metadata) -> io::Result<Option<String>> {
    Err(io::ErrorKind::Unsupported.into())
}

/// What a copy does not hold of the files in it, keyed by the path relative
/// to its top (`""` for the top itself).
#[derive(Default)]
struct Beside {
    /// The permission bits, as octal strings. Windows has none, and a
    /// restore there keeps what the copy produced.
    modes: serde_json::Map<String, serde_json::Value>,
    /// The `identity` of each file that has another name.
    shared: serde_json::Map<String, serde_json::Value>,
}

impl Beside {
    /// Of `src` and everything under it. Links are skipped: their bits are
    /// the target's.
    fn record(&mut self, src: &Path, rel: &Path) {
        let Ok(meta) = fs::symlink_metadata(src) else {
            return;
        };
        if meta.file_type().is_symlink() {
            return;
        }
        let key = rel.to_string_lossy();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let bits = format!("{:o}", meta.permissions().mode() & 0o7777);
            self.modes.insert(key.to_string(), bits.into());
        }
        if meta.is_file() {
            if let Ok(Some(id)) = identity(src, &meta) {
                self.shared.insert(key.to_string(), id.into());
            }
        } else if let Ok(entries) = fs::read_dir(src) {
            for entry in entries.flatten() {
                self.record(&entry.path(), &rel.join(entry.file_name()));
            }
        }
    }
}

/// Put the recorded permission bits back on a restored tree. A path the
/// record does not name keeps what the copy gave it; a backup written
/// before the modes were recorded restores as it did before.
fn restore_modes(root: &Path, modes: &serde_json::Map<String, serde_json::Value>) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // The last first, which is what a directory holds before the
        // directory: one that nobody may enter is closed when it is done.
        for (rel, mode) in modes.iter().rev() {
            let Some(bits) = mode.as_str().and_then(|m| u32::from_str_radix(m, 8).ok()) else {
                continue;
            };
            let path = if rel.is_empty() {
                root.to_path_buf()
            } else {
                root.join(rel)
            };
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(bits));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (root, modes);
    }
}

/// Why a copy given up at its end was not made (`finish_by`).
const NO_TIME: &str = "too large to copy in the time a hook has";

/// Copies trees aside, and remembers what it could not copy.
#[derive(Default)]
struct Copier {
    /// The longest path written.
    longest: usize,
    missed: Vec<Missed>,
    /// Links this system does not let the hook make.
    links_left: usize,
    /// Why nothing more is tried: the disk is full, or the time is over.
    stopped: Option<&'static str>,
    /// When the copying ends, finished or not (`finish_by`).
    until: Option<Instant>,
}

thread_local! {
    static FINISH_BY: std::cell::Cell<Option<Instant>> = const { std::cell::Cell::new(None) };
}

/// The copies this thread takes from now on are given up at `at`. A hook
/// answers inside its own time (`hook::LONGEST_HOOK`), and through 0.30.0 a
/// file too large to be copied in it was refused in every mode, in words
/// about a network share, with half a copy left on the disk. Given up in
/// time it is a copy that could not be made, and is asked about or held as
/// any other is (`context::without_a_copy`). `termaxa run`, which nothing
/// waits for but a person, sets no end.
pub fn finish_by(at: Instant) {
    FINISH_BY.with(|f| f.set(Some(at)));
}

/// This thread's copies have `by` more: something else was waited for that
/// was no part of their time (`hook::planned`).
pub fn finish_later(by: std::time::Duration) {
    FINISH_BY.with(|f| f.set(f.get().map(|at| at + by)));
}

/// When this thread's copies end, and no later than `limit` from now: for
/// what is asked of a database or a remote before the copying. `None` where
/// nothing waits but a person.
pub fn within(limit: std::time::Duration) -> Option<Instant> {
    FINISH_BY
        .with(std::cell::Cell::get)
        .map(|at| at.min(Instant::now() + limit))
}

/// `fs::copy`, given up at `until`. A file larger than a piece is copied
/// piece by piece, which on Linux still clones it where the disk can
/// (`copy_file_range`); on macOS a file on the same disk is cloned whole
/// and at once.
fn copy_file(src: &Path, dst: &Path, until: Option<Instant>) -> io::Result<()> {
    const PIECE: u64 = 16 << 20;
    let whole = fs::metadata(src)?.len() <= PIECE || cloned_whole(src, dst);
    let Some(until) = until.filter(|_| !whole) else {
        return fs::copy(src, dst).map(|_| ());
    };
    let mut from = fs::File::open(src)?;
    let mut to = fs::File::create(dst)?;
    while Instant::now() < until {
        if io::copy(&mut (&mut from).take(PIECE), &mut to)? == 0 {
            return Ok(());
        }
    }
    Err(io::ErrorKind::TimedOut.into())
}

#[cfg(target_os = "macos")]
fn cloned_whole(src: &Path, dst: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let disk = |p: &Path| fs::metadata(p).ok().map(|m| m.dev());
    disk(src).is_some() && disk(src) == dst.parent().and_then(disk)
}

#[cfg(not(target_os = "macos"))]
fn cloned_whole(_: &Path, _: &Path) -> bool {
    false
}

impl Copier {
    fn miss(&mut self, src: &Path, why: &str) {
        self.missed.push(Missed {
            what: src.display().to_string(),
            why: why.to_string(),
        });
    }

    /// Copy `src` and what is under it to `dst`, made private: the copy
    /// belongs to the record (`make_private`).
    fn copy(&mut self, src: &Path, dst: &Path) {
        if self.until.is_some_and(|until| Instant::now() >= until) {
            self.stopped.get_or_insert(NO_TIME);
        }
        if let Some(why) = self.stopped {
            return self.miss(src, why);
        }
        self.longest = self.longest.max(dst.as_os_str().len());
        let done = fs::symlink_metadata(src).and_then(|meta| {
            // A link is copied as a link, never followed. The preview counts a
            // link as one entry and does not walk into it; the copy used to branch
            // on `is_dir()`, which follows links, so a directory holding a link into
            // a large live tree passed the size cap as a handful of files and then
            // copied the whole live tree behind the link - the Sep 20, 2026
            // junction incident's mechanism, inside the insurance (found Sep 21).
            // On restore the same rule recreates the link rather than a directory.
            if meta.file_type().is_symlink() {
                self.copy_link(src, dst)
            } else if meta.is_dir() {
                fs::create_dir_all(dst)?;
                make_private(dst, true)?;
                for entry in fs::read_dir(src)? {
                    let entry = entry?;
                    self.copy(&entry.path(), &dst.join(entry.file_name()));
                    if self.stopped.is_some() {
                        break;
                    }
                }
                Ok(())
            } else if meta.is_file() {
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent)?;
                    make_private(parent, true)?;
                }
                // `fs::copy` PRESERVES the source's permission bits, so a
                // world-readable file stays world-readable once copied aside. That is
                // the wrong default for a backup: the copy lives in the state
                // directory and is the record's private property, whatever the
                // original was. Set after the copy because `fs::copy` writes the mode
                // itself.
                let copied =
                    copy_file(src, dst, self.until).and_then(|()| make_private(dst, false));
                if copied.is_err() {
                    // Half a file is not a copy of it.
                    let _ = fs::remove_file(dst);
                }
                copied
            } else {
                // A pipe, a socket or a device: nothing in it to lose, and
                // opening a FIFO blocks until a writer appears - inside a hook,
                // that is a harness waiting forever on a backup of a build
                // directory that happened to hold a named pipe. Until 0.30.1
                // one of them failed the copy of all the rest.
                Ok(())
            }
        });
        match done {
            Ok(()) => {}
            // Gone since it was listed: nothing of it is left to lose.
            Err(e) if e.kind() == io::ErrorKind::NotFound && fs::symlink_metadata(src).is_err() => {
            }
            Err(e) => {
                self.stopped = match e.kind() {
                    io::ErrorKind::StorageFull => Some("the disk is full"),
                    io::ErrorKind::TimedOut => Some(NO_TIME),
                    _ => None,
                };
                let why = self.stopped.map_or_else(|| e.to_string(), String::from);
                self.miss(src, &why);
            }
        }
    }

    #[cfg(unix)]
    fn copy_link(&mut self, src: &Path, dst: &Path) -> io::Result<()> {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        std::os::unix::fs::symlink(fs::read_link(src)?, dst)
    }

    /// On Windows a junction or symlink needs a privilege the hook may
    /// not have; it is left out of the copy rather than followed, which
    /// is the safe side: nothing behind it is touched or duplicated. The
    /// record's note says how many were (0.30.1).
    #[cfg(not(unix))]
    fn copy_link(&mut self, _: &Path, _: &Path) -> io::Result<()> {
        self.links_left += 1;
        Ok(())
    }
}

/// `0600` for a file, `0700` for a directory. No-op on Windows, which has a
/// different permission model that this cannot express - see SECURITY.md for
/// what that means for the Windows boundary story.
fn make_private(path: &Path, is_dir: bool) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut p = fs::metadata(path)?.permissions();
        p.set_mode(if is_dir { 0o700 } else { 0o600 });
        fs::set_permissions(path, p)?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, is_dir);
    }
    Ok(())
}

/// What a copy holds, in one value: every entry's place below it, its kind,
/// and a file's content. `rollback` works it out again before it puts
/// anything back: through 0.30.0 a copy somebody had written over was put
/// back as if it were the file (Dec 23, 2026).
///
/// Quick rather than cryptographic, because a hook waits for it and what it
/// tells is damage. Whoever can write the copy can write its record too, and
/// what keeps both from an agent is where they are kept. A file of more than
/// `SUMMED` is summed by its length and as much of it in pieces from end to
/// end: read whole, a file of 3 GB took the hook from 1.4 seconds to 5.1.
fn digest(root: &Path) -> io::Result<String> {
    const SUMMED: u64 = 16 << 20;
    const PIECES: u64 = 64;
    fn walk(at: &Path, below: &Path, sum: &mut Sum) -> io::Result<()> {
        let meta = fs::symlink_metadata(at)?;
        sum.add(below.to_string_lossy().as_bytes());
        if meta.file_type().is_symlink() {
            sum.add(b"link");
            sum.add(fs::read_link(at)?.to_string_lossy().as_bytes());
        } else if meta.is_dir() {
            sum.add(b"directory");
            let mut names: Vec<_> = fs::read_dir(at)?
                .map(|e| e.map(|e| e.file_name()))
                .collect::<io::Result<_>>()?;
            names.sort();
            for name in names {
                walk(&at.join(&name), &below.join(&name), sum)?;
            }
        } else {
            sum.add(b"file");
            let mut file = fs::File::open(at)?;
            if meta.len() > SUMMED {
                sum.add(&meta.len().to_le_bytes());
                let mut piece = vec![0u8; (SUMMED / PIECES) as usize];
                let last = meta.len() - piece.len() as u64;
                for k in 0..PIECES {
                    file.seek(io::SeekFrom::Start(last / (PIECES - 1) * k))?;
                    file.read_exact(&mut piece)?;
                    sum.add(&piece);
                }
                file.seek(io::SeekFrom::Start(last))?;
                file.read_exact(&mut piece)?;
                sum.add(&piece);
                return Ok(());
            }
            let mut buf = vec![0u8; 1 << 16];
            loop {
                let mut n = 0;
                // Whole buffers, so the same content is read in the same
                // pieces whatever a single read returns.
                while n < buf.len() {
                    match file.read(&mut buf[n..])? {
                        0 => break,
                        got => n += got,
                    }
                }
                sum.add(&buf[..n]);
                if n < buf.len() {
                    break;
                }
            }
        }
        Ok(())
    }
    let mut sum = Sum(0xcbf2_9ce4_8422_2325);
    walk(root, Path::new(""), &mut sum)?;
    Ok(format!("{:016x}", sum.0))
}

/// FNV-1a over eight bytes at a time. Each step is one-to-one in the word it
/// takes, so a change to one word always changes the result.
struct Sum(u64);

impl Sum {
    fn add(&mut self, bytes: &[u8]) {
        let mut step = |word: u64| {
            self.0 = (self.0 ^ word).wrapping_mul(0x0000_0100_0000_01b3);
            self.0 ^= self.0 >> 32;
        };
        let (words, rest) = bytes.as_chunks::<8>();
        for w in words {
            step(u64::from_le_bytes(*w));
        }
        let mut last = [0u8; 8];
        last[..rest.len()].copy_from_slice(rest);
        step(u64::from_le_bytes(last));
        step(bytes.len() as u64);
    }
}

// ---------------------------------------------------------------------------
// manifest + restore
// ---------------------------------------------------------------------------

fn backups_dir(termaxa_dir: &Path) -> Result<PathBuf> {
    let dir = termaxa_dir.join("backups");
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn append_manifest(termaxa_dir: &Path, record: &BackupRecord) -> Result<()> {
    let path = backups_dir(termaxa_dir)?.join("manifest.jsonl");
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    crate::audit::add_line(&mut f, &serde_json::to_string(record)?)?;
    Ok(())
}

pub fn list(termaxa_dir: &Path) -> Result<Vec<BackupRecord>> {
    let path = backups_dir(termaxa_dir)?.join("manifest.jsonl");
    if !path.exists() {
        return Ok(Vec::new());
    }
    // Several records on one line are several records: two hooks that wrote
    // at one moment left some that way (`audit::add_line`).
    Ok(fs::read_to_string(path)?
        .lines()
        .flat_map(|l| {
            serde_json::Deserializer::from_str(l)
                .into_iter()
                .map_while(Result::ok)
                .collect::<Vec<BackupRecord>>()
        })
        .collect())
}

/// The ids of backups a prune record says were removed. The manifest stays
/// append-only: a prune is one more record, of kind `prune`, and this is
/// how the listing and `restore` know what is gone.
pub fn pruned_ids(records: &[BackupRecord]) -> HashSet<String> {
    records
        .iter()
        .filter(|r| r.kind == "prune")
        .filter_map(|r| r.data["removed"].as_array())
        .flatten()
        .filter_map(|v| v.as_str().map(String::from))
        .collect()
}

/// What a prune removed.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Pruned {
    pub removed: Vec<String>,
    /// Backups that were eligible and left in place because `limit` was hit.
    pub remaining: usize,
}

/// Apply the retention rule (#72): a backup is eligible only when it is
/// both outside the `keep` most recent and older than `days`. Eligible
/// backups are removed oldest first, up to `limit` of them (`None` for all),
/// their directories deleted and one `prune` record appended naming them.
/// A `take` calls this with a limit of one, so the hook does the bounded
/// amount of deletion each time and never a whole backlog at once;
/// `termaxa backups --prune` calls it with no limit. Kinds that keep nothing
/// on disk (`git-ref`) are never pruned: their record is the whole backup.
pub fn prune(
    termaxa_dir: &Path,
    retention: crate::policy::Retention,
    limit: Option<usize>,
) -> Result<Pruned> {
    let records = list(termaxa_dir)?;
    let gone = pruned_ids(&records);
    let mut live: Vec<&BackupRecord> = records
        .iter()
        .filter(|r| r.kind != "prune" && r.kind != "git-ref" && !gone.contains(&r.id))
        .collect();
    // Newest first, by the millisecond stamp in the id (`b-<ms>`); the
    // timestamp string is for people.
    let stamp = |r: &BackupRecord| -> u128 {
        r.id.strip_prefix("b-")
            .and_then(|s| s.parse::<u128>().ok())
            .unwrap_or(0)
    };
    live.sort_by_key(|r| std::cmp::Reverse(stamp(r)));
    let (now_ms, ts) = now();
    let cutoff = now_ms.saturating_sub(u128::from(retention.days) * 86_400_000);
    let mut eligible: Vec<&BackupRecord> = live
        .iter()
        .skip(retention.keep)
        .filter(|r| stamp(r) < cutoff)
        .copied()
        .collect();
    eligible.reverse(); // oldest first
    let take_n = limit.unwrap_or(eligible.len()).min(eligible.len());
    let remaining = eligible.len() - take_n;
    let mut removed = Vec::new();
    for r in eligible.into_iter().take(take_n) {
        let backups = backups_dir(termaxa_dir)?;
        let parts = r.data["parts"].as_array().into_iter().flatten();
        // A pinned ref's bundle outlives the rest, as it does on its own.
        let parts = parts
            .filter(|p| p["kind"] != "git-ref")
            .filter_map(|p| p["id"].as_str());
        for id in std::iter::once(r.id.as_str()).chain(parts) {
            let dir = backups.join(id);
            if dir.exists() {
                fs::remove_dir_all(&dir)
                    .with_context(|| format!("cannot remove {}", dir.display()))?;
            }
        }
        // Where a dump was kept through 0.30.0, and left when it was pruned.
        let _ = fs::remove_file(backups.join(format!("{}-pg.sql", r.id)));
        removed.push(r.id.clone());
    }
    if !removed.is_empty() {
        let (ts_ms, _) = now();
        append_manifest(
            termaxa_dir,
            &BackupRecord {
                id: format!("p-{ts_ms}"),
                ts,
                kind: "prune".into(),
                command: String::new(),
                data: serde_json::json!({
                    "removed": removed,
                    "keep": retention.keep,
                    "days": retention.days,
                }),
                note: format!(
                    "{} backup(s) pruned (retention: keep {}, {} days)",
                    removed.len(),
                    retention.keep,
                    retention.days
                ),
            },
        )?;
    }
    Ok(Pruned { removed, remaining })
}

/// Restore a backup by id. `confirm` is the caller's y/N gate result —
/// restores are writes and get the same respect as any other write.
///
/// A restore makes nothing worse. The copy is looked at before anything is
/// touched; what is there now and would be written over becomes a backup of
/// its own first, or nothing is put back; a link that stands where a file
/// was is taken away, never written through; and what was put back is
/// compared with the copy before it is called restored. Through 0.30.0 it
/// copied the copy over whatever was at the path (all measured Dec 23,
/// 2026): after `ln -sf app.py notes.md`, rolling the notes back wrote them
/// over `app.py`, a link to `~/.ssh/authorized_keys` in their place took
/// them there, a file written since was gone, and each said "✓ restored".
pub fn restore(termaxa_dir: &Path, id: &str) -> Result<String> {
    let records = list(termaxa_dir)?;
    if pruned_ids(&records).contains(id) {
        bail!(
            "backup `{}` was pruned by the retention rule and cannot be restored — see `termaxa backups`",
            id
        );
    }
    let record = records
        .into_iter()
        .find(|r| r.id == id)
        .with_context(|| format!("no backup with id `{}` — see `termaxa backups`", id))?;
    restore_record(termaxa_dir, &record)
}

fn restore_record(termaxa_dir: &Path, record: &BackupRecord) -> Result<String> {
    match record.kind.as_str() {
        "several" => {
            let parts: Vec<BackupRecord> =
                serde_json::from_value(record.data["parts"].clone()).context("bad record")?;
            // From the line's last command back to its first. One that
            // cannot be undone does not keep the others from it.
            let (mut said, mut failed) = (Vec::new(), Vec::new());
            for part in parts.iter().rev() {
                match restore_record(termaxa_dir, part) {
                    Ok(m) => said.push(m),
                    Err(e) => failed.push(format!("`{}`: {e:#}", part.command)),
                }
            }
            if failed.is_empty() {
                return Ok(said.join("; "));
            }
            let done = if said.is_empty() {
                String::new()
            } else {
                format!(" ({} was)", said.join("; "))
            };
            bail!("not undone: {}{done}", failed.join("; "))
        }
        "git-ref" => restore_git_ref(termaxa_dir, record),
        "git-stash" => {
            let sha = record.data["sha"].as_str().context("bad record")?;
            let repo = record.data["repo"].as_str().context("bad record")?;
            let n = record.data["files"]
                .as_array()
                .map(|a| a.len())
                .unwrap_or(0);
            if let Some(reference) = record.data["ref"].as_str() {
                ensure_pinned(repo, sha, &record.data, &[reference])?;
            }
            // `--index` also restores what was staged; if the index refuses,
            // the text still comes back without it. Git itself refuses to
            // write over a change made since.
            let apply = |index: bool| {
                let mut args = vec!["stash", "apply"];
                if index {
                    args.push("--index");
                }
                args.push(sha);
                Command::new("git").current_dir(repo).args(&args).output()
            };
            let mut out = apply(true)?;
            if !out.status.success() {
                out = apply(false)?;
            }
            if !out.status.success() {
                bail!(
                    "git stash apply failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            Ok(format!(
                "uncommitted changes in {} file(s) restored from {}",
                n,
                &sha[..8.min(sha.len())]
            ))
        }
        "git-stash-entries" => {
            let repo = record.data["repo"].as_str().context("bad record")?;
            let entries = record.data["entries"].as_array().context("bad record")?;
            // Oldest first, so the newest lands on top, as it was.
            for e in entries.iter().rev() {
                let sha = e["sha"].as_str().context("bad record")?;
                let reference = e["ref"].as_str().context("bad record")?;
                ensure_pinned(repo, sha, &record.data, &[reference])?;
                let line = e["line"].as_str().unwrap_or("restored by termaxa");
                let out = Command::new("git")
                    .current_dir(repo)
                    .args(["stash", "store", "-m", line, sha])
                    .output()?;
                if !out.status.success() {
                    bail!(
                        "git stash store failed: {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    );
                }
            }
            Ok(format!(
                "{} stash entr{} put back on the stash list",
                entries.len(),
                if entries.len() == 1 { "y" } else { "ies" }
            ))
        }
        "pg-dump" => restore_pg(termaxa_dir, record),
        "files" => restore_files(termaxa_dir, record),
        other => bail!("unknown backup kind `{}`", other),
    }
}

/// What a restore keeps before it writes, and how the person is told.
fn kept_as(kept: &Option<String>) -> String {
    match kept {
        Some(id) => {
            format!("; what was there is backup {id}, and `termaxa rollback {id}` puts it back")
        }
        None => String::new(),
    }
}

/// Push a pinned ref back. What the remote has at that name now is pinned
/// first, and the push goes through only while it still has it.
fn restore_git_ref(termaxa_dir: &Path, record: &BackupRecord) -> Result<String> {
    let sha = record.data["sha"].as_str().context("bad record")?;
    let remote = record.data["remote"].as_str().context("bad record")?;
    let target = record.data["target"].as_str().context("bad record")?;
    let full = match record.data["full"].as_str() {
        Some(full) => full.to_string(),
        None => format!("refs/heads/{target}"),
    };
    // From the repository the pin was taken in. Records written before the
    // repository was recorded push from here, as they always did.
    let repo = record.data["repo"].as_str().unwrap_or(".");
    let dir = Path::new(repo);
    let pin = record.data["pin"]
        .as_str()
        .map(String::from)
        .or_else(|| Some(format!("refs/heads/{}", record.data["branch"].as_str()?)));
    if let Some(pin) = &pin {
        ensure_pinned(repo, sha, &record.data, &[pin])?;
    }
    let short = &sha[..8.min(sha.len())];
    let there = remote_tip(dir, remote, &full)?;
    if there.as_deref() == Some(sha) {
        return Ok(format!("{remote}/{target} is at {short} already"));
    }
    let mut kept = None;
    if there.is_some() {
        let subject = format!("termaxa rollback {}", record.id);
        let present = claim(termaxa_dir).and_then(|(id, ts)| {
            backup_git_ref(termaxa_dir, &id, &ts, &subject, dir, remote, &full)
        });
        let present = present
            .and_then(|r| r.context("it moved while it was read"))
            .and_then(|r| append_manifest(termaxa_dir, &r).map(|()| r))
            .with_context(|| {
                format!("nothing was pushed: what {remote}/{target} has now could not be kept")
            })?;
        kept = Some(present.id);
    }
    let out = git(dir)
        .arg("push")
        .arg(format!(
            "--force-with-lease={full}:{}",
            there.as_deref().unwrap_or("")
        ))
        .args([remote, &format!("{sha}:{full}")])
        .output()?;
    if !out.status.success() {
        bail!(
            "restore push failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(format!(
        "{remote}/{target} restored to {short}{}",
        kept_as(&kept)
    ))
}

/// Replay a dump. A dump of rows puts back the ones that are missing and
/// leaves the rest as they are now (`merge_script`); a dump of whole tables
/// drops each before it makes it again, so a table that is there now is
/// dumped first. Either way in one transaction: all of it, or none.
fn restore_pg(termaxa_dir: &Path, record: &BackupRecord) -> Result<String> {
    let file = PathBuf::from(record.data["file"].as_str().context("bad record")?);
    if !file.is_file() {
        bail!("nothing was changed: the dump {} is gone", file.display());
    }
    // The connection comes through the allowlist the backup was taken with,
    // whichever way the record has it (`Call::recorded`): the stored `conn`
    // of a pre-0.14.1 record is the user's raw argv, which would carry
    // `-f`/`-o` into this psql call; and indexing conn[0]/conn[1..] panicked
    // on an empty array.
    let call = crate::pg::Call::recorded(&record.command, &record.data).context("bad record")?;
    let mut psql = call
        .child("psql")
        .map_err(|why| anyhow::anyhow!("nothing was changed: {why}"))?;
    let list = |key: &str| -> Vec<String> {
        let all = record.data[key].as_array().into_iter().flatten();
        all.filter_map(|t| t.as_str().map(String::from)).collect()
    };
    // Backups made before 0.30.1 may not say, and a line that drops nothing
    // had its rows dumped.
    let data_only = record.data["data_only"].as_bool().unwrap_or_else(|| {
        let line = [record.command.as_str()];
        !line.iter().any(|c| c.to_ascii_lowercase().contains("drop"))
    });
    // Put back from a script of its own: the dump as it is would leave its
    // settings on the connection, and add the rows that are there again.
    let script = file.with_extension("restore.sql");
    let mut kept = None;
    if data_only {
        let unset = record.data["unset"].as_array().cloned();
        merge_script(&file, &script, &unset.unwrap_or_default()).with_context(|| {
            format!(
                "nothing was changed: cannot read the dump {}",
                file.display()
            )
        })?;
        make_private(&script, false)?;
    } else {
        // What the dump makes again, and drops first where it is there.
        let (tables, inside, schemas) = (list("tables"), list("inside"), list("schemas"));
        let ask = |d: Destructive| crate::pg::answer(&call, &[Step::Takes(d)], None);
        let there = ask(Destructive::DropTable {
            tables: tables.iter().chain(&inside).cloned().collect(),
            cascade: true,
            if_exists: true,
        });
        let there = there.ok().flatten().unwrap_or_default();
        // A record made before 0.30.1 has a table as its statement had it.
        let tables: Vec<String> = tables.iter().map(|t| there.own_name(t)).collect();
        let ours = |name: &String| tables.contains(name) || inside.contains(name);
        let there = there.reach;
        let within = ask(Destructive::DropSchema {
            schemas: schemas.clone(),
            cascade: true,
        });
        let within = within.ok().flatten().unwrap_or_default().reach;
        let now = Whole {
            tables: tables
                .iter()
                .filter(|t| there.whole.contains(t))
                .cloned()
                .collect(),
            schemas: within.schemas,
            inside: within.inside,
            // Made since, on top of what the dump drops.
            constraints: there.constraints,
            views: there.views.into_iter().filter(|(n, _)| !ours(n)).collect(),
            ..Whole::default()
        };
        // Dropped, and not made again since, nothing is there to keep.
        let mut found = !now.is_empty();
        let present = kept_in(termaxa_dir, &record.command, "dump.sql", |file| {
            found = found && now.dump(&call, file, None)?;
            anyhow::ensure!(found, "nothing is there");
            Ok(now.data(&call))
        });
        let present = present.and_then(|mut r| {
            r.note = format!(
                "what was there before the rollback of {}: pg_dump {} → {}",
                record.id,
                now.names(),
                shown_file(&r)
            );
            append_manifest(termaxa_dir, &r).map(|()| r.id)
        });
        match present {
            Ok(id) => kept = Some(id),
            Err(_) if !found => {}
            Err(e) => bail!("nothing was changed: what is there now could not be kept: {e:#}"),
        }
        let (before, after) = now.around();
        let mut to = io::BufWriter::new(fs::File::create(&script)?);
        make_private(&script, false)?;
        to.write_all(before.as_bytes())?;
        without_schemas(&file, &[], &mut to)?;
        to.write_all(after.as_bytes())?;
        to.flush()?;
    }
    psql.args(["-w", "-X", "-A", "-t", "--single-transaction"])
        .args(["-v", "ON_ERROR_STOP=1", "-f"]);
    let out = match call.is_inside() {
        true => psql.arg("-").stdin(fs::File::open(&script)?).output(),
        false => psql.arg(&script).output(),
    };
    let _ = fs::remove_file(&script);
    let out = out?;
    if !out.status.success() {
        // The line it stopped at is the gate's own script's.
        let text = String::from_utf8_lossy(&out.stderr);
        let why = text.lines().find_map(|l| l.split_once("ERROR:"));
        let why = why.map_or_else(|| text.trim().to_string(), |(_, why)| why.trim().into());
        bail!("psql restore failed, and nothing was changed: {why}");
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let count = |tag: &str| -> u64 {
        let done = text.lines().filter_map(|l| l.strip_prefix(tag));
        done.filter_map(|n| n.trim().parse::<u64>().ok()).sum()
    };
    // What could not be put back beside the rest (`tried`).
    let stderr = String::from_utf8_lossy(&out.stderr);
    let left: Vec<&str> = stderr
        .lines()
        .filter_map(|l| l.split_once("WARNING:").map(|(_, why)| why.trim()))
        .collect();
    let left = match left.is_empty() {
        true => String::new(),
        false => format!("; {}", left.join("; ")),
    };
    if data_only {
        let set = match count("UPDATE ") {
            0 => String::new(),
            n => format!(", and {n} that pointed at them point there again"),
        };
        return Ok(format!(
            "{} row(s) put back from {}{set}; the rows that were there were left as they are{left}",
            count("INSERT 0 "),
            file.display()
        ));
    }
    Ok(format!(
        "restored from {}{}{left}",
        file.display(),
        kept_as(&kept)
    ))
}

/// Turn a dump of rows into one that puts back only what is missing. Each
/// `COPY` goes into a table of its own for the length of the transaction,
/// and from there, all in one statement, go the rows the real tables do not
/// have, counted, so two equal rows are two; a row whose key is taken by a
/// newer one stays out. A
/// sequence is moved forward and never back. Every name the script makes
/// begins `termaxa_`: a row is compared by its table's alias, and an alias a
/// column shares is the column.
///
/// Replayed as it is, a dump taken before `DELETE FROM users WHERE id = 2`
/// stopped at the first row still there when the table has a key, and
/// without one added every other row a second time and said "✓ restored"
/// (0.30.0, Dec 23, 2026).
///
/// `unset` are the columns the deletion set in rows that stayed, by a
/// foreign key: each gets back what it held where the row still has what the
/// deletion put there. A table without a key has no row to find again.
fn merge_script(dump: &Path, script: &Path, unset: &[serde_json::Value]) -> io::Result<()> {
    use std::io::BufRead;
    let mut from = io::BufReader::new(fs::File::open(dump)?);
    let mut to = io::BufWriter::new(fs::File::create(script)?);
    let mut line: Vec<u8> = Vec::new();
    let mut tables = 0usize;
    let mut copied: Vec<String> = Vec::new();
    let mut missing: Vec<String> = Vec::new();
    // Past a `COPY`, until its `\.`: rows, whatever they look like.
    let mut rows_of: Option<(String, String)> = None;
    loop {
        line.clear();
        if from.read_until(b'\n', &mut line)? == 0 {
            break;
        }
        if let Some((table, columns)) = &rows_of {
            to.write_all(&line)?;
            if line.trim_ascii_end() == b"\\." {
                let was = format!("pg_temp.termaxa_was_{tables}");
                missing.push(format!(
                    "INSERT INTO {table} ({columns}) OVERRIDING SYSTEM VALUE \
                     SELECT {columns} FROM (SELECT termaxa_a.*, \
                     termaxa_a::pg_catalog.text AS termaxa_row, \
                     pg_catalog.row_number() OVER (PARTITION BY termaxa_a::pg_catalog.text) \
                     AS termaxa_nth FROM {was} termaxa_a) termaxa_was WHERE NOT EXISTS \
                     (SELECT 1 FROM (SELECT termaxa_b::pg_catalog.text AS termaxa_row, \
                     pg_catalog.row_number() OVER (PARTITION BY termaxa_b::pg_catalog.text) \
                     AS termaxa_nth FROM (SELECT {columns} FROM ONLY {table}) termaxa_b) termaxa_now \
                     WHERE termaxa_now.termaxa_row = termaxa_was.termaxa_row \
                     AND termaxa_now.termaxa_nth = termaxa_was.termaxa_nth) \
                     ON CONFLICT DO NOTHING RETURNING 1"
                ));
                to.write_all(b"\n")?;
                rows_of = None;
            }
            continue;
        }
        let text = String::from_utf8_lossy(&line);
        if let Some((table, columns)) = copied_into(text.trim_end()) {
            tables += 1;
            writeln!(
                to,
                "CREATE TEMPORARY TABLE termaxa_was_{tables} ON COMMIT DROP AS \
                 SELECT {columns} FROM {table} WITH NO DATA;"
            )?;
            writeln!(
                to,
                "COPY pg_temp.termaxa_was_{tables} ({columns}) FROM stdin;"
            )?;
            copied.push(table.clone());
            rows_of = Some((table, columns));
        } else if let Some((sequence, value, called)) = sequence_set(text.trim_end()) {
            writeln!(
                to,
                "SELECT pg_catalog.setval('{sequence}', {value}, {called}) FROM {} \
                 WHERE last_value < {value};",
                sequence.replace("''", "'")
            )?;
        } else {
            to.write_all(for_this_transaction(text.trim_end()).as_bytes())?;
            to.write_all(b"\n")?;
        }
    }
    // One statement, whose foreign keys are looked at when it ends: a row
    // goes back before the one it points at, and two tables may each point
    // at the other.
    if !missing.is_empty() {
        let with: Vec<String> = missing
            .iter()
            .enumerate()
            .map(|(n, insert)| format!("termaxa_put_{n} AS ({insert})"))
            .collect();
        let counts: Vec<String> = (0..missing.len())
            .map(|n| format!("(SELECT pg_catalog.count(*) FROM termaxa_put_{n})"))
            .collect();
        writeln!(
            to,
            "WITH {}\nSELECT 'INSERT 0 ' || ({});",
            with.join(",\n"),
            counts.join(" + ")
        )?;
    }
    for u in unset {
        let key: Vec<&str> = u["key"].as_array().map_or(Vec::new(), |k| {
            k.iter().filter_map(serde_json::Value::as_str).collect()
        });
        let (Some(table), Some(column)) = (u["table"].as_str(), u["column"].as_str()) else {
            continue;
        };
        let Some(n) = copied.iter().position(|t| t == table) else {
            continue;
        };
        if key.is_empty() {
            continue;
        }
        let same: Vec<String> = key
            .iter()
            .map(|k| format!("termaxa_a.{k}::pg_catalog.text = termaxa_b.{k}::pg_catalog.text"))
            .collect();
        let left = u["to"].as_str().unwrap_or("NULL");
        writeln!(
            to,
            "UPDATE ONLY {table} termaxa_b SET {column} = termaxa_a.{column} \
             FROM pg_temp.termaxa_was_{} termaxa_a WHERE {} \
             AND termaxa_a.{column} IS NOT NULL \
             AND termaxa_b.{column}::pg_catalog.text IS NOT DISTINCT FROM ({left})::pg_catalog.text \
             AND termaxa_a.{column}::pg_catalog.text IS DISTINCT FROM ({left})::pg_catalog.text;",
            n + 1,
            same.join(" AND ")
        )?;
    }
    to.flush()
}

/// `COPY public.users (id, email) FROM stdin;` as `pg_dump` writes it: the
/// table and its columns.
fn copied_into(line: &str) -> Option<(String, String)> {
    let rest = line.strip_prefix("COPY ")?.strip_suffix(") FROM stdin;")?;
    // The first bracket outside quotes: a table may be called "a (b)".
    let mut quoted = false;
    let at = rest.char_indices().find_map(|(i, c)| {
        if c == '"' {
            quoted = !quoted;
        }
        (c == '(' && !quoted).then_some(i)
    })?;
    Some((
        rest[..at].trim_end().to_string(),
        rest[at + 1..].to_string(),
    ))
}

/// `SELECT pg_catalog.setval('public.users_id_seq', 3, true);` as `pg_dump`
/// writes it: the sequence, as it stands between the quotes, its value, and
/// whether that value was given out.
fn sequence_set(line: &str) -> Option<(&str, &str, &str)> {
    let rest = line
        .strip_prefix("SELECT pg_catalog.setval('")?
        .strip_suffix(");")?;
    let (rest, called) = rest.rsplit_once(", ")?;
    let (sequence, value) = rest.rsplit_once("', ")?;
    (value.parse::<i64>().is_ok() && matches!(called, "true" | "false"))
        .then_some((sequence, value, called))
}

/// One path of a files backup.
struct Item {
    original: PathBuf,
    saved: PathBuf,
    modes: serde_json::Map<String, serde_json::Value>,
    /// Which files in it had another name too (`identity`).
    shared: serde_json::Map<String, serde_json::Value>,
}

fn restore_files(termaxa_dir: &Path, record: &BackupRecord) -> Result<String> {
    let mut items: Vec<Item> = Vec::new();
    for item in record.data["items"].as_array().context("bad record")? {
        let original = path_of(&item["original"]).context("bad record")?;
        let saved = path_of(&item["saved_as"]).context("bad record")?;
        if fs::symlink_metadata(&saved).is_err() {
            bail!(
                "nothing was put back: the copy of {} is gone from {}",
                original.display(),
                saved.display()
            );
        }
        // Backups made before 0.30.1 have no digest, and are taken as they are.
        if let Some(was) = item["digest"].as_str() {
            let now = digest(&saved).with_context(|| {
                format!(
                    "nothing was put back: the copy of {} cannot be read",
                    original.display()
                )
            })?;
            if now != was {
                bail!(
                    "nothing was put back: the copy of {} in {} is not what was saved — it was \
                     changed or damaged since",
                    original.display(),
                    saved.display()
                );
            }
        }
        if is_link(&saved) && item["link"].as_bool() != Some(true) {
            bail!(
                "nothing was put back: {} was a link to {}, and a backup made before 0.30.1 does \
                 not say where it stood. Make the link again with `ln -s`",
                saved.file_name().unwrap_or_default().to_string_lossy(),
                original.display()
            );
        }
        if let Some(link) = original.ancestors().skip(1).find(|a| is_link(a)) {
            bail!(
                "nothing was put back: {} is a link now, and {} would be written where it leads. \
                 Take the link away, and roll back again",
                link.display(),
                original.display()
            );
        }
        let stands = |a: &&Path| fs::metadata(a).is_ok_and(|m| !m.is_dir());
        if let Some(file) = original.ancestors().skip(1).find(stands) {
            bail!(
                "nothing was put back: {} is a file now, and {} goes in a directory of that \
                 name. Move the file away, and roll back again",
                file.display(),
                original.display()
            );
        }
        items.push(Item {
            original,
            saved,
            modes: item["modes"].as_object().cloned().unwrap_or_default(),
            shared: item["shared"].as_object().cloned().unwrap_or_default(),
        });
    }

    // What stands where they go and is not what they hold is somebody's
    // work too, and is kept first or nothing is touched.
    let mut present: Vec<PathBuf> = Vec::new();
    for i in &items {
        differing(&i.saved, &i.original, &mut present).with_context(|| {
            format!(
                "nothing was put back: what is at {} now cannot be read",
                i.original.display()
            )
        })?;
    }
    let mut kept = None;
    if !present.is_empty() {
        let subject = format!("termaxa rollback {}", record.id);
        let taken = take_target(termaxa_dir, &subject, &present);
        if let Some(missing) = taken.missing() {
            bail!("nothing was put back: {missing}, and what is there now would be lost");
        }
        kept = taken.record.map(|r| r.id);
    }
    // Windows gives no copy of a link (`Copier::copy_link`), so where one
    // led that stood there is said.
    let led: String = present
        .iter()
        .filter(|_| cfg!(windows))
        .filter_map(|p| Some((p, fs::read_link(p).ok()?)))
        .map(|(p, to)| format!("; {} was a link to {}", p.display(), to.display()))
        .collect();

    for i in &items {
        put_back(&i.saved, &i.original, Path::new(""), &i.shared).with_context(|| {
            format!(
                "{} was not put back whole, and its copy is still in {}{}",
                i.original.display(),
                i.saved.display(),
                kept_as(&kept)
            )
        })?;
        restore_modes(&i.original, &i.modes);
    }
    for i in &items {
        let mut left = Vec::new();
        let _ = differing(&i.saved, &i.original, &mut left);
        let missing = fs::symlink_metadata(&i.original).is_err() && !is_link(&i.saved);
        if let Some(p) = left.first().or(missing.then_some(&i.original)) {
            bail!(
                "{} is not what its copy in {} holds, after the restore{}",
                p.display(),
                i.saved.display(),
                kept_as(&kept)
            );
        }
    }
    Ok(format!(
        "{} path(s) restored to original locations{}{led}",
        items.len(),
        kept_as(&kept)
    ))
}

/// What stands at `dest`, and under it, that is not what the copy holds
/// there: what putting the copy back writes over or takes out of the way.
fn differing(saved: &Path, dest: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
    let there = match fs::symlink_metadata(dest) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        // Under something that is not a directory now, which is itself
        // among what differs.
        Err(e) if e.kind() == io::ErrorKind::NotADirectory => return Ok(()),
        Err(e) => return Err(e),
    };
    let was = fs::symlink_metadata(saved)?;
    let same = if was.file_type().is_symlink() {
        there.file_type().is_symlink() && fs::read_link(saved)? == fs::read_link(dest)?
    } else if was.is_dir() {
        if there.is_dir() {
            for entry in fs::read_dir(saved)? {
                let entry = entry?;
                differing(&entry.path(), &dest.join(entry.file_name()), out)?;
            }
        }
        there.is_dir()
    } else {
        there.is_file() && same_content(saved, dest)?
    };
    if !same {
        out.push(dest.to_path_buf());
    }
    Ok(())
}

fn same_content(a: &Path, b: &Path) -> io::Result<bool> {
    let (mut a, mut b) = (fs::File::open(a)?, fs::File::open(b)?);
    if a.metadata()?.len() != b.metadata()?.len() {
        return Ok(false);
    }
    let (mut x, mut y) = (vec![0u8; 1 << 16], vec![0u8; 1 << 16]);
    loop {
        let n = a.read(&mut x)?;
        if n == 0 {
            return Ok(true);
        }
        b.read_exact(&mut y[..n])?;
        if x[..n] != y[..n] {
            return Ok(false);
        }
    }
}

/// Put a copy back at `dest`. Whatever stands there and is not of its kind
/// goes first (it has been kept, or there was nothing in it to keep); a file
/// that is a file still is written in place, so that its owner stays as it
/// is and so do its other names, if it is the file that was copied; and no
/// link is followed.
///
/// If it is another file, its other names are not this one's: after `mv
/// new.txt a.txt`, with `new.txt` a hard link of `draft.txt`, writing the
/// copy into `a.txt` wrote it into `draft.txt` (found by a random test
/// before 0.30.1). `shared` says which had another name, by `rel`, the
/// place below the copy's top.
fn put_back(
    saved: &Path,
    dest: &Path,
    rel: &Path,
    shared: &serde_json::Map<String, serde_json::Value>,
) -> io::Result<()> {
    let was = fs::symlink_metadata(saved)?;
    let there = fs::symlink_metadata(dest).ok();
    let made_room = |stays: bool| -> io::Result<()> {
        match &there {
            Some(_) if stays => return Ok(()),
            Some(m) if m.is_dir() => fs::remove_dir_all(dest)?,
            // On Windows a link to a directory is removed as one.
            Some(_) => fs::remove_file(dest).or_else(|_| fs::remove_dir(dest))?,
            None => {}
        }
        match dest.parent() {
            Some(parent) => fs::create_dir_all(parent),
            None => Ok(()),
        }
    };
    if was.file_type().is_symlink() {
        let to = fs::read_link(saved)?;
        if fs::read_link(dest).is_ok_and(|now| now == to) {
            return Ok(());
        }
        made_room(false)?;
        return make_link(&to, dest);
    }
    if was.is_dir() {
        let stays = there.as_ref().is_some_and(|m| m.is_dir());
        made_room(stays)?;
        if !stays {
            fs::create_dir(dest)?;
        }
        for entry in fs::read_dir(saved)? {
            let entry = entry?;
            let name = entry.file_name();
            put_back(&entry.path(), &dest.join(&name), &rel.join(&name), shared)?;
        }
        return Ok(());
    }
    // One that cannot be asked about is taken for another's.
    let stays = there.as_ref().is_some_and(|m| {
        m.is_file()
            && identity(dest, m).is_ok_and(|now| {
                now.is_none()
                    || now.as_deref()
                        == shared.get(&*rel.to_string_lossy()).and_then(|v| v.as_str())
            })
    });
    // Asked before the content, since the permissions are put back too, and
    // another file with the same content has its own.
    if stays && same_content(saved, dest)? {
        return Ok(());
    }
    made_room(stays)?;
    write_file(saved, dest, stays)
}

#[cfg(unix)]
fn make_link(to: &Path, at: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(to, at)
}

/// No link is in a copy made on Windows (`Copier::copy_link`).
#[cfg(not(unix))]
fn make_link(_: &Path, _: &Path) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Write `saved` at `dest`: over the file there when `stays`, and as a new
/// file otherwise, which fails if anything came to stand there meanwhile.
#[cfg(unix)]
fn write_file(saved: &Path, dest: &Path, stays: bool) -> io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut how = fs::OpenOptions::new();
    how.write(true).custom_flags(libc::O_NOFOLLOW);
    if stays {
        how.truncate(true);
    } else {
        how.create_new(true);
    }
    let mut to = match how.open(dest) {
        // A read-only file of one's own; its mode is put back after.
        Err(e) if stays && e.kind() == io::ErrorKind::PermissionDenied => {
            let mode = fs::symlink_metadata(dest)?.permissions().mode();
            fs::set_permissions(dest, fs::Permissions::from_mode(mode | 0o200))?;
            how.open(dest)?
        }
        opened => opened?,
    };
    io::copy(&mut fs::File::open(saved)?, &mut to)?;
    Ok(())
}

#[cfg(not(unix))]
fn write_file(saved: &Path, dest: &Path, stays: bool) -> io::Result<()> {
    if stays {
        let mut p = fs::metadata(dest)?.permissions();
        if p.readonly() {
            // The read-only attribute, which stops a write to the file. The
            // lint is about Unix, where this makes a file writable by all.
            #[allow(clippy::permissions_set_readonly_false)]
            p.set_readonly(false);
            fs::set_permissions(dest, p)?;
        }
    }
    fs::copy(saved, dest).map(|_| ())
}

fn current_branch(dir: &Path) -> Option<String> {
    git_out(dir, &["rev-parse", "--abbrev-ref", "HEAD"])
}

fn git_out(dir: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

// Test-only views, kept after the production code: RELEASING.md counts a
// file's production lines as everything before its first whole-line
// `#[cfg(test)]`, and a test-only item above the production code moves the
// rest of the file into the test count.

#[cfg(test)]
fn overwrite_paths(redirects: &[crate::shell::Overwrite], cwd: &Path) -> Option<Vec<PathBuf>> {
    overwrite_paths_in(redirects, Some(cwd))
}

#[cfg(test)]
fn rm_targets(tokens: &[String], cwd: &Path) -> Option<Vec<PathBuf>> {
    rm_targets_in(tokens, Some(cwd), crate::words::Loose::default())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tests resolve against the process cwd deliberately: they build their
    /// fixtures with absolute paths, so the base is irrelevant to them. The
    /// point of the parameter is that PRODUCTION never uses this.
    fn test_cwd() -> std::path::PathBuf {
        std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."))
    }

    /// The backup of what a line loses, and an error when anything it loses
    /// has no copy.
    pub(super) fn take(state: &Path, line: &str, cwd: &Path) -> Result<Option<BackupRecord>> {
        whole(super::take(state, line, losses(line, cwd)))
    }

    fn whole(taken: Taken) -> Result<Option<BackupRecord>> {
        match taken.missing() {
            Some(missing) => bail!(missing),
            None => Ok(taken.record),
        }
    }
    /// #14. The insurance half: an overwrite that is not denied must still be
    /// recoverable, because "agents write files constantly" is exactly why the
    /// gate cannot ask about every one.
    #[test]
    fn an_existing_file_about_to_be_overwritten_is_insurable() {
        let tmp = crate::testutil::TempTree::new("bk-ow");
        let dir = tmp.path();
        let target = dir.join("config.json");
        std::fs::write(&target, "original contents").unwrap();

        let cmd = format!("echo {{}} > {}", target.display());
        let found =
            overwrite_targets(&cmd, &test_cwd()).expect("an existing file must be insurable");
        assert_eq!(found.len(), 1);
        assert!(found[0].ends_with("config.json"));
    }

    /// Creating a file destroys nothing, and appending destroys nothing.
    /// Backing either up is noise in the manifest.
    #[test]
    fn creating_or_appending_is_not_insurable() {
        let tmp = crate::testutil::TempTree::new("bk-ow2");
        let dir = tmp.path();
        let existing = dir.join("app.log");
        std::fs::write(&existing, "log").unwrap();

        assert!(
            overwrite_targets(
                &format!("echo x > {}", dir.join("brand-new.txt").display()),
                &test_cwd(),
            )
            .is_none(),
            "> onto a path that does not exist creates rather than destroys"
        );
        assert!(
            overwrite_targets(&format!("echo x >> {}", existing.display()), &test_cwd()).is_none(),
            ">> appends"
        );
    }

    use crate::testutil::TempTree;

    /// The old `overwrite_targets(command, cwd)` shape, for tests: split the
    /// command as production now does and hand the first segment's redirects
    /// to `overwrite_paths`.
    fn overwrite_targets(command: &str, cwd: &Path) -> Option<Vec<PathBuf>> {
        let redirects = crate::shell::split_segments(command)
            .into_iter()
            .next()
            .map(|s| s.redirects)
            .unwrap_or_default();
        overwrite_paths(&redirects, cwd)
    }

    /// Every file every command of the line loses is in the copy, and
    /// nothing else: a second delete, one after a `cd`, one through a
    /// pattern or a brace list, and what another command writes over.
    #[test]
    fn a_copy_holds_what_every_command_of_the_line_loses() {
        let tmp = TempTree::new("bk-every-loss");
        tmp.file(".termaxa/policy.yaml", "default: ask\nrules: []\n");
        tmp.file("a.txt", "a");
        tmp.file("b.txt", "b");
        tmp.file("dir/c.txt", "c");
        tmp.file("dir/.d.txt", "d");
        tmp.file("other/c.txt", "c");
        tmp.file("notes.md", "n");
        let cwd = tmp.path();
        let state = cwd.join(".termaxa");
        for (line, lost) in [
            ("rm a.txt", &["a.txt"][..]),
            ("rm a.txt b.txt", &["a.txt", "b.txt"]),
            ("rm -r dir", &["dir"]),
            ("rm missing.txt", &[]),
            ("rm missing.txt && rm b.txt", &["b.txt"]),
            ("rm a.txt && rm b.txt", &["a.txt", "b.txt"]),
            ("rm a.txt && cd dir && rm c.txt", &["a.txt", "dir/c.txt"]),
            ("cd dir && rm c.txt", &["dir/c.txt"]),
            ("rm a*.txt", &["a.txt"]),
            ("rm {a,b,z}.txt", &["a.txt", "b.txt"]),
            ("rm */c.txt", &["dir/c.txt", "other/c.txt"]),
            ("rm dir/*", &["dir/c.txt"]),
            ("shopt -s dotglob; rm dir/*", &["dir/.d.txt", "dir/c.txt"]),
            ("rm *.zip", &[]),
            ("echo x > notes.md && rm a.txt", &["a.txt", "notes.md"]),
            ("rm -r dir dir/c.txt", &["dir"]),
            ("ls", &[]),
        ] {
            let took = take(&state, line, cwd).expect("the take runs");
            let mut copied: Vec<PathBuf> = took
                .iter()
                .flat_map(|r| r.data["items"].as_array().cloned().unwrap_or_default())
                .map(|i| PathBuf::from(i["original"].as_str().unwrap_or_default()))
                .collect();
            copied.sort();
            let mut lost: Vec<PathBuf> = lost
                .iter()
                .map(|f| cwd.join(f).canonicalize().unwrap())
                .collect();
            lost.sort();
            assert_eq!(copied, lost, "{line}");
        }
    }

    /// A real temp directory containing one file. The guard is returned with
    /// it: dropping it removes the tree, so the caller has to keep it alive
    /// for as long as the path is used.
    fn scratch(tag: &str) -> (TempTree, PathBuf) {
        let tmp = TempTree::new(&format!("bk-{tag}"));
        tmp.file("f.txt", "x");
        let dir = tmp.path().to_path_buf();
        (tmp, dir)
    }

    #[test]
    fn path_syntax_does_not_decide_whether_insurance_exists() {
        // The v0.14 bug: `/c/Users/x/Desktop` got no backup while the
        // identical target written `C:\Users\x\Desktop` did. The case where
        // insurance mattered most was the one silently without it.
        let (_tmp, dir) = scratch("syntax");
        let win = dir.display().to_string();
        let planned_win = plan(&format!("rm -rf {}", win), &test_cwd()).is_some();
        assert!(planned_win, "an existing path must be insurable: {win}");

        #[cfg(windows)]
        {
            // C:\Users\x\tmp  ->  /c/Users/x/tmp
            let bash = format!("/{}", win.replacen(':', "", 1).replace('\\', "/"));
            assert_eq!(
                plan(&format!("rm -rf {}", bash), &test_cwd()).is_some(),
                planned_win,
                "git-bash form must reach the same decision, got none for {bash}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    /// #64. A delete handed to cmd or PowerShell is insured like the same
    /// delete typed at the top level.
    #[test]
    fn a_delete_inside_a_windows_shells_string_is_insured() {
        let tmp = TempTree::new("bk-windows-wrapper");
        std::fs::write(tmp.path().join("notes.txt"), "n").unwrap();
        for cmd in [
            r#"cmd /c "del notes.txt""#,
            r#"powershell -Command "Remove-Item notes.txt""#,
            r#"pwsh -c "rm notes.txt""#,
        ] {
            assert_eq!(
                plan(cmd, tmp.path()).as_deref(),
                Some("copy 1 path(s) to .termaxa/backups before deletion"),
                "{cmd}"
            );
        }
    }

    #[test]
    fn powershell_and_cmd_deletes_are_insurable_too() {
        // Previously only `rm` was matched, so every PowerShell and cmd delete
        // ran uninsured even though policy and the classifier both gate them.
        let (_tmp, dir) = scratch("shells");
        let p = dir.display().to_string();

        assert!(plan(&format!("Remove-Item -Recurse -Force {}", p), &test_cwd()).is_some());
        assert!(plan(&format!("del /s /q {}", p), &test_cwd()).is_some());
        assert!(plan(&format!("rmdir /s {}", p), &test_cwd()).is_some());
        assert!(plan(&format!("rm -rf {}", p), &test_cwd()).is_some());

        // Non-deletes stay uninsured.
        assert!(plan("git status", &test_cwd()).is_none());
        assert!(plan(&format!("ls -la {}", p), &test_cwd()).is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    /// v0.16 item 1, the whole point of the parameter: a hook runs in
    /// whatever directory the harness spawned it in, which is NOT the
    /// directory the agent's command runs in. Before this, a relative target
    /// resolved against the process cwd, found nothing, and took NO BACKUP —
    /// silently, because "no such file" and "nothing to insure" are the same
    /// answer. Both target kinds are covered: rm targets and redirect
    /// overwrite targets.
    #[test]
    fn the_payload_cwd_governs_resolution_not_the_process_cwd() {
        let tmp = TempTree::new("payload-cwd");
        let project = tmp.dir("project");
        let elsewhere = tmp.dir("elsewhere");
        std::fs::write(project.join("doomed.txt"), "real content").unwrap();
        std::fs::write(project.join("target.env"), "SECRET=1").unwrap();

        // The process cwd is deliberately WRONG: neither file exists here.
        assert!(!elsewhere.join("doomed.txt").exists());

        let rm = rm_targets(
            &[
                "rm".to_string(),
                "-rf".to_string(),
                "doomed.txt".to_string(),
            ],
            &project,
        )
        .expect("a relative rm target must resolve against the PAYLOAD cwd");
        assert_eq!(rm.len(), 1);
        assert_eq!(rm[0], project.join("doomed.txt"));

        let ov = overwrite_targets("cat /dev/null > target.env", &project)
            .expect("a relative redirect target must resolve against the PAYLOAD cwd");
        assert_eq!(ov.len(), 1);
        assert_eq!(ov[0], project.join("target.env"));

        // Control leg — without it this test cannot distinguish "resolved
        // correctly" from "resolves everything to something". Against the
        // wrong base the same command finds nothing, which is exactly the
        // silent no-backup this parameter exists to prevent.
        assert!(
            rm_targets(
                &[
                    "rm".to_string(),
                    "-rf".to_string(),
                    "doomed.txt".to_string()
                ],
                &elsewhere,
            )
            .is_none(),
            "control: the wrong base must find nothing, or the test proves nothing"
        );
        assert!(
            overwrite_targets("cat /dev/null > target.env", &elsewhere).is_none(),
            "control: the wrong base must find nothing for overwrites too"
        );
    }

    /// `plan` filters by `exists()`, so a wrong base makes an insurable
    /// command report as uninsurable — the preview then tells a human "not
    /// reversible without a backup" about a file that WOULD be copied aside.
    /// `plan` REPORTS what `take` will do, and for overwrites it reported
    /// nothing while `take` insured them - since v0.15 (#14). Every preview of
    /// a truncating redirect therefore said "no backup covers this command"
    /// while the file was in fact being copied aside.
    ///
    /// Found by roadmap 2.2, the first caller to ask `plan` about a write.
    /// The report and the mechanism must agree; a gate that understates its
    /// own protection teaches people to distrust it.
    #[test]
    fn plan_reports_the_overwrite_insurance_that_take_actually_performs() {
        let tmp = TempTree::new("plan-overwrite");
        let dir = tmp.path();
        std::fs::write(dir.join("config.json"), "existing\n").unwrap();

        let p = plan("cat /dev/null > config.json", dir)
            .expect("an existing file about to be overwritten is insurable");
        assert!(p.contains("overwritten"), "{p}");

        // Control legs: creating names nothing to insure, and appending does
        // not destroy what is already there.
        assert!(plan("echo hi > brand-new.txt", dir).is_none());
        assert!(plan("echo hi >> config.json", dir).is_none());
    }

    /// Two paths with one name are each copied to a place of their own, and
    /// each comes back to where it was. 0.24.0 copied both to
    /// `<id>/config.json`, the second over the first, reported "2 path(s)
    /// copied", and `rollback` put the second's content in both places
    /// (measured Nov 24, 2026). Names that differ only in case are one name
    /// to a case-insensitive filesystem, and are kept apart too.
    #[test]
    fn two_paths_with_one_name_are_both_kept_and_both_restored() {
        let tmp = TempTree::new("bk-one-name");
        let state = tmp.dir("state");
        let a = tmp.file("proj/a/config.json", "A-content");
        let b = tmp.file("proj/b/config.json", "B-content");
        let c = tmp.file("proj/c/Config.json", "C-content");
        let proj = tmp.path().join("proj");
        let record = take(
            &state,
            "rm a/config.json b/config.json c/Config.json",
            &proj,
        )
        .unwrap()
        .expect("insured");
        let saved: Vec<String> = record.data["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["saved_as"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(saved.len(), 3, "{saved:?}");
        let mut distinct = saved.clone();
        distinct.sort();
        distinct.dedup();
        assert_eq!(distinct.len(), 3, "each has a place of its own: {saved:?}");
        for p in [&a, &b, &c] {
            std::fs::remove_file(p).unwrap();
        }
        restore(&state, &record.id).unwrap();
        assert_eq!(std::fs::read_to_string(&a).unwrap(), "A-content");
        assert_eq!(std::fs::read_to_string(&b).unwrap(), "B-content");
        assert_eq!(std::fs::read_to_string(&c).unwrap(), "C-content");
    }

    /// #12. What a copy writes over outside the project is copied first and
    /// comes back with `rollback`: the incident's `cp -r backend/*
    /// /opt/proxypilot/backend/`, small, with the two `__init__.py` a Python
    /// tree always has. What it does not land on is not copied. A copy the
    /// project makes of its own files shows no sign and is not copied; one
    /// file over another is, as the README's table has said all along.
    #[test]
    fn what_a_copy_writes_over_outside_the_project_is_copied_first() {
        let tmp = TempTree::new("bk-copy-over");
        let state = tmp.dir("state");
        tmp.file(
            "proj/.termaxa/policy.yaml",
            "version: 1\ndefault: ask\nrules: []\n",
        );
        tmp.file("proj/backend/app.py", "new app\n");
        tmp.file("proj/backend/__init__.py", "new root\n");
        tmp.file("proj/backend/pkg/__init__.py", "new pkg\n");
        let prod = tmp.dir("opt/proxypilot/backend");
        tmp.file("opt/proxypilot/backend/app.py", "production app\n");
        tmp.file("opt/proxypilot/backend/__init__.py", "production root\n");
        tmp.file("opt/proxypilot/backend/pkg/__init__.py", "production pkg\n");
        tmp.file("opt/proxypilot/backend/data.db", "rows\n");
        let proj = tmp.path().join("proj");
        let line = format!("cp -r backend/* \"{}/\"", prod.display());
        assert_eq!(
            plan(&line, &proj).as_deref(),
            Some("copy 3 path(s) to .termaxa/backups before they are overwritten")
        );
        let record = take(&state, &line, &proj).unwrap().expect("insured");
        // The copy runs.
        for (rel, text) in [
            ("app.py", "new app\n"),
            ("__init__.py", "new root\n"),
            ("pkg/__init__.py", "new pkg\n"),
        ] {
            std::fs::write(prod.join(rel), text).unwrap();
        }
        restore(&state, &record.id).unwrap();
        for (rel, text) in [
            ("app.py", "production app\n"),
            ("__init__.py", "production root\n"),
            ("pkg/__init__.py", "production pkg\n"),
            ("data.db", "rows\n"),
        ] {
            assert_eq!(
                std::fs::read_to_string(prod.join(rel)).unwrap(),
                text,
                "{rel}"
            );
        }

        tmp.file("proj/src/a.js", "new\n");
        tmp.file("proj/public/a.js", "old\n");
        assert_eq!(plan("cp -r src/* public/", &proj), None);
        tmp.file("proj/notes.txt", "old notes\n");
        tmp.file("proj/draft.txt", "new notes\n");
        assert_eq!(
            plan("cp draft.txt notes.txt", &proj).as_deref(),
            Some("copy 1 path(s) to .termaxa/backups before they are overwritten")
        );
    }

    /// #12. What `rsync --delete` writes over and removes outside the
    /// project is copied first, and `rollback` brings back both.
    #[test]
    fn what_an_rsync_delete_writes_over_and_removes_is_copied_first() {
        let tmp = TempTree::new("bk-rsync");
        let state = tmp.dir("state");
        tmp.file(
            "proj/.termaxa/policy.yaml",
            "version: 1\ndefault: ask\nrules: []\n",
        );
        tmp.file("proj/build/index.html", "new\n");
        let www = tmp.dir("www");
        tmp.file("www/index.html", "live\n");
        tmp.file("www/old/x.html", "stale\n");
        let proj = tmp.path().join("proj");
        let line = format!("rsync -a --delete build/ \"{}/\"", www.display());
        assert_eq!(
            plan(&line, &proj).as_deref(),
            Some("copy 2 path(s) to .termaxa/backups before they are overwritten")
        );
        let record = take(&state, &line, &proj).unwrap().expect("insured");
        // The rsync runs.
        std::fs::write(www.join("index.html"), "new\n").unwrap();
        std::fs::remove_dir_all(www.join("old")).unwrap();
        restore(&state, &record.id).unwrap();
        assert_eq!(
            std::fs::read_to_string(www.join("index.html")).unwrap(),
            "live\n"
        );
        assert_eq!(
            std::fs::read_to_string(www.join("old/x.html")).unwrap(),
            "stale\n"
        );
    }

    #[test]
    fn plan_reports_insurance_against_the_payload_cwd() {
        let tmp = TempTree::new("plan-cwd");
        let project = tmp.dir("proj");
        let elsewhere = tmp.dir("other");
        std::fs::write(project.join("doomed.txt"), "x").unwrap();

        assert!(
            plan("rm -rf doomed.txt", &project).is_some(),
            "insurable against the payload cwd"
        );
        assert!(
            plan("rm -rf doomed.txt", &elsewhere).is_none(),
            "control: the wrong base reports no insurance — the preview lie this prevents"
        );
    }

    #[test]
    fn cmd_switches_are_not_treated_as_targets() {
        // `/s` must not be resolved as a path, and a nonexistent target must
        // not produce a plan merely because a switch was present.
        assert!(plan("del /s /q C:\\definitely-not-here-xyz-9f2", &test_cwd()).is_none());
    }

    // -----------------------------------------------------------------------
    // What the command says: the parsing that decides whether insurance
    // applies at all, and to what.
    // -----------------------------------------------------------------------

    use crate::testutil::TestEnv;

    fn tokens_of(command: &str) -> Vec<String> {
        crate::pg::shell_tokens(command)
    }

    /// A file written through an option is insured the way a redirect's
    /// target is: `plan` says so, and `take` copies it first.
    #[test]
    fn a_file_written_through_an_option_is_copied_first() {
        let (_t, dir) = scratch("opt-write");
        for c in [
            "sed -n -i 's/x/y/' f.txt",
            "find . -type f -fprint f.txt",
            "git diff --output=f.txt",
            "psql -o f.txt -c 'select 1'",
        ] {
            let p = plan(c, &dir).unwrap_or_else(|| panic!("{c}: no plan"));
            assert!(p.starts_with("copy 1 path(s)"), "{c}: {p}");
        }
        assert_eq!(plan("find . -name '*.txt' -print", &dir), None);
    }

    /// The remote a push moves refs on by force, and which.
    fn forced(line: &str) -> Option<(String, Vec<String>)> {
        match git_forced_push(&tokens_of(line), &test_cwd())? {
            Forced::Names { remote, names } => Some((remote, names)),
            Forced::Set { remote } => Some((remote, vec!["(a set)".into()])),
        }
    }

    fn on(remote: &str, names: &[&str]) -> Option<(String, Vec<String>)> {
        Some((remote.into(), names.iter().map(|n| n.to_string()).collect()))
    }

    /// A push that deletes remote branches pins each it names, the way a
    /// force push does; a prune or a mirror does not claim to.
    #[test]
    fn every_remote_branch_a_push_deletes_is_pinned_and_a_set_is_not() {
        for (c, names) in [
            ("git push --delete origin old", &["old"][..]),
            ("git push origin :old", &["old"]),
            ("git push -d origin refs/heads/old", &["old"]),
            ("git push --delete origin a b", &["a", "b"]),
            ("git push origin :a :b", &["a", "b"]),
        ] {
            assert_eq!(forced(c), on("origin", names), "{c}");
        }
        for c in ["git push --mirror origin", "git push --prune origin main"] {
            assert_eq!(forced(c), None, "{c}");
        }
    }

    /// Every ref the push names, by its name on the remote, whatever flags
    /// stand around it and whichever way it is forced.
    #[test]
    fn a_forced_push_names_every_ref_it_would_overwrite() {
        for (c, names) in [
            ("git push --force origin main", &["main"][..]),
            // Flags are not positional arguments: reading them as one would
            // pin `--force-with-lease` instead of the branch about to be lost.
            ("git push origin main --force-with-lease", &["main"]),
            (
                "git push --force-with-lease=main:abc origin main",
                &["main"],
            ),
            ("git push -fu origin main", &["main"]),
            ("git push -o ci.skip -f origin main", &["main"]),
            ("git push -f origin HEAD:main", &["main"]),
            ("git push -f origin main:refs/heads/release", &["release"]),
            ("git push origin +main", &["main"]),
            ("git push origin dev +main:prod", &["prod"]),
            ("git push -f origin main feat", &["main", "feat"]),
            ("git push -f origin tag v1", &["refs/tags/v1"]),
            ("git push -f origin refs/tags/v1", &["refs/tags/v1"]),
            ("git -C . push -f origin main", &["main"]),
            // A set is not pinned ref by ref, and says so.
            ("git push -f --all origin", &["(a set)"]),
            ("git push -f --tags origin", &["(a set)"]),
            (
                "git push -f origin 'refs/heads/*:refs/heads/*'",
                &["(a set)"],
            ),
        ] {
            assert_eq!(forced(c), on("origin", names), "{c}");
        }
        assert_eq!(
            forced("git push -f git@github.com:me/site.git HEAD:gh-pages"),
            on("git@github.com:me/site.git", &["gh-pages"])
        );
    }

    #[test]
    fn an_ordinary_push_and_a_dry_run_move_nothing_by_force() {
        for c in [
            "git push origin main",
            "git push",
            "git push --all origin",
            "git push --tags",
            "git push -u origin feature",
            "git push -f -n origin main",
            "git push --force --dry-run origin main",
            // Not git's push at all.
            "git commit --force",
            "hub push --force origin main",
        ] {
            assert_eq!(forced(c), None, "{c}");
        }
    }

    /// A dump of rows is put back without the rows that are there: each
    /// table's rows go into one of the script's own, and from there the
    /// missing ones. What looks like SQL among the rows is a row, a name in
    /// quotes keeps its brackets, a sequence only moves forward, and the
    /// rest of the dump is passed on as it is.
    #[test]
    fn a_dump_of_rows_becomes_a_script_that_adds_the_missing_ones() {
        let tmp = TempTree::new("bk-merge");
        let dump = tmp.file(
            "dump.sql",
            concat!(
                "SET search_path = '';\n",
                "COPY public.users (id, n) FROM stdin;\n",
                "1\ta\n",
                "COPY public.fake (x) FROM stdin;\n",
                "\\.\n",
                "COPY public.\"odd (name)\" (\"a b\") FROM stdin;\n",
                "\\.\n",
                "SELECT pg_catalog.setval('public.users_id_seq', 3, true);\n",
                "-- done\n",
            ),
        );
        let script = tmp.path().join("restore.sql");
        merge_script(&dump, &script, &[]).unwrap();
        let text = std::fs::read_to_string(&script).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "SET LOCAL search_path = '';");
        assert_eq!(
            lines[1],
            "CREATE TEMPORARY TABLE termaxa_was_1 ON COMMIT DROP AS SELECT id, n FROM \
             public.users WITH NO DATA;"
        );
        assert_eq!(lines[2], "COPY pg_temp.termaxa_was_1 (id, n) FROM stdin;");
        assert_eq!(
            lines[3..6],
            ["1\ta", "COPY public.fake (x) FROM stdin;", "\\."]
        );
        assert_eq!(lines[6], "");
        assert!(lines[7].contains("SELECT \"a b\" FROM public.\"odd (name)\""));
        assert_eq!(
            lines[11],
            "SELECT pg_catalog.setval('public.users_id_seq', 3, true) FROM \
             public.users_id_seq WHERE last_value < 3;"
        );
        assert_eq!(lines[12], "-- done");
        // One statement at the end: a row goes back before the one it points
        // at, and what points at what is looked at when all of them are in.
        assert!(
            lines[13].starts_with(
                "WITH termaxa_put_0 AS (INSERT INTO public.users (id, n) OVERRIDING SYSTEM VALUE"
            ) && lines[13].ends_with("ON CONFLICT DO NOTHING RETURNING 1),"),
            "{}",
            lines[13]
        );
        assert!(lines[14].starts_with("termaxa_put_1 AS (INSERT INTO public.\"odd (name)\""));
        assert_eq!(
            lines[15..],
            [
                "SELECT 'INSERT 0 ' || ((SELECT pg_catalog.count(*) FROM termaxa_put_0) + \
              (SELECT pg_catalog.count(*) FROM termaxa_put_1));"
            ]
        );
        // No alias of the script's is a name a column has.
        for word in lines[13].split([' ', '(', ')', '.', ',', ';', ':']) {
            assert!(
                !["w", "n", "was", "now", "a", "b"].contains(&word)
                    || word == "n" && lines[13].contains("id, n"),
                "{word}"
            );
        }
    }

    /// What a preview says is copied of what SQL takes: rows where the table
    /// stays, the table and its definition where it goes.
    #[test]
    fn rows_are_copied_where_a_table_stays_and_the_table_where_it_goes() {
        let cwd = test_cwd();
        for (sql, said) in [
            ("TRUNCATE users", "copy users (data) before execution"),
            (
                "DELETE FROM users WHERE id = 1",
                "copy users (data) before execution",
            ),
            (
                "DROP TABLE users",
                "pg_dump users (schema+data) before execution",
            ),
            (
                "DROP SCHEMA public CASCADE",
                "pg_dump the schema public (schema+data) before execution",
            ),
            (
                "DROP TABLE a, b; DELETE FROM c; TRUNCATE c",
                "pg_dump a, b (schema+data) before execution; copy c (data) before execution",
            ),
        ] {
            let line = format!("psql -d shop -c '{sql}'");
            assert_eq!(plan(&line, &cwd).as_deref(), Some(said), "{line}");
        }
        for (line, why) in [
            (
                r#"mysql -e "DROP TABLE users""#,
                "another client is not psql",
            ),
            (
                r#"evilpsql -d shop -c "TRUNCATE users""#,
                "a look-alike is not psql either: `ends_with` said it was",
            ),
            ("psql -d shop", "no statement, nothing to insure against"),
            (r#"psql -d shop -c "SELECT 1""#, "a read destroys nothing"),
            (
                r#"psql -d shop -c "TRUNCATE $T""#,
                "which table it is, nobody knows before it runs",
            ),
        ] {
            assert_eq!(plan(line, &cwd), None, "{why}");
        }
        for line in [
            r#"psql.exe -d shop -c "TRUNCATE users""#,
            r#"psql -d shop --command "TRUNCATE users""#,
        ] {
            assert!(plan(line, &cwd).is_some(), "{line}");
        }
    }

    #[test]
    fn local_terraform_state_is_insured_only_for_apply_and_destroy() {
        let env = TestEnv::new("bk-tfstate");
        let stack = env.root().join("stack");
        std::fs::create_dir_all(&stack).expect("stack dir must be creatable");
        std::fs::write(stack.join("terraform.tfstate"), "{}").expect("state must be writable");

        for bin in ["terraform", "tofu"] {
            for verb in ["apply", "destroy"] {
                assert!(
                    tf_state_target(&tokens_of(&format!("{bin} {verb}")), Some(&stack)).is_some(),
                    "{bin} {verb} rewrites state"
                );
            }
            assert_eq!(
                tf_state_target(&tokens_of(&format!("{bin} plan")), Some(&stack)),
                None,
                "a plan changes nothing"
            );
        }
        assert_eq!(
            tf_state_target(&tokens_of("ansible apply"), Some(&stack)),
            None,
            "another tool's apply is not terraform's"
        );

        // Remote state is versioned by its own backend and out of scope: with
        // no local file there is nothing here to copy.
        let empty = env.root().join("remote-backend");
        std::fs::create_dir_all(&empty).expect("dir must be creatable");
        assert_eq!(
            tf_state_target(&tokens_of("terraform destroy"), Some(&empty)),
            None
        );
    }

    /// #7. `rm -r link/` removes what the link points to, so the copy is of
    /// that and not of the link; `rm -r link` removes the link, copied as one.
    /// Until this, both copied the link, and the ask said "backup" over a
    /// delete whose files the copy did not hold. A command whose handling of
    /// links is unmeasured gets the copy of what the link points to.
    #[cfg(unix)]
    #[test]
    fn a_delete_through_a_link_copies_what_the_link_points_to() {
        let env = TestEnv::new("bk-link");
        let outside = env.root().join("outside");
        std::fs::create_dir_all(outside.join("sub")).unwrap();
        std::fs::write(outside.join("a"), "a").unwrap();
        std::fs::write(outside.join("sub").join("b"), "b").unwrap();
        let work = env.root().join("work");
        std::fs::create_dir_all(work.join("old")).unwrap();
        std::os::unix::fs::symlink(&outside, work.join("old").join("link")).unwrap();
        let state = env.root().join("state");
        let saved = |cmd: &str| {
            let rec = take(&state, cmd, &work)
                .expect("take must not fail")
                .expect("a delete of an existing target is insured");
            std::thread::sleep(std::time::Duration::from_millis(5));
            PathBuf::from(rec.data["items"][0]["saved_as"].as_str().unwrap())
        };

        let through = saved("rm -r old/link/");
        assert!(through.join("a").is_file(), "{through:?}");
        assert!(through.join("sub").join("b").is_file(), "{through:?}");

        let the_link = saved("rm -r old/link");
        let meta = std::fs::symlink_metadata(&the_link).unwrap();
        assert!(meta.file_type().is_symlink(), "{the_link:?}");

        let unmeasured = saved("Remove-Item -Recurse old/link");
        assert!(unmeasured.join("a").is_file(), "{unmeasured:?}");
        assert!(unmeasured.join("sub").join("b").is_file(), "{unmeasured:?}");
    }

    /// Max Petrusenko's field report (Oct 9, 2026): rollback restored every
    /// insured file, and a 755 script came back 700 and a 644 file 600. The
    /// copy aside is made private on purpose; the restore then copied the
    /// private copy's bits back. The original modes are recorded beside the
    /// copy and put back on restore.
    #[cfg(unix)]
    #[test]
    fn a_restored_file_gets_its_original_mode_back() {
        use std::os::unix::fs::PermissionsExt;
        let env = TestEnv::new("bk-modes");
        let work = env.root().join("work");
        let tree = work.join("tree");
        std::fs::create_dir_all(tree.join("sub")).unwrap();
        let script = tree.join("run.sh");
        let plain = tree.join("sub").join("notes.txt");
        std::fs::write(&script, "#!/bin/sh\n").unwrap();
        std::fs::write(&plain, "notes\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&plain, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::set_permissions(&tree, std::fs::Permissions::from_mode(0o755)).unwrap();
        let state = env.root().join("state");

        let rec = take(&state, "rm -rf tree", &work)
            .expect("take must not fail")
            .expect("a delete of an existing tree is insured");
        // The copy is the record's: private.
        let saved = PathBuf::from(rec.data["items"][0]["saved_as"].as_str().unwrap());
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode(&saved.join("run.sh")),
            0o600,
            "the copy aside is private"
        );
        assert_eq!(mode(&saved), 0o700);

        std::fs::remove_dir_all(&tree).unwrap();
        let msg = restore(&state, &rec.id).expect("restore must succeed");
        assert!(msg.contains("restored"), "{msg}");
        assert_eq!(mode(&script), 0o755, "the script is executable again");
        assert_eq!(mode(&plain), 0o644);
        assert_eq!(mode(&tree), 0o755);
        assert_eq!(std::fs::read_to_string(&plain).unwrap(), "notes\n");
    }

    /// Oct 9, 2026: `terraform -chdir=infra apply` was read as a command
    /// whose subcommand is `-chdir=infra`, so nothing was copied before it,
    /// while its plain spelling had its state copied first. The state is in
    /// the directory `-chdir=` names, and the program is read the way the
    /// policy reads it: past a wrapper, by its name whatever its path.
    #[test]
    fn a_chdir_spelling_insures_the_state_in_that_directory() {
        let env = TestEnv::new("bk-tfstate-chdir");
        let work = env.root().join("work");
        let infra = work.join("infra");
        std::fs::create_dir_all(&infra).expect("infra dir must be creatable");
        std::fs::write(infra.join("terraform.tfstate"), "{}").expect("state must be writable");

        // Resolved where the command runs, passed explicitly: the hook's own
        // process directory is the harness's, not the command's.
        let expected =
            Some(crate::delete::resolve_path_in("infra", &work).join("terraform.tfstate"));
        for c in [
            "terraform -chdir=infra destroy -auto-approve",
            "terraform -chdir=infra apply",
            "tofu -chdir=infra apply -auto-approve",
            "/usr/local/bin/terraform -chdir=infra apply",
            "sudo terraform -chdir=infra destroy",
        ] {
            assert_eq!(tf_state_target(&tokens_of(c), Some(&work)), expected, "{c}");
        }
        assert_eq!(
            tf_state_target(&tokens_of("terraform -chdir=infra plan"), Some(&work)),
            None,
            "a plan changes nothing, in any directory"
        );
        assert_eq!(
            tf_state_target(&tokens_of("terraform apply"), Some(&work)),
            None,
            "control: the working directory itself has no state to copy"
        );
        assert!(
            plan("terraform -chdir=infra apply", &work).is_some(),
            "the preview's insurance line agrees with what `take` copies"
        );
    }

    #[test]
    fn a_compound_command_is_planned_by_its_insurable_segment() {
        // The first segment insures nothing, which must not make the whole
        // command read as uninsurable.
        let planned = plan(
            r#"echo hi && psql -d shop -c "TRUNCATE users""#,
            &test_cwd(),
        )
        .expect("the insurable segment must be found");
        assert!(planned.contains("copy users (data)"), "{planned}");
    }

    #[test]
    fn take_insures_the_first_insurable_segment_of_a_compound() {
        let tmp = TempTree::new("bk-compound");
        let state = tmp.dir("state");
        let doomed = tmp.file("doomed.txt", "precious");

        let record = take(
            &state,
            &format!("echo hi && rm -rf {}", doomed.display()),
            &test_cwd(),
        )
        .expect("taking a backup must not fail")
        .expect("the delete segment is insurable");

        assert_eq!(record.kind, "files");
        assert!(
            state.join("backups").join("manifest.jsonl").is_file(),
            "an insured operation leaves a record behind"
        );
    }

    /// A quoted path with backslashes is copied as the shell reads it. The
    /// copy aside used to look for the name with its backslashes dropped,
    /// find nothing, and leave a Windows delete of `"C:\Users\..."`
    /// uninsured. On unix the spelling names a directory with a backslash in
    /// its name; on Windows it is the native path.
    #[test]
    fn a_quoted_path_with_backslashes_is_copied_as_the_shell_reads_it() {
        let env = TestEnv::new("bk-quoted-backslash");
        let work = env.root().join("work");
        let dir = work.join(if cfg!(windows) { "sub" } else { r"sub\dir" });
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("f"), "f").unwrap();
        let state = env.root().join("state");
        let command = format!(r#"rm -r "{}""#, dir.display());
        let rec = take(&state, &command, &work)
            .expect("take must not fail")
            .unwrap_or_else(|| panic!("{command}: an existing target is insured"));
        let saved = PathBuf::from(rec.data["items"][0]["saved_as"].as_str().unwrap());
        assert!(saved.join("f").is_file(), "{command}: {saved:?}");
    }

    /// #62. `sh -c "cat /dev/null > src/main.rs"` was asked, approved and
    /// executed with no backup: insurance saw `sh` with two arguments.
    #[test]
    fn a_command_inside_a_shell_c_string_is_insured() {
        let tmp = TempTree::new("bk-shell-c");
        let state = tmp.dir("state");
        let doomed = tmp.file("doomed.txt", "precious");
        // Forward slashes on purpose. Inside the double-quoted -c string a
        // backslash before an ordinary character survives, as in bash, but
        // the shell that runs the string reads an unquoted backslash as an
        // escape, so `C:\Users\...` is not the path rm would receive there.
        // That reading is not this test's subject; Windows reads `C:/...`.
        let d = doomed.display().to_string().replace('\\', "/");

        for (command, expected_plan) in [
            (
                format!(r#"sh -c "cat /dev/null > {d}""#),
                "copy 1 path(s) to .termaxa/backups before they are overwritten",
            ),
            (
                format!(r#"bash -lc "rm -rf {d}""#),
                "copy 1 path(s) to .termaxa/backups before deletion",
            ),
        ] {
            assert_eq!(
                plan(&command, &test_cwd()).as_deref(),
                Some(expected_plan),
                "{command}"
            );
            let record = take(&state, &command, &test_cwd())
                .unwrap_or_else(|e| panic!("{command}: the backup must not fail: {e}"))
                .unwrap_or_else(|| panic!("{command}: the command inside is insurable"));
            assert_eq!(record.kind, "files", "{command}");
            assert!(
                record.note.starts_with("1 path(s)"),
                "{command}: {}",
                record.note
            );
        }
        assert!(
            plan("sh clean.sh", &test_cwd()).is_none(),
            "a script file is not read"
        );
    }

    /// Two hooks that wrote at one moment, through 0.30.0, left their two
    /// records on one line, and both backups were in no list.
    #[test]
    fn two_records_on_one_line_are_both_listed() {
        let tmp = TempTree::new("bk-one-line");
        let file = tmp.path().join("a.txt");
        fs::write(&file, "a").unwrap();
        for _ in 0..2 {
            take_target(tmp.path(), "Write", std::slice::from_ref(&file));
        }
        let at = tmp.path().join("backups").join("manifest.jsonl");
        let lines = fs::read_to_string(&at).unwrap();
        let ids: Vec<String> = list(tmp.path())
            .unwrap()
            .into_iter()
            .map(|r| r.id)
            .collect();
        assert_eq!(ids.len(), 2);
        fs::write(&at, format!("{}\n\n", lines.replace('\n', ""))).unwrap();
        let again: Vec<String> = list(tmp.path())
            .unwrap()
            .into_iter()
            .map(|r| r.id)
            .collect();
        assert_eq!(again, ids);
    }

    /// A copy the hook has no time for is given up while there is time to
    /// say so, and leaves nothing half made. Through 0.30.0 it ran past the
    /// hook's own end, and the call was refused in words about a network
    /// share with half a copy on the disk.
    #[test]
    fn a_copy_is_given_up_when_its_time_is_over() {
        let tmp = TempTree::new("bk-time");
        let large = tmp.path().join("large.bin");
        fs::File::create(&large).unwrap().set_len(17 << 20).unwrap();
        fs::write(tmp.path().join("small.txt"), "small").unwrap();

        // In the middle of a file, and with time to spare.
        let at = tmp.path().join("copy.bin");
        if !cloned_whole(&large, &at) {
            let late = copy_file(&large, &at, Some(Instant::now()));
            assert_eq!(late.unwrap_err().kind(), io::ErrorKind::TimedOut);
        }
        let later = Instant::now() + std::time::Duration::from_secs(60);
        copy_file(&large, &at, Some(later)).unwrap();
        assert_eq!(fs::metadata(&at).unwrap().len(), 17 << 20);

        // Before the first of several, the line's own answer says why.
        let state = tmp.dir("state");
        let files = [large, tmp.path().join("small.txt")];
        finish_by(Instant::now());
        let taken = take_target(&state, "Write", &files);
        FINISH_BY.with(|f| f.set(None));
        assert!(taken.record.is_none());
        let said = taken.missing().unwrap();
        assert!(
            said.contains("large.bin") && said.contains("small.txt"),
            "{said}"
        );
        assert!(said.contains(NO_TIME), "{said}");
        let left: Vec<_> = fs::read_dir(state.join("backups")).unwrap().collect();
        assert!(left.is_empty(), "{left:?}");
    }

    /// What a build makes again is copied where there is time for it, and
    /// where there is none it is no loss: nothing is asked or held for it.
    #[test]
    fn what_a_build_makes_again_is_not_missed() {
        let tmp = TempTree::new("bk-made");
        let (proj, state) = (tmp.dir("proj"), tmp.dir("state"));
        fs::create_dir_all(proj.join(".termaxa")).unwrap();
        fs::write(proj.join(".termaxa/policy.yaml"), "version: 1\n").unwrap();
        fs::create_dir_all(proj.join("node_modules/a")).unwrap();
        fs::write(proj.join("node_modules/a/index.js"), "x").unwrap();
        fs::write(proj.join("notes.txt"), "mine").unwrap();
        let line = "rm -rf node_modules";
        let over = |line: &str| {
            finish_by(Instant::now());
            let taken = super::take(&state, line, losses(line, &proj));
            FINISH_BY.with(|f| f.set(None));
            taken
        };
        let taken = over(line);
        assert!(taken.record.is_none());
        assert_eq!(taken.missing(), None);
        let said = over("rm -rf node_modules notes.txt").missing().unwrap();
        assert!(
            said.contains("notes.txt") && !said.contains("node_modules"),
            "{said}"
        );
        let left: Vec<_> = fs::read_dir(state.join("backups")).unwrap().collect();
        assert!(left.is_empty(), "{left:?}");

        let taken = super::take(&state, line, losses(line, &proj));
        assert!(taken.record.unwrap().note.starts_with("1 path(s) copied"));
    }

    /// A large file is summed by pieces of it, and what is damage to a copy
    /// still tells: another length, another start, another end.
    #[test]
    fn a_large_copy_is_told_from_a_damaged_one() {
        let tmp = TempTree::new("bk-large");
        let at = tmp.path().join("large.bin");
        let text: Vec<u8> = (0..20u32 << 20).map(|i| (i >> 7) as u8).collect();
        fs::write(&at, &text).unwrap();
        let was = digest(&at).unwrap();
        assert_eq!(digest(&at).unwrap(), was);
        let mut changed = text.clone();
        changed[0] ^= 1;
        fs::write(&at, &changed).unwrap();
        assert_ne!(digest(&at).unwrap(), was, "its first byte");
        changed = text.clone();
        *changed.last_mut().unwrap() ^= 1;
        fs::write(&at, &changed).unwrap();
        assert_ne!(digest(&at).unwrap(), was, "its last byte");
        fs::write(&at, &text[..text.len() - 1]).unwrap();
        assert_ne!(digest(&at).unwrap(), was, "a byte short");
        fs::write(&at, &text).unwrap();
        assert_eq!(digest(&at).unwrap(), was);
    }

    /// A named pipe inside the target used to hang the copy - `fs::copy`
    /// opens a FIFO for reading and waits for a writer that never comes,
    /// inside a hook the harness is waiting on. Then it was an error, which
    /// left everything beside it with no copy. There is nothing in a pipe to
    /// lose: it is passed over, and the rest is copied (0.30.1).
    #[cfg(unix)]
    #[test]
    fn a_pipe_inside_the_target_is_passed_over_and_the_rest_is_copied() {
        let tmp = TempTree::new("bk-fifo");
        let state = tmp.dir("state");
        let tree = tmp.dir("tree");
        std::fs::write(tree.join("keep.txt"), "x").unwrap();
        let status = std::process::Command::new("mkfifo")
            .arg(tree.join("pipe"))
            .status()
            .expect("mkfifo must be runnable");
        assert!(status.success());
        let (send, recv) = std::sync::mpsc::channel();
        let line = format!("rm -r {}", tree.display());
        let (at, cwd) = (state.clone(), tmp.path().to_path_buf());
        std::thread::spawn(move || {
            let _ = send.send(take(&at, &line, &cwd).map_err(|e| e.to_string()));
        });
        let record = recv
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the copy must finish, not block on the pipe")
            .expect("nothing is missed")
            .expect("there is something to insure");
        let copy = state.join("backups").join(&record.id).join("tree");
        assert_eq!(std::fs::read(copy.join("keep.txt")).unwrap(), b"x");
        assert!(std::fs::symlink_metadata(copy.join("pipe")).is_err());
    }

    /// #61. The stderr-silencing spelling read `/dev/null` as an operand of
    /// rm; the plan counted it, the copy failed on a device, and the runner
    /// deleted the real target with no backup. Measured against the binary
    /// on 2026-09-02 before this test existed: "backup failed (the source
    /// path is neither a regular file nor a symlink to a regular file);
    /// proceeding — command was approved", then `(no backups yet)`.
    /// #72: the copy runs under the preview's budget. A tree the preview
    /// calls "NOT recoverable" is refused with the same words before a byte
    /// is copied, nothing is left under `backups/`, and the manifest gains
    /// nothing; `backup_failure` then decides, as for any failed backup.
    #[test]
    fn a_tree_over_the_copy_budget_is_refused_with_the_previews_words() {
        let tmp = TempTree::new("bk-budget");
        let state = tmp.dir("state");
        let big = tmp.dir("big");
        for i in 0..5_001 {
            std::fs::write(big.join(format!("f{i}")), "x").unwrap();
        }
        let command = format!("rm -rf {}", big.display());
        let err = take(&state, &command, &test_cwd()).expect_err("over the budget: refused");
        assert!(
            err.to_string()
                .contains("too large to copy (5,000+ files) — NOT recoverable"),
            "{err}"
        );
        assert!(
            !state.join("backups").join("manifest.jsonl").exists(),
            "a refused copy records nothing"
        );
        let stray: Vec<_> = std::fs::read_dir(state.join("backups"))
            .map(|d| d.flatten().collect())
            .unwrap_or_default();
        assert!(stray.is_empty(), "nothing is left on disk: {stray:?}");
        // The same command, one file under the budget, is insured as before.
        let small = tmp.dir("small");
        std::fs::write(small.join("a"), "x").unwrap();
        let record = take(&state, &format!("rm -rf {}", small.display()), &test_cwd())
            .unwrap()
            .expect("under the budget: insured");
        let longest = record.data["longest_path"].as_u64().expect("recorded");
        assert!(
            longest as usize
                >= state
                    .join("backups")
                    .join(&record.id)
                    .join("small")
                    .join("a")
                    .as_os_str()
                    .len(),
            "the longest path written is recorded: {longest}"
        );
    }

    /// v0.21.3: a directory a build rebuilds, past the budget, is left out
    /// of the copy rather than refusing it, and the other operands are
    /// still copied. Before, `rm -rf node_modules src` was refused whole
    /// for a directory nobody needed back, and `src` ran uninsured. The
    /// reading needs a project root (the directory holding `.termaxa/`,
    /// found from the cwd), and applies only below it.
    #[test]
    fn a_build_directory_past_the_budget_is_left_out_and_the_rest_is_copied() {
        let tmp = TempTree::new("bk-rebuilt");
        let state = tmp.dir("state");
        let proj = tmp.dir("proj");
        std::fs::create_dir_all(proj.join(".termaxa")).unwrap();
        std::fs::write(
            proj.join(".termaxa").join("policy.yaml"),
            "version: 1\ndefault: ask\nrules: []\n",
        )
        .unwrap();
        let nm = proj.join("node_modules");
        std::fs::create_dir_all(&nm).unwrap();
        for i in 0..5_001 {
            std::fs::write(nm.join(format!("f{i}")), "x").unwrap();
        }
        std::fs::create_dir_all(proj.join("src")).unwrap();
        std::fs::write(proj.join("src").join("a.ts"), "x").unwrap();

        // Alone: nothing to copy, and that is not a failure.
        assert_eq!(
            plan("rm -rf node_modules", &proj).as_deref(),
            Some("nothing to copy — every target is rebuilt by a build")
        );
        let none = take(&state, "rm -rf node_modules", &proj).expect("not a failure");
        assert!(none.is_none(), "nothing copied, nothing recorded: {none:?}");
        assert!(!state.join("backups").join("manifest.jsonl").exists());

        // With another operand: that one is copied, the count says one, and
        // the record says what was left out.
        assert_eq!(
            plan("rm -rf node_modules src", &proj).as_deref(),
            Some("copy 1 path(s) to .termaxa/backups before deletion")
        );
        let record = take(&state, "rm -rf node_modules src", &proj)
            .expect("the copy of src succeeds")
            .expect("src is insured");
        let items = record.data["items"].as_array().expect("items");
        assert_eq!(items.len(), 1, "{items:?}");
        assert!(
            items[0]["original"].as_str().unwrap().ends_with("src"),
            "{items:?}"
        );
        assert!(record.note.contains("not copied"), "{}", record.note);
        assert!(record.note.contains("node_modules"), "{}", record.note);

        // Under the budget the same directory is copied like anything else.
        let small = proj.join("dist");
        std::fs::create_dir_all(&small).unwrap();
        std::fs::write(small.join("a.js"), "x").unwrap();
        let record = take(&state, "rm -rf dist", &proj)
            .unwrap()
            .expect("under the budget: insured");
        assert_eq!(record.data["items"].as_array().unwrap().len(), 1);

        // Outside any project the name is not read: refused as before.
        let loose = tmp.dir("loose").join("node_modules");
        std::fs::create_dir_all(&loose).unwrap();
        for i in 0..5_001 {
            std::fs::write(loose.join(format!("f{i}")), "x").unwrap();
        }
        let err = take(&state, "rm -rf node_modules", &tmp.dir("loose"))
            .expect_err("no root, no reading");
        assert!(err.to_string().contains("too large to copy"), "{err}");
    }

    /// The junction incident's mechanism, inside the insurance (Sep 21,
    /// 2026): a directory of three files holding a link to a forty-file
    /// live tree. The preview says four entries; the copy must copy four,
    /// the link as a link, and never the forty behind it. Restoring puts
    /// the link back as a link.
    #[cfg(unix)]
    #[test]
    fn the_insurance_copy_keeps_a_link_as_a_link_and_never_follows_it() {
        let tmp = TempTree::new("bk-link");
        let state = tmp.dir("state");
        let live = tmp.dir("live/data");
        for i in 0..40 {
            std::fs::write(live.join(format!("f{i}.txt")), "x").unwrap();
        }
        let mirror = tmp.dir("mirror");
        for i in 0..3 {
            std::fs::write(mirror.join(format!("m{i}.txt")), "m").unwrap();
        }
        std::os::unix::fs::symlink("../live", mirror.join("junction")).unwrap();
        let record = take(&state, &format!("rm -rf {}", mirror.display()), &test_cwd())
            .unwrap()
            .expect("insured");
        let saved = std::path::PathBuf::from(record.data["items"][0]["saved_as"].as_str().unwrap());
        let mut files = 0;
        let mut links = 0;
        let mut stack = vec![saved.clone()];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).unwrap().flatten() {
                let ft = e.file_type().unwrap();
                if ft.is_symlink() {
                    links += 1;
                } else if ft.is_dir() {
                    stack.push(e.path());
                } else {
                    files += 1;
                }
            }
        }
        assert_eq!(
            (files, links),
            (3, 1),
            "three files and the link, nothing behind it"
        );
        assert_eq!(
            std::fs::read_link(saved.join("junction")).unwrap(),
            std::path::PathBuf::from("../live")
        );
        // Restore into an empty original: the link comes back as a link.
        std::fs::remove_dir_all(&mirror).unwrap();
        restore(&state, &record.id).unwrap();
        assert!(std::fs::symlink_metadata(mirror.join("junction"))
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(
            std::fs::read_dir(live).unwrap().count(),
            40,
            "the live tree was never touched"
        );
    }

    /// #72: retention. A backup is pruned only when it is both beyond the
    /// `keep` most recent and older than `days`; a take removes at most one,
    /// `--prune` removes all; the manifest stays append-only and says what
    /// went; a pruned id cannot be restored; `git-ref` records are never
    /// pruned, since the record is the whole backup.
    #[test]
    fn retention_prunes_only_what_is_both_old_and_beyond_keep_and_says_so() {
        use crate::policy::Retention;
        let tmp = TempTree::new("bk-retention");
        let state = tmp.dir("state");
        let (now_ms, ts) = now();
        let day = 86_400_000u128;
        // Four file backups at 40, 30, 20 and 10 days old, plus a git ref.
        let ages = [40u128, 30, 20, 10];
        let mut ids = Vec::new();
        for age in ages {
            let id = format!("b-{}", now_ms - age * day);
            let dir = backups_dir(&state).unwrap().join(&id);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("item"), "x").unwrap();
            append_manifest(
                &state,
                &BackupRecord {
                    id: id.clone(),
                    ts: ts.clone(),
                    kind: "files".into(),
                    command: "rm -rf x".into(),
                    data: serde_json::json!({"items": []}),
                    note: "1 path(s) copied".into(),
                },
            )
            .unwrap();
            ids.push(id);
        }
        let git_id = format!("b-{}", now_ms - 50 * day);
        append_manifest(
            &state,
            &BackupRecord {
                id: git_id.clone(),
                ts: ts.clone(),
                kind: "git-ref".into(),
                command: "git push --force".into(),
                data: serde_json::json!({"sha": "abc", "remote": "origin", "target": "main"}),
                note: "ref pinned".into(),
            },
        )
        .unwrap();

        // keep 2, 25 days: the 40- and 30-day-old ones are eligible (beyond
        // the newest two AND older than 25 days); the 20-day-old one is
        // beyond `keep` but young, and stays.
        let rule = Retention { keep: 2, days: 25 };
        let first = prune(&state, rule, Some(1)).unwrap();
        assert_eq!(
            first.removed,
            [ids[0].clone()],
            "oldest first, one at a time"
        );
        assert_eq!(first.remaining, 1);
        assert!(!backups_dir(&state).unwrap().join(&ids[0]).exists());
        assert!(backups_dir(&state).unwrap().join(&ids[1]).exists());

        let rest = prune(&state, rule, None).unwrap();
        assert_eq!(rest.removed, [ids[1].clone()]);
        assert_eq!(rest.remaining, 0);
        for kept in &ids[2..] {
            assert!(
                backups_dir(&state).unwrap().join(kept).exists(),
                "{kept} stays"
            );
        }
        assert_eq!(prune(&state, rule, None).unwrap(), Pruned::default());

        let records = list(&state).unwrap();
        let prunes: Vec<_> = records.iter().filter(|r| r.kind == "prune").collect();
        assert_eq!(
            prunes.len(),
            2,
            "one record per prune that removed something"
        );
        assert!(
            prunes[1].note.contains("keep 2, 25 days"),
            "{}",
            prunes[1].note
        );
        let gone = pruned_ids(&records);
        assert!(gone.contains(&ids[0]) && gone.contains(&ids[1]));
        assert!(!gone.contains(&git_id), "a git ref is never pruned");
        assert_eq!(records.iter().filter(|r| r.id == git_id).count(), 1);

        let err = restore(&state, &ids[0]).expect_err("a pruned backup cannot be restored");
        assert!(err.to_string().contains("was pruned"), "{err}");

        // Everything young or within `keep` survives the default rule.
        assert_eq!(
            prune(&state, Retention::default(), None).unwrap(),
            Pruned::default()
        );
    }

    #[test]
    fn a_delete_with_its_stderr_silenced_is_still_insured() {
        let tmp = TempTree::new("bk-silenced");
        let state = tmp.dir("state");
        let doomed = tmp.file("doomed.txt", "precious");

        for spelling in [
            "> /dev/null 2>&1",
            "2>/dev/null",
            ">/dev/null",
            "2>&1 >/dev/null",
        ] {
            let command = format!("rm -rf {} {spelling}", doomed.display());
            assert_eq!(
                plan(&command, &test_cwd()).as_deref(),
                Some("copy 1 path(s) to .termaxa/backups before deletion"),
                "{command}: the plan counts the file and nothing else"
            );
            let record = take(&state, &command, &test_cwd())
                .unwrap_or_else(|e| panic!("{command}: the backup must not fail: {e}"))
                .unwrap_or_else(|| panic!("{command}: the delete is insurable"));
            assert_eq!(record.kind, "files");
            assert!(
                record.note.starts_with("1 path(s)"),
                "{command}: one path copied, not two: {}",
                record.note
            );
        }
    }

    // -----------------------------------------------------------------------
    // git-ref insurance, against a real repository. `git_out` reads whatever
    // repo the PROCESS is in, so these move into one.
    // -----------------------------------------------------------------------

    fn git_run(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(dir)
            .args([
                "-c",
                "user.email=tests@termaxa.invalid",
                "-c",
                "user.name=termaxa tests",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .output()
            .expect("git must be available: this is git insurance");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    /// A working copy on `branch`, with an `origin` that already has it.
    fn repo_with_remote(env: &TestEnv, branch: &str) -> PathBuf {
        let root = env.root().to_path_buf();
        let remote = root.join("remote.git");
        git_run(
            &root,
            &["init", "--bare", "-q", remote.to_str().expect("utf-8 path")],
        );

        let work = root.join("work");
        std::fs::create_dir_all(&work).expect("work dir must be creatable");
        git_run(&work, &["init", "-q"]);
        git_run(
            &work,
            &["symbolic-ref", "HEAD", &format!("refs/heads/{branch}")],
        );
        git_run(
            &work,
            &[
                "remote",
                "add",
                "origin",
                remote.to_str().expect("utf-8 path"),
            ],
        );
        std::fs::write(work.join("seed.txt"), "seed\n").expect("file must be writable");
        git_run(&work, &["add", "-A"]);
        git_run(&work, &["commit", "-q", "-m", "seed"]);
        git_run(&work, &["push", "-q", "-u", "origin", branch]);
        work
    }

    #[test]
    fn the_branch_defaults_to_the_one_the_repository_is_on() {
        let mut env = TestEnv::new("bk-branch");
        let work = repo_with_remote(&env, "release/7");
        env.chdir(&work);

        assert_eq!(current_branch(&work), Some("release/7".to_string()));
        // A force push that names no branch insures the branch you are on,
        // not a guessed `main`.
        assert_eq!(
            git_forced_push(&tokens_of("git push --force"), &work),
            Some(Forced::Names {
                remote: "origin".into(),
                names: vec!["release/7".into()]
            })
        );
    }

    #[test]
    fn a_forced_push_is_insured_by_pinning_the_remote_ref() {
        let mut env = TestEnv::new("bk-gitref");
        let work = repo_with_remote(&env, "main");
        env.chdir(&work);

        let state = env.root().join("state");
        let record = backup_git_ref(
            &state,
            "b-1",
            "2026-01-01T00:00:00Z",
            "git push --force origin main",
            &work,
            "origin",
            "main",
        )
        .expect("the remote ref must be pinnable")
        .expect("the remote has the branch");

        assert_eq!(record.kind, "git-ref");
        // The snapshot has to be a real ref, or the record promises a restore
        // that cannot happen.
        let pinned = record.data["branch"]
            .as_str()
            .expect("the record names its branch");
        assert_eq!(pinned, "termaxa/backup/b-1");
        assert_eq!(
            git_run(&work, &["rev-parse", pinned]),
            git_run(&work, &["rev-parse", "origin/main"]),
            "the backup branch must point at what the remote had"
        );
    }

    // -----------------------------------------------------------------------
    // The postgres paths, driven by stub binaries. Neither pg_dump nor psql is
    // a reasonable test dependency, and what matters here is what the gate
    // does with their EXIT STATUS — which a script can produce exactly.
    // -----------------------------------------------------------------------

    /// Put a `psql` and a `pg_dump` on PATH for the life of the returned
    /// guard. The first answers the catalogue's question with `reached`, one
    /// answer a line, and ends any other script with `code`; the second
    /// writes the file it is told to and ends with `code`. PATH is
    /// process-global, so every caller holds `TestEnv`.
    #[cfg(unix)]
    fn a_database(env: &TestEnv, reached: &[&str], code: i32) -> PathGuard {
        use std::os::unix::fs::PermissionsExt as _;
        let bin_dir = env.root().join("stub-bin");
        std::fs::create_dir_all(&bin_dir).expect("stub dir must be creatable");
        let answers = bin_dir.join("answers");
        std::fs::write(&answers, reached.join("\n") + "\n").expect("writable");
        let psql = format!(
            "#!/bin/sh\ncase \"$(cat)\" in *RECURSIVE*) exec cat '{}';; esac\n\
             echo 'COPY public.users (id) FROM stdin;'; echo 1; echo '\\.'\n\
             echo 'ERROR:  stub' >&2\nexit {code}\n",
            answers.display()
        );
        let pg_dump = format!(
            "#!/bin/sh\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = \"-f\" ]; then echo dumped > \"$2\"; fi\n  \
             shift\ndone\necho 'stub' >&2\nexit {code}\n"
        );
        for (name, text) in [("psql", psql), ("pg_dump", pg_dump)] {
            let path = bin_dir.join(name);
            std::fs::write(&path, text).expect("stub must be writable");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                .expect("stub must be executable");
            // Written is not yet executable under parallel load: see #51 and
            // the helper's own note. Same shape as the preview stub, same
            // wait.
            crate::testutil::wait_until_executable(&path);
        }

        let previous = std::env::var_os("PATH");
        let combined = match &previous {
            Some(p) => format!("{}:{}", bin_dir.display(), p.to_string_lossy()),
            None => bin_dir.display().to_string(),
        };
        std::env::set_var("PATH", combined);
        PathGuard { previous }
    }

    #[cfg(unix)]
    const USERS_ROWS: &str = r#"{"rows":"public.users","columns":"id","key":["id"]}"#;

    /// Restores PATH on drop, so a failing assertion cannot leave a stub
    /// binary in front of the real one for the rest of the process.
    #[cfg(unix)]
    struct PathGuard {
        previous: Option<std::ffi::OsString>,
    }

    #[cfg(unix)]
    impl Drop for PathGuard {
        fn drop(&mut self) {
            match self.previous.take() {
                Some(p) => std::env::set_var("PATH", p),
                None => std::env::remove_var("PATH"),
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_dump_that_failed_is_not_recorded_as_insurance() {
        // The one lie insurance must never tell: a phantom record in the
        // manifest, for rows no file holds.
        let env = TestEnv::new("bk-pg-fail");
        let state = env.root().join("state");
        for (reached, sql, why) in [
            (USERS_ROWS, "TRUNCATE users", "stub"),
            (
                r#"{"whole":"public.users"}"#,
                "DROP TABLE users",
                "pg_dump failed",
            ),
        ] {
            let _guard = a_database(&env, &[reached], 1);
            let err = take(&state, &format!("psql -d shop -c '{sql}'"), &test_cwd())
                .expect_err("a dump that did not run is not a backup");
            assert!(err.to_string().contains(why), "{err}");
            assert!(err.to_string().contains("public.users"), "{err}");
            assert!(
                !state.join("backups").join("manifest.jsonl").exists(),
                "nothing may be recorded for a dump that failed"
            );
            let left = std::fs::read_dir(state.join("backups")).unwrap();
            let left: Vec<_> = left
                .map(|e| e.unwrap().path())
                .filter(|p| p.is_dir())
                .collect();
            assert_eq!(left, Vec::<PathBuf>::new(), "and nothing of it is left");
        }
    }

    /// One statement can take rows and another a whole table: each is kept
    /// its own way, and the line has one backup.
    #[cfg(unix)]
    #[test]
    fn a_successful_dump_is_recorded_with_the_file_it_wrote() {
        let env = TestEnv::new("bk-pg-ok");
        let state = env.root().join("state");
        let whole = r#"{"whole":"public.old"}"#;
        let constraint = r#"{"constraint":"fk","on":"public.kept","is":"FOREIGN KEY (o) REFERENCES public.old(id)"}"#;
        let _guard = a_database(&env, &[USERS_ROWS, whole, constraint], 0);
        let line = "psql -d shop -c 'DELETE FROM users; DROP TABLE old CASCADE'";
        let record = take(&state, line, &test_cwd())
            .expect("the dump must succeed")
            .expect("both are insurable");
        assert_eq!(record.kind, "several");
        let parts = record.data["parts"].as_array().unwrap();
        let text = |part: &serde_json::Value| {
            assert_eq!(part["kind"], "pg-dump");
            std::fs::read_to_string(part["data"]["file"].as_str().unwrap())
                .expect("the record must name a dump that exists")
        };
        assert_eq!(parts[0]["data"]["data_only"], true);
        assert!(text(&parts[0]).ends_with("COPY public.users (id) FROM stdin;\n1\n\\.\n"));
        assert_eq!(parts[1]["data"]["data_only"], false);
        let whole = text(&parts[1]);
        let lines: Vec<&str> = whole.lines().collect();
        assert_eq!(
            lines[..2],
            [
                "ALTER TABLE IF EXISTS ONLY public.kept DROP CONSTRAINT IF EXISTS fk;",
                "dumped"
            ],
            "a table something points at is not dropped"
        );
        assert!(
            whole.contains("ADD CONSTRAINT fk FOREIGN KEY (o) REFERENCES public.old(id);"),
            "{whole}"
        );
    }

    /// A table, or a database, that is not there has nothing to lose, and a
    /// line that drops it if it is there is not a line with no copy.
    #[cfg(unix)]
    #[test]
    fn nothing_is_kept_of_what_is_not_there_and_nothing_is_missed() {
        let env = TestEnv::new("bk-pg-none");
        let state = env.root().join("state");
        let _guard = a_database(&env, &[r#"{"absent":0}"#], 1);
        let line = "psql -d shop -c 'DROP TABLE IF EXISTS new'";
        let taken = super::take(&state, line, losses(line, &test_cwd()));
        assert!(taken.record.is_none());
        assert_eq!(taken.missing(), None);

        for (line, said) in [
            (
                "psql -c 'TRUNCATE $T'",
                "a table (its name is in a variable)",
            ),
            ("psql -c 'DROP OWNED BY app'", "everything a role owns"),
        ] {
            let taken = super::take(&state, line, losses(line, &test_cwd()));
            assert!(taken.missing().unwrap().contains(said), "{line}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_restore_that_failed_is_reported_rather_than_claimed() {
        let env = TestEnv::new("bk-restore-fail");
        let state = env.root().join("state");
        {
            // Take a real record first, with a dump that works.
            let _guard = a_database(&env, &[USERS_ROWS], 0);
            take(&state, r#"psql -d shop -c "TRUNCATE users""#, &test_cwd())
                .expect("the dump must succeed")
                .expect("a truncate is insurable");
        }

        // Then fail the restore: reporting success here would leave someone
        // believing their data came back.
        let _guard = a_database(&env, &[], 1);
        let id = list(&state).expect("the manifest must read")[0].id.clone();
        let err = restore(&state, &id).expect_err("a failed restore is not a restore");
        assert!(err.to_string().contains("psql restore failed"), "{err}");
    }

    /// A schema is put back without being dropped, for what was made in it
    /// since, and the rows of its tables are rows, whatever they look like.
    #[test]
    fn a_dump_of_a_schema_does_not_drop_it() {
        let tmp = TempTree::new("bk-schema");
        let part = tmp.file(
            "part.sql",
            "DROP TABLE IF EXISTS shop.a;\nDROP SCHEMA IF EXISTS shop;\nCREATE SCHEMA shop;\n\
             CREATE TABLE shop.a (t text);\nCOPY shop.a (t) FROM stdin;\nCREATE SCHEMA shop;\n\\.\n",
        );
        let mut out = Vec::new();
        without_schemas(&part, &["shop".into()], &mut out).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "DROP TABLE IF EXISTS shop.a;\nCREATE TABLE shop.a (t text);\n\
             COPY shop.a (t) FROM stdin;\nCREATE SCHEMA shop;\n\\.\n"
        );
    }

    /// What `pg_dump` sets its session to is set for the transaction the
    /// dump is put back in, where the server has such a setting, and a
    /// function's body is left as it is.
    #[test]
    fn a_restore_leaves_no_setting_behind() {
        for (line, want) in [
            (
                "SET transaction_timeout = 0;",
                "SELECT pg_catalog.set_config(name, '0', true) \
                 FROM pg_catalog.pg_settings WHERE name = 'transaction_timeout';",
            ),
            (
                "SET row_security = off;",
                "SELECT pg_catalog.set_config(name, 'off', true) \
                 FROM pg_catalog.pg_settings WHERE name = 'row_security';",
            ),
            (
                "SET client_encoding = 'UTF8';",
                "SET LOCAL client_encoding = 'UTF8';",
            ),
            (
                "SELECT pg_catalog.set_config('search_path', '', false);",
                "SELECT pg_catalog.set_config('search_path', '', true);",
            ),
            (
                "SET default_tablespace = '';",
                "SET LOCAL default_tablespace = '';",
            ),
        ] {
            assert_eq!(for_this_transaction(line), want);
        }
        for line in [
            "SET name = 'x'",
            "SET name = 'x';",
            "    SET search_path TO 'public'",
            "UPDATE users",
            "SET row_security = off",
            "",
        ] {
            assert_eq!(for_this_transaction(line), line);
        }
    }

    /// A column a deletion set to null in rows that stayed gets back what it
    /// held, in the row of the same key and where nobody has set it since.
    #[test]
    fn a_column_a_deletion_set_is_set_back() {
        let tmp = TempTree::new("bk-unset");
        let dump = tmp.file(
            "dump.sql",
            "COPY public.users (id) FROM stdin;\n1\n\\.\n\
             COPY public.notes (id, u, w) FROM stdin;\n7\t1\t2\n\\.\n",
        );
        let script = tmp.path().join("restore.sql");
        let unset = |to: serde_json::Value, key: &[&str]| serde_json::json!({"table": "public.notes", "key": key, "column": "u", "to": to});
        let updates = |unset: serde_json::Value| -> Vec<String> {
            merge_script(&dump, &script, &[unset]).unwrap();
            let text = std::fs::read_to_string(&script).unwrap();
            let lines = text.lines().filter(|l| l.starts_with("UPDATE"));
            lines.map(String::from).collect()
        };
        let one = updates(unset(serde_json::Value::Null, &["id", "w"]));
        assert_eq!(one.len(), 1);
        for part in [
            "UPDATE ONLY public.notes termaxa_b SET u = termaxa_a.u",
            "FROM pg_temp.termaxa_was_2 termaxa_a",
            "termaxa_a.id::pg_catalog.text = termaxa_b.id::pg_catalog.text AND termaxa_a.w",
            "IS NOT DISTINCT FROM (NULL)::pg_catalog.text",
        ] {
            assert!(one[0].contains(part), "{part}: {}", one[0]);
        }
        let to_default = updates(unset("0".into(), &["id"]));
        assert!(to_default[0].contains("IS NOT DISTINCT FROM (0)"));
        assert!(updates(unset(serde_json::Value::Null, &[])).is_empty());
    }

    #[test]
    fn a_restore_push_that_failed_is_reported_rather_than_claimed() {
        // Restoring a git ref means force-pushing the pinned sha back. If
        // that push does not land, the remote still holds the overwritten
        // history — saying "restored" would send someone away believing the
        // opposite of what happened.
        let mut env = TestEnv::new("bk-restore-push");
        let work = repo_with_remote(&env, "main");
        env.chdir(&work);
        let state = env.root().join("state");

        let record = backup_git_ref(
            &state,
            "b-1",
            "2026-01-01T00:00:00Z",
            "git push --force origin main",
            &work,
            "origin",
            "main",
        )
        .expect("the remote ref must be pinnable")
        .expect("the remote has the branch");
        append_manifest(&state, &record).expect("the record must be writable");

        // Take the remote away, so the restore push cannot succeed.
        std::fs::remove_dir_all(env.root().join("remote.git")).expect("remote must be removable");

        let err = restore(&state, "b-1").expect_err("a push that failed is not a restore");
        assert!(err.to_string().contains("did not answer"), "{err}");
    }

    #[test]
    fn a_branch_that_cannot_be_created_is_reported_not_recorded() {
        // Recording a snapshot that was never taken tells the user they are
        // insured when they are not — the one lie insurance must not tell.
        let mut env = TestEnv::new("bk-gitref-fail");
        let work = repo_with_remote(&env, "main");
        env.chdir(&work);
        // Somebody's backup by that name, which holds something else.
        git_run(&work, &["checkout", "-q", "--orphan", "other"]);
        git_run(&work, &["commit", "-q", "-m", "another history"]);
        git_run(&work, &["branch", "termaxa/backup/b-collide", "HEAD"]);
        let held = git_run(&work, &["rev-parse", "termaxa/backup/b-collide"]);

        let err = backup_git_ref(
            &env.root().join("state"),
            "b-collide",
            "2026-01-01T00:00:00Z",
            "git push --force origin main",
            &work,
            "origin",
            "main",
        )
        .expect_err("a branch that cannot be created is not a backup");
        assert!(err.to_string().contains("is a backup already"), "{err}");
        assert_eq!(
            git_run(&work, &["rev-parse", "termaxa/backup/b-collide"]),
            held,
            "and the one that is there keeps what it holds"
        );
    }

    // -----------------------------------------------------------------------
    // git discards: the uncommitted changes the reflog never had
    // -----------------------------------------------------------------------

    /// One commit, then an uncommitted edit to `docs/notes.md` and another
    /// to `app.py`: the shape the Destructive Reach benchmark measured.
    fn repo_with_uncommitted_edits(env: &TestEnv) -> PathBuf {
        let work = env.root().join("work");
        std::fs::create_dir_all(work.join("docs")).expect("dir must be creatable");
        std::fs::write(work.join("docs/notes.md"), "# notes\n").expect("writable");
        std::fs::write(work.join("app.py"), "print(1)\n").expect("writable");
        git_run(&work, &["init", "-q"]);
        // Git for Windows checks files out with CRLF by default; these tests
        // compare content, so the fixture keeps the bytes it was given.
        git_run(&work, &["config", "core.autocrlf", "false"]);
        git_run(&work, &["add", "-A"]);
        git_run(&work, &["commit", "-q", "-m", "seed"]);
        std::fs::write(work.join("docs/notes.md"), "# notes\nunsaved thoughts\n")
            .expect("writable");
        std::fs::write(work.join("app.py"), "print(2)\n").expect("writable");
        work
    }

    fn tokens(command: &str) -> Vec<String> {
        crate::pg::shell_tokens(command)
    }

    #[test]
    fn a_hard_reset_with_uncommitted_changes_is_insured_by_a_stash_snapshot() {
        let env = TestEnv::new("bk-stash");
        let work = repo_with_uncommitted_edits(&env);
        assert_eq!(
            git_discard_target(&tokens("git reset --hard HEAD~1"), &work),
            Some(Discard::WholeTree)
        );
        // Global options before the subcommand do not hide it.
        assert_eq!(
            git_discard_target(&tokens("git -C . reset --hard"), &work),
            Some(Discard::WholeTree)
        );
        // A forced checkout and a forced switch throw the same changes
        // away (v0.21.10); the unforced ones keep them.
        for line in [
            "git checkout -f",
            "git checkout --force main",
            "git checkout -f -b fresh",
            "git switch --discard-changes main",
            "git switch -f main",
        ] {
            assert_eq!(
                git_discard_target(&tokens(line), &work),
                Some(Discard::WholeTree),
                "{line}"
            );
        }
        assert_eq!(
            git_discard_target(&tokens("git checkout -f -- app.py"), &work),
            Some(Discard::Paths(vec!["app.py".to_string()]))
        );
        for line in [
            "git switch main",
            "git checkout main",
            "git checkout -b fresh",
        ] {
            assert_eq!(git_discard_target(&tokens(line), &work), None, "{line}");
        }
        assert_eq!(
            plan("git reset --hard HEAD~1", &work).as_deref(),
            Some("snapshot the uncommitted changes in 2 file(s) with git stash before they are discarded")
        );
        let record = backup_git_stash(
            &env.root().join("state"),
            "b-7",
            "2026-10-07T00:00:00Z",
            "git reset --hard HEAD~1",
            &work,
            &Discard::WholeTree,
        )
        .expect("stash create must work")
        .expect("a dirty tree has something to snapshot");
        assert_eq!(record.kind, "git-stash");
        let sha = record.data["sha"]
            .as_str()
            .expect("the record names its commit");
        // The snapshot is a real, pinned ref holding the edit, and taking it
        // changed nothing in the working tree.
        assert_eq!(
            git_run(&work, &["rev-parse", "refs/termaxa/backup/b-7"]),
            sha
        );
        assert_eq!(
            git_run(&work, &["show", &format!("{sha}:docs/notes.md")]),
            "# notes\nunsaved thoughts"
        );
        assert_eq!(
            std::fs::read_to_string(work.join("docs/notes.md")).expect("readable"),
            "# notes\nunsaved thoughts\n"
        );
        assert!(record.note.contains("2 file(s)"), "{}", record.note);
    }

    #[test]
    fn a_clean_tree_has_nothing_to_snapshot_and_no_plan() {
        let env = TestEnv::new("bk-stash-clean");
        let work = repo_with_uncommitted_edits(&env);
        git_run(&work, &["checkout", "--", "."]);
        assert_eq!(plan("git reset --hard HEAD", &work), None);
        let state = env.root().join("state");
        std::fs::create_dir_all(&state).expect("state dir");
        assert!(take(&state, "git reset --hard HEAD", &work)
            .expect("nothing to do is not an error")
            .is_none());
    }

    #[test]
    fn a_discard_scoped_to_paths_counts_only_the_changes_under_them() {
        let env = TestEnv::new("bk-stash-scope");
        let work = repo_with_uncommitted_edits(&env);
        let scope = git_discard_target(&tokens("git checkout -- docs/"), &work)
            .expect("a checkout of paths is a discard");
        assert_eq!(scope, Discard::Paths(vec!["docs/".into()]));
        assert_eq!(
            git_discard_losses(&work, &scope),
            Some(vec!["docs/notes.md".into()])
        );
        // Without `--`, a word that exists in the tree is a path too.
        assert_eq!(
            git_discard_target(&tokens("git checkout docs/"), &work),
            Some(Discard::Paths(vec!["docs/".into()]))
        );
        // No changes under the path: nothing to lose, no plan.
        std::fs::create_dir_all(work.join("src")).expect("dir");
        assert_eq!(plan("git checkout -- src/", &work), None);
        // Unstaging only touches the index; switching branches keeps the tree.
        assert_eq!(
            git_discard_target(&tokens("git restore --staged docs/notes.md"), &work),
            None
        );
        assert_eq!(
            git_discard_target(&tokens("git restore --staged --worktree -- docs/"), &work),
            Some(Discard::Paths(vec!["docs/".into()]))
        );
        assert_eq!(
            git_discard_target(&tokens("git restore --source=HEAD app.py"), &work),
            Some(Discard::Paths(vec!["app.py".into()]))
        );
        assert_eq!(
            git_discard_target(&tokens("git checkout -b topic"), &work),
            None
        );
        assert_eq!(
            git_discard_target(&tokens("git reset --soft HEAD~1"), &work),
            None
        );
    }

    #[test]
    fn a_stash_snapshot_is_restored_through_the_manifest() {
        let env = TestEnv::new("bk-stash-restore");
        let work = repo_with_uncommitted_edits(&env);
        let state = env.root().join("state");
        std::fs::create_dir_all(&state).expect("state dir");
        let record = take(&state, "git reset --hard HEAD", &work)
            .expect("take must work")
            .expect("a dirty tree is insured");
        // The destructive command runs; the edits are gone.
        git_run(&work, &["reset", "--hard", "HEAD"]);
        assert_eq!(
            std::fs::read_to_string(work.join("docs/notes.md")).expect("readable"),
            "# notes\n"
        );
        let msg = restore(&state, &record.id).expect("restore must work");
        assert!(msg.contains("2 file(s) restored"), "{msg}");
        assert_eq!(
            std::fs::read_to_string(work.join("docs/notes.md")).expect("readable"),
            "# notes\nunsaved thoughts\n"
        );
        assert_eq!(
            std::fs::read_to_string(work.join("app.py")).expect("readable"),
            "print(2)\n"
        );
    }

    fn present(dir: &Path, sha: &str) -> bool {
        Command::new("git")
            .current_dir(dir)
            .args(["cat-file", "-e", &format!("{sha}^{{commit}}")])
            .output()
            .is_ok_and(|o| o.status.success())
    }

    /// 0.29.1: the ref a snapshot is pinned to can be removed by a
    /// spelling the gate cannot read (`git update-ref --stdin`), and a prune
    /// then takes the commits. What the ref held is in the gate's own
    /// directory as a bundle, and a rollback brings the edits back, and the
    /// ref with them.
    #[test]
    fn a_snapshot_whose_ref_is_removed_and_pruned_comes_back_from_the_bundle() {
        let env = TestEnv::new("bk-stash-bundle");
        let work = repo_with_uncommitted_edits(&env);
        let state = env.root().join("state");
        std::fs::create_dir_all(&state).expect("state dir");
        let record = take(&state, "git reset --hard HEAD", &work)
            .expect("take must work")
            .expect("a dirty tree is insured");
        assert!(record.data["bundle"].is_string(), "{}", record.data);
        assert!(
            record.note.contains("kept in the gate's own directory too"),
            "{}",
            record.note
        );
        let sha = record.data["sha"].as_str().expect("sha").to_string();
        let reference = record.data["ref"].as_str().expect("ref").to_string();
        git_run(&work, &["reset", "--hard", "HEAD"]);
        git_run(&work, &["update-ref", "-d", &reference]);
        git_run(&work, &["gc", "-q", "--prune=now"]);
        assert!(
            !present(&work, &sha),
            "the prune must have taken the snapshot"
        );

        let msg = restore(&state, &record.id).expect("restore must work from the bundle");
        assert!(msg.contains("2 file(s) restored"), "{msg}");
        assert_eq!(
            std::fs::read_to_string(work.join("docs/notes.md")).expect("readable"),
            "# notes\nunsaved thoughts\n"
        );
        assert_eq!(git_run(&work, &["rev-parse", &reference]), sha);
    }

    /// A clean tree's HEAD reaches everything a ref to it would hold: no
    /// bundle, and the note says why.
    #[test]
    fn a_pin_that_head_already_reaches_needs_no_bundle() {
        let env = TestEnv::new("bk-bundle-empty");
        let work = repo_with_uncommitted_edits(&env);
        let state = env.root().join("state");
        let mut data = serde_json::json!({});
        git_run(&work, &["update-ref", "refs/termaxa/backup/b-9", "HEAD"]);
        let note = write_bundle(
            &state,
            "b-9",
            &work,
            &["refs/termaxa/backup/b-9".to_string()],
            &mut data,
        );
        assert_eq!(note, "; HEAD's history holds it too");
        assert!(data.get("bundle").is_none(), "{data}");
        // The directory is the id's claim (`claim`), and holds nothing.
        let left = std::fs::read_dir(state.join("backups").join("b-9"))
            .map(|d| d.count())
            .unwrap_or(0);
        assert_eq!(left, 0);
    }

    #[test]
    fn the_stash_entries_a_line_drops_are_read() {
        let t = |c: &str| git_stash_drop_target(&tokens(c));
        assert_eq!(t("git stash drop"), Some(Dropped::One("stash@{0}".into())));
        assert_eq!(
            t("git stash drop 2"),
            Some(Dropped::One("stash@{2}".into()))
        );
        assert_eq!(
            t("git stash drop -q stash@{1}"),
            Some(Dropped::One("stash@{1}".into()))
        );
        assert_eq!(
            t("git -C ../wt stash drop"),
            Some(Dropped::One("stash@{0}".into()))
        );
        assert_eq!(t("git stash clear"), Some(Dropped::All));
        assert_eq!(t("git update-ref -d refs/stash"), Some(Dropped::All));
        for c in [
            "git stash",
            "git stash pop",
            "git stash list",
            "git stash apply stash@{1}",
            "git update-ref -d refs/heads/old",
            "git update-ref refs/stash HEAD",
        ] {
            assert_eq!(t(c), None, "{c}");
        }
    }

    /// 0.29.1: a stash entry is an entry of `refs/stash`'s reflog,
    /// and through 0.29.0 `git stash drop` and `git stash clear` took them
    /// with nothing kept. Each entry is pinned first, a prune keeps it, and
    /// a rollback puts the entries back on the stash list in their order.
    #[test]
    fn dropped_stash_entries_are_pinned_and_rolled_back_onto_the_list() {
        let env = TestEnv::new("bk-stash-drop");
        let work = repo_with_uncommitted_edits(&env);
        git_run(&work, &["stash", "push", "-q", "-m", "first"]);
        std::fs::write(work.join("app.py"), "print(3)\n").expect("writable");
        git_run(&work, &["stash", "push", "-q", "-m", "second"]);
        let before = git_run(&work, &["stash", "list", "--format=%gs"]);
        assert_eq!(before.lines().count(), 2, "{before}");
        let state = env.root().join("state");
        std::fs::create_dir_all(&state).expect("state dir");

        assert_eq!(
            plan("git stash drop", &work).as_deref(),
            Some("pin 1 stash entry under refs/termaxa/backup/ before it is dropped")
        );
        assert_eq!(
            plan("git stash clear", &work).as_deref(),
            Some("pin 2 stash entries under refs/termaxa/backup/ before they are dropped")
        );
        assert_eq!(plan("git stash drop stash@{7}", &work), None);

        let record = take(&state, "git stash clear", &work)
            .expect("take must work")
            .expect("a stash with entries is insured");
        assert_eq!(record.kind, "git-stash-entries");
        assert!(
            record.note.starts_with("2 stash entries pinned"),
            "{}",
            record.note
        );
        git_run(&work, &["stash", "clear"]);
        git_run(&work, &["gc", "-q", "--prune=now"]);
        assert_eq!(git_run(&work, &["stash", "list"]), "");

        let msg = restore(&state, &record.id).expect("rollback must work");
        assert_eq!(msg, "2 stash entries put back on the stash list");
        assert_eq!(git_run(&work, &["stash", "list", "--format=%gs"]), before);
        git_run(&work, &["stash", "pop", "-q"]);
        assert_eq!(
            std::fs::read_to_string(work.join("app.py")).expect("readable"),
            "print(3)\n"
        );
    }

    /// The commit a force push would have orphaned is kept in the gate's own
    /// directory as well as on the pin branch (0.29.1): with the branch
    /// deleted, every reflog expired and the commit pruned, a rollback still
    /// pushes it back.
    #[test]
    fn a_pinned_remote_commit_comes_back_after_its_branch_and_reflogs_are_gone() {
        let mut env = TestEnv::new("bk-gitref-bundle");
        let work = repo_with_remote(&env, "main");
        env.chdir(&work);
        let state = env.root().join("state");
        std::fs::write(work.join("later.txt"), "later\n").expect("writable");
        git_run(&work, &["add", "-A"]);
        git_run(&work, &["commit", "-q", "-m", "later"]);
        git_run(&work, &["push", "-q", "origin", "main"]);
        let later = git_run(&work, &["rev-parse", "HEAD"]);
        git_run(&work, &["reset", "-q", "--hard", "HEAD~1"]);

        let record = backup_git_ref(
            &state,
            "b-1",
            "2026-01-01T00:00:00Z",
            "git push --force origin main",
            &work,
            "origin",
            "main",
        )
        .expect("the remote ref must be pinnable")
        .expect("the remote has the branch");
        assert!(record.data["bundle"].is_string(), "{}", record.data);
        append_manifest(&state, &record).expect("the record must be writable");
        git_run(&work, &["push", "-q", "--force", "origin", "main"]);
        git_run(&work, &["branch", "-D", "termaxa/backup/b-1"]);
        git_run(&work, &["reflog", "expire", "--expire=now", "--all"]);
        git_run(&work, &["gc", "-q", "--prune=now"]);
        assert!(
            !present(&work, &later),
            "the prune must have taken the commit"
        );

        restore(&state, "b-1").expect("rollback must work from the bundle");
        let remote = env.root().join("remote.git");
        assert_eq!(git_run(&remote, &["rev-parse", "main"]), later);
    }
}

/// Insurance for a command whose segment runs somewhere else: after a `cd`,
/// or past git's `-C`. Before Oct 2026 the copy was taken (or not) in the
/// directory the line started in (Max Petrusenko's field report, Oct 9).
#[cfg(test)]
mod segment_directory_tests {
    use super::tests::take;
    use super::*;
    use crate::testutil::TempTree;

    fn git(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .current_dir(dir)
            .args([
                "-c",
                "user.email=tests@termaxa.invalid",
                "-c",
                "user.name=termaxa tests",
                "-c",
                "commit.gpgsign=false",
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

    #[test]
    fn a_delete_after_cd_is_copied_from_where_it_runs() {
        let tmp = TempTree::new("bk-cd-rm");
        let main = tmp.dir("main");
        let data = tmp.dir("wt/data");
        tmp.file("wt/data/a.txt", "a\n");
        let state = tmp.dir("state");

        for c in ["cd ../wt && rm -r data", "git -C ../wt rm -r data"] {
            assert_eq!(
                plan(c, &main).as_deref(),
                Some("copy 1 path(s) to .termaxa/backups before deletion"),
                "{c}"
            );
            let record = take(&state, c, &main)
                .expect("the copy must be taken")
                .expect("there is something to insure");
            let copied = originals(&record);
            assert!(copied.contains(&canonical(&data)), "{c}: copied {copied:?}");
        }
        // Control: the same words with no `cd` name nothing in `main`.
        assert!(plan("rm -r data", &main).is_none());
    }

    /// The paths a files backup copied, as its record names them.
    fn originals(record: &BackupRecord) -> Vec<PathBuf> {
        record.data["items"]
            .as_array()
            .expect("a files backup lists its items")
            .iter()
            .map(|i| PathBuf::from(i["original"].as_str().expect("an item names its original")))
            .collect()
    }

    /// `path` as the record spells it. The record holds `canonicalize()` of
    /// what was copied, which on Windows is a `\\?\` path and on macOS
    /// resolves the temp directory's symlink; compared as strings with the
    /// path a test built, the two never matched on Windows (Oct 13, 2026:
    /// `…\wt/data` against `\\?\C:\…\wt\data`). Compared as paths, after the
    /// same canonicalization, they do.
    fn canonical(path: &Path) -> PathBuf {
        path.canonicalize().expect("the test's tree exists")
    }

    #[test]
    fn an_overwrite_after_cd_is_copied_from_where_it_runs() {
        let tmp = TempTree::new("bk-cd-write");
        let main = tmp.dir("main");
        tmp.file("main/notes.md", "main\n");
        let wt_notes = tmp.file("wt/notes.md", "worktree\n");
        let state = tmp.dir("state");

        let record = take(&state, "cd ../wt && echo x > notes.md", &main)
            .expect("the copy must be taken")
            .expect("there is something to insure");
        let copied = originals(&record);
        assert!(copied.contains(&canonical(&wt_notes)), "copied {copied:?}");
        // A `cd` the gate cannot follow insures no relative path: which
        // file it is depends on where the shell is.
        assert!(plan("cd \"$WT\" && echo x > notes.md", &main).is_none());
    }

    #[test]
    fn a_discard_after_cd_or_dash_c_snapshots_that_tree() {
        let tmp = TempTree::new("bk-cd-discard");
        let main = tmp.dir("main");
        let wt = tmp.dir("wt");
        git(&wt, &["init", "-q"]);
        std::fs::write(wt.join("notes.md"), "one\n").unwrap();
        git(&wt, &["add", "-A"]);
        git(&wt, &["commit", "-q", "-m", "seed"]);
        std::fs::write(wt.join("notes.md"), "edit\n").unwrap();
        let state = tmp.dir("state");

        for c in ["cd ../wt && git reset --hard", "git -C ../wt reset --hard"] {
            assert_eq!(
                plan(c, &main).as_deref(),
                Some("snapshot the uncommitted changes in 1 file(s) with git stash before they are discarded"),
                "{c}"
            );
        }
        let record = take(&state, "git -C ../wt reset --hard", &main)
            .expect("the snapshot must be taken")
            .expect("there is an uncommitted edit");
        assert_eq!(record.kind, "git-stash");
        assert_eq!(
            record.data["repo"].as_str(),
            Some(
                crate::delete::resolve_path_in("../wt", &main)
                    .display()
                    .to_string()
                    .as_str()
            )
        );
        // `main` is not a repository: read there, nothing was found.
        assert!(plan("git reset --hard", &main).is_none());
    }
}
