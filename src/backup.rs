use crate::audit::now;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The insurance engine.
///
/// Doctrine:
///   - Backups fire BEFORE execution, on enforcement paths only (run, hook).
///   - Never on deny — nothing will execute, nothing needs insuring.
///   - Best-effort: a failed backup is reported, never blocks an approved
///     command. Insurance failing to bind must not cancel the flight.
///   - Every backup is recorded in an append-only manifest, restorable by id.
#[derive(Debug, Serialize, Deserialize)]
pub struct BackupRecord {
    pub id: String,
    pub ts: String,
    /// "git-ref" | "pg-dump" | "files"
    pub kind: String,
    /// The command this backup insures against.
    pub command: String,
    /// Kind-specific restore data.
    pub data: serde_json::Value,
    /// Human description of what was saved and how restore works.
    pub note: String,
}

/// What WOULD be backed up for this command — used by previews.
/// Takes an explicit `cwd` because it filters candidate paths by `exists()`:
/// resolved against the wrong directory, an insurable command reports as
/// uninsurable and the preview tells a human "not reversible without a
/// backup" about a file that would in fact be copied aside. A preview whose
/// lines are meant to be facts cannot resolve against the process cwd.
pub fn plan(command: &str, cwd: &Path) -> Option<String> {
    // Every segment, including the ones inside a POSIX shell's -c string
    // (#62); the first with a plan is the plan. Each segment is judged from
    // the split's own reading of it, never by splitting its text again —
    // a wrapper segment's text splits into the wrapper and its string,
    // without end.
    crate::shell::split_segments_deep(command)
        .iter()
        // A heredoc body line the shell never runs names nothing to insure.
        .filter(|s| !s.body_line && !s.elsewhere)
        .find_map(|s| plan_segment(s, cwd))
}

fn plan_segment(segment: &crate::shell::Segment, cwd: &Path) -> Option<String> {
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
    if let Some((remote, branch)) = operands
        .as_deref()
        .and_then(|dir| git_force_push_target(&tokens, dir))
    {
        return Some(format!(
            "snapshot {}/{} to a local backup branch before it is overwritten",
            remote, branch
        ));
    }
    if let Some((dir, scope)) = operands
        .as_deref()
        .and_then(|dir| git_discard_target(&tokens, dir).map(|s| (dir, s)))
    {
        // Nothing uncommitted under the scope means nothing to lose, and no
        // plan: the command then carries whatever verdict it had.
        return match git_discard_losses(dir, &scope) {
            Some(files) if !files.is_empty() => Some(format!(
                "snapshot the uncommitted changes in {} file(s) with git stash before they are discarded",
                files.len()
            )),
            _ => None,
        };
    }
    if let Some((dir, dropped)) = operands.as_deref().zip(git_stash_drop_target(&tokens)) {
        // An empty stash, or an entry that is not there, drops nothing.
        let n = stash_entries(dir, &dropped).len();
        return (n > 0).then(|| {
            format!(
                "pin {} stash entr{} under refs/termaxa/backup/ before {} dropped",
                n,
                if n == 1 { "y" } else { "ies" },
                if n == 1 { "it is" } else { "they are" }
            )
        });
    }
    if let Some((tables, data_only)) = pg_backup_targets(command) {
        return Some(format!(
            "pg_dump {}{} before execution",
            tables.join(", "),
            if data_only {
                " (data)"
            } else {
                " (schema+data)"
            }
        ));
    }
    if let Some(paths) = rm_targets_in(&tokens, operands.as_deref()) {
        // The count `take` will copy: a reproducible directory past the
        // budget is left out there, so it is left out here.
        let root = project_root_of(cwd);
        let copied = paths
            .iter()
            .filter(|p| !skipped_as_reproducible(p, root.as_deref()))
            .count();
        return Some(if copied == 0 {
            "nothing to copy — every target is rebuilt by a build".into()
        } else {
            format!(
                "copy {} path(s) to .termaxa/backups before deletion",
                copied
            )
        });
    }
    // Overwrites. `take` has insured these since v0.15 (#14) and `plan` never
    // mentioned them, so every preview of a truncating redirect said "no
    // backup covers this command" while the backup was in fact taken. The
    // report and the mechanism disagreeing is the bug shape this release
    // keeps finding; found by roadmap 2.2, which is the first caller to ask
    // `plan` about a write.
    if let Some(paths) = all_overwrite_paths(segment, shell.as_deref(), operands.as_deref(), cwd) {
        return Some(format!(
            "copy {} path(s) to .termaxa/backups before they are overwritten",
            paths.len()
        ));
    }
    if tf_state_target(&tokens, shell.as_deref()).is_some() {
        return Some(
            "copy local terraform.tfstate before apply/destroy (remote state not covered)".into(),
        );
    }
    None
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

/// Take the backup. Returns the record on success, a printable error string
/// on a failed attempt, or Ok(None) when the command needs no insurance.
pub fn take(termaxa_dir: &Path, command: &str, cwd: &Path) -> Result<Option<BackupRecord>> {
    for segment in crate::shell::split_segments_deep(command)
        .into_iter()
        .filter(|s| !s.body_line && !s.elsewhere)
    {
        if let Some(rec) = take_segment(termaxa_dir, &segment, cwd)? {
            return Ok(Some(rec)); // insure the first insurable segment
        }
    }
    Ok(None)
}

/// The files `take` copies aside before a delete, worked out without
/// copying anything: `Some` for the first segment `take` insures, holding
/// what it copies there when that segment is a delete, and `None` when the
/// line has nothing to copy, where `policy::Judged::insure` goes on to the
/// line's next spelling. Empty when what is taken is not a delete's files
/// (a ref, a stash, a dump, a state file, an overwrite): no entry of a
/// pattern is among them. A stash is counted as taken without asking git
/// whether there is anything to stash, which can only leave a pattern's
/// entries out, never put them in.
///
/// The copy budget is not asked here: past it the whole take fails, and a
/// caller that needs to know asks `delete::scan_budgeted` of these paths,
/// as `backup_files` does before it copies.
pub fn deleted_copies(command: &str, cwd: &Path) -> Option<Vec<PathBuf>> {
    for segment in crate::shell::split_segments_deep(command)
        .into_iter()
        .filter(|s| !s.body_line && !s.elsewhere)
    {
        // The readings `take_segment` makes, in its order.
        let text: &str = &segment;
        let tokens = crate::pg::shell_tokens(segment.command());
        let shell = segment.run_dir(cwd);
        let operands = crate::delete::operand_base(&segment, cwd);
        let git_dir = operands.as_deref();
        if git_dir.is_some_and(|d| {
            git_force_push_target(&tokens, d).is_some()
                || git_discard_target(&tokens, d).is_some()
                || git_stash_drop_target(&tokens).is_some()
        }) || pg_backup_targets(text).is_some()
        {
            return Some(Vec::new());
        }
        if let Some(paths) = rm_targets_in(&tokens, operands.as_deref()) {
            let root = project_root_of(cwd);
            let copied: Vec<PathBuf> = paths
                .into_iter()
                .filter(|p| !skipped_as_reproducible(p, root.as_deref()))
                .collect();
            if copied.is_empty() {
                continue;
            }
            return Some(copied);
        }
        if tf_state_target(&tokens, shell.as_deref()).is_some()
            || all_overwrite_paths(&segment, shell.as_deref(), operands.as_deref(), cwd).is_some()
        {
            return Some(Vec::new());
        }
    }
    None
}

/// Insurance for a native file write (#95): the paths the harness is about
/// to overwrite, edit or delete, copied aside under `subject` as the record's
/// command. Paths that do not exist yet have nothing to insure and are
/// skipped; `Ok(None)` when nothing existed. Same store, same manifest, same
/// `rollback`, same budget as a shell delete.
pub fn take_target(
    termaxa_dir: &Path,
    subject: &str,
    paths: &[PathBuf],
) -> Result<Option<BackupRecord>> {
    let existing: Vec<PathBuf> = paths.iter().filter(|p| p.exists()).cloned().collect();
    if existing.is_empty() {
        return Ok(None);
    }
    let (ts_ms, ts) = now();
    let id = format!("b-{}", ts_ms);
    let record = backup_files(termaxa_dir, &id, &ts, subject, &existing)?;
    append_manifest(termaxa_dir, &record)?;
    Ok(Some(record))
}

fn take_segment(
    termaxa_dir: &Path,
    segment: &crate::shell::Segment,
    cwd: &Path,
) -> Result<Option<BackupRecord>> {
    let command: &str = segment;
    // The segment's own words for the operand readers, its redirects for
    // the overwrite reader — both from the one split (#61).
    let tokens = crate::pg::shell_tokens(segment.command());
    let (ts_ms, ts) = now();
    let id = format!("b-{}", ts_ms);
    // The same directories `plan_segment` reads: what the preview promised
    // is what is copied.
    let shell = segment.run_dir(cwd);
    let operands = crate::delete::operand_base(segment, cwd);
    let git_dir = operands.as_deref();

    let record = if let Some((dir, (remote, branch))) =
        git_dir.and_then(|d| git_force_push_target(&tokens, d).map(|t| (d, t)))
    {
        backup_git_ref(termaxa_dir, &id, &ts, command, dir, &remote, &branch)?
    } else if let Some((dir, scope)) =
        git_dir.and_then(|d| git_discard_target(&tokens, d).map(|s| (d, s)))
    {
        match backup_git_stash(termaxa_dir, &id, &ts, command, dir, &scope)? {
            Some(record) => record,
            None => return Ok(None),
        }
    } else if let Some((dir, dropped)) = git_dir.zip(git_stash_drop_target(&tokens)) {
        match backup_git_stash_entries(termaxa_dir, &id, &ts, command, dir, &dropped)? {
            Some(record) => record,
            None => return Ok(None),
        }
    } else if let Some((tables, data_only)) = pg_backup_targets(command) {
        backup_pg(termaxa_dir, &id, &ts, command, &tokens, &tables, data_only)?
    } else if let Some(paths) = rm_targets_in(&tokens, operands.as_deref()) {
        // A directory a build rebuilds, past the budget, is not copied and
        // not a failure: the preview said "not copied" for it, and the
        // other operands still get their copy. Before v0.21.3 the budget
        // refused the whole take, so `rm -rf node_modules src` left `src`
        // uninsured because of a directory nobody needed back.
        let root = project_root_of(cwd);
        let (skipped, copied): (Vec<PathBuf>, Vec<PathBuf>) = paths
            .into_iter()
            .partition(|p| skipped_as_reproducible(p, root.as_deref()));
        if copied.is_empty() {
            return Ok(None);
        }
        let mut record = backup_files(termaxa_dir, &id, &ts, command, &copied)?;
        if !skipped.is_empty() {
            let names: Vec<String> = skipped.iter().map(|p| p.display().to_string()).collect();
            record.note = format!(
                "{}; not copied (rebuilt by a build): {}",
                record.note,
                names.join(", ")
            );
        }
        record
    } else if let Some(state) = tf_state_target(&tokens, shell.as_deref()) {
        backup_files(termaxa_dir, &id, &ts, command, &[state])?
    } else if let Some(paths) =
        all_overwrite_paths(segment, shell.as_deref(), operands.as_deref(), cwd)
    {
        backup_files(termaxa_dir, &id, &ts, command, &paths)?
    } else {
        return Ok(None);
    };

    append_manifest(termaxa_dir, &record)?;
    Ok(Some(record))
}

// ---------------------------------------------------------------------------
// git: pin the remote ref about to be clobbered by a force push
// ---------------------------------------------------------------------------

fn git_force_push_target(tokens: &[String], dir: &Path) -> Option<(String, String)> {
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
    // A push that deletes one remote branch is insured the way a force push
    // is: the ref it removes is pinned first. Several deletions, a prune
    // or a mirror are not pinned, and their preview says so (Tim Schipper,
    // Sep 27, 2026: nothing was pinned and the preview described an
    // ordinary push).
    if let Some(fx) = crate::preview::push_ref_effects(tokens) {
        if fx.deletes.len() == 1 && fx.prune.is_empty() && !fx.mirror {
            let name = fx.deletes[0].trim_start_matches("refs/heads/").to_string();
            return Some((fx.remote, name));
        }
        return None;
    }
    let force = tokens
        .iter()
        .any(|t| t == "--force" || t == "-f" || t == "--force-with-lease");
    if !force {
        return None;
    }
    let positional: Vec<&String> = tokens[2..].iter().filter(|t| !t.starts_with('-')).collect();
    let remote = positional
        .first()
        .map(|s| s.to_string())
        .unwrap_or_else(|| "origin".into());
    let branch = positional
        .get(1)
        .map(|s| s.to_string())
        .or_else(|| current_branch(dir))
        .unwrap_or_else(|| "main".into());
    Some((remote, branch))
}

fn backup_git_ref(
    termaxa_dir: &Path,
    id: &str,
    ts: &str,
    command: &str,
    dir: &Path,
    remote: &str,
    branch: &str,
) -> Result<BackupRecord> {
    // In the repository the push runs in: the hook's own process directory
    // is the harness's, and a `cd` or `-C` may name another repository.
    // Best effort: refresh our view of the remote first.
    let _ = Command::new("git")
        .current_dir(dir)
        .args(["fetch", remote, branch])
        .output();
    let sha = git_out(dir, &["rev-parse", &format!("{}/{}", remote, branch)])
        .context("cannot resolve remote branch — is it pushed?")?;
    let backup_branch = format!("termaxa/backup/{}", id);
    let out = Command::new("git")
        .current_dir(dir)
        .args(["branch", &backup_branch, &sha])
        .output()?;
    if !out.status.success() {
        bail!(
            "git branch failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let mut data = serde_json::json!({
        "branch": backup_branch, "sha": sha, "remote": remote, "target": branch,
        "repo": dir.display().to_string()
    });
    let kept = write_bundle(
        termaxa_dir,
        id,
        dir,
        &[format!("refs/heads/{backup_branch}")],
        &mut data,
    );
    Ok(BackupRecord {
        id: id.into(),
        ts: ts.into(),
        kind: "git-ref".into(),
        command: command.into(),
        data,
        note: format!(
            "{}/{} @ {} pinned to {}{}",
            remote,
            branch,
            &sha[..8.min(sha.len())],
            backup_branch,
            kept
        ),
    })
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
        let out = Command::new("git").current_dir(repo).args(&args).output()?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            // `HEAD` reaches everything the refs do.
            if err.contains("empty bundle") {
                let _ = fs::remove_dir(&dir);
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
#[derive(Debug, PartialEq, Eq)]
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
    let out = Command::new("git")
        .current_dir(cwd)
        .args(&args)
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
    let out = Command::new("git")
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
#[derive(Debug, PartialEq, Eq)]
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

/// (tables to dump, data_only). data_only when the table itself survives
/// (TRUNCATE/DELETE) — restoring is then just refilling rows. Full dump with
/// --clean only for DROP, where the table must be recreated. CASCADE
/// truncates also empty FK dependents, so those join the dump list: the
/// insurance must cover the same blast radius the preview measures.
fn pg_backup_targets(command: &str) -> Option<(Vec<String>, bool)> {
    let tokens = crate::pg::shell_tokens(command);
    // Same test the preview and the spawn apply: the file stem must be
    // exactly `psql`. `ends_with("psql")` insured `evilpsql` and left
    // `psql.exe` — every Windows install — without insurance.
    crate::pg::psql_program(&tokens)?;
    let sql = tokens
        .iter()
        .position(|t| t == "-c" || t == "--command")
        .and_then(|i| tokens.get(i + 1))?;
    let mut tables = Vec::new();
    let mut any_drop = false;
    for stmt in crate::pg::parse_destructive(sql) {
        match stmt {
            crate::pg::Destructive::DropTable { tables: t, .. } => {
                any_drop = true;
                tables.extend(t);
            }
            crate::pg::Destructive::Truncate { tables: t, cascade } => {
                if cascade {
                    for table in &t {
                        tables.extend(crate::pg::fk_dependents(command, table));
                    }
                }
                tables.extend(t);
            }
            crate::pg::Destructive::DeleteFrom { table, .. } => tables.push(table),
        }
    }
    tables.dedup();
    if tables.is_empty() {
        None
    } else {
        Some((tables, !any_drop))
    }
}

fn backup_pg(
    termaxa_dir: &Path,
    id: &str,
    ts: &str,
    command: &str,
    tokens: &[String],
    tables: &[String],
    data_only: bool,
) -> Result<BackupRecord> {
    let dir = backups_dir(termaxa_dir)?;
    let file = dir.join(format!("{}-pg.sql", id));

    // Take ONLY the connection parameters, rebuilt (see pg::connection_args).
    // Copying the psql argv verbatim used to void insurance silently: psql's
    // `-t` is pg_dump's `--table`, and `-X`/`-A`/`-1` are not pg_dump options,
    // so pg_dump exited non-zero, `take` returned Err, and `hook` ignores Err.
    // `psql -X -d shop -c "TRUNCATE users"` got no backup while the same
    // command without `-X` did.
    let mut args: Vec<String> = crate::pg::connection_args(tokens);
    for t in tables {
        args.push("-t".into());
        args.push(t.clone());
    }
    if data_only {
        args.push("--data-only".into());
    } else {
        args.extend(["--clean", "--if-exists"].iter().map(|s| s.to_string()));
    }
    args.push("-f".into());
    args.push(file.display().to_string());

    let out = Command::new("pg_dump")
        .args(&args)
        .env("PGCONNECT_TIMEOUT", "5")
        .output()
        .context("pg_dump not found on PATH — cannot insure this operation")?;
    if !out.status.success() {
        bail!(
            "pg_dump failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let conn: Vec<String> = crate::pg::connection_args(tokens);
    Ok(BackupRecord {
        id: id.into(),
        ts: ts.into(),
        kind: "pg-dump".into(),
        command: command.into(),
        data: serde_json::json!({ "file": file.display().to_string(), "tables": tables, "conn": conn }),
        note: format!("pg_dump {} → {}", tables.join(", "), file.display()),
    })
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
        .filter(|p| p.is_file())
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
        .chain(replaced_paths(segment, operands, cwd));
    for p in more {
        if !paths.contains(&p) {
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
/// files there it replaces or removes, if the delete preview's warning signs
/// are on them (`resolve::Replacement::signs`). Past the budget none of a
/// directory's are copied, and the preview says it is not recoverable.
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
        .filter(|r| !r.into_directory || (!r.capped && !r.signs(root.as_deref()).is_empty()))
        .flat_map(|r| r.files.into_iter().chain(r.removed))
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

fn rm_targets_in(tokens: &[String], cwd: Option<&Path>) -> Option<Vec<PathBuf>> {
    // Same head resolution the classifier and the preview use. When these
    // disagreed, a command could be CLASSIFIED destructive and take no
    // insurance - gated without a net, which is worse than missing both.
    let (head, at) = crate::delete::delete_head(tokens)?;
    let paths: Vec<PathBuf> = tokens[at + 1..]
        .iter()
        .filter(|t| !crate::delete::is_flag(&head, t))
        .filter_map(|t| {
            let p = resolve_in(t, cwd)?;
            // #7: what is copied is what the preview counts. `rm -r link/`
            // removes what the link points to, and so may a command whose
            // handling of links is unmeasured: that is copied. `rm -r link`
            // removes only the link, copied as one by `copy_recursive`.
            Some(match crate::delete::link_reach(&head, t, &p) {
                crate::delete::LinkReach::Through(behind)
                | crate::delete::LinkReach::Unmeasured { behind, .. } => behind,
                _ => p,
            })
        })
        .filter(|p| p.exists())
        .collect();
    if paths.is_empty() {
        None
    } else {
        Some(paths)
    }
}

fn backup_files(
    termaxa_dir: &Path,
    id: &str,
    ts: &str,
    command: &str,
    paths: &[PathBuf],
) -> Result<BackupRecord> {
    // The same budget the preview counts under, checked before a single
    // byte is copied: above it the preview has already said "NOT
    // recoverable", and a copy that then runs for minutes inside the hook -
    // and lands on disk, uncapped - was the Jul 9 receipt (#72). Refusing
    // here is a backup failure like any other, so `backup_failure` decides.
    for p in paths {
        if crate::delete::scan_budgeted(p).capped {
            bail!("{} — {}", p.display(), crate::delete::too_large_to_copy());
        }
    }
    let dir = backups_dir(termaxa_dir)?.join(id);
    fs::create_dir_all(&dir)?;
    let mut saved = Vec::new();
    let mut longest = 0usize;
    // The names taken at the top of the copy, in lower case: a
    // case-insensitive filesystem holds one `Config.json` and `config.json`.
    let mut taken: std::collections::HashSet<String> = std::collections::HashSet::new();
    for p in paths {
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "item".into());
        // Each path is copied to a place of its own. Two with one name
        // (`rm a/config.json b/config.json`) were both copied to
        // `<id>/config.json`, the second over the first, and `rollback`
        // put the second's content back in both places: 0.24.0 reported
        // "2 path(s) copied" and restored `b`'s file over `a` (measured Nov
        // 24, 2026). A name already taken goes into a numbered directory.
        let dest = if taken.insert(name.to_lowercase()) {
            dir.join(&name)
        } else {
            let mut n = 2usize;
            while !taken.insert(n.to_string()) {
                n += 1;
            }
            dir.join(n.to_string()).join(&name)
        };
        copy_recursive(p, &dest, &mut longest, true)?;
        // The original modes, recorded beside the copy: the copy itself is
        // made private, so a restore has nothing else to read them from.
        // Max Petrusenko's field report (Oct 9, 2026): a 755 script came
        // back from rollback without its executable bit.
        let mut modes = serde_json::Map::new();
        record_modes(p, Path::new(""), &mut modes);
        saved.push(serde_json::json!({
            "original": p.canonicalize().unwrap_or_else(|_| p.clone()).display().to_string(),
            "saved_as": dest.display().to_string(),
            "modes": modes,
        }));
    }
    Ok(BackupRecord {
        id: id.into(),
        ts: ts.into(),
        kind: "files".into(),
        command: command.into(),
        // `longest_path` is the length of the longest path the copy wrote,
        // so `backups` can say when a backup exceeds Windows' 260-character
        // limit and only `rollback` can read it (Rust writes and reads
        // extended-length paths; Explorer and PowerShell do not walk them).
        data: serde_json::json!({ "items": saved, "longest_path": longest }),
        note: format!("{} path(s) copied to {}", paths.len(), dir.display()),
    })
}

/// The permission bits of `src` and everything under it, keyed by the path
/// relative to `src` (`""` for `src` itself), as octal strings. Links are
/// skipped: their bits are the target's. Unix only; on Windows the map
/// stays empty and a restore keeps what the copy produced.
fn record_modes(src: &Path, rel: &Path, out: &mut serde_json::Map<String, serde_json::Value>) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let Ok(meta) = fs::symlink_metadata(src) else {
            return;
        };
        if meta.file_type().is_symlink() {
            return;
        }
        out.insert(
            rel.to_string_lossy().to_string(),
            serde_json::Value::String(format!("{:o}", meta.permissions().mode() & 0o7777)),
        );
        if meta.is_dir() {
            if let Ok(entries) = fs::read_dir(src) {
                for entry in entries.flatten() {
                    record_modes(&entry.path(), &rel.join(entry.file_name()), out);
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (src, rel, out);
    }
}

/// Put the recorded permission bits back on a restored tree. A path the
/// record does not name keeps what the copy gave it; a backup written
/// before the modes were recorded restores as it did before.
fn restore_modes(root: &Path, modes: &serde_json::Map<String, serde_json::Value>) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for (rel, mode) in modes {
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

/// `private` is true for the copy aside, which belongs to the record, and
/// false for a restore, which belongs to the project again and gets its
/// recorded modes back afterwards (`restore_modes`).
fn copy_recursive(src: &Path, dst: &Path, longest: &mut usize, private: bool) -> Result<()> {
    *longest = (*longest).max(dst.as_os_str().len());
    // A link is copied as a link, never followed. The preview counts a
    // link as one entry and does not walk into it; the copy used to branch
    // on `is_dir()`, which follows links, so a directory holding a link into
    // a large live tree passed the size cap as a handful of files and then
    // copied the whole live tree behind the link - the Sep 20, 2026
    // junction incident's mechanism, inside the insurance (found Sep 21).
    // On restore the same rule recreates the link rather than a directory.
    let meta =
        fs::symlink_metadata(src).with_context(|| format!("cannot stat {}", src.display()))?;
    if meta.file_type().is_symlink() {
        #[cfg(unix)]
        {
            let target = fs::read_link(src)?;
            std::os::unix::fs::symlink(&target, dst)
                .with_context(|| format!("cannot recreate link {}", dst.display()))?;
        }
        // On Windows a junction or symlink needs a privilege the hook may
        // not have; it is left out of the copy rather than followed, which
        // is the safe side: nothing behind it is touched or duplicated.
        return Ok(());
    }
    if meta.is_dir() {
        fs::create_dir_all(dst)?;
        if private {
            make_private(dst, true)?;
        }
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            copy_recursive(
                &entry.path(),
                &dst.join(entry.file_name()),
                longest,
                private,
            )?;
        }
    } else {
        // Only a regular file is copied. `fs::copy` on a FIFO opens it for
        // reading and blocks until a writer appears - inside a hook, that is
        // a harness waiting forever on a backup of a build directory that
        // happened to hold a named pipe. A socket or a device fails the same
        // check `fs::copy` would apply, one open() earlier. The failure is
        // reported like any other: the command proceeds or is refused by
        // `backup_failure`.
        let kind = fs::metadata(src)
            .with_context(|| format!("cannot stat {}", src.display()))?
            .file_type();
        if !kind.is_file() {
            bail!(
                "{} is not a regular file (a pipe, socket or device cannot be copied)",
                src.display()
            );
        }
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
            if private {
                make_private(parent, true)?;
            }
        }
        fs::copy(src, dst)?;
        // `fs::copy` PRESERVES the source's permission bits, so a
        // world-readable file stays world-readable once copied aside. That is
        // the wrong default for a backup: the copy lives in the state
        // directory and is the record's private property, whatever the
        // original was. Set after the copy because `fs::copy` writes the mode
        // itself. A restore copies the other way and is not made private:
        // the file is the project's again.
        if private {
            make_private(dst, false)?;
        }
    }
    Ok(())
}

/// `0600` for a file, `0700` for a directory. No-op on Windows, which has a
/// different permission model that this cannot express - see SECURITY.md for
/// what that means for the Windows boundary story.
fn make_private(path: &Path, is_dir: bool) -> Result<()> {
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
    writeln!(f, "{}", serde_json::to_string(record)?)?;
    Ok(())
}

pub fn list(termaxa_dir: &Path) -> Result<Vec<BackupRecord>> {
    let path = backups_dir(termaxa_dir)?.join("manifest.jsonl");
    if !path.exists() {
        return Ok(Vec::new());
    }
    Ok(fs::read_to_string(path)?
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect())
}

/// The ids of backups a prune record says were removed. The manifest stays
/// append-only: a prune is one more record, of kind `prune`, and this is
/// how the listing and `restore` know what is gone.
pub fn pruned_ids(records: &[BackupRecord]) -> std::collections::HashSet<String> {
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
        let dir = backups_dir(termaxa_dir)?.join(&r.id);
        if dir.exists() {
            fs::remove_dir_all(&dir).with_context(|| format!("cannot remove {}", dir.display()))?;
        }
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

    match record.kind.as_str() {
        "git-ref" => {
            let sha = record.data["sha"].as_str().context("bad record")?;
            let remote = record.data["remote"].as_str().context("bad record")?;
            let target = record.data["target"].as_str().context("bad record")?;
            let refspec = format!("{}:refs/heads/{}", sha, target);
            // From the repository the pin was taken in. Records written
            // before the repository was recorded push from here, as they
            // always did.
            let mut push = Command::new("git");
            if let Some(repo) = record.data["repo"].as_str() {
                push.current_dir(repo);
                if let Some(branch) = record.data["branch"].as_str() {
                    ensure_pinned(repo, sha, &record.data, &[&format!("refs/heads/{branch}")])?;
                }
            }
            let out = push.args(["push", "--force", remote, &refspec]).output()?;
            if !out.status.success() {
                bail!(
                    "restore push failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            Ok(format!(
                "{}/{} restored to {}",
                remote,
                target,
                &sha[..8.min(sha.len())]
            ))
        }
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
            // the text still comes back without it.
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
        "pg-dump" => {
            let file = record.data["file"].as_str().context("bad record")?;
            // Derive the connection from the ORIGINAL command every time,
            // through the same allowlist used to take the backup. Two reasons:
            // the stored `conn` of a pre-0.14.1 record is the user's raw argv,
            // which would carry `-f`/`-o` into this psql call; and indexing
            // conn[0]/conn[1..] panicked on an empty array.
            let tokens = crate::pg::shell_tokens(&record.command);
            let prog = crate::pg::psql_program(&tokens).unwrap_or_else(|| "psql".to_string());
            let mut args: Vec<String> = crate::pg::connection_args(&tokens);
            args.extend(
                ["-w", "-X", "-v", "ON_ERROR_STOP=1", "-f"]
                    .iter()
                    .map(|s| s.to_string()),
            );
            args.push(file.to_string());
            let out = Command::new(&prog).args(&args).output()?;
            if !out.status.success() {
                bail!(
                    "psql restore failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            Ok(format!("restored from {}", file))
        }
        "files" => {
            let items = record.data["items"].as_array().context("bad record")?;
            let mut n = 0;
            for item in items {
                let original = PathBuf::from(item["original"].as_str().context("bad record")?);
                let saved = PathBuf::from(item["saved_as"].as_str().context("bad record")?);
                let mut longest = 0usize;
                copy_recursive(&saved, &original, &mut longest, false)?;
                if let Some(modes) = item["modes"].as_object() {
                    restore_modes(&original, modes);
                }
                n += 1;
            }
            Ok(format!("{} path(s) restored to original locations", n))
        }
        other => bail!("unknown backup kind `{}`", other),
    }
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
    rm_targets_in(tokens, Some(cwd))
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

    /// `deleted_copies` is `take` worked out without copying: a line has
    /// something to copy in one exactly when it has in the other, and the
    /// files of a delete are the files `take` copies. A preview that says a
    /// pattern's entries are copied first stands on this.
    #[test]
    fn what_a_delete_would_copy_is_what_take_copies() {
        let tmp = TempTree::new("bk-deleted-copies");
        tmp.file(".termaxa/policy.yaml", "default: ask\nrules: []\n");
        tmp.file("a.txt", "a");
        tmp.file("b.txt", "b");
        tmp.file("dir/c.txt", "c");
        tmp.file("notes.md", "n");
        let cwd = tmp.path();
        let state = cwd.join(".termaxa");
        for line in [
            "rm a.txt",
            "rm a.txt b.txt",
            "rm -r dir",
            "rm missing.txt",
            "rm missing.txt && rm b.txt",
            "rm a*.txt",
            "cd dir && rm c.txt",
            "echo x > notes.md && rm a.txt",
            "ls",
        ] {
            let would = deleted_copies(line, cwd);
            let took = take(&state, line, cwd).expect("the take runs");
            assert_eq!(would.is_some(), took.is_some(), "{line}");
            let (Some(would), Some(took)) = (would, took) else {
                continue;
            };
            if took.kind != "files" || took.command.starts_with("echo") {
                assert!(would.is_empty(), "{line}: {would:?}");
                continue;
            }
            let mut would: Vec<String> = would
                .iter()
                .map(|p| p.canonicalize().unwrap().display().to_string())
                .collect();
            let mut copied: Vec<String> = took.data["items"]
                .as_array()
                .expect("a files record lists its items")
                .iter()
                .map(|i| i["original"].as_str().unwrap_or_default().to_string())
                .collect();
            would.sort();
            copied.sort();
            assert_eq!(would, copied, "{line}");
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

    /// A push that deletes one remote branch pins it, the way a force
    /// push does; several deletions, a prune or a mirror do not claim to.
    #[test]
    fn a_single_remote_branch_delete_is_pinned_and_a_set_is_not() {
        for c in [
            "git push --delete origin old",
            "git push origin :old",
            "git push -d origin refs/heads/old",
        ] {
            assert_eq!(
                git_force_push_target(&tokens_of(c), &test_cwd()),
                Some(("origin".to_string(), "old".to_string())),
                "{c}"
            );
        }
        for c in [
            "git push --delete origin a b",
            "git push --mirror origin",
            "git push --prune origin main",
        ] {
            assert_eq!(
                git_force_push_target(&tokens_of(c), &test_cwd()),
                None,
                "{c}"
            );
        }
    }

    #[test]
    fn a_forced_push_names_the_ref_it_would_overwrite() {
        assert_eq!(
            git_force_push_target(&tokens_of("git push --force origin main"), &test_cwd()),
            Some(("origin".to_string(), "main".to_string()))
        );
        // Flags are not positional arguments: reading them as one would pin
        // `--force-with-lease` instead of the branch about to be lost.
        assert_eq!(
            git_force_push_target(
                &tokens_of("git push origin main --force-with-lease"),
                &test_cwd()
            ),
            Some(("origin".to_string(), "main".to_string()))
        );
    }

    #[test]
    fn every_spelling_of_force_counts_and_an_ordinary_push_does_not() {
        for flag in ["--force", "-f", "--force-with-lease"] {
            assert!(
                git_force_push_target(
                    &tokens_of(&format!("git push {flag} origin main")),
                    &test_cwd()
                )
                .is_some(),
                "{flag} is a force push"
            );
        }
        // An ordinary push only adds commits; there is nothing to insure.
        assert_eq!(
            git_force_push_target(&tokens_of("git push origin main"), &test_cwd()),
            None
        );
    }

    #[test]
    fn only_git_push_itself_is_a_forced_push() {
        assert_eq!(
            git_force_push_target(&tokens_of("git commit --force"), &test_cwd()),
            None
        );
        assert_eq!(
            git_force_push_target(&tokens_of("hub push --force origin main"), &test_cwd()),
            None
        );
    }

    #[test]
    fn a_truncate_is_insured_with_data_only_and_a_drop_with_the_schema() {
        let (tables, data_only) = pg_backup_targets(r#"psql -d shop -c "TRUNCATE users""#)
            .expect("a truncate is insurable");
        assert_eq!(tables, ["users"]);
        assert!(data_only, "the table survives a truncate; only its rows go");

        let (tables, data_only) = pg_backup_targets(r#"psql -d shop -c "DROP TABLE users""#)
            .expect("a drop is insurable");
        assert_eq!(tables, ["users"]);
        assert!(
            !data_only,
            "a drop takes the table itself, so the schema has to be in the dump"
        );
    }

    #[test]
    fn insurance_needs_a_psql_command_carrying_a_destructive_statement() {
        assert!(
            pg_backup_targets(r#"mysql -e "DROP TABLE users""#).is_none(),
            "another client is not psql"
        );
        assert!(
            pg_backup_targets(r#"evilpsql -d shop -c "TRUNCATE users""#).is_none(),
            "a look-alike is not psql either — `ends_with` said it was"
        );
        assert!(
            pg_backup_targets(r#"psql.exe -d shop -c "TRUNCATE users""#).is_some(),
            "the Windows binary is psql, and was uninsured until the stem test"
        );
        assert!(
            pg_backup_targets("psql -d shop").is_none(),
            "no statement, nothing to insure against"
        );
        assert!(
            pg_backup_targets(r#"psql -d shop -c "SELECT 1""#).is_none(),
            "a read destroys nothing"
        );
        assert!(
            pg_backup_targets(r#"psql -d shop --command "TRUNCATE users""#).is_some(),
            "the long spelling is the same flag"
        );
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
        assert!(planned.contains("pg_dump"), "{planned}");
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

    /// A named pipe inside the target used to hang the copy - `fs::copy`
    /// opens a FIFO for reading and waits for a writer that never comes,
    /// inside a hook the harness is waiting on. Now it is an error, quickly.
    #[cfg(unix)]
    #[test]
    fn a_pipe_inside_the_target_fails_the_copy_instead_of_hanging_it() {
        let tmp = TempTree::new("bk-fifo");
        let tree = tmp.dir("tree");
        std::fs::write(tree.join("keep.txt"), "x").unwrap();
        let status = std::process::Command::new("mkfifo")
            .arg(tree.join("pipe"))
            .status()
            .expect("mkfifo must be runnable");
        assert!(status.success());
        let dst = tmp.path().join("copy");
        let (send, recv) = std::sync::mpsc::channel();
        let src = tree.clone();
        std::thread::spawn(move || {
            let mut longest = 0usize;
            let _ = send
                .send(copy_recursive(&src, &dst, &mut longest, true).map_err(|e| e.to_string()));
        });
        let result = recv
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the copy must finish, not block on the pipe");
        let err = result.expect_err("a pipe is not copyable");
        assert!(err.contains("not a regular file"), "{err}");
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
            git_force_push_target(&tokens_of("git push --force"), &test_cwd()),
            Some(("origin".to_string(), "release/7".to_string()))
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
        .expect("the remote ref must be pinnable");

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

    /// Put `name` on PATH as a script exiting with `code`, for the life of the
    /// returned guard. PATH is process-global, so every caller holds `TestEnv`.
    #[cfg(unix)]
    fn stub_on_path(env: &TestEnv, name: &str, code: i32) -> PathGuard {
        use std::os::unix::fs::PermissionsExt as _;
        let bin_dir = env.root().join("stub-bin");
        std::fs::create_dir_all(&bin_dir).expect("stub dir must be creatable");
        let path = bin_dir.join(name);
        // Write the -f target if asked for one, so a "successful" dump leaves
        // the file its record will name.
        std::fs::write(
            &path,
            "#!/bin/sh\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = \"-f\" ]; then : > \"$2\"; fi\n  \
             shift\ndone\necho 'stub' >&2\n"
                .to_string()
                + &format!("exit {code}\n"),
        )
        .expect("stub must be writable");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .expect("stub must be executable");
        // Written is not yet executable under parallel load — see #51 and the
        // helper's own note. Same shape as the preview stub, same wait.
        crate::testutil::wait_until_executable(&path);

        let previous = std::env::var_os("PATH");
        let combined = match &previous {
            Some(p) => format!("{}:{}", bin_dir.display(), p.to_string_lossy()),
            None => bin_dir.display().to_string(),
        };
        std::env::set_var("PATH", combined);
        PathGuard { previous }
    }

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
        // The one lie insurance must never tell. `hook` ignores an Err from
        // `take` and proceeds, so the error is what keeps a phantom record
        // out of the manifest.
        let env = TestEnv::new("bk-pg-fail");
        let _guard = stub_on_path(&env, "pg_dump", 1);
        let state = env.root().join("state");

        let err = take(&state, r#"psql -d shop -c "TRUNCATE users""#, &test_cwd())
            .expect_err("a dump that did not run is not a backup");
        assert!(err.to_string().contains("pg_dump failed"), "{err}");
        assert!(
            !state.join("backups").join("manifest.jsonl").exists(),
            "nothing may be recorded for a dump that failed"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_successful_dump_is_recorded_with_the_file_it_wrote() {
        let env = TestEnv::new("bk-pg-ok");
        let _guard = stub_on_path(&env, "pg_dump", 0);
        let state = env.root().join("state");

        let record = take(&state, r#"psql -d shop -c "TRUNCATE users""#, &test_cwd())
            .expect("the dump must succeed")
            .expect("a truncate is insurable");

        assert_eq!(record.kind, "pg-dump");
        let file = record.data["file"]
            .as_str()
            .expect("the record names a file");
        assert!(
            Path::new(file).is_file(),
            "the record must name a dump that exists: {file}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_restore_that_failed_is_reported_rather_than_claimed() {
        let env = TestEnv::new("bk-restore-fail");
        let state = env.root().join("state");
        {
            // Take a real record first, with a dump that works.
            let _guard = stub_on_path(&env, "pg_dump", 0);
            take(&state, r#"psql -d shop -c "TRUNCATE users""#, &test_cwd())
                .expect("the dump must succeed")
                .expect("a truncate is insurable");
        }

        // Then fail the restore: reporting success here would leave someone
        // believing their data came back.
        let _guard = stub_on_path(&env, "psql", 1);
        let id = list(&state).expect("the manifest must read")[0].id.clone();
        let err = restore(&state, &id).expect_err("a failed restore is not a restore");
        assert!(err.to_string().contains("psql restore failed"), "{err}");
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
        .expect("the remote ref must be pinnable");
        append_manifest(&state, &record).expect("the record must be writable");

        // Take the remote away, so the restore push cannot succeed.
        std::fs::remove_dir_all(env.root().join("remote.git")).expect("remote must be removable");

        let err = restore(&state, "b-1").expect_err("a push that failed is not a restore");
        assert!(err.to_string().contains("restore push failed"), "{err}");
    }

    #[test]
    fn a_branch_that_cannot_be_created_is_reported_not_recorded() {
        // Recording a snapshot that was never taken tells the user they are
        // insured when they are not — the one lie insurance must not tell.
        let mut env = TestEnv::new("bk-gitref-fail");
        let work = repo_with_remote(&env, "main");
        env.chdir(&work);
        git_run(&work, &["branch", "termaxa/backup/b-collide", "HEAD"]);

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
        assert!(err.to_string().contains("git branch failed"), "{err}");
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
        assert!(!state.join("backups").join("b-9").exists());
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
        .expect("the remote ref must be pinnable");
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
