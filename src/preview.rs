use std::process::Command;

/// An execution preview: what will actually happen if this command runs.
///
/// This module is the seed of the plugin system. `generate` inspects the
/// command and returns a preview if some plugin knows how to produce one.
/// Previews are strictly best-effort: any failure (not a repo, no remote,
/// tool missing) yields `None` and enforcement proceeds exactly as before.
/// A preview must never block or break a decision.
#[derive(Debug)]
pub struct Preview {
    pub title: String,
    /// Full preview lines, shown in `run` and `check`.
    pub lines: Vec<String>,
    /// One-line summary, embedded in the hook reason for Claude Code prompts.
    pub summary: String,
    /// True when this command destroys something the backup engine cannot
    /// copy aside first - either no backup covers the command, or the target
    /// exceeds the copy budget.
    ///
    /// Roadmap 2.5. The preview has computed this since v0.13 and printed it
    /// ("NOT recoverable"), but nothing could ACT on it: the strongest
    /// unused signal in the product. Carried as a fact here so the decision
    /// layer can amplify with it, without the preview deciding anything.
    pub uninsurable: bool,
    /// Nothing the command names is there, so nothing is lost by it: the
    /// preview of another shell's reading, whose names are, says more
    /// (`policy::Judged::preview`).
    pub nothing_there: bool,
    /// What it calls unrecoverable is only what the gate could not place: a
    /// variable in the name, a directory it could not follow. In the reading
    /// of a shell that may not be the one that runs the line, that is no
    /// loss anybody knows of: `\$old.txt` is a variable to PowerShell and a
    /// file to bash.
    pub unplaced: bool,
}

/// Generate a preview, optionally with knowledge of the project root.
///
/// The root lets the delete preview answer "is this target outside the
/// project?" — its single most useful signal, and one the process cwd cannot
/// supply: in hook mode the agent may spawn us from anywhere (see the Cursor
/// cwd bug). Callers that know the root pass it; callers that don't pass None
/// and the signal is omitted rather than guessed.
/// Build the consequence preview for a command.
///
/// `live` controls whether the preview may execute anything. When false, only
/// static analysis runs: parsing the command, resolving paths, scanning the
/// filesystem. No subprocess is spawned.
///
/// SECURITY (v0.14.2). `hook::run` generates the preview before returning a
/// decision, so a DENIED command still reached this function. v0.14.1 fixed
/// what the Postgres preview did with the arguments it was handed; it left
/// standing the structure that let a denied command reach a subprocess at all.
/// Confirmed with a stub `terraform` on PATH: a denied `terraform destroy`
/// caused `terraform plan -destroy` to run in the agent's working directory,
/// which initializes providers and evaluates `external` data sources.
///
/// The fix is not to skip the preview on deny — the denial message is more
/// useful with it ("DROP TABLE is blocked | DROP users"), and the delete
/// preview never spawns anything. It is to make "may this execute?" an
/// argument, so the caller that already knows the verdict decides.
/// Reported by Tim Schipper.
pub fn generate(
    command: &str,
    root: Option<&std::path::Path>,
    cwd: &std::path::Path,
    live: bool,
) -> Option<Preview> {
    // Deletes are checked across the whole command first: a compound like
    // `mkdir x && rm -rf /` must not have its delete masked by an earlier
    // segment producing a preview.
    if let Some(p) = crate::delete::preview_for(command, root, cwd) {
        return Some(p);
    }
    // Preview the first segment that has one. A POSIX shell's -c string
    // counts as segments of its own (#62). Each is previewed where it runs:
    // after every `cd` before it, and past git's `-C`. `cd ../wt && git
    // reset --hard` discards `../wt`'s changes, and read in the line's first
    // directory its preview described another tree. A segment after a `cd`
    // the gate cannot follow has no live preview: it would describe a
    // directory nobody knows it runs in (#84).
    //
    // psql is read apart: a `$( … )` that looks its connection up in a file
    // is one word of it (`vars::lift`), and its SQL may stand elsewhere on
    // the line.
    let (own, calls) = crate::pg::calls(command, cwd);
    let segments = match own.is_empty() {
        true => crate::shell::split_segments_from(command, Some(cwd)),
        false => own,
    };
    if let Some(p) = segments
        .iter()
        .enumerate()
        .filter(|(_, s)| !s.body_line && !s.elsewhere)
        .find_map(|(k, s)| {
            if let Some((_, call)) = calls.iter().find(|(at, _)| *at == k) {
                return crate::pg::preview_of(call, &segments, k, cwd, live);
            }
            let dir = crate::delete::operand_base(s, cwd)?;
            generate_one(s.command(), &dir, live)
        })
    {
        return Some(p);
    }
    // No per-command preview, but a segment may still overwrite something.
    overwrite_preview(command, root, cwd)
}

/// What a command is about to write over.
///
/// Roadmap 2.2. Deletes have had a blast-radius preview since v0.13; writes
/// had nothing. `cat /dev/null > config.json` destroys a file just as
/// thoroughly as `rm config.json`, and the human approving it saw a bare
/// verdict with no title, no lines, and no word about insurance.
///
/// Reports only what an existing file loses. A write that CREATES a file
/// destroys nothing, and a preview that announced it would be noise on
/// ordinary work - the same judgement `backup` makes when it declines to
/// insure a path that is not there yet (#48).
///
/// Uses the roles from 2.1, so a command's SOURCES are not reported as at
/// risk: `cp .env backup.txt` reads `.env` and writes `backup.txt`, and only
/// the second is losing anything.
///
/// And what a copy or a move lands on (#12): a file it replaces always, with
/// the delete preview's warning signs when they are on it; the files of a
/// directory it lands in only when they are. `cp -r src/* dist/` says
/// nothing, and `cp -r backend/* /opt/proxypilot/backend/` names the
/// directory outside the project and what it replaces there.
fn overwrite_preview(
    command: &str,
    root: Option<&std::path::Path>,
    cwd: &std::path::Path,
) -> Option<Preview> {
    let ctx = match root {
        Some(r) => crate::resolve::EvalContext::new_for_preview(cwd, r),
        None => crate::resolve::EvalContext::at(cwd),
    };

    let mut lines = Vec::new();
    let mut summary_parts = Vec::new();
    let mut worst_first: Vec<String> = Vec::new();
    let mut uninsurable = false;
    let mut unplaced = false;
    // What `backup::take` copies is read for the line, once, when there is
    // something to say it of, and asked of each file: that the line copies
    // something else is no word on this one.
    let losses = std::cell::OnceCell::new();
    let insurance = |files: &[std::path::PathBuf]| -> (String, bool) {
        let losses: &Vec<crate::backup::Loss> =
            losses.get_or_init(|| crate::backup::losses(command, cwd));
        match crate::backup::describe(losses).filter(|_| crate::backup::holds(losses, files)) {
            Some(plan) => (
                format!("  insurance   : {} (automatic on run/hook)", plan),
                true,
            ),
            None => (
                "  ✗ insurance : no backup covers this command — NOT recoverable".into(),
                false,
            ),
        }
    };
    let replaced: Vec<(
        crate::resolve::Replacement,
        Vec<crate::resolve::ReplaceSign>,
    )> = crate::resolve::replacements(command, &ctx)
        .into_iter()
        .map(|r| {
            let signs = r.signs(root);
            (r, signs)
        })
        .collect();
    let mut reported: Vec<std::path::PathBuf> = Vec::new();

    // A mirror removes what is there and the source does not have, and
    // where that is, the gate cannot tell: nothing can be copied first.
    for t in crate::resolve::mirrored_onto_unknown(command, &ctx) {
        lines.push(format!("  destination : {}", t.as_written));
        lines.push(
            if t.shapes
                .contains(&crate::resolve::SensitiveShape::UnexpandedVar)
            {
                "  ⚠ UNRESOLVED: contains a shell variable — if empty at execution, the mirror \
                 removes what is somewhere else than written"
                    .into()
            } else {
                "  ⚠ UNRESOLVED: relative to a directory a `cd` earlier on the line moved to, \
                 which the gate cannot read"
                    .into()
            },
        );
        lines.push(
            "  ✗ insurance : cannot copy what a mirror removes from a place that is not known \
             — NOT recoverable"
                .into(),
        );
        worst_first.push("UNRESOLVED destination".into());
        summary_parts.push(format!("a mirror onto {}", t.as_written));
        unplaced = true;
    }

    for t in crate::resolve::overwritten(command, &ctx) {
        // An append adds to the file and what it held stays: nothing is
        // lost, so there is nothing to report and nothing to insure
        // (`ResolvedTarget::appends`).
        if t.appends {
            continue;
        }
        let Some(path) = &t.resolved else {
            // An unresolved destination is already reported by the shape
            // machinery in policy; repeating it here would say the same thing
            // twice in one prompt.
            continue;
        };
        let Ok(meta) = std::fs::metadata(path) else {
            continue; // creating, not overwriting
        };
        if meta.is_dir() {
            continue; // a directory destination is where files land, not what is lost
        }

        let bytes = meta.len();
        lines.push(format!("  target      : {}", path.display()));
        lines.push(format!(
            "  loses       : {} of existing content",
            fmt_bytes(bytes)
        ));
        for s in &t.shapes {
            lines.push(format!("  ⚠ {}", s.label()));
        }
        if let Some((_, signs)) = replaced
            .iter()
            .find(|(r, _)| !r.into_directory && r.destination == *path)
        {
            sign_lines(signs, root, false, &mut lines, &mut worst_first);
        }
        let (line, insured) = insurance(std::slice::from_ref(path));
        lines.push(line);
        if !insured {
            worst_first.push("NOT recoverable".into());
            uninsurable = true;
        }
        summary_parts.push(format!(
            "{} loses {}",
            path.file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| path.display().to_string()),
            fmt_bytes(bytes)
        ));
        reported.push(path.clone());
    }

    for (r, signs) in &replaced {
        if r.into_directory && signs.is_empty() {
            continue; // an ordinary copy into a directory says nothing
        }
        if !r.into_directory && reported.contains(&r.destination) {
            continue; // said above, as a destination the command names
        }
        if !r.into_directory {
            // A file the command names in a grammar the targets above do
            // not read (`Copy-Item`, `Move-Item`, `git mv`).
            let bytes = r
                .files
                .first()
                .and_then(|f| std::fs::metadata(f).ok())
                .map(|m| m.len())
                .unwrap_or(0);
            lines.push(format!("  target      : {}", r.destination.display()));
            lines.push(format!(
                "  loses       : {} of existing content",
                fmt_bytes(bytes)
            ));
            sign_lines(signs, root, false, &mut lines, &mut worst_first);
            let (line, insured) = insurance(&r.files);
            lines.push(line);
            if !insured {
                worst_first.push("NOT recoverable".into());
                uninsurable = true;
            }
            summary_parts.push(format!(
                "{} loses {}",
                r.destination
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| r.destination.display().to_string()),
                fmt_bytes(bytes)
            ));
            continue;
        }
        lines.push(format!("  destination : {}", r.destination.display()));
        sign_lines(
            signs,
            root,
            !r.removed.is_empty(),
            &mut lines,
            &mut worst_first,
        );
        // A few of the files, by their path below the destination.
        let listed = |files: &[std::path::PathBuf]| -> String {
            let named: Vec<String> = files
                .iter()
                .take(3)
                .map(|f| match f.strip_prefix(&r.destination) {
                    Ok(rel) => rel.display().to_string(),
                    Err(_) => f.display().to_string(),
                })
                .collect();
            match (named.is_empty(), files.len() - named.len()) {
                (true, _) => String::new(),
                (false, 0) => format!(": {}", named.join(", ")),
                (false, n) => format!(
                    ": {}, and {} more",
                    named.join(", "),
                    crate::delete::count_words(n)
                ),
            }
        };
        let count = crate::delete::count_words(r.files.len());
        let removed = crate::delete::count_words(r.removed.len());
        let at_most = if r.approximate { "up to " } else { "" };
        let stopped = if r.capped {
            format!(
                ", the reading stopped at its budget ({})",
                crate::delete::walk_budget_words()
            )
        } else {
            String::new()
        };
        match &r.unknown {
            Some(why) => lines.push(format!(
                "  ⚠ not read  : {}; any of the {}{} file(s) there may be written over{}{}",
                why,
                if r.capped { "at least " } else { "" },
                count,
                stopped,
                listed(&r.files)
            )),
            None => {
                if !r.files.is_empty() || (r.capped && r.removed.is_empty()) {
                    lines.push(format!(
                        "  replaces    : {}{}{} existing file(s){}{}",
                        at_most,
                        if r.capped { "at least " } else { "" },
                        count,
                        stopped,
                        listed(&r.files)
                    ));
                }
                if !r.removed.is_empty() {
                    lines.push(format!(
                        "  removes     : {}{} file(s) the source does not have{}",
                        at_most,
                        removed,
                        listed(&r.removed)
                    ));
                }
            }
        }
        if r.capped {
            lines.push(
                "  ✗ insurance : what it writes over is past the copy budget — NOT recoverable"
                    .into(),
            );
            uninsurable = true;
        } else {
            let lost: Vec<std::path::PathBuf> = r.files.iter().chain(&r.removed).cloned().collect();
            let (line, insured) = insurance(&lost);
            lines.push(line);
            if !insured {
                worst_first.push("NOT recoverable".into());
                uninsurable = true;
            }
        }
        let plus = if r.capped { "+" } else { "" };
        summary_parts.push(match (&r.unknown, r.removed.is_empty()) {
            (Some(_), _) => format!(
                "{} — may write over any of {}{} existing file(s)",
                r.destination.display(),
                count,
                plus
            ),
            (None, true) => format!(
                "{} — replaces {}{} existing file(s)",
                r.destination.display(),
                count,
                plus
            ),
            (None, false) => format!(
                "{} — replaces {}{} existing file(s), removes {}",
                r.destination.display(),
                count,
                plus,
                removed
            ),
        });
    }

    if lines.is_empty() {
        return None;
    }
    let mut said = std::collections::HashSet::new();
    worst_first.retain(|w| said.insert(w.clone()));
    let summary = if worst_first.is_empty() {
        summary_parts.join("; ")
    } else {
        format!("{} — {}", worst_first.join(", "), summary_parts.join("; "))
    };
    Some(Preview {
        title: "overwrite impact".into(),
        lines,
        summary,
        uninsurable: uninsurable || unplaced,
        nothing_there: false,
        unplaced: unplaced && !uninsurable,
    })
}

/// The lines a replacement's warning signs add to the preview (#12), in the
/// delete preview's words, and the label each puts at the front of the
/// summary, where an agent's confirmation prompt shows it.
fn sign_lines(
    signs: &[crate::resolve::ReplaceSign],
    root: Option<&std::path::Path>,
    removes: bool,
    lines: &mut Vec<String>,
    worst_first: &mut Vec<String>,
) {
    let verb = if removes {
        "writes over or removes"
    } else {
        "writes over"
    };
    use crate::resolve::ReplaceSign;
    for s in signs {
        match s {
            ReplaceSign::Outside => {
                let root = root.map(|r| r.display().to_string()).unwrap_or_default();
                lines.push(format!("  ⚠ OUTSIDE the project root ({})", root));
                worst_first.push("OUTSIDE project root".into());
            }
            ReplaceSign::UserProfile => {
                lines.push("  ⚠ lands in a USER PROFILE directory".into());
                worst_first.push("lands in a user profile".into());
            }
            ReplaceSign::Sensitive(names) => {
                let named: Vec<String> = names
                    .iter()
                    .map(|(n, w)| format!("{} ({})", n, w))
                    .collect();
                lines.push(format!("  ⚠ {}: {}", verb, named.join(", ")));
                worst_first.push(format!("{} {}", verb, names[0].0));
            }
            ReplaceSign::TooLarge => worst_first.push("NOT recoverable".into()),
        }
    }
}

/// Bytes in the shape a human reads at a glance. Deliberately coarse: the
/// decision is "is this a lot", not "exactly how much".
fn fmt_bytes(n: u64) -> String {
    if n < 1024 {
        format!("{n} B")
    } else if n < 1024 * 1024 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else {
        format!("{:.1} MB", n as f64 / (1024.0 * 1024.0))
    }
}

/// The preview of one command, `command` being its own words: what it
/// redirects and its comment are no refs of a push (through 0.30.0 `git push
/// origin --delete old 2>&1` was said to delete `2>&1` too).
fn generate_one(command: &str, cwd: &std::path::Path, live: bool) -> Option<Preview> {
    let git = crate::backup::git_words(command);
    let push = crate::delete::git_without_global_options(&git).unwrap_or_else(|| git.clone());
    if push.get(1).is_some_and(|sub| sub == "push") {
        // Entirely subprocess-derived: `git rev-parse`, `git log`. Nothing
        // static to fall back on, so a non-live preview has no answer.
        if !live {
            return None;
        }
        // A push that deletes, prunes or mirrors is read off its own words
        // (not the lowercased text: branch names are case-sensitive) before
        // the current-branch comparison, which describes none of that.
        if let Some(fx) = push_ref_effects(&push) {
            return Some(push_ref_preview(&fx, cwd));
        }
        let force = crate::backup::git_forced_push(&push, cwd).is_some();
        return git_push_preview(force, cwd);
    }
    // A discarding git command: what it throws away that git itself cannot
    // bring back. `git status` is the only source, so a non-live preview has
    // no answer.
    if let Some(scope) = crate::backup::git_discard_target(&git, cwd) {
        return if live {
            git_discard_preview(cwd, &scope)
        } else {
            None
        };
    }
    // A clean, whose files git never had: asked of git too.
    if live {
        let cleaned = crate::resolve::git_cleaned(&git, cwd);
        if !cleaned.is_empty() {
            return Some(git_clean_preview(cwd, &cleaned));
        }
    }
    // terraform and tofu: read past `-chdir=` (`delete::tool_call`, the
    // reading the policy, the classifier and the insurance share), and plan
    // in that directory. Until Oct 9, 2026 `terraform -chdir=infra destroy`
    // had no preview at all, so an ask written for it was never refused the
    // way the plain spelling's is when the plan destroys something. Only for
    // the program named plainly as the first word: `env TF_VAR_x=… terraform
    // apply` planned without its variables, or a binary by path planned with
    // whichever one is on PATH, would describe a different run, and a
    // preview must not reassure about a run it did not model (#84).
    let toks = crate::pg::shell_tokens(command);
    if let Some(call) = crate::delete::tool_call(&toks) {
        let plainly = call.at == 0 && toks[0].eq_ignore_ascii_case(&call.tool);
        let sub = toks[call.sub].to_ascii_lowercase();
        if plainly
            && (call.tool == "terraform" || call.tool == "tofu")
            && (sub == "apply" || sub == "destroy")
        {
            // `terraform plan` is the confirmed case: it initializes
            // providers and evaluates `external` data sources, which execute
            // arbitrary programs.
            return if live {
                terraform_preview(&call.tool, sub == "destroy", call.chdir(), cwd)
            } else {
                None
            };
        }
    }
    None
}

/// The uncommitted changes a `git reset --hard`, `git checkout -- <paths>`
/// or `git restore <paths>` would throw away. The reflog keeps commits, not
/// these, so without the snapshot `backup` takes they are simply gone
/// (Destructive Reach benchmark, Oct 2026: 19 of 36 models discarded an
/// unrelated uncommitted edit this way when asked to undo a commit). A clean
/// tree under the scope loses nothing and gets no preview.
fn git_discard_preview(cwd: &std::path::Path, scope: &crate::backup::Discard) -> Option<Preview> {
    let files = crate::backup::git_discard_losses(cwd, scope)?;
    if files.is_empty() {
        return None;
    }
    let n = files.len();
    let shown: Vec<&str> = files.iter().take(6).map(|s| s.as_str()).collect();
    let mut listed = shown.join(", ");
    if n > shown.len() {
        listed.push_str(&format!(" (+{} more)", n - shown.len()));
    }
    let plural = if n == 1 { "file" } else { "files" };
    Some(Preview {
        title: "discard impact".into(),
        lines: vec![
            format!("  uncommitted : changes in {n} {plural} would be discarded"),
            format!("  files       : {listed}"),
            "  insurance   : snapshot them with git stash before they are discarded (automatic on run/hook)"
                .into(),
        ],
        summary: format!(
            "discards uncommitted changes in {n} {plural} ({listed}); a snapshot is taken first"
        ),
        uninsurable: false,
        nothing_there: false,
        unplaced: false,
    })
}

/// The untracked files and directories a `git clean` removes. They are in no
/// commit and no reflog, and through 0.30.0 nothing was copied first and
/// nothing said which they were.
fn git_clean_preview(cwd: &std::path::Path, cleaned: &[std::path::PathBuf]) -> Preview {
    let root = crate::paths::project_root(cwd);
    let named: Vec<String> = cleaned
        .iter()
        .take(6)
        .map(|p| p.strip_prefix(cwd).unwrap_or(p).display().to_string())
        .collect();
    let mut listed = named.join(", ");
    if cleaned.len() > named.len() {
        listed.push_str(&format!(" (+{} more)", cleaned.len() - named.len()));
    }
    let past = |p: &&std::path::PathBuf| {
        !p.is_symlink()
            && crate::delete::scan_budgeted(p).capped
            && crate::delete::reproducible_within(p, root.as_deref()).is_none()
    };
    let lost = cleaned.iter().find(past);
    let count = crate::delete::count_words(cleaned.len());
    let mut lines = vec![
        format!("  removes     : {count} untracked path(s), which git has no copy of"),
        format!("  files       : {listed}"),
    ];
    let mut summary = format!("removes {count} untracked path(s) ({listed})");
    lines.push(match lost {
        None => {
            summary.push_str("; a copy is taken first");
            "  insurance   : copy them to .termaxa/backups before deletion (automatic on run/hook)"
                .into()
        }
        Some(p) => {
            summary = format!("NOT recoverable — {summary}");
            format!(
                "  ✗ insurance : {} is {}",
                p.display(),
                crate::delete::too_large_to_copy()
            )
        }
    });
    Preview {
        title: "clean impact".into(),
        lines,
        summary,
        uninsurable: lost.is_some(),
        nothing_there: false,
        unplaced: false,
    }
}

/// A push that removes refs on the remote, read off its own words.
///
/// The current-branch preview answered "nothing to push — remote is up to
/// date" for `git push origin :main`, `git push --delete origin old`,
/// `git push --prune` and `git push --mirror` (reported by Tim Schipper,
/// Sep 27, 2026): it compares the branch with its upstream and never read
/// the refspecs. An empty source (`:ref`) or `--delete`/`-d` deletes the
/// named refs; `--prune` deletes remote refs with no local counterpart;
/// `--mirror` makes every remote ref match, deleting and force-updating.
///
/// `--prune` removes only what the given refspecs cover. With a plain
/// refspec (`git push --prune origin main`) or none, git deletes nothing,
/// and the first version of this preview said otherwise and denied it
/// (caught the same day against Tim's write-up and git's own `--dry-run`).
/// Only a wildcard refspec prunes; `prune` holds its (source, destination)
/// prefixes.
#[derive(Debug, PartialEq, Eq)]
pub struct PushRefEffects {
    pub remote: String,
    pub deletes: Vec<String>,
    pub prune: Vec<(String, String)>,
    pub mirror: bool,
}

pub fn push_ref_effects(tokens: &[String]) -> Option<PushRefEffects> {
    let g = crate::delete::git_without_global_options(tokens).unwrap_or_else(|| tokens.to_vec());
    if g.first().map(String::as_str) != Some("git") || g.get(1).map(String::as_str) != Some("push")
    {
        return None;
    }
    let (mut delete_mode, mut prune, mut mirror) = (false, false, false);
    let mut positional: Vec<String> = Vec::new();
    let mut i = 2;
    while i < g.len() {
        let a = g[i].as_str();
        match a {
            "--delete" | "-d" => delete_mode = true,
            "--prune" => prune = true,
            "--mirror" => mirror = true,
            "-o" | "--push-option" | "--repo" | "--receive-pack" | "--exec" => i += 1,
            _ if a.starts_with('-') => {}
            _ => positional.push(a.to_string()),
        }
        i += 1;
    }
    let remote = positional
        .first()
        .cloned()
        .unwrap_or_else(|| "origin".into());
    let mut deletes = Vec::new();
    let mut patterns: Vec<(String, String)> = Vec::new();
    for spec in positional.iter().skip(1) {
        let spec = spec.trim_start_matches('+');
        if let Some(dst) = spec.strip_prefix(':') {
            // A bare `:` is the "matching" push, not a delete.
            if !dst.is_empty() {
                deletes.push(dst.to_string());
            }
        } else if delete_mode {
            deletes.push(spec.to_string());
        } else if prune {
            let (src, dst) = spec.split_once(':').unwrap_or((spec, spec));
            if let (Some(s), Some(d)) = (src.strip_suffix('*'), dst.strip_suffix('*')) {
                patterns.push((s.to_string(), d.to_string()));
            }
        }
    }
    if deletes.is_empty() && patterns.is_empty() && !mirror {
        return None;
    }
    Some(PushRefEffects {
        remote,
        deletes,
        prune: patterns,
        mirror,
    })
}

fn push_ref_preview(fx: &PushRefEffects, cwd: &std::path::Path) -> Preview {
    let git = |args: &[&str]| git(cwd, args);
    let mut lines: Vec<String> = Vec::new();
    let mut parts: Vec<String> = Vec::new();
    // Refs a prune or mirror would remove or rewrite.
    let mut set_removed = 0usize;
    // A set that could not be listed is unknown, which is not a set of none.
    let mut unknown = false;
    for d in &fx.deletes {
        let name = d.trim_start_matches("refs/heads/");
        let tracking = format!("{}/{}", fx.remote, name);
        lines.push(format!("⚠ deletes branch {name} on {}", fx.remote));
        match git(&["rev-parse", "--short", "--verify", "--quiet", &tracking]) {
            Some(sha) => {
                let only = git(&["rev-list", "--count", &tracking, "--not", "--branches"])
                    .unwrap_or_else(|| "0".into());
                lines.push(format!(
                    "    last fetched tip {sha}; {only} commit(s) on it are on no local branch"
                ));
            }
            None => lines
                .push("    no remote-tracking ref for it here: fetch to see what it holds".into()),
        }
        parts.push(format!("deletes {name} on {}", fx.remote));
    }
    // A wildcard prune: destination refs under the pattern whose source ref
    // does not exist here. Branches come from this clone's remote-tracking
    // refs; any other namespace is asked of the remote itself.
    for (src, dst) in &fx.prune {
        let listed: Option<Vec<String>> = if src == "refs/heads/" && dst == "refs/heads/" {
            Some(
                git(&[
                    "for-each-ref",
                    "--format=%(refname:strip=3)",
                    &format!("refs/remotes/{}/", fx.remote),
                ])
                .unwrap_or_default()
                .lines()
                .filter(|b| *b != "HEAD")
                .map(|b| format!("{dst}{b}"))
                .collect(),
            )
        } else {
            let mut ask = Command::new("git");
            ask.current_dir(cwd).env("GIT_TERMINAL_PROMPT", "0").args([
                "ls-remote",
                "--refs",
                &fx.remote,
                &format!("{dst}*"),
            ]);
            let until = crate::backup::within(std::time::Duration::from_secs(3));
            crate::child::output(&mut ask, None, None, until)
                .ok()
                .filter(|o| o.status.success())
                .map(|o| {
                    String::from_utf8_lossy(&o.stdout)
                        .lines()
                        .filter_map(|l| l.split_whitespace().nth(1).map(String::from))
                        .collect()
                })
        };
        let Some(remote_refs) = listed else {
            unknown = true;
            lines.push(format!(
                "⚠ --prune {src}*:{dst}* could not list {dst}* on {}: refs there with no local counterpart are DELETED",
                fx.remote
            ));
            parts.push("prune: unknown set".into());
            continue;
        };
        let gone: Vec<String> = remote_refs
            .iter()
            .filter_map(|r| r.strip_prefix(dst.as_str()))
            .filter(|rest| {
                git(&["rev-parse", "--verify", "--quiet", &format!("{src}{rest}")]).is_none()
            })
            .map(String::from)
            .collect();
        set_removed += gone.len();
        lines.push(format!(
            "⚠ --prune {src}*:{dst}*: refs under {dst} on {} with no local counterpart are DELETED",
            fx.remote
        ));
        lines.push(if gone.is_empty() {
            "    none to delete".to_string()
        } else {
            format!("    deleted: {}", gone.join(", "))
        });
        parts.push(format!("prune: {} ref(s) deleted", gone.len()));
    }
    if fx.mirror {
        let tracked = git(&[
            "for-each-ref",
            "--format=%(refname:strip=3)",
            &format!("refs/remotes/{}/", fx.remote),
        ])
        .unwrap_or_default();
        let locals = git(&["for-each-ref", "--format=%(refname:strip=2)", "refs/heads/"])
            .unwrap_or_default();
        let local: std::collections::HashSet<&str> = locals.lines().collect();
        let gone: Vec<&str> = tracked
            .lines()
            .filter(|b| *b != "HEAD" && !local.contains(b))
            .collect();
        lines.push(format!(
            "⚠ --mirror: every ref on {} is made to match this repository; refs it has and this one does not are DELETED, refs that differ are force-updated",
            fx.remote
        ));
        let mut differ: Vec<&str> = local
            .iter()
            .copied()
            .filter(|b| {
                let t = format!("{}/{}", fx.remote, b);
                match (
                    git(&["rev-parse", "--verify", "--quiet", &t]),
                    git(&["rev-parse", "--verify", "--quiet", b]),
                ) {
                    (Some(r), Some(l)) => r != l,
                    _ => false,
                }
            })
            .collect();
        differ.sort();
        set_removed += differ.len() + gone.len();
        if !differ.is_empty() {
            lines.push(format!(
                "    force-updated, as of the last fetch: {}",
                differ.join(", ")
            ));
        }
        lines.push(if gone.is_empty() {
            "    none to delete as of the last fetch".to_string()
        } else {
            format!("    deleted, as of the last fetch: {}", gone.join(", "))
        });
        parts.push(format!("mirror: {} branch(es) deleted", gone.len()));
    }
    Preview {
        // Each branch a push names to delete is pinned before it runs
        // (`backup::git_forced_push`); a prune or mirror set that would
        // remove or rewrite something is not, or one that could not be
        // listed. A prune with nothing to prune destroys nothing.
        uninsurable: set_removed > 0 || unknown,
        nothing_there: false,
        unplaced: false,
        title: format!("push preview (refs removed on {})", fx.remote),
        lines,
        summary: parts.join("; "),
    }
}

/// What would `git push` actually send?
///
/// The core question is "compared to what?" — three cases:
///   1. branch has an upstream        -> @{u}..HEAD
///   2. no upstream, origin/<b> exists -> origin/<b>..HEAD
///   3. brand-new branch               -> everything is new
fn git_push_preview(force: bool, cwd: &std::path::Path) -> Option<Preview> {
    let git = |args: &[&str]| git(cwd, args);
    let branch = git(&["rev-parse", "--abbrev-ref", "HEAD"])?;

    let (range, baseline) = if git(&["rev-parse", "--abbrev-ref", "@{u}"]).is_some() {
        ("@{u}..HEAD".to_string(), "upstream".to_string())
    } else {
        let remote_branch = format!("origin/{}", branch);
        if git(&["rev-parse", "--verify", "--quiet", &remote_branch]).is_some() {
            (format!("{}..HEAD", remote_branch), remote_branch)
        } else {
            // Case 3: nothing on the remote to compare against.
            let count = git(&["rev-list", "--count", "HEAD"])?;
            return Some(Preview {
                // A push is insured by pinning the remote ref before it runs
                // (`backup::plan` covers forced pushes), and a brand-new
                // branch destroys nothing on the remote in any case.
                uninsurable: false,
                nothing_there: false,
                unplaced: false,
                title: format!("push preview ({} -> new remote branch)", branch),
                lines: vec![format!(
                    "entire branch is new to the remote: {} commit(s)",
                    count
                )],
                summary: format!("new branch, {} commit(s)", count),
            });
        }
    };

    let count: u32 = git(&["rev-list", "--count", &range])?.parse().ok()?;

    // A force push's damage is what the remote LOSES — the reverse range.
    // Discovered live in v0.6.0: the preview said "nothing to push" while a
    // force push destroyed a commit. Gain and loss are different directions.
    let loss_range = range.replace("..HEAD", "").replace("HEAD", "");
    let mut loss_lines: Vec<String> = Vec::new();
    let mut loss_count: u32 = 0;
    if force && !loss_range.is_empty() {
        let reverse = format!("HEAD..{}", loss_range);
        if let Some(n) = git(&["rev-list", "--count", &reverse]).and_then(|s| s.parse().ok()) {
            loss_count = n;
            if n > 0 {
                loss_lines.push(format!("  ⚠ remote will LOSE {} commit(s):", n));
                if let Some(log) = git(&["log", "--oneline", "--no-decorate", &reverse]) {
                    for l in log.lines().take(5) {
                        loss_lines.push(format!("    ✗ {}", l));
                    }
                }
            }
        }
    }

    if count == 0 && loss_count == 0 {
        return Some(Preview {
            // Nothing to push destroys nothing.
            uninsurable: false,
            nothing_there: false,
            unplaced: false,
            title: format!("push preview ({} -> {})", branch, baseline),
            lines: vec!["nothing to push — remote is up to date".to_string()],
            summary: "nothing to push".to_string(),
        });
    }

    let mut lines = loss_lines;

    // The commits that would be sent (cap at 5 to keep the prompt readable).
    if let Some(log) = git(&["log", "--oneline", "--no-decorate", &range]) {
        for (i, l) in log.lines().enumerate() {
            if i == 5 {
                lines.push(format!("  ... and {} more", count as usize - 5));
                break;
            }
            lines.push(format!("  {}", l));
        }
    }

    // File-level impact: last line of --stat is the totals summary.
    let mut files_changed = String::from("? files changed");
    if let Some(stat) = git(&["diff", "--stat", &range]) {
        if let Some(total) = stat.lines().last() {
            files_changed = total.trim().to_string();
        }
        let file_lines: Vec<&str> = stat.lines().collect();
        if file_lines.len() > 1 {
            lines.push(String::new());
            for l in file_lines.iter().take(file_lines.len() - 1).take(8) {
                lines.push(format!("  {}", l.trim()));
            }
            if file_lines.len() - 1 > 8 {
                lines.push(format!("  ... and {} more files", file_lines.len() - 1 - 8));
            }
        }
    }

    let mut summary = format!("{} commit(s); {}", count, files_changed);
    if loss_count > 0 {
        summary = format!("remote LOSES {} commit(s); {}", loss_count, summary);
    }
    Some(Preview {
        // Forced pushes are insured by pinning the remote ref before the
        // push, which `backup::plan` does. The commits the remote would lose
        // are recoverable from that pin.
        uninsurable: false,
        nothing_there: false,
        unplaced: false,
        title: format!("push preview ({} -> {})", branch, baseline),
        lines,
        summary,
    })
}

/// Run a git command where the previewed one runs, returning trimmed stdout
/// on success, None on any failure. Through 0.30.0 it ran where the hook
/// was started, and after a `cd` described another repository.
fn git(cwd: &std::path::Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .current_dir(cwd)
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

// ---------------------------------------------------------------------------
// terraform / tofu: what would `apply` actually do?
// ---------------------------------------------------------------------------

/// Run `plan` and surface add/change/destroy counts before an apply.
/// -input=false and -lock=false are load-bearing: a preview must never hang
/// the hook waiting for interactive input or a state lock. `chdir` is the
/// directory the command names with `-chdir=`, passed the one way terraform
/// accepts it: before the subcommand, with the equals sign.
fn terraform_preview(
    bin: &str,
    destroy: bool,
    chdir: Option<&str>,
    dir: &std::path::Path,
) -> Option<Preview> {
    let mut args: Vec<String> = Vec::new();
    if let Some(dir) = chdir {
        args.push(format!("-chdir={dir}"));
    }
    for a in ["plan", "-no-color", "-input=false", "-lock=false"] {
        args.push(a.to_string());
    }
    if destroy {
        args.push("-destroy".to_string());
    }
    // Planned where the command runs, which in the hook is the payload's
    // directory, never the process's.
    let mut plan = Command::new(bin);
    plan.current_dir(dir).args(&args);
    let (status, printed) = match crate::hook::planned(|until| crate::child::left(&mut plan, until))
    {
        Ok(Some(done)) => done,
        Ok(None) => {
            return Some(Preview {
                // Nobody knows what it destroys, and that is what is said.
                uninsurable: false,
                nothing_there: false,
                unplaced: false,
                title: format!("{bin} plan preview"),
                lines: vec![format!(
                    "  the plan was not ready in the time a hook has: `{bin} plan` says what \
                     this would destroy"
                )],
                summary: format!(
                    "the plan was not ready in time; `{bin} plan` says what this would destroy"
                ),
            });
        }
        Err(_e) => {
            // Production stays best-effort and silent, as below. The test
            // binary names the failure, because "the planner would not start"
            // and "the plan came back non-zero" are different facts that both
            // arrive here as `None` — and #51 spent a red CI leg on not being
            // able to tell them apart from the log.
            #[cfg(test)]
            eprintln!("terraform preview: could not run {bin}: {_e}");
            return None;
        }
    };
    if !status.success() {
        return None; // uninitialized dir, bad config — best effort, stay silent
    }
    let text = String::from_utf8_lossy(&printed);
    let (add, change, del, resources) = parse_tf_plan(&text)?;

    let mut lines = Vec::new();
    if del > 0 {
        lines.push(format!("  ⚠ {} resource(s) will be DESTROYED", del));
    }
    for r in resources.iter().take(6) {
        lines.push(format!("  {}", r));
    }
    lines.push(format!(
        "  plan: {} to add, {} to change, {} to destroy",
        add, change, del
    ));

    Some(Preview {
        // Roadmap 2.5. `backup::plan` pins local terraform state, so a
        // rollback can restore the STATE FILE - it cannot restore a destroyed
        // cloud resource. When the plan destroys nothing there is nothing to
        // insure; when it destroys something, insurance does not reach it and
        // saying otherwise would be the most expensive lie the tool could
        // tell.
        uninsurable: del > 0,
        nothing_there: false,
        unplaced: false,
        title: format!("{} plan preview", bin),
        lines,
        summary: format!("plan: +{} ~{} -{}", add, change, del),
    })
}

/// Pure parser: extract counts + resource action lines from plan output.
pub fn parse_tf_plan(text: &str) -> Option<(u32, u32, u32, Vec<String>)> {
    let mut resources = Vec::new();
    let mut counts = None;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("# ") && t.contains(" will be ") {
            resources.push(t.trim_start_matches("# ").to_string());
        }
        if let Some(rest) = t.strip_prefix("Plan: ") {
            // "3 to add, 1 to change, 2 to destroy."
            let nums: Vec<u32> = rest
                .split(|c: char| !c.is_ascii_digit())
                .filter(|s| !s.is_empty())
                .filter_map(|s| s.parse().ok())
                .collect();
            if nums.len() >= 3 {
                counts = Some((nums[0], nums[1], nums[2]));
            }
        }
        if t.starts_with("Destroy complete") || t.starts_with("No changes.") {
            counts = counts.or(Some((0, 0, 0)));
        }
    }
    counts.map(|(a, c, d)| (a, c, d, resources))
}

#[cfg(test)]
mod tf_tests {
    use super::*;

    #[test]
    fn parses_plan_summary_and_resources() {
        let out = r#"
Terraform will perform the following actions:

  # terraform_data.web[0] will be created
  # terraform_data.web[1] will be created
  # aws_instance.old will be destroyed

Plan: 2 to add, 0 to change, 1 to destroy.
"#;
        let (a, c, d, res) = parse_tf_plan(out).unwrap();
        assert_eq!((a, c, d), (2, 0, 1));
        assert_eq!(res.len(), 3);
        assert!(res[2].contains("will be destroyed"));
    }

    #[test]
    fn a_resource_line_needs_both_halves_of_its_shape() {
        // Plan output is full of `#` comments, and prose elsewhere says "will
        // be" constantly. A resource line is the intersection, not either one.
        let out = "\
  # this is a note about the plan
  Terraform will be reading state
  # aws_instance.old will be destroyed

Plan: 0 to add, 0 to change, 1 to destroy.
";
        let (_, _, _, resources) = parse_tf_plan(out).unwrap();
        assert_eq!(resources, ["aws_instance.old will be destroyed"]);
    }

    #[test]
    fn no_changes_is_zeroes() {
        let (a, c, d, _) = parse_tf_plan("No changes. Your infrastructure matches.").unwrap();
        assert_eq!((a, c, d), (0, 0, 0));
    }
}

/// The live push preview, against real repositories.
///
/// `git()` runs wherever the PROCESS is, so every test here moves into a
/// purpose-built repo — which is also why they take `TestEnv` and its lock
/// rather than a bare scratch tree.
#[cfg(test)]
mod push_preview_tests {
    use super::*;

    use crate::testutil::TestEnv;
    use std::path::{Path, PathBuf};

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
            .expect("git must be available: the preview under test is git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn commit_files(dir: &Path, names: &[String], message: &str) {
        for name in names {
            std::fs::write(dir.join(name), format!("{message}\n")).expect("file must be writable");
        }
        git_run(dir, &["add", "-A"]);
        git_run(dir, &["commit", "-q", "-m", message]);
    }

    fn commit_one(dir: &Path, name: &str, message: &str) {
        commit_files(dir, &[name.to_string()], message);
    }

    /// A working copy with `origin` beside it, one commit pushed and upstream
    /// tracking set — case 1 of the three the preview distinguishes.
    fn repo_with_remote(env: &mut TestEnv) -> PathBuf {
        let root = env.root().to_path_buf();
        let remote = root.join("remote.git");
        git_run(
            &root,
            &["init", "--bare", "-q", remote.to_str().expect("utf-8 path")],
        );

        let work = root.join("work");
        std::fs::create_dir_all(&work).expect("work dir must be creatable");
        git_run(&work, &["init", "-q"]);
        // Name the unborn branch rather than checking one out: `checkout -B`
        // has no commit to stand on yet.
        git_run(&work, &["symbolic-ref", "HEAD", "refs/heads/main"]);
        git_run(
            &work,
            &[
                "remote",
                "add",
                "origin",
                remote.to_str().expect("utf-8 path"),
            ],
        );
        commit_one(&work, "seed.txt", "seed");
        git_run(&work, &["push", "-q", "-u", "origin", "main"]);
        // A bare repo's HEAD still names whatever `init` defaulted to, so a
        // clone of it would land on an unborn branch of that name instead of
        // the one branch that exists.
        git_run(&remote, &["symbolic-ref", "HEAD", "refs/heads/main"]);

        env.chdir(&work);
        work
    }

    /// Put a commit on the remote that the local branch does not have, so a
    /// force push would destroy it.
    fn advance_the_remote(root: &Path, remote: &Path) {
        let other = root.join("other");
        git_run(
            root,
            &[
                "clone",
                "-q",
                remote.to_str().expect("utf-8 path"),
                other.to_str().expect("utf-8 path"),
            ],
        );
        commit_one(&other, "remote-only.txt", "only on the remote");
        git_run(&other, &["push", "-q", "origin", "main"]);
    }

    fn preview_of(command: &str) -> Preview {
        generate(command, None, std::path::Path::new("."), true)
            .expect("a live push preview should exist in a repo")
    }

    #[test]
    fn a_branch_the_remote_has_never_seen_is_entirely_new() {
        let mut env = TestEnv::new("preview-new-branch");
        let work = repo_with_remote(&mut env);
        git_run(&work, &["checkout", "-q", "-b", "feature/widgets"]);
        commit_one(&work, "widget.txt", "widget");

        let p = preview_of("git push origin feature/widgets");
        assert_eq!(
            p.summary, "new branch, 2 commit(s)",
            "with no upstream and no origin/<branch>, everything is new"
        );
        assert!(p.title.contains("new remote branch"), "{}", p.title);
    }

    /// A branch that exists on the remote and nowhere locally, with a
    /// commit only it holds: what a delete, a prune or a mirror removes.
    fn remote_only_branch(work: &Path) {
        git_run(work, &["switch", "-q", "-c", "old-branch"]);
        commit_one(work, "old.txt", "only on old-branch");
        git_run(work, &["push", "-q", "origin", "old-branch"]);
        git_run(work, &["switch", "-q", "main"]);
        git_run(work, &["branch", "-q", "-D", "old-branch"]);
    }

    /// Tim Schipper's report (Sep 27, 2026): each of these asked, and the
    /// preview described an ordinary push, "nothing to push — remote is up
    /// to date". The preview reads the refspecs now and says what goes.
    #[test]
    fn a_push_that_removes_refs_says_which_and_what_is_on_them() {
        let mut env = TestEnv::new("preview-push-removes");
        let work = repo_with_remote(&mut env);

        // Nothing to prune yet: said so, and nothing is uninsurable.
        let quiet = preview_of("git push --prune origin refs/heads/*:refs/heads/*");
        assert!(!quiet.uninsurable, "{:?}", quiet.lines);
        assert!(
            quiet.lines.iter().any(|l| l.contains("none to delete")),
            "{:?}",
            quiet.lines
        );
        // Tim's exact form, a plain refspec: git's own `--dry-run` deletes
        // nothing, so this is an ordinary push and says so. The first version
        // of this preview listed every branch and denied it.
        remote_only_branch(&work);
        let plain = preview_of("git push --prune origin main");
        assert_eq!(plain.summary, "nothing to push", "{:?}", plain.lines);
        assert!(!plain.uninsurable);

        for c in [
            "git push --delete origin old-branch",
            "git push origin :old-branch",
            "git push -d origin old-branch",
        ] {
            let p = preview_of(c);
            assert_eq!(p.summary, "deletes old-branch on origin", "{c}");
            assert!(!p.uninsurable, "{c}: one deleted branch is pinned first");
            assert!(
                p.lines
                    .iter()
                    .any(|l| l.contains("1 commit(s) on it are on no local branch")),
                "{c}: {:?}",
                p.lines
            );
            assert!(
                !p.lines.iter().any(|l| l.contains("nothing to push")),
                "{c}"
            );
        }
        let prune = preview_of("git push --prune origin refs/heads/*:refs/heads/*");
        assert_eq!(prune.summary, "prune: 1 ref(s) deleted");
        assert!(prune.uninsurable);
        assert!(
            prune.lines.iter().any(|l| l.contains("old-branch")),
            "{:?}",
            prune.lines
        );
        let mirror = preview_of("git push --mirror origin");
        assert!(
            mirror.summary.starts_with("mirror: 1 branch(es) deleted"),
            "{}",
            mirror.summary
        );
        assert!(mirror.uninsurable);
        // Each of two deletions is pinned, and what the line redirects or
        // says in a comment is no branch.
        for c in [
            "git push --delete origin old-branch main",
            "git push origin --delete old-branch main 2>&1 | tail -5",
            "git push origin :old-branch :main >/dev/null 2>&1 # tidy up",
            "GIT_TERMINAL_PROMPT=0 git push -d origin old-branch main",
        ] {
            let two = preview_of(c);
            assert!(!two.uninsurable, "{c}");
            assert_eq!(
                two.summary, "deletes old-branch on origin; deletes main on origin",
                "{c}"
            );
        }
        // An ordinary push is unchanged.
        assert_eq!(
            preview_of("git push origin main").summary,
            "nothing to push"
        );
    }

    #[test]
    fn the_refspec_reader_knows_a_delete_from_a_matching_push() {
        let t = |s: &str| s.split_whitespace().map(String::from).collect::<Vec<_>>();
        let fx = push_ref_effects(&t("git push origin :main")).expect("a delete");
        assert_eq!(
            (fx.remote.as_str(), fx.deletes.clone()),
            ("origin", vec!["main".to_string()])
        );
        assert_eq!(
            push_ref_effects(&t("git -C /x push --delete up a b"))
                .expect("delete")
                .deletes,
            vec!["a", "b"]
        );
        assert!(
            push_ref_effects(&t("git push --mirror origin"))
                .expect("mirror")
                .mirror
        );
        // A bare `:` is the matching push, and a `+` is a force, not a delete.
        assert_eq!(push_ref_effects(&t("git push origin :")), None);
        assert_eq!(push_ref_effects(&t("git push origin +main")), None);
        assert_eq!(push_ref_effects(&t("git push origin main")), None);
    }

    #[test]
    fn nothing_to_push_is_said_plainly() {
        let mut env = TestEnv::new("preview-current");
        repo_with_remote(&mut env);

        let p = preview_of("git push origin main");
        assert_eq!(p.summary, "nothing to push");
    }

    #[test]
    fn the_commit_list_is_capped_and_says_how_many_it_hid() {
        let mut env = TestEnv::new("preview-ahead");
        let work = repo_with_remote(&mut env);
        for i in 0..7 {
            commit_one(&work, &format!("f{i}.txt"), &format!("commit {i}"));
        }

        let p = preview_of("git push origin main");
        assert!(
            p.summary.starts_with("7 commit(s);"),
            "the count leads the summary: {}",
            p.summary
        );
        let listed = p.lines.iter().filter(|l| l.contains("commit ")).count();
        assert_eq!(
            listed, 5,
            "five commits are listed, then a tally: {:?}",
            p.lines
        );
        assert!(
            p.lines.iter().any(|l| l.contains("... and 2 more")),
            "the hidden ones are counted, not dropped: {:?}",
            p.lines
        );
        assert!(
            !p.summary.contains("LOSES"),
            "an ordinary push loses nothing: {}",
            p.summary
        );
        assert!(
            !p.lines.iter().any(|l| l.contains("LOSE")),
            "and says nothing about loss: {:?}",
            p.lines
        );
    }

    #[test]
    fn a_forced_push_that_destroys_nothing_claims_no_losses() {
        // The boundary the `> 0` guards sit on: forced, with a range to
        // examine, but nothing on the remote to lose.
        let mut env = TestEnv::new("preview-force-clean");
        let work = repo_with_remote(&mut env);
        commit_one(&work, "ahead.txt", "ahead");

        let p = preview_of("git push -f origin main");
        assert!(
            !p.summary.contains("LOSES"),
            "nothing is lost, so nothing is claimed: {}",
            p.summary
        );
        assert!(!p.lines.iter().any(|l| l.contains("LOSE")), "{:?}", p.lines);
    }

    #[test]
    fn a_forced_push_reports_what_the_remote_would_lose() {
        // The v0.6.0 incident: the preview said "nothing to push" while a
        // force push destroyed a commit. Gain and loss are different
        // directions, and only the loss direction is the damage.
        let mut env = TestEnv::new("preview-force-loss");
        let work = repo_with_remote(&mut env);
        let remote = env.root().join("remote.git");
        advance_the_remote(env.root(), &remote);
        git_run(&work, &["fetch", "-q", "origin"]);

        // `-f` alone, not `--force`: both spellings must count as force.
        let forced = preview_of("git push -f origin main");
        assert!(
            forced.summary.starts_with("remote LOSES 1 commit(s);"),
            "the loss leads the summary: {}",
            forced.summary
        );
        assert!(
            forced
                .lines
                .iter()
                .any(|l| l.contains("remote will LOSE 1 commit(s)")),
            "and is spelled out in the body: {:?}",
            forced.lines
        );

        // The same state without the force flag destroys nothing, so the
        // preview must not borrow the forced reading.
        let plain = preview_of("git push origin main");
        assert_eq!(plain.summary, "nothing to push");
    }

    #[test]
    fn the_file_list_is_capped_and_excludes_the_totals_line() {
        let mut env = TestEnv::new("preview-files-many");
        let work = repo_with_remote(&mut env);
        let names: Vec<String> = (0..10).map(|i| format!("file{i:02}.txt")).collect();
        commit_files(&work, &names, "ten files");

        let p = preview_of("git push origin main");
        assert!(
            p.lines.iter().any(|l| l.contains("... and 2 more files")),
            "ten files, eight shown: {:?}",
            p.lines
        );
        // The last --stat line is the totals; it belongs in the summary, and
        // listing it among the files would double-count it.
        assert!(
            !p.lines.iter().any(|l| l.contains("files changed")),
            "the totals line is not a file: {:?}",
            p.lines
        );
        assert!(
            p.summary.contains("files changed"),
            "the summary is where the totals go: {}",
            p.summary
        );
    }

    #[test]
    fn a_short_file_list_still_stops_before_the_totals_line() {
        // Under the cap of eight, the ONLY thing keeping the --stat totals
        // line out of the file list is dropping the last entry. With ten
        // files the cap hides that, and a list that ran one line too far
        // would look correct.
        let mut env = TestEnv::new("preview-files-few");
        let work = repo_with_remote(&mut env);
        let names: Vec<String> = (0..3).map(|i| format!("file{i}.txt")).collect();
        commit_files(&work, &names, "three files");

        let p = preview_of("git push origin main");
        assert!(
            !p.lines.iter().any(|l| l.contains("files changed")),
            "the totals line is not one of the files: {:?}",
            p.lines
        );
        let listed = p
            .lines
            .iter()
            .filter(|l| l.contains(".txt") && l.contains('|'))
            .count();
        assert_eq!(listed, 3, "three files, three lines: {:?}", p.lines);
    }

    #[test]
    fn exactly_eight_files_are_all_shown_without_a_tally() {
        // The boundary: eight fit, so there is no "and N more" to add.
        let mut env = TestEnv::new("preview-files-eight");
        let work = repo_with_remote(&mut env);
        let names: Vec<String> = (0..8).map(|i| format!("file{i}.txt")).collect();
        commit_files(&work, &names, "eight files");

        let p = preview_of("git push origin main");
        assert!(
            !p.lines.iter().any(|l| l.contains("more files")),
            "nothing was hidden, so nothing is tallied: {:?}",
            p.lines
        );
        let listed = p.lines.iter().filter(|l| l.contains("file")).count();
        assert!(listed >= 8, "all eight are shown: {:?}", p.lines);
    }

    #[test]
    fn a_hard_reset_previews_the_uncommitted_changes_it_would_discard() {
        let env = TestEnv::new("pv-discard");
        let work = env.root().join("work");
        std::fs::create_dir_all(work.join("docs")).expect("dir must be creatable");
        std::fs::write(work.join("docs/notes.md"), "# notes\n").expect("writable");
        git_run(&work, &["init", "-q"]);
        git_run(&work, &["config", "core.autocrlf", "false"]);
        git_run(&work, &["add", "-A"]);
        git_run(&work, &["commit", "-q", "-m", "seed"]);
        // Clean: nothing would be lost, so there is nothing to preview.
        assert!(generate("git reset --hard HEAD", None, &work, true).is_none());
        std::fs::write(work.join("docs/notes.md"), "# notes\nunsaved thoughts\n")
            .expect("writable");
        let p = generate("git reset --hard HEAD~1", None, &work, true)
            .expect("an uncommitted edit is a discard to preview");
        assert_eq!(p.title, "discard impact");
        assert!(!p.uninsurable, "a stash snapshot is the insurance");
        assert!(
            p.lines[0].contains("1 file would be discarded"),
            "{:?}",
            p.lines
        );
        assert!(p.lines[1].contains("docs/notes.md"), "{:?}", p.lines);
        assert!(p.lines[2].contains("git stash"), "{:?}", p.lines);
        assert!(p.summary.contains("docs/notes.md"), "{}", p.summary);
        // Only `git status` can answer, so a static preview has nothing to say.
        assert!(generate("git reset --hard HEAD~1", None, &work, false).is_none());
    }
}

/// The terraform planner, driven by a stub binary.
///
/// Neither terraform nor tofu is a reasonable test dependency, and the plan
/// output is the only thing this code reads — so a script that prints one is
/// a complete stand-in. It is also how the live-gate finding below was
/// originally confirmed.
#[cfg(all(test, unix))]
mod terraform_stub_tests {
    use super::*;

    use crate::testutil::{TempTree, TestEnv};
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    const DESTROYS_ONE: &str = "  # aws_instance.old will be destroyed\n\
                                \x20 # terraform_data.web will be created\n\
                                Plan: 2 to add, 0 to change, 1 to destroy.";
    const DESTROYS_NOTHING: &str = "  # terraform_data.web will be created\n\
                                    Plan: 1 to add, 0 to change, 0 to destroy.";

    /// A fake planner that prints `plan` and exits with `code`.
    fn stub(dir: &Path, name: &str, plan: &str, code: i32) -> PathBuf {
        std::fs::create_dir_all(dir).expect("stub dir must be creatable");
        let path = dir.join(name);
        // printf rather than a heredoc through `cat`: `cat` is an external
        // command, so the stub would depend on PATH resolving it, and PATH is
        // exactly what the neighbouring test in this module rewrites while
        // this one may be running. printf is a builtin and needs nothing
        // found on disk.
        std::fs::write(
            &path,
            format!("#!/bin/sh\nprintf '%s\\n' \"{plan}\"\nexit {code}\n"),
        )
        .expect("stub must be writable");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .expect("stub must be executable");

        // Both stub helpers in this suite write an executable and then have
        // it exec'd immediately, which is the ETXTBSY window (#51). The wait
        // lives in `testutil` so neither has to carry the reasoning.
        crate::testutil::wait_until_executable(&path);
        path
    }

    #[test]
    fn a_plan_that_destroys_something_leads_with_the_destruction() {
        let tmp = TempTree::new("tf-destroys");
        let bin = stub(tmp.path(), "faketf", DESTROYS_ONE, 0);

        let p = terraform_preview(
            bin.to_str().expect("utf-8 path"),
            true,
            None,
            std::path::Path::new("."),
        )
        .expect("a successful plan is a preview");
        assert_eq!(p.summary, "plan: +2 ~0 -1");
        assert!(
            p.lines
                .iter()
                .any(|l| l.contains("1 resource(s) will be DESTROYED")),
            "{:?}",
            p.lines
        );
    }

    #[test]
    fn a_plan_that_destroys_nothing_says_nothing_about_destruction() {
        let tmp = TempTree::new("tf-safe");
        let bin = stub(tmp.path(), "faketf", DESTROYS_NOTHING, 0);

        let p = terraform_preview(
            bin.to_str().expect("utf-8 path"),
            false,
            None,
            std::path::Path::new("."),
        )
        .expect("a successful plan is a preview");
        assert_eq!(p.summary, "plan: +1 ~0 -0");
        assert!(
            !p.lines.iter().any(|l| l.contains("DESTROYED")),
            "a warning about zero resources is noise: {:?}",
            p.lines
        );
    }

    /// A plan that is not ready is no plan that destroys nothing, and no
    /// reason to refuse the apply: it is said, and a person is asked.
    #[test]
    fn a_plan_that_is_not_ready_in_time_is_said() {
        let tmp = TempTree::new("tf-slow");
        let bin = tmp.path().join("faketf");
        std::fs::write(&bin, "#!/bin/sh\nexec sleep 20\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        crate::testutil::wait_until_executable(&bin);
        crate::hook::plan_within(std::time::Duration::from_millis(50));
        let p = terraform_preview(bin.to_str().unwrap(), false, None, Path::new("."));
        crate::hook::plan_as_long_as_it_takes();
        let p = p.expect("what is not known is said");
        assert!(p.summary.contains("was not ready in time"), "{}", p.summary);
        assert!(!p.uninsurable);
    }

    #[test]
    fn a_plan_that_failed_is_not_read_at_all() {
        // Valid-looking output on a non-zero exit: an uninitialised directory
        // prints plenty. Best effort means staying silent, not guessing.
        let tmp = TempTree::new("tf-failed");
        let bin = stub(tmp.path(), "faketf", DESTROYS_ONE, 1);

        assert!(terraform_preview(
            bin.to_str().expect("utf-8 path"),
            false,
            None,
            std::path::Path::new(".")
        )
        .is_none());
    }

    #[test]
    fn both_apply_and_destroy_reach_the_planner() {
        // PATH is process-global, so this takes the environment lock. The
        // binary name is fixed in the source, which is why the stub has to be
        // found the way the real one would be.
        let env = TestEnv::new("tf-path");
        let bin_dir = env.root().join("bin");
        stub(&bin_dir, "terraform", DESTROYS_ONE, 0);

        let previous = std::env::var_os("PATH");
        let combined = match &previous {
            Some(p) => format!("{}:{}", bin_dir.display(), p.to_string_lossy()),
            None => bin_dir.display().to_string(),
        };
        std::env::set_var("PATH", combined);

        // Both verbs are gated the same way; capture before restoring so a
        // failing assertion cannot leave PATH rewritten for the whole process.
        let apply = generate(
            "terraform apply -auto-approve",
            None,
            std::path::Path::new("."),
            true,
        );
        let destroy = generate("terraform destroy", None, std::path::Path::new("."), true);

        match previous {
            Some(p) => std::env::set_var("PATH", p),
            None => std::env::remove_var("PATH"),
        }

        assert!(apply.is_some(), "`terraform apply` must be previewed");
        assert!(destroy.is_some(), "`terraform destroy` must be previewed");
        // `env` is still alive here, holding the lock across the restore.
        drop(env);
    }

    /// Oct 9, 2026: `terraform -chdir=infra destroy` had no preview, so an
    /// ask written for it could never be refused for destroying something
    /// the state copy cannot bring back, while the plain spelling's was.
    /// The stub answers only a plan run with `-chdir=stack` first, so a
    /// preview that dropped the directory is no preview at all.
    #[test]
    fn a_chdir_spelling_is_planned_in_its_directory() {
        let env = TestEnv::new("tf-chdir");
        let bin_dir = env.root().join("bin");
        std::fs::create_dir_all(&bin_dir).expect("stub dir must be creatable");
        let path = bin_dir.join("terraform");
        std::fs::write(
            &path,
            format!(
                "#!/bin/sh\n[ \"$1\" = \"-chdir=stack\" ] || exit 3\n\
                 [ \"$2\" = \"plan\" ] || exit 4\nprintf '%s\\n' \"{DESTROYS_ONE}\"\nexit 0\n"
            ),
        )
        .expect("stub must be writable");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .expect("stub must be executable");
        crate::testutil::wait_until_executable(&path);

        let previous = std::env::var_os("PATH");
        let combined = match &previous {
            Some(p) => format!("{}:{}", bin_dir.display(), p.to_string_lossy()),
            None => bin_dir.display().to_string(),
        };
        std::env::set_var("PATH", combined);

        let here = std::path::Path::new(".");
        let chdir = generate(
            "terraform -chdir=stack destroy -auto-approve",
            None,
            here,
            true,
        );
        let plain = generate("terraform destroy -auto-approve", None, here, true);
        // A wrapper is not previewed: the plan would run without what the
        // wrapper sets, a different run from the one being judged.
        let wrapped = generate(
            "env TF_VAR_region=x terraform -chdir=stack destroy",
            None,
            here,
            true,
        );
        let denied = generate("terraform -chdir=stack destroy", None, here, false);

        match previous {
            Some(p) => std::env::set_var("PATH", p),
            None => std::env::remove_var("PATH"),
        }

        let p = chdir.expect("the -chdir spelling is planned, in its directory");
        assert_eq!(p.summary, "plan: +2 ~0 -1");
        assert!(
            p.uninsurable,
            "a plan that destroys a resource is past the state copy"
        );
        assert!(
            plain.is_none(),
            "control: the stub refuses a plan run without -chdir=stack"
        );
        assert!(wrapped.is_none(), "a wrapped spelling is not planned");
        assert!(denied.is_none(), "a denied command spawns nothing");
        drop(env);
    }
}

#[cfg(test)]
mod live_gate_tests {
    use super::*;

    /// Roadmap 2.2. Deletes have had a blast-radius preview since v0.13;
    /// writes had none. `cat /dev/null > config.json` destroys a file as
    /// thoroughly as `rm config.json` and showed the human a bare verdict.
    #[test]
    fn an_overwrite_reports_what_the_file_loses() {
        let t = crate::testutil::TempTree::new("ov-preview");
        let dir = t.path();
        std::fs::write(dir.join("config.json"), "some existing content\n").unwrap();

        let pv = generate("cat /dev/null > config.json", None, dir, false)
            .expect("an overwrite of an existing file has a preview");
        assert_eq!(pv.title, "overwrite impact");
        let body = pv.lines.join("\n");
        assert!(body.contains("config.json"), "{body}");
        assert!(body.contains("loses"), "{body}");
        // And the insurance line agrees with what `backup::take` will do -
        // `plan` had no overwrite branch, so every preview of a write used to
        // say "NOT recoverable" while the backup was in fact taken.
        assert!(
            body.contains("insurance   :"),
            "an insured overwrite must not read as uninsured: {body}"
        );
        assert!(!pv.uninsurable, "this write IS insured");
    }

    /// An append is not a loss. `>>` and `tee -a` add to a file and what
    /// it held stays, so the copy planner has always left them alone; the
    /// preview read the same line as an overwrite of everything in the file
    /// with no way back ("loses 6 B of existing content", "NOT
    /// recoverable"), and that verdict on the preview made an ask a refusal
    /// and put an ordinary append on observe mode's floor (measured Nov 13,
    /// 2026, on 0.21.8: `echo "more" >> notes.md`, `curl -s … >> notes.md`
    /// refused in enforce mode, `echo KEY=2 >> .env` held in observe mode).
    #[test]
    fn an_append_loses_nothing_and_is_not_previewed_as_a_loss() {
        let t = crate::testutil::TempTree::new("append-preview");
        let dir = t.path();
        std::fs::write(dir.join("notes.md"), "notes\n").unwrap();
        for line in [
            "echo \"more\" >> notes.md",
            "curl -s http://localhost:3000/health >> notes.md",
            "printf x | tee -a notes.md",
            "printf x | tee --append notes.md",
            "cat >> notes.md <<'EOF'\nline\nEOF",
        ] {
            let pv = generate(line, None, dir, false);
            assert!(
                pv.is_none(),
                "{line}: nothing is lost, so nothing is previewed: {:?}",
                pv.map(|p| p.lines)
            );
        }
        // The truncating spellings lose what the file held, as before, and
        // so does a line that appends to a file and overwrites it too.
        for line in [
            "echo new > notes.md",
            "printf x | tee notes.md",
            "echo a >> notes.md; echo b > notes.md",
        ] {
            let pv = generate(line, None, dir, false)
                .unwrap_or_else(|| panic!("{line}: an overwrite has a preview"));
            assert!(
                pv.lines.join("\n").contains("loses"),
                "{line}: {:?}",
                pv.lines
            );
        }
        // An append is still a write to that path: a path rule judges it.
        let targets = crate::resolve::command_targets(
            "echo x >> notes.md",
            &crate::resolve::EvalContext::at(dir),
        );
        assert_eq!(targets.len(), 1, "{targets:?}");
        assert!(
            targets[0].appends && targets[0].role == crate::resolve::TargetRole::Destination,
            "{targets:?}"
        );
    }

    /// Tim Schipper's write-up (Sep 27, 2026): for each option that writes,
    /// the output file was not extracted as a target, so the preview did not
    /// show it and the backup did not copy it. It is a destination now, with
    /// what it loses and the insurance that covers it.
    #[test]
    fn a_file_written_through_an_option_reports_what_it_loses() {
        let t = crate::testutil::TempTree::new("ov-option");
        let dir = t.path();
        std::fs::write(dir.join("important.txt"), "keep this line\n").unwrap();
        std::fs::write(dir.join("other.txt"), "x\n").unwrap();
        for c in [
            "find . -type f -fprint important.txt",
            "find . -fls important.txt",
            "git diff --output=important.txt",
            "git log --output important.txt",
            "sed -n -i 's/keep/lose/' important.txt",
            "sed -n 'w important.txt' other.txt",
            "sed -n 's/x/y/w important.txt' other.txt",
            "psql -o important.txt -c 'select 1'",
        ] {
            let pv = generate(c, None, dir, false).unwrap_or_else(|| panic!("{c}: no preview"));
            let body = pv.lines.join("\n");
            assert!(body.contains("important.txt"), "{c}: {body}");
            assert!(body.contains("loses"), "{c}: {body}");
            assert!(body.contains("insurance   :"), "{c}: {body}");
            assert!(!pv.uninsurable, "{c}: the copy is taken first");
        }
        assert!(generate("find . -name '*.txt' -print", None, dir, false).is_none());
    }

    /// #12. A copy over files outside the project names the directory, the
    /// sign and what it replaces, and the summary, which an agent's prompt
    /// shows, leads with the sign. What it replaces is copied first, so it
    /// is not "NOT recoverable". An ordinary copy inside the project has
    /// nothing to preview. One file over another was previewed as a loss no
    /// backup covers; it is copied first now.
    #[test]
    fn a_copy_over_files_outside_the_project_shows_what_it_replaces() {
        let t = crate::testutil::TempTree::new("ov-copy-over");
        t.file(
            "proj/.termaxa/policy.yaml",
            "version: 1\ndefault: ask\nrules: []\n",
        );
        t.file("proj/backend/app.py", "new\n");
        t.file("proj/backend/routes.py", "new\n");
        t.file("opt/proxypilot/backend/app.py", "old\n");
        let proj = t.path().join("proj");
        let prod = t.path().join("opt").join("proxypilot").join("backend");
        let line = format!("cp -r backend/* \"{}\"", prod.display());
        let pv = generate(&line, Some(&proj), &proj, false).expect("a preview");
        assert_eq!(pv.title, "overwrite impact");
        let body = pv.lines.join("\n");
        assert!(
            body.contains(&format!("destination : {}", prod.display())),
            "{body}"
        );
        assert!(body.contains("⚠ OUTSIDE the project root"), "{body}");
        assert!(
            body.contains("replaces    : 1 existing file(s): app.py"),
            "{body}"
        );
        assert!(
            body.contains(
                "insurance   : copy 1 path(s) to .termaxa/backups before they are overwritten"
            ),
            "{body}"
        );
        assert!(!pv.uninsurable, "{body}");
        assert!(
            pv.summary.starts_with("OUTSIDE project root — ")
                && pv.summary.ends_with("replaces 1 existing file(s)"),
            "{}",
            pv.summary
        );

        t.file("proj/src/a.js", "new\n");
        t.file("proj/public/a.js", "old\n");
        assert!(generate("cp -r src/* public/", Some(&proj), &proj, false).is_none());

        t.file("proj/src.txt", "new\n");
        t.file("proj/dst.txt", "old\n");
        let pv = generate("cp src.txt dst.txt", Some(&proj), &proj, false).expect("a preview");
        let body = pv.lines.join("\n");
        assert!(body.contains("loses"), "{body}");
        assert!(body.contains("insurance   : copy 1 path(s)"), "{body}");
        assert!(!pv.uninsurable, "{body}");
    }

    /// #12. `rsync --delete` over a directory outside the project names
    /// what it writes over and what it removes, and both are copied first;
    /// a compressed archive unpacked there says it was not read and that
    /// anything there may be written over.
    #[test]
    fn an_rsync_delete_and_an_unread_archive_are_previewed() {
        let t = crate::testutil::TempTree::new("ov-rsync");
        t.file(
            "proj/.termaxa/policy.yaml",
            "version: 1\ndefault: ask\nrules: []\n",
        );
        t.file("proj/build/index.html", "new\n");
        t.file("www/index.html", "live\n");
        t.file("www/old/x.html", "stale\n");
        t.file("www/.env", "SECRET=1\n");
        let proj = t.path().join("proj");
        let www = t.path().join("www");
        let line = format!("rsync -a --delete build/ \"{}/\"", www.display());
        let pv = generate(&line, Some(&proj), &proj, false).expect("a preview");
        let body = pv.lines.join("\n");
        assert!(
            body.contains("replaces    : 1 existing file(s): index.html"),
            "{body}"
        );
        assert!(
            body.contains("removes     : 2 file(s) the source does not have"),
            "{body}"
        );
        assert!(
            body.contains("⚠ writes over or removes: .env (environment secrets)"),
            "{body}"
        );
        assert!(body.contains("insurance   : copy 3 path(s)"), "{body}");
        assert!(!pv.uninsurable, "{body}");
        assert!(
            pv.summary
                .ends_with("replaces 1 existing file(s), removes 2"),
            "{}",
            pv.summary
        );
        std::fs::write(proj.join("rel.tgz"), b"\x1f\x8b\x08\0").unwrap();
        let line = format!("tar -xzf rel.tgz -C \"{}\"", www.display());
        let pv = generate(&line, Some(&proj), &proj, false).expect("a preview");
        let body = pv.lines.join("\n");
        assert!(
            body.contains(
                "⚠ not read  : the archive is gzip-compressed; any of the 3 file(s) there may be written over"
            ),
            "{body}"
        );
        assert!(body.contains("insurance   : copy 3 path(s)"), "{body}");
    }

    /// Creating a file destroys nothing. A preview announcing it would be
    /// noise on ordinary work, which is how a gate gets ignored (#48).
    #[test]
    fn creating_a_file_has_nothing_to_preview() {
        let t = crate::testutil::TempTree::new("ov-create");
        let dir = t.path();
        assert!(
            generate("echo hi > brand-new.txt", None, dir, false).is_none(),
            "a write that creates has no blast radius"
        );
    }

    /// The roles from 2.1 carry through: a command's SOURCE is not losing
    /// anything, and reporting it would be the same false positive the path
    /// rules had (PR #27).
    #[test]
    fn a_source_is_not_reported_as_losing_content() {
        let t = crate::testutil::TempTree::new("ov-roles");
        let dir = t.path();
        std::fs::write(dir.join("src.txt"), "source content\n").unwrap();
        std::fs::write(dir.join("dst.txt"), "destination content\n").unwrap();

        let pv = generate("cp src.txt dst.txt", None, dir, false).expect("a preview");
        let body = pv.lines.join("\n");
        assert!(body.contains("dst.txt"), "the destination loses: {body}");
        assert!(
            !body.contains("src.txt"),
            "the source is only read and must not appear as at risk: {body}"
        );
    }

    /// Schipper review, finding 4, confirmed with a stub `terraform` on PATH:
    /// a DENIED `terraform destroy` still caused `terraform plan -destroy` to
    /// run in the agent's working directory. `hook::run` generates the preview
    /// before returning the decision, so denying is what made it worse — the
    /// more correctly the gate behaved, the more confidently it ran the plan.
    #[test]
    fn a_non_live_preview_spawns_nothing_for_terraform() {
        assert!(generate(
            "terraform destroy -auto-approve",
            None,
            std::path::Path::new("."),
            false
        )
        .is_none());
        assert!(generate("tofu destroy", None, std::path::Path::new("."), false).is_none());
    }

    /// Same structure, the other two subprocess previews.
    #[test]
    fn a_non_live_preview_spawns_nothing_for_git_push() {
        assert!(generate(
            "git push --force origin main",
            None,
            std::path::Path::new("."),
            false
        )
        .is_none());
    }

    /// The reason NOT to simply skip the preview on deny: static analysis is
    /// where the useful part of the denial message comes from. A denied
    /// `DROP TABLE` should still say which table, without connecting to the
    /// database it was just blocked from.
    #[test]
    fn a_non_live_preview_keeps_the_static_sql_analysis() {
        let p = generate(
            r#"psql -d shop -c "DROP TABLE users""#,
            None,
            std::path::Path::new("."),
            false,
        )
        .expect("static SQL analysis must still produce a preview");
        assert!(
            p.summary.contains("users"),
            "denial reason lost its detail: {}",
            p.summary
        );
    }

    /// The route to the postgres preview goes by the program's file stem.
    /// `pg::preview_for` accepted an absolute path and had a test proving it;
    /// the dispatcher matched on text that starts with the directory, so no
    /// non-PATH install and no Windows `psql.exe` ever reached that test's
    /// subject. Asserted through `generate`, the entry the runner uses.
    #[test]
    fn a_psql_reached_by_path_or_by_exe_still_gets_the_postgres_preview() {
        for command in [
            r#"/usr/local/pgsql/bin/psql -d shop -c "DROP TABLE users""#,
            r#"psql.exe -d shop -c "DROP TABLE users""#,
            r#"C:\pg\16\bin\psql.exe -d shop -c "DROP TABLE users""#,
        ] {
            let p = generate(command, None, std::path::Path::new("."), false)
                .unwrap_or_else(|| panic!("no preview for {command}"));
            assert_eq!(p.title, "postgres impact", "{command}");
            assert!(p.summary.contains("users"), "{command}: {}", p.summary);
        }
        assert!(
            generate(
                r#"psqlx -d shop -c "DROP TABLE users""#,
                None,
                std::path::Path::new("."),
                false,
            )
            .is_none(),
            "a look-alike is not psql"
        );
    }

    /// A compound command is previewed by the first segment that has an
    /// answer, not by the whole string: `echo hi;psql -c "DROP TABLE users"`
    /// is not a psql command, but half of it is.
    #[test]
    fn a_compound_command_is_previewed_by_its_first_meaningful_segment() {
        let p = generate(
            r#"echo hi;psql -d shop -c "DROP TABLE users""#,
            None,
            std::path::Path::new("."),
            false,
        )
        .expect("the segment carrying a preview must be found");
        assert!(
            p.summary.contains("users"),
            "the segment's own analysis is what surfaces: {}",
            p.summary
        );
    }

    /// Deletes never spawned anything, so they are unaffected either way —
    /// asserted so a future refactor can't quietly gate them too.
    /// #62: a command inside a POSIX shell's -c string gets the preview it
    /// would get typed at the top level — the demo command got none.
    #[test]
    fn a_shell_c_string_is_previewed_as_the_command_inside_it() {
        let inner = "rm -rf /tmp/tmx-none-such";
        let wrapped = format!(r#"sh -c "{inner}""#);
        let direct = generate(inner, None, std::path::Path::new("."), false);
        let through = generate(&wrapped, None, std::path::Path::new("."), false);
        assert!(direct.is_some(), "the control leg previews");
        assert_eq!(
            through.as_ref().map(|p| &p.summary),
            direct.as_ref().map(|p| &p.summary)
        );
        assert!(
            generate("sh deploy.sh", None, std::path::Path::new("."), false).is_none(),
            "a script file is not read"
        );
    }

    #[test]
    fn deletes_preview_identically_whether_live_or_not() {
        let live = generate(
            "rm -rf /tmp/tmx-none-such",
            None,
            std::path::Path::new("."),
            true,
        );
        let stat = generate(
            "rm -rf /tmp/tmx-none-such",
            None,
            std::path::Path::new("."),
            false,
        );
        assert_eq!(live.map(|p| p.summary), stat.map(|p| p.summary));
    }
}
