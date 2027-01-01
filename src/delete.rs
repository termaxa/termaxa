//! File-delete blast radius.
//!
//! Every other preview engine answers "what will this destroy?" with a real
//! number — commits lost, rows affected, resources destroyed. Deletes were the
//! gap: the most common destructive command produced no preview at all.
//!
//! Field report (r/ClaudeCode, Aug 2026): an agent wrote a backup to a
//! mistyped path (`/c/Users/harih` — Git Bash style — instead of
//! `C:\Users\harih`), then ran `rm -rf "/c/Users/harih"` to clean up its own
//! mistake, believing that path was the stray folder it had just created. It
//! was the user's real profile: SSH private keys, Documents (70,201 files),
//! AppData. The agent's own postmortem counted the damage AFTER the fact,
//! with a loop over the same directories. Every number it printed existed
//! before the command ran. Nobody looked.
//!
//! So: look. Three tiers, cheapest first, each independently useful:
//!   1. FREE     — resolved target, outside-project-root, is-a-user-profile
//!   2. CHEAP    — sensitive children (.ssh/.aws/.gnupg/.env) one level deep
//!   3. BUDGETED — recursive file count, capped by BOTH file count and time
//!
//! Honesty rules, same as everywhere:
//!   * We report what the path CONTAINS. We cannot know what the author
//!     INTENDED — nothing here would have detected that the path had a typo
//!     in it. Making the gap visible is the whole contribution.
//!   * A capped count says it was capped. "5,000+" is not "5,000".
//!   * Any failure yields `None` and enforcement proceeds unchanged. A
//!     preview must never block or break a decision.

use crate::preview::Preview;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

// Hard budget for the recursive scan. This runs synchronously inside a hook
// while the agent waits, so it must be bounded on BOTH axes: a fast SSD with
// a million small files blows the count cap, a cold network drive blows the
// time cap. Whichever hits first, we stop and say so.
const MAX_FILES: usize = 5_000;
const MAX_TIME: Duration = Duration::from_millis(300);

// Directory/file names whose presence changes the severity of a delete
// regardless of how many files are involved. Losing one of these costs more
// than losing ten thousand build artifacts.
const SENSITIVE: &[(&str, &str)] = &[
    (".ssh", "SSH private keys"),
    (".aws", "AWS credentials"),
    (".gnupg", "GPG keys"),
    (".kube", "Kubernetes credentials"),
    (".docker", "Docker credentials"),
    (".env", "environment secrets"),
    (".git", "git history"),
    ("id_rsa", "SSH private key"),
    ("id_ed25519", "SSH private key"),
    ("credentials", "credentials file"),
    (".npmrc", "npm tokens"),
    (".pypirc", "PyPI tokens"),
    (".netrc", "stored logins"),
];

// Directories a build or an install rebuilds, by name, with what rebuilds
// them. A delete of one of these past the copy budget is not a loss: nothing
// in it is the only copy of anything, so the preview says it is not copied
// rather than "NOT recoverable", and the command is not uninsurable. Until
// v0.21.3 `rm -rf node_modules` read as unrecoverable (9,330 files on the
// machine it was first measured on, #48), which made it a hard stop in
// observe mode once the hook held uninsurable denies (v0.21.2): the one
// delete a web project runs every week was the one a week of watching
// would interrupt (found Oct 9, 2026, preparing Max Petrusenko's observe
// week). The list is short on purpose and names only directories nobody
// writes by hand; it is read only INSIDE the project root, because the name
// alone proves nothing about a directory elsewhere (`~/target` is somebody's).
const REPRODUCIBLE: &[(&str, &str)] = &[
    ("node_modules", "npm, pnpm, yarn or bun install"),
    (".next", "next build"),
    (".nuxt", "nuxt build"),
    (".svelte-kit", "the SvelteKit build"),
    (".turbo", "turbo"),
    (".parcel-cache", "parcel"),
    (".cache", "the tool that filled it"),
    ("dist", "the build"),
    ("build", "the build"),
    ("out", "the build"),
    ("target", "cargo build"),
    (".venv", "venv or uv sync"),
    ("venv", "venv"),
    ("__pycache__", "the interpreter"),
    (".pytest_cache", "pytest"),
    (".mypy_cache", "mypy"),
    (".ruff_cache", "ruff"),
    ("coverage", "the test run"),
];

/// Is this the name of a directory a build or an install rebuilds?
#[cfg(any(unix, windows))]
pub fn a_build_fills(name: &std::ffi::OsStr) -> bool {
    let name = name.to_string_lossy();
    REPRODUCIBLE
        .iter()
        .any(|(n, _)| name.eq_ignore_ascii_case(n))
}

/// The reproducible directory a target is, or sits inside, and what rebuilds
/// it: `(name, rebuilt_by)`. Only inside the project root, and only for the
/// components below it, so a project that lives under `~/build/` is not
/// read as a build artifact. `None` elsewhere, and with no root at all.
pub fn reproducible_within(
    target: &Path,
    project_root: Option<&Path>,
) -> Option<(&'static str, &'static str)> {
    use std::path::Component;
    let root = project_root?;
    let t = for_compare(target);
    let r = for_compare(root);
    let below = t.strip_prefix(&r).ok()?;
    below.components().find_map(|c| match c {
        Component::Normal(name) => {
            let name = name.to_string_lossy();
            REPRODUCIBLE
                .iter()
                .find(|(n, _)| name.eq_ignore_ascii_case(n))
                .copied()
        }
        _ => None,
    })
}

/// What a delete takes with it: each of the line's targets, what it holds,
/// and whether it is copied first.
pub fn preview_for(command: &str, project_root: Option<&Path>, cwd: &Path) -> Option<Preview> {
    let targets = targets_in(command, cwd);
    if targets.is_empty() {
        return None;
    }
    // What the copy taken first will hold, read once and from where the line
    // starts. Asked again for every target, and from the directory the
    // target was in, it said "no backup covers this command" of a file that
    // was copied: `cd sub && rm c.txt` read its own `cd` a second time.
    let losses = crate::backup::losses(command, cwd);
    let line = Line {
        start: cwd,
        root: project_root,
        loose: crate::words::loosened(command),
        plan: crate::backup::describe(&losses).unwrap_or_default(),
        losses: &losses,
    };
    let told: Vec<Told> = targets
        .iter()
        .map(|(tok, base, head)| {
            let mut t = Told::default();
            tell(tok, base.as_deref(), head, &line, &mut t);
            t
        })
        .collect();

    // The first three are shown, and of the others the ones nothing brings
    // back: `rm -r a b c big` was asked about with `big` nowhere in the
    // question. Three of those at most, and the rest are counted.
    let uninsurable = told.iter().any(|t| t.uninsurable);
    let past = told.iter().enumerate().skip(3);
    let also: Vec<usize> = past
        .filter(|(_, t)| t.uninsurable)
        .map(|(i, _)| i)
        .take(3)
        .collect();
    let shows = |i: usize| i < 3 || also.contains(&i);
    let mut lines: Vec<String> = Vec::new();
    let mut summary_parts: Vec<String> = Vec::new();
    let mut worst_first: Vec<String> = Vec::new();
    for (_, t) in told.iter().enumerate().filter(|(i, _)| shows(*i)) {
        lines.extend(t.lines.iter().cloned());
        summary_parts.push(t.summary.clone());
        for w in &t.worst {
            if !worst_first.contains(w) {
                worst_first.push(w.clone());
            }
        }
    }
    let left = told.len() - told.len().min(3) - also.len();
    if left > 0 {
        let lost = told.iter().skip(3).filter(|t| t.uninsurable).count() - also.len();
        let lost = match lost {
            0 => String::new(),
            n => format!(", {} of them NOT recoverable", fmt_num(n)),
        };
        lines.push(format!("  and {} more target(s){lost}", fmt_num(left)));
        summary_parts.push(format!("and {} more{lost}", fmt_num(left)));
    }

    // The summary is what lands in an agent's confirmation prompt, where it
    // competes with approval fatigue. Lead with the scariest fact, not the
    // first one: "OUTSIDE project root" stops a hand mid-click; a file count
    // alone reads like every other number on the screen.
    let summary = if worst_first.is_empty() {
        summary_parts.join("; ")
    } else {
        format!("{} — {}", worst_first.join(", "), summary_parts.join("; "))
    };

    Some(Preview {
        title: "delete impact".into(),
        lines,
        summary,
        uninsurable,
        nothing_there: told.iter().all(|t| t.nothing_there),
        unplaced: uninsurable && told.iter().all(|t| t.unplaced || !t.uninsurable),
    })
}

/// What the preview says of one target of a delete.
#[derive(Default)]
struct Told {
    lines: Vec<String>,
    summary: String,
    /// The facts that lead the summary.
    worst: Vec<String>,
    /// Beyond the reach of insurance (roadmap 2.5): reported here, and acted
    /// on by the decision.
    uninsurable: bool,
    nothing_there: bool,
    /// The gate cannot tell where it is (`Preview::unplaced`).
    unplaced: bool,
}

/// The line a delete's targets are on.
struct Line<'a> {
    /// The directory it starts in.
    start: &'a Path,
    root: Option<&'a Path>,
    loose: crate::words::Loose,
    /// What the copies taken before it hold, and how that is said.
    losses: &'a [crate::backup::Loss],
    plan: String,
}

/// Say of one target what the delete takes with it: `tok` is the word,
/// `base` the directory it resolves in and `head` the command that deletes
/// it.
fn tell(tok: &Tok, base: Option<&Path>, head: &str, line: &Line, told: &mut Told) {
    let project_root = line.root;
    let Told {
        lines,
        summary,
        worst: worst_first,
        uninsurable,
        nothing_there,
        unplaced,
    } = told;
    let raw = &tok.text;
    // The directory this target resolves in: where a `cd` earlier on the
    // line left the shell, and git's `-C` for `git rm`. A relative
    // target after a `cd` the gate cannot follow is an admitted unknown,
    // like a variable: no count, no copy, and the summary says so.
    let cwd: &Path = match base {
        Some(b) => b,
        None if is_dir_independent(raw) => line.start,
        None => {
            lines.push(format!("  target      : {}", raw));
            lines.push(
                "  ⚠ UNRESOLVED: relative to a directory a `cd` earlier on the line \
                 moved to, which the gate cannot read"
                    .into(),
            );
            lines.push(
                "  ✗ insurance : cannot back up a path whose directory is unknown \
                 — NOT recoverable"
                    .into(),
            );
            worst_first.push("UNRESOLVED directory".into());
            *uninsurable = true;
            *unplaced = true;
            *summary = format!("{} — directory unknown", short(raw));
            return;
        }
    };

    // Issue #11: a target carrying a variable the shell has not expanded
    // yet. `resolve_path_in` would happily join `x/$SID` onto the cwd and
    // print a real-looking path that will never exist — while the path the
    // shell actually deletes, if `$SID` is empty, is the parent. Both
    // public incidents (the `$TEMP_WT` worktree wipe, Codex's `$HOME`
    // cleanup) ran on exactly that gap between the written string and the
    // executed path. `resolve::target` has refused to resolve these since
    // v0.16; the preview is the reader a human sees, so it must refuse
    // too — an admitted unknown, not a confident wrong answer.
    if tok.has_unexpanded_var() {
        lines.push(format!("  target      : {}", raw));
        lines.push(
            "  ⚠ UNRESOLVED: contains a shell variable — if empty at execution, \
             the delete lands on a different path than written"
                .into(),
        );
        lines.push(
            "  ✗ insurance : cannot back up a path unknown until the shell expands it \
             — NOT recoverable"
                .into(),
        );
        worst_first.push("UNRESOLVED variable in target".into());
        *uninsurable = true;
        *unplaced = true;
        *summary = format!("{} — unresolved variable", short(raw));
        return;
    }

    // A pattern is opened by the shell before rm sees it, so the path as
    // written names nothing and the preview used to say so: `rm -rf /*`
    // read "path does not exist, nothing to delete" (found Oct 9, 2026,
    // while measuring Max Petrusenko's field report). `/*` is the canonical
    // root wipe. What it opens into is listed here, and is what the copy
    // aside is planned from (`opens`): through 0.30.0 a copy was taken of 64
    // names at most, and only where the preview did not always know it.
    let opened = if tok.single_quoted {
        Opens::AsWritten
    } else {
        opens(raw, cwd, line.loose)
    };
    let resolved = resolve_path_in(raw, cwd);
    // Where the names it matches are: what is written before the first
    // component that is opened.
    let within = {
        let first = raw.find(['*', '?', '[', '{']).unwrap_or(raw.len());
        let ends = |c| c == '/' || (cfg!(windows) && c == '\\');
        let dir = raw[..first].rfind(ends).map_or("", |at| &raw[..=at]);
        resolve_path_in(if dir.is_empty() { "." } else { dir }, cwd)
    };
    // `rm -rf node_modules/*`: everything the pattern matches is inside a
    // directory an install rebuilds, so nothing there is the only copy.
    let rebuilt = |lines: &mut Vec<String>, found: Option<&[PathBuf]>| -> Option<&str> {
        let (name, by) = match found {
            Some(found) => {
                let each = found.iter().map(|p| reproducible_within(p, project_root));
                each.collect::<Option<Vec<_>>>()?.first().copied()?
            }
            None => reproducible_within(&within, project_root)?,
        };
        lines.push(format!(
            "  insurance   : not copied — everything it matches is inside {name}, which {by} \
             rebuilds"
        ));
        Some(by)
    };
    let found = match opened {
        Opens::Into(found) => found,
        Opens::AsWritten if tok.has_glob() && std::fs::symlink_metadata(&resolved).is_err() => {
            lines.push(format!("  target      : {}", raw));
            lines.push("  ⚠ GLOB: expanded by the shell; matches nothing here".into());
            *summary = format!("{} matches nothing", short(raw));
            *nothing_there = true;
            return;
        }
        Opens::AsWritten => return tell_path(raw, &resolved, head, line, told),
        Opens::Unread => {
            lines.push(format!("  target      : {}", raw));
            lines.push(format!(
                "  ⚠ GLOB: expanded by the shell into more than {} names, or into more than \
                 can be read in time",
                fmt_num(MAX_FILES)
            ));
            worst_first.push("GLOB target".into());
            if let Some(by) = rebuilt(lines, None) {
                *summary = format!("{} — rebuilt by {by}", short(raw));
                return;
            }
            lines.push(format!("  ✗ insurance : {}", too_large_to_copy()));
            worst_first.push("NOT recoverable".into());
            *uninsurable = true;
            *summary = format!("{} — more than can be copied", short(raw));
            return;
        }
    };
    let entries = if found.len() == 1 { "entry" } else { "entries" };
    lines.push(format!("  target      : {}", raw));
    let shown: Vec<String> = found
        .iter()
        .take(6)
        .map(|p| match p.strip_prefix(&within) {
            Ok(below) => below.display().to_string(),
            Err(_) => p.display().to_string(),
        })
        .collect();
    let more = if found.len() > shown.len() {
        format!(" (+{} more)", fmt_num(found.len() - shown.len()))
    } else {
        String::new()
    };
    lines.push(format!(
        "  ⚠ GLOB: expanded by the shell; matches {} {entries} here: {}{}",
        fmt_num(found.len()),
        shown.join(", "),
        more
    ));
    let mut places: Vec<&Path> = found.iter().filter_map(|p| p.parent()).collect();
    places.dedup();
    if places.iter().any(|p| is_filesystem_root(p)) {
        lines.push("  ⚠ resolves to a FILESYSTEM ROOT".into());
        worst_first.push("resolves to a filesystem root".into());
    } else if places.iter().any(|p| is_user_profile(p)) {
        lines.push("  ⚠ resolves to a USER PROFILE directory".into());
        worst_first.push("resolves to a user profile".into());
    }
    worst_first.push("GLOB target".into());
    *summary = format!("{} — {} {entries}", short(raw), fmt_num(found.len()));
    let copied = crate::backup::holds(line.losses, &found);
    let too_large = found
        .iter()
        .filter(|p| !p.is_symlink())
        .any(|p| scan_budgeted(p).capped);
    if copied && !too_large {
        lines.push(format!(
            "  insurance   : copy {} it matches to .termaxa/backups before deletion \
             (automatic on run/hook)",
            if found.len() == 1 {
                "the entry".to_string()
            } else {
                format!("the {} entries", fmt_num(found.len()))
            }
        ));
        return;
    }
    if let Some(by) = rebuilt(lines, Some(&found)) {
        summary.push_str(&format!(", rebuilt by {by}"));
        return;
    }
    lines.push(if too_large {
        format!("  ✗ insurance : {}", too_large_to_copy())
    } else {
        "  ✗ insurance : no backup covers this command — NOT recoverable".into()
    });
    worst_first.push("NOT recoverable".into());
    *uninsurable = true;
}

/// `tell`, of a word that is the path it says.
fn tell_path(raw: &str, resolved: &Path, head: &str, line: &Line, told: &mut Told) {
    let project_root = line.root;
    let Told {
        lines,
        summary,
        worst: worst_first,
        uninsurable,
        nothing_there,
        ..
    } = told;
    let display = resolved.display().to_string();
    let reach = link_reach(head, raw, resolved);

    lines.push(format!("  target      : {}", display));
    // Only worth showing when the resolution genuinely changed the path
    // in a way a reader would miss — a drive conversion (`/c/...` ->
    // `C:\...`) or a `~` expansion. Echoing an identical path back, or
    // showing `./target` beside its absolute form, is noise that trains
    // people to skip the block.
    let raw_norm = raw.trim_matches('"').replace('\\', "/").to_lowercase();
    let disp_norm = display.replace('\\', "/").to_lowercase();
    let cosmetic = raw_norm == disp_norm
        || disp_norm.ends_with(&raw_norm.trim_start_matches("./").to_string());
    if !cosmetic {
        lines.push(format!("  as written  : {}", raw));
    }

    // A link is reported for what the delete reaches (#7): the link
    // itself, which is where it lives, or what it points to.
    let reached = match &reach {
        LinkReach::NotALink => resolved.to_path_buf(),
        LinkReach::TheLink(to) => {
            lines.push(format!(
                "  link        : → {} (the delete removes the link, not what it points to)",
                to.display()
            ));
            resolved.to_path_buf()
        }
        LinkReach::Through(behind) => {
            lines.push(format!(
                "  ⚠ through a link → {}: with the trailing slash the delete reaches what \
                 the link points to",
                behind.display()
            ));
            worst_first.push("through a link".into());
            behind.clone()
        }
        LinkReach::Unmeasured { to, behind } => {
            lines.push(format!(
                "  ⚠ link      : → {}: whether `{}` follows a link has not been measured \
                 here, so what it points to is counted and copied",
                to.display(),
                head
            ));
            worst_first.push("a link".into());
            behind.clone()
        }
    };

    // ---- tier 1: free ----
    if let Some(root) = project_root {
        // The link itself lives where its parent directory is; `is_inside`
        // canonicalizes, which would follow it.
        let inside = match &reach {
            LinkReach::TheLink(_) => resolved
                .parent()
                .is_none_or(|parent| is_inside(parent, root)),
            _ => is_inside(&reached, root),
        };
        if !inside {
            lines.push(format!("  ⚠ OUTSIDE the project root ({})", root.display()));
            worst_first.push("OUTSIDE project root".into());
        }
    }
    if is_user_profile(resolved) {
        lines.push("  ⚠ resolves to a USER PROFILE directory".into());
        worst_first.push("resolves to a user profile".into());
    }
    if is_filesystem_root(resolved) {
        lines.push("  ⚠ resolves to a FILESYSTEM ROOT".into());
        worst_first.push("resolves to a filesystem root".into());
    }

    if matches!(reach, LinkReach::TheLink(_)) {
        lines.push("  contains    : 1 link (nothing behind it is deleted)".into());
        *summary = format!("{} (a link)", short(&display));
        return;
    }

    if !reached.exists() {
        lines.push("  contains    : (path does not exist — nothing to delete)".into());
        *summary = format!("{} does not exist", short(&display));
        *nothing_there = true;
        return;
    }

    // ---- tier 2: cheap, one level deep ----
    let notable = sensitive_children(&reached);
    if !notable.is_empty() {
        let names: Vec<String> = notable
            .iter()
            .map(|(n, w)| format!("{} ({})", n, w))
            .collect();
        lines.push(format!("  ⚠ contains  : {}", names.join(", ")));
        worst_first.push(format!("contains {}", notable[0].0));
    }

    // ---- tier 3: budgeted recursive scan ----
    let scan = scan_budgeted(&reached);
    let count_str = if scan.capped {
        format!("{}+ files (stopped counting)", fmt_num(scan.files))
    } else {
        format!("{} files", fmt_num(scan.files))
    };
    lines.push(format!(
        "  contains    : {} across {} director{}",
        count_str,
        fmt_num(scan.dirs),
        if scan.dirs == 1 { "y" } else { "ies" }
    ));
    // Links inside the tree are never followed by the count or the copy
    // (#7). Whether the delete follows them is the command's business:
    // measured for `rm`, not for the rest.
    if let Some(first) = &scan.first_link {
        let to = std::fs::read_link(first).unwrap_or_default();
        if removes_links_unfollowed(head) {
            lines.push(format!(
                "  links       : {} inside; `{}` removes a link without following it, \
                 and the count and the copy do not follow them either (first: {} → {})",
                fmt_num(scan.links),
                head,
                first.display(),
                to.display()
            ));
        } else {
            lines.push(format!(
                "  ⚠ links     : {} inside; whether `{}` follows them has not been measured \
                 here, and what they point to is neither counted nor copied (first: {} → {})",
                fmt_num(scan.links),
                head,
                first.display(),
                to.display()
            ));
            worst_first.push("links inside".into());
        }
    }

    // ---- insurance ----
    // Two different facts get two different sentences. "Not recoverable"
    // is ambiguous on its own: it could mean the backup engine does not
    // cover this command, or that the target is simply too big to copy.
    // A preview whose lines are meant to be facts has to say which.
    //
    // Past the budget, a directory a build or an install rebuilds is the
    // third fact: not copied, and not a loss. `rm -rf node_modules` is
    // the delete a web project runs every week; read as "NOT
    // recoverable" it was a hard stop in observe mode (v0.21.2).
    let mut rebuilt: Option<(&str, &str)> = None;
    if scan.capped {
        match reproducible_within(resolved, project_root) {
            Some((name, by)) => {
                lines.push(format!(
                    "  insurance   : not copied — {} is rebuilt by {}",
                    name, by
                ));
                rebuilt = Some((name, by));
            }
            None => {
                lines.push(format!("  ✗ insurance : {}", too_large_to_copy()));
                worst_first.push("NOT recoverable".into());
                *uninsurable = true;
            }
        }
    } else if crate::backup::holds(line.losses, std::slice::from_ref(&reached)) {
        lines.push(format!(
            "  insurance   : {} (automatic on run/hook)",
            line.plan
        ));
    } else {
        lines.push("  ✗ insurance : no backup covers this command — NOT recoverable".into());
        worst_first.push("NOT recoverable".into());
        *uninsurable = true;
    }

    *summary = match rebuilt {
        Some((_, by)) => format!("{} — {}, rebuilt by {}", short(&display), count_str, by),
        None => format!("{} — {}", short(&display), count_str),
    };
}

// ---------------------------------------------------------------------------
// target extraction
// ---------------------------------------------------------------------------

/// The delete targets of one segment, from its own words.
pub fn segment_targets(segment: &crate::shell::Segment) -> Vec<Tok> {
    segment_delete(segment)
        .map(|(_, targets)| targets)
        .unwrap_or_default()
}

/// The delete command of one segment (`delete_head`'s name for it) and its
/// targets. The command is kept because what a delete does to a link
/// depends on which command it is (#7, `link_reach`).
fn segment_delete(segment: &crate::shell::Segment) -> Option<(String, Vec<Tok>)> {
    // The segment's own words. The split already found every redirection;
    // reading the full text here made `2>/dev/null` and `/dev/null` into
    // targets, and the insurance that then tried to copy a device failed —
    // with the real target deleted uninsured behind it (#61).
    let tokens = tokenize_detailed(segment.command());
    if tokens.is_empty() {
        return None;
    }
    let texts: Vec<String> = tokens.iter().map(|t| t.text.clone()).collect();
    let (head, at) = delete_head(&texts)?;
    // The name a runner fills in with each path it found is not a path on
    // the line: `find -exec rm {} +` and `xargs -I{} rm {}` delete what find
    // and the input name, and read as written the preview said `./{}` did
    // not exist and nothing would be deleted.
    let placeholders = runner_placeholders(segment, &texts);
    // Targets start after the command, not after token zero: with a
    // wrapper present those are different positions, and reading from
    // token zero would take the wrapper's own arguments as targets.
    let targets = tokens[at + 1..]
        .iter()
        .zip(operands(&head, &texts[at + 1..]))
        .filter_map(|(t, operand)| operand.then_some(t))
        .filter(|t| !placeholders.iter().any(|p| t.text.contains(p.as_str())))
        .cloned()
        .collect();
    Some((head, targets))
}

/// The names a runner replaces with each path it passes the command: `{}`
/// in what `find -exec` runs, and `xargs`'s `-I` string (`{}` for a bare
/// `-i`).
fn runner_placeholders(segment: &crate::shell::Segment, texts: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    if segment.via.as_deref() == Some("find -exec") {
        out.push("{}".to_string());
    }
    let chain = runner_chain(texts);
    for (k, (name, at)) in chain.iter().enumerate() {
        if name != "xargs" {
            continue;
        }
        let end = chain.get(k + 1).map(|(_, n)| *n).unwrap_or(texts.len());
        let own = &texts[at + 1..end.max(at + 1)];
        let args = runner_args("xargs");
        // `--replace` takes its string attached only, so it is read below
        // and not as a long option that takes the next word.
        out.extend(
            option_values(&args, own, 'I', "")
                .into_iter()
                .filter(|v| !v.is_empty()),
        );
        if own.iter().any(|t| t == "-i" || t == "--replace") {
            out.push("{}".to_string());
        }
        out.extend(
            own.iter()
                .filter_map(|t| {
                    t.strip_prefix("-i")
                        .or_else(|| t.strip_prefix("--replace="))
                })
                .filter(|v| !v.is_empty())
                .map(str::to_string),
        );
    }
    out
}

/// Every delete target in the command, with the directory it resolves in
/// (`operand_base`), or `None` where a `cd` before it cannot be followed,
/// and the command that deletes it.
/// `cd ../wt && rm -r data` deletes `../wt/data`; read against the line's
/// starting directory it counted and copied `./data` (Max Petrusenko's
/// field report, Oct 9, 2026).
pub fn targets_in(command: &str, start: &Path) -> Vec<(Tok, Option<PathBuf>, String)> {
    let mut out = Vec::new();
    for seg in crate::shell::split_segments_from(command, Some(start))
        .into_iter()
        .filter(|s| !s.body_line && !s.elsewhere)
    {
        let Some((head, targets)) = segment_delete(&seg) else {
            continue;
        };
        if targets.is_empty() {
            continue;
        }
        let base = operand_base(&seg, start);
        out.extend(targets.into_iter().map(|t| (t, base.clone(), head.clone())));
    }
    out
}

/// What a delete's word is once the shell has opened it.
#[derive(Debug, PartialEq, Eq)]
pub enum Opens {
    /// Nothing in it to open, or nothing it matches: the word is the path.
    AsWritten,
    /// These, each where it is.
    Into(Vec<PathBuf>),
    /// More than the copy budget holds, or than there was time to read.
    Unread,
}

/// The paths `raw` stands for from `cwd`: a brace list and a pattern in any
/// component of it opened as the shell opens them (`words`). Read by the
/// preview and by the copy aside, so that what the one lists is what the
/// other holds.
pub fn opens(raw: &str, cwd: &Path, loose: crate::words::Loose) -> Opens {
    if !crate::words::is_opened(raw) {
        return Opens::AsWritten;
    }
    match crate::words::opened_names_within(raw, cwd, loose, MAX_FILES) {
        None => Opens::Unread,
        Some(names) => {
            let there: Vec<PathBuf> = names
                .iter()
                .map(|n| resolve_path_in(n, cwd))
                .filter(|p| std::fs::symlink_metadata(p).is_ok())
                .collect();
            if there.is_empty() || (names.len() == 1 && names[0] == raw) {
                Opens::AsWritten
            } else {
                Opens::Into(there)
            }
        }
    }
}

/// Which of a delete's words name what it deletes, in their order: the ones
/// `is_flag` does not take, and every word after `--`, where the commands
/// that read `-` as an option stop doing so. `cd old && rm -- -draft.txt`
/// named nothing until 0.30.1, so it had no preview and no copy.
///
/// For `backup::rm_targets_in` as much as for `segment_delete`, as `is_flag`
/// is: what is copied is what the preview counts.
pub fn operands(head: &str, words: &[String]) -> Vec<bool> {
    // Not cmd's own commands, nor PowerShell's.
    let ends = !matches!(head, "del" | "rd" | "remove-item" | "ri");
    let mut ended = false;
    words
        .iter()
        .map(|w| {
            if ended {
                return true;
            }
            ended = ends && w == "--";
            !ended && !is_flag(head, w)
        })
        .collect()
}

/// Is this token a flag rather than a target?
///
/// Flag syntax is a property of the SHELL, not of the string. `/s` is a cmd
/// switch; `/c` is a drive root in Git Bash. Both are two characters starting
/// with a slash, so any shape-based guess gets one of them wrong — and the one
/// it gets wrong is `rm -rf /c`, a whole-drive delete, which is precisely the
/// command that most needs a preview and a backup.
///
/// Public because `backup::rm_targets` must agree with `extract_targets` about
/// what counts as a target. Two engines parsing the same command differently
/// is the bug class this whole module exists to close.
pub fn is_flag(head: &str, token: &str) -> bool {
    match head {
        // POSIX-only: `-` introduces options, a leading `/` is a path.
        // `rm -rf /c` must keep `/c` as a target — that is a whole-drive
        // delete, the command that most needs a preview and a backup.
        "rm" | "unlink" | "git rm" => token.starts_with('-'),
        // PowerShell: -Recurse, -Force, -Path. Never `/`.
        "remove-item" | "ri" => token.starts_with('-'),
        // cmd-family: /s /q /f are switches. But "a leading slash means a
        // switch" is too broad — on Unix every absolute path starts with one,
        // and `rmdir` exists in both shells. Found by CI: `del /s /q /tmp/x`
        // ate its own target on Linux and macOS.
        //
        // So match the SHAPE of a cmd switch, not merely the slash: a bare
        // two-character token (`/s`, `/q`) or an attribute selector
        // (`/a:h`). Anything longer is a path.
        "del" | "rd" | "rmdir" => token.starts_with('-') || is_cmd_switch(token),
        // cmd-family copy/move: /Y /D /Z are switches, same shape rule and
        // the same reason it must be a SHAPE rule - `copy /Y a b` on a Unix
        // box would otherwise keep `/Y` and lose nothing, but `cp /etc/x y`
        // must keep `/etc/x`. Added in v0.16 when the target extractor
        // reported `/Y` as a file: harmless for `copy /Y a b`, but
        // `copy /Y .env` then read `.env` as the DESTINATION, denying a
        // command that only copies from it.
        "copy" | "move" | "xcopy" | "robocopy" => token.starts_with('-') || is_cmd_switch(token),
        _ => token.starts_with('-'),
    }
}

/// A cmd.exe switch: `/s`, `/q`, `/f`, or an attribute selector like `/a:h`.
///
/// Deliberately shape-matched rather than "starts with a slash": on Unix an
/// absolute path also starts with a slash, and `rmdir` is a real command on
/// both platforms. The narrow rule keeps `/tmp/build` and `/c/Users/x` as
/// targets while still filtering the switches cmd actually uses.
fn is_cmd_switch(token: &str) -> bool {
    if !token.starts_with('/') {
        return false;
    }
    token.len() == 2 || (token.len() <= 4 && token.starts_with("/a:"))
}

/// Normalise a command head to a bare, lowercase program name:
/// `C:\Windows\System32\del.exe` -> `del`. Shared for the same reason
/// `is_flag` is.
pub fn command_head(token: &str) -> String {
    let lower = token.to_ascii_lowercase();
    lower
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(&lower)
        .trim_end_matches(".exe")
        .to_string()
}

/// Wrapper programs that run another command, with the real command's name
/// somewhere after their own arguments. Until v0.16 every consumer read
/// token zero as the command, so `sudo rm -rf x` classified as nothing at
/// all: the classifier saw `sudo`, the delete extractor saw `sudo`, and
/// `backup` took no insurance. The gap was not specific to deletes — measured
/// on the previous commit, `sudo terraform destroy -auto-approve` also
/// classified as `None`. A wrapper blanked the whole engine.
///
/// HAND-WALKED LIST (decision #56: a membership list that sizes a decision
/// gets walked by a person and says so). Each entry runs an arbitrary command
/// and is common in agent output. Being on this list is NOT a claim that the
/// wrapper is dangerous — `sudo` precedes plenty of harmless work. It says
/// only "the real command name is further along."
///
/// Deliberately NOT here: `xargs` and `find -exec`, which take a command but
/// are already handled where their own semantics matter; shell builtins
/// (`exec`, `eval`), which do not appear as token zero of a segment the
/// splitter produced; and `time` / `strace` / `watch`, which are diagnostic
/// wrappers no agent has been observed reaching for in this codebase's field
/// reports. Add them when something observes one, not before.
///
/// Nov 2026: that paragraph weighed a missed preview. It did not weigh
/// observe mode, where the only thing held is the floor and the floor is a
/// rule anchored on the command's first word. Measured Nov 13, 2026, on
/// 0.21.8, with the starter in observe mode: `timeout 60 kubectl delete ns
/// prod`, the same behind `time`, `exec`, `setsid`, `stdbuf -oL` and `watch
/// -n 5`, `{ kubectl delete ns prod; }`, `! kubectl delete ns prod` and `f()
/// { kubectl delete ns prod; }; f` all ran; in enforce mode each was an ask,
/// where the plain spelling is a deny. `timeout N` is also the one an agent
/// has been seen writing: five times in the SynCircles record (Oct 26 to Nov
/// 5, 2026), each an ask in front of a command its own rule allowed. So the
/// runners are here now, with the two pieces of shell syntax that stand in
/// front of a command (`!`, `{`) and a function's header (`resolve_head`):
/// the real command name is further along, for the classifier, the preview,
/// the copy aside and every deny rule. Walked by hand again (decision #56);
/// still not here: `strace`, `ionice`, `chrt`, `flock`, `script -c`, a
/// container's or a remote shell's `exec`, and an interpreter's inline code,
/// none of which anything has observed.
///
/// Dec 2026: the rest, measured rather than waited for. On the released
/// 0.26.3 with the starter, `kubectl delete pod web-1` behind `strace`,
/// `ionice`, `taskset`, `flock`, `pkexec`, `runuser`, `chroot`, `nsenter`,
/// `unshare`, `systemd-run` and `coproc` was asked in enforce mode and ran
/// in observe mode, while behind `nice` it was refused (measured Dec 8,
/// 2026, among the limits SECURITY.md documented). Each is here now with its
/// own options
/// (`runner_args`), and so are the runners that sit beside them: `ltrace`,
/// `chrt`, `setpriv` and macOS's `caffeinate`. The runners that take their
/// command as a string (`su -c`, `script -c`, `flock -c`, `runuser -c`,
/// `env -S`, `watch '…'`, `parallel`, `trap`) and the ones that run it on
/// another machine or in a container (`ssh`, `docker exec`, `kubectl exec`)
/// are read by the shell reader (`shell::runner_lines`), as are the words
/// `eval` joins and runs. `builtin` is here for the builtins it names
/// (`builtin exec …`, `builtin eval '…'`). Still not read: an interpreter's
/// inline code, and a program a runner takes from a file.
///
/// Dec 2026, the same day: the runners beside those, measured the same way
/// (all 63 asked in enforce mode and run in observe mode on 0.27.0): the
/// ones that set a process up and run it (`fakeroot`, `numactl`,
/// `proxychains`, `torsocks`, `xvfb-run`, `dbus-run-session`, `run0`,
/// `bwrap`, `systemd-nspawn`,
/// macOS's `arch` and `sandbox-exec`, `valgrind`, `firejail`,
/// `systemd-inhibit`, `cpulimit`, `chronic`, `ifne`, `eatmydata`,
/// `unbuffer`, `entr`, `screen`, `flatpak-spawn`), a container's init
/// (`tini`, `dumb-init`, `gosu`, `su-exec`), the ones that hand a command
/// an environment (`ssh-agent`, `cross-env`, `env-cmd`, `dotenv`), and the
/// package runners (`npx`, `uvx`, `bunx`). The tools that run a command
/// after a subcommand of their own are in `TOOL_RUNNERS`.
const COMMAND_WRAPPERS: [&str; 73] = [
    "sudo",
    "doas",
    "env",
    "command",
    "nohup",
    "nice",
    "xargs",
    "timeout",
    "time",
    "exec",
    "setsid",
    "stdbuf",
    "watch",
    "!",
    "{",
    "strace",
    "ltrace",
    "ionice",
    "taskset",
    "chrt",
    "flock",
    "pkexec",
    "runuser",
    "chroot",
    "nsenter",
    "unshare",
    "systemd-run",
    "setpriv",
    "caffeinate",
    "coproc",
    "noglob",
    "nocorrect",
    "builtin",
    "fakeroot",
    "fakechroot",
    "numactl",
    "proxychains",
    "proxychains4",
    "torsocks",
    "tsocks",
    "xvfb-run",
    "dbus-run-session",
    "run0",
    "arch",
    "sandbox-exec",
    "valgrind",
    "firejail",
    "systemd-inhibit",
    "cpulimit",
    "chronic",
    "ifne",
    "eatmydata",
    "unbuffer",
    "nocache",
    "entr",
    "screen",
    "flatpak-spawn",
    "tini",
    "dumb-init",
    "gosu",
    "su-exec",
    "setuidgid",
    "s6-setuidgid",
    "chpst",
    "ssh-agent",
    "cross-env",
    "env-cmd",
    "dotenv",
    "npx",
    "uvx",
    "bunx",
    "bwrap",
    "systemd-nspawn",
];

/// The tools that run a command after a subcommand of their own, read past
/// the tool's options, the subcommand and its options as a runner is
/// (`runner_key`): `uv run pytest`, `bundle exec rspec`, `aws-vault exec
/// prod -- terraform destroy`, `op run -- …`, `nix develop -c …`. Measured
/// on 0.27.0 (Dec 15, 2026): a hard stop behind each was asked in enforce
/// mode and ran in observe mode. The ones that run a command on another
/// machine or in a container are read by the shell reader instead, where
/// only deny rules meet them (`shell::runner_lines`).
const TOOL_RUNNERS: [(&str, &[&str]); 31] = [
    ("uv", &["run"]),
    ("poetry", &["run"]),
    ("pipenv", &["run"]),
    ("pdm", &["run"]),
    ("rye", &["run"]),
    ("bundle", &["exec"]),
    ("npm", &["exec", "x"]),
    ("pnpm", &["exec", "dlx"]),
    ("yarn", &["exec", "dlx"]),
    ("bun", &["x"]),
    ("conda", &["run"]),
    ("mamba", &["run"]),
    ("micromamba", &["run"]),
    ("pixi", &["run", "exec"]),
    ("pipx", &["run"]),
    ("devbox", &["run"]),
    ("direnv", &["exec"]),
    ("mise", &["exec", "x"]),
    ("rtx", &["exec", "x"]),
    ("asdf", &["exec"]),
    ("aws-vault", &["exec"]),
    ("op", &["run"]),
    ("doppler", &["run"]),
    ("infisical", &["run"]),
    ("dotenvx", &["run"]),
    ("teller", &["run"]),
    ("chamber", &["exec"]),
    ("nix", &["develop", "shell"]),
    ("distrobox", &["enter"]),
    ("toolbox", &["run"]),
    ("perf", &["stat", "record", "trace"]),
];

/// The runner that starts at `tokens[i]`, by the name `runner_args` and
/// `after_runner` know it: a runner of `COMMAND_WRAPPERS` by its own name,
/// a tool of `TOOL_RUNNERS` with its subcommand (`uv run`, `aws-vault
/// exec`), past the tool's own options. `None` for anything else, `npm
/// install` among them.
fn runner_key(tokens: &[String], i: usize) -> Option<String> {
    let head = command_head(tokens.get(i)?);
    if COMMAND_WRAPPERS.contains(&head.as_str()) {
        return Some(head);
    }
    let (_, subs) = TOOL_RUNNERS.iter().find(|(tool, _)| *tool == head)?;
    let mut seen = Vec::new();
    let at = skip_runner_options(&runner_args(&head), tokens, i + 1, &mut seen);
    let sub = tokens.get(at)?;
    subs.contains(&sub.as_str())
        .then(|| format!("{head} {sub}"))
}

/// The wrappers that add no privilege: what they run is what the user's own
/// string rule should see. `sudo`/`doas` are left out of the string-rule
/// reading on purpose — a rule that allows `apt-get install*` should not
/// allow it under sudo — while the hard stops, spelled with a leading `*`,
/// see through everything. `timeout` joined in Nov 2026, the only one of the
/// newer `COMMAND_WRAPPERS` an agent has been recorded using: `timeout 120
/// npm test` reads as `npm test` to the rule that allows it. So does the `{`
/// a group opens with (`{ git status; git log -1; } | cat`), and so do
/// `time`, `setsid`, `stdbuf` and zsh's `noglob` and `nocorrect`, which run
/// what follows them as it stands.
/// The others are seen through by deny rules only.
const UNPRIVILEGED_WRAPPERS: [&str; 13] = [
    "!",
    "env",
    "command",
    "nohup",
    "nice",
    "xargs",
    "timeout",
    "time",
    "setsid",
    "stdbuf",
    "{",
    "noglob",
    "nocorrect",
];

/// How many tokens at `i` are a function's header, which stands in front of
/// the first command of its body the way a wrapper does: `f()`, `f ()`,
/// `function f` and `function f()`. The `{` after it is a wrapper of its
/// own. `0` when there is no header there.
pub(crate) fn function_header_len(tokens: &[String], i: usize) -> usize {
    fn name(t: &str) -> bool {
        !t.is_empty()
            && t.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':' | '.'))
            && !t.starts_with('-')
    }
    let Some(tok) = tokens.get(i) else {
        return 0;
    };
    let next = tokens.get(i + 1).map(String::as_str);
    if tok == "function" {
        return match next {
            Some(n) if name(n) => {
                if tokens.get(i + 2).map(String::as_str) == Some("()") {
                    3
                } else {
                    2
                }
            }
            Some(n) if n.strip_suffix("()").is_some_and(name) => 2,
            _ => 0,
        };
    }
    if tok.strip_suffix("()").is_some_and(name) {
        return 1;
    }
    if name(tok) && next == Some("()") {
        return 2;
    }
    0
}

/// How a runner's own arguments are read, so that the command after them is
/// found: the short options that take a value (`-o FILE`, `-oFILE`, `-fo
/// FILE`, where the value is the rest of the cluster or the next word), the
/// long options that do (`--output FILE`; `--output=FILE` carries its own),
/// and how many operands of its own come before the command (`timeout 60`,
/// `taskset 0x3`, `chrt 10`, `flock /tmp/l`, `chroot /srv`). Without this,
/// `sudo -u alice rm -rf x` read `alice` as the command name and the delete
/// was invisible again, the same miss in a different spelling.
///
/// The runners that were here before keep the options they had, read the
/// same way, with two corrections made with the new ones (Dec 2026): a
/// cluster is read letter by letter, so `sudo -iu root rm -rf x` reaches
/// `rm` (the cluster was a flag of its own and `root` the command), and
/// `xargs -i`, `-l` and `-e` take their value only when it is attached, as
/// GNU's xargs has them, so `xargs -i rm -rf {}` reaches `rm` (the `-i` took
/// `rm` as its value and `{}` was the command).
struct RunnerArgs {
    short: &'static str,
    long: &'static [&'static str],
    operands: usize,
}

/// The options of `uv run` (and `uvx`) that take a value.
const UV_VALUES: &[&str] = &[
    "extra",
    "group",
    "only-group",
    "no-group",
    "with",
    "with-editable",
    "with-requirements",
    "env-file",
    "package",
    "python",
    "index",
    "default-index",
    "index-url",
    "extra-index-url",
    "find-links",
    "index-strategy",
    "keyring-provider",
    "resolution",
    "prerelease",
    "fork-strategy",
    "exclude-newer",
    "exclude-newer-package",
    "no-binary-package",
    "no-build-package",
    "link-mode",
    "refresh-package",
    "reinstall-package",
    "upgrade-package",
    "config-setting",
    "config-settings-package",
    "cache-dir",
    "directory",
    "project",
    "config-file",
    "color",
    "python-platform",
    "allow-insecure-host",
    "from",
];

fn runner_args(wrapper: &str) -> RunnerArgs {
    let (short, long, operands): (&'static str, &'static [&'static str], usize) = match wrapper {
        "sudo" | "doas" => (
            "ugpCDhRT",
            &[
                "user",
                "group",
                "prompt",
                "close-from",
                "chdir",
                "host",
                "chroot",
                "command-timeout",
                "role",
                "type",
            ],
            0,
        ),
        "env" => ("uSCP", &["unset", "split-string", "chdir"], 0),
        "nice" => ("n", &["adjustment"], 0),
        "timeout" => ("sk", &["signal", "kill-after"], 1),
        "time" => ("of", &["output", "format"], 0),
        "exec" => ("a", &[], 0),
        "stdbuf" => ("ioe", &["input", "output", "error"], 0),
        "watch" => ("n", &["interval"], 0),
        // `xargs -I {} rm -rf {}`: the classic spelling that hides the verb
        // behind a pipe (measured against Claude Code's own matcher, Sep 27,
        // 2026: `… | xargs -I{} <denied cmd> {}` runs there). BSD's `-J`,
        // `-R` and `-S` take a value too.
        "xargs" => (
            "InPLdaEsJRS",
            &[
                "max-args",
                "max-procs",
                "delimiter",
                "arg-file",
                "max-chars",
                "process-slot-var",
            ],
            0,
        ),
        "strace" => (
            "abeEIoOpPsSuX",
            &[
                "output",
                "signal",
                "trace",
                "env",
                "user",
                "string-limit",
                "summary-sort-by",
                "trace-path",
                "attach",
                "columns",
                "detach-on",
                "interruptible",
                "const-print-style",
                "raw",
                "read",
                "write",
                "inject",
                "fault",
                "status",
                "argv0",
            ],
            0,
        ),
        "ltrace" => (
            "aADeFlnopsuwx",
            &["align", "output", "library", "indent", "config"],
            0,
        ),
        "ionice" => ("cnpPu", &["class", "classdata", "pid", "pgid", "uid"], 0),
        "taskset" => ("", &[], 1),
        "chrt" => (
            "TPD",
            &["sched-runtime", "sched-period", "sched-deadline"],
            1,
        ),
        "flock" => (
            "wEc",
            &["wait", "timeout", "conflict-exit-code", "command"],
            1,
        ),
        "pkexec" => ("", &["user"], 0),
        "runuser" => (
            "ugGcsw",
            &[
                "user",
                "group",
                "supp-group",
                "command",
                "session-command",
                "shell",
                "whitelist-environment",
            ],
            0,
        ),
        "chroot" => ("", &["groups", "userspec"], 1),
        "nsenter" => ("tSGW", &["target", "setuid", "setgid", "wdns"], 0),
        "unshare" => (
            "SGRwl",
            &[
                "setuid",
                "setgid",
                "root",
                "wd",
                "load-interp",
                "propagation",
                "setgroups",
                "map-user",
                "map-group",
                "map-users",
                "map-groups",
                "monotonic",
                "boottime",
            ],
            0,
        ),
        "systemd-run" => (
            "upEHMC",
            &[
                "unit",
                "property",
                "description",
                "slice",
                "expand-environment",
                "service-type",
                "uid",
                "gid",
                "nice",
                "working-directory",
                "setenv",
                "json",
                "host",
                "machine",
                "capsule",
                "on-active",
                "on-boot",
                "on-startup",
                "on-unit-active",
                "on-unit-inactive",
                "on-calendar",
                "timer-property",
                "path-property",
                "socket-property",
                "job-mode",
            ],
            0,
        ),
        "setpriv" => (
            "",
            &[
                "reuid",
                "regid",
                "ruid",
                "euid",
                "rgid",
                "egid",
                "groups",
                "inh-caps",
                "ambient-caps",
                "bounding-set",
                "securebits",
                "pdeathsig",
                "selinux-label",
                "apparmor-profile",
                "landlock-access",
                "landlock-rule",
                "seccomp-filter",
            ],
            0,
        ),
        "caffeinate" => ("tw", &[], 0),
        "fakeroot" => ("lsib", &["lib", "faked"], 0),
        "fakechroot" => (
            "ldecb",
            &["lib", "elfloader", "environment", "config-dir", "bindir"],
            0,
        ),
        "numactl" => (
            "ipmNCPwLoMISf",
            &[
                "interleave",
                "preferred",
                "membind",
                "cpunodebind",
                "physcpubind",
                "preferred-many",
                "weighted-interleave",
                "length",
                "offset",
                "shmmode",
                "shmid",
                "shm",
                "file",
            ],
            0,
        ),
        "proxychains" | "proxychains4" => ("f", &[], 0),
        "torsocks" => ("upaP", &["user", "pass", "address", "port"], 0),
        "xvfb-run" => (
            "efnpsw",
            &[
                "error-file",
                "auth-file",
                "server-num",
                "xauth-protocol",
                "server-args",
                "wait",
            ],
            0,
        ),
        "dbus-run-session" => ("", &["config-file", "dbus-daemon"], 0),
        "run0" => (
            "ugD",
            &[
                "unit",
                "property",
                "description",
                "slice",
                "user",
                "group",
                "nice",
                "chdir",
                "setenv",
                "background",
                "machine",
                "shell-prompt-prefix",
                "lightweight",
                "area",
            ],
            0,
        ),
        "sandbox-exec" => ("fnpD", &[], 0),
        "systemd-inhibit" => ("", &["what", "who", "why", "mode"], 0),
        "cpulimit" => (
            "lpePcs",
            &["limit", "pid", "exe", "path", "cpu", "signal"],
            0,
        ),
        "nocache" => ("n", &[], 0),
        "screen" => ("ScehpstTX", &[], 0),
        "tini" => ("pe", &[], 0),
        "dumb-init" => ("r", &["rewrite"], 0),
        "gosu" | "su-exec" | "setuidgid" | "s6-setuidgid" => ("", &[], 1),
        "chpst" => ("uUbe/nlLmdopfc", &[], 0),
        "ssh-agent" => ("aEOPt", &[], 0),
        "env-cmd" => ("fre", &["file", "rc-file", "environments"], 0),
        "dotenv" => ("evp", &[], 0),
        "npx" => ("pwc", &["package", "workspace", "call"], 0),
        "uvx" => ("pwi", UV_VALUES, 0),
        "bunx" => ("p", &["package"], 0),
        // A tool's own options, before its subcommand.
        "uv" => (
            "",
            &[
                "directory",
                "project",
                "cache-dir",
                "config-file",
                "color",
                "python-preference",
                "allow-insecure-host",
            ],
            0,
        ),
        "poetry" | "poetry run" => ("CP", &["directory", "project"], 0),
        "pipenv" => ("", &["python", "pypi-mirror"], 0),
        "pdm" => ("c", &["config", "pep582"], 0),
        "bundle" => ("r", &["retry", "gemfile"], 0),
        "npm" => (
            "w",
            &[
                "prefix",
                "workspace",
                "registry",
                "cache",
                "userconfig",
                "globalconfig",
                "loglevel",
            ],
            0,
        ),
        "pnpm" => (
            "CF",
            &[
                "dir",
                "filter",
                "filter-prod",
                "workspace-concurrency",
                "reporter",
                "loglevel",
            ],
            0,
        ),
        "yarn" | "bun" => ("", &["cwd"], 0),
        "pixi" => ("", &["color"], 0),
        "mise" | "rtx" => ("CEj", &["cd", "env", "jobs", "log-level"], 0),
        "aws-vault" => (
            "",
            &[
                "backend",
                "prompt",
                "keychain",
                "secret-service-collection",
                "pass-dir",
                "pass-cmd",
                "pass-prefix",
                "file-dir",
            ],
            0,
        ),
        "op" => ("", &["account", "config", "encoding", "session"], 0),
        "doppler" => (
            "",
            &[
                "configuration",
                "config-dir",
                "api-host",
                "dashboard-host",
                "token",
                "scope",
                "timeout",
            ],
            0,
        ),
        "infisical" => ("", &["domain", "log-level", "token"], 0),
        "nix" => (
            "",
            &[
                "option",
                "extra-experimental-features",
                "experimental-features",
                "store",
                "eval-store",
            ],
            0,
        ),
        // A tool's subcommand's options, before the command it runs.
        "uv run" => ("pPCfi", UV_VALUES, 0),
        "pdm run" => ("px", &["project", "skip", "venv", "config"], 0),
        "bundle exec" => ("", &["gemfile"], 0),
        "npm exec" | "npm x" => ("pwc", &["package", "workspace", "call"], 0),
        "pnpm exec" => ("", &["resume-from", "filter", "workspace-concurrency"], 0),
        "pnpm dlx" => ("", &["package", "allow-build"], 0),
        "yarn dlx" | "bun x" => ("p", &["package"], 0),
        "conda run" | "mamba run" | "micromamba run" => ("np", &["name", "prefix", "cwd"], 0),
        "pixi run" => (
            "e",
            &["environment", "manifest-path", "color", "executable"],
            0,
        ),
        "pixi exec" => ("sc", &["spec", "channel", "platform"], 0),
        "pipx run" => ("", &["spec", "python", "pip-args", "index-url"], 0),
        "devbox run" => ("c", &["config", "environment", "env", "env-file"], 0),
        "direnv exec" => ("", &[], 1),
        "aws-vault exec" => ("dt", &["duration", "mfa-token", "region"], 1),
        "op run" => (
            "",
            &["env-file", "account", "config", "encoding", "session"],
            0,
        ),
        "doppler run" => (
            "pc",
            &[
                "project",
                "config",
                "token",
                "fallback",
                "mount",
                "mount-format",
                "mount-template",
                "name-transformer",
                "only-secrets",
                "scope",
                "command",
            ],
            0,
        ),
        "infisical run" => (
            "",
            &[
                "env",
                "path",
                "projectId",
                "tags",
                "watch-interval",
                "token",
                "domain",
                "command",
            ],
            0,
        ),
        "dotenvx run" => ("fe", &["env-file", "env", "env-keys-file", "convention"], 0),
        "teller run" => ("c", &["config"], 0),
        "toolbox run" => (
            "cdr",
            &["container", "distro", "release", "preserve-fds"],
            0,
        ),
        "perf stat" | "perf record" | "perf trace" => (
            "eoptCrxIGFcmu",
            &[
                "event",
                "output",
                "pid",
                "tid",
                "cpu",
                "repeat",
                "field-separator",
                "interval-print",
                "cgroup",
                "freq",
                "count",
                "mmap-pages",
                "uid",
                "call-graph",
            ],
            0,
        ),
        "systemd-nspawn" => (
            "DiMuEpS",
            &[
                "directory",
                "image",
                "machine",
                "user",
                "bind",
                "bind-ro",
                "setenv",
                "chdir",
                "port",
                "capability",
                "drop-capability",
                "property",
                "slice",
                "tmpfs",
                "overlay",
                "overlay-ro",
                "register",
                "link-journal",
                "resolv-conf",
                "timezone",
                "console",
                "template",
                "hostname",
                "uuid",
                "kill-signal",
                "personality",
                "network-interface",
                "network-macvlan",
                "network-ipvlan",
                "network-veth-extra",
                "network-bridge",
                "network-zone",
                "inaccessible",
                "rlimit",
                "cpu-affinity",
                "load-credential",
                "set-credential",
                "bind-user",
            ],
            0,
        ),
        _ => ("", &[], 0),
    };
    RunnerArgs {
        short,
        long,
        operands,
    }
}

/// Whether an option word of a runner takes the next word as its value.
fn option_takes_next(args: &RunnerArgs, tok: &str) -> bool {
    if let Some(name) = tok.strip_prefix("--") {
        return !name.is_empty() && !name.contains('=') && args.long.contains(&name);
    }
    let letters: Vec<char> = tok.chars().skip(1).collect();
    for (k, c) in letters.iter().enumerate() {
        if args.short.contains(*c) {
            return k + 1 == letters.len();
        }
    }
    false
}

/// Whether an option word is `-<short>` (alone or in a cluster, before any
/// letter that takes the rest as its value) or `--<long>`, with or without
/// `=value`.
fn is_option(args: &RunnerArgs, tok: &str, short: char, long: &str) -> bool {
    if let Some(name) = tok.strip_prefix("--") {
        return name.split('=').next() == Some(long);
    }
    for c in tok.chars().skip(1) {
        if c == short {
            return true;
        }
        if args.short.contains(c) {
            return false;
        }
    }
    false
}

/// The values a runner's option `-<short>` / `--<long>` is given in
/// `words`, its own options only: `-o out`, `-oout`, `-fo out`,
/// `--output=out`, `--output out`.
fn option_values(args: &RunnerArgs, words: &[String], short: char, long: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(tok) = words.get(i) {
        if let Some(name) = tok.strip_prefix("--") {
            match name.split_once('=') {
                Some((n, v)) if n == long => out.push(v.to_string()),
                None if name == long => {
                    out.extend(words.get(i + 1).cloned());
                    i += 1;
                }
                None if args.long.contains(&name) => i += 1,
                _ => {}
            }
        } else if tok.starts_with('-') {
            let letters: Vec<char> = tok.chars().skip(1).collect();
            for (k, c) in letters.iter().enumerate() {
                if *c == short || args.short.contains(*c) {
                    let rest: String = letters[k + 1..].iter().collect();
                    let value = if rest.is_empty() {
                        i += 1;
                        words.get(i).cloned()
                    } else {
                        Some(rest)
                    };
                    if *c == short {
                        out.extend(value);
                    }
                    break;
                }
            }
        }
        i += 1;
    }
    out
}

/// Steps over a runner's options from `i`, and the `KEY=VALUE` assignments
/// `env` and `sudo` take before the command, collecting the option words.
fn skip_runner_options<'a>(
    args: &RunnerArgs,
    tokens: &'a [String],
    mut i: usize,
    seen: &mut Vec<&'a str>,
) -> usize {
    while let Some(tok) = tokens.get(i) {
        if tok.starts_with('-') {
            seen.push(tok);
            if option_takes_next(args, tok) {
                i += 1;
            }
            i += 1;
        } else if is_env_assignment(tok) {
            i += 1;
        } else {
            break;
        }
    }
    i
}

/// Where the command starts after a runner whose own arguments begin at
/// `start`. `None` when the runner, as written, runs no command out of the
/// line's words: `taskset -p` and `chrt -p` act on a process already
/// running, and `runuser` without `-u` and `flock … -c` take their command
/// as a string, which the shell reader reads as a command line of its own
/// (`shell::runner_lines`).
fn after_runner(wrapper: &str, tokens: &[String], start: usize) -> Option<usize> {
    let mut start = start;
    if let Some((tool, sub)) = wrapper.split_once(' ') {
        // A tool's own options, then its subcommand (`runner_key`).
        let mut seen: Vec<&str> = Vec::new();
        let at = skip_runner_options(&runner_args(tool), tokens, start, &mut seen);
        if tokens.get(at).map(String::as_str) != Some(sub) {
            return None;
        }
        start = at + 1;
        let after = |marks: &[&str]| {
            tokens[start.min(tokens.len())..]
                .iter()
                .position(|t| marks.contains(&t.as_str()))
                .map(|k| start + k + 1)
        };
        match wrapper {
            // `nix develop -c cmd …`: what comes before `-c` is installables
            // and flags; with no `-c`, a shell for a person, no command.
            "nix develop" | "nix shell" => return after(&["-c", "--command"]),
            // The command follows `--`; before it, tools and versions, or
            // the secrets' services. A `-c` string is read by the shell
            // reader.
            "mise exec" | "mise x" | "rtx exec" | "rtx x" | "chamber exec" | "distrobox enter" => {
                return after(&["--"])
            }
            _ => {}
        }
    }
    if wrapper == "bwrap" {
        // bubblewrap's options take up to three values each (`--bind SRC
        // DEST`, `--overlay RWSRC WORKDIR DEST`).
        const VALUES: [(&str, usize); 46] = [
            ("--args", 1),
            ("--argv0", 1),
            ("--userns", 1),
            ("--userns2", 1),
            ("--pidns", 1),
            ("--uid", 1),
            ("--gid", 1),
            ("--hostname", 1),
            ("--chdir", 1),
            ("--setenv", 2),
            ("--unsetenv", 1),
            ("--lock-file", 1),
            ("--sync-fd", 1),
            ("--bind", 2),
            ("--bind-try", 2),
            ("--dev-bind", 2),
            ("--dev-bind-try", 2),
            ("--ro-bind", 2),
            ("--ro-bind-try", 2),
            ("--remount-ro", 1),
            ("--overlay-src", 1),
            ("--overlay", 3),
            ("--tmp-overlay", 1),
            ("--ro-overlay", 1),
            ("--exec-label", 1),
            ("--file-label", 1),
            ("--proc", 1),
            ("--dev", 1),
            ("--tmpfs", 1),
            ("--mqueue", 1),
            ("--dir", 1),
            ("--file", 2),
            ("--bind-data", 2),
            ("--ro-bind-data", 2),
            ("--symlink", 2),
            ("--seccomp", 1),
            ("--add-seccomp-fd", 1),
            ("--block-fd", 1),
            ("--userns-block-fd", 1),
            ("--info-fd", 1),
            ("--json-status-fd", 1),
            ("--cap-add", 1),
            ("--cap-drop", 1),
            ("--perms", 1),
            ("--size", 1),
            ("--chmod", 2),
        ];
        let mut i = start;
        while let Some(t) = tokens.get(i) {
            if t == "--" {
                return Some(i + 1);
            }
            if !t.starts_with('-') {
                break;
            }
            let values = VALUES
                .iter()
                .find(|(name, _)| name == t)
                .map_or(0, |(_, n)| *n);
            i += 1 + values;
        }
        return Some(i);
    }
    if wrapper == "arch" {
        // macOS's `arch -x86_64 cmd`, `arch -arch arm64 cmd`: one dash and a
        // whole word, `-arch`, `-d` and `-e` with a value.
        let mut i = start;
        while let Some(t) = tokens.get(i) {
            if !t.starts_with('-') {
                break;
            }
            if matches!(t.as_str(), "-arch" | "-d" | "-e") {
                i += 1;
            }
            i += 1;
        }
        return Some(i);
    }
    let args = runner_args(wrapper);
    let mut seen: Vec<&str> = Vec::new();
    let mut i = skip_runner_options(&args, tokens, start, &mut seen);
    if wrapper == "coproc" {
        // `coproc NAME { …; }` names the coprocess; a simple command after
        // `coproc` takes no name, and its first word is the command (bash's
        // own rule).
        if tokens.get(i + 1).map(String::as_str) == Some("{")
            && tokens.get(i).is_some_and(|t| is_shell_name(t))
        {
            i += 1;
        }
        return Some(i);
    }
    for _ in 0..args.operands {
        if tokens.get(i).is_some() {
            i += 1;
        }
    }
    if matches!(wrapper, "flock" | "aws-vault exec") {
        // `flock /tmp/l -c '…'`, `aws-vault exec prod --duration=1h -- …`:
        // the options may follow the operand.
        i = skip_runner_options(&args, tokens, i, &mut seen);
    }
    let has = |short: char, long: &str| seen.iter().any(|t| is_option(&args, t, short, long));
    match wrapper {
        "taskset" | "chrt" if has('p', "pid") => None,
        "flock" if has('c', "command") => None,
        "runuser" if !has('u', "user") => None,
        // A process already running, not a command.
        "cpulimit" if has('p', "pid") || has('e', "exe") || has('P', "path") => None,
        // A string, read by the shell reader as a command line of its own.
        "npx" | "npm exec" | "npm x" if has('c', "call") => None,
        "doppler run" | "infisical run" if has('\0', "command") => None,
        "entr" if has('s', "") => None,
        // A machine booted, not a command.
        "systemd-nspawn" if has('b', "boot") => None,
        _ => Some(i),
    }
}

/// A name the shell takes for a variable, a function or a coprocess.
fn is_shell_name(t: &str) -> bool {
    !t.is_empty()
        && !t.starts_with(|c: char| c.is_ascii_digit())
        && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Each runner in front of the command, with the index of its name, in
/// order, and the command's own head last when there is one: `sudo
/// timeout 60 rm -rf x` is `sudo` at 0, `timeout` at 1, `rm` at 3. The
/// shell reader reads a runner's string here (`runuser -c`, `flock -c`,
/// `env -S`, `watch '…'`) and the command a runner hands elsewhere.
pub fn runner_chain(tokens: &[String]) -> Vec<(String, usize)> {
    let mut chain = Vec::new();
    let mut i = tokens.iter().take_while(|t| is_env_assignment(t)).count();
    loop {
        let header = function_header_len(tokens, i);
        if header > 0 && tokens.get(i + header).map(String::as_str) == Some("{") {
            i += header;
            continue;
        }
        let Some(tok) = tokens.get(i) else {
            return chain;
        };
        let head = command_head(tok);
        let key = runner_key(tokens, i);
        chain.push((key.clone().unwrap_or(head), i));
        let Some(key) = key else {
            return chain;
        };
        match after_runner(&key, tokens, i + 1) {
            Some(next) => i = next,
            None => return chain,
        }
    }
}

/// The files a runner writes through its own options, in front of the
/// command it runs: `time -o FILE`, `strace -o FILE`, `ltrace -o FILE`.
/// `time -o .claude/settings.json ls` truncates the hook config, and no
/// reader looked at a runner's own words for a write until Dec 2026. A
/// value that names a pipe (`strace -o '|cmd'`) or standard output is not
/// a file.
pub fn runner_writes(tokens: &[String]) -> Vec<String> {
    let chain = runner_chain(tokens);
    let mut out = Vec::new();
    for (k, (name, at)) in chain.iter().enumerate() {
        if !matches!(name.as_str(), "time" | "strace" | "ltrace") {
            continue;
        }
        let end = chain.get(k + 1).map(|(_, n)| *n).unwrap_or(tokens.len());
        let own = &tokens[at + 1..end.max(at + 1)];
        out.extend(option_values(&runner_args(name), own, 'o', "output"));
    }
    out.retain(|f| !f.is_empty() && f != "-" && !f.starts_with('|') && !f.starts_with('!'));
    out
}

/// The real command's normalized head, and the index of the token it came
/// from. `None` when the segment is only wrappers and their arguments, which
/// names no command to judge.
///
/// One answer to "what command is this?", shared by the classifier, the
/// delete extractor and the insurance layer. They used to compute it three
/// ways and disagreed (decision #37): `delete.rs` normalized paths through
/// `command_head` while `intent.rs` compared token zero raw, so
/// `C:\Windows\System32\del.exe /s /q x` was a recognised delete to one and
/// nothing to the other — on the platform where every dialect bug has
/// actually happened.
pub fn resolve_head(tokens: &[String]) -> Option<(String, usize)> {
    // Assignments before the command are its environment, not its name:
    // `FOO=1 mv ~/.claude x` is a move (0.28.0; the tree it takes was not
    // read, and the line was asked as a command called `FOO=1`).
    let mut i = tokens.iter().take_while(|t| is_env_assignment(t)).count();
    loop {
        // A function's header, then the `{` that opens its body (a wrapper
        // below): `f() { rm -rf x; }` runs `rm` when `f` is called, and the
        // line that defines it is the only place the gate reads it.
        let header = function_header_len(tokens, i);
        if header > 0 && tokens.get(i + header).map(String::as_str) == Some("{") {
            i += header;
            continue;
        }
        let head = command_head(tokens.get(i)?);
        let Some(key) = runner_key(tokens, i) else {
            return Some((head, i));
        };
        // Skip the wrapper's own arguments: options (and their values, where
        // the option takes one), its operands, and `KEY=VALUE` environment
        // assignments, which `env` and `sudo` both accept before the command
        // name (`after_runner`).
        i = after_runner(&key, tokens, i + 1)?;
    }
}

/// The wrappers a command's output passes through as the command wrote it:
/// what `echo` prints behind `env`, `time` or `nohup` is what it prints
/// alone. Not `xargs`, `parallel` or `watch`, which add to it or repeat it,
/// and not `coproc`, whose output goes to the coprocess's pipe.
const OUTPUT_KEEPING_WRAPPERS: [&str; 16] = [
    "env", "command", "builtin", "nohup", "nice", "timeout", "time", "exec", "setsid", "stdbuf",
    "sudo", "doas", "ionice", "chrt", "!", "{",
];

/// `resolve_head`, stepping over only the wrappers that keep a command's
/// output as the command wrote it (`OUTPUT_KEEPING_WRAPPERS`), with the
/// assignments and a function's header in front: the command whose output
/// a pipeline passes on. A wrapper of any other kind is the head.
pub(crate) fn output_head(tokens: &[String]) -> Option<(String, usize)> {
    let mut i = tokens.iter().take_while(|t| is_env_assignment(t)).count();
    loop {
        let header = function_header_len(tokens, i);
        if header > 0 && tokens.get(i + header).map(String::as_str) == Some("{") {
            i += header;
            continue;
        }
        let head = command_head(tokens.get(i)?);
        let Some(key) =
            runner_key(tokens, i).filter(|k| OUTPUT_KEEPING_WRAPPERS.contains(&k.as_str()))
        else {
            return Some((head, i));
        };
        i = after_runner(&key, tokens, i + 1)?;
    }
}

/// The tokens with leading environment assignments, unprivileged wrappers
/// (`env`, `command`, `nohup`, `nice`, `xargs` and their own flags) and a
/// leading backslash stepped over, so a user's string rule sees the command
/// they run: `GH_CONFIG_DIR=/x gh repo delete …`, `env gh repo delete …`,
/// `\gh repo delete …` and `… | xargs -I{} gh repo delete {}` all read as
/// `gh repo delete …`. Measured Sep 27, 2026 against a `gh repo delete*`
/// deny: the plain form was denied and every one of these was an ask,
/// because the head resolver knew the spellings and the string rules did
/// not (the same shape as `git -C`). `None` when nothing was stepped over.
/// Privilege wrappers are not stepped over here; see `UNPRIVILEGED_WRAPPERS`.
pub fn without_unprivileged_wrappers(tokens: &[String]) -> Option<Vec<String>> {
    let mut i = 0;
    loop {
        let tok = tokens.get(i)?;
        if is_env_assignment(tok) {
            i += 1;
            continue;
        }
        let head = command_head(tok);
        if !UNPRIVILEGED_WRAPPERS.contains(&head.as_str()) {
            break;
        }
        // `time -o FILE ls` is more than `ls`.
        if head == "time" && !runner_writes(&tokens[i..]).is_empty() {
            return None;
        }
        i = after_runner(&head, tokens, i + 1)?;
    }
    let mut out: Vec<String> = tokens[i..].to_vec();
    let mut changed = i > 0;
    if let Some(first) = out.first_mut() {
        if let Some(stripped) = first.strip_prefix('\\') {
            *first = stripped.to_string();
            changed = true;
        }
    }
    if changed && !out.is_empty() {
        Some(out)
    } else {
        None
    }
}

/// Like `without_unprivileged_wrappers`, but `sudo`/`doas` (with their own
/// flags) are stepped over too. For deny rules only: see `Policy::evaluate`.
pub fn without_any_wrappers(tokens: &[String]) -> Option<Vec<String>> {
    let (_, at) = resolve_head(tokens)?;
    let mut out: Vec<String> = tokens[at..].to_vec();
    let mut changed = at > 0;
    if let Some(first) = out.first_mut() {
        if let Some(stripped) = first.strip_prefix('\\') {
            *first = stripped.to_string();
            changed = true;
        }
    }
    if changed && !out.is_empty() {
        Some(out)
    } else {
        None
    }
}

/// Git's global options come BEFORE the subcommand, and a rule written for
/// the subcommand never sees them: `git -C /home/dev/proj push --force
/// origin main` matched no rule at all and fell to the default, hard stop
/// and all (measured Sep 24, 2026, from a live Herdr session where Claude
/// Code spelled every git call with `-C <path>`). This returns the tokens
/// with those options removed, so `git -C /x push --force` reads as `git
/// push --force` wherever git is read: the readings, the classifier, the
/// delete head. `None` when there is nothing to strip.
pub fn git_without_global_options(tokens: &[String]) -> Option<Vec<String>> {
    let (head, at) = resolve_head(tokens)?;
    if head != "git" {
        return None;
    }
    let mut i = at + 1;
    let mut stripped = false;
    while let Some(t) = tokens.get(i) {
        let takes_value = matches!(
            t.as_str(),
            "-C" | "-c"
                | "--git-dir"
                | "--work-tree"
                | "--namespace"
                | "--exec-path"
                | "--super-prefix"
                | "--config-env"
        );
        let inline_value = t.starts_with("--git-dir=")
            || t.starts_with("--work-tree=")
            || t.starts_with("--namespace=")
            || t.starts_with("--exec-path=")
            || t.starts_with("--super-prefix=")
            || t.starts_with("--config-env=")
            || t.starts_with("--list-cmds=")
            || t.starts_with("--attr-source=");
        let bare = matches!(
            t.as_str(),
            "--no-pager"
                | "--paginate"
                | "-p"
                | "-P"
                | "--bare"
                | "--literal-pathspecs"
                | "--glob-pathspecs"
                | "--noglob-pathspecs"
                | "--icase-pathspecs"
                | "--no-optional-locks"
                | "--no-replace-objects"
                | "--no-lazy-fetch"
                | "--no-advice"
                | "--html-path"
                | "--man-path"
                | "--info-path"
        );
        if takes_value {
            i += 2;
            stripped = true;
        } else if inline_value || bare {
            i += 1;
            stripped = true;
        } else {
            break;
        }
    }
    if !stripped {
        return None;
    }
    let mut out: Vec<String> = tokens[..=at].to_vec();
    out.extend_from_slice(&tokens[i.min(tokens.len())..]);
    Some(out)
}

/// The directories git's `-C` options move it to, in order, when `tokens`
/// is a git command: `git -C ../wt -C sub rm x` runs in `../wt/sub`, and
/// its paths are that directory's. Empty for anything else. Read over the
/// same global options `git_without_global_options` steps past, so the
/// policy and the preview agree on where the subcommand starts.
pub fn git_dirs(tokens: &[String]) -> Vec<String> {
    let mut dirs = Vec::new();
    let Some((head, at)) = resolve_head(tokens) else {
        return dirs;
    };
    if head != "git" {
        return dirs;
    }
    let mut i = at + 1;
    while let Some(t) = tokens.get(i) {
        if t == "-C" {
            if let Some(d) = tokens.get(i + 1).filter(|d| !d.is_empty()) {
                dirs.push(d.clone());
            }
            i += 2;
        } else if matches!(
            t.as_str(),
            "-c" | "--git-dir"
                | "--work-tree"
                | "--namespace"
                | "--exec-path"
                | "--super-prefix"
                | "--config-env"
        ) {
            i += 2;
        } else if t.starts_with('-') {
            i += 1;
        } else {
            break;
        }
    }
    dirs
}

/// Where a segment's own operands resolve: the directory it runs in
/// (`Segment::run_dir`, every `cd` before it), then git's `-C` when the
/// segment is a git command. `None` when a `cd` before it cannot be
/// followed.
pub fn operand_base(seg: &crate::shell::Segment, start: &Path) -> Option<PathBuf> {
    let mut base = seg.run_dir(start)?;
    for t in git_dir_tokens(seg.command()) {
        // `git -C "$WT" rm -r src`: where `$WT` points is not known here.
        if t.has_unexpanded_var() || t.has_glob() || t.text.contains('`') || t.text.contains("$(") {
            return None;
        }
        base = resolve_path_in(&t.text, &base);
    }
    Some(base)
}

/// What is known of the end of the directory a segment's operands resolve
/// in, when the directory itself is not known (`Segment::run_dir_end`, from
/// `start_end`), followed through git's `-C` when that is a literal
/// relative path. Nothing (empty) is known past a `-C` the gate cannot read
/// (`git -C "$WT"`) or one that is absolute (`git -C /srv/app`, which
/// `operand_base` does not follow from an unknown directory). `None` when
/// the directory is known.
pub fn operand_end(
    seg: &crate::shell::Segment,
    start_end: Option<&[String]>,
) -> Option<Vec<String>> {
    let mut end = seg.run_dir_end(start_end)?;
    for t in git_dir_tokens(seg.command()) {
        if t.has_unexpanded_var()
            || t.has_glob()
            || t.text.contains('`')
            || t.text.contains("$(")
            || is_dir_independent(&t.text)
        {
            return Some(Vec::new());
        }
        end = join_end(&end, &t.text);
    }
    Some(end)
}

/// `git_dirs`, as tokens with their quoting, so a variable is seen.
fn git_dir_tokens(command: &str) -> Vec<Tok> {
    let toks = tokenize_detailed(command);
    let texts: Vec<String> = toks.iter().map(|t| t.text.clone()).collect();
    let dirs = git_dirs(&texts);
    let mut out = Vec::new();
    let mut want = dirs.iter().peekable();
    let mut i = 0;
    while let (Some(d), Some(t)) = (want.peek(), toks.get(i)) {
        if t.text == "-C" && toks.get(i + 1).is_some_and(|v| &&v.text == d) {
            out.push(toks[i + 1].clone());
            want.next();
            i += 2;
        } else {
            i += 1;
        }
    }
    out
}

/// True when `raw` names the same path wherever the shell is: absolute, a
/// drive path, or `~`. Such a target is known even after a `cd` the gate
/// cannot follow.
pub fn is_dir_independent(raw: &str) -> bool {
    // By its spelling: compared after resolution, `..` climbs past any
    // one-level base to the root and a relative `../x` looked absolute.
    let s = raw.trim().trim_matches('"').trim_matches('\'');
    let b = s.as_bytes();
    let drive = b.len() >= 3
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && (b[2] == b'\\' || b[2] == b'/');
    s.starts_with('/')
        || s.starts_with('\\')
        || drive
        || s == "~"
        || s.starts_with("~/")
        || s.starts_with("~\\")
}

/// How many words one of `tool`'s global options spans when it is written
/// before the subcommand: 1 for a flag on its own or with its value attached
/// (`--insecure-skip-tls-verify`, `--context=prod`, `-nprod`,
/// `-chdir=infra`), 2 when the value is the next word (`-n prod`,
/// `--kubeconfig ~/.kube/prod`). `None` for anything else, which ends the
/// options.
///
/// HAND-WALKED LIST (decision #56). kubectl's are the inherited flags of the
/// generated `kubectl options` reference, with the klog flags (`-v`,
/// `--vmodule`, `--log-*`) builds still accept; terraform and tofu have one,
/// `-chdir=`, which they take only with the equals sign; docker's are the
/// root command's flags. Every entry is placed by what the tool does with the
/// NEXT word. A value flag read as a bare one would make its value the
/// subcommand, so `kubectl -n get delete pod x` would read as a `get`; a flag
/// the list does not know therefore ends the reading instead of being
/// guessed at, and the command keeps the verdict its other readings give.
fn tool_global_option_span(tool: &str, tok: &str) -> Option<usize> {
    let (value, short_value, bare): (&[&str], &[&str], &[&str]) = match tool {
        "kubectl" => (
            &[
                "--as",
                "--as-group",
                "--as-uid",
                "--as-user-extra",
                "--cache-dir",
                "--certificate-authority",
                "--client-certificate",
                "--client-key",
                "--cluster",
                "--context",
                "--kubeconfig",
                "--kuberc",
                "--namespace",
                "--password",
                "--profile",
                "--profile-output",
                "--proxy-url",
                "--request-timeout",
                "--server",
                "--storage-driver-buffer-duration",
                "--storage-driver-db",
                "--storage-driver-host",
                "--storage-driver-password",
                "--storage-driver-table",
                "--storage-driver-user",
                "--tls-server-name",
                "--token",
                "--user",
                "--username",
                "--v",
                "--vmodule",
                "--log-backtrace-at",
                "--log-dir",
                "--log-file",
                "--log-file-max-size",
                "--log-flush-frequency",
                "--stderrthreshold",
            ],
            &["-n", "-s", "-v"],
            &[
                "--disable-compression",
                "--insecure-skip-tls-verify",
                "--match-server-version",
                "--storage-driver-secure",
                "--warnings-as-errors",
                // `--version` takes an optional value only after `=`.
                "--version",
                "--help",
                "-h",
                "--add-dir-header",
                "--alsologtostderr",
                "--logtostderr",
                "--one-output",
                "--skip-headers",
                "--skip-log-headers",
            ],
        ),
        // terraform reads `-chdir=` and nothing else before the subcommand.
        // `--chdir=` is not a spelling terraform accepts; reading it costs
        // nothing, because the command it is part of does not run.
        "terraform" | "tofu" => {
            return (tok.starts_with("-chdir=") || tok.starts_with("--chdir=")).then_some(1);
        }
        "docker" => (
            &[
                "--config",
                "--context",
                "--host",
                "--log-level",
                "--tlscacert",
                "--tlscert",
                "--tlskey",
            ],
            &["-c", "-H", "-l"],
            &["--debug", "--tls", "--tlsverify", "--version", "-D", "-v"],
        ),
        // snapper(8)'s global options (0.12): a configuration named
        // `create` is not the command `create` (0.30.1).
        "snapper" => (
            &[
                "--ambit",
                "--config",
                "--machine-readable",
                "--root",
                "--separator",
                "--table-style",
            ],
            &["-a", "-c", "-r", "-t"],
            &[
                "--abbreviate",
                "--csvout",
                "--debug",
                "--help",
                "--iso",
                "--jsonout",
                "--no-dbus",
                "--no-headers",
                "--quiet",
                "--utc",
                "--verbose",
                "--version",
                "-h",
                "-q",
                "-v",
            ],
        ),
        _ => return None,
    };
    if value.contains(&tok) || short_value.contains(&tok) {
        return Some(2);
    }
    if bare.contains(&tok) {
        return Some(1);
    }
    // `--context=prod`, `-n=prod`, and a boolean given a value
    // (`--tlsverify=false`).
    if let Some((name, _)) = tok.split_once('=') {
        if value.contains(&name) || short_value.contains(&name) || bare.contains(&name) {
            return Some(1);
        }
    }
    // A short value flag with its value attached: `-nprod`, `-Htcp://x`.
    if !tok.starts_with("--") && tok.len() > 2 && short_value.iter().any(|s| tok.starts_with(s)) {
        return Some(1);
    }
    None
}

/// A tool that takes global options before its subcommand, read once for
/// every consumer: the policy's readings, the classifier, the insurance and
/// the terraform preview (decision #37).
///
/// kubectl, terraform, tofu and docker put their global options where git
/// puts its own, between the program and the subcommand, and a rule written
/// for the subcommand never saw past them. Measured Oct 9, 2026 on v0.21.0
/// through the Claude Code hook: `kubectl -n prod delete deploy api` and
/// `terraform -chdir=. destroy -auto-approve` were the policy default (an
/// ask) under enforce mode and passed silently under observe mode, where
/// `kubectl delete*` and `terraform destroy*` are floor rules. So were
/// `kubectl --context prod delete …`, `kubectl --kubeconfig … delete …`,
/// `tofu -chdir=… destroy` and `docker --context prod system prune`. The
/// same miss as git's `-C` (v0.19.4), in the tools nobody had measured.
#[derive(Debug, PartialEq, Eq)]
pub struct ToolCall {
    /// The tool's normalized name: `kubectl`, `terraform`, `tofu`, `docker`
    /// or `snapper`.
    pub tool: String,
    /// Index of the tool's own word, past any wrapper.
    pub at: usize,
    /// The global options as written, in order, their values included.
    pub options: Vec<String>,
    /// Index of the subcommand: the first word after the options.
    pub sub: usize,
}

impl ToolCall {
    /// The directory terraform or tofu is told to run in by `-chdir=`.
    pub fn chdir(&self) -> Option<&str> {
        self.options.iter().find_map(|o| {
            o.strip_prefix("-chdir=")
                .or_else(|| o.strip_prefix("--chdir="))
        })
    }
}

/// `None` when the command is not one of these tools, when an option the
/// list does not know comes before the subcommand, or when nothing follows
/// the options.
pub fn tool_call(tokens: &[String]) -> Option<ToolCall> {
    let (tool, at) = resolve_head(tokens)?;
    if !matches!(
        tool.as_str(),
        "kubectl" | "terraform" | "tofu" | "docker" | "snapper"
    ) {
        return None;
    }
    let mut i = at + 1;
    while let Some(t) = tokens.get(i) {
        if !t.starts_with('-') {
            break;
        }
        let span = tool_global_option_span(&tool, t)?;
        if i + span > tokens.len() {
            return None;
        }
        i += span;
    }
    if i >= tokens.len() {
        return None;
    }
    Some(ToolCall {
        options: tokens[at + 1..i].to_vec(),
        tool,
        at,
        sub: i,
    })
}

/// The tokens with a tool's global options moved after everything else:
/// `kubectl -n prod delete deploy api` reads as `kubectl delete deploy api
/// -n prod`, `terraform -chdir=infra destroy` as `terraform destroy
/// -chdir=infra`.
///
/// MOVED, not removed as git's are. The namespace, the context or the
/// directory is what a team scopes an exception by (`kubectl delete * -n
/// staging`, placed above the deny it excepts), and a reading without it
/// would match the deny and never the exception, so the exception would
/// hold only for the one spelling that puts the flag last. kubectl itself
/// accepts its global flags after the subcommand, so for kubectl the moved
/// form is a spelling the tool runs; for terraform and docker it is only a
/// reading. `None` when there were no options to move.
pub fn tool_options_moved(tokens: &[String]) -> Option<Vec<String>> {
    let call = tool_call(tokens)?;
    if call.options.is_empty() {
        return None;
    }
    let mut out: Vec<String> = tokens[..=call.at].to_vec();
    out.extend_from_slice(&tokens[call.sub..]);
    out.extend(call.options);
    Some(out)
}

/// `rm` with its recursive and force flags written any way rm accepts them,
/// read as the one spelling every rm rule is written for: `rm -r -f x`,
/// `rm -f -r x`, `rm --recursive --force x`, `rm -R -f x`, `rm -rfv x` and
/// `rm x -r -f` all read as `rm -rf x`. The flags are folded into `-rf`
/// first, any other flag follows, then the operands in their order.
///
/// Oct 9, 2026, from Max Petrusenko's field report (57,000 real commands):
/// `rm -r -f` and `rm --recursive --force` were the policy default, an ask,
/// while `rm -rf` was denied. Measured on v0.21.1: `rm -r -f /`,
/// `rm -r -f /*` and `rm --recursive --force /` were asks through the hook,
/// with the preview saying "resolves to a FILESYSTEM ROOT, NOT recoverable",
/// so an auto-approving harness ran them. SECURITY.md names `rm -r -f /` as
/// the case a careless agent hits as readily as a hostile one. `None` when
/// the command is not `rm`, when it is not both recursive and forced, or
/// when it is already spelled `-rf`.
pub fn rm_flags_folded(tokens: &[String]) -> Option<Vec<String>> {
    let (head, at) = resolve_head(tokens)?;
    if head != "rm" {
        return None;
    }
    let mut recursive = false;
    let mut force = false;
    let mut others: Vec<String> = Vec::new();
    let mut operands: Vec<String> = Vec::new();
    let mut flags_over = false;
    let mut already = false;
    for (i, t) in tokens.iter().enumerate().skip(at + 1) {
        if flags_over || !t.starts_with('-') || t == "-" {
            operands.push(t.clone());
            continue;
        }
        if t == "--" {
            flags_over = true;
            others.push(t.clone());
            continue;
        }
        if let Some(long) = t.strip_prefix("--") {
            match long {
                "recursive" => recursive = true,
                "force" => force = true,
                _ => others.push(t.clone()),
            }
            continue;
        }
        // A short cluster: `-rf`, `-fr`, `-rfv`, `-R`.
        let mut rest = String::from("-");
        for c in t[1..].chars() {
            match c {
                'r' | 'R' => recursive = true,
                'f' => force = true,
                other => rest.push(other),
            }
        }
        if rest.len() > 1 {
            others.push(rest);
        }
        if i == at + 1 && t == "-rf" {
            already = true;
        }
    }
    if !(recursive && force) {
        return None;
    }
    if already && others.is_empty() && operands.len() + 2 == tokens.len() - at {
        return None;
    }
    let mut out: Vec<String> = tokens[..=at].to_vec();
    out.push("-rf".to_string());
    out.extend(others);
    out.extend(operands);
    Some(out)
}

/// A program named by its path, read by its name: `/usr/bin/kubectl …` as
/// `kubectl …`, `C:\tools\terraform.exe …` as `terraform …`. The head
/// resolver has always read it this way (`command_head`); the string rules
/// did not, so `/usr/local/bin/terraform destroy` and `/sbin/mkfs.ext4
/// /dev/sdb1` fell to the default past their hard stops (measured Oct 9,
/// 2026, v0.21.0). For DENY rules only, like a privilege wrapper (see
/// `Policy::evaluate`): `./ls` is whatever file sits there, and an allow
/// written for `ls *` must not admit it. `None` when the program is already
/// named by its name.
pub fn program_by_name(tokens: &[String]) -> Option<Vec<String>> {
    let first = tokens.first()?;
    if is_env_assignment(first) {
        return None;
    }
    let named_by_path =
        first.contains('/') || first.contains('\\') || first.to_ascii_lowercase().ends_with(".exe");
    if !named_by_path {
        return None;
    }
    let name = command_head(first);
    if name.is_empty() {
        return None;
    }
    let mut out = tokens.to_vec();
    out[0] = name;
    Some(out)
}

/// `FOO=bar` before a command name is an environment assignment, not the
/// command, and so are `FOO+=bar` and `FOO[1]=bar`. Guarded against paths that
/// merely contain `=`: the name half must be a plain identifier.
fn is_env_assignment(token: &str) -> bool {
    match token.split_once('=') {
        Some((name, _)) => {
            let name = name.strip_suffix('+').unwrap_or(name);
            let name = match name.split_once('[') {
                Some((name, place)) if place.ends_with(']') => name,
                _ => name,
            };
            !name.is_empty()
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                && !name.chars().next().is_some_and(|c| c.is_ascii_digit())
        }
        None => false,
    }
}

/// Does this command head delete things?
pub fn is_delete_command(head: &str) -> bool {
    matches!(
        head,
        "rm" | "rmdir" | "del" | "rd" | "unlink" | "remove-item" | "ri" | "git rm"
    )
}

/// The delete a command line performs, as `(head, at)`: the head the
/// targets belong to and the index of the token the targets follow. For
/// `rm` and its relatives that is `resolve_head`; for `git rm` it is the
/// two-word head `git rm` at the position of `rm`, so `git rm -r scratch`
/// names `scratch` the way `rm -r scratch` does. Issue #80: Claude Code
/// spelled a delete `git rm` five times out of five, and the gate read a
/// `git` command with no target - no preview, no insurance, no path rule.
/// `git rm --cached` removes from the index and leaves the file, and is not
/// a delete here. `None` when the command deletes nothing.
pub fn delete_head(tokens: &[String]) -> Option<(String, usize)> {
    // `git -C /x rm -r scratch` is `git rm -r scratch` in another directory;
    // the delete head is read off the stripped form, and the target index
    // is translated back to the caller's tokens.
    if let Some(stripped) = git_without_global_options(tokens) {
        let offset = tokens.len() - stripped.len();
        return delete_head(&stripped).map(|(h, at)| (h, if at > 0 { at + offset } else { at }));
    }
    let (head, at) = resolve_head(tokens)?;
    if head == "git" {
        let sub = tokens.get(at + 1)?;
        if sub != "rm" {
            return None;
        }
        if tokens[at + 2..].iter().any(|t| t == "--cached") {
            return None;
        }
        return Some(("git rm".to_string(), at + 1));
    }
    if is_delete_command(&head) {
        Some((head, at))
    } else {
        None
    }
}

/// Minimal tokenizer that respects single and double quotes. We cannot reuse
/// the policy normalizer here: it lowercases, and paths are case-sensitive on
/// every platform that matters for a delete.
/// Tokenizer shared with the target extractor, which needs the same splitting
/// the delete extractor uses so the two cannot disagree about where a
/// command's arguments begin.
pub fn tokenize_public(s: &str) -> Vec<String> {
    tokenize(s)
}

fn tokenize(s: &str) -> Vec<String> {
    tokenize_detailed(s).into_iter().map(|t| t.text).collect()
}

/// A token with the one fact quote-stripping destroys: whether its content
/// came from inside single quotes, where the shell expands nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tok {
    pub text: String,
    /// Every character of `text` arrived from inside single quotes.
    /// `'lit$SID'` keeps this; `x/$SID` and `"$SID"` do not (double quotes
    /// expand variables, so for this question they are the same as no
    /// quotes at all).
    pub single_quoted: bool,
    /// Char positions in `text` holding a `$` that reached the shell escaped.
    ///
    /// Consuming the backslash destroys the same evidence quote stripping
    /// does: after it, `"\$SID"` and `"$SID"` are one string and only one of
    /// them expands. The backslash cannot stay in `text` — a token that keeps
    /// it names a different file than `pg::shell_tokens` names, which is the
    /// divergence #50 is about — so where it stood travels beside the text,
    /// the same way `single_quoted` does.
    literal_dollars: Vec<usize>,
}

impl Tok {
    /// Does this token carry a glob the shell will expand (`*` or `?`
    /// outside single quotes)? A double-quoted `"*"` is not expanded by the
    /// shell either and reads as a glob here, which over-reports on a file
    /// literally named `*`: the conservative side (#84).
    pub fn has_glob(&self) -> bool {
        !self.single_quoted && self.text.chars().any(|c| c == '*' || c == '?')
    }

    /// Does this token carry a shell variable the gate cannot expand —
    /// `$NAME` or `${NAME}` outside single quotes and not escaped?
    ///
    /// Deliberately NOT a blanket dollar check. The r/ClaudeCode design
    /// review named the false positives a naive rule produces, and each is
    /// excluded here and pinned by a test:
    ///
    ///   `'lit$SID'`   single quotes never expand — a filename
    ///   `\$SID`       the backslash reaches the shell as an escape
    ///   `costs$5`     a digit after `$` is positional-parameter shaped; in
    ///                 a delete target it is overwhelmingly a filename
    ///
    /// A digit after the dollar is a positional parameter, not a price:
    /// `costs$5` expands to `costs` when `$5` is unset, exactly as `$SID`
    /// does. A filename that really contains a dollar reaches the shell
    /// escaped or single-quoted, and both are excluded above.
    ///
    /// Out of scope, deliberately: `$(...)` is command substitution, a
    /// different hazard; `%VAR%` is cmd, where an undefined name stays as
    /// literal text rather than collapsing to empty, so the failure class
    /// this detects — a path silently shrinking to its parent — does not
    /// arise there.
    pub fn has_unexpanded_var(&self) -> bool {
        if self.single_quoted {
            return false;
        }
        let chars: Vec<char> = self.text.chars().collect();
        for (i, c) in chars.iter().enumerate() {
            if *c != '$' {
                continue;
            }
            if i > 0 && chars[i - 1] == '\\' {
                continue;
            }
            // Same fact, for the spelling where the backslash did not
            // survive tokenization: `"\$SID"`.
            if self.literal_dollars.contains(&i) {
                continue;
            }
            if let Some(next) = chars.get(i + 1) {
                // A name, or a braced form: $SID, $_x, ${1}.
                //
                // And the positional and special parameters, which is how a
                // shell receives an argument: $1..$9, $@, $*, $#, and $?, $$,
                // $!, $0. anthropics/claude-code#82165 is the whole class in
                // one line - `find ... -exec sh -c "rm -rf \"$1\"/*" _ {} \;`
                // with $1 empty, which became `rm -rf /*` on a production
                // host. Before this, `$1` was read as a literal directory
                // name, so the preview resolved it, failed to find it, and
                // said "path does not exist - nothing to delete" about a
                // command that was about to empty the filesystem. The verdict
                // was already a hard stop; it is the preview that must not
                // reassure when it does not know.
                if next.is_ascii_alphanumeric()
                    || matches!(next, '_' | '{' | '@' | '*' | '#' | '?' | '$' | '!')
                {
                    return true;
                }
            }
        }
        false
    }
}

/// The components of a path after the last part of it the gate cannot read,
/// in order: `$(git rev-parse --show-toplevel)/.claude` ends in `.claude`,
/// `$ROOT/a/b` in `a` then `b`, `~other/.claude` in `.claude`, `%ROOT%\x` in
/// `x`. The component holding the unreadable part is not known at all, so
/// `$X/.cla*` and `$(pwd)` end in nothing (an empty list), and `..` right
/// after the unreadable part climbs into what is unknown and is dropped.
/// `None` when every part of the path is readable.
///
/// The unreadable parts are the ones `has_unexpanded_var`, `has_glob` and
/// the substitution check read: `$NAME`, `${…}`, the positional and special
/// parameters, `%NAME%`, `$( … )` to its matching parenthesis, a backtick
/// pair, `*` and `?`, and `~` naming another user's home. A single-quoted
/// token expands nothing and is readable throughout.
pub(crate) fn readable_end(t: &Tok) -> Option<Vec<String>> {
    readable_end_in(&t.text, t.single_quoted, &t.literal_dollars)
}

/// `readable_end` for a path with no token behind it: a redirect's target,
/// as the scanner hands it over with its quotes stripped. Read as unquoted.
pub(crate) fn readable_end_of(text: &str) -> Option<Vec<String>> {
    readable_end_in(text, false, &[])
}

fn readable_end_in(
    text: &str,
    single_quoted: bool,
    literal_dollars: &[usize],
) -> Option<Vec<String>> {
    let chars: Vec<char> = text.chars().collect();
    // Index just past the last unreadable part, and where that part began.
    let mut after: Option<usize> = None;
    let mut began = 0usize;
    let mut i = 0;
    let is_name = |c: &char| c.is_ascii_alphanumeric() || *c == '_';
    if chars.first() == Some(&'~') && !matches!(chars.get(1), None | Some('/') | Some('\\')) {
        // `~user`, `~-`, `~+`: up to the first separator.
        let end = chars
            .iter()
            .position(|c| *c == '/' || *c == '\\')
            .unwrap_or(chars.len());
        after = Some(end);
        i = end;
    }
    while i < chars.len() {
        let c = chars[i];
        let escaped = (i > 0 && chars[i - 1] == '\\') || literal_dollars.contains(&i);
        let next = chars.get(i + 1).copied();
        let end = match c {
            '$' if !escaped && next == Some('(') => {
                let mut depth = 0usize;
                let mut j = i + 1;
                loop {
                    match chars.get(j) {
                        // Unterminated: nothing after it can be read.
                        None => return Some(Vec::new()),
                        Some('(') => depth += 1,
                        Some(')') => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                    j += 1;
                }
                Some(j + 1)
            }
            '$' if !escaped && !single_quoted && next == Some('{') => Some(
                chars[i..]
                    .iter()
                    .position(|c| *c == '}')
                    .map(|p| i + p + 1)
                    .unwrap_or(chars.len()),
            ),
            '$' if !escaped && !single_quoted && next.as_ref().is_some_and(is_name) => {
                let mut j = i + 1;
                while chars.get(j).is_some_and(is_name) {
                    j += 1;
                }
                Some(j)
            }
            '$' if !escaped
                && !single_quoted
                && matches!(next, Some('@' | '*' | '#' | '?' | '$' | '!')) =>
            {
                Some(i + 2)
            }
            '`' => Some(
                chars[i + 1..]
                    .iter()
                    .position(|c| *c == '`')
                    .map(|p| i + p + 2)
                    .unwrap_or(chars.len()),
            ),
            '%' if !single_quoted => {
                // `%NAME%`, as `resolve::has_unexpanded_var` reads it.
                let name_len = chars[i + 1..].iter().take_while(|c| is_name(c)).count();
                match chars.get(i + 1 + name_len) {
                    Some('%') if name_len > 0 => Some(i + name_len + 2),
                    _ => None,
                }
            }
            '*' | '?' if !single_quoted => Some(i + 1),
            _ => None,
        };
        match end {
            Some(e) => {
                after = Some(e);
                began = i;
                i = e;
            }
            None => i += 1,
        }
    }
    let after = after?;
    let rest: String = chars[after..].iter().collect();
    // Up to the first separator is the rest of the component the unreadable
    // part sits in; the components after it are literal.
    let mut end: Vec<String> = Vec::new();
    // One unreadable part is not unknown: the variable a tool reads for its
    // own directory. `$CLAUDE_CONFIG_DIR/settings.json` is Claude Code's
    // settings file whatever the variable holds, so the path ends in
    // `.claude/settings.json`, the name every guard on that file is written
    // against (`protect::moved_name`).
    if let Some(name) = moved_directory(&chars, began, after) {
        end.push(name.to_string());
    }
    for comp in rest.split(['/', '\\']).skip(1) {
        match comp {
            "" | "." => {}
            ".." => {
                end.pop();
            }
            c => end.push(c.to_string()),
        }
    }
    Some(end)
}

/// The default name of the directory that `chars[began..after]` names, when
/// that part is the whole of its component and is a variable a tool reads
/// for its own directory: `$NAME`, `${NAME}` (with a default after it or
/// not), `%NAME%`, and PowerShell's `$env:NAME`.
fn moved_directory(chars: &[char], began: usize, after: usize) -> Option<&'static str> {
    let sep = |at: usize| matches!(chars.get(at), None | Some('/') | Some('\\'));
    if began > 0 && !matches!(chars.get(began - 1), Some('/') | Some('\\')) {
        return None;
    }
    let part: String = chars[began..after].iter().collect();
    let is_name = |c: &char| c.is_ascii_alphanumeric() || *c == '_';
    let name: String = if let Some(braced) = part.strip_prefix("${") {
        braced.chars().take_while(is_name).collect()
    } else if part.len() > 2 && part.starts_with('%') && part.ends_with('%') {
        part[1..part.len() - 1].to_string()
    } else if part.eq_ignore_ascii_case("$env") && chars.get(after) == Some(&':') {
        // `$env:NAME`: the name runs from the colon to the separator.
        let name: String = chars[after + 1..]
            .iter()
            .take_while(|c| is_name(c))
            .collect();
        if !sep(after + 1 + name.chars().count()) {
            return None;
        }
        return crate::protect::moved_name(&name);
    } else {
        part.strip_prefix('$')?.to_string()
    };
    if !sep(after) {
        return None;
    }
    crate::protect::moved_name(&name)
}

/// `end`, the known end of a directory, after a relative `path` from it:
/// `.claude` then `sub` is `.claude/sub`; `.claude` then `../x` is `x`; a
/// `..` past the start climbs into the unknown and is dropped, so `.claude`
/// then `../../x` is `x` too, under a directory as unknown as before.
pub(crate) fn join_end(end: &[String], path: &str) -> Vec<String> {
    let mut out: Vec<String> = end.to_vec();
    let p = path.trim().trim_matches('"').trim_matches('\'');
    for comp in p.split(['/', '\\']) {
        match comp {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            c => out.push(c.to_string()),
        }
    }
    out
}

/// `toks` with an unquoted command substitution kept as the one word it is
/// to the shell: `$(git rev-parse --show-toplevel)/.claude` splits on its
/// spaces into three tokens, and `cd` read them as `cd a b`, which it
/// cannot follow. Tokens are joined, with the space put back, from one
/// opening `$(` or backtick to the token that closes it; a substitution
/// that never closes takes the rest. Only `cd`'s argument is read this way
/// so far: the other readers see the tokens they always did.
pub(crate) fn merge_substitutions(toks: Vec<Tok>) -> Vec<Tok> {
    fn open_after(text: &str, mut depth: usize, mut ticks: usize) -> (usize, usize) {
        let chars: Vec<char> = text.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            match chars[i] {
                '$' if chars.get(i + 1) == Some(&'(') => {
                    depth += 1;
                    i += 1;
                }
                '(' if depth > 0 => depth += 1,
                ')' if depth > 0 => depth -= 1,
                '`' => ticks ^= 1,
                _ => {}
            }
            i += 1;
        }
        (depth, ticks)
    }
    let mut out: Vec<Tok> = Vec::new();
    let mut open: Option<(usize, usize)> = None;
    for t in toks {
        if let Some((depth, ticks)) = open {
            let last = out.last_mut().expect("an open token was pushed");
            let shift = last.text.chars().count() + 1;
            last.text.push(' ');
            last.text.push_str(&t.text);
            last.single_quoted = false;
            last.literal_dollars
                .extend(t.literal_dollars.iter().map(|i| i + shift));
            let (depth, ticks) = open_after(&t.text, depth, ticks);
            open = (depth > 0 || ticks > 0).then_some((depth, ticks));
            continue;
        }
        let (depth, ticks) = if t.single_quoted {
            (0, 0)
        } else {
            open_after(&t.text, 0, 0)
        };
        open = (depth > 0 || ticks > 0).then_some((depth, ticks));
        out.push(t);
    }
    out
}

/// `tokenize`, keeping provenance instead of discarding it. The `text` field
/// of every token is byte-identical to what `tokenize` returns — consumers
/// like `resolve_head` see exactly the strings they always did.
pub(crate) fn tokenize_detailed(s: &str) -> Vec<Tok> {
    tokenize_inner(s, false)
}

/// The words as the shell hands them to the program, an empty quoted word
/// (`''`, `""`) among them. The readings that parse a program's own options
/// count it: in `ssh-keygen -t ed25519 -N '' -f ~/.ssh/id_ed25519` the
/// empty word is `-N`'s value and `-f` names the key, where without it
/// `-N` took `-f` and the key was read as nothing (Dec 2026: asked, and
/// run in observe mode, where `-N secret` was refused). Rule matching
/// reads `tokenize`, which leaves the empty words out.
pub fn tokenize_words(s: &str) -> Vec<String> {
    tokenize_inner(s, true)
        .into_iter()
        .map(|t| t.text)
        .collect()
}

fn tokenize_inner(s: &str, keep_empty: bool) -> Vec<Tok> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    // A quote opened in this word: `''` is a word of its own, empty.
    let mut quoted_here = false;
    // True until the first character arrives from outside single quotes.
    // An empty token never gets pushed, so the initial value only ever
    // reaches `out` alongside at least one single-quoted character.
    let mut all_single = true;
    let mut literal_dollars: Vec<usize> = Vec::new();
    // A command substitution is one word with what follows it, as the shell
    // reads it: `$(echo ~)/.claude` is one operand, and a space inside it
    // splits nothing (0.28.0; it was read as `$(echo` and `~)/.claude`).
    let mut depth = 0usize;
    let mut backquoted = false;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match (quote, c) {
            // Inside double quotes a backslash escapes `"`, `\`, `$`, a
            // backtick and a newline, so `"a\"b"` is the one argument `a"b`
            // and the quote it hides closes nothing. Adopting that is #50:
            // until v0.17 the backslash was literal here, so the preview
            // resolved `a\b` while the backup engine copied `a"b` — one
            // delete, two filenames, and the resolved-path policy layer
            // reading the preview's. `pg::shell_tokens` reads the same rule,
            // and the two move together.
            //
            // Before any other character the backslash stays, as it does in
            // bash. Both lexers used to drop it, which made `"a\nb"` into
            // `anb` and every quoted Windows path into another name:
            // `rm "C:\Users\me\x"` was previewed as `C:Usersmex`, "nothing
            // to delete", and the copy aside found nothing to copy, while
            // Git Bash, cmd and PowerShell all delete `C:\Users\me\x`.
            (Some('"'), '\\') => {
                all_single = false;
                match chars.next() {
                    // A line continuation: both go.
                    Some('\n') => {}
                    Some(next @ ('"' | '\\' | '$' | '`')) => {
                        if next == '$' {
                            // Only walked when an escaped `$` actually
                            // arrives, which keeps the count off the hot path.
                            literal_dollars.push(cur.chars().count());
                        }
                        cur.push(next);
                    }
                    Some(next) => {
                        cur.push('\\');
                        cur.push(next);
                    }
                    None => cur.push('\\'),
                }
            }
            (Some(q), ch) if ch == q => quote = None,
            (Some(q), ch) => {
                if q != '\'' {
                    all_single = false;
                }
                cur.push(ch);
            }
            (None, '"') | (None, '\'') => {
                quote = Some(c);
                quoted_here = true;
            }
            (None, '$') if chars.peek() == Some(&'(') => {
                all_single = false;
                depth += 1;
                cur.push('$');
                cur.push('(');
                chars.next();
            }
            (None, '(') if depth > 0 => {
                depth += 1;
                cur.push('(');
            }
            (None, ')') if depth > 0 => {
                depth -= 1;
                cur.push(')');
            }
            (None, '`') => {
                all_single = false;
                backquoted = !backquoted;
                cur.push('`');
            }
            (None, ch) if ch.is_whitespace() && (depth > 0 || backquoted) => {
                cur.push(ch);
            }
            (None, ch) if ch.is_whitespace() => {
                if !cur.is_empty() || (keep_empty && quoted_here) {
                    out.push(Tok {
                        text: std::mem::take(&mut cur),
                        single_quoted: all_single,
                        literal_dollars: std::mem::take(&mut literal_dollars),
                    });
                }
                all_single = true;
                quoted_here = false;
            }
            (None, ch) => {
                all_single = false;
                cur.push(ch);
            }
        }
    }
    if !cur.is_empty() || (keep_empty && quoted_here) {
        out.push(Tok {
            text: cur,
            single_quoted: all_single,
            literal_dollars,
        });
    }
    out
}

// ---------------------------------------------------------------------------
// path resolution
// ---------------------------------------------------------------------------

/// Resolve a path as written into something the filesystem understands.
///
/// The Git Bash case is load-bearing: `/c/Users/x` looks like an absolute Unix
/// path and is really `C:\Users\x`. That exact conversion is what the incident
/// turned on — the agent wrote to `/c/Users/harih` believing it was a stray
/// directory, when on Windows it resolves to the real profile.
/// Resolve a raw target against an explicit base directory.
///
/// v0.16, decision #48's sibling: the base is a parameter, never the process
/// cwd. A hook runs in whatever directory the harness spawned it in, which is
/// not the directory the agent's command runs in — resolving a relative target
/// against the wrong base silently found nothing and took no backup (the
/// documented Cursor no-backup case). The payload carries the real cwd; every
/// caller threads it here.
/// What a glob in the LAST component of `pattern` matches on disk, in name
/// order, the way the shell would expand it (dotfiles are not matched by a
/// bare `*`, as in bash). `None` when a glob sits in an earlier component
/// (`/srv/*/logs`), which this does not expand; `Some(empty)` when nothing
/// matches. Only the delete preview reads it so far: the insurance plans
/// from the path as written and takes no copy for a glob, and the preview
/// says so, so the two agree (#61).
pub fn expand_glob(pattern: &Path) -> Option<Vec<PathBuf>> {
    let is_glob = |s: &str| s.contains('*') || s.contains('?');
    let name = pattern.file_name()?.to_string_lossy().to_string();
    let parent = pattern.parent()?;
    if !is_glob(&name) || is_glob(&parent.to_string_lossy()) {
        return None;
    }
    let dir = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Some(Vec::new());
    };
    let pattern_norm = name.replace('?', "*");
    let mut found: Vec<PathBuf> = entries
        .flatten()
        .filter(|e| {
            let n = e.file_name().to_string_lossy().to_string();
            // A dotfile is matched only by a pattern that starts with a
            // dot, as in bash.
            let hidden = n.starts_with('.') && !name.starts_with('.');
            !hidden && crate::policy::wildcard_match(&pattern_norm, &n)
        })
        .map(|e| e.path())
        .collect();
    found.sort();
    Some(found)
}

pub fn resolve_path_in(raw: &str, cwd: &Path) -> PathBuf {
    let s = raw.trim().trim_matches('"').trim_matches('\'');
    // What a program of Git Bash's calls the folder it runs in.
    if cfg!(windows) && s.starts_with("/proc/") {
        let there = by_the_process(PathBuf::from(s), cwd);
        if there != Path::new(s) {
            return normalise(there);
        }
    }
    let plain = cfg!(windows)
        .then_some(s)
        .and_then(|s| plain_windows_path(s, std::env::var("COMPUTERNAME").ok().as_deref()));
    let s = plain.as_deref().unwrap_or(s);

    // WSL's spelling of a drive, on Windows only.
    if let Some(drive) = wsl_drive(s, cfg!(windows)) {
        return drive;
    }
    // Git Bash / MSYS: /c/... -> C:\...
    //
    // Only when that drive actually exists. A single-letter first segment is
    // NOT proof of a drive — `/usr/local/lib` would otherwise resolve to
    // `C:/usr/local/lib`, which is both wrong and dangerous in a tool that
    // reports blast radius. One stat call turns a guess into a fact.
    if let Some(rest) = s.strip_prefix('/') {
        if let Some((drive, tail)) = split_drive(rest) {
            let root = format!("{}:\\", drive.to_ascii_uppercase());
            if Path::new(&root).exists() {
                return PathBuf::from(format!("{}{}", root, tail.replace('/', "\\")));
            }
        }
    }
    // ~ expansion
    if s == "~" || s.starts_with("~/") || s.starts_with("~\\") {
        if let Some(home) = home_dir() {
            let tail = s.trim_start_matches('~').trim_start_matches(['/', '\\']);
            return if tail.is_empty() {
                home
            } else {
                home.join(tail)
            };
        }
    }

    let p = PathBuf::from(s);
    let joined = if p.is_absolute() { p } else { cwd.join(p) };
    let joined = normalise(by_the_process(joined, cwd));
    match plain_mac_path(&joined).filter(|_| cfg!(target_os = "macos")) {
        Some(plain) => plain,
        None => joined,
    }
}

/// `s` as the path it is on Windows, where it is spelled by another name the
/// system takes for it: `\\?\C:\x`, `\\.\C:\x`, `\\localhost\C$\x`, and
/// `x.`, `x ` and `x::$DATA` for a file `x`. `None` where it is spelled
/// plainly. Until 0.30.4 the rules about the home directory's own files
/// (`~/.npmrc`) knew none of these.
fn plain_windows_path(s: &str, computer: Option<&str>) -> Option<String> {
    let given = s.replace('/', "\\");
    let mut path = given.clone();
    let device = |path: &str| {
        let device = [r"\\?\", r"\\.\", r"\??\"];
        let rest = device.iter().find_map(|d| path.strip_prefix(d))?;
        Some(
            match rest
                .get(..4)
                .filter(|unc| unc.eq_ignore_ascii_case(r"UNC\"))
            {
                Some(_) => format!(r"\\{}", &rest[4..]),
                None => rest.to_string(),
            },
        )
    };
    if let Some(rest) = device(&path) {
        path = rest;
    }
    // Of a share this machine has of a drive of its own.
    let shared = path.strip_prefix(r"\\").and_then(|rest| {
        let (host, rest) = rest.split_once('\\')?;
        let here = ["localhost", "127.0.0.1", "::1", "--1.ipv6-literal.net"];
        let here = here.into_iter().chain(computer);
        let ours = here.into_iter().any(|name| host.eq_ignore_ascii_case(name));
        let (drive, rest) = rest.split_once('$').filter(|_| ours)?;
        (drive.len() == 1).then(|| format!("{drive}:{rest}"))
    });
    let path = shared.unwrap_or(path);
    let of_a_drive = path.as_bytes().get(1) == Some(&b':');
    let (drive, rest) = path.split_at(if of_a_drive { 2 } else { 0 });
    let parts = rest.split('\\').map(|part| {
        // A stream of the file, `$DATA` of which is what it holds.
        let file = part.split(':').next().unwrap_or(part);
        match file.trim_end_matches(['.', ' ']) {
            "" => file,
            kept => kept,
        }
    });
    let path = format!("{drive}{}", parts.collect::<Vec<_>>().join("\\"));
    (path != given).then_some(path)
}

/// `path` by the name the rules have for it on a Mac, where it is spelled by
/// the one of the volume it is on or of what `/etc` leads to.
fn plain_mac_path(path: &Path) -> Option<PathBuf> {
    let on_the_volume = path.strip_prefix("/System/Volumes/Data").ok();
    let path = match on_the_volume {
        Some(rest) => Path::new("/").join(rest),
        None => path.to_path_buf(),
    };
    match path.strip_prefix("/private/etc") {
        Ok(rest) => Some(Path::new("/etc").join(rest)),
        Err(_) => on_the_volume.map(|_| path),
    }
}

/// `path` with Linux' names for a program's own folders read as the ones they
/// are: `/proc/self/cwd` is where it runs, and `/proc/self/root` is `/`. The
/// link itself says where the gate runs. Until 0.30.4 it was asked, so `cd ~
/// && echo x > /proc/self/cwd/.npmrc` was a write to a file of the project.
fn by_the_process(path: PathBuf, cwd: &Path) -> PathBuf {
    let Ok(rest) = path.strip_prefix("/proc") else {
        return path;
    };
    let mut parts = rest.components();
    let mut next = || {
        parts
            .next()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
    };
    let mut name = match next().as_deref() {
        Some("self" | "thread-self") => next(),
        _ => return path,
    };
    if name.as_deref() == Some("task") {
        next();
        name = next();
    }
    match name.as_deref() {
        Some("cwd") => cwd.join(parts.as_path()),
        Some("root") => Path::new("/").join(parts.as_path()),
        _ => path,
    }
}

/// Where the system finds `raw`, when a `..` in it stands behind a link: that
/// is above what the link leads to, and not above the link. With `l` a link
/// to `/etc/ssh`, `l/../hosts` is `/etc/hosts`, where `resolve_path_in` says
/// it is `hosts` beside the link. `None` where both are one place. `real`
/// says where a path is once its links are followed.
pub fn behind_links(raw: &str, cwd: &Path, real: &dyn Fn(&Path) -> PathBuf) -> Option<PathBuf> {
    let s = raw.trim().trim_matches('"').trim_matches('\'');
    if !s.contains("..") {
        return None;
    }
    let at_home = s.starts_with("~/") || s.starts_with("~\\");
    let (mut at, rest) = match home_dir().filter(|_| at_home) {
        Some(home) => (home, &s[2..]),
        None => (cwd.to_path_buf(), s),
    };
    let mut moved = false;
    for part in Path::new(rest).components() {
        match part {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                let there = real(&at);
                let above = there.parent().unwrap_or(&there).to_path_buf();
                moved |= at.parent().is_some_and(|beside| real(beside) != above);
                at = above;
            }
            // A whole path starts over.
            other => at.push(other),
        }
    }
    moved.then_some(at)
}

/// Collapse `.` and `..` components lexically.
///
/// `canonicalize` is not an option here: the target may legitimately not exist
/// ("nothing to delete" is a valid preview), and on Windows it returns `\\?\`
/// verbatim paths that read badly in output meant for a human deciding whether
/// to approve.
///
/// Found by live testing: `./target` resolved to
/// `C:\Users\User\ycdemo2\./target`, which `is_inside` then judged to be
/// OUTSIDE the project root — a false alarm on the most ordinary delete there
/// is. A warning that fires on `rm -rf ./target` is a warning nobody reads.
pub(crate) fn normalise(p: PathBuf) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Prefix(pre) => out.push(pre.as_os_str()),
            Component::RootDir => {
                // Pushing "\\" onto a PathBuf holding "C:" would CLOBBER the
                // prefix — PathBuf::push treats a rooted component as a fresh
                // absolute path. Append at the OsString level instead so
                // "C:" + root becomes "C:\\" rather than "\\".
                let mut buf = out.into_os_string();
                buf.push(std::path::MAIN_SEPARATOR.to_string());
                out = PathBuf::from(buf);
            }
            Component::Normal(n) => out.push(n),
        }
    }
    out
}

/// `/mnt/c/...`, WSL's spelling of a Windows drive, as the drive it names:
/// `C:\...`. Only `on_windows`, where it has been read so since v0.14.0. On
/// Linux, WSL included, `/mnt/c` is a directory like any other and stays as
/// written: rewritten into `C:\...` it existed nowhere, so a delete under it
/// was previewed as "does not exist", a delete or an overwrite there took no
/// copy, and a pattern under it opened into nothing for the path rules.
/// Measured Nov 29, 2026, on Ubuntu-24.04 in WSL: an `rm` of a file Claude
/// Code had just written to `/mnt/c/.../target/patches` was previewed as not
/// existing.
fn wsl_drive(s: &str, on_windows: bool) -> Option<PathBuf> {
    if !on_windows {
        return None;
    }
    let (drive, tail) = split_drive(s.strip_prefix("/mnt/")?)?;
    Some(PathBuf::from(format!(
        "{}:\\{}",
        drive.to_ascii_uppercase(),
        tail
    )))
}

/// Whether `raw` names a folder of Git Bash's own on Windows: `/etc`, `/usr`
/// and `/tmp` stand where it is installed, or where it was told, and not on
/// the drive. What is in one is not known here.
pub fn is_git_bashs_own(raw: &str, on_windows: bool) -> bool {
    let s = raw.trim().trim_matches(['"', '\'']);
    let drive = |rest: &str| split_drive(rest).is_some() || wsl_drive(s, on_windows).is_some();
    let below = s.strip_prefix('/');
    on_windows && below.is_some_and(|rest| !rest.starts_with(['/', '\\']) && !drive(rest))
}

/// "c/Users/x" -> ("c", "Users/x"); returns None when there's no leading
/// single-letter segment to treat as a drive.
fn split_drive(s: &str) -> Option<(&str, &str)> {
    let mut parts = s.splitn(2, '/');
    let head = parts.next()?;
    if head.len() != 1 || !head.chars().next()?.is_ascii_alphabetic() {
        return None;
    }
    Some((head, parts.next().unwrap_or("")))
}

pub(crate) fn home_dir() -> Option<PathBuf> {
    std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .ok()
        .map(PathBuf::from)
}

/// The home directory by its real name and by the one it is given
/// (`home_dir`), where the two differ: a home under a Mac's `/var` or `/tmp`
/// is under `/private`, `/home` leads to `/var/home` on Fedora's atomic
/// desktops, and on GitHub's Windows machines `C:\Users\RUNNER~1` is
/// `C:\Users\runneradmin`. What a program prints of the home (`realpath ~`,
/// `pwd -P`) and where a link to it leads are spelled by its real name, and
/// a rule names it by the given one (`~/.npmrc`). `None` where they are one.
///
/// Found once for each value the environment gives: every path a command
/// touches is read by it, and the real name is a call to the system.
pub(crate) fn home_by_its_real_name() -> Option<(PathBuf, PathBuf)> {
    type Seen = Option<(PathBuf, Option<(PathBuf, PathBuf)>)>;
    thread_local! {
        static SEEN: std::cell::RefCell<Seen> = const { std::cell::RefCell::new(None) };
    }
    let given = home_dir().filter(|home| home.is_absolute())?;
    SEEN.with(|seen| {
        let mut seen = seen.borrow_mut();
        if let Some((_, named)) = seen.as_ref().filter(|(at, _)| *at == given) {
            return named.clone();
        }
        let real = real_path(&given);
        let named = (real != given).then(|| (real, given.clone()));
        *seen = Some((given, named.clone()));
        named
    })
}

// ---------------------------------------------------------------------------
// signals
// ---------------------------------------------------------------------------

/// Whether `path` is a file whose content can be read without waiting on
/// anything: a regular file, or a link to one. A named pipe, a socket or a
/// device is not: opening a pipe nothing writes to waits for ever, and the
/// gate would hold the call past the harness's own timeout (0.29.0; until
/// then `git apply x.patch`, with `x.patch` made by `mkfifo`, held the hook
/// until the harness gave up).
pub fn plain_file(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|m| m.is_file())
}

/// Is `target` inside `root`?
///
/// Both sides go through `for_compare` so they are always in the same form.
/// Found by live testing: the root always canonicalizes (it exists), while a
/// target that does not exist yet falls back to its lexical path — on Windows
/// that meant comparing `C:\...\build` against `\\?\C:\...`, which never
/// matches, so an ordinary in-project delete was reported as OUTSIDE.
pub fn is_inside(target: &Path, root: &Path) -> bool {
    let t = for_compare(target);
    let r = for_compare(root);
    t.starts_with(&r)
}

/// Put a path into a form two paths can actually be compared in: canonicalized
/// when possible, with Windows' `\\?\` verbatim prefix stripped, and
/// case-folded on platforms with case-insensitive filesystems.
///
/// CANONICALIZES THE DEEPEST EXISTING ANCESTOR, not just the path itself.
/// `canonicalize` fails on a path that does not exist yet, and the old
/// fallback returned the raw lexical path - so comparing an existing root
/// against a not-yet-created child put the two sides in DIFFERENT forms
/// whenever any ancestor was a symlink. `is_inside` then answered false for a
/// child that is plainly inside its parent.
///
/// Found by CI (2026-08-16) on all three runners while two developer machines
/// passed: GitHub's runners reach the temp directory through a symlink and
/// `/tmp` here does not. Reproduced locally by pointing a root at a symlink -
/// child absent, is_inside false; child created, is_inside true. Same path,
/// two answers, decided by whether the target had been created yet, which is
/// exactly backwards for a tool that judges commands BEFORE they run.
///
/// Real-world reach, not just tests: macOS `/tmp` and `/var` are symlinks,
/// as are plenty of home directories on shared mounts. Any project reached
/// through one made every not-yet-created target read as outside the project.
fn for_compare(p: &Path) -> PathBuf {
    let c = canonical_prefix(p);
    let s = c.to_string_lossy().to_string();
    let s = s.strip_prefix(r"\\?\").unwrap_or(&s).to_string();
    if cfg!(windows) {
        PathBuf::from(s.to_lowercase())
    } else {
        PathBuf::from(s)
    }
}

/// `p` where it really is: each link on its way followed, as much of it as
/// exists canonicalized and the rest put back, without Windows' `\\?\`
/// prefix. The form `is_inside` compares in, in its own case.
pub fn real_path(p: &Path) -> PathBuf {
    let c = canonical_prefix(p);
    let s = c.to_string_lossy().to_string();
    match s.strip_prefix(r"\\?\") {
        Some(rest) => PathBuf::from(rest),
        None => c,
    }
}

/// Canonicalize as much of `p` as exists, then re-append the rest.
///
/// Walks up to the deepest ancestor that exists, canonicalizes THAT, and
/// rejoins the components below it. A path that exists entirely canonicalizes
/// entirely, as before; one that does not still gets its real prefix, so two
/// paths under the same root always compare in the same form.
fn canonical_prefix(p: &Path) -> PathBuf {
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = p.to_path_buf();
    loop {
        if let Ok(c) = cur.canonicalize() {
            let mut out = c;
            for part in tail.iter().rev() {
                out.push(part);
            }
            return out;
        }
        match (cur.file_name(), cur.parent()) {
            (Some(name), Some(parent)) => {
                tail.push(name.to_os_string());
                cur = parent.to_path_buf();
            }
            // Nothing along the path exists (or we reached the root without
            // finding anything): the lexical form is the best answer there is.
            _ => return p.to_path_buf(),
        }
    }
}

/// Does this path resolve to a user profile — either the current user's home,
/// or a sibling under the same parent (`C:\Users\someone`, `/home/someone`)?
///
/// The sibling case matters: an agent operating on a mistyped path may land on
/// a profile that isn't the one running the agent.
pub fn is_user_profile(p: &Path) -> bool {
    if let Some(home) = home_dir() {
        if p == home {
            return true;
        }
        if let Some(parent) = home.parent() {
            // Same depth, same parent → a sibling profile.
            if p.parent() == Some(parent) && p.components().count() == home.components().count() {
                return true;
            }
        }
    }
    // Fallback for the common shapes when HOME is unset.
    let s = p.to_string_lossy().replace('\\', "/").to_lowercase();
    let depth = s.trim_end_matches('/').matches('/').count();
    (s.contains("/users/") && depth <= 2) || (s.starts_with("/home/") && depth == 2)
}

pub fn is_filesystem_root(p: &Path) -> bool {
    p.parent().is_none()
        || matches!(
            p.to_string_lossy().as_ref(),
            "/" | "C:\\" | "c:\\" | "C:/" | "c:/"
        )
}

/// Sensitive entries one level under the target. One directory read — no walk.
fn sensitive_children(dir: &Path) -> Vec<(String, &'static str)> {
    let mut found = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return found;
    };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if let Some(what) = sensitive_name(&name) {
            found.push((name, what));
        }
    }
    found.sort();
    found.dedup_by(|a, b| a.0 == b.0);
    found
}

/// What a file or directory named `name` holds, when the name is one of
/// `SENSITIVE`, in any casing, or one of them with more after a `.` or a
/// `_`: `.env.local`, `credentials.json`, `id_rsa_work`.
///
/// Until #12 any name that merely began with one counted, in that casing
/// only, so `.gitignore` and `.github` were "git history" and
/// `.dockerignore` was "Docker credentials" in the delete preview's
/// warning, and would have been in what a copy writes over.
pub fn sensitive_name(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    SENSITIVE.iter().find_map(|(needle, what)| {
        let more = lower.strip_prefix(needle)?;
        (more.is_empty() || more.starts_with(['.', '_'])).then_some(*what)
    })
}

pub struct Scan {
    pub files: usize,
    pub dirs: usize,
    /// True when we stopped early — the real number is larger than `files`.
    pub capped: bool,
    /// Links among the entries counted in `files`, never followed (#7).
    pub links: usize,
    /// The first of them, for the preview to name.
    pub first_link: Option<PathBuf>,
}

/// What a delete whose target is a link reaches (#7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkReach {
    /// The target is not a link.
    NotALink,
    /// The delete removes the link itself; it points to this.
    TheLink(PathBuf),
    /// The delete resolves the link and reaches the directory behind it.
    Through(PathBuf),
    /// The command's handling of links has not been measured, so the delete
    /// is taken to reach what the link points to (`behind`), the way every
    /// link was counted and judged before links were named.
    Unmeasured { to: PathBuf, behind: PathBuf },
}

/// The commands measured to remove a link without following it: `rm`, and
/// `unlink` and `git rm`, which have no way to follow one. On unix only:
/// what `rm` is in a Windows shell, and what `del`, `rd` and `Remove-Item` do
/// with a junction, has not been measured.
fn removes_links_unfollowed(head: &str) -> bool {
    cfg!(unix) && matches!(head, "rm" | "unlink" | "git rm")
}

/// `rm -r old/link` removes the link; `rm -r old/link/` resolves it first and
/// removes what it points to. Measured on GNU coreutils 9.4 (Nov 24, 2026):
/// the folder behind the link was emptied by the second and untouched by the
/// first, which is also what POSIX asks of `rm`. The trailing slash is the
/// whole difference, and `resolve_path_in` collapses it, so it is read here
/// from the token as written.
///
/// Any other command, and any command on Windows, is `Unmeasured` when the
/// link leads somewhere: the preview counts and the insurance copies what it
/// points to, which over-insures a delete that only removes the link and
/// never under-insures one that follows it. A link that leads nowhere is
/// only a link, whoever deletes it.
pub fn link_reach(head: &str, raw: &str, resolved: &Path) -> LinkReach {
    let Ok(meta) = std::fs::symlink_metadata(resolved) else {
        return LinkReach::NotALink;
    };
    if !meta.file_type().is_symlink() {
        return LinkReach::NotALink;
    }
    let to = std::fs::read_link(resolved).unwrap_or_default();
    let Ok(behind) = std::fs::canonicalize(resolved) else {
        return LinkReach::TheLink(to);
    };
    if !removes_links_unfollowed(head) {
        return LinkReach::Unmeasured { to, behind };
    }
    let written = raw.trim().trim_matches('"').trim_matches('\'');
    if written.ends_with('/') && behind.is_dir() {
        LinkReach::Through(behind)
    } else {
        LinkReach::TheLink(to)
    }
}

/// Recursive count under a hard budget on files AND wall-clock time.
///
/// This runs inside a hook with an agent waiting on the other end, so an
/// unbounded walk is not an option: a cold network drive or a node_modules
/// tree would hang the gate. Capping is honest as long as the output says it
/// was capped — and for the decision at hand, "5,000+" is just as decisive as
/// an exact number. Nobody deletes five thousand files by accident and calls
/// it a stray folder.
pub fn scan_budgeted(root: &Path) -> Scan {
    let start = Instant::now();
    let mut files = 0usize;
    let mut dirs = 0usize;
    let mut links = 0usize;
    let mut first_link: Option<PathBuf> = None;
    let mut stack = vec![root.to_path_buf()];

    if root.is_file() {
        return Scan {
            files: 1,
            dirs: 0,
            capped: false,
            links: 0,
            first_link: None,
        };
    }

    while let Some(dir) = stack.pop() {
        // Budget check at the pop bounds long runs of small directories…
        if files >= MAX_FILES || start.elapsed() > MAX_TIME {
            return Scan {
                files,
                dirs,
                capped: true,
                links,
                first_link,
            };
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue; // unreadable subtree — count what we can, stay silent
        };
        dirs += 1;
        for e in entries.flatten() {
            // …and the check HERE bounds one large directory. Until v0.16 the
            // budget was only consulted between directories, so a single big
            // dir ran to completion: thousands of symlink_metadata calls with
            // no way to stop. On a filesystem where each stat costs
            // milliseconds — WSL2 with Windows drives mounted was the field
            // case — that turned a 300ms budget into 5.8–7.1 measured seconds,
            // blew the doctor probe's 2s timeout, and a correctly gated setup
            // reported "registered but NOT firing". hook_configured inverted:
            // red over a gated session. It also let a flat directory of 6,000
            // files overrun MAX_FILES and return capped:false. Reported by
            // Tim Schipper. The residue, stated: a budget can only act BETWEEN
            // syscalls — one genuinely hung stat (dead network mount) is the
            // OS's to interrupt, not ours.
            if files >= MAX_FILES || start.elapsed() > MAX_TIME {
                return Scan {
                    files,
                    dirs,
                    capped: true,
                    links,
                    first_link,
                };
            }
            // symlink_metadata: do NOT follow links. Following them would both
            // inflate the count and risk walking out of the target entirely
            // (see the junction-traversal issue).
            match e.path().symlink_metadata() {
                Ok(m) if m.is_dir() => stack.push(e.path()),
                Ok(m) => {
                    files += 1;
                    if m.file_type().is_symlink() {
                        links += 1;
                        first_link.get_or_insert_with(|| e.path());
                    }
                }
                Err(_) => {}
            }
        }
    }
    Scan {
        files,
        dirs,
        capped: false,
        links,
        first_link,
    }
}

/// How much of the disk one command's reading may walk when it has to know
/// what a tree HOLDS rather than how big it is (`files_under`): the delete
/// preview's budget, counted across every tree the command names.
///
/// The time is time spent walking, not time since the reading began: a
/// reading that asks git first (`resolve::undone_by_git`) waits on a
/// process or three before it walks anything, on Windows for longer than
/// the whole budget, and a clock started at the top would have stopped the
/// walk before its first file.
pub struct WalkBudget {
    walked: std::time::Duration,
    files: usize,
    /// True once a walk stopped early: there are files nobody read.
    pub capped: bool,
}

impl WalkBudget {
    pub fn new() -> Self {
        Self {
            walked: std::time::Duration::ZERO,
            files: 0,
            capped: false,
        }
    }

    /// Is the budget gone, `this_walk` into the walk that is asking?
    fn spent(&self, this_walk: Instant) -> bool {
        self.files >= MAX_FILES || self.walked + this_walk.elapsed() > MAX_TIME
    }
}

#[cfg(test)]
impl WalkBudget {
    /// A budget with nothing left: a walk under it reads no file.
    pub fn spent_for_tests() -> Self {
        Self {
            walked: std::time::Duration::ZERO,
            files: MAX_FILES,
            capped: false,
        }
    }
}

impl Default for WalkBudget {
    fn default() -> Self {
        Self::new()
    }
}

/// The files under `root`, each as its path below `root` with `/` between
/// the components: what `rm -r root` takes with it and what `cp -r root
/// dest` lands (`resolve::command_contents`).
///
/// Breadth first, and in each directory the dot-named entries before the
/// rest: the files a path rule names (`.claude/settings.json`, `.env`) sit
/// near the top of a tree, and under a budget what is read first is what is
/// read. A directory a build rebuilds and `.git` are not entered: what they
/// hold is not the project's own (a dependency's `.env` is nobody's
/// credentials), and they are where the budget would go. Nor is a checkout
/// of its own below the root (`is_checkout`): a worktree under
/// `.claude/worktrees`, a clone in `vendor/`. Its files are that checkout's,
/// its `.claude/settings.json` gates sessions that run there, and it comes
/// and goes whole. A link is an entry, never followed. When the budget runs
/// out the walk stops and says so in `budget.capped`; the rest of the tree
/// was not read.
pub fn files_under(root: &Path, budget: &mut WalkBudget) -> Vec<String> {
    walk_files(root, budget, false)
}

/// Every file under `root`, the same walk as `files_under` but into every
/// directory: what a copy of the tree writes over where it lands (#12). A
/// file written over is lost whatever made it, a build or a person, and
/// wherever it is; only inside the project is a rebuilt directory known to
/// be rebuilt (`reproducible_within`). A link is still an entry, never
/// followed.
pub fn every_file_under(root: &Path, budget: &mut WalkBudget) -> Vec<String> {
    walk_files(root, budget, true)
}

/// One entry `walk_entries` met: its path below the root with `/` between
/// the components, whether it is a directory, whether it is a link, and its
/// depth (an entry of the root itself is 1).
pub struct WalkEntry {
    pub below: String,
    pub dir: bool,
    pub link: bool,
    pub depth: usize,
}

/// Every entry under `root` that a command listing the tree prints, as
/// `find` does: files, directories and links, `max_depth` deep at most.
/// The same order as `files_under`, breadth first and dot-named first, and
/// the same budget; but every directory is entered, the ones a build
/// rebuilds and a checkout of its own last, when the rest is read. Of a
/// `.git` the walk comes upon, only what a path rule is about is read: its
/// hooks and its config, and a worktree's or a submodule's
/// (`git_entry_kept`), not the objects that would spend the budget.
pub fn walk_entries(
    root: &Path,
    budget: &mut WalkBudget,
    max_depth: Option<usize>,
) -> Vec<WalkEntry> {
    let mut out: Vec<WalkEntry> = Vec::new();
    let started = Instant::now();
    // (directory, its path below the root, its depth, its path below the
    // `.git` it is in, when it is in one)
    type Queue = std::collections::VecDeque<(PathBuf, String, usize, Option<Vec<String>>)>;
    // A walk that starts in a `.git` reads what is there: it is what was
    // asked for, and the hooks come before the objects.
    let mut queue: Queue = Queue::from([(root.to_path_buf(), String::new(), 0, None)]);
    let mut later: Queue = Queue::new();
    'walk: while let Some((dir, below, depth, in_git)) =
        queue.pop_front().or_else(|| later.pop_front())
    {
        if max_depth.is_some_and(|m| depth >= m) {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut found: Vec<(bool, String, bool, bool)> = Vec::new();
        for e in entries.flatten() {
            if budget.spent(started) {
                budget.capped = true;
                break 'walk;
            }
            let name = e.file_name().to_string_lossy().to_string();
            let meta = e.path().symlink_metadata();
            let link = meta.as_ref().is_ok_and(|m| m.file_type().is_symlink());
            let is_dir = meta.is_ok_and(|m| m.is_dir());
            found.push((!name.starts_with('.'), name, is_dir, link));
        }
        found.sort();
        for (_, name, is_dir, link) in found {
            let inside: Option<Vec<String>> = match &in_git {
                Some(prefix) => {
                    let mut p = prefix.clone();
                    p.push(name.clone());
                    let parts: Vec<&str> = p.iter().map(String::as_str).collect();
                    if !git_entry_kept(&parts, is_dir) {
                        continue;
                    }
                    Some(p)
                }
                None if is_dir && name.eq_ignore_ascii_case(".git") => Some(Vec::new()),
                None => None,
            };
            if budget.spent(started) {
                budget.capped = true;
                break 'walk;
            }
            budget.files += 1;
            let rel = if below.is_empty() {
                name.clone()
            } else {
                format!("{below}/{name}")
            };
            if is_dir {
                let rebuilt =
                    in_git.is_none() && (is_rebuilt_name(&name) || is_checkout(&dir.join(&name)));
                let entry = (dir.join(&name), rel.clone(), depth + 1, inside);
                if rebuilt {
                    later.push_back(entry);
                } else {
                    queue.push_back(entry);
                }
            }
            out.push(WalkEntry {
                below: rel,
                dir: is_dir,
                link,
                depth: depth + 1,
            });
        }
    }
    budget.walked += started.elapsed();
    out
}

/// Is the entry at `inside` (its path below a `.git`, its own name last)
/// one a path rule is about, or a directory on the way to one: the hooks,
/// `config` and `config.worktree`, and a worktree's or a submodule's.
fn git_entry_kept(inside: &[&str], dir: bool) -> bool {
    let name = |k: usize| inside.get(k).map(|s| s.to_ascii_lowercase());
    match name(0).as_deref() {
        Some("hooks") => true,
        Some("config" | "config.worktree") => inside.len() == 1 && !dir,
        Some("worktrees") => match inside.len() {
            1 | 2 => dir,
            3 => !dir && name(2).as_deref() == Some("config.worktree"),
            _ => false,
        },
        Some("modules") => {
            // A submodule's directory may be nested (`modules/a/b`): every
            // directory but a repository's bulk, and in it the same again.
            let last = inside
                .last()
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            if inside.iter().any(|c| c.eq_ignore_ascii_case("hooks")) {
                return true;
            }
            if dir {
                !matches!(
                    last.as_str(),
                    "objects" | "refs" | "logs" | "lfs" | "info" | "branches"
                )
            } else {
                last == "config" || last == "config.worktree"
            }
        }
        _ => false,
    }
}

fn walk_files(root: &Path, budget: &mut WalkBudget, every: bool) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let started = Instant::now();
    let mut queue: std::collections::VecDeque<(PathBuf, String)> =
        std::collections::VecDeque::from([(root.to_path_buf(), String::new())]);
    'walk: while let Some((dir, below)) = queue.pop_front() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        // (not dot-named, name, is a directory): dot-named first, then by
        // name, so two runs read the same files under the same budget.
        let mut found: Vec<(bool, String, bool)> = Vec::new();
        for e in entries.flatten() {
            if budget.spent(started) {
                budget.capped = true;
                break 'walk;
            }
            let name = e.file_name().to_string_lossy().to_string();
            let is_dir = e.path().symlink_metadata().is_ok_and(|m| m.is_dir());
            found.push((!name.starts_with('.'), name, is_dir));
        }
        found.sort();
        for (_, name, is_dir) in found {
            let rel = if below.is_empty() {
                name.clone()
            } else {
                format!("{below}/{name}")
            };
            if !is_dir {
                if budget.spent(started) {
                    budget.capped = true;
                    break 'walk;
                }
                budget.files += 1;
                out.push(rel);
            } else if every
                || (!is_rebuilt_name(&name)
                    && !name.eq_ignore_ascii_case(".git")
                    && !is_checkout(&dir.join(&name)))
            {
                queue.push_back((dir.join(&name), rel));
            }
        }
    }
    budget.walked += started.elapsed();
    out
}

/// Is `dir` a checkout of its own: does it hold a `.git`, which is a
/// directory in a clone and a file in a worktree or a submodule?
pub fn is_checkout(dir: &Path) -> bool {
    std::fs::symlink_metadata(dir.join(".git")).is_ok()
}

/// Is `name` one of the directories a build or an install rebuilds, by name
/// alone? Only for deciding what a walk enters; `reproducible_within` is the
/// reading a verdict rests on.
pub fn is_rebuilt_name(name: &str) -> bool {
    REPRODUCIBLE
        .iter()
        .any(|(n, _)| n.eq_ignore_ascii_case(name))
}

/// The directories under the user's home that hold an agent's own
/// configuration, the hook registration among it: `~/.claude`, `~/.cursor`,
/// `~/.codex`, and `~/.copilot` with the folders its person trusts (0.30.2).
/// A tree that is removed or copied over is read for what it changes in the
/// project and in these, and nowhere else (`resolve::command_contents`).
///
/// And the directories `CLAUDE_CONFIG_DIR`, `CODEX_HOME` and `COPILOT_HOME`
/// name, where a session keeps its own somewhere else (v0.22.0).
pub fn user_config_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = home_dir()
        .map(|h| {
            [".claude", ".cursor", ".codex", ".copilot"]
                .iter()
                .map(|d| h.join(d))
                .collect()
        })
        .unwrap_or_default();
    for variable in ["CLAUDE_CONFIG_DIR", "CODEX_HOME", "COPILOT_HOME"] {
        if let Some(moved) = crate::protect::moved_to(variable) {
            dirs.push(moved);
        }
    }
    dirs
}

/// The names a shell runs for `termaxa` from a directory on PATH, in the
/// order a Windows shell tries them (`PATHEXT`, then PowerShell's `.ps1`;
/// Git Bash's extension-less name first), or the bare name elsewhere.
pub(crate) fn termaxa_names(pathext: Option<&str>) -> Vec<String> {
    if !cfg!(windows) {
        return vec!["termaxa".to_string()];
    }
    let mut names = vec!["termaxa".to_string()];
    let exts = pathext.unwrap_or(".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC");
    for e in exts.split(';').map(str::trim).filter(|e| !e.is_empty()) {
        names.push(format!("termaxa{}", e.to_ascii_lowercase()));
    }
    names.push("termaxa.ps1".to_string());
    names
}

/// Every file named `termaxa` a hook that calls the gate by name could run,
/// in PATH order: the first is the one it runs.
pub(crate) fn termaxa_on_path(
    path: Option<&std::ffi::OsStr>,
    pathext: Option<&str>,
) -> Vec<PathBuf> {
    let Some(path) = path else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = Vec::new();
    for dir in std::env::split_paths(path) {
        for name in termaxa_names(pathext) {
            let candidate = dir.join(&name);
            if !candidate.is_file() || !runnable(&candidate) {
                continue;
            }
            if !out.iter().any(|seen| same_file(seen, &candidate)) {
                out.push(candidate);
            }
        }
    }
    out
}

#[cfg(unix)]
fn runnable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).is_ok_and(|m| m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn runnable(_: &Path) -> bool {
    true
}

pub(crate) fn same_file(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(x), Ok(y)) => x == y,
        _ => a == b,
    }
}

/// The gate's own files: the program answering now, and every file named
/// `termaxa` a hook that calls the gate by name could run
/// (`termaxa_on_path`), each as found and as its links resolve. The path
/// rules on the floor name them by their names (`*/termaxa`, `*/termaxa.exe`
/// and their kind); what this adds is where they are, so a command that
/// removes, moves or changes the permissions of a directory holding one is
/// read as doing it to the file (`resolve::command_contents`). Read once
/// per process: a hook call is one.
pub fn gate_files() -> &'static [PathBuf] {
    static FILES: std::sync::OnceLock<Vec<PathBuf>> = std::sync::OnceLock::new();
    FILES.get_or_init(|| {
        // PATH's first: a lookup of the gate's name answers with it.
        let mut found = termaxa_on_path(
            std::env::var_os("PATH").as_deref(),
            std::env::var("PATHEXT").ok().as_deref(),
        );
        found.extend(std::env::current_exe().ok());
        let mut out: Vec<PathBuf> = Vec::new();
        for f in found {
            // Windows' verbatim prefix off a drive path, so a reason names
            // the file as it is written.
            let real = f.canonicalize().ok().map(|r| {
                let s = r.to_string_lossy().to_string();
                match s.strip_prefix(r"\\?\") {
                    Some(rest) if rest.as_bytes().get(1) == Some(&b':') => PathBuf::from(rest),
                    _ => r,
                }
            });
            for p in std::iter::once(f).chain(real) {
                if !out.contains(&p) {
                    out.push(p);
                }
            }
        }
        out
    })
}

/// The directories that hold the gate's files (`gate_files`). A tree
/// copied, moved or unpacked into one, or removed from one, is read for
/// what it lands there or takes, as the agents' configuration directories
/// are (`user_config_dirs`): `cp -r x/. ~/.cargo/bin/` lands a `termaxa`.
pub fn gate_dirs() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for d in gate_files().iter().filter_map(|f| f.parent()) {
        if !out.iter().any(|seen| seen == d) {
            out.push(d.to_path_buf());
        }
    }
    out
}

/// The directories the floor names from the root (0.30.1): `/etc`, for
/// `/etc/*`. A tree or an archive landed at `/` lands there without naming
/// it: `tar -xf x.tar -C /` with an `etc/hosts` in it was asked, where `cp
/// hosts /etc/hosts` is refused.
pub fn floor_root_dirs() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for pattern in crate::policy::floor_path_patterns() {
        let Some(rest) = pattern.strip_prefix('/') else {
            continue;
        };
        let parts: Vec<&str> = rest.split('/').collect();
        let fixed = parts[..parts.len() - 1]
            .iter()
            .take_while(|c| !c.contains(['*', '?', '[']));
        let dir = fixed.fold(PathBuf::from("/"), |p, c| p.join(c));
        if dir.parent().is_some() && !out.contains(&dir) {
            out.push(dir);
        }
    }
    out
}

/// The directories the floor names in the home directory (0.28.0): each of
/// its path patterns read with its leading `*` or `~` as the home
/// directory, as far as its first wildcard, where that leaves a directory
/// below the home (`*/.config/git/config` is `~/.config/git`, `*/.ssh/*`
/// is `~/.ssh`), and where the floor's deeper names live in a home: a
/// user's site-packages, a
/// PowerShell profile's directory, the Windows Startup folder. A tree is
/// read for what it lands in or takes from one of them, as from the
/// agents' configuration (`user_config_dirs`): until 0.28.0 `cp -r x/.
/// ~/.config/git/` landed a git config and `rsync -a x/ ~/.ssh/` an
/// `authorized_keys`, and no path rule was asked.
pub fn floor_home_dirs() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut add = |d: PathBuf| {
        if !out.contains(&d) {
            out.push(d);
        }
    };
    let fixed = |parts: &[&str]| -> Vec<String> {
        parts
            .iter()
            .take_while(|c| !c.contains(['*', '?', '[']))
            .map(|c| c.to_string())
            .collect()
    };
    let home = home_dir();
    for pattern in crate::policy::floor_path_patterns() {
        if let Some(rest) = pattern
            .strip_prefix("*/")
            .or_else(|| pattern.strip_prefix("~/"))
        {
            let parts: Vec<&str> = rest.split('/').collect();
            let dirs = fixed(&parts[..parts.len() - 1]);
            if let (Some(home), false) = (&home, dirs.is_empty()) {
                add(dirs.iter().fold(home.clone(), |p, c| p.join(c)));
            }
        }
    }
    if let Some(home) = home {
        for deeper in [
            ".local/lib",
            "Library/Python",
            "AppData/Roaming/Python",
            "AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup",
            "Documents/PowerShell",
            "Documents/WindowsPowerShell",
            ".config/powershell",
        ] {
            add(deeper.split('/').fold(home.clone(), |p, c| p.join(c)));
        }
    }
    out
}

/// Is `path` directly in the home directory, where the floor's names that
/// any directory can hold are the home's own (`~/.bashrc`, `~/.gitconfig`,
/// `~/.npmrc`, `~/.claude.json`)? A tree that lands in the home directory
/// is read for those (0.28.0).
pub fn in_home_top(path: &Path) -> bool {
    match (home_dir(), path.parent()) {
        (Some(home), Some(parent)) => for_compare(parent) == for_compare(&home),
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// formatting
// ---------------------------------------------------------------------------

/// What the delete targets of `command` look like right now, bounded (#73):
/// every existing target, walked under the preview's own file and time
/// budget, each entry's relative path, size and mtime folded into one
/// sha256, with the counts beside it. Taken once when the command is
/// judged and again just before it runs; if the two differ, what would be
/// deleted is not what was previewed and copied, and the runner refuses
/// rather than delete it. `None` when the command deletes nothing, or when
/// the walk hits the budget - above it the preview already says the tree is
/// too large to insure, and the same rule applies to re-checking it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetSignature {
    pub files: usize,
    pub dirs: usize,
    pub digest: String,
}

pub fn target_signature(command: &str, cwd: &Path) -> Option<TargetSignature> {
    let start = Instant::now();
    let mut files = 0usize;
    let mut dirs = 0usize;
    let mut bytes: Vec<u8> = Vec::new();
    let roots: Vec<PathBuf> = targets_in(command, cwd)
        .iter()
        .filter_map(|(t, base, _)| match base {
            Some(b) => Some(resolve_path_in(&t.text, b)),
            None if is_dir_independent(&t.text) => Some(resolve_path_in(&t.text, cwd)),
            None => None,
        })
        .filter(|p| p.exists())
        .collect();
    if roots.is_empty() {
        return None;
    }
    for root in &roots {
        let mut stack = vec![root.clone()];
        while let Some(dir) = stack.pop() {
            if files >= MAX_FILES || start.elapsed() > MAX_TIME {
                return None;
            }
            let meta = match std::fs::symlink_metadata(&dir) {
                Ok(m) => m,
                Err(_) => continue,
            };
            let rel = dir.strip_prefix(root).unwrap_or(&dir).display().to_string();
            if meta.is_dir() {
                dirs += 1;
                bytes.extend_from_slice(rel.as_bytes());
                bytes.push(b'/');
                let mut entries: Vec<PathBuf> = match std::fs::read_dir(&dir) {
                    Ok(rd) => rd.flatten().map(|e| e.path()).collect(),
                    Err(_) => continue,
                };
                entries.sort();
                stack.extend(entries.into_iter().rev());
            } else {
                files += 1;
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                bytes.extend_from_slice(rel.as_bytes());
                bytes.extend_from_slice(format!("\0{}\0{}\n", meta.len(), mtime).as_bytes());
            }
        }
    }
    Some(TargetSignature {
        files,
        dirs,
        digest: crate::fingerprint::sha256_hex(&bytes),
    })
}

/// The words the preview uses for a tree over the copy budget. The insurance
/// engine refuses with the same words, so a "NOT recoverable" preview is
/// never followed by a copy (#72: a Jul 9 backup held a whole `.gradle`
/// cache, copied synchronously inside the hook after a preview that had
/// already said it could not be).
pub fn too_large_to_copy() -> String {
    format!(
        "too large to copy ({}+ files) — NOT recoverable",
        fmt_num(MAX_FILES)
    )
}

/// The budget a reading of the disk stops at, in words: "5,000 files or
/// 300 ms".
pub fn walk_budget_words() -> String {
    format!(
        "{} files or {} ms",
        fmt_num(MAX_FILES),
        MAX_TIME.as_millis()
    )
}

/// A count with thousands separators, as the previews print one.
pub fn count_words(n: usize) -> String {
    fmt_num(n)
}

fn fmt_num(n: usize) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// Trim a path for the one-line summary, keeping the tail (which is the part
/// that identifies it) rather than the head.
///
/// Counts CHARACTERS, not bytes. `&p[p.len() - 39..]` panicked whenever the
/// cut landed inside a multi-byte codepoint — 22 of 207 realistic Cyrillic,
/// CJK and Latin-1 paths in Schipper's sweep. It is reachable from
/// `preview_for` → `preview::generate` → `hook::run`, so it fired *inside the
/// gate*, on exactly the non-ASCII Windows profile this module was written
/// for: a panicking hook is an ungated agent.
fn short(p: &str) -> String {
    const MAX: usize = 40;
    let n = p.chars().count();
    if n <= MAX {
        return p.to_string();
    }
    let tail: String = p.chars().skip(n - (MAX - 1)).collect();
    format!("…{tail}")
}

// ---------------------------------------------------------------------------
// test-only views of the extractor
// ---------------------------------------------------------------------------

// Production reads targets with the directory each resolves in (`targets_in`).
// Test-only views, kept after the production code: RELEASING.md counts a
// file's production lines as everything before its first whole-line
// `#[cfg(test)]`, and a test-only item above the production code moves the
// rest of the file into the test count.

/// Pull delete targets out of a command string, across the three shells the
/// classifier already knows about. Deliberately conservative: if we can't
/// confidently identify a target we return nothing rather than guessing, and
/// the caller falls back to no preview.
///
/// A projection of `extract_targets_detailed` — one extractor, two views
/// (decision #37: two engines parsing the same command differently is the
/// bug class this module exists to close). Callers that need to know whether
/// a target can be resolved at all take the detailed form.
#[cfg(test)]
pub fn extract_targets(command: &str) -> Vec<String> {
    extract_targets_detailed(command)
        .into_iter()
        .map(|t| t.text)
        .collect()
}

/// Delete targets with their quoting provenance attached.
///
/// The provenance exists because of what `tokenize` throws away: after quote
/// stripping, `'lit$SID'` and `$SID` are indistinguishable strings, and only
/// one of them expands. Keeping the quotes in the token text instead — the
/// obvious fix — breaks `resolve_head`, which must keep recognising `"rm"`
/// as `rm` (the quoting shape this project has already shipped a bypass
/// for). So the text stays exactly what it was, and what the quotes *meant*
/// travels beside it.
/// Production reads targets with their directories (`targets_in`); this
/// whole-line view stays for the tests that pin what the extractor finds.
#[cfg(test)]
pub fn extract_targets_detailed(command: &str) -> Vec<Tok> {
    crate::shell::split_segments_deep(command)
        .iter()
        .flat_map(segment_targets)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The old process-cwd form, kept for tests only. Production has no
    /// caller left: with every site threaded, `resolve_path` became dead
    /// code and clippy said so, which is the cleanest possible proof that
    /// the ambient fallback is gone (v0.16 item 1).
    fn resolve_path_here(raw: &str) -> PathBuf {
        resolve_path_in(raw, &std::env::current_dir().unwrap())
    }
    use crate::testutil::TempTree;

    /// Schipper review, finding 2. Sweeps every length across non-ASCII
    /// prefixes so the truncation point lands mid-codepoint; the old byte
    /// slice panicked on 22 of these.
    #[test]
    fn short_never_panics_on_non_ascii_paths() {
        for prefix in [
            "/home/Пользователь/",
            "/home/user/用户文档/",
            "/home/Jörg/Bücher/",
            "C:\\Users\\Пользователь\\Рабочий стол\\",
            "/home/user/📁/",
        ] {
            for n in 0..80 {
                let p = format!("{prefix}{}", "a".repeat(n));
                let s = short(&p);
                assert!(s.chars().count() <= 40, "not trimmed: {s}");
                if p.chars().count() > 40 {
                    assert!(s.starts_with('…'), "expected ellipsis: {s}");
                    assert!(p.ends_with(
                        &s[s.char_indices().nth(1).map(|(i, _)| i).unwrap_or(s.len())..]
                    ));
                }
            }
        }
    }

    #[test]
    fn short_leaves_ascii_behaviour_unchanged() {
        assert_eq!(short("/tmp/x"), "/tmp/x");
        let long = format!("/home/user/{}", "a".repeat(60));
        assert_eq!(short(&long).chars().count(), 40);
        assert!(short(&long).ends_with("aaa"));
    }

    /// #62: the delete inside a POSIX shell's -c string names its target.
    #[test]
    fn a_delete_inside_a_shell_c_string_names_its_target() {
        assert_eq!(extract_targets(r#"sh -c "rm -rf ./dist""#), vec!["./dist"]);
        assert_eq!(
            extract_targets(r#"bash -lc "cd /tmp && rm -rf ./dist ./build""#),
            vec!["./dist", "./build"]
        );
        assert!(extract_targets("sh clean.sh ./dist").is_empty());
    }

    /// #80: `git rm` is a delete. Its targets are named the way `rm`'s are,
    /// through flags and `-r`; `--cached` removes from the index only and
    /// is not a delete; a `git` command that is not `rm` names nothing.
    #[test]
    fn git_rm_is_a_delete_and_git_rm_cached_is_not() {
        let names = |cmd: &str| -> Vec<String> {
            extract_targets_detailed(cmd)
                .into_iter()
                .map(|t| t.text)
                .collect()
        };
        assert_eq!(names("git rm scratch/f1.txt"), ["scratch/f1.txt"]);
        assert_eq!(names("git rm -r scratch"), ["scratch"]);
        assert_eq!(
            names("git rm -rf --quiet scratch docs"),
            ["scratch", "docs"]
        );
        assert_eq!(names("git rm -r --cached scratch"), Vec::<String>::new());
        assert_eq!(names("git status"), Vec::<String>::new());
        assert_eq!(
            delete_head(&["git".into(), "rm".into(), "-r".into(), "x".into()]),
            Some(("git rm".to_string(), 1))
        );
        assert_eq!(delete_head(&["git".into(), "add".into(), "x".into()]), None);
    }

    #[test]
    fn a_redirection_is_not_a_delete_target() {
        // #61: `2>/dev/null` became a target that did not exist, and
        // `/dev/null` a target that did — one the insurance then tried to
        // copy, failing, while the real target was deleted uninsured.
        for cmd in [
            "rm -rf ./cache",
            "rm -rf ./cache 2>/dev/null",
            "rm -rf ./cache > /dev/null 2>&1",
            "rm -rf ./cache >log 2>&1",
            "rm -rf ./cache 2>&1 >/dev/null",
            "rm -rf 2>/dev/null ./cache",
        ] {
            assert_eq!(extract_targets(cmd), vec!["./cache"], "{cmd}");
        }
    }

    #[test]
    fn extracts_targets_across_shells() {
        assert_eq!(
            extract_targets("rm -rf /c/Users/harih"),
            vec!["/c/Users/harih"]
        );
        assert_eq!(extract_targets("rm -rf ./build"), vec!["./build"]);
        assert_eq!(
            extract_targets("Remove-Item -Recurse -Force C:\\tmp\\x"),
            vec!["C:\\tmp\\x"]
        );
        assert_eq!(extract_targets("del /s /q C:\\tmp"), vec!["C:\\tmp"]);
        assert_eq!(extract_targets("rmdir /s C:\\tmp"), vec!["C:\\tmp"]);
        // quoted paths with spaces survive as one target
        assert_eq!(
            extract_targets(r#"rm -rf "/c/Users/my name/x""#),
            vec!["/c/Users/my name/x"]
        );
        // non-deletes produce nothing
        assert!(extract_targets("git status").is_empty());
        assert!(extract_targets("ls -la /c/Users").is_empty());
    }

    #[test]
    fn preview_admits_an_unresolvable_target_instead_of_inventing_a_path() {
        // Issue #11, asserted as the r/ClaudeCode review asked: prove the
        // BAD OUTCOME is blocked — a resolved path printed for a target the
        // shell has not expanded — not merely that a dollar token exists.
        let cwd = std::env::current_dir().unwrap();
        let p = preview_for("rm -rf x/$SID", None, &cwd).expect("delete preview");

        // The line issue #11 was filed about: cwd-joined `$SID`, a path that
        // will never exist, printed as fact.
        let invented = resolve_path_in("x/$SID", &cwd).display().to_string();
        assert!(
            !p.lines.iter().any(|l| l.contains(&invented)),
            "preview printed a resolved path for an unexpanded variable: {:?}",
            p.lines
        );
        // What replaces it: the target as written, and an admitted unknown.
        assert!(p.lines.iter().any(|l| l.contains("x/$SID")));
        assert!(p.lines.iter().any(|l| l.contains("UNRESOLVED")));
        // The summary leads with it — that is the sentence an agent's
        // confirmation prompt shows a human.
        assert!(p.summary.contains("UNRESOLVED variable"));
        // No backup can cover a path unknown until expansion.
        assert!(p.uninsurable);
    }

    #[test]
    fn unexpanded_var_detection_is_quote_aware() {
        // The three false positives from the r/ClaudeCode review, plus the
        // live cases. `flagged(cmd)` = the sole extracted target carries an
        // unexpanded variable.
        fn flagged(cmd: &str) -> bool {
            let t = extract_targets_detailed(cmd);
            assert_eq!(t.len(), 1, "expected one target from {cmd:?}, got {t:?}");
            t[0].has_unexpanded_var()
        }

        assert!(flagged("rm -rf x/$SID")); // the incident shape
        assert!(flagged("rm -rf \"$SID\"")); // double quotes expand
        assert!(flagged("rm -rf ${SID}")); // braced form
                                           // Positional and special parameters: how a shell receives an argument.
                                           // anthropics/claude-code#82165: `sh -c "rm -rf \"$1\"/*"` with $1
                                           // empty became `rm -rf /*` on a production VPS.
        assert!(flagged(r#"sh -c "rm -rf \"$1\"/* 2>/dev/null""#));
        assert!(flagged("rm -rf $1/*"));
        assert!(flagged("rm -rf $2"));
        assert!(flagged("rm -rf $@/*"));
        assert!(flagged("rm -rf $*/x"));
        assert!(flagged("rm -rf $#/x"));
        assert!(flagged("rm -rf $$/tmp"));
        assert!(!flagged("rm -rf 'lit$1'")); // single quotes do not expand
        assert!(!flagged("rm -rf 'lit$SID'")); // single quotes do not
        assert!(!flagged("rm -rf \\$SID")); // escaped, reaches shell literal
        assert!(!flagged(r#"rm -rf "\$SID""#)); // same escape, inside quotes (#50)
                                                // `costs$5` was asserted UNFLAGGED here on the reading that a digit
                                                // after a dollar is a price in a filename. That reading is wrong
                                                // about the shell: `costs$5` expands too, to `costs` when $5 is
                                                // unset. A file genuinely named that reaches the shell escaped or
                                                // single-quoted, and both of those are already unflagged above.
        assert!(flagged("rm -rf costs$5")); // expands like any other parameter
        assert!(!flagged("rm -rf x")); // control
                                       // `$(...)` is command substitution — a different hazard, not this
                                       // detector's claim to make.
        assert!(!flagged("rm -rf $(pwd)"));

        // Single-quote provenance survives extraction with the text intact.
        let t = extract_targets_detailed("rm -rf 'lit$SID'");
        assert_eq!(t[0].text, "lit$SID");
        assert!(t[0].single_quoted);
    }

    #[test]
    fn quoted_head_resolution_survives_the_provenance_change() {
        // Regression guard. Keeping quotes in the token text — the obvious
        // way to remember them — makes `resolve_head` stop recognising
        // `"rm"`, the quoting shape this project has already shipped a
        // bypass for. Provenance must travel BESIDE the text, never in it.
        assert_eq!(extract_targets("\"rm\" -rf x"), vec!["x"]);

        // And the two views are one extractor: the plain form is exactly
        // the detailed form's text (decision #37 — two engines parsing one
        // command differently is the bug class this module closes).
        for cmd in [
            "rm -rf x/$SID",
            "\"rm\" -rf x",
            "rm -rf 'lit$SID'",
            "git status && rm -rf ./dist",
            "del /s /q C:\\tmp",
        ] {
            let plain = extract_targets(cmd);
            let detailed: Vec<String> = extract_targets_detailed(cmd)
                .into_iter()
                .map(|t| t.text)
                .collect();
            assert_eq!(plain, detailed, "views diverged for {cmd:?}");
        }
    }

    #[test]
    fn the_preview_and_the_backup_name_the_same_files() {
        // The property, not the behaviour (#50). Two lexers reach one delete:
        // the preview reads targets through `tokenize_detailed`, and
        // `backup::rm_targets` reads them through `pg::shell_tokens`. When
        // they name different files, the preview counts one path and the
        // insurance copies another — the two halves of the same promise
        // describing different deletes.
        //
        // Pinning agreement rather than either reading is what makes this
        // survive the shared lexer the roadmap wants: whatever the
        // implementation becomes, this is its acceptance test.
        fn through_the_backup_lexer(cmd: &str) -> Vec<String> {
            let tokens = crate::pg::shell_tokens(cmd);
            let Some((head, at)) = resolve_head(&tokens) else {
                return Vec::new();
            };
            if !is_delete_command(&head) {
                return Vec::new();
            }
            tokens[at + 1..]
                .iter()
                .filter(|t| !is_flag(&head, t))
                .cloned()
                .collect()
        }

        for cmd in [
            // The measured divergence: bash resolves the argument to `a"b`,
            // and until v0.17 only one of the two lexers agreed with it.
            r#"rm -rf "a\"b""#,
            r#"rm -rf "dir\"with\"quotes"/x"#,
            // Neighbours that must not move while that one is fixed.
            "rm -rf ./dist",
            "rm -rf 'lit$SID'",
            r#"rm -rf "spaced name""#,
            r#"rm -rf 'single "inside' plain"#,
            "\"rm\" -rf x",
            "del /s /q C:\\tmp",
            r#"rm -rf back\slash"#,
            // A backslash before an ordinary character stays, in both: the
            // shape where both lexers used to agree on a reading bash did
            // not share (`anb`), and where every quoted Windows path lost
            // its separators.
            r#"rm -rf "a\nb""#,
            r#"rm -rf "\$SID""#,
            r#"rm -rf "a\\b""#,
            r#"rm -rf "C:\Users\me\x""#,
            r#"Remove-Item -Recurse "C:\Users\me\x""#,
            r#"del /s /q "C:\Program Files\x\""#,
            "rm -rf \"a\\\nb\"",
        ] {
            assert_eq!(
                extract_targets(cmd),
                through_the_backup_lexer(cmd),
                "preview and backup disagree about {cmd:?}"
            );
        }
    }

    /// What both lexers read inside double quotes, pinned as bash reads it:
    /// a backslash escapes `"`, `\`, `$`, a backtick and a newline, and stays
    /// before anything else. Dropping it there turned every quoted Windows
    /// path into another name.
    #[test]
    fn a_backslash_inside_double_quotes_is_read_as_bash_reads_it() {
        for (cmd, target) in [
            (r#"rm -rf "a\"b""#, r#"a"b"#),
            (r#"rm -rf "a\\b""#, r"a\b"),
            (r#"rm -rf "a\nb""#, r"a\nb"),
            (r#"rm -rf "a\`b""#, "a`b"),
            ("rm -rf \"a\\\nb\"", "ab"),
            (r#"rm -rf "C:\Users\me\x""#, r"C:\Users\me\x"),
            (r#"Remove-Item -Recurse "C:\Users\me\x""#, r"C:\Users\me\x"),
            (
                r#"rd /s /q "D:\Projects\New Project""#,
                r"D:\Projects\New Project",
            ),
            (r"rm -rf 'C:\Users\me\x'", r"C:\Users\me\x"),
        ] {
            assert_eq!(extract_targets(cmd), vec![target], "{cmd}");
        }
        // An escaped `$` is still a literal one.
        let t = extract_targets_detailed(r#"rm -rf "\$SID""#);
        assert_eq!(t[0].text, "$SID");
        assert!(!t[0].has_unexpanded_var());
    }

    /// The everyday Windows spelling, a quoted path with backslashes, was
    /// previewed as another name: "nothing to delete". On unix the same
    /// spelling names a directory with a backslash in its name, which is
    /// what bash deletes there; on Windows it is the native path.
    #[test]
    fn a_quoted_path_with_backslashes_is_previewed_as_the_shell_reads_it() {
        let tmp = TempTree::new("del-quoted-backslash");
        let dir = tmp.dir(if cfg!(windows) { "sub" } else { r"sub\dir" });
        std::fs::write(dir.join("f"), "f").unwrap();
        let command = format!(r#"rm -r "{}""#, dir.display());
        let lines = preview_for(&command, None, tmp.path()).unwrap().lines;
        assert!(
            has_line(&lines, "1 files across 1 directory"),
            "{command}: {lines:?}"
        );
    }

    #[test]
    fn flag_syntax_is_decided_per_shell_not_by_shape() {
        // `/s` is a cmd switch; `/c` is a drive root. Same shape, opposite
        // meanings. A shape-based guess drops `rm -rf /c` — a whole-drive
        // delete — which is the command that most needs a preview.
        assert!(is_flag("del", "/s"));
        assert!(is_flag("rd", "/q"));
        assert!(!is_flag("rm", "/c"));
        assert!(!is_flag("rm", "/mnt/c/data"));
        assert!(is_flag("rm", "-rf"));
        assert!(is_flag("remove-item", "-Recurse"));
        assert!(!is_flag("remove-item", "C:\\tmp"));

        // `rmdir` lives in both shells — the one genuinely ambiguous head.
        // A bare two-char switch is a flag; a longer slash token is a path.
        assert!(is_flag("rmdir", "/s"));
        assert!(is_flag("rmdir", "-p"));
        assert!(!is_flag("rmdir", "/c/data"));
        assert!(!is_flag("rmdir", "./build"));

        // Caught by CI on Linux/macOS: "a leading slash is a switch" ate the
        // target of `del /s /q /tmp/x`, because every absolute Unix path
        // starts with a slash.
        assert!(!is_flag("del", "/tmp/x"));
        assert!(!is_flag("rd", "/var/lib/thing"));
        assert!(is_flag("del", "/a:h"));
        assert!(!is_flag("del", "/a/b/c"));
    }

    #[test]
    fn whole_drive_delete_is_not_mistaken_for_a_flag() {
        assert_eq!(extract_targets("rm -rf /c"), vec!["/c"]);
        assert_eq!(extract_targets("rm -rf /"), vec!["/"]);
    }

    #[test]
    fn command_heads_normalise() {
        assert_eq!(command_head("rm"), "rm");
        assert_eq!(command_head("/bin/rm"), "rm");
        assert_eq!(command_head("C:\\Windows\\System32\\del.exe"), "del");
        assert_eq!(command_head("Remove-Item"), "remove-item");
    }

    #[test]
    fn extracts_from_compound_segments() {
        let t = extract_targets("git status && rm -rf ./dist");
        assert_eq!(t, vec!["./dist"]);
    }

    #[test]
    fn a_folder_of_git_bashs_own_is_told_from_one_of_the_drives() {
        for own in ["/etc", "/usr/bin", "/tmp/x", "'/etc/x'", "/home/me"] {
            assert!(is_git_bashs_own(own, true), "{own}");
            assert!(!is_git_bashs_own(own, false), "{own}");
        }
        for other in [
            "/c/Users/x",
            "/mnt/c/x",
            "//server/share",
            "C:/x",
            "x/etc",
            "~/x",
            ".",
        ] {
            assert!(!is_git_bashs_own(other, true), "{other}");
        }
    }

    #[test]
    fn resolves_git_bash_paths_only_when_the_drive_exists() {
        // The incident: /c/Users/harih is NOT a stray unix directory — it is
        // the real profile. But the conversion is gated on drive C: actually
        // existing, because a single-letter first segment is not proof of a
        // drive (see /usr below). Windows-only: on CI's Linux runner there is
        // no C:, so the branch correctly never fires.
        #[cfg(windows)]
        {
            let p = resolve_path_here("/c/Users/harih");
            let s = p.to_string_lossy().to_lowercase();
            assert!(
                s.starts_with("c:") && s.contains("users"),
                "git-bash path must resolve to a Windows path, got {s}"
            );
        }

        // The regression: `/u` must NOT be read as drive U:. On Windows a
        // rooted path resolves against the CURRENT drive, so /usr becomes
        // C:\usr — correct, and crucially not U:\sr.
        #[cfg(windows)]
        {
            let u = resolve_path_here("/usr/local/lib")
                .to_string_lossy()
                .to_lowercase();
            assert!(
                !u.starts_with("u:"),
                "/usr must not become drive U:, got {u}"
            );
            assert!(u.contains("usr"), "the path must survive intact, got {u}");
        }

        #[cfg(unix)]
        {
            assert_eq!(
                resolve_path_here("/usr/local/lib"),
                PathBuf::from("/usr/local/lib")
            );
            assert_eq!(resolve_path_here("/etc/hosts"), PathBuf::from("/etc/hosts"));
        }
    }

    #[test]
    fn relative_paths_normalise_and_stay_inside_the_project() {
        // Live-testing regression: `./target` resolved with the dot component
        // intact, so is_inside said OUTSIDE the project root — a false alarm
        // on the most ordinary delete there is.
        let root = std::env::current_dir().unwrap();
        let t = resolve_path_here("./target");
        let s = t.to_string_lossy().to_string();
        assert!(
            !s.contains("/./") && !s.contains("\\.\\") && !s.ends_with("/."),
            "dot components must be collapsed, got {s}"
        );
        assert!(
            is_inside(&t, &root),
            "./target must be inside the cwd, got {s}"
        );

        // `..` climbs out, and must be reported as outside.
        let up = resolve_path_here("../sibling");
        assert!(
            !is_inside(&up, &root),
            "../sibling must be outside the cwd, got {}",
            up.display()
        );

        // A bare relative name resolves under the cwd too. This is the
        // asymmetry that broke it: `target` exists (cargo makes it) so it
        // canonicalized, while `build` does not — and on Windows the two
        // forms are not comparable unless both are normalised first.
        let b = resolve_path_here("build");
        assert!(
            is_inside(&b, &root),
            "a non-existent in-project path must still be inside, got {}",
            b.display()
        );
        assert!(
            is_inside(&resolve_path_here("definitely-not-created-yet"), &root),
            "existence must not change the inside/outside answer"
        );
    }

    #[test]
    fn quotes_are_stripped_before_resolution() {
        // Whatever /c/tmp resolves to on this platform, the quoted form must
        // resolve identically — the assertion is about quote handling, not
        // about drive conversion.
        assert_eq!(
            resolve_path_here("\"/c/tmp\"")
                .to_string_lossy()
                .to_lowercase(),
            resolve_path_here("/c/tmp").to_string_lossy().to_lowercase()
        );
        assert_eq!(
            resolve_path_here("'/tmp/x'").to_string_lossy(),
            resolve_path_here("/tmp/x").to_string_lossy()
        );
    }

    #[test]
    fn filesystem_roots_are_recognised() {
        assert!(is_filesystem_root(Path::new("/")));
        assert!(is_filesystem_root(Path::new("C:\\")));
        assert!(!is_filesystem_root(Path::new("/usr")));
    }

    /// Regression, CI 2026-08-16: a target that does not exist YET is still
    /// inside its parent, even when the parent is reached through a symlink.
    ///
    /// `for_compare` canonicalized the existing root and fell back to the raw
    /// lexical path for the absent child, putting the two sides in different
    /// forms and answering false. Two developer machines passed and all three
    /// CI runners failed, because GitHub's runners reach the temp directory
    /// through a symlink. The bug is not test-only: macOS `/tmp` and `/var`
    /// are symlinks, so any project under one had every not-yet-created
    /// target read as outside the project.
    ///
    /// The control leg is the point - the fix must not make `is_inside`
    /// simply answer true more often.
    #[cfg(unix)]
    #[test]
    fn a_target_that_does_not_exist_yet_is_still_inside_a_symlinked_root() {
        let t = TempTree::new("symlink-root");
        let real = t.dir("real");
        let link = t.path().join("link");
        std::os::unix::fs::symlink(&real, &link).expect("symlink must be creatable");

        // The failing case: absent child under a symlinked root.
        assert!(
            is_inside(&link.join("not-created-yet"), &link),
            "an absent child is still inside its parent"
        );
        assert!(
            is_inside(&link.join("a/b/c/d"), &link),
            "however deep, and however much of it exists"
        );
        // Present child, which passed even before the fix.
        let present = t.dir("real/present");
        assert!(is_inside(&present, &link));

        // CONTROL LEG: genuinely outside is still outside. Without this, a fix
        // that always answered true would pass every assertion above.
        assert!(
            !is_inside(t.path().join("elsewhere").as_path(), &link),
            "a sibling of the root is not inside it"
        );
    }

    #[test]
    fn inside_is_lexical_when_paths_do_not_exist() {
        let root = Path::new("/proj");
        assert!(is_inside(Path::new("/proj/src"), root));
        assert!(!is_inside(Path::new("/other/src"), root));
    }

    #[test]
    fn budgeted_scan_counts_and_reports_capping_honestly() {
        let tmp = TempTree::new("scan");
        let dir = tmp.path().to_path_buf();
        let sub = tmp.dir("nested");
        for i in 0..12 {
            std::fs::write(dir.join(format!("f{i}.txt")), "x").unwrap();
        }
        for i in 0..5 {
            std::fs::write(sub.join(format!("g{i}.txt")), "x").unwrap();
        }
        let scan = scan_budgeted(&dir);
        assert_eq!(scan.files, 17, "must count files recursively");
        assert_eq!(scan.dirs, 2);
        assert!(!scan.capped, "17 files is well under the budget");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The field case, made deterministic: the budget must bind INSIDE one
    /// directory, not just between directories. Before the fix this returned
    /// files=5500, capped=false — over budget and misreported. (The time
    /// half of the same check can't be pinned without a slow filesystem;
    /// it is the same line of code, so this count test holds both.)
    #[test]
    fn a_single_large_directory_cannot_blow_the_budget() {
        let tmp = TempTree::new("scan-flat");
        let dir = tmp.path().to_path_buf();
        for i in 0..(MAX_FILES + 500) {
            std::fs::write(dir.join(format!("f{i}")), "").unwrap();
        }
        let scan = scan_budgeted(&dir);
        assert!(
            scan.capped,
            "a flat directory larger than the budget must report capped"
        );
        assert!(
            scan.files <= MAX_FILES,
            "the count must stop at the budget, not at the directory's end: {}",
            scan.files
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn number_formatting_matches_the_incident() {
        assert_eq!(fmt_num(70201), "70,201");
        assert_eq!(fmt_num(999), "999");
        assert_eq!(fmt_num(1000), "1,000");
        assert_eq!(fmt_num(0), "0");
    }

    // -----------------------------------------------------------------------
    // What the preview says, and what it declines to say. Every line here is
    // read by a human deciding whether to approve a deletion.
    // -----------------------------------------------------------------------

    use crate::testutil::TestEnv;

    fn preview_lines(command: &str, root: Option<&Path>) -> Vec<String> {
        preview_for(command, root, &std::env::current_dir().unwrap())
            .map(|p| p.lines)
            .unwrap_or_default()
    }

    fn has_line(lines: &[String], needle: &str) -> bool {
        lines.iter().any(|l| l.contains(needle))
    }

    #[test]
    fn the_as_written_line_appears_only_when_resolution_changed_something() {
        // TestEnv, not TempTree: the `~` leg below reads HOME/USERPROFILE
        // through `home_dir()`, and `HomeGuard` (used by two tests in this
        // module) removes USERPROFILE and rewrites HOME process-globally.
        // Reading ambient env without the lock those writers hold is a race:
        // when it lost, `~` did not expand and the target became
        // `<cwd>/~/some-home-target`. Green on three CI runners as a pull
        // request, red on windows-latest for the identical commit as a push -
        // scheduling, not code.
        //
        // HOME is then set explicitly rather than trusted, so the assertion
        // depends on a value this test controls instead of on whatever the
        // machine happens to export. #18: the isolated way is the only way.
        let env = TestEnv::new("del-written");
        let home = env.root().join("home");
        std::fs::create_dir_all(&home).expect("home must be creatable");
        let _guard = HomeGuard::set(Some(&home));
        let tmp = TempTree::new("del-written-tree");
        let dir = tmp.dir("target");

        // An absolute path resolves to itself, and echoing it back twice is
        // noise that trains people to skip the block.
        let lines = preview_lines(&format!("rm -rf {}", dir.display()), None);
        assert!(!has_line(&lines, "as written"), "{lines:?}");

        // `./x` beside its absolute form is the same path to a reader.
        let lines = preview_lines("rm -rf ./some-relative-target", None);
        assert!(!has_line(&lines, "as written"), "{lines:?}");

        // A `~` expansion genuinely changes what is about to be deleted.
        let lines = preview_lines("rm -rf ~/some-home-target", None);
        assert!(
            has_line(&lines, "as written"),
            "an expansion the reader would miss has to be shown: {lines:?}"
        );
    }

    #[test]
    fn a_target_outside_the_project_root_is_called_out() {
        let tmp = TempTree::new("del-outside");
        let root = tmp.dir("project");
        let inside = tmp.dir("project/build");
        let outside = tmp.dir("elsewhere");

        let lines = preview_lines(&format!("rm -rf {}", outside.display()), Some(&root));
        assert!(has_line(&lines, "OUTSIDE the project root"), "{lines:?}");

        let lines = preview_lines(&format!("rm -rf {}", inside.display()), Some(&root));
        assert!(
            !has_line(&lines, "OUTSIDE the project root"),
            "a warning that fires on ordinary work is one nobody reads: {lines:?}"
        );
    }

    /// #7. A link as the target: without a trailing slash rm removes the
    /// link, and with one it removes what the link points to (measured on GNU
    /// coreutils 9.4, Nov 24, 2026). The preview says which, and judges
    /// "outside" by what the delete reaches; a link inside a tree is named.
    /// A command not measured with links is previewed as following them.
    #[cfg(unix)]
    #[test]
    fn a_link_is_previewed_for_what_the_delete_reaches() {
        let tmp = TempTree::new("del-link");
        let outside = tmp.dir("outside");
        std::fs::write(outside.join("a"), "a").unwrap();
        std::fs::create_dir_all(outside.join("sub")).unwrap();
        std::fs::write(outside.join("sub").join("b"), "b").unwrap();
        let proj = tmp.dir("proj");
        std::fs::create_dir_all(proj.join("old")).unwrap();
        std::os::unix::fs::symlink(&outside, proj.join("old").join("link")).unwrap();
        let lines = |cmd: &str| preview_for(cmd, Some(&proj), &proj).unwrap().lines;

        let the_link = lines("rm -r old/link");
        assert!(
            has_line(&the_link, "the delete removes the link"),
            "{the_link:?}"
        );
        assert!(
            has_line(&the_link, "1 link (nothing behind it"),
            "{the_link:?}"
        );
        assert!(!has_line(&the_link, "OUTSIDE"), "{the_link:?}");

        let through = lines("rm -r old/link/");
        assert!(has_line(&through, "through a link"), "{through:?}");
        assert!(has_line(&through, "OUTSIDE"), "{through:?}");
        assert!(
            has_line(&through, "2 files across 2 directories"),
            "{through:?}"
        );

        let tree = lines("rm -r old");
        assert!(
            has_line(&tree, "links       : 1 inside; `rm` removes a link without"),
            "{tree:?}"
        );
        assert!(!has_line(&tree, "OUTSIDE"), "{tree:?}");

        let unmeasured = lines("Remove-Item -Recurse old/link");
        assert!(
            has_line(&unmeasured, "whether `remove-item` follows a link"),
            "{unmeasured:?}"
        );
        assert!(has_line(&unmeasured, "OUTSIDE"), "{unmeasured:?}");
        assert!(
            has_line(&unmeasured, "2 files across 2 directories"),
            "{unmeasured:?}"
        );

        let unmeasured_tree = lines("Remove-Item -Recurse old");
        assert!(
            has_line(
                &unmeasured_tree,
                "⚠ links     : 1 inside; whether `remove-item`"
            ),
            "{unmeasured_tree:?}"
        );
    }

    /// #7. Which commands are trusted not to follow a link, and that a link
    /// leading nowhere is only a link whoever deletes it.
    #[cfg(unix)]
    #[test]
    fn link_reach_trusts_only_the_measured_commands() {
        let tmp = TempTree::new("del-link-reach");
        let behind = tmp.dir("behind");
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&behind, &link).unwrap();
        let dangling = tmp.path().join("dangling");
        std::os::unix::fs::symlink(tmp.path().join("gone"), &dangling).unwrap();
        let behind = std::fs::canonicalize(&behind).unwrap();
        let reach = |head: &str, raw: &str, p: &Path| link_reach(head, raw, p);

        for head in ["rm", "unlink", "git rm"] {
            assert!(
                matches!(reach(head, "link", &link), LinkReach::TheLink(_)),
                "{head}"
            );
        }
        assert_eq!(
            reach("rm", "link/", &link),
            LinkReach::Through(behind.clone())
        );
        for head in ["del", "rd", "rmdir", "remove-item", "ri"] {
            for raw in ["link", "link/"] {
                assert!(
                    matches!(
                        reach(head, raw, &link),
                        LinkReach::Unmeasured { behind: ref b, .. } if *b == behind
                    ),
                    "{head} {raw}"
                );
            }
            assert!(
                matches!(reach(head, "dangling", &dangling), LinkReach::TheLink(_)),
                "{head}"
            );
        }
        assert_eq!(
            reach("rm", "behind", &tmp.path().join("behind")),
            LinkReach::NotALink
        );
    }

    #[test]
    fn a_target_that_does_not_exist_says_so_instead_of_counting() {
        let tmp = TempTree::new("del-absent");
        let missing = tmp.absent("not-here");
        let present = tmp.dir("here");

        let lines = preview_lines(&format!("rm -rf {}", missing.display()), None);
        assert!(has_line(&lines, "does not exist"), "{lines:?}");
        // Nothing is counted, because there is nothing there to count. (The
        // absence is reported on the same `contains` line, so the assertion
        // is on the count itself.)
        assert!(!has_line(&lines, "files across"), "{lines:?}");

        let lines = preview_lines(&format!("rm -rf {}", present.display()), None);
        assert!(!has_line(&lines, "does not exist"), "{lines:?}");
        assert!(has_line(&lines, "files across"), "{lines:?}");
    }

    /// #64. What cmd or PowerShell is handed to delete is previewed: the
    /// wrapper alone used to have no target, so no count and no insurance.
    #[test]
    fn a_delete_inside_a_windows_shells_string_is_previewed() {
        let tmp = TempTree::new("del-windows-wrapper");
        std::fs::write(tmp.path().join("notes.txt"), "n").unwrap();
        for cmd in [
            r#"cmd /c "del notes.txt""#,
            r#"powershell -Command "Remove-Item notes.txt""#,
        ] {
            let lines = preview_for(cmd, Some(tmp.path()), tmp.path())
                .unwrap_or_else(|| panic!("{cmd}: no preview"))
                .lines;
            assert!(has_line(&lines, "notes.txt"), "{cmd}: {lines:?}");
            assert!(has_line(&lines, "1 files"), "{cmd}: {lines:?}");
            assert!(has_line(&lines, "insurance   :"), "{cmd}: {lines:?}");
        }
    }

    #[test]
    fn an_insurable_delete_within_budget_reports_its_insurance() {
        let tmp = TempTree::new("del-insurance");
        let dir = tmp.dir("small");
        std::fs::write(dir.join("a.txt"), "a").expect("file must be writable");

        let lines = preview_lines(&format!("rm -rf {}", dir.display()), None);
        assert!(
            has_line(&lines, "insurance   :"),
            "a small delete is recoverable and should say so: {lines:?}"
        );
        assert!(
            !has_line(&lines, "too large to copy"),
            "nothing here is too large: {lines:?}"
        );
    }

    /// `rm -rf /*` is the canonical root wipe, and the preview read `/*` as
    /// a path that does not exist: "nothing to delete" (found Oct 9, 2026
    /// while measuring Max Petrusenko's field report). A glob is expanded by
    /// the shell, so the preview lists what it expands to here, and since
    /// 0.30.1 the copy aside is of the same names. A glob that matches
    /// nothing says so and is not a concern; a single-quoted `'*'` is a
    /// literal name.
    #[test]
    fn a_glob_target_is_expanded_and_never_read_as_nothing_to_delete() {
        let tmp = TempTree::new("del-glob");
        let dir = tmp.dir("build");
        for n in ["a.o", "b.o", "c.txt", ".hidden"] {
            std::fs::write(dir.join(n), "x").expect("file must be writable");
        }
        let lines = preview_lines(&format!("rm -rf {}/*", dir.display()), None);
        assert!(!has_line(&lines, "does not exist"), "{lines:?}");
        assert!(has_line(&lines, "GLOB"), "{lines:?}");
        assert!(
            has_line(&lines, "matches 3 entries"),
            "a bare * skips dotfiles: {lines:?}"
        );
        assert!(has_line(&lines, "a.o, b.o, c.txt"), "{lines:?}");
        assert!(
            has_line(&lines, "copy the 3 entries it matches"),
            "{lines:?}"
        );
        let pv = preview_for(&format!("rm -rf {}/*.o", dir.display()), None, tmp.path())
            .expect("a preview");
        assert!(!pv.uninsurable, "what it matches is copied first");
        assert!(pv.summary.contains("GLOB target"), "{}", pv.summary);
        assert!(
            pv.lines.iter().any(|l| l.contains("matches 2 entries")),
            "{:?}",
            pv.lines
        );

        let lines = preview_lines(&format!("rm -rf {}/nothing-*", dir.display()), None);
        assert!(has_line(&lines, "matches nothing"), "{lines:?}");
        let pv = preview_for(
            &format!("rm -rf {}/nothing-*", dir.display()),
            None,
            tmp.path(),
        )
        .expect("a preview");
        assert!(
            !pv.uninsurable,
            "a glob that matches nothing destroys nothing"
        );

        // The root case, by its parent: `/*` resolves to a filesystem root.
        let pv = preview_for("rm -rf /*", None, tmp.path()).expect("a preview");
        assert!(pv.uninsurable);
        assert!(
            pv.lines.iter().any(|l| l.contains("FILESYSTEM ROOT")),
            "{:?}",
            pv.lines
        );
        // Single-quoted, the shell passes `*` literally: a file by that name.
        let lines = preview_lines("rm -rf '*'", None);
        assert!(!has_line(&lines, "GLOB"), "{lines:?}");
        // A glob in an earlier component, and a brace list, are opened too.
        for n in ["a", "b"] {
            let logs = tmp.dir(&format!("srv/{n}/logs"));
            std::fs::write(logs.join("x.log"), "x").expect("file must be writable");
        }
        for line in ["rm -rf srv/*/logs", "rm -rf srv/{a,b}/logs"] {
            let pv = preview_for(line, None, tmp.path()).expect("a preview");
            assert!(!pv.uninsurable, "{line}: {:?}", pv.lines);
            assert!(
                pv.lines.iter().any(|l| l
                    .replace('\\', "/")
                    .contains("matches 2 entries here: a/logs, b/logs")),
                "{line}: {:?}",
                pv.lines
            );
        }
        assert_eq!(
            expand_glob(Path::new("/srv/*/logs")),
            None,
            "only the last component is expanded"
        );
    }

    #[test]
    fn a_delete_too_large_to_copy_says_that_rather_than_naming_insurance() {
        // "Not recoverable" is ambiguous on its own: it could mean no backup
        // engine covers the command, or that the target is simply too big to
        // copy. Two different facts get two different sentences, and reaching
        // this one needs a scan that actually caps.
        let tmp = TempTree::new("del-too-large");
        let dir = tmp.dir("huge");
        for i in 0..(MAX_FILES + 100) {
            std::fs::write(dir.join(format!("f{i}")), "").expect("file must be writable");
        }

        let lines = preview_lines(&format!("rm -rf {}", dir.display()), None);
        assert!(
            has_line(&lines, "too large to copy"),
            "an insurable command over budget must say which fact applies: {lines:?}"
        );
        assert!(
            !has_line(&lines, "insurance   :"),
            "it cannot both promise insurance and say it is out of reach: {lines:?}"
        );
        assert!(
            has_line(&lines, "+ files (stopped counting)"),
            "the count says it stopped: {lines:?}"
        );
    }

    /// A directory a build rebuilds, past the budget, is the third fact
    /// (v0.21.3): not copied, and not a loss. `rm -rf node_modules` read as
    /// "NOT recoverable", which made it the floor in observe mode. The name
    /// is read only below the project root: the same tree with no root, or
    /// outside it, or under any other name, is as unrecoverable as before.
    #[test]
    fn a_build_directory_past_the_budget_is_not_copied_and_not_a_loss() {
        let tmp = TempTree::new("del-rebuilt");
        let root = tmp.path().to_path_buf();
        for name in ["node_modules", "huge"] {
            let dir = tmp.dir(name);
            for i in 0..(MAX_FILES + 100) {
                std::fs::write(dir.join(format!("f{i}")), "").expect("file must be writable");
            }
        }
        let nm = root.join("node_modules");
        let cwd = root.clone();

        let pv = preview_for("rm -rf node_modules", Some(&root), &cwd).expect("a preview");
        assert!(
            !pv.uninsurable,
            "rebuilt by an install, not a loss: {:?}",
            pv.lines
        );
        assert!(
            has_line(&pv.lines, "not copied — node_modules is rebuilt by"),
            "{:?}",
            pv.lines
        );
        assert!(!has_line(&pv.lines, "NOT recoverable"), "{:?}", pv.lines);
        assert!(
            pv.summary.contains("rebuilt by"),
            "the prompt's summary says why: {}",
            pv.summary
        );

        // Inside it, by any spelling, including a glob the shell expands.
        let pv = preview_for("rm -rf node_modules/*", Some(&root), &cwd).expect("a preview");
        assert!(!pv.uninsurable, "{:?}", pv.lines);
        assert!(has_line(&pv.lines, "inside node_modules"), "{:?}", pv.lines);
        let pv =
            preview_for(&format!("rm -rf {}", nm.display()), Some(&root), &cwd).expect("a preview");
        assert!(!pv.uninsurable, "absolute spelling: {:?}", pv.lines);

        // Controls: the same size under another name, no root, a root it is
        // outside of, and a glob at the root itself.
        let pv = preview_for("rm -rf huge", Some(&root), &cwd).expect("a preview");
        assert!(pv.uninsurable, "a name says nothing: {:?}", pv.lines);
        assert!(has_line(&pv.lines, "too large to copy"), "{:?}", pv.lines);
        let pv = preview_for("rm -rf node_modules", None, &cwd).expect("a preview");
        assert!(pv.uninsurable, "no root, no reading: {:?}", pv.lines);
        let elsewhere = tmp.dir("elsewhere");
        let pv = preview_for("rm -rf node_modules", Some(&elsewhere), &cwd).expect("a preview");
        assert!(
            pv.uninsurable,
            "outside the root, no reading: {:?}",
            pv.lines
        );
        let pv = preview_for("rm -rf ./*", Some(&root), &cwd).expect("a preview");
        assert!(pv.uninsurable, "the root's own glob: {:?}", pv.lines);
    }

    #[test]
    fn a_reproducible_name_is_read_only_below_the_project_root() {
        let tmp = TempTree::new("del-rebuilt-names");
        let root = tmp.dir("build"); // a project that LIVES under `build/`
        let proj = root.join("proj");
        std::fs::create_dir_all(proj.join("src")).unwrap();
        // The component in the root is not read; the ones below it are.
        assert_eq!(reproducible_within(&proj.join("src"), Some(&proj)), None);
        assert_eq!(reproducible_within(&proj, Some(&proj)), None);
        assert_eq!(
            reproducible_within(&proj.join("node_modules").join("x"), Some(&proj)).map(|r| r.0),
            Some("node_modules")
        );
        assert_eq!(
            reproducible_within(&proj.join("apps").join("web").join(".next"), Some(&proj))
                .map(|r| r.0),
            Some(".next")
        );
        assert_eq!(reproducible_within(&proj.join("target"), None), None);
        assert_eq!(
            reproducible_within(&tmp.path().join("target"), Some(&proj)),
            None,
            "outside the root"
        );
    }

    #[test]
    fn a_cmd_switch_is_matched_by_shape_not_by_its_leading_slash() {
        for switch in ["/s", "/q", "/f", "/a:h", "/a:"] {
            assert!(is_cmd_switch(switch), "{switch} is a cmd switch");
        }
        // Four characters and a leading slash, but a path: `del /s /q /tmp`
        // must keep its target.
        for path in ["/tmp", "/usr", "/c/Users", "/a:hidden", "notaswitch"] {
            assert!(!is_cmd_switch(path), "{path} is a path");
        }
    }

    #[test]
    fn a_drive_letter_is_split_only_when_it_really_is_one() {
        assert_eq!(split_drive("c/Users/x"), Some(("c", "Users/x")));
        assert_eq!(split_drive("c"), Some(("c", "")));
        // `/usr/local/lib` must not resolve to `C:/usr/local/lib`.
        assert_eq!(split_drive("usr/local/lib"), None);
        assert_eq!(split_drive("1/x"), None);
    }

    /// `/mnt/c/...` names the C: drive on Windows and only there. On Linux,
    /// WSL included, it is a directory, and a path under it is resolved like
    /// any other: rewritten into `C:\...`, a file under it was previewed as
    /// not existing, a delete or an overwrite took no copy, and a pattern
    /// under it opened into nothing for the path rules.
    #[test]
    fn a_wsl_drive_path_names_the_drive_only_on_windows() {
        let at = "/mnt/c/Users/User/code/p/.claude/settings.json";
        assert_eq!(
            wsl_drive(at, true),
            Some(PathBuf::from(r"C:\Users/User/code/p/.claude/settings.json"))
        );
        assert_eq!(wsl_drive(at, false), None);
        assert_eq!(wsl_drive("/mnt/data/x", true), None, "not a drive letter");
        assert_eq!(wsl_drive("/mnt", true), None);

        let got = resolve_path_in(at, Path::new("/elsewhere"));
        if cfg!(windows) {
            assert_eq!(
                got,
                PathBuf::from(r"C:\Users/User/code/p/.claude/settings.json")
            );
        } else {
            assert_eq!(got, PathBuf::from(at));
            assert_eq!(
                resolve_path_in("/mnt/c/Users/../Users/x", Path::new("/elsewhere")),
                PathBuf::from("/mnt/c/Users/x"),
                "a path under /mnt/c is normalised like any other"
            );
        }
    }

    #[test]
    fn a_tilde_is_expanded_to_the_home_it_names() {
        let home = std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .expect("a home directory must be set");
        let home = PathBuf::from(home);

        assert_eq!(resolve_path_here("~"), home);
        assert_eq!(resolve_path_here("~/projects"), home.join("projects"));
        // A path that merely starts with the character is not an expansion.
        assert_ne!(resolve_path_here("~notauser"), home.join("notauser"));
    }

    /// Sets HOME/USERPROFILE for the life of the guard. Process-global, so
    /// every caller holds `TestEnv`'s lock.
    struct HomeGuard {
        home: Option<std::ffi::OsString>,
        profile: Option<std::ffi::OsString>,
    }

    impl HomeGuard {
        fn set(home: Option<&Path>) -> Self {
            let guard = HomeGuard {
                home: std::env::var_os("HOME"),
                profile: std::env::var_os("USERPROFILE"),
            };
            std::env::remove_var("USERPROFILE");
            match home {
                Some(p) => std::env::set_var("HOME", p),
                None => std::env::remove_var("HOME"),
            }
            guard
        }
    }

    impl Drop for HomeGuard {
        fn drop(&mut self) {
            match self.home.take() {
                Some(v) => std::env::set_var("HOME", v),
                None => std::env::remove_var("HOME"),
            }
            match self.profile.take() {
                Some(v) => std::env::set_var("USERPROFILE", v),
                None => std::env::remove_var("USERPROFILE"),
            }
        }
    }

    #[test]
    fn a_home_and_its_siblings_are_recognised_as_profiles() {
        let env = TestEnv::new("del-profile");
        let users = env.root().join("home");
        let alice = users.join("alice");
        std::fs::create_dir_all(&alice).expect("home must be creatable");
        let _guard = HomeGuard::set(Some(&alice));

        assert!(is_user_profile(&alice), "the home itself");
        assert!(
            is_user_profile(&users.join("bob")),
            "a sibling profile: an agent on a mistyped path lands here"
        );
        assert!(
            !is_user_profile(&alice.join("projects")),
            "something inside a profile is not the profile"
        );
        assert!(
            !is_user_profile(&env.root().join("etc")),
            "a different parent is a different thing"
        );
        // Same depth as the home, different parent. Depth alone must not
        // make something a profile, or every third-level directory on the
        // machine becomes one.
        let same_depth_elsewhere = env.root().join("srv").join("bob");
        assert!(
            !is_user_profile(&same_depth_elsewhere),
            "{}",
            same_depth_elsewhere.display()
        );
    }

    #[test]
    fn the_profile_shapes_are_recognised_even_with_no_home_set() {
        let _env = TestEnv::new("del-profile-fallback");
        let _guard = HomeGuard::set(None);

        assert!(is_user_profile(Path::new("/home/alice")));
        assert!(is_user_profile(Path::new("/Users/alice")));
        assert!(is_user_profile(Path::new("C:\\Users\\alice")));
        assert!(!is_user_profile(Path::new("/home/alice/projects")));
        assert!(!is_user_profile(Path::new("/etc")));
    }

    #[test]
    fn sensitive_children_are_named_whatever_their_casing() {
        let tmp = TempTree::new("del-sensitive");
        let dir = tmp.dir("home");
        std::fs::create_dir_all(dir.join(".SSH")).expect("dir must be creatable");
        std::fs::write(dir.join(".env"), "SECRET=1").expect("file must be writable");
        std::fs::write(dir.join("notes.txt"), "hello").expect("file must be writable");

        let found = sensitive_children(&dir);
        let names: Vec<&str> = found.iter().map(|(n, _)| n.as_str()).collect();
        assert!(
            names.contains(&".SSH"),
            "an upper-case spelling holds the same keys: {names:?}"
        );
        assert!(names.contains(&".env"), "{names:?}");
        assert_eq!(
            found.len(),
            2,
            "two different sensitive entries are two findings: {names:?}"
        );
        assert!(
            !names.contains(&"notes.txt"),
            "ordinary files are not findings: {names:?}"
        );
    }

    /// A sensitive name is the name, in any casing, or the name with more
    /// after a `.` or a `_`. Until #12 any name that began with one in its
    /// own casing counted, so `.gitignore` was git history.
    #[test]
    fn a_sensitive_name_is_the_name_or_the_name_and_a_suffix() {
        for (name, what) in [
            (".env", "environment secrets"),
            (".ENV", "environment secrets"),
            (".env.local", "environment secrets"),
            (".Env.production", "environment secrets"),
            ("credentials.json", "credentials file"),
            ("id_rsa_work", "SSH private key"),
            (".git", "git history"),
            (".SSH", "SSH private keys"),
        ] {
            assert_eq!(sensitive_name(name), Some(what), "{name}");
        }
        for name in [
            ".gitignore",
            ".github",
            ".gitattributes",
            ".dockerignore",
            ".envrc",
            "credentialsless",
            "notes.txt",
            "env",
        ] {
            assert_eq!(sensitive_name(name), None, "{name}");
        }
    }

    /// The command is further along than a runner, a `!`, a `{` or a
    /// function's header (Nov 2026). `timeout` owns its first operand.
    #[test]
    fn the_head_is_found_past_runners_and_shell_prefixes() {
        let head = |words: &[&str]| -> Option<(String, usize)> {
            let toks: Vec<String> = words.iter().map(|w| w.to_string()).collect();
            resolve_head(&toks)
        };
        let rm = |at: usize| Some(("rm".to_string(), at));
        assert_eq!(head(&["timeout", "60", "rm", "-rf", "x"]), rm(2));
        assert_eq!(
            head(&["timeout", "-s", "KILL", "60", "rm", "-rf", "x"]),
            rm(4)
        );
        assert_eq!(
            head(&["timeout", "--signal=KILL", "-k", "5", "2m", "rm", "x"]),
            rm(5)
        );
        assert_eq!(head(&["time", "-p", "rm", "x"]), rm(2));
        assert_eq!(head(&["/usr/bin/time", "-o", "t.log", "rm", "x"]), rm(3));
        assert_eq!(head(&["exec", "-a", "name", "rm", "x"]), rm(3));
        assert_eq!(head(&["setsid", "-f", "rm", "x"]), rm(2));
        assert_eq!(head(&["stdbuf", "-oL", "rm", "x"]), rm(2));
        assert_eq!(head(&["stdbuf", "-o", "L", "rm", "x"]), rm(3));
        assert_eq!(head(&["watch", "-n", "5", "rm", "x"]), rm(3));
        assert_eq!(head(&["!", "rm", "x"]), rm(1));
        assert_eq!(head(&["{", "rm", "x"]), rm(1));
        assert_eq!(head(&["f()", "{", "rm", "x"]), rm(2));
        assert_eq!(head(&["f", "()", "{", "rm", "x"]), rm(3));
        assert_eq!(head(&["function", "f", "{", "rm", "x"]), rm(3));
        assert_eq!(head(&["function", "f", "()", "{", "rm", "x"]), rm(4));
        assert_eq!(
            head(&["sudo", "timeout", "60", "env", "A=1", "rm", "x"]),
            rm(5)
        );
        // A redirect-only `exec` and a wrapper with nothing after it name
        // no command.
        assert_eq!(head(&["exec"]), None);
        assert_eq!(head(&["timeout", "60"]), None);
        // A word that only looks like a header is the command it is.
        assert_eq!(head(&["foo()", "bar"]), Some(("foo()".to_string(), 0)));
        assert_eq!(head(&["function", "x"]), Some(("function".to_string(), 0)));
    }

    /// The runners measured unread on 0.26.3 (Dec 8, 2026), and the ones
    /// beside them, each read with its own options
    /// (Dec 2026). A cluster is read letter by letter, and `xargs -i` takes
    /// its value only attached.
    #[test]
    fn the_head_is_found_past_every_runner_with_its_own_options() {
        let head = |line: &str| -> Option<String> { resolve_head(&tokenize(line)).map(|(h, _)| h) };
        for line in [
            "strace -f -o trace.txt rm x",
            "strace -fo trace.txt rm x",
            "strace -e trace=file -s 200 rm x",
            "strace --output=t.txt rm x",
            "ltrace -o t.txt rm x",
            "ionice -c3 rm x",
            "ionice -c 2 -n 7 rm x",
            "taskset 0x3 rm x",
            "taskset -c 0,1 rm x",
            "chrt -r 10 rm x",
            "flock /tmp/l rm x",
            "flock -w 5 /tmp/l rm x",
            "pkexec rm x",
            "pkexec --user bob rm x",
            "runuser -u bob -- rm x",
            "chroot / rm x",
            "chroot --userspec=bob:bob /srv rm x",
            "nsenter -t 1 -m -u rm x",
            "unshare -r rm x",
            "unshare --map-user=0 -R /srv rm x",
            "systemd-run --user rm x",
            "systemd-run -p MemoryMax=1G --unit=x rm x",
            "setpriv --reuid=1000 --regid=1000 --init-groups rm x",
            "caffeinate -i -t 60 rm x",
            "coproc rm x",
            "coproc NAME { rm x",
            "sudo -iu root rm x",
            "xargs -i rm x",
            "xargs -I {} rm x",
            "xargs -I{} rm x",
            "xargs -0 -n 1 rm x",
            "builtin exec rm x",
            // The runners beside those, and the tools that run a command
            // after a subcommand of their own (measured Dec 15, 2026).
            "fakeroot rm x",
            "fakeroot -l lib.so -- rm x",
            "numactl -m 0 -N 1 rm x",
            "numactl --membind=0 rm x",
            "proxychains4 -q -f p.conf rm x",
            "torsocks -u me rm x",
            "xvfb-run -a -s '-screen 0 1x1x8' rm x",
            "dbus-run-session -- rm x",
            "run0 -u root rm x",
            "arch -x86_64 rm x",
            "arch -arch arm64 rm x",
            "arch -arm64e rm x",
            "sandbox-exec -n no-network rm x",
            "valgrind --tool=memcheck rm x",
            "firejail --private rm x",
            "systemd-inhibit --what=sleep rm x",
            "cpulimit -l 50 -- rm x",
            "chronic rm x",
            "ifne -n rm x",
            "eatmydata rm x",
            "unbuffer rm x",
            "nocache -n 2 rm x",
            "entr -r rm x",
            "screen -dmS dev rm x",
            "flatpak-spawn --host rm x",
            "tini -s -- rm x",
            "dumb-init -r 15:2 rm x",
            "gosu app rm x",
            "su-exec app:app rm x",
            "chpst -u app rm x",
            "ssh-agent rm x",
            "cross-env A=1 B=2 rm x",
            "env-cmd -f .env rm x",
            "dotenv -e .env -- rm x",
            "npx -p pkg rm x",
            "uvx --from pkg rm x",
            "bunx rm x",
            "uv run rm x",
            "uv --directory d run --with x -p 3.12 rm x",
            "uv run -- rm x",
            "poetry run rm x",
            "poetry -C d run rm x",
            "pipenv run rm x",
            "pdm run -p d rm x",
            "rye run rm x",
            "bundle exec rm x",
            "npm exec -- rm x",
            "pnpm exec rm x",
            "pnpm -C d exec rm x",
            "pnpm dlx rm x",
            "yarn exec rm x",
            "yarn dlx -p pkg rm x",
            "bun x rm x",
            "conda run -n base rm x",
            "micromamba run -p /opt/env rm x",
            "pixi run -e dev rm x",
            "pixi exec -s pkg rm x",
            "pipx run --spec pkg rm x",
            "devbox run rm x",
            "direnv exec . rm x",
            "mise exec node@20 -- rm x",
            "mise x -- rm x",
            "asdf exec rm x",
            "aws-vault exec prod -- rm x",
            "aws-vault exec --duration=1h prod -- rm x",
            "aws-vault exec prod --region eu-west-1 -- rm x",
            "op run --env-file=.env -- rm x",
            "doppler run -p proj -c dev -- rm x",
            "infisical run --env=dev -- rm x",
            "dotenvx run -f .env -- rm x",
            "teller run -- rm x",
            "chamber exec svc1 svc2 -- rm x",
            "nix develop -c rm x",
            "nix develop .#dev --command rm x",
            "nix shell nixpkgs#hello -c rm x",
            "distrobox enter box -- rm x",
            "toolbox run -c box rm x",
            "perf stat -e cycles -r 3 rm x",
            "perf record -g -o perf.data -- rm x",
            "bwrap --ro-bind / / --bind x y --dev /dev --unshare-all rm x",
            "bwrap --overlay a b c --setenv K V -- rm x",
            "systemd-nspawn -D /srv/box -u app rm x",
        ] {
            assert_eq!(head(line).as_deref(), Some("rm"), "{line}");
        }
        // A runner that, as written, runs no command out of the line's words:
        // a process already running, or a command given as a string (read by
        // the shell reader as a line of its own).
        for line in [
            "taskset -p 0x3 1234",
            "chrt -p 10 1234",
            "runuser -l bob -c whoami",
            "flock /tmp/l -c whoami",
            "flock -c whoami /tmp/l",
            "ionice -c3 -p 1234",
            "cpulimit -p 1234 -l 50",
            "npx -c 'rm x'",
            "doppler run --command 'rm x'",
            "entr -s 'rm x'",
            "mise exec node@20",
            "nix develop",
            "arch",
            "systemd-nspawn -b -D /srv/box",
        ] {
            assert_eq!(head(line), None, "{line}");
        }
        // A tool's other subcommands are the tool.
        for (line, tool) in [
            ("npm install x", "npm"),
            ("uv sync", "uv"),
            ("uv --directory d pip install x", "uv"),
            ("bundle install", "bundle"),
            ("nix build .#x", "nix"),
            ("pnpm install", "pnpm"),
            ("op item get x", "op"),
        ] {
            assert_eq!(head(line).as_deref(), Some(tool), "{line}");
        }
        // The runners in front of the command, in order.
        let chain: Vec<String> = runner_chain(&tokenize("sudo timeout 60 strace -f rm -rf x"))
            .into_iter()
            .map(|(h, _)| h)
            .collect();
        assert_eq!(chain, ["sudo", "timeout", "strace", "rm"]);
    }

    /// A runner's own output file is a write, made before the command it
    /// runs starts (Dec 2026). A pipe, stdout and a command's own `-o` are
    /// not.
    #[test]
    fn a_runner_writes_the_file_its_own_output_option_names() {
        let w = |line: &str| -> Vec<String> { runner_writes(&tokenize(line)) };
        assert_eq!(w("time -o t.log ls"), ["t.log"]);
        assert_eq!(w("/usr/bin/time --output=t.log ls"), ["t.log"]);
        assert_eq!(w("strace -fo s.txt ls"), ["s.txt"]);
        assert_eq!(w("strace -o s.txt -e trace=file ls"), ["s.txt"]);
        assert_eq!(w("sudo ltrace --output s.txt ls"), ["s.txt"]);
        assert_eq!(w("timeout 5 strace -o s.txt ls"), ["s.txt"]);
        assert_eq!(w("strace -o s.txt -p 1234"), ["s.txt"]);
        assert!(w("strace -o '|cat' ls").is_empty());
        assert!(w("strace -o - ls").is_empty());
        assert!(w("sort -o out.txt x").is_empty());
        assert!(w("time ls -o x").is_empty());
    }

    /// The name a runner fills in with each path is not a target: what
    /// `find -exec` and `xargs -I` delete is not on the line.
    #[test]
    fn a_runners_placeholder_is_not_a_delete_target() {
        let dir = crate::testutil::TempTree::new("delete-placeholder");
        let targets = |line: &str| -> Vec<String> {
            targets_in(line, dir.path())
                .into_iter()
                .map(|(t, _, _)| t.text)
                .collect()
        };
        for line in [
            "find . -name '*.orig' -exec rm {} +",
            "find . -name '*.orig' -exec rm -f {} ';'",
            "ls | xargs -I{} rm {}",
            "ls | xargs -I % rm %",
            "ls | xargs -i rm {}",
            "ls | xargs --replace=F rm F.bak",
        ] {
            assert!(targets(line).is_empty(), "{line}: {:?}", targets(line));
        }
        // A path the command names beside the placeholder is still one.
        assert_eq!(
            targets("find . -name x -exec rm {} old.txt ';'"),
            ["old.txt"]
        );
        assert_eq!(targets("ls | xargs -I{} rm {} log.txt"), ["log.txt"]);
        assert_eq!(targets("rm {}"), ["{}"]);
    }

    /// The program's words keep an empty one (`''`, `""`), as the shell
    /// passes it; the words the rules read leave it out, as before.
    #[test]
    fn an_empty_quoted_word_is_one_of_the_programs_words() {
        let w = |s: &str| tokenize_words(s);
        assert_eq!(w("a '' \"\" b"), ["a", "", "", "b"]);
        assert_eq!(
            w("ssh-keygen -N '' -f k"),
            ["ssh-keygen", "-N", "", "-f", "k"]
        );
        assert_eq!(w("x''y"), ["xy"]);
        assert_eq!(w("''"), [""]);
        assert_eq!(w("a  b"), ["a", "b"]);
        assert_eq!(tokenize("a '' b"), ["a", "b"]);
        assert_eq!(
            tokenize("ssh-keygen -N '' -f k"),
            ["ssh-keygen", "-N", "-f", "k"]
        );
    }

    /// The runners an allow rule reads through run what follows them as it
    /// stands; the others are stepped over for deny rules only.
    #[test]
    fn an_allow_rule_reads_through_the_runners_that_add_nothing() {
        let strip = |words: &[&str]| -> Option<Vec<String>> {
            let toks: Vec<String> = words.iter().map(|w| w.to_string()).collect();
            without_unprivileged_wrappers(&toks)
        };
        assert_eq!(
            strip(&["timeout", "120", "npm", "test"]),
            Some(vec!["npm".to_string(), "test".to_string()])
        );
        assert_eq!(
            strip(&["timeout", "-k", "5", "120", "npm", "test"]),
            Some(vec!["npm".to_string(), "test".to_string()])
        );
        // One that writes a file of its own is not among them.
        for file in ["src/main.rs", "/tmp/took"] {
            assert_eq!(strip(&["time", "-o", file, "ls"]), None);
            assert_eq!(strip(&["env", "/usr/bin/time", "-o", file, "ls"]), None);
        }
        // `!` turns the answer round and runs the command as it stands.
        for runner in ["!", "time", "setsid", "{"] {
            assert_eq!(
                strip(&[runner, "npm", "test"]),
                Some(vec!["npm".to_string(), "test".to_string()]),
                "{runner}"
            );
        }
        assert_eq!(
            strip(&["stdbuf", "-oL", "npm", "test"]),
            Some(vec!["npm".to_string(), "test".to_string()])
        );
        for runner in ["exec", "watch", "sudo"] {
            assert_eq!(strip(&[runner, "npm", "test"]), None, "{runner}");
        }
        let all = |words: &[&str]| -> Option<Vec<String>> {
            let toks: Vec<String> = words.iter().map(|w| w.to_string()).collect();
            without_any_wrappers(&toks)
        };
        for runner in ["time", "exec", "setsid", "stdbuf", "watch", "!", "{"] {
            assert_eq!(
                all(&[runner, "kubectl", "delete", "ns", "prod"]).map(|v| v.join(" ")),
                Some("kubectl delete ns prod".to_string()),
                "{runner}"
            );
        }
    }
}

/// Max Petrusenko's field report (Oct 9, 2026): his projects use worktrees,
/// and `cd ../wt && rm -r data` was previewed and insured as `./data`.
#[cfg(test)]
mod segment_directory_tests {
    use super::*;

    fn tree() -> (crate::testutil::TempTree, PathBuf, PathBuf) {
        let tmp = crate::testutil::TempTree::new("delete-cd");
        let main = tmp.dir("main");
        for i in 0..7 {
            tmp.file(&format!("wt/data/d{i}.txt"), "x\n");
        }
        let wt = tmp.path().join("wt");
        (tmp, main, wt)
    }

    #[test]
    fn the_preview_counts_the_target_where_the_segment_runs() {
        let (_tmp, main, wt) = tree();
        for c in [
            "cd ../wt && rm -r data",
            "cd ../wt; rm -r data",
            "git -C ../wt rm -r data",
            "cd .. && git -C wt rm -r data",
            "(cd ../wt && rm -r data)",
        ] {
            let p = preview_for(c, Some(&main), &main).expect("a delete preview");
            let target = resolve_path_in("data", &wt).display().to_string();
            assert!(
                p.lines.iter().any(|l| l.contains(&target)),
                "{c}: names {target}: {:?}",
                p.lines
            );
            assert!(
                p.lines.iter().any(|l| l.contains("7 files")),
                "{c}: counts what is there: {:?}",
                p.lines
            );
            assert!(
                !p.lines.iter().any(|l| l.contains("does not exist")),
                "{c}: {:?}",
                p.lines
            );
        }
    }

    #[test]
    fn a_target_after_an_unreadable_cd_is_admitted_unknown() {
        let (_tmp, main, _wt) = tree();
        let p = preview_for("cd \"$WT\" && rm -r data", Some(&main), &main).expect("a preview");
        assert!(p.uninsurable, "{:?}", p.lines);
        assert!(p.summary.contains("UNRESOLVED directory"), "{}", p.summary);
        assert!(
            !p.lines.iter().any(|l| l.contains("does not exist")),
            "never a confident wrong answer: {:?}",
            p.lines
        );
    }

    #[test]
    fn a_git_dash_c_through_a_variable_is_admitted_unknown() {
        let (_tmp, main, _wt) = tree();
        let p = preview_for("git -C \"$WT\" rm -r data", Some(&main), &main).expect("a preview");
        assert!(p.uninsurable, "{:?}", p.lines);
        assert!(p.summary.contains("UNRESOLVED directory"), "{}", p.summary);
    }

    #[test]
    fn dir_independence_is_read_from_the_spelling() {
        for raw in ["/srv/x", "~", "~/x", "C:\\x", "C:/x", "\\\\server\\share"] {
            assert!(is_dir_independent(raw), "{raw}");
        }
        // `..` climbs from wherever the shell is: not independent, however
        // far it climbs.
        for raw in ["x", "./x", "..", "../x", "../../../../x", "C:x"] {
            assert!(!is_dir_independent(raw), "{raw}");
        }
    }

    /// A path has other names than the one the rules are written with.
    #[test]
    fn another_name_the_system_has_for_a_path_is_that_path() {
        let plain = |s: &str| plain_windows_path(s, Some("DESK"));
        for (other, path) in [
            (r"\\?\C:\Users\u\.npmrc", r"C:\Users\u\.npmrc"),
            (r"\\.\C:\Users\u\.npmrc", r"C:\Users\u\.npmrc"),
            ("//?/C:/Users/u/.npmrc", r"C:\Users\u\.npmrc"),
            (r"\\localhost\C$\Users\u\.npmrc", r"C:\Users\u\.npmrc"),
            ("//127.0.0.1/c$/Users/u/.npmrc", r"c:\Users\u\.npmrc"),
            (r"\\desk\C$\Users\u\.npmrc", r"C:\Users\u\.npmrc"),
            (r"\\?\UNC\localhost\C$\Users\u", r"C:\Users\u"),
            (r"C:\Users\u\.npmrc.", r"C:\Users\u\.npmrc"),
            (r".git.\hooks \pre-commit::$DATA", r".git\hooks\pre-commit"),
            ("~/.npmrc.. ", r"~\.npmrc"),
        ] {
            assert_eq!(plain(other).as_deref(), Some(path), "{other}");
        }
        for path in [
            r"C:\Users\u\.npmrc",
            "a/../b/./c",
            "..",
            ".",
            r"\\server\share\x",
            r"\\server\C$\x",
            "/c/Users/u",
            "C:x",
        ] {
            assert_eq!(plain(path), None, "{path}");
        }
        let mac = |s: &str| plain_mac_path(Path::new(s));
        for (other, path) in [
            ("/System/Volumes/Data/Users/u/.npmrc", "/Users/u/.npmrc"),
            ("/private/etc/hosts", "/etc/hosts"),
            ("/System/Volumes/Data/private/etc/hosts", "/etc/hosts"),
        ] {
            assert_eq!(mac(other), Some(PathBuf::from(path)), "{other}");
        }
        assert_eq!(mac("/Users/u/private/etc"), None);
    }

    /// What a `cd` argument ends in, past the part the gate cannot read.
    #[test]
    fn the_readable_end_of_a_path_follows_its_last_unreadable_part() {
        let end = |raw: &str| {
            let toks = merge_substitutions(tokenize_detailed(raw));
            assert_eq!(toks.len(), 1, "{raw}");
            readable_end(&toks[0])
        };
        let v = |parts: &[&str]| Some(parts.iter().map(|p| p.to_string()).collect::<Vec<_>>());
        assert_eq!(
            end("\"$(git rev-parse --show-toplevel)/.claude\""),
            v(&[".claude"])
        );
        assert_eq!(
            end("$(git rev-parse --show-toplevel)/.claude/"),
            v(&[".claude"])
        );
        assert_eq!(end("\"$ROOT/.claude\""), v(&[".claude"]));
        assert_eq!(end("${ROOT}/.claude"), v(&[".claude"]));
        assert_eq!(end("$1/a/b"), v(&["a", "b"]));
        assert_eq!(end("~other/.claude"), v(&[".claude"]));
        assert_eq!(end("~-/.claude"), v(&[".claude"]));
        assert_eq!(end("%ROOT%\\.claude"), v(&[".claude"]));
        assert_eq!(
            end("`git rev-parse --show-toplevel`/.claude"),
            v(&[".claude"])
        );
        // A substitution with a separator inside ends where it closes.
        assert_eq!(
            end("$(git -C a/b rev-parse --show-toplevel)/.claude"),
            v(&[".claude"])
        );
        assert_eq!(end("$(dirname \"$(pwd)\")/.claude"), v(&[".claude"]));
        // The last unreadable part decides: a glob after a substitution, a
        // variable in the last component, leave nothing readable after.
        assert_eq!(end("\"$(pwd)/.cla*\""), v(&[]));
        assert_eq!(end("$(pwd)/.cla$X"), v(&[]));
        assert_eq!(end("$X"), v(&[]));
        assert_eq!(end("\"$(pwd)\""), v(&[]));
        // The component holding the unreadable part is not known at all.
        assert_eq!(end("\"$(pwd)\".claude"), v(&[]));
        assert_eq!(end("$X-wt/.claude"), v(&[".claude"]));
        // The variable a tool reads for its own directory is that
        // directory, whatever it holds: the end starts with the name the
        // directory has by default.
        for raw in [
            "$CLAUDE_CONFIG_DIR/settings.json",
            "\"$CLAUDE_CONFIG_DIR/settings.json\"",
            "${CLAUDE_CONFIG_DIR}/settings.json",
            "${CLAUDE_CONFIG_DIR:-$HOME/.claude}/settings.json",
            "%CLAUDE_CONFIG_DIR%\\settings.json",
            "$env:CLAUDE_CONFIG_DIR\\settings.json",
        ] {
            assert_eq!(end(raw), v(&[".claude", "settings.json"]), "{raw}");
        }
        assert_eq!(end("$CODEX_HOME/hooks.json"), v(&[".codex", "hooks.json"]));
        assert_eq!(
            end("$TERMAXA_HOME/projects/a/logs/audit.jsonl"),
            v(&[".termaxa", "projects", "a", "logs", "audit.jsonl"])
        );
        assert_eq!(end("$CLAUDE_CONFIG_DIR"), v(&[".claude"]));
        assert_eq!(end("$CLAUDE_CONFIG_DIR/../x"), v(&["x"]));
        // Only as the whole of its component, and only those variables.
        assert_eq!(
            end("$CLAUDE_CONFIG_DIRX/settings.json"),
            v(&["settings.json"])
        );
        assert_eq!(
            end("$CLAUDE_CONFIG_DIR.bak/settings.json"),
            v(&["settings.json"])
        );
        assert_eq!(
            end("x$CLAUDE_CONFIG_DIR/settings.json"),
            v(&["settings.json"])
        );
        assert_eq!(end("$HOME/settings.json"), v(&["settings.json"]));
        // `..` climbs: within the end, or into what is unknown.
        assert_eq!(end("$(pwd)/.claude/.."), v(&[]));
        assert_eq!(end("$(pwd)/../.claude"), v(&[".claude"]));
        assert_eq!(end("$(pwd)/a/../.claude/./"), v(&[".claude"]));
        // A glob earlier in the path, a readable end after it.
        assert_eq!(end("\"$(pwd)/*/.claude\""), v(&[".claude"]));
        // Nothing unreadable: no end to speak of.
        assert_eq!(end(".claude"), None);
        assert_eq!(end("\"a b/.claude\""), None);
        assert_eq!(end("~/.claude"), None);
        // Single quotes expand nothing: `$ROOT` is a directory's name.
        assert_eq!(end("'$ROOT/.claude'"), None);
        // An escaped dollar reached the shell as one.
        assert_eq!(end("\\$ROOT/.claude"), None);
    }

    #[test]
    fn a_known_end_is_extended_by_a_relative_path() {
        let e = |parts: &[&str]| parts.iter().map(|p| p.to_string()).collect::<Vec<_>>();
        assert_eq!(
            join_end(&e(&[".claude"]), "settings.json"),
            e(&[".claude", "settings.json"])
        );
        assert_eq!(join_end(&e(&[".claude"]), "sub/"), e(&[".claude", "sub"]));
        assert_eq!(join_end(&e(&[".claude"]), "./x"), e(&[".claude", "x"]));
        assert_eq!(join_end(&e(&[".claude"]), "../x"), e(&["x"]));
        assert_eq!(join_end(&e(&[".claude"]), "../../x"), e(&["x"]));
        assert_eq!(join_end(&e(&[".claude"]), ".."), e(&[]));
        assert_eq!(join_end(&e(&["a", "b"]), "..\\c"), e(&["a", "c"]));
    }

    #[test]
    fn the_recheck_signs_the_target_where_the_segment_runs() {
        let (_tmp, main, _wt) = tree();
        assert!(
            target_signature("cd ../wt && rm -r data", &main).is_some(),
            "#73's re-check must see the tree it will delete"
        );
        assert!(target_signature("rm -r data", &main).is_none());
    }
}

#[cfg(test)]
mod walk_tests {
    use super::*;
    use crate::testutil::TempTree;

    /// Shallow before deep, dot-named before the rest, and neither a
    /// directory a build rebuilds, nor `.git`, nor a checkout of its own
    /// below the root entered: a clone has a `.git` directory, a worktree a
    /// `.git` file.
    #[test]
    fn a_tree_is_read_from_the_top_and_dot_names_first() {
        let tmp = TempTree::new("walk");
        tmp.file("z.txt", "z");
        tmp.file(".env", "k");
        tmp.file("a/b.txt", "b");
        tmp.file(".claude/settings.json", "{}");
        tmp.file("node_modules/pkg/.env", "x");
        tmp.file(".git/config", "c");
        tmp.file("vendor/clone/.git/config", "c");
        tmp.file("vendor/clone/.claude/settings.json", "{}");
        tmp.file(".claude/worktrees/wt/.git", "gitdir: elsewhere");
        tmp.file(".claude/worktrees/wt/.termaxa/policy.yaml", "p");
        assert!(is_checkout(tmp.path()) && is_checkout(&tmp.path().join("vendor/clone")));
        assert!(is_checkout(&tmp.path().join(".claude/worktrees/wt")));
        assert!(!is_checkout(&tmp.path().join("a")));
        let mut budget = WalkBudget::new();
        let call = std::time::Instant::now();
        let found = files_under(tmp.path(), &mut budget);
        let took = call.elapsed();
        let expected = vec![".env", "z.txt", ".claude/settings.json", "a/b.txt"];
        // The walk is real I/O and its budget is real time, so on a busy
        // machine it can stop early; it stops in the same order, and only
        // once the budget's time has gone (see the test below).
        if budget.capped {
            assert!(took >= MAX_TIME, "stopped after {took:?}: {found:?}");
            assert!(
                found.len() <= expected.len() && found[..] == expected[..found.len()],
                "{found:?}"
            );
        } else {
            assert_eq!(found, expected);
        }
    }

    /// Past the budget the walk stops and says so. The time that counts is
    /// time spent walking: a reading that waited on git before its first
    /// walk has its whole budget left, and one that has walked for the whole
    /// budget has none.
    ///
    /// The walk itself is real I/O, timed by a real clock. On Dec 13, 2026,
    /// in a Windows gate where the other unit tests ran in parallel, the walk
    /// of this one-file tree came back empty: it had taken longer than the
    /// budget. So "waiting is not walking" is asserted as what it means, that
    /// a budget made long before its walk records no more than the walk
    /// took, and what the walk finds is asserted when the walk took less
    /// than the budget, as it does on an idle machine.
    #[test]
    fn a_walk_past_the_budget_says_it_stopped() {
        let tmp = TempTree::new("walk-capped");
        tmp.file("d/f0", "x");
        let mut budget = WalkBudget::new();
        budget.files = MAX_FILES;
        let found = files_under(tmp.path(), &mut budget);
        assert!(found.is_empty() && budget.capped, "{found:?}");

        let mut waited = WalkBudget::new();
        std::thread::sleep(MAX_TIME + std::time::Duration::from_millis(50));
        let call = std::time::Instant::now();
        let found = files_under(tmp.path(), &mut waited);
        let took = call.elapsed();
        assert!(
            waited.walked <= took,
            "waiting is not walking: {:?} recorded for a walk of {took:?}",
            waited.walked
        );
        if took < MAX_TIME {
            assert_eq!(found, vec!["d/f0"], "a walk inside its budget reads it all");
            assert!(!waited.capped);
        }

        let mut walked = WalkBudget::new();
        walked.walked = MAX_TIME + std::time::Duration::from_millis(1);
        let found = files_under(tmp.path(), &mut walked);
        assert!(found.is_empty() && walked.capped, "{found:?}");
    }
}

/// A substitution read as one word, an assignment as the environment, and
/// the directories the floor names in the home (0.28.0).
#[cfg(test)]
mod through_directory_tests {
    use super::*;

    #[test]
    fn a_substitution_is_one_word_with_what_follows_it() {
        assert_eq!(
            tokenize("mv $(echo ~)/.claude /tmp/x"),
            ["mv", "$(echo ~)/.claude", "/tmp/x"]
        );
        assert_eq!(
            tokenize("mv `echo ~`/.claude /tmp/x"),
            ["mv", "`echo ~`/.claude", "/tmp/x"]
        );
        assert_eq!(
            tokenize("cp a $(dirname $(pwd))/b"),
            ["cp", "a", "$(dirname $(pwd))/b"]
        );
        assert_eq!(tokenize("echo $((1 + 2)) x"), ["echo", "$((1 + 2))", "x"]);
        assert_eq!(
            tokenize("rm -rf \"$(mktemp -d)\" y"),
            ["rm", "-rf", "$(mktemp -d)", "y"]
        );
        assert_eq!(
            tokenize("echo a) b"),
            ["echo", "a)", "b"],
            "a parenthesis alone splits as before"
        );
    }

    #[test]
    fn assignments_before_a_command_are_its_environment() {
        assert_eq!(
            resolve_head(&tokenize("FOO=1 mv a b")),
            Some(("mv".to_string(), 1))
        );
        assert_eq!(
            resolve_head(&tokenize("A=1 B=2 rm -r x")),
            Some(("rm".to_string(), 2))
        );
        assert_eq!(resolve_head(&tokenize("FOO=1")), None);
        assert_eq!(
            resolve_head(&tokenize("env FOO=1 mv a b")),
            Some(("mv".to_string(), 2))
        );
    }

    #[test]
    fn the_floor_names_directories_in_the_home() {
        let mut env = crate::testutil::TestEnv::new("delete-floor-home-dirs");
        let home = env.root().join("u");
        std::fs::create_dir_all(&home).unwrap();
        env.set_var("HOME", &home);
        env.set_var("USERPROFILE", &home);
        let dirs = floor_home_dirs();
        for d in [
            ".config/git",
            ".ssh",
            ".hermes",
            ".hermes/profiles",
            ".claude/plugins",
            ".config/systemd/user",
        ] {
            let want = d.split('/').fold(home.clone(), |p, c| p.join(c));
            assert!(dirs.contains(&want), "{d} not in {dirs:?}");
        }
        assert!(
            !dirs.contains(&home),
            "the home itself is read at its top alone"
        );
        assert!(in_home_top(&home.join(".bashrc")));
        assert!(!in_home_top(&home.join("p").join(".bashrc")));
    }
}
