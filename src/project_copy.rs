//! The whole project copied in front of a command (`project_copy: true`).
//!
//! The copy a command is given today is of what the gate can tell it loses:
//! the files an `rm` names, the changes a `git checkout` discards. What a
//! script deletes, or `make clean`, or a line of Python, is in no command
//! line. This copies the project instead, before every command that is let
//! through and does more than read, and `termaxa rollback` puts it back.
//!
//! It decides nothing: no verdict and no question is another for it. What
//! came of it is on the record of the command, and `termaxa report` adds it
//! up. The copies themselves are `keep`'s.
use crate::audit::AuditEntry;
use crate::backup::{Loss, What};
use crate::paths::Paths;
#[cfg(any(unix, windows))]
use crate::ui::{bold, dim};
#[cfg(any(unix, windows))]
use anyhow::Context;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[cfg(any(unix, windows))]
use crate::keep;

/// How long a command waits for its copy. One that would take longer is
/// made beside the session, and the commands meanwhile are recorded as
/// having none.
#[cfg(any(unix, windows))]
const IN_FRONT: std::time::Duration = std::time::Duration::from_secs(1);
/// How much the copies of one project may take on the disk.
#[cfg(any(unix, windows))]
const CAP: u64 = 5 << 30;
/// How much of the disk is left free.
#[cfg(any(unix, windows))]
const SPARE: u64 = 2 << 30;

/// What the record keeps of the copy made in front of a command.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Note {
    /// The copy that has the project as it was then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Everything was in it, at one moment and read back, but for what is
    /// named in `left_out`.
    #[serde(default)]
    pub whole: bool,
    /// What it lacks, or why there is none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lacks: Option<String>,
    /// How long the command waited for it, in milliseconds.
    #[serde(default)]
    pub ms: u64,
    #[serde(default, skip_serializing_if = "none")]
    pub new_files: u64,
    #[serde(default, skip_serializing_if = "none")]
    pub new_bytes: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub left_out: Vec<String>,
    /// Whether all the gate can tell the command loses is in the project,
    /// and in what is copied of it. `None` when it can tell of no loss.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub covers: Option<bool>,
    /// The command would have been asked about, and was not, because this
    /// copy is whole (`ask_unless_copied`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub answered: bool,
}

impl Note {
    /// Whether all of the project is in the copy, but for what a build fills
    /// again: `ask_unless_copied` rests on it. In words, where it is not.
    pub fn holds_it_all(&self) -> Result<(), String> {
        if let Some(why) = &self.lacks {
            return Err(format!("the project's copy is not whole: {why}"));
        }
        if self.id.is_none() || !self.whole {
            return Err("the project has no copy".into());
        }
        let missing = self.left_out.iter().find(|name| {
            let last = name.rsplit('/').next().unwrap_or(name);
            !(crate::delete::is_rebuilt_name(last) || last == ".termaxa" || name.contains(GITS_OWN))
        });
        match missing {
            Some(name) => Err(format!("`{name}` is in no copy")),
            None => Ok(()),
        }
    }
}

/// How the copy names git's folder where it is not in the project.
const GITS_OWN: &str = "(git's own, outside the project)";

fn none(n: &u64) -> bool {
    *n == 0
}

/// Copy the project in front of `command`, which runs in `cwd`. For one
/// that is refused, only what it would have lost is told.
pub fn before(paths: &Paths, command: &str, cwd: &Path, runs: bool) -> Option<Note> {
    if crate::policy::line_only_reads(command) {
        return None;
    }
    let root = root_of(paths);
    let git = git_outside(&root);
    let mut note = match runs {
        true => made(&root, &store_of(paths), command),
        false => Note::default(),
    };
    let losses = crate::backup::losses(command, cwd);
    note.covers = covers(&losses, &root, &note.left_out, git.is_some());
    if let (Some(git), true) = (git, note.id.is_some()) {
        let named = format!("{} {GITS_OWN}", git.display());
        note.left_out.push(named);
    }
    Some(note)
}

/// Git's own folder, where it is not in the project: a worktree's is in the
/// repository it was made from, and a project may be a part of one.
fn git_outside(root: &Path) -> Option<PathBuf> {
    let own = root.join(".git");
    let found = match std::fs::metadata(&own) {
        Ok(m) if m.is_dir() => own.canonicalize().ok()?,
        Ok(_) => {
            let text = std::fs::read_to_string(&own).ok()?;
            let named = root.join(text.strip_prefix("gitdir:")?.trim());
            named.canonicalize().unwrap_or(named)
        }
        Err(_) => {
            let above = root.ancestors().skip(1);
            above.map(|a| a.join(".git")).find(|git| git.exists())?
        }
    };
    (!found.starts_with(root)).then_some(found)
}

/// The project's top folder, as the system names it.
fn root_of(paths: &Paths) -> PathBuf {
    let root = paths.project_dir.parent().unwrap_or(&paths.project_dir);
    root.canonicalize().unwrap_or_else(|_| root.to_path_buf())
}

fn store_of(paths: &Paths) -> PathBuf {
    paths.state_dir.join("project")
}

#[cfg(not(any(unix, windows)))]
fn made(_: &Path, _: &Path, _: &str) -> Note {
    Note {
        lacks: Some("the project is not copied on this system".into()),
        ..Note::default()
    }
}

#[cfg(any(unix, windows))]
fn made(root: &Path, store: &Path, command: &str) -> Note {
    let start = std::time::Instant::now();
    let took = |note: Note| Note {
        ms: start.elapsed().as_millis() as u64,
        ..note
    };
    // The supervisor runs as another user, who would own what is put back.
    if std::env::var("TERMAXA_SUPERVISOR").as_deref() == Ok("1") {
        return Note {
            lacks: Some("the project is not copied under a supervisor yet".into()),
            ..Note::default()
        };
    }
    // No longer than the hook has left. On a thread of its own: a call to a
    // file system that does not return, or a fault of ours, costs the copy
    // and not the answer to the command.
    let until = crate::backup::within(IN_FRONT).unwrap_or(start + IN_FRONT);
    let (tx, rx) = std::sync::mpsc::channel();
    let given = (root.to_path_buf(), store.to_path_buf(), command.to_string());
    let copying = std::thread::Builder::new()
        .name("termaxa-copy".into())
        .spawn(move || {
            let (root, store, command) = &given;
            let _ = tx.send(keep::take(&how(root, store, command, Some(until))));
        });
    let wait = until.saturating_duration_since(start) + IN_FRONT / 2;
    let copy = match copying.map(|_| rx.recv_timeout(wait)) {
        Ok(Ok(copy)) => copy,
        _ => Err(keep::Why::Broke("the copy did not come to an end".into())),
    };
    match copy {
        Ok(copy) => {
            if copy.untidy || copy.again {
                beside(root);
            }
            took(Note {
                id: Some(copy.id),
                whole: copy.lacks.is_none(),
                lacks: copy.lacks,
                new_files: copy.new_files,
                new_bytes: copy.new_bytes,
                left_out: copy.left_out,
                ..Note::default()
            })
        }
        Err(why) => {
            use keep::Why;
            if matches!(why, Why::First | Why::Time { .. } | Why::Full(..)) {
                beside(root);
            }
            took(Note {
                lacks: Some(why.to_string()),
                ..Note::default()
            })
        }
    }
}

#[cfg(any(unix, windows))]
fn how<'a>(
    root: &'a Path,
    store: &'a Path,
    before: &'a str,
    until: Option<std::time::Instant>,
) -> keep::How<'a> {
    keep::How {
        root,
        store,
        until,
        before,
        // `<home>/projects/<name>/project`
        leave: store.ancestors().nth(3),
        cap: CAP,
        spare: SPARE,
        rest: keep::REST,
        rest_size: keep::REST_SIZE,
    }
}

/// Copy what there was no time for, without the command waiting for it: in
/// a process of its own, which outlives the hook.
#[cfg(any(unix, windows))]
fn beside(root: &Path) {
    use std::process::{Command, Stdio};
    if cfg!(test) {
        return;
    }
    let Ok(me) = std::env::current_exe() else {
        return;
    };
    let mut cmd = Command::new(me);
    cmd.args(["project-copy", "--beside"])
        .current_dir(to_start_in(root))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // On its own: a harness that ends its hook's processes does not end this
    // one.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        let _ = cmd.spawn();
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        /// With no console, in a group of its own, and behind everything
        /// else that wants the machine.
        const ALONE: u32 = 0x8 | 0x200 | 0x4000;
        /// Out of the job the harness put its hook in, where that lets it.
        const NO_JOB: u32 = 0x0100_0000;
        // What this hook was given to read and to answer on is not handed
        // on: the harness waits until nobody has it open any more.
        use std::os::windows::io::AsRawHandle;
        extern "system" {
            fn SetHandleInformation(what: *mut core::ffi::c_void, mask: u32, flags: u32) -> i32;
        }
        for given in [
            std::io::stdin().as_raw_handle(),
            std::io::stdout().as_raw_handle(),
            std::io::stderr().as_raw_handle(),
        ] {
            // `HANDLE_FLAG_INHERIT`.
            unsafe { SetHandleInformation(given, 1, 0) };
        }
        if cmd.creation_flags(ALONE | NO_JOB).spawn().is_err() {
            let _ = cmd.creation_flags(ALONE).spawn();
        }
    }
}

/// A folder's name as a program can be started in it, which is not the one
/// Windows spells out.
#[cfg(any(unix, windows))]
fn to_start_in(root: &Path) -> PathBuf {
    let name = root.to_str().unwrap_or_default();
    let share = name.strip_prefix(r"\\?\UNC\");
    match (share, name.strip_prefix(r"\\?\")) {
        (Some(share), _) => format!(r"\\{share}").into(),
        (None, Some(rest)) => rest.into(),
        (None, None) => root.into(),
    }
}

/// Whether everything in `losses` is a file of the project that the copy
/// holds. A remote, a database and the servers behind a terraform state are
/// in no copy of a folder.
fn covers(losses: &[Loss], root: &Path, left_out: &[String], git_outside: bool) -> Option<bool> {
    if losses.is_empty() {
        return None;
    }
    let inside = |path: &Path| {
        // An agent's own scratch is no loss.
        if crate::covered::is_the_agents(path) {
            return true;
        }
        // Its folder as the system names it: the file may be a link.
        let folder = path.parent().and_then(|p| p.canonicalize().ok());
        let path = match (folder, path.file_name()) {
            (Some(folder), Some(name)) => folder.join(name),
            _ => path.to_path_buf(),
        };
        path.strip_prefix(root).is_ok_and(|below| {
            !left_out
                .iter()
                .any(|l| below.starts_with(l) || Path::new(l).starts_with(below))
        })
    };
    Some(losses.iter().all(|loss| match &loss.what {
        What::Files { how, paths, .. } => {
            *how != crate::backup::How::TerraformState && paths.iter().all(|p| inside(p))
        }
        What::Discard { dir, files, .. } => files.iter().all(|f| inside(&dir.join(f))),
        What::Stash { dir, .. } => inside(&dir.join(".git")) && !git_outside,
        What::Remote { .. } | What::RemoteSet { .. } | What::Database { .. } => false,
    }))
}

// ---- termaxa project-copy ----

#[cfg(not(any(unix, windows)))]
pub fn now(_: &Paths, _: crate::policy::Retention, _: bool) -> Result<i32> {
    bail!("the project is not copied on this system");
}

/// Copy the project now, and say what came of it. `aside` is the process
/// the hook starts for what it has no time for.
#[cfg(any(unix, windows))]
pub fn now(paths: &Paths, retention: crate::policy::Retention, aside: bool) -> Result<i32> {
    let (root, store) = (root_of(paths), store_of(paths));
    #[cfg(unix)]
    if aside {
        // After everything else that wants the machine.
        unsafe { libc::nice(10) };
    }
    let how = how(&root, &store, "termaxa project-copy", None);
    let start = std::time::Instant::now();
    let mut copy = keep::take(&how);
    let full = matches!(copy, Err(keep::Why::Full(..)));
    if full || copy.as_ref().is_ok_and(|c| c.untidy) {
        let tidied = keep::tidy(&how, retention.keep, retention.days);
        if let (Ok(copy), Ok(tidied)) = (&mut copy, tidied) {
            copy.stored = tidied.stored;
        }
    }
    if full {
        // With the old ones gone. When it is too much even so, the hook is
        // told, and does not try in front of every command.
        copy = keep::take(&how);
        if let Err(why @ keep::Why::Full(..)) = &copy {
            let _ = keep::give_up(&how, why);
        }
    }
    if aside {
        return Ok(0);
    }
    let copy = copy.map_err(|why| anyhow::anyhow!("the project was not copied: {why}"))?;
    println!("copy     : {}", copy.id);
    println!("project  : {}", crate::delete::real_path(&root).display());
    println!(
        "holds    : {} file(s) and folder(s){}",
        copy.files,
        match &copy.lacks {
            None => ", read back and at one moment".to_string(),
            Some(why) => format!(", and not all there is: {why}"),
        }
    );
    if !copy.left_out.is_empty() {
        println!("left out : {}", copy.left_out.join(", "));
    }
    println!(
        "took     : {} ms, {} new file(s), {}",
        start.elapsed().as_millis(),
        copy.new_files,
        keep::size(copy.new_bytes)
    );
    println!("all take : {}", keep::size(copy.stored));
    println!(
        "{}",
        dim(&format!("put back with `termaxa rollback {}`", copy.id))
    );
    Ok(0)
}

// ---- termaxa rollback p-.. ----

/// Whether a backup's id is that of a copy of the project.
pub fn is_id(id: &str) -> bool {
    id.starts_with("p-")
}

#[cfg(not(any(unix, windows)))]
pub fn rollback(id: &str, _: &[PathBuf]) -> Result<i32> {
    bail!("no backup with id `{id}`; `termaxa backups` lists them");
}

/// Put a copy of a project back. The copy is found by its id and says which
/// project it is of, so this works from anywhere, and when the project's
/// folder is gone.
#[cfg(any(unix, windows))]
pub fn rollback(id: &str, only: &[PathBuf]) -> Result<i32> {
    let projects = crate::paths::home_base()?.join("projects");
    let all = std::fs::read_dir(&projects).into_iter().flatten().flatten();
    let store = all
        .map(|p| p.path().join("project"))
        .find(|s| s.join("moments").join(id).is_file())
        .with_context(|| {
            format!("no copy of a project with id `{id}`; `termaxa backups` lists them")
        })?;
    let moment = keep::moments(&store)
        .into_iter()
        .find(|m| m.id == id)
        .with_context(|| format!("the record of `{id}` is damaged"))?;
    let root = PathBuf::from(&moment.root);
    let cwd = std::env::current_dir().unwrap_or_default();
    let only = only
        .iter()
        .map(|path| below(&cwd, path, &root))
        .collect::<Result<Vec<_>>>()?;
    let subject = format!("termaxa rollback {id}");
    let how = how(&root, &store, &subject, None);

    let back = keep::difference(&how, id, &only)?;
    println!("copy     : {} {}", moment.id, dim(&moment.ts));
    println!("made     : before `{}`", moment.before);
    println!("project  : {}", crate::delete::real_path(&root).display());
    if let Some(why) = &moment.lacks {
        println!("lacks    : {why}");
    }
    let listed = |title: &str, names: &[String]| {
        if !names.is_empty() {
            let more = match names.len() {
                0..=5 => String::new(),
                n => format!(" and {} more", n - 5),
            };
            let shown: Vec<&str> = names.iter().take(5).map(String::as_str).collect();
            println!("{title}{}{more}", shown.join(", "));
        }
    };
    listed("not in it: gone, and in no copy: ", &back.without);
    if back.different.is_empty() {
        println!("nothing to put back: what the copy has is as it was");
        return Ok(0);
    }
    println!("differs  : {}", back.different.len());
    let shown = by_folder(&back.different);
    for (path, is, inside) in shown.iter().take(20) {
        let is = match is {
            keep::Is::Gone => "gone   ",
            keep::Is::Changed => "changed",
            keep::Is::Another => "another",
            keep::Is::Renamed => "renamed",
        };
        let inside = match inside {
            0 => String::new(),
            n => dim(&format!("  and the {n} in it")),
        };
        println!("  {is}  {path}{inside}");
    }
    if shown.len() > 20 {
        println!("  and {} more", shown.len() - 20);
    }
    listed("stays    : new since then: ", &back.newer);
    listed(
        "goes     : new since then, where something else was: ",
        &back.goes,
    );
    listed("left out : ", &moment.left_out);
    print!("The project as it is now is copied first. Put these back? [y/N] ");
    use std::io::Write as _;
    std::io::stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    if !matches!(line.trim().to_lowercase().as_str(), "y" | "yes") {
        eprintln!("termaxa: rollback declined.");
        return Ok(1);
    }
    let done = keep::put_back(&how, id, &only)?;
    println!(
        "{} {} put back and read again. The project as it was before is {}",
        crate::ui::green("✓"),
        done.different.len(),
        done.present.id
    );
    Ok(0)
}

/// What differs, with a folder that is gone standing for all that was in it.
#[cfg(any(unix, windows))]
fn by_folder(different: &[(String, keep::Is)]) -> Vec<(&str, keep::Is, usize)> {
    let mut out: Vec<(&str, keep::Is, usize)> = Vec::new();
    for (path, is) in different {
        let up = out.iter_mut().find(|(folder, was, _)| {
            !matches!(was, keep::Is::Changed | keep::Is::Renamed)
                && path
                    .strip_prefix(*folder)
                    .is_some_and(|rest| rest.starts_with('/'))
        });
        match up {
            Some((.., inside)) => *inside += 1,
            None => out.push((path, *is, 0)),
        }
    }
    out
}

/// `path`, as given in `cwd`, from the project's top.
#[cfg(any(unix, windows))]
fn below(cwd: &Path, path: &Path, root: &Path) -> Result<Vec<u8>> {
    let full = cwd.join(path);
    // What it names may be gone, and the folders it was in with it.
    let mut there = full.as_path();
    let mut rest = Vec::new();
    let real = loop {
        match (there.canonicalize(), there.parent(), there.file_name()) {
            (Ok(real), ..) if rest.is_empty() && there.is_symlink() => {
                // The link itself, not where it leads.
                let _ = real;
                let parent = there.parent().unwrap_or(there).canonicalize()?;
                break parent.join(there.file_name().unwrap_or_default());
            }
            (Ok(real), ..) => break real,
            (Err(_), Some(parent), Some(name)) => {
                rest.push(name.to_os_string());
                there = parent;
            }
            _ => break full.clone(),
        }
    };
    let full = rest.iter().rev().fold(real, |p, name| p.join(name));
    match full.strip_prefix(root) {
        Ok(below) => Ok(keep::bytes(below.as_os_str())),
        Err(_) => {
            let root = crate::delete::real_path(root);
            bail!("{} is not in {}", path.display(), root.display())
        }
    }
}

/// How the copies of a project stand, for `termaxa doctor`: whether all is
/// well with them, and in words.
#[cfg(any(unix, windows))]
pub fn state(paths: &Paths) -> (bool, String) {
    let (store, state_dir) = (store_of(paths), &paths.state_dir);
    let all = keep::moments(&store);
    let slow = keep::slow(&root_of(paths)).map_or(String::new(), |why| format!(". {why}"));
    // What the last command had, which may be less than the copies say: a
    // full disk leaves the last good one standing.
    let noted = last_note(state_dir);
    if let Some(Note { id: None, .. }) = &noted {
        let why = noted.and_then(|n| n.lacks).unwrap_or_default();
        return (false, format!("the last command had none: {why}{slow}"));
    }
    if let Some(gone) = noted.and_then(|n| not_there(&n, &all)) {
        return (false, gone);
    }
    let Some(last) = all.last() else {
        let words = "none yet, the first command makes one";
        return (true, format!("{words}{slow}"));
    };
    let taken = keep::stored(&store).map_or(String::new(), |b| format!(", {}", keep::size(b)));
    let left = match last.left_out.is_empty() {
        true => String::new(),
        false => format!("; left out: {}", last.left_out.join(", ")),
    };
    let what = last
        .lacks
        .as_ref()
        .map_or("whole".to_string(), |why| format!("not whole: {why}"));
    let words = format!(
        "{}{taken}; the last, {}, is {what}{left}{slow}",
        number(all.len()),
        last.ts
    );
    (last.lacks.is_none(), words)
}

/// What the record has of the copy that the last command was to have.
#[cfg(any(unix, windows))]
fn last_note(state_dir: &Path) -> Option<Note> {
    if !state_dir.join("logs").is_dir() {
        return None;
    }
    let log = crate::audit::AuditLog::new(state_dir).ok()?;
    let last = log.read_last(200).ok()?;
    let runs = |e: &AuditEntry| e.decision != "deny" || e.enforced == Some(false);
    let mut notes = last.into_iter().rev().filter(runs);
    notes.find_map(|e| e.project_copy)
}

/// The newest copies are never taken away by Termaxa. When the last one on
/// the record is not among them, and none after it, something else did that.
#[cfg(any(unix, windows))]
fn not_there(last: &Note, all: &[keep::Moment]) -> Option<String> {
    let id = last.id.as_ref()?;
    let left = match all.last() {
        // Their names are the times they were made at.
        Some(newest) if newest.id >= *id => return None,
        Some(_) => format!(
            "; {} from before it can still be put back",
            number(all.len())
        ),
        None => String::new(),
    };
    Some(format!(
        "the last one, {id}, is not there any more: deleted, moved or damaged{left}"
    ))
}

#[cfg(any(unix, windows))]
fn number(copies: usize) -> String {
    match copies {
        1 => "1 copy".into(),
        n => format!("{n} copies"),
    }
}

#[cfg(not(any(unix, windows)))]
pub fn state(_: &Paths) -> (bool, String) {
    (false, "not on this system".into())
}

/// The copies of a project, for `termaxa backups`: the newest, and how many
/// there are.
#[cfg(any(unix, windows))]
pub fn show(state_dir: &Path) -> bool {
    let all = keep::moments(&state_dir.join("project"));
    let gone = last_note(state_dir).and_then(|n| not_there(&n, &all));
    if let Some(gone) = &gone {
        println!(
            "{} copies of the whole project: {gone}",
            crate::ui::amber("!")
        );
    }
    if all.is_empty() {
        return gone.is_some();
    }
    println!(
        "{}",
        bold(&format!("{} of the whole project", number(all.len())))
    );
    if all.len() > 10 {
        println!(
            "{}",
            dim("(the ten newest; `termaxa log` names the one of each command)")
        );
    }
    for m in all.iter().rev().take(10).rev() {
        println!(
            "{}  {}  {}{}\n    before: {}",
            m.id,
            dim(&m.ts),
            format_args!("{} file(s) and folder(s)", m.files),
            match &m.lacks {
                None => String::new(),
                Some(why) => format!(", not whole: {why}"),
            },
            dim(&m.before)
        );
    }
    true
}

#[cfg(not(any(unix, windows)))]
pub fn show(_: &Path) -> bool {
    false
}

// ---- termaxa report ----

/// What the copies in front of a session's commands came to.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Tally {
    /// Commands a copy was to be made in front of.
    pub commands: usize,
    pub whole: usize,
    /// Why the others had none that was whole, the most frequent first.
    pub why: Vec<(String, usize)>,
    /// How long commands waited, from the shortest to the longest.
    pub waits: Vec<u64>,
    pub left_out: Vec<String>,
    /// Questions that were not asked, because the copy was whole
    /// (`ask_unless_copied`).
    pub answered: usize,
    /// What was asked about, and what was refused.
    pub asked: About,
    pub refused: About,
}

/// Commands by what the gate could tell of what they lose.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct About {
    pub all: usize,
    /// Files of the project, and nothing else. Of a question, all of them in
    /// a whole copy.
    pub here: usize,
    /// A remote, a database, files that are not the project's or not in its
    /// copy.
    pub elsewhere: usize,
    /// Nothing: the line names no loss. That is a script or a build, whose
    /// losses are not in it, and as well a push or a new file, which has
    /// none the gate knows of.
    pub untold: usize,
}

impl About {
    fn count(&mut self, covers: Option<bool>) {
        self.all += 1;
        match covers {
            Some(true) => self.here += 1,
            Some(false) => self.elsewhere += 1,
            None => self.untold += 1,
        }
    }

    fn lines(&self, name: &str, here: &str) -> Vec<(String, String)> {
        let mut out = vec![(name.to_string(), self.all.to_string())];
        for (n, about) in [
            (self.here, here),
            (
                self.elsewhere,
                "about more than the project's files, or not all copied",
            ),
            (
                self.untold,
                "with no loss in the line: a push, a build, a script, a new file",
            ),
        ] {
            if n > 0 {
                out.push((String::new(), format!("{n} {about}")));
            }
        }
        out
    }
}

impl Tally {
    pub fn of(entries: &[&AuditEntry]) -> Tally {
        let mut out = Tally::default();
        let mut why: std::collections::BTreeMap<String, usize> = Default::default();
        for e in entries {
            let Some(note) = &e.project_copy else {
                continue;
            };
            if e.decision == "deny" {
                out.refused.count(note.covers);
                // One observed ran, and had its copy.
                if e.enforced != Some(false) {
                    continue;
                }
            }
            out.commands += 1;
            out.whole += note.whole as usize;
            out.answered += note.answered as usize;
            out.waits.push(note.ms);
            if e.decision == "ask" {
                out.asked
                    .count(note.covers.map(|covers| covers && note.whole));
            }
            if let Some(lacks) = &note.lacks {
                *why.entry(lacks.clone()).or_default() += 1;
            }
            for name in &note.left_out {
                if !out.left_out.contains(name) {
                    out.left_out.push(name.clone());
                }
            }
        }
        out.why = why.into_iter().collect();
        out.why
            .sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        out.waits.sort_unstable();
        out
    }

    pub fn any(&self) -> bool {
        self.commands + self.refused.all > 0
    }

    /// The report's lines, as a name and what it says.
    pub fn lines(&self) -> Vec<(String, String)> {
        let of = |part: usize, all: usize| match all {
            0 => "0".to_string(),
            _ => format!("{part} of {all} ({}%)", part * 100 / all),
        };
        let mut out = vec![(
            "Whole copy first".to_string(),
            of(self.whole, self.commands),
        )];
        if let Some(longest) = self.waits.last() {
            let half = self.waits[self.waits.len() / 2];
            out.push(("Waited".into(), format!("{half} ms (longest {longest} ms)")));
        }
        for (why, n) in self.why.iter().take(5) {
            out.push(("  not whole".into(), format!("{n}: {why}")));
        }
        if !self.left_out.is_empty() {
            out.push(("Left out".into(), self.left_out.join(", ")));
        }
        if self.answered > 0 {
            let what = "questions the copy answered (`ask_unless_copied`)";
            out.push(("Not asked".into(), format!("{} {what}", self.answered)));
        }
        out.extend(
            self.asked
                .lines("Asked", "about files that were all in a whole copy"),
        );
        out.extend(
            self.refused
                .lines("Refused", "about files of the project alone"),
        );
        out
    }
}
