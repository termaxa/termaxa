//! `check`, `log`, `stats` and `rollback` as a user drives them.
//!
//! These subcommands filter, count, confirm and preview — all of it inside
//! `dispatch`, which reads the process cwd and stdin and prints. There is no
//! seam to call, so the binary is the unit under test.
//!
//! Everything is seeded through the CLI: `run` is the only path that records
//! an approval and an exit code, which is what the outcome column renders.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

struct Output {
    stdout: String,
    stderr: String,
    code: i32,
}

fn termaxa(home: &Path, cwd: &Path, args: &[&str], stdin: &str) -> Output {
    run_termaxa(home, cwd, args, stdin, None)
}

/// Like `termaxa`, but the answer arrives the way a person's does: through a
/// terminal. An ask is answered only from a tty since Sep 10, 2026 - under
/// `wrap`, a harness's pipe never closed and the prompt blocked for two
/// minutes, and the agent noted it could have piped `y` into the same
/// stdin. A pipe carrying `y` is refused; this helper hands the child a
/// pseudo-terminal and types into it, which is the one path that approves.
#[cfg(unix)]
fn termaxa_tty(home: &Path, cwd: &Path, args: &[&str], answer: &str) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_termaxa"));
    cmd.args(args);
    at_a_terminal(home, cwd, cmd, answer)
}

/// `termaxa_tty` where no file larger than 32 or 64 KB can be written, which
/// fails a copy the way a full disk does and fails it for root too.
#[cfg(unix)]
fn termaxa_tty_short_of_room(home: &Path, cwd: &Path, args: &[&str], answer: &str) -> Output {
    let mut cmd = Command::new("sh");
    cmd.args(["-c", "trap '' XFSZ; ulimit -f 64; exec \"$0\" \"$@\""])
        .arg(env!("CARGO_BIN_EXE_termaxa"))
        .args(args);
    at_a_terminal(home, cwd, cmd, answer)
}

#[cfg(unix)]
fn at_a_terminal(home: &Path, cwd: &Path, mut cmd: Command, answer: &str) -> Output {
    use std::os::unix::io::FromRawFd;
    let (mut master, mut slave) = (0i32, 0i32);
    let rc = unsafe {
        // Apple's binding declares the termios and winsize pointers `*mut`,
        // glibc's `*const`; a `*mut` null coerces to either.
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(rc, 0, "openpty must succeed on a unix test machine");
    // SAFETY: both fds were just created by openpty and are owned here.
    let slave_file = unsafe { std::fs::File::from_raw_fd(slave) };
    let mut master_file = unsafe { std::fs::File::from_raw_fd(master) };
    cmd.current_dir(cwd)
        .env("TERMAXA_HOME", home)
        .env("NO_COLOR", "1")
        .stdin(Stdio::from(slave_file))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = cmd.spawn().expect("the binary must be runnable");
    drop(cmd); // the parent's copy of the slave closes here
    let _ = master_file.write_all(answer.as_bytes());
    let out = child.wait_with_output().expect("the child must exit");
    drop(master_file);
    Output {
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        code: out.status.code().unwrap_or(-1),
    }
}

fn run_termaxa(
    home: &Path,
    cwd: &Path,
    args: &[&str],
    stdin: &str,
    extra_path: Option<&Path>,
) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_termaxa"));
    cmd.args(args)
        .current_dir(cwd)
        .env("TERMAXA_HOME", home)
        .env("NO_COLOR", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Only the child's PATH is rewritten, so a stub binary cannot leak into
    // any other test in this process.
    if let Some(dir) = extra_path {
        let inherited = std::env::var("PATH").unwrap_or_default();
        cmd.env("PATH", format!("{}:{}", dir.display(), inherited));
    }
    let mut child = cmd.spawn().expect("the binary must be runnable");
    // A command may answer without reading stdin at all: `rollback` with an
    // unknown id refuses before it ever prompts. The child then exits while
    // this write is in flight and the pipe closes under it, which is the
    // child not needing what was offered rather than a failure of the test.
    // The assertions below carry the signal either way.
    let _ = child
        .stdin
        .take()
        .expect("stdin must be piped")
        .write_all(stdin.as_bytes());
    let out = child.wait_with_output().expect("the child must exit");
    Output {
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        code: out.status.code().unwrap_or(-1),
    }
}

/// A scratch tree, cleared first so a crashed earlier run cannot leak in.
/// Like `termaxa`, but gives up after `secs` and kills the child: the
/// wrapper used to recurse without end (#65), and a hung test is worse
/// than a failed one.
#[cfg(unix)]
fn termaxa_within(home: &Path, cwd: &Path, args: &[&str], stdin: &str, secs: u64) -> Output {
    termaxa_within_env(home, cwd, args, stdin, secs, &[])
}

/// `termaxa_within` with extra environment variables for the child.
fn termaxa_within_env(
    home: &Path,
    cwd: &Path,
    args: &[&str],
    stdin: &str,
    secs: u64,
    envs: &[(&str, &Path)],
) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_termaxa"));
    cmd.args(args)
        .current_dir(cwd)
        .env("TERMAXA_HOME", home)
        .env("NO_COLOR", "1")
        .envs(envs.iter().map(|(k, v)| (*k, *v)))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("the binary must be runnable");
    {
        let mut pipe = child.stdin.take().expect("stdin must be piped");
        let _ = pipe.write_all(stdin.as_bytes());
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    let mut timed_out = false;
    while child
        .try_wait()
        .expect("the child must be pollable")
        .is_none()
    {
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            timed_out = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let out = child.wait_with_output().expect("the child must exit");
    assert!(
        !timed_out,
        "termaxa {args:?} did not finish within {secs}s — the wrapper is recursing again (#65)"
    );
    Output {
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        code: out.status.code().unwrap_or(-1),
    }
}

fn scratch(tag: &str) -> PathBuf {
    let base = std::env::temp_dir().join(format!("termaxa-cli-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(base.join("home")).expect("scratch root must be creatable");
    base
}

/// Puts the policy a helper just wrote in force, as a person does with
/// `termaxa accept`: from 0.28.0 a policy this machine has not accepted
/// judges nothing, and the built-in starter judges in its place.
fn accept(root: &Path, proj: &Path) {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_termaxa"))
        .arg("accept")
        .current_dir(proj)
        .env("TERMAXA_HOME", root.join("home"))
        .env("NO_COLOR", "1")
        .output()
        .expect("the binary must be runnable");
    assert!(
        out.status.success(),
        "termaxa accept failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `sh` runs silently, `rm` is insurable, and everything else is asked about.
fn project(root: &Path) -> PathBuf {
    let proj = root.join("proj");
    std::fs::create_dir_all(proj.join(".termaxa")).expect("project dir must be creatable");
    std::fs::write(
        proj.join(".termaxa").join("policy.yaml"),
        "version: 1\ndefault: ask\nrules:\n  - match: \"rm -rf /*\"\n    action: deny\n  \
         - match: \"sh*\"\n    action: allow\n  - match: \"exit*\"\n    action: allow\n",
    )
    .expect("policy must be writable");
    accept(root, &proj);
    proj
}

/// A project that denies `terraform destroy` and asks about everything else.
#[cfg(unix)]
fn project_gating_terraform(root: &Path) -> PathBuf {
    let proj = root.join("proj");
    std::fs::create_dir_all(proj.join(".termaxa")).expect("project dir must be creatable");
    std::fs::write(
        proj.join(".termaxa").join("policy.yaml"),
        "version: 1\ndefault: ask\nrules:\n  - match: \"terraform destroy*\"\n    action: deny\n",
    )
    .expect("policy must be writable");
    accept(root, &proj);
    proj
}

/// A stub `terraform` that leaves a marker behind, so "did the preview spawn
/// anything?" is answerable as a fact rather than inferred from output.
#[cfg(unix)]
fn stub_terraform(bin_dir: &Path, marker: &Path) {
    std::fs::create_dir_all(bin_dir).expect("stub dir must be creatable");
    let path = bin_dir.join("terraform");
    std::fs::write(
        &path,
        format!(
            "#!/bin/sh\ntouch '{}'\necho 'Plan: 0 to add, 0 to change, 1 to destroy.'\n",
            marker.display()
        ),
    )
    .expect("stub must be writable");
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
        .expect("stub must be executable");
}

// A `#!/bin/sh` terraform on PATH, so unix only (#59).
#[cfg(unix)]
#[test]
fn a_denied_command_never_causes_the_preview_to_run_anything() {
    // v0.14.2, reported by Tim Schipper: `check` builds the preview before it
    // reports the decision, so DENYING a `terraform destroy` was the thing
    // that ran `terraform plan -destroy` in the working directory. The more
    // correctly the gate behaved, the more confidently it ran the plan.
    let tmp = scratch("deny-inert");
    let (home, proj) = (tmp.join("home"), project_gating_terraform(&tmp));
    let bin_dir = tmp.join("bin");
    let marker = tmp.join("plan-was-run");
    stub_terraform(&bin_dir, &marker);

    let denied = run_termaxa(
        &home,
        &proj,
        &["check", "terraform destroy -auto-approve"],
        "",
        Some(&bin_dir),
    );
    assert!(
        denied.stdout.contains("deny"),
        "the fixture must actually deny: {:?}",
        denied.stdout
    );
    assert!(
        !marker.exists(),
        "a denied command must not cause a subprocess"
    );

    // The other half: liveness is decided by the verdict, not switched off
    // altogether. A command that was not denied still gets a live preview.
    run_termaxa(
        &home,
        &proj,
        &["check", "terraform apply"],
        "",
        Some(&bin_dir),
    );
    assert!(
        marker.exists(),
        "an undenied command should still be previewed live"
    );
}

// Seeded through `run -- sh -c`, so unix only (#59).
#[cfg(unix)]
#[test]
fn log_filters_by_decision_and_by_source() {
    let tmp = scratch("log-filter");
    let (home, proj) = (tmp.join("home"), project(&tmp));

    termaxa(
        &home,
        &proj,
        &["check", "rm -rf /nonexistent-tmx-fixture"],
        "",
    );
    termaxa(&home, &proj, &["check", "cat notes.txt"], "");
    termaxa(&home, &proj, &["run", "--", "sh", "-c", "exit 0"], "");

    // The control leg: unfiltered, BOTH commands are there. Without it, a
    // filter test proves nothing when the seeding silently failed, because an
    // empty log excludes everything perfectly.
    let all = termaxa(&home, &proj, &["log", "-n", "50"], "").stdout;
    assert!(all.contains("rm -rf /"), "{all:?}");
    assert!(all.contains("cat notes.txt"), "{all:?}");

    let denied = termaxa(&home, &proj, &["log", "--decision", "deny"], "").stdout;
    assert!(denied.contains("rm -rf /"), "{denied:?}");
    assert!(
        !denied.contains("cat notes.txt"),
        "a filter that keeps everything is not a filter: {denied:?}"
    );

    let from_run = termaxa(&home, &proj, &["log", "--source", "run"], "").stdout;
    assert!(from_run.contains("exit 0"), "{from_run:?}");
    assert!(
        !from_run.contains("cat notes.txt"),
        "`check` entries are not `run` entries: {from_run:?}"
    );
}

// `sh -c`, and an answer through a pseudo-terminal, so unix only (#59).
#[cfg(unix)]
#[test]
fn the_log_says_what_became_of_each_command() {
    let tmp = scratch("log-outcome");
    let (home, proj) = (tmp.join("home"), project(&tmp));

    // Allowed and executed: an exit code, but no approval to report.
    termaxa(&home, &proj, &["run", "--", "sh", "-c", "exit 3"], "");
    // Asked, and approved: both.
    termaxa_tty(&home, &proj, &["run", "--", "touch", "yes-please"], "y\n");
    // Asked, and declined: nothing ran.
    termaxa(&home, &proj, &["run", "--", "touch", "no-thanks"], "n\n");

    let log = termaxa(&home, &proj, &["log", "-n", "50"], "").stdout;
    assert!(log.contains("→ exit 3"), "{log:?}");
    assert!(log.contains("→ approved, exit 0"), "{log:?}");
    assert!(log.contains("→ not run"), "{log:?}");
}

#[test]
fn stats_ranks_the_commands_that_were_denied() {
    let tmp = scratch("stats");
    let (home, proj) = (tmp.join("home"), project(&tmp));

    termaxa(
        &home,
        &proj,
        &["check", "rm -rf /nonexistent-tmx-fixture"],
        "",
    );
    termaxa(
        &home,
        &proj,
        &["check", "rm -rf /nonexistent-tmx-fixture"],
        "",
    );
    termaxa(
        &home,
        &proj,
        &["check", "rm -rf /nonexistent-tmx-other"],
        "",
    );
    termaxa(&home, &proj, &["check", "cat notes.txt"], "");

    // Same control: the allowed command is in the log, so its absence from the
    // denial ranking below is the ranking working rather than the log being
    // empty.
    let all = termaxa(&home, &proj, &["log", "-n", "50"], "").stdout;
    assert!(all.contains("cat notes.txt"), "{all:?}");

    let stats = termaxa(&home, &proj, &["stats"], "").stdout;
    assert!(stats.contains("top denied"), "{stats:?}");
    assert!(
        stats.contains("2× rm -rf /"),
        "the same denial twice is a count of two: {stats:?}"
    );
    assert!(
        !stats.contains("cat notes.txt"),
        "what was allowed is not a denial: {stats:?}"
    );
}

#[test]
fn stats_stays_quiet_about_denials_when_there_are_none() {
    let tmp = scratch("stats-quiet");
    let (home, proj) = (tmp.join("home"), project(&tmp));

    termaxa(&home, &proj, &["check", "cat notes.txt"], "");

    let stats = termaxa(&home, &proj, &["stats"], "").stdout;
    assert!(
        !stats.contains("top denied"),
        "an empty ranking is a heading with nothing under it: {stats:?}"
    );
}

/// Delete an insurable file through the gate and return the backup's id.
///
/// Insurance is best effort in production — `runner` prints "backup failed
/// (…); proceeding" and carries on — so a failure here must report what the
/// gate actually said, or the test just says "no backup" and leaves the cause
/// to guesswork.
#[cfg(unix)]
fn take_a_backup(home: &Path, proj: &Path) -> String {
    std::fs::write(proj.join("doomed.txt"), "precious\n").expect("file must be writable");
    let deleted = termaxa_tty(home, proj, &["run", "--", "rm", "doomed.txt"], "y\n");
    assert_eq!(
        deleted.code, 0,
        "the delete itself must succeed.\nstdout: {}\nstderr: {}",
        deleted.stdout, deleted.stderr
    );

    let listed = termaxa(home, proj, &["backups"], "").stdout;
    let id = listed
        .lines()
        .next()
        .unwrap_or_default()
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_string();
    assert!(
        !id.is_empty() && !listed.contains("no backups yet"),
        "the delete should have been insured.\nbackups: {listed:?}\n\
         run stdout: {}\nrun stderr: {}",
        deleted.stdout,
        deleted.stderr
    );
    id
}

// The backup is taken through a pseudo-terminal, so unix only (#59).
#[cfg(unix)]
#[test]
fn rollback_refuses_an_id_it_does_not_have() {
    let tmp = scratch("rollback-unknown");
    let (home, proj) = (tmp.join("home"), project(&tmp));
    take_a_backup(&home, &proj);

    // A backup exists, so "not found" cannot be reached by having none.
    let out = termaxa(&home, &proj, &["rollback", "definitely-not-an-id"], "y\n");
    assert_eq!(
        out.code,
        2,
        "an unknown id is an error: {out:?}",
        out = out.stderr
    );
    assert!(
        out.stderr.contains("no backup with id"),
        "and says so: {:?}",
        out.stderr
    );
}

// The backup is taken through a pseudo-terminal, so unix only (#59).
#[cfg(unix)]
#[test]
fn rollback_restores_nothing_unless_it_is_confirmed() {
    let tmp = scratch("rollback-declined");
    let (home, proj) = (tmp.join("home"), project(&tmp));
    let id = take_a_backup(&home, &proj);

    let out = termaxa(&home, &proj, &["rollback", &id], "n\n");
    assert_eq!(out.code, 1, "a decline is not a success");
    assert!(out.stderr.contains("rollback declined"), "{:?}", out.stderr);
    assert!(
        !proj.join("doomed.txt").exists(),
        "declining must leave the file deleted, not restore it"
    );

    // And confirming does restore it, so the guard is a gate rather than a wall.
    let out = termaxa(&home, &proj, &["rollback", &id], "y\n");
    assert_eq!(
        out.code, 0,
        "a confirmed rollback succeeds: {:?}",
        out.stderr
    );
    assert!(
        proj.join("doomed.txt").exists(),
        "the insured file must come back"
    );
    // The mark is part of the assertion on purpose: "1 path(s) restored" is
    // also a substring of "-1 path(s) restored", so a count that went the
    // wrong way would read as correct.
    assert!(
        out.stdout.contains("✓ 1 path(s) restored"),
        "the count is the report of what happened: {:?}",
        out.stdout
    );
}

/// Where a backup's copy lives on disk: a directory named for its id under
/// some `backups/` inside `home`. The state directory's name is a hash of
/// the project, so the test looks for the copy rather than computing it.
#[cfg(unix)]
fn backup_copy(home: &Path, id: &str) -> Option<PathBuf> {
    let mut stack = vec![home.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).ok()?.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            if path.file_name().is_some_and(|n| n == id)
                && path.parent().and_then(Path::file_name) == Some("backups".as_ref())
            {
                return Some(path);
            }
            stack.push(path);
        }
    }
    None
}

// The backups are taken through a pseudo-terminal, so unix only (#59).
#[cfg(unix)]
#[test]
fn prune_removes_only_what_retention_gives_up_and_the_kept_backup_still_restores() {
    // `backups --prune` is the one subcommand that deletes insurance, with no
    // limit: a retention rule read the wrong way round empties the store that
    // `rollback` restores from, and nothing says so until a rollback is needed.
    let tmp = scratch("prune");
    let (home, proj) = (tmp.join("home"), project(&tmp));

    // Two backups under the default retention (keep 50, 30 days), so the
    // prune each `take` does removes neither of them.
    std::fs::write(proj.join("old.txt"), "older\n").expect("file must be writable");
    let first = termaxa_tty(&home, &proj, &["run", "--", "rm", "old.txt"], "y\n");
    assert_eq!(first.code, 0, "{}", first.stderr);
    std::fs::write(proj.join("new.txt"), "newer\n").expect("file must be writable");
    let second = termaxa_tty(&home, &proj, &["run", "--", "rm", "new.txt"], "y\n");
    assert_eq!(second.code, 0, "{}", second.stderr);

    let listed = termaxa(&home, &proj, &["backups"], "").stdout;
    let ids: Vec<&str> = listed
        .lines()
        .filter(|l| l.starts_with("b-"))
        .filter_map(|l| l.split_whitespace().next())
        .collect();
    assert_eq!(ids.len(), 2, "both deletes must be insured: {listed:?}");
    let (older, newer) = (ids[0].to_string(), ids[1].to_string());
    assert!(listed.contains("rm old.txt") && listed.contains("rm new.txt"));

    // The control leg: under the default, nothing is old enough to go, and
    // both copies are still on disk afterwards.
    let out = termaxa(&home, &proj, &["backups", "--prune"], "");
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert!(out.stdout.contains("nothing to prune"), "{:?}", out.stdout);
    assert!(backup_copy(&home, &older).is_some(), "the default keeps it");
    assert!(backup_copy(&home, &newer).is_some(), "the default keeps it");

    // Keep the one most recent, at any age: the older backup is given up and
    // the newer one is not.
    std::fs::write(
        proj.join(".termaxa").join("policy.yaml"),
        "version: 1\ndefault: ask\nretention:\n  keep: 1\n  days: 0\nrules:\n  \
         - match: \"rm -rf /*\"\n    action: deny\n  - match: \"sh*\"\n    action: allow\n",
    )
    .expect("policy must be writable");
    accept(&tmp, &proj);
    let out = termaxa(&home, &proj, &["backups", "--prune"], "");
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert_eq!(out.stdout.trim(), format!("pruned 1: {older}"));

    assert!(
        backup_copy(&home, &older).is_none(),
        "the pruned copy must be gone from disk"
    );
    let kept = backup_copy(&home, &newer).expect("the kept copy must still be on disk");
    let manifest = std::fs::read_to_string(kept.parent().unwrap().join("manifest.jsonl"))
        .expect("the manifest must be readable");
    let prune_line = manifest
        .lines()
        .find(|l| l.contains("\"kind\":\"prune\""))
        .expect("the prune is recorded in the manifest");
    assert!(
        prune_line.contains(&older) && !prune_line.contains(&newer),
        "the record names what went and only that: {prune_line}"
    );
    let listed = termaxa(&home, &proj, &["backups"], "").stdout;
    assert!(
        listed
            .lines()
            .any(|l| l.starts_with(&older) && l.contains("(pruned)")),
        "{listed:?}"
    );

    // What was kept is still insurance: it restores. What was pruned refuses.
    let out = termaxa(&home, &proj, &["rollback", &newer], "y\n");
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert_eq!(
        std::fs::read_to_string(proj.join("new.txt")).expect("the kept backup must restore"),
        "newer\n"
    );
    let out = termaxa(&home, &proj, &["rollback", &older], "y\n");
    assert_ne!(out.code, 0, "a pruned backup cannot be restored");
    assert!(
        !proj.join("old.txt").exists(),
        "and nothing comes back from it"
    );
}

/// #65. Through the wrapper, an allowed command was never executed: the
/// runner's `sh` resolved to the shim again and the wrapper recursed until
/// killed. The residue test pinned a deny and a bypass; nothing pinned an
/// execution. The fixture allows `sh*` and `exit*`, so `sh -c "exit 3"` is
/// allowed at both levels, and its exit code must come back through the
/// wrapper and the shim.
// `wrap` around `sh`, so unix only (#59).
#[cfg(unix)]
#[test]
fn wrap_executes_what_it_allows() {
    let tmp = scratch("wrap-allow");
    let (home, proj) = (tmp.join("home"), project(&tmp));
    let out = termaxa_within(&home, &proj, &["wrap", "--", "sh", "-c", "exit 3"], "", 30);
    assert_eq!(
        out.code, 3,
        "stdout: {}\nstderr: {}",
        out.stdout, out.stderr
    );
    assert!(
        !out.stderr.contains("not interactive"),
        "the gate must not ask twice: {}",
        out.stderr
    );
    // A shell nested inside the approved command is the real one, not the
    // shim: one gate, and the inner exit code comes back.
    let out = termaxa_within(
        &home,
        &proj,
        &["wrap", "--", "sh", "-c", "sh -c 'exit 5'"],
        "",
        30,
    );
    assert_eq!(
        out.code, 5,
        "stdout: {}\nstderr: {}",
        out.stdout, out.stderr
    );
}

/// #65, the asked half: through the wrapper an approved delete asked twice
/// and then refused for lack of stdin, leaving the file in place and no
/// backup. Then (Sep 10, 2026, the first real agent under `wrap`) the ask
/// blocked for two minutes on a harness pipe that never closed, and the
/// agent itself pointed out that piping `y` into the same stdin would have
/// cleared its own gate. So: an ask is answered only from a terminal. Through
/// the wrapper with a pipe for stdin, an asked delete is refused at once,
/// with the reason, the file untouched, and nothing hangs. A person at a
/// terminal is exercised by the `run` tests through a pseudo-terminal.
// `wrap` around `sh`, so unix only (#59).
#[cfg(unix)]
#[test]
fn wrap_refuses_an_ask_when_nobody_is_at_a_terminal() {
    let tmp = scratch("wrap-unattended");
    let (home, proj) = (tmp.join("home"), project(&tmp));
    std::fs::write(proj.join("doomed.txt"), "precious").unwrap();

    let started = std::time::Instant::now();
    let out = termaxa_within(
        &home,
        &proj,
        &["wrap", "--", "sh", "-c", "rm -rf ./doomed.txt"],
        "y\n",
        30,
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "an unanswerable ask must not wait for an answer"
    );
    assert!(
        proj.join("doomed.txt").exists(),
        "a `y` on a pipe is not a person: the delete must not have run\nstdout: {}\nstderr: {}",
        out.stdout,
        out.stderr
    );
    assert!(
        out.stderr.contains("needs a human at a terminal"),
        "the refusal says why: {}",
        out.stderr
    );
    assert!(
        !out.stdout.contains("Proceed?") && !out.stderr.contains("Proceed?"),
        "no prompt is printed where nobody can answer it"
    );
}

/// #69. The shim forwarded only a leading, bare `-c`; `bash -lc` (Codex's
/// spelling), `bash -e -c`, `bash --norc -c` and `bash -o pipefail -c` ran
/// through the real shell ungated. Now every spelling is gated exactly once
/// and the shell's own options reach execution, while a script file and a
/// bare `-c` still pass through untouched.
// `wrap` around `sh` and `bash`, so unix only (#59).
#[cfg(unix)]
#[test]
fn wrap_reads_a_c_wherever_the_shell_would() {
    let tmp = scratch("wrap-cluster");
    let (home, proj) = (tmp.join("home"), project(&tmp));
    for spelling in [
        vec!["-c"],
        vec!["-lc"],
        vec!["-e", "-c"],
        vec!["--norc", "-c"],
        vec!["-o", "pipefail", "-c"],
    ] {
        let mut args = vec!["wrap", "--", "bash"];
        args.extend(spelling.iter().copied());
        args.push("exit 3");
        let out = termaxa_within(&home, &proj, &args, "", 30);
        let asks = out.stdout.matches("decision").count() + out.stderr.matches("decision").count();
        assert_eq!(
            out.code, 3,
            "{spelling:?}: stdout {}\nstderr {}",
            out.stdout, out.stderr
        );
        assert_eq!(
            asks, 1,
            "{spelling:?}: gated exactly once\n{}{}",
            out.stdout, out.stderr
        );
    }
    std::fs::write(proj.join("s.sh"), "exit 7\n").unwrap();
    let out = termaxa_within(&home, &proj, &["wrap", "--", "sh", "s.sh"], "", 30);
    assert_eq!(
        out.code, 7,
        "a script file is not read: {}{}",
        out.stdout, out.stderr
    );
    assert!(
        !out.stdout.contains("decision") && !out.stderr.contains("decision"),
        "no gate for a script file: {}{}",
        out.stdout,
        out.stderr
    );
}

/// Sep 10, 2026, under strace: Claude Code probes zsh at four absolute
/// paths and then runs `/bin/bash` by absolute path, so the shim on `PATH`
/// saw nothing and an unattended `rm -rf ./scratch` ran with no audit
/// entry. It honours `CLAUDE_CODE_SHELL` and reads `$SHELL` only when that
/// names bash or zsh. So the wrapped agent is handed, in both, the shim for
/// the shell it would have chosen itself - zsh when the machine has one,
/// else bash (Sep 11: v0.18.5 handed a zsh machine the bash shim and moved
/// the agent to `bash -l`). An operator value naming one of the shims is
/// kept; one pointing elsewhere is overridden and said.
// `wrap` around `sh`, so unix only (#59).
#[cfg(unix)]
#[test]
fn wrap_hands_the_agent_the_shim_for_its_own_shell_by_name() {
    let tmp = scratch("wrap-agent-shell");
    let (home, proj) = (tmp.join("home"), project(&tmp));
    std::fs::write(
        proj.join(".termaxa").join("policy.yaml"),
        "version: 1\ndefault: ask\nrules:\n  - match: \"sh*\"\n    action: allow\n  \
         - match: \"echo*\"\n    action: allow\n",
    )
    .unwrap();
    let out = termaxa_within(
        &home,
        &proj,
        &[
            "wrap",
            "--",
            "sh",
            "-c",
            "echo shell=$SHELL claude=$CLAUDE_CODE_SHELL",
        ],
        "",
        30,
    );
    let shims = home.join("shims");
    let shim = if shims.join("zsh").is_file() {
        shims.join("zsh")
    } else {
        shims.join("bash")
    };
    let want = format!("shell={} claude={}", shim.display(), shim.display());
    assert!(
        out.stdout.contains(&want),
        "want `{want}`\nstdout: {}\nstderr: {}",
        out.stdout,
        out.stderr
    );
    assert!(
        !out.stderr.contains("CLAUDE_CODE_SHELL was"),
        "nothing to override, nothing said: {}",
        out.stderr
    );

    let run = |value: &str| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_termaxa"));
        let out = cmd
            .args(["wrap", "--", "sh", "-c", "echo claude=$CLAUDE_CODE_SHELL"])
            .current_dir(&proj)
            .env("TERMAXA_HOME", &home)
            .env("NO_COLOR", "1")
            .env("CLAUDE_CODE_SHELL", value)
            .stdin(Stdio::null())
            .output()
            .expect("the binary must be runnable");
        (
            String::from_utf8_lossy(&out.stdout).to_string(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    };

    let (stdout, stderr) = run("/opt/homebrew/bin/bash");
    assert!(
        stdout.contains(&format!("claude={}", shim.display())),
        "an outside value is overridden: {stdout}"
    );
    assert!(
        stderr.contains("CLAUDE_CODE_SHELL was /opt/homebrew/bin/bash; set to"),
        "and the override is said: {stderr}"
    );

    // The operator pointing at one of the shims is choosing a shell inside
    // the gate, and is kept - the sh shim exists on every machine.
    let own = shims.join("sh");
    let (stdout, stderr) = run(&own.display().to_string());
    assert!(
        stdout.contains(&format!("claude={}", own.display())),
        "the operator's own shim is kept: {stdout}"
    );
    assert!(
        !stderr.contains("CLAUDE_CODE_SHELL was"),
        "and nothing is said: {stderr}"
    );
}

/// `termaxa demo` is the real `check` and `log` on a throwaway project: the
/// starter denying a recursive delete with its blast radius, a path rule on
/// `.env`, an ask with insurance planned, and the record. Nothing left
/// behind under the temp directory.
///
/// The state directory here is named `.termaxa`, as a user's is: until
/// v0.21.8 the project sat under it, where the floor's `*/.termaxa/*` rule
/// denied every check, and a home named anything else hid that. The temp
/// directory is the scratch tree too (`TMPDIR` on Unix, `TMP` and `TEMP` on
/// Windows), so the project's removal can be checked.
#[test]
fn demo_runs_the_real_gate_on_a_throwaway_project() {
    let tmp = scratch("demo");
    let home = tmp.join(".termaxa");
    let out = termaxa_within_env(
        &home,
        &tmp,
        &["demo"],
        "",
        60,
        &[("TMPDIR", &tmp), ("TMP", &tmp), ("TEMP", &tmp)],
    );
    assert_eq!(
        out.code, 0,
        "stdout: {}\nstderr: {}",
        out.stdout, out.stderr
    );
    for expected in [
        "12 files across 1 directory",
        "*rm -rf*",
        "path:*/.env",
        "Writing to or removing .env",
        "rm scratch/f1.txt",
        "[check] rm -rf ./scratch",
    ] {
        assert!(
            out.stdout.contains(expected),
            "want `{expected}` in:\n{}",
            out.stdout
        );
    }
    assert!(
        !out.stdout.contains("off limits"),
        "the demo's own project must not sit under the gate's files:\n{}",
        out.stdout
    );
    let leftovers: Vec<_> = std::fs::read_dir(&tmp)
        .map(|d| {
            d.flatten()
                .filter(|e| e.file_name().to_string_lossy().starts_with("termaxa-demo-"))
                .collect()
        })
        .unwrap_or_default();
    assert!(
        leftovers.is_empty(),
        "the project is removed afterwards: {leftovers:?}"
    );
}

/// The fail-mode knob. A payload that looks like a shell tool call but that
/// the reader cannot parse passes through by default (exit 0, no decision),
/// exactly as it always did; under `unrecognised: deny` it is refused with a
/// reason and exit 2. An unrelated payload is never refused, and a payload
/// the reader does understand is judged as before.
#[test]
fn an_unrecognised_shell_event_passes_through_by_default_and_is_refused_by_policy() {
    let tmp = scratch("unrecognised");
    let (home, proj) = (tmp.join("home"), project(&tmp));
    let renamed = format!(
        r#"{{"cwd": {}, "event": "beforeShellRun", "tool": {{"name": "shell", "args": {{"command": "rm -rf /"}}}}}}"#,
        serde_json::to_string(&proj.display().to_string()).unwrap()
    );
    let unrelated = format!(
        r#"{{"cwd": {}, "event": "fileRead", "path": "src/main.rs"}}"#,
        serde_json::to_string(&proj.display().to_string()).unwrap()
    );
    let readable = format!(
        r#"{{"cwd": {}, "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {{"command": "exit 3"}}}}"#,
        serde_json::to_string(&proj.display().to_string()).unwrap()
    );

    let out = termaxa(&home, &proj, &["hook"], &renamed);
    assert_eq!(
        out.code, 0,
        "default: pass through\nstdout {}\nstderr {}",
        out.stdout, out.stderr
    );
    assert!(
        out.stdout.trim().is_empty(),
        "default: no decision rendered: {}",
        out.stdout
    );

    let policy = proj.join(".termaxa").join("policy.yaml");
    let mut text = std::fs::read_to_string(&policy).unwrap();
    text.push_str("unrecognised: deny\n");
    std::fs::write(&policy, text).unwrap();
    accept(&tmp, &proj);

    let out = termaxa(&home, &proj, &["hook"], &renamed);
    assert_eq!(
        out.code, 2,
        "deny: refused\nstdout {}\nstderr {}",
        out.stdout, out.stderr
    );
    assert!(
        out.stdout.contains("\"deny\""),
        "deny rendered: {}",
        out.stdout
    );
    assert!(
        out.stdout.contains("not recognised"),
        "the reason says why: {}",
        out.stdout
    );

    let out = termaxa(&home, &proj, &["hook"], &unrelated);
    assert_eq!(
        out.code, 0,
        "an unrelated event is not a shell call: {}",
        out.stdout
    );
    assert!(out.stdout.trim().is_empty(), "{}", out.stdout);

    let out = termaxa(&home, &proj, &["hook"], &readable);
    assert_eq!(
        out.code, 0,
        "a readable payload is judged as before: {}{}",
        out.stdout, out.stderr
    );
    assert!(
        out.stdout.contains("\"allow\""),
        "exit* is allowed by the fixture: {}",
        out.stdout
    );
}

/// The insurance knob. When what a command loses cannot be copied first, the
/// person who approved it is told and asked again, `backup_failure: proceed`
/// runs it with a warning, and `backup_failure: deny` refuses it. Running
/// with a warning was the default through 0.30.0, where a hook has nobody to
/// warn.
#[cfg(unix)]
#[test]
fn a_command_with_no_copy_is_asked_about_and_the_policy_decides() {
    let tmp = scratch("backup-failure");
    let (home, proj) = (tmp.join("home"), project(&tmp));
    let junk = proj.join("junk");
    let run = |answer: &str| {
        let _ = std::fs::remove_dir_all(&junk);
        std::fs::create_dir_all(&junk).unwrap();
        let keep = junk.join("keep.txt");
        std::fs::write(&keep, "precious\n".repeat(40_000)).unwrap();
        // A copy on a Mac is a clone, which writes nothing for a limit to
        // stop: there it is a file nobody can read.
        if cfg!(target_os = "macos") {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&keep, std::fs::Permissions::from_mode(0o000)).unwrap();
        }
        let args = ["run", "--", "rm", "-rf", "./junk"];
        termaxa_tty_short_of_room(&home, &proj, &args, answer)
    };
    let policy = proj.join(".termaxa").join("policy.yaml");
    let text = std::fs::read_to_string(&policy).unwrap();
    let set = |line: &str| {
        std::fs::write(&policy, format!("{text}{line}")).unwrap();
        accept(&tmp, &proj);
    };

    let out = run("y\nn\n");
    assert!(junk.exists(), "no: {}{}", out.stdout, out.stderr);
    assert!(
        out.stderr.contains("no copy could be made of") && out.stderr.contains("keep.txt"),
        "the person is told what has no copy: {}",
        out.stderr
    );
    assert!(
        out.stdout.contains("Run it without a copy?"),
        "{}",
        out.stdout
    );
    let out = run("y\ny\n");
    assert!(!junk.exists(), "yes: {}{}", out.stdout, out.stderr);

    set("backup_failure: proceed\n");
    let out = run("y\n");
    assert!(!junk.exists(), "proceed: {}{}", out.stdout, out.stderr);
    assert!(out.stderr.contains("proceeding"), "{}", out.stderr);

    set("backup_failure: deny\n");
    let out = run("y\ny\n");
    assert!(junk.exists(), "deny: {}{}", out.stdout, out.stderr);
    assert!(
        out.stderr.contains("backup_failure: deny"),
        "the refusal names the knob: {}",
        out.stderr
    );
}

/// Every path under `root`, with each file's contents: what a run leaves
/// behind, compared whole, so a failure names what appeared or went.
fn tree(root: &Path) -> Vec<String> {
    fn walk(dir: &Path, root: &Path, out: &mut Vec<String>) {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .collect();
        entries.sort();
        for path in entries {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .display()
                .to_string();
            if path.is_dir() {
                out.push(format!("{rel}/"));
                walk(&path, root, out);
            } else {
                let text = std::fs::read_to_string(&path).unwrap_or_default();
                out.push(format!("{rel} :: {text}"));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out
}

/// A project that denies `git status` with a reason of its own, keeping its
/// pre-v0.8 state in the repo: the record, and a backup with its manifest.
fn project_with_legacy_state(root: &Path) -> PathBuf {
    let proj = root.join("proj");
    let state = proj.join(".termaxa");
    std::fs::create_dir_all(state.join("logs")).expect("legacy logs must be creatable");
    std::fs::create_dir_all(state.join("backups").join("b1"))
        .expect("legacy backups must be creatable");
    std::fs::write(
        state.join("policy.yaml"),
        "version: 1\ndefault: ask\nrules:\n  - match: \"git status*\"\n    action: deny\n    \
         reason: \"this project's own rule\"\n",
    )
    .expect("policy must be writable");
    std::fs::write(
        state.join("logs").join("audit.jsonl"),
        "{\"command\":\"ls\",\"decision\":\"allow\"}\n",
    )
    .expect("legacy record must be writable");
    std::fs::write(
        state.join("backups").join("b1").join("file.txt"),
        "payload\n",
    )
    .expect("legacy payload must be writable");
    std::fs::write(
        state.join("backups").join("manifest.jsonl"),
        "{\"id\":\"b1\"}\n",
    )
    .expect("legacy manifest must be writable");
    accept(root, &proj);
    proj
}

/// `replay` judges with the project's policy and creates or moves nothing.
/// Until v0.26.3 it found the project with `resolve`, which creates the
/// state directories and moves pre-v0.8 in-repo state out of the project
/// (Dmytro Latysh's review, Dec 7, 2026). The control is
/// `log` on the same layout: it reads the record, so it moves it, which
/// proves the layout is one the migration acts on and that a move is seen.
#[test]
fn replay_judges_with_the_projects_policy_and_creates_or_moves_nothing() {
    let root = scratch("replay-inert");
    let home = root.join("home");
    let proj = project_with_legacy_state(&root);
    let transcript = root.join("session.jsonl");
    std::fs::write(
        &transcript,
        "{\"type\":\"assistant\",\"message\":{\"content\":[{\"type\":\"tool_use\",\
         \"name\":\"Bash\",\"input\":{\"command\":\"git status\"}}]}}\n",
    )
    .expect("transcript must be writable");
    let before = tree(&root);
    let out = termaxa(
        &home,
        &proj,
        &["replay", &transcript.display().to_string()],
        "",
    );
    assert_eq!(out.code, 0, "{}{}", out.stdout, out.stderr);
    assert!(
        out.stdout.contains("this project's own rule"),
        "replay must judge with the project's policy:\n{}",
        out.stdout
    );
    assert_eq!(
        tree(&root),
        before,
        "replay changed the disk; its stderr:\n{}",
        out.stderr
    );

    let control = scratch("replay-inert-control");
    let proj = project_with_legacy_state(&control);
    let out = termaxa(&control.join("home"), &proj, &["log"], "");
    assert!(
        !proj
            .join(".termaxa")
            .join("logs")
            .join("audit.jsonl")
            .exists(),
        "the control did not move the record, so this layout proves nothing:\n{}{}",
        out.stdout,
        out.stderr
    );
}
