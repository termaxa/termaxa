//! What the copy taken before a command holds, what happens when it cannot
//! be taken, and what `rollback` does with it.
//!
//! The hook is asked the way Claude Code asks it, the loss is then done to
//! the files by hand, and `rollback` is the program's own. Measured on
//! 0.30.0 (Dec 23, 2026), where most of these failed: of two deletes on a
//! line the first was copied, a copy that failed was passed over in
//! silence, and `rollback` wrote through a link that stood in a file's
//! place.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

struct Output {
    stdout: String,
    stderr: String,
    code: i32,
}

/// A project and a home of its own for the gate, removed when it goes.
struct Scratch {
    root: PathBuf,
    proj: PathBuf,
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// What the hook answered: the decision, `None` for silence, and its reason.
struct Answer {
    decision: Option<String>,
    reason: String,
}

impl Answer {
    fn is(&self, decision: &str) -> bool {
        self.decision.as_deref() == Some(decision)
    }
}

impl Scratch {
    /// `mode` is `observe` or `enforce`; `echo` runs unasked and everything
    /// else is the policy's default, an ask. The floor rule is what lets a
    /// policy observe at all.
    fn new(tag: &str, mode: &str) -> Self {
        let root = std::env::temp_dir().join(format!("termaxa-cr-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for home in ["home", "user"] {
            std::fs::create_dir_all(root.join(home)).unwrap();
        }
        // Where the disk says it is: `/var` is a link on macOS.
        let root = root.canonicalize().unwrap();
        let root = match root.to_str().and_then(|s| s.strip_prefix(r"\\?\")) {
            Some(plain) => PathBuf::from(plain),
            None => root,
        };
        let proj = root.join("proj");
        std::fs::create_dir_all(proj.join(".termaxa")).unwrap();
        std::fs::write(
            proj.join(".termaxa").join("policy.yaml"),
            format!(
                "version: 1\nmode: {mode}\ndefault: ask\nrules:\n  - match: \"echo *\"\n    action: allow\n  \
                 - match: \"mkfs*\"\n    action: deny\n    floor: true\n"
            ),
        )
        .unwrap();
        let s = Self { root, proj };
        let accepted = s.termaxa(&["accept"], "");
        assert_eq!(accepted.code, 0, "{}{}", accepted.stdout, accepted.stderr);
        s
    }

    /// A program in the project, with a home of its own and nothing in it:
    /// what a line reaches in the home directory of whoever runs the tests
    /// decides nothing.
    fn command(&self, program: &str) -> Command {
        let mut c = Command::new(program);
        c.current_dir(&self.proj)
            .env("HOME", self.root.join("user"))
            .env("USERPROFILE", self.root.join("user"))
            .env("TERMAXA_HOME", self.root.join("home"))
            .env("NO_COLOR", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c
    }

    fn termaxa(&self, args: &[&str], stdin: &str) -> Output {
        let mut child = self
            .command(env!("CARGO_BIN_EXE_termaxa"))
            .args(args)
            .spawn()
            .expect("the binary must be runnable");
        let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
        output_of(child)
    }

    fn payload(&self, line: &str) -> String {
        serde_json::json!({
            "session_id": "s1",
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_use_id": "t1",
            "cwd": self.proj.display().to_string(),
            "tool_input": { "command": line },
        })
        .to_string()
    }

    fn hook(&self, line: &str) -> Answer {
        self.answer(self.termaxa(&["hook"], &self.payload(line)))
    }

    fn answer(&self, out: Output) -> Answer {
        let said: serde_json::Value = serde_json::from_str(&out.stdout).unwrap_or_default();
        let said = &said["hookSpecificOutput"];
        Answer {
            decision: said["permissionDecision"].as_str().map(String::from),
            reason: said["permissionDecisionReason"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
        }
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let p = self.proj.join(name);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, text).unwrap();
        p
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.proj.join(name)).unwrap_or_else(|e| format!("({e})"))
    }

    /// The ids `termaxa backups` lists, oldest first.
    fn backups(&self) -> Vec<String> {
        self.termaxa(&["backups"], "")
            .stdout
            .lines()
            .filter(|l| l.starts_with("b-"))
            .filter_map(|l| l.split_whitespace().next().map(String::from))
            .collect()
    }

    fn rollback(&self, id: &str) -> Output {
        self.termaxa(&["rollback", id], "y\n")
    }

    /// Where the gate keeps this project's copies.
    fn backups_dir(&self) -> PathBuf {
        let said = self.termaxa(&["paths"], "").stdout;
        let line = said.lines().find(|l| l.starts_with("backups:")).unwrap();
        PathBuf::from(line.trim_start_matches("backups:").trim())
    }

    /// The hook asked of `line` at a moment when `a.txt` cannot be copied:
    /// no room for a file its size on Unix, where a full disk fails the
    /// write the same way, and on Windows a file another program holds
    /// open. Both fail for an administrator too. A copy on a Mac is a clone,
    /// which writes nothing for a limit to stop (found by CI, Dec 24, 2026):
    /// there it is a file nobody can read.
    #[cfg(unix)]
    fn hook_that_cannot_copy(&self, line: &str) -> Answer {
        let _ = std::fs::remove_file(self.proj.join("a.txt"));
        let at = self.write("a.txt", &"precious\n".repeat(40_000));
        if cfg!(target_os = "macos") {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o000)).unwrap();
        }
        let mut child = self
            .command("sh")
            .args(["-c", "trap '' XFSZ; ulimit -f 64; exec \"$0\" hook"])
            .arg(env!("CARGO_BIN_EXE_termaxa"))
            .spawn()
            .expect("sh must be runnable");
        let _ = child
            .stdin
            .take()
            .unwrap()
            .write_all(self.payload(line).as_bytes());
        self.answer(output_of(child))
    }

    #[cfg(windows)]
    fn hook_that_cannot_copy(&self, line: &str) -> Answer {
        use std::os::windows::fs::OpenOptionsExt;
        let at = self.write("a.txt", "precious\n");
        let held = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(at)
            .unwrap();
        let said = self.hook(line);
        drop(held);
        said
    }
}

fn output_of(child: std::process::Child) -> Output {
    let out = child.wait_with_output().unwrap();
    Output {
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        code: out.status.code().unwrap_or(-1),
    }
}

#[cfg(unix)]
fn link(to: &str, at: &Path) {
    std::os::unix::fs::symlink(to, at).unwrap();
}

/// `rm a.txt && rm b.txt` was answered with both files and one backup id,
/// and the backup held `a.txt`: the copy stopped at the first command of
/// the line that had anything to copy.
#[test]
fn everything_a_line_loses_is_in_its_one_backup() {
    for (tag, line) in [
        ("two-deletes", "rm a.txt && rm b.txt"),
        ("delete-then-write", "rm a.txt; echo x > b.txt"),
        ("two-writes", "echo x > a.txt; echo y > b.txt"),
        ("delete-into-a-file", "rm a.txt > b.txt"),
        ("two-directories", "rm a.txt && cd sub && rm c.txt"),
    ] {
        let s = Scratch::new(tag, "observe");
        s.write("a.txt", "precious a\n");
        s.write("b.txt", "precious b\n");
        s.write("sub/c.txt", "precious c\n");
        s.hook(line);
        for f in ["a.txt", "b.txt", "sub/c.txt"] {
            std::fs::remove_file(s.proj.join(f)).unwrap();
        }
        let ids = s.backups();
        assert_eq!(ids.len(), 1, "{line}: one line, one backup: {ids:?}");
        let back = s.rollback(&ids[0]);
        assert_eq!(back.code, 0, "{line}: {}{}", back.stdout, back.stderr);
        assert_eq!(s.read("a.txt"), "precious a\n", "{line}");
        let second = if line.contains("c.txt") {
            ("sub/c.txt", "precious c\n")
        } else {
            ("b.txt", "precious b\n")
        };
        assert_eq!(s.read(second.0), second.1, "{line}");
    }
}

/// Every command that replaces a file it names gets the copy the preview
/// speaks of. `tee` was allowed by the starter and copied nothing.
#[test]
fn whatever_writes_over_a_file_by_name_is_copied_first() {
    for (tag, line) in [
        ("tee", "tee a.txt < new.txt"),
        ("dd", "dd if=new.txt of=a.txt"),
        ("truncate", "truncate -s 0 a.txt"),
        ("sort", "sort -o a.txt a.txt"),
        ("sort-long", "sort --output=a.txt new.txt"),
    ] {
        let s = Scratch::new(tag, "observe");
        s.write("a.txt", "b\na\n");
        s.write("new.txt", "new\n");
        s.hook(line);
        let ids = s.backups();
        assert_eq!(ids.len(), 1, "{line} is copied for");
        s.write("a.txt", "gone\n");
        assert_eq!(s.rollback(&ids[0]).code, 0, "{line}");
        assert_eq!(s.read("a.txt"), "b\na\n", "{line}");
    }
    // An append loses nothing.
    let s = Scratch::new("tee-a", "observe");
    s.write("a.txt", "b\na\n");
    s.hook("tee -a a.txt < a.txt");
    assert!(s.backups().is_empty());
}

/// The commands that take more than the file they name, undone whole: a move
/// onto a file takes its source away, a mirror replaces some files and
/// removes others, and a clean takes what git never had.
#[test]
fn a_move_a_mirror_and_a_clean_are_undone_whole() {
    for (tag, line) in [
        ("move", "mv new.txt a.txt"),
        ("mirror", "rsync -a --delete pack/ docs/"),
        ("clean", "git clean -fd docs"),
        ("clean-more", "git clean -q -f -d -x docs"),
    ] {
        let s = Scratch::new(tag, "observe");
        git(&s.proj, &["init", "-q"]);
        s.write("a.txt", "a\n");
        s.write("new.txt", "new\n");
        s.write("pack/kept.md", "theirs\n");
        s.write("docs/kept.md", "mine\n");
        s.write("docs/only here.md", "only here\n");
        s.write("docs/deep/er.md", "deeper\n");
        let files = [
            ("a.txt", "a\n"),
            ("new.txt", "new\n"),
            ("docs/kept.md", "mine\n"),
            ("docs/only here.md", "only here\n"),
            ("docs/deep/er.md", "deeper\n"),
        ];
        s.hook(line);
        let ids = s.backups();
        assert_eq!(ids.len(), 1, "{line} is copied for");
        if tag == "move" {
            std::fs::rename(s.proj.join("new.txt"), s.proj.join("a.txt")).unwrap();
        } else {
            std::fs::remove_dir_all(s.proj.join("docs")).unwrap();
        }
        if tag == "mirror" {
            s.write("docs/kept.md", "theirs\n");
        }
        let back = s.rollback(&ids[0]);
        assert_eq!(back.code, 0, "{line}: {}{}", back.stdout, back.stderr);
        for (name, text) in files {
            assert_eq!(s.read(name), text, "{line}: {name}");
        }
    }
    // What a clean would remove is said before it is asked about.
    let s = Scratch::new("clean-said", "enforce");
    git(&s.proj, &["init", "-q"]);
    s.write("docs/notes.md", "mine\n");
    let said = s.hook("git clean -fd docs");
    assert!(said.is("ask"), "{:?}", said.decision);
    assert!(said.reason.contains("docs"), "{}", said.reason);
    assert!(said.reason.contains("backup b-"), "{}", said.reason);
    // Nothing to remove, or a dry run: no copy.
    let taken = s.backups().len();
    s.hook("git clean -n -fd docs");
    s.hook("git clean -fd pack");
    assert_eq!(s.backups().len(), taken);
}

/// After `--` a name that starts with a dash is a file.
#[test]
fn a_name_that_starts_with_a_dash_is_copied_after_two_dashes() {
    let s = Scratch::new("dash", "observe");
    s.write("sub/-old.txt", "precious\n");
    s.hook("cd sub && rm -- -old.txt");
    let ids = s.backups();
    assert_eq!(ids.len(), 1);
    std::fs::remove_file(s.proj.join("sub").join("-old.txt")).unwrap();
    assert_eq!(s.rollback(&ids[0]).code, 0);
    assert_eq!(s.read("sub/-old.txt"), "precious\n");
}

/// The shell takes a backslash and quotes out of a name before the command
/// sees it, and so does the copy. `rm my\\ file.txt` was read as a file
/// that is not there, and copied nothing.
#[test]
fn a_name_the_shell_unquotes_is_copied_under_its_own_name() {
    for (tag, typed, name) in [
        ("space", r"my\ file.txt", "my file.txt"),
        ("apostrophe", r"John\'s\ notes.md", "John's notes.md"),
        ("quoted-apostrophe", r"'John'\''s.md'", "John's.md"),
        ("dollar", "'$old.txt'", "$old.txt"),
        ("dollar-escaped", r"\$old.txt", "$old.txt"),
        ("in-a-directory", r"some\ docs/a\ b.md", "some docs/a b.md"),
    ] {
        for verb in ["rm", "echo x >", "truncate -s 0"] {
            let line = format!("{verb} {typed}");
            let s = Scratch::new(tag, "observe");
            let at = s.write(name, "precious\n");
            s.hook(&line);
            let ids = s.backups();
            assert_eq!(ids.len(), 1, "{line}");
            std::fs::remove_file(at).unwrap();
            assert_eq!(s.rollback(&ids[0]).code, 0, "{line}");
            assert_eq!(s.read(name), "precious\n", "{line}");
        }
    }
}

/// The promise `docs/observe-mode.md` makes: a command whose copy cannot be
/// taken at the moment it runs is held. The hook dropped the error, and the
/// command ran.
#[test]
fn a_copy_that_fails_is_held_in_observe_mode_and_said() {
    let s = Scratch::new("fails-observe", "observe");
    for line in ["rm a.txt", "echo x > a.txt", "rm b.txt a.txt"] {
        s.write("b.txt", "b\n");
        let said = s.hook_that_cannot_copy(line);
        assert!(said.is("deny"), "{line}: held, not {:?}", said.decision);
        assert!(said.reason.contains("no copy"), "{line}: {}", said.reason);
        assert!(said.reason.contains("a.txt"), "{line}: {}", said.reason);
        let why = said.reason.split(" | ").next().unwrap();
        assert!(!why.contains("b.txt"), "{line}: {}", said.reason);
    }
    // What loses nothing needs no copy.
    for line in ["ls", "echo x > new.txt", "echo x >> a.txt"] {
        let said = s.hook_that_cannot_copy(line);
        assert!(said.decision.is_none(), "{line}: {:?}", said.decision);
    }
}

/// In enforce mode the person is asked, and told: an ask says there is no
/// copy, and what a rule allows because it is copied first is asked when it
/// cannot be.
#[test]
fn a_copy_that_fails_is_said_in_enforce_mode_and_nothing_runs_unasked() {
    let s = Scratch::new("fails-enforce", "enforce");
    for line in ["rm a.txt", "echo x > a.txt"] {
        let said = s.hook_that_cannot_copy(line);
        assert!(said.is("ask"), "{line}: asked, not {:?}", said.decision);
        assert!(said.reason.contains("no copy"), "{line}: {}", said.reason);
    }
    assert!(s.hook_that_cannot_copy("echo x > new.txt").is("allow"));
}

/// What the policy says of a failed copy is kept: `deny` refuses, and an
/// explicit `proceed` lets the command be judged as it was, and says it.
#[test]
fn the_policy_decides_what_a_failed_copy_does() {
    for (value, asked, allowed) in [("deny", "deny", "deny"), ("proceed", "ask", "allow")] {
        let s = Scratch::new(&format!("fails-{value}"), "enforce");
        let policy = s.proj.join(".termaxa").join("policy.yaml");
        let text = std::fs::read_to_string(&policy).unwrap();
        std::fs::write(&policy, format!("{text}backup_failure: {value}\n")).unwrap();
        assert_eq!(s.termaxa(&["accept"], "").code, 0);
        let said = s.hook_that_cannot_copy("rm a.txt");
        assert!(said.is(asked), "{value}: {:?}", said.decision);
        assert!(said.reason.contains("a.txt"), "{value}: {}", said.reason);
        let said = s.hook_that_cannot_copy("echo x > a.txt");
        assert!(said.is(allowed), "{value}: {:?}", said.decision);
        assert!(said.reason.contains("no copy"), "{value}: {}", said.reason);
    }
}

/// A delete past the copy budget that no rule names is the policy's default
/// ask. Observe mode asks nobody, and ran it.
#[test]
fn what_is_past_the_budget_is_held_in_observe_mode_and_asked_in_enforce() {
    let big = |s: &Scratch| {
        std::fs::create_dir_all(s.proj.join("big")).unwrap();
        for i in 0..5_001 {
            std::fs::write(s.proj.join("big").join(format!("f{i}")), "").unwrap();
        }
        for f in ["a", "b", "c"] {
            s.write(&format!("{f}/x.txt"), "x\n");
        }
    };
    let s = Scratch::new("budget-observe", "observe");
    big(&s);
    // The fourth target too, which the preview does not get to.
    for line in ["rm -r big", "rm -r a b c big"] {
        let said = s.hook(line);
        assert!(said.is("deny"), "{line}: held, not {:?}", said.decision);
        assert!(said.reason.contains("big"), "{line}: {}", said.reason);
    }
    let s = Scratch::new("budget-enforce", "enforce");
    big(&s);
    for line in ["rm -r big", "rm -r a b c big"] {
        let said = s.hook(line);
        assert!(said.is("ask"), "{line}: {:?}", said.decision);
        assert!(said.reason.contains("NOT recoverable"), "{}", said.reason);
        assert!(said.reason.contains("big"), "{line}: {}", said.reason);
    }
    // What could be copied was: `a`, `b` and `c` of the second line.
    let ids = s.backups();
    assert_eq!(ids.len(), 1);
    std::fs::remove_dir_all(s.proj.join("a")).unwrap();
    assert_eq!(s.rollback(&ids[0]).code, 0);
    assert_eq!(s.read("a/x.txt"), "x\n");
}

/// A pipe or a socket holds nothing to copy, and one in a directory failed
/// the copy of all the rest.
#[cfg(unix)]
#[test]
fn a_pipe_in_a_directory_is_no_loss_and_the_rest_is_copied() {
    let s = Scratch::new("pipe", "observe");
    s.write("run/keep.txt", "precious\n");
    let made = Command::new("mkfifo")
        .arg(s.proj.join("run").join("pipe"))
        .status()
        .expect("mkfifo");
    assert!(made.success());
    let said = s.hook("rm -r run");
    assert!(said.decision.is_none(), "{}", said.reason);
    let ids = s.backups();
    assert_eq!(ids.len(), 1);
    std::fs::remove_dir_all(s.proj.join("run")).unwrap();
    assert_eq!(s.rollback(&ids[0]).code, 0);
    assert_eq!(s.read("run/keep.txt"), "precious\n");
}

/// One file that cannot be read does not cost the others their copy, and is
/// named. Not as root, who can read anything.
#[cfg(unix)]
#[test]
fn one_unreadable_file_is_named_and_the_others_are_copied() {
    use std::os::unix::fs::PermissionsExt as _;
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let s = Scratch::new("unreadable", "enforce");
    s.write("keep/a.txt", "precious\n");
    let locked = s.write("keep/locked.txt", "locked\n");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    let said = s.hook("rm -r keep");
    assert!(said.is("ask"));
    assert!(said.reason.contains("no copy"), "{}", said.reason);
    assert!(said.reason.contains("locked.txt"), "{}", said.reason);
    let ids = s.backups();
    assert_eq!(ids.len(), 1, "what could be copied was");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::remove_dir_all(s.proj.join("keep")).unwrap();
    assert_eq!(s.rollback(&ids[0]).code, 0);
    assert_eq!(s.read("keep/a.txt"), "precious\n");
}

/// `ln -sf app.py notes.md` replaces the notes with a link to the program,
/// and rolling it back wrote the notes through that link, over the program,
/// and reported success.
#[cfg(unix)]
#[test]
fn rollback_replaces_a_link_that_stands_in_the_files_place() {
    let s = Scratch::new("through-link", "observe");
    s.write("app.py", "the program\n");
    let notes = s.write("notes.md", "my notes\n");
    s.hook("ln -sf app.py notes.md");
    std::fs::remove_file(&notes).unwrap();
    link("app.py", &notes);
    let ids = s.backups();
    let back = s.rollback(&ids[0]);
    assert_eq!(back.code, 0, "{}{}", back.stdout, back.stderr);
    assert_eq!(s.read("app.py"), "the program\n", "the other file is whole");
    assert_eq!(s.read("notes.md"), "my notes\n");
    assert!(!std::fs::symlink_metadata(&notes)
        .unwrap()
        .file_type()
        .is_symlink());
}

/// The same with the link leading out of the project, where nothing the
/// gate restores was ever kept.
#[cfg(unix)]
#[test]
fn rollback_writes_nothing_outside_through_a_link() {
    let s = Scratch::new("link-outside", "observe");
    let outside = s.root.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("authorized_keys"), "my key\n").unwrap();

    // The file itself.
    let notes = s.write("notes.md", "someone's key\n");
    s.hook("rm notes.md");
    std::fs::remove_file(&notes).unwrap();
    link(
        outside.join("authorized_keys").to_str().unwrap(),
        &s.proj.join("notes.md"),
    );
    let ids = s.backups();
    assert_eq!(s.rollback(&ids[0]).code, 0);
    let there = |f: &str| std::fs::read_to_string(outside.join(f)).unwrap();
    assert_eq!(there("authorized_keys"), "my key\n");
    assert_eq!(s.read("notes.md"), "someone's key\n");

    // A file in a tree that comes back.
    s.write("docs/authorized_keys", "someone's key\n");
    s.hook("rm -r docs");
    std::fs::remove_file(s.proj.join("docs").join("authorized_keys")).unwrap();
    link(
        outside.join("authorized_keys").to_str().unwrap(),
        &s.proj.join("docs").join("authorized_keys"),
    );
    let ids = s.backups();
    assert_eq!(s.rollback(ids.last().unwrap()).code, 0);
    assert_eq!(there("authorized_keys"), "my key\n");
    assert_eq!(s.read("docs/authorized_keys"), "someone's key\n");

    // A directory on the way to it: nothing is written, and it says why.
    s.write("sub/authorized_keys", "someone's key\n");
    s.hook("rm sub/authorized_keys");
    std::fs::remove_dir_all(s.proj.join("sub")).unwrap();
    link(outside.to_str().unwrap(), &s.proj.join("sub"));
    let ids = s.backups();
    let back = s.rollback(ids.last().unwrap());
    assert_ne!(back.code, 0, "{}", back.stdout);
    assert!(back.stderr.contains("link"), "{}", back.stderr);
    assert_eq!(there("authorized_keys"), "my key\n");
}

/// A junction is the link to a directory that anybody can make on Windows.
/// None is written through, and where one led is said when it is replaced,
/// since no copy of it can be made.
#[cfg(windows)]
#[test]
fn rollback_writes_nothing_through_a_junction() {
    let s = Scratch::new("junction", "observe");
    let outside = s.root.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("config"), "my config\n").unwrap();
    let junction = |at: &Path| {
        let made = Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(at)
            .arg(&outside)
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&made.stderr).to_string();
        let is = std::fs::symlink_metadata(at).map(|m| m.file_type().is_symlink());
        assert!(is.is_ok_and(|is| is), "no junction: {said}");
    };
    let there = || std::fs::read_to_string(outside.join("config")).unwrap();

    // On the way to the file: nothing is written, and it says why.
    s.write("sub/config", "another's config\n");
    s.hook("rm sub/config");
    std::fs::remove_dir_all(s.proj.join("sub")).unwrap();
    junction(&s.proj.join("sub"));
    let back = s.rollback(s.backups().last().unwrap());
    assert_ne!(back.code, 0, "{}", back.stdout);
    assert!(back.stderr.contains("is a link now"), "{}", back.stderr);
    assert_eq!(there(), "my config\n");

    // In the place of the directory, and of a file.
    for (line, name, file) in [
        ("rm -r docs", "docs", "docs/config"),
        ("rm notes.md", "notes.md", "notes.md"),
    ] {
        let at = s.proj.join(name);
        s.write(file, "another's config\n");
        s.hook(line);
        let _ = std::fs::remove_dir_all(&at);
        let _ = std::fs::remove_file(&at);
        junction(&at);
        let back = s.rollback(s.backups().last().unwrap());
        assert_eq!(back.code, 0, "{line}: {}{}", back.stdout, back.stderr);
        assert!(back.stdout.contains("was a link to"), "{}", back.stdout);
        assert_eq!(there(), "my config\n", "{line}");
        assert_eq!(s.read(file), "another's config\n", "{line}");
        let now = std::fs::symlink_metadata(&at).unwrap();
        assert!(!now.file_type().is_symlink(), "{line}");
    }
}

/// At a link, some commands write the file it leads to and some put their
/// own in its place. What each takes comes back, and what it did not take
/// stays as the person left it.
#[cfg(unix)]
#[test]
fn a_write_at_a_link_is_copied_for_what_it_takes() {
    for (tag, line, through) in [
        ("redirect", "echo x > link", true),
        ("tee", "tee link < new.txt", true),
        ("cp", "cp new.txt link", true),
        ("truncate", "truncate -s 0 link", true),
        ("mv", "mv new.txt link", false),
        ("ln", "ln -sf new.txt link", false),
        ("sed", "sed -i s/a/b/ link", false),
    ] {
        let s = Scratch::new(&format!("at-{tag}"), "observe");
        s.write("new.txt", "new\n");
        s.write("behind.txt", "a, behind the link\n");
        let at = s.proj.join("link");
        link("behind.txt", &at);
        s.hook(line);
        let ids = s.backups();
        assert_eq!(ids.len(), 1, "{line}");
        // The loss, and the person's own work on the other of the two.
        std::fs::remove_file(&at).unwrap();
        if through {
            s.write("behind.txt", "x\n");
            link("elsewhere", &at);
        } else {
            s.write("link", "x\n");
            s.write("behind.txt", "written since\n");
        }
        let back = s.rollback(&ids[0]);
        assert_eq!(back.code, 0, "{line}: {}{}", back.stdout, back.stderr);
        let leads_to = std::fs::read_link(&at).unwrap();
        if through {
            assert_eq!(s.read("behind.txt"), "a, behind the link\n", "{line}");
            assert_eq!(leads_to, Path::new("elsewhere"), "{line}");
        } else {
            assert_eq!(leads_to, Path::new("behind.txt"), "{line}");
            assert_eq!(s.read("behind.txt"), "written since\n", "{line}");
        }
    }

    // A move onto a link that leads nowhere takes the link, and is undone
    // whole; one onto a link to a directory lands in it and takes nothing.
    let s = Scratch::new("at-nothing", "observe");
    let new = s.write("new.txt", "new\n");
    s.write("dir/other.txt", "other\n");
    let at = s.proj.join("link");
    link("nowhere", &at);
    link("dir", &s.proj.join("into"));
    s.hook("mv new.txt into");
    assert!(s.backups().is_empty(), "nothing is lost");
    s.hook("mv new.txt link");
    std::fs::rename(&new, &at).unwrap();
    let ids = s.backups();
    assert_eq!(s.rollback(&ids[0]).code, 0);
    assert_eq!(std::fs::read_link(&at).unwrap(), Path::new("nowhere"));
    assert_eq!(s.read("new.txt"), "new\n");
}

/// Two names can be one file. A copy put back into a file that has become
/// another's second name would write over the other's content, and one put
/// back beside it would part two names that were one.
#[test]
fn rollback_writes_only_the_file_it_copied() {
    let s = Scratch::new("second-name", "observe");
    let notes = s.write("notes.md", "my notes\n");
    let other = s.write("other.md", "other\n");
    s.hook("echo x > notes.md");
    std::fs::remove_file(&notes).unwrap();
    std::fs::hard_link(&other, &notes).unwrap();
    let ids = s.backups();
    let back = s.rollback(&ids[0]);
    assert_eq!(back.code, 0, "{}{}", back.stdout, back.stderr);
    assert_eq!(s.read("notes.md"), "my notes\n");
    assert_eq!(s.read("other.md"), "other\n");

    // One file with two names, written over by one of them.
    let s = Scratch::new("two-names", "observe");
    let notes = s.write("notes.md", "my notes\n");
    std::fs::hard_link(&notes, s.proj.join("twin.md")).unwrap();
    s.hook("echo x > notes.md");
    s.write("notes.md", "x\n");
    assert_eq!(s.read("twin.md"), "x\n", "they are one file");
    let ids = s.backups();
    assert_eq!(s.rollback(&ids[0]).code, 0);
    assert_eq!(s.read("notes.md"), "my notes\n");
    assert_eq!(s.read("twin.md"), "my notes\n");
    s.write("notes.md", "still one\n");
    assert_eq!(s.read("twin.md"), "still one\n");
}

/// Nor the permissions of another, where the two hold the same.
#[cfg(unix)]
#[test]
fn rollback_leaves_the_permissions_of_another_file() {
    use std::os::unix::fs::PermissionsExt;
    let s = Scratch::new("second-name-mode", "observe");
    let notes = s.write("notes.md", "the same\n");
    let other = s.write("other.md", "the same\n");
    let bits = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    let set = |p: &Path, bits| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(bits)).unwrap();
    };
    set(&notes, 0o644);
    set(&other, 0o444);
    s.hook("rm notes.md");
    std::fs::remove_file(&notes).unwrap();
    std::fs::hard_link(&other, &notes).unwrap();
    let ids = s.backups();
    let back = s.rollback(&ids[0]);
    assert_eq!(back.code, 0, "{}{}", back.stdout, back.stderr);
    assert_eq!((bits(&notes), bits(&other)), (0o644, 0o444));
    assert_eq!(s.read("notes.md"), "the same\n");
}

/// A file that stands now where the directory was is not taken away for it:
/// nothing is put back, and it says what to do.
#[test]
fn rollback_leaves_a_file_that_stands_where_the_directory_was() {
    let s = Scratch::new("in-the-way", "observe");
    s.write("docs/deep/a.md", "precious\n");
    s.hook("rm docs/deep/a.md");
    std::fs::remove_dir_all(s.proj.join("docs")).unwrap();
    let docs = s.write("docs", "a file by that name\n");
    let ids = s.backups();
    let back = s.rollback(&ids[0]);
    assert_ne!(back.code, 0, "{}", back.stdout);
    assert!(back.stderr.contains("is a file now"), "{}", back.stderr);
    assert_eq!(s.read("docs"), "a file by that name\n");
    std::fs::remove_file(docs).unwrap();
    assert_eq!(s.rollback(&ids[0]).code, 0);
    assert_eq!(s.read("docs/deep/a.md"), "precious\n");
}

/// What is there now is a person's work as much as what was there before.
#[test]
fn rollback_keeps_what_was_written_since() {
    let s = Scratch::new("newer", "observe");
    s.write("notes.md", "the old notes\n");
    s.hook("rm notes.md");
    let first = s.backups();
    s.write("notes.md", "two hours of new notes\n");
    let back = s.rollback(&first[0]);
    assert_eq!(back.code, 0, "{}{}", back.stdout, back.stderr);
    assert_eq!(s.read("notes.md"), "the old notes\n");
    let now = s.backups();
    assert_eq!(now.len(), 2, "what was there is a backup of its own");
    assert!(back.stdout.contains(&now[1]), "and named: {}", back.stdout);
    assert_eq!(s.rollback(&now[1]).code, 0);
    assert_eq!(s.read("notes.md"), "two hours of new notes\n");

    // And if it cannot be kept, nothing is put back.
    s.write("notes.md", "newer still\n");
    let kept = s.backups_dir();
    let aside = kept.with_file_name("aside");
    std::fs::rename(&kept, &aside).unwrap();
    std::fs::create_dir_all(&kept).unwrap();
    std::fs::copy(aside.join("manifest.jsonl"), kept.join("manifest.jsonl")).unwrap();
    let back = s.rollback(&first[0]);
    assert_ne!(back.code, 0, "the copy is gone: {}", back.stdout);
    assert_eq!(s.read("notes.md"), "newer still\n");
}

/// A copy somebody wrote over was put back as if it were the file.
#[test]
fn a_damaged_copy_is_not_put_back() {
    let s = Scratch::new("damaged", "observe");
    let notes = s.write("notes.md", "my notes\n");
    s.hook("rm notes.md");
    let ids = s.backups();
    std::fs::remove_file(&notes).unwrap();
    std::fs::write(s.backups_dir().join(&ids[0]).join("notes.md"), "garbage").unwrap();
    let back = s.rollback(&ids[0]);
    assert_ne!(back.code, 0, "{}", back.stdout);
    assert!(back.stderr.contains("nothing was"), "{}", back.stderr);
    assert!(!notes.exists());
}

/// A link that was deleted comes back a link: to a file, to a directory,
/// and to nothing. Its place was recorded as the place it led to.
#[cfg(unix)]
#[test]
fn a_deleted_link_comes_back_a_link() {
    for (tag, to) in [("file", "plain.txt"), ("dir", "real"), ("none", "nowhere")] {
        let s = Scratch::new(&format!("link-{tag}"), "observe");
        s.write("plain.txt", "plain\n");
        s.write("real/x.txt", "x\n");
        let at = s.proj.join("current");
        link(to, &at);
        s.hook("rm current");
        let ids = s.backups();
        assert_eq!(ids.len(), 1, "{tag}");
        std::fs::remove_file(&at).unwrap();
        let back = s.rollback(&ids[0]);
        assert_eq!(back.code, 0, "{tag}: {}{}", back.stdout, back.stderr);
        assert_eq!(std::fs::read_link(&at).unwrap(), Path::new(to), "{tag}");
        assert_eq!(s.read("plain.txt"), "plain\n");
    }
}

/// Two calls in one millisecond had one id between them, and the second's
/// copy could land on the first's.
#[test]
fn calls_at_the_same_moment_keep_their_own_copies() {
    let s = Scratch::new("parallel", "observe");
    const N: usize = 8;
    for round in 0..3 {
        for k in 0..N {
            s.write(&format!("m{k}/config.json"), &format!("{round} {k}\n"));
        }
        std::thread::scope(|scope| {
            for k in 0..N {
                let s = &s;
                scope.spawn(move || s.hook(&format!("rm m{k}/config.json")));
            }
        });
        for k in 0..N {
            std::fs::remove_file(s.proj.join(format!("m{k}")).join("config.json")).unwrap();
        }
        let ids = s.backups();
        assert_eq!(ids.len(), N * (round + 1));
        let distinct: std::collections::HashSet<&String> = ids.iter().collect();
        assert_eq!(distinct.len(), ids.len(), "every backup has its own id");
        for id in &ids[N * round..] {
            assert_eq!(s.rollback(id).code, 0);
        }
        for k in 0..N {
            assert_eq!(
                s.read(&format!("m{k}/config.json")),
                format!("{round} {k}\n")
            );
        }
    }
}

/// A mirror removes from its destination what its source does not have, so
/// one whose destination nobody knows is a delete of nobody knows what:
/// `rsync -a --delete pack/ "$W/"` with `W` empty mirrors onto `/`. `rm -r
/// "$W/"` was refused already.
#[test]
fn a_mirror_onto_an_unknown_place_or_a_root_is_refused_in_every_mode() {
    for mode in ["observe", "enforce"] {
        let s = Scratch::new(&format!("mirror-{mode}"), mode);
        s.write("pack/a.txt", "a\n");
        for line in [
            "rsync -a --delete pack/ \"$W/\"",
            "rsync -a --delete pack/ $W/",
            "W=; rsync -a --delete pack/ \"$W/\"",
            // Set where a command worked, and used whether it did or not.
            "./build.sh && W=/srv/x; rsync -a --delete pack/ \"$W/\"",
            "./build.sh || W=/srv/x; rsync -a --delete pack/ \"$W/\"",
            "if ./build.sh; then W=/srv/x; fi; rsync -a --delete pack/ \"$W/\"",
            "rsync -a --delete pack/ /",
            "sudo rsync -a --delete-after pack/ /",
            "rclone sync pack \"$W/\"",
            "rclone sync pack /",
        ] {
            let said = s.hook(line);
            assert!(said.is("deny"), "{mode}: {line}: {:?}", said.decision);
        }
        for line in [
            "rsync -an --delete pack/ \"$W/\"",
            "rsync -a pack/ out/",
            "rsync -a --delete pack/ out/",
            "rclone sync --dry-run pack /",
            // Used only where it was set, set before too, or guarded.
            "./build.sh && W=out && rsync -a --delete pack/ \"$W/\"",
            "W=out; ./build.sh && W=out2; rsync -a --delete pack/ \"$W/\"",
            "./build.sh && W=out; rsync -a --delete pack/ \"${W:?}/\"",
        ] {
            let said = s.hook(line);
            assert!(!said.is("deny"), "{mode}: {line}: {}", said.reason);
        }
    }
}

// ---------------------------------------------------------------------------
// git
// ---------------------------------------------------------------------------

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@termaxa.invalid",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .output()
        .expect("git must be available");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// A remote with two branches a teammate has pushed to since.
fn shared(s: &Scratch) -> PathBuf {
    let remote = s.root.join("remote.git");
    git(
        &s.root,
        &[
            "init",
            "-q",
            "--bare",
            "-b",
            "main",
            remote.to_str().unwrap(),
        ],
    );
    git(&s.proj, &["init", "-q", "-b", "main"]);
    git(&s.proj, &["remote", "add", "origin", "../remote.git"]);
    s.write("seed.txt", "seed\n");
    git(&s.proj, &["add", "seed.txt"]);
    git(&s.proj, &["commit", "-qm", "seed"]);
    git(&s.proj, &["branch", "feat"]);
    git(&s.proj, &["push", "-q", "origin", "main", "feat"]);
    let mate = s.root.join("mate");
    git(
        &s.root,
        &[
            "clone",
            "-q",
            remote.to_str().unwrap(),
            mate.to_str().unwrap(),
        ],
    );
    for branch in ["main", "feat"] {
        git(&mate, &["checkout", "-q", branch]);
        std::fs::write(mate.join(format!("{branch}.txt")), "theirs\n").unwrap();
        git(&mate, &["add", "-A"]);
        git(&mate, &["commit", "-qm", "theirs"]);
        git(&mate, &["push", "-q", "origin", branch]);
    }
    remote
}

/// A forced push names what it replaces in more ways than `origin main`:
/// `HEAD:main`, `+main` and a second branch replaced a remote's commits with
/// nothing kept.
#[test]
fn every_branch_a_forced_push_names_is_pinned() {
    for (tag, line) in [
        ("plain", "git push --force origin main"),
        ("head", "git push -f origin HEAD:main"),
        ("plus", "git push origin +main"),
        ("full", "git push -f origin main:refs/heads/main"),
        ("two", "git push --force origin main feat"),
        ("lease", "git push --force-with-lease=main origin main"),
        ("bare", "git push -f"),
    ] {
        let s = Scratch::new(&format!("push-{tag}"), "observe");
        let remote = shared(&s);
        git(
            &s.proj,
            &["branch", "-q", "--set-upstream-to=origin/main", "main"],
        );
        let refs = || {
            git(
                &remote,
                &["for-each-ref", "--format=%(refname) %(objectname)"],
            )
        };
        let before = refs();
        s.hook(line);
        let args: Vec<&str> = line.split(' ').skip(1).collect();
        // Force it through whatever the lease would say.
        let mut forced = vec!["push", "--force"];
        forced.extend(args.iter().skip(1).filter(|a| !a.starts_with('-')));
        git(&s.proj, &forced);
        assert_ne!(refs(), before, "{line}: the push replaced something");
        for id in s.backups() {
            let back = s.rollback(&id);
            assert_eq!(back.code, 0, "{line}: {}{}", back.stdout, back.stderr);
        }
        assert_eq!(refs(), before, "{line}");
    }
}

/// What a command loses does not change with what runs it. A delete was
/// read past `time`, `env` and an assignment in front; a push, a reset, a
/// stash and a clean were read only as the first word of the line, and ran
/// with no copy behind any of them.
#[test]
fn a_command_is_copied_for_whatever_runs_it() {
    let s = Scratch::new("wrapped", "observe");
    shared(&s);
    s.write("seed.txt", "stashed\n");
    git(&s.proj, &["stash", "-q"]);
    s.write("seed.txt", "changed\n");
    s.write("a.txt", "precious\n");
    s.write("new.txt", "new\n");
    s.write("docs/notes.md", "mine\n");
    for line in [
        "rm a.txt",
        "tee a.txt < new.txt",
        "mv new.txt a.txt",
        "git checkout -- seed.txt",
        "git reset --hard",
        "git stash drop",
        "git clean -fd docs",
        "git push --force origin main",
        "git push origin --delete main feat",
    ] {
        for (before, after) in [
            ("", ""),
            ("LANG=C ", ""),
            ("env LANG=C ", ""),
            ("time ", ""),
            ("timeout 60 ", ""),
            ("sudo -n ", ""),
            ("(", ")"),
            ("{ ", "; }"),
            ("cd . && ", " || true"),
            ("if true; then ", "; fi"),
            ("", " 2>&1 | tail -5"),
            ("", " >/dev/null 2>&1"),
            ("", " # tidy up"),
            ("set -e\n", "\necho done"),
        ] {
            let line = format!("{before}{line}{after}");
            let had = s.backups().len();
            let said = s.hook(&line);
            assert_eq!(said.decision, None, "{line}: {}", said.reason);
            assert_eq!(s.backups().len(), had + 1, "{line}");
        }
    }
}

/// A branch the remote does not have loses nothing, and is held for nothing.
#[test]
fn a_forced_push_of_a_new_branch_has_nothing_to_lose() {
    let s = Scratch::new("push-new", "observe");
    shared(&s);
    git(&s.proj, &["branch", "brandnew"]);
    for line in [
        "git push --force origin brandnew",
        // Nor does a remote this repository does not have.
        "git push --force upstream main",
    ] {
        let said = s.hook(line);
        assert!(said.decision.is_none(), "{line}: {}", said.reason);
        assert!(s.backups().is_empty(), "{line}");
    }
}

/// What a teammate pushed after the forced push is theirs: rolling the
/// branch back over it keeps it first.
#[test]
fn rolling_a_branch_back_keeps_what_the_remote_has_now() {
    let s = Scratch::new("push-newer", "observe");
    let remote = shared(&s);
    s.hook("git push --force origin main");
    let first = s.backups();
    git(&s.proj, &["push", "-q", "--force", "origin", "main"]);
    let mate = s.root.join("mate");
    git(&mate, &["fetch", "-q", "origin"]);
    git(&mate, &["checkout", "-q", "-B", "main", "origin/main"]);
    std::fs::write(mate.join("later.txt"), "later\n").unwrap();
    git(&mate, &["add", "-A"]);
    git(&mate, &["commit", "-qm", "later"]);
    git(&mate, &["push", "-q", "origin", "main"]);
    let later = git(&remote, &["rev-parse", "main"]);
    let back = s.rollback(&first[0]);
    assert_eq!(back.code, 0, "{}{}", back.stdout, back.stderr);
    assert_ne!(git(&remote, &["rev-parse", "main"]), later);
    let now = s.backups();
    assert_eq!(now.len(), 2, "what was there is pinned: {}", back.stdout);
    assert_eq!(s.rollback(&now[1]).code, 0);
    assert_eq!(git(&remote, &["rev-parse", "main"]), later);
}

/// In the middle of a merge git makes no stash, and `git reset --hard`
/// threw the half-resolved files away with no copy and no word.
#[test]
fn a_reset_in_the_middle_of_a_merge_is_copied_as_files() {
    let s = Scratch::new("mid-merge", "observe");
    git(&s.proj, &["init", "-q", "-b", "main"]);
    git(&s.proj, &["config", "core.autocrlf", "false"]);
    s.write("a.txt", "one\n");
    git(&s.proj, &["add", "a.txt"]);
    git(&s.proj, &["commit", "-qm", "one"]);
    git(&s.proj, &["checkout", "-q", "-b", "side"]);
    s.write("a.txt", "side\n");
    git(&s.proj, &["commit", "-qam", "side"]);
    git(&s.proj, &["checkout", "-q", "main"]);
    s.write("a.txt", "main\n");
    git(&s.proj, &["commit", "-qam", "main"]);
    git(&s.proj, &["merge", "side"]);
    s.write("a.txt", "half resolved by hand\n");
    let said = s.hook("git reset --hard");
    assert!(said.decision.is_none(), "{}", said.reason);
    let ids = s.backups();
    assert_eq!(ids.len(), 1);
    git(&s.proj, &["reset", "-q", "--hard"]);
    assert_eq!(s.read("a.txt"), "main\n");
    assert_eq!(s.rollback(&ids[0]).code, 0);
    assert_eq!(s.read("a.txt"), "half resolved by hand\n");
}

/// The gate takes no lock in the repository and leaves its index as it is:
/// through 0.30.1 its own `git status` and `git stash create` took the lock,
/// and an agent's `git add` at that moment failed. A lock file that comes and
/// goes moves the time of the folder it is in.
#[test]
fn the_gate_takes_no_lock_in_the_repository() {
    let s = Scratch::new("lock", "enforce");
    git(&s.proj, &["init", "-q"]);
    git(&s.proj, &["config", "core.autocrlf", "false"]);
    s.write("a.txt", "one\n");
    git(&s.proj, &["add", "a.txt"]);
    git(&s.proj, &["commit", "-qm", "one"]);
    s.write("staged.txt", "not in any commit\n");
    git(&s.proj, &["add", "staged.txt"]);
    s.write("a.txt", "one, and some work\n");
    let folder = s.proj.join(".git");
    let state = || {
        let time = std::fs::metadata(&folder).unwrap().modified().unwrap();
        (time, std::fs::read(folder.join("index")).unwrap())
    };
    let before = state();
    std::thread::sleep(std::time::Duration::from_millis(60));
    let asked = s.hook("git reset --hard");
    assert!(asked.is("ask"), "{:?} {}", asked.decision, asked.reason);
    assert!(state() == before, "something came and went in .git");

    // And the copy has what the index had, though it was made without it.
    git(&s.proj, &["reset", "-q", "--hard"]);
    assert!(!s.proj.join("staged.txt").exists());
    let id = asked.reason.rsplit("backup ").next().unwrap().trim();
    let back = s.termaxa(&["rollback", id], "y\n");
    assert_eq!(back.code, 0, "{}{}", back.stdout, back.stderr);
    assert_eq!(s.read("a.txt"), "one, and some work\n");
    assert_eq!(s.read("staged.txt"), "not in any commit\n");
}
