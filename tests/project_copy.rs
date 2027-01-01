//! The whole project copied in front of a command (`project_copy: true`),
//! through the program itself: the hook is asked as Claude Code asks it, a
//! script's damage is done by hand, and `rollback` puts the project back.
#![cfg(any(unix, windows))]

use serde_json::Value;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

struct Scratch {
    root: PathBuf,
    proj: PathBuf,
}

/// The store's folders are closed between copies: opened before they go, as
/// their owner can.
#[cfg(windows)]
fn open_all(dir: &Path) {
    let mut icacls = Command::new("icacls");
    icacls.arg(dir).args(["/reset", "/T", "/C", "/Q"]);
    let _ = icacls.stdout(Stdio::null()).stderr(Stdio::null()).status();
}

#[cfg(unix)]
fn open_all(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        if entry.file_type().is_ok_and(|t| t.is_dir()) {
            open_all(&entry.path());
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        open_all(&self.root);
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Scratch {
    fn new(tag: &str, policy: &str) -> Scratch {
        let root = std::env::temp_dir().join(format!("termaxa-pc-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("user")).unwrap();
        // Not as Windows spells it out, which is no folder to start in.
        let root = root.canonicalize().unwrap().display().to_string();
        let root = PathBuf::from(root.strip_prefix(r"\\?\").unwrap_or(&root));
        let proj = root.join("proj");
        std::fs::create_dir_all(proj.join(".termaxa")).unwrap();
        let s = Scratch { root, proj };
        s.policy(policy);
        s
    }

    fn policy(&self, more: &str) {
        let policy = format!(
            "version: 1\ndefault: ask\nrules:\n  - match: \"git push*\"\n    action: deny\n  - \
             match: \"cat *\"\n    action: allow\n{more}"
        );
        std::fs::write(self.proj.join(".termaxa").join("policy.yaml"), policy).unwrap();
        assert!(self.run(&["accept"], "").0.contains("accepted"));
    }

    /// What it printed, and how it ended. `TERMAXA_TEST_EXE` names another
    /// build of it, to see how long that one takes.
    fn run(&self, args: &[&str], stdin: &str) -> (String, i32) {
        let exe = std::env::var_os("TERMAXA_TEST_EXE");
        let mut child = Command::new(exe.unwrap_or(env!("CARGO_BIN_EXE_termaxa").into()))
            .args(args)
            .current_dir(if self.proj.is_dir() {
                &self.proj
            } else {
                &self.root
            })
            .env("HOME", self.root.join("user"))
            .env("TERMAXA_HOME", self.root.join("home"))
            .env("NO_COLOR", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the binary must be runnable");
        let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
        let out = child.wait_with_output().unwrap();
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        let said = format!("{}{}", text(&out.stdout), text(&out.stderr));
        (said, out.status.code().unwrap_or(-1))
    }

    /// Ask the hook about `line`, and read the record it left.
    fn hook(&self, line: &str) -> (String, Value) {
        let payload = serde_json::json!({
            "session_id": "s1",
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_use_id": "t1",
            "cwd": self.proj.display().to_string(),
            "tool_input": { "command": line },
        });
        let (said, _) = self.run(&["hook"], &payload.to_string());
        let log = self.run(&["log", "--json", "-n", "1"], "").0;
        let entry = serde_json::from_str(log.trim()).unwrap_or(Value::Null);
        (said, entry)
    }

    /// Make the first copy, which on a busy machine takes longer than a
    /// command waits.
    fn copy(&self) -> String {
        let (said, code) = self.run(&["project-copy"], "");
        assert_eq!(code, 0, "{said}");
        let id = said.lines().find_map(|l| l.strip_prefix("copy     : "));
        id.unwrap().to_string()
    }

    fn write(&self, name: &str, text: &str) {
        let path = self.proj.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.proj.join(name)).unwrap_or_else(|e| format!("({e})"))
    }

    fn stores(&self) -> Vec<PathBuf> {
        let projects = std::fs::read_dir(self.root.join("home/projects"));
        let stores = projects.into_iter().flatten().flatten();
        stores
            .map(|p| p.path().join("project"))
            .filter(|p| p.exists())
            .collect()
    }
}

const ON: &str = "project_copy: true\n";

/// What no reading of the line could have copied: a script's work.
#[test]
fn what_a_script_did_is_undone() {
    let s = Scratch::new("script", ON);
    s.write("src/a.ts", "one");
    s.write("src/deep/b.ts", "two");
    s.copy();
    s.write(".env", "KEY=1");
    let (_, entry) = s.hook("python3 tools/clean.py");
    let copy = &entry["project_copy"];
    assert_eq!(copy["whole"], true, "{entry}");
    let id = copy["id"].as_str().unwrap().to_string();

    std::fs::remove_dir_all(s.proj.join("src")).unwrap();
    std::fs::remove_file(s.proj.join(".env")).unwrap();
    s.write("new.txt", "made since");

    let (said, code) = s.run(&["rollback", &id], "n\n");
    assert_eq!(code, 1, "{said}");
    for told in [
        "made     : before `python3 tools/clean.py`",
        "gone     .env",
        "gone     src  and the 3 in it",
        "stays    : new since then: new.txt",
    ] {
        assert!(said.contains(told), "{told}\n{said}");
    }
    assert!(!s.proj.join("src").exists(), "it was declined");

    let (said, code) = s.run(&["rollback", &id], "y\n");
    assert_eq!(code, 0, "{said}");
    assert_eq!(
        s.read("src/a.ts") + &s.read("src/deep/b.ts") + &s.read(".env"),
        "onetwoKEY=1"
    );
    assert_eq!(s.read("new.txt"), "made since");
    // And how it stood before the rollback is a copy too.
    let before = said.rsplit_once(' ').unwrap().1.trim();
    assert!(before.starts_with("p-"), "{said}");
    assert_eq!(s.run(&["rollback", before], "y\n").1, 0);
    let (said, _) = s.run(&["rollback", &id], "n\n");
    assert!(
        said.contains("nothing to put back"),
        "nothing is taken away: {said}"
    );
}

/// Its folder and its policy with it.
#[test]
fn a_project_that_is_gone_is_put_back_from_anywhere() {
    let s = Scratch::new("gone", ON);
    s.write("a.txt", "one");
    s.copy();
    let (_, entry) = s.hook("make clean");
    let id = entry["project_copy"]["id"].as_str().unwrap().to_string();
    std::fs::remove_dir_all(&s.proj).unwrap();
    let (said, code) = s.run(&["rollback", &id], "y\n");
    assert_eq!(code, 0, "{said}");
    assert_eq!(s.read("a.txt"), "one");
    assert!(s.read(".termaxa/policy.yaml").contains("project_copy"));
}

/// The switch is the only thing that turns it on, and it moves no verdict.
#[test]
fn nothing_else_changes() {
    let lines = [
        "cat a.txt",
        "make clean",
        "rm a.txt",
        "git push --force",
        "python3 -c 'print(1)'",
        "echo x > a.txt",
    ];
    let s = Scratch::new("same", "");
    s.write("a.txt", "one");
    let without_ids = |said: &str| -> String {
        // A backup's id is the time it was made at.
        let cut = said.find("backup b-").unwrap_or(said.len());
        said[..cut].to_string()
    };
    let off: Vec<String> = lines
        .iter()
        .map(|line| {
            let (said, entry) = s.hook(line);
            assert_eq!(entry["project_copy"], Value::Null, "{line}");
            without_ids(&said)
        })
        .collect();
    assert!(s.stores().is_empty(), "nothing is copied, and nothing made");
    s.policy(ON);
    s.copy();
    for (line, was) in lines.iter().zip(&off) {
        let (said, entry) = s.hook(line);
        assert_eq!(&without_ids(&said), was, "{line}");
        let copy = &entry["project_copy"];
        match *line {
            // It only reads.
            "cat a.txt" => assert_eq!(copy, &Value::Null),
            // It does not run.
            "git push --force" => {
                assert_eq!(
                    (&copy["whole"], &copy["id"]),
                    (&Value::Bool(false), &Value::Null)
                );
            }
            _ => assert_eq!(copy["whole"], true, "{line}: {entry}"),
        }
    }
    assert_eq!(s.stores().len(), 1);
}

const UNASKED: &str = "ask_unless_copied: true\n";

/// What the policy's default asks about runs where the copy made in front of
/// it has all it can change, and the record says so.
#[test]
fn what_is_copied_first_is_not_asked_about() {
    let s = Scratch::new("unasked", UNASKED);
    s.write("a.txt", "one");
    s.write("list.txt", "a.txt\n");
    s.write("tools/gen.py", "open('gen.txt', 'w').write('1')\n");
    s.write("tools/gen.sh", "#!/bin/sh\ncp a.txt gen.txt\n");
    s.write("tools/away.sh", "#!/bin/sh\ncp a.txt ~/gen.txt\n");
    s.copy();
    for line in [
        "cp a.txt b.txt",
        "rm a.txt",
        "python3 tools/gen.py",
        "sh tools/gen.sh",
        "for f in a b; do touch $f.md; done",
        "xargs rm < list.txt",
        "sed -i s/one/two/ a.txt && python3 tools/gen.py",
    ] {
        let (said, entry) = s.hook(line);
        assert!(!said.contains("\"ask\""), "{line}: {said}");
        let copy = &entry["project_copy"];
        assert_eq!(
            (&copy["whole"], &copy["answered"]),
            (&true.into(), &true.into()),
            "{entry}"
        );
        assert_eq!(entry["decided_by"], "copy", "{entry}");
    }
    // What a rule says stands, and so does what no copy brings back.
    for (line, said_of) in [
        ("git push", "deny"),
        ("cp a.txt ~/x", "ask"),
        ("cp a.txt b.txt && cp a.txt ~/x", "ask"),
        ("sh tools/away.sh", "ask"),
        ("curl https://example.com", "ask"),
        ("make x", "ask"),
    ] {
        let (said, entry) = s.hook(line);
        assert!(said.contains(&format!("\"{said_of}\"")), "{line}: {said}");
        assert_eq!(entry["project_copy"]["answered"], Value::Null, "{entry}");
    }
    // The copy was there before the first of them ran.
    s.write("a.txt", "lost");
    let (_, entry) = s.hook("rm a.txt");
    let id = entry["project_copy"]["id"].as_str().unwrap().to_string();
    std::fs::remove_file(s.proj.join("a.txt")).unwrap();
    assert_eq!(s.run(&["rollback", &id], "y\n").1, 0);
    assert_eq!(s.read("a.txt"), "lost");
}

/// Whoever accepts the policy reads that it takes questions away, and
/// `doctor` goes on saying so.
#[test]
fn accepting_it_says_that_questions_go() {
    let s = Scratch::new("said", UNASKED);
    let (said, code) = s.run(&["accept"], "");
    assert_eq!(code, 0, "{said}");
    assert!(said.contains("(ask_unless_copied)"), "{said}");
    assert!(s.run(&["doctor"], "").0.contains("(ask_unless_copied)"));
    s.policy("project_copy: true\n");
    let (said, _) = s.run(&["accept"], "");
    assert!(said.contains("(project_copy)"), "{said}");
    s.policy("");
    let (said, _) = s.run(&["accept"], "");
    assert!(!said.contains("_cop"), "{said}");
}

/// Where the project could not be copied, the line is asked about as it was
/// before, and the reason says why.
#[test]
fn a_project_that_is_not_copied_is_asked_about() {
    let s = Scratch::new("uncopied", UNASKED);
    s.write("a.txt", "one");
    let projects = std::fs::read_dir(s.root.join("home/projects")).unwrap();
    for project in projects.flatten() {
        // No folder can be made where a file is.
        std::fs::write(project.path().join("project"), "in the way").unwrap();
    }
    for line in ["cp a.txt b.txt", "for f in a b; do touch $f; done"] {
        let (said, entry) = s.hook(line);
        assert!(said.contains("\"ask\""), "{line}: {said}");
        assert!(
            said.contains("asked, because the project"),
            "{line}: {said}"
        );
        assert_eq!(entry["project_copy"]["whole"], false, "{entry}");
        assert_eq!(entry["project_copy"]["answered"], Value::Null, "{entry}");
    }
    // Switched off, nothing of it is there.
    s.policy("");
    let (said, entry) = s.hook("cp a.txt b.txt");
    assert!(
        said.contains("\"ask\"") && !said.contains("because"),
        "{said}"
    );
    assert_eq!(entry["project_copy"], Value::Null);
}

/// What the gate can tell of a loss is said with it, and added up.
#[test]
fn the_report_adds_them_up() {
    let s = Scratch::new("report", ON);
    s.write("a.txt", "one");
    s.write("d/b.txt", "two");
    std::fs::write(s.root.join("outside.txt"), "three").unwrap();
    s.copy();
    let covers = |line: &str| s.hook(line).1["project_copy"]["covers"].clone();
    assert_eq!(covers("rm a.txt d/b.txt"), true);
    assert_eq!(covers("rm a.txt ../outside.txt"), false);
    // Neither names a loss, and only one of them is a build.
    assert_eq!(covers("make clean"), Value::Null);
    assert_eq!(covers("cp a.txt new.txt"), Value::Null);
    let (said, _) = s.run(&["report"], "");
    for told in [
        "The whole project, copied first",
        "Whole copy first    4 of 4 (100%)",
        "Asked               4",
        "1 about files that were all in a whole copy",
        "1 about more than the project's files",
        "2 with no loss in the line: a push, a build, a script, a new file",
    ] {
        assert!(said.contains(told), "{told}\n{said}");
    }
    let (said, _) = s.run(&["log"], "");
    assert!(said.contains("  copy p-"), "{said}");
    let (said, _) = s.run(&["doctor"], "");
    assert!(said.contains("the whole project, copied first: "), "{said}");
    let (said, _) = s.run(&["backups"], "");
    assert!(said.contains("of the whole project"), "{said}");
}

/// `doctor`'s question to the hook leaves nothing behind.
#[test]
fn a_probe_copies_nothing() {
    let s = Scratch::new("probe", ON);
    s.write("a.txt", "one");
    let (said, _) = s.run(&["doctor"], "");
    assert!(said.contains("copied first: none yet"), "{said}");
    assert!(s.stores().is_empty());
}

/// Copies that were deleted, or moved, are not counted on.
#[test]
fn copies_that_are_gone_are_missed() {
    let s = Scratch::new("missed", ON);
    s.copy();
    s.write("a.txt", "one");
    let id = |line: &str| {
        let (_, entry) = s.hook(line);
        entry["project_copy"]["id"].as_str().unwrap().to_string()
    };
    let first = id("make one");
    s.write("a.txt", "two");
    let last = id("make two");
    let missed = |told: &str| {
        for ask in ["doctor", "backups"] {
            let (said, _) = s.run(&[ask], "");
            let there = said.contains(&format!("the last one, {last}, is not there any more"));
            assert!(there && said.contains(told), "{ask}: {said}");
        }
    };
    let store = s.stores().remove(0);
    open_all(&store);
    std::fs::remove_file(store.join("moments").join(&last)).unwrap();
    missed("; 2 copies from before it can still be put back");
    assert_eq!(s.run(&["rollback", &first], "y\n").1, 0);
    // The rollback made one of its own, which is the last now.
    assert!(!s.run(&["doctor"], "").0.contains("not there any more"));

    open_all(&store);
    std::fs::rename(&store, s.root.join("moved")).unwrap();
    missed("deleted, moved or damaged");
    // Until there is a new one.
    let next = s.copy();
    let (said, _) = s.run(&["doctor"], "");
    assert!(next > last && said.contains("1 copy"), "{said}");
}

/// Two at once, as an agent sends them.
#[test]
fn commands_side_by_side_each_have_a_copy() {
    let s = Scratch::new("side", ON);
    // Windows looks into every new file the first time it is read.
    for i in 0..if cfg!(windows) { 15 } else { 60 } {
        s.write(&format!("d{}/f{i}.txt", i % 5), &format!("file {i}"));
    }
    s.copy();
    std::thread::scope(|scope| {
        for i in 0..6 {
            let s = &s;
            scope.spawn(move || {
                s.write(&format!("side/{i}.txt"), "one");
                s.run(
                    &["hook"],
                    &serde_json::json!({
                        "session_id": "s1", "hook_event_name": "PreToolUse", "tool_name": "Bash",
                        "cwd": s.proj.display().to_string(),
                        "tool_input": { "command": format!("make {i}") },
                    })
                    .to_string(),
                );
            });
        }
    });
    let log = s.run(&["log", "--json", "-n", "6"], "").0;
    let entries: Vec<Value> = log
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(entries.len(), 6);
    for e in &entries {
        assert!(e["project_copy"]["id"].is_string(), "{e}");
    }
}

#[test]
fn a_part_is_put_back_by_its_name() {
    let s = Scratch::new("part", ON);
    s.write("a.txt", "one");
    s.write("d/b.txt", "two");
    let id = s.copy();
    std::fs::remove_dir_all(s.proj.join("d")).unwrap();
    s.write("a.txt", "newer");
    let (said, code) = s.run(&["rollback", &id, "d/b.txt"], "y\n");
    assert_eq!(code, 0, "{said}");
    assert_eq!(
        (s.read("d/b.txt"), s.read("a.txt")),
        ("two".into(), "newer".into())
    );
    let (said, code) = s.run(&["rollback", &id, "../user"], "y\n");
    assert!(code != 0 && said.contains("is not in"), "{said}");
    let (said, code) = s.run(&["rollback", "p-1"], "y\n");
    assert!(code != 0 && said.contains("no copy of a project"), "{said}");
}

/// Not a test of right or wrong, but of what a person waits for: a project
/// that takes longer to copy than a command waits is copied beside the
/// session, and nobody waits for that. Run by hand, with `--ignored
/// --nocapture`. `TERMAXA_TEST_PROJECT` names a repository to try it on.
#[test]
#[ignore]
fn what_a_command_waits_for() {
    let s = Scratch::new("waits", ON);
    match std::env::var("TERMAXA_TEST_PROJECT") {
        Ok(from) => {
            std::fs::remove_dir_all(&s.proj).unwrap();
            let mut git = Command::new("git");
            git.args(["clone", "-q", "--no-local", &from]).arg(&s.proj);
            assert!(git.status().unwrap().success());
            s.policy(ON);
        }
        Err(_) => {
            for i in 0..3000 {
                let text = format!("file {i} ").repeat(1 + i % 400);
                s.write(&format!("d{}/f{i}.txt", i % 90), &text);
            }
        }
    }
    let ask = |line: &str| {
        let start = Instant::now();
        let (_, entry) = s.hook(line);
        (start.elapsed(), entry["project_copy"].clone())
    };
    let start = Instant::now();
    let (took, copy) = ask("make first");
    println!("the first command: {took:.0?} for the hook and the log, {copy}");
    let mut last = copy;
    while last["whole"] != true {
        assert!(start.elapsed() < Duration::from_secs(600), "{last}");
        std::thread::sleep(Duration::from_millis(500));
        let (took, copy) = ask("make again");
        if copy["lacks"] != last["lacks"] {
            println!("after {:.0?}: {took:.0?}, {copy}", start.elapsed());
        }
        assert!(took < Duration::from_secs(4), "{took:?}");
        last = copy;
    }
    println!("whole after {:.1?}", start.elapsed());
    let ms = |change: &dyn Fn(usize)| {
        let mut all: Vec<u64> = (0..15)
            .map(|i| {
                change(i);
                let copy = ask("make more").1;
                assert_eq!(copy["whole"], true, "{copy}");
                copy["ms"].as_u64().unwrap()
            })
            .collect();
        all.sort_unstable();
        format!("{} ms ({} to {})", all[7], all[0], all[14])
    };
    println!("nothing changed: {}", ms(&|_| ()));
    println!(
        "one new file: {}",
        ms(&|i| s.write(&format!("new/{i}"), "x"))
    );
    let id = ask("make clean").1["id"].as_str().unwrap().to_string();
    for entry in std::fs::read_dir(&s.proj).unwrap().flatten() {
        let path = entry.path();
        if entry.file_type().unwrap().is_dir() {
            open_all(&path);
            std::fs::remove_dir_all(&path).unwrap();
        }
    }
    let start = Instant::now();
    let (said, code) = s.run(&["rollback", &id], "y\n");
    assert_eq!(code, 0, "{said}");
    let last = said.lines().last().unwrap_or_default();
    println!(
        "all of its folders put back in {:.1?}: {last}",
        start.elapsed()
    );
}
