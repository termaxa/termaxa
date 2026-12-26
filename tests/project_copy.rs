//! The whole project copied in front of a command (`project_copy: true`),
//! through the program itself: the hook is asked as Claude Code asks it, a
//! script's damage is done by hand, and `rollback` puts the project back.
#![cfg(unix)]

use serde_json::Value;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

struct Scratch {
    root: PathBuf,
    proj: PathBuf,
}

/// The store's folders are closed between copies: opened before they go.
fn open_all(dir: &Path) {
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
        let root = root.canonicalize().unwrap();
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

    /// What it printed, and how it ended.
    fn run(&self, args: &[&str], stdin: &str) -> (String, i32) {
        let mut child = Command::new(env!("CARGO_BIN_EXE_termaxa"))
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

/// What the gate can tell of a loss is said with it, and added up.
#[test]
fn the_report_adds_them_up() {
    let s = Scratch::new("report", ON);
    s.write("a.txt", "one");
    s.write("d/b.txt", "two");
    std::fs::write(s.root.join("outside.txt"), "three").unwrap();
    let covers = |line: &str| s.hook(line).1["project_copy"]["covers"].clone();
    assert_eq!(covers("rm a.txt d/b.txt"), true);
    assert_eq!(covers("rm a.txt ../outside.txt"), false);
    assert_eq!(covers("make clean"), Value::Null);
    let (said, _) = s.run(&["report"], "");
    for told in [
        "The whole project, copied first",
        "Whole copy first    3 of 3 (100%)",
        "Asked               3",
        "1 about files that were all in a whole copy",
        "1 about more than the project's files",
        "1 by a script, a build or a program",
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

/// Two at once, as an agent sends them.
#[test]
fn commands_side_by_side_each_have_a_copy() {
    let s = Scratch::new("side", ON);
    for i in 0..60 {
        s.write(&format!("d{}/f{i}.txt", i % 5), &format!("file {i}"));
    }
    s.hook("make first");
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
    let (said, code) = s.run(&["project-copy"], "");
    assert_eq!(code, 0, "{said}");
    let id = said
        .lines()
        .find_map(|l| l.strip_prefix("copy     : "))
        .unwrap()
        .to_string();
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
