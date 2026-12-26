//! A child process the gate waits for no longer than it has.
//!
//! The hook answers in a time of its own (`hook::LONGEST_HOOK`), and a
//! database or a remote that does not answer took all of it: through 0.30.0
//! the line was then refused in every mode, in words about a network share.
use std::io::{self, Read, Seek, Write};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

/// What `cmd` prints, `input` being what it reads, or an error of kind
/// `TimedOut` when it has not ended at `until`: it is killed then. Standard
/// output is kept unless the caller has sent it somewhere.
pub fn output(
    cmd: &mut Command,
    input: Option<&str>,
    stdout: Option<Stdio>,
    until: Option<Instant>,
) -> io::Result<Output> {
    let kept = stdout.is_none();
    let mut child = cmd
        .stdin(input.map_or_else(Stdio::null, |_| Stdio::piped()))
        .stdout(stdout.unwrap_or_else(Stdio::piped))
        .stderr(Stdio::piped())
        .spawn()?;
    // Each stream on a thread of its own: a child that fills one while the
    // gate waits on another would wait for ever.
    if let (Some(mut to), Some(text)) = (child.stdin.take(), input) {
        let text = text.to_string();
        std::thread::spawn(move || to.write_all(text.as_bytes()));
    }
    let printed = child.stdout.take().filter(|_| kept).map(read);
    let said = child.stderr.take().map(read);
    let mut pause = Duration::from_millis(1);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if until.is_some_and(|until| Instant::now() >= until) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(pause);
        pause = (pause * 2).min(Duration::from_millis(10));
    };
    let all = |t: Option<std::thread::JoinHandle<Vec<u8>>>| {
        t.and_then(|t| t.join().ok()).unwrap_or_default()
    };
    Ok(Output {
        status,
        stdout: all(printed),
        stderr: all(said),
    })
}

/// The version a program on PATH gives itself (`claude --version`, `codex
/// --version`): the first `1.2.3` it prints, within three seconds. `None`
/// when it is not there, does not answer in time or prints none. On Windows
/// npm installs these as `.cmd` files, which only a shell finds by name.
pub fn version_of(program: &str) -> Option<[u32; 3]> {
    let mut cmd = if cfg!(windows) {
        let mut c = Command::new("cmd");
        c.args(["/d", "/c", program, "--version"]);
        c
    } else {
        let mut c = Command::new(program);
        c.arg("--version");
        c
    };
    let until = Instant::now() + Duration::from_secs(3);
    let out = output(&mut cmd, None, None, Some(until)).ok()?;
    version_in(&String::from_utf8_lossy(&out.stdout))
}

fn version_in(text: &str) -> Option<[u32; 3]> {
    text.split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .find_map(|w| {
            let mut parts = w.split('.').map(str::parse::<u32>);
            match (parts.next(), parts.next(), parts.next(), parts.next()) {
                (Some(Ok(a)), Some(Ok(b)), Some(Ok(c)), None) => Some([a, b, c]),
                _ => None,
            }
        })
}

/// What `cmd` prints and how it ends, or `None` when it has not ended at
/// `until`: it is left to end by itself then. A `terraform plan` that is
/// killed leaves its providers running, and one that is not holds nothing.
/// What it prints goes to a file that is gone from the disk before it has
/// written to it, so the gate can stop reading and nothing is left behind.
pub fn left(
    cmd: &mut Command,
    until: Option<Instant>,
) -> io::Result<Option<(std::process::ExitStatus, Vec<u8>)>> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let path = std::env::temp_dir().join(format!("termaxa-{}-{nanos}", std::process::id()));
    let mut printed = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)?;
    let started = printed.try_clone().and_then(|to| {
        cmd.stdin(Stdio::null())
            .stdout(to)
            .stderr(Stdio::null())
            .spawn()
    });
    let _ = std::fs::remove_file(&path);
    let mut child = started?;
    let mut pause = Duration::from_millis(1);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if until.is_some_and(|until| Instant::now() >= until) {
            return Ok(None);
        }
        std::thread::sleep(pause);
        pause = (pause * 2).min(Duration::from_millis(20));
    };
    let mut all = Vec::new();
    printed.seek(io::SeekFrom::Start(0))?;
    printed.read_to_end(&mut all)?;
    Ok(Some((status, all)))
}

fn read(mut from: impl Read + Send + 'static) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut all = Vec::new();
        let _ = from.read_to_end(&mut all);
        all
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn sh(script: &str) -> Command {
        let mut c = Command::new("sh");
        c.args(["-c", script]);
        c
    }

    #[test]
    fn a_child_is_read_and_fed_whole() {
        let long = "x".repeat(300_000);
        let out = output(&mut sh("cat; cat /dev/null >&2"), Some(&long), None, None).unwrap();
        assert!(out.status.success());
        assert_eq!(out.stdout.len(), long.len());
        let out = output(&mut sh("echo a; echo b >&2; exit 3"), None, None, None).unwrap();
        assert_eq!(
            (out.status.code(), &out.stdout[..], &out.stderr[..]),
            (Some(3), &b"a\n"[..], &b"b\n"[..])
        );
    }

    /// One that is given up on goes on, and ends as it would have.
    #[test]
    fn a_child_can_be_left_to_end_by_itself() {
        let tmp = crate::testutil::TempTree::new("child-left");
        let done = tmp.path().join("done");
        let mut plan = sh(&format!(
            "echo said; sleep 0.3; echo x > '{}'",
            done.display()
        ));
        let soon = Instant::now() + Duration::from_millis(30);
        assert!(left(&mut plan, Some(soon)).unwrap().is_none());
        let waited = Instant::now();
        while !done.exists() && waited.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(done.exists());
        let (status, said) = left(&mut sh("echo said; echo no >&2; exit 2"), None)
            .unwrap()
            .unwrap();
        assert_eq!((status.code(), &said[..]), (Some(2), &b"said\n"[..]));
    }

    #[test]
    fn a_child_that_does_not_answer_is_given_up() {
        let start = Instant::now();
        let until = start + Duration::from_millis(100);
        let err = output(&mut sh("exec sleep 30"), None, None, Some(until)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(5));
    }
}

#[cfg(test)]
mod version_tests {
    use super::version_in;

    #[test]
    fn a_version_is_read_out_of_what_a_program_prints() {
        for (text, v) in [
            ("2.1.358 (Claude Code)\n", Some([2, 1, 358])),
            ("codex-cli 0.180.0\n", Some([0, 180, 0])),
            ("codex-cli 0.181.0-alpha.22", Some([0, 181, 0])),
            ("v1.2\n", None),
            ("", None),
        ] {
            assert_eq!(version_in(text), v, "{text}");
        }
    }
}
