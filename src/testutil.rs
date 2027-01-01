//! Test-only isolation for the process-global state this suite reaches into.
//!
//! `TERMAXA_HOME`, the working directory and `PATH` belong to the PROCESS, and
//! cargo runs tests as threads inside one process. Three tests in `paths.rs` used to
//! set them by hand and delete the trees they pointed at, which produced a
//! flake that read as a missing policy (#17) and, on every green run in
//! between, quietly wrote state into the developer's real `~/.termaxa`.
//!
//! Both halves of that came from the same thing: setting up a test correctly
//! took knowledge the test itself did not carry. So the safe path is the only
//! path here.
//!
//! Two guards, because the costs differ:
//!
//! - [`TempTree`] is a scratch directory that removes itself. It touches
//!   nothing process-global, takes no lock, and tests using only it still run
//!   in parallel. Most tests want this one.
//! - [`TestEnv`] is a `TempTree` plus the lock, `TERMAXA_HOME` pointed into
//!   the tree, and the cwd restored on the way out. Only tests that need the
//!   environment redirected should pay for the serialisation.
//!   [`TestEnv::isolate_path`] adds `PATH` to what it covers, for the tests
//!   whose subject is what `which` can find (#51), and
//!   [`TestEnv::plugin_hook`] adds what a plugin's hook reads: the two
//!   variables Claude Code gives it, and the flag that makes it one.
//!
//! The third global arrived late for a reason worth keeping: `PATH` was being
//! rewritten by hand in two modules, correctly in one and without a restore
//! guard in the other, while the newest test to depend on it did neither and
//! quietly asserted a property of the developer's machine. A global the guard
//! has no word for is one every test has to remember on its own.
//!
//! ```ignore
//! let tmp = TempTree::new("my-case");
//! let log = tmp.file("audit.jsonl", "{}\n");
//!
//! let env = TestEnv::new("my-case");     // when TERMAXA_HOME matters
//! let proj = env.project("proj");        // <root>/proj/.termaxa/policy.yaml
//! ```
//!
//! Both fail the test that leaves something behind: every guard asserts its
//! own tree is gone, and `TestEnv` additionally watches the real `~/.termaxa`.
//! The watch sees what lands while a guard is alive, so a test that takes no
//! guard at all is caught where it does the writing instead:
//! [`making_state`] fails any test that makes the product's state on a
//! thread holding no `TestEnv`.
//! A helper nobody is obliged to use stops being used, so
//! `no_module_builds_a_temp_path_by_hand` reads the source and fails on a
//! `temp_dir()` call outside this module. That is what keeps this the only
//! obvious way rather than merely an available one.
//!
//! One `TestEnv` per test. `std::sync::Mutex` is not reentrant, so a second
//! `TestEnv::new` while one is alive deadlocks rather than failing. `TempTree`
//! takes no lock and nests freely.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};

static GLOBAL_ENV: Mutex<()> = Mutex::new(());
static SEQ: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// How many `TestEnv`s this thread holds. A count and not a flag: the
    /// tests of this module build one inside another.
    static HELD: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Called where the product is about to make state under its home:
/// `paths::resolve_from`, `resolve_watched` and `demo_state_dir`.
///
/// A test that gets there without a `TestEnv` of its own makes that state
/// in the real `~/.termaxa`, or in the tree of whichever test holds a guard
/// at that instant, and which of the two is timing: `TERMAXA_HOME` is the
/// process's and the tests are its threads. The watch at drop sees the first
/// case only when the write lands between another guard's two listings, and
/// then it fails that other test: the Windows run for the merge of #178
/// failed one that had done nothing. This fails the test that did it, on
/// its own thread, every time.
pub fn making_state(dir: &Path) {
    assert!(
        HELD.with(|held| held.get()) > 0,
        "this test is making state in {} without a `TestEnv` of its own: \
         that is the real ~/.termaxa, or another test's tree, whichever the \
         timing gives. Take a `TestEnv` and judge a project inside it.",
        dir.display()
    );
}

/// Take the lock, tolerating poisoning: if a test panicked while holding it,
/// the rest should report their own verdicts instead of failing as collateral
/// and hiding which one actually broke. A test that only reads the
/// environment holds it too when another test's values would change what it
/// reads, as a `cd` with nothing after it reads `HOME`.
pub(crate) fn lock() -> MutexGuard<'static, ()> {
    GLOBAL_ENV.lock().unwrap_or_else(|e| e.into_inner())
}

/// Claim a fresh tree. The pid keeps two concurrent `cargo test` runs apart
/// and the counter keeps two guards sharing a label apart.
fn claim(label: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "tmx-{}-{}-{}",
        label,
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("test root must be creatable");
    root
}

/// Remove a tree, reporting whether it is actually gone.
///
/// A cleanup that silently failed is how litter accumulates in the first
/// place, so the guard says so rather than shrugging.
///
/// Removal retries briefly before the verdict (#47). On Windows a directory
/// cannot be removed while any process holds a handle inside it, and a
/// just-exited child's handles — a spawned `git`, most concretely — are
/// released by the OS asynchronously. Under a loaded parallel test run that
/// release loses a race a single `remove_dir_all` was never going to win;
/// measured on `main`, the same teardown that passes every serial run fails
/// every loaded one. Ten attempts over half a second is enough margin for
/// handle release and still fast enough to fail loudly when a tree has
/// genuinely outlived its guard. Unconditional rather than `cfg(windows)`:
/// the loop exits on the first success, so where the first attempt already
/// works this is the old code.
fn release(root: &Path) -> bool {
    for attempt in 0..10 {
        if attempt > 0 {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let _ = std::fs::remove_dir_all(root);
        if !root.exists() {
            return true;
        }
    }
    !root.exists()
}

/// A scratch directory that removes itself, with no lock and no environment
/// changes. The default way to get a path to write to in a test.
pub struct TempTree {
    root: PathBuf,
}

impl TempTree {
    pub fn new(label: &str) -> Self {
        Self { root: claim(label) }
    }

    pub fn path(&self) -> &Path {
        &self.root
    }

    /// A subdirectory, created.
    pub fn dir(&self, name: &str) -> PathBuf {
        let dir = self.root.join(name);
        std::fs::create_dir_all(&dir).expect("scratch dir must be creatable");
        dir
    }

    /// A file with `contents`, parents created. `name` may be nested.
    pub fn file(&self, name: &str, contents: &str) -> PathBuf {
        let path = self.root.join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("scratch parent must be creatable");
        }
        std::fs::write(&path, contents).expect("scratch file must be writable");
        path
    }

    /// A path inside the tree that deliberately does NOT exist, for the tests
    /// that check a missing file is reported rather than guessed at.
    pub fn absent(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }
}

impl Drop for TempTree {
    fn drop(&mut self) {
        let gone = release(&self.root);
        if std::thread::panicking() {
            return;
        }
        assert!(
            gone,
            "the guard failed to remove {} — the tree it owns must not outlive it",
            self.root.display()
        );
    }
}

/// The real `~/.termaxa/projects`, ignoring any `TERMAXA_HOME` override.
///
/// Deliberately not `paths::home_base()`: this has to name the directory the
/// override is protecting, which is exactly the one `home_base` stops
/// returning the moment the guard does its job.
fn real_state_root() -> Option<PathBuf> {
    let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"))?;
    Some(PathBuf::from(home).join(".termaxa").join("projects"))
}

fn listing(dir: &Path) -> BTreeSet<OsString> {
    match std::fs::read_dir(dir) {
        Ok(entries) => entries.flatten().map(|e| e.file_name()).collect(),
        // Absent reads as empty on purpose: a directory that does not exist
        // yet and one that is empty are the same starting point, and the
        // comparison at drop is what has to notice the difference.
        Err(_) => BTreeSet::new(),
    }
}

/// Wait for a just-written stub to actually be executable.
///
/// "Written" and "executable" are not the same instant in a multithreaded
/// process. `exec` refuses a file any process still holds open for writing
/// (`ETXTBSY`). The writing descriptor here is closed by the time this runs —
/// but a sibling test that forks while it was open leaves the child holding a
/// copy until that child reaches its own `exec`, and a stub exec'd inside that
/// window fails. Nothing is misusing anything: `fork` in a threaded process
/// copies descriptors it was never told about.
///
/// Measured with this write-then-exec shape lifted into a standalone program:
/// 37 of 4800 execs at 16 threads returned `ExecutableFileBusy`, none serially
/// (#51). Every stub this suite writes and runs has that shape (preview's,
/// backup's and pg's), which is why the wait lives here rather than in any of
/// them. pg's two went without it until a CI run lost the race (Nov 24, 2026).
///
/// Retry-then-verdict, the shape #47 settled on: the window is microseconds
/// and closes on its own, and once an `exec` has succeeded no writer remains
/// to reopen it. Running the stub once is harmless — these print and exit.
/// Unix only, and not merely because both callers are: `ETXTBSY` is a unix
/// errno, and Windows keeps a just-written file busy through sharing
/// violations on a different code path. A stub there would need its own
/// measurement before it got its own wait.
#[cfg(unix)]
pub fn wait_until_executable(path: &Path) {
    for attempt in 0..10 {
        if attempt > 0 {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        match std::process::Command::new(path).arg("--warmup").output() {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => continue,
            _ => return,
        }
    }
}

/// What a stand-in program prints and how it exits (`stub_program`).
pub struct StubScript<'a> {
    pub stdout: &'a str,
    pub stderr: &'a str,
    pub code: i32,
    /// A file the stand-in writes its arguments to, one per line.
    pub argv_to: Option<&'a Path>,
}

/// A stand-in for the program `name`, on every platform (#59).
///
/// The `test_stub` example (`examples/test_stub.rs`), copied into `dir` as
/// `name`, `name.exe` on Windows, with `script` written beside it. The tests
/// that drive a spawn used `#!/bin/sh` files, which left them unix-only: the
/// spawn path, with Windows' own path handling and `.exe` resolution, went
/// untested on the home platform.
///
/// A copy is written and then exec'd, the ETXTBSY shape, so on unix it gets
/// `wait_until_executable`. Windows gets no wait: what a just-copied `.exe`
/// does there under parallel load has not been measured, and the first
/// Windows runs of these tests are that measurement.
pub fn stub_program(dir: &Path, name: &str, script: &StubScript) -> PathBuf {
    let path = dir.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    std::fs::copy(test_stub_binary(), &path).expect("the stand-in must be copyable");
    let json = serde_json::json!({
        "stdout": script.stdout,
        "stderr": script.stderr,
        "code": script.code,
        "argv_to": script.argv_to.map(|p| p.display().to_string()),
    });
    std::fs::write(path.with_extension("stub"), json.to_string())
        .expect("the stand-in's script must be writable");
    #[cfg(unix)]
    wait_until_executable(&path);
    path
}

/// The `test_stub` example as a plain `cargo test` builds it: in the
/// `examples` directory of the profile the test binary was built for.
///
/// Found by walking up from the test binary, because where that binary runs
/// from is Cargo's to change, and changed: under cargo 1.97 it is
/// `target/<profile>/deps/`, and under 1.100, which CI runs, it is
/// `target/<profile>/build/termaxa/<hash>/out/`. The example lands in
/// `target/<profile>/examples/` under both (measured Nov 24, 2026). The
/// first version of this looked only beside `deps`, and every CI job failed.
fn test_stub_binary() -> PathBuf {
    let me = std::env::current_exe().expect("the test binary has a path");
    let name = format!("test_stub{}", std::env::consts::EXE_SUFFIX);
    let found = me
        .ancestors()
        .skip(1)
        .map(|dir| dir.join("examples").join(&name))
        .find(|bin| bin.is_file());
    // Measured with cargo 1.97: `cargo test` and `cargo test --no-run` build
    // every example; `cargo test <name>` and `cargo test --bin termaxa` build
    // none. A narrowed run finds the copy an earlier plain run left.
    found.unwrap_or_else(|| {
        panic!(
            "no examples/{name} above {}. A plain `cargo test` builds it from \
             examples/test_stub.rs; a run narrowed to a test name or to `--bin` does not. \
             `cargo build --example test_stub` once, and narrowed runs find it.",
            me.display()
        )
    })
}

/// Absolute path of `bin` on the current `PATH`, if it resolves to a file.
///
/// Used only to find the lookup tool itself before [`TestEnv::isolate_path`]
/// takes `PATH` away, so the isolated directory can still answer honestly.
#[cfg(not(windows))]
fn locate(bin: &str) -> Option<PathBuf> {
    let out = std::process::Command::new("which").arg(bin).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let first = String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()?
        .trim()
        .to_string();
    let path = PathBuf::from(first);
    path.is_file().then_some(path)
}

/// Names present at drop that were not present at construction.
fn arrivals(before: &BTreeSet<OsString>, after: &BTreeSet<OsString>) -> Vec<OsString> {
    after.difference(before).cloned().collect()
}

/// Puts a project's policy in force as a person does with `termaxa accept`:
/// its fingerprint recorded in the project's state directory. From 0.28.0 a
/// policy this machine has not accepted judges nothing, and the built-in
/// starter judges in its place (`Policy::load_accepted`), so a test that
/// writes a policy of its own and means it to judge accepts it.
pub fn accept(project: &Path) {
    let paths = crate::paths::resolve_readonly(project).expect("a project with a policy");
    accept_at(&paths.state_dir, &paths.policy_file());
}

/// The same, for a policy file and a state directory a test names itself.
pub fn accept_at(state_dir: &Path, policy_file: &Path) {
    let hash = crate::fingerprint::of_file(policy_file).expect("a readable policy");
    crate::fingerprint::record(state_dir, &hash).expect("a writable state directory");
}

pub struct TestEnv {
    /// `None` only for the tests in this module that already hold the lock in
    /// order to observe the guard without racing it.
    _lock: Option<MutexGuard<'static, ()>>,
    /// The tree and its cleanup. Dropped after this struct's own `Drop` runs,
    /// so the environment is already back to normal by the time the directory
    /// goes.
    tree: TempTree,
    previous_home: Option<OsString>,
    previous_cwd: Option<PathBuf>,
    /// `None` until [`TestEnv::isolate_path`] runs; `Some(previous)` after,
    /// where `previous` is itself absent if the process had no `PATH`.
    /// Captured once, like the cwd, so repeated calls still restore the value
    /// the test started from.
    previous_path: Option<Option<OsString>>,
    /// `None` until [`TestEnv::plugin_hook`] runs; then the
    /// `CLAUDE_CONFIG_DIR` and `CLAUDE_PROJECT_DIR` the process had, each
    /// absent if it had none.
    previous_claude: Option<(Option<OsString>, Option<OsString>)>,
    /// What [`TestEnv::set_var`] found in each variable it set, absent if
    /// the process had none, in the order they were first set.
    previous_vars: Vec<(&'static str, Option<OsString>)>,
    watch: Option<(PathBuf, BTreeSet<OsString>)>,
}

impl TestEnv {
    /// Serialise against every other `TestEnv`, then claim a fresh tree.
    ///
    /// `label` only has to be readable in `/tmp` while a test is running; the
    /// pid and a counter make the path unique, so two tests sharing a label
    /// still get separate trees.
    pub fn new(label: &str) -> Self {
        Self::build(Some(lock()), label)
    }

    fn build(guard: Option<MutexGuard<'static, ()>>, label: &str) -> Self {
        let tree = TempTree::new(label);

        let previous_home = std::env::var_os("TERMAXA_HOME");
        std::env::set_var("TERMAXA_HOME", tree.path().join("home"));
        // `XDG_CONFIG_HOME` moves what the floor guards under `.config`
        // (0.28.0), and a machine may set it: CI's Ubuntu runner does, and
        // `.config/other/settings.json` was then read as inside it. A test
        // starts without it; one that means it to be set sets it
        // (`set_var`), and the guard gives the machine's back.
        let previous_vars = vec![("XDG_CONFIG_HOME", std::env::var_os("XDG_CONFIG_HOME"))];
        std::env::remove_var("XDG_CONFIG_HOME");
        HELD.with(|held| held.set(held.get() + 1));

        let watch = real_state_root().map(|dir| {
            let before = listing(&dir);
            (dir, before)
        });

        Self {
            _lock: guard,
            tree,
            previous_home,
            previous_cwd: None,
            previous_path: None,
            previous_claude: None,
            previous_vars,
            watch,
        }
    }

    /// The tree this test owns. Everything it writes belongs under here.
    pub fn root(&self) -> &Path {
        self.tree.path()
    }

    /// Where `TERMAXA_HOME` points for the life of this guard.
    pub fn home(&self) -> PathBuf {
        self.tree.path().join("home")
    }

    /// A project directory with a minimal policy, ready for `resolve_from`.
    pub fn project(&self, name: &str) -> PathBuf {
        let proj = self.tree.path().join(name);
        std::fs::create_dir_all(proj.join(".termaxa")).expect("project dir must be creatable");
        std::fs::write(
            proj.join(".termaxa").join("policy.yaml"),
            "version: 1\ndefault: ask\nrules: []\n",
        )
        .expect("policy must be writable");
        proj
    }

    /// Move the process into `dir`, remembering where it came from.
    ///
    /// The original is captured once, so a test may step through several
    /// directories and still land back where it started.
    pub fn chdir(&mut self, dir: &Path) {
        if self.previous_cwd.is_none() {
            self.previous_cwd = std::env::current_dir().ok();
        }
        std::env::set_current_dir(dir).expect("cwd must be settable");
    }

    /// Point `PATH` at a directory holding the lookup tool and nothing else,
    /// so `which`-style detection runs for real and honestly reports absence.
    ///
    /// `PATH` is the third process-global this suite reaches into, after
    /// `TERMAXA_HOME` and the working directory, and it is the one the guard
    /// had no word for. `init`'s autodetect test asserted an exact harness
    /// count while `which` was still reading the developer's machine, so it
    /// passed only where no second agent CLI happened to be installed — on a
    /// box with `codex` on `PATH` it fails 30 runs out of 30, at any thread
    /// count (#51). The sibling test one screen down already carries a comment
    /// warning about exactly this; the knowledge existed and did not reach the
    /// newer test, which is the argument for putting it here instead.
    ///
    /// Emptying `PATH` is the obvious move and it is the wrong one. Measured
    /// both ways: with `PATH` empty the `which` spawn itself fails with
    /// `NotFound` and the lookup reports "absent" because it never ran, which
    /// is a test passing through a broken mechanism rather than a real
    /// negative. Keeping the finder reachable and nothing else keeps the
    /// lookup honest.
    /// Returns the directory now standing in for `PATH`, so a test that needs
    /// a lookup to SUCCEED can put something there to be found.
    pub fn isolate_path(&mut self) -> PathBuf {
        if self.previous_path.is_none() {
            self.previous_path = Some(std::env::var_os("PATH"));
        }

        let only_bin = self.tree.path().join("only-bin");
        std::fs::create_dir_all(&only_bin).expect("the isolated bin dir must be creatable");

        // `#[cfg]` and not `cfg!`: the two branches call different functions,
        // and `cfg!` is a runtime bool that leaves BOTH of them compiled on
        // both platforms. `locate` exists only off Windows, so the first
        // version of this compiled here and failed the Windows leg.
        #[cfg(windows)]
        {
            // Windows keeps `where.exe` in System32 along with the rest of the
            // OS, and none of the harness CLIs live there, so naming that
            // directory behind ours gives the same shape without copying a
            // system binary out of it.
            let system32 = std::env::var_os("SystemRoot")
                .map(|root| PathBuf::from(root).join("System32"))
                .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32"));
            std::env::set_var(
                "PATH",
                format!("{};{}", only_bin.display(), system32.display()),
            );
        }

        // Locate the finder through the PATH the process still has, then put a
        // copy of it — and nothing else — in front of the test.
        //
        // A host with no `which` at all is left with an empty directory on
        // purpose: there, `init::which` already answers false for everything,
        // so this reports the same thing the host itself would.
        #[cfg(not(windows))]
        {
            if let Some(finder) = locate("which") {
                let _ = std::fs::copy(&finder, only_bin.join("which"));
            }
            std::env::set_var("PATH", &only_bin);
        }

        only_bin
    }

    /// Set an environment variable until the guard drops, for the tests
    /// whose subject is a variable the gate reads from the harness
    /// (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`). The lock this guard holds is
    /// what makes that safe among the tests that take it. A test that does
    /// not take it sees the variable while it is set, so a test names a
    /// directory no other test writes about (one in this guard's tree, or
    /// under `/tmx-moved`), and never a variable other tests read: not
    /// `HOME`, not `PATH`.
    pub fn set_var(&mut self, name: &'static str, value: impl AsRef<std::ffi::OsStr>) {
        if !self.previous_vars.iter().any(|(n, _)| *n == name) {
            self.previous_vars.push((name, std::env::var_os(name)));
        }
        std::env::set_var(name, value);
    }

    /// Make this test's thread a plugin's hook (`termaxa hook --plugin`)
    /// until the guard drops, and take the two variables that hook reads
    /// away from the machine the suite runs on.
    ///
    /// `CLAUDE_CONFIG_DIR` is pointed at an empty `.claude` inside the tree:
    /// a plugin's hook reads the user's `settings.json` to learn whether the
    /// user wires a hook of their own, and on a developer's machine that
    /// does, every test here would see its hook stand down and assert a
    /// property of that machine. `CLAUDE_PROJECT_DIR` is removed, which is
    /// what a hook started by anything but Claude Code has; a test whose
    /// subject is that variable sets it after this call, and the guard
    /// restores both.
    ///
    /// Returns the user's `.claude` directory, for the tests that put a
    /// `settings.json` there.
    pub fn plugin_hook(&mut self) -> PathBuf {
        if self.previous_claude.is_none() {
            self.previous_claude = Some((
                std::env::var_os("CLAUDE_CONFIG_DIR"),
                std::env::var_os("CLAUDE_PROJECT_DIR"),
            ));
        }
        let user = self.tree.path().join("user").join(".claude");
        std::fs::create_dir_all(&user).expect("the user's config dir must be creatable");
        std::env::set_var("CLAUDE_CONFIG_DIR", &user);
        std::env::remove_var("CLAUDE_PROJECT_DIR");
        crate::paths::set_plugin_hook(true);
        user
    }

    /// Watch a stand-in directory instead of the real one, so the check at
    /// drop can be tested without writing to anybody's home.
    #[cfg(test)]
    fn watch_instead(&mut self, dir: PathBuf) {
        let before = listing(&dir);
        self.watch = Some((dir, before));
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        // Step out before deleting: leaving the process in a directory that no
        // longer exists breaks `getcwd` for everything scheduled after it.
        if let Some(cwd) = self.previous_cwd.take() {
            let _ = std::env::set_current_dir(cwd);
        }
        // Same reasoning as the cwd above: a PATH left pointing into a tree
        // that is about to be deleted breaks every lookup scheduled after it.
        if let Some(previous) = self.previous_path.take() {
            match previous {
                Some(path) => std::env::set_var("PATH", path),
                None => std::env::remove_var("PATH"),
            }
        }
        // The flag is the thread's, and a thread can outlive a test
        // (`--test-threads=1` runs them all on one).
        if let Some((config, project)) = self.previous_claude.take() {
            crate::paths::set_plugin_hook(false);
            for (name, previous) in [
                ("CLAUDE_CONFIG_DIR", config),
                ("CLAUDE_PROJECT_DIR", project),
            ] {
                match previous {
                    Some(value) => std::env::set_var(name, value),
                    None => std::env::remove_var(name),
                }
            }
        }
        for (name, previous) in self.previous_vars.drain(..).rev() {
            match previous {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        }
        match self.previous_home.take() {
            Some(previous) => std::env::set_var("TERMAXA_HOME", previous),
            // Restoring absence matters as much as restoring a value: a
            // variable left pointing at a deleted tree is the original bug.
            None => std::env::remove_var("TERMAXA_HOME"),
        }
        HELD.with(|held| held.set(held.get().saturating_sub(1)));

        let strays = self.watch.take().map(|(dir, before)| {
            let found = arrivals(&before, &listing(&dir));
            (dir, found)
        });
        // The tree itself goes with `self.tree`'s own Drop, immediately
        // after this one.

        // Never assert into an unwind: a panicking Drop during a panic aborts
        // the process, and the test's own failure is the one worth reading.
        if std::thread::panicking() {
            return;
        }
        if let Some((dir, found)) = strays {
            assert!(
                found.is_empty(),
                "state landed outside this test's tree, in {}: {:?}\n\
                 The suite must not write where the product writes. If this is \
                 a new code path, route it through TERMAXA_HOME rather than \
                 widening this check.",
                dir.display(),
                found
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The anti-rot test. If `TestEnv` ever stops exporting `TERMAXA_HOME`,
    /// every test that trusts it keeps passing while writing to the real home
    /// again, which is precisely how the pollution went unnoticed for months.
    /// This is the one assertion that fails when the helper becomes a no-op.
    #[test]
    fn the_guard_actually_redirects_state() {
        let env = TestEnv::new("isolates");
        let paths = crate::paths::resolve_from(&env.project("proj")).expect("must resolve");
        assert!(
            paths.state_dir.starts_with(env.home()),
            "state must land under the guard's home, got {}",
            paths.state_dir.display()
        );
        assert!(paths.state_dir.join("logs").is_dir());
    }

    #[test]
    fn the_guard_puts_everything_back() {
        // Hold the lock across the whole test, so nothing else can move the
        // cwd or the variable between the guard dropping and the assertions.
        // The inner guard is built without taking it again, since a std Mutex
        // is not reentrant.
        let _outer = lock();
        let home_before = std::env::var_os("TERMAXA_HOME");
        let cwd_before = std::env::current_dir().expect("a cwd to return to");

        let root = {
            let mut env = TestEnv::build(None, "restores");
            let proj = env.project("proj");
            env.chdir(&proj);
            assert_ne!(
                std::env::current_dir().ok(),
                Some(cwd_before.clone()),
                "chdir must actually move the process"
            );
            assert_eq!(
                std::env::var_os("TERMAXA_HOME"),
                Some(env.home().into_os_string()),
                "the guard must export its own home while it is alive"
            );
            env.root().to_path_buf()
        };

        assert!(!root.exists(), "the guard must remove its own tree");
        assert_eq!(std::env::var_os("TERMAXA_HOME"), home_before);
        assert_eq!(std::env::current_dir().ok(), Some(cwd_before));
    }

    /// The anti-rot test for the third global, and it has to assert BOTH
    /// halves.
    ///
    /// "The harness was not found" is the easy half and it is worthless alone:
    /// an empty `PATH` produces exactly that answer, because the `which` spawn
    /// itself fails and the lookup reports absence without ever running.
    /// Measured, and the reason this helper copies the finder in rather than
    /// clearing the variable. So the test also puts a binary in the isolated
    /// directory and requires it to be FOUND — that is the assertion that
    /// fails if isolation ever degrades into breaking the mechanism.
    #[cfg(not(windows))]
    #[test]
    fn isolating_path_hides_the_machine_without_breaking_the_lookup() {
        use std::os::unix::fs::PermissionsExt as _;

        let mut env = TestEnv::new("path-isolation");
        let bin = env.isolate_path();

        let planted = bin.join("termaxa-not-a-real-harness");
        std::fs::write(&planted, "#!/bin/sh\nexit 0\n").expect("plant must be writable");
        std::fs::set_permissions(&planted, std::fs::Permissions::from_mode(0o755))
            .expect("plant must be executable");

        assert!(
            crate::init::which("termaxa-not-a-real-harness"),
            "the lookup must still run: a binary in the isolated directory has \
             to be found, or every negative below is just a broken spawn"
        );
        for harness in ["codex", "copilot", "openhands"] {
            assert!(
                !crate::init::which(harness),
                "{harness} was found through an isolated PATH — the developer's \
                 machine is still reaching the test"
            );
        }
    }

    #[test]
    fn the_guard_puts_path_back() {
        let _outer = lock();
        let path_before = std::env::var_os("PATH");

        {
            let mut env = TestEnv::build(None, "restores-path");
            let bin = env.isolate_path();
            // Leading rather than equal: Windows keeps System32 behind ours so
            // `where.exe` stays reachable.
            let live = std::env::var("PATH").expect("the guard exports a PATH");
            assert!(
                live.starts_with(&bin.display().to_string()),
                "the guard must put its own bin dir in front while it is alive, got {live}"
            );
        }

        assert_eq!(
            std::env::var_os("PATH"),
            path_before,
            "a PATH left pointing into a deleted tree breaks every lookup after it"
        );
    }

    /// Run `f` with panic output silenced, and report whether it panicked.
    ///
    /// The guard reports by panicking, so a test that proves the guard works
    /// would otherwise print a wall of backtrace-looking text on a PASSING
    /// run, which is how people learn to ignore their own test output.
    fn panics_quietly(f: impl FnOnce() + std::panic::UnwindSafe) -> bool {
        let hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let outcome = std::panic::catch_unwind(f);
        std::panic::set_hook(hook);
        outcome.is_err()
    }

    #[test]
    fn the_guard_fails_loudly_when_state_lands_outside_its_tree() {
        let _outer = lock();
        // The stand-in lives inside a guard of its own, so proving the check
        // works does not itself leave anything behind.
        let holder = TempTree::new("decoy-holder");
        let decoy = holder.dir("home-projects");

        let caught = panics_quietly({
            let decoy = decoy.clone();
            move || {
                let mut env = TestEnv::build(None, "stray");
                env.watch_instead(decoy.clone());
                // Stand in for a test resolving into the real ~/.termaxa.
                std::fs::create_dir_all(decoy.join("proj-deadbeef")).unwrap();
                drop(env);
            }
        });

        assert!(
            caught,
            "a test that writes outside its own tree must fail, not pass quietly"
        );
    }

    /// The check that names the test that did it. A project in a tree with
    /// no guard is resolved the way a hook resolves one: on a thread holding
    /// no `TestEnv` that is refused before anything is made, and on one that
    /// holds a guard the state lands in the guard's home.
    #[test]
    fn a_test_with_no_guard_of_its_own_cannot_make_state() {
        let _outer = lock();
        let holder = TempTree::new("unguarded");
        holder.file(
            "proj/.termaxa/policy.yaml",
            "version: 1\ndefault: ask\nrules: []\n",
        );
        let proj = holder.path().join("proj");
        let state = crate::paths::resolve_readonly(&proj)
            .expect("computing a path makes nothing")
            .state_dir;

        let refused = panics_quietly({
            let proj = proj.clone();
            move || {
                let _ = crate::paths::resolve_from(&proj);
            }
        });
        assert!(
            refused,
            "a test with no guard that makes state must fail itself, every time"
        );
        assert!(
            !state.exists(),
            "and it is refused before anything is made, in {}",
            state.display()
        );

        let env = TestEnv::build(None, "guarded");
        let paths = crate::paths::resolve_from(&proj).expect("a guarded thread makes its state");
        assert!(
            paths.state_dir.starts_with(env.home()),
            "{}",
            paths.state_dir.display()
        );
        drop(env);
        assert!(
            panics_quietly(move || {
                let _ = crate::paths::resolve_from(&proj);
            }),
            "the mark goes when the guard does"
        );
    }

    /// The check that keeps this the only obvious way.
    ///
    /// A guard that merely exists gets ignored: the six modules swept up in
    /// this PR each built temp paths by hand, and the pile in /tmp was the
    /// result. This fails at the moment somebody writes the line, naming the
    /// file, instead of months later when a stranger counts the directories.
    ///
    /// The earlier version of this check scanned the temp directory at every
    /// guard drop. It worked, and it cost 46ms per scan on a machine with
    /// 250k entries in /tmp: two seconds on a suite that otherwise runs in
    /// 0.06, paid only by developers, since CI runners start with an empty
    /// /tmp. Reading the source costs nothing and catches it earlier.
    #[test]
    fn no_module_builds_a_temp_path_by_hand() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut offenders: Vec<String> = Vec::new();
        // Recursive, because a check that only reads the top level passes
        // silently the day src/ grows a subdirectory, and passing silently is
        // the failure mode this whole module exists to end.
        let mut queue = vec![src.clone()];
        while let Some(dir) = queue.pop() {
            for entry in std::fs::read_dir(&dir)
                .unwrap_or_else(|e| panic!("{} must be readable: {e}", dir.display()))
                .flatten()
            {
                let path = entry.path();
                if path.is_dir() {
                    queue.push(path);
                    continue;
                }
                // The ones production code needs: `demo.rs` has the demo's
                // scratch project, and removes it when the demo ends (its
                // test checks that nothing is left behind); `child.rs` has a
                // file that is off the disk before anything is written to it.
                // And `folders.rs` says where `mktemp` makes its own, and
                // makes nothing there; `covered.rs` asks where the folder is
                // and puts nothing there.
                let named = |name: &str| path.file_name() == Some(std::ffi::OsStr::new(name));
                if [
                    "testutil.rs",
                    "demo.rs",
                    "child.rs",
                    "folders.rs",
                    "covered.rs",
                ]
                .iter()
                .any(|n| named(n))
                    || path.extension() != Some(std::ffi::OsStr::new("rs"))
                {
                    continue;
                }
                let body = std::fs::read_to_string(&path).expect("source must be readable");
                for (i, line) in body.lines().enumerate() {
                    if line.contains("temp_dir()") {
                        let shown = path.strip_prefix(&src).unwrap_or(&path);
                        offenders.push(format!("{}:{}", shown.display(), i + 1));
                    }
                }
            }
        }
        offenders.sort();
        assert!(
            offenders.is_empty(),
            "these build a temp path by hand: {:?}\n\
             Use TempTree (or TestEnv, when TERMAXA_HOME matters) instead. \
             They clean up on their own, and a path nobody removes is how \
             /tmp filled up with 8,000 directories.",
            offenders
        );
    }

    #[test]
    fn the_check_only_reports_what_arrived() {
        let names =
            |xs: &[&str]| -> BTreeSet<OsString> { xs.iter().map(|s| OsString::from(*s)).collect() };
        // Pre-existing entries are somebody else's, and a test that removes
        // one is doing something worse than the check is looking for, but it
        // is not what this check is for.
        assert!(arrivals(&names(&["a", "b"]), &names(&["a", "b"])).is_empty());
        assert!(arrivals(&names(&["a", "b"]), &names(&["a"])).is_empty());
        assert_eq!(
            arrivals(&names(&["a"]), &names(&["a", "proj-deadbeef"])),
            vec![OsString::from("proj-deadbeef")]
        );
    }

    #[test]
    fn each_guard_gets_a_tree_of_its_own() {
        let first = TestEnv::new("unique");
        let first_root = first.root().to_path_buf();
        drop(first);
        let second = TestEnv::new("unique");
        assert_ne!(
            first_root,
            second.root(),
            "two guards sharing a label must not share a tree"
        );
    }
}
