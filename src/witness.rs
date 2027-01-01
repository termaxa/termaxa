//! The witness: one line the hook writes before it judges anything.
//!
//! A transcript command with no record line can mean two different things,
//! with different fixes (Tim Schipper, Sep 2026): the hook never fired (the
//! wiring was bypassed, or was never there), or it fired and failed to
//! record (the gate crashed, timed out, or could not write). The transcript
//! alone cannot tell them apart, so the hook leaves this marker first, as
//! the very first thing it does after reading its input, before the policy
//! loads, before any preview runs, before insurance. `termaxa replay
//! --against-record` then reads: a witness with a record line is a judged
//! call; a witness with no record line is "fired, unrecorded"; neither is
//! "never fired".
//!
//! It is also how a plugin's hook knows that the project's own has a call
//! (`own_hook_has`, 0.30.3).

use std::path::Path;
use std::time::{Duration, Instant};

/// Append the witness for this payload, if it is a gate call for a project
/// this machine knows. Never fails the hook: a witness that cannot be
/// written is a witness that is not there, which replay reports honestly.
pub fn leave(raw_payload: &str) {
    let shell = crate::hook::parse_input(raw_payload);
    let other = match shell {
        Some(_) => None,
        None => crate::hook::other_call(raw_payload),
    };
    let (session, call_id, command, dialect, dir) = match (shell, other) {
        (Some(p), _) if !p.is_post && !p.command.trim().is_empty() => {
            (p.session, p.call_id, Some(p.command), p.dialect, p.cwd)
        }
        (None, Some(c)) => (c.session, Some(c.call_id), None, c.dialect, c.cwd),
        _ => return,
    };
    // The doctor's probe writes nothing anywhere (probe_inertness.rs), and
    // a witness for it would be a call that never happened.
    let is_probe = std::env::var("TERMAXA_HOOK_PROBE").as_deref() == Ok("1")
        || session.as_deref() == Some(crate::hook::PROBE_SESSION);
    if is_probe {
        return;
    }
    let Ok(paths) = crate::hook::locate_call(dialect, Path::new(&dir)) else {
        return;
    };
    let (ts_ms, ts) = crate::audit::now();
    let mut line = serde_json::json!({
        "ts_ms": ts_ms,
        "ts": ts,
        "session": session,
        "call_id": call_id,
        "dialect": format!("{dialect:?}").to_lowercase(),
    });
    if let Some(command) = command {
        line["command"] = command.chars().take(200).collect::<String>().into();
    }
    if crate::paths::plugin_hook() {
        line["plugin"] = true.into();
    }
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(file_in(&paths.state_dir))
    {
        use std::io::Write as _;
        let _ = writeln!(f, "{line}");
    }
}

fn file_in(state_dir: &Path) -> std::path::PathBuf {
    state_dir.join("logs").join("seen.jsonl")
}

/// How long a plugin's hook waits for the witness of the project's own. The
/// two start together, and the witness is the first thing a hook writes.
const OWN_HOOK_SPEAKS: Duration = Duration::from_secs(1);

/// Whether the project's own hook, which its settings register, has this
/// call: it has left its witness of it, or does while this waits.
///
/// Until 0.30.3 a plugin's hook took the settings file's word. A session
/// that does not load the project's settings (`claude --setting-sources
/// user`, which programs that start one use) runs no hook of theirs, and
/// nobody judged its calls. Now each hook that has a call says so, and a
/// plugin's hook that waited for one in vain judges, there and at the next
/// calls of the session without waiting again.
///
/// An event that names no call (a skill's command, one of a Claude Code too
/// old to name it) cannot be waited for. It is the project's own hook's,
/// unless the last call of the session was not.
pub fn own_hook_has(call: Option<&str>, session: Option<&str>, dir: &Path) -> bool {
    // A project with no policy keeps no witness, and its own hook refuses
    // every command.
    let Ok(paths) = crate::paths::resolve_readonly(dir) else {
        return true;
    };
    let file = file_in(&paths.state_dir);
    let since = Instant::now();
    loop {
        let seen = last_seen(&file);
        let own = |call: &str| seen.iter().any(|w| !w.plugin && w.call == call);
        // The last call of this session that this hook judged: did the
        // project's own have that one?
        let mut judged = seen.iter().rev().filter(|w| w.plugin);
        let last = judged.find(|w| w.session.as_deref() == session);
        let alone = last.is_some_and(|w| !own(&w.call));
        let Some(call) = call else {
            return !alone;
        };
        if own(call) {
            return true;
        }
        if alone || since.elapsed() >= OWN_HOOK_SPEAKS {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

struct Witness {
    session: Option<String>,
    call: String,
    plugin: bool,
}

/// The witnesses at the end of `file`, a hundred calls of them at least.
fn last_seen(file: &Path) -> Vec<Witness> {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let mut text = Vec::new();
    let read = std::fs::File::open(file).and_then(|mut f| {
        let from = f.metadata()?.len().saturating_sub(128 * 1024);
        f.seek(SeekFrom::Start(from))?;
        f.read_to_end(&mut text)
    });
    if read.is_err() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&text);
    let each = text
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok());
    each.filter_map(|v| {
        let said = |k: &str| v.get(k).and_then(|x| x.as_str()).map(str::to_string);
        Some(Witness {
            session: said("session"),
            call: said("call_id")?,
            plugin: v.get("plugin").is_some(),
        })
    })
    .collect()
}
