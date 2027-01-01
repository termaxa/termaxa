mod archive;
mod audit;
mod backup;
mod breaker;
mod child;
mod claude;
mod cmd;
mod codex;
mod context;
#[cfg(test)]
mod copied_tests;
mod copilot;
mod covered;
mod delete;
mod demo;
mod doctor;
mod fingerprint;
mod flow;
mod folders;
mod gitbrings;
mod gitread;
mod harmless;
mod hermes;
mod hook;
mod init;
mod intent;
#[cfg(any(unix, windows))]
mod keep;
mod names;
mod notify;
mod params;
mod paths;
mod pg;
#[cfg(all(test, unix))]
mod places;
mod policy;
mod powershell;
mod preview;
mod project_copy;
mod propose;
mod protect;
mod python;
mod replay;
mod report;
mod resolve;
mod runner;
mod runs;
mod scan;
mod sed;
mod setters;
mod shell;
mod sql;
mod supervise;
#[cfg(test)]
mod testutil;
mod typed;
mod ui;
mod vars;
mod witness;
mod words;
mod wrap;
mod zsh;

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use policy::Policy;

#[derive(Parser)]
#[command(
    name = "termaxa",
    version,
    about = "Execution gate for AI coding agents: policy, previews, automatic backups, audit",
    after_help = "EXAMPLES:\n  termaxa init --claude-code       wire up Claude Code (also: --cursor --codex --copilot)\n  termaxa doctor                     is the gate actually wired up?\n  termaxa check \"git push --force\"  dry-run a command against policy\n  termaxa run -- terraform apply     gated execution with preview + backup\n  termaxa log --decision deny        what got blocked\n  termaxa report                     summarize the last AI session\n\nDOCS: https://github.com/termaxa/termaxa"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Cmd>,
}

#[derive(Subcommand)]
enum BreakerCmd {
    /// Show the trips that are currently holding (the default)
    Status,
    /// Release a standing trip, recording who, when and why
    Resume {
        /// Why it is safe to resume — recorded on the release line
        #[arg(long)]
        reason: String,
        /// Which intent to resume (e.g. file-delete); omit to resume all
        #[arg(long)]
        intent: Option<String>,
    },
    /// Alias for `resume` that needs no reason (records "manual reset")
    Reset {
        #[arg(long)]
        intent: Option<String>,
    },
}

#[derive(Subcommand)]
enum Cmd {
    /// Scaffold .termaxa/ in the current directory and detect agents & tools
    Init {
        /// Also install the PreToolUse hook into .claude/settings.json
        #[arg(long = "claude-code")]
        claude_code: bool,
        /// Also write the Cursor hook (.cursor/hooks.json)
        #[arg(long = "cursor")]
        cursor: bool,
        /// Also write the Codex hook config
        #[arg(long = "codex")]
        codex: bool,
        /// Also write the GitHub Copilot CLI hook (.github/hooks/)
        #[arg(long = "copilot")]
        copilot: bool,
        /// Print the supervised-mode setup: the commands to run as root, and
        /// what each one buys. Prints and verifies; never executes.
        #[arg(long = "supervised")]
        supervised: bool,
        /// Start in observe mode: every command runs, the floor still holds,
        /// and `termaxa report` shows what enforcement would have done
        #[arg(long = "observe")]
        observe: bool,
        /// Wire Hermes Agent instead of a project: its profile's hooks, their
        /// approval, and one policy in termaxa's home for every Hermes call
        #[arg(
            long = "hermes",
            conflicts_with_all = ["claude_code", "cursor", "codex", "copilot", "supervised"]
        )]
        hermes: bool,
    },
    /// Show what this project's policy does, and put it in force on this machine
    Accept {
        /// Hermes Agent's one policy, in termaxa's home
        #[arg(long = "hermes")]
        hermes: bool,
    },
    /// Check whether Termaxa is actually wired up and able to see commands
    Doctor,
    /// Evaluate a command against policy without running it
    Check {
        /// The command string, e.g. "git push --force origin main"
        command: Vec<String>,
    },
    /// Claude Code PreToolUse hook mode (reads hook JSON on stdin)
    Hook {
        /// For a hook a plugin registers for every project: watch a project
        /// that has no policy (the built-in starter, nothing asked, only the
        /// floor refused), and leave a project that registers its own hook
        /// to that hook
        #[arg(long)]
        plugin: bool,
        /// For a hook a Hermes profile's config.yaml registers: read Hermes
        /// Agent's tool calls, and judge every one by one policy (in
        /// termaxa's home under hermes/), since Hermes does not say which
        /// project a call belongs to
        #[arg(long, conflicts_with = "plugin")]
        hermes: bool,
    },
    /// Execute a command through the policy gate: termaxa run -- git push
    Run {
        #[arg(last = true)]
        argv: Vec<String>,
    },
    /// Run the supervisor: hooks in this home decide through this process,
    /// which runs as the operator rather than the agent. Unix only.
    Supervise,
    /// Launch an agent with every shelled command routed through the gate:
    /// termaxa wrap -- claude   (Unix only in v0.16)
    Wrap {
        #[arg(last = true)]
        argv: Vec<String>,
    },
    /// Show recent audit log entries
    Log {
        /// Number of entries to show
        #[arg(short, long, default_value_t = 20)]
        n: usize,
        /// Keep printing new entries as they are written (Ctrl-C to stop)
        #[arg(short = 'f', long)]
        follow: bool,
        /// Filter by decision: allow | ask | deny
        #[arg(long)]
        decision: Option<String>,
        /// Filter by source: hook | run | check
        #[arg(long)]
        source: Option<String>,
        /// Emit raw JSON lines instead of the pretty format
        #[arg(long)]
        json: bool,
    },
    /// Notification tools
    Notify {
        /// Send a probe message to the configured webhook and report loudly
        #[arg(long)]
        test: bool,
    },
    /// Aggregate statistics from the audit log
    Stats,
    /// The gate on a throwaway project: three checks and the record, in twenty seconds
    Demo,
    /// Judge every command your agents have run on this machine, from their transcripts, executing nothing
    Replay {
        /// Transcript directories or files (default: ~/.claude/projects and ~/.codex/sessions)
        paths: Vec<std::path::PathBuf>,
        /// List every distinct ask and deny, not the 25 most frequent
        #[arg(long)]
        all: bool,
        /// Hold the transcripts against this machine's record: every call in a
        /// session the gate was wired for is judged, fired-but-unrecorded, or
        /// never-fired (the last two are measured bypasses)
        #[arg(long = "against-record")]
        against_record: bool,
    },
    /// Show or release the session circuit breaker's standing trips
    Breaker {
        #[command(subcommand)]
        action: BreakerCmd,
    },
    /// List backups taken by the insurance engine
    Backups {
        /// Remove every backup the retention rule allows (see `retention:`
        /// in the policy); a `take` removes at most one per command
        #[arg(long)]
        prune: bool,
    },
    /// Restore a backup by id (see `termaxa backups`)
    Rollback {
        id: String,
        /// Only these files and folders, of a copy of the whole project.
        paths: Vec<std::path::PathBuf>,
    },
    /// Copy the whole project now, as `project_copy: true` does in front of
    /// every command that does more than read.
    ProjectCopy {
        #[arg(long, hide = true)]
        beside: bool,
    },
    /// Show where policy and state live for this project
    Paths,
    /// Generate an execution report from the audit trail
    Report {
        /// Report on a specific session id (default: most recent session)
        #[arg(long)]
        session: Option<String>,
        /// Report over all activity, not just the latest session
        #[arg(long)]
        all: bool,
        /// Rollup window in days for the "Last N days" section
        #[arg(long, default_value_t = 30)]
        days: u64,
        /// Emit markdown instead of the terminal box
        #[arg(long)]
        md: bool,
    },
}

/// Release standing trips (all, or one intent), recording each.
fn release(
    paths: &paths::Paths,
    mut state: breaker::State,
    reason: &str,
    intent: Option<&str>,
    cwd: &str,
    now_ms: u128,
    _reset: bool,
) -> anyhow::Result<()> {
    let by = breaker::current_user();
    let (gone, kept): (Vec<_>, Vec<_>) = state.trips.into_iter().partition(|t| {
        intent.is_none_or(|i| t.intent == i) && t.expires_ts_ms.is_none_or(|e| now_ms < e)
    });
    if gone.is_empty() {
        println!("{} no matching trip is holding", ui::dim("•"));
        state.trips = kept;
        return Ok(());
    }
    let log = audit::AuditLog::new(&paths.state_dir)?;
    for t in &gone {
        breaker::record_resume(&log, t, &by, reason, cwd)?;
        println!(
            "{} resumed {} ({})",
            ui::green("▶"),
            ui::bold(&t.intent),
            reason
        );
    }
    state.trips = kept;
    breaker::save(&paths.state_dir, &state)?;
    Ok(())
}

/// What became of a record line, after its reason in `termaxa log`: the
/// answer and exit code `run` recorded, and for a verdict that was recorded
/// and not enforced (observe mode, or a project a plugin's hook watches)
/// that it was not, since the mark beside it is the verdict's.
fn log_outcome(e: &audit::AuditEntry) -> String {
    match (e.approved, e.exit_code) {
        (Some(true), Some(code)) => format!("  → approved, exit {}", code),
        (Some(false), _) => "  → not run".to_string(),
        (None, Some(code)) => format!("  → exit {}", code),
        _ if e.enforced == Some(false) && e.mode.as_deref() == Some("watch") => {
            "  → watched, not enforced".to_string()
        }
        _ if e.enforced == Some(false) => "  → observed, not enforced".to_string(),
        _ => String::new(),
    }
}

/// The copy of the whole project made in front of the command, by the id
/// `termaxa rollback` takes.
fn log_copy(e: &audit::AuditEntry) -> String {
    let Some(note) = &e.project_copy else {
        return String::new();
    };
    match (&note.id, note.whole) {
        (Some(id), true) => ui::dim(&format!("  copy {id}")),
        (Some(id), false) => ui::dim(&format!("  copy {id}, not whole")),
        // One that was refused lost nothing.
        (None, _) if note.lacks.is_none() => String::new(),
        (None, _) => ui::dim("  no copy of the project"),
    }
}

fn main() {
    // Piping to `head`/`less` closes stdout early; without this, println!
    // panics with "Broken pipe". Restore the default SIGPIPE disposition so
    // termaxa dies quietly like every other CLI. (Windows has no SIGPIPE.)
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    policy::read_mode_environment();

    let cli = Cli::parse();
    let code = match dispatch(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("termaxa: {:#}", e);
            2
        }
    };
    std::process::exit(code);
}

fn dispatch(cli: Cli) -> Result<i32> {
    // Bare `termaxa` prints the welcome screen, not clap's help wall. The
    // first thing a new user types after installing is the binary name; five
    // lines and one runnable command teach more than a list of flags.
    let Some(command) = cli.command else {
        ui::welcome(env!("CARGO_PKG_VERSION"));
        return Ok(0);
    };

    match command {
        Cmd::Init {
            claude_code,
            cursor,
            codex,
            copilot,
            supervised,
            observe,
            hermes,
        } => {
            if hermes {
                init::run_hermes(observe)?;
                return Ok(0);
            }
            let dir = std::env::current_dir()?;
            // `--supervised` prints the setup and nothing else. It used to run
            // the whole of `init` first, so an operator who had just run
            // `init --claude-code` saw ~60 lines they had already read - the
            // harness list, the tools list, the full settings.json snippet,
            // and "To wire Termaxa into Claude Code, run: termaxa init
            // --claude-code" - with the supervised instructions buried under
            // it. Found by the first proving run, where it was the first
            // thing a supervised user read.
            //
            // It still scaffolds when the project has no policy yet, so
            // `init --supervised` alone in a fresh directory does the right
            // thing rather than printing setup for a project that does not
            // exist.
            if supervised {
                if !dir.join(".termaxa").join("policy.yaml").exists() {
                    init::run(&dir, claude_code, cursor, codex, copilot, observe)?;
                }
                init::print_supervised_setup(&dir)?;
            } else {
                init::run(&dir, claude_code, cursor, codex, copilot, observe)?;
            }
            Ok(0)
        }
        Cmd::Accept { hermes } => {
            let dir = std::env::current_dir()?;
            init::accept(&dir, hermes)
        }
        Cmd::Doctor => {
            let dir = std::env::current_dir()?;
            doctor::run(&dir)
        }
        Cmd::Check { command } => {
            // As the hook asks git: with no lock taken (`hook::run`).
            std::env::set_var("GIT_OPTIONAL_LOCKS", "0");
            let cmd = command.join(" ");
            if cmd.trim().is_empty() {
                bail!("usage: termaxa check \"<command>\"");
            }
            // `check` is a read-only dry run, so it works with zero setup.
            // If there's no project .termaxa/, fall back to the built-in
            // starter policy (demo mode). run/hook require an explicit
            // project policy (decision #19).
            let resolved = paths::resolve().ok();
            let (policy, state_dir) = match &resolved {
                // What the hook would judge by: the file once this machine
                // has accepted it, the starter until then.
                Some(p) => {
                    let policy = Policy::load_accepted(&p.policy_file(), &p.state_dir)?;
                    if let Some(note) = policy.notes() {
                        eprintln!("{}\n", ui::dim(&format!("ℹ{note}")));
                    }
                    (policy, p.state_dir.clone())
                }
                None => {
                    eprintln!("{}", ui::dim("ℹ Demo mode — no project policy found."));
                    eprintln!(
                        "{}",
                        ui::dim("ℹ Using Termaxa's built-in starter policy (read-only).")
                    );
                    eprintln!(
                        "{}\n",
                        ui::dim(
                            "ℹ Run `termaxa init` to create a policy you can review and customize."
                        )
                    );
                    (Policy::builtin()?, paths::demo_state_dir()?)
                }
            };
            // `check` runs interactively, so the process cwd IS where the
            // command would run - the one surface where they legitimately
            // coincide.
            let cwd = std::env::current_dir().unwrap_or_default();
            let ctx = match &resolved {
                // The copy is of the project, wherever in it this is.
                Some(p) if policy.ask_unless_copied => resolve::EvalContext {
                    copied: true,
                    ..resolve::EvalContext::from_paths(cwd, p)
                },
                _ => resolve::EvalContext::at(cwd),
            };
            let until = std::time::Instant::now() + crate::words::LONGEST_LINE;
            let read = policy.judge_command_until(&cmd, &ctx, until);
            let base = read.decision.clone();
            let (signals, on_the_copy) = policy.signals_of(&cmd, &ctx, until);
            let (mut decision, escalated) = context::apply(base, &signals);
            if decision.action == policy::Action::Allow && (read.on_the_copy || on_the_copy) {
                decision.source = policy::DecisionSource::Copied;
                decision.matched_rule = None;
                decision.reason = "not asked about where the copy of the project made in front \
                                   of it is whole"
                    .to_string();
            }

            let root = resolved.as_ref().and_then(|p| p.project_dir.parent());
            // The preview is generated BEFORE the decision is printed, because
            // it carries the fact the insurance amplifier needs (roadmap 2.5).
            // Printing first and amplifying after would show one verdict and
            // enforce another - the shape of bug this release keeps finding.
            let check_cwd =
                std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
            let pv = read.preview(
                &cmd,
                root,
                &check_cwd,
                decision.action != policy::Action::Deny,
            );
            let uninsurable = pv.as_ref().is_some_and(|p| p.uninsurable);
            let observing = policy.effective_mode().0 == policy::Mode::Observe;
            let (decision, uninsured_escalation) =
                context::apply_insurance(decision, uninsurable, observing);

            println!();
            println!("{}", ui::field("command", &cmd));
            println!(
                "{}",
                ui::field("decision", &ui::decision(&decision.action.to_string()))
            );
            if let Some(rule) = &decision.matched_rule {
                println!("{}", ui::field("rule", &ui::dim(rule)));
            }
            println!("{}", ui::field("reason", &decision.reason));
            for s in &signals {
                let line = if s.escalate {
                    format!("{}  {}", s.label, ui::amber("⚠"))
                } else {
                    s.label.clone()
                };
                println!("{}", ui::field("context", &ui::dim(&line)));
            }
            if uninsured_escalation {
                println!(
                    "{}",
                    ui::field("note", &ui::amber("uninsurable — escalated ask → deny"))
                );
            }
            if escalated {
                println!(
                    "{}",
                    ui::field("note", &ui::amber("context escalated allow → ask"))
                );
            }

            let mut preview_summary = None;
            if let Some(pv) = pv {
                println!("\n{}", ui::bold(&pv.title));
                for l in &pv.lines {
                    println!("{}", l);
                }
                preview_summary = Some(pv.summary);
            }

            // Record the dry-run in the audit trail with source "check".
            let log = audit::AuditLog::new(&state_dir)?;
            let (ts_ms, ts) = audit::now();
            log.append(&audit::AuditEntry {
                call_id: None,
                mode: None,
                enforced: None,
                floor: None,
                coverage: None,
                project_copy: None,
                ts_ms,
                ts,
                source: "check".into(),
                // `check` is the human asking, not an agent acting.
                actor: None,
                decided_by: Some(decision.source.as_str().to_string()),
                command: cmd.clone(),
                decision: decision.action.to_string(),
                matched_rule: decision.matched_rule.clone(),
                reason: decision.reason.clone(),
                signals: signals.iter().map(|s| s.label.clone()).collect(),
                escalated: escalated || uninsured_escalation,
                session: None,
                backup: None,
                preview: preview_summary,
                intent: intent::classify_command(&cmd).map(|i| i.label().to_string()),
                approved: None,
                exit_code: None,
                cwd: std::env::current_dir()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default(),
                // Filled by `append`, which links each entry to the one before it.
                prev: None,
                hash: None,
            })?;

            // Exit codes make `termaxa check` scriptable: 0 allow, 3 ask, 4 deny.
            Ok(match decision.action {
                policy::Action::Allow => 0,
                policy::Action::Ask => 3,
                policy::Action::Deny => 4,
            })
        }
        Cmd::Hook { plugin, hermes } => {
            hook::run(plugin, hermes)?;
            Ok(0)
        }
        Cmd::Run { argv } => {
            let p = paths::resolve()?;
            runner::run(&p, &argv)
        }
        Cmd::Supervise => {
            let home = paths::home_base()?;
            supervise::serve(&home)?;
            Ok(0)
        }
        Cmd::Wrap { argv } => {
            let p = paths::resolve()?;
            // The shims live under the Termaxa HOME, not the project state
            // dir: one agent launch may touch several projects, and a shim
            // that moved with the cwd would be a different `sh` per
            // directory. Same accessor the hook and doctor use.
            let _ = &p;
            let home = paths::home_base()?;
            wrap::run(&argv, &home)
        }
        Cmd::Log {
            n,
            follow,
            decision,
            source,
            json,
        } => {
            let p = paths::resolve_record()?;
            let log = audit::AuditLog::new(&p.state_dir)?;
            // A reader of the record says when the record does not verify,
            // as `doctor` does; until Oct 9, 2026 only `doctor` did, and
            // `log` printed a tampered chain as if it were the record (Max
            // Petrusenko's field report). Said on stderr, so `--json` stays
            // JSON, and the exit code says it too, except under `--follow`,
            // which keeps running for the pane that tails it.
            let chain_warning = log.verify_chain().ok().and_then(|c| c.warning());
            if let Some(w) = &chain_warning {
                eprintln!("{} {}", ui::red("✗"), w);
            }
            let print_entry = |e: &audit::AuditEntry| {
                if json {
                    println!("{}", serde_json::to_string(e).unwrap_or_default());
                    return;
                }
                let mark = ui::mark(&e.decision, &e.source);
                let outcome = log_outcome(e);
                let sess = e
                    .session
                    .as_deref()
                    .map(|s| format!(" ({})", &s[..s.len().min(8)]))
                    .unwrap_or_default();
                println!(
                    "{} {} [{}{}] {} — {}{}{}",
                    ui::dim(&e.ts),
                    mark,
                    e.source,
                    sess,
                    e.command,
                    e.reason,
                    if e.escalated {
                        format!("  {}", ui::amber("⚠ escalated"))
                    } else {
                        String::new()
                    },
                    outcome + &log_copy(e)
                );
            };
            let matches = |e: &audit::AuditEntry| {
                decision.as_deref().is_none_or(|d| e.decision == d)
                    && source.as_deref().is_none_or(|s| e.source == s)
            };
            if follow {
                // Print the tail, then poll for new entries: the log is
                // append-only and each entry carries its own timestamp, so
                // "new" is "after the last one printed". Half a second is
                // fast enough for a pane and cheap enough to leave running.
                let all = log.read_last(100_000)?;
                let shown: Vec<&audit::AuditEntry> = all.iter().filter(|e| matches(e)).collect();
                for e in shown.iter().skip(shown.len().saturating_sub(n)) {
                    print_entry(e);
                }
                // The log is append-only: everything past the count already
                // read is new.
                let mut seen = all.len();
                loop {
                    std::thread::sleep(std::time::Duration::from_millis(500));
                    let all = log.read_last(100_000).unwrap_or_default();
                    for e in all.iter().skip(seen) {
                        if matches(e) {
                            print_entry(e);
                        }
                    }
                    seen = seen.max(all.len());
                }
            }
            // Read generously, filter, then trim to n — so filters don't starve.
            let entries: Vec<_> = log
                .read_last(100_000)?
                .into_iter()
                .filter(|e| decision.as_deref().is_none_or(|d| e.decision == d))
                .filter(|e| source.as_deref().is_none_or(|s| e.source == s))
                .collect();
            let skip = entries.len().saturating_sub(n);
            let entries: Vec<_> = entries.into_iter().skip(skip).collect();
            let exit = if chain_warning.is_some() { 1 } else { 0 };
            if json {
                for e in &entries {
                    println!("{}", serde_json::to_string(e)?);
                }
                return Ok(exit);
            }
            if entries.is_empty() {
                println!("{}", ui::dim("(audit log is empty)"));
                return Ok(exit);
            }
            for e in entries {
                // Shared with the report: a post-execution receipt is a
                // success, not a denial (the v0.12 fix), and the colour comes
                // from one place so every surface agrees.
                let mark = ui::mark(&e.decision, &e.source);
                let outcome = log_outcome(&e);
                let sess = e
                    .session
                    .as_deref()
                    .map(|s| format!(" ({})", &s[..s.len().min(8)]))
                    .unwrap_or_default();
                println!(
                    "{} {} [{}{}] {} — {}{}{}",
                    ui::dim(&e.ts),
                    mark,
                    e.source,
                    sess,
                    e.command,
                    e.reason,
                    if e.escalated {
                        format!("  {}", ui::amber("⚠ escalated"))
                    } else {
                        String::new()
                    },
                    outcome + &log_copy(&e)
                );
            }
            Ok(exit)
        }
        Cmd::Notify { test } => {
            let p = paths::resolve()?;
            let policy = Policy::load(&p.policy_file())?;
            if test {
                notify::test(&policy)
            } else {
                println!("usage: termaxa notify --test");
                Ok(1)
            }
        }
        Cmd::Stats => {
            let p = paths::resolve_record()?;
            let log = audit::AuditLog::new(&p.state_dir)?;
            let entries = log.read_last(1_000_000)?;
            if entries.is_empty() {
                println!("{}", ui::dim("(audit log is empty)"));
                return Ok(0);
            }
            let total = entries.len();
            let count =
                |f: &dyn Fn(&audit::AuditEntry) -> bool| entries.iter().filter(|e| f(e)).count();
            println!("entries    : {}", total);
            println!(
                "  allow    : {}",
                ui::green(&count(&|e| e.decision == "allow").to_string())
            );
            println!(
                "  ask      : {}",
                ui::amber(&count(&|e| e.decision == "ask").to_string())
            );
            println!(
                "  deny     : {}",
                ui::red(&count(&|e| e.decision == "deny").to_string())
            );
            println!(
                "by source  : hook {} / run {} / check {}",
                count(&|e| e.source == "hook"),
                count(&|e| e.source == "run"),
                count(&|e| e.source == "check")
            );
            println!("escalated  : {}", count(&|e| e.escalated));
            let sessions: std::collections::HashSet<_> = entries
                .iter()
                .filter_map(|e| e.session.as_deref())
                .collect();
            println!("sessions   : {}", sessions.len());

            let mut denied: std::collections::HashMap<&str, usize> =
                std::collections::HashMap::new();
            for e in entries.iter().filter(|e| e.decision == "deny") {
                *denied.entry(e.command.as_str()).or_default() += 1;
            }
            let mut top: Vec<_> = denied.into_iter().collect();
            top.sort_by_key(|t| std::cmp::Reverse(t.1));
            if !top.is_empty() {
                println!("top denied :");
                for (cmd, n) in top.into_iter().take(5) {
                    println!("  {}× {}", n, cmd);
                }
            }
            Ok(0)
        }
        Cmd::Demo => demo::run(),
        Cmd::Replay {
            paths,
            all,
            against_record,
        } => replay::run(paths, all, against_record),
        Cmd::Breaker { action } => {
            let paths = paths::resolve()?;
            let now_ms = audit::now().0;
            let cwd = std::env::current_dir()
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            let mut state = breaker::load(&paths.state_dir);
            // Expiry is applied here too, so `status` never shows a trip the
            // next command would have released.
            if let Ok(l) = audit::AuditLog::new(&paths.state_dir) {
                if let Ok(s) =
                    breaker::release_expired(&paths.state_dir, &l, state.clone(), now_ms, &cwd)
                {
                    state = s;
                }
            }
            match action {
                BreakerCmd::Status => {
                    let live: Vec<_> = state
                        .trips
                        .iter()
                        .filter(|t| t.expires_ts_ms.is_none_or(|e| now_ms < e))
                        .collect();
                    if live.is_empty() {
                        println!("{} no trips are holding", ui::green("✓"));
                    } else {
                        println!("{} trip(s) holding for this project:", ui::amber("⚡"));
                        for t in live {
                            println!(
                                "  {} since {} — {} attempt(s): {}",
                                ui::bold(&t.intent),
                                t.tripped_ts,
                                t.attempts.len(),
                                t.attempts.join("; ")
                            );
                            if let Some(e) = t.expires_ts_ms {
                                let mins = (e.saturating_sub(now_ms)) / 60_000;
                                println!("    expires in about {mins} min unless resumed sooner");
                            }
                        }
                        println!(
                            "
Resume with: termaxa breaker resume --reason \"…\""
                        );
                    }
                    Ok::<(), anyhow::Error>(())
                }
                BreakerCmd::Resume { reason, intent } => release(
                    &paths,
                    state,
                    &reason,
                    intent.as_deref(),
                    &cwd,
                    now_ms,
                    false,
                ),
                BreakerCmd::Reset { intent } => release(
                    &paths,
                    state,
                    "manual reset",
                    intent.as_deref(),
                    &cwd,
                    now_ms,
                    true,
                ),
            }?;
            Ok(0)
        }
        Cmd::Backups { prune } => {
            let p = paths::resolve_record()?;
            if prune {
                // A watched project keeps the starter's retention: there is
                // no policy file to read another from.
                // The retention of a policy this machine has accepted: a file
                // nobody here read does not decide what is pruned.
                let policy = if p.watched {
                    Policy::watching()?
                } else {
                    Policy::load_accepted(&p.policy_file(), &p.state_dir)?
                };
                let done = backup::prune(&p.state_dir, policy.retention, None)?;
                if done.removed.is_empty() {
                    println!(
                        "nothing to prune (retention: keep {}, {} days)",
                        policy.retention.keep, policy.retention.days
                    );
                } else {
                    println!("pruned {}: {}", done.removed.len(), done.removed.join(", "));
                }
                return Ok(0);
            }
            let records = backup::list(&p.state_dir)?;
            if records.is_empty() {
                if !project_copy::show(&p.state_dir) {
                    println!("{}", ui::dim("(no backups yet)"));
                }
                return Ok(0);
            }
            let gone = backup::pruned_ids(&records);
            for r in records {
                if r.kind == "prune" {
                    println!("{}  {}  [prune]  {}", r.id, ui::dim(&r.ts), r.note);
                    continue;
                }
                let pruned = if gone.contains(&r.id) {
                    "  (pruned)"
                } else {
                    ""
                };
                println!(
                    "{}  {}  [{}]  {}{}\n    insures: {}",
                    r.id,
                    ui::dim(&r.ts),
                    r.kind,
                    r.note,
                    ui::dim(pruned),
                    ui::dim(&r.command)
                );
                if let Some(n) = r.data["longest_path"].as_u64() {
                    if n >= 260 {
                        println!(
                            "    paths up to {n} characters exceed Windows' 260-character limit; \
                             only `termaxa rollback` can read this backup"
                        );
                    }
                }
            }
            project_copy::show(&p.state_dir);
            Ok(0)
        }
        Cmd::Report {
            session,
            all,
            days,
            md,
        } => {
            let p = paths::resolve_record()?;
            report::run(&p, report::Scope { session, all, days }, md)
        }
        Cmd::Paths => {
            let p = paths::resolve_record()?;
            if p.watched {
                println!(
                    "policy : none (watched by the plugin's hook; `termaxa init` writes {})",
                    p.policy_file().display()
                );
            } else {
                println!("policy : {}", p.policy_file().display());
            }
            println!("state  : {}", p.state_dir.display());
            println!(
                "logs   : {}",
                p.state_dir.join("logs").join("audit.jsonl").display()
            );
            println!("backups: {}", p.state_dir.join("backups").display());
            Ok(0)
        }
        Cmd::ProjectCopy { beside } => {
            let p = paths::resolve()?;
            let policy = Policy::load_accepted(&p.policy_file(), &p.state_dir)?;
            project_copy::now(&p, policy.retention, beside)
        }
        Cmd::Rollback { id, paths } if project_copy::is_id(&id) => {
            project_copy::rollback(&id, &paths)
        }
        Cmd::Rollback { id, paths } => {
            if !paths.is_empty() {
                bail!("a backup of files is put back whole; only a copy of the project (`p-…`) can be put back in part");
            }
            let p = paths::resolve_record()?;
            let records = backup::list(&p.state_dir)?;
            let Some(rec) = records.iter().find(|r| r.id == id) else {
                bail!("no backup with id `{}` — see `termaxa backups`", id);
            };
            println!("restore  : {} [{}]", rec.id, rec.kind);
            println!("saved    : {}", rec.note);
            println!("insured  : {}", rec.command);
            print!("Restoring writes data. Proceed? [y/N] ");
            use std::io::Write as _;
            std::io::stdout().flush()?;
            let mut line = String::new();
            std::io::stdin().read_line(&mut line)?;
            if !matches!(line.trim().to_lowercase().as_str(), "y" | "yes") {
                eprintln!("termaxa: rollback declined.");
                return Ok(1);
            }
            let msg = backup::restore(&p.state_dir, &id)?;
            println!("{} {}", ui::green("✓"), msg);
            Ok(0)
        }
    }
}
