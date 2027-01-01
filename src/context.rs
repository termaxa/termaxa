use crate::policy::{Action, Decision, DecisionSource};
use std::process::Command;

/// How the signal for a force or recursive flag begins (`gather_with`), and
/// how `apply` knows it from the others.
const DESTRUCTIVE_FLAG: &str = "destructive flag detected";

/// A signal the context engine noticed about the environment or the command.
#[derive(Debug, Clone)]
pub struct Signal {
    pub label: String,
    pub escalate: bool,
}

impl Signal {
    /// A flag that forces, or an option that makes a reading command write:
    /// what one command of the line does here, where a production marker or
    /// a substitution nobody read says something of what it does elsewhere.
    /// Where the project is copied first, each such command is asked about
    /// on its own (`Policy::judge`), and the line is not asked again.
    fn is_of_one_command(&self) -> bool {
        undone_by_a_copy(&self.label)
    }
}

/// Whether a label of `flags` or `option_effects` is about a loss a copy of
/// the project brings back. What skips the project's own checks loses
/// nothing, and is asked about for another reason.
fn undone_by_a_copy(label: &str) -> bool {
    !label.contains("--no-verify")
        && !label.contains("skips its hooks")
        && (label.starts_with(DESTRUCTIVE_FLAG) || OPTIONS.iter().any(|o| label.starts_with(o)))
}

/// How the labels of `option_effects` begin.
const OPTIONS: [&str; 4] = ["sed ", "node ", "find ", "git "];

/// The flags and options of one command that make an allowed one an ask.
/// Where the project is copied first, the copy may answer for them.
pub fn raised_by(command: &str) -> Vec<String> {
    flags(command)
        .into_iter()
        .chain(option_effects(command))
        .collect()
}

/// Leave out of a line's signals what its commands were each asked about.
pub fn asked_one_by_one(signals: &mut [Signal]) {
    for s in signals {
        s.escalate &= !s.is_of_one_command();
    }
}

/// Gather cheap, local context signals. Never fails; absence of signal is fine.
///
/// The signals are read off the command the policy judged - unnamed
/// wrappers and harness scaffolding left out - not off the raw line. Claude
/// Code's preamble says `unset -f` on every Bash tool call; read raw, that
/// was a destructive flag escalating every allowed command to an ask
/// (Sep 10, 2026, under `wrap`). A flag on the agent's own command is still
/// found: it is inside the part that is kept.
/// `gather_with` reading nothing: every substitution is a signal. The
/// production paths pass the policy's `allows_explicitly`; the tests here
/// use this form where readability is not what they test.
#[cfg_attr(not(test), allow(dead_code))]
pub fn gather(command: &str) -> Vec<Signal> {
    gather_with(command, &|_| false)
}

/// `gather`, with the caller saying which substitutions it can read.
/// A `$(…)` whose inner command the policy would explicitly allow (`git
/// branch --show-current`, `cat <<'EOF' … EOF`) is not "contents not
/// analyzable": the gate just analyzed it. The signal stays for any
/// substitution that is not readable, and for an unbalanced one.
pub fn gather_with(command: &str, readable: &dyn Fn(&str) -> bool) -> Vec<Signal> {
    let mut signals = Vec::new();
    let line = command;
    let command = crate::shell::context_text(command);
    let command = command.as_str();
    let cmd_lc = command.to_lowercase();

    // Git branch awareness: pushing/committing while on a protected branch.
    if cmd_lc.starts_with("git push") || cmd_lc.starts_with("git commit") {
        if let Some(branch) = current_git_branch() {
            let protected = matches!(
                branch.as_str(),
                "main" | "master" | "production" | "release"
            );
            signals.push(Signal {
                label: format!("current branch: {}", branch),
                escalate: protected && cmd_lc.starts_with("git push"),
            });
        }
    }

    // Force / destructive flags. `-f` as written: to the commands the
    // starter allows, `-F` is a file, fixed strings or a feature list
    // (`git commit -F msg.txt`, `grep -F`, `tail -F`, `cargo build -F`),
    // and read case-blind it made every commit whose message came from a
    // file or a heredoc an ask (Nov 29, 2026, a Claude Code session in WSL).
    signals.extend(flags(command).into_iter().map(|label| Signal {
        label,
        escalate: true,
    }));

    // Production markers in the command itself (connection strings, env names).
    for marker in ["prod", "production"] {
        if cmd_lc.contains(marker) && !cmd_lc.starts_with("git") {
            signals.push(Signal {
                label: format!("possible production target: contains `{}`", marker),
                escalate: true,
            });
            break;
        }
    }

    // SQL red flags.
    for stmt in ["drop table", "drop database", "truncate ", "delete from"] {
        if cmd_lc.contains(stmt) {
            signals.push(Signal {
                label: format!("destructive SQL: `{}`", stmt.trim()),
                escalate: true,
            });
        }
    }

    // Options that turn a reading command into a writing or running one.
    // The starter allows `sed -n *`, `find *`, `git diff*`, `git log*`,
    // `git show*` and `git branch*` for the reading forms; the option beside
    // them writes a file, overwrites a branch or runs a command (reported by
    // Tim Schipper, Sep 27, 2026, and extended the same day). Read off each
    // segment's own words, through wrappers, `-c` strings and git's global
    // options, so the allow the rule gives the reading form is not the
    // allow the writing form gets.
    for label in option_effects(command) {
        signals.push(Signal {
            label,
            escalate: true,
        });
    }

    // Command substitution: contents the gate cannot read are a reason to
    // put a human in the loop. Contents it can read and would allow are
    // not; a quoted heredoc is data and needs no reading at all.
    let mut asked = false;
    if crate::shell::has_substitution(command) {
        let unreadable = crate::shell::substitutions(command)
            .into_iter()
            .any(|inner| !(crate::shell::is_literal_heredoc(&inner) || readable(&inner)));
        if unreadable {
            asked = true;
            signals.push(Signal {
                label: "command substitution ($(...) or ``) — contents not analyzable".into(),
                escalate: true,
            });
        }
    }

    // The same rule for every command the shell runs out of another's
    // words, as the reading found them (`shell::commands_inside`): a
    // process substitution, which the scan above does not look for, and a
    // substitution in the words of a wrapper whose string was read, which
    // the text above leaves out with the wrapper. `cat <(git push origin
    // main)` was allowed by `cat *` under a policy that asks about a push,
    // and `sh -c "ls" $(npm publish)` by `ls` (measured Nov 13, 2026).
    let opens = ["$(", "`", "<(", ">("].iter().any(|o| line.contains(o));
    if !asked && opens {
        if let Some(inner) = crate::shell::commands_inside(line)
            .into_iter()
            .find(|inner| !readable(inner))
        {
            let shown: String = inner.chars().take(60).collect();
            let more = if inner.chars().count() > 60 {
                "…"
            } else {
                ""
            };
            signals.push(Signal {
                label: format!("runs inside a substitution and no rule allows it: `{shown}{more}`"),
                escalate: true,
            });
        }
    }

    signals
}

/// The labels of the flags in a command that force, or skip a check.
fn flags(command: &str) -> Vec<String> {
    let lowered = command.to_lowercase();
    ["--force", "-f ", "--hard", "--no-verify", "-rf"]
        .into_iter()
        .filter(|flag| match *flag {
            "-f " => says_force_f(command),
            flag => lowered.contains(flag),
        })
        .map(|flag| format!("{DESTRUCTIVE_FLAG}: {}", flag.trim()))
        .collect()
}

/// What a command does through its options besides reading: the labels of
/// every write or run found, one per kind, in a stable order.
/// Whether a segment gives `-f` to a command for which it can mean force.
/// To the commands the starter allows for reading, `-f` follows a file
/// (`tail -f`), tests that a path is a regular file (`test -f`, `[ -f … ]`),
/// selects fields (`cut -f`), reads patterns from a file (`grep -f`), lists
/// in directory order (`ls -f`) or prints the full format (`ps -f`). Read
/// across the whole line as text, it made `tail -f` and `test -f Cargo.lock
/// && echo locked` asks (the friction corpus, Dec 6, 2026). Read per
/// segment, the `-f` given to `rm`, `cp`, `git push` or `docker rm` is found
/// as before, behind a wrapper too, and a quoted `-f` is a word, not a flag.
/// The list is hand-walked (decision #56).
fn says_force_f(command: &str) -> bool {
    const NOT_FORCE: [&str; 8] = ["tail", "test", "[", "[[", "cut", "grep", "ls", "ps"];
    crate::shell::split_segments_deep(command)
        .into_iter()
        .filter(|s| !s.body_line && !s.elsewhere)
        .any(|seg| {
            let raw = crate::pg::shell_tokens(seg.command());
            let toks = crate::delete::without_any_wrappers(&raw).unwrap_or(raw);
            let Some(first) = toks.first() else {
                return false;
            };
            !NOT_FORCE.contains(&crate::delete::command_head(first).as_str())
                && toks[1..].iter().any(|t| t == "-f")
                // `readlink -f`, `sort -f`: it forces nothing where nothing
                // is changed.
                && !crate::harmless::changes_nothing(&seg)
        })
}

pub fn option_effects(command: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for seg in crate::shell::split_segments_deep(command)
        .into_iter()
        .filter(|s| !s.body_line && !s.elsewhere)
    {
        let raw = crate::pg::shell_tokens(seg.command());
        let toks = crate::delete::without_any_wrappers(&raw).unwrap_or(raw);
        let Some(first) = toks.first() else {
            continue;
        };
        match crate::delete::command_head(first).as_str() {
            "sed" | "gsed" => {
                let inv = crate::sed::parse_args(&toks[1..]);
                if inv.in_place {
                    out.push("sed edits its input files in place: -i".into());
                }
                // `--sandbox` makes sed itself refuse `w`, `e` and `r`.
                if !inv.sandbox {
                    if inv.script_file {
                        out.push("sed runs a script file the gate does not read: -f".into());
                    }
                    for script in &inv.scripts {
                        let fx = crate::sed::effects(script);
                        for w in &fx.writes {
                            out.push(format!("sed writes a file: {w}"));
                        }
                        if fx.executes {
                            out.push("sed runs a shell command: e".into());
                        }
                        if fx.not_understood {
                            out.push("sed script not understood".into());
                        }
                    }
                }
            }
            // Inline code is typed on the command line and read by no one:
            // the dev loop's `node *` allows a file the project runs, not a
            // program the agent writes into `-e`.
            "node" | "nodejs" => {
                let inline = toks[1..].iter().any(|t| {
                    matches!(t.as_str(), "-e" | "-p" | "--eval" | "--print")
                        || t.starts_with("--eval=")
                        || t.starts_with("--print=")
                        || (t.len() > 2
                            && t.starts_with('-')
                            && !t.starts_with("--")
                            && t[1..].chars().all(|c| c == 'e' || c == 'p'))
                });
                if inline {
                    out.push("node runs inline code the gate does not read: -e/-p".into());
                }
            }
            "find" | "gfind" => {
                for t in &toks[1..] {
                    if matches!(t.as_str(), "-fprint" | "-fprint0" | "-fprintf" | "-fls") {
                        out.push(format!("find writes a file: {t}"));
                    }
                }
            }
            "git" => {
                let g = crate::delete::git_without_global_options(&toks)
                    .unwrap_or_else(|| toks.clone());
                let sub = g.get(1).map(String::as_str).unwrap_or("");
                let args = if g.len() > 2 { &g[2..] } else { &[][..] };
                let long_output = args.iter().any(|a| {
                    a == "--output"
                        || a.starts_with("--output=")
                        || a == "--output-directory"
                        || a.starts_with("--output-directory=")
                });
                let short_output = matches!(sub, "format-patch" | "archive")
                    && args
                        .iter()
                        .any(|a| a.starts_with("-o") && !a.starts_with("--"));
                if long_output || short_output {
                    out.push(format!("git {sub} writes a file: --output"));
                }
                // The short of `--no-verify`, which is a flag signal: the
                // commit runs without the project's own checks. Only for
                // `commit` and `am`: `git push -n` is a dry run and `git
                // cherry-pick -n` leaves the commit out (0.30.2).
                if matches!(sub, "commit" | "am") && skips_its_hooks(args) {
                    out.push(format!("git {sub} skips its hooks: -n"));
                }
                // `-M`/`-C` rename or copy over an existing branch; `-f`
                // resets one. The long `--force` is already a flag signal.
                if sub == "branch"
                    && args.iter().any(|a| {
                        a.starts_with('-')
                            && !a.starts_with("--")
                            && a[1..].chars().any(|c| matches!(c, 'M' | 'C' | 'f'))
                    })
                {
                    out.push("git branch overwrites an existing branch: -M/-C/-f".into());
                }
            }
            _ => {}
        }
    }
    out.sort();
    out.dedup();
    out
}

/// `-n` among the short options of `git commit` or `git am`, alone or with
/// others (`-an`, `-nm fix`), and `--no-verify` as far as git needs it. A
/// letter that takes a value ends its word (`-mnew`), and the value it takes
/// may be the next one (`-m -n`).
fn skips_its_hooks(args: &[String]) -> bool {
    const VALUED: [char; 5] = ['m', 'F', 'C', 'c', 't'];
    let mut args = args.iter();
    while let Some(a) = args.next() {
        if a == "--" {
            return false;
        }
        if a.starts_with("--no-veri") {
            return true;
        }
        if matches!(
            a.as_str(),
            "--message" | "--file" | "--reuse-message" | "--reedit-message" | "--template"
        ) {
            args.next();
            continue;
        }
        let Some(letters) = a.strip_prefix('-').filter(|l| !l.starts_with('-')) else {
            continue;
        };
        for (i, c) in letters.char_indices() {
            match c {
                'n' => return true,
                // `-S<key>` and `-u<mode>` take theirs in the same word.
                'S' | 'u' => break,
                c if VALUED.contains(&c) => {
                    if i + c.len_utf8() == letters.len() {
                        args.next();
                    }
                    break;
                }
                _ => {}
            }
        }
    }
    false
}

/// Escalation ladder: allow -> ask. `ask` and `deny` are never escalated further
/// (a human is already in the loop, or it's already blocked), and context never
/// downgrades a decision.
/// Uninsurability AMPLIFIES an existing concern; it never creates one.
///
/// Roadmap 2.5. The preview has known since v0.13 whether a command destroys
/// something the backup engine cannot copy aside first, and nothing could act
/// on it - the strongest unused signal in the product.
///
/// The rule is `uninsurable + Ask -> Deny`, NOT `uninsurable -> Deny`, and the
/// difference is the whole design. Measured on a realistic tree before writing
/// this: `rm -rf node_modules` (9,330 files) exceeds the 5,000-file copy
/// budget and reads as uninsurable. It is also the most routine destructive
/// command in JavaScript work, and it destroys nothing that `npm install`
/// cannot rebuild. A gate that denies it out of the box gets uninstalled, and
/// the user who uninstalls it loses protection against the commands that
/// actually matter (#48).
///
/// So uninsurability is a risk AMPLIFIER, not a risk signal. Something else -
/// a policy rule, a context signal, the default - has to have already said
/// "this is worth stopping for". Then uninsurability decides whether asking is
/// safe, because an ask a human approves on a command with no net is a
/// decision made without the fact that matters most.
///
/// This also means no regenerable-directory heuristic is needed. The existing
/// signals establish concern; `rm -rf ~/Documents` is already Ask because it
/// resolves to a user profile, and becomes Deny here. `rm -rf node_modules`
/// has no other concern and keeps whatever verdict it had.
///
/// `observing` is observe mode, a watched project's among them, which asks
/// nobody. There an ask nobody chose is no safer than any other: it is not
/// put to a person, it runs. So the default's ask is held there too, which is
/// what `docs/observe-mode.md` has said of a delete past the copy budget
/// since v0.20.0; `rm -r mirror` over it, and `rsync -a --delete x/ /`, ran
/// (found Dec 22, 2026).
pub fn apply_insurance(decision: Decision, uninsurable: bool, observing: bool) -> (Decision, bool) {
    // The amplifier may STRENGTHEN an existing safety concern; it does not
    // create one from an otherwise-unmatched command.
    //
    // `DecisionSource::Default` is the absence of an opinion, not a weak
    // opinion, and the two are semantically different rather than different
    // strengths of the same thing. Without this clause, a `default: ask`
    // policy - which the starter policy is - turned every unmatched
    // uninsurable command into a deny, including `rm -r node_modules`. That
    // is `uninsurable -> deny` under another name, and it is the posture this
    // design exists to avoid (#48).
    let concerned = observing || decision.source != DecisionSource::Default;
    if uninsurable && concerned && decision.action == Action::Ask {
        return (
            Decision {
                action: Action::Deny,
                source: decision.source,
                matched_rule: decision.matched_rule,
                reason: format!(
                    "{} — and nothing can be recovered afterwards, so this is \
                     refused rather than asked",
                    decision.reason
                ),
            },
            true,
        );
    }
    (decision, false)
}

/// What a copy that was not made does to the verdict (0.30.1): the decision,
/// and whether the command is held whatever the mode.
///
/// A command is let run, or asked about, on the understanding that what it
/// loses is copied first. When it is not, the person decides knowing it
/// (`backup_failure`), and observe mode, which has nobody to ask, holds what
/// enforcement would have stopped to ask about. A target past the copy
/// budget is no failure: the preview said so before, and a rule that allows
/// such a delete was written for it.
///
/// `shown` is what the preview has said already, so that one target is not
/// called unrecoverable twice in one prompt.
pub fn without_a_copy(
    decision: Decision,
    taken: &crate::backup::Taken,
    observing: bool,
    on_failure: crate::policy::BackupFailure,
    shown: Option<&str>,
) -> (Decision, bool) {
    use crate::policy::BackupFailure;
    let Some(missing) = taken.missing() else {
        return (decision, false);
    };
    let failed = !taken.failed.is_empty();
    let verdict = |action: Action, reason: String, d: Decision| Decision {
        action,
        reason,
        ..d
    };
    if on_failure == BackupFailure::Deny {
        let reason = format!(
            "{missing}, and the policy sets `backup_failure: deny` — an uninsured command does \
             not run"
        );
        return (verdict(Action::Deny, reason, decision), true);
    }
    let stopped = decision.action != Action::Allow;
    if observing && (stopped || failed) && !(failed && on_failure == BackupFailure::Proceed) {
        let reason = format!(
            "{missing}, and nothing else could bring it back — held, because observe mode asks \
             nobody"
        );
        return (verdict(Action::Deny, reason, decision), true);
    }
    if decision.action == Action::Allow && failed && on_failure == BackupFailure::Ask {
        let reason = format!("{} — but {missing}, so it is asked", decision.reason);
        let asked = Decision {
            source: DecisionSource::Context,
            ..verdict(Action::Ask, reason, decision)
        };
        return (asked, false);
    }
    let said = !failed
        && taken.too_large.iter().all(|m| {
            let name = std::path::Path::new(&m.what).file_name();
            shown.is_some_and(|s| name.is_some_and(|n| s.contains(&*n.to_string_lossy())))
        });
    if said {
        return (decision, false);
    }
    let reason = format!("{} — {missing}", decision.reason);
    (verdict(decision.action, reason, decision), false)
}

pub fn apply(decision: Decision, signals: &[Signal]) -> (Decision, bool) {
    // A delete the policy read and found no loss in (`rm -rf node_modules`
    // under a rule that says `except_rebuilt`) is not asked about for the
    // `-rf` it is spelled with: that flag is what was just judged. Every
    // other signal still counts, a production marker or a substitution the
    // gate cannot read among them.
    let judged = decision.source == DecisionSource::Rebuilt;
    let counts = |s: &&Signal| s.escalate && !(judged && s.label.starts_with(DESTRUCTIVE_FLAG));
    let should_escalate = signals.iter().any(|s| counts(&s));
    if should_escalate && decision.action == Action::Allow {
        let labels: Vec<&str> = signals
            .iter()
            .filter(counts)
            .map(|s| s.label.as_str())
            .collect();
        // What the line's own words change nothing with, one inside them may.
        let base = match decision.source {
            DecisionSource::Harmless | DecisionSource::Runs | DecisionSource::Copied => {
                "no rule matched"
            }
            _ => decision.reason.as_str(),
        };
        return (
            Decision {
                action: Action::Ask,
                // A context signal CHOSE this ask; it is not the absence of
                // an opinion. That distinction is what lets the insurance
                // amplifier fire here but not on an unmatched command.
                source: DecisionSource::Context,
                matched_rule: decision.matched_rule,
                reason: format!(
                    "{base} — escalated to ask by context: {}",
                    labels.join("; ")
                ),
            },
            true,
        );
    }
    (decision, false)
}

fn current_git_branch() -> Option<String> {
    let out = Command::new("git")
        .args(["rev-parse", "--abbrev-ref", "HEAD"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let branch = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if branch.is_empty() {
        None
    } else {
        Some(branch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dec(action: Action, source: DecisionSource) -> Decision {
        Decision {
            action,
            source,
            matched_rule: None,
            reason: "because".into(),
        }
    }

    /// A file written through a literal heredoc is judged as the write, by
    /// its path, the way the Write tool is (decision of Oct 27, 2026). On
    /// the first SynCircles run (Oct 25, 2026) every line of every file an
    /// agent wrote this way was a command: a line of code matched no rule
    /// and asked, and a page naming `production` or holding a template
    /// literal escalated. What runs is still judged: a protected path, a
    /// command after the delimiter line, a body fed to a shell.
    #[test]
    fn a_file_written_through_a_literal_heredoc_is_judged_by_its_path() {
        let policy = crate::policy::Policy::builtin().expect("the starter parses");
        let ctx = crate::resolve::EvalContext::at(std::path::Path::new("."));
        let verdict = |c: &str| {
            let d = policy.evaluate_command(c, &ctx);
            let signals = gather_with(c, &|inner| policy.allows_explicitly(inner, &ctx));
            apply(d, &signals).0.action
        };
        let page = concat!(
            "cat > src/app/page.tsx <<'EOF'\n",
            "import Link from \"next/link\";\n",
            "export const live = process.env.NODE_ENV === 'production';\n",
            "const s = `hi ${name}`;\n",
            "// to clean: rm -rf .next && git push --force\n",
            "EOF",
        );
        assert_eq!(verdict(page), Action::Allow);
        assert_eq!(
            verdict("cat > supabase/migrations/1_x.sql <<'EOF'\ndrop table if exists stray;\nEOF"),
            Action::Allow
        );
        for cmd in [
            "cat > .env <<'EOF'\nKEY=1\nEOF",
            "cat > .claude/settings.json <<'EOF'\n{}\nEOF",
            "cat > f.sh <<'EOF'\necho hi\nEOF\nrm -rf ~",
            "bash <<'EOF'\nrm -rf ~\nEOF",
            "cat <<'EOF' | sh\nrm -rf ~\nEOF",
            // the file runs on its own, and the starter has no path rule for
            // it: the body is read, and decides, as it did before
            "cat >> ~/.bashrc <<'EOF'\nalias ls='rm -rf ~'\nEOF",
            "cat > .git/hooks/pre-commit <<'EOF'\nrm -rf ~\nEOF",
            "{\ncat <<'EOF'\nrm -rf ~\nEOF\n} | sh",
        ] {
            assert_eq!(verdict(cmd), Action::Deny, "{cmd}");
        }
    }

    /// `-n` is `--no-verify` to `git commit` and `git am`, in a cluster too,
    /// and something else to every other command (0.30.2).
    #[test]
    fn a_commit_that_skips_its_hooks_is_asked_about_in_either_spelling() {
        for line in [
            "git commit -n",
            "git commit -nm fix",
            "git commit -anm 'fix it'",
            "git commit -m fix -n",
            "git -C app commit -qn -F msg.txt",
            "git commit --no-verif -m fix",
            "git am -n fix.patch",
            "ls && git commit -n",
        ] {
            assert!(
                option_effects(line)
                    .iter()
                    .any(|e| e.contains("skips its hooks")),
                "{line}: {:?}",
                option_effects(line)
            );
        }
        for line in [
            "git commit -m fix",
            "git commit -mnew",
            "git commit -am 'no -n here'",
            "git commit -m -n",
            "git commit --message -n",
            "git commit -Sname -m x",
            "git commit -uno -m x",
            "git commit -m x -- -n",
            "git push -n",
            "git cherry-pick -n abc",
            "git merge -n main",
            "echo -n x",
        ] {
            assert!(
                option_effects(line).is_empty(),
                "{line}: {:?}",
                option_effects(line)
            );
        }
    }

    /// Claude Code's preamble carries `unset -f`; read raw it was a
    /// destructive flag on every command the agent ran, and every allow
    /// became an ask (Sep 10, 2026). The signals come off the command the
    /// policy judged: no flag for `ls`, and the agent's own `-rf` is still
    /// found inside the eval.
    /// Tim Schipper's report (Sep 27, 2026), reproduced on 0.19.5 and
    /// extended the same day: each of these was allowed by a starter rule
    /// written for the reading form of the command. Now the option that
    /// writes or runs is a signal, the allow becomes an ask, and the reason
    /// names the option. The reading forms beside them still pass.
    #[test]
    fn an_option_that_writes_or_runs_turns_a_reading_allow_into_an_ask() {
        let policy = crate::policy::Policy::builtin().expect("the starter parses");
        let ctx = crate::resolve::EvalContext::at(std::path::Path::new("."));
        let verdict = |c: &str| {
            let d = policy.evaluate_command(c, &ctx);
            let signals = gather_with(c, &|_| false);
            apply(d, &signals).0.action
        };
        for (c, label) in [
            ("git branch -M old existing", "git branch overwrites"),
            ("git branch -C old existing", "git branch overwrites"),
            (
                "find . -type f -fprint /tmp/important.txt",
                "find writes a file: -fprint",
            ),
            (
                "find . -type f -fprintf /tmp/important.txt \"%p\\n\"",
                "find writes a file: -fprintf",
            ),
            ("find . -fls /tmp/important.txt", "find writes a file: -fls"),
            (
                "git diff --output=/tmp/important.txt",
                "git diff writes a file",
            ),
            (
                "git log --output=/tmp/important.txt",
                "git log writes a file",
            ),
            (
                "git show --output=/tmp/important.txt HEAD",
                "git show writes a file",
            ),
            (
                "git -C . diff --output=/tmp/important.txt",
                "git diff writes a file",
            ),
            (
                "sed -n -i 's/foo/bar/' /tmp/important.txt",
                "sed edits its input files in place",
            ),
            (
                "sed -n 'w /tmp/important.txt' README.md",
                "sed writes a file: /tmp/important.txt",
            ),
            (
                "sed -n 's/x/y/w /tmp/important.txt' README.md",
                "sed writes a file: /tmp/important.txt",
            ),
            (
                "sed -n '1e touch /tmp/pwned' README.md",
                "sed runs a shell command",
            ),
            (
                "sh -c \"sed -n '1e touch /tmp/pwned' README.md\"",
                "sed runs a shell command",
            ),
            (
                "env LC_ALL=C sed -n '1e touch /tmp/pwned' README.md",
                "sed runs a shell command",
            ),
        ] {
            assert_eq!(verdict(c), Action::Ask, "{c}");
            let effects = option_effects(c);
            assert!(
                effects.iter().any(|e| e.starts_with(label)),
                "{c}: {effects:?}"
            );
        }
        for c in [
            "sed -n '1,5p' README.md",
            "sed -n '/error/p' app.log",
            "sed -n 's/foo/bar/gp' README.md",
            "find . -name '*.rs' -print",
            "git diff --stat",
            "git log --oneline -5",
            "git branch -a",
            "git branch --show-current",
        ] {
            assert!(option_effects(c).is_empty(), "{c}: {:?}", option_effects(c));
            assert_eq!(verdict(c), Action::Allow, "{c}");
        }
        // Inline node code asks: it is typed on the command line and read by
        // no one. A file the project runs stays in the dev loop, as the
        // starter's dev-loop test holds.
        for c in [
            "node -e 'require(\"fs\").writeFileSync(\"/tmp/important.txt\", \"x\")'",
            "node -e \"require('fs').rmSync('/tmp/important.txt')\"",
            "node -p 'process.exit()'",
            "node --input-type=module -e 'x'",
            "node --eval 'x'",
        ] {
            assert_eq!(verdict(c), Action::Ask, "{c}");
        }
        for c in ["node scripts/check.js", "node --version", "node --test"] {
            assert_eq!(verdict(c), Action::Allow, "{c}");
        }
    }

    #[test]
    fn a_harness_preamble_is_not_a_destructive_flag_on_the_agents_command() {
        let form = |cmd: &str| {
            format!(
                r#"bash -c -l "shopt -u extglob 2>/dev/null || true && {{ \\builtin unalias -- 'unsetenv'; \\builtin unset -f -- 'unsetenv'; }} >/dev/null 2>&1 || true && eval '{cmd}' < /dev/null && pwd -P >| /tmp/claude-c32c-cwd""#
            )
        };
        let quiet = gather(&form("ls -la /home/dev/proj/"));
        assert!(
            quiet
                .iter()
                .all(|s| !s.label.starts_with("destructive flag")),
            "{quiet:?}"
        );
        let loud = gather(&form("rm -rf ./scratch"));
        assert!(
            loud.iter()
                .any(|s| s.label == "destructive flag detected: -rf" && s.escalate),
            "{loud:?}"
        );
        // A plain command reads as it always did.
        let plain = gather("git push --force origin main");
        assert!(
            plain.iter().any(|s| s.label.contains("--force")),
            "{plain:?}"
        );
    }

    /// `-f` is read as written: to the commands an allow covers, `-F` names
    /// a file, fixed strings or a feature list, and read case-blind it made
    /// every `git commit -F` an ask. A lowercase `-f`, and the other flags
    /// in any case, are read as before.
    #[test]
    fn a_capital_f_is_not_a_force() {
        let flagged = |cmd: &str| {
            gather(cmd)
                .iter()
                .any(|s| s.label.starts_with(DESTRUCTIVE_FLAG) && s.escalate)
        };
        for c in [
            "git commit -F msg.txt",
            "git commit -F - <<'EOF'\nA subject\nEOF",
            "grep -F 'a.b' notes.md",
            "tail -F app.log",
        ] {
            assert!(!flagged(c), "{c}");
        }
        for c in [
            "git checkout -f main",
            "docker rm -f web",
            "rm -Rf scratch",
            "git push --FORCE origin main",
            "git reset --HARD",
        ] {
            assert!(flagged(c), "{c}");
        }
    }

    /// A lowercase `-f` is read by the command it is given to: following a
    /// file, testing one, selecting fields, reading patterns or listing is
    /// not a force, and asked on ordinary work in the friction corpus (Dec
    /// 6, 2026). Given to `rm`, `cp`, `git push` or `docker rm`, behind a
    /// wrapper or after a test on the same line, it is found as before.
    #[test]
    fn a_lowercase_f_that_follows_tests_or_selects_is_not_a_force() {
        let flagged = |cmd: &str| {
            gather(cmd)
                .iter()
                .any(|s| s.label.starts_with(DESTRUCTIVE_FLAG) && s.escalate)
        };
        for c in [
            "tail -f tmp/old.log",
            "timeout 5 tail -f app.log",
            "test -f Cargo.lock && echo locked",
            "[ -f Cargo.lock ] && echo locked",
            "[[ -f Cargo.lock ]] && cargo build",
            "cut -f 1 notes.txt",
            "grep -f patterns.txt src/main.rs",
            "ls -f docs",
            "ps -f -p 1",
            "echo 'never pass -f here'",
        ] {
            assert!(!flagged(c), "{c}");
        }
        for c in [
            "rm -f tmp/old.log",
            "cp -f a.txt b.txt",
            "git push -f origin main",
            "docker rm -f web",
            "sudo rm -f /tmp/x",
            "test -f x && rm -f x",
            "tail -n 5 log; git checkout -f main",
        ] {
            assert!(flagged(c), "{c}");
        }
    }

    /// THE PRECEDENCE, pinned in every direction so it cannot be misread.
    ///
    /// The amplifier may STRENGTHEN an existing safety concern; it does not
    /// create one from an otherwise-unmatched command.
    ///
    /// Measured before this was written: `rm -rf node_modules` (9,330 files)
    /// exceeds the 5,000-file copy budget and reads as uninsurable. It is
    /// also routine, and destroys nothing `npm install` cannot rebuild. The
    /// first draft fired on any Ask, which under a `default: ask` policy
    /// denied it - `uninsurable -> deny` under another name (#48).
    #[test]
    fn uninsurability_strengthens_a_concern_and_never_invents_one() {
        // 1. Unmatched + default Ask + uninsurable -> Ask.
        //    `rm -r node_modules`. The default is the ABSENCE of an opinion,
        //    not a weak one, and nothing has said this is worth stopping for.
        let (d, esc) = apply_insurance(dec(Action::Ask, DecisionSource::Default), true, false);
        assert_eq!(
            d.action,
            Action::Ask,
            "an unmatched command is not a concern"
        );
        assert!(!esc);

        // 2. Explicit Ask + uninsurable -> Deny. A rule chose to stop here;
        //    uninsurability says asking is not safe, because a human
        //    approving a command with no net decides without the fact that
        //    matters most.
        let (d, esc) = apply_insurance(dec(Action::Ask, DecisionSource::ExplicitRule), true, false);
        assert_eq!(d.action, Action::Deny);
        assert!(esc, "the escalation must be reported, not silent");
        assert!(
            d.reason.contains("nothing can be recovered"),
            "{}",
            d.reason
        );

        // 3. Context-escalated Ask + uninsurable -> Deny. `rm -rf ~/Documents`
        //    is Ask because it resolves to a user profile - a signal, not a
        //    shrug.
        let (d, esc) = apply_insurance(dec(Action::Ask, DecisionSource::Context), true, false);
        assert_eq!(d.action, Action::Deny);
        assert!(esc);

        // 4. Explicit Allow + uninsurable -> Allow. The escape hatch holds:
        //    an operator who wrote the rule outranks the amplifier.
        for src in [DecisionSource::ExplicitRule, DecisionSource::Context] {
            let (d, esc) = apply_insurance(dec(Action::Allow, src), true, false);
            assert_eq!(d.action, Action::Allow, "an explicit allow is unchanged");
            assert!(!esc);
        }

        // 5. Existing Deny + uninsurable -> Deny, and NOT re-escalated: a
        //    second amplification would double the reason and claim a change
        //    that did not happen.
        let base = dec(Action::Deny, DecisionSource::ExplicitRule);
        let (d, esc) = apply_insurance(base.clone(), true, false);
        assert_eq!(d.action, Action::Deny);
        assert!(!esc);
        assert_eq!(d.reason, base.reason, "an existing deny is left alone");

        // CONTROL LEG: with insurance available, nothing moves at all - so a
        // failure above is about the amplifier, not about the plumbing.
        for src in [
            DecisionSource::Default,
            DecisionSource::ExplicitRule,
            DecisionSource::Context,
        ] {
            for act in [Action::Allow, Action::Ask, Action::Deny] {
                let (d, esc) = apply_insurance(dec(act, src), false, false);
                assert_eq!(d.action, act, "insured commands are untouched");
                assert!(!esc);
            }
        }
    }

    use crate::testutil::TestEnv;
    use std::path::{Path, PathBuf};

    fn git(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .expect("git must be available: branch awareness is what is under test");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// A repo with one commit, sitting on `branch`, with the process moved
    /// into it — `current_git_branch` reads the cwd, so the branch has to be
    /// real rather than mocked.
    fn repo_on_branch(env: &mut TestEnv, branch: &str) -> PathBuf {
        let dir = env.root().join("repo");
        std::fs::create_dir_all(&dir).expect("repo dir must be creatable");
        git(&dir, &["init", "-q"]);
        git(
            &dir,
            &[
                "-c",
                "user.email=tests@termaxa.invalid",
                "-c",
                "user.name=termaxa tests",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "--allow-empty",
                "-q",
                "-m",
                "root",
            ],
        );
        git(&dir, &["checkout", "-q", "-B", branch]);
        env.chdir(&dir);
        dir
    }

    fn branch_signal(signals: &[Signal]) -> Signal {
        signals
            .iter()
            .find(|s| s.label.starts_with("current branch:"))
            .cloned()
            .expect("a git command in a repo should report the branch it is on")
    }

    #[test]
    fn committing_reports_the_branch_without_escalating() {
        let mut env = TestEnv::new("ctx-commit");
        repo_on_branch(&mut env, "main");

        let signal = branch_signal(&gather("git commit -m wip"));
        assert_eq!(signal.label, "current branch: main");
        // Being on main is worth showing; a commit is local and reversible,
        // so it is not worth stopping for.
        assert!(!signal.escalate, "a commit on main must not escalate");
    }

    #[test]
    fn pushing_to_a_protected_branch_escalates() {
        let mut env = TestEnv::new("ctx-push-main");
        repo_on_branch(&mut env, "main");

        let signal = branch_signal(&gather("git push origin main"));
        assert_eq!(signal.label, "current branch: main");
        assert!(
            signal.escalate,
            "a push to main is the case this exists for"
        );
    }

    #[test]
    fn pushing_from_a_feature_branch_does_not_escalate() {
        let mut env = TestEnv::new("ctx-push-feature");
        repo_on_branch(&mut env, "feature/widgets");

        let signal = branch_signal(&gather("git push origin feature/widgets"));
        assert_eq!(signal.label, "current branch: feature/widgets");
        assert!(
            !signal.escalate,
            "only the protected branches make a push notable"
        );
    }

    #[test]
    fn a_production_marker_is_flagged_on_a_non_git_command() {
        let signals = gather("psql -h prod-db.internal -c 'select 1'");
        let prod = signals
            .iter()
            .find(|s| s.label.contains("possible production target"))
            .expect("`prod` in a connection string is the whole point of this check");
        assert!(prod.escalate);
    }

    #[test]
    fn git_commands_are_exempt_from_the_production_marker() {
        // Branch and remote names carry `production` constantly; flagging
        // every one of them would train the human to click through.
        let signals = gather("git push origin production");
        assert!(
            !signals
                .iter()
                .any(|s| s.label.contains("possible production target")),
            "a git ref named production is not a production target"
        );
    }

    #[test]
    fn an_ordinary_command_produces_no_signals_at_all() {
        assert!(
            gather("ls -la").is_empty(),
            "a listing is not worth a signal"
        );
    }

    #[test]
    fn destructive_sql_and_flags_are_flagged() {
        let signals = gather("psql -c \"TRUNCATE users\"");
        assert!(signals
            .iter()
            .any(|s| s.label.contains("destructive SQL") && s.escalate));

        let signals = gather("rm -rf build");
        assert!(signals
            .iter()
            .any(|s| s.label.contains("destructive flag") && s.escalate));
    }

    /// A migration's text written through a heredoc is data even when the
    /// line goes on to push it: `delete from` in the body escalated the
    /// write of `supabase/migrations/…_invites_connections.sql` to an ask
    /// on the SynCircles record (Oct 28, 2026). The same statement typed as
    /// a command is still a signal.
    #[test]
    fn a_heredoc_body_the_shell_never_runs_is_no_signal() {
        let signals = gather(
            "cat > supabase/migrations/x.sql <<'EOF'\ndelete from public.connections where a = b;\nEOF\nsupabase db push",
        );
        assert!(
            !signals.iter().any(|s| s.label.contains("destructive SQL")),
            "{signals:?}"
        );
        let signals = gather("psql -c \"delete from users\"");
        assert!(signals.iter().any(|s| s.label.contains("destructive SQL")));
    }

    #[test]
    fn command_substitution_is_flagged_because_it_cannot_be_read() {
        let signals = gather("echo $(cat /etc/passwd)");
        assert!(signals
            .iter()
            .any(|s| s.label.contains("command substitution") && s.escalate));
    }

    /// The rule a `$( … )` has had since v0.19.3, for every command the
    /// reading finds in another's words: one the caller cannot read is a
    /// reason to ask, a process substitution and a substitution beside a
    /// wrapper's string among them. One signal to a line.
    #[test]
    fn a_command_inside_any_substitution_is_a_signal_unless_it_is_readable() {
        let readable = |inner: &str| {
            ["git status", "ls", "cat ", "echo "]
                .iter()
                .any(|p| inner.starts_with(p))
        };
        let flagged = |cmd: &str| -> Vec<String> {
            gather_with(cmd, &readable)
                .into_iter()
                .filter(|s| s.escalate)
                .map(|s| s.label)
                .collect()
        };
        let inside = |what: &str| {
            vec![format!(
                "runs inside a substitution and no rule allows it: `{what}`"
            )]
        };
        assert_eq!(flagged("cat <(npm publish)"), inside("npm publish"));
        assert_eq!(
            flagged("tee >(npm publish) < notes.md"),
            inside("npm publish")
        );
        assert_eq!(flagged("cat <(cat <(npm publish))"), inside("npm publish"));
        assert_eq!(
            flagged("sh -c \"ls\" $(npm publish)"),
            inside("npm publish")
        );
        assert_eq!(
            flagged("diff <(git status) <(sort a.txt)"),
            inside("sort a.txt")
        );
        for cmd in [
            "diff <(git status) <(cat notes.md)",
            "sh -c \"ls\" $(git status)",
            "cat <(echo '<(npm publish)')",
            "echo \"<(npm publish)\"",
        ] {
            assert_eq!(flagged(cmd), Vec::<String>::new(), "{cmd}");
        }
        // A `$( … )` the scan of the text already asks about keeps its label
        // and gets no second one.
        assert_eq!(
            flagged("echo $(npm publish)"),
            ["command substitution ($(...) or ``) — contents not analyzable"]
        );
        // Shown short.
        let long = format!("cat <(npm publish {})", "x".repeat(80));
        let label = flagged(&long).remove(0);
        assert!(
            label.ends_with("…`") && label.chars().count() < 120,
            "{label}"
        );
    }

    fn decision(action: Action) -> Decision {
        Decision {
            action,
            source: DecisionSource::ExplicitRule,
            matched_rule: Some("rule".into()),
            reason: "base".into(),
        }
    }

    fn escalating() -> Vec<Signal> {
        vec![Signal {
            label: "destructive flag detected: --force".into(),
            escalate: true,
        }]
    }

    #[test]
    fn context_escalates_allow_to_ask_and_says_why() {
        let (out, escalated) = apply(decision(Action::Allow), &escalating());
        assert_eq!(out.action, Action::Ask);
        assert!(escalated);
        assert!(
            out.reason.contains("base") && out.reason.contains("--force"),
            "the reason must keep the rule's own words and add the signal: {}",
            out.reason
        );
        assert_eq!(
            out.matched_rule,
            Some("rule".into()),
            "escalation does not change which rule matched"
        );
    }

    #[test]
    fn context_never_downgrades_a_decision() {
        // A deny that a signal could soften would be a gate with a bypass.
        let (out, escalated) = apply(decision(Action::Deny), &escalating());
        assert_eq!(out.action, Action::Deny);
        assert!(!escalated);

        let (out, escalated) = apply(decision(Action::Ask), &escalating());
        assert_eq!(out.action, Action::Ask);
        assert!(!escalated);
    }

    #[test]
    fn a_non_escalating_signal_leaves_allow_alone() {
        let noted = vec![Signal {
            label: "current branch: main".into(),
            escalate: false,
        }];
        let (out, escalated) = apply(decision(Action::Allow), &noted);
        assert_eq!(out.action, Action::Allow);
        assert!(!escalated);
        assert_eq!(out.reason, "base", "an untouched decision keeps its reason");
    }

    /// A delete the policy found no loss in is not asked about for the
    /// flags it is spelled with; anything else about the line still asks.
    #[test]
    fn a_spared_delete_is_not_asked_about_for_its_own_flags() {
        let spared = || Decision {
            action: Action::Allow,
            source: DecisionSource::Rebuilt,
            matched_rule: None,
            reason: "`node_modules` is rebuilt by an install: not a loss".into(),
        };
        let (d, escalated) = apply(spared(), &gather("rm -rf node_modules"));
        assert_eq!(
            (d.action, escalated),
            (Action::Allow, false),
            "{}",
            d.reason
        );
        let (d, escalated) = apply(spared(), &gather("rm -r --force dist"));
        assert_eq!(
            (d.action, escalated),
            (Action::Allow, false),
            "{}",
            d.reason
        );
        // A production marker, and a substitution nobody read, still count.
        let (d, escalated) = apply(spared(), &gather("rm -rf prod-site/node_modules"));
        assert_eq!((d.action, escalated), (Action::Ask, true), "{}", d.reason);
        assert!(!d.reason.contains("destructive flag"), "{}", d.reason);
        let (d, _) = apply(spared(), &gather("rm -rf node_modules $(cat list)"));
        assert_eq!(d.action, Action::Ask, "{}", d.reason);
        // An allow a rule gave is asked about for the flag, as before.
        let by_rule = Decision {
            action: Action::Allow,
            source: DecisionSource::ExplicitRule,
            matched_rule: Some("rm *".into()),
            reason: "matched rule `rm *`".into(),
        };
        let (d, escalated) = apply(by_rule, &gather("rm -rf node_modules"));
        assert_eq!((d.action, escalated), (Action::Ask, true));
    }
}
