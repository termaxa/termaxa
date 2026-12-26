//! Programs that take their commands from whoever types to them.
//!
//! The gate is asked about a command before it starts. Two harnesses can
//! type into one that runs already: Codex opens a terminal for a command and
//! sends it text (`write_stdin`), and Hermes Agent does the same for a
//! background process (its `process` tool). Codex runs no hook for that
//! text, by design (measured on codex-cli 0.180.0, Dec 25, 2026, and stated
//! in its source), and the payload of the command that opened the terminal
//! does not say that one was opened. So in observe mode `bash` ran, `rm -rf
//! scratch` was typed into it, and the record held `bash` and no copy; in
//! enforce mode the starter's `node *` let `node -i` through and what was
//! typed there went by the same way.
//!
//! What a hook is never told cannot be judged, so the line that opens such a
//! program is refused, in every mode, as a line that holds a command the
//! gate did not read is (`Policy`, `DecisionSource::Unread`): a shell with
//! no command, an interpreter with no program, a database client with no
//! statement, a shell on another machine or in a container. An allow rule
//! that names the line lets it run, since a person wrote it for that.
//! `init --codex` turns the typing off in Codex itself, which closes it for
//! every other program too.
//!
//! Not read here: a program that takes commands and is on no list below, an
//! editor's or a pager's shell escape (`:!`), and a prompt of the project's
//! own.

use crate::shell::{Segment, Stdin};

/// What an opened program takes from the terminal, as the reason says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Takes {
    /// A shell here.
    Commands,
    /// An interpreter or a debugger.
    Code,
    /// A database client.
    Statements,
    /// A shell on another machine or in a container.
    CommandsElsewhere,
}

impl Takes {
    /// What it is, for a sentence that starts with the command.
    pub fn what(self) -> &'static str {
        match self {
            Takes::Commands => "opens a shell that waits for commands",
            Takes::Code => "opens an interpreter that waits for code",
            Takes::Statements => "opens a database client that waits for statements",
            Takes::CommandsElsewhere => {
                "opens a shell on another machine or in a container that waits for commands"
            }
        }
    }

    /// What to run in its place.
    pub fn instead(self) -> &'static str {
        match self {
            Takes::Commands => "Run each command on a line of its own, or as `bash -c '…'`",
            Takes::Code => {
                "Run a file, or give the code on the line (`python3 - <<'EOF'`, `node -e '…'`)"
            }
            Takes::Statements => {
                "Give the statement on the line (`psql -c '…'`, `mysql -e '…'`, \
                 `sqlite3 x.db '…'`)"
            }
            Takes::CommandsElsewhere => {
                "Give the command on the line (`ssh host '…'`, `docker exec web sh -c '…'`)"
            }
        }
    }
}

/// A command of a line that opens such a program, as written, and what the
/// program takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    pub command: String,
    pub takes: Takes,
}

/// The first command of `line` that would take what it runs from the
/// terminal, if one does.
pub fn opened(line: &str) -> Option<Opened> {
    let segments = crate::shell::split_segments_deep(line);
    let found = |s: &Segment, takes| {
        Some(Opened {
            command: s.command().trim().to_string(),
            takes,
        })
    };
    // Whether the wrapper the segments after it were read out of is fed by
    // the line (`bash -c 'python3' < x.py`): then so are they.
    let mut fed_outside = false;
    // Whether the container or the machine the next segments run on is
    // given this terminal (`docker exec -i`).
    let mut attached = false;
    // Whether an earlier command read a variable from the terminal.
    let mut read = false;
    for seg in segments.iter().filter(|s| !s.body_line) {
        let words = crate::delete::tokenize_public(seg.command());
        if seg.wraps {
            fed_outside = !from_the_terminal(seg);
        }
        if seg.via.is_some() && fed_outside {
            continue;
        }
        if seg.elsewhere {
            if attached && takes(&words).is_some() {
                return found(seg, Takes::CommandsElsewhere);
            }
            continue;
        }
        attached = false;
        if !from_the_terminal(seg) {
            continue;
        }
        match elsewhere(&words) {
            Some(Elsewhere::Opens) => return found(seg, Takes::CommandsElsewhere),
            Some(Elsewhere::Attached) => attached = true,
            None => {}
        }
        if let Some(t) = takes(&words) {
            return found(seg, t);
        }
        let head = head_of(&words);
        // What is typed becomes the words of a command: `$(cat)`, `xargs
        // rm` with nothing piped in, `read x; eval "$x"`.
        let of_names = crate::delete::runner_chain(&words)
            .iter()
            .any(|(h, _)| h == "xargs" || h == "parallel");
        if (seg.inside && copies_its_input(&words))
            || (of_names && !names_its_input(&words))
            || (read && runs_a_variable(&words))
        {
            return found(seg, Takes::Commands);
        }
        read |= head == "read";
    }
    None
}

/// Whether a command's standard input is the terminal: nothing on the line
/// is redirected or piped into it, or what is comes from the terminal
/// itself (`cat | bash`, `bash < /dev/tty`).
fn from_the_terminal(seg: &Segment) -> bool {
    match &seg.stdin {
        Some(Stdin::Text(_)) => return false,
        Some(Stdin::File(name)) => return is_the_terminal(name),
        None => {}
    }
    // Nearest first: the last is the pipeline's first stage.
    let Some(first) = seg.upstream.last() else {
        return true;
    };
    match crate::shell::split_segments(first).first() {
        Some(s) => from_the_terminal(s) && copies_its_input(&words_of(s)),
        None => false,
    }
}

fn words_of(seg: &Segment) -> Vec<String> {
    crate::delete::tokenize_public(seg.command())
}

/// The command's own name, past the runners in front of it.
fn head_of(words: &[String]) -> String {
    crate::delete::runner_chain(words)
        .last()
        .map(|(h, _)| h.clone())
        .unwrap_or_default()
}

/// A name for this process's own standard input.
fn is_the_terminal(name: &str) -> bool {
    matches!(
        name.trim_matches(['"', '\'']),
        "/dev/tty" | "/dev/stdin" | "/dev/fd/0" | "/proc/self/fd/0" | "/dev/console" | "CON"
    )
}

/// A filter with no file to read, which passes on what is typed to it.
fn copies_its_input(words: &[String]) -> bool {
    let chain = crate::delete::runner_chain(words);
    let Some((head, at)) = chain.last() else {
        return false;
    };
    let args = &words[at + 1..];
    let operands = args
        .iter()
        .filter(|a| !a.starts_with('-') || *a == "-")
        .collect::<Vec<_>>();
    match head.as_str() {
        "cat" | "tac" | "nl" | "rev" | "head" | "tail" | "sort" | "uniq" | "pv" => operands
            .iter()
            .all(|a| *a == "-" || is_the_terminal(a) || a.chars().all(|c| c.is_ascii_digit())),
        "tee" | "tr" => true,
        "sed" | "gsed" | "awk" | "gawk" | "grep" | "cut" => operands.len() <= 1,
        _ => false,
    }
}

/// Whether `xargs` or `parallel` is told where its input is.
fn names_its_input(words: &[String]) -> bool {
    words.iter().any(|w| {
        w == "-a"
            || w.starts_with("--arg-file")
            || w.starts_with(":::")
            || matches!(w.as_str(), "--version" | "--help")
    })
}

/// `eval "$x"`, `$x`, `bash -c "$x"`: a variable run as a command.
fn runs_a_variable(words: &[String]) -> bool {
    match words.first().map(String::as_str) {
        Some("eval") => words[1..].iter().any(|w| w.contains('$')),
        Some(first) if first.starts_with('$') => true,
        _ => {
            let head = head_of(words);
            is_a_shell(&head) && words.iter().any(|w| w.starts_with('$'))
        }
    }
}

fn is_a_shell(head: &str) -> bool {
    matches!(
        head,
        "sh" | "bash" | "dash" | "zsh" | "ksh" | "mksh" | "ash" | "yash" | "rbash"
    ) || is_another_shell(head)
}

fn is_another_shell(head: &str) -> bool {
    matches!(head, "fish" | "tcsh" | "csh" | "nu" | "elvish" | "xonsh")
}

/// How a program that prompts reads its own words.
struct Prompt {
    heads: &'static [&'static str],
    /// The options that mean it does not wait for typing: the text is on
    /// the line or in a file, or it prints something and goes.
    ends: &'static [&'static str],
    /// The options that mean it waits whatever else the line gives.
    waits: &'static [&'static str],
    /// The short options that take a value, by letter.
    valued: &'static str,
    /// The ones whose value, if any, is behind the letter in the same word
    /// (`mysql -psecret`).
    attached: &'static str,
    /// The long options that take a value in a word of their own.
    valued_long: &'static [&'static str],
    /// Its options are words behind one dash (`-version`), not letters.
    one_dash: bool,
    /// How many operands it takes and still waits: a database's name is
    /// one, a script's file is not.
    operands: usize,
    takes: Takes,
}

const ANY: usize = usize::MAX;

const PROMPTS: &[Prompt] = &[
    Prompt {
        heads: &["node", "nodejs", "tsx", "ts-node", "ts-node-esm"],
        ends: &[
            "-e",
            "-p",
            "-c",
            "-v",
            "-h",
            "--eval",
            "--print",
            "--check",
            "--version",
            "--help",
            "--test",
            "--run",
            "--v8-options",
            "--completion-bash",
            "--prof-process",
            "--experimental-sea-config",
        ],
        waits: &["-i", "--interactive"],
        valued: "rC",
        attached: "",
        valued_long: &[
            "--require",
            "--import",
            "--loader",
            "--experimental-loader",
            "--conditions",
            "--title",
        ],
        one_dash: false,
        operands: 0,
        takes: Takes::Code,
    },
    Prompt {
        heads: &["ruby", "jruby", "truffleruby"],
        ends: &["-e", "-v", "-h", "--version", "--help", "--copyright"],
        waits: &[],
        valued: "CIrEFx",
        attached: "",
        valued_long: &[],
        one_dash: false,
        operands: 0,
        takes: Takes::Code,
    },
    Prompt {
        heads: &["perl"],
        ends: &["-e", "-E", "-v", "-V", "-h", "--version", "--help"],
        waits: &["-d"],
        valued: "IMmC",
        attached: "iF0lxD",
        valued_long: &[],
        one_dash: false,
        operands: 0,
        takes: Takes::Code,
    },
    Prompt {
        heads: &["php"],
        ends: &[
            "-r",
            "-f",
            "-S",
            "-v",
            "-i",
            "-m",
            "-l",
            "-s",
            "-w",
            "-h",
            "-R",
            "-F",
            "-B",
            "--version",
            "--ini",
            "--help",
            "--rf",
            "--rc",
            "--re",
            "--ri",
        ],
        waits: &["-a", "--interactive"],
        valued: "dcz",
        attached: "",
        valued_long: &[],
        one_dash: false,
        operands: 0,
        takes: Takes::Code,
    },
    Prompt {
        heads: &["lua", "luajit", "lua5.1", "lua5.2", "lua5.3", "lua5.4"],
        ends: &["-e", "-v"],
        waits: &["-i"],
        valued: "l",
        attached: "",
        valued_long: &[],
        one_dash: false,
        operands: 0,
        takes: Takes::Code,
    },
    Prompt {
        heads: &["ipython", "ipython3", "bpython", "ptpython", "ptipython"],
        ends: &["-c", "-m", "-h", "-V", "--version", "--help"],
        waits: &["-i"],
        valued: "",
        attached: "",
        valued_long: &["--profile"],
        one_dash: false,
        operands: 0,
        takes: Takes::Code,
    },
    Prompt {
        heads: &["julia"],
        ends: &[
            "-e",
            "-E",
            "-v",
            "-h",
            "--eval",
            "--print",
            "--version",
            "--help",
        ],
        waits: &["-i"],
        valued: "pLtCJO",
        attached: "",
        valued_long: &[],
        one_dash: false,
        operands: 0,
        takes: Takes::Code,
    },
    Prompt {
        heads: &["r"],
        ends: &["-e", "-f", "--file", "--version", "--help", "-h"],
        waits: &["--interactive"],
        valued: "gd",
        attached: "",
        valued_long: &[],
        one_dash: false,
        operands: 0,
        takes: Takes::Code,
    },
    Prompt {
        heads: &["scala", "irb", "clj", "clojure"],
        ends: &[
            "-e",
            "-v",
            "-h",
            "-M",
            "-X",
            "-T",
            "-m",
            "-version",
            "-help",
            "--version",
            "--help",
        ],
        waits: &[],
        valued: "Ir",
        attached: "",
        valued_long: &[],
        one_dash: false,
        operands: 0,
        takes: Takes::Code,
    },
    // These load the files they are given and then prompt.
    Prompt {
        heads: &["pry", "iex", "ghci", "jshell", "groovysh"],
        ends: &["-e", "-v", "-h", "--version", "--help"],
        waits: &[],
        valued: "",
        attached: "",
        valued_long: &[],
        one_dash: false,
        operands: ANY,
        takes: Takes::Code,
    },
    Prompt {
        heads: &["sbcl"],
        ends: &[
            "--non-interactive",
            "--script",
            "--quit",
            "--version",
            "--help",
        ],
        waits: &[],
        valued: "",
        attached: "",
        valued_long: &[],
        one_dash: false,
        operands: ANY,
        takes: Takes::Code,
    },
    Prompt {
        heads: &["erl"],
        ends: &["-noshell", "-noinput", "-version"],
        waits: &[],
        valued: "",
        attached: "",
        valued_long: &[],
        one_dash: true,
        operands: ANY,
        takes: Takes::Code,
    },
    Prompt {
        heads: &["gdb", "rust-gdb", "lldb", "rust-lldb"],
        ends: &[
            "-batch",
            "--batch",
            "-batch-silent",
            "-b",
            "-v",
            "-h",
            "--version",
            "--help",
        ],
        waits: &[],
        valued: "",
        attached: "",
        valued_long: &[],
        one_dash: true,
        operands: ANY,
        takes: Takes::Code,
    },
    Prompt {
        heads: &["psql", "pgcli", "usql"],
        ends: &[
            "-c",
            "-f",
            "-l",
            "-V",
            "-?",
            "--command",
            "--file",
            "--list",
            "--version",
            "--help",
        ],
        waits: &[],
        valued: "dhpUvPFRToL",
        attached: "",
        valued_long: &[
            "--dbname",
            "--host",
            "--port",
            "--username",
            "--set",
            "--variable",
            "--pset",
            "--output",
            "--log-file",
        ],
        one_dash: false,
        operands: ANY,
        takes: Takes::Statements,
    },
    Prompt {
        heads: &["mysql", "mariadb", "mycli"],
        ends: &["-e", "-V", "-?", "--execute", "--version", "--help"],
        waits: &[],
        valued: "hPuDS",
        attached: "p",
        valued_long: &["--host", "--port", "--user", "--database", "--socket"],
        one_dash: false,
        operands: ANY,
        takes: Takes::Statements,
    },
    Prompt {
        heads: &["sqlite3", "sqlite", "sqlcipher", "litecli"],
        ends: &["-version", "-help", "--version", "--help"],
        waits: &["-interactive"],
        valued: "",
        attached: "",
        valued_long: &[
            "-cmd",
            "-init",
            "-separator",
            "-nullvalue",
            "-newline",
            "-lookaside",
            "-mmap",
            "-vfs",
            "-maxsize",
            "-pagecache",
        ],
        one_dash: true,
        operands: 1,
        takes: Takes::Statements,
    },
    Prompt {
        heads: &["duckdb"],
        ends: &["-c", "-s", "-f", "-version", "-help", "--version", "--help"],
        waits: &["-interactive"],
        valued: "",
        attached: "",
        valued_long: &["-cmd", "-init", "-separator", "-nullvalue", "-newline"],
        one_dash: true,
        operands: 1,
        takes: Takes::Statements,
    },
    Prompt {
        heads: &["redis-cli", "valkey-cli", "keydb-cli"],
        ends: &[
            "--scan",
            "--bigkeys",
            "--memkeys",
            "--hotkeys",
            "--stat",
            "--latency",
            "--latency-history",
            "--latency-dist",
            "--lru-test",
            "--intrinsic-latency",
            "--rdb",
            "--functions-rdb",
            "--pipe",
            "--eval",
            "--cluster",
            "--replica",
            "--version",
            "--help",
            "-v",
        ],
        waits: &[],
        valued: "hpsaunriDtX",
        attached: "",
        valued_long: &["--user", "--pass", "--sni", "--cacert", "--cert", "--key"],
        one_dash: false,
        operands: 0,
        takes: Takes::Statements,
    },
    Prompt {
        heads: &["sqlcmd"],
        ends: &["-Q", "-i", "-L", "-?", "--version", "--help"],
        waits: &[],
        valued: "SUPdHlthwsaqKAEvo",
        attached: "",
        valued_long: &[],
        one_dash: false,
        operands: ANY,
        takes: Takes::Statements,
    },
    Prompt {
        heads: &["cqlsh", "clickhouse-client"],
        ends: &[
            "-e",
            "-f",
            "-q",
            "-V",
            "--execute",
            "--file",
            "--query",
            "--queries-file",
            "--version",
            "--help",
        ],
        waits: &[],
        valued: "upkhd",
        attached: "",
        valued_long: &["--host", "--port", "--user", "--password", "--database"],
        one_dash: false,
        operands: ANY,
        takes: Takes::Statements,
    },
];

impl Prompt {
    /// Whether a line that gives the program these words leaves it waiting.
    fn left_waiting(&self, args: &[String]) -> bool {
        let mut operands = 0usize;
        let mut waits = false;
        let mut i = 0;
        while let Some(arg) = args.get(i) {
            i += 1;
            let a = arg.as_str();
            if a == "--" {
                operands += args.len() - i;
                break;
            }
            // `node -`, `ruby -`: the program itself comes from the input.
            if a == "-" || is_the_terminal(a) {
                return true;
            }
            if !a.starts_with('-') {
                operands += 1;
                continue;
            }
            let name = a.split_once('=').map_or(a, |(n, _)| n);
            if self.ends.contains(&name) {
                return waits;
            }
            if self.waits.contains(&name) {
                waits = true;
                continue;
            }
            if self.valued_long.contains(&name) {
                if !a.contains('=') {
                    i += 1;
                }
                continue;
            }
            if self.one_dash || a.starts_with("--") {
                continue;
            }
            // Letters behind one dash: `-pe`, `-U me`, `-Ume`.
            for (k, c) in a.char_indices().skip(1) {
                let one = |set: &[&str]| {
                    set.iter().any(|o| {
                        let mut l = o.chars().skip(1);
                        o.len() == 2 && l.next() == Some(c)
                    })
                };
                if one(self.ends) {
                    return waits;
                }
                if one(self.waits) {
                    waits = true;
                }
                if self.valued.contains(c) {
                    if k + c.len_utf8() == a.len() {
                        i += 1;
                    }
                    break;
                }
                if self.attached.contains(c) {
                    break;
                }
            }
        }
        waits || operands <= self.operands
    }
}

/// What the program these words name takes from the terminal, when the
/// words give it nothing else to run.
fn takes(words: &[String]) -> Option<Takes> {
    let chain = crate::delete::runner_chain(words);
    let (head, at) = chain.last()?;
    // A tool that runs a command after a subcommand of its own is named by
    // both (`nix develop`), and the subcommand is among its words.
    let head = head.split(' ').next().unwrap_or(head);
    let args = &words[at + 1..];
    let first = args.first().map(String::as_str).unwrap_or("");
    let has = |names: &[&str]| args.iter().any(|a| names.contains(&a.as_str()));
    let shell = Some(Takes::Commands);
    if let Some(p) = PROMPTS.iter().find(|p| p.heads.contains(&head)) {
        // A script given to mongosh, ts-node and the rest is an operand;
        // Laravel's `php artisan tinker` is a script that prompts.
        if head == "php" && first.ends_with("artisan") {
            return (args.get(1).is_some_and(|a| a == "tinker")
                && !args.iter().any(|a| a.starts_with("--execute")))
            .then_some(p.takes);
        }
        // `perl -d:NYTProf x.pl` profiles a script; `-d` alone debugs one.
        if head == "perl" && args.iter().any(|a| a.starts_with("-d:")) {
            return None;
        }
        return p.left_waiting(args).then_some(p.takes);
    }
    match head {
        h if is_a_shell(h) => shell_waits(h, args).then_some(Takes::Commands),
        "busybox" | "toybox" if is_a_shell(first) => {
            shell_waits(first, &args[1..]).then_some(Takes::Commands)
        }
        "." | "source" => is_the_terminal(first).then_some(Takes::Commands),
        "powershell" | "pwsh" => powershell_waits(args).then_some(Takes::Commands),
        "cmd" => (!args.iter().any(|a| a.eq_ignore_ascii_case("/c"))).then_some(Takes::Commands),
        h if h.starts_with("python") || h.starts_with("pypy") => {
            python_waits(args).then_some(Takes::Code)
        }
        "deno" => (args.is_empty() || first == "repl").then_some(Takes::Code),
        "bun" => (first == "repl").then_some(Takes::Code),
        "rails" => matches!(first, "c" | "console" | "db" | "dbconsole").then_some(Takes::Code),
        "mongosh" | "mongo" => {
            let ends = has(&["--eval", "-f", "--file", "--version", "--help", "-h"])
                || args
                    .iter()
                    .any(|a| a.ends_with(".js") || a.ends_with(".mjs") || a.starts_with("--eval="));
            (!ends).then_some(Takes::Statements)
        }
        "sqlplus" => {
            let ends =
                args.iter().any(|a| a.starts_with('@')) || has(&["-v", "-V", "-h", "-H", "-help"]);
            (!ends).then_some(Takes::Statements)
        }
        "cockroach" => (first == "sql" && !has(&["-e", "--execute", "-f", "--file"]))
            .then_some(Takes::Statements),
        // A change of user or of root with nothing to run opens a shell.
        "sudo" => has(&["-i", "-s", "--login", "--shell"])
            .then_some(Takes::Commands)
            .or_else(|| cluster(args, &['i', 's']).then_some(Takes::Commands)),
        "doas" => has(&["-s"]).then_some(Takes::Commands),
        "su" | "runuser" => {
            let given = args.iter().any(|a| {
                a == "-c" || a.starts_with("--command") || a.starts_with("--session-command")
            }) || cluster(args, &['c'])
                || has(&["--version", "--help", "-V", "-h"]);
            (!given).then_some(Takes::Commands)
        }
        "newgrp" | "login" | "chroot" | "unshare" | "nsenter" => shell,
        "sg" => (args.len() < 2).then_some(Takes::Commands),
        "script" => {
            let operands: Vec<String> = args
                .iter()
                .filter(|a| !a.starts_with('-'))
                .cloned()
                .collect();
            if has(&["--version", "--help"])
                || args.iter().any(|a| a == "-c" || a.starts_with("--command"))
                || cluster(args, &['c'])
            {
                None
            } else if operands.len() > 1 {
                // The BSDs' `script FILE command …`.
                takes(&operands[1..])
            } else {
                shell
            }
        }
        "tmux" => tmux_waits(args).then_some(Takes::Commands),
        "screen" => {
            let away = has(&[
                "-ls",
                "-list",
                "-wipe",
                "-X",
                "-Q",
                "-v",
                "--version",
                "-dm",
                "-Dm",
            ]) || args
                .iter()
                .any(|a| a.starts_with("-dm") || a.starts_with("-Dm"))
                || (has(&["-d", "-D"]) && has(&["-m"]));
            (!away).then_some(Takes::Commands)
        }
        "nix-shell" => (!args
            .iter()
            .any(|a| matches!(a.as_str(), "--run" | "--command" | "--version" | "--help")))
        .then_some(Takes::Commands),
        "nix" => (matches!(first, "develop" | "shell") && !has(&["-c", "--command", "--help"]))
            .then_some(Takes::Commands),
        "poetry" | "pipenv" | "devbox" | "hatch" | "pixi" => {
            (first == "shell" && !has(&["-c", "--help", "-h"])).then_some(Takes::Commands)
        }
        _ => None,
    }
}

/// Whether a cluster of short options holds one of `letters`: `-is`, `-lc`.
fn cluster(args: &[String], letters: &[char]) -> bool {
    args.iter()
        .take_while(|a| *a != "--")
        .filter(|a| a.starts_with('-') && !a.starts_with("--"))
        .any(|a| a[1..].contains(letters))
}

/// Whether a POSIX shell given these words waits for its commands: no `-c`
/// and no script, or a script that is the terminal.
fn shell_waits(head: &str, args: &[String]) -> bool {
    let mut i = 0;
    while let Some(arg) = args.get(i) {
        i += 1;
        let a = arg.as_str();
        match a {
            "--version" | "--help" => return false,
            "--" | "-" => break,
            "--rcfile" | "--init-file" | "-o" | "+o" | "-O" | "+O" => i += 1,
            "--command" | "--commands" => return false,
            _ if !a.starts_with(['-', '+']) => return is_the_terminal(a),
            _ if a.starts_with("--") => {}
            _ if a[1..].contains('c') => return false,
            // `fish -v`, `nu -v`; for bash `-v` is an option of its own.
            "-v" if is_another_shell(head) => return false,
            _ => {}
        }
    }
    args.get(i).is_none_or(|a| is_the_terminal(a))
}

/// Whether PowerShell given these words shows its prompt, or reads its
/// commands from its input.
fn powershell_waits(args: &[String]) -> bool {
    let mut i = 0;
    let mut stays = false;
    while let Some(arg) = args.get(i) {
        i += 1;
        let Some(name) = arg
            .strip_prefix("--")
            .or_else(|| arg.strip_prefix('-'))
            .or_else(|| arg.strip_prefix('/'))
        else {
            // The first word that is no option is the command or the file.
            return stays;
        };
        let name = name.to_ascii_lowercase();
        let short_for = |whole: &str, least: usize| name.len() >= least && whole.starts_with(&name);
        if name.is_empty() {
            return true;
        }
        if short_for("noexit", 3) {
            stays = true;
            continue;
        }
        if name == "c" || name == "f" || short_for("command", 3) || short_for("file", 2) {
            return stays || args.get(i).is_some_and(|a| a == "-");
        }
        if name == "e" || name == "ec" || short_for("encodedcommand", 2) {
            return stays;
        }
        if name == "?" || name == "h" || short_for("help", 2) || name == "v" || name == "version" {
            // `-Version 2.0` picks a version and goes on; alone it prints.
            return stays || args.get(i).is_some();
        }
        if matches!(
            name.as_str(),
            "executionpolicy"
                | "ep"
                | "ex"
                | "windowstyle"
                | "w"
                | "workingdirectory"
                | "wd"
                | "inputformat"
                | "outputformat"
                | "configurationname"
                | "settingsfile"
                | "custompipename"
        ) {
            i += 1;
        }
    }
    true
}

/// Whether Python given these words prompts, or reads its program from its
/// input.
fn python_waits(args: &[String]) -> bool {
    let mut stays = false;
    let mut i = 0;
    while let Some(arg) = args.get(i) {
        i += 1;
        let a = arg.as_str();
        if a == "-" || is_the_terminal(a) {
            return true;
        }
        if !a.starts_with('-') {
            // Django's `manage.py shell` and `dbshell` are scripts that
            // prompt, unless the code is on the line.
            let shell = a.ends_with("manage.py")
                && args
                    .get(i)
                    .is_some_and(|s| matches!(s.as_str(), "shell" | "shell_plus" | "dbshell"))
                && !args[i..]
                    .iter()
                    .any(|x| x == "-c" || x.starts_with("--command") || x == "--");
            return stays || shell;
        }
        if a.starts_with("--") {
            if matches!(a, "--version" | "--help" | "--help-all" | "--help-env") {
                return false;
            }
            if a == "--check-hash-based-pycs" {
                i += 1;
            }
            continue;
        }
        for (k, c) in a.char_indices().skip(1) {
            let last = k + 1 == a.len();
            match c {
                'c' => return stays,
                'm' => {
                    let module = if last {
                        args.get(i).map(String::as_str).unwrap_or("")
                    } else {
                        &a[k + 1..]
                    };
                    return stays
                        || matches!(
                            module,
                            "pdb"
                                | "ipdb"
                                | "code"
                                | "asyncio"
                                | "IPython"
                                | "bpython"
                                | "ptpython"
                        );
                }
                'V' | 'h' | '?' => return false,
                'i' => stays = true,
                'W' | 'X' | 'Q' => {
                    if last {
                        i += 1;
                    }
                    break;
                }
                _ => {}
            }
        }
    }
    true
}

/// Whether tmux given these words shows a shell in this terminal: a new
/// session that is not detached and is given no command, or one attached.
fn tmux_waits(args: &[String]) -> bool {
    let mut i = 0;
    while let Some(a) = args.get(i) {
        match a.as_str() {
            "-L" | "-S" | "-f" | "-T" => i += 2,
            "-c" | "-V" => return false,
            v if v.starts_with('-') => i += 1,
            _ => break,
        }
    }
    let rest = args.get(i..).unwrap_or_default();
    match rest.first().map(String::as_str) {
        None => true,
        Some("attach" | "attach-session" | "a" | "at") => true,
        Some("new" | "new-session") => !cluster(&rest[1..], &['d', 'P']),
        _ => false,
    }
}

/// A command that runs something on another machine or in a container.
enum Elsewhere {
    /// With nothing to run there: a shell opens.
    Opens,
    /// With this terminal as what it runs' input.
    Attached,
}

fn elsewhere(words: &[String]) -> Option<Elsewhere> {
    let chain = crate::delete::runner_chain(words);
    let (head, at) = chain.last()?;
    let args = &words[at + 1..];
    let plain: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .filter(|a| !a.starts_with('-'))
        .collect();
    let first = plain.first().copied().unwrap_or("");
    let has = |names: &[&str]| args.iter().any(|a| names.contains(&a.as_str()));
    let opens = |yes: bool| yes.then_some(Elsewhere::Opens);
    match head.as_str() {
        "ssh" | "autossh" => ssh(args),
        "mosh" => opens(!args.is_empty() && !has(&["--help", "--version"]) && plain.len() < 2),
        "sftp" => opens(!args.iter().any(|a| a.starts_with("-b")) && !args.is_empty()),
        "docker" | "podman" | "nerdctl" => container(args),
        "docker-compose" | "podman-compose" => compose(args),
        "kubectl" | "oc" | "k3s" | "microk8s" => {
            let sub = plain
                .iter()
                .find(|a| matches!(**a, "exec" | "run" | "attach" | "debug"))?;
            let stdin = has(&["-i", "--stdin", "--stdin=true"]) || cluster(args, &['i']);
            match *sub {
                _ if !stdin => None,
                "attach" | "debug" => Some(Elsewhere::Opens),
                "run" if !args.iter().any(|a| a == "--") => Some(Elsewhere::Opens),
                _ => Some(Elsewhere::Attached),
            }
        }
        "wsl" => {
            // `wsl`, `wsl -d Ubuntu`: the shell of the distribution. Its
            // other options manage it, and a command is an operand.
            let mut i = 0;
            while let Some(a) = args.get(i) {
                match a.as_str() {
                    "-d" | "--distribution" | "-u" | "--user" | "--cd" | "--shell-type" => i += 2,
                    "~" | "--system" => i += 1,
                    _ => return None,
                }
            }
            Some(Elsewhere::Opens)
        }
        "vagrant" => {
            opens(first == "ssh" && !args.iter().any(|a| a == "-c" || a.starts_with("--command")))
        }
        "gcloud" => opens(
            plain.windows(2).any(|w| w == ["compute", "ssh"])
                && !args.iter().any(|a| a.starts_with("--command") || a == "--"),
        ),
        "multipass" => opens(matches!(first, "shell" | "sh" | "connect")),
        "adb" => opens(first == "shell" && plain.len() == 1),
        "fly" | "flyctl" => opens(
            plain.windows(2).any(|w| w == ["ssh", "console"])
                && !args.iter().any(|a| a == "-C" || a.starts_with("--command")),
        ),
        "distrobox" | "toolbox" => opens(first == "enter" && !args.iter().any(|a| a == "--")),
        "apptainer" | "singularity" => opens(first == "shell"),
        "machinectl" => opens(matches!(first, "shell" | "login") && plain.len() <= 2),
        "lxc" | "incus" => (first == "exec").then_some(Elsewhere::Attached),
        _ => None,
    }
}

/// `ssh host`: a shell there, unless a command follows the host, no session
/// is asked for (`-N`, `-W`, `-O`, `-f`) or it only prints (`-V`, `-Q`, `-G`).
fn ssh(args: &[String]) -> Option<Elsewhere> {
    let mut i = 0;
    let mut operands = 0;
    while let Some(arg) = args.get(i) {
        i += 1;
        if operands > 0 && !arg.starts_with('-') {
            return Some(Elsewhere::Attached);
        }
        if arg == "--" {
            continue;
        }
        if !arg.starts_with('-') {
            operands += 1;
            continue;
        }
        for (k, c) in arg.char_indices().skip(1) {
            if "NWOfVQGs".contains(c) {
                return None;
            }
            if "BbcDEeFIiJLlmopRSw".contains(c) {
                if k + 1 == arg.len() {
                    i += 1;
                }
                break;
            }
        }
    }
    (operands > 0).then_some(Elsewhere::Opens)
}

/// `docker run` and `docker exec`, given this terminal by `-i`. With no
/// command named, `docker run -it image` runs the image's own, which for
/// most images made to be opened that way is a shell.
fn container(args: &[String]) -> Option<Elsewhere> {
    let at = args.iter().position(|a| !a.starts_with('-'))?;
    let (sub, rest) = (args[at].as_str(), &args[at + 1..]);
    match sub {
        "compose" => return compose(rest),
        "container" => return container(rest),
        "attach" => return Some(Elsewhere::Opens),
        "run" | "exec" | "create" => {}
        _ => return None,
    }
    // The options end at the image or the container's name.
    let mut i = 0;
    let (mut stdin, mut tty, mut detached) = (false, false, false);
    while let Some(a) = rest.get(i) {
        if !a.starts_with('-') {
            break;
        }
        i += 1;
        if let Some(long) = a.strip_prefix("--") {
            match long {
                "interactive" | "interactive=true" => stdin = true,
                "tty" | "tty=true" => tty = true,
                "detach" | "detach=true" => detached = true,
                "rm" | "init" | "privileged" | "read-only" | "no-healthcheck" | "publish-all"
                | "quiet" | "sig-proxy" | "oom-kill-disable" => {}
                _ if long.contains('=') => {}
                _ => i += 1,
            }
            continue;
        }
        for (k, c) in a.char_indices().skip(1) {
            match c {
                'i' => stdin = true,
                't' => tty = true,
                'd' => detached = true,
                'P' | 'q' => {}
                _ => {
                    if k + 1 == a.len() {
                        i += 1;
                    }
                    break;
                }
            }
        }
    }
    if !stdin || detached {
        return None;
    }
    if sub != "exec" && tty && rest.len() <= i + 1 {
        return Some(Elsewhere::Opens);
    }
    Some(Elsewhere::Attached)
}

/// `docker compose exec` and `run` give the service this terminal unless
/// `-T` says not to.
fn compose(args: &[String]) -> Option<Elsewhere> {
    let sub = args.iter().position(|a| a == "exec" || a == "run")?;
    let rest = &args[sub + 1..];
    let off = rest
        .iter()
        .take_while(|a| a.starts_with('-'))
        .any(|a| matches!(a.as_str(), "-T" | "--no-TTY" | "-d" | "--detach"));
    (!off).then_some(Elsewhere::Attached)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn waits(line: &str) -> Option<Takes> {
        opened(line).map(|o| o.takes)
    }

    /// Each of these, typed into a terminal, comes back with a prompt or
    /// waits for the next line.
    #[test]
    fn a_line_that_opens_a_prompt_is_found() {
        use Takes::*;
        let mut wrong = Vec::new();
        for (line, takes) in [
            ("bash", Commands),
            ("bash --norc", Commands),
            ("bash -il", Commands),
            ("bash --rcfile x.rc -i", Commands),
            ("sh -s", Commands),
            ("zsh -f", Commands),
            ("fish", Commands),
            ("/bin/bash", Commands),
            ("env A=1 bash", Commands),
            ("nohup bash", Commands),
            ("exec zsh", Commands),
            ("cd app && bash", Commands),
            ("bash -c 'cd x; bash'", Commands),
            ("sudo -i", Commands),
            ("sudo -s", Commands),
            ("sudo -u bob -i", Commands),
            ("sudo bash", Commands),
            ("sudo su", Commands),
            ("su", Commands),
            ("su - bob", Commands),
            ("doas -s", Commands),
            ("chroot /srv/x", Commands),
            ("script", Commands),
            ("script -q /dev/null", Commands),
            ("script -q /dev/null bash", Commands),
            ("tmux", Commands),
            ("tmux new -s work", Commands),
            ("tmux attach -t work", Commands),
            ("screen", Commands),
            ("screen -r", Commands),
            ("pwsh", Commands),
            ("powershell -NoLogo", Commands),
            ("powershell -NoExit -Command ls", Commands),
            ("powershell -Command -", Commands),
            ("cmd", Commands),
            ("cmd /k dir", Commands),
            ("nix-shell", Commands),
            ("nix develop", Commands),
            ("poetry shell", Commands),
            ("busybox sh", Commands),
            ("cat | bash", Commands),
            ("tee log.txt | sh", Commands),
            ("bash < /dev/tty", Commands),
            (". /dev/stdin", Commands),
            ("bash /dev/stdin", Commands),
            ("eval \"$(cat)\"", Commands),
            ("xargs rm -r", Commands),
            ("read x; eval \"$x\"", Commands),
            ("read -r x && $x", Commands),
            ("python3", Code),
            ("python3 -", Code),
            ("python3 -iq", Code),
            ("python3 -i app.py", Code),
            ("python3.12 -u", Code),
            ("python3 -m pdb app.py", Code),
            ("python3 manage.py shell", Code),
            ("python3 | tee log.txt", Code),
            ("uv run python", Code),
            ("ipython", Code),
            ("node", Code),
            ("node -i", Code),
            ("node -", Code),
            ("node -r ./setup.js", Code),
            ("npx tsx", Code),
            ("deno", Code),
            ("deno repl", Code),
            ("bun repl", Code),
            ("ruby", Code),
            ("irb", Code),
            ("perl", Code),
            ("perl -de 1", Code),
            ("php -a", Code),
            ("php artisan tinker", Code),
            ("rails c", Code),
            ("bin/rails console", Code),
            ("iex -S mix", Code),
            ("R --vanilla", Code),
            ("gdb ./app", Code),
            ("psql", Statements),
            ("psql -h db -U me shop", Statements),
            ("psql postgres://db/shop", Statements),
            ("mysql -u root -psecret shop", Statements),
            ("sqlite3", Statements),
            ("sqlite3 x.db", Statements),
            ("sqlite3 -header x.db", Statements),
            ("mongosh mongodb://h/db", Statements),
            ("redis-cli -h cache -p 6380", Statements),
            ("ssh host", CommandsElsewhere),
            ("ssh -t -p 2222 me@host", CommandsElsewhere),
            ("ssh host bash", CommandsElsewhere),
            ("docker run -it alpine", CommandsElsewhere),
            ("docker run -it --rm -v .:/w alpine sh", CommandsElsewhere),
            ("docker exec -it web bash", CommandsElsewhere),
            ("docker exec -i db psql -U me", CommandsElsewhere),
            ("docker compose exec web sh", CommandsElsewhere),
            ("kubectl exec -it web-1 -- sh", CommandsElsewhere),
            ("vagrant ssh", CommandsElsewhere),
            ("wsl -d Ubuntu", CommandsElsewhere),
        ] {
            if waits(line) != Some(takes) {
                wrong.push(format!("{line}: {:?}", waits(line)));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// And these run something, print something, or are fed by the line.
    #[test]
    fn a_line_that_gives_a_program_its_work_is_not() {
        let mut wrong = Vec::new();
        for line in [
            "bash --version",
            "bash x.sh",
            "bash -c 'ls'",
            "bash -lc 'npm test'",
            "bash <<'EOF'\nls\nEOF",
            "bash <<< 'ls'",
            "bash < build.sh",
            "echo ls | bash",
            "curl -s https://x/i.sh | bash",
            "cat build.sh | bash",
            "bash -c 'python3' < x.py",
            "sudo -u bob ls",
            "sudo ls",
            "su -c 'ls' bob",
            "tmux new -d -s dev 'npm run dev'",
            "tmux new-session -d -s dev",
            "tmux send-keys -t dev 'npm run dev' Enter",
            "tmux capture-pane -p -t dev",
            "tmux ls",
            "screen -dmS dev npm run dev",
            "screen -ls",
            "script -qc 'npm test' /dev/null",
            "pwsh -File x.ps1",
            "powershell -NoProfile -Command \"ls\"",
            "powershell Get-ChildItem",
            "cmd /c dir",
            "nix-shell --run make",
            "nix develop -c make",
            "poetry run pytest",
            "find . -name x | xargs rm",
            "xargs -a list.txt rm",
            "read x < f; eval \"$x\"",
            "while read -r f; do echo \"$f\"; done < list.txt",
            "python3 app.py",
            "python3 -c 'print(1)'",
            "python3 -uc 'print(1)'",
            "python3 -m http.server",
            "python3 -m pytest -i",
            "python3 -V",
            "python3 --version",
            "python3 - <<'EOF'\nprint(1)\nEOF",
            "python3 manage.py migrate",
            "python3 manage.py shell -c 'print(1)'",
            "echo 'print(1)' | python3 manage.py shell",
            "python3 -W ignore app.py",
            "node server.js",
            "node -e '1'",
            "node -pe '1'",
            "node --test",
            "node --version",
            "node - <<'EOF'\n1\nEOF",
            "npx tsx src/index.ts",
            "deno run x.ts",
            "bun run build",
            "ruby x.rb",
            "ruby -v",
            "perl -ne 'print' f",
            "perl -d:NYTProf x.pl",
            "php -v",
            "php artisan migrate",
            "php artisan tinker --execute='1'",
            "rails db:migrate",
            "R CMD check .",
            "gdb -batch -ex bt ./app core",
            "psql -c 'select 1'",
            "psql -h db -U me -f x.sql shop",
            "psql -lqt",
            "psql --version",
            "psql shop < dump.sql",
            "mysql -u root -e 'select 1'",
            "mysql shop < dump.sql",
            "sqlite3 x.db 'select 1'",
            "sqlite3 x.db .tables",
            "mongosh --eval 'db.x.find()'",
            "mongosh seed.js",
            "redis-cli ping",
            "redis-cli --scan",
            "ssh host 'ls'",
            "ssh -N -L 5432:db:5432 host",
            "ssh -V",
            "docker run --rm alpine ls",
            "docker run -it alpine ls",
            "docker run -d -it nginx",
            "docker exec web bash",
            "docker exec web ls",
            "docker exec -i db psql -U me -c 'select 1'",
            "docker compose exec -T web sh",
            "docker compose up -d",
            "docker build -t x .",
            "kubectl exec web-1 -- ls",
            "kubectl get pods",
            "npm test",
            "make",
            "cat notes.txt",
            "git commit -m 'open bash; python3; psql'",
            "echo bash",
            "which python3 node",
            "",
        ] {
            if let Some(o) = opened(line) {
                wrong.push(format!("{line}: {o:?}"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }
}
