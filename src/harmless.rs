//! What changes nothing: the shell's own words that only steer it, an
//! assignment, and the programs that only read.
//!
//! `default: ask` is for a command nobody described, and an agent's line of
//! today is a small program of its own. It keeps a process id in a variable,
//! waits for a server, sorts what a test printed and commits. On the record
//! of one project (Dec 14 to 26, 2026, 453 lines) the default asked about
//! `wait`, `break`, `sort -u`, `T='…'`, `pid=$(ss -ltnp | …)`, `git reflog`
//! and `npm ls`, and a person had nothing to decide.
//!
//! Only the default's own question is dropped (`Policy::judge`). A rule that
//! names such a command decides as before, and so do the path rules, the
//! floor and a target the gate cannot read. A part whose output goes into a
//! file (`sort a > b`) changes that file, and a policy that denies by default
//! denies.
//!
//! HAND-WALKED LISTS (decision #56). A program is on one only with every
//! option known that makes it write a file or run another program, and a
//! word that could turn out to be such an option (`sort $x`) is no reading.
//! The tools of `ASKED` have too many of them, so there an option is judged
//! by its name (`does_more`), and a word whose text is not on the line is
//! what the tool is asked about.

use crate::delete::Tok;
use crate::scan::{end_of_word, past_brackets};
use crate::shell::Segment;

/// Whether this part of a line changes nothing by itself. A command in its
/// words (`$( … )`) is a part of its own and judged as one.
pub fn changes_nothing(seg: &Segment) -> bool {
    // `/dev/null` is no file, and not among them.
    seg.redirects.is_empty() && changes_nothing_itself(seg)
}

/// `changes_nothing`, but for the file its output goes to.
pub fn changes_nothing_itself(seg: &Segment) -> bool {
    if seg.unread || seg.elsewhere || seg.body_line || seg.uncomputed.is_some() {
        return false;
    }
    let command = seg.command().trim();
    if command.is_empty() {
        // What closes a group.
        return seg.starts_with([')', '}']);
    }
    // What is left of a group the split went through: `}`, `)`.
    if command
        .chars()
        .all(|c| matches!(c, '(' | ')' | '{' | '}') || c.is_whitespace())
    {
        return true;
    }
    if let Some(names) = assigned_names(command) {
        return names.iter().all(|n| only_the_lines_own(n));
    }
    // `((n++))`. A command in it is a part of its own.
    if crate::scan::arithmetic_len(command) == command.len() {
        let names = crate::scan::arithmetic_sets(command);
        return names.iter().all(|n| only_the_lines_own(n));
    }
    let words = crate::delete::tokenize_detailed(command);
    steers(&words) || reads(&words)
}

/// A variable no shell and no program looks at by itself. The others decide
/// what a later command is (`PATH`), what runs in front of it (`BASH_ENV`,
/// `LD_PRELOAD`) or beside it (`GIT_SSH_COMMAND`, `PAGER`).
pub fn only_the_lines_own(name: &str) -> bool {
    const LOADED: [&str; 30] = [
        "PATH",
        "IFS",
        "ENV",
        "HOME",
        "SHELL",
        "PS4",
        "CDPATH",
        "FPATH",
        "ZDOTDIR",
        "PROMPT_COMMAND",
        "SHELLOPTS",
        "GLOBIGNORE",
        "EXECIGNORE",
        "EDITOR",
        "VISUAL",
        "PAGER",
        "MANPAGER",
        "BROWSER",
        "TMPDIR",
        "MAKEFLAGS",
        "MAKEFILES",
        "CC",
        "CXX",
        "GOFLAGS",
        "GOENV",
        "GOROOT",
        "GOTOOLCHAIN",
        "KUBECONFIG",
        "KUBE_EDITOR",
        "KUBECTL_EXTERNAL_DIFF",
    ];
    const FAMILIES: [&str; 33] = [
        "BASH",
        "LD_",
        "DYLD_",
        "GIT_",
        "SSH_",
        "GPG_",
        "NODE_",
        "NPM_",
        "YARN_",
        "PYTHON",
        "PERL",
        "RUBY",
        "GEM_",
        "JAVA_",
        "CARGO_",
        "DOCKER_",
        "PG",
        "AWS_",
        "XDG_",
        "TERMAXA_",
        "CLAUDE_",
        "CODEX_",
        "GH_",
        "RIPGREP_",
        "OPENSSL_",
        "GCONV_",
        "LESS",
        "SYSTEMD_",
        "PIP_",
        "HOMEBREW_",
        "HELM_",
        "TF_",
        "RUST",
    ];
    // A word, a date or a switch, with nothing in it that is run or loaded.
    const PLAIN: [&str; 22] = [
        "NODE_ENV",
        "NODE_DEBUG",
        "NODE_NO_WARNINGS",
        "PYTHONUNBUFFERED",
        "PYTHONDONTWRITEBYTECODE",
        "PYTHONIOENCODING",
        "PYTHONUTF8",
        "PYTHONHASHSEED",
        "GIT_TERMINAL_PROMPT",
        "GIT_OPTIONAL_LOCKS",
        "GIT_AUTHOR_NAME",
        "GIT_AUTHOR_EMAIL",
        "GIT_AUTHOR_DATE",
        "GIT_COMMITTER_NAME",
        "GIT_COMMITTER_EMAIL",
        "GIT_COMMITTER_DATE",
        "CARGO_TERM_COLOR",
        "CARGO_INCREMENTAL",
        "RUST_BACKTRACE",
        "RUST_LOG",
        "DOCKER_BUILDKIT",
        "HOMEBREW_NO_AUTO_UPDATE",
    ];
    let name = name.to_ascii_uppercase();
    PLAIN.contains(&name.as_str())
        || !LOADED.contains(&name.as_str()) && !FAMILIES.iter().any(|f| name.starts_with(f))
}

/// `PAGER=cat`, `GIT_EDITOR=true`: a pager and an editor that do nothing.
fn names_no_program(name: &str, value: &str) -> bool {
    let name = name.to_ascii_uppercase();
    (name.ends_with("PAGER") || name.ends_with("EDITOR"))
        && matches!(value, "cat" | "true" | ":" | "")
}

/// A command in the subscript of an array, `a['$(x)']`: bash works a
/// subscript out as arithmetic and runs it there, quoted or not, and the
/// split takes a quoted one for text.
fn hides_a_command(subscript: &str) -> bool {
    subscript.contains(['\'', '"', '\\']) && (subscript.contains("$(") || subscript.contains('`'))
}

/// Is this word the name of a variable, or of a place in an array, as `read`
/// and `unset` take one?
fn names_a_variable(word: &str) -> bool {
    let (name, place) = match word.split_once('[') {
        Some((name, place)) => (name, place),
        None => (word, "]"),
    };
    !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && place.ends_with(']')
        && !place.contains(['$', '`'])
}

/// The names a command assigns that does nothing else: `T='a b'`,
/// `sha=$(git rev-parse HEAD)`, `local n=1 m=2`. `None` for a command, one
/// with an assignment in front among them. The split cuts a pipeline inside
/// `$( … )` in two, so a value may end with the text.
fn assigned_names(command: &str) -> Option<Vec<String>> {
    let c: Vec<char> = command.chars().collect();
    let mut i = 0;
    let mut names = Vec::new();
    let mut declares = false;
    loop {
        while c.get(i).is_some_and(|x| x.is_whitespace()) {
            i += 1;
        }
        if i >= c.len() {
            break;
        }
        let start = i;
        while c
            .get(i)
            .is_some_and(|x| x.is_ascii_alphanumeric() || *x == '_')
        {
            i += 1;
        }
        let name: String = c[start..i].iter().collect();
        let ends = c.get(i).is_none_or(|x| x.is_whitespace());
        if names.is_empty() && !declares && ends && matches!(name.as_str(), "local" | "readonly") {
            declares = true;
            continue;
        }
        if name.is_empty() || name.starts_with(|x: char| x.is_ascii_digit()) {
            return None;
        }
        if declares && ends {
            names.push(name);
            continue;
        }
        if c.get(i) == Some(&'[') {
            let end = past_brackets(&c, i, '[', ']')?;
            if hides_a_command(&c[i..end].iter().collect::<String>()) {
                return None;
            }
            i = end;
        }
        if c.get(i) == Some(&'+') {
            i += 1;
        }
        if c.get(i) != Some(&'=') {
            return None;
        }
        i += 1;
        i = match c.get(i) {
            // An array: `a=(one two)`.
            Some('(') => crate::scan::array_end(&c, i)?,
            _ => end_of_word(&c, i),
        };
        names.push(name);
    }
    (!names.is_empty()).then_some(names)
}

/// The shell's own commands that say where it goes next and change nothing.
fn steers(words: &[Tok]) -> bool {
    let Some((head, rest)) = words.split_first() else {
        return false;
    };
    let given = |letter: char| {
        rest.iter()
            .any(|t| t.text.starts_with('-') && t.text.contains(letter))
    };
    let own = |name: &str| names_a_variable(name) && only_the_lines_own(name);
    match head.text.as_str() {
        "true" | "false" | ":" | "break" | "continue" | "exit" | "return" | "shift" | "times"
        | "cd" | "pwd" => true,
        // `-p NAME` assigns, and `jobs -x` runs a command.
        "wait" => !given('p'),
        "jobs" => !given('x'),
        "set" => sets_no_keywords(rest),
        "unset" => rest.iter().all(|t| t.text == "-v" || own(&t.text)),
        // `let n++ m=2`: arithmetic, one word each.
        "let" => rest.iter().all(|t| {
            let c: Vec<char> = format!("(({}))", t.text).chars().collect();
            let names = crate::scan::arithmetic_sets(&t.text);
            crate::scan::arithmetic_end(&c, 0, false) == Some(c.len())
                && !hides_a_command(&format!("'{}", t.text))
                && names.iter().all(|n| only_the_lines_own(n))
        }),
        // What a line reads into a variable of its own.
        "read" => {
            let mut names = rest.iter().map(|t| t.text.as_str());
            let mut ok = true;
            while let Some(w) = names.next() {
                if let Some(option) = w.strip_prefix('-') {
                    // `-p TEXT`, `-t SECONDS` and their kind take a value.
                    if option.ends_with(['a', 'd', 'i', 'n', 'N', 'p', 't', 'u']) {
                        ok &= !option.ends_with('a') || names.next().is_some_and(own);
                        if !option.ends_with('a') {
                            names.next();
                        }
                    }
                } else if w.starts_with('<') {
                    break;
                } else {
                    ok &= own(w);
                }
            }
            ok
        }
        _ => false,
    }
}

/// `set -e`, `set -euo pipefail`, `set +x`, and `set -a`, after which each
/// assignment is what `export` makes it: what each assigns is asked of it
/// (`only_the_lines_own`). Not `set -k`, which takes an argument with a `=`
/// for an assignment.
fn sets_no_keywords(args: &[Tok]) -> bool {
    let mut args = args.iter().map(|t| t.text.as_str());
    while let Some(a) = args.next() {
        if a == "--" {
            return true;
        }
        let Some(letters) = a.strip_prefix(['-', '+']) else {
            return false;
        };
        for letter in letters.chars() {
            let fine = match letter {
                'a' | 'e' | 'u' | 'x' | 'v' | 'f' | 'C' | 'E' => true,
                'o' => args.next().is_none_or(|name| {
                    matches!(
                        name,
                        "allexport"
                            | "errexit"
                            | "nounset"
                            | "pipefail"
                            | "xtrace"
                            | "verbose"
                            | "noglob"
                            | "noclobber"
                            | "errtrace"
                    )
                }),
                _ => false,
            };
            if !fine {
                return false;
            }
        }
    }
    true
}

/// Programs with no option that writes a file or runs another program.
const PLAIN: [&str; 91] = [
    "[",
    "[[",
    "arch",
    "b2sum",
    "basename",
    "bzcat",
    "cat",
    "cksum",
    "cmp",
    "column",
    "comm",
    "cut",
    "cygpath",
    "df",
    "diff",
    "dirname",
    "du",
    "echo",
    "egrep",
    "expand",
    "expr",
    "factor",
    "false",
    "fgrep",
    "fmt",
    "fold",
    "free",
    "getconf",
    "getent",
    "grep",
    "groups",
    "gzcat",
    "head",
    "hexdump",
    "id",
    "join",
    "jq",
    "locale",
    "logname",
    "ls",
    "lsblk",
    "lscpu",
    "md5",
    "md5sum",
    "netstat",
    "nl",
    "nproc",
    "numfmt",
    "od",
    "paste",
    "pgrep",
    "pidof",
    "printenv",
    "printf",
    "ps",
    "pstree",
    "readlink",
    "realpath",
    "rev",
    "seq",
    "sha1sum",
    "sha224sum",
    "sha256sum",
    "sha384sum",
    "sha512sum",
    "shasum",
    "sleep",
    "stat",
    "strings",
    "sum",
    "tac",
    "tail",
    "test",
    "tr",
    "true",
    "tsort",
    "tty",
    "type",
    "uname",
    "unexpand",
    "uptime",
    "vm_stat",
    "w",
    "wc",
    "whereis",
    "which",
    "who",
    "whoami",
    "wslpath",
    "xzcat",
    "zcat",
];

/// What runs the command behind it and adds nothing of its own.
const AROUND: [&str; 11] = [
    "command",
    "env",
    "ionice",
    "nice",
    "nocorrect",
    "noglob",
    "nohup",
    "setsid",
    "stdbuf",
    "time",
    "timeout",
];

/// A word the gate cannot tell is no option: a value or a pattern stands
/// where it begins. A brace with neither a `,` nor a `..` in it is itself
/// (`{{.Names}}`).
fn could_be_an_option(t: &Tok) -> bool {
    let braces = || t.text.starts_with('{') && (t.text.contains(',') || t.text.contains(".."));
    !t.single_quoted && (t.text.starts_with(['$', '`', '*', '?', '[']) || braces())
}

/// A word whose text is not all on the line.
fn unknown(t: &Tok) -> bool {
    t.has_unexpanded_var() || (!t.single_quoted && (t.text.contains('`') || t.text.contains("$(")))
}

/// The command behind the runners that only start one (`timeout 60`,
/// `time`), as its name is read, and which word it is. `None` behind any
/// other runner, and where the line sets for this one command what decides
/// which program runs or what it loads (`PATH=…`, `NODE_OPTIONS=…`).
pub fn past_runners(words: &[Tok]) -> Option<(String, usize)> {
    let texts: Vec<String> = words.iter().map(|t| t.text.clone()).collect();
    let (_, at) = crate::delete::runner_chain(&texts)
        .into_iter()
        .find(|(name, _)| !AROUND.contains(&name.as_str()))?;
    let plain = !loads(&texts[..at]) && crate::delete::runner_writes(&texts).is_empty();
    plain.then(|| (crate::delete::command_head(&texts[at]), at))
}

/// Whether one of the words in front of a command sets a variable that is
/// not the line's own: `PAGER=x git log`.
fn loads(in_front: &[String]) -> bool {
    in_front.iter().any(|t| {
        t.split_once('=').is_some_and(|(name, value)| {
            !name.starts_with('-') && !only_the_lines_own(name) && !names_no_program(name, value)
        })
    })
}

/// Does this command only read or print?
fn reads(words: &[Tok]) -> bool {
    let texts: Vec<String> = words.iter().map(|t| t.text.clone()).collect();
    let chain = crate::delete::runner_chain(&texts);
    let Some(((head, at), around)) = chain.split_last() else {
        return false;
    };
    let mut fed = false;
    for (runner, _) in around {
        match runner.as_str() {
            // It hands the command words from somewhere else.
            "xargs" => fed = true,
            r if AROUND.contains(&r) => {}
            _ => return false,
        }
    }
    // By its plain name: `./sort` is whatever file stands there. And
    // `time -o FILE` writes one of its own.
    if loads(&texts[..*at])
        || words[*at].text != *head
        || !crate::delete::runner_writes(&texts).is_empty()
    {
        return false;
    }
    let args = &words[at + 1..];
    if PLAIN.contains(&head.as_str()) {
        return match head.as_str() {
            // `printf -v NAME` assigns.
            "printf" => !args.first().is_some_and(|a| a.text.starts_with("-v")),
            // What `-eq` and `-v` look at may be a place in an array.
            "[" | "[[" | "test" => !args
                .iter()
                .any(|t| t.single_quoted && (t.text.contains("$(") || t.text.contains('`'))),
            _ => true,
        };
    }
    if fed {
        return false;
    }
    if says_its_version(head, args) {
        return true;
    }
    let long = |a: &str, names: &[&str]| {
        a.strip_prefix("--")
            .is_some_and(|l| names.iter().any(|n| l.starts_with(n)))
    };
    let letters = |a: &str, of: &[char]| {
        a.starts_with('-') && !a.starts_with("--") && a[1..].contains(|c| of.contains(&c))
    };
    // Every word up to `--` is known to be no option that writes or runs.
    let without = |short: &[char], names: &[&str]| {
        args.iter()
            .take_while(|t| t.text != "--")
            .all(|t| !could_be_an_option(t) && !letters(&t.text, short) && !long(&t.text, names))
    };
    let operands = || args.iter().filter(|t| !t.text.starts_with('-')).count();
    match head.as_str() {
        // `-o FILE`, and `--compress-program` runs one. As far as getopt
        // needs them: `--ou`.
        "sort" | "gsort" => without(&['o'], &["o", "co"]),
        // The second name is where it writes.
        "uniq" | "guniq" => operands() <= 1 && args.iter().all(|t| !could_be_an_option(t)),
        "xxd" => operands() <= 1 && without(&['r'], &["r"]),
        "base64" => without(&['o'], &["o"]),
        "file" => without(&['C'], &["c"]),
        "tree" => without(&['o', 'R'], &["o"]),
        "ss" => without(&['K', 'D'], &["k", "di"]),
        "lsof" => without(&['D'], &[]),
        "rg" => without(&[], &["pre", "hostname-bin"]),
        "fd" | "fdfind" => without(&['x', 'X'], &["exec"]),
        "find" | "gfind" => args.iter().all(|t| {
            let a = t.text.as_str();
            !could_be_an_option(t)
                && !["-exec", "-ok", "-delete", "-fprint", "-fls"]
                    .iter()
                    .any(|w| a.starts_with(w))
        }),
        "date" | "gdate" => {
            let mut args = args.iter().map(|t| t.text.as_str());
            let mut fine = true;
            while let Some(a) = args.next() {
                match a {
                    "-d" | "-r" | "-v" | "-f" => {
                        args.next();
                    }
                    "-u" | "-R" | "-j" | "--utc" => {}
                    a if a.starts_with('+')
                        || a.starts_with("-I")
                        || long(a, &["iso-8601", "rfc-", "date="]) => {}
                    _ => fine = false,
                }
            }
            fine
        }
        "hostname" => operands() == 0 && without(&['F', 'b'], &["f", "b"]),
        // `-batch FILE` runs what the file says; `-br` is short output.
        "ip" if args
            .iter()
            .any(|t| t.text.starts_with("-b") && !t.text.starts_with("-br")) =>
        {
            false
        }
        "ip" => {
            let mut w = args
                .iter()
                .map(|t| t.text.as_str())
                .skip_while(|a| a.starts_with('-'));
            let known = matches!(
                w.next(),
                Some("a" | "addr" | "address" | "l" | "link" | "r" | "route" | "neigh" | "rule")
            );
            known && matches!(w.next(), None | Some("show" | "list" | "ls" | "get"))
        }
        // `-0` asks whether the process is there.
        "kill" => matches!(
            args.first().map(|t| t.text.as_str()),
            Some("-0" | "-l" | "-L" | "--list")
        ),
        "sed" | "gsed" => sed_reads(args),
        "awk" | "gawk" | "mawk" | "nawk" => awk_reads(args),
        "git" => git_reads(args),
        "gh" => gh_reads(args),
        tool => tool_reads(tool, args),
    }
}

/// `node --version`, `python3 -V`, `go version`.
fn says_its_version(head: &str, args: &[Tok]) -> bool {
    const KNOWN: [&str; 38] = [
        "ansible", "brew", "bun", "bundle", "cargo", "clang", "claude", "cmake", "codex", "curl",
        "deno", "docker", "gcc", "gem", "gh", "git", "go", "helm", "java", "jq", "kubectl", "make",
        "node", "npm", "npx", "odnu", "php", "pip", "pip3", "pnpm", "psql", "python", "python3",
        "ruby", "rustc", "supabase", "termaxa", "yarn",
    ];
    let [only] = args else {
        return false;
    };
    // `python -v` is no question: it reads its program from standard input.
    let small = match only.text.as_str() {
        "-V" => !matches!(head, "curl" | "jq" | "make"),
        "-v" => !matches!(head, "curl" | "jq" | "make" | "python" | "python3"),
        _ => false,
    };
    KNOWN.contains(&head)
        && (only.text == "--version" || small || (head == "go" && only.text == "version"))
}

/// `sed` that prints: no `-i`, and a script the gate has read and that
/// neither writes a file nor runs a command.
fn sed_reads(args: &[Tok]) -> bool {
    let texts: Vec<String> = args.iter().map(|t| t.text.clone()).collect();
    let sed = crate::sed::parse_args(&texts);
    if sed.in_place || sed.script_file || sed.scripts.is_empty() {
        return false;
    }
    let read = |t: &Tok| sed.files.contains(&t.text) || !unknown(t);
    args.iter().all(|t| !could_be_an_option(t) && read(t))
        && sed.scripts.iter().all(|s| {
            let does = crate::sed::effects(s);
            does.writes.is_empty() && !does.executes && !does.not_understood
        })
}

/// `awk` whose program is on the line and only prints.
fn awk_reads(args: &[Tok]) -> bool {
    let mut args = args.iter();
    let program = loop {
        let Some(t) = args.next() else {
            return false;
        };
        match t.text.as_str() {
            "-F" | "-v" => {
                args.next();
            }
            "--" => match args.next() {
                Some(t) => break t,
                None => return false,
            },
            a if a.starts_with("-F") || a.starts_with("-v") || a == "--csv" => {}
            a if a.starts_with('-') => return false,
            _ => break t,
        }
    };
    if unknown(program) || could_be_an_option(program) && !program.single_quoted {
        return false;
    }
    // An operand may set a variable and nothing else, and the program is
    // read already: no option comes after it.
    awk_only_prints(&program.text)
}

/// No `system()`, no pipe, no `print > file` and no `@load`. A `>` where
/// nothing is printed compares.
fn awk_only_prints(program: &str) -> bool {
    let c: Vec<char> = program.chars().collect();
    // The strings and patterns taken out, so that `/a|b/` and `"->"` say
    // nothing of what the program does.
    let mut bare = String::new();
    let mut i = 0;
    while i < c.len() {
        let x = c[i];
        let pattern = x == '/' && !ends_a_value(&bare);
        if x == '"' || pattern {
            let end = if x == '"' { '"' } else { '/' };
            i += 1;
            while i < c.len() && c[i] != end {
                i += if c[i] == '\\' { 2 } else { 1 };
            }
            if i >= c.len() {
                return false;
            }
            bare.push('0');
        } else if x == '#' {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
            continue;
        } else {
            bare.push(x);
        }
        i += 1;
    }
    let bare = bare.replace("||", "&&");
    if bare.contains(['|', '@', '\\']) || bare.contains("system") {
        return false;
    }
    // A statement goes on behind a `,` and a `&&` at the end of a line.
    let mut lines = String::new();
    for l in bare.lines() {
        lines.push_str(l);
        if !l.trim_end().ends_with([',', '&']) {
            lines.push('\n');
        }
    }
    lines
        .split([';', '{', '}', '\n'])
        .all(|s| !(s.contains("print") && s.contains('>')))
}

/// Does a value end here, so that the `/` behind it divides? One behind
/// anything else opens a pattern, and so does one behind a word of awk's own.
fn ends_a_value(program: &str) -> bool {
    let program = program.trim_end();
    if program.ends_with([')', ']']) || program.ends_with("++") || program.ends_with("--") {
        return true;
    }
    let word = program
        .rsplit(|c: char| !(c.is_alphanumeric() || c == '_'))
        .next()
        .unwrap_or("");
    let awks = [
        "print", "printf", "return", "in", "else", "do", "case", "getline",
    ];
    !word.is_empty() && !awks.contains(&word)
}

/// A git command that only reads, past the options git takes before it.
/// The two on `policy::GIT_READ_ONLY` that stage and record are not here,
/// and neither is what `--output`, `--upload-pack` or `-O` makes of a reading
/// one, each as short as git takes it.
fn git_reads(args: &[Tok]) -> bool {
    let mut args = args;
    while let Some(first) = args.first() {
        let skip = match first.text.as_str() {
            "-C" => 2,
            "--no-pager" | "-P" | "--no-optional-locks" | "--literal-pathspecs" => 1,
            _ => break,
        };
        args = args.get(skip..).unwrap_or(&[]);
    }
    let Some((sub, rest)) = args.split_first() else {
        return false;
    };
    let writes = |t: &Tok| {
        could_be_an_option(t)
            || ["--ou", "--op", "--ext", "--up", "--exec"]
                .iter()
                .any(|o| t.text.starts_with(o))
    };
    if rest.iter().take_while(|t| t.text != "--").any(writes) {
        return false;
    }
    let words: Vec<&str> = rest.iter().map(|t| t.text.as_str()).collect();
    let first = words.iter().copied().find(|w| !w.starts_with('-'));
    let options = |known: &[&str]| words.iter().all(|w| known.contains(w));
    match sub.text.as_str() {
        "status" | "diff" | "show" | "log" | "blame" | "annotate" | "ls-files" | "ls-tree"
        | "ls-remote" | "rev-parse" | "rev-list" | "merge-base" | "describe" | "shortlog"
        | "name-rev" | "for-each-ref" | "show-ref" | "show-branch" | "cherry" | "count-objects"
        | "diff-tree" | "diff-index" | "diff-files" | "range-diff" | "whatchanged"
        | "check-ignore" | "check-attr" | "cat-file" | "var" | "version" | "help"
        | "verify-commit" | "verify-tag" => true,
        // `-O` opens what it finds in a program.
        "grep" => !words.iter().any(|w| w.starts_with('-') && w.contains('O')),
        "reflog" => matches!(first, None | Some("show" | "list" | "exists" | "HEAD")),
        "worktree" => first == Some("list"),
        "stash" => matches!(first, Some("list" | "show")),
        "remote" => matches!(first, None | Some("show" | "get-url")),
        "submodule" => matches!(first, None | Some("status")),
        "notes" => matches!(first, None | Some("list" | "show")),
        "bundle" => matches!(first, Some("verify" | "list-heads")),
        "branch" => {
            words.contains(&"--show-current")
                || options(&[
                    "-a",
                    "-r",
                    "-v",
                    "-vv",
                    "-av",
                    "-avv",
                    "-rv",
                    "--all",
                    "--remotes",
                ])
        }
        "tag" => words.is_empty() || matches!(words[0], "-l" | "--list" | "--points-at"),
        "config" => matches!(
            words.first(),
            Some(&("--get" | "--get-all" | "--get-regexp" | "--list" | "-l" | "get" | "list"))
        ),
        _ => false,
    }
}

/// `gh` that asks GitHub and changes nothing there.
fn gh_reads(args: &[Tok]) -> bool {
    let words: Vec<&str> = args.iter().map(|t| t.text.as_str()).collect();
    match words.as_slice() {
        // A GET, which it is with no field and no method given. GraphQL
        // changes things with the same words it asks with.
        ["api", rest @ ..] => {
            let mut rest = rest.iter().copied();
            let mut asked = false;
            while let Some(w) = rest.next() {
                match w {
                    "--jq" | "-q" | "--template" | "-t" | "--cache" | "-H" | "--header"
                    | "--hostname" | "-p" | "--preview" => {
                        rest.next();
                    }
                    "--paginate" | "--slurp" | "-i" | "--include" | "--silent" => {}
                    w if w.starts_with('-') => return false,
                    w if asked || w == "graphql" || w.starts_with(['$', '`']) => return false,
                    _ => asked = true,
                }
            }
            asked
        }
        [group, verb, ..] => {
            let page = args
                .iter()
                .any(|t| matches!(t.text.as_str(), "--web" | "-w"));
            !page
                && match *group {
                    "pr" => matches!(*verb, "view" | "list" | "status" | "checks" | "diff"),
                    "issue" => matches!(*verb, "view" | "list" | "status"),
                    "run" => matches!(*verb, "view" | "list" | "watch"),
                    "repo" | "release" | "workflow" | "gist" | "label" | "ruleset" => {
                        matches!(*verb, "view" | "list")
                    }
                    // `--show-token` prints it.
                    "auth" => {
                        *verb == "status"
                            && !words.iter().any(|w| *w == "-t" || w.starts_with("--show"))
                    }
                    "search" => true,
                    _ => false,
                }
        }
        _ => false,
    }
}

/// What a tool only reads with, by the words that follow its name.
const ASKED: [(&str, &[&str]); 17] = [
    (
        "npm",
        &[
            "ls",
            "list",
            "ll",
            "la",
            "view",
            "info",
            "show",
            "v",
            "outdated",
            "explain",
            "why",
            "root",
            "prefix",
            "query",
            "search",
            "whoami",
            "ping",
            "help",
            "audit",
            "config get",
            "config list",
            "config ls",
            "pkg get",
            "dist-tag ls",
        ],
    ),
    (
        "pnpm",
        &["ls", "list", "why", "outdated", "audit", "root", "bin"],
    ),
    ("yarn", &["list", "why", "info", "outdated", "audit"]),
    (
        "pip",
        &[
            "list",
            "show",
            "freeze",
            "check",
            "config list",
            "config get",
            "index versions",
        ],
    ),
    (
        "pip3",
        &[
            "list",
            "show",
            "freeze",
            "check",
            "config list",
            "config get",
            "index versions",
        ],
    ),
    (
        "cargo",
        &[
            "tree",
            "metadata",
            "search",
            "info",
            "pkgid",
            "locate-project",
        ],
    ),
    ("go", &["list", "doc", "mod graph", "mod why"]),
    ("gem", &["list", "info", "search", "environment", "which"]),
    (
        "brew",
        &[
            "list", "ls", "info", "search", "outdated", "deps", "uses", "config",
        ],
    ),
    (
        "docker",
        &[
            "ps",
            "images",
            "logs",
            "inspect",
            "version",
            "info",
            "top",
            "stats",
            "port",
            "history",
            "diff",
            "compose ps",
            "compose logs",
            "compose ls",
            "compose top",
            "compose images",
            "compose port",
            "compose version",
            "container ls",
            "container inspect",
            "container logs",
            "container top",
            "container stats",
            "image ls",
            "image inspect",
            "image history",
            "volume ls",
            "volume inspect",
            "network ls",
            "network inspect",
            "context ls",
            "context show",
            "context inspect",
            "system df",
            "system info",
        ],
    ),
    (
        "kubectl",
        &[
            "get",
            "describe",
            "logs",
            "top",
            "explain",
            "version",
            "cluster-info",
            "api-resources",
            "api-versions",
            "config view",
            "config current-context",
            "config get-contexts",
            "config get-clusters",
            "auth can-i",
            "auth whoami",
            "rollout status",
            "rollout history",
        ],
    ),
    (
        "helm",
        &[
            "list", "ls", "status", "history", "get", "search", "show", "version", "env",
        ],
    ),
    (
        "terraform",
        &[
            "version",
            "validate",
            "show",
            "output",
            "providers schema",
            "graph",
            "state list",
            "state show",
            "workspace list",
            "workspace show",
        ],
    ),
    (
        "systemctl",
        &[
            "status",
            "show",
            "cat",
            "is-active",
            "is-enabled",
            "is-failed",
            "list-units",
            "list-unit-files",
            "list-timers",
            "list-sockets",
            "list-dependencies",
        ],
    ),
    (
        "supabase",
        &[
            "status",
            "migration list",
            "projects list",
            "functions list",
            "branches list",
        ],
    ),
    (
        "vercel",
        &[
            "ls",
            "list",
            "inspect",
            "logs",
            "whoami",
            "env ls",
            "domains ls",
        ],
    ),
    ("odnu", &["ls", "turns", "show", "read", "ran", "help"]),
];

/// `docker compose ps`, `npm ls`, `kubectl -n web get pods`: a tool on
/// `ASKED` with words that only ask it.
fn tool_reads(tool: &str, args: &[Tok]) -> bool {
    let Some((_, asked)) = ASKED.iter().find(|(name, _)| *name == tool) else {
        return false;
    };
    let mut texts = vec![tool.to_string()];
    texts.extend(args.iter().map(|t| t.text.clone()));
    let texts = crate::delete::tool_options_moved(&texts).unwrap_or(texts);
    let mut words = texts[1..].iter().map(String::as_str);
    let (first, second) = (words.next().unwrap_or(""), words.next().unwrap_or(""));
    let pair = format!("{first} {second}");
    if !asked.iter().any(|a| *a == first || *a == pair) {
        return false;
    }
    // What makes one of these write after all. `npm audit $x` may be `npm
    // audit fix`.
    let fixes = first == "audit" && args.iter().any(could_be_an_option);
    !fixes
        && !texts[1..].iter().any(|w| {
            does_more(w)
                || matches!(
                    (tool, w.as_str()),
                    ("npm" | "pnpm" | "yarn", "fix" | "--fix")
                        | ("brew", "--fetch-HEAD")
                        | ("docker", "--output")
                        | ("vercel", "--output")
                )
        })
}

/// An option by whose name a tool writes a file, or starts a program or
/// reads a configuration that the line names: `pip --log FILE`, `go list
/// -toolexec CMD`, `cargo --config`, `npm --script-shell`, `kubectl
/// cluster-info dump --output-directory`. `--no-pager` and its kind turn
/// something off.
fn does_more(word: &str) -> bool {
    const NAMED: [&str; 18] = [
        "exec",
        "shell",
        "wrapper",
        "command",
        "cmd",
        "program",
        "python",
        "browser",
        "viewer",
        "editor",
        "pager",
        "script",
        "require",
        "plugin",
        "config",
        "profile",
        "http",
        "output-dir",
    ];
    if !word.starts_with('-') {
        return false;
    }
    let name = word.trim_start_matches('-');
    let name = name.split('=').next().unwrap_or(name).to_ascii_lowercase();
    !name.starts_with("no-")
        && (NAMED.iter().any(|n| name.contains(n))
            || name.contains("log") && !name.contains("level")
            || matches!(name.as_str(), "mod" | "modfile" | "git"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each part of the line on its own, none of them inside another.
    fn parts(line: &str) -> Vec<(String, bool)> {
        crate::shell::split_segments_deep(line)
            .iter()
            .map(|s| (s.to_string(), changes_nothing(s)))
            .collect()
    }

    fn all(line: &str) -> bool {
        let parts = parts(line);
        !parts.is_empty() && parts.iter().all(|(_, nothing)| *nothing)
    }

    fn nothing(lines: &[&str]) {
        for l in lines {
            assert!(all(l), "{l}: {:?}", parts(l));
        }
    }

    fn something(lines: &[&str]) {
        for l in lines {
            assert!(!all(l), "{l}: {:?}", parts(l));
        }
    }

    #[test]
    fn what_steers_the_shell_changes_nothing() {
        nothing(&[
            "true",
            ":",
            "wait",
            "wait %1 %2",
            "exit $?",
            "break 2",
            "return 1",
            "cd src",
            "set -e",
            "set -euo pipefail",
            "set +x",
            "set -- a b",
            "set -a",
            "set -ae",
            "set -o allexport",
            "unset T n",
            "timeout 5 true",
            ")",
            "} | cat",
            "read -r line",
            "read -p 'name? ' name",
            "read -a words",
            "unset 'row[2]'",
            "jobs -l",
            "wait -n",
            "((n++))",
            "(( n < 10 && m > 1 ))",
            "((n = 1 << 2))",
            "((n = $(date +%s) - start))",
            "let n++",
            "let 'n = n + 1' m=2",
        ]);
        something(&[
            "wait -n -p PATH",
            "jobs -x ./deploy.sh",
            "read $name",
            "read 'a[$(rm x)]'",
            "unset 'a[$(rm x)]'",
            "unset -f f",
            "} > notes.md",
            "((PATH = 1))",
            "((reboot))",
            "((rm x))",
            "let PATH=1",
            "let 'a[$(rm x)]'",
            "set -k",
            "set -ek",
            "read PATH",
            "read -a GIT_X",
            "trap 'rm -rf x' EXIT",
            "eval x",
            "unset PATH",
            "unset $x",
            "unset T PATH",
            "shopt -s expand_aliases",
            "> notes.md",
        ]);
    }

    #[test]
    fn an_assignment_changes_nothing_but_for_what_others_look_at() {
        nothing(&[
            "T='Co-Authored-By: A <a@b>'",
            "S=/tmp/x",
            "U=$BASE",
            "a=1 b=\"two words\"",
            "n+=1",
            "list=(one 'two three' $(ls))",
            "row[2]=x",
            "local n=1 m",
            "sha=$(git rev-parse HEAD)",
            "x=\"$(cat \"a b\" | wc -l) lines\"",
            "x=`date +%s`",
        ]);
        something(&[
            "PATH=/tmp/x:$PATH",
            "path=/tmp/x",
            "LD_PRELOAD=./x.so",
            "GIT_SSH_COMMAND='sh x'",
            "BASH_ENV=./x.sh",
            "NODE_OPTIONS='--require ./x.js'",
            "PS4='$(rm x)'",
            "a=1 PAGER=./x",
            "a=1 ./build.sh",
            "x= rm y",
            "a = 1",
            "1a=2",
            "a['$(rm x)']=1",
            "GH_PAGER=./x",
        ]);
        // What the value runs is a part of its own.
        assert!(parts("x=$(rm notes.md)")
            .iter()
            .any(|(t, n)| t == "rm notes.md" && !n));
        let cut = parts("pid=$(ss -ltnp 2>/dev/null | grep ':3000 ' | cut -d= -f2)");
        assert!(cut.iter().all(|(_, n)| *n), "{cut:?}");
        let cut = parts("pid=$(rm x | grep y)");
        assert!(cut.iter().any(|(t, n)| t == "rm x" && !n), "{cut:?}");
    }

    #[test]
    fn a_program_that_only_reads_and_the_options_that_make_it_write() {
        nothing(&[
            "sort",
            "sort -u a.txt",
            "sort -t: -k2,2n a b",
            "sort -- -o",
            "uniq -c",
            "uniq a",
            "tail",
            "ss -ltnp",
            "readlink -f a",
            "file a.png",
            "tree -L 2",
            "rg -n TODO src",
            "fd -e rs",
            "find . -name '*.rs' -newer a",
            "date",
            "date -u +%s",
            "date -d yesterday +%F",
            "hostname",
            "ip addr",
            "ip -4 addr show",
            "kill -0 123",
            "xxd a",
            "base64 -d a",
            "ps aux",
            "LC_ALL=C sort a",
            "timeout 5 sort a",
            "time sort a",
            "xargs wc -l",
            "xargs -n1 basename",
            "node --version",
            "python3 -V",
            "go version",
            "ls | sort | uniq -c",
            "sort a > /dev/null 2>&1",
            "ip -br a",
            "time -p sort a",
        ]);
        something(&[
            "sort -o a b",
            "sort -uo a b",
            "sort --output=a b",
            "sort --ou a b",
            "sort --compress-program=./x a",
            "sort $x",
            "sort *",
            "uniq a b",
            "ss -K dst x",
            "file -C -m a",
            "tree -o out",
            "rg --pre ./x a",
            "fd -x rm",
            "fd . -X rm",
            "find . -delete",
            "find . -exec rm {} +",
            "find . -fprintf out x",
            "find $x",
            "date -s 12:00",
            "date 01011200",
            "hostname new",
            "ip link set eth0 down",
            "ip route add x",
            "kill 123",
            "kill -9 123",
            "xxd -r a b",
            "xxd a b",
            "./sort a",
            "/tmp/sort a",
            "xargs sort",
            "xargs rm",
            "PAGER=./x sort a",
            "sudo sort a",
            "printf -v PATH x",
            "node x.js",
            "python3 -V x.py",
            "curl -v",
            "make -v",
            "python3 -v",
            "sort a > b",
            "cat a >> b",
            "ls 2> err.txt",
            "ip -b a",
            "ip -batch a",
            "command time -o out sort a",
            "[[ 'a[$(rm x)]' -eq 0 ]]",
            "npx sort a",
            "watch ls",
        ]);
    }

    #[test]
    fn sed_and_awk_by_what_their_programs_do() {
        nothing(&[
            "sed 's/a/b/' x",
            "sed -n 1,20p x",
            "sed -e 's/=.*/=…/' .env",
            "sed 's/a/b/' \"x/$f\"",
            "awk '{print $1}'",
            "awk -F: '$3 > 1000 {print $1}' /etc/passwd",
            "awk 'NR==1 || /a|b/ {print \"->\", $2}' x",
            "awk 'NR>1{print $1}'",
            "awk -v n=2 '$1 >= n' x",
            "awk '{s+=$1/2} END {print s}' x",
            "awk '{print $1,\n  $2}' x",
            "awk '/a/ &&\n /b/ {print}' x",
        ]);
        something(&[
            "sed -i 's/a/b/' x",
            "sed -n 'w out' x",
            "sed 's/a/b/w out' x",
            "sed '1e rm x' x",
            "sed -f x.sed y",
            "sed \"$script\" x",
            "sed 's/a/b/' $f",
            "awk '{print > \"out\"}' x",
            "awk '{print $1 > $2}' x",
            "awk '{print | \"sh\"}' x",
            "awk 'BEGIN{system(\"rm x\")}'",
            "awk '\"date\" | getline x'",
            "awk -f x.awk y",
            "awk \"$p\" x",
            "awk -i inplace '{print}' x",
            "awk '@load \"x\"' y",
            "awk '{print \"a' x",
            "awk '{print $1,\n  $2 > \"out\"}' x",
            "awk '{print $1 ||\n  $2 > \"out\"}' x",
            "awk '{printf(\"%s\",\n  $2) > \"out\"}' x",
            "awk '{n++ / 2; print > \"out\"; x = 1 / 2}' x",
            "awk '{print /#/ ? 1 : 0 > \"out\"}' x",
        ]);
    }

    #[test]
    fn git_and_the_tools_by_what_they_are_asked() {
        nothing(&[
            "git reflog -8 --date=iso",
            "git reflog show HEAD",
            "git worktree list",
            "git merge-base --is-ancestor a b",
            "git grep -n x -- src",
            "git -C ../x ls-tree -r HEAD",
            "git --no-pager log -1",
            "git stash list",
            "git branch -avv",
            "git branch --show-current",
            "git tag",
            "git tag -l 'v*'",
            "git remote -v",
            "git config --get user.name",
            "npm ls next",
            "npm view next versions --json",
            "npm audit --json",
            "pnpm why x",
            "docker compose ps",
            "docker logs -f web",
            "kubectl -n web get pods",
            "gh api repos/a/b/commits/c/status --jq .state",
            "gh pr checks 3",
            "gh repo view a/b",
            "gh run list",
            "odnu ls",
            "odnu read t5 --lines 40",
            "terraform state list",
            "supabase migration list --db-url x",
            "systemctl status x --no-pager",
            "docker inspect --format '{{.Id}}' web",
            "docker logs \"$id\"",
            "odnu turns \"$id\" | tail -40",
            "supabase migration list --db-url \"$url\"",
            "docker ps --format \"{{.Names}}\"",
            "terraform providers schema -json",
            "go list -m -json all",
            "pip list --outdated",
            "kubectl cluster-info",
            "gh auth status",
        ]);
        something(&[
            "git reflog expire --all",
            "git reflog delete x",
            "git worktree add x",
            "git stash",
            "git stash drop",
            "git branch x",
            "git branch -D x",
            "git tag v1",
            "git tag -d v1",
            "git remote add a b",
            "git remote prune a",
            "git grep -O./x y",
            "git grep -nO y",
            "git log --output=x",
            "git diff --ext-diff",
            "git config a b",
            "git config --unset a",
            "git push",
            "git fetch",
            "git commit -m x",
            "git add x",
            "git x",
            "git log $x",
            "git grep --op=./x y",
            "git ls-remote --upload-pack=./x .",
            "gh auth status -t",
            "gh auth status --show-token",
            "npm audit $x",
            "npm ls --script-shell=./x",
            "npm help x --viewer=browser --browser=./x",
            "npm ls --logs-dir=x",
            "pip list --log out",
            "pip --python ./x list",
            "go list -toolexec=./x -export ./...",
            "go list -mod=mod ./...",
            "cargo metadata --config x.toml",
            "terraform providers lock",
            "terraform providers mirror out",
            "kubectl cluster-info dump --output-directory=out",
            "npm audit fix",
            "npm audit --fix",
            "npm install",
            "npm run ls",
            "npm config set a b",
            "docker rm x",
            "docker compose down",
            "docker compose up",
            "kubectl delete pod x",
            "kubectl -n web delete pod x",
            "kubectl apply -f x",
            "gh api repos/a/b -X DELETE",
            "gh api repos/a/b -f x=1",
            "gh api graphql",
            "gh api $x",
            "gh repo delete a/b",
            "gh pr merge 3",
            "gh pr view 3 --web",
            "odnu redo t5 40",
            "odnu run x",
            "terraform apply",
            "supabase db push",
            "supabase migration new x",
            "systemctl stop x",
        ]);
    }
}
