//! Parameter expansion, as the shell computes it, for the values the gate
//! knows: what a line assigns to its variables, and the home.
//!
//! A shell hands a command one value for `${T:-/x}`, `${T%.bak}` or zsh's
//! `$T:r`, and which one depends on the variable and on the shell. Until
//! 0.29.0 the gate read such a word as its variable alone, or as the word
//! after its operator: `T=~/.ssh/authorized_keys; echo x >> ${T:-/x}`,
//! `echo x >> ${NOPE:-~/.ssh/authorized_keys}`, `echo x > ${HOME%/}/.npmrc`
//! and `declare T=~/.bashrc; echo x >> $T` were writes to a path no rule
//! named, allowed by `echo *` or asked in enforce mode and run in observe
//! mode, where the same files named plainly are refused on the floor (from
//! v0.15.0; measured Dec 17, 2026, release by release).
//!
//! `expand` puts each expansion's value in, the way the reading being judged
//! (`shell::Reading`) computes it:
//!
//! - a variable the line assigns (`bindings`) is computed: the default,
//!   assignment, error and alternative forms, prefix and suffix removal,
//!   replacement, substrings, case, `@` transforms, length, indirection,
//!   arrays and positional parameters, as bash computes them, and under
//!   `Reading::Zsh` as zsh does where it differs (its modifiers, as in
//!   `$T:r`, its subscripts and arrays, a literal `&`);
//! - the home (`$HOME`, `$USERPROFILE`) is set, and each form that can give
//!   its value back is read as the home;
//! - any other variable is set and unknown, so `${X:+w}` is `w` and the rest
//!   stay as written, and under `Reading::Unset` it is unset: `${X:-w}` is
//!   `w` and `$X` is nothing.
//!
//! A form the gate does not compute for a value it knows (an extglob
//! pattern, arithmetic past integers and lengths, zsh's flags) is not
//! guessed: `Expanded::uncomputed` names it, and the policy refuses the line
//! in every mode.

use crate::shell::Reading;

/// What `expand` made of a text.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Expanded {
    pub text: String,
    /// The first expansion of a value the gate knows that it did not
    /// compute, as written.
    pub uncomputed: Option<String>,
    /// What the expansions assigned (`${X:=w}` where `X` is unset or empty),
    /// in order.
    pub assigned: Vec<(String, String)>,
}

/// An array's value, as a binding holds it: this mark, then its elements
/// joined by `ELEMENT`. Private-use characters, which no line types.
pub(crate) const ARRAY: char = '\u{e012}';
pub(crate) const ELEMENT: char = '\u{e011}';
/// The value of a variable a line assigns with something the gate does not
/// compute from words it can read (`printf -v T '%(%F)T'`): any use of it
/// is an expansion not computed.
pub(crate) const UNREAD: char = '\u{e010}';

/// The value of a loop's variable in its body, where the line reads a name
/// nobody set as empty (`Reading::Unset`) and the loop's words are not all
/// written out (`in_the_body`): not known, and not empty either. `for d in
/// $(ls); do mv $d/* out/; done` was refused as `mv /* out/`, which it never
/// runs. What it reads is written `${d:?}`, which says the same to the shell
/// and to a segment that is read again on its own.
pub(crate) const GIVEN: char = '\u{e013}';

/// The variable a `for` loop gives a value in every round, when none of its
/// words can be empty: an unquoted one that is does not run a round, a
/// quoted one with an expansion in it may be, and so may an alternative left
/// out of a `{,a}` in zsh.
pub(crate) fn never_empty(header: &str) -> Option<String> {
    let mut words = header.split_whitespace();
    if words.next() != Some("for") {
        return None;
    }
    let name = words.next().filter(|n| is_name(n))?;
    if words.next() != Some("in") {
        return None;
    }
    let list = words.collect::<Vec<_>>().join(" ");
    let empty = ["\"\"", "''", "{,", ",}", ",,"]
        .iter()
        .any(|e| list.contains(e));
    let may_be = list.contains('"') && list.contains(['$', '`']);
    (!list.is_empty() && !empty && !may_be).then(|| name.to_string())
}

/// What the variable of a `for` loop whose words are `header` holds in its
/// body where a name nobody set reads as empty (`Reading::Unset`): the last
/// of its words where each is written out as it is (`for d in a b`), which
/// is also what the shell leaves in it, and otherwise `GIVEN`. A loop over
/// `src` deletes `src`, and nothing that is not known.
pub(crate) fn in_the_body(header: &str) -> String {
    let words: Vec<&str> = header.split_whitespace().skip(3).collect();
    let plain = |w: &&str| {
        w.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-/+@%:=,".contains(c))
    };
    match words.last() {
        Some(last) if words.iter().all(plain) => last.to_string(),
        _ => GIVEN.to_string(),
    }
}

/// Variables a shell sets for itself. Under `Reading::Unset` they stay set:
/// the reading is about what the line leaves to its caller.
const SHELL_SETS: &[&str] = &[
    "PWD",
    "OLDPWD",
    "PATH",
    "SHELL",
    "USER",
    "LOGNAME",
    "IFS",
    "PPID",
    "UID",
    "EUID",
    "RANDOM",
    "SECONDS",
    "LINENO",
    "SHLVL",
    "HOSTNAME",
    "HOSTTYPE",
    "OSTYPE",
    "MACHTYPE",
    "BASH",
    "BASH_VERSION",
    "BASHPID",
    "ZSH_VERSION",
    "TERM",
];

/// Whether a shell has a value for `name` that no line gave it.
pub(crate) fn is_always_set(name: &str) -> bool {
    SHELL_SETS.contains(&name) || is_home_name(name) || name == "CDPATH"
}

/// The variables that hold the home directory, as `policy::home_variable_rest`
/// reads them.
fn is_home_name(name: &str) -> bool {
    name == "HOME" || name == "USERPROFILE"
}

fn is_name(s: &str) -> bool {
    let mut c = s.chars();
    c.next()
        .is_some_and(|f| f.is_ascii_alphabetic() || f == '_')
        && c.all(|x| x.is_ascii_alphanumeric() || x == '_')
}

/// Which shell's arithmetic and semantics a reading computes with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shell {
    Bash,
    Zsh,
}

/// `text` with every parameter expansion whose value the reading knows put
/// in (see the module), and with the shell's own names for a folder
/// (`folders`). Single quotes keep their text, as does a backslash and what
/// follows it.
pub(crate) fn expand(text: &str, bindings: &[(String, String)]) -> Expanded {
    expand_as(text, bindings, Substitutions::Kept, false).0
}

/// `expand`, with what a substitution prints in its place where the gate
/// can work it out (`folders::printed`): for the words a command acts on,
/// and not for the text its rules are matched against.
pub(crate) fn expand_printed(text: &str, bindings: &[(String, String)]) -> Expanded {
    expand_as(text, bindings, Substitutions::Printed, false).0
}

/// `expand_printed`, of a path whose quotes have been read: where a
/// redirection writes.
pub(crate) fn expand_path(path: &str, bindings: &[(String, String)]) -> Expanded {
    expand_as(path, bindings, Substitutions::Printed, true).0
}

/// What `expand_as` makes of a substitution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Substitutions<'a> {
    /// Nothing: it stays as written.
    Kept,
    /// What it prints, where that is known.
    Printed,
    /// The same, and otherwise the name its value is given to, as one whose
    /// value is not known.
    Named(&'a str),
}

/// `expand`, and whether a substitution in `text` prints what the gate does
/// not know.
fn expand_as(
    text: &str,
    bindings: &[(String, String)],
    substitutions: Substitutions,
    a_path: bool,
) -> (Expanded, bool) {
    let reading = crate::shell::current_reading();
    if !text.contains(['$', '~', '`']) {
        let text = text.to_string();
        return (
            Expanded {
                text,
                ..Expanded::default()
            },
            false,
        );
    }
    let mut cx = Cx {
        bindings,
        shell: if reading == Reading::Zsh {
            Shell::Zsh
        } else {
            Shell::Bash
        },
        unset: reading == Reading::Unset,
        home: crate::delete::home_dir().map(|h| h.to_string_lossy().to_string()),
        uncomputed: None,
        assigned: Vec::new(),
        concrete_values: false,
        substitutions,
        unprinted: false,
        a_path,
        quoted: a_path,
        whole: false,
    };
    let out = cx.walk(text, 0);
    let expanded = Expanded {
        text: out,
        uncomputed: cx.uncomputed,
        assigned: cx.assigned,
    };
    (expanded, cx.unprinted)
}

/// What the expansion `form` (`${f%.txt}`, `${f/src/dist}`) is where the
/// variable `name` holds `value`; `None` where it is not worked out, or
/// reads something else as well.
pub(crate) fn of_value(form: &str, name: &str, value: &str) -> Option<String> {
    let e = expand(form, &[(name.to_string(), value.to_string())]);
    let own = |c: char| value.contains(c) || !e.text.contains(c);
    let known = e.uncomputed.is_none() && !e.text.contains(['$', '`']);
    (known && ['"', '\'', '\\'].into_iter().all(own)).then_some(e.text.clone())
}

/// Does `line` hold something zsh reads differently from bash: an
/// expansion of a value a line can assign with a modifier (`$T:r`,
/// `${T:h}`), a subscript, a flag, an array, or a replacement with `&` in
/// it, a `local`, or a pipeline whose last command could move the shell or
/// assign?
/// Only such a line has a zsh reading of its own.
pub(crate) fn zsh_differs(line: &str) -> bool {
    // zsh runs a pipeline's last command in this shell: a `cd`, a `read`
    // or a group there stays.
    if line.contains('|')
        && ["cd ", "pushd", "{", "read", "mapfile", "readarray", "="]
            .iter()
            .any(|w| line.contains(w))
    {
        return true;
    }
    if !line.contains('$') || !line.contains('=') {
        return false;
    }
    if line.contains("=(") || line.contains("${(") || line.contains("declare -a") {
        return true;
    }
    // Outside a function `local` assigns in zsh and is an error in bash.
    if line.contains("local ") {
        return true;
    }
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '$' {
            let mut j = i + 1;
            let braced = chars.get(j) == Some(&'{');
            if braced {
                j += 1;
            }
            let from = j;
            while chars
                .get(j)
                .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_')
            {
                j += 1;
            }
            if j > from {
                match (chars.get(j), chars.get(j + 1)) {
                    (Some(':'), Some(c)) if c.is_ascii_alphabetic() || *c == '&' => return true,
                    (Some('['), _) => return true,
                    (Some('/'), _) if braced => {
                        let end = chars[j..].iter().position(|c| *c == '}').map(|p| j + p);
                        if end.is_some_and(|e| chars[j..e].contains(&'&')) {
                            return true;
                        }
                    }
                    _ => {}
                }
            }
        }
        i += 1;
    }
    false
}

/// Does `line` hold an expansion whose value differs when the variables it
/// names are unset? Every expansion of a variable a shell does not set for
/// itself does.
pub(crate) fn unset_differs(line: &str) -> bool {
    let chars: Vec<char> = line.chars().collect();
    chars
        .windows(2)
        .any(|w| w[0] == '$' && (w[1] == '{' || w[1].is_ascii_alphanumeric() || w[1] == '_'))
}

/// A value an expansion reads.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Val {
    Known(String),
    Array(Vec<String>),
    /// The home, by the name it was written with.
    Home(String),
    Unknown,
    Unset,
}

/// What an expansion became.
enum Out {
    /// This text, computed.
    Text(String),
    /// The expansion as written.
    Keep,
    /// Not computed for a value the gate knows.
    Uncomputed,
}

struct Cx<'a> {
    bindings: &'a [(String, String)],
    shell: Shell,
    unset: bool,
    home: Option<String>,
    uncomputed: Option<String>,
    assigned: Vec<(String, String)>,
    /// Inside a pattern, a replacement or arithmetic, where a value is
    /// compared and not read back as a word: as the shell holds it.
    concrete_values: bool,
    substitutions: Substitutions<'a>,
    /// Whether one of them prints what is not known.
    unprinted: bool,
    /// Whether the text is a path with its quotes read, and no words.
    a_path: bool,
    /// Whether the expansion being read stands between double quotes, and
    /// whether its value is one word without them (`is_whole`).
    quoted: bool,
    whole: bool,
}

/// How deep an expansion inside an expansion's word is followed: past this
/// one is not computed.
const MOST_DEPTH: usize = 8;

impl Cx<'_> {
    /// The walk: quotes, backslashes and expansions, as the shell reads them.
    fn walk(&mut self, text: &str, depth: usize) -> String {
        let chars: Vec<char> = text.chars().collect();
        let mut out = String::with_capacity(text.len());
        let mut single = false;
        let mut double = false;
        // Where a substitution ends that prints what is not known: it stays
        // as written, and so do the ones in it.
        let mut unknown_to = 0;
        let mut i = 0;
        while i < chars.len() {
            let c = chars[i];
            if single {
                if c == '\'' {
                    single = false;
                }
                out.push(c);
                i += 1;
                continue;
            }
            match c {
                '\\' if i + 1 < chars.len() => {
                    out.push(c);
                    out.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                '\'' if !double => {
                    single = true;
                    out.push(c);
                }
                '"' => {
                    double = !double;
                    out.push(c);
                }
                '$' | '`' | '~' => {
                    let was = (self.quoted, self.whole);
                    self.quoted = double || self.a_path;
                    self.whole = self.is_whole(&out);
                    let inner = match self.substitutions {
                        Substitutions::Kept => None,
                        _ if i < unknown_to => None,
                        _ => substituted(&chars, i),
                    };
                    let (piece, end) = match inner {
                        Some((inner, end)) => match self.printed(&inner, depth) {
                            Some(piece) => (piece, end),
                            None => {
                                unknown_to = end;
                                (c.to_string(), i + 1)
                            }
                        },
                        None if c == '$' => self.expansion(&chars, i, &out, double, depth),
                        None if c == '~' && !double && word_starts(&out) => self.tilde(&chars, i),
                        None => (c.to_string(), i + 1),
                    };
                    (self.quoted, self.whole) = was;
                    out.push_str(&piece);
                    i = end;
                    continue;
                }
                _ => out.push(c),
            }
            i += 1;
        }
        out
    }

    /// Whether a value behind `before` is one word whatever blanks it has:
    /// to zsh each is, and to bash what a name is given (`D=$PWD/x`).
    fn is_whole(&self, before: &str) -> bool {
        let word = before.rsplit(char::is_whitespace).next().unwrap_or("");
        self.shell == Shell::Zsh || assignment_word(word).is_some()
    }

    /// The `~` that starts a word at `chars[at]`, with the name behind it:
    /// the home where the line gives `HOME` a value of its own, the shell's
    /// folder and the one before it (`~+`, `~-`), and `~me` as `~`.
    fn tilde(&self, chars: &[char], at: usize) -> (String, usize) {
        let ends = |c: &char| c.is_whitespace() || "/:;|&()<>\"'\\".contains(*c);
        let to = chars[at + 1..].iter().position(ends);
        let end = to.map_or(chars.len(), |n| at + 1 + n);
        let name: String = chars[at + 1..end].iter().collect();
        // No shell cuts what a `~` stands for at a blank.
        let known = |name: &str| match self.lookup(name) {
            Val::Known(v) if !v.contains(UNREAD) => {
                let v = self.placed(&v, true);
                Some(crate::folders::spelled(&v, self.quoted, true))
            }
            _ => None,
        };
        let folder = match name.as_str() {
            "" => known("HOME"),
            "+" => known("PWD"),
            "-" => known("OLDPWD"),
            own if crate::folders::account().as_deref() == Some(own) => Some("~".to_string()),
            _ => None,
        };
        match folder {
            Some(folder) => (folder, end),
            None => ("~".to_string(), at + 1),
        }
    }

    /// What a substitution that runs `inner` is in the text, where the
    /// reading puts anything in its place.
    fn printed(&mut self, inner: &str, depth: usize) -> Option<String> {
        if depth >= MOST_DEPTH {
            return None;
        }
        // What it assigns, and what is not computed in it, stays in there.
        let (assigned, uncomputed) = (self.assigned.len(), self.uncomputed.clone());
        let holds = std::mem::replace(&mut self.substitutions, Substitutions::Printed);
        let unprinted = self.unprinted;
        let line = self.walk(inner, depth + 1);
        self.assigned.truncate(assigned);
        self.uncomputed = uncomputed;
        self.substitutions = holds;
        self.unprinted = unprinted;
        let at = match self.lookup(crate::folders::AT) {
            Val::Known(at) => Some(at),
            _ => None,
        };
        let text = crate::folders::printed(&line, at.as_deref().map(std::path::Path::new))
            .filter(|text| !text.contains(['$', '`', '"', '\\']));
        if let Some(text) = text {
            return Some(self.spelled(text));
        }
        self.unprinted = true;
        match holds {
            Substitutions::Named(name) => Some(format!("${{{name}}}")),
            _ => None,
        }
    }

    /// The expansion at `chars[at]`, which is a `$`: what it becomes, and
    /// where it ends. `before` is the text it follows, for where a word
    /// starts.
    fn expansion(
        &mut self,
        chars: &[char],
        at: usize,
        before: &str,
        double: bool,
        depth: usize,
    ) -> (String, usize) {
        let starts_word = word_starts(before);
        match chars.get(at + 1) {
            Some('{') => {
                let Some(end) = crate::scan::brace_end(chars, at + 1, double) else {
                    return ("$".to_string(), at + 1);
                };
                let raw: String = chars[at..end].iter().collect();
                let inner: String = chars[at + 2..end - 1].iter().collect();
                let out = match Braced::parse(&inner) {
                    Some(b) => self.braced(&b, starts_word, double, depth),
                    None => Out::Keep,
                };
                (self.settle(out, raw), end)
            }
            Some(c) if c.is_ascii_alphabetic() || *c == '_' => {
                let mut j = at + 1;
                while chars
                    .get(j)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_')
                {
                    j += 1;
                }
                let name: String = chars[at + 1..j].iter().collect();
                let raw: String = chars[at..j].iter().collect();
                let val = self.lookup(&name);
                // zsh reads a subscript and modifiers after a name without
                // braces: `$T[2]`, `$T:r`.
                if self.shell == Shell::Zsh && matches!(val, Val::Known(_) | Val::Array(_)) {
                    if let Some((piece, end)) =
                        self.zsh_unbraced(chars, j, &val, starts_word, double)
                    {
                        let raw: String = chars[at..end].iter().collect();
                        return (self.settle(piece, raw), end);
                    }
                }
                let out = self.plain(&val, &name, starts_word, double);
                (self.settle(out, raw), j)
            }
            Some(c) if c.is_ascii_digit() => {
                let name = c.to_string();
                let raw: String = chars[at..at + 2].iter().collect();
                let val = self.lookup(&name);
                let out = self.plain(&val, &name, starts_word, double);
                (self.settle(out, raw), at + 2)
            }
            Some(c @ ('@' | '*')) => {
                let raw: String = chars[at..at + 2].iter().collect();
                let val = self.lookup("@");
                let out = match val {
                    Val::Array(items) => Out::Text(join(&items, *c == '@', double)),
                    Val::Unset => Out::Text(String::new()),
                    _ => Out::Keep,
                };
                (self.settle(out, raw), at + 2)
            }
            Some('#') => {
                let raw = "$#".to_string();
                let out = match self.lookup("@") {
                    Val::Array(items) => Out::Text(items.len().to_string()),
                    _ => Out::Keep,
                };
                (self.settle(out, raw), at + 2)
            }
            _ => ("$".to_string(), at + 1),
        }
    }

    /// `out` as text, with `raw` where it is kept or not computed.
    fn settle(&mut self, out: Out, raw: String) -> String {
        match out {
            Out::Text(t) => t,
            Out::Keep => raw,
            Out::Uncomputed => {
                if self.uncomputed.is_none() {
                    self.uncomputed = Some(raw.clone());
                }
                raw
            }
        }
    }

    /// `walk`, with each value put in as the shell holds it.
    fn concrete_walk(&mut self, text: &str, depth: usize) -> String {
        let was = std::mem::replace(&mut self.concrete_values, true);
        let out = self.walk(text, depth);
        self.concrete_values = was;
        out
    }

    /// The value of `name`: what the line assigned, the home, or unknown.
    fn lookup(&self, name: &str) -> Val {
        let found = self
            .assigned
            .iter()
            .rev()
            .chain(self.bindings.iter().rev())
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone());
        if let Some(v) = found {
            if v.starts_with(GIVEN) {
                return Val::Unknown;
            }
            if let Some(rest) = v.strip_prefix(ARRAY) {
                let items: Vec<String> = if rest.is_empty() {
                    Vec::new()
                } else {
                    rest.split(ELEMENT).map(String::from).collect()
                };
                return Val::Array(items);
            }
            return Val::Known(v);
        }
        if name.len() == 1 || name.chars().all(|c| c.is_ascii_digit()) {
            // A positional parameter, from what `set --` gave the line.
            if let Ok(n) = name.parse::<usize>() {
                if n > 0 {
                    if let Val::Array(items) = self.lookup("@") {
                        return items
                            .get(n - 1)
                            .cloned()
                            .map_or(Val::Known(String::new()), Val::Known);
                    }
                }
            }
        }
        if is_home_name(name) {
            return Val::Home(name.to_string());
        }
        // A folder the environment names (`$TMPDIR`), which the harness gives
        // the gate as it gives it the shell.
        if let Some(folder) = crate::folders::given(name).filter(|_| !self.unset) {
            return Val::Known(folder);
        }
        if self.unset
            && !SHELL_SETS.contains(&name)
            && (is_name(name) || name.chars().all(|c| c.is_ascii_digit()) || name == "@")
        {
            return Val::Unset;
        }
        Val::Unknown
    }

    /// Is `name` a loop's variable the line reads in the loop's body
    /// (`GIVEN`)?
    fn given(&self, name: &str) -> bool {
        let last = self.bindings.iter().rev().find(|(n, _)| n == name);
        last.is_some_and(|(_, v)| v.starts_with(GIVEN))
    }

    /// `$NAME` with nothing after it the shell reads: its value.
    fn plain(&mut self, val: &Val, name: &str, starts_word: bool, double: bool) -> Out {
        match val {
            Val::Known(v) if v.contains(UNREAD) => Out::Uncomputed,
            Val::Known(v) => Out::Text(self.put(v, starts_word)),
            Val::Array(items) => match (self.shell, items.len()) {
                (Shell::Bash, _) => {
                    Out::Text(self.put(items.first().map_or("", String::as_str), starts_word))
                }
                (Shell::Zsh, _) => Out::Text(join(items, true, double)),
            },
            // Behind other text it is a part of a path, and no home.
            Val::Home(_) => match self.home.clone().filter(|_| !starts_word) {
                Some(home) => Out::Text(self.spelled(home)),
                None => Out::Keep,
            },
            Val::Unset => Out::Text(String::new()),
            Val::Unknown if self.given(name) => Out::Text(format!("${{{name}:?}}")),
            Val::Unknown => Out::Keep,
        }
    }

    /// A value put where an expansion stood: a `~` the shell turned into the
    /// home when the value was assigned is the home wherever it lands, and
    /// only at the start of a word does the walk read it so.
    fn placed(&self, v: &str, starts_word: bool) -> String {
        if self.concrete_values {
            return self.concrete(v);
        }
        if starts_word || !(v == "~" || v.starts_with("~/") || v.starts_with("~\\")) {
            return v.to_string();
        }
        match &self.home {
            Some(h) => format!("{}{}", h.trim_end_matches(['/', '\\']), &v[1..]),
            None => v.to_string(),
        }
    }

    /// A value of the line's put where an expansion stood, as one that a
    /// character in it cannot end (`folders::spelled`).
    fn put(&self, v: &str, starts_word: bool) -> String {
        self.spelled(self.placed(v, starts_word))
    }

    fn spelled(&self, text: String) -> String {
        if self.concrete_values {
            return text;
        }
        crate::folders::spelled(&text, self.quoted, self.whole)
    }

    /// The value as the shell holds it, to compute with: the home put in for
    /// a `~` or a home variable it starts with.
    fn concrete(&self, v: &str) -> String {
        let Some(h) = &self.home else {
            return v.to_string();
        };
        let h = h.trim_end_matches(['/', '\\']);
        if v == "~" {
            return h.to_string();
        }
        if let Some(rest) = v.strip_prefix('~').filter(|r| r.starts_with(['/', '\\'])) {
            return format!("{h}{rest}");
        }
        if let Some(rest) = crate::policy::home_variable_rest(v) {
            if !rest.contains('$') {
                return format!("{h}{rest}");
            }
        }
        v.to_string()
    }

    /// The text an operator's word becomes: its expansions put in, its
    /// quotes kept for the walk that reads the line.
    fn word(&mut self, w: &str, starts_word: bool, depth: usize) -> Option<String> {
        if depth >= MOST_DEPTH {
            return None;
        }
        let read = self.walk(w, depth + 1);
        // A `~` that starts the word is the home to the shell, wherever the
        // expansion stands.
        Some(self.placed(&read, starts_word))
    }

    /// `${...}`.
    fn braced(&mut self, b: &Braced, starts_word: bool, double: bool, depth: usize) -> Out {
        // zsh's flags: `${(U)T}`, `${(P)V}`. bash refuses the word.
        if let Some(flags) = &b.flags {
            return self.zsh_flags(flags, b, starts_word);
        }
        if b.names {
            // `${!prefix*}`: names of variables, never a path the line wrote.
            return Out::Keep;
        }
        if b.op == Op::Malformed {
            // `${rows.length}`: a bad substitution to every shell, which
            // runs no command that holds one. JavaScript in a heredoc does.
            return Out::Keep;
        }
        let mut val = self.lookup(&b.name);
        if b.indirect {
            if self.shell == Shell::Zsh {
                return Out::Keep;
            }
            val = match val {
                Val::Known(v)
                    if is_name(&v) || v.chars().all(|c| c.is_ascii_digit()) && !v.is_empty() =>
                {
                    self.lookup(&v)
                }
                Val::Known(v) if v.contains(UNREAD) => return Out::Uncomputed,
                Val::Known(_) => return Out::Keep,
                Val::Array(_) => return Out::Uncomputed,
                Val::Home(_) => return Out::Keep,
                Val::Unset => Val::Unset,
                Val::Unknown => return Out::Keep,
            };
        }
        if let Val::Known(v) = &val {
            if v.contains(UNREAD) {
                return Out::Uncomputed;
            }
        }
        // A subscript picks what the operator works on.
        let items: Option<Vec<String>> = match &b.subscript {
            None => None,
            Some(sub) => match self.subscripted(&val, sub) {
                Sub::Items(items) => Some(items),
                Sub::One(v) => {
                    val = v;
                    None
                }
                Sub::Keep => return Out::Keep,
                Sub::Uncomputed => return Out::Uncomputed,
            },
        };
        if b.length {
            return match (&val, &items) {
                (_, Some(items)) => Out::Text(items.len().to_string()),
                (Val::Known(v), None) => Out::Text(self.concrete(v).chars().count().to_string()),
                (Val::Array(a), None) if self.shell == Shell::Zsh => Out::Text(a.len().to_string()),
                (Val::Array(a), None) => {
                    Out::Text(a.first().map_or(0, |v| v.chars().count()).to_string())
                }
                (Val::Unset, None) => Out::Text("0".into()),
                _ => Out::Keep,
            };
        }
        if let Some(items) = items {
            // Each element on its own, as the shell applies an operator to
            // `${A[@]}`.
            let mut each = Vec::new();
            for item in items {
                match self.operate(&b.op, Val::Known(item), &b.name, starts_word, depth) {
                    Out::Text(t) => each.push(t),
                    other => return other,
                }
            }
            return Out::Text(join(&each, b.subscript.as_deref() == Some("@"), double));
        }
        let val = match val {
            Val::Array(a) if self.shell == Shell::Bash => {
                Val::Known(a.first().cloned().unwrap_or_default())
            }
            Val::Array(a) => {
                let set = matches!(b.op, Op::Default { .. } | Op::Error { .. }) && !a.is_empty();
                if b.op == Op::None || set {
                    return Out::Text(join(&a, true, double));
                }
                return Out::Uncomputed;
            }
            v => v,
        };
        self.operate(&b.op, val, &b.name, starts_word, depth)
    }

    /// The operator `op` applied to `val`.
    fn operate(&mut self, op: &Op, val: Val, name: &str, starts_word: bool, depth: usize) -> Out {
        match val {
            Val::Known(v) => self.on_known(op, &v, name, starts_word, depth),
            Val::Home(written) => self.on_home(op, &written, starts_word, depth),
            Val::Unset => self.on_unset(op, name, starts_word, depth),
            Val::Unknown => match op {
                // Set and unknown: the alternative is what the shell gives.
                Op::Alt { word, .. } => match self.word(word, starts_word, depth) {
                    Some(t) => Out::Text(t),
                    None => Out::Keep,
                },
                _ if self.given(name) => Out::Text(format!("${{{name}:?}}")),
                _ => Out::Keep,
            },
            Val::Array(_) => Out::Uncomputed,
        }
    }

    fn on_unset(&mut self, op: &Op, name: &str, starts_word: bool, depth: usize) -> Out {
        match op {
            Op::None => Out::Text(String::new()),
            Op::Default { assign, word, .. } => {
                let Some(t) = self.word(word, starts_word, depth) else {
                    return Out::Keep;
                };
                if *assign && is_name(name) {
                    self.assigned.push((name.to_string(), unquoted(&t)));
                }
                Out::Text(t)
            }
            // The shell stops there.
            Op::Error { .. } => Out::Keep,
            Op::Alt { .. } => Out::Text(String::new()),
            _ => Out::Text(String::new()),
        }
    }

    fn on_home(&mut self, op: &Op, written: &str, starts_word: bool, depth: usize) -> Out {
        let canonical = format!("${{{written}}}");
        match op {
            Op::None => Out::Keep,
            Op::Default { .. } | Op::Error { .. } => Out::Text(canonical),
            Op::Alt { word, .. } => match self.word(word, starts_word, depth) {
                Some(t) => Out::Text(t),
                None => Out::Text(canonical),
            },
            _ => {
                // What a transform leaves of the home: the home again where
                // it keeps it, a path of its own where it does not, and the
                // home where it is not computed, since it may be.
                let Some(h) = self.home.clone() else {
                    return Out::Text(canonical);
                };
                let h = h.trim_end_matches(['/', '\\']).to_string();
                match self.compute(op, &h, depth) {
                    Some(r) if r == h => Out::Text(canonical),
                    Some(r) if r.starts_with(&h) && r[h.len()..].starts_with(['/', '\\']) => {
                        Out::Text(format!("{canonical}{}", &r[h.len()..]))
                    }
                    Some(r) => Out::Text(r),
                    None => Out::Text(canonical),
                }
            }
        }
    }

    fn on_known(&mut self, op: &Op, v: &str, name: &str, starts_word: bool, depth: usize) -> Out {
        match op {
            Op::None => Out::Text(self.put(v, starts_word)),
            Op::Default {
                colon,
                assign,
                word,
            } => {
                if *colon && v.is_empty() {
                    let Some(t) = self.word(word, starts_word, depth) else {
                        return Out::Uncomputed;
                    };
                    if *assign && is_name(name) {
                        self.assigned.push((name.to_string(), unquoted(&t)));
                    }
                    Out::Text(t)
                } else {
                    Out::Text(self.put(v, starts_word))
                }
            }
            // The shell stops there, as for a variable that is not set.
            Op::Error { colon: true } if v.is_empty() => Out::Keep,
            Op::Error { .. } => Out::Text(self.put(v, starts_word)),
            Op::Alt { colon, word } => {
                if *colon && v.is_empty() {
                    Out::Text(String::new())
                } else {
                    match self.word(word, starts_word, depth) {
                        Some(t) => Out::Text(t),
                        None => Out::Uncomputed,
                    }
                }
            }
            _ => {
                let v = self.concrete(v);
                match self.compute(op, &v, depth) {
                    // What is left of a folder's name is one still.
                    Some(r) if self.spelled(v.clone()) != v => Out::Text(self.spelled(r)),
                    Some(r) => Out::Text(r),
                    None => Out::Uncomputed,
                }
            }
        }
    }

    /// A transform of `v`, as the reading's shell computes it; `None` where
    /// this does not.
    fn compute(&mut self, op: &Op, v: &str, depth: usize) -> Option<String> {
        let chars: Vec<char> = v.chars().collect();
        match op {
            Op::Prefix { longest, pat } => {
                let p = self.pattern(pat, depth)?;
                let n = chars.len();
                let cut = if *longest {
                    (0..=n).rev().find(|&k| matches(&p, &chars[..k]))
                } else {
                    (0..=n).find(|&k| matches(&p, &chars[..k]))
                };
                Some(chars[cut.unwrap_or(0)..].iter().collect())
            }
            Op::Suffix { longest, pat } => {
                let p = self.pattern(pat, depth)?;
                let n = chars.len();
                let cut = if *longest {
                    (0..=n).find(|&k| matches(&p, &chars[k..]))
                } else {
                    (0..=n).rev().find(|&k| matches(&p, &chars[k..]))
                };
                Some(chars[..cut.unwrap_or(n)].iter().collect())
            }
            Op::Replace {
                all,
                anchor,
                pat,
                rep,
            } => {
                let p = self.pattern(pat, depth)?;
                let rep = match rep {
                    Some(r) => self.replacement(r, depth)?,
                    None => Vec::new(),
                };
                Some(replace(&chars, &p, &rep, *all, *anchor))
            }
            Op::Colon(rest) => {
                if self.shell == Shell::Zsh
                    && rest
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_alphabetic() || c == '&')
                {
                    return modifiers(v, rest);
                }
                let (off, len) = split_top(rest, ':');
                let n = chars.len() as i64;
                let off = self.arithmetic(&off, depth)?;
                // bash gives nothing for an offset before the start; zsh
                // starts at the start.
                let start = match (off < 0, self.shell) {
                    (true, Shell::Zsh) => (n + off).max(0),
                    (true, Shell::Bash) => (n + off).max(-1),
                    (false, _) => off,
                };
                if start < 0 || start > n {
                    return Some(String::new());
                }
                let end = match len {
                    None => n,
                    Some(l) => {
                        let l = self.arithmetic(&l, depth)?;
                        if l < 0 {
                            n + l
                        } else {
                            (start + l).min(n)
                        }
                    }
                };
                if end < start {
                    return None;
                }
                Some(chars[start as usize..end as usize].iter().collect())
            }
            Op::Case { kind, all, pat } => {
                if self.shell == Shell::Zsh {
                    return None;
                }
                let p = if pat.is_empty() {
                    vec![P::Any]
                } else {
                    self.pattern(pat, depth)?
                };
                let mut out = String::new();
                for (k, c) in chars.iter().enumerate() {
                    let hit = (*all || k == 0) && matches(&p, &[*c]);
                    let c = if !hit {
                        c.to_string()
                    } else {
                        match kind {
                            CaseKind::Upper => c.to_uppercase().to_string(),
                            CaseKind::Lower => c.to_lowercase().to_string(),
                            CaseKind::Toggle if c.is_uppercase() => c.to_lowercase().to_string(),
                            CaseKind::Toggle => c.to_uppercase().to_string(),
                        }
                    };
                    out.push_str(&c);
                }
                Some(out)
            }
            Op::Transform(t) => {
                if self.shell == Shell::Zsh {
                    return None;
                }
                match t {
                    'U' => Some(v.to_uppercase()),
                    'L' => Some(v.to_lowercase()),
                    'u' => {
                        let mut c = v.chars();
                        Some(c.next().map_or(String::new(), |f| {
                            f.to_uppercase().collect::<String>() + c.as_str()
                        }))
                    }
                    'Q' | 'K' | 'k' => Some(format!("'{}'", v.replace('\'', "'\\''"))),
                    'E' | 'P' if !v.contains(['\\', '$', '`']) => Some(v.to_string()),
                    _ => None,
                }
            }
            // `${T:h}` and its kind are not this; `${!...}` was read before.
            Op::None | Op::Default { .. } | Op::Error { .. } | Op::Alt { .. } => {
                Some(v.to_string())
            }
            Op::Malformed => None,
        }
    }

    /// A pattern, its expansions put in and its quotes read: `None` where it
    /// holds something this does not read (an expansion it does not know, a
    /// group).
    fn pattern(&mut self, pat: &str, depth: usize) -> Option<Vec<P>> {
        if depth >= MOST_DEPTH {
            return None;
        }
        let read = self.concrete_walk(pat, depth + 1);
        let pieces = quoted_pieces(&read)?;
        // `@(a|b)` to bash with extglob, `(a|b)` to zsh: neither here. A
        // `|` or a `)` outside a group is a character to both.
        if pieces.iter().any(|(c, lit)| !lit && *c == '(') {
            return None;
        }
        if self.shell == Shell::Zsh && pieces.iter().any(|(c, lit)| !lit && matches!(c, '<' | '>'))
        {
            return None;
        }
        // A `~` that starts a pattern is the home to the shell.
        let pieces = match (pieces.first(), &self.home) {
            (Some(('~', false)), Some(h))
                if pieces.len() == 1 || matches!(pieces.get(1), Some(('/', _))) =>
            {
                let mut p: Vec<(char, bool)> = h
                    .trim_end_matches(['/', '\\'])
                    .chars()
                    .map(|c| (c, true))
                    .collect();
                p.extend_from_slice(&pieces[1..]);
                p
            }
            _ => pieces,
        };
        compile(&pieces)
    }

    /// A replacement's text: its expansions put in, its quotes read, and
    /// for bash an unquoted `&` the text matched (bash 5.2's
    /// `patsub_replacement`, on by default).
    fn replacement(&mut self, rep: &str, depth: usize) -> Option<Vec<Rep>> {
        if depth >= MOST_DEPTH {
            return None;
        }
        let read = self.concrete_walk(rep, depth + 1);
        let pieces = quoted_pieces(&read)?;
        Some(
            pieces
                .into_iter()
                .map(|(c, lit)| {
                    if c == '&' && !lit && self.shell == Shell::Bash {
                        Rep::Matched
                    } else {
                        Rep::Ch(c)
                    }
                })
                .collect(),
        )
    }

    /// An offset or a length: integers, `+ - * / %`, parentheses, and the
    /// values a line assigned. bash reads a name it does not know as 0; a
    /// name the gate does not know may hold anything, so that is not
    /// computed.
    fn arithmetic(&mut self, expr: &str, depth: usize) -> Option<i64> {
        if depth >= MOST_DEPTH {
            return None;
        }
        let read = self.concrete_walk(expr, depth + 1);
        if read.contains(['$', '`', '\'', '"', '\\']) {
            return None;
        }
        let mut words: Vec<Tok> = Vec::new();
        let chars: Vec<char> = read.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            let c = chars[i];
            if c.is_whitespace() {
                i += 1;
            } else if c.is_ascii_digit() {
                let mut j = i;
                while chars.get(j).is_some_and(|c| c.is_ascii_digit()) {
                    j += 1;
                }
                let n: String = chars[i..j].iter().collect();
                words.push(Tok::Num(n.parse().ok()?));
                i = j;
            } else if c.is_ascii_alphabetic() || c == '_' {
                let mut j = i;
                while chars
                    .get(j)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_')
                {
                    j += 1;
                }
                let name: String = chars[i..j].iter().collect();
                let n = match self.lookup(&name) {
                    Val::Known(v) => v.trim().parse::<i64>().ok()?,
                    Val::Unset => 0,
                    _ => return None,
                };
                words.push(Tok::Num(n));
                i = j;
            } else if "+-*/%()".contains(c) {
                words.push(Tok::Op(c));
                i += 1;
            } else {
                return None;
            }
        }
        let mut at = 0;
        let n = sum(&words, &mut at)?;
        (at == words.len()).then_some(n)
    }

    /// `$T[...]` and `$T:mod` to zsh, from `chars[at]` just past the name.
    fn zsh_unbraced(
        &mut self,
        chars: &[char],
        at: usize,
        val: &Val,
        starts_word: bool,
        double: bool,
    ) -> Option<(Out, usize)> {
        match chars.get(at) {
            Some('[') => {
                let close = (at + 1..chars.len()).find(|&k| chars[k] == ']')?;
                let sub: String = chars[at + 1..close].iter().collect();
                let out = match self.subscripted(val, &sub) {
                    Sub::Items(items) => Out::Text(join(&items, true, double)),
                    Sub::One(Val::Known(v)) => Out::Text(self.placed(&v, starts_word)),
                    Sub::One(_) | Sub::Keep => Out::Keep,
                    Sub::Uncomputed => Out::Uncomputed,
                };
                Some((out, close + 1))
            }
            Some(':')
                if chars
                    .get(at + 1)
                    .is_some_and(|c| c.is_ascii_alphabetic() || *c == '&') =>
            {
                // As many modifiers as follow, each `:` and its letters.
                let mut end = at;
                while chars.get(end) == Some(&':')
                    && chars.get(end + 1).is_some_and(|c| MODIFIERS.contains(*c))
                {
                    end += 2;
                    while chars.get(end).is_some_and(|c| c.is_ascii_digit()) {
                        end += 1;
                    }
                    if matches!(chars.get(end - 1), Some('s'))
                        || matches!(chars.get(end - 2..end), Some(['g', 's']))
                    {
                        // `:s/l/r/`: past the third delimiter or the end of
                        // the word.
                        let delim = *chars.get(end)?;
                        let mut seen = 0;
                        while end < chars.len() && seen < 3 {
                            if chars[end] == delim {
                                seen += 1;
                            }
                            end += 1;
                        }
                    }
                }
                if end == at {
                    return None;
                }
                let mods: String = chars[at + 1..end].iter().collect();
                let v = match val {
                    Val::Known(v) => self.concrete(v),
                    _ => return Some((Out::Uncomputed, end)),
                };
                let out = match modifiers(&v, &mods) {
                    Some(r) => Out::Text(r),
                    None => Out::Uncomputed,
                };
                Some((out, end))
            }
            _ => None,
        }
    }

    /// `${(flags)name...}`, which only zsh reads.
    fn zsh_flags(&mut self, flags: &str, b: &Braced, starts_word: bool) -> Out {
        if self.shell == Shell::Bash {
            return Out::Keep;
        }
        let mut val = self.lookup(&b.name);
        for f in flags.chars() {
            val = match (f, val) {
                ('P', Val::Known(v)) if is_name(&v) => self.lookup(&v),
                ('U', Val::Known(v)) => Val::Known(self.concrete(&v).to_uppercase()),
                ('L', Val::Known(v)) => Val::Known(self.concrete(&v).to_lowercase()),
                (_, Val::Home(w)) => Val::Home(w),
                (_, Val::Unknown) => return Out::Keep,
                (_, Val::Unset) => Val::Unset,
                _ => return Out::Uncomputed,
            };
        }
        if b.op != Op::None || b.subscript.is_some() || b.length {
            return match val {
                Val::Home(_) | Val::Unknown => Out::Keep,
                _ => Out::Uncomputed,
            };
        }
        match val {
            Val::Known(v) => Out::Text(self.placed(&v, starts_word)),
            Val::Home(w) => Out::Text(format!("${{{w}}}")),
            Val::Unset => Out::Text(String::new()),
            _ => Out::Keep,
        }
    }

    /// What `[sub]` picks out of `val`.
    fn subscripted(&mut self, val: &Val, sub: &str) -> Sub {
        let all = sub == "@" || sub == "*";
        match val {
            Val::Array(items) if all => Sub::Items(items.clone()),
            Val::Known(v) if all => Sub::One(Val::Known(v.clone())),
            Val::Home(w) => Sub::One(Val::Home(w.clone())),
            Val::Unknown => Sub::Keep,
            Val::Unset => Sub::One(Val::Unset),
            _ => {
                // zsh's `[i,j]`: a range.
                if self.shell == Shell::Zsh && sub.contains(',') {
                    let (a, b) = split_top(sub, ',');
                    let (Some(a), Some(b)) = (
                        self.arithmetic(&a, 0),
                        b.and_then(|b| self.arithmetic(&b, 0)),
                    ) else {
                        return Sub::Uncomputed;
                    };
                    return match val {
                        Val::Array(items) => Sub::Items(zsh_range(items, a, b)),
                        Val::Known(v) => {
                            let cs: Vec<String> =
                                self.concrete(v).chars().map(String::from).collect();
                            Sub::One(Val::Known(zsh_range(&cs, a, b).concat()))
                        }
                        _ => Sub::Uncomputed,
                    };
                }
                let Some(i) = self.arithmetic(sub, 0) else {
                    return Sub::Uncomputed;
                };
                match (self.shell, val) {
                    (Shell::Bash, Val::Array(items)) => {
                        let n = items.len() as i64;
                        let k = if i < 0 { n + i } else { i };
                        Sub::One(Val::Known(if (0..n).contains(&k) {
                            items[k as usize].clone()
                        } else {
                            String::new()
                        }))
                    }
                    (Shell::Bash, Val::Known(v)) => Sub::One(Val::Known(if i == 0 || i == -1 {
                        v.clone()
                    } else {
                        String::new()
                    })),
                    (Shell::Zsh, Val::Array(items)) => Sub::Items(zsh_range(items, i, i)),
                    (Shell::Zsh, Val::Known(v)) => {
                        let cs: Vec<String> = self.concrete(v).chars().map(String::from).collect();
                        Sub::One(Val::Known(zsh_range(&cs, i, i).concat()))
                    }
                    _ => Sub::Uncomputed,
                }
            }
        }
    }
}

/// What a subscript picked.
enum Sub {
    Items(Vec<String>),
    One(Val),
    Keep,
    Uncomputed,
}

/// zsh's elements `a` to `b`, counted from 1, a negative one from the end.
fn zsh_range(items: &[String], a: i64, b: i64) -> Vec<String> {
    let n = items.len() as i64;
    let at = |k: i64| if k < 0 { n + k + 1 } else { k };
    let (a, b) = (at(a).max(1), at(b).min(n));
    if a > b {
        return Vec::new();
    }
    items[(a - 1) as usize..b as usize].to_vec()
}

/// The letters zsh reads as modifiers after a `:`.
const MODIFIERS: &str = "hterluqQaAcPsgx&w";

/// zsh's modifiers on `v`: `h`, `t`, `r`, `e`, `l`, `u`, `q`, `Q`, `s/l/r/`
/// and `gs/l/r/`, each after a `:` and the first without one. `None` for
/// one this does not compute.
fn modifiers(v: &str, mods: &str) -> Option<String> {
    let mut v = v.to_string();
    let chars: Vec<char> = mods.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let m = chars[i];
        i += 1;
        let mut digits = String::new();
        while chars.get(i).is_some_and(|c| c.is_ascii_digit()) {
            digits.push(chars[i]);
            i += 1;
        }
        let n: Option<usize> = if digits.is_empty() {
            None
        } else {
            digits.parse().ok()
        };
        v = match m {
            'h' => head(&v, n),
            't' => tail(&v, n),
            'r' => {
                let last = v.rfind('/').map_or(0, |k| k + 1);
                match v[last..].rfind('.') {
                    Some(k) => v[..last + k].to_string(),
                    None => v,
                }
            }
            'e' => {
                let last = v.rfind('/').map_or(0, |k| k + 1);
                match v[last..].rfind('.') {
                    Some(k) => v[last + k + 1..].to_string(),
                    None => String::new(),
                }
            }
            'l' => v.to_lowercase(),
            'u' => v.to_uppercase(),
            'q' | 'Q'
                if !v.contains([
                    '\'', '"', '\\', ' ', '$', '`', '*', '?', '[', '~', '#', '!', ';', '&', '|',
                    '<', '>', '(', ')',
                ]) =>
            {
                v
            }
            's' | 'g' => {
                let global = m == 'g';
                if global && chars.get(i) != Some(&'s') {
                    return None;
                }
                if global {
                    i += 1;
                }
                let delim = *chars.get(i)?;
                i += 1;
                let from_at = i;
                while i < chars.len() && chars[i] != delim {
                    i += 1;
                }
                let left: String = chars[from_at..i].iter().collect();
                i += 1;
                let rep_at = i.min(chars.len());
                while i < chars.len() && chars[i] != delim {
                    i += 1;
                }
                let right: String = chars[rep_at..i.min(chars.len())].iter().collect();
                if i < chars.len() {
                    i += 1;
                }
                if left.is_empty() || right.contains(['&', '\\']) {
                    return None;
                }
                if global {
                    v.replace(&left, &right)
                } else {
                    v.replacen(&left, &right, 1)
                }
            }
            _ => return None,
        };
        // The next modifier, after its `:`.
        if i < chars.len() {
            if chars[i] != ':' {
                return None;
            }
            i += 1;
        }
    }
    Some(v)
}

/// zsh's `:h`: the path without its last component, or its first `n`.
fn head(v: &str, n: Option<usize>) -> String {
    if let Some(n) = n {
        // The first `n` components, the empty one before a leading `/`
        // among them (zsh 5.9: `/a/b.c` is `/a` by `:h2`).
        let parts: Vec<&str> = v.split('/').collect();
        return parts[..n.min(parts.len())].join("/");
    }
    let t = v.trim_end_matches('/');
    if t.is_empty() {
        return if v.is_empty() { ".".into() } else { "/".into() };
    }
    match t.rfind('/') {
        Some(0) => "/".into(),
        Some(k) => t[..k].to_string(),
        None => ".".into(),
    }
}

/// zsh's `:t`: the last component, or the last `n`.
fn tail(v: &str, n: Option<usize>) -> String {
    let t = v.trim_end_matches('/');
    let parts: Vec<&str> = t.split('/').collect();
    let n = n.unwrap_or(1).min(parts.len());
    parts[parts.len() - n..].join("/")
}

/// Elements as the shell hands them over: words of their own where `@` keeps
/// them apart, inside double quotes too.
fn join(items: &[String], apart: bool, double: bool) -> String {
    if double && apart {
        items.join("\" \"")
    } else {
        items.join(" ")
    }
}

/// What the substitution that begins at `chars[at]` runs, and where it ends;
/// `None` where none does, or none that ends.
fn substituted(chars: &[char], at: usize) -> Option<(String, usize)> {
    match (chars[at], chars.get(at + 1)) {
        ('$', Some('(')) if chars.get(at + 2) != Some(&'(') => {
            let end = crate::scan::substitution_end(chars, at + 2)?;
            Some((chars[at + 2..end].iter().collect(), end + 1))
        }
        ('`', _) => {
            let mut inner = String::new();
            let mut k = at + 1;
            while *chars.get(k)? != '`' {
                k += usize::from(chars[k] == '\\' && k + 1 < chars.len());
                inner.push(chars[k]);
                k += 1;
            }
            Some((inner, k + 1))
        }
        _ => None,
    }
}

/// Is a word starting where `before` ends? At the start, after blank space,
/// an operator or a quote that opens a word.
fn word_starts(before: &str) -> bool {
    let Some(last) = before.chars().last() else {
        return true;
    };
    if last == '"' {
        // A quote that opens the word, not one that closes a stretch inside it.
        let before = &before[..before.len() - 1];
        return word_starts(before);
    }
    last.is_whitespace() || matches!(last, '=' | ':' | ';' | '|' | '&' | '(' | '<' | '>')
}

/// `text` split at its first `sep` outside a nested expansion, quotes and
/// brackets.
fn split_top(text: &str, sep: char) -> (String, Option<String>) {
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    for (k, c) in text.char_indices() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None => match c {
                '\'' | '"' => quote = Some(c),
                '{' | '(' | '[' => depth += 1,
                '}' | ')' | ']' => depth -= 1,
                _ if c == sep && depth == 0 => {
                    return (
                        text[..k].to_string(),
                        Some(text[k + c.len_utf8()..].to_string()),
                    );
                }
                _ => {}
            },
        }
    }
    (text.to_string(), None)
}

/// `text` as characters with their quotes read, each with whether a quote or
/// a backslash took its meaning. `None` where it still holds an expansion or
/// a substitution.
fn quoted_pieces(text: &str) -> Option<Vec<(char, bool)>> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut quote: Option<char> = None;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match quote {
            Some('\'') if c == '\'' => quote = None,
            Some('\'') => out.push((c, true)),
            Some(_) if c == '"' => quote = None,
            Some(_) if c == '\\' && matches!(chars.get(i + 1), Some('$' | '`' | '"' | '\\')) => {
                out.push((chars[i + 1], true));
                i += 1;
            }
            Some(_) if c == '$' || c == '`' => return None,
            Some(_) => out.push((c, true)),
            None => match c {
                '\'' | '"' => quote = Some(c),
                '\\' => {
                    let n = *chars.get(i + 1)?;
                    out.push((n, true));
                    i += 1;
                }
                '$' | '`' => return None,
                _ => out.push((c, false)),
            },
        }
        i += 1;
    }
    Some(out)
}

/// `text` without its quotes, for a value an expansion assigned.
fn unquoted(text: &str) -> String {
    match quoted_pieces(text) {
        Some(p) => p.into_iter().map(|(c, _)| c).collect(),
        None => text.to_string(),
    }
}

/// One element of a parameter pattern: `*` and `?` match `/` too.
#[derive(Debug, Clone, PartialEq, Eq)]
enum P {
    Is(char),
    Any,
    Star,
    Class(Vec<(char, char)>, bool),
}

fn compile(pieces: &[(char, bool)]) -> Option<Vec<P>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < pieces.len() {
        let (c, lit) = pieces[i];
        if lit {
            out.push(P::Is(c));
            i += 1;
            continue;
        }
        match c {
            '*' => {
                if out.last() != Some(&P::Star) {
                    out.push(P::Star);
                }
            }
            '?' => out.push(P::Any),
            '[' => {
                let mut j = i + 1;
                let negated = matches!(pieces.get(j), Some(('!' | '^', false)));
                if negated {
                    j += 1;
                }
                let mut ranges = Vec::new();
                let mut first = true;
                let mut closed = None;
                while j < pieces.len() {
                    let (d, dl) = pieces[j];
                    if d == ']' && !dl && !first {
                        closed = Some(j);
                        break;
                    }
                    if d == '['
                        && !dl
                        && matches!(pieces.get(j + 1), Some((':' | '=' | '.', false)))
                    {
                        // A class by name: not read here.
                        return None;
                    }
                    first = false;
                    match (pieces.get(j + 1), pieces.get(j + 2)) {
                        (Some(('-', false)), Some((to, tl))) if *to != ']' || *tl => {
                            ranges.push((d, *to));
                            j += 3;
                        }
                        _ => {
                            ranges.push((d, d));
                            j += 1;
                        }
                    }
                }
                match closed {
                    Some(end) => {
                        out.push(P::Class(ranges, negated));
                        i = end + 1;
                        continue;
                    }
                    None => out.push(P::Is('[')),
                }
            }
            _ => out.push(P::Is(c)),
        }
        i += 1;
    }
    Some(out)
}

/// Does `p` match all of `s`?
fn matches(p: &[P], s: &[char]) -> bool {
    let one = |g: &P, c: char| match g {
        P::Is(x) => *x == c,
        P::Any => true,
        P::Star => false,
        P::Class(ranges, negated) => ranges.iter().any(|(a, b)| (*a..=*b).contains(&c)) != *negated,
    };
    let (mut g, mut t) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while t < s.len() {
        if g < p.len() && p[g] != P::Star && one(&p[g], s[t]) {
            g += 1;
            t += 1;
        } else if g < p.len() && p[g] == P::Star {
            star = Some((g, t));
            g += 1;
        } else if let Some((at, mark)) = star {
            star = Some((at, mark + 1));
            g = at + 1;
            t = mark + 1;
        } else {
            return false;
        }
    }
    p[g..].iter().all(|x| *x == P::Star)
}

/// One element of a replacement.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Rep {
    Ch(char),
    /// bash's `&`: the text matched.
    Matched,
}

/// Where a replacement's pattern must match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Anchor {
    Anywhere,
    Start,
    End,
}

/// `${v/pat/rep}` and its kind: the longest match at the first place one
/// starts, or every such match, or the one at the start or the end.
fn replace(v: &[char], p: &[P], rep: &[Rep], all: bool, anchor: Anchor) -> String {
    let put = |out: &mut String, m: &[char]| {
        for r in rep {
            match r {
                Rep::Ch(c) => out.push(*c),
                Rep::Matched => out.extend(m),
            }
        }
    };
    if p.is_empty() && anchor == Anchor::Anywhere {
        return v.iter().collect();
    }
    let n = v.len();
    if n == 0 {
        // A pattern that matches nothing at all replaces it (`${T/*/Q}`
        // where `T` is empty is `Q`).
        let mut out = String::new();
        if matches(p, &[]) {
            put(&mut out, &[]);
        }
        return out;
    }
    match anchor {
        Anchor::Start => match (0..=n).rev().find(|&k| matches(p, &v[..k])) {
            Some(k) => {
                let mut out = String::new();
                put(&mut out, &v[..k]);
                out.extend(&v[k..]);
                out
            }
            None => v.iter().collect(),
        },
        Anchor::End => match (0..=n).find(|&k| matches(p, &v[k..])) {
            Some(k) => {
                let mut out: String = v[..k].iter().collect();
                put(&mut out, &v[k..]);
                out
            }
            None => v.iter().collect(),
        },
        Anchor::Anywhere => {
            let mut out = String::new();
            let mut i = 0;
            let mut done = false;
            while i < n {
                if !done {
                    if let Some(k) = (i + 1..=n).rev().find(|&k| matches(p, &v[i..k])) {
                        put(&mut out, &v[i..k]);
                        i = k;
                        done = !all;
                        continue;
                    }
                }
                out.push(v[i]);
                i += 1;
            }
            out
        }
    }
}

/// An arithmetic expression's words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tok {
    Num(i64),
    Op(char),
}

fn sum(w: &[Tok], at: &mut usize) -> Option<i64> {
    let mut n = product(w, at)?;
    while let Some(Tok::Op(op @ ('+' | '-'))) = w.get(*at) {
        *at += 1;
        let m = product(w, at)?;
        n = if *op == '+' {
            n.checked_add(m)?
        } else {
            n.checked_sub(m)?
        };
    }
    Some(n)
}

fn product(w: &[Tok], at: &mut usize) -> Option<i64> {
    let mut n = unary(w, at)?;
    while let Some(Tok::Op(op @ ('*' | '/' | '%'))) = w.get(*at) {
        *at += 1;
        let m = unary(w, at)?;
        n = match op {
            '*' => n.checked_mul(m)?,
            '/' => n.checked_div(m)?,
            _ => n.checked_rem(m)?,
        };
    }
    Some(n)
}

fn unary(w: &[Tok], at: &mut usize) -> Option<i64> {
    match w.get(*at)? {
        Tok::Op('-') => {
            *at += 1;
            unary(w, at)?.checked_neg()
        }
        Tok::Op('+') => {
            *at += 1;
            unary(w, at)
        }
        Tok::Op('(') => {
            *at += 1;
            let n = sum(w, at)?;
            (w.get(*at) == Some(&Tok::Op(')'))).then_some(())?;
            *at += 1;
            Some(n)
        }
        Tok::Num(n) => {
            *at += 1;
            Some(*n)
        }
        Tok::Op(_) => None,
    }
}

/// The kinds of case change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CaseKind {
    Upper,
    Lower,
    Toggle,
}

/// The operator of a `${...}`, and its words as written.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Op {
    None,
    /// `-`, `:-`, `=`, `:=`.
    Default {
        colon: bool,
        assign: bool,
        word: String,
    },
    /// `?`, `:?`.
    Error {
        colon: bool,
    },
    /// `+`, `:+`.
    Alt {
        colon: bool,
        word: String,
    },
    /// `#`, `##`.
    Prefix {
        longest: bool,
        pat: String,
    },
    /// `%`, `%%`.
    Suffix {
        longest: bool,
        pat: String,
    },
    /// `/`, `//`, `/#`, `/%`.
    Replace {
        all: bool,
        anchor: Anchor,
        pat: String,
        rep: Option<String>,
    },
    /// What follows a `:` that is not one of the four above: a substring
    /// to bash, modifiers to zsh where a letter follows.
    Colon(String),
    /// `^`, `^^`, `,`, `,,`, `~`, `~~`.
    Case {
        kind: CaseKind,
        all: bool,
        pat: String,
    },
    /// `@Q` and its kind.
    Transform(char),
    Malformed,
}

/// A `${...}` read into its parts.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Braced {
    flags: Option<String>,
    length: bool,
    indirect: bool,
    /// `${!prefix*}` or `${!prefix@}`.
    names: bool,
    name: String,
    subscript: Option<String>,
    op: Op,
}

impl Braced {
    /// `inner` is what stands between `${` and `}`.
    fn parse(inner: &str) -> Option<Braced> {
        let mut rest = inner;
        let mut flags = None;
        if let Some(after) = rest.strip_prefix('(') {
            let close = after.find(')')?;
            flags = Some(after[..close].to_string());
            rest = &after[close + 1..];
        }
        let mut length = false;
        let mut indirect = false;
        if rest.len() > 1 && rest.starts_with('#') {
            let next = rest[1..].chars().next()?;
            if next.is_ascii_alphanumeric() || matches!(next, '_' | '@' | '*') {
                length = true;
                rest = &rest[1..];
            }
        }
        if rest.len() > 1 && rest.starts_with('!') && flags.is_none() {
            indirect = true;
            rest = &rest[1..];
        }
        // The name.
        let name_len = match rest.chars().next()? {
            c if c.is_ascii_alphabetic() || c == '_' => rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(rest.len()),
            c if c.is_ascii_digit() => rest
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(rest.len()),
            '@' | '*' | '#' | '?' | '$' | '!' | '-' => 1,
            _ => return None,
        };
        let name = rest[..name_len].to_string();
        rest = &rest[name_len..];
        if indirect && (rest == "*" || rest == "@") {
            return Some(Braced {
                flags,
                length,
                indirect,
                names: true,
                name,
                subscript: None,
                op: Op::None,
            });
        }
        let mut subscript = None;
        if let Some(after) = rest.strip_prefix('[') {
            let mut depth = 1;
            let mut close = None;
            for (k, c) in after.char_indices() {
                match c {
                    '[' => depth += 1,
                    ']' => {
                        depth -= 1;
                        if depth == 0 {
                            close = Some(k);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let close = close?;
            subscript = Some(after[..close].to_string());
            rest = &after[close + 1..];
        }
        let op = Op::parse(rest);
        Some(Braced {
            flags,
            length,
            indirect,
            names: false,
            name,
            subscript,
            op,
        })
    }
}

impl Op {
    fn parse(rest: &str) -> Op {
        let w = |s: &str| s.to_string();
        if rest.is_empty() {
            return Op::None;
        }
        for (p, colon, kind) in [
            (":-", true, 0),
            (":=", true, 1),
            (":?", true, 2),
            (":+", true, 3),
            ("-", false, 0),
            ("=", false, 1),
            ("?", false, 2),
            ("+", false, 3),
        ] {
            if let Some(word) = rest.strip_prefix(p) {
                return match kind {
                    0 => Op::Default {
                        colon,
                        assign: false,
                        word: w(word),
                    },
                    1 => Op::Default {
                        colon,
                        assign: true,
                        word: w(word),
                    },
                    2 => Op::Error { colon },
                    _ => Op::Alt {
                        colon,
                        word: w(word),
                    },
                };
            }
        }
        if let Some(after) = rest.strip_prefix(':') {
            return Op::Colon(w(after));
        }
        if let Some(p) = rest.strip_prefix("##") {
            return Op::Prefix {
                longest: true,
                pat: w(p),
            };
        }
        if let Some(p) = rest.strip_prefix('#') {
            return Op::Prefix {
                longest: false,
                pat: w(p),
            };
        }
        if let Some(p) = rest.strip_prefix("%%") {
            return Op::Suffix {
                longest: true,
                pat: w(p),
            };
        }
        if let Some(p) = rest.strip_prefix('%') {
            return Op::Suffix {
                longest: false,
                pat: w(p),
            };
        }
        if let Some(after) = rest.strip_prefix('/') {
            let (all, anchor, body) = if let Some(b) = after.strip_prefix('/') {
                (true, Anchor::Anywhere, b)
            } else if let Some(b) = after.strip_prefix('#') {
                (false, Anchor::Start, b)
            } else if let Some(b) = after.strip_prefix('%') {
                (false, Anchor::End, b)
            } else {
                (false, Anchor::Anywhere, after)
            };
            let (pat, rep) = split_replacement(body);
            return Op::Replace {
                all,
                anchor,
                pat,
                rep,
            };
        }
        for (p, kind, all) in [
            ("^^", CaseKind::Upper, true),
            ("^", CaseKind::Upper, false),
            (",,", CaseKind::Lower, true),
            (",", CaseKind::Lower, false),
            ("~~", CaseKind::Toggle, true),
            ("~", CaseKind::Toggle, false),
        ] {
            if let Some(pat) = rest.strip_prefix(p) {
                return Op::Case {
                    kind,
                    all,
                    pat: w(pat),
                };
            }
        }
        if let Some(t) = rest.strip_prefix('@') {
            let mut c = t.chars();
            if let (Some(letter), None) = (c.next(), c.next()) {
                return Op::Transform(letter);
            }
        }
        Op::Malformed
    }
}

/// A replacement's pattern and its text, split at the first `/` outside
/// quotes, a backslash and a nested expansion.
fn split_replacement(body: &str) -> (String, Option<String>) {
    let chars: Vec<char> = body.chars().collect();
    let mut quote: Option<char> = None;
    let mut depth = 0i32;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None => match c {
                '\\' => i += 1,
                '\'' | '"' => quote = Some(c),
                '{' => depth += 1,
                '}' => depth -= 1,
                '/' if depth == 0 => {
                    return (
                        chars[..i].iter().collect(),
                        Some(chars[i + 1..].iter().collect()),
                    );
                }
                _ => {}
            },
        }
        i += 1;
    }
    (body.to_string(), None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shell::{reading_as, Reading};

    fn b(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect()
    }

    fn x(text: &str, bindings: &[(String, String)]) -> String {
        expand(text, bindings).text
    }

    /// Each value checked against bash 5.2.21 on Dec 17, 2026 (`/tmp/edge.sh`
    /// and its kind, run by bash with the same assignments).
    #[test]
    fn what_a_form_makes_of_a_value_is_worked_out() {
        for (form, value, want) in [
            ("${f}", "a b", Some("a b")),
            ("${f%.txt}", "x.txt", Some("x")),
            ("${f##*/}", "a/b/c", Some("c")),
            ("${f/src/dist}", "src/x", Some("dist/x")),
            ("${f:-y}", "x", Some("x")),
            ("${f:?}", "x", Some("x")),
            ("${f:+y}", "x", Some("y")),
            // What else it reads, or puts quotes of its own into, is not.
            ("${f%$ext}", "x.txt", None),
            ("${f:+$Y}", "x", None),
            ("${f:+\"y z\"}", "x", None),
            ("${f}", "$(x)", None),
        ] {
            assert_eq!(
                of_value(form, "f", value).as_deref(),
                want,
                "{form} of {value}"
            );
        }
    }

    #[test]
    fn a_loops_variable_holds_its_last_word_where_each_is_written_out() {
        let given = GIVEN.to_string();
        for (header, value) in [
            ("for d in a b", "b"),
            ("for OUT in src", "src"),
            ("for f in app/x.rs lib/y.rs", "lib/y.rs"),
            ("for f in *.txt", given.as_str()),
            ("for f in a $X", given.as_str()),
            ("for f in ~/a", given.as_str()),
            ("for f in {a,b}", given.as_str()),
            ("for f in 'a b'", given.as_str()),
        ] {
            assert_eq!(in_the_body(header), value, "{header}");
        }
    }

    #[test]
    fn a_loops_words_say_whether_its_variable_can_be_empty() {
        for (header, name) in [
            ("for f in a b", Some("f")),
            ("for f in *.txt", Some("f")),
            ("for f in $(ls)", Some("f")),
            ("for f in $X", Some("f")),
            ("for f in 'a b' \"c d\"", Some("f")),
            ("for f in \"$X\"", None),
            ("for f in \"$@\"", None),
            ("for f in a ''", None),
            ("for f in {,a}", None),
            ("for f in", None),
            ("for f", None),
            ("select f in a b", None),
            ("while read f", None),
        ] {
            assert_eq!(never_empty(header).as_deref(), name, "{header}");
        }
    }

    #[test]
    fn a_value_the_line_assigns_is_computed_as_bash_computes_it() {
        let t = b(&[("T", "/a/b.c"), ("U", ""), ("V", "T")]);
        for (text, want) in [
            ("$T", "/a/b.c"),
            ("${T}", "/a/b.c"),
            ("${T:-x}", "/a/b.c"),
            ("${U:-d}", "d"),
            ("${U-d}", ""),
            ("${U:+a}", ""),
            ("${U+a}", "a"),
            ("${T:+a}", "a"),
            ("${T:?no}", "/a/b.c"),
            ("${U?no}", ""),
            // The command does not run, and no value stands in its place.
            ("${U:?no}", "${U:?no}"),
            ("${#T}", "6"),
            ("${#U}", "0"),
            ("${T: -2}", ".c"),
            ("${T:1:3}", "a/b"),
            ("${T:(-2)}", ".c"),
            ("${T:0:-1}", "/a/b."),
            ("${T:2:-2}", "/b"),
            ("${T/b/&x}", "/a/bx.c"),
            ("${T//[ab]/Z}", "/Z/Z.c"),
            ("${T/#\\/a/Q}", "Q/b.c"),
            ("${T/%c/Q}", "/a/b.Q"),
            ("${T/}", "/a/b.c"),
            ("${T//}", "/a/b.c"),
            ("${T^^}", "/A/B.C"),
            ("${T^}", "/a/b.c"),
            ("${T~~}", "/A/B.C"),
            ("${T@Q}", "'/a/b.c'"),
            ("${T@U}", "/A/B.C"),
            ("${T@L}", "/a/b.c"),
            ("${!V}", "/a/b.c"),
            ("${!V%.c}", "/a/b"),
            ("${T#*/}", "a/b.c"),
            ("${T##*/}", "b.c"),
            ("${T%/*}", "/a"),
            ("${T%%/*}", ""),
            ("${T%.?}", "/a/b"),
            ("${T#/[a]}", "/b.c"),
        ] {
            assert_eq!(x(text, &t), want, "{text}");
        }
    }

    #[test]
    fn arrays_and_positional_parameters_are_computed_as_bash_computes_them() {
        let a = format!("{ARRAY}x{ELEMENT}y{ELEMENT}z");
        let p = format!("{ARRAY}p{ELEMENT}q");
        let t = b(&[("A", &a), ("@", &p)]);
        for (text, want) in [
            ("${A[1]}", "y"),
            ("${A[-1]}", "z"),
            ("$A", "x"),
            ("${#A[@]}", "3"),
            ("${A[@]%y}", "x  z"),
            ("\"${A[@]}\"", "\"x\" \"y\" \"z\""),
            ("$1|${2}|$#|$@", "p|q|2|p q"),
        ] {
            assert_eq!(x(text, &t), want, "{text}");
        }
    }

    /// Checked against zsh 5.9 on Dec 17, 2026.
    #[test]
    fn the_zsh_reading_computes_as_zsh_does() {
        let t = b(&[("T", "/a/b.c"), ("N", "/a/b"), ("X", "b.c"), ("V", "T")]);
        let a = format!("{ARRAY}x{ELEMENT}y{ELEMENT}z");
        let arr = b(&[("A", &a)]);
        reading_as(Reading::Zsh, || {
            for (text, want) in [
                ("$T:h", "/a"),
                ("$T:t", "b.c"),
                ("$T:r", "/a/b"),
                ("$T:e", "c"),
                ("${T:h}", "/a"),
                ("${T:h:h}", "/"),
                ("$N:r", "/a/b"),
                ("${T:u}", "/A/B.C"),
                ("${T:s/b/Q/}", "/a/Q.c"),
                ("${T:gs/a/Q/}", "/Q/b.c"),
                ("${T[1]}", "/"),
                ("${T[2,4]}", "a/b"),
                ("${T[-1]}", "c"),
                ("$T[2]", "a"),
                ("${T/b/&x}", "/a/&x.c"),
                ("${(U)T}", "/A/B.C"),
                ("${(P)V}", "/a/b.c"),
                ("${T:h2}", "/a"),
                ("${T:t2}", "a/b.c"),
                ("$X:h", "."),
                ("$X:r", "b"),
                ("${T:-x}", "/a/b.c"),
                ("${T#*/}", "a/b.c"),
            ] {
                assert_eq!(x(text, &t), want, "{text}");
            }
            for (text, want) in [
                ("${A[1]}", "x"),
                ("${A[0]}", ""),
                ("$A", "x y z"),
                ("${A[2,3]}", "y z"),
            ] {
                assert_eq!(x(text, &arr), want, "{text}");
            }
        });
    }

    #[test]
    fn the_home_is_read_as_the_home_through_every_form_that_can_give_it() {
        let none = b(&[]);
        let home = crate::delete::home_dir()
            .unwrap()
            .to_string_lossy()
            .to_string();
        for (text, want) in [
            ("$HOME/.npmrc", "$HOME/.npmrc".to_string()),
            ("${HOME:-/x}/.npmrc", "${HOME}/.npmrc".to_string()),
            ("${HOME-/x}/.npmrc", "${HOME}/.npmrc".to_string()),
            ("${HOME:=/x}/.npmrc", "${HOME}/.npmrc".to_string()),
            ("${HOME:?}/.npmrc", "${HOME}/.npmrc".to_string()),
            ("${HOME%/}/.npmrc", "${HOME}/.npmrc".to_string()),
            ("${HOME:+/x}/.npmrc", "/x/.npmrc".to_string()),
            (
                "${HOME%/*}/.npmrc",
                // A home with no `/` in it (Windows' own spelling) is left
                // whole, as bash leaves a value the pattern does not end, so
                // it is still the home.
                match home.rfind('/') {
                    Some(end) => format!("{}/.npmrc", &home[..end]),
                    None => "${HOME}/.npmrc".to_string(),
                },
            ),
            (
                "${USERPROFILE:-/x}/.npmrc",
                "${USERPROFILE}/.npmrc".to_string(),
            ),
        ] {
            assert_eq!(x(text, &none), want, "{text}");
        }
    }

    #[test]
    fn an_unknown_variable_is_set_and_unknown_and_under_the_unset_reading_unset() {
        let none = b(&[]);
        assert_eq!(x("${NOPE:-~/.bashrc}", &none), "${NOPE:-~/.bashrc}");
        assert_eq!(x("${NOPE:+~/.bashrc}", &none), "~/.bashrc");
        assert_eq!(x("$NOPE/x", &none), "$NOPE/x");
        reading_as(Reading::Unset, || {
            assert_eq!(x("${NOPE:-~/.bashrc}", &none), "~/.bashrc");
            assert_eq!(x("\"${NOPE:-$HOME/.bashrc}\"", &none), "\"$HOME/.bashrc\"");
            assert_eq!(x("${A:-${B:-~/.bashrc}}", &none), "~/.bashrc");
            assert_eq!(x("${NOPE:+~/.bashrc}", &none), "");
            assert_eq!(x("cd $NOPE", &none), "cd ");
            assert_eq!(x("$PWD/x", &none), "$PWD/x");
            let e = expand(": ${T:=~/.bashrc}", &none);
            assert_eq!(e.text, ": ~/.bashrc");
            assert_eq!(e.assigned, vec![("T".to_string(), "~/.bashrc".to_string())]);
        });
    }

    #[test]
    fn a_tilde_a_value_brings_is_the_home_wherever_it_lands() {
        let home = crate::delete::home_dir()
            .unwrap()
            .to_string_lossy()
            .to_string();
        let home = home.trim_end_matches('/');
        let t = b(&[("T", "~/x")]);
        assert_eq!(x("$T", &t), "~/x");
        assert_eq!(x("\"$T\"", &t), "\"~/x\"");
        assert_eq!(x("x$T", &t), format!("x{home}/x"));
        assert_eq!(x("${T%x}", &t), format!("{home}/"));
    }

    #[test]
    fn what_the_gate_does_not_compute_for_a_value_it_knows_is_named() {
        let t = b(&[("T", "/a/b.c"), ("R", &UNREAD.to_string())]);
        for text in ["${T%@(x|y)}", "${T:$((1+1))}", "${T@a}", "$R", "${T:n}x"] {
            let e = expand(text, &t);
            if text == "${T:n}x" {
                // `n` is a variable bash reads as 0 where it is unset, and the
                // gate does not know it is.
                assert!(e.uncomputed.is_some(), "{text}");
                continue;
            }
            assert!(e.uncomputed.is_some(), "{text}: {e:?}");
        }
        // Nothing the gate does not know is named.
        assert!(expand("${X%@(a|b)}", &b(&[])).uncomputed.is_none());
        // Nor what no shell expands: JavaScript spells its own that way.
        for text in ["${T.length}", "${T ? a : b}", "${T(1)}", "${T[0].x}"] {
            let e = expand(text, &t);
            assert!(e.uncomputed.is_none() && e.text == text, "{text}: {e:?}");
        }
    }

    #[test]
    fn single_quotes_and_backslashes_keep_their_text() {
        let t = b(&[("T", "/a")]);
        assert_eq!(x("'$T' \\$T \"$T\"", &t), "'$T' \\$T \"/a\"");
    }
}

/// What one command assigns, read off its words, or `None` when it is not a
/// command that only assigns: `NAME=value` and `NAME+=value`, an array
/// (`A=(x y)`, `A[1]=x`), `export`, `declare`, `typeset`, `local` and
/// `readonly` with their options, `read NAME <<< word`, `printf -v NAME`,
/// `set -- words`, `mapfile` and `readarray` from a here-string, and
/// `unset`. Each name with its value as a binding holds it (an array as
/// `ARRAY` marks it, a value computed from words the gate reads and does
/// not compute as `UNREAD`), or `None` where the command unsets it.
///
/// A value is held where the walk can read it back in place of the name:
/// no blank space, no glob and no shell operator after its quotes are read,
/// but in the name of the folder the line runs in, and no `$` but a
/// variable's name. What a substitution in it prints is put in where the
/// gate can work it out (`folders`), and stands under the name itself where
/// it cannot, for what is known behind it: `D=$(tool)/.claude` is
/// `${D}/.claude`. A command that assigns a value that is not held is not
/// read as assigning (`T=$(…)`), and the walk forgets what the name held
/// before it (`may_set`).
pub(crate) fn assignments(
    command: &str,
    bindings: &[(String, String)],
) -> Option<Vec<(String, Option<String>)>> {
    let words = raw_words(command)?;
    let first = words.first()?;
    let held = |name: &str, w: &str| held_value(name, w, bindings);
    match first.as_str() {
        "export" | "declare" | "typeset" | "local" | "readonly" => {
            let mut opts = String::new();
            let mut k = 1;
            while let Some(w) = words.get(k) {
                if w == "--" {
                    k += 1;
                    break;
                }
                if (w.starts_with('-') || w.starts_with('+')) && w.len() > 1 {
                    if let Some(letters) = w.strip_prefix('-') {
                        opts.push_str(letters);
                    }
                    k += 1;
                } else {
                    break;
                }
            }
            // Printing, functions: nothing assigned.
            if opts.contains(['p', 'f', 'F']) || words.len() <= k {
                return None;
            }
            let mut out = Vec::new();
            for w in &words[k..] {
                match assignment_word(w) {
                    Some((name, op, value)) => {
                        let mut v = assigned_value(&name, op, value, bindings, &held)?;
                        if let Some(text) = v.as_mut() {
                            if !text.starts_with(ARRAY) && !text.contains(UNREAD) {
                                if opts.contains('l') || opts.contains('u') {
                                    if text.contains('$') {
                                        *text = UNREAD.to_string();
                                    } else if opts.contains('l') {
                                        *text = text.to_lowercase();
                                    } else {
                                        *text = text.to_uppercase();
                                    }
                                }
                                // An integer's value is arithmetic, and zsh's
                                // padding (`-L`, `-R`, `-Z`) cuts it.
                                if opts.contains(['i', 'L', 'R', 'Z'])
                                    && text.parse::<i64>().is_err()
                                {
                                    *text = UNREAD.to_string();
                                }
                            }
                        }
                        // A name another refers to (`-n`): read as that
                        // name, wherever it is used.
                        if opts.contains('n') {
                            if let Some(text) = v.as_ref().filter(|t| is_name(t)) {
                                v = Some(format!("${{{text}}}"));
                            }
                        }
                        out.push((name, v));
                    }
                    None if is_name(w) => {}
                    None => return None,
                }
            }
            Some(out)
        }
        "unset" => {
            let mut out = Vec::new();
            for w in &words[1..] {
                match w.as_str() {
                    "-v" => {}
                    "-f" | "-n" => return None,
                    _ if is_name(w) => out.push((w.clone(), None)),
                    _ => return None,
                }
            }
            Some(out)
        }
        "set" => {
            let rest = &words[1..];
            let items = match rest.first().map(String::as_str) {
                Some("--") => &rest[1..],
                Some(w) if !w.starts_with(['-', '+']) => rest,
                _ => return None,
            };
            let mut values = Vec::new();
            for w in items {
                values.push(held("_", w)?);
            }
            Some(vec![("@".to_string(), Some(array_value(&values)))])
        }
        "read" => {
            let (names, here, opts_ok) = read_words(&words[1..])?;
            let here = here?;
            let value = held("_", &here)?;
            if !opts_ok || value.contains(UNREAD) {
                return Some(
                    names
                        .into_iter()
                        .map(|n| (n, Some(UNREAD.to_string())))
                        .collect(),
                );
            }
            if let Some(array) = names.first().filter(|_| words.contains(&"-a".to_string())) {
                return Some(vec![(array.clone(), Some(array_value(&[value])))]);
            }
            let mut out = Vec::new();
            for (k, n) in names.into_iter().enumerate() {
                out.push((n, Some(if k == 0 { value.clone() } else { String::new() })));
            }
            Some(out)
        }
        "mapfile" | "readarray" => {
            let (names, here, opts_ok) = mapfile_words(&words[1..])?;
            let here = here?;
            let value = held("_", &here)?;
            let name = names
                .into_iter()
                .last()
                .unwrap_or_else(|| "MAPFILE".to_string());
            if !opts_ok || value.contains(UNREAD) {
                return Some(vec![(name, Some(UNREAD.to_string()))]);
            }
            Some(vec![(name, Some(array_value(&[value])))])
        }
        "printf" => {
            if words.get(1).map(String::as_str) != Some("-v") {
                return None;
            }
            let name = words.get(2).filter(|n| is_name(n))?.clone();
            let format = words.get(3)?;
            let mut args = Vec::new();
            for w in &words[4..] {
                args.push(held("_", w)?);
            }
            let format = format_text(format)?;
            let value = printf(&format, &args).unwrap_or_else(|| UNREAD.to_string());
            Some(vec![(name, Some(value))])
        }
        // A loop with one word to go through has it in every turn.
        "for" => match words.as_slice() {
            [_, name, r#in, word] if r#in == "in" && is_name(name) => {
                Some(vec![(name.clone(), Some(held(name, word)?))])
            }
            _ => None,
        },
        _ if words.len() == 1 => {
            let (name, op, value) = assignment_word(first)?;
            let value = assigned_value(&name, op, value, bindings, &held)?;
            Some(vec![(name, value)])
        }
        // `D=x F=y`, each read with the ones before it.
        _ => {
            let mut now = bindings.to_vec();
            let mut out = Vec::new();
            for w in &words {
                let (name, _, _) = assignment_word(w)?;
                let value = assignments(w, &now).and_then(|all| all.into_iter().next()?.1);
                // One whose value is not held is not known, by its own name.
                let value = value.unwrap_or_else(|| format!("${{{name}}}"));
                now.retain(|(n, _)| *n != name);
                now.push((name.clone(), value.clone()));
                out.push((name, Some(value)));
            }
            Some(out)
        }
    }
}

/// The names a command gives to what it starts, of this shell's: `export S`,
/// `export S=x`, `declare -x S`; every one, as `*`, for `set -a`.
pub(crate) fn exported(command: &str) -> Vec<String> {
    let words = crate::scan::words(command);
    let Some((head, rest)) = words.split_first() else {
        return Vec::new();
    };
    let has = |letter: char| {
        let given = rest.iter().take_while(|w| w.starts_with('-'));
        given.into_iter().any(|w| w.contains(letter))
    };
    let named = |w: &String| {
        let bare: String = w.chars().filter(|c| !matches!(c, '"' | '\'')).collect();
        let name = bare.split(['=', '+']).next().unwrap_or("");
        is_name(name).then(|| name.to_string())
    };
    match head.as_str() {
        "export" if !has('n') => rest.iter().filter_map(named).collect(),
        "declare" | "typeset" if has('x') => rest.iter().filter_map(named).collect(),
        "set" if has('a') || rest.iter().any(|w| w == "allexport") => vec!["*".to_string()],
        _ => Vec::new(),
    }
}

/// How a word assigns: `=`, `+=`, or an element of an array (`[i]=`).
#[derive(Debug, Clone, PartialEq, Eq)]
enum AssignOp {
    Set,
    Append,
    Element(String),
}

/// A word that assigns, as `NAME`, how, and the value as written.
fn assignment_word(w: &str) -> Option<(String, AssignOp, &str)> {
    let eq = w.find('=')?;
    let left = &w[..eq];
    let value = &w[eq + 1..];
    if let Some(name) = left.strip_suffix('+') {
        return is_name(name).then(|| (name.to_string(), AssignOp::Append, value));
    }
    if let Some(open) = left.find('[') {
        let name = &left[..open];
        let index = left[open + 1..].strip_suffix(']')?;
        return is_name(name).then(|| {
            (
                name.to_string(),
                AssignOp::Element(index.to_string()),
                value,
            )
        });
    }
    is_name(left).then(|| (left.to_string(), AssignOp::Set, value))
}

/// The value a word gives `name`, as a binding holds it; `None` where it is
/// not held (and nothing is read as assigned).
fn assigned_value(
    name: &str,
    op: AssignOp,
    value: &str,
    bindings: &[(String, String)],
    held: &dyn Fn(&str, &str) -> Option<String>,
) -> Option<Option<String>> {
    let before = bindings
        .iter()
        .rev()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.clone());
    let items_before = |b: &Option<String>| -> Vec<String> {
        match b {
            Some(v) => match v.strip_prefix(ARRAY) {
                Some("") => Vec::new(),
                Some(rest) => rest.split(ELEMENT).map(String::from).collect(),
                None => vec![v.clone()],
            },
            None => Vec::new(),
        }
    };
    // An array: `(x y)`.
    if let Some(inner) = value.strip_prefix('(').and_then(|v| v.strip_suffix(')')) {
        let mut items = if op == AssignOp::Append {
            items_before(&before)
        } else {
            Vec::new()
        };
        for w in raw_words(inner)? {
            if w.starts_with('[') {
                return None;
            }
            items.push(held(name, &w)?);
        }
        return Some(Some(array_value(&items)));
    }
    let v = held(name, value)?;
    Some(Some(match op {
        AssignOp::Set => v,
        AssignOp::Append => match &before {
            Some(b) if b.starts_with(ARRAY) => {
                let mut items = items_before(&before);
                match items.first_mut() {
                    Some(first) => first.push_str(&v),
                    None => items.push(v),
                }
                array_value(&items)
            }
            Some(b) => format!("{b}{v}"),
            // What it held before this line, or before a value the walk does
            // not hold.
            None if crate::shell::current_reading() == crate::shell::Reading::Unset => v,
            None => format!("${{{name}}}{v}"),
        },
        AssignOp::Element(index) => {
            let k: usize = index.trim().parse().ok()?;
            let mut items = items_before(&before);
            if items.len() <= k {
                items.resize(k + 1, String::new());
            }
            items[k] = v;
            array_value(&items)
        }
    }))
}

/// What `$@` holds, as `bindings` has it, if they do.
pub(crate) fn arguments(bindings: &[(String, String)]) -> Option<Vec<String>> {
    let given = bindings.iter().rev().find(|(n, _)| n == "@");
    let held = given.and_then(|(_, v)| v.strip_prefix(ARRAY))?;
    Some(match held.is_empty() {
        true => Vec::new(),
        false => held.split(ELEMENT).map(String::from).collect(),
    })
}

/// Elements as a binding holds them.
pub(crate) fn array_value(items: &[String]) -> String {
    let mut s = String::from(ARRAY);
    s.push_str(&items.join(&ELEMENT.to_string()));
    s
}

/// `read`'s and `mapfile`'s words: the names, the here-string's word, and
/// whether every option is one that leaves the value as the word gives it.
fn read_words(words: &[String]) -> Option<(Vec<String>, Option<String>, bool)> {
    let mut names = Vec::new();
    let mut here = None;
    let mut ok = true;
    let mut k = 0;
    while k < words.len() {
        let w = &words[k];
        if let Some(rest) = w.strip_prefix("<<<") {
            here = Some(if rest.is_empty() {
                k += 1;
                words.get(k)?.clone()
            } else {
                rest.to_string()
            });
        } else if w.starts_with('-') && w.len() > 1 {
            for c in w[1..].chars() {
                match c {
                    'r' | 's' | 'e' => {}
                    // A prompt and a time limit change nothing read.
                    'p' | 't' => {
                        k += 1;
                        break;
                    }
                    // The array's name.
                    'a' => {
                        k += 1;
                        names.push(words.get(k)?.clone());
                        break;
                    }
                    // A delimiter, a count, a descriptor: what is read is
                    // not the word as it stands.
                    'i' | 'u' | 'd' | 'n' | 'N' | 'O' | 'C' | 'c' => {
                        ok = false;
                        k += 1;
                        break;
                    }
                    _ => ok = false,
                }
            }
        } else if w.starts_with(['<', '>'])
            || w.chars().next().is_some_and(|c| c.is_ascii_digit()) && w.contains(['<', '>'])
        {
            return None;
        } else if is_name(w) {
            names.push(w.clone());
        } else {
            return None;
        }
        k += 1;
    }
    Some((names, here, ok))
}

/// `mapfile`'s words, as `read_words` reads `read`'s: `-t` takes the
/// newline off and nothing else, and every other option changes what lands.
fn mapfile_words(words: &[String]) -> Option<(Vec<String>, Option<String>, bool)> {
    let mut names = Vec::new();
    let mut here = None;
    let mut ok = true;
    let mut k = 0;
    while k < words.len() {
        let w = &words[k];
        if let Some(rest) = w.strip_prefix("<<<") {
            here = Some(if rest.is_empty() {
                k += 1;
                words.get(k)?.clone()
            } else {
                rest.to_string()
            });
        } else if w == "-t" {
        } else if w.starts_with('-') && w.len() > 1 {
            ok = false;
            if w.len() == 2 {
                k += 1;
            }
        } else if w.starts_with(['<', '>']) {
            return None;
        } else if is_name(w) {
            names.push(w.clone());
        } else {
            return None;
        }
        k += 1;
    }
    Some((names, here, ok))
}

/// The names a command may give a value the walk does not hold: every one it
/// assigns, reads into, loops over or hands `eval`, whatever the value is.
/// Asked where `assignments` has no answer, and what the names held before
/// is forgotten.
///
/// Through 0.30.2 a name kept its last value past an assignment the gate did
/// not compute: `S=dist; S=$(pwd)/src; rm -rf "$S"` was asked about as a
/// delete of `dist`, with a copy of `dist` taken, and `S=dist; for S in src;
/// do rm -rf $S; done` ran without a question, `dist` being what a build
/// rebuilds.
///
/// What a file or another program's output assigns (`source .env`, `eval
/// "$(tool env)"`) is not on the line, and is not followed.
pub(crate) fn may_set(command: &str) -> Vec<String> {
    let words = crate::scan::words(command);
    let named = |w: &String| -> Option<String> {
        // `export "S=x"` names `S` as `export S="x"` does.
        let bare: String = w
            .chars()
            .filter(|c| !matches!(c, '"' | '\'' | '\\'))
            .collect();
        match assignment_word(&bare) {
            Some((name, _, _)) => Some(name),
            None => is_name(&bare).then_some(bare),
        }
    };
    // What stands in front of the command: a keyword that runs it in this
    // shell, its assignments, a redirection.
    let mut assigned = Vec::new();
    let mut k = 0;
    while let Some(w) = words.get(k) {
        if let Some((name, _, _)) = assignment_word(w) {
            assigned.push(name);
        } else if let Some(target) = redirection(w) {
            k += usize::from(target.is_empty());
        } else if !matches!(
            w.as_str(),
            "time" | "-p" | "!" | "{" | "command" | "builtin" | "noglob" | "do" | "then" | "else"
        ) {
            break;
        }
        k += 1;
    }
    let expanded = set_in_expansions(command);
    let Some(command) = words.get(k) else {
        // Nothing but assignments: they stay.
        assigned.extend(expanded);
        return assigned;
    };
    let rest = &words[k + 1..];
    let after = |option: &str| -> Vec<String> {
        let at = rest.iter().position(|w| w == option);
        let joined = rest.iter().find_map(|w| w.strip_prefix(option));
        let next = at.and_then(|i| rest.get(i + 1)).cloned();
        next.or(joined.map(String::from))
            .iter()
            .filter_map(named)
            .collect()
    };
    let mut out: Vec<String> = match command.as_str() {
        "export" | "declare" | "typeset" | "local" | "readonly" | "integer" | "float" | "unset"
        | "read" | "mapfile" | "readarray" | "getopts" | "vared" | "getln" | "coproc" => {
            rest.iter().filter_map(named).collect()
        }
        "for" if rest.first().is_some_and(|w| w.starts_with("((")) => {
            crate::scan::arithmetic_sets(&rest[0])
        }
        "for" | "select" | "foreach" => rest.iter().take(1).filter_map(named).collect(),
        "printf" | "print" => after("-v"),
        "wait" => after("-p"),
        // The shell's arguments, which `$1` and `$@` read.
        "set" if rest.iter().any(|w| !w.starts_with(['-', '+']) || w == "--") => {
            let arguments = std::iter::once("@".to_string());
            arguments.chain(after("-A")).collect()
        }
        "shift" => vec!["@".to_string()],
        "eval" => names_in(&rest.join(" ")),
        "let" => crate::scan::arithmetic_sets(&rest.join(" ")),
        c if c.starts_with("((") => crate::scan::arithmetic_sets(&words[k..].join(" ")),
        _ => Vec::new(),
    };
    out.extend(expanded);
    // To sh, an assignment in front of one of its special builtins stays.
    if matches!(
        command.as_str(),
        ":" | "."
            | "break"
            | "continue"
            | "eval"
            | "exec"
            | "exit"
            | "export"
            | "readonly"
            | "return"
            | "set"
            | "shift"
            | "times"
            | "trap"
            | "unset"
    ) {
        out.extend(assigned);
    }
    out
}

/// The names the arithmetic in a command's words gives a value, `n` of `echo
/// $((n++))`: this shell works it out. What a `$( … )` in them does stays in
/// there.
fn set_in_expansions(command: &str) -> Vec<String> {
    let mut out = Vec::new();
    if !command.contains("$((") {
        return out;
    }
    let c: Vec<char> = command.chars().collect();
    let mut double = false;
    let mut i = 0;
    while i < c.len() {
        match c[i] {
            '"' => {
                double = !double;
                i += 1;
            }
            '\'' if double => i += 1,
            '$' => match crate::scan::arithmetic_end(&c, i + 1, false) {
                Some(end) => {
                    let held: String = c[i + 3..end - 2].iter().collect();
                    out.extend(crate::scan::arithmetic_sets(&held));
                    i = end;
                }
                None => i = crate::scan::past(&c, i),
            },
            _ => i = crate::scan::past(&c, i),
        }
    }
    out
}

/// Whether a command only gives names values it spells: `S=dist T=1`. One
/// that takes a value from another command fails as that one does.
pub(crate) fn cannot_fail(command: &str) -> bool {
    let words = crate::scan::words(command);
    !words.is_empty()
        && !command.contains(['`', '('])
        && words.iter().all(|w| assignment_word(w).is_some())
}

/// What a command assigns word for word, where the value is more than one
/// word and so no value the walk holds (`assignments`): `CMD='rm -rf x'`.
/// Read where the name is run (`$CMD`, `eval "$CMD"`) and nowhere else.
pub(crate) fn texts(command: &str) -> Vec<(String, String)> {
    let words = crate::scan::words(command);
    let declares = words.first().is_some_and(|w| {
        matches!(
            w.as_str(),
            "export" | "declare" | "typeset" | "local" | "readonly"
        )
    });
    let mut out = Vec::new();
    for w in &words[usize::from(declares)..] {
        match assignment_word(w) {
            Some((name, AssignOp::Set, value)) => {
                out.extend(literal_text(value).map(|text| (name, text)));
            }
            Some(_) => {}
            None if declares && (w.starts_with('-') || is_name(w)) => {}
            // A command, with assignments in front of it.
            None => return Vec::new(),
        }
    }
    out
}

/// The text of a word the shell expands nothing in and that holds a blank or
/// an operator, its quotes read.
fn literal_text(word: &str) -> Option<String> {
    let mut quote: Option<char> = None;
    let mut out = String::new();
    for c in word.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some('\'') => out.push(c),
            _ if matches!(c, '$' | '`' | '\\') => return None,
            Some(_) => out.push(c),
            None if matches!(c, '\'' | '"') => quote = Some(c),
            None if c == '(' => return None,
            None => out.push(c),
        }
    }
    let more = |c: char| c.is_whitespace() || matches!(c, ';' | '|' | '&' | '(');
    (quote.is_none() && out.contains(more)).then_some(out)
}

/// A redirection's target, empty where it is the next word, or `None` for a
/// word that is no redirection.
fn redirection(w: &str) -> Option<&str> {
    let op = w.trim_start_matches(|c: char| c.is_ascii_digit());
    let op = op
        .strip_prefix('&')
        .filter(|r| r.starts_with('>'))
        .unwrap_or(op);
    op.starts_with(['<', '>'])
        .then(|| op.trim_start_matches(['<', '>', '|', '&']))
}

/// Whether `text` holds an expansion of `name`: `$S`, `${S:-x}`, `${#S}`; for
/// `@`, what `set --` gives, one of any of the shell's arguments. A `~` is
/// one of `HOME`, and a `cd` asks for the names it goes by.
pub(crate) fn reads(text: &str, name: &str) -> bool {
    let asks = match name {
        "HOME" => ["~", "cd"].as_slice(),
        "CDPATH" => &["cd"],
        "PWD" => &["~+", "cd"],
        "OLDPWD" => &["~-", "cd"],
        _ => &[],
    };
    if asks.iter().any(|a| text.contains(a)) {
        return true;
    }
    text.match_indices('$').any(|(at, _)| {
        let rest = text[at + 1..].trim_start_matches(['{', '#', '!']);
        if name == "@" {
            return rest.starts_with(|c: char| c.is_ascii_digit() || matches!(c, '@' | '*'));
        }
        rest.strip_prefix(name)
            .is_some_and(|r| !r.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_'))
    })
}

/// The names `text` spells that it does not read: `S` in `S=$T`, `read S`
/// and `S++`.
fn names_in(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = String::new();
    // What stood before the word: a `$` or `${` reads it.
    let mut before = ' ';
    let mut last = ' ';
    for c in text.chars().chain([' ']) {
        if c.is_ascii_alphanumeric() || c == '_' {
            if word.is_empty() {
                before = last;
            }
            word.push(c);
        } else if !word.is_empty() {
            let word = std::mem::take(&mut word);
            if is_name(&word) && !matches!(before, '$' | '{') {
                out.push(word);
            }
        }
        last = c;
    }
    out
}

/// A word of the line as the shell splits it, quotes kept: at blank space
/// outside quotes, a `$( … )`, a `${ … }` and an array's `( … )`. `None` for
/// one that does not end on the line.
fn raw_words(text: &str) -> Option<Vec<String>> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut depth = 0i32;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '$' && chars.get(i + 1) == Some(&'(') && quote != Some('\'') {
            let end = crate::scan::substitution_end(&chars, i + 2)?;
            cur.extend(&chars[i..=end]);
            i = end + 1;
            continue;
        }
        match quote {
            Some(q) if c == q => {
                quote = None;
                cur.push(c);
            }
            Some('"') if c == '\\' => {
                cur.push(c);
                if let Some(n) = chars.get(i + 1) {
                    cur.push(*n);
                    i += 1;
                }
            }
            Some(_) => cur.push(c),
            None => match c {
                '\'' | '"' => {
                    quote = Some(c);
                    cur.push(c);
                }
                '\\' => {
                    cur.push(c);
                    if let Some(n) = chars.get(i + 1) {
                        cur.push(*n);
                        i += 1;
                    }
                }
                '`' => {
                    let end = crate::scan::past(&chars, i);
                    if end - i < 2 || chars[end - 1] != '`' {
                        return None;
                    }
                    cur.extend(&chars[i..end]);
                    i = end;
                    continue;
                }
                '(' | '{' => {
                    depth += 1;
                    cur.push(c);
                }
                ')' | '}' => {
                    depth -= 1;
                    cur.push(c);
                }
                c if c.is_whitespace() && depth <= 0 => {
                    if !cur.is_empty() {
                        out.push(std::mem::take(&mut cur));
                    }
                }
                _ => cur.push(c),
            },
        }
        i += 1;
    }
    if quote.is_some() {
        return None;
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    Some(out)
}

/// A value as a binding holds it, or `None` where the walk cannot read it
/// back in place of a name: its known expansions computed (`expand`), its
/// quotes read, and nothing left but characters with no meaning to the walk
/// and the names of variables the gate does not know. A value computed from
/// words the gate reads, with a form it does not compute, is `UNREAD`.
fn held_value(name: &str, raw: &str, bindings: &[(String, String)]) -> Option<String> {
    let (e, unprinted) = expand_as(raw, bindings, Substitutions::Named(name), false);
    let unset = crate::shell::current_reading() == crate::shell::Reading::Unset;
    if unprinted && (unset || unquoted_name(&e.text) == name) {
        return None;
    }
    if e.uncomputed.is_some() {
        return Some(UNREAD.to_string());
    }
    let chars: Vec<char> = e.text.chars().collect();
    let mut out = String::new();
    let mut quote: Option<char> = None;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match quote {
            Some('\'') if c == '\'' => quote = None,
            // A `$` the shell keeps as a character is one the walk would
            // read as a variable.
            Some('\'') if c == '$' => return None,
            Some(_) if c == quote.unwrap() => quote = None,
            Some(_) if c == '\\' => return None,
            Some(_) => out.push(c),
            None => match c {
                '\'' | '"' => quote = Some(c),
                '\\' => return None,
                _ => out.push(c),
            },
        }
        i += 1;
    }
    if quote.is_some() {
        return None;
    }
    holdable(&out, bindings).then_some(out)
}

/// Whether the walk can read a value back in place of the name that holds
/// it, its quotes read (`assignments`).
pub(crate) fn holdable(value: &str, bindings: &[(String, String)]) -> bool {
    // The folder the line runs in is one name whatever its characters are.
    let folders = [crate::folders::AT, "PWD", "OLDPWD"];
    let mut folders = bindings
        .iter()
        .filter(|(n, _)| folders.contains(&n.as_str()));
    let own = folders.find_map(|(_, v)| value.strip_prefix(v.as_str()));
    let chars: Vec<char> = own.unwrap_or(value).chars().collect();
    chars.iter().enumerate().all(|(k, c)| {
        if *c == '$' {
            // Only the name of a variable, `$X` and `${X}`, with what stands
            // in for one that is not set (`${X:-dist}`), and `$$`.
            let rest: String = chars[k + 1..].iter().collect();
            let braced = || {
                let (inner, _) = rest.strip_prefix('{')?.split_once('}')?;
                let named = |c: char| c.is_ascii_alphanumeric() || c == '_';
                let otherwise = inner.trim_start_matches(named);
                let known = |op: &str| otherwise.strip_prefix(op).is_some_and(|w| !w.contains('$'));
                Some(otherwise.is_empty() || known(":-") || known("-"))
            };
            return rest.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                || k > 0 && chars[k - 1] == '$'
                || rest.starts_with('$')
                || braced() == Some(true);
        }
        !(c.is_whitespace()
            || matches!(
                c,
                ';' | '&' | '|' | '<' | '>' | '(' | ')' | '*' | '?' | '[' | '\'' | '"'
            ))
    })
}

/// The name a text is, where it is `${NAME}` and nothing else.
fn unquoted_name(text: &str) -> &str {
    let bare = text.trim_matches('"').strip_prefix("${");
    bare.and_then(|t| t.strip_suffix('}')).unwrap_or("")
}

/// A `printf` format's text, its quotes read and its escapes put in; `None`
/// where it holds an expansion or a character the walk cannot hold.
fn format_text(w: &str) -> Option<String> {
    let pieces = quoted_pieces(w)?;
    let raw: String = pieces.into_iter().map(|(c, _)| c).collect();
    let mut out = String::new();
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next()? {
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                _ => return None,
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

/// `printf`'s output for `format` and `args`, for `%s`, `%d`, `%i`, `%c`
/// and `%%` with a width, a precision and `-`; the format again while args
/// are left. `None` for anything else.
fn printf(format: &str, args: &[String]) -> Option<String> {
    let f: Vec<char> = format.chars().collect();
    let mut out = String::new();
    let mut a = 0usize;
    loop {
        let mut used = false;
        let mut i = 0;
        while i < f.len() {
            if f[i] != '%' {
                out.push(f[i]);
                i += 1;
                continue;
            }
            i += 1;
            if f.get(i) == Some(&'%') {
                out.push('%');
                i += 1;
                continue;
            }
            let left = f.get(i) == Some(&'-');
            if left {
                i += 1;
            }
            let mut width = String::new();
            while f.get(i).is_some_and(|c| c.is_ascii_digit()) {
                width.push(f[i]);
                i += 1;
            }
            let mut precision: Option<usize> = None;
            if f.get(i) == Some(&'.') {
                i += 1;
                let mut p = String::new();
                while f.get(i).is_some_and(|c| c.is_ascii_digit()) {
                    p.push(f[i]);
                    i += 1;
                }
                precision = Some(p.parse().unwrap_or(0));
            }
            let conv = *f.get(i)?;
            i += 1;
            let arg = args.get(a).cloned().unwrap_or_default();
            a += 1;
            used = true;
            let mut text = match conv {
                's' => match precision {
                    Some(p) => arg.chars().take(p).collect(),
                    None => arg,
                },
                'd' | 'i' => {
                    if arg.is_empty() {
                        "0".to_string()
                    } else {
                        arg.trim().parse::<i64>().ok()?.to_string()
                    }
                }
                'c' => arg.chars().next().map(String::from).unwrap_or_default(),
                _ => return None,
            };
            let width: usize = width.parse().unwrap_or(0);
            let n = text.chars().count();
            if n < width {
                let pad = " ".repeat(width - n);
                text = if left { text + &pad } else { pad + &text };
            }
            out.push_str(&text);
        }
        if !used || a >= args.len() {
            break;
        }
    }
    if out.contains(char::is_whitespace) {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod differential {
    /// Reads `TERMAXA_PARAMS_CASES` (one `value<TAB>expression` a line),
    /// writes what `expand` makes of each to `TERMAXA_PARAMS_OUT`, for a
    /// comparison with bash and zsh run by hand. Not part of the suite.
    #[test]
    #[ignore]
    fn expand_cases_for_a_shell_to_compare() {
        let (Ok(cases), Ok(out)) = (
            std::env::var("TERMAXA_PARAMS_CASES"),
            std::env::var("TERMAXA_PARAMS_OUT"),
        ) else {
            return;
        };
        let reading = match std::env::var("TERMAXA_PARAMS_READING").as_deref() {
            Ok("zsh") => crate::shell::Reading::Zsh,
            _ => crate::shell::Reading::Typed,
        };
        let mut lines = Vec::new();
        for l in std::fs::read_to_string(cases).unwrap().lines() {
            let (v, e) = l.split_once('\t').unwrap();
            let b = vec![("T".to_string(), v.to_string())];
            let got = crate::shell::reading_as(reading, || super::expand(e, &b));
            let shown = match got.uncomputed {
                Some(_) => "<UNCOMPUTED>".to_string(),
                None => got.text,
            };
            lines.push(shown);
        }
        std::fs::write(out, lines.join("\n") + "\n").unwrap();
    }
}
