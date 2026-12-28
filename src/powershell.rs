//! What PowerShell has for a folder's or a file's name, spelled as bash
//! would have it.
//!
//! Its variables count in any case (`$pwd`, `$PWD`), a line gives one a
//! value with `$d = "x"`, and a path is put together by commands and calls
//! of its own: `(Get-Location).Path`, `(Join-Path $d a.txt)`,
//! `(Resolve-Path x).Path`, `[IO.Path]::Combine($d, 'a.txt')`. Its blocks
//! are its own as well: `foreach ($d in "a", "b") { … }`, `"a" | % { … }`,
//! `if (…) { … }`. `spelled` writes the line again for the reading of
//! PowerShell (`shell::Reading::PowerShell`), of which only what refuses
//! counts, a loop as each of its turns, and what it does not know it leaves
//! as it is.
//!
//! Until 0.30.4 each of them was a name nobody knew: `$d = "~"; echo x >
//! "$d/.npmrc"` and `cd .git\hooks; echo x > "$pwd\pre-commit"` met no rule
//! about those files.

use crate::scan::{past, past_brackets, words};

/// `line` with PowerShell's names for a place written as bash's, or `None`
/// where it has none. Its quotes and escapes are bash's already
/// (`shell::respelled`).
pub fn spelled(line: &str) -> Option<String> {
    if !line.contains(['$', '(']) {
        return None;
    }
    let out = Names::of(line).line(line);
    (out != line).then_some(out)
}

/// The turns of a loop that are read.
const TURNS: usize = 16;

/// The variables a line gives a value, in lower case, `env:` and all.
struct Names(Vec<String>);

/// An assignment: the variable, whether it adds to what that holds, and
/// where its value begins.
struct Assignment {
    name: String,
    adds: bool,
    value: usize,
}

impl Names {
    fn of(line: &str) -> Names {
        let c: Vec<char> = line.chars().collect();
        let mut names = Vec::new();
        let mut begins = true;
        let mut i = 0;
        while i < c.len() {
            if let Some(given) = begins.then(|| assignment(&c, i)).flatten() {
                names.push(given.name);
            }
            if let Some(block) = begins.then(|| block(&c, i)).flatten() {
                names.extend(block.name);
            }
            begins = ends_a_statement(c[i]) || begins && c[i].is_whitespace();
            i = match c[i] {
                // What a group holds is part of the line.
                '(' | '{' => i + 1,
                '$' if c.get(i + 1) == Some(&'(') => i + 2,
                _ => past(&c, i),
            };
        }
        Names(names)
    }

    fn line(&self, line: &str) -> String {
        let c: Vec<char> = line.chars().collect();
        let mut out = String::with_capacity(line.len() + 8);
        let mut begins = true;
        let mut i = 0;
        while i < c.len() {
            if let Some(given) = begins.then(|| assignment(&c, i)).flatten() {
                let end = end_of_statement(&c, given.value);
                let name = bash_name(&given.name);
                let text: String = c[given.value..end].iter().collect();
                match self.value(text.trim()) {
                    Some(value) if given.adds => out += &format!("{name}=\"${{{name}}}{value}\""),
                    Some(value) => out += &format!("{name}=\"{value}\""),
                    // A command, whose output it is.
                    None => out += &format!("read {name}; {}", self.line(&text)),
                }
                i = end;
                begins = false;
                continue;
            }
            if let Some(block) = begins.then(|| block(&c, i)).flatten() {
                i = block.end;
                out += &self.turns(&block);
                continue;
            }
            begins = ends_a_statement(c[i]) || begins && c[i].is_whitespace();
            let next = c.get(i + 1);
            let end = match (c[i], next) {
                ('(', _) | ('$', Some('(')) => past(&c, i),
                ('[', _) => end_of_call(&c, i).unwrap_or(i + 1),
                ('$', _) => end_of_variable(&c, i),
                ('"', _) => {
                    let end = past(&c, i);
                    let text: String = c[i..end].iter().collect();
                    out += &self.string(&text);
                    i = end;
                    continue;
                }
                ('\'' | '\\', _) => {
                    let end = past(&c, i);
                    out.extend(&c[i..end]);
                    i = end;
                    continue;
                }
                _ => i + 1,
            };
            let whole = past_properties(&c, end);
            let text: String = c[i..whole].iter().collect();
            let named = end > i + 1 && !(c[i] == '$' && whole == end);
            match named.then(|| self.value(&text)).flatten() {
                Some(value) => {
                    out += &format!("\"{value}\"");
                    i = whole;
                }
                None if c[i] == '$' && next != Some(&'(') => {
                    let text: String = c[i..end].iter().collect();
                    out += &self.variable(&text);
                    i = end;
                }
                None => {
                    out.push(c[i]);
                    i += 1;
                }
            }
        }
        out
    }

    /// What a block runs, each turn of a loop in a group of its own.
    fn turns(&self, block: &Block) -> String {
        let body = self.line(&block.body);
        let Some(name) = &block.name else {
            return format!("{}; ({body}); ", self.line(&block.header));
        };
        let name = bash_name(name);
        let list: Vec<char> = block.header.trim().chars().collect();
        let list = match list.as_slice() {
            ['@', '(', inner @ .., ')'] => inner,
            list => list,
        };
        let values: Option<Vec<String>> =
            split_at(list, ',').iter().map(|v| self.value(v)).collect();
        match values {
            Some(values) => {
                let turn = |value: &String| format!("({name}=\"{value}\"; {body}); ");
                values.iter().take(TURNS).map(turn).collect()
            }
            None => format!("{}; (read {name}; {body}); ", self.line(&block.header)),
        }
    }

    /// A double-quoted string, with the variables and subexpressions in it
    /// written as bash's.
    fn string(&self, text: &str) -> String {
        let c: Vec<char> = text.chars().collect();
        let mut out = String::with_capacity(text.len());
        let mut i = 0;
        while i < c.len() {
            let end = match (c[i], c.get(i + 1)) {
                ('\\', _) => (i + 2).min(c.len()),
                ('$', Some('(')) => {
                    let end = past(&c, i);
                    let inner: String = c[i..end].iter().collect();
                    out += &self.value(&inner).unwrap_or(inner);
                    i = end;
                    continue;
                }
                ('$', _) => {
                    let end = end_of_variable(&c, i);
                    let name: String = c[i..end].iter().collect();
                    out += &self.variable(&name);
                    i = end;
                    continue;
                }
                _ => i + 1,
            };
            out.extend(&c[i..end]);
            i = end;
        }
        out
    }

    /// A variable by the name bash has for what it holds; any other as it
    /// stands.
    fn variable(&self, text: &str) -> String {
        let name = text.trim_start_matches('$');
        let name = name.trim_start_matches('{').trim_end_matches('}');
        let name = without_scope(name).to_ascii_lowercase();
        match name.as_str() {
            _ if self.0.contains(&name) => format!("${{{}}}", bash_name(&name)),
            "psitem" if self.0.iter().any(|n| n == "_") => format!("${{{}}}", bash_name("_")),
            "pwd" => "${PWD}".to_string(),
            "home" | "env:home" | "env:userprofile" => "${HOME}".to_string(),
            _ => text.to_string(),
        }
    }

    /// What an expression says, as the inside of a double-quoted string of
    /// bash's, where it names a place: a string, a variable, two of them put
    /// together, a path by one of PowerShell's own commands.
    fn value(&self, text: &str) -> Option<String> {
        let text = text.trim();
        let c: Vec<char> = text.chars().collect();
        let parts = split_at(&c, '+');
        if parts.len() > 1 {
            return parts.iter().map(|part| self.value(part)).collect();
        }
        let first = *c.first()?;
        let end = match first {
            '[' => end_of_call(&c, 0)?,
            '$' if c.get(1) != Some(&'(') => end_of_variable(&c, 0),
            _ => past(&c, 0),
        };
        let one = past_properties(&c, end) == c.len();
        let inner = |from: usize| c[from..end.saturating_sub(1)].iter().collect::<String>();
        match first {
            '(' if one => self.value(&inner(1)),
            '$' if one && c.get(1) == Some(&'(') => self.value(&inner(2)),
            '$' if one => Some(self.variable(&c[..end].iter().collect::<String>())),
            '"' if end == c.len() => {
                let text = self.string(text);
                Some(text[1..text.len() - 1].replace("\\\\", "/"))
            }
            '\'' if end == c.len() => {
                let text = inner(1);
                (!text.contains(['$', '`', '"'])).then(|| text.replace('\\', "/"))
            }
            '[' if one => self.combined(text),
            '(' | '$' | '"' | '\'' | '[' => None,
            _ => self.command(text),
        }
    }

    /// `[IO.Path]::Combine(a, b)`.
    fn combined(&self, text: &str) -> Option<String> {
        let lower = text.to_ascii_lowercase();
        let call = lower.trim_start_matches("[system.");
        let call = call.trim_start_matches('[').strip_prefix("io.path]::")?;
        let given = text[text.find('(')? + 1..].strip_suffix(')')?;
        let given: Vec<char> = given.chars().collect();
        let given = split_at(&given, ',').into_iter();
        let paths: Vec<String> = given.map(|p| self.value(&p)).collect::<Option<_>>()?;
        match call.split('(').next()? {
            "combine" => Some(joined(&paths)),
            "getfullpath" if paths.len() == 1 => paths.into_iter().next(),
            _ => None,
        }
    }

    /// What a command that only names a place prints.
    fn command(&self, text: &str) -> Option<String> {
        let words = words(text);
        let (head, args) = words.split_first()?;
        let mut paths = Vec::new();
        let mut parent = true;
        for arg in args {
            match arg.to_ascii_lowercase().as_str() {
                "-path" | "-literalpath" | "-childpath" | "-additionalchildpath" | "-force" => {}
                "-parent" => parent = true,
                "-leaf" => parent = false,
                option if option.starts_with('-') => return None,
                _ => paths.push(self.argument(arg)?),
            }
        }
        match (head.to_ascii_lowercase().as_str(), paths.as_slice()) {
            ("get-location" | "gl" | "pwd", []) => Some("${PWD}".to_string()),
            ("join-path", [_, _, ..]) => Some(joined(&paths)),
            ("resolve-path" | "rvpa" | "convert-path" | "cvpa" | "get-item" | "gi", [path]) => {
                Some(path.clone())
            }
            ("split-path", [path]) => {
                let (folder, name) = path.trim_end_matches('/').rsplit_once('/')?;
                Some(if parent { folder } else { name }.to_string())
            }
            _ => None,
        }
    }

    /// A word handed to a command, which needs no quotes there.
    fn argument(&self, word: &str) -> Option<String> {
        if word.starts_with(['"', '\'', '(', '$', '[']) {
            return self.value(word);
        }
        let plain = !word.contains(['"', '\'', '(', '$', '`', ',', ';', '|', '&', '{', '@', '*']);
        plain.then(|| word.replace('\\', "/"))
    }
}

fn joined(paths: &[String]) -> String {
    let mut out = String::new();
    for path in paths.iter().filter(|p| !p.is_empty()) {
        let path = match out.is_empty() {
            true => path.as_str(),
            false => path.trim_start_matches('/'),
        };
        if !out.is_empty() && !out.ends_with('/') {
            out.push('/');
        }
        out += path;
    }
    out
}

/// The name a variable has in the line as bash reads it: a variable of the
/// environment is its own, and no other of the name; `$_` is bash's.
fn bash_name(name: &str) -> String {
    match name.strip_prefix("env:") {
        Some(name) => name.to_ascii_uppercase(),
        None if name == "_" => "this_one".to_string(),
        None => name.to_string(),
    }
}

/// A block, with what stands in front of it: the condition or the list in
/// its header, and the name a loop gives each of that list.
struct Block {
    header: String,
    name: Option<String>,
    body: String,
    end: usize,
}

/// The block that begins at `i`: `foreach ($d in "a", "b") { … }`, `"a" | %
/// { … }`, `if (…) { … }`, `else { … }`.
fn block(c: &[char], i: usize) -> Option<Block> {
    let blanks = |from: usize| {
        let from = from.min(c.len());
        let n = c[from..].iter().take_while(|x| x.is_whitespace()).count();
        from + n
    };
    let word = |from: usize| -> String {
        let named = |x: &&char| x.is_alphanumeric() || matches!(x, '-' | '%');
        c[from..].iter().take_while(named).collect()
    };
    let body = |at: usize| -> Option<(String, usize)> {
        let end = past_brackets(c, at, '{', '}').filter(|_| c.get(at) == Some(&'{'))?;
        Some((c[at + 1..end - 1].iter().collect(), end))
    };
    let first = word(i);
    let at = blanks(i + first.len());
    let headed = c.get(at) == Some(&'(');
    match first.to_ascii_lowercase().as_str() {
        "if" | "elseif" | "while" | "for" | "foreach" | "switch" if headed => {
            let close = past_brackets(c, at, '(', ')')?;
            let header: String = c[at + 1..close - 1].iter().collect();
            let (body, end) = body(blanks(close))?;
            let given = header.split_once(" in ").filter(|_| first.len() == 7);
            let name = given.map(|(name, _)| name.trim().trim_start_matches('$'));
            Some(Block {
                name: name.map(str::to_ascii_lowercase),
                header: given.map_or(header.clone(), |(_, list)| list.to_string()),
                body,
                end,
            })
        }
        "else" | "do" | "try" | "finally" | "catch" => {
            let (body, end) = body(at)?;
            Some(Block {
                header: ":".to_string(),
                name: None,
                body,
                end,
            })
        }
        "" if matches!(c[i], '"' | '\'' | '@' | '(' | '$') => {
            let pipe = end_of_statement(c, i);
            let from = blanks(pipe + 1);
            let runs = c.get(pipe) == Some(&'|') && c.get(pipe + 1) != Some(&'|');
            let each = word(from.min(c.len())).to_ascii_lowercase();
            if !runs || !matches!(each.as_str(), "%" | "foreach" | "foreach-object") {
                return None;
            }
            let (body, end) = body(blanks(from + each.len()))?;
            Some(Block {
                header: c[i..pipe].iter().collect(),
                name: Some("_".to_string()),
                body,
                end,
            })
        }
        _ => None,
    }
}

fn without_scope(name: &str) -> &str {
    let scopes = ["global:", "script:", "local:", "private:"];
    let scoped = scopes.iter().find(|scope| {
        name.get(..scope.len())
            .is_some_and(|n| n.eq_ignore_ascii_case(scope))
    });
    scoped.map_or(name, |scope| &name[scope.len()..])
}

fn ends_a_statement(c: char) -> bool {
    matches!(c, ';' | '\n' | '{' | '|' | '&' | '(')
}

/// The assignment that begins at `i`: `$d = …`, `$env:D = …`, `[string]$d = …`.
fn assignment(c: &[char], i: usize) -> Option<Assignment> {
    let mut at = i;
    if c[at] == '[' {
        at = past_brackets(c, at, '[', ']')?;
    }
    if c.get(at) != Some(&'$') {
        return None;
    }
    let end = end_of_variable(c, at);
    let name: String = c[at + 1..end].iter().collect();
    let name = name.trim_start_matches('{').trim_end_matches('}');
    let blanks = |from: usize| {
        let n = c[from..].iter().take_while(|x| matches!(x, ' ' | '\t'));
        from + n.count()
    };
    let mut at = blanks(end);
    let adds = c.get(at) == Some(&'+');
    at += usize::from(adds);
    if name.is_empty() || c.get(at) != Some(&'=') || c.get(at + 1) == Some(&'=') {
        return None;
    }
    Some(Assignment {
        name: without_scope(name).to_ascii_lowercase(),
        adds,
        value: blanks(at + 1),
    })
}

/// Where the statement that `i` stands in ends.
fn end_of_statement(c: &[char], mut i: usize) -> usize {
    while i < c.len() && !matches!(c[i], ';' | '\n' | '|' | '&' | '}' | ')') {
        i = past(c, i);
    }
    i.min(c.len())
}

/// Where the variable that begins at `i` ends: `$d`, `${d}`, `$env:D`.
fn end_of_variable(c: &[char], i: usize) -> usize {
    if c.get(i + 1) == Some(&'{') {
        let close = c[i..].iter().position(|x| *x == '}');
        return close.map_or(c.len(), |n| i + n + 1);
    }
    let of_a_name = |x: &char| x.is_alphanumeric() || *x == '_';
    let run = |from: usize| from + c[from..].iter().take_while(|x| of_a_name(x)).count();
    let end = run(i + 1);
    // `$env:D`, and not `"$d: x"`.
    match (c.get(end), c.get(end + 1)) {
        (Some(':'), Some(x)) if end > i + 1 && of_a_name(x) => run(end + 1),
        _ => end,
    }
}

/// Where a call of a type's own function that begins at `i` ends:
/// `[IO.Path]::Combine(…)`.
fn end_of_call(c: &[char], i: usize) -> Option<usize> {
    let close = past_brackets(c, i, '[', ']')?;
    if c.get(close..close + 2)? != [':', ':'] {
        return None;
    }
    let open = close + 2 + c[close + 2..].iter().position(|x| !x.is_alphanumeric())?;
    match c[open] {
        '(' => past_brackets(c, open, '(', ')'),
        _ => None,
    }
}

/// Past the properties that say the same place again: `.Path`, `.FullName`.
fn past_properties(c: &[char], mut i: usize) -> usize {
    while c.get(i) == Some(&'.') {
        let name: String = c[i + 1..]
            .iter()
            .take_while(|x| x.is_alphanumeric())
            .collect();
        let end = i + 1 + name.len();
        match name.to_ascii_lowercase().as_str() {
            "path" | "providerpath" | "fullname" => i = end,
            "tostring" if c.get(end..end + 2) == Some(&['(', ')']) => i = end + 2,
            _ => break,
        }
    }
    i
}

/// `c` cut at each `at` that stands in no quotes and no brackets.
fn split_at(c: &[char], at: char) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut i = 0;
    while i < c.len() {
        if c[i] == at {
            out.push(String::new());
            i += 1;
            continue;
        }
        let end = past(c, i);
        out.last_mut()
            .expect("there is one")
            .extend(&c[i..end.max(i + 1)]);
        i = end.max(i + 1);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_for_a_place_is_spelled_as_bash_has_it() {
        for (line, want) in [
            ("echo x > \"$pwd/a\"", "echo x > \"${PWD}/a\""),
            ("echo x > $Pwd/a", "echo x > ${PWD}/a"),
            ("echo x > \"$($pwd.Path)/a\"", "echo x > \"${PWD}/a\""),
            (
                "echo x > \"$((Get-Location).Path)/a\"",
                "echo x > \"${PWD}/a\"",
            ),
            ("echo x > \"$pwd.Path\"", "echo x > \"${PWD}.Path\""),
            ("sc (Join-Path $PWD a.txt) x", "sc \"${PWD}/a.txt\" x"),
            (
                "sc (Join-Path -Path b -ChildPath 'c d') x",
                "sc \"b/c d\" x",
            ),
            ("sc (Join-Path b\\c d) x", "sc \"b/c/d\" x"),
            ("sc (Join-Path (Split-Path a/b) c) x", "sc \"a/c\" x"),
            ("sc (Resolve-Path a/b).Path x", "sc \"a/b\" x"),
            ("sc \"$((gi a).FullName)/b\" x", "sc \"a/b\" x"),
            ("sc ([IO.Path]::Combine('a', \"b\")) x", "sc \"a/b\" x"),
            ("$D = \"a\"; sc \"$d/b\" x", "d=\"a\"; sc \"${d}/b\" x"),
            (
                "$d = 'a'; $f = $d + '/b'; sc $F x",
                "d=\"a\"; f=\"${d}/b\"; sc ${f} x",
            ),
            ("$env:D = 'a'; sc $env:d x", "D=\"a\"; sc ${D} x"),
            (
                "$d = 'a'; $d += '/b'; sc $d x",
                "d=\"a\"; d=\"${d}/b\"; sc ${d} x",
            ),
            ("$d = gc x; sc $d x", "read d; gc x; sc ${d} x"),
            ("[string]$d = \"a\"; ls $d", "d=\"a\"; ls ${d}"),
            (
                "foreach ($D in \"a\", 'b') { cd $d }; ls",
                "(d=\"a\";  cd ${d} ); (d=\"b\";  cd ${d} ); ; ls",
            ),
            (
                "foreach ($d in gci) { ls $d }",
                "gci; (read d;  ls ${d} ); ",
            ),
            (
                "'a', 'b' | % { ls \"$_/x\" }",
                "(this_one=\"a\";  ls \"${this_one}/x\" ); (this_one=\"b\";  ls \"${this_one}/x\" ); ",
            ),
            (
                "if (Test-Path a) { cd a } else { cd b }",
                "Test-Path a; ( cd a );  :; ( cd b ); ",
            ),
        ] {
            assert_eq!(spelled(line).as_deref(), Some(want), "{line}");
        }
        for line in [
            "echo x > a",
            "echo $x",
            "echo \"$x\" 'a $pwd'",
            "(Remove-Item a)",
            "(cd a; ls)",
            "f() { ls; }",
            "x=(a b); echo ${x[@]}",
            "echo $env:PATH",
            "if [ -f a ]; then ls; fi",
            "for f in a b; do ls; done",
            "while read f; do ls; done",
            "echo $((1 + 2))",
        ] {
            assert_eq!(spelled(line), None, "{line}");
        }
    }
}
