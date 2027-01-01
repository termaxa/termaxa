//! What zsh reads and bash does not, spelled as bash would have it.
//!
//! Claude Code runs a command in the person's own shell, and on a Mac that
//! is zsh. It has short forms of its own: `if [[ -d x ]] { … }`, `for f (a
//! b) …`, `repeat 3 …`, `() { … }`, `=(…)`. bash refuses such a line, so what
//! stands in one can be read zsh's way without a doubt about the other.
//! `spelled` writes the line again, for the reading of zsh
//! (`shell::Reading::Zsh`), of which only what refuses counts.
//!
//! Until 0.30.3 a command in one of these places was no command to the gate:
//! the default asked, and observe mode ran what the floor refuses.

use crate::scan::{arithmetic_end, end_of_word, heredoc_at, past, past_brackets, past_heredoc};

/// Where the qualifiers end that open at `i`, zsh's word on which of the
/// files a pattern names it means: `*(N)`, `~/.zshrc(.)`, `*(om[1,3])`. The
/// name in front of them is what the word names.
pub fn qualifiers_end(c: &[char], i: usize) -> Option<usize> {
    let ahead = *c.get(i.checked_sub(1)?)?;
    if c[i] != '('
        || ahead.is_whitespace()
        || matches!(
            ahead,
            '$' | '=' | '<' | '>' | '(' | ')' | ';' | '&' | '|' | '`'
        )
    {
        return None;
    }
    let close = i + c[i..].iter().position(|x| *x == ')')?;
    let held = &c[i + 1..close];
    let fits = |x: &char| {
        x.is_ascii_alphanumeric()
            || matches!(
                x,
                '.' | '/' | '@' | '=' | '*' | '%' | '^' | '-' | '+' | ',' | ':' | '#' | '[' | ']'
            )
    };
    let ends = c.get(close + 1).is_none_or(|x| {
        x.is_whitespace() || matches!(x, ';' | '&' | '|' | '<' | '>' | ')' | '}' | '`')
    });
    (ends && held.iter().all(fits) && held.iter().any(|x| !x.is_ascii_digit())).then_some(close + 1)
}

/// `line` with zsh's own forms written as bash's, or `None` where it has
/// none.
pub fn spelled(line: &str) -> Option<String> {
    let c: Vec<char> = line.chars().collect();
    let mut walk = Walk {
        c: &c,
        i: 0,
        out: String::with_capacity(line.len() + 8),
        begins: true,
        command: 0,
        groups: 0,
        changed: false,
    };
    walk.run();
    (walk.changed && walk.out != line).then_some(walk.out)
}

struct Walk<'a> {
    c: &'a [char],
    i: usize,
    out: String,
    /// Whether a command may begin here.
    begins: bool,
    /// Where the command begins in `out`.
    command: usize,
    /// How many `{ … }` are open.
    groups: usize,
    changed: bool,
}

impl Walk<'_> {
    fn run(&mut self) {
        // The heredocs named on this line of it, whose bodies follow it.
        let mut heredocs: Vec<(String, bool, bool)> = Vec::new();
        while let Some(&x) = self.c.get(self.i) {
            let next = self.c.get(self.i + 1).copied();
            match x {
                '#' if self.opens_a_word() => {
                    let end = self.c[self.i..].iter().position(|x| *x == '\n');
                    self.keep(end.map_or(self.c.len(), |n| self.i + n));
                }
                '\n' if !heredocs.is_empty() => {
                    let mut at = self.i + 1;
                    for (delimiter, tabs, literal) in heredocs.drain(..) {
                        at = past_heredoc(self.c, at, &delimiter, tabs, literal);
                    }
                    self.keep(at);
                    self.starts();
                }
                '<' if next == Some('<') && self.c.get(self.i + 2) != Some(&'<') => {
                    let (heredoc, end) = heredoc_at(self.c, self.i);
                    heredocs.extend(heredoc);
                    self.keep(end);
                }
                ';' | '&' | '|' | '\n' => {
                    self.keep(self.i + 1);
                    self.starts();
                }
                x if x.is_whitespace() => self.keep(self.i + 1),
                // `=(sort a)`, a file with what the command prints.
                '=' if self.opens_a_word() && next == Some('(') => {
                    self.write("<", 1);
                    self.inner();
                }
                // `=rm`, the path of `rm`.
                '=' if self.opens_a_word() && next.is_some_and(|x| x.is_alphabetic()) => {
                    self.write("", 1);
                }
                '$' if matches!(next, Some('=' | '~' | '^')) => {
                    self.write("$", 2);
                    self.begins = false;
                }
                '$' if next == Some('{') => self.expansion(),
                '$' if arithmetic_end(self.c, self.i + 1, false).is_some() => {
                    self.keep(arithmetic_end(self.c, self.i + 1, false).unwrap_or(self.i + 1));
                    self.begins = false;
                }
                '$' | '<' | '>' if next == Some('(') => {
                    self.keep(self.i + 1);
                    self.inner();
                }
                '(' if self.begins && next == Some(')') => {
                    // `() { … }`, a function run where it is written.
                    self.write("", 2);
                }
                '(' if next == Some(')') => {
                    // `f g () { … }`: the base reads one name.
                    let names = self.out[self.command..].trim();
                    let several = names.split_whitespace().count() > 1;
                    let plain = |x: char| x.is_alphanumeric() || " _-.".contains(x);
                    if several && names.chars().all(plain) {
                        self.out.truncate(self.command);
                        self.write("", 2);
                    } else {
                        self.keep(self.i + 2);
                    }
                    self.starts();
                }
                '(' if self.begins => match arithmetic_end(self.c, self.i, false) {
                    Some(end) => {
                        self.keep(end);
                        self.begins = false;
                    }
                    None => {
                        self.keep(self.i + 1);
                        self.starts();
                    }
                },
                // `*(N)`.
                '(' if qualifiers_end(self.c, self.i).is_some() => {
                    let end = qualifiers_end(self.c, self.i).unwrap_or(self.i + 1);
                    self.write("", end - self.i);
                }
                '(' => match past_brackets(self.c, self.i, '(', ')') {
                    Some(end) => self.keep(end),
                    None => self.keep(self.i + 1),
                },
                '{' if self.begins && !self.opens_a_choice() => {
                    self.keep(self.i + 1);
                    self.groups += 1;
                    // `{rm x}`.
                    if next.is_some_and(|x| !x.is_whitespace()) {
                        self.write(" ", 0);
                    }
                    self.starts();
                }
                // `a{b,c}` and `{}`, which are words.
                '{' if self.in_a_word().is_some() => {
                    self.keep(self.in_a_word().unwrap_or(self.i + 1));
                    self.begins = false;
                }
                // Alone, and at the end of a word: `{rm x}`.
                '}' if self.groups > 0 && self.ends_a_word() => {
                    self.groups -= 1;
                    let ended = self.out.trim_end().ends_with([';', '&', '\n', '{']);
                    if !ended {
                        self.write(";", 0);
                    }
                    self.keep(self.i + 1);
                    self.starts();
                    self.behind_a_group();
                }
                _ if self.begins => self.word(),
                _ => {
                    self.keep(past(self.c, self.i));
                }
            }
        }
    }

    /// Copies what stands up to `to`.
    fn keep(&mut self, to: usize) {
        let to = to.clamp(self.i, self.c.len());
        self.out.extend(&self.c[self.i..to]);
        self.i = to;
    }

    /// Writes `text` for the next `taken` characters.
    fn write(&mut self, text: &str, taken: usize) {
        self.out.push_str(text);
        self.i = (self.i + taken).min(self.c.len());
        self.changed = true;
    }

    /// A command may begin here.
    fn starts(&mut self) {
        self.begins = true;
        self.command = self.out.len();
    }

    fn opens_a_word(&self) -> bool {
        self.i.checked_sub(1).is_none_or(|k| {
            let ahead = self.c[k];
            ahead.is_whitespace() || matches!(ahead, ';' | '&' | '|' | '(' | '{' | '!')
        })
    }

    /// Whether a word ends with what is next.
    fn ends_a_word(&self) -> bool {
        self.c.get(self.i + 1).is_none_or(|x| {
            x.is_whitespace() || matches!(x, ';' | '&' | '|' | '<' | '>' | ')' | '}')
        })
    }

    /// Where the `}` stands that closes the `{` here in the same word, past
    /// it.
    fn in_a_word(&self) -> Option<usize> {
        let end = past_brackets(self.c, self.i, '{', '}')?;
        let blank = |x: &char| x.is_whitespace() || matches!(x, ';' | '&' | '|');
        (!self.c[self.i..end].iter().any(blank)).then_some(end)
    }

    /// `{a,b}` and `{1..3}`, which are words.
    fn opens_a_choice(&self) -> bool {
        let word = &self.c[self.i..end_of_word(self.c, self.i)];
        let held: String = word.iter().collect();
        held.ends_with('}') && (held.contains(',') || held.contains(".."))
    }

    /// The next thing on this line that is no blank.
    fn next_word(&self, mut from: usize) -> usize {
        while matches!(self.c.get(from), Some(' ' | '\t')) {
            from += 1;
        }
        from
    }

    /// A substitution whose `(` is next, its commands spelled in their turn.
    fn inner(&mut self) {
        let from = self.i + 1;
        let end = crate::scan::substitution_end(self.c, from).unwrap_or(self.c.len());
        let held: String = self.c[from.min(end)..end].iter().collect();
        self.keep(from);
        match crate::scan::deeper(|| spelled(&held)) {
            Some(read) => self.write(&read, end - from.min(end)),
            None => self.keep(end),
        }
        self.begins = false;
    }

    /// `${=x}`, `${(z)x}` and `${~x}`: the value of `x`, split or not. Any
    /// other flag makes another of it (`${(U)x}`), and stays.
    fn expansion(&mut self) {
        let end = past(self.c, self.i);
        let mut at = self.i + 2;
        if self.c.get(at) == Some(&'(') {
            let flags = self.c[at + 1..]
                .iter()
                .take_while(|x| matches!(x, 'z' | 'f' | '@'));
            let end = at + 1 + flags.count();
            if self.c.get(end) == Some(&')') {
                at = end + 1;
            }
        }
        while matches!(self.c.get(at), Some('=' | '~' | '^')) {
            at += 1;
        }
        let name = self
            .c
            .get(at)
            .is_some_and(|x| x.is_alphabetic() || *x == '_');
        if name && at > self.i + 2 {
            self.write("${", at - self.i);
        }
        self.keep(end);
        self.begins = false;
    }

    /// Behind the `}` of a group: `else`, which goes on, and `always`.
    fn behind_a_group(&mut self) {
        let at = self.next_word(self.i);
        let end = end_of_word(self.c, at);
        let word: String = self.c[at..end].iter().collect();
        if matches!(word.as_str(), "else" | "elif" | "always") {
            let taken = if word == "always" { end } else { at };
            self.write("; ", taken - self.i);
            self.starts();
        }
    }

    /// The first word of a command.
    fn word(&mut self) {
        let end = end_of_word(self.c, self.i);
        let word: String = self.c[self.i..end].iter().collect();
        let behind = self.next_word(end);
        match word.as_str() {
            "then" | "do" | "else" | "!" | "time" | "noglob" | "nocorrect" | "-" | "builtin"
            | "command" | "exec" => {
                self.keep(end);
                self.starts();
            }
            "if" | "elif" | "while" | "until" => {
                self.keep(behind);
                self.starts();
                self.condition();
            }
            // `repeat 3 rm x`, and `repeat 3 { … }`.
            "repeat" => {
                let times = end_of_word(self.c, behind);
                let more = self.next_word(times);
                match self.c.get(more) {
                    Some(x) if !matches!(x, ';' | '\n' | '&' | '|') => {
                        self.write("", more - self.i);
                        self.starts();
                    }
                    _ => {
                        self.keep(end);
                        self.begins = false;
                    }
                }
            }
            // `for f (a b) rm $f`, `foreach f (a b) … end`.
            "for" | "foreach" => {
                let open = self.c[behind..]
                    .iter()
                    .position(|x| !(x.is_alphanumeric() || matches!(x, '_' | ' ')))
                    .map(|n| behind + n)
                    .filter(|open| self.c[*open] == '(' && *open > behind);
                let close = open.and_then(|open| past_brackets(self.c, open, '(', ')'));
                let names = |open: usize| self.c[behind..open].iter().collect::<String>();
                match (open.map(names), open.zip(close)) {
                    (Some(names), Some((open, close)))
                        if !names.split_whitespace().any(|w| w == "in") =>
                    {
                        let list: String = self.c[open + 1..close - 1].iter().collect();
                        let text = format!("for {} in {list}; ", names.trim_end());
                        self.write(&text, close - self.i);
                        self.starts();
                    }
                    _ => {
                        self.keep(end);
                        self.begins = false;
                    }
                }
            }
            // `function { … }`, and `function f g { … }`.
            "function" => {
                let brace = self.c[behind..].iter().position(|x| *x == '{');
                let names = brace.map(|n| self.c[behind..behind + n].iter().collect::<String>());
                let plain = |x: char| x.is_alphanumeric() || " _-.".contains(x);
                match names {
                    Some(names)
                        if names.chars().all(plain) && names.split_whitespace().count() != 1 =>
                    {
                        self.write("", behind + names.chars().count() - self.i);
                        self.starts();
                    }
                    _ => {
                        self.keep(end);
                        self.begins = false;
                    }
                }
            }
            // `case x { a) … }`.
            "case" => {
                let looked = end_of_word(self.c, behind);
                let brace = self.next_word(looked);
                self.keep(looked);
                if self.c.get(brace) == Some(&'{') {
                    self.write(" in", brace + 1 - self.i);
                }
                self.begins = false;
            }
            // `emulate -L sh -c '…'`.
            "emulate" => {
                let mut at = behind;
                while self.c.get(at) == Some(&'-') {
                    at = self.next_word(end_of_word(self.c, at));
                }
                let shell: String = self.c[at..end_of_word(self.c, at)].iter().collect();
                if matches!(shell.as_str(), "sh" | "ksh" | "csh" | "zsh") {
                    self.write("", at - self.i);
                } else {
                    self.keep(end);
                }
                self.begins = false;
            }
            // Its own expansions are spelled where the walk meets them.
            _ if word.contains(['$', '=', '<', '>', '(']) => {
                self.keep(self.i + 1);
                self.begins = false;
            }
            _ => {
                self.keep(end);
                self.begins = false;
            }
        }
    }

    /// What an `if` or a `while` asks, with no `then` or `do` behind it.
    fn condition(&mut self) {
        let text: String = self.c[self.i..].iter().take(2).collect();
        let end = match text.as_str() {
            "[[" => {
                let mut at = self.i + 2;
                loop {
                    at = self.next_word(at);
                    let word = end_of_word(self.c, at);
                    if word == at {
                        return;
                    }
                    if self.c[at..word].iter().collect::<String>() == "]]" {
                        break word;
                    }
                    at = word;
                }
            }
            "((" => match arithmetic_end(self.c, self.i, false) {
                Some(end) => end,
                None => return,
            },
            _ if text.starts_with('(') => match past_brackets(self.c, self.i, '(', ')') {
                Some(end) => end,
                None => return,
            },
            _ => return,
        };
        let behind = self.next_word(end);
        let word: String = self.c[behind..end_of_word(self.c, behind)].iter().collect();
        let goes_on = self
            .c
            .get(behind)
            .is_none_or(|x| matches!(x, ';' | '&' | '|' | '\n' | ')' | '<' | '>' | '#'));
        if goes_on || matches!(word.as_str(), "then" | "do") {
            return;
        }
        self.keep(end);
        self.write("; ", behind - end);
        self.starts();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_of_zshs_own_is_written_as_bash_has_it() {
        for (line, read) in [
            ("if [[ -d x ]] { rm y }", "if [[ -d x ]]; { rm y ;}"),
            ("if [[ -d x ]] rm y", "if [[ -d x ]]; rm y"),
            (
                "if [[ -d x ]] { ls } else { rm y }",
                "if [[ -d x ]]; { ls ;}; else { rm y ;}",
            ),
            ("while (( n < 3 )) { rm y }", "while (( n < 3 )); { rm y ;}"),
            ("for f (a b) rm $f", "for f in a b;  rm $f"),
            (
                "foreach f (*.txt) rm $f; end",
                "for f in *.txt;  rm $f; end",
            ),
            ("repeat 3 rm y", "rm y"),
            ("repeat 3 { rm y }", "{ rm y ;}"),
            ("{ ls } always { rm y }", "{ ls ;};  { rm y ;}"),
            ("() { rm y } a", " { rm y ;} a"),
            ("function { rm y }", "{ rm y ;}"),
            ("function f g { rm y }; f", "{ rm y ;}; f"),
            ("f g () { rm y }; f", " { rm y ;}; f"),
            ("case x { x) rm y;; }", "case x in x) rm y;; }"),
            ("cat =(rm y)", "cat <(rm y)"),
            ("=rm y", "rm y"),
            ("{rm y}", "{ rm y;}"),
            (
                "{ rm a{b,c}; ls; }; if [[ x ]] rm d",
                "{ rm a{b,c}; ls; }; if [[ x ]]; rm d",
            ),
            ("x='rm y'; ${=x}; $=x; ${(z)x}", "x='rm y'; ${x}; $x; ${x}"),
            ("emulate -L sh -c 'rm y'", "sh -c 'rm y'"),
            ("rm -f ~/.zshrc(N) x/*(.)", "rm -f ~/.zshrc x/*"),
            ("echo x >> ~/.zshrc(N)", "echo x >> ~/.zshrc"),
            ("x=$(repeat 2 rm y)", "x=$(rm y)"),
        ] {
            assert_eq!(spelled(line).as_deref(), Some(read), "{line}");
        }
    }

    #[test]
    fn a_line_bash_reads_is_left_as_it_is() {
        for line in [
            "git status && ls",
            "if [ -d x ]; then rm y; fi",
            "if [[ -d x && -f y ]]; then { rm y; }; else ls; fi",
            "if (( n > 3 )) && [[ -d x ]]; then ls; fi",
            "while read -r l; do echo \"$l\"; done < f",
            "for f in *.txt; do rm \"$f\"; done",
            "for ((i = 0; i < 3; i++)); do ls; done",
            "f() { rm y; }; f",
            "f () { rm y; }; f",
            "function f { rm y; }; f",
            "{ ls; rm y; } > log",
            "case $x in a) ls;; b|c) rm y;; esac",
            "a=(1 2 3); echo ${a[@]} ${#a[@]} ${a:-x}",
            "x=$((n + 1)); ((n++)); echo $x",
            "echo a{b,c} ${x%.*} $'it\\'s' \"it's\"",
            "find . -name '*.rs' -exec rm {} \\;",
            "docker ps --format '{{.Names}}' | head",
            "cat > x.js <<'EOF'\nif (a) { b() } else { c }\nfor (const x of y) { z }\nEOF\nls",
            "python3 - <<EOF\nfor x (y) {\nEOF",
            "cp a b # if [[ x ]] { y }",
            "[[ $a == (b|c) ]] && ls",
            "curl -d a=b 'http://x?=y' --x=y",
            "{ find . -name x -exec rm {} \\; ; }",
            "{echo,hi}",
            "for x in {1..3}; do ls; done",
            "ls x(1) 2>/dev/null || true",
        ] {
            assert_eq!(spelled(line), None, "{line}");
        }
    }

    #[test]
    fn qualifiers_are_what_stands_behind_a_name() {
        let end = |word: &str| {
            let c: Vec<char> = word.chars().collect();
            let i = c.iter().position(|x| *x == '(').expect("a parenthesis");
            qualifiers_end(&c, i)
        };
        for word in [
            "*(N)",
            "x(.)",
            "*.log(om[1,3])",
            "~/.zshrc(#qN)",
            "d/*(mh+24)",
        ] {
            assert_eq!(end(word), Some(word.chars().count()), "{word}");
        }
        for word in [
            "f()",
            "*.(js|ts)",
            "a(1)",
            "x=(N)",
            "$(N)",
            "<(N)",
            "print(x, y)",
            "a(N)b",
        ] {
            assert_eq!(end(word), None, "{word}");
        }
    }
}
