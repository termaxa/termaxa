//! Where a string, an expansion, a substitution and a word end.
//!
//! One walk for every place that has to step over one, read as bash reads
//! them. Until 0.30.3 five places closed a `$( … )` and a `${ … }` each in
//! its own way, and each could be walked past a command the shell runs:
//! `echo ${x:-"}"}; rm -rf ~` kept the `rm` inside the expansion, and in
//! `echo "$(case x in x) rm -rf ~;; esac)"` the pattern's `)` closed the
//! substitution, so that nothing behind it was read.
//!
//! Every function takes a place in the text and returns the one after what
//! stands there, the text's end where nothing closes it, or `None` where
//! the caller has to know that nothing did.

use std::cell::Cell;

/// How many substitutions and expansions, or blocks and groups, are read
/// inside one another. A walk that went on to the bottom of whatever a line
/// holds would run out of stack, and a hook that dies says nothing.
pub const DEEPEST: usize = 100;

thread_local! {
    static DEPTH: Cell<usize> = const { Cell::new(0) };
    static GAVE_UP: Cell<bool> = const { Cell::new(false) };
}

/// `read`, one level further down; `None` where that is too deep, and the
/// line is refused for it (`gave_up`).
pub fn deeper<T>(read: impl FnOnce() -> Option<T>) -> Option<T> {
    let depth = DEPTH.with(Cell::get);
    if depth >= DEEPEST {
        give_up();
        return None;
    }
    DEPTH.with(|d| d.set(depth + 1));
    let out = read();
    DEPTH.with(|d| d.set(depth));
    out
}

/// Something on this line is nested deeper than is read.
pub fn give_up() {
    GAVE_UP.with(|g| g.set(true));
}

/// Whether anything was since this was last asked.
pub fn gave_up() -> bool {
    GAVE_UP.with(|g| g.replace(false))
}

/// Whether something on this line stands deeper inside others than is read,
/// found in one walk through it: substitutions, groups and blocks, outside
/// the quotes and the heredocs.
pub fn too_deep(line: &str) -> bool {
    // What was given up before this line stays so.
    let before = gave_up();
    let out = goes_too_deep(line);
    GAVE_UP.with(|g| g.set(before || out));
    out
}

fn goes_too_deep(line: &str) -> bool {
    let c: Vec<char> = line.chars().collect();
    let mut open = 0usize;
    let mut heredocs: Vec<(String, bool, bool)> = Vec::new();
    let mut i = 0;
    while let Some(&x) = c.get(i) {
        match x {
            '#' if begins_word(&c, i) => {
                while c.get(i).is_some_and(|x| *x != '\n') {
                    i += 1;
                }
            }
            '\n' if !heredocs.is_empty() => {
                i += 1;
                for (delimiter, tabs, literal) in heredocs.drain(..) {
                    i = past_heredoc(&c, i, &delimiter, tabs, literal);
                }
            }
            '<' if c.get(i + 1) == Some(&'<') && c.get(i + 2) != Some(&'<') => {
                let (heredoc, end) = heredoc_at(&c, i);
                heredocs.extend(heredoc);
                i = end;
            }
            '(' | '{' => {
                open += 1;
                i += 1;
            }
            ')' | '}' => {
                open = open.saturating_sub(1);
                i += 1;
            }
            '$' if c.get(i + 1) == Some(&'(') => i += 1,
            x if x.is_ascii_lowercase() && begins_word(&c, i) => {
                let from = i;
                while c.get(i).is_some_and(|x| x.is_ascii_lowercase()) {
                    i += 1;
                }
                match c[from..i].iter().collect::<String>().as_str() {
                    "if" | "for" | "while" | "until" | "case" | "select" => open += 1,
                    "fi" | "done" | "esac" => open = open.saturating_sub(1),
                    _ => {}
                }
            }
            _ => i = past(&c, i),
        }
        if open > DEEPEST || GAVE_UP.with(Cell::get) {
            return true;
        }
    }
    false
}

/// The heredoc whose `<<` is at `i`, as its delimiter, whether the tabs in
/// front of it are taken off (`<<-`) and whether the shell expands nothing in
/// its body; and where its word ends.
pub fn heredoc_at(c: &[char], i: usize) -> (Option<(String, bool, bool)>, usize) {
    let tabs = c.get(i + 2) == Some(&'-');
    let mut at = i + 2 + usize::from(tabs);
    while matches!(c.get(at), Some(' ' | '\t')) {
        at += 1;
    }
    let end = crate::shell::heredoc_word_end(c, at);
    let word: String = c[at.min(end)..end].iter().collect();
    let heredoc = crate::shell::heredoc_delimiter(&word)
        .map(|(delimiter, literal)| (delimiter, tabs, literal));
    (heredoc, end.max(i + 2))
}

/// Where what begins at `i` ends: a quoted string, a substitution, an
/// expansion or a parenthesis with all it holds, an escaped character, or
/// the one character.
pub fn past(c: &[char], i: usize) -> usize {
    let end = match (c[i], c.get(i + 1)) {
        ('\\', _) => i + 2,
        ('\'' | '`', _) => past_quote(c, i),
        ('"', _) => past_double(c, i),
        ('$', Some('\'')) => past_ansi(c, i + 1),
        ('$', Some('(')) => past_substitution(c, i + 1),
        ('$', Some('{')) => brace_end(c, i + 1, false).unwrap_or(c.len()),
        ('(', _) => past_brackets(c, i, '(', ')').unwrap_or(c.len()),
        _ => i + 1,
    };
    end.min(c.len())
}

/// Where the word that begins at `i` ends, the quotes, substitutions and
/// arrays in it read over.
pub fn end_of_word(c: &[char], mut i: usize) -> usize {
    while c.get(i).is_some_and(|x| !x.is_whitespace()) {
        i = past(c, i);
    }
    i.min(c.len())
}

/// The words of `text`, quotes kept, with what a substitution spells in the
/// word it stands in. One that the text does not close (`S=$(cd src` of
/// `S=$(cd src; pwd)`) runs to its end.
pub fn words(text: &str) -> Vec<String> {
    let c: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < c.len() {
        let end = end_of_word(&c, i);
        if end > i {
            out.push(c[i..end].iter().collect());
        }
        i = end.max(i + 1);
    }
    out
}

/// Past a `'…'` or `` `…` `` that begins at `i`.
fn past_quote(c: &[char], i: usize) -> usize {
    let q = c[i];
    let mut k = i + 1;
    while let Some(&x) = c.get(k) {
        match x {
            '\\' if q == '`' => k += 2,
            x if x == q => return k + 1,
            _ => k += 1,
        }
    }
    c.len()
}

/// Past the `'…'` of a `$'…'`, where a backslash takes the quote after it.
fn past_ansi(c: &[char], i: usize) -> usize {
    let mut k = i + 1;
    while let Some(&x) = c.get(k) {
        match x {
            '\\' => k += 2,
            '\'' => return k + 1,
            _ => k += 1,
        }
    }
    c.len()
}

/// Past a `"…"` that begins at `i`, with what runs or expands in it.
fn past_double(c: &[char], i: usize) -> usize {
    let mut k = i + 1;
    while let Some(&x) = c.get(k) {
        k = match (x, c.get(k + 1)) {
            ('"', _) => return k + 1,
            ('\\', _) => k + 2,
            ('`', _) => past_quote(c, k),
            ('$', Some('(')) => past_substitution(c, k + 1),
            ('$', Some('{')) => brace_end(c, k + 1, true).unwrap_or(c.len()),
            _ => k + 1,
        };
    }
    c.len()
}

/// Past the bracket that closes the one at `i`, or `None` when none does.
pub fn past_brackets(c: &[char], i: usize, open: char, close: char) -> Option<usize> {
    let mut depth = 0usize;
    let mut k = i;
    while let Some(&x) = c.get(k) {
        k = match x {
            x if x == open => {
                depth += 1;
                k + 1
            }
            x if x == close => {
                // A close with none open: `i` stood at no bracket.
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(k + 1);
                }
                k + 1
            }
            '\\' | '\'' | '"' | '`' | '$' => past(c, k),
            _ => k + 1,
        };
    }
    None
}

/// Past the `))` that closes the `((` at `i`, where what stands between is
/// arithmetic: names, numbers and what the shell expands, with an operator
/// between any two. `None` for anything else, `((cd x; ls) | wc)` and, to a
/// shell without arithmetic of its own, `((rm x))` among them. `parts` is for
/// a `for ((a; b; c))`.
pub fn arithmetic_end(c: &[char], i: usize, parts: bool) -> Option<usize> {
    let opens = c[i.min(c.len())..]
        .iter()
        .take_while(|x| **x == '(')
        .take(9)
        .count();
    if !(2..9).contains(&opens) {
        return None;
    }
    let mut k = i + 2;
    let mut depth = 0usize;
    // Whether a value ends here, and whether there is a blank behind it.
    let (mut value, mut blank) = (false, false);
    loop {
        let x = *c.get(k)?;
        match x {
            ')' if depth == 0 => {
                return (c.get(k + 1) == Some(&')')).then_some(k + 2);
            }
            ')' => {
                depth -= 1;
                (value, blank) = (true, false);
            }
            '(' if !value => depth += 1,
            '[' if value => {
                k = past_brackets(c, k, '[', ']')?;
                continue;
            }
            ';' if parts && depth == 0 => value = false,
            // `n++` is a value too.
            '+' | '-' if value && c.get(k + 1) == Some(&x) => k += 1,
            '+' | '-' | '*' | '/' | '%' | '<' | '>' | '=' | '&' | '|' | '!' | '~' | '^' | '?'
            | ':' | ',' => value = false,
            x if x.is_whitespace() => blank = true,
            '$' | '`' | '"' => {
                if value && blank {
                    return None;
                }
                (value, blank) = (true, false);
                k = past(c, k);
                continue;
            }
            x if x.is_alphanumeric() || matches!(x, '_' | '#' | '.') => {
                if value && blank {
                    return None;
                }
                (value, blank) = (true, false);
            }
            _ => return None,
        }
        k += 1;
    }
}

/// How long the arithmetic command at the start of `text` is, zero where
/// none stands: `((n++))`. One word alone is not taken for one: a shell with
/// no arithmetic runs `((reboot))`.
pub fn arithmetic_len(text: &str) -> usize {
    if !text.starts_with("((") || text.starts_with("(((((((((") {
        return 0;
    }
    let c: Vec<char> = text.chars().collect();
    let Some(end) = arithmetic_end(&c, 0, false) else {
        return 0;
    };
    let held: String = c[2..end - 2].iter().collect();
    let word = held.trim().chars().all(|x| x.is_alphanumeric() || x == '_');
    if word && !held.trim().starts_with(|x: char| x.is_ascii_digit()) {
        return 0;
    }
    c[..end].iter().map(|x| x.len_utf8()).sum()
}

/// The names arithmetic gives a value: `n` of `n = 5`, `n += 1`, `n++` and
/// `--n`.
pub fn arithmetic_sets(text: &str) -> Vec<String> {
    let c: Vec<char> = text.chars().collect();
    let part = |x: &char| x.is_ascii_alphanumeric() || *x == '_';
    let mut out = Vec::new();
    let mut i = 0;
    while i < c.len() {
        if !part(&c[i]) || c[i].is_ascii_digit() {
            // A number, `16#ff`, holds no name.
            i += 1;
            while i > 0
                && c[i - 1].is_ascii_digit()
                && c.get(i).is_some_and(|x| part(x) || *x == '#')
            {
                i += 1;
            }
            continue;
        }
        let from = i;
        while c.get(i).is_some_and(part) {
            i += 1;
        }
        let name: String = c[from..i].iter().collect();
        let mut k = i;
        if c.get(k) == Some(&'[') {
            k = past_brackets(&c, k, '[', ']').unwrap_or(c.len());
        }
        while c.get(k).is_some_and(|x| x.is_whitespace()) {
            k += 1;
        }
        let behind: String = c[k.min(c.len())..].iter().take(3).collect();
        let ahead: String = c[..from]
            .iter()
            .rev()
            .filter(|x| !x.is_whitespace())
            .take(2)
            .collect();
        let assigns = behind.starts_with('=') && !behind.starts_with("==")
            || behind.starts_with("<<=")
            || behind.starts_with(">>=")
            || ["+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "++", "--"]
                .iter()
                .any(|op| behind.starts_with(op));
        if assigns || ahead == "++" || ahead == "--" {
            out.push(name);
        }
    }
    out
}

/// Where the `${` whose `{` is at `open` ends, or `None` when nothing closes
/// it. Only a quote, a backslash and a nested expansion hide a `}`: a `{` by
/// itself is a character (`${x:-{}`). `quoted` is whether the expansion
/// stands in a double-quoted string, where a `'` is a character too (`"${x:-
/// it's}"`), but for the pattern behind `#`, `%`, `/`, `^` and `,`.
pub fn brace_end(c: &[char], open: usize, quoted: bool) -> Option<usize> {
    deeper(|| past_expansion(c, open, quoted))
}

fn past_expansion(c: &[char], open: usize, quoted: bool) -> Option<usize> {
    let name = |x: &char| x.is_alphanumeric() || *x == '_';
    let mut i = open + 1;
    // `${#x}` and `${!x}`, and `${#}` and `${!}`, which are names.
    if matches!(c.get(i), Some('#' | '!'))
        && c.get(i + 1)
            .is_some_and(|x| name(x) || matches!(x, '@' | '*'))
    {
        i += 1;
    }
    match c.get(i) {
        Some(x) if name(x) => {
            while c.get(i).is_some_and(name) {
                i += 1;
            }
        }
        Some('}') | None => {}
        Some(_) => i += 1,
    }
    if c.get(i) == Some(&'[') {
        i = past_brackets(c, i, '[', ']').unwrap_or(i);
    }
    let pattern = matches!(c.get(i), Some('#' | '%' | '/' | '^' | ','));
    while let Some(&x) = c.get(i) {
        i = match (x, c.get(i + 1)) {
            ('}', _) => return Some(i + 1),
            ('\'', _) if quoted && !pattern => i + 1,
            ('$', Some('\'')) if quoted && !pattern => i + 1,
            ('$', Some('{')) => brace_end(c, i + 1, quoted)?,
            ('\\' | '\'' | '"' | '`' | '$', _) => past(c, i),
            _ => i + 1,
        };
    }
    None
}

/// Past the `)` that closes the array whose `(` is at `i`, over the lines
/// and the comments in it. `None` where what stands there is no array.
pub fn array_end(c: &[char], i: usize) -> Option<usize> {
    let mut k = i + 1;
    while let Some(&x) = c.get(k) {
        match x {
            ')' => return Some(k + 1),
            '#' if begins_word(c, k) => {
                while c.get(k).is_some_and(|x| *x != '\n') {
                    k += 1;
                }
            }
            ';' | '&' | '|' | '(' => return None,
            '<' | '>' if c.get(k + 1) == Some(&'(') => k = past_substitution(c, k + 1),
            '<' | '>' => return None,
            _ => k = past(c, k),
        }
    }
    None
}

/// Past the substitution whose `(` is at `i`.
fn past_substitution(c: &[char], i: usize) -> usize {
    substitution_end(c, i + 1).map_or(c.len(), |end| end + 1)
}

/// Where the `)` stands that closes the substitution whose text begins at
/// `from`, or `None` when none does: not one in a quote, a comment or a
/// heredoc, not one a parenthesis in it opened, and not the one a `case`
/// arm's pattern ends with. A quote in a heredoc opens nothing: until 0.30.3
/// the `"` of a message written `git commit -m "$(cat <<'EOF' … EOF)"` kept
/// what followed the commit inside its string.
pub fn substitution_end(c: &[char], from: usize) -> Option<usize> {
    deeper(|| closing_parenthesis(c, from))
}

fn closing_parenthesis(c: &[char], from: usize) -> Option<usize> {
    // `$((…))` is arithmetic: a `#` in it is no comment, and it names no
    // command.
    let arithmetic = c.get(from) == Some(&'(');
    let mut depth = 1usize;
    // How many parentheses each open `case` stands in.
    let mut cases: Vec<usize> = Vec::new();
    // Whether a command may begin here.
    let mut begins = true;
    // The heredocs whose bodies begin after this line: the delimiter,
    // whether the tabs in front of it are taken off (`<<-`), and whether the
    // shell expands nothing in the body.
    let mut heredocs: Vec<(String, bool, bool)> = Vec::new();
    let mut i = from;
    while let Some(&x) = c.get(i) {
        match x {
            '\'' | '"' | '`' | '\\' => {
                i = past(c, i);
                begins = false;
            }
            '$' if matches!(c.get(i + 1), Some('(' | '{' | '\'')) => {
                i = past(c, i);
                begins = false;
            }
            '#' if !arithmetic && begins_word(c, i) => {
                while c.get(i).is_some_and(|x| *x != '\n') {
                    i += 1;
                }
            }
            // Arithmetic, a command of its own: `((n = 1 << 2))`.
            '(' if !arithmetic && begins && c.get(i + 1) == Some(&'(') => {
                i = past_brackets(c, i, '(', ')')?;
                begins = false;
            }
            '(' => {
                depth += 1;
                begins = true;
                i += 1;
            }
            '<' if !arithmetic && c.get(i + 1) == Some(&'<') => {
                if c.get(i + 2) == Some(&'<') {
                    i += 3;
                    continue;
                }
                let (heredoc, end) = heredoc_at(c, i);
                heredocs.extend(heredoc);
                i = end;
            }
            '\n' if !heredocs.is_empty() => {
                i += 1;
                for (delimiter, tabs, literal) in heredocs.drain(..) {
                    i = past_heredoc(c, i, &delimiter, tabs, literal);
                }
                begins = true;
            }
            ')' if cases.last() == Some(&depth) => {
                begins = true;
                i += 1;
            }
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
                begins = false;
                i += 1;
            }
            ';' | '&' | '|' | '\n' => {
                begins = true;
                i += 1;
            }
            x if x.is_whitespace() => i += 1,
            _ => {
                let at = i;
                while c.get(i).is_some_and(|x| {
                    !x.is_whitespace()
                        && !matches!(
                            x,
                            ';' | '&' | '|' | '(' | ')' | '<' | '\'' | '"' | '`' | '\\' | '$'
                        )
                }) {
                    i += 1;
                }
                i = i.max(at + 1);
                let word: String = c[at..i].iter().collect();
                if !begins {
                    continue;
                }
                begins = matches!(
                    word.as_str(),
                    "{" | "!" | "do" | "then" | "else" | "if" | "elif" | "while" | "until" | "time"
                );
                match word.as_str() {
                    "case" => cases.push(depth),
                    "esac" => {
                        cases.pop();
                    }
                    _ => {}
                }
            }
        }
    }
    None
}

/// Past the body of a heredoc that begins at `i`, and past the line that
/// ends it. In a substitution bash takes the delimiter with the `)` behind
/// it for one (`EOF)`): then the place of that `)`. Where the body is not
/// `literal`, a line that ends in a backslash takes the next one with it.
pub fn past_heredoc(c: &[char], mut i: usize, delimiter: &str, tabs: bool, literal: bool) -> usize {
    let mut joined = false;
    while i < c.len() {
        let end = c[i..].iter().position(|x| *x == '\n');
        let end = end.map_or(c.len(), |n| i + n);
        let mut at = i;
        while tabs && at < end && c[at] == '\t' {
            at += 1;
        }
        let line: String = c[at..end].iter().collect();
        if let Some(rest) = line.strip_prefix(delimiter).filter(|_| !joined) {
            if rest.is_empty() {
                return (end + 1).min(c.len());
            }
            if rest.starts_with(')') {
                return at + delimiter.chars().count();
            }
        }
        let slashes = line.chars().rev().take_while(|x| *x == '\\').count();
        joined = !literal && slashes % 2 == 1;
        i = end + 1;
    }
    c.len()
}

/// Whether a word may begin at `i`: a `#` there opens a comment.
fn begins_word(c: &[char], i: usize) -> bool {
    i.checked_sub(1)
        .is_none_or(|k| c[k].is_whitespace() || matches!(c[k], ';' | '&' | '|' | '(' | ')'))
}
