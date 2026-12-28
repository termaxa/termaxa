//! What cmd reads and bash does not, spelled as bash would have it.
//!
//! `a & b` runs one after the other, in the one shell: a `cd` before a `&`
//! moves what stands behind it, as it does in a `( … )`. A `%CD%` is the
//! folder the line starts in, and a loop is one of cmd's own, `for %d in (a
//! b) do …`. `spelled` writes the line again for the reading of cmd
//! (`shell::Reading::Cmd`), of which only what refuses counts, a loop as
//! each of its turns.
//!
//! Until 0.30.4 a `&` was bash's, which sends what is before it to the
//! background: `cmd /c "cd .git\hooks & echo x > pre-commit"` wrote a file
//! of that name in the project, as the gate read it.

/// The turns of a loop that are read.
const TURNS: usize = 16;

/// `line` with cmd's own forms written as bash's, or `None` where it has
/// none.
pub fn spelled(line: &str) -> Option<String> {
    if !line.contains(['&', '%', '(', '!']) {
        return None;
    }
    let c: Vec<char> = line.chars().collect();
    let out = commands(&c, line.contains('!'));
    let out = match out.contains("${started}") {
        true => format!("started=\"$PWD\"; {out}"),
        false => out,
    };
    (out != line).then_some(out)
}

/// `delayed`: whether a `!D!` may be on the line, for which a `set D=…` on
/// it counts.
fn commands(c: &[char], delayed: bool) -> String {
    let mut out = String::with_capacity(c.len() + 8);
    let mut begins = true;
    let mut i = 0;
    while i < c.len() {
        if begins {
            if let Some((header, end)) = condition(c, i) {
                out += &header;
                i = end;
                continue;
            }
            if let Some(turns) = turns(c, i, delayed) {
                out += &turns;
                break;
            }
            if let Some((given, end)) = delayed.then(|| assignment(c, i)).flatten() {
                out += &given;
                i = end;
                begins = false;
                continue;
            }
        }
        let next = c.get(i + 1).copied();
        let before = i.checked_sub(1).map(|k| c[k]);
        begins = begins && c[i].is_whitespace();
        match c[i] {
            // What a caret made a plain character of (`shell::respelled`).
            '\'' => {
                let end = past_string(c, i);
                out.extend(&c[i..end]);
                i = end;
            }
            '"' => {
                let end = past_string(c, i);
                out += &names(&c[i..end]);
                i = end;
            }
            '&' if next == Some('&') => {
                out += "&&";
                i += 2;
                begins = true;
            }
            '&' if !matches!(before, Some('>' | '<')) => {
                out.push(';');
                i += 1;
                begins = true;
            }
            '|' => {
                out.push('|');
                i += 1;
                begins = true;
            }
            '(' if out.trim_end().is_empty() || out.trim_end().ends_with([';', '&', '|', '{']) => {
                let end = close(c, i).unwrap_or(c.len() + 1);
                let inner = commands(&c[i + 1..(end - 1).min(c.len())], delayed);
                out += &format!("{{ {}; }}", inner.trim());
                i = end.min(c.len());
                // An `else` may follow it.
                begins = true;
            }
            '%' | '!' => {
                let end = past_name(c, i);
                out += &names(&c[i..end]);
                i = end;
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    out
}

/// `text` with the names in it that bash has another way to say.
fn names(text: &[char]) -> String {
    let text: String = text.iter().collect();
    let lower = text.to_ascii_lowercase();
    match lower.as_str() {
        "%cd%" => return "${started}".to_string(),
        "%homedrive%" => return "%USERPROFILE%".to_string(),
        "%homepath%" => return String::new(),
        _ => {}
    }
    if text.starts_with('"') {
        let c: Vec<char> = text.chars().collect();
        let mut out = String::new();
        let mut i = 0;
        while i < c.len() {
            let end = match c[i] {
                '%' | '!' => past_name(&c, i),
                _ => i + 1,
            };
            match end > i + 1 {
                true => out += &names(&c[i..end]),
                false => out.push(c[i]),
            }
            i = end;
        }
        return out;
    }
    let delayed = text.strip_prefix('!').and_then(|t| t.strip_suffix('!'));
    if let Some(name) = delayed.filter(|n| !n.is_empty()) {
        return format!("${{{}}}", name.to_ascii_lowercase());
    }
    text
}

/// Past the `%CD%`, `!D!` or loop's `%d` that begins at `i`, or the one
/// character.
fn past_name(c: &[char], i: usize) -> usize {
    let of_a_name = |x: &char| x.is_alphanumeric() || *x == '_';
    let end = i + 1 + c[i + 1..].iter().take_while(|x| of_a_name(x)).count();
    match c.get(end) == Some(&c[i]) && end > i + 1 {
        true => end + 1,
        false => i + 1,
    }
}

fn past_string(c: &[char], i: usize) -> usize {
    let close = c[i + 1..].iter().position(|x| *x == c[i]);
    close.map_or(c.len(), |n| i + n + 2)
}

/// Past the `)` for the `(` at `i`.
fn close(c: &[char], i: usize) -> Option<usize> {
    let mut depth = 0;
    let mut k = i;
    while k < c.len() {
        match c[k] {
            '"' => {
                k = past_string(c, k);
                continue;
            }
            '(' => depth += 1,
            ')' => depth -= 1,
            _ => {}
        }
        k += 1;
        if depth == 0 {
            return Some(k);
        }
    }
    None
}

/// The next word from `i` on, and where it ends.
fn word(c: &[char], i: usize) -> (String, usize) {
    let mut at = i + c[i..].iter().take_while(|x| x.is_whitespace()).count();
    let from = at;
    while at < c.len() && !c[at].is_whitespace() && !matches!(c[at], '(' | ')' | '&' | '|') {
        at = match c[at] {
            '"' => past_string(c, at),
            _ => at + 1,
        };
    }
    (c[from..at].iter().collect(), at)
}

/// What stands for `if exist x`, `if not defined x`, `if a==b` or `else`
/// at `i`, and where the command behind it begins, which may run.
fn condition(c: &[char], i: usize) -> Option<(String, usize)> {
    let (first, mut at) = word(c, i);
    match first.to_ascii_lowercase().as_str() {
        "else" => return Some((";".to_string(), at)),
        "if" => {}
        _ => return None,
    }
    loop {
        let (option, end) = word(c, at);
        match option.to_ascii_lowercase().as_str() {
            "not" | "/i" => at = end,
            "exist" | "defined" | "errorlevel" | "cmdextversion" => {
                return Some((": ;".to_string(), word(c, end).1));
            }
            "" => return None,
            one if one.contains("==") => return Some((": ;".to_string(), end)),
            _ => {
                let (operator, end) = word(c, end);
                let compares = ["==", "equ", "neq", "lss", "leq", "gtr", "geq"];
                let compares = compares.contains(&operator.to_ascii_lowercase().as_str());
                return compares.then(|| (": ;".to_string(), word(c, end).1));
            }
        }
    }
}

/// `set D=x`, as bash has it, and where it ends.
fn assignment(c: &[char], i: usize) -> Option<(String, usize)> {
    let (first, at) = word(c, i);
    if !first.eq_ignore_ascii_case("set") {
        return None;
    }
    let end = at
        + c[at..]
            .iter()
            .take_while(|x| !matches!(x, '&' | '|' | ')'))
            .count();
    let text: String = c[at..end].iter().collect();
    let text = text.trim_start();
    let text = text
        .strip_prefix('"')
        .map_or(text, |t| t.trim_end().trim_end_matches('"'));
    let (name, value) = text.split_once('=')?;
    let plain = name.chars().all(|x| x.is_alphanumeric() || x == '_') && !name.is_empty();
    let value = value.replace('\\', "/");
    plain.then(|| (format!("{}=\"{value}\"", name.to_ascii_lowercase()), end))
}

/// The turns of a `for %d in (…) do …` at `i`, which runs to the line's end,
/// each in a group of its own. One over what is not on the line has none.
fn turns(c: &[char], i: usize, delayed: bool) -> Option<String> {
    let (first, mut at) = word(c, i);
    if !first.eq_ignore_ascii_case("for") {
        return None;
    }
    let name = loop {
        let (option, end) = word(c, at);
        at = end;
        match option.to_ascii_lowercase().as_str() {
            "/d" => {}
            name if name.starts_with('%') => break name.trim_start_matches('%').to_string(),
            _ => return None,
        }
    };
    let (within, end) = word(c, at);
    let open = end + c[end..].iter().take_while(|x| x.is_whitespace()).count();
    if !within.eq_ignore_ascii_case("in") || c.get(open) != Some(&'(') || name.len() != 1 {
        return None;
    }
    let shut = close(c, open)?;
    let (does, body) = word(c, shut);
    if !does.eq_ignore_ascii_case("do") {
        return None;
    }
    let list: String = c[open + 1..shut - 1].iter().collect();
    let body: String = c[body..].iter().collect();
    let variable = |text: &str| {
        let written = [format!("%%{name}"), format!("%{name}")];
        let upper = written.clone().map(|w| w.to_ascii_uppercase());
        let written = written.iter().chain(&upper);
        written.fold(text.to_string(), |text, w| text.replace(w, "${turn}"))
    };
    let body = commands(&variable(&body).chars().collect::<Vec<_>>(), delayed);
    let list = crate::delete::tokenize_words(&list.replace([',', ';', '='], " "));
    let turn = |value: &String| {
        // Between quotes bash takes a `\\` away.
        let value = value.replace('\\', "/");
        format!("(turn=\"{value}\"; {}); ", body.trim())
    };
    Some(list.iter().take(TURNS).map(turn).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmds_own_forms_are_spelled_as_bash_has_them() {
        for (line, want) in [
            ("cd a & del b", "cd a ; del b"),
            ("cd a && del b 2>&1", "cd a && del b 2>&1"),
            ("(cd a) & del b", "{ cd a; } ; del b"),
            ("if exist a (cd a & del b)", ": ; { cd a ; del b; }"),
            ("if not \"%X%\"==\"1\" del b", ": ; del b"),
            (
                "if %X% equ 1 (del a) else (del b)",
                ": ; { del a; }; { del b; }",
            ),
            ("del %CD%\\b", "started=\"$PWD\"; del ${started}\\b"),
            ("del \"%cd%\\b\"", "started=\"$PWD\"; del \"${started}\\b\""),
            ("del %HOMEDRIVE%%HOMEPATH%\\b", "del %USERPROFILE%\\b"),
            ("set D=a& del !D!\\b", "d=\"a\"; del ${d}\\b"),
            ("set \"D=a\"&& del !d!\\b", "d=\"a\"&& del ${d}\\b"),
            (
                "for %d in (a\\b \"b c\") do cd %d & del x",
                "(turn=\"a/b\"; cd ${turn} ; del x); (turn=\"b c\"; cd ${turn} ; del x); ",
            ),
        ] {
            let read = spelled(line).unwrap_or_else(|| line.to_string());
            assert_eq!(read, want, "{line}");
        }
        for line in [
            "del a",
            "echo %PATH%",
            "echo 100%",
            "for f in a b; do ls; done",
            "echo hi!",
        ] {
            assert_eq!(spelled(line), None, "{line}");
        }
    }
}
