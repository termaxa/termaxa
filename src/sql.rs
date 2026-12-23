//! What SQL takes away, read as the server and psql read it.
//!
//! Through 0.30.0 the SQL a line gives psql was split on `;` and on spaces.
//! `DELETE FROM "User"` was read as a delete on `users`, which is another
//! table or none, and a comment in front, a `WITH`, an `EXPLAIN ANALYZE` or
//! a `DO` hid the statement, so the rows went with no copy and nothing was
//! said (measured on a real server, Dec 23, 2026).

/// One word of SQL, past the comments.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    /// A keyword, a name or a number, folded to lower case as the server
    /// folds it.
    Word(String),
    /// A name in double quotes, as it stands between them.
    Quoted(String),
    /// A string in single quotes.
    Text(String),
    /// What stands between two dollar quotes: the body of a `DO` or of a
    /// function.
    Body(String),
    /// A command of psql's own, to the end of its line, without the `\`.
    Meta(String),
    Mark(char),
}

/// What one statement takes, or what it changes that decides which table a
/// name is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// `SET search_path`, `SET ROLE`: put together again from its words, for
    /// the gate's own transaction to find the table the statement finds.
    Set(String),
    Takes(Destructive),
}

/// Every name is as SQL writes it, quoted where it has to be: `users`,
/// `shop.orders`, `"User"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Destructive {
    DropTable {
        tables: Vec<String>,
        cascade: bool,
        if_exists: bool,
    },
    DropSchema {
        schemas: Vec<String>,
        cascade: bool,
    },
    Truncate {
        tables: Vec<String>,
        cascade: bool,
    },
    DeleteFrom {
        table: String,
        has_where: bool,
    },
    /// Something is taken, and the SQL does not say from which table.
    Unread {
        what: String,
        why: String,
    },
}

/// Every statement that takes something, in order, as the tests ask it.
#[cfg(test)]
pub fn parse_destructive(sql: &str) -> Vec<Destructive> {
    steps(sql)
        .into_iter()
        .filter_map(|s| match s {
            Step::Takes(d) => Some(d),
            Step::Set(_) => None,
        })
        .collect()
}

/// The statements of `sql` a copy depends on, in order.
pub fn steps(sql: &str) -> Vec<Step> {
    let tokens = tokens(sql);
    let mut out = Vec::new();
    // The database a `\c` before moved the session to.
    let mut moved: Option<String> = None;
    let (mut start, mut depth) = (0, 0i32);
    for i in 0..=tokens.len() {
        let ends = match tokens.get(i) {
            Some(Token::Mark('(')) => {
                depth += 1;
                false
            }
            Some(Token::Mark(')')) => {
                depth -= 1;
                false
            }
            Some(Token::Mark(';')) => depth <= 0,
            Some(Token::Meta(_)) | None => true,
            _ => false,
        };
        if !ends {
            continue;
        }
        let statement = &tokens[start..i];
        let first = out.len();
        match tokens.get(i) {
            // `SELECT 'DROP TABLE ' || … \gexec` runs what it prints.
            Some(Token::Meta(m)) if m.starts_with("gexec") => {
                if statement.iter().any(takes_in_text) {
                    out.push(unread("the statements `\\gexec` runs", BUILT));
                }
            }
            _ => read(statement, &mut out),
        }
        if let Some(database) = &moved {
            for step in &mut out[first..] {
                if let Step::Takes(d) = step {
                    *d = Destructive::Unread {
                        what: d.names().join(", "),
                        why: format!("the SQL goes to another database first, with `\\{database}`"),
                    };
                }
            }
        }
        if let Some(Token::Meta(m)) = tokens.get(i) {
            let mut words = m.split_whitespace();
            let connects = matches!(words.next(), Some("c" | "connect"));
            // `\\c` alone says where the session is, and `-` keeps a part.
            if connects && words.any(|w| w != "-") {
                moved = Some(m.clone());
            }
        }
        (start, depth) = (i + 1, 0);
    }
    out
}

impl Destructive {
    /// What it names, for a sentence.
    pub fn names(&self) -> Vec<String> {
        match self {
            Destructive::DropTable { tables, .. } | Destructive::Truncate { tables, .. } => {
                tables.clone()
            }
            Destructive::DropSchema { schemas, .. } => {
                schemas.iter().map(|s| format!("the schema {s}")).collect()
            }
            Destructive::DeleteFrom { table, .. } => vec![table.clone()],
            Destructive::Unread { what, .. } => vec![what.clone()],
        }
    }
}

const BUILT: &str = "their names are put together as it runs";

fn unread(what: &str, why: &str) -> Step {
    Step::Takes(Destructive::Unread {
        what: what.into(),
        why: why.into(),
    })
}

/// The word at `i`, or nothing for anything else.
fn word(t: &[Token], i: usize) -> &str {
    match t.get(i) {
        Some(Token::Word(w)) => w,
        _ => "",
    }
}

fn read(t: &[Token], out: &mut Vec<Step>) {
    match word(t, 0) {
        "drop" | "truncate" => {
            out.extend(taken_at(t, 0).map(Step::Takes));
        }
        "set" | "reset" | "select" | "values" | "with" | "copy" | "delete" | "merge" | "" => {
            out.extend(setting(t).map(Step::Set));
            anywhere(t, out);
        }
        "prepare" => {
            if let Some(at) = (1..t.len()).find(|&k| word(t, k) == "as") {
                read(&t[at + 1..], out);
            }
        }
        // Runs the statement only with `ANALYZE`.
        "explain" => {
            if let Some(from) = explained(t) {
                read(&t[from..], out);
            }
        }
        "do" => {
            for body in t.iter().filter_map(|t| match t {
                Token::Body(b) | Token::Text(b) => Some(b),
                _ => None,
            }) {
                block(&tokens(body), out);
            }
        }
        // `CREATE FUNCTION … AS $$ DELETE … $$`, `CREATE RULE`, a grant:
        // the words of a statement that does not run now.
        _ => {}
    }
}

/// A `DELETE` or a `MERGE` wherever one can stand: at the start, after a
/// `WITH` or inside one, in the query of a `COPY`. A column may be called
/// `delete`, and stands in none of those places.
fn anywhere(t: &[Token], out: &mut Vec<Step>) {
    for i in 0..t.len() {
        let begins = i == 0 || matches!(t[i - 1], Token::Mark('(' | ')'));
        if begins && matches!(word(t, i), "delete" | "merge") {
            out.extend(taken_at(t, i).map(Step::Takes));
        }
    }
}

/// The body of a `DO`: statements, each after the words that decide whether
/// it runs (`BEGIN`, `THEN`, `LOOP`).
fn block(t: &[Token], out: &mut Vec<Step>) {
    for i in 0..t.len() {
        match word(t, i) {
            "delete" | "merge" | "truncate" | "drop" => {
                out.extend(taken_at(t, i).map(Step::Takes));
            }
            "execute" => {
                let ends = t[i..].iter().position(|t| *t == Token::Mark(';'));
                let said = &t[i + 1..ends.map_or(t.len(), |n| i + n)];
                match said {
                    // The whole statement, in one string.
                    [Token::Text(sql)] => read(&tokens(sql), out),
                    _ if said.iter().any(takes_in_text) => {
                        out.push(unread("what the `DO` block runs with `EXECUTE`", BUILT));
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
}

/// Whether a string is the start of a statement that takes something.
fn takes_in_text(t: &Token) -> bool {
    let Token::Text(s) = t else {
        return false;
    };
    let inner = tokens(s);
    (0..inner.len()).any(|i| {
        let next = word(&inner, i + 1);
        match word(&inner, i) {
            "truncate" => true,
            "drop" => matches!(next, "table" | "schema" | "owned" | "database"),
            "delete" => next == "from",
            _ => false,
        }
    })
}

/// What the statement whose verb is at `i` takes.
fn taken_at(t: &[Token], i: usize) -> Option<Destructive> {
    match (word(t, i), word(t, i + 1)) {
        ("drop", "table") => {
            let if_exists = word(t, i + 2) == "if" && word(t, i + 3) == "exists";
            let (tables, end) = names(t, i + if if_exists { 4 } else { 2 });
            let cascade = has(t, end, "cascade");
            named(tables, t, end, |tables| Destructive::DropTable {
                tables,
                cascade,
                if_exists,
            })
        }
        ("drop", "schema") => {
            let if_exists = word(t, i + 2) == "if" && word(t, i + 3) == "exists";
            let (schemas, end) = names(t, i + if if_exists { 4 } else { 2 });
            let cascade = has(t, end, "cascade");
            named(schemas, t, end, |schemas| Destructive::DropSchema {
                schemas,
                cascade,
            })
        }
        ("drop", "owned") => Some(Destructive::Unread {
            what: "everything a role owns".into(),
            why: "`DROP OWNED` does not name it".into(),
        }),
        ("truncate", next) => {
            let (tables, end) = names(t, i + if next == "table" { 2 } else { 1 });
            let cascade = has(t, end, "cascade");
            named(tables, t, end, |tables| Destructive::Truncate {
                tables,
                cascade,
            })
        }
        ("delete", "from") => {
            let (tables, end) = names(t, i + 2);
            let has_where = filtered(t, end);
            named(tables, t, end, |mut tables| Destructive::DeleteFrom {
                table: tables.swap_remove(0),
                has_where,
            })
        }
        ("merge", "into") => {
            let (tables, end) = names(t, i + 2);
            (end..t.len())
                .any(|k| word(t, k) == "then" && word(t, k + 1) == "delete")
                .then(|| {
                    named(tables, t, end, |mut tables| Destructive::DeleteFrom {
                        table: tables.swap_remove(0),
                        has_where: true,
                    })
                })?
        }
        _ => None,
    }
}

/// The statement over the names that were read; for a name in a variable
/// (`$TABLE` in a heredoc, `:table` in a script) that nobody knows it.
fn named(
    names: Vec<String>,
    t: &[Token],
    end: usize,
    of: impl FnOnce(Vec<String>) -> Destructive,
) -> Option<Destructive> {
    let variable = matches!(t.get(end), Some(Token::Mark('$' | ':' | '`')));
    if variable {
        return Some(Destructive::Unread {
            what: "a table".into(),
            why: "its name is in a variable".into(),
        });
    }
    (!names.is_empty()).then(|| of(names))
}

/// The list of names at `i`, each with the `ONLY` before it and the `*`
/// after it stepped over, and where the list ends.
fn names(t: &[Token], mut i: usize) -> (Vec<String>, usize) {
    let mut out = Vec::new();
    loop {
        // `ONLY users`, and `ONLY (users)`.
        let bracketed = word(t, i) == "only" && t.get(i + 1) == Some(&Token::Mark('('));
        if word(t, i) == "only" {
            i += 1 + usize::from(bracketed);
        }
        // A modifier, not a table, after a comma too.
        if matches!(word(t, i), "cascade" | "restrict") {
            break;
        }
        let Some((read, end)) = name(t, i) else {
            break;
        };
        out.push(read);
        i = end + usize::from(bracketed);
        if t.get(i) == Some(&Token::Mark('*')) {
            i += 1;
        }
        if t.get(i) != Some(&Token::Mark(',')) {
            break;
        }
        i += 1;
    }
    (out, i)
}

/// One name at `i`, with the schema it is qualified by, and where it ends.
fn name(t: &[Token], mut i: usize) -> Option<(String, usize)> {
    let mut parts: Vec<String> = Vec::new();
    loop {
        parts.push(match t.get(i)? {
            Token::Word(w) if !w.starts_with(|c: char| c.is_ascii_digit()) => w.clone(),
            Token::Quoted(q) => ident(q),
            _ => return None,
        });
        i += 1;
        if t.get(i) != Some(&Token::Mark('.')) {
            return Some((parts.join("."), i));
        }
        i += 1;
    }
}

/// A name as SQL writes it: `users`, and `"User"` where the server would
/// fold it to another one.
pub fn ident(name: &str) -> String {
    let plain = name.starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '$'));
    if plain {
        name.to_string()
    } else {
        format!("\"{}\"", name.replace('"', "\"\""))
    }
}

fn has(t: &[Token], from: usize, keyword: &str) -> bool {
    (from..t.len())
        .take_while(|&k| t[k] != Token::Mark(';'))
        .any(|k| word(t, k) == keyword)
}

/// Whether the `DELETE` whose table ends at `from` has a `WHERE` of its own:
/// one in a subquery filters the subquery.
fn filtered(t: &[Token], from: usize) -> bool {
    let mut depth = 0i32;
    for token in &t[from..] {
        match token {
            Token::Mark('(') => depth += 1,
            Token::Mark(')') if depth == 0 => return false,
            Token::Mark(')') => depth -= 1,
            Token::Mark(';') => return false,
            Token::Word(w) if depth == 0 && w == "where" => return true,
            _ => {}
        }
    }
    false
}

/// Where the statement an `EXPLAIN` runs starts, or `None` when it only
/// plans it.
fn explained(t: &[Token]) -> Option<usize> {
    let analyze = |w: &str| matches!(w, "analyze" | "analyse");
    if t.get(1) != Some(&Token::Mark('(')) {
        let from = (1..t.len()).find(|&k| !analyze(word(t, k)) && word(t, k) != "verbose")?;
        return (1..from).any(|k| analyze(word(t, k))).then_some(from);
    }
    let end = t.iter().position(|t| *t == Token::Mark(')'))?;
    (2..end)
        .any(|k| analyze(word(t, k)) && !matches!(word(t, k + 1), "false" | "off" | "0"))
        .then_some(end + 1)
}

/// `SET search_path TO shop, public`, `SET ROLE app`, `set_config(
/// 'search_path', …)`, put together again from what was read of it and
/// nothing else, and for one transaction (`pg::question`).
fn setting(t: &[Token]) -> Option<String> {
    let text = |s: &str| format!("'{}'", s.replace('\'', "''"));
    if word(t, 0) == "reset" {
        return match word(t, 1) {
            "all" | "search_path" => Some(NO_PATH.into()),
            "role" => Some(NO_ROLE.into()),
            _ => None,
        };
    }
    if word(t, 0) == "set" {
        let i = 1 + usize::from(matches!(word(t, 1), "session" | "local"));
        // `SET SESSION AUTHORIZATION app` reads the names as `SET ROLE` does.
        if word(t, i) == "role" || word(t, i) == "authorization" {
            return match t.get(i + 1)? {
                Token::Word(w) if w == "none" || w == "default" => Some(NO_ROLE.into()),
                Token::Word(w) => Some(format!("SET LOCAL role = {}", text(w))),
                Token::Quoted(q) | Token::Text(q) => Some(format!("SET LOCAL role = {}", text(q))),
                _ => None,
            };
        }
        let assigned = word(t, i + 1) == "to" || t.get(i + 1) == Some(&Token::Mark('='));
        if word(t, i) != "search_path" || !assigned {
            return None;
        }
        let list: Vec<String> = t[i + 2..]
            .iter()
            .filter(|t| **t != Token::Mark(','))
            .map(|t| match t {
                Token::Word(w) => Some(w.clone()),
                Token::Quoted(q) | Token::Text(q) => Some(q.clone()),
                _ => None,
            })
            .collect::<Option<_>>()?;
        if list == ["default"] {
            return Some(NO_PATH.into());
        }
        return search_path(&list);
    }
    let i = (0..t.len()).find(|&i| word(t, i) == "set_config")?;
    match (t.get(i + 2), t.get(i + 4)) {
        (Some(Token::Text(name)), Some(Token::Text(value)))
            if name.eq_ignore_ascii_case("search_path") =>
        {
            let list: Vec<String> = value
                .split(',')
                .map(|s| s.trim().trim_matches('"').to_string())
                .collect();
            search_path(&list)
        }
        _ => None,
    }
}

/// What a role or a path is when nothing has set it.
pub const NO_ROLE: &str = "SET LOCAL role = 'none'";
const NO_PATH: &str = "SET LOCAL search_path TO DEFAULT";

/// A search path in which the server's own catalogue comes first whatever
/// the list says: what the gate asks must be answered by the server's
/// functions, not by one of the same name in a schema of the line's choice.
pub fn search_path(list: &[String]) -> Option<String> {
    let list: Vec<String> = list
        .iter()
        .filter(|s| !s.is_empty() && *s != "pg_catalog")
        .map(|s| format!("\"{}\"", s.replace('"', "\"\"")))
        .collect();
    Some(match list.is_empty() {
        true => "SET LOCAL search_path = ''".into(),
        false => format!("SET LOCAL search_path = {}", list.join(", ")),
    })
}

fn tokens(sql: &str) -> Vec<Token> {
    let c: Vec<char> = sql.chars().collect();
    let mut out: Vec<Token> = Vec::new();
    // Where the statement being read starts in `out`.
    let mut start = 0;
    let mut i = 0;
    while i < c.len() {
        let next = c.get(i + 1).copied();
        match c[i] {
            w if w.is_whitespace() => i += 1,
            '-' if next == Some('-') => i = line_end(&c, i),
            '/' if next == Some('*') => i = comment_end(&c, i),
            '\'' => {
                // `E'…'`, where a backslash escapes.
                let escapes = i > 0
                    && matches!(c[i - 1], 'e' | 'E')
                    && matches!(out.last(), Some(Token::Word(w)) if w == "e");
                if escapes {
                    out.pop();
                }
                let (text, end) = quoted(&c, i, escapes);
                out.push(Token::Text(text));
                i = end;
            }
            '"' => {
                let (name, end) = quoted(&c, i, false);
                out.push(Token::Quoted(name));
                i = end;
            }
            '$' => match dollar_quoted(&c, i) {
                Some((body, end)) => {
                    out.push(Token::Body(body));
                    i = end;
                }
                None => {
                    out.push(Token::Mark('$'));
                    i += 1;
                }
            },
            '\\' => {
                let end = line_end(&c, i);
                let said: String = c[i + 1..end].iter().collect();
                out.push(Token::Meta(said.trim_end_matches([';', ' ', '\r']).into()));
                start = out.len();
                i = end;
            }
            w if w.is_alphanumeric() || w == '_' => {
                let end = c[i..]
                    .iter()
                    .position(|w| !(w.is_alphanumeric() || matches!(w, '_' | '$')))
                    .map_or(c.len(), |n| i + n);
                let word: String = c[i..end].iter().collect();
                out.push(Token::Word(word.to_ascii_lowercase()));
                i = end;
            }
            ';' => {
                out.push(Token::Mark(';'));
                i += 1;
                if copies_from_here(&out[start..]) {
                    i = past_the_rows(&c, i);
                }
                start = out.len();
            }
            m => {
                out.push(Token::Mark(m));
                i += 1;
            }
        }
    }
    out
}

fn line_end(c: &[char], from: usize) -> usize {
    c[from..]
        .iter()
        .position(|&c| c == '\n')
        .map_or(c.len(), |n| from + n)
}

/// Past the comment at `from`: the server nests them.
fn comment_end(c: &[char], from: usize) -> usize {
    let (mut i, mut depth) = (from, 0);
    while i < c.len() {
        match (c[i], c.get(i + 1)) {
            ('/', Some('*')) => {
                depth += 1;
                i += 2;
            }
            ('*', Some('/')) => {
                depth -= 1;
                i += 2;
                if depth == 0 {
                    return i;
                }
            }
            _ => i += 1,
        }
    }
    c.len()
}

/// What stands in the quotes that open at `from`, two of them for one, and
/// where they close.
fn quoted(c: &[char], from: usize, escapes: bool) -> (String, usize) {
    let quote = c[from];
    let mut out = String::new();
    let mut i = from + 1;
    while i < c.len() {
        if c[i] == quote {
            if c.get(i + 1) != Some(&quote) {
                return (out, i + 1);
            }
            i += 1;
        } else if escapes && c[i] == '\\' && i + 1 < c.len() {
            i += 1;
        }
        out.push(c[i]);
        i += 1;
    }
    (out, c.len())
}

/// `$$ … $$` and `$name$ … $name$`.
fn dollar_quoted(c: &[char], from: usize) -> Option<(String, usize)> {
    let tag = c[from + 1..].iter().position(|&c| c == '$')?;
    let open = &c[from..from + tag + 2];
    let name = &open[1..=tag];
    let is_name = name.iter().all(|c| c.is_alphanumeric() || *c == '_')
        && !name.first().is_some_and(|c| c.is_ascii_digit());
    if !is_name {
        return None;
    }
    let body = from + open.len();
    let end = c[body..].windows(open.len()).position(|w| w == open)?;
    Some((
        c[body..body + end].iter().collect(),
        body + end + open.len(),
    ))
}

/// Whether the statement is a `COPY … FROM stdin;`, after which come rows
/// and not SQL.
fn copies_from_here(t: &[Token]) -> bool {
    word(t, 0) == "copy" && (1..t.len()).any(|k| word(t, k) == "from" && word(t, k + 1) == "stdin")
}

/// Past the line `\.`, which ends the rows of a `COPY`.
fn past_the_rows(c: &[char], from: usize) -> usize {
    let mut i = line_end(c, from);
    while i < c.len() {
        let end = line_end(c, i + 1);
        let line: String = c[i + 1..end].iter().collect();
        if line.trim_end() == "\\." {
            return end;
        }
        i = end;
    }
    c.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn delete(table: &str, has_where: bool) -> Destructive {
        Destructive::DeleteFrom {
            table: table.into(),
            has_where,
        }
    }

    fn only(sql: &str) -> Destructive {
        let mut found = parse_destructive(sql);
        assert_eq!(found.len(), 1, "{sql}: {found:?}");
        found.remove(0)
    }

    /// A name is the table the server finds by it, and no other.
    #[test]
    fn a_name_is_read_as_the_server_reads_it() {
        for (sql, table) in [
            ("DELETE FROM users", "users"),
            ("DELETE FROM Users", "users"),
            ("DELETE FROM \"users\"", "users"),
            ("DELETE FROM \"User\"", "\"User\""),
            ("DELETE FROM public.\"User\"", "public.\"User\""),
            ("DELETE FROM \"public\" . \"User\"", "public.\"User\""),
            (
                "DELETE FROM \"my \"\"own\"\" table\"",
                "\"my \"\"own\"\" table\"",
            ),
            ("DELETE FROM ONLY users", "users"),
            ("DELETE FROM ONLY (users)", "users"),
            ("DELETE FROM users *", "users"),
            ("DELETE FROM users AS u", "users"),
            ("DELETE FROM users;", "users"),
        ] {
            assert_eq!(only(sql), delete(table, false), "{sql}");
        }
    }

    /// Wherever a statement stands, what runs with it is read, and what is
    /// only written down is not.
    #[test]
    fn a_statement_is_found_behind_what_stands_in_front_of_it() {
        for sql in [
            "-- tidy up\nDELETE FROM users",
            "/* tidy /* it */ up */ DELETE FROM users",
            "DELETE /* all of */ FROM -- the\n users",
            "DELETE FROM/**/users",
            "BEGIN; DELETE FROM users; COMMIT",
            "WITH old AS (SELECT 1 WHERE true) DELETE FROM users",
            "WITH gone AS (DELETE FROM users RETURNING *) SELECT 1 FROM gone WHERE x",
            "COPY (DELETE FROM users RETURNING *) TO STDOUT",
            "EXPLAIN ANALYZE DELETE FROM users",
            "EXPLAIN (COSTS off, ANALYZE) DELETE FROM users",
            "PREPARE p AS DELETE FROM users",
            "DO $$ BEGIN DELETE FROM users; END $$",
            "DO $x$ BEGIN IF true THEN DELETE FROM users; END IF; END $x$",
            "DO $$ BEGIN EXECUTE 'DELETE FROM users'; END $$",
            "SELECT 'it''s; x'; DELETE FROM users",
            "SELECT E'it\\'s; x'; DELETE FROM users",
            "DELETE FROM users USING (SELECT 1 WHERE true) x",
        ] {
            assert_eq!(only(sql), delete("users", false), "{sql}");
        }
        for sql in [
            "SELECT 'DELETE FROM users'",
            "SELECT delete FROM users",
            "SELECT id, delete FROM users",
            "SELECT 1 -- DELETE FROM users",
            "EXPLAIN DELETE FROM users",
            "EXPLAIN (ANALYZE false) DELETE FROM users",
            "CREATE FUNCTION f() RETURNS void AS $$ DELETE FROM users $$ LANGUAGE sql",
            "CREATE TRIGGER t AFTER DELETE ON users EXECUTE FUNCTION f()",
            "GRANT DELETE ON users TO app",
            "UPDATE users SET name = 'x'",
            "COPY users FROM stdin;\n1\tDELETE FROM users;\n\\.\nSELECT 1",
        ] {
            assert_eq!(parse_destructive(sql), [], "{sql}");
        }
        assert_eq!(
            only("COPY t (a) FROM stdin;\nTRUNCATE x;\n\\.\nDELETE FROM users WHERE id = 1"),
            delete("users", true)
        );
        assert_eq!(
            only("MERGE INTO users USING gone ON id = gid WHEN MATCHED THEN DELETE"),
            delete("users", true)
        );
        assert!(
            parse_destructive("MERGE INTO a USING b ON x WHEN MATCHED THEN DO NOTHING").is_empty()
        );
    }

    #[test]
    fn a_schema_is_dropped_with_everything_in_it() {
        assert_eq!(
            parse_destructive(
                "DROP SCHEMA IF EXISTS public, \"Old\" CASCADE; CREATE SCHEMA public;"
            ),
            [Destructive::DropSchema {
                schemas: vec!["public".into(), "\"Old\"".into()],
                cascade: true
            }]
        );
    }

    /// Something goes, and the SQL does not say what: that is said, and not
    /// taken for nothing.
    #[test]
    fn a_statement_whose_table_is_not_written_is_said() {
        for sql in [
            "TRUNCATE $TABLE",
            "DELETE FROM :table",
            "DELETE FROM :\"table\" WHERE id = 1",
            "DROP TABLE a, $B",
            "DROP OWNED BY app",
            "DO $$ BEGIN EXECUTE 'DROP TABLE ' || quote_ident(r.tablename) || ' CASCADE'; END $$",
            "DO $$ BEGIN EXECUTE format('TRUNCATE %I', t); END $$",
            "SELECT 'DROP TABLE ' || quote_ident(tablename) FROM pg_tables \\gexec",
            "\\c other\nDELETE FROM users;",
            "\\c - - db.example.com\nDELETE FROM users;",
        ] {
            assert!(
                matches!(only(sql), Destructive::Unread { .. }),
                "{sql}: {:?}",
                only(sql)
            );
        }
        assert!(parse_destructive("DO $$ BEGIN EXECUTE 'SELECT 1'; END $$").is_empty());
        assert!(parse_destructive("SELECT 'x' \\gexec").is_empty());
        for sql in ["\\c\nDELETE FROM users;", "\\timing on\nDELETE FROM users;"] {
            assert_eq!(only(sql), delete("users", false), "{sql}");
        }
    }

    /// What decides which table a name is goes with the statement, put
    /// together again from its words: never the text the line gave.
    #[test]
    fn a_setting_is_kept_for_the_names_after_it() {
        let set = |sql: &str| match steps(sql).into_iter().next() {
            Some(Step::Set(s)) => s,
            other => panic!("{sql}: {other:?}"),
        };
        for (sql, want) in [
            (
                "SET search_path TO shop",
                "SET LOCAL search_path = \"shop\"",
            ),
            (
                "SET LOCAL search_path = Shop, \"$user\", 'x''y'",
                "SET LOCAL search_path = \"shop\", \"$user\", \"x'y\"",
            ),
            (
                "SET search_path TO evil, pg_catalog",
                "SET LOCAL search_path = \"evil\"",
            ),
            ("SET search_path = ''", "SET LOCAL search_path = ''"),
            (
                "SET search_path TO DEFAULT",
                "SET LOCAL search_path TO DEFAULT",
            ),
            ("RESET ALL", "SET LOCAL search_path TO DEFAULT"),
            ("SET ROLE app", "SET LOCAL role = 'app'"),
            ("SET SESSION AUTHORIZATION 'app'", "SET LOCAL role = 'app'"),
            ("SET ROLE NONE", "SET LOCAL role = 'none'"),
            (
                "SELECT pg_catalog.set_config('search_path', 'shop, public', false)",
                "SET LOCAL search_path = \"shop\", \"public\"",
            ),
        ] {
            assert_eq!(set(sql), want, "{sql}");
        }
        for sql in [
            "SET statement_timeout = 0",
            "SET search_path TO $x",
            "RESET x",
        ] {
            assert_eq!(steps(sql), [], "{sql}");
        }
    }

    /// Nothing a file can hold stops the reading or sends it past its end.
    #[test]
    fn no_text_breaks_the_reading() {
        let pieces = [
            "'",
            "\"",
            "$$",
            "$a$",
            "/*",
            "*/",
            "--",
            "\\",
            "\n",
            ";",
            "(",
            ")",
            "delete",
            "from",
            "only",
            "users",
            ".",
            ",",
            "truncate",
            "drop",
            "table",
            "do",
            "execute",
            "e'",
            "$",
            ":",
            "copy",
            "stdin",
            "\\.",
            "explain",
            "set",
            "search_path",
            "é",
            " ",
        ];
        let mut seed = 7u64;
        for _ in 0..20_000 {
            let mut sql = String::new();
            for _ in 0..12 {
                seed = seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                sql.push_str(pieces[(seed >> 33) as usize % pieces.len()]);
                if seed & 4 == 0 {
                    sql.push(' ');
                }
            }
            steps(&sql);
        }
    }

    fn truncate_of(sql: &str) -> (Vec<String>, bool) {
        match parse_destructive(sql).into_iter().next() {
            Some(Destructive::Truncate { tables, cascade }) => (tables, cascade),
            other => panic!("expected a TRUNCATE, got {other:?} for {sql:?}"),
        }
    }

    #[test]
    fn parses_drop_variants() {
        let d = parse_destructive("DROP TABLE users CASCADE");
        assert_eq!(
            d,
            vec![Destructive::DropTable {
                tables: vec!["users".into()],
                cascade: true,
                if_exists: false
            }]
        );
        let d = parse_destructive("drop table if exists a, b");
        assert_eq!(
            d,
            vec![Destructive::DropTable {
                tables: vec!["a".into(), "b".into()],
                cascade: false,
                if_exists: true
            }]
        );
    }

    #[test]
    fn parses_truncate_and_delete() {
        assert_eq!(
            parse_destructive("TRUNCATE TABLE audit_log"),
            vec![Destructive::Truncate {
                tables: vec!["audit_log".into()],
                cascade: false
            }]
        );
        assert_eq!(
            parse_destructive("DELETE FROM users"),
            vec![Destructive::DeleteFrom {
                table: "users".into(),
                has_where: false
            }]
        );
        assert_eq!(
            parse_destructive("DELETE FROM users WHERE id = 5"),
            vec![Destructive::DeleteFrom {
                table: "users".into(),
                has_where: true
            }]
        );
    }

    #[test]
    fn a_table_list_ends_at_cascade_rather_than_swallowing_it() {
        // CASCADE is a modifier, not a table. Reading it as one both invents a
        // table and loses the fact that dependents will be emptied too.
        let (tables, cascade) = truncate_of("TRUNCATE users CASCADE");
        assert_eq!(tables, ["users"]);
        assert!(cascade);

        let (tables, cascade) = truncate_of("TRUNCATE users RESTRICT");
        assert_eq!(tables, ["users"]);
        assert!(!cascade, "RESTRICT is the opposite of CASCADE");
    }

    #[test]
    fn a_comma_separated_list_is_read_in_either_spelling() {
        for sql in ["TRUNCATE a, b", "TRUNCATE a , b", "TRUNCATE TABLE a, b"] {
            let (tables, _) = truncate_of(sql);
            assert_eq!(tables, ["a", "b"], "{sql}");
        }
        // A trailing comma runs the list to the very end of the statement,
        // which is where the loop bound is the only thing left to stop it.
        let (tables, _) = truncate_of("TRUNCATE a, b,");
        assert_eq!(tables, ["a", "b"]);
    }

    /// `a,b` is the list `a, b` is. It was read as one name, and refused as
    /// one, so the statement had no preview and no copy.
    #[test]
    fn a_comma_without_a_space_was_a_known_gap_and_is_now_closed() {
        // Inverted, as the test that pinned the gap asked: `a,b` in one word
        // is the same list as `a, b`.
        assert_eq!(truncate_of("TRUNCATE a,b").0, ["a", "b"]);
        assert_eq!(truncate_of("TRUNCATE a,b,c CASCADE").0, ["a", "b", "c"]);
        assert!(truncate_of("TRUNCATE a,b,c CASCADE").1);
        assert_eq!(truncate_of("TRUNCATE a, b").0, ["a", "b"]);
        match parse_destructive("DROP TABLE a,b").as_slice() {
            [Destructive::DropTable { tables, .. }] => assert_eq!(tables, &["a", "b"]),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn only_is_stepped_over_rather_than_taken_as_the_table() {
        let (tables, _) = truncate_of("TRUNCATE ONLY users");
        assert_eq!(tables, ["users"]);

        match parse_destructive("DELETE FROM ONLY users")
            .into_iter()
            .next()
        {
            Some(Destructive::DeleteFrom { table, has_where }) => {
                assert_eq!(table, "users");
                assert!(!has_where);
            }
            other => panic!("expected a DELETE, got {other:?}"),
        }
    }

    #[test]
    fn delete_needs_both_of_its_keywords() {
        // `DELETE ONLY users` is not a statement postgres accepts, and
        // classifying it would be inventing a destruction that cannot happen.
        assert!(parse_destructive("DELETE ONLY users").is_empty());
        assert!(parse_destructive("FROM users").is_empty());
    }

    #[test]
    fn a_malformed_if_exists_does_not_make_a_drop_invisible() {
        // Both halves have to be present for the clause to be consumed. If
        // only `IF` is checked, the parser steps past two words that are not
        // there and loses the table list, and a DROP goes unclassified.
        let found = parse_destructive("DROP TABLE IF users");
        assert!(
            !found.is_empty(),
            "a DROP with a broken IF EXISTS is still a DROP"
        );
    }

    #[test]
    fn an_identifier_may_be_schema_qualified_or_carry_the_allowed_symbols() {
        for (sql, want) in [
            ("TRUNCATE public.users", "public.users"),
            ("TRUNCATE _private", "_private"),
            ("TRUNCATE tab$le", "tab$le"),
            ("TRUNCATE \"users\"", "users"),
        ] {
            let (tables, _) = truncate_of(sql);
            assert_eq!(tables, [want], "{sql}");
        }
        // And junk is refused rather than guessed at.
        assert!(parse_destructive("TRUNCATE (select 1)").is_empty());
    }

    #[test]
    fn a_table_list_that_reaches_cascade_after_a_comma_still_stops() {
        // The comma keeps the list open, so CASCADE arrives at the top of the
        // loop rather than at its tail. It is a modifier either way.
        let (tables, cascade) = truncate_of("TRUNCATE a, CASCADE");
        assert_eq!(tables, ["a"]);
        assert!(cascade);
    }

    #[test]
    fn two_tables_without_a_comma_are_not_a_list() {
        // `TRUNCATE a b` is not valid SQL, and reading it as two tables would
        // mean insuring, previewing and reporting a table nobody named.
        let (tables, _) = truncate_of("TRUNCATE a b");
        assert_eq!(tables, ["a"]);
    }
}
