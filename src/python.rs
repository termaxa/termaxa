//! What a Python program can reach, read off its text.
//!
//! An agent edits files with a small program as often as with an editor:
//! `open(p).read()`, a `replace`, `open(p, 'w').write(s)`. Whether a copy of
//! the project answers for it (`covered`) is whether it can reach anything
//! that is in no copy: another program, the network, a database, a file
//! elsewhere. The modules it takes in say most of that, because a program has
//! no other way to any of the first three.
//!
//! So a program is known when every module it takes in is one that works on
//! files and values (`QUIET`) or a file of the project's own, which is read
//! in its turn; when it calls nothing that starts a program or runs text as
//! code; and when no name in it, and none it is given, is a place outside the
//! project. Anything else is not known, and the command is asked about.
//!
//! This reads what a program says and is no proof of what it does: a name
//! put together from data can lead anywhere. It is as good as the question
//! it answers, which a person answers from the same text or, more often,
//! from the name of the file.
//!
//! HAND-WALKED LISTS (decision #56).

use crate::covered::{Known, Not};
use crate::delete::Tok;
use crate::resolve::EvalContext;
use crate::runs::At;
use crate::shell::Stdin;
use std::path::{Path, PathBuf};

/// The most that is read of one program, with the project's modules it
/// takes in.
const MOST_FILES: usize = 40;
const LONGEST: u64 = 512 * 1024;

/// Whether the copy of the project answers for `python3 ARGS`.
pub fn answers(at: &At, args: &[Tok]) -> Result<Known, Not> {
    let mut i = 0;
    while let Some(t) = args.get(i) {
        let a = t.text.as_str();
        let own = || at.ctx.cwd.clone();
        match a {
            "-c" => {
                let code = args.get(i + 1).ok_or(None)?;
                if code.has_unexpanded_var() || !code.single_quoted && code.text.contains('`') {
                    return Err(Some("its code is not all on the line".into()));
                }
                crate::covered::names_nothing_else(&args[i + 2..], at.ctx)?;
                return read(at, vec![code.text.clone()], own());
            }
            "-m" => return module(at, args.get(i + 1).ok_or(None)?, &args[i + 2..]),
            "-" => {
                crate::covered::names_nothing_else(&args[i + 1..], at.ctx)?;
                return piped(at);
            }
            "-W" | "-X" => i += 1,
            _ if a.starts_with("-W") || a.starts_with("-X") => {}
            _ if a.starts_with('-') => {
                if a.len() < 2 || !a[1..].chars().all(|c| "bBEIOPqsSuvR".contains(c)) {
                    return Err(None);
                }
            }
            _ => {
                let path =
                    crate::runs::place(at, t).ok_or_else(|| Some(format!("`{a}` is not known")))?;
                return file_answers(at, &path, &args[i + 1..]);
            }
        }
        i += 1;
    }
    piped(at)
}

/// A program on standard input, where the line has all of it.
fn piped(at: &At) -> Result<Known, Not> {
    match &at.seg.stdin {
        Some(Stdin::Text(text)) if at.seg.stdin_exact => {
            read(at, vec![text.clone()], at.ctx.cwd.clone())
        }
        _ => Err(Some("its code is not all on the line".into())),
    }
}

/// `python3 FILE ARGS`, and `./FILE ARGS` where Python runs it.
pub fn file_answers(at: &At, path: &Path, args: &[Tok]) -> Result<Known, Not> {
    if !crate::covered::held(path, at.ctx) {
        return Err(Some(format!("`{}` is outside the project", path.display())));
    }
    crate::covered::names_nothing_else(args, at.ctx)?;
    let texts = crate::runs::texts_of(path, at, LONGEST)
        .ok_or_else(|| Some(format!("`{}` could not be read", name_of(path))))?;
    let beside = path.parent().unwrap_or(path).to_path_buf();
    read(at, texts, beside)
}

/// `python3 -m MODULE`: the tools a project is checked with, and a module of
/// its own.
fn module(at: &At, name: &Tok, args: &[Tok]) -> Result<Known, Not> {
    const TOOLS: [&str; 14] = [
        "black",
        "compileall",
        "coverage",
        "flake8",
        "isort",
        "json.tool",
        "mkdocs",
        "mypy",
        "pylint",
        "pytest",
        "ruff",
        "sphinx",
        "unittest",
        "venv",
    ];
    crate::covered::names_nothing_else(args, at.ctx)?;
    if TOOLS.contains(&name.text.as_str()) {
        return Ok(Known::default());
    }
    let own = |at: &At| -> Option<PathBuf> {
        let below: PathBuf = name.text.split('.').collect();
        let base = at.ctx.cwd.join(below);
        [base.with_extension("py"), base.join("__main__.py")]
            .into_iter()
            .find(|p| p.is_file())
    };
    match own(at) {
        Some(path) => {
            let texts = crate::runs::texts_of(&path, at, LONGEST).ok_or(None)?;
            read(at, texts, at.ctx.cwd.clone())
        }
        None => Err(Some(format!("it runs `{}`", name.text))),
    }
}

/// Read `texts`, and each file of the project's own they take in. `beside`
/// is where the program looks for those first.
fn read(at: &At, texts: Vec<String>, beside: PathBuf) -> Result<Known, Not> {
    let mut known = Known::default();
    let mut to_read: Vec<(String, PathBuf)> =
        texts.into_iter().map(|t| (t, beside.clone())).collect();
    let mut seen: Vec<PathBuf> = Vec::new();
    let (mut takes_names, mut opens) = (false, false);
    while let Some((text, folder)) = to_read.pop() {
        let program = Program::of(&text);
        program.reaches(at.ctx, &folder)?;
        takes_names |= program.reads_its_input();
        opens |= program.pieces.contains(&Piece::Name("open".into()));
        for name in &program.texts {
            if !name.contains(char::is_whitespace) && name.len() < 256 {
                known.names.push(name.clone());
            }
        }
        for import in &program.imports {
            let found = import.files(&folder, &beside);
            if found.is_empty() {
                import.is_quiet()?;
                let first = import.module.split('.').next().unwrap_or("");
                opens |= !VALUES.contains(&first);
                continue;
            }
            for file in found {
                if seen.contains(&file) {
                    continue;
                }
                if seen.len() >= MOST_FILES {
                    return Err(Some("it takes in too many files to read".into()));
                }
                if !crate::covered::held(&file, at.ctx) {
                    return Err(Some(format!("`{}` is outside the project", file.display())));
                }
                let texts = crate::runs::texts_of(&file, at, LONGEST)
                    .ok_or_else(|| Some(format!("`{}` could not be read", name_of(&file))))?;
                let folder = file.parent().unwrap_or(&file).to_path_buf();
                to_read.extend(texts.into_iter().map(|t| (t, folder.clone())));
                seen.push(file);
            }
        }
    }
    if takes_names && opens {
        crate::covered::handed_nothing_else(at)?;
    }
    known.names.sort();
    known.names.dedup();
    Ok(known)
}

fn name_of(path: &Path) -> String {
    let name = path.file_name().unwrap_or(path.as_os_str());
    name.to_string_lossy().into_owned()
}

// ---- the text of a program ----

/// One piece of a program.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Piece {
    Name(String),
    /// A string, as an index into `Program::texts`.
    Text(usize),
    Number(String),
    Mark(char),
    /// The end of a line that ends a statement.
    Line,
}

/// `import a.b`, `from .a import b, c`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Import {
    /// How many folders up it begins, for one that begins with dots.
    dots: usize,
    module: String,
    names: Vec<String>,
}

#[derive(Debug, Default)]
struct Program {
    pieces: Vec<Piece>,
    texts: Vec<String>,
    imports: Vec<Import>,
}

impl Program {
    fn of(text: &str) -> Program {
        let mut program = Program::default();
        program.split(&text.chars().collect::<Vec<char>>());
        program.imports = program.taken_in();
        program
    }

    /// Cut `c` into its pieces, comments left out.
    fn split(&mut self, c: &[char]) {
        let mut i = 0;
        // Inside brackets a statement goes on over the end of a line.
        let mut open = 0usize;
        while i < c.len() {
            let x = c[i];
            match x {
                '#' => {
                    while i < c.len() && c[i] != '\n' {
                        i += 1;
                    }
                    continue;
                }
                '\\' if c.get(i + 1) == Some(&'\n') => i += 1,
                '\n' if open == 0 => self.pieces.push(Piece::Line),
                '"' | '\'' => {
                    i = self.string(c, i, "");
                    continue;
                }
                x if x.is_alphabetic() || x == '_' => {
                    let from = i;
                    while i < c.len() && (c[i].is_alphanumeric() || c[i] == '_') {
                        i += 1;
                    }
                    let name: String = c[from..i].iter().collect();
                    let quoted = matches!(c.get(i), Some('"' | '\''));
                    let prefix = name.to_ascii_lowercase();
                    let prefixes = ["r", "b", "u", "f", "t", "rb", "br", "fr", "rf", "tr", "rt"];
                    if quoted && prefixes.contains(&prefix.as_str()) {
                        i = self.string(c, i, &prefix);
                    } else {
                        self.pieces.push(Piece::Name(name));
                    }
                    continue;
                }
                x if x.is_ascii_digit() => {
                    let from = i;
                    while i < c.len() && (c[i].is_alphanumeric() || matches!(c[i], '_' | '.')) {
                        i += 1;
                    }
                    self.pieces.push(Piece::Number(c[from..i].iter().collect()));
                    continue;
                }
                x if x.is_whitespace() => {}
                x => {
                    match x {
                        '(' | '[' | '{' => open += 1,
                        ')' | ']' | '}' => open = open.saturating_sub(1),
                        _ => {}
                    }
                    self.pieces.push(Piece::Mark(x));
                }
            }
            i += 1;
        }
        self.pieces.push(Piece::Line);
    }

    /// The string that opens at `i`, and the code between the braces of one
    /// that has some. Returns what comes after it.
    fn string(&mut self, c: &[char], i: usize, prefix: &str) -> usize {
        let quote = c[i];
        let long = c.get(i + 1) == Some(&quote) && c.get(i + 2) == Some(&quote);
        let raw = prefix.contains('r');
        let formatted = prefix.contains(['f', 't']);
        let mut i = i + if long { 3 } else { 1 };
        let mut text = String::new();
        let mut code: Vec<Vec<char>> = Vec::new();
        while i < c.len() {
            let x = c[i];
            let ends = match long {
                true => x == quote && c.get(i + 1) == Some(&quote) && c.get(i + 2) == Some(&quote),
                false => x == quote || x == '\n',
            };
            if ends {
                i += if long { 3 } else { 1 };
                break;
            }
            if x == '\\' {
                let next = c.get(i + 1).copied();
                match next {
                    _ if raw => text.extend(std::iter::once(x).chain(next)),
                    Some('n') => text.push('\n'),
                    Some('t') => text.push('\t'),
                    Some('\n') | None => {}
                    Some(n @ ('\\' | '\'' | '"')) => text.push(n),
                    Some(n) => text.extend([x, n]),
                }
                i += 2;
                continue;
            }
            if formatted && x == '{' {
                if c.get(i + 1) == Some(&'{') {
                    text.push('{');
                    i += 2;
                    continue;
                }
                let mut depth = 1;
                let from = i + 1;
                i += 1;
                while i < c.len() && depth > 0 {
                    match c[i] {
                        '{' => depth += 1,
                        '}' => depth -= 1,
                        _ => {}
                    }
                    i += 1;
                }
                code.push(c[from..i.saturating_sub(1).max(from)].to_vec());
                // What it puts there is not known.
                text.push('\u{fffd}');
                continue;
            }
            text.push(x);
            i += 1;
        }
        self.pieces.push(Piece::Text(self.texts.len()));
        self.texts.push(text);
        for code in code {
            self.split(&code);
        }
        i
    }

    /// Every module the program takes in.
    fn taken_in(&self) -> Vec<Import> {
        let mut out = Vec::new();
        let p = &self.pieces;
        let begins = |i: usize| {
            i == 0 || matches!(p[i - 1], Piece::Line | Piece::Mark(':') | Piece::Mark(';'))
        };
        let mut i = 0;
        while i < p.len() {
            let word = match &p[i] {
                Piece::Name(n) if begins(i) => n.as_str(),
                _ => "",
            };
            if word == "import" {
                i += 1;
                loop {
                    let (dots, module, after) = dotted(p, i);
                    out.push(Import {
                        dots,
                        module,
                        names: Vec::new(),
                    });
                    i = after;
                    if p.get(i) == Some(&Piece::Name("as".into())) {
                        i += 2;
                    }
                    if p.get(i) != Some(&Piece::Mark(',')) {
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            if word == "from" {
                let (dots, module, after) = dotted(p, i + 1);
                i = after;
                if p.get(i) == Some(&Piece::Name("import".into())) {
                    i += 1;
                    let mut names = Vec::new();
                    let mut renamed = false;
                    while let Some(piece) = p.get(i) {
                        match piece {
                            Piece::Name(n) if n == "as" => renamed = true,
                            Piece::Name(_) if renamed => renamed = false,
                            Piece::Name(n) => names.push(n.clone()),
                            Piece::Mark('(' | ')' | ',' | '*') => {}
                            _ => break,
                        }
                        i += 1;
                    }
                    out.push(Import {
                        dots,
                        module,
                        names,
                    });
                }
                continue;
            }
            i += 1;
        }
        out
    }

    /// Whether the program calls something that starts another, runs text as
    /// code or looks for a home, or names a place outside the project.
    /// How many folders up a name in it climbs at most:
    /// `Path(__file__).parent.parent`, `x.parents[1]`,
    /// `dirname(dirname(p))`. `None` where it does not say.
    fn climbs(&self) -> Option<usize> {
        let p = &self.pieces;
        let name = |i: usize| match p.get(i) {
            Some(Piece::Name(n)) => n.as_str(),
            _ => "",
        };
        let dot = |i: usize| p.get(i) == Some(&Piece::Mark('.'));
        let mut most = 0;
        for i in 1..p.len() {
            let mut up = 0;
            let mut at = i;
            if name(i) == "pardir" {
                return None;
            }
            if name(i) == "parents" && dot(i - 1) {
                let Some(Piece::Number(n)) = p.get(i + 2) else {
                    return None;
                };
                up = n.parse::<usize>().ok()? + 1;
            }
            while name(at) == "parent" && dot(at - 1) {
                up += 1;
                at += 2;
            }
            while name(at) == "dirname" {
                up += 1;
                at += 1;
                let between = |i: usize| {
                    matches!(name(i), "os" | "path" | "abspath" | "realpath" | "str")
                        || matches!(p.get(i), Some(Piece::Mark('(' | '.')))
                };
                while between(at) {
                    at += 1;
                }
            }
            most = most.max(up);
        }
        Some(most)
    }

    /// Whether it reads what is piped into it.
    fn reads_its_input(&self) -> bool {
        let p = &self.pieces;
        let zero = |i: usize| p.get(i) == Some(&Piece::Number("0".into()));
        (0..p.len()).any(|i| match &p[i] {
            Piece::Name(n) => {
                let called = p.get(i + 1) == Some(&Piece::Mark('('));
                matches!(n.as_str(), "stdin" | "fileinput")
                    || called && n == "input"
                    || called && matches!(n.as_str(), "open" | "fdopen" | "read") && zero(i + 2)
            }
            Piece::Text(n) => self.texts[*n] == "/dev/stdin",
            _ => false,
        })
    }

    fn reaches(&self, ctx: &EvalContext, folder: &Path) -> Result<(), Not> {
        // From where the system has it, whatever link the line went by.
        let above = |from: &Path, up: usize| {
            let from = crate::delete::real_path(from);
            let place = from.ancestors().nth(up);
            place.is_some_and(|p| crate::covered::held(p, ctx) || is_the_projects(p, ctx))
        };
        let inside = self.climbs().is_some_and(|up| {
            let here = |n: &Piece| matches!(n, Piece::Name(n) if n == "cwd" || n == "getcwd");
            above(folder, up.saturating_sub(1))
                && (!self.pieces.iter().any(here) || above(&ctx.cwd, up))
        });
        if !inside {
            return Err(Some("it goes up out of the project".into()));
        }
        let p = &self.pieces;
        let name = |i: usize| match p.get(i) {
            Some(Piece::Name(n)) => Some(n.as_str()),
            _ => None,
        };
        let mark = |i: usize, c: char| p.get(i) == Some(&Piece::Mark(c));
        for i in 0..p.len() {
            let Some(word) = name(i) else { continue };
            let dotted = i > 0 && mark(i - 1, '.');
            let called = mark(i + 1, '(');
            let of = if dotted && i > 1 { name(i - 2) } else { None };
            let starts = STARTS_A_PROGRAM.contains(&word) && of != Some("platform");
            let runs_text = !dotted && called && matches!(word, "exec" | "eval" | "compile");
            let loads = matches!(
                word,
                "__import__" | "import_module" | "run_path" | "run_module" | "exec_module"
            );
            let home = word == "expanduser" || word == "home" && of == Some("Path");
            // Whatever files there are, and what the links among them lead to.
            if GOES_THROUGH.contains(&word) && (called || dotted) {
                if let Some(link) = crate::covered::leads_out(ctx) {
                    return Err(Some(format!(
                        "it goes through folders, and `{link}` leads out of the project"
                    )));
                }
            }
            if starts || runs_text || loads {
                return Err(Some(format!("it calls `{word}`")));
            }
            if home {
                return Err(Some("it looks for the home folder".into()));
            }
        }
        for i in 0..p.len() {
            let Some(Piece::Text(n)) = p.get(i) else {
                continue;
            };
            let text = self.texts[*n].as_str();
            if matches!(text, "HOME" | "USERPROFILE") {
                return Err(Some("it looks for the home folder".into()));
            }
            // `"/".join(…)`, `x.split("/")` say nothing of a place, and
            // `os.walk("/")` does.
            let given_to = (i > 1 && mark(i - 1, '(')).then(|| name(i - 2)).flatten();
            let walks = given_to.is_some_and(|f| TAKES_A_PLACE.contains(&f));
            if elsewhere(text, walks, ctx) || behind_a_link(text, ctx, folder) {
                let shown: String = text.chars().take(60).collect();
                return Err(Some(format!("it names `{shown}`")));
            }
        }
        Ok(())
    }
}

/// The dotted name that begins at `i`: the dots in front, the name, and what
/// comes after it.
fn dotted(p: &[Piece], mut i: usize) -> (usize, String, usize) {
    let mut dots = 0;
    while p.get(i) == Some(&Piece::Mark('.')) {
        dots += 1;
        i += 1;
    }
    let mut out = String::new();
    while let Some(Piece::Name(n)) = p.get(i) {
        if n == "import" {
            break;
        }
        out.push_str(n);
        i += 1;
        if p.get(i) != Some(&Piece::Mark('.')) {
            break;
        }
        out.push('.');
        i += 1;
    }
    (dots, out, i)
}

/// Whether a string of a program is, as a whole, a place outside the project:
/// a path from the top of a disk that has such a folder, or one that climbs
/// out. A path of a web page (`/login`) names no folder here.
fn elsewhere(text: &str, walks: bool, ctx: &EvalContext) -> bool {
    if text.len() > 4096 || text.contains('\n') {
        return false;
    }
    if text == "/" {
        return walks;
    }
    let drive = {
        let mut c = text.chars();
        let letter = c.next().is_some_and(|c| c.is_ascii_alphabetic());
        letter && c.next() == Some(':') && matches!(c.next(), Some('/' | '\\'))
    };
    let climbs = text == ".." || text.starts_with("../") || text.contains("/../");
    let rooted = text.strip_prefix('/').is_some_and(|rest| {
        let first = rest.split('/').next().unwrap_or("");
        !first.is_empty() && Path::new("/").join(first).exists()
    });
    if !(drive || climbs || rooted || text.starts_with("\\\\")) {
        return false;
    }
    if ["/dev/null", "/dev/stdin", "/dev/stdout", "/dev/stderr"].contains(&text) {
        return false;
    }
    // What a `{…}` in it holds is below the folder in front of it.
    let known = text.split('\u{fffd}').next().unwrap_or(text);
    let known = match known.len() < text.len() {
        true => known.rsplit_once('/').map_or(known, |(folder, _)| folder),
        false => known,
    };
    let place = crate::delete::resolve_path_in(known, &ctx.cwd);
    !crate::covered::held(&place, ctx) && !is_the_projects(&place, ctx)
}

/// Whether `text`, from where a program runs, is a place outside the project,
/// or behind a link that leads there.
pub fn is_elsewhere(text: &str, ctx: &EvalContext) -> bool {
    elsewhere(text, true, ctx) || behind_a_link(text, ctx, &ctx.cwd)
}

/// Whether a name in the project is one that a link leads out of it from:
/// from where the program runs, from where it is, or from the project.
fn behind_a_link(text: &str, ctx: &EvalContext, folder: &Path) -> bool {
    let first = text.split(['/', '\\', '\u{fffd}']).next().unwrap_or("");
    let odd = |c: char| c.is_control() || matches!(c, '*' | '?' | '<' | '>' | '|' | '"');
    if first.is_empty() || text.len() > 512 || text.contains(odd) {
        return false;
    }
    let known = text.split('\u{fffd}').next().unwrap_or(text);
    [ctx.cwd.as_path(), folder, ctx.root.as_path()]
        .iter()
        .any(|from| {
            let there = std::fs::symlink_metadata(from.join(first)).is_ok();
            there
                && (!crate::covered::held(&from.join(known), ctx)
                    && !is_the_projects(&from.join(known), ctx)
                    || crate::delete::behind_links(known, from, &crate::delete::real_path)
                        .is_some_and(|p| !crate::covered::held(&p, ctx)))
        })
}

/// The project's own folder, which is not below itself.
fn is_the_projects(place: &Path, ctx: &EvalContext) -> bool {
    crate::delete::real_path(place) == crate::delete::real_path(&ctx.root)
}

impl Import {
    /// The files of the project's this takes in: none for a module that is
    /// Python's own, or was installed.
    fn files(&self, folder: &Path, beside: &Path) -> Vec<PathBuf> {
        let mut bases: Vec<PathBuf> = Vec::new();
        if self.dots > 0 {
            let up = folder.ancestors().nth(self.dots - 1);
            bases.extend(up.map(Path::to_path_buf));
        } else {
            bases.push(beside.to_path_buf());
        }
        let mut out = Vec::new();
        for base in bases {
            let mut at = base;
            for part in self.module.split('.').filter(|p| !p.is_empty()) {
                at = at.join(part);
                out.push(at.join("__init__.py"));
            }
            if !self.module.is_empty() {
                out.push(at.with_extension("py"));
            }
            for name in &self.names {
                out.push(at.join(name).with_extension("py"));
                out.push(at.join(name).join("__init__.py"));
            }
        }
        out.retain(|f| f.is_file());
        out
    }

    fn is_quiet(&self) -> Result<(), Not> {
        if self.dots > 0 {
            return Err(Some(format!("it takes in `{}`", self.shown())));
        }
        let top = self.module.split('.').next().unwrap_or("");
        let whole = self.module.as_str();
        let loud = LOUD_PARTS.iter().any(|l| {
            whole == *l
                || whole.starts_with(&format!("{l}."))
                || self.names.iter().any(|n| format!("{whole}.{n}") == *l)
        });
        let part = QUIET_PARTS.iter().any(|q| {
            whole == *q
                || !self.names.is_empty() && {
                    let of = |n: &String| format!("{whole}.{n}") == *q;
                    self.names.iter().all(of)
                }
        });
        match part || QUIET.contains(&top) && !loud {
            true => Ok(()),
            false => Err(Some(format!("it uses `{}`", self.shown()))),
        }
    }

    fn shown(&self) -> String {
        format!("{}{}", ".".repeat(self.dots), self.module)
    }
}

/// What starts another program, or ends one, wherever it stands.
const STARTS_A_PROGRAM: [&str; 28] = [
    "execl",
    "execle",
    "execlp",
    "execlpe",
    "execv",
    "execve",
    "execvp",
    "execvpe",
    "fork",
    "forkpty",
    "getpwnam",
    "getpwuid",
    "kill",
    "killpg",
    "popen",
    "posix_spawn",
    "posix_spawnp",
    "pthread_kill",
    "spawnl",
    "spawnle",
    "spawnlp",
    "spawnlpe",
    "spawnv",
    "spawnve",
    "spawnvp",
    "spawnvpe",
    "startfile",
    "system",
];

/// Functions whose first argument is a place, for a bare `/`.
const TAKES_A_PLACE: [&str; 22] = [
    "Path",
    "chdir",
    "chmod",
    "chown",
    "copy",
    "copytree",
    "fwalk",
    "glob",
    "iglob",
    "listdir",
    "makedirs",
    "move",
    "open",
    "remove",
    "removedirs",
    "rename",
    "replace_tree",
    "rmdir",
    "rmtree",
    "scandir",
    "unlink",
    "walk",
];

/// What goes through the files there are.
const GOES_THROUGH: [&str; 9] = [
    "copytree", "fwalk", "glob", "iglob", "iterdir", "listdir", "rglob", "scandir", "walk",
];

/// Modules that work on files and values: Python's own, and the ones a
/// program that edits, counts or draws takes in. None of them starts a
/// program, opens a connection or runs text as code, but for `LOUD_PARTS`.
const QUIET: [&str; 142] = [
    "PIL",
    "PyPDF2",
    "__future__",
    "abc",
    "argparse",
    "array",
    "ast",
    "attr",
    "attrs",
    "base64",
    "binascii",
    "bisect",
    "bs4",
    "bz2",
    "cairosvg",
    "calendar",
    "chardet",
    "cmath",
    "codecs",
    "collections",
    "colorama",
    "colorsys",
    "configparser",
    "contextlib",
    "copy",
    "csv",
    "cssutils",
    "ctypes_util",
    "cv2",
    "dataclasses",
    "datetime",
    "dateutil",
    "decimal",
    "deepdiff",
    "difflib",
    "dis",
    "docx",
    "dotenv",
    "email",
    "enum",
    "errno",
    "filecmp",
    "fileinput",
    "fitz",
    "fnmatch",
    "fontTools",
    "fractions",
    "ftfy",
    "functools",
    "gc",
    "getopt",
    "glob",
    "graphlib",
    "gzip",
    "hashlib",
    "heapq",
    "hmac",
    "html",
    "html5lib",
    "imageio",
    "inspect",
    "io",
    "itertools",
    "jinja2",
    "json",
    "json5",
    "jsonschema",
    "keyword",
    "libcst",
    "linecache",
    "locale",
    "logging",
    "lxml",
    "lzma",
    "markdown",
    "markdown_it",
    "math",
    "matplotlib",
    "mimetypes",
    "mistune",
    "more_itertools",
    "networkx",
    "numbers",
    "numpy",
    "openpyxl",
    "operator",
    "orjson",
    "os",
    "pandas",
    "pathlib",
    "pickle",
    "platform",
    "pprint",
    "pptx",
    "pydantic",
    "pypdf",
    "pytz",
    "queue",
    "random",
    "re",
    "regex",
    "reportlab",
    "rich",
    "ruamel",
    "scipy",
    "seaborn",
    "secrets",
    "shlex",
    "shutil",
    "signal",
    "simplejson",
    "sklearn",
    "sqlite3",
    "stat",
    "statistics",
    "string",
    "struct",
    "sympy",
    "sys",
    "tabulate",
    "tempfile",
    "textwrap",
    "threading",
    "time",
    "timeit",
    "token",
    "tokenize",
    "toml",
    "tomli",
    "tomli_w",
    "tomlkit",
    "tomllib",
    "tqdm",
    "traceback",
    "types",
    "typing",
    "typing_extensions",
    "unicodedata",
    "uuid",
    "warnings",
    "yaml",
    "zipfile",
];

/// The ones of them that work on values alone, and open no file they are not
/// given: a program with none but these, and with no `open`, changes none.
const VALUES: [&str; 56] = [
    "__future__",
    "abc",
    "array",
    "ast",
    "attr",
    "attrs",
    "base64",
    "binascii",
    "bisect",
    "calendar",
    "cmath",
    "collections",
    "colorsys",
    "contextlib",
    "copy",
    "csv",
    "dataclasses",
    "datetime",
    "dateutil",
    "decimal",
    "difflib",
    "enum",
    "errno",
    "fnmatch",
    "fractions",
    "functools",
    "graphlib",
    "hashlib",
    "heapq",
    "hmac",
    "html",
    "itertools",
    "json",
    "keyword",
    "math",
    "numbers",
    "operator",
    "pprint",
    "random",
    "re",
    "secrets",
    "shlex",
    "statistics",
    "string",
    "struct",
    "sys",
    "textwrap",
    "time",
    "token",
    "types",
    "typing",
    "typing_extensions",
    "unicodedata",
    "uuid",
    "warnings",
    "yaml",
];

/// Parts of theirs that send something away or run something.
const LOUD_PARTS: [&str; 3] = ["logging.handlers", "logging.config", "pandas.io.sql"];

/// Parts of others that do not.
const QUIET_PARTS: [&str; 10] = [
    "concurrent.futures",
    "importlib.metadata",
    "importlib.resources",
    "tarfile",
    "unittest.mock",
    "urllib.error",
    "urllib.parse",
    "weakref",
    "xml.dom.minidom",
    "xml.etree.ElementTree",
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempTree;

    fn answered(line: &str, tmp: &TempTree) -> Result<Known, Not> {
        let segments = crate::shell::split_segments_deep(line);
        let start = EvalContext {
            root: tmp.path().join("p"),
            copied: true,
            ..EvalContext::at(tmp.path().join("p"))
        };
        let i = segments
            .iter()
            .rposition(|s| s.contains("python3") && !s.body_line)
            .unwrap();
        let ctx = start.for_segment(&segments[i]);
        crate::covered::answers(&At {
            seg: &segments[i],
            ctx: &ctx,
            before: &segments[..i],
            start: &start,
        })
    }

    fn why(line: &str, tmp: &TempTree) -> String {
        match answered(line, tmp) {
            Ok(known) => panic!("{line}: {known:?}"),
            Err(why) => why.unwrap_or_default(),
        }
    }

    const EDIT: &str = "import re, sys\nfrom pathlib import Path\n\
        p = 'src/a.ts'\ns = open(p).read()\n\
        s = s.replace('import x from \"../lib/x\"', '')  # not a place\n\
        open(p, 'w').write(s)\nprint(f\"{p}: {len(s)}\")\n";

    #[test]
    fn a_program_that_edits_files_is_known_by_its_text() {
        let tmp = TempTree::new("python-edits");
        tmp.file("p/edit.py", EDIT);
        tmp.file(
            "p/tools/gen.py",
            "import helper\nfrom .more import x\nhelper.go()\n",
        );
        tmp.file("p/tools/helper.py", "import json\n");
        tmp.file("p/tools/more.py", "import csv\n");
        tmp.file("p/pkg/__init__.py", "");
        tmp.file("p/pkg/__main__.py", "from pkg import a\n");
        tmp.file("p/pkg/a.py", "import os\nos.remove('x')\n");
        for line in [
            "python3 edit.py",
            "python3 -I ./edit.py a.txt --out=src/b.ts",
            "timeout 20 python3 -u edit.py",
            "python3 tools/gen.py",
            "cd tools && python3 gen.py",
            "python3 -m pkg",
            "python3 -m pytest -q",
            "python3 -m venv .venv",
            "python3 - <<'EOF'\nimport json\nprint(json.load(open('a.json')))\nEOF",
            "python3 <<'EOF'\nprint(1)\nEOF",
            "python3 -c 'import sys; print(sys.version)'",
            "cat > new.py <<'EOF'\nprint(1)\nEOF\npython3 new.py",
            "python3 - <<'EOF'\nprint('/'.join(['a']), 'a/b'.split('/'))\nEOF",
            "python3 - <<'EOF'\nroute = '/login'; page = \"/p/[id]\"\nEOF",
            #[cfg(unix)]
            "python3 - <<'EOF'\nopen('/tmp/claude-1000/x/y.txt', 'w')\nEOF",
            "python3 - <<'EOF'\nimport platform; platform.system()\nEOF",
            "python3 - <<'EOF'\nimport re; re.compile('x'); df.eval('a')\nEOF",
        ] {
            let got = answered(line, &tmp);
            assert!(got.is_ok(), "{line}: {got:?}");
        }
        let known = answered("python3 edit.py", &tmp).unwrap();
        assert!(known.names.contains(&"src/a.ts".to_string()), "{known:?}");
    }

    #[test]
    fn what_reaches_past_the_files_is_asked_about_and_says_why() {
        let tmp = TempTree::new("python-reaches");
        tmp.file("p/tools/gen.py", "import helper\n");
        tmp.file("p/tools/helper.py", "import subprocess\n");
        let run = |code: &str| why(&format!("python3 - <<'EOF'\n{code}\nEOF"), &tmp);
        for (code, reason) in [
            ("import subprocess", "it uses `subprocess`"),
            ("import os, requests as r", "it uses `requests`"),
            (
                "from urllib.request import urlopen",
                "it uses `urllib.request`",
            ),
            ("from urllib import request", "it uses `urllib`"),
            ("if x: import socket", "it uses `socket`"),
            (
                "try:\n  import psycopg2\nexcept: pass",
                "it uses `psycopg2`",
            ),
            ("from logging import handlers", "it uses `logging`"),
            ("import os; os.system('ls')", "it calls `system`"),
            ("from os import popen\npopen('ls')", "it calls `popen`"),
            ("x = __import__('os')", "it calls `__import__`"),
            ("exec(open('x').read())", "it calls `exec`"),
            ("print(f\"{eval('1')}\")", "it calls `eval`"),
            ("import os; os.kill(1, 9)", "it calls `kill`"),
            (
                "import os; os.path.expanduser('~/x')",
                "it looks for the home folder",
            ),
            (
                "from pathlib import Path; Path.home()",
                "it looks for the home folder",
            ),
            (
                "import os; os.environ['HOME']",
                "it looks for the home folder",
            ),
            ("open('/etc/hosts', 'w')", "it names `/etc/hosts`"),
            ("import shutil; shutil.rmtree('/')", "it names `/`"),
            ("open('../../../../x', 'w')", "it names `../../../../x`"),
            ("open(f'/etc/{x}/y', 'w')", "it names `/etc/\u{fffd}/y`"),
        ] {
            // `/etc` is no folder on Windows.
            if cfg!(windows) && reason.contains("names") {
                continue;
            }
            assert_eq!(run(code), reason, "{code}");
        }
        assert_eq!(why("python3 tools/gen.py", &tmp), "it uses `subprocess`");
        // How far up it goes, from where it is: the fourth folder up is the
        // one for temporary files, which is not below itself.
        for (n, (code, inside)) in [
            ("Path(__file__).parent / 'x'", true),
            ("Path(__file__).resolve().parent.parent / 'x'", true),
            ("Path(__file__).parents[1] / 'x'", true),
            (
                "os.path.dirname(os.path.dirname(os.path.abspath(__file__)))",
                true,
            ),
            ("p.parent.mkdir(parents=True)", true),
            ("Path(__file__).parent.parent.parent.parent / 'x'", false),
            ("Path(__file__).parents[3] / 'x'", false),
            ("Path(__file__).parents[n] / 'x'", false),
            ("dirname(dirname(dirname(dirname(__file__))))", false),
            ("os.path.join(os.pardir, 'x')", false),
        ]
        .into_iter()
        .enumerate()
        {
            let name = format!("p/tools/up{n}.py");
            tmp.file(
                &name,
                &format!("import os\nfrom pathlib import Path\n{code}\n"),
            );
            let line = format!("python3 tools/up{n}.py");
            match inside {
                true => assert!(answered(&line, &tmp).is_ok(), "{code}"),
                false => assert_eq!(why(&line, &tmp), "it goes up out of the project", "{code}"),
            }
        }
        for (line, reason) in [
            ("python3 none.py", "`none.py` could not be read"),
            ("python3 \"$X\"", "`$X` is not known"),
            ("python3 -m http.server", "it runs `http.server`"),
            (
                "python3 -c \"print($X)\"",
                "its code is not all on the line",
            ),
            (
                "python3 - <<EOF\nprint($X)\nEOF",
                "its code is not all on the line",
            ),
            ("cat x | python3", "its code is not all on the line"),
        ] {
            assert_eq!(why(line, &tmp), reason, "{line}");
        }
        if cfg!(unix) {
            assert_eq!(
                why("python3 tools/helper.py /etc/x", &tmp),
                "`/etc/x` is outside the project"
            );
        }
    }

    #[test]
    fn every_way_to_take_a_module_in_is_seen() {
        let all = |text: &str| -> Vec<String> {
            let program = Program::of(text);
            program
                .imports
                .iter()
                .map(|i| {
                    format!("{} {}", i.shown(), i.names.join(","))
                        .trim()
                        .to_string()
                })
                .collect()
        };
        assert_eq!(all("import a, b.c as d, e\n"), ["a", "b.c", "e"]);
        assert_eq!(
            all("from a.b import (c,\n  d as e,\n)\nimport f"),
            ["a.b c,d", "f"]
        );
        assert_eq!(all("from . import x\nfrom ..y import *"), [". x", "..y"]);
        assert_eq!(all("if a: import b; import c"), ["b", "c"]);
        assert_eq!(
            all("# import a\n'import b'\n\"\"\"\nimport c\n\"\"\"\nx = 'import d'"),
            [""; 0]
        );
        assert_eq!(all("def f():\n    import a\n    return a"), ["a"]);
        assert_eq!(all("x = y \\\n  + 1\nimport a"), ["a"]);
    }
}
