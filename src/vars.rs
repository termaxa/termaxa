//! The variables a line sets before it runs a command: `source .env && psql
//! "$DATABASE_URL"`, `export $(grep -v '^#' .env | xargs)`, `psql "$(grep
//! DATABASE_URL .env | cut -d= -f2-)"`.
//!
//! The gate connects to the database the command will, and a project keeps
//! its connection in such a file. Read from the gate's own environment
//! alone, the variable was not there and nothing could be copied, or it was
//! there from somewhere else, and the copy was another database's (measured
//! Dec 23, 2026).

use crate::shell::Segment;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Where the value of a variable is. A record keeps this and not the value:
/// what a file of settings holds is not written down a second time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Place {
    /// On the line.
    Here(String),
    /// On the one line of a file that has it.
    File { path: PathBuf, look: Look },
    /// Somewhere the gate does not read, and why.
    Unread(String),
}

/// How a line of a file is found, and how much of it is taken.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Look {
    /// What `grep` is asked for, or the whole name.
    key: String,
    /// The name is all of what stands before the `=`, as a shell reads it.
    name: bool,
    /// `cut -f2`, which stops at the next `=`.
    short: bool,
}

/// The variables a line has set by the time a command runs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Vars {
    /// In order, the last of a name being the one that counts, and whether
    /// a child process is given it.
    set: Vec<(String, Place, bool)>,
    /// Something that may have set any other.
    any: Option<String>,
}

/// A substitution that looks into a file of settings, as the line has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lifted {
    pub written: String,
    file: String,
    key: Option<String>,
    /// It gives the value alone, and not `NAME=value`.
    value: bool,
    short: bool,
}

/// What stands for a lifted substitution in the line that is split.
const MARK: &str = "TERMAXA_LOOK_";

/// `line` with each substitution that looks into a file of settings put as
/// one plain word: the split reads a `$( … | … )` as commands of its own,
/// and the command it stands in is cut in two there.
pub fn lift(line: &str) -> (String, Vec<Lifted>) {
    let mut looks: Vec<Lifted> = Vec::new();
    let lifted = crate::shell::fold_substitutions_with(line, &mut |inner, _| {
        let Some(mut look) = looks_into(inner) else {
            return Some(format!("$({inner})"));
        };
        look.written = format!("$({inner})");
        let put = match look.value {
            true => format!("${{{MARK}{}}}", looks.len()),
            false => format!("{MARK}{}=all", looks.len()),
        };
        looks.push(look);
        Some(put)
    });
    match looks.is_empty() {
        true => (line.to_string(), looks),
        false => (lifted.unwrap_or_else(|| line.to_string()), looks),
    }
}

/// The text of a lifted line as it was written.
pub fn put_back(text: &str, looks: &[Lifted]) -> String {
    let mut text = text.to_string();
    for (n, look) in looks.iter().enumerate() {
        text = text
            .replace(&format!("${{{MARK}{n}}}"), &look.written)
            .replace(&format!("{MARK}{n}=all"), &look.written);
    }
    text
}

/// `grep DATABASE_URL .env | cut -d= -f2-`, `cat .env | xargs`: a pipeline
/// that takes lines out of one file and does nothing else to them.
fn looks_into(inner: &str) -> Option<Lifted> {
    let stages = crate::shell::split_segments(inner);
    let last = stages.len().checked_sub(1)?;
    if !stages[..last].iter().all(Segment::pipes_on) || !stages[last].redirects.is_empty() {
        return None;
    }
    let mut look = Lifted {
        written: String::new(),
        file: String::new(),
        key: None,
        value: false,
        short: false,
    };
    for (k, stage) in stages.iter().enumerate() {
        let words = crate::pg::shell_tokens(stage.command());
        let (head, rest) = words.split_first()?;
        let options: Vec<&String> = rest.iter().filter(|w| w.starts_with('-')).collect();
        let operands: Vec<&String> = rest.iter().filter(|w| !w.starts_with('-')).collect();
        match (head.as_str(), operands.as_slice()) {
            ("cat", [file]) if k == 0 && options.is_empty() => look.file = file.to_string(),
            ("grep" | "egrep", [pattern, file @ ..]) if file.len() == usize::from(k == 0) => {
                let harmless = |o: &&String| {
                    matches!(
                        o.as_str(),
                        "-v" | "-E" | "-h" | "-w" | "-m1" | "-Ev" | "-vE"
                    )
                };
                if !options.iter().all(harmless) {
                    return None;
                }
                if let Some(file) = file.first() {
                    look.file = file.to_string();
                }
                // What it leaves out is a comment, or a name nobody asks for.
                if !options.iter().any(|o| o.contains('v')) {
                    look.key = Some(name_of(pattern)?);
                }
            }
            // `-d= -f2-`, and the same with the values apart.
            ("cut", _) => {
                let said: String = rest.concat();
                match said.as_str() {
                    "-d=-f2-" | "-f2--d=" => {}
                    "-d=-f2" | "-f2-d=" => look.short = true,
                    _ => return None,
                }
                look.value = true;
            }
            ("xargs" | "sort" | "uniq", []) => {}
            ("head" | "tail", _) => {}
            // Quotes, line ends.
            ("tr", [set, ..])
                if !set.chars().any(char::is_alphanumeric)
                    || matches!(set.as_str(), "\\n" | "\\r") => {}
            _ => return None,
        }
    }
    let known = !look.file.is_empty() && !look.file.contains(['$', '`', '*', '?']);
    (known && (look.key.is_some() || !look.value)).then_some(look)
}

/// The name a pattern asks for: `^DATABASE_URL=`, `"DATABASE_URL"`.
fn name_of(pattern: &str) -> Option<String> {
    let name = pattern.strip_prefix('^').unwrap_or(pattern);
    let name = name.strip_prefix("export ").unwrap_or(name);
    let name = name.split('=').next().unwrap_or(name);
    is_name(name).then(|| name.to_string())
}

fn is_name(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with(|c: char| c.is_ascii_digit())
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// What the commands before `at` have set.
pub fn before(segments: &[Segment], at: usize, cwd: &Path, looks: &[Lifted]) -> Vars {
    let mut vars = Vars::default();
    let mut all_exported = false;
    for segment in &segments[..at] {
        if segment.body_line || segment.elsewhere {
            continue;
        }
        let words = crate::pg::one_word_each(crate::pg::shell_tokens(segment.command()));
        let words = match words.first().map(String::as_str) {
            Some("{" | "(") => &words[1..],
            _ => &words[..],
        };
        let Some((head, rest)) = words.split_first() else {
            continue;
        };
        let dir = segment.run_dir(cwd);
        match head.as_str() {
            "set" => {
                for word in rest {
                    match word.as_str() {
                        "-a" | "allexport" => all_exported = true,
                        "+a" => all_exported = false,
                        _ => {}
                    }
                }
            }
            "source" | "." => {
                let file = rest.first().map_or("", String::as_str);
                vars.load(file, None, dir.as_deref(), true, all_exported);
            }
            "export" | "declare" | "typeset" | "local" | "readonly" => {
                let given = head == "export" || rest.iter().any(|w| w == "-x");
                for word in rest {
                    vars.assign(word, given || all_exported, dir.as_deref(), looks);
                }
            }
            "eval" => match looked_up(rest, looks) {
                Some(look) => {
                    vars.load(&look.file, look.key.as_deref(), dir.as_deref(), true, true)
                }
                None => vars.any = Some(format!("`{head}`")),
            },
            "read" | "mapfile" | "readarray" | "unset" => {
                for name in rest.iter().filter(|w| is_name(w)) {
                    let why = format!("the line sets ${name} with `{head}`");
                    vars.put(name, Place::Unread(why), all_exported);
                }
            }
            // `A=1 B=2`, with no command after them.
            _ if words.iter().all(|w| assignment(w).is_some()) => {
                for word in words {
                    vars.assign(word, all_exported, dir.as_deref(), looks);
                }
            }
            _ => {}
        }
    }
    vars
}

/// The lifted substitution a word stands for, when it gives whole lines.
fn looked_up<'a>(words: &[String], looks: &'a [Lifted]) -> Option<&'a Lifted> {
    let [word] = words else {
        return None;
    };
    let n = word.strip_prefix(MARK)?.strip_suffix("=all")?;
    looks.get(n.parse::<usize>().ok()?)
}

fn assignment(word: &str) -> Option<(&str, &str)> {
    word.split_once('=').filter(|(name, _)| is_name(name))
}

impl Vars {
    fn put(&mut self, name: &str, place: Place, given: bool) {
        self.set.push((name.to_string(), place, given));
    }

    /// `NAME=value`, or the lifted lines of a file.
    fn assign(&mut self, word: &str, given: bool, dir: Option<&Path>, looks: &[Lifted]) {
        if let Some(look) = looked_up(std::slice::from_ref(&word.to_string()), looks) {
            self.load(&look.file, look.key.as_deref(), dir, false, given);
            return;
        }
        let Some((name, value)) = assignment(word) else {
            return;
        };
        let place = match (value.contains(['$', '`']), look_at(value, dir, looks)) {
            (_, Some(place)) => place,
            (false, None) => Place::Here(value.to_string()),
            (true, None) => Place::Unread(format!(
                "the line sets ${name} to something the gate does not read"
            )),
        };
        self.put(name, place, given);
    }

    /// Every setting in `file`, or the ones `key` finds. `sourced` is a
    /// shell reading it, which runs whatever else is in it.
    fn load(
        &mut self,
        file: &str,
        key: Option<&str>,
        dir: Option<&Path>,
        sourced: bool,
        given: bool,
    ) {
        let read = dir
            .filter(|_| !file.is_empty() && !file.contains(['$', '`', '*', '?', '(']))
            .map(|dir| crate::delete::resolve_path_in(file, dir))
            .and_then(|path| text_of(&path).map(|text| (path, text)));
        let Some((path, text)) = read else {
            self.any = Some(format!("`{file}`, which the gate cannot read"));
            return;
        };
        for line in text.lines() {
            let (exported, line) = match line.trim().strip_prefix("export ") {
                Some(rest) => (true, rest.trim_start()),
                None => (false, line.trim()),
            };
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            match assignment(line) {
                Some((name, _)) => {
                    if key.is_some_and(|k| !line.contains(k)) {
                        continue;
                    }
                    let look = Look {
                        key: name.to_string(),
                        name: true,
                        short: false,
                    };
                    let place = Place::File {
                        path: path.clone(),
                        look,
                    };
                    self.put(name, place, given || exported);
                }
                // A command: it may set anything.
                None if sourced => {
                    self.any = Some(format!("`{file}`, which runs more than settings"));
                }
                None => {}
            }
        }
    }

    /// Where the value of `name` is, or `None` when the line sets it nowhere
    /// and it is what it was before.
    fn place(&self, name: &str) -> Option<Place> {
        let own = self.set.iter().rev().find(|(n, _, _)| n == name);
        own.map(|(_, place, _)| place.clone()).or_else(|| {
            let any = self.any.as_ref()?;
            Some(Place::Unread(format!("${name} may be set by {any}")))
        })
    }

    /// The places of the variables in `words` and, of `known`, those a child
    /// process is given.
    pub fn of(&self, words: &[&str], known: &[&str]) -> Vec<(String, Place)> {
        let mut out: Vec<(String, Place)> = Vec::new();
        for word in words {
            for name in names_in(word) {
                if let Some(place) = self.place(&name).filter(|_| !name.starts_with(MARK)) {
                    out.push((name, place));
                }
            }
        }
        for name in known {
            let own = self.set.iter().rev().find(|(n, _, _)| n == name);
            if let Some((name, place, _)) = own.filter(|(_, _, given)| *given) {
                out.push((name.clone(), place.clone()));
            }
        }
        out
    }
}

/// The place a value lifted out of the line has, where it stands alone.
fn look_at(value: &str, dir: Option<&Path>, looks: &[Lifted]) -> Option<Place> {
    let n = value.strip_prefix("${")?.strip_suffix('}')?;
    let look = looks.get(n.strip_prefix(MARK)?.parse::<usize>().ok()?)?;
    let path = crate::delete::resolve_path_in(&look.file, dir?);
    Some(Place::File {
        path,
        look: Look {
            key: look.key.clone()?,
            name: false,
            short: look.short,
        },
    })
}

/// The places of the values lifted out of the words of a command that runs
/// in `dir`.
pub fn lifted_in(words: &[&str], dir: Option<&Path>, looks: &[Lifted]) -> Vec<(String, Place)> {
    let all = words.iter().flat_map(|w| names_in(w));
    all.filter(|n| n.starts_with(MARK))
        .filter_map(|n| Some((n.clone(), look_at(&format!("${{{n}}}"), dir, looks)?)))
        .collect()
}

/// `$NAME` and `${NAME}` in a word.
fn names_in(word: &str) -> Vec<String> {
    let mut out = Vec::new();
    for rest in word.split('$').skip(1) {
        let rest = rest.strip_prefix('{').unwrap_or(rest);
        let end = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(rest.len());
        if is_name(&rest[..end]) {
            out.push(rest[..end].to_string());
        }
    }
    out
}

impl Place {
    /// The value, or why it is not known.
    pub fn value(&self) -> Result<String, String> {
        match self {
            Place::Here(value) => Ok(value.clone()),
            Place::Unread(why) => Err(why.clone()),
            Place::File { path, look } => {
                let shown = path.display();
                let text = text_of(path).ok_or_else(|| format!("{shown} cannot be read"))?;
                let unread = || format!("what {shown} has for {} is not read", look.key);
                let mut found = text.lines().filter(|l| look.finds(l));
                let first = found.next().ok_or_else(unread)?;
                // The last one counts for a shell, and `grep` prints both.
                let line = match (found.next_back(), look.name) {
                    (None, _) => first,
                    (Some(last), true) => last,
                    (Some(_), false) => return Err(unread()),
                };
                let (_, value) = line.split_once('=').ok_or_else(unread)?;
                let value = plain(value).ok_or_else(unread)?;
                Ok(match look.short {
                    true => value.split('=').next().unwrap_or_default().to_string(),
                    false => value,
                })
            }
        }
    }
}

impl Look {
    fn finds(&self, line: &str) -> bool {
        let line = line.trim();
        if !self.name {
            return line.contains(&self.key);
        }
        let line = line.strip_prefix("export ").unwrap_or(line).trim_start();
        assignment(line).is_some_and(|(name, _)| name == self.key)
    }
}

/// A value as a shell or `xargs` takes it, where it is one plain word:
/// anything a shell would put something in for, or cut, is not known.
fn plain(value: &str) -> Option<String> {
    let value = value.trim();
    for quote in ['\'', '"'] {
        if let Some(rest) = value.strip_prefix(quote) {
            let (inside, after) = rest.split_once(quote)?;
            let ends = after.trim();
            let whole = ends.is_empty() || ends.starts_with('#');
            let expands = quote == '"' && inside.contains(['$', '`', '\\']);
            return (whole && !expands).then(|| inside.to_string());
        }
    }
    let value = value.split(" #").next().unwrap_or(value).trim_end();
    let cut = value.contains(|c: char| c.is_whitespace() || "$`'\"\\;&|<>()".contains(c));
    (!cut).then(|| value.to_string())
}

/// A file of settings, which is a small one.
fn text_of(path: &Path) -> Option<String> {
    let small = std::fs::metadata(path).ok()?;
    if !small.is_file() || small.len() > 256 * 1024 {
        return None;
    }
    std::fs::read_to_string(path).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempTree;

    const ENV: &str = "# local\nNODE_ENV=dev\nDATABASE_URL=\"postgres://u:p@db/shop?a=b&c=d\"\n\
                       export PGHOST=db\nPLAIN=postgres://u@db/plain # why\nSPLIT=a&b\n\
                       GROWS=\"$HOME/x\"\nOLD_URL='x=1=2'\nTWICE=one\nTWICE=two\n";

    /// What `$NAME` is where the last command of the line runs.
    fn value(line: &str, name: &str, dir: &Path) -> Option<Result<String, String>> {
        let (line, looks) = lift(line);
        let segments = crate::shell::split_segments_deep(&line);
        let at = segments.len() - 1;
        let vars = before(&segments, at, dir, &looks);
        let word = format!("${name}");
        let places = vars.of(&[&word], &[]);
        places.first().map(|(_, place)| place.value())
    }

    #[test]
    fn a_variable_is_what_the_line_has_made_it() {
        let tmp = TempTree::new("vars");
        tmp.file(".env", ENV);
        tmp.file("api/.env", "DATABASE_URL=postgres://u@api/x\n");
        tmp.file("run.sh", "DATABASE_URL=x\nif true; then PLAIN=y; fi\n");
        let url = "postgres://u:p@db/shop?a=b&c=d";
        for (line, name, want) in [
            ("source .env && psql", "DATABASE_URL", url),
            (". ./.env; psql", "DATABASE_URL", url),
            (
                "set -a; . .env; set +a; psql",
                "PLAIN",
                "postgres://u@db/plain",
            ),
            ("{ source .env; } && psql", "TWICE", "two"),
            (
                "cd api && source .env && psql",
                "DATABASE_URL",
                "postgres://u@api/x",
            ),
            (
                "source .env && source api/.env && psql",
                "DATABASE_URL",
                "postgres://u@api/x",
            ),
            (
                "export $(grep -v '^#' .env | xargs) && psql",
                "DATABASE_URL",
                url,
            ),
            ("export $(cat .env | xargs); psql", "OLD_URL", "x=1=2"),
            (
                "export $(grep DATABASE_URL .env | xargs); psql",
                "DATABASE_URL",
                url,
            ),
            (
                "eval $(cat .env | grep DATABASE_URL) && psql",
                "DATABASE_URL",
                url,
            ),
            (
                "X=$(grep ^DATABASE_URL= .env | cut -d= -f2- | tr -d '\"'); psql",
                "X",
                url,
            ),
            ("X=$(grep OLD_URL .env | cut -d '=' -f2); psql", "X", "x"),
            (
                "export X=\"$(grep PLAIN .env | cut -d= -f 2-)\" && psql",
                "X",
                "postgres://u@db/plain",
            ),
            ("export X=a Y=b && psql", "Y", "b"),
            ("X=a; X=b; psql", "X", "b"),
            (
                "source .env; DATABASE_URL=other; psql",
                "DATABASE_URL",
                "other",
            ),
        ] {
            assert_eq!(
                value(line, name, tmp.path()),
                Some(Ok(want.into())),
                "{line}"
            );
        }
        // What the gate cannot know is no value, and is not what the
        // variable was before the line either.
        for (line, name) in [
            ("X=$(vault read x); psql", "X"),
            ("X=$(node url.js | tail -1); psql", "X"),
            ("eval \"$(direnv export bash)\"; psql", "X"),
            ("source nothere.env; psql", "X"),
            ("source \"$F\"; psql", "X"),
            ("source run.sh; psql", "PLAIN"),
            ("read X; psql", "X"),
            ("source .env; psql", "SPLIT"),
            ("source .env; psql", "GROWS"),
            ("X=$(grep TWICE .env | cut -d= -f2-); psql", "X"),
            ("X=$(grep _URL .env | cut -d= -f2-); psql", "X"),
        ] {
            let got = value(line, name, tmp.path());
            assert!(matches!(got, Some(Err(_))), "{line}: {got:?}");
        }
        for (line, name) in [
            ("echo x && psql", "DATABASE_URL"),
            ("source .env && psql", "NOT_THERE"),
            ("export $(grep PLAIN .env | xargs) && psql", "DATABASE_URL"),
        ] {
            assert_eq!(value(line, name, tmp.path()), None, "{line}");
        }
    }

    /// A substitution in the command itself is one word of it, and is put
    /// back as it was in what the record shows.
    #[test]
    fn a_look_into_a_file_is_one_word_of_the_command() {
        let tmp = TempTree::new("vars-lift");
        tmp.file(".env", ENV);
        let line = "psql \"$(grep DATABASE_URL .env | cut -d= -f2- | tr -d '\"')\" -c 'TRUNCATE a'";
        let (lifted, looks) = lift(line);
        assert_eq!(lifted, "psql \"${TERMAXA_LOOK_0}\" -c 'TRUNCATE a'");
        assert_eq!(put_back(&lifted, &looks), line);
        let places = lifted_in(&["${TERMAXA_LOOK_0}"], Some(tmp.path()), &looks);
        assert_eq!(
            places[0].1.value().unwrap(),
            "postgres://u:p@db/shop?a=b&c=d"
        );
        for line in [
            "psql \"$(cat url)\" -c x",
            "psql \"$(grep URL .env | sed s/prod/dev/)\" -c x",
            "psql \"$(grep URL .env)\" > \"$(cat .env | tee x)\"",
            "git commit -m \"$(cat <<'EOF'\nx\nEOF\n)\"",
        ] {
            let (lifted, looks) = lift(line);
            assert!(looks.iter().all(|l| !l.value), "{line}: {looks:?}");
            assert_eq!(put_back(&lifted, &looks), line);
        }
    }

    /// psql is given what is exported, and nothing else.
    #[test]
    fn a_child_is_given_what_is_exported() {
        let tmp = TempTree::new("vars-export");
        tmp.file(".env", "PGHOST=db\nexport PGUSER=app\n");
        let given = |line: &str| -> Vec<String> {
            let segments = crate::shell::split_segments_deep(line);
            let vars = before(&segments, segments.len() - 1, tmp.path(), &[]);
            let known = vars.of(&[], &["PGHOST", "PGUSER", "PGPORT"]);
            known.into_iter().map(|(name, _)| name).collect()
        };
        assert_eq!(given("source .env; psql"), ["PGUSER"]);
        assert_eq!(given("set -a; source .env; psql"), ["PGHOST", "PGUSER"]);
        assert_eq!(given("export PGPORT=1 && psql"), ["PGPORT"]);
        assert_eq!(given("PGPORT=1; psql"), [""; 0]);
    }
}
