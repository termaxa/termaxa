//! The blocks and lists of a command line: what stands in front of each of
//! its commands, and which of them run together.
//!
//! `if a; then b; else c; fi` runs `b` or `c`, `a && b || c` runs one of the
//! two, and a `case` runs one arm. The walk gives a name its value, and the
//! shell its directory, as the commands stand on the line (`shell::
//! expand_into`), and read that way alone the last of several stands for all
//! of them. Through 0.30.2 `[ -n "$X" ] && D=/srv/x || D=dist; rm -rf $D` was
//! a delete of `dist` to every reading of it.
//!
//! So a line with a choice on it is read once for each way the shell can take
//! through it (`shell::Reading::Way`), and `Flow` finds the ways and says, for
//! each command, whether it runs there. Only a choice that decides what a name
//! holds or where the shell is makes one: `git fetch || true; npm test && git
//! commit` is read as it stands.

use crate::shell::{function_named, uncommented, Joiner, Segment};

/// How a segment stands to the `case` open around it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stands {
    /// A command, or a word of the shell's.
    Plain,
    /// An arm may begin with it: a pattern, its `)` and a command.
    Arm,
    /// One of an arm's patterns and no command: the `a` of `a|b)`.
    Pattern,
}

/// One of the things a command stands behind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Word(&'static str),
    /// A `case` arm's pattern, and whether it is `*`, which every word is.
    Arm(bool),
}

/// The keywords a command stands behind.
const KEYWORDS: [&str; 8] = ["do", "then", "else", "elif", "if", "while", "until", "!"];

/// What stands in front of a segment's command.
#[derive(Debug, Default)]
pub struct Front {
    pub steps: Vec<Step>,
    /// Where what the last step governs begins. A `for`, a `select` and a
    /// `case` with no whole pattern behind it are a segment of their own,
    /// and it begins with them. Where the front began for one with no step:
    /// `{ read f` is a group and its first command.
    pub end: usize,
    /// Each `case` header and pattern: a parenthesis in one opens and closes
    /// nothing.
    patterns: Vec<(usize, usize)>,
    /// The `case` at its end names its first pattern, and not the last: the
    /// `case $x in a` of `case $x in a|b) …`.
    goes_on: bool,
}

impl Front {
    /// Whether the segment is a header alone.
    pub fn is_header(&self) -> bool {
        matches!(
            self.steps.last(),
            Some(Step::Word("for" | "select" | "case"))
        )
    }
}

/// The front of what begins at `from` in `text`.
pub fn front(text: &str, from: usize, stands: Stands) -> Front {
    let mut out = Front {
        end: from,
        ..Front::default()
    };
    let mut at = from;
    let mut arm = stands == Stands::Arm;
    loop {
        // An arm's pattern may open with a `(` of its own.
        let rest = text[at..].trim_start();
        at = text.len() - rest.len();
        if std::mem::take(&mut arm) {
            let len = pattern_len(rest);
            if len > 0 {
                out.take_arm(text, at, at, at + len);
                at += len;
                continue;
            }
        }
        let rest = past_parens(rest);
        at = text.len() - rest.len();
        let word = rest.split_whitespace().next().unwrap_or("");
        if let Some(keyword) = KEYWORDS.iter().find(|k| **k == word) {
            out.steps.push(Step::Word(keyword));
            at += word.len();
            out.end = at;
            continue;
        }
        match word {
            "for" | "select" => {
                out.steps
                    .push(Step::Word(if word == "for" { "for" } else { "select" }));
                out.end = at;
                return out;
            }
            "case" => {
                out.steps.push(Step::Word("case"));
                let header = header_len(rest);
                let len = pattern_len(&rest[header..]);
                if header > 0 && len > 0 {
                    out.take_arm(text, at, at + header, at + header + len);
                    at += header + len;
                    continue;
                }
                // Nothing behind its `in`, or a pattern that goes on.
                let behind = rest[header..].strip_prefix('(').unwrap_or(&rest[header..]);
                out.goes_on = header > 0 && crate::scan::words(behind).len() == 1;
                out.patterns.push((at, text.len() - behind.len()));
                out.end = at;
                return out;
            }
            _ => match step_over(rest) {
                0 => return out,
                len => at += len,
            },
        }
    }
}

/// `text` past the parentheses it begins with, up to an arithmetic command,
/// whose own they are.
fn past_parens(mut text: &str) -> &str {
    loop {
        text = text.trim_start();
        if !text.starts_with('(') || crate::scan::arithmetic_len(text) > 0 {
            return text;
        }
        text = &text[1..];
    }
}

impl Front {
    fn take_arm(&mut self, text: &str, from: usize, pattern: usize, to: usize) {
        let said = text[pattern..to].trim_matches(['(', ')', ' ', '\t', '\n']);
        self.steps.push(Step::Arm(said == "*"));
        self.patterns.push((from, to));
        self.end = to;
    }
}

/// How long the `{`, the `time` or the function's header at the start of
/// `text` is: what stands in front of a command and says nothing about when
/// it runs.
pub fn step_over(text: &str) -> usize {
    match text.split_whitespace().next().unwrap_or("") {
        "{" => 1,
        "time" => {
            let behind = text["time".len()..].trim_start();
            let option = behind.split_whitespace().next() == Some("-p");
            text.len() - behind[if option { 2 } else { 0 }..].len()
        }
        _ if function_named(text).is_some_and(|(_, body)| body) => text.find('{').unwrap_or(0),
        _ => 0,
    }
}

/// How long the keyword at the start of `text` is, zero where none stands.
pub fn keyword_len(text: &str) -> usize {
    let word = text.split_whitespace().next().unwrap_or("");
    if KEYWORDS.contains(&word) {
        word.len()
    } else {
        0
    }
}

/// The groups a segment opens in front of its command, each with the name of
/// the function whose body it is, and the function whose header stands there
/// with no body. `header` is the one the segment before ended with.
pub fn groups_opened(
    text: &str,
    stands: Stands,
    mut header: Option<String>,
) -> (Vec<Option<String>>, Option<String>) {
    let front = front(text, 0, stands);
    let command = command_at(text, front.end);
    let mut out = Vec::new();
    let mut at = 0;
    while at < text.len() {
        if let Some((_, to)) = front
            .patterns
            .iter()
            .find(|(from, to)| at >= *from && at < *to)
        {
            at = *to;
            continue;
        }
        let rest = past_parens(&text[at..]);
        let skipped = text[at..].len() - rest.len();
        if skipped > 0 {
            at += skipped;
            continue;
        }
        let named = function_named(rest);
        if at > command || at == command && named.is_none() {
            break;
        }
        match named {
            Some((name, true)) => {
                out.push(Some(name));
                at += rest.find('{').map_or(rest.len(), |n| n + 1);
            }
            Some((name, false)) => return (out, Some(name)),
            None if rest.starts_with('{') => {
                out.push(header.take());
                at += 1;
            }
            None => at += rest.split_whitespace().next().map_or(1, str::len),
        }
    }
    (out, None)
}

/// Where the command that `end` stands in front of begins, past the
/// parentheses, the groups' braces, the headers and the `time` before it.
pub fn command_at(text: &str, mut end: usize) -> usize {
    loop {
        let rest = past_parens(&text[end..]);
        end = text.len() - rest.len();
        match step_over(rest) {
            0 => return end,
            len => end += len,
        }
    }
}

/// The front of every command of a segment: its own, and the first of each
/// subshell and substitution that opens in its words (`x=$(case …`).
pub fn fronts(text: &str, stands: Stands) -> Vec<Front> {
    let chars: Vec<char> = text.chars().collect();
    let mut bytes: Vec<usize> = text.char_indices().map(|(at, _)| at).collect();
    bytes.push(text.len());
    let index = |at: usize| bytes.partition_point(|b| *b < at);
    // Where the words behind a front begin, past the pattern of a header.
    let behind = |f: &Front| {
        let pattern = f.patterns.last().map_or(0, |(_, to)| *to);
        index(command_at(text, f.end).max(pattern))
    };
    let mut out = vec![front(text, 0, stands)];
    let mut i = behind(&out[0]);
    while i < chars.len() {
        let array = i > 0 && chars[i - 1] == '=';
        match chars[i] {
            '(' if array => i += 1,
            '(' if crate::scan::arithmetic_end(&chars, i, true).is_some() => i += 2,
            '(' => {
                let inner = front(text, bytes[i + 1], Stands::Plain);
                i = behind(&inner).max(i + 1);
                out.push(inner);
            }
            '$' if chars.get(i + 1) == Some(&'(') => i += 1,
            _ => i = crate::scan::past(&chars, i),
        }
    }
    out
}

/// How long the header of the `case` at the start of `text` is, up to where
/// its first pattern begins, or zero for a text that is no header.
fn header_len(text: &str) -> usize {
    let mut rest = text;
    for expected in ["case", "", "in"] {
        let c: Vec<char> = rest.chars().collect();
        let end = crate::scan::end_of_word(&c, 0);
        let word: String = c[..end].iter().collect();
        if word.is_empty() || !expected.is_empty() && word != expected {
            return 0;
        }
        rest = rest[word.len()..].trim_start();
    }
    text.len() - rest.len()
}

/// How long the pattern of an arm at the start of `text` is, with its `)`:
/// `a)`, `(a)`, `"$S"/*)`, `a )`. Zero where there is none: `rm x)` closes a
/// subshell.
fn pattern_len(text: &str) -> usize {
    let c: Vec<char> = text.chars().collect();
    let first = text.split_whitespace().next().unwrap_or("");
    if is_esac(first) {
        return 0;
    }
    let mut i = usize::from(c.first() == Some(&'('));
    while c.get(i).is_some_and(|x| x.is_whitespace()) {
        i += 1;
    }
    let from = i;
    while c.get(i).is_some_and(|x| *x != ')') {
        if c[i].is_whitespace() {
            while c.get(i).is_some_and(|x| x.is_whitespace()) {
                i += 1;
            }
            if c.get(i) != Some(&')') {
                return 0;
            }
        } else {
            i = crate::scan::past(&c, i);
        }
    }
    if i >= c.len() || i == from {
        return 0;
    }
    c[..=i].iter().map(|x| x.len_utf8()).sum()
}

/// `esac`, with whatever closes behind it: `esac)`.
fn is_esac(word: &str) -> bool {
    word.trim_end_matches(')') == "esac"
}

/// The parentheses of `text` that open or close a subshell or a
/// substitution, in order, each with its place: those outside quotes, a
/// comment and a `case`'s patterns.
fn parens(text: &str, fronts: &[Front]) -> Vec<(usize, bool)> {
    let mut out = Vec::new();
    let (mut single, mut double) = (false, false);
    let patterns: Vec<&(usize, usize)> = fronts.iter().flat_map(|f| &f.patterns).collect();
    let mut chars = text.char_indices();
    while let Some((at, c)) = chars.next() {
        if patterns.iter().any(|(from, to)| (*from..*to).contains(&at)) {
            continue;
        }
        match c {
            '\\' if !single => {
                chars.next();
            }
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            '(' | ')' if !single && !double => out.push((at, c == '(')),
            _ => {}
        }
    }
    out
}

/// What a segment does to the subshells around it: `(leading, unclosed,
/// closing)`. The `(`s it starts with, past the keywords in front of them
/// (`(cd x`, `then (cd x`, `time (cd x`); the `(`s inside it still open at
/// its end; and the `)`s that close something it did not open. `(cd x && rm
/// -r y)` splits into `(cd x` and `rm -r y)`.
pub fn subshell_parens(text: &str, stands: Stands) -> (usize, usize, usize) {
    if stands == Stands::Pattern {
        return (0, 0, 0);
    }
    let text = uncommented(text);
    let fronts = fronts(text, stands);
    let command = command_at(text, fronts[0].end);
    let all = parens(text, &fronts);
    // A function's `()` stands in front of the command and opens nothing.
    let in_front = |which: bool| {
        let here = |p: &&(usize, bool)| p.0 < command && p.1 == which;
        all.iter().filter(here).count()
    };
    let lead = in_front(true).saturating_sub(in_front(false));
    let (mut depth, mut closes) = (0usize, 0usize);
    for (_, opens) in all.iter().filter(|(at, _)| *at >= command) {
        match (opens, depth) {
            (true, _) => depth += 1,
            (false, 0) => closes += 1,
            (false, _) => depth -= 1,
        }
    }
    (lead, depth, closes)
}

/// `text` without the parentheses its command stands behind
/// (`subshell_parens`' leading ones).
pub fn without_lead(text: &str, stands: Stands) -> String {
    let fronts = fronts(text, stands);
    let command = command_at(text, fronts[0].end);
    let mut out = String::with_capacity(text.len());
    let all = parens(text, &fronts);
    let leads = |at: usize| {
        let place = all.iter().position(|(a, opens)| *a == at && *opens);
        // Not a function's `()`.
        at < command
            && place.is_some_and(|k| !all.get(k + 1).is_some_and(|(b, o)| *b < command && !*o))
    };
    for (at, c) in text.char_indices() {
        if !leads(at) {
            out.push(c);
        }
    }
    out
}

/// How each segment stands to the `case` around it, and the segments behind
/// which the split's pipe is the "or" between two patterns, the header with
/// the first of them among these. An arm may begin where a `case` is open
/// and no subshell opened inside it.
///
/// `case $n in 3|11) cp a b;; esac` runs `cp` and has the split's pipe
/// between `3` and `11)`, where it stands for "or". The `3` is a pattern,
/// and `nohup` in `case $p in nohup|timeout) …` is no wrapper of anything.
pub fn case_patterns(segments: &[Segment]) -> (Vec<Stands>, Vec<usize>) {
    let texts: Vec<&str> = segments.iter().map(|s| uncommented(s)).collect();
    // The segment whose `)` ends the patterns that begin in segment `i`.
    let ends = |i: usize| -> Option<usize> {
        for k in i + 1..segments.len() {
            if segments[k - 1].joiner != Joiner::Pipe {
                return None;
            }
            if pattern_len(texts[k].trim_start()) > 0 {
                return Some(k);
            }
            if crate::scan::words(texts[k]).len() != 1 {
                return None;
            }
        }
        None
    };
    let mut stands = vec![Stands::Plain; segments.len()];
    let mut or = Vec::new();
    // The subshells open in each open `case`.
    let mut open: Vec<isize> = Vec::new();
    let mut until: Option<usize> = None;
    for (i, text) in texts.iter().enumerate() {
        if until.is_some_and(|k| i < k) {
            stands[i] = Stands::Pattern;
            or.push(i);
            continue;
        }
        if text.split_whitespace().next().is_some_and(is_esac) {
            open.pop();
        } else if until.is_some() || open.last() == Some(&0) {
            stands[i] = Stands::Arm;
        }
        until = None;
        let fronts = fronts(text, stands[i]);
        let piece = stands[i] == Stands::Arm
            && fronts[0].steps.is_empty()
            && crate::scan::words(text).len() == 1;
        if piece || fronts.iter().any(|f| f.goes_on) {
            until = ends(i);
            if until.is_some() {
                or.push(i);
                if piece {
                    stands[i] = Stands::Pattern;
                    continue;
                }
            }
        }
        // Each parenthesis counts for the `case` it stands in, and a header
        // begins one with none open.
        let headers = fronts.iter().flat_map(|f| &f.patterns);
        let mut headers: Vec<usize> = headers
            .map(|(from, _)| *from)
            .filter(|from| text[*from..].split_whitespace().next() == Some("case"))
            .collect();
        headers.sort_unstable();
        let mut headers = headers.into_iter().peekable();
        for (at, opens) in parens(text, &fronts) {
            while headers.next_if(|from| *from < at).is_some() {
                open.push(0);
            }
            if let Some(inside) = open.last_mut() {
                *inside += if opens { 1 } else { -1 };
            }
        }
        open.extend(headers.map(|_| 0));
    }
    (stands, or)
}

/// Which part of a block a command stands in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    /// What an `if`, a `while` or an `until` asks, and the word a `case`
    /// looks at: it runs whatever it answers.
    Asked,
    /// What an `elif` asks, where no branch before this one was taken.
    AskedNext(usize),
    /// A branch, by its place: `then`, each `elif`'s, `else`; the body of a
    /// loop; an arm.
    Branch(usize),
}

#[derive(Debug, Clone, Default)]
struct Block {
    branches: usize,
    /// The last branch is what runs where no other does: `else`, `*)`.
    otherwise: bool,
    /// It is a loop, and its one branch a turn of it.
    loops: bool,
    /// The segment it begins at.
    from: usize,
}

/// What has to hold for a command to run.
#[derive(Debug, Clone, Copy)]
enum Needs {
    Part(usize, Part),
    /// It is one of a `&&` and `||` list's commands, or in it: which list,
    /// and its place there.
    Seat(usize, usize),
}

impl Needs {
    fn choice(&self) -> Choice {
        match *self {
            Needs::Part(id, _) => Choice::Block(id),
            Needs::Seat(list, _) => Choice::List(list),
        }
    }
}

/// Something on the line that comes out one way or another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Choice {
    Block(usize),
    List(usize),
}

/// What a choice comes to: the branch of a block that runs, or the first
/// command of a list that fails; and none of them.
type Outcome = Option<usize>;

/// What each choice that matters (`Flow::choices`) comes to where the shell
/// takes one way through the line; `None` for one that is left open.
type Way = Vec<Option<Outcome>>;

/// What a command does to the shell that is in force behind it.
#[derive(Debug, Clone, Copy, Default)]
pub struct Turns {
    /// It gives a name a value that is read somewhere on the line.
    pub gives: bool,
    /// It moves the shell, unless it fails.
    pub moves: bool,
    /// It cannot fail: `S=dist`.
    pub sure: bool,
}

/// How many ways through a line are read. One with more choices is read once
/// for each thing a choice can come to, with those before it at their first
/// and those behind it leaving things as they are; and one that is longer
/// still is `Flow::beyond` it.
pub const MOST_WAYS: usize = 16;

/// The blocks and lists of a line, as its segments stand in them, and the
/// ways the shell can take through them.
#[derive(Debug, Default)]
pub struct Flow {
    needs: Vec<Vec<Needs>>,
    blocks: Vec<Block>,
    /// What stands in front of each command of each list.
    lists: Vec<Vec<Joiner>>,
    /// The commands that cannot fail, by their list and their place there.
    sure: Vec<(usize, usize)>,
    /// The commands behind which the shell leaves a loop, a function, a
    /// subshell or the line, each with the last segment it leaves out.
    leaves: Vec<(usize, usize)>,
    /// Those that end a loop, each with where the outermost it ends does.
    breaks: Vec<(usize, usize)>,
    turns: Vec<Turns>,
    /// Those that do anything to the shell, and those that leave out one that
    /// does.
    turning: Vec<usize>,
    /// The choices that matter: what one runs or leaves out turns the shell.
    choices: Vec<Choice>,
    /// What each command needs of them, with its place among them.
    wants: Vec<Vec<(usize, Needs)>>,
    ways: Vec<Way>,
    /// More ways than are read.
    pub beyond: bool,
    /// Blocks and groups inside one another past what is read
    /// (`scan::DEEPEST`): nothing here says anything of the line.
    pub too_deep: bool,
    /// How many blocks each segment opens and closes.
    pub opens: Vec<usize>,
    pub closes: Vec<usize>,
    /// Where each block begins and ends, by segment.
    pub spans: Vec<(usize, usize)>,
    /// Where each loop among them begins.
    loops: Vec<usize>,
}

/// Up to which segment one stands in a shell of its own, which is what an
/// `exit` there leaves: a `( … )`, a part of a pipeline, a list with a `&`
/// behind it. `spans` is where each block, group and subshell begins and
/// ends.
fn own_shells<'a>(
    segments: &'a [Segment],
    spans: &'a [(usize, usize)],
    subshells: &'a [(usize, usize)],
) -> impl Fn(usize) -> Option<usize> + 'a {
    let last = segments.len().saturating_sub(1);
    // Where what begins at a segment ends.
    let mut ends: Vec<usize> = (0..segments.len()).collect();
    for &(from, to) in spans {
        ends[from] = ends[from].max(to);
    }
    // The `&` behind the list in which something ends at a segment.
    let mut sent: Vec<Option<usize>> = vec![None; segments.len()];
    for i in (0..segments.len()).rev() {
        sent[i] = match segments[i].joiner {
            Joiner::Background => Some(i),
            Joiner::And | Joiner::Or | Joiner::Pipe if i < last => sent[ends[i + 1]],
            _ => None,
        };
    }
    let piped = |i: usize| segments[i].joiner == Joiner::Pipe;
    move |i| {
        let around = spans.iter().filter(|(from, to)| *from <= i && i <= *to);
        let own = |&(from, to): &(usize, usize)| {
            let part = piped(to) || from.checked_sub(1).is_some_and(piped);
            let own = part || subshells.contains(&(from, to));
            own.then_some(to).or(sent[to])
        };
        around.chain([&(i, i)]).filter_map(own).min()
    }
}

/// A block open where the walk is.
struct Open {
    id: usize,
    from: usize,
    part: Part,
    /// A `for`, a `while`, an `until` or a `select`.
    loops: bool,
    /// Where its body ends, for a `for` or a `select` with one in braces:
    /// `for f in a b; { ls $f; }`.
    until: Option<usize>,
}

impl Flow {
    /// What there is to say of a line that goes deeper than is read.
    fn deeper() -> Flow {
        crate::scan::give_up();
        Flow {
            too_deep: true,
            ..Flow::default()
        }
    }

    /// `groups` is where each `{ … }` begins and ends, by segment, with
    /// whether it is a function's body.
    pub fn of(
        segments: &[Segment],
        stands: &[Stands],
        groups: &[(usize, usize, bool)],
        turns: Vec<Turns>,
    ) -> Flow {
        let mut flow = Flow {
            turns,
            ..Flow::default()
        };
        let last = segments.len().saturating_sub(1);
        // Where each `( … )` and each `$( … )` the split cut begins and ends.
        let mut subshells: Vec<(usize, usize)> = Vec::new();
        let mut begun: Vec<usize> = Vec::new();
        for (i, seg) in segments.iter().enumerate() {
            let (lead, within, closes) = subshell_parens(seg, stands[i]);
            if begun.len() + lead + within > crate::scan::DEEPEST {
                return Flow::deeper();
            }
            begun.extend(std::iter::repeat_n(i, lead + within));
            let closed = (0..closes).filter_map(|_| begun.pop());
            subshells.extend(closed.map(|from| (from, i)));
        }
        let mut ends: Vec<usize> = Vec::new();
        let mut nested: Vec<(usize, usize)> = groups.iter().map(|g| (g.0, g.1)).collect();
        nested.sort_unstable();
        for (from, to) in nested {
            ends.retain(|end| *end >= from);
            ends.push(to);
            if ends.len() > crate::scan::DEEPEST {
                return Flow::deeper();
            }
        }
        let mut open: Vec<Open> = Vec::new();
        let mut loops: Vec<(usize, usize)> = Vec::new();
        for (i, seg) in segments.iter().enumerate() {
            if open.len() > crate::scan::DEEPEST {
                return Flow::deeper();
            }
            let text = uncommented(seg);
            let (mut opens, mut closes) = (0, 0);
            let first = text.split_whitespace().next().unwrap_or("");
            let braces = open.last().is_some_and(|b| b.until == Some(i));
            if braces || matches!(first.trim_end_matches(')'), "fi" | "done" | "esac") {
                if let Some(block) = open.pop() {
                    flow.spans.push((block.from, i));
                    loops.extend(block.loops.then_some((block.from, i)));
                    flow.loops.extend(block.loops.then_some(block.from));
                    closes += 1;
                }
            }
            if first == "{" {
                if let Some(block) = open.last_mut().filter(|b| b.loops && b.from + 1 == i) {
                    let body = groups.iter().find(|(from, _, _)| *from == i);
                    if flow.blocks[block.id].branches == 0 {
                        block.until = body.map(|(_, to, _)| *to);
                        flow.blocks[block.id].branches = 1;
                    }
                }
            }
            for step in fronts(text, stands[i]).into_iter().flat_map(|f| f.steps) {
                if let Step::Word(word @ ("if" | "while" | "until" | "for" | "select" | "case")) =
                    step
                {
                    open.push(Open {
                        id: flow.blocks.len(),
                        from: i,
                        // A `for` gives its name a value where its list has
                        // one.
                        part: match word {
                            "for" | "select" => Part::Branch(0),
                            _ => Part::Asked,
                        },
                        loops: !matches!(word, "if" | "case"),
                        until: None,
                    });
                    flow.blocks.push(Block {
                        loops: !matches!(word, "if" | "case"),
                        from: i,
                        ..Block::default()
                    });
                    opens += 1;
                    continue;
                }
                let Some(block) = open.last_mut() else {
                    continue;
                };
                let found = &mut flow.blocks[block.id];
                let otherwise = match step {
                    Step::Word("elif") => {
                        block.part = Part::AskedNext(found.branches);
                        continue;
                    }
                    Step::Word("then" | "do") => false,
                    Step::Word("else") => true,
                    Step::Arm(any) => any,
                    Step::Word(_) => continue,
                };
                block.part = Part::Branch(found.branches);
                found.branches += 1;
                found.otherwise = otherwise;
            }
            let parts = open.iter().map(|b| Needs::Part(b.id, b.part));
            flow.needs.push(parts.collect());
            flow.opens.push(opens);
            flow.closes.push(closes);
        }
        let mut spans = flow.spans.clone();
        spans.extend(open.iter().map(|b| (b.from, last)));
        spans.extend(groups.iter().map(|&(from, to, _)| (from, to)));
        spans.extend(&subshells);
        flow.seat(segments, stands, spans.clone());
        // Where the n-th of `within` around a segment ends, or the last there
        // is.
        let around = |within: &[(usize, usize)], i: usize, n: usize| {
            let holding = within.iter().filter(|(from, to)| *from <= i && i <= *to);
            let mut ends: Vec<usize> = holding.map(|(_, to)| *to).collect();
            ends.sort_unstable();
            ends.get(n.saturating_sub(1)).or(ends.last()).copied()
        };
        let bodies: Vec<(usize, usize)> = groups
            .iter()
            .filter(|(_, _, function)| *function)
            .map(|&(from, to, _)| (from, to))
            .collect();
        let own_shell = own_shells(segments, &spans, &subshells);
        let turning = |i: &usize| flow.turns[*i].gives || flow.turns[*i].moves;
        flow.turning = (0..segments.len()).filter(turning).collect();
        // Whether anything from one segment to another turns the shell.
        let all = flow.turning.clone();
        let turned = |from: usize, to: usize| {
            all.partition_point(|i| *i < from) < all.partition_point(|i| *i <= to)
        };
        for (i, seg) in segments.iter().enumerate() {
            let text = uncommented(seg);
            let command = command_at(text, front(text, 0, stands[i]).end);
            let mut words = text[command..].split_whitespace();
            let mut word = || words.next().unwrap_or("").trim_end_matches(')');
            let (word, count) = (word(), word().parse().unwrap_or(1));
            let looped = || around(&loops, i, count);
            // What it leaves out, up to where, and the loops it ends.
            let (to, ends) = match word {
                "break" => looped().map(|to| (to.saturating_sub(1), to)),
                "continue" => looped().map(|to| (to.saturating_sub(1), to.saturating_sub(1))),
                "return" => around(&bodies, i, 1).map(|to| (to, 0)),
                "exit" => Some((last, 0)),
                _ => None,
            }
            .unwrap_or((0, 0));
            if to < i {
                continue;
            }
            let shell = own_shell(i).unwrap_or(last);
            flow.leaves.push((i, to.min(shell)));
            // Its conditions decide what the shell is behind a loop, or a
            // function, where it leaves out something that turns it.
            let begins = loops
                .iter()
                .filter(|(from, to)| *from < i && i < *to && *to <= ends);
            let begins = begins
                .map(|(from, _)| *from)
                .min()
                .filter(|_| ends <= shell);
            if let Some(from) = begins {
                flow.breaks.push((i, ends));
                if turned(from, ends) {
                    flow.turning.push(i);
                    continue;
                }
            }
            if word != "exit" && turned(i + 1, to.min(shell)) {
                flow.turning.push(i);
            }
        }
        flow.turning.sort_unstable();
        flow.find_ways();
        flow
    }

    /// Gives every command its place in the `&&` and `||` list it is in, and
    /// in those around it.
    fn seat(&mut self, segments: &[Segment], stands: &[Stands], mut spans: Vec<(usize, usize)>) {
        // The outermost of those that begin together first.
        spans.sort_by_key(|&(from, to)| (from, std::cmp::Reverse(to)));
        let mut seats: Vec<(usize, usize)> = vec![(0, 0); spans.len()];
        let mut own: Vec<(usize, usize)> = Vec::new();
        for (i, stands) in stands.iter().enumerate() {
            let begins: Vec<usize> = (0..spans.len()).filter(|k| spans[*k].0 == i).collect();
            // What it stands behind: a whole block, group or subshell, or a
            // command alone.
            let before = i.checked_sub(1).map(|b| {
                let ended = spans.iter().position(|&(_, to)| to == b);
                (segments[b].joiner, ended.map_or(own[b], |k| seats[k]))
            });
            let mut seat = match before {
                Some((joiner @ (Joiner::And | Joiner::Or), (list, _)))
                    if *stands != Stands::Pattern =>
                {
                    self.lists[list].push(joiner);
                    (list, self.lists[list].len() - 1)
                }
                Some((Joiner::Pipe, seat)) => seat,
                _ => self.new_list(),
            };
            for k in begins {
                seats[k] = seat;
                seat = self.new_list();
            }
            if self.turns[i].sure && segments[i].joiner != Joiner::Pipe {
                self.sure.push(seat);
            }
            own.push(seat);
        }
        for (i, needs) in self.needs.iter_mut().enumerate() {
            let around = spans.iter().zip(&seats);
            let around = around.filter(|((from, to), _)| *from <= i && i <= *to);
            let around = around.map(|(_, &(list, place))| Needs::Seat(list, place));
            needs.extend(around.filter(|n| !matches!(n, Needs::Seat(_, 0))));
            needs.push(Needs::Seat(own[i].0, own[i].1));
        }
    }

    fn new_list(&mut self) -> (usize, usize) {
        self.lists.push(vec![Joiner::Sequence]);
        (self.lists.len() - 1, 0)
    }

    /// The choices that matter, what each can come to, and the ways through
    /// all of them.
    fn find_ways(&mut self) {
        for i in &self.turning {
            let turns = self.turns[*i];
            for need in &self.needs[*i] {
                let choice = match *need {
                    Needs::Part(_, Part::Asked) if !turns.moves => continue,
                    // A move that fails is one not made, and one alone is
                    // read as it is.
                    Needs::Seat(list, 0) if !turns.moves || self.lists[list].len() == 1 => continue,
                    need => need.choice(),
                };
                if !self.choices.contains(&choice) {
                    self.choices.push(choice);
                }
            }
        }
        if self.choices.is_empty() {
            // What stands behind a `return` turns nothing.
            self.wants = vec![Vec::new(); self.needs.len()];
            let never = |i: &usize| !self.on(*i, &Way::new());
            if self.turning.iter().any(never) {
                self.ways = vec![Way::new()];
            }
            return;
        }
        let place = |need: &Needs| self.choices.iter().position(|c| *c == need.choice());
        let wants = |needs: &Vec<Needs>| -> Vec<(usize, Needs)> {
            let matters = needs.iter().filter_map(|n| place(n).map(|at| (at, *n)));
            matters.collect()
        };
        self.wants = self.needs.iter().map(wants).collect();
        let n = self.choices.len();
        let outcomes: Vec<Vec<Outcome>> = (0..n).map(|c| self.outcomes(c)).collect();
        let sizes = outcomes.iter().map(Vec::len);
        let all = sizes.fold(1usize, |all, size| all.saturating_mul(size));
        let mut ways: Vec<Way> = Vec::new();
        if all <= MOST_WAYS * MOST_WAYS {
            ways.extend((0..all).map(|mut n| {
                let way = outcomes.iter().map(|outcomes| {
                    let outcome = outcomes[n % outcomes.len()];
                    n /= outcomes.len();
                    Some(outcome)
                });
                way.collect::<Way>()
            }));
            ways = self.distinct(ways);
        }
        if ways.is_empty() || ways.len() > MOST_WAYS {
            let still: Vec<Outcome> = (0..n)
                .map(|c| {
                    let fewest = |o: &&Outcome| self.turned(&self.one(c, **o)).len();
                    *outcomes[c].iter().min_by_key(fewest).expect("one at least")
                })
                .collect();
            ways = Vec::new();
            for (k, own) in outcomes.iter().enumerate().rev() {
                ways.extend(own.iter().map(|outcome| {
                    let before = outcomes[..k].iter().map(|o| o[0]);
                    let behind = still[k + 1..].iter().copied();
                    let way = before.chain(std::iter::once(*outcome)).chain(behind);
                    way.map(Some).collect::<Way>()
                }));
            }
            ways = self.distinct(ways);
            self.beyond = ways.len() > MOST_WAYS;
            ways.truncate(MOST_WAYS);
        }
        self.ways = ways;
    }

    /// The way that leaves every choice open but one.
    fn one(&self, choice: usize, outcome: Outcome) -> Way {
        let mut way: Way = vec![None; self.choices.len()];
        way[choice] = Some(outcome);
        way
    }

    /// Those of `ways` that say something the ones before do not: on one of
    /// them a command, or what follows the line, stands behind others that
    /// turned the shell than on any before.
    fn distinct(&self, ways: Vec<Way>) -> Vec<Way> {
        use std::hash::{DefaultHasher, Hash as _, Hasher as _};
        let mut seen: std::collections::HashSet<(usize, u64)> = Default::default();
        let new = |way: &Way| {
            let turned = self.turned(way);
            let mut turned = turned.iter().peekable();
            let mut behind = DefaultHasher::new();
            let mut new = false;
            for i in 0..=self.needs.len() {
                if i == self.needs.len() || self.on(i, way) {
                    new |= seen.insert((i, behind.finish()));
                }
                if turned.next_if(|t| **t == i).is_some() {
                    i.hash(&mut behind);
                }
            }
            new
        };
        ways.into_iter().filter(new).collect()
    }

    /// What a choice can come to, the first where everything succeeds.
    fn outcomes(&self, choice: usize) -> Vec<Outcome> {
        match self.choices[choice] {
            Choice::Block(id) => {
                let Block {
                    branches,
                    otherwise,
                    ..
                } = self.blocks[id];
                let none = (!otherwise).then_some(None);
                (0..branches).map(Some).chain(none).collect()
            }
            Choice::List(list) => {
                let may_fail = |place: &usize| !self.sure.contains(&(list, *place));
                let fails = (0..self.lists[list].len()).filter(may_fail).map(Some);
                let ways = std::iter::once(None).chain(fails);
                let ways = ways.map(|outcome| self.one(choice, outcome)).collect();
                let ways = self.distinct(ways);
                ways.iter().filter_map(|way| way[choice]).collect()
            }
        }
    }

    /// The commands that turn the shell on a way.
    fn turned(&self, way: &Way) -> Vec<usize> {
        let turns = |i: &usize| {
            let Turns { gives, moves, .. } = self.turns[*i];
            self.on(*i, way) && (gives || !moves || !self.fails_on(*i, way))
        };
        self.turning.iter().copied().filter(turns).collect()
    }

    /// Whether what a command needs of a choice holds where the choice comes
    /// to `outcome`.
    fn holds(&self, need: Needs, outcome: Outcome) -> bool {
        match need {
            Needs::Part(_, Part::Asked) => true,
            Needs::Part(_, Part::Branch(k)) => outcome == Some(k),
            Needs::Part(_, Part::AskedNext(k)) => outcome.is_none_or(|taken| taken >= k),
            Needs::Seat(list, place) => {
                let (mut well, mut runs) = (true, true);
                for (k, joiner) in self.lists[list].iter().enumerate().take(place + 1) {
                    runs = k == 0 || (*joiner == Joiner::And) == well;
                    if runs {
                        well = outcome != Some(k);
                    }
                }
                runs
            }
        }
    }

    fn on(&self, i: usize, way: &Way) -> bool {
        let left = |&(at, to): &(usize, usize)| {
            at < i && i <= to && self.asked_for(at, way) && self.decided(at, way)
        };
        self.asked_for(i, way) && !self.leaves.iter().any(left)
    }

    /// Whether the conditions a command stands behind hold on a way.
    fn asked_for(&self, i: usize, way: &Way) -> bool {
        let mut wants = self.wants[i].iter();
        wants.all(|(c, need)| way[*c].is_none_or(|outcome| self.holds(*need, outcome)))
    }

    /// Whether a way says of each of them whether it does. Where it is left
    /// open whether the shell leaves, it may go on: `ls || exit 1` decides
    /// nothing of what a name holds, and is no choice of these. In 0.30.3
    /// what stood behind one was on no way that is read.
    fn decided(&self, i: usize, way: &Way) -> bool {
        self.needs[i].iter().all(|need| match need {
            Needs::Seat(_, 0) | Needs::Part(_, Part::Asked) => true,
            need => {
                let mut choices = self.choices.iter().zip(way);
                choices.any(|(choice, outcome)| *choice == need.choice() && outcome.is_some())
            }
        })
    }

    /// Whether a turn on the `n`-th way is the last of the loop that stands
    /// from segment `from` to `to`: `for d in a b; do ls || break; done`.
    pub fn broken(&self, from: usize, to: usize, n: Option<usize>) -> bool {
        let open: Way = vec![None; self.choices.len()];
        let way = n.and_then(|n| self.way(n)).unwrap_or(&open);
        let ends = |&(at, end): &(usize, usize)| {
            from < at && at < to && to <= end && self.on(at, way) && self.decided(at, way)
        };
        self.breaks.iter().any(ends)
    }

    fn fails_on(&self, i: usize, way: &Way) -> bool {
        // The list it is in itself says so, and one that is in none is what
        // the block around it asks.
        let own = self.needs[i].last().map(|need| need.choice());
        for (c, need) in self.wants[i].iter().rev() {
            let Some(outcome) = way[*c] else {
                continue;
            };
            match *need {
                Needs::Seat(_, place) if own == Some(need.choice()) => {
                    return outcome == Some(place);
                }
                Needs::Seat(..) => {}
                Needs::Part(_, Part::Asked) => return outcome != Some(0),
                Needs::Part(_, Part::AskedNext(k)) => return outcome != Some(k),
                Needs::Part(_, Part::Branch(_)) => return false,
            }
        }
        false
    }

    /// How many ways there are to read.
    pub fn ways(&self) -> usize {
        self.ways.len()
    }

    /// Those of the ways on which every loop the shell comes to takes a turn.
    pub fn ways_in_turns(&self) -> Vec<usize> {
        let stays_out = |choice: &Choice, outcome: &Option<Outcome>, way: &Way| match choice {
            Choice::Block(id) => {
                let block = &self.blocks[*id];
                block.loops && *outcome == Some(None) && self.on(block.from, way)
            }
            Choice::List(_) => false,
        };
        let in_turns = |way: &Way| {
            let mut choices = self.choices.iter().zip(way);
            !choices.any(|(choice, outcome)| stays_out(choice, outcome, way))
        };
        (0..self.ways.len())
            .filter(|n| in_turns(&self.ways[*n]))
            .collect()
    }

    /// Whether a loop begins at segment `i`.
    pub fn loops(&self, i: usize) -> bool {
        self.loops.contains(&i)
    }

    /// Whether the shell is another one behind a turn of the loop that stands
    /// from segment `from` to `to`: it has moved, or a name holds another
    /// value.
    pub fn turned_by(&self, from: usize, to: usize) -> bool {
        let turning = |i: usize| self.turns[i].gives || self.turns[i].moves;
        (from + 1..to).any(turning)
    }

    /// Whether a segment runs on the `n`-th way.
    pub fn runs(&self, i: usize, n: usize) -> bool {
        self.way(n).is_none_or(|way| self.on(i, way))
    }

    /// Whether a segment is what fails on the `n`-th way.
    pub fn fails(&self, i: usize, n: usize) -> bool {
        self.way(n).is_some_and(|way| self.fails_on(i, way))
    }

    fn way(&self, n: usize) -> Option<&Way> {
        let way = self.ways.get(n % self.ways.len().max(1))?;
        Some(way)
    }

    /// Whether a segment runs whatever the ones before it answer, but for a
    /// `&&` or a `||` in front of it.
    pub fn runs_anyway(&self, i: usize) -> bool {
        self.needs[i]
            .iter()
            .all(|need| matches!(need, Needs::Seat(..) | Needs::Part(_, Part::Asked)))
    }
}
