use crate::flow::{self, Stands, Step};

/// Shell-aware command splitting.
///
/// Field report, v0.6.1: a live Claude Code session ran
///   `git status && echo "---" && git branch -vv && ...`
/// and the whole line rode through as `allow` because the `git status*`
/// wildcard matched the STRING by prefix — while the shell would execute
/// five separate commands. Wildcards see one string; shells see many
/// commands. This module closes that gap: split on shell operators, judge
/// every segment, let the most dangerous one govern.
///
/// Scope (deliberate):
///   - Splits on `&&`, `||`, `;`, `|`, `&`, and newlines, outside quotes.
///   - A single `&` IS a separator. Until v0.14.1 it was not — the reasoning
///     was that `2>&1` is more common than backgrounding, which is true but
///     answered the wrong question: an allow rule only has to be wrong once.
///     Redirection forms are excluded by shape instead (see
///     `is_redirection_amp`), which costs nothing and closes the bypass.
///   - `$(...)` and backticks cannot be statically analyzed — their PRESENCE
///     is reported so the context engine can escalate, rather than
///     pretending the contents were checked.
///   - Redirect targets are extracted in the SAME walk (v0.15 #14 found `>`
///     lexed and thrown away — `cat /dev/null > .env` wiped a credentials
///     file invisibly; v0.16 §1.5 folded the separate scan back in after two
///     walks over one grammar produced three bugs and then measurably
///     disagreed, decision #37). Each `Segment` carries the `Overwrite`s
///     found in it; there is no second scanner to feed different input.
pub fn split_segments(s: &str) -> Vec<Segment> {
    split_with(s, true)
}

/// `split_segments`, stepping over a literal heredoc's body only when
/// `bodies_as_data` allows it. A `-c` or `eval` string is read with it off
/// when what surrounds the wrapper could send the string's output somewhere
/// that runs it (`expand_into`): `sh -c "cat <<'EOF' … EOF" | sh`.
fn split_with(s: &str, bodies_as_data: bool) -> Vec<Segment> {
    let mut segments = Vec::new();
    let mut cur = String::new();
    // The line is refused as it stands (`Policy::judged_by`): its beginning
    // is enough to say which.
    if crate::scan::too_deep(s) {
        let head: Vec<char> = s.chars().take(200).collect();
        cur.extend(&head);
        flush(
            &mut segments,
            &mut cur,
            &mut Vec::new(),
            &head,
            Begins::new(0, None),
            &mut Vec::new(),
            Joiner::Sequence,
        );
        return segments;
    }
    let mut cur_redirects = Vec::new();
    // Where every redirection in the current segment sits, as [start, end)
    // char indices into `chars`: operator, any file descriptor number that
    // is its own word before it, and the target. `flush` builds the
    // segment's `command` by leaving these out. Recorded here, in the one
    // walk that finds them, so no engine has to find them again (#61).
    let mut cur_spans: Vec<(usize, usize)> = Vec::new();
    let mut seg_start = 0;
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    let (mut in_single, mut in_double) = (false, false);
    // Inside backticks, where the next one closes and opens nothing.
    let mut in_ticks = false;
    // Inside a comment, to the end of the line (see the `#` arm), and where
    // the last one began.
    let mut in_comment = false;
    let mut comment: Option<usize> = None;
    // Heredocs named on the current line, whose bodies start after its
    // newline (see the newline arm).
    let mut pending: Vec<PendingHeredoc> = Vec::new();
    // What a segment reads on its standard input, by the segment's index.
    let mut fed: Vec<(usize, Stdin, bool)> = Vec::new();

    while i < chars.len() {
        let c = chars[i];
        match c {
            // Nothing quotes or escapes inside a comment.
            '\'' | '"' | '\\' if in_comment => cur.push(c),
            '\'' if !in_double => {
                in_single = !in_single;
                cur.push(c);
            }
            '"' if !in_single => {
                in_double = !in_double;
                cur.push(c);
            }
            // An escape outside single quotes makes the next character
            // LITERAL: no quote toggle, no separator, no redirect. Until
            // v0.16 this arm only fired inside double quotes; outside them,
            // `\"` toggled quote state and everything after it — including
            // a `;` and whatever command followed — rode inside one segment
            // a permissive rule could match whole. A shell runs that second
            // command. The over-splits go with it: `echo a \; b` is ONE
            // command to a shell, and now one segment here.
            '\\' if !in_single && i + 1 < chars.len() => {
                cur.push(c);
                cur.push(chars[i + 1]);
                i += 1;
            }
            // A parameter expansion is one word to the shell, to its
            // matching brace: `${T%|}` and `${X:-a;b}` hold no pipe and
            // no list. Until 0.29.0 the walk split there, and `T=~/.bashrc;
            // echo x >> ${T%|}` wrote `.bashrc` through a redirect whose
            // target was cut at the `|`, allowed by `echo *`.
            '$' if !in_single && !in_comment && chars.get(i + 1) == Some(&'{') => {
                match crate::scan::brace_end(&chars, i + 1, in_double) {
                    Some(end) => {
                        cur.extend(&chars[i..end]);
                        i = end;
                        continue;
                    }
                    None => cur.push(c),
                }
            }
            // `$'it\'s'` ends at its last quote.
            '$' if !(in_single || in_double || in_comment) && chars.get(i + 1) == Some(&'\'') => {
                let end = crate::scan::past(&chars, i);
                cur.extend(&chars[i..end]);
                i = end;
                continue;
            }
            // What a substitution in a string holds is read apart from the
            // string: a quote in it closes nothing outside it.
            '$' if in_double && !in_comment && chars.get(i + 1) == Some(&'(') => {
                match crate::scan::substitution_end(&chars, i + 2) {
                    Some(end) => {
                        cur.extend(&chars[i..=end]);
                        i = end;
                    }
                    None => cur.push(c),
                }
            }
            _ if in_single || in_double => cur.push(c),
            // `$(cd x && pwd)` names a folder (`folders`), and is one word of
            // the command it stands in: cut at its `&&`, what is behind it
            // was a command that no rule names.
            '$' if !in_comment && chars.get(i + 1) == Some(&'(') => {
                let end = crate::scan::substitution_end(&chars, i + 2);
                let whole = |end: &usize| crate::folders::says_where(&chars[i + 2..*end]);
                match end.filter(whole) {
                    Some(end) => {
                        cur.extend(&chars[i..=end]);
                        i = end;
                    }
                    None => cur.push(c),
                }
            }
            // Arithmetic: a `<`, a `&&` and a `;` in it open no file and end
            // no command. `for ((i = 0; i < 3; i++))` says it all, and what
            // stands behind it is a command, with a `{` or a `do` in front.
            '(' if !in_comment
                && chars.get(i + 1) == Some(&'(')
                && begins_arithmetic(&chars, i) =>
            {
                let header = cur.split_whitespace().last() == Some("for");
                let Some(end) = crate::scan::arithmetic_end(&chars, i, header) else {
                    cur.push(c);
                    i += 1;
                    continue;
                };
                cur.extend(&chars[i..end]);
                i = end;
                if header {
                    flush(
                        &mut segments,
                        &mut cur,
                        &mut cur_redirects,
                        &chars[seg_start..i],
                        Begins::new(seg_start, comment),
                        &mut cur_spans,
                        Joiner::Sequence,
                    );
                    seg_start = i;
                }
                continue;
            }
            // An array is one word, over as many lines as it takes.
            '(' if !in_comment && opens_an_array(&chars, i) => {
                match crate::scan::array_end(&chars, i) {
                    Some(end) => {
                        cur.extend(&chars[i..end]);
                        i = end;
                        continue;
                    }
                    None => cur.push(c),
                }
            }
            // A comment: a `#` that starts a word, to the end of its line.
            // bash, zsh and PowerShell read none of it; cmd.exe has no
            // comments and reads it as words. So the walk still splits it
            // at operators and still counts its redirections, which can only
            // read more than a shell runs, and keeps it in the text a rule
            // matches. What every one of those shells agrees on is that a
            // quote or a backslash in it is literal: until Oct 2026 the walk
            // took the `'` in `git status # it's clean` for a quote, which
            // carried the lines after it into this segment, where a rule
            // anchored at the start (`kubectl delete*`) could not see them
            // and the first line's allow (`git status*`) covered them; a
            // backslash ending the comment joined the next line the same
            // way. A comment alone on its line runs nothing (`flush`).
            //
            // It is no part of the command's own words (`Segment::command`):
            // through 0.30.0 the last word of one was where a copy landed,
            // so `install -m 600 k ~/.ssh/authorized_keys # add my key` was
            // a write to `key`, asked, and run in observe mode. The reading
            // of a shell that has it as words is judged beside this one
            // (`comment_as_words`).
            '#' if !in_comment && starts_comment(&chars, i) => {
                in_comment = true;
                comment = Some(i);
                let ends = chars[i..].iter().position(|&c| c == '\n');
                cur_spans.push((i, ends.map_or(chars.len(), |n| i + n)));
                cur.push(c);
            }
            '`' if !in_comment => {
                in_ticks = !in_ticks;
                cur.push(c);
            }
            '&' if i + 1 < chars.len() && chars[i + 1] == '&' => {
                flush(
                    &mut segments,
                    &mut cur,
                    &mut cur_redirects,
                    &chars[seg_start..i],
                    Begins::new(seg_start, comment),
                    &mut cur_spans,
                    Joiner::And,
                );
                seg_start = i + 2;
                i += 1; // consume second &
            }
            // A lone `&` IS a separator — it backgrounds the segment to its
            // left and starts a new command to its right. Treating it as
            // ordinary text reopened the v0.6.1 bypass on one character:
            // `git status & rm -rf /` stayed a single segment and matched the
            // `git status*` allow rule. The redirection forms it also appears
            // in are `2>&1` / `>&2` / `<&-` (preceded by `>` or `<`) and
            // `&>file` / `&>>file` (followed by `>`); those are not separators.
            '&' if !is_redirection_amp(&chars, i) => {
                flush(
                    &mut segments,
                    &mut cur,
                    &mut cur_redirects,
                    &chars[seg_start..i],
                    Begins::new(seg_start, comment),
                    &mut cur_spans,
                    Joiner::Background,
                );
                seg_start = i + 1;
            }
            // A redirect: consume the operator and its target in THIS walk,
            // recording the Overwrite the segment will carry. Deliberately
            // NOT treated as redirects, because they do not create or
            // truncate a file: `2>&1`, `>&2` (descriptor duplication),
            // `>(...)` (process substitution — an operator, not a filename),
            // `\>` (a literal, consumed by the escape arm above), anything
            // inside quotes, and sinks (`/dev/null` and friends — truncating
            // one destroys nothing). `>|` (clobber past noclobber) IS a
            // truncation of the named file, and one operator: splitting at
            // its `|` cut the target into its own segment, hiding the
            // truncation from every engine that splits first.
            //
            // `&> file`, `&>> file` and `>& file` send both streams to a
            // file, and are that file's `>` or `>>`. Until v0.22.0 they were
            // taken for descriptor plumbing and no engine saw the write: no
            // copy first, and no path rule (`echo x &> .env`). `<> file`
            // opens a file for reading and writing without truncating it,
            // and is recorded by the `<` arm the way `>>` is.
            '>' => {
                let prev_is_amp = i > 0 && chars[i - 1] == '&';
                let prev_is_lt = i > 0 && chars[i - 1] == '<';
                // `&>` and `<>` are one operator whose first character the
                // walk already pushed; the span starts there.
                let start = if prev_is_amp || prev_is_lt {
                    i - 1
                } else {
                    span_start(&chars, seg_start, i)
                };
                cur.push(c);
                let mut j = i + 1;
                let truncates = if chars.get(j) == Some(&'>') {
                    cur.push('>');
                    j += 1;
                    false
                } else {
                    true
                };
                if truncates && chars.get(j) == Some(&'|') {
                    cur.push('|');
                    j += 1;
                }
                if chars.get(j) == Some(&'&') {
                    // descriptor duplication — keep the `&` and the
                    // descriptor as text, as `is_redirection_amp` always
                    // classified it, and leave the whole of `2>&1` out of
                    // the command text: it names no file.
                    cur.push('&');
                    // `>& word` where the word is not a descriptor is the
                    // older spelling of `&> word`: a file, written over.
                    // A descriptor is digits, `-`, or digits and a `-`
                    // (`>&3-` moves it); the shell allows blanks before it.
                    let mut k = j + 1;
                    while k < chars.len() && matches!(chars[k], ' ' | '\t') {
                        k += 1;
                    }
                    let word: String = chars[k..]
                        .iter()
                        .take_while(|d| {
                            !(d.is_whitespace()
                                || matches!(d, ';' | '|' | '&' | '(' | ')' | '<' | '>')
                                || in_ticks && **d == '`')
                        })
                        .collect();
                    let digits = word.trim_end_matches('-');
                    // A variable alone (`>&$fd`, `>&"${fd}"`) may hold
                    // either, and is left as it was read before: a
                    // descriptor. One with a path after it is a file.
                    let bare = word.trim_matches('"');
                    let held = bare
                        .strip_prefix('$')
                        .map(|v| v.trim_start_matches('{').trim_end_matches('}'))
                        .is_some_and(|v| {
                            !v.is_empty()
                                && v.chars().all(|d| d.is_ascii_alphanumeric() || d == '_')
                        });
                    let is_descriptor = word == "-"
                        || held
                        || (!digits.is_empty()
                            && digits.chars().all(|d| d.is_ascii_digit())
                            && word.len() - digits.len() <= 1);
                    if !word.is_empty() && !is_descriptor && !prev_is_amp && !prev_is_lt {
                        cur.extend(&chars[j + 1..k]);
                        let (target, end) = target_word(&chars, &mut cur, k, in_comment, in_ticks);
                        if !target.is_empty() && !is_sink(&target) && !is_a_command(&target) {
                            cur_redirects.push(Overwrite { target, truncates });
                        }
                        cur_spans.push((start, end));
                        i = end;
                        continue;
                    }
                    let from = if is_descriptor && !held {
                        cur.extend(&chars[j + 1..k]);
                        k
                    } else {
                        j + 1
                    };
                    let end = descriptor(&chars, &mut cur, from);
                    cur_spans.push((start, end));
                    i = end;
                    continue;
                }
                while j < chars.len() && chars[j].is_whitespace() {
                    cur.push(chars[j]);
                    j += 1;
                }
                let blanks = j > 0 && chars[j - 1].is_whitespace();
                if chars.get(j) == Some(&'(') && blanks && !in_comment {
                    // An expression that names the file, to PowerShell alone
                    // (`> (Join-Path a b)`): bash runs no such line.
                    if let Some(end) = crate::scan::past_brackets(&chars, j, '(', ')') {
                        let target: String = chars[j..end].iter().collect();
                        cur.push_str(&target);
                        cur_redirects.push(Overwrite { target, truncates });
                        cur_spans.push((start, end));
                        i = end;
                        continue;
                    }
                }
                if chars.get(j) == Some(&'(') {
                    // process substitution: `tee >(gzip)` hands tee a pipe,
                    // not a file — hand the paren back to the walk
                    i = j;
                    continue;
                }
                let (target, end) = target_word(&chars, &mut cur, j, in_comment, in_ticks);
                if !target.is_empty() && !prev_is_lt && !is_sink(&target) && !is_a_command(&target)
                {
                    cur_redirects.push(Overwrite { target, truncates });
                }
                // A sink or a duplication still occupies the command line;
                // only the Overwrite record is withheld, not the span.
                cur_spans.push((start, end));
                i = end;
                continue;
            }
            '|' => {
                let joiner = if i + 1 < chars.len() && chars[i + 1] == '|' {
                    Joiner::Or
                } else {
                    Joiner::Pipe
                };
                flush(
                    &mut segments,
                    &mut cur,
                    &mut cur_redirects,
                    &chars[seg_start..i],
                    Begins::new(seg_start, comment),
                    &mut cur_spans,
                    joiner,
                );
                if i + 1 < chars.len() && chars[i + 1] == '|' {
                    i += 1; // `||` — consume second |
                }
                seg_start = i + 1;
            }
            ';' | '\n' => {
                flush(
                    &mut segments,
                    &mut cur,
                    &mut cur_redirects,
                    &chars[seg_start..i],
                    Begins::new(seg_start, comment),
                    &mut cur_spans,
                    Joiner::Sequence,
                );
                if c == '\n' {
                    in_comment = false;
                    comment = None;
                }
                seg_start = i + 1;
                // A heredoc's body starts on the line after the one that
                // named it and is data to the shell, which finds its end by
                // the delimiter line alone: a quote in the body (`it's`) or
                // in that line is a character, not the start of a string.
                // Until Oct 2026 the walk went on over the body as over any
                // other text, so such a quote carried the lines after the
                // delimiter into one segment, where a rule anchored at the
                // start never saw them and the first line's allow covered
                // them. Each line up to the shell's delimiter line is still
                // read as a command, as before, but each on its own.
                //
                // When every body due here is a file's contents
                // (`literal_data`) and the shell ends each where a looser
                // reading would too, the walk steps over them instead: they
                // are data. Whether the rest of the line leaves them data is
                // decided once it is read (`quiet`, at the end).
                // The delimiter line itself runs nothing: the shell reads it
                // only to end the body. Until Oct 2026 it was read as a
                // command with the body, so a line that kept its bodies read
                // (a write, then `npm run build`) asked on `EOF`.
                if c == '\n' && !pending.is_empty() {
                    let heredocs = std::mem::take(&mut pending);
                    let (bodies, end) = heredoc_bodies(&chars, i + 1, &heredocs, true);
                    for (h, &(from, to)) in heredocs.iter().zip(&bodies) {
                        let text = h.text(&chars[from..to]);
                        let exact = h.literal || !text.contains(['$', '`']);
                        fed.push((h.owner, Stdin::Text(text), exact));
                    }
                    let data = bodies_as_data
                        && end == heredoc_bodies(&chars, i + 1, &heredocs, false).1
                        && heredocs
                            .iter()
                            .all(|h| h.literal && segments.get(h.owner).is_some_and(literal_data));
                    if data {
                        for h in &heredocs {
                            segments[h.owner].literal_body = true;
                        }
                    } else {
                        for (h, (from, to)) in heredocs.iter().zip(bodies) {
                            // A literal body that is a file's contents, an
                            // interpreter's program or a commit message is
                            // data even when the rest of the line keeps it
                            // read: its lines are matched against deny rules
                            // and nothing else (`body_line`). A body a shell
                            // runs, or one the shell expands, is commands, as
                            // before.
                            let data_lines = h.literal
                                && segments.get(h.owner).is_some_and(|o| {
                                    literal_data(o) || interpreter_data(o) || message_data(o)
                                });
                            let prose = data_lines
                                && segments.get(h.owner).is_some_and(|o| {
                                    interpreter_data(o) || message_data(o) || source_file(o)
                                });
                            let first = segments.len();
                            read_lines(&mut segments, &chars[from..to], data_lines);
                            for seg in &mut segments[first..] {
                                seg.prose = prose;
                                seg.apart = from + 1;
                            }
                        }
                    }
                    seg_start = end;
                    i = end;
                    continue;
                }
            }
            // An input redirection: `< file`, `<< WORD` (heredoc), `<<< word`
            // (here-string), `<> file`, `<& n`. None of them names a file the
            // command deletes, copies or moves, so the whole thing is a span
            // the command text leaves out. The text keeps it verbatim, as it
            // always did: this arm pushes exactly what the walk pushed before
            // it existed. `<(...)` is process substitution — hand the paren
            // back to the walk.
            '<' => {
                let start = span_start(&chars, seg_start, i);
                cur.push(c);
                let mut j = i + 1;
                // `<<` and `<<-` open a heredoc; `<<<` is a here-string;
                // `<>` opens a file for reading and writing.
                let mut heredoc = false;
                let mut strip_tabs = false;
                let mut read_write = false;
                if chars.get(j) == Some(&'<') {
                    cur.push('<');
                    j += 1;
                    if chars.get(j) == Some(&'<') {
                        cur.push('<');
                        j += 1;
                    } else {
                        heredoc = true;
                        if chars.get(j) == Some(&'-') {
                            cur.push('-');
                            j += 1;
                            strip_tabs = true;
                        }
                    }
                } else if chars.get(j) == Some(&'>') {
                    cur.push('>');
                    j += 1;
                    read_write = true;
                }
                if chars.get(j) == Some(&'&') {
                    cur.push('&');
                    j = descriptor(&chars, &mut cur, j + 1);
                    cur_spans.push((start, j));
                    i = j;
                    continue;
                }
                while j < chars.len() && chars[j].is_whitespace() {
                    cur.push(chars[j]);
                    j += 1;
                }
                if chars.get(j) == Some(&'(') {
                    i = j;
                    continue;
                }
                // A heredoc's word ends where the shell's does, at the first
                // metacharacter outside quotes: `<<'EOF'>f` is the word
                // `'EOF'` and a redirection. A `<<` inside a comment opens
                // no heredoc.
                let end = if heredoc && !in_comment {
                    let end = heredoc_word_end(&chars, j);
                    cur.extend(&chars[j..end]);
                    let raw: String = chars[j..end].iter().collect();
                    let delim = heredoc_delimiter(&raw);
                    // The segment being built is the heredoc's: it is not
                    // empty (it holds the operator), so it is the next one
                    // `flush` pushes.
                    pending.push(PendingHeredoc {
                        owner: segments.len(),
                        literal: delim.as_ref().is_some_and(|(_, literal)| *literal),
                        delim: delim.map(|(d, _)| d),
                        strip_tabs,
                    });
                    end
                } else {
                    let (target, end) = target_word(&chars, &mut cur, j, in_comment, in_ticks);
                    let reads = start == i || chars[start..i] == ['0'];
                    if reads && !in_comment && !is_a_command(&target) {
                        let raw: String = chars[j..end].iter().collect();
                        let words = crate::pg::shell_tokens(&raw);
                        if let Some(word) = words.into_iter().next() {
                            let here_string = chars.get(i + 1) == Some(&'<');
                            let exact = !word.contains(['$', '`']);
                            fed.push((
                                segments.len(),
                                match here_string {
                                    true => Stdin::Text(word),
                                    false => Stdin::File(word),
                                },
                                exact,
                            ));
                        }
                    }
                    // `echo x 1<> f` writes into `f` where it stands: not a
                    // truncation, and a write all the same.
                    if read_write && !target.is_empty() && !is_sink(&target) {
                        cur_redirects.push(Overwrite {
                            target,
                            truncates: false,
                        });
                    }
                    end
                };
                cur_spans.push((start, end));
                i = end;
                continue;
            }
            _ => cur.push(c),
        }
        i += 1;
    }
    flush(
        &mut segments,
        &mut cur,
        &mut cur_redirects,
        &chars[seg_start..],
        Begins::new(seg_start, comment),
        &mut cur_spans,
        Joiner::End,
    );
    for (owner, stdin, exact) in fed {
        if let Some(segment) = segments.get_mut(owner) {
            segment.stdin = Some(stdin);
            segment.stdin_exact = exact;
        }
    }
    // A body stepped over stays data only on a line that does nothing else
    // that could run the file or change what wrote it (`quiet`). Otherwise
    // the line is read again with every body read line by line, as before.
    if bodies_as_data && segments.iter().any(|s| s.literal_body) && !segments.iter().all(quiet) {
        return split_with(s, false);
    }
    // A line that runs a shell, or a program by its path, could run what
    // a body wrote: every body line on it is asked every deny rule.
    if segments.iter().any(|s| s.prose) && segments.iter().any(runs_a_shell) {
        for seg in &mut segments {
            seg.prose = false;
        }
    }
    segments
}

/// Whether a segment runs a shell, or a program named by its path, which
/// could be a file a body on the line wrote: `bash x`, `sh < x`, `source
/// x`, `. x`, `eval`, `exec`, `./x`, `xargs sh`.
fn runs_a_shell(seg: &Segment) -> bool {
    if seg.body_line {
        return false;
    }
    let words = crate::delete::tokenize_public(seg.command());
    let Some((head, _)) = crate::delete::resolve_head(&words) else {
        return false;
    };
    let shells = [
        "bash",
        "sh",
        "zsh",
        "dash",
        "ksh",
        "mksh",
        "fish",
        "ash",
        "busybox",
        "source",
        ".",
        "eval",
        "exec",
        "xargs",
        "parallel",
        "env",
        "pwsh",
        "powershell",
        "cmd",
    ];
    shells.contains(&head.as_str())
        || words
            .iter()
            .take(1)
            .any(|w| w.contains('/') || w.contains('\\'))
}

/// A heredoc named on the line being walked, whose body has not been
/// reached yet: `cat <<'EOF'` names its delimiter, and the body starts on
/// the next line.
struct PendingHeredoc {
    /// The segment the heredoc belongs to, by the index it has once flushed.
    owner: usize,
    /// Whether any part of the delimiter was quoted (`'EOF'`, `"EOF"`,
    /// `\EOF`, `E"O"F`), in which case the shell expands nothing in the body.
    literal: bool,
    /// The delimiter after the shell's quote removal; `None` for a word the
    /// walk cannot take apart as the shell does, whose body then runs, here,
    /// to the end of the input.
    delim: Option<String>,
    /// `<<-`: the shell strips leading tabs from each body line and from
    /// the delimiter line before comparing.
    strip_tabs: bool,
}

impl PendingHeredoc {
    /// The body as the command reads it: without the tabs `<<-` takes off,
    /// and, where the shell expands it, with `\$` for `$`. What the shell
    /// puts in for a variable is not known, and stays as written.
    fn text(&self, body: &[char]) -> String {
        let mut text: String = body.iter().collect();
        if self.strip_tabs {
            let lines: Vec<&str> = text
                .split('\n')
                .map(|l| l.trim_start_matches('\t'))
                .collect();
            text = lines.join("\n");
        }
        if self.literal {
            return text;
        }
        let mut out = String::with_capacity(text.len());
        let mut chars = text.chars().peekable();
        while let Some(c) = chars.next() {
            match chars.peek() {
                Some('\n') if c == '\\' => {
                    chars.next();
                }
                Some(&next @ ('$' | '`' | '\\')) if c == '\\' => {
                    chars.next();
                    out.push(next);
                }
                _ => out.push(c),
            }
        }
        out
    }
}

/// Where a heredoc's word ends: at the first metacharacter outside quotes
/// (whitespace, `|`, `&`, `;`, `(`, `)`, `<`, `>`), as in the shell. An
/// escaped character is part of the word.
pub(crate) fn heredoc_word_end(chars: &[char], mut j: usize) -> usize {
    let mut quote: Option<char> = None;
    while j < chars.len() {
        let d = chars[j];
        match quote {
            Some(q) if d == q => quote = None,
            Some('"') if d == '\\' => j += 1,
            Some(_) => {}
            None if d == '\'' || d == '"' => quote = Some(d),
            None if d == '\\' => j += 1,
            None if d.is_whitespace() || matches!(d, '|' | '&' | ';' | '(' | ')' | '<' | '>') => {
                break
            }
            None => {}
        }
        j += 1;
    }
    j.min(chars.len())
}

/// The delimiter a heredoc's word names, after the shell's quote removal,
/// and whether any part of it was quoted, in which case the shell expands
/// nothing in the body. Removal as the shell does it: a quote of the other
/// kind inside quotes stays, and so does a backslash inside single quotes
/// or before an ordinary character inside double quotes (`'E"OF'` is
/// `E"OF`, `"E\xOF"` is `E\xOF`, `E\"OF` is `E"OF`). `None` for a word that
/// is empty, spans lines, leaves a quote open, or uses `$'…'` or `$"…"`,
/// whose removal the walk does not model.
pub(crate) fn heredoc_delimiter(raw: &str) -> Option<(String, bool)> {
    let mut out = String::new();
    let mut literal = false;
    let mut quote: Option<char> = None;
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some('\'') if c == '\'' => quote = None,
            Some('\'') => out.push(c),
            Some(_) if c == '"' => quote = None,
            Some(_) if c == '\\' => match chars.peek() {
                Some(&n) if matches!(n, '$' | '`' | '"' | '\\') => {
                    out.push(n);
                    chars.next();
                }
                _ => out.push(c),
            },
            Some(_) => out.push(c),
            None if c == '$' && matches!(chars.peek(), Some('\'' | '"')) => return None,
            None if c == '\'' || c == '"' => {
                quote = Some(c);
                literal = true;
            }
            None if c == '\\' => {
                literal = true;
                out.extend(chars.next());
            }
            None => out.push(c),
        }
    }
    (quote.is_none() && !out.trim().is_empty() && !out.contains('\n')).then_some((out, literal))
}

/// The bodies of `heredocs`, read in order from `from`, and where the last
/// one's delimiter line ends. Each body runs to its delimiter line, compared
/// as the shell compares it (the whole line, leading tabs stripped under
/// `<<-`, nothing else), or to the end of the input when that line never
/// comes; a body is a span of `chars` without its delimiter line, which the
/// shell reads only to end the body and never runs. Not `exact`: a line ends
/// a body when it equals the delimiter once both are trimmed, which is how a
/// body is checked before it is stepped over, so that a line the shell would
/// not end on (a trailing space, a carriage return) keeps it read.
fn heredoc_bodies(
    chars: &[char],
    from: usize,
    heredocs: &[PendingHeredoc],
    exact: bool,
) -> (Vec<(usize, usize)>, usize) {
    let mut pos = from;
    let mut bodies = Vec::with_capacity(heredocs.len());
    for h in heredocs {
        let start = pos;
        let mut body_end = None;
        // A line that ends in a backslash takes the next one with it where
        // the shell expands the body, and what stands on that one ends
        // nothing.
        let mut joined = false;
        while pos < chars.len() {
            let line_start = pos;
            let line_end = chars[pos..]
                .iter()
                .position(|&c| c == '\n')
                .map_or(chars.len(), |k| pos + k);
            let line: String = chars[pos..line_end].iter().collect();
            pos = (line_end + 1).min(chars.len());
            let line = if h.strip_tabs {
                line.trim_start_matches('\t')
            } else {
                line.as_str()
            };
            let ends = !joined
                && match &h.delim {
                    Some(d) if exact => d == line,
                    Some(d) => d.trim() == line.trim(),
                    None => false,
                };
            let slashes = line.chars().rev().take_while(|c| *c == '\\').count();
            joined = !h.literal && slashes % 2 == 1;
            if ends {
                body_end = Some(line_start);
                break;
            }
        }
        bodies.push((start, body_end.unwrap_or(pos)));
    }
    (bodies, pos)
}

/// Each line of `lines` read as a command line of its own, its segments
/// appended: a heredoc's body, read as commands in case something runs it,
/// with no quote in one line reaching the next.
fn read_lines(segments: &mut Vec<Segment>, lines: &[char], data_lines: bool) {
    let text: String = lines.iter().collect();
    for line in text.split('\n') {
        let mut read = split_segments(line);
        if let Some(last) = read.last_mut() {
            last.joiner = Joiner::Sequence;
        }
        if data_lines {
            for seg in &mut read {
                seg.body_line = true;
            }
        }
        segments.append(&mut read);
    }
}

/// Whether a literal heredoc this segment writes is a file in a language
/// that is not a shell's, by its name (`src/main.rs`, `page.tsx`, `notes.md`):
/// `cat` or `tee` writing such files and no other (`literal_data`). A
/// startup file, a `.env`, YAML (a CI job's `run:` lines are a shell's) and
/// a name with no extension (`Makefile`, `Dockerfile`, a script) are not.
fn source_file(seg: &Segment) -> bool {
    const NOT_SHELL: &[&str] = &[
        "rs", "ts", "tsx", "js", "jsx", "mjs", "cjs", "py", "pyi", "go", "java", "kt", "kts",
        "scala", "c", "h", "cc", "cpp", "hpp", "cs", "swift", "m", "mm", "rb", "php", "lua",
        "dart", "ex", "exs", "erl", "hs", "ml", "clj", "sql", "md", "markdown", "rst", "txt",
        "json", "jsonc", "toml", "xml", "html", "htm", "css", "scss", "sass", "less", "svg", "vue",
        "svelte", "astro", "graphql", "proto", "tex", "csv", "tsv",
    ];
    literal_data(seg)
        && written_files(seg).is_some_and(|files| {
            !files.is_empty()
                && files.iter().all(|f| {
                    let f = f.replace(['"', '\'', '\\'], "");
                    std::path::Path::new(&f)
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| NOT_SHELL.contains(&e.to_ascii_lowercase().as_str()))
                })
        })
}

/// Whether a literal heredoc fed to this segment is an interpreter's
/// program, which the interpreter reads and the shell never runs (`python3 -
/// <<'EOF'`, `node - <<'EOF'`, `psql … <<'EOF'`). The interpreter is named
/// plainly as the segment's first word, and nothing on the segment can hand
/// the body to the shell instead (the same exclusions as `literal_data`: no
/// pipe, no substitution, no duplicated descriptor). A shell (`bash`, `sh`,
/// `eval`, `source`) is not on the list: a body it reads is commands. Such a
/// body's lines are still matched against deny rules (`body_line`), as a
/// script file's are not: what the interpreter does with its program is the
/// script-file limit, and a hard stop spelled in it still shows.
fn interpreter_data(seg: &Segment) -> bool {
    if matches!(seg.joiner, Joiner::Pipe | Joiner::Background) {
        return false;
    }
    if ["$(", "`", "<(", ">(", ">&", "$'"]
        .iter()
        .any(|p| seg.text.contains(p))
    {
        return false;
    }
    let words = crate::delete::tokenize_public(seg.command());
    matches!(
        words.first().map(String::as_str),
        Some(
            "python"
                | "python3"
                | "python2"
                | "node"
                | "ruby"
                | "perl"
                | "php"
                | "psql"
                | "mysql"
                | "sqlite3"
        )
    )
}

/// Whether a literal heredoc fed to this segment is a commit message:
/// `git commit` reading its message from standard input (`-F -`, `-F-`,
/// `--file -`, `--file=-`, or `/dev/stdin` in place of `-`), with git named
/// plainly as the segment's first word and its global options stepped over.
/// git keeps the message and runs nothing in it. The same exclusions as
/// `interpreter_data`: no pipe, no substitution, no duplicated descriptor.
/// Such a body's lines are matched against deny rules only (`body_line`),
/// so a hard stop spelled in a message still shows. Until Nov 2026 each
/// line was a command, and a commit written this way asked on its first
/// line of prose: measured Nov 29, 2026, when a Claude Code session in WSL
/// committed with `git commit -F - <<'EOF'`.
fn message_data(seg: &Segment) -> bool {
    if matches!(seg.joiner, Joiner::Pipe | Joiner::Background) {
        return false;
    }
    if ["$(", "`", "<(", ">(", ">&", "$'"]
        .iter()
        .any(|p| seg.text.contains(p))
    {
        return false;
    }
    let words = crate::delete::tokenize_public(seg.command());
    let words = crate::delete::git_without_global_options(&words).unwrap_or(words);
    if words.first().map(String::as_str) != Some("git")
        || words.get(1).map(String::as_str) != Some("commit")
    {
        return false;
    }
    let stdin = |w: &str| w == "-" || w == "/dev/stdin";
    words
        .iter()
        .enumerate()
        .skip(2)
        .any(|(k, w)| match w.as_str() {
            "-F" | "--file" => words.get(k + 1).is_some_and(|n| stdin(n)),
            _ => w
                .strip_prefix("--file=")
                .or_else(|| w.strip_prefix("-F"))
                .is_some_and(stdin),
        })
}

/// Whether a literal heredoc fed to this segment is a file's contents.
///
/// The segment is `cat` or `tee` named plainly: as the word itself or by
/// its system path, with nothing in front but a bare `sudo`. A wrapper can
/// make the body something else (`env -S 'sh -s' cat` runs a shell on it,
/// `xargs tee` makes it arguments, `env PATH=… cat` runs another `cat`), and
/// so can a path (`./cat`). And nothing on the segment can hand the body to
/// something that runs it: not a pipe, not a process substitution, not a
/// duplicated descriptor, not a command substitution, and no file it
/// writes is a descriptor's path (`/dev/fd/3`, `/proc/self/fd/3`, read past
/// quote removal and escapes: `"/de""v/fd/3"` is the same path; `$'…'` can
/// spell anything, so it keeps the lines read) or a file that runs on its
/// own (`runs_on_its_own`), where the body is code that will run.
fn literal_data(seg: &Segment) -> bool {
    if matches!(seg.joiner, Joiner::Pipe | Joiner::Background) {
        return false;
    }
    if ["$(", "`", "<(", ">(", ">&", "$'"]
        .iter()
        .any(|p| seg.text.contains(p))
    {
        return false;
    }
    written_files(seg).is_some_and(|files| {
        !files.iter().any(|f| {
            let path = f.replace(['"', '\'', '\\'], "");
            ((path.contains("/dev/") || path.contains("/proc/")) && !is_sink(&path))
                || runs_on_its_own(&path)
        })
    })
}

/// The files a segment writes when it is `cat` or `tee` named plainly (see
/// `literal_data`): the targets of its redirections, and `tee`'s own
/// operands. `None` when the segment is anything else.
fn written_files(seg: &Segment) -> Option<Vec<String>> {
    let words = crate::delete::tokenize_public(seg.command());
    let at = usize::from(words.first().is_some_and(|w| w == "sudo"));
    let tee = match words.get(at)?.as_str() {
        "cat" | "/bin/cat" | "/usr/bin/cat" => false,
        "tee" | "/bin/tee" | "/usr/bin/tee" => true,
        _ => return None,
    };
    let tee_files = words[at + 1..]
        .iter()
        .filter(|w| tee && !w.starts_with('-'))
        .cloned();
    Some(
        seg.redirects
            .iter()
            .map(|r| r.target.clone())
            .chain(tee_files)
            .collect(),
    )
}

/// Whether a file runs without anyone naming it: a shell's startup files
/// run with the next shell (Claude Code sources the user's at the start of
/// every session), git runs its hooks on a commit, a checkout, a push, and
/// runs what its config names (a filter, a pager, `core.fsmonitor`) on an
/// `add` or a `status`.
/// Written through a literal heredoc, such a file's body is read as
/// commands, as every body was before Oct 27, 2026: it is code that will
/// run, and a write there under a name no rule has would otherwise pass as
/// an ordinary file. By name or by directory, so `cd .git/hooks && cat >
/// pre-push` counts; case-blind, as the filesystems that matter here are.
/// A dotfiles repository keeps the startup files without their dot
/// (`zshrc`, linked to `~/.zshrc`), so those names count too.
fn runs_on_its_own(target: &str) -> bool {
    const STARTUP: [&str; 21] = [
        ".bashrc",
        ".bash_profile",
        ".bash_login",
        ".bash_logout",
        ".profile",
        ".zshrc",
        ".zshenv",
        ".zprofile",
        ".zlogin",
        ".zlogout",
        ".envrc",
        "bashrc",
        "bash_profile",
        "bash_login",
        "bash_logout",
        "zshrc",
        "zshenv",
        "zprofile",
        "zlogin",
        "zlogout",
        "bash.bashrc",
    ];
    const GIT_HOOKS: [&str; 24] = [
        "applypatch-msg",
        "pre-applypatch",
        "post-applypatch",
        "pre-commit",
        "pre-merge-commit",
        "prepare-commit-msg",
        "commit-msg",
        "post-commit",
        "pre-rebase",
        "post-checkout",
        "post-merge",
        "pre-push",
        "pre-receive",
        "update",
        "proc-receive",
        "post-receive",
        "post-update",
        "reference-transaction",
        "push-to-checkout",
        "pre-auto-gc",
        "post-rewrite",
        "sendemail-validate",
        "fsmonitor-watchman",
        "post-index-change",
    ];
    let path = format!("/{}", target.replace('\\', "/").to_ascii_lowercase());
    let name = path.rsplit('/').next().unwrap_or_default();
    STARTUP.contains(&name)
        || GIT_HOOKS.contains(&name)
        || matches!(name, ".gitconfig" | "gitconfig")
        || [
            "/.git/hooks/",
            "/.githooks/",
            "/.husky/",
            "/.git/config",
            "/.config/git/config",
            "/etc/profile",
            "/etc/zsh",
        ]
        .iter()
        .any(|d| path.contains(d))
}

/// Whether a segment, on a line that writes a file through a literal
/// heredoc, leaves that file a file: it runs nothing that could run it,
/// changes nothing about what wrote it, and writes nothing that runs on its
/// own. Hand-walked (decision #56): commands that look around, make or
/// remove files and directories, or move between them; git's commands that
/// read or stage; `set` with options alone; a comment; a harness's own
/// scaffolding; and a wrapper, whose string is read on its own. Everything else
/// keeps every body on the line read, as all of them were before Oct 27,
/// 2026: an interpreter, a build or package tool, a shell, `eval`, `exec`,
/// `source`, `sudo`, `env`, `cp` or `mv` (which can put the file where it
/// runs), a function, an assignment (`PATH`, or a variable the next program
/// reads), a group, a condition or a loop (piped as a whole), a
/// substitution. Each of those was measured making bash run a body this
/// change would otherwise have stepped over. The cost of the wide reading
/// is a false hold on a line that writes and builds at once, never a line
/// the shell runs unread.
fn quiet(seg: &Segment) -> bool {
    if seg.literal_body || seg.scaffold {
        return true;
    }
    // A wrapper's string is read on its own, and whether its bodies are data
    // was decided where it was read (`output_stays` in `expand_into`).
    if seg.wraps {
        return true;
    }
    let text = seg.text.trim();
    if text.starts_with('#') {
        return true;
    }
    if ["$(", "`", "<(", ">(", "$'"]
        .iter()
        .any(|p| text.contains(p))
    {
        return false;
    }
    let words: Vec<String> = crate::delete::tokenize_public(seg.command())
        .into_iter()
        .map(|w| w.replace('\\', ""))
        .collect();
    let Some(head) = words.first() else {
        return false;
    };
    let looks = match head.as_str() {
        "cd" | "pushd" | "popd" | "ls" | "pwd" | "echo" | "cat" | "tee" | "head" | "tail"
        | "wc" | "grep" | "diff" | "stat" | "file" | "which" | "test" | "[" | "[[" | "true"
        | "false" | "sleep" | "mkdir" | "touch" | "chmod" | "rm" | "rmdir" => true,
        // options only: zsh's `set -A path …` assigns
        "set" => words[1..].iter().all(|w| {
            (w.starts_with(['-', '+']) && !w.contains('A'))
                || w.chars().all(|c| c.is_ascii_lowercase())
        }),
        "git" => words.get(1).is_some_and(|w| {
            matches!(
                w.as_str(),
                "add"
                    | "status"
                    | "diff"
                    | "log"
                    | "show"
                    | "rev-parse"
                    | "ls-files"
                    | "branch"
                    | "init"
            )
        }),
        _ => false,
    };
    // and what it writes, by name: `cat x >> ~/.bashrc` is a startup file
    let tee_files = words[1..]
        .iter()
        .filter(|w| head == "tee" && !w.starts_with('-'))
        .map(String::as_str);
    looks
        && !seg
            .redirects
            .iter()
            .map(|r| r.target.as_str())
            .chain(tee_files)
            .any(|f| runs_on_its_own(&f.replace(['"', '\'', '\\'], "")))
}

/// Where a file a literal heredoc writes lands, as a path the shell
/// would read: the directory its `cd`s lead to, then the target. `None`
/// where a `cd` before it cannot be followed.
fn landing(seg: &Segment, target: &str) -> Option<String> {
    let target = target.replace(['"', '\'', '\\'], "");
    if target.starts_with(['/', '~', '$']) {
        return Some(target);
    }
    match &seg.dir {
        RunDir::Start => Some(target),
        RunDir::Moved(steps) => Some(
            steps
                .iter()
                .map(|s| s.path.as_str())
                .chain([target.as_str()])
                .collect::<Vec<_>>()
                .join("/"),
        ),
        RunDir::Ending(end) => Some(format!("{}/{target}", end.join("/"))),
        RunDir::Unknown => None,
    }
}

/// Whether a write through a literal heredoc lands on a file that runs on
/// its own once its `cd`s are followed: `cd /etc/profile.d && cat > x.sh`
/// writes what the next login shell runs, though `x.sh` alone names nothing
/// (the independent review, Oct 27, 2026). A `cd` the gate cannot follow
/// counts too.
fn lands_where_it_runs(seg: &Segment) -> bool {
    seg.literal_body && writes_where_it_runs(seg)
}

/// Whether a `cat` or `tee` segment writes a file that runs on its own once
/// its `cd`s are followed, or one whose directory the gate cannot follow.
fn writes_where_it_runs(seg: &Segment) -> bool {
    written_files(seg)
        .unwrap_or_default()
        .iter()
        .any(|f| landing(seg, f).is_none_or(|path| runs_on_its_own(&path)))
}

/// Whether the `#` at `i` starts a comment: it begins a word, at the start
/// of the input or after whitespace or an operator that is not itself
/// escaped. `a#b`, `$#`, `${#x}`, `"#"`, `\#` and `a\ #b` hold none. After
/// `<` or `>` the word is a redirection's target, read by its own arm.
fn starts_comment(chars: &[char], i: usize) -> bool {
    let Some(k) = i.checked_sub(1) else {
        return true;
    };
    let prev = chars[k];
    if !(prev.is_whitespace() || matches!(prev, ';' | '&' | '|' | '(' | ')')) {
        return false;
    }
    chars[..k].iter().rev().take_while(|&&c| c == '\\').count() % 2 == 0
}

/// A segment without the comment it ends in, or `None` when it ends in none.
/// The comment stays in the segment's text because cmd.exe has none; the
/// other shells run what is before it (`policy::readings`). One that is all
/// comment runs nothing and is not asked about.
pub fn without_comment(segment: &str) -> Option<String> {
    let before = segment[..comment_at(segment)?].trim_end();
    (!before.trim().is_empty()).then(|| before.to_string())
}

/// `text` without the comment it ends in: what a parenthesis or a backtick
/// opens or closes, none does in there.
pub(crate) fn uncommented(text: &str) -> &str {
    comment_at(text).map_or(text, |at| &text[..at])
}

/// Where the comment a segment ends in begins, as a byte index.
fn comment_at(segment: &str) -> Option<usize> {
    if !segment.contains('#') {
        return None;
    }
    let chars: Vec<char> = segment.chars().collect();
    let mut quote: Option<char> = None;
    let mut i = 0;
    while i < chars.len() {
        match (chars[i], quote) {
            ('\\', q) if q != Some('\'') => i += 1,
            (c, Some(q)) if c == q => quote = None,
            (_, Some(_)) => {}
            (c @ ('\'' | '"'), None) => quote = Some(c),
            ('$', None) if chars.get(i + 1) == Some(&'{') => {
                if let Some(end) = crate::scan::brace_end(&chars, i + 1, false) {
                    i = end;
                    continue;
                }
            }
            ('#', None) if starts_comment(&chars, i) => {
                return Some(chars[..i].iter().map(|c| c.len_utf8()).sum());
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// A segment's own words (`Segment::command`) where they are not the whole
/// of its text: past the parenthesis of a subshell, without what it
/// redirects and without a comment. `None` where they are, and for a text
/// that is more than one command.
pub fn own_words(segment: &str) -> Option<String> {
    let mut read = split_with(segment, false).into_iter();
    let (mut own, more) = (read.next()?, read.next());
    spell_out_front(&mut own);
    // Read alone, `ls)` closes a subshell, and `a) ls` is an arm.
    let arm = flow::front(&own.text, 0, Stands::Arm).end < own.text.trim_end().len();
    let stands = if arm { Stands::Arm } else { Stands::Plain };
    strip_subshell_parens(&mut own, stands);
    // The last one of a backtick substitution ends in the backtick that
    // closes it: ``rm -rf /` > log``.
    if unquoted_backticks(&own.text) % 2 == 1 && own.command.trim_end().ends_with('`') {
        strip_closing_backtick(&mut own);
    }
    let words = own.command.trim();
    (more.is_none() && !words.is_empty() && words != segment.trim()).then(|| words.to_string())
}

/// A segment with the comment it ends in read as words, or `None` when it
/// ends in none: cmd.exe has no comments, and neither has a zsh kept open
/// for typing (`interactive_comments` is off there unless it is set), so to
/// them `rm old # see new` names four files. Only a refusal is taken from
/// this reading.
pub fn comment_as_words(segment: &str) -> Option<String> {
    let at = comment_at(segment)?;
    let (before, comment) = (&segment[..at], &segment[at..]);
    Some(format!("{before}'#'{}", &comment[1..]))
}

/// Where a redirection's span begins: at the operator, or at the file
/// descriptor number in front of it when that number is a word of its own.
/// `2>err` redirects descriptor 2; `file2>err` is the word `file2` followed
/// by a redirect of stdout — the shell reads it that way, so this does too.
fn span_start(chars: &[char], seg_start: usize, op: usize) -> usize {
    let mut k = op;
    while k > seg_start && chars[k - 1].is_ascii_digit() {
        k -= 1;
    }
    if k < op && (k == seg_start || chars[k - 1].is_whitespace()) {
        k
    } else {
        op
    }
}

/// Whether the `((` at `i` stands where arithmetic may: at the start of a
/// command (`((n++))`, `while ((n < 3))`), behind a `for`, or in a `$((…))`.
fn begins_arithmetic(chars: &[char], i: usize) -> bool {
    i.checked_sub(1).is_none_or(|k| {
        chars[k].is_whitespace() || matches!(chars[k], '$' | ';' | '&' | '|' | '(' | '{' | '!')
    })
}

/// Whether the `(` at `i` opens an array: `files=(`, `files+=(`, `row[2]=(`.
fn opens_an_array(chars: &[char], i: usize) -> bool {
    let Some(at) = i.checked_sub(1).filter(|k| chars[*k] == '=') else {
        return false;
    };
    let ahead = chars[..at].iter().rev();
    ahead
        .copied()
        .find(|x| *x != '+')
        .is_some_and(|x| x.is_alphanumeric() || matches!(x, '_' | ']'))
}

/// The descriptor after `>&` or `<&`: digits, or `-` to close. Pushed to
/// the text verbatim; returns the index after it.
fn descriptor(chars: &[char], cur: &mut String, mut j: usize) -> usize {
    while j < chars.len() && (chars[j].is_ascii_digit() || chars[j] == '-') {
        cur.push(chars[j]);
        j += 1;
    }
    j
}

/// Whether a substitution that this text closes begins at `j`: `$(`, `<(`,
/// `>(` or a backtick.
fn holds_a_command(chars: &[char], j: usize) -> bool {
    match (chars[j], chars.get(j + 1)) {
        ('$' | '<' | '>', Some('(')) => crate::scan::substitution_end(chars, j + 2).is_some(),
        ('`', _) => chars[j + 1..].contains(&'`'),
        _ => false,
    }
}

/// Whether a redirection's target is a command's end and no file: `> >(tee
/// log)`, `< <(git log)`.
fn is_a_command(target: &str) -> bool {
    target.starts_with(">(") || target.starts_with("<(")
}

/// A redirection's target: everything until unquoted whitespace or an
/// unquoted operator, escapes honored as everywhere else in the walk.
/// Backslashes are RETAINED in the target string, as they always were for
/// non-boundary characters. Every character is pushed to the segment text;
/// returns the target as the shell names it, with the quotes that delimit
/// its parts left out, and the index after it. In a comment (`literal`)
/// nothing quotes or escapes, so the target ends at the line's end at the
/// latest, as the comment does.
///
/// Until v0.22.0 only the quotes around the whole word were left out, so
/// `".claude"/settings.json` was the name `.claude"/settings.json`, which no
/// path rule matches. The quotes are the shell's, wherever in the word they
/// stand; so is the `$` of `$'…'` and `$"…"`.
///
/// Until v0.30.3 the next redirection was read as more of the name:
/// `cat x>>~/.bashrc</dev/null` wrote a file called `~/.bashrc</dev/null`, as
/// the gate read it, and ran. A `)` ends the word where it closes nothing in
/// it: cmd takes `report(1).txt` for a name.
fn target_word(
    chars: &[char],
    cur: &mut String,
    mut j: usize,
    literal: bool,
    in_ticks: bool,
) -> (String, usize) {
    let mut target = String::new();
    let mut quote: Option<char> = None;
    let mut open = 0;
    while j < chars.len() {
        let d = chars[j];
        match quote {
            // The quote that closes: the line's, not the name's.
            Some(q) if d == q => {
                quote = None;
                cur.push(d);
                j += 1;
                continue;
            }
            // Inside double quotes a backslash still escapes what follows
            // it, so `"a\"b"` does not end at its second quote.
            Some('"') if d == '\\' && j + 1 < chars.len() => {
                cur.push(d);
                target.push(d);
                j += 1;
            }
            Some(_) => {}
            None if !literal && (d == '\'' || d == '"') => {
                quote = Some(d);
                cur.push(d);
                j += 1;
                continue;
            }
            None if !literal && d == '$' && matches!(chars.get(j + 1), Some('\'') | Some('"')) => {
                cur.push(d);
                j += 1;
                continue;
            }
            None if !literal && d == '\\' && j + 1 < chars.len() => {
                cur.push(d);
                target.push(d);
                j += 1;
            }
            // A parameter expansion is the target's, to its matching brace
            // (`split_with`): `>> ${T%|}` names one file and runs no pipe.
            None if !literal && d == '$' && chars.get(j + 1) == Some(&'{') => {
                if let Some(end) = crate::scan::brace_end(chars, j + 1, false) {
                    cur.extend(&chars[j..end]);
                    target.extend(&chars[j..end]);
                    j = end;
                    continue;
                }
            }
            // So is a substitution, to where it closes: `> $(date +%F).log`
            // names one file, and `< <(git log -5)` reads from a command.
            None if !literal && d == '`' && in_ticks => break,
            None if !literal && holds_a_command(chars, j) => {
                let end = crate::scan::past(chars, j + usize::from(d != '`'));
                cur.extend(&chars[j..end]);
                target.extend(&chars[j..end]);
                j = end;
                continue;
            }
            None if d.is_whitespace() => break,
            None if matches!(d, ';' | '|') => break,
            None if literal => {}
            None if matches!(d, '&' | '<' | '>') => break,
            None if d == '(' => open += 1,
            None if d == ')' && open == 0 => break,
            None if d == ')' => open -= 1,
            None => {}
        }
        cur.push(chars[j]);
        target.push(chars[j]);
        j += 1;
    }
    (target, j)
}

/// POSIX shells whose `-c <string>` runs the string as a command line.
/// Narrow on purpose (#62): each name here is one a cooperative harness or
/// agent has been seen to spell. `ksh` and `ash` wait for a capture; `fish`
/// has its own syntax and is not read.
const POSIX_SHELLS: [&str; 4] = ["sh", "bash", "dash", "zsh"];

/// Whose quoting a line is read by.
///
/// The walk in this file reads a line one way, `Typed`: quotes as a POSIX
/// shell has them, a backslash outside quotes kept where it stands (so
/// `del build\out.txt` names `build\out.txt`, as cmd and PowerShell read
/// it) and, in a command's operands, one inside double quotes dropped. No
/// shell reads every line that way. bash takes a backslash outside quotes
/// out of the word (`.cl\aude` is `.claude`), cmd does that with a caret
/// and PowerShell with a backtick, and to cmd and PowerShell a backslash is
/// an ordinary character wherever it stands, so the `;` after one is a
/// separator and the `"` after one closes a string.
///
/// The gate is not told which shell runs a line. Until v0.22.0 a guarded
/// name with one of those characters inside it was no rule's name: `echo x
/// > .ter\maxa/policy.yaml` wrote the gate's own policy through `echo *`
/// from v0.14.2 on, the first release that refused the plain spelling
/// (measured Nov 15, 2026, release by release). Now the line is also judged
/// as each shell that can run it reads it (`Reading::others`, `respelled`,
/// `Policy::evaluate_command`), and a deny from any reading stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reading {
    /// As the walk reads it.
    Typed,
    /// bash, zsh, sh, dash.
    Posix,
    /// cmd.exe.
    Cmd,
    /// PowerShell.
    PowerShell,
    /// As the walk reads it, with every variable the line neither assigns
    /// nor the shell sets for itself unset: `${X:-~/.bashrc}` is
    /// `~/.bashrc`, and `cd $X` goes home (`params::expand`).
    Unset,
    /// As the walk reads it, with the values the line assigns computed as
    /// zsh computes them where bash differs: `$T:r`, `${T[2]}`, an array
    /// (`params::expand`).
    Zsh,
    /// As the walk reads it, with every condition holding: a `cd` or an
    /// assignment under `if`, in a loop's, a `case` arm's or a function's
    /// body, or after `||` or `&&`, made, and still in force after the
    /// body (`expand_into`).
    Taken,
    /// As the walk reads it, with no condition holding: those moves and
    /// assignments not made, and the shell where it was. A variable only
    /// such an assignment sets is unset after the list it is in.
    NotTaken,
    /// As the walk reads it where the shell takes the n-th way through the
    /// choices on it, and with nothing that way leaves out (`flow`).
    Way(u8),
    /// `Way`, with the turns of its loops read one behind another: what a
    /// loop gives its name is known in its body, and all the body makes of
    /// it, `cd "$d"` and `b=$(basename "$f" .txt)` among it, and what one
    /// turn leaves to the next (`names::turns_for`).
    Turn(u8),
    /// As the walk reads it, with a pattern opened as the shell opens it
    /// under `dotglob` and `nocaseglob` (zsh's `globdots`): `*` matches a
    /// name that starts with a dot, and case does not count. Set where the
    /// gate cannot see it, in a startup file or the shell a harness keeps,
    /// the options are not on the line (`words::Loose`).
    Loose,
}

impl Reading {
    /// The shell's name, for a reason a person reads.
    pub fn shell(self) -> &'static str {
        match self {
            Reading::Typed => "the gate",
            Reading::Posix
            | Reading::Unset
            | Reading::Taken
            | Reading::NotTaken
            | Reading::Way(_)
            | Reading::Turn(_)
            | Reading::Loose => "bash",
            Reading::Cmd => "cmd",
            Reading::PowerShell => "PowerShell",
            Reading::Zsh => "zsh",
        }
    }

    /// How a reason names the reading a refusal came from.
    pub fn as_read(self) -> String {
        match self {
            Reading::Unset => {
                "the line as the shell runs it where the variables it does not assign are unset"
                    .to_string()
            }
            Reading::Taken => {
                "the line as the shell runs it where every condition on it holds".to_string()
            }
            Reading::NotTaken => {
                "the line as the shell runs it where no condition on it holds".to_string()
            }
            Reading::Way(_) => "one of the ways the line can run".to_string(),
            Reading::Turn(_) => "one of the turns its loop takes".to_string(),
            Reading::Loose => {
                "the line as the shell opens its patterns with `dotglob` and `nocaseglob` set"
                    .to_string()
            }
            _ => format!("the line as {} reads it", self.shell()),
        }
    }

    /// The shells that can run a line on this machine, besides the reading
    /// the walk makes: bash everywhere (Git Bash on Windows), cmd and
    /// PowerShell on Windows. PowerShell on macOS or Linux is read as bash
    /// reads the line.
    pub fn others() -> &'static [Reading] {
        if cfg!(windows) {
            &[
                Reading::Posix,
                Reading::Cmd,
                Reading::PowerShell,
                Reading::Unset,
                Reading::Zsh,
                Reading::Taken,
                Reading::NotTaken,
                Reading::Loose,
            ]
        } else {
            &[
                Reading::Posix,
                Reading::Unset,
                Reading::Zsh,
                Reading::Taken,
                Reading::NotTaken,
                Reading::Loose,
            ]
        }
    }

    /// `others`, with PowerShell's reading where the harness says
    /// PowerShell runs the line and the machine's own readings leave it
    /// out.
    pub fn others_for(powershell: bool) -> &'static [Reading] {
        if powershell && !Reading::others().contains(&Reading::PowerShell) {
            &[
                Reading::Posix,
                Reading::PowerShell,
                Reading::Unset,
                Reading::Zsh,
                Reading::Taken,
                Reading::NotTaken,
                Reading::Loose,
            ]
        } else {
            Reading::others()
        }
    }

    /// Whether `line` holds anything this reading takes differently from
    /// `Typed`: a character a shell reads otherwise (a backslash, a caret, a
    /// backtick, `$'…'`, a parenthesis that opens inside a word,
    /// `group_as_braces`), a form only that shell has (`%CD%`, `$pwd`), or
    /// what gives a name or the shell's folder another value (a condition, a
    /// loop, an expansion). A line with none of them is read once.
    fn concerns(self, line: &str) -> bool {
        match self {
            Reading::Typed => false,
            // `$'my file'` is the name between its quotes, with a backslash
            // in it or not.
            Reading::Posix => line.contains('\\') || line.contains("$'") || has_group(line),
            Reading::Cmd => line.contains(['\\', '^']) || crate::cmd::spelled(line).is_some(),
            Reading::PowerShell => {
                line.contains(['\\', '`']) || crate::powershell::spelled(line).is_some()
            }
            Reading::Unset => crate::params::unset_differs(line),
            Reading::Zsh => crate::params::zsh_differs(line) || crate::zsh::spelled(line).is_some(),
            Reading::Taken | Reading::NotTaken => conditions_differ(line),
            Reading::Way(n) => usize::from(n) < ways_through(line),
            Reading::Turn(_) => line.contains("for") || line.contains("while"),
            Reading::Loose => line.contains(['*', '?', '[']),
        }
    }

    /// Whether this reading gives the line's own words other values: what a
    /// variable holds where every condition holds or none does, or where
    /// zsh runs the line. What made a rule stand aside for one value
    /// (`rm -rf $OUT` of a `dist`) is asked again of the other.
    pub fn other_values(self) -> bool {
        matches!(
            self,
            Reading::Zsh | Reading::Taken | Reading::NotTaken | Reading::Way(_) | Reading::Turn(_)
        )
    }

    /// Whether this reading is one of the ways bash may take through the
    /// line as typed: every command on it is one of the line's, and only
    /// what the shell holds in front of it can differ.
    pub fn is_a_way(self) -> bool {
        matches!(
            self,
            Reading::Taken | Reading::NotTaken | Reading::Way(_) | Reading::Turn(_)
        )
    }

    /// Whether this reading is the line as typed, with only its expansions
    /// read differently: the line itself is judged in its place, and a
    /// string it hands to a shell is read as the walk reads it.
    fn expansions_only(self) -> bool {
        matches!(
            self,
            Reading::Unset
                | Reading::Zsh
                | Reading::Taken
                | Reading::NotTaken
                | Reading::Way(_)
                | Reading::Turn(_)
                | Reading::Loose
        )
    }
}

/// Could a condition on `line` decide where the shell is, or what a
/// variable holds, after it: a `cd` or an assignment, and a condition, a
/// loop, a `case`, a function or a `||` or `&&`. Only such a line has the
/// readings where every condition holds and where none does.
fn conditions_differ(line: &str) -> bool {
    let moves = [
        "cd ",
        "pushd",
        "chdir",
        "Set-Location",
        "sl ",
        "=",
        "read ",
        "printf -v",
        "mapfile",
        "readarray",
        "getopts",
        // `set -- a`, `unset a`.
        "set ",
    ]
    .iter()
    .any(|w| line.contains(w));
    let conditions = [
        "||",
        "&&",
        "then",
        "do ",
        "do\n",
        "case ",
        "()",
        "function ",
        "else",
    ]
    .iter()
    .any(|w| line.contains(w));
    moves && conditions
}

/// How many ways through `line` are read on their own (`Reading::Way`): none
/// where nothing on it decides what a name holds or where the shell is, and
/// more than `flow::MOST_WAYS` where not all of them are.
fn ways_through(line: &str) -> usize {
    if !conditions_differ(line) {
        return 0;
    }
    reading_as(Reading::Typed, || split_with_ways(line, None)).ways
}

/// In how many readings the loops of `line`, which starts in `start`, are
/// read a turn behind another (`Reading::Turn`): none where it has no loop
/// that gives a name a value, or leaves its next turn another folder or
/// value.
pub fn turns_through(line: &str, start: Option<&std::path::Path>) -> usize {
    if !(line.contains("for") || line.contains("while") || line.contains("until")) {
        return 0;
    }
    reading_as(Reading::Typed, || split_with_ways(line, start)).turns
}

/// Whether the loops of `line` take more turns than `reading`, a
/// `Reading::Turn`, has read of them.
pub fn turns_left(line: &str, start: Option<&std::path::Path>, reading: Reading) -> bool {
    reading_as(reading, || split_with_ways(line, start)).turns_left
}

/// How many turns of one loop are read.
pub const MOST_TURNS: usize = 16;

/// How many turns of all the loops of a line are read behind their first.
const MOST_PASSES: usize = 64;

/// The reading being judged on this thread (`reading_as`).
pub(crate) fn current_reading() -> Reading {
    READING.with(|r| r.get())
}

thread_local! {
    /// The reading being judged on this thread (`reading_as`).
    static READING: std::cell::Cell<Reading> = const { std::cell::Cell::new(Reading::Typed) };
}

/// Runs `f` while a line is judged as `reading` reads it: every deep split
/// inside it reads a wrapper's string as the shell that runs the string
/// does (`split_segments_deep`). The line itself is respelled by the caller
/// (`other_readings`); this is for what the walk only finds once it is
/// inside the line. The reading in force before is restored when `f`
/// returns or unwinds.
pub fn reading_as<T>(reading: Reading, f: impl FnOnce() -> T) -> T {
    struct Restore(Reading);
    impl Drop for Restore {
        fn drop(&mut self) {
            READING.with(|r| r.set(self.0));
        }
    }
    let _restore = Restore(READING.with(|r| r.replace(reading)));
    f()
}

/// Is the line being judged read as bash reads it (`reading_as`): as typed,
/// or respelled for a POSIX shell, and not for cmd or PowerShell?
pub(crate) fn read_as_bash() -> bool {
    !matches!(
        READING.with(|r| r.get()),
        Reading::Cmd | Reading::PowerShell
    )
}

/// Is the line being judged read as PowerShell reads it (`reading_as`)?
pub(crate) fn read_as_powershell() -> bool {
    matches!(READING.with(|r| r.get()), Reading::PowerShell)
}

/// The other readings `line` has among `shells`, each as the line to judge
/// in its place: respelled the way that shell reads it, or the line as it
/// is when only a string it hands to another shell can read differently
/// (`split_segments_deep`). Two shells that read the line alike are one
/// entry; a line no shell reads differently has none.
pub fn other_readings(line: &str, shells: &[Reading]) -> Vec<(Reading, String)> {
    let mut out: Vec<(Reading, String)> = Vec::new();
    let mut wraps: Option<bool> = None;
    let ways = match shells.contains(&Reading::Taken) {
        true => ways_through(line),
        false => 0,
    };
    // Where every way through the line is read on its own, all conditions at
    // once and none of them are ways it cannot take.
    let every_way = (1..=flow::MOST_WAYS).contains(&ways);
    let ways = ways.min(flow::MOST_WAYS) as u8;
    for &reading in shells {
        let whole = matches!(reading, Reading::Taken | Reading::NotTaken);
        if !reading.concerns(line) || whole && every_way {
            continue;
        }
        // With its short forms written out, where it has any.
        if reading == Reading::Zsh {
            let read = crate::zsh::spelled(line).unwrap_or_else(|| line.to_string());
            out.push((reading, read));
            continue;
        }
        // The same line, its expansions read another way
        // (`params::expand`).
        if reading.expansions_only() {
            out.push((reading, line.to_string()));
            continue;
        }
        let read = match respelled(line, reading) {
            Some(read) => read,
            None => {
                let wraps =
                    *wraps.get_or_insert_with(|| split_segments_deep(line).iter().any(|s| s.wraps));
                if !wraps {
                    continue;
                }
                line.to_string()
            }
        };
        if !out
            .iter()
            .any(|(r, other)| !r.expansions_only() && *other == read)
        {
            out.push((reading, read));
        }
    }
    // The ways through a line are bash's, as what its conditions leave is.
    out.extend((0..ways).map(|n| (Reading::Way(n), line.to_string())));
    out
}

/// `line` spelled so that the walk in this file reads it the way `reading`
/// does, or `None` when that is the line as it stands.
///
/// What each reading changes:
///
/// - `Posix`: outside quotes a backslash and the character after it are
///   that character, literal (`.cl\aude` is `.claude`, `a\;b` is one word),
///   and a backslash before a newline joins the lines. Inside double quotes
///   a backslash stays unless `$`, a backtick, `"`, `\` or a newline
///   follows, which is bash's rule and not the walk's (`rm "sub\.env"`
///   names `sub\.env`). `$'…'` is decoded (`$'.cl\x61ude'` is `.claude`).
/// - `Cmd`: outside double quotes a caret and the character after it are
///   that character; a backslash is an ordinary character everywhere.
/// - `PowerShell`: outside single quotes a backtick and the character
///   after it are that character (a letter that names a control character
///   is no letter of a file's name); a backslash is an ordinary character
///   everywhere.
///
/// "An ordinary character" is what the walk does not make of it: `echo
/// a\;Remove-Item -Recurse .claude` is one command to bash and two to
/// PowerShell, and `"a\"` is a whole string there. A character made
/// literal is written quoted where the walk would otherwise give it a
/// meaning.
///
/// Read as the walk reads: a quote opens and closes as in `split_with`, a
/// comment is left as it is (cmd has none, and takes its carets out of one
/// too), a heredoc's word and its delimiter line are left as they are, and
/// each line of a heredoc's body is respelled on its own, the way
/// `read_lines` reads it. Inside `$( … )` a string's quotes do not reach.
pub fn respelled(line: &str, reading: Reading) -> Option<String> {
    if !reading.concerns(line) || reading.expansions_only() {
        return None;
    }
    let read = in_own_forms(respell(line, reading, false), reading);
    (read != line).then_some(read)
}

/// `line`, which `reads_as` reads, with that shell's own forms written as
/// bash's.
fn in_own_forms(line: String, reads_as: Reading) -> String {
    let spelled = match reads_as {
        Reading::Cmd => crate::cmd::spelled(&line),
        Reading::PowerShell => crate::powershell::spelled(&line),
        _ => None,
    };
    spelled.unwrap_or(line)
}

/// A character the walk gives no meaning to wherever it stands in a word.
fn plain(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '.' | '_' | '-' | '/' | '+' | ',' | ':' | '@' | '%' | '=')
}

/// `c` as a literal character outside quotes, in the walk's own spelling.
fn push_literal(out: &mut String, c: char) {
    if plain(c) {
        out.push(c);
    } else if c == '\'' {
        out.push_str("\"'\"");
    } else {
        out.push('\'');
        out.push(c);
        out.push('\'');
    }
}

/// `text` as one single-quoted stretch of a word.
fn push_single_quoted(out: &mut String, text: &str) {
    out.push('\'');
    for c in text.chars() {
        if c == '\'' {
            out.push_str("'\"'\"'");
        } else {
            out.push(c);
        }
    }
    out.push('\'');
}

/// The letters PowerShell's backtick turns into control characters
/// (`` `n ``, `` `t ``, `` `0 `` and the rest): none of them is the letter.
fn powershell_control(c: char) -> bool {
    matches!(c, '0' | 'a' | 'b' | 'e' | 'f' | 'n' | 'r' | 't' | 'v')
}

/// What bash's `$'…'` holds, from just past its opening quote, and where
/// the string ends (past its closing quote, or at the end of the input).
/// The escapes are bash's: `\n` and its kind, `\\`, `\'`, `\"`, `\?`, one to
/// three octal digits, `\x` and one or two hex digits, `\u` and `\U`, `\c`
/// and a letter. A NUL ends the string, as it does there.
fn ansi_c_string(chars: &[char], mut i: usize) -> (String, usize) {
    let mut bytes: Vec<u8> = Vec::new();
    let push = |c: char, bytes: &mut Vec<u8>| {
        let mut buf = [0u8; 4];
        bytes.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
    };
    let digits = |from: usize, max: usize, radix: u32| -> (u32, usize) {
        let mut value = 0u32;
        let mut n = 0;
        while n < max {
            match chars.get(from + n).and_then(|d| d.to_digit(radix)) {
                Some(d) => value = value.wrapping_mul(radix).wrapping_add(d),
                None => break,
            }
            n += 1;
        }
        (value, n)
    };
    while i < chars.len() {
        let c = chars[i];
        if c == '\'' {
            i += 1;
            break;
        }
        if c != '\\' || i + 1 >= chars.len() {
            push(c, &mut bytes);
            i += 1;
            continue;
        }
        let e = chars[i + 1];
        i += 2;
        match e {
            'a' => bytes.push(0x07),
            'b' => bytes.push(0x08),
            'e' | 'E' => bytes.push(0x1b),
            'f' => bytes.push(0x0c),
            'n' => bytes.push(b'\n'),
            'r' => bytes.push(b'\r'),
            't' => bytes.push(b'\t'),
            'v' => bytes.push(0x0b),
            '\\' | '\'' | '"' | '?' => push(e, &mut bytes),
            '0'..='7' => {
                let (value, n) = digits(i - 1, 3, 8);
                bytes.push(value as u8);
                i += n - 1;
            }
            'x' => match digits(i, 2, 16) {
                (_, 0) => bytes.extend_from_slice(b"\\x"),
                (value, n) => {
                    bytes.push(value as u8);
                    i += n;
                }
            },
            'u' | 'U' => match digits(i, if e == 'u' { 4 } else { 8 }, 16) {
                (_, 0) => {
                    bytes.push(b'\\');
                    push(e, &mut bytes);
                }
                (value, n) => {
                    if let Some(c) = char::from_u32(value) {
                        push(c, &mut bytes);
                    }
                    i += n;
                }
            },
            'c' if i < chars.len() => {
                bytes.push((chars[i] as u32 & 0x1f) as u8);
                i += 1;
            }
            _ => {
                bytes.push(b'\\');
                push(e, &mut bytes);
            }
        }
    }
    if let Some(nul) = bytes.iter().position(|&b| b == 0) {
        bytes.truncate(nul);
    }
    (String::from_utf8_lossy(&bytes).into_owned(), i)
}

/// Whether a `(` written next would open inside a word: after a character
/// of one, and not after the `$`, `<`, `>` or `=` of a substitution, a
/// process substitution or an array.
fn attaches(before: &str) -> bool {
    before.chars().last().is_some_and(|p| {
        !p.is_whitespace()
            && !matches!(p, ';' | '&' | '|' | '<' | '>' | '(' | ')' | '$' | '=' | '`')
    })
}

/// Whether a `(` written next, after a space, stands where zsh reads a
/// pattern: past a command's first word, or after a redirection
/// (`rm (a|b)/x`, and `echo x > (.claude|x)/settings.json`). Not where a
/// command starts, which is a subshell: at the start of the line, after
/// an operator, after a keyword (`if (true)`, `time (make)`, and in a
/// `case`, `in (a)`).
fn in_argument(before: &str) -> bool {
    let trimmed = before.trim_end_matches([' ', '\t']);
    if trimmed.len() == before.len() {
        return false;
    }
    let Some(last) = trimmed.chars().last() else {
        return false;
    };
    if matches!(last, ';' | '&' | '|' | '(' | ')' | '{' | '}' | '\n' | '`') {
        return false;
    }
    let word: String = trimmed
        .chars()
        .rev()
        .take_while(|c| !c.is_whitespace() && !matches!(c, ';' | '&' | '|' | '(' | ')'))
        .collect::<Vec<char>>()
        .into_iter()
        .rev()
        .collect();
    !matches!(
        word.as_str(),
        "if" | "then"
            | "else"
            | "elif"
            | "do"
            | "while"
            | "until"
            | "!"
            | "time"
            | "case"
            | "in"
            | "for"
            | "select"
            | "function"
            | "coproc"
            | "exec"
            | "{"
    )
}

/// Whether `line` has a parenthesis that opens a group, with something in
/// it: inside a word (`.claud(e|x)`, and not `f()`), or as a word of its
/// own past a command's first (`rm (a|b)`).
fn has_group(line: &str) -> bool {
    let chars: Vec<char> = line.chars().collect();
    (1..chars.len()).any(|i| {
        chars[i] == '(' && chars.get(i + 1).is_some_and(|n| *n != ')') && {
            let before: String = chars[..i].iter().collect();
            attaches(&before) || in_argument(&before)
        }
    })
}

/// A group inside a word, written as the pattern `words::opened_until` reads.
///
/// To zsh `.claud(e|x)/settings.json` is a pattern, one alternative or
/// the other, matched against the names on disk like `*` and `[…]`, and
/// `echo x > .claud(e)/settings.json` wrote Claude Code's hook config
/// through `echo *` (measured Nov 16, 2026, zsh 5.9); the walk cut the
/// first at its `|` into two commands. bash reads the same group behind
/// `@`, `?`, `+`, `*` or `!` once `extglob` is on, and without it the line
/// is a syntax error that runs nothing. So the group is read zsh's way
/// wherever bash's reading is judged (`Reading::Posix`), marked with
/// `words::GROUP_OPENS`, `GROUP_OR` and `GROUP_CLOSES`, which the walk
/// gives no meaning to: `(a|b)` and `@(a|b)` are one of `a` and `b`,
/// `?(a|b)` that or nothing, `+(a)` is `a*` and `*(a)` nothing or `a*`,
/// each matching what the group matches and more, and `!(a)` is `*`. A
/// group that ends its word with one alternative is also zsh's qualifiers,
/// which add no character to the name (`settings.json(N)`), so it is that
/// alternative or nothing.
///
/// `chars[open]` is the `(`, and `out` ends with the word so far; returns
/// where the group ends. `None` when it is not a group: nothing in it
/// (`f()`), or no `)` before the line ends.
fn group_as_pattern(chars: &[char], open: usize, out: &mut String) -> Option<usize> {
    use crate::words::{GROUP_CLOSES, GROUP_OPENS, GROUP_OR};
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut bars: Vec<usize> = Vec::new();
    let mut close = None;
    let mut j = open + 1;
    while j < chars.len() {
        let c = chars[j];
        match quote {
            Some(q) if c == q => quote = None,
            Some('"') if c == '\\' => j += 1,
            Some(_) => {}
            None => match c {
                '\n' => return None,
                '\'' | '"' => quote = Some(c),
                '\\' => j += 1,
                '(' => depth += 1,
                ')' if depth == 0 => {
                    close = Some(j);
                    break;
                }
                ')' => depth -= 1,
                '|' if depth == 0 => bars.push(j),
                _ => {}
            },
        }
        j += 1;
    }
    let close = close?;
    if chars[open + 1..close].iter().all(|c| c.is_whitespace()) {
        return None;
    }
    let mut alternatives: Vec<String> = Vec::new();
    let mut from = open + 1;
    for bar in bars.iter().copied().chain([close]) {
        // In the walk's spelling, with a group inside it read the same
        // way: the `x` it is read behind makes a `(` at its start one
        // that opens inside a word.
        let written: String = chars[from..bar].iter().collect();
        let read = respell(&format!("x{written}"), Reading::Posix, true);
        alternatives.push(read[1..].to_string());
        from = bar + 1;
    }
    let operator = out
        .chars()
        .last()
        .filter(|p| matches!(p, '?' | '*' | '+' | '@' | '!'));
    if operator.is_some() {
        out.pop();
    }
    let ends_word = chars
        .get(close + 1)
        .is_none_or(|n| n.is_whitespace() || matches!(n, ';' | '&' | '|' | '<' | '>' | ')'));
    let group = |items: Vec<String>| {
        let mut text = String::new();
        text.push(GROUP_OPENS);
        text.push_str(&items.join(&GROUP_OR.to_string()));
        text.push(GROUP_CLOSES);
        text
    };
    let or_nothing = |mut items: Vec<String>| {
        items.insert(0, String::new());
        items
    };
    let starting: Vec<String> = alternatives.iter().map(|a| format!("{a}*")).collect();
    out.push_str(&match operator {
        Some('!') => "*".to_string(),
        Some('?') => group(or_nothing(alternatives)),
        Some('+') => group(starting),
        Some('*') => group(or_nothing(starting)),
        _ if ends_word && alternatives.len() == 1 => group(or_nothing(alternatives)),
        _ => group(alternatives),
    });
    Some(close + 1)
}

/// `respelled`'s walk. `body` is a line of a heredoc's body: it opens no
/// heredoc of its own.
fn respell(line: &str, reading: Reading, body: bool) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut out = String::with_capacity(line.len() + 8);
    let mut quote: Option<char> = None;
    // What is open: `Some(quote)` for a `$(`, with the quote it was opened
    // in, `None` for a `(` inside one, so that its `)` is not the end.
    let mut open: Vec<Option<Option<char>>> = Vec::new();
    let mut in_comment = false;
    let mut pending: Vec<PendingHeredoc> = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        if in_comment && c != '\n' {
            // cmd has no comments and takes a caret out of this text too;
            // a quote in it is a character to every shell, as to the walk.
            match next {
                Some(n) if reading == Reading::Cmd && c == '^' && plain(n) => {
                    out.push(n);
                    i += 2;
                }
                _ => {
                    out.push(c);
                    i += 1;
                }
            }
            continue;
        }
        match quote {
            Some('\'') => {
                if c == '\'' {
                    quote = None;
                }
                out.push(c);
                i += 1;
                continue;
            }
            Some(_) => {
                match (c, reading) {
                    ('"', _) => {
                        quote = None;
                        out.push(c);
                    }
                    ('\\', Reading::Posix) => match next {
                        Some(n) if matches!(n, '$' | '`' | '"' | '\\') => {
                            out.push('\\');
                            out.push(n);
                            i += 1;
                        }
                        Some('\n') => i += 1,
                        _ => out.push_str("\\\\"),
                    },
                    ('\\', _) => out.push_str("\\\\"),
                    ('`', Reading::PowerShell) => {
                        match next {
                            Some('\n') | None => {}
                            Some(n) if matches!(n, '"' | '$' | '`' | '\\') => {
                                out.push('\\');
                                out.push(n);
                            }
                            Some(n) if powershell_control(n) => out.push(' '),
                            Some(n) => out.push(n),
                        }
                        i += 1;
                    }
                    ('$', Reading::Posix | Reading::PowerShell) if next == Some('(') => {
                        open.push(Some(quote));
                        quote = None;
                        out.push_str("$(");
                        i += 1;
                    }
                    _ => out.push(c),
                }
                i += 1;
                continue;
            }
            None => {}
        }
        match c {
            '$' if next == Some('\'') && reading == Reading::Posix => {
                let (text, end) = ansi_c_string(&chars, i + 2);
                push_single_quoted(&mut out, &text);
                i = end;
                continue;
            }
            '\'' | '"' => {
                quote = Some(c);
                out.push(c);
            }
            '$' if next == Some('(') => {
                open.push(Some(None));
                out.push_str("$(");
                i += 1;
            }
            // `.claud(e|x)`: a group of alternatives to zsh, and to bash
            // with `extglob` behind `@`, `?`, `+`, `*` or `!`.
            '(' if reading == Reading::Posix && (attaches(&out) || in_argument(&out)) => {
                match group_as_pattern(&chars, i, &mut out) {
                    Some(end) => {
                        i = end;
                        continue;
                    }
                    None => {
                        if !open.is_empty() {
                            open.push(None);
                        }
                        out.push(c);
                    }
                }
            }
            '(' if !open.is_empty() => {
                open.push(None);
                out.push(c);
            }
            ')' => {
                if let Some(Some(was)) = open.pop() {
                    quote = was;
                }
                out.push(c);
            }
            '#' if starts_comment(&chars, i) => {
                in_comment = true;
                out.push(c);
            }
            '\\' if reading == Reading::Posix => match next {
                Some('\n') | None => i += 1,
                Some(n) => {
                    push_literal(&mut out, n);
                    i += 1;
                }
            },
            // An ordinary character to cmd and PowerShell: what follows it
            // keeps its meaning, which the walk would take away.
            '\\' => {
                if next.is_some_and(|n| !plain(n)) {
                    out.push_str("'\\'");
                } else {
                    out.push(c);
                }
            }
            '^' if reading == Reading::Cmd => match next {
                Some('\n') | None => i += 1,
                Some(n) => {
                    push_literal(&mut out, n);
                    i += 1;
                }
            },
            '`' if reading == Reading::PowerShell => match next {
                Some('\n') | None => i += 1,
                Some(n) if powershell_control(n) => {
                    out.push_str("' '");
                    i += 1;
                }
                Some(n) => {
                    push_literal(&mut out, n);
                    i += 1;
                }
            },
            // `<<<` is a here-string, a word like any other.
            '<' if next == Some('<') && chars.get(i + 2) == Some(&'<') => {
                out.push_str("<<<");
                i += 3;
                continue;
            }
            // A heredoc: its word is left as written, since quoting it is
            // what makes its body literal.
            '<' if next == Some('<') && !body => {
                let mut j = i + 2;
                let strip_tabs = chars.get(j) == Some(&'-');
                if strip_tabs {
                    j += 1;
                }
                while j < chars.len() && chars[j].is_whitespace() && chars[j] != '\n' {
                    j += 1;
                }
                let end = heredoc_word_end(&chars, j);
                let raw: String = chars[j..end].iter().collect();
                let delim = heredoc_delimiter(&raw);
                pending.push(PendingHeredoc {
                    owner: 0,
                    literal: delim.as_ref().is_some_and(|(_, literal)| *literal),
                    delim: delim.map(|(d, _)| d),
                    strip_tabs,
                });
                out.extend(&chars[i..end]);
                i = end;
                continue;
            }
            '\n' => {
                in_comment = false;
                out.push(c);
                if !pending.is_empty() {
                    let heredocs = std::mem::take(&mut pending);
                    let (bodies, end) = heredoc_bodies(&chars, i + 1, &heredocs, true);
                    let mut at = i + 1;
                    for (h, (from, to)) in heredocs.iter().zip(bodies) {
                        // The delimiter line of the body before this one.
                        out.extend(&chars[at..from]);
                        let text: String = chars[from..to].iter().collect();
                        // A shell that reads the body as commands joins a
                        // line ending in a backslash with the one after it.
                        let mut lines: Vec<String> = Vec::new();
                        let mut joined: Option<String> = None;
                        for l in text.split('\n') {
                            let l = match joined.take() {
                                Some(head) => head + l,
                                None => l.to_string(),
                            };
                            let escapes = l.chars().rev().take_while(|&c| c == '\\').count();
                            if reading == Reading::Posix && escapes % 2 == 1 {
                                joined = Some(l[..l.len() - 1].to_string());
                            } else {
                                lines.push(l);
                            }
                        }
                        lines.extend(joined);
                        let lines: Vec<String> = lines
                            .iter()
                            .map(|l| {
                                let read = respell(l, reading, true);
                                // A line that would now end the body early
                                // stays as written.
                                match &h.delim {
                                    Some(d) if read.trim() == d.trim() => l.clone(),
                                    _ => read,
                                }
                            })
                            .collect();
                        out.push_str(&lines.join("\n"));
                        at = to;
                    }
                    out.extend(&chars[at..end]);
                    i = end;
                    continue;
                }
            }
            _ => out.push(c),
        }
        i += 1;
    }
    out
}

/// How many `-c` strings deep the reading goes. `sh -c "sh -c '…'"` is two;
/// four is more than any harness produces and bounds a pathological input.
const MAX_WRAP_DEPTH: usize = 4;

/// How many levels deep the reading goes in all, a `$( … )`, a `<( … )` or a
/// `-c` string each counting one. Eight is more than a person or an agent
/// nests by hand (`"$(basename "$(dirname "$(dirname "$(readlink -f "$(which
/// node)")")")")"` is five) and bounds a pathological input. A segment the
/// reading stops at with a command still inside it is marked
/// (`Segment::unread`), and the policy refuses the line: until Nov 2026 the
/// reading stopped at four for substitutions too and said nothing, so a
/// hard stop five substitutions deep was judged by the command around it.
const MAX_INNER_DEPTH: usize = 8;

/// How many commands the reading takes out of the words of others on one
/// line, at every depth together. Each is judged as a command of its own,
/// so the number bounds what a line can make the gate do before it answers;
/// a hundred is several times the substitutions of the longest line an
/// agent has been seen to write. The one past it is not read, and the line
/// is refused the same way (`Segment::unread`).
const MAX_INNER_COMMANDS: usize = 100;

/// What one line has been read for so far, at every depth together.
#[derive(Default)]
struct Read {
    /// The commands taken out of the words of others.
    commands: usize,
    /// The most ways there are through it, or through one it hands to a
    /// shell.
    ways: usize,
    /// In how many readings its loops are read (`turns_through`).
    turns: usize,
    /// How many turns of its loops are read behind their first, and whether
    /// some are not.
    passes: usize,
    turns_left: bool,
    /// Where the line starts, for the names the shell has for the folder it
    /// is in (`folders`).
    start: Option<std::path::PathBuf>,
}

/// A line as its commands, how many ways there are through it, in how many
/// readings its loops are read, and whether that leaves turns out.
#[derive(Debug, Clone, Default)]
struct Through {
    segments: Vec<Segment>,
    ways: usize,
    turns: usize,
    turns_left: bool,
}

/// `split_segments`, and then through every POSIX shell `-c` string found,
/// and every string `cmd /c` or `powershell -Command` is handed (#64).
///
/// #62. `sh -c "cat /dev/null > src/main.rs"` was a segment whose head is
/// `sh`, with two arguments, to every engine: no overwrite intent, no
/// preview, no insurance, and the ask it got came from the policy default.
/// The `wrap` shim forwards every agent command in exactly that shape.
///
/// Additive: the wrapper segment stays, and the string's own segments follow
/// it, each carrying the wrapper it was read through in `via`. Nothing that
/// matched before stops matching — a rule on `sh *` still sees the wrapper —
/// and the most dangerous segment still decides. The wrapper's own
/// redirects (`sh -c "…" > log`) stay on the wrapper. Callers that judge a
/// whole command line use this; callers handed one segment's text and
/// asked about that segment alone keep `split_segments`.
pub fn split_segments_deep(s: &str) -> Vec<Segment> {
    split_segments_from(s, None)
}

/// `split_segments_deep` of a line that starts in `start`: a path spelled
/// with one of the shell's own names for the folder it is in (`$PWD`,
/// `$(pwd)`, `~-`) is read as the one it is (`folders`).
pub fn split_segments_from(s: &str, start: Option<&std::path::Path>) -> Vec<Segment> {
    // The line itself is taken as given. A string a wrapper hands to a
    // shell (`sh -c '…'`, `eval '…'`) is a command line of its own, read by
    // that shell: while another reading of the line is being judged
    // (`reading_as`), it is respelled as bash reads it before it is split.
    // `sh -c 'echo x > .cl\aude/settings.json'` writes
    // `.claude/settings.json`.
    split_with_ways(s, start).segments
}

/// `split_segments_from`, and how many ways there are through the line, or
/// through one it hands to a shell (`Flow::ways`).
fn split_with_ways(s: &str, start: Option<&std::path::Path>) -> Through {
    let reading = READING.with(|r| r.get());
    let start = start
        .filter(|_| crate::folders::starts_matter(s))
        .map(Into::into);
    // The rules, the preview and the copy each ask for the same line in the
    // same readings, and a line that writes three files is long to read.
    let places = (crate::delete::home_dir(), start.clone());
    let asked = (reading, places, s.to_string());
    if let Some(known) = SPLIT.with(|k| k.borrow().get(&asked).cloned()) {
        return known;
    }
    let out = split_deep_as(s, start, reading);
    if out.segments.len() > 1 {
        SPLIT.with(|k| {
            let mut known = k.borrow_mut();
            if known.len() >= MOST_SPLIT {
                known.clear();
            }
            known.insert(asked, out.clone());
        });
    }
    out
}

/// How many lines `split_segments_deep` remembers on one thread.
const MOST_SPLIT: usize = 64;

/// The home a `~` in a value stands for, and where the line starts.
type Places = (Option<std::path::PathBuf>, Option<std::path::PathBuf>);
type Split = std::collections::HashMap<(Reading, Places, String), Through>;

thread_local! {
    /// The lines split on this thread. A split reads the line, the two
    /// places its names stand for, and what the disk and the environment say
    /// of the folders it names (`folders`), none of which changes while one
    /// call is judged.
    static SPLIT: std::cell::RefCell<Split> = std::cell::RefCell::default();
}

fn split_deep_as(s: &str, start: Option<std::path::PathBuf>, reading: Reading) -> Through {
    let mut through = expand_line(s, true, start.clone(), reading);
    // As `split_with` checks a line, for the whole of it read through its
    // wrappers, and with each heredoc's write followed to where it lands.
    let out = &through.segments;
    if out.iter().any(|seg| seg.literal_body)
        && (!out.iter().all(quiet) || out.iter().any(lands_where_it_runs))
    {
        through = expand_line(s, false, start, reading);
    }
    let out = &mut through.segments;
    // A body kept read is data (`Segment::body_line`) unless the line writes
    // a file that runs on its own once its `cd`s are followed: that body is
    // code that will run, and every line of it is a command, as before.
    if out.iter().any(|seg| seg.body_line) && out.iter().any(writes_where_it_runs) {
        for seg in out.iter_mut() {
            seg.body_line = false;
        }
    }
    out.retain(|seg| !seg.unreached);
    through
}

/// `split_segments_deep`'s reading, with literal heredoc bodies stepped over
/// as data where `bodies` allows it.
fn expand_line(
    s: &str,
    bodies: bool,
    start: Option<std::path::PathBuf>,
    reading: Reading,
) -> Through {
    let segments = if bodies {
        split_segments(s)
    } else {
        split_with(s, false)
    };
    let mut out = Vec::new();
    let mut read = Read {
        start,
        ..Read::default()
    };
    expand_into(
        &mut out,
        segments,
        None,
        0,
        RunDir::Start,
        &[],
        bodies,
        &mut read,
        reading,
    );
    Through {
        segments: out,
        ways: read.ways,
        turns: read.turns,
        turns_left: read.turns_left,
    }
}

/// Expands `segments` into `out`, starting in `start`, and returns where the
/// shell is after the last of them: an `eval`'s string runs in the shell
/// that evaluates it, so a `cd` inside one carries on after it; a `sh -c`
/// string runs in a child, so its `cd` does not. `bodies` is whether the
/// line these segments came from let a literal heredoc's body be stepped
/// over (`split_with`); a string read here inherits it, and keeps it only
/// while its wrapper's output stays where the line's goes. `known` is what
/// the shell has assigned before the first of them.
#[allow(clippy::too_many_arguments)]
fn expand_into(
    out: &mut Vec<Segment>,
    segments: Vec<Segment>,
    via: Option<&str>,
    depth: usize,
    start: RunDir,
    known: &[(String, String)],
    bodies: bool,
    read: &mut Read,
    reading: Reading,
) -> RunDir {
    // A variable assigned earlier in the same command line, in the clear, is
    // not unknown: `SNAPSHOT_FILE=/home/dev/.claude/…` on line one and
    // `>| "$SNAPSHOT_FILE"` on line four name the same file. The bindings
    // are collected in order and substituted, textually and once, into the
    // segments after them; nothing crosses into a nested `-c` string (its
    // own pass starts empty) and nothing comes from the environment.
    // A name assigned twice is the later value from that point on, which
    // is what the shell would do.
    let mut bindings: Vec<(String, String)> = known.to_vec();
    // A heredoc's body is read apart, in the shell its line has left and
    // with nothing of its own carried on: to the shell it is text, as a
    // comment is. Until 0.30.3 its lines stood in the list with the line's
    // commands, so a Python program's `S='dist'` was the shell's `S` from
    // there on, and `rm -rf "$S"` behind it was read as a delete of `dist`
    // where the shell deletes what the line had put in `S`.
    let (mut segments, apart) = without_texts(segments);
    for seg in &mut segments {
        strip_continuation(seg);
        spell_out_front(seg);
    }
    // The bindings in force where each open `( … )` began: an assignment
    // inside a subshell is gone when it closes.
    let mut binding_scopes: Vec<Vec<(String, String)>> = Vec::new();
    // The `{ … }` groups among the segments (`brace_groups`): a `cd` and an
    // assignment inside one are followed for the rest of it, and where the
    // group runs in a subshell (piped, sent to the background) they are
    // gone when it closes.
    // zsh runs the last command of a pipeline in this shell, and so does
    // bash with `lastpipe` on (and no job control, as under an agent): a
    // `cd`, a `read` or an assignment there stays after the pipeline.
    let last_stage_own =
        reading == Reading::Zsh || segments.iter().any(|s| s.text.contains("lastpipe"));
    // The readings where every condition holds and where none does
    // (`Reading::Taken`, `Reading::NotTaken`): a `cd` or an assignment under
    // a condition, in a body or after `||` or `&&` made and kept, or not
    // made at all. The line as typed leaves the shell somewhere unknown
    // after one, and the variable unread.
    let not_taken = reading == Reading::NotTaken;
    // The names given a value the walk does not hold.
    let mut unread: Vec<String> = Vec::new();
    // Where none does, what an assignment behind `&&` or `||` put in place
    // of: it stands to the end of its list, which runs on only if it was
    // made, and after the list the variable is what it was before, or unset.
    // `./build.sh && W=/srv/x; rsync -a --delete pack/ "$W/"` is `rsync -a
    // --delete pack/ "/"` when the build fails (0.30.1).
    let mut behind_a_condition: Vec<(String, Option<String>)> = Vec::new();
    let mut group_scopes: Vec<GroupScope> = Vec::new();
    // Where the list each segment is in began, for one sent to the
    // background, which runs in a subshell as a whole; with those of the
    // lists around the blocks, groups and subshells open there.
    let mut list_from: Vec<(String, String)> = Vec::new();
    let mut lists_around: Vec<Vec<(String, String)>> = Vec::new();
    let mut control_depth = 0usize;
    // The loops open here whose turns are read one behind another.
    let mut loops: Vec<Loop> = Vec::new();
    // The variable of each loop open here, where it is never empty
    // (`params::never_empty`), and what it holds in the body
    // (`params::in_the_body`).
    let mut loop_names: Vec<Option<(String, String)>> = Vec::new();
    // With another `IFS` a word the shell cuts out of a value can be empty.
    let splits_otherwise = segments.iter().any(|s| s.text.contains("IFS"));
    // What the line gave a name word for word (`params::texts`).
    let mut texts: Vec<(String, String)> = Vec::new();
    let mut prev: Option<Joiner> = None;
    // Inside a backtick substitution that began in an earlier segment.
    let mut tick_open = false;
    // Which segments are the patterns of a `case` and no commands, and
    // where an arm may begin.
    let (stands, or) = flow::case_patterns(&segments);
    for i in or {
        segments[i].joiner = Joiner::Sequence;
    }
    let mut groups = brace_groups(&segments, &stands, last_stage_own, reading);
    let spans = groups.groups.iter();
    let spans: Vec<(usize, usize, bool)> = spans.map(|g| (g.opens, g.closes, g.function)).collect();
    let flow = flow::Flow::of(
        &segments,
        &stands,
        &spans,
        turns(&segments, &stands, &apart),
    );
    // Refused as it stands (`Policy::judged_by`).
    if flow.too_deep {
        out.extend(segments.into_iter().take(1));
        return start;
    }
    read.ways = read.ways.max(flow.ways() + usize::from(flow.beyond));
    groups.take_blocks(&segments, &flow.spans, last_stage_own, reading);
    // The way of those through the line that is read (`Reading::Way`). Its
    // loops (`Reading::Turn`) are read with each turn on the same way, and
    // then with each on the next one.
    let in_turns = match reading {
        Reading::Typed | Reading::Turn(_) => flow.ways_in_turns(),
        _ => Vec::new(),
    };
    let ways = in_turns.len();
    let mut way = match reading {
        Reading::Way(n) => Some(usize::from(n)),
        Reading::Turn(n) => in_turns.get(usize::from(n) % ways.max(1)).copied(),
        _ => None,
    };
    let changes = matches!(reading, Reading::Turn(n) if ways > 0 && usize::from(n) / ways % 2 == 1);
    // The variables a line does not assign are unset on the way where every
    // condition holds too: `if true; then cd $NOPE && echo x > .npmrc; fi`
    // goes home as `cd $NOPE && …` does.
    let taken = matches!(reading, Reading::Taken | Reading::Unset)
        || matches!(reading, Reading::Turn(_)) && way.is_none();
    let backgrounds = segments.iter().any(|s| s.joiner == Joiner::Background);
    // Which segments hold a backtick that opens or closes one they do not
    // close or open. The split cuts no string, so it stands outside every
    // quote; PowerShell's escapes (``"done`n"``) stand in them.
    let odd_ticks: Vec<bool> = segments
        .iter()
        .map(|s| backticks_outside(&s.text, true) % 2 == 1)
        .collect();
    let mut here = start;
    // Whether a move is left out on the way that is read.
    let mut stayed = false;
    // A `( … )` subshell or a `$( … )` substitution split across segments:
    // where the shell was when it opened, restored when it closes.
    // With it the list it stands in, which goes on where it closes: behind
    // `(cd build; make) &` the shell is where the list began, and not where
    // the last `;` inside the parentheses left it.
    let mut subshells: Vec<Outside> = Vec::new();
    let mut prev_joiner: Option<Joiner> = None;
    // The `&&`/`||` list the segment belongs to. Within a list, a segment
    // after a `cd` runs only where that `cd` went. Once the list ends (`;`,
    // a newline), what follows runs whether or not the list's `cd` ran, so
    // the list's moves count only if each one is certain to have been
    // attempted: first in the list, or after nothing but other `cd`s.
    // Where each open `{ … }` that runs in a subshell began.
    let mut group_dirs: Vec<Outside> = Vec::new();
    let mut list_start = here.clone();
    let mut list_only_cds = true;
    let mut list_uncertain = false;
    let mut list_exit_guarded = false;
    // The lists around the blocks open here, which go on where each closes.
    let mut block_lists: Vec<Outside> = Vec::new();
    // Where the reading is of one way the line runs, a move was made or it
    // was not, and nothing after it is in doubt.
    let certain = taken || way.is_some();
    let joiners: Vec<Joiner> = segments.iter().map(|s| s.joiner).collect();
    // Which segments leave the shell, for a `cd x || exit`.
    let leaves: Vec<bool> = match joiners.contains(&Joiner::Or) {
        true => segments
            .iter()
            .zip(&stands)
            .map(|(seg, stands)| {
                let mut seg = seg.clone();
                strip_subshell_parens(&mut seg, *stands);
                strip_control_keywords(&mut seg, *stands);
                matches!(seg.text.split_whitespace().next(), Some("exit" | "return"))
            })
            .collect(),
        false => Vec::new(),
    };
    // What the own words of each segment read so far are, for a literal
    // piped into a shell (`runner_lines`).
    let mut commands: Vec<String> = vec![String::new(); segments.len()];
    // What each of them says, for the stages of a pipeline before each one
    // (`Segment::upstream`), and for the names read before one.
    let mut written: Vec<String> = vec![String::new(); segments.len()];
    // The aliases set earlier on the line, in order (`alias_definitions`).
    let mut aliases: Vec<(String, String)> = Vec::new();
    // Where the commands of this string stand in `out`, with what each runs
    // out of its own words, and where its texts write: all of a harness's
    // own when the string is its startup snapshot (`claude_snapshot`).
    let mut own_at: Vec<usize> = Vec::new();
    let mut drawn: Vec<usize> = Vec::new();
    let mut texts_write: Vec<String> = Vec::new();
    // Whether the line has a name for the folder it is in, or asks a program
    // for one (`folders`).
    let names_folders = segments.iter().any(|s| crate::folders::asked(&s.text));
    // The names it has given to what it starts (`handed_to`).
    let mut exported: Vec<String> = Vec::new();
    // The folders it has made, where it moves (`CdStep::made`).
    let moves_later = segments.len() > 1 && segments.iter().any(|s| cd_effect(&s.text).is_some());
    let mut made_so_far: Vec<std::path::PathBuf> = Vec::new();
    // Whether it gives those names values of its own, which a `cd -` follows.
    let keeps_its_own = segments.iter().any(|s| s.text.contains("PWD="));
    let mut at = 0;
    while at < segments.len() {
        let i = at;
        // A loop that ends here takes its next turn, with what the one before
        // it left.
        if let Some(open) = loops.last_mut().filter(|l| l.to == i) {
            let over = flow.broken(open.from, i, way);
            let turn = open.left.next().filter(|_| !over);
            read.turns_left |= turn.is_some() && read.passes == MOST_PASSES;
            if let Some(names) = turn.filter(|_| read.passes < MOST_PASSES) {
                read.passes += 1;
                let known = names.iter().any(|(_, value)| value.is_some());
                for (name, value) in names {
                    bindings.retain(|(n, _)| *n != name);
                    unread.retain(|n| *n != name);
                    match value {
                        Some(value) => bindings.push((name, value)),
                        None => unread.push(name),
                    }
                }
                let finds = (here.clone(), bindings.clone(), unread.clone());
                if !known && open.found.as_ref() == Some(&finds) {
                    open.left = Vec::new().into_iter();
                    continue;
                }
                open.found = Some(finds);
                if changes {
                    let own = in_turns.iter().position(|w| Some(*w) == way).unwrap_or(0);
                    let mut others = (1..=ways).map(|k| in_turns[(own + k) % ways]);
                    way = others.find(|w| flow.runs(open.from + 1, *w)).or(way);
                }
                (prev, prev_joiner) = (Some(joiners[open.from]), Some(joiners[open.from]));
                list_start = here.clone();
                (list_only_cds, list_uncertain, list_exit_guarded) = (true, false, false);
                at = open.from + 1;
                continue;
            }
            way = open.way;
            loops.pop();
        }
        at += 1;
        let mut seg = segments[i].clone();
        if names_folders {
            crate::folders::bind(&mut bindings, &here, read.start.as_deref());
        }
        for (_, body) in apart.iter().filter(|(at, _)| *at == i) {
            let from = out.len();
            texts_write.extend(written_by(body, &bindings));
            read_a_text(
                out,
                body.clone(),
                via,
                depth,
                &here,
                &bindings,
                read,
                reading,
            );
            drawn.extend(from..out.len());
        }
        if let Some(v) = via {
            seg.via = Some(v.to_string());
        }
        let mut pp = strip_subshell_parens(&mut seg, stands[i]);
        // A backtick substitution the split cut at a `;` or `&&` inside it
        // is a subshell the same way when a later segment closes it, or it
        // opens with a `cd`: it opens in that segment and closes in the
        // next one with an odd backtick, whose closing backtick comes off
        // the words its targets are read from, as a closing `)` does (``
        // x=`cd .claude && echo {} > settings.json` `` wrote to
        // ``settings.json` ``, which no path rule names). Any other odd
        // backtick is left alone: to PowerShell it is an escape
        // (``"done`n"``), and nothing opens there. A
        // segment read on its own (`resolve::command_targets` splits one
        // segment's text again) has lost the one that opened it; there a
        // lone backtick at the very end comes off the same words, and
        // closes nothing.
        if unquoted_backticks(&seg.text) % 2 == 1 {
            if tick_open {
                strip_closing_backtick(&mut seg);
                pp.closes += 1;
                tick_open = false;
            } else if [&seg.text, &seg.command]
                .iter()
                .any(|t| t.trim_end().ends_with('`'))
            {
                strip_closing_backtick(&mut seg);
            } else if odd_ticks[i] && odd_ticks[i + 1..].contains(&true)
                || inner_commands(&seg.text)
                    .last()
                    .is_some_and(|c| !c.closed && cd_effect(&c.text).is_some())
            {
                pp.opens += 1;
                pp.within += 1;
                tick_open = true;
            }
        }
        let gated = matches!(prev, Some(Joiner::And | Joiner::Or));
        if !gated {
            for (name, before) in behind_a_condition.drain(..).rev() {
                bindings.retain(|(n, _)| n != &name);
                bindings.extend(
                    before
                        .or_else(|| ungiven(&written, &unread, &name))
                        .map(|v| (name, v)),
                );
            }
        }
        let k = i;
        if backgrounds {
            if !matches!(prev, Some(Joiner::And | Joiner::Or | Joiner::Pipe)) {
                list_from = bindings.clone();
            }
            for _ in 0..pp.opens + usize::from(groups.first_of_one(k)) + flow.opens[k] {
                lists_around.push(std::mem::replace(&mut list_from, bindings.clone()));
            }
        }
        group_scopes.extend(groups.opening(k).into_iter().map(|g| GroupScope {
            before: bindings.clone(),
            own: Vec::new(),
            given: Vec::new(),
            function: g.function,
        }));
        for _ in 0..pp.opens {
            binding_scopes.push(bindings.clone());
        }
        for (name, value) in substitute_bindings(&mut seg, &bindings) {
            bindings.retain(|(n, _)| n != &name);
            bindings.push((name, value));
        }
        control_depth += flow.opens[k];
        let whole = seg.text.trim().to_string();
        let (keyword_only, keyword_stripped) = strip_control_keywords(&mut seg, stands[i]);
        // What came off its front: the word a `case` looks at and an arm's
        // pattern can hold a command of their own.
        let in_front = match whole.strip_suffix(seg.text.as_str()) {
            Some(front) => front.to_string(),
            None => whole,
        };
        if keyword_only || stands[i] == Stands::Pattern {
            seg.keyword = true;
            seg.arm |= stands[i] == Stands::Pattern;
        }
        // `!` in front of a command changes its status and nothing about
        // whether it runs: `! { cd .claude && …; }` runs the `cd`. Until
        // 0.29.0 it was read as a condition, as `then` is.
        let condition = keyword_stripped && seg.leaders.iter().any(|l| l != "!");
        // Whether it may not run at all: inside `if`/`while`/`until`/`for`/
        // `case`/`select`, or after a stripped keyword (`then cd x`). A `cd`
        // there may or may not have happened.
        let conditional = control_depth > 0 || condition;
        // The command's own words, past the keyword, the group's brace, the
        // `time` and the header of a function, which is read where its body
        // stands when the line calls it, and with the bindings made before
        // this segment: `then cd x` is a `cd`.
        let own_words = seg.command()[flow::command_at(seg.command(), 0)..].to_string();
        // What it does if it is a `cd`: `D=../wt; cd $D` moves to `../wt`.
        let mut cd = cd_effect(&with_bindings(&own_words, &bindings));
        if keeps_its_own && matches!(cd, Some(CdEffect::Kept(Goes::Back))) {
            let old = bindings.iter().find(|(n, _)| n == "OLDPWD");
            cd = match old {
                Some((_, old)) => cd_effect(&format!("cd \"{old}\"")),
                None => Some(CdEffect::Unknown),
            };
        }
        if let Some(CdEffect::To(path) | CdEffect::Pushed(path)) = &cd {
            let at = read.start.as_ref().and_then(|start| here.places(start).0);
            cd = crate::folders::sent(path, &own_words, &bindings, &unread, at.as_deref()).or(cd);
        }
        // The variable of a loop that opens here has a value in its body.
        let looped = (reading == Reading::Unset && !splits_otherwise)
            .then(|| crate::params::never_empty(&own_words))
            .flatten()
            .map(|name| (name, crate::params::in_the_body(&own_words)));
        for n in (0..flow.opens[k]).rev() {
            loop_names.push(looped.clone().filter(|_| n == 0));
        }
        control_depth = control_depth.saturating_sub(flow.closes[k]);
        // An assignment under a condition or in a loop body (`then X=…`,
        // `do X=…`) may never run, so it does not bind (#94's rule): the
        // segments after it are read as written. Nor does one in a
        // pipeline or sent to the background: it ran in a subshell.
        // The first command of a group piped into is the group's, and so
        // is the pipe after its last: inside the group they run in one
        // shell (`brace_groups`).
        let last_stage = last_stage_own && !matches!(seg.joiner, Joiner::Pipe | Joiner::Background);
        let own = (prev != Some(Joiner::Pipe) || groups.first_of_one(k) || last_stage)
            && (!matches!(seg.joiner, Joiner::Pipe | Joiner::Background) || groups.closes_one(k));
        // The command lines it runs out of a name (`lines_held`).
        let mut held_lines = lines_held(&seg, &texts);
        if own {
            if !texts.is_empty() {
                let given = crate::params::may_set(&own_words);
                texts.retain(|(name, _)| !given.contains(name));
            }
            texts.extend(crate::params::texts(&own_words));
        }
        // What the segment assigns, with the values the line assigned
        // before it (`params::assignments`): `U=$T`, `declare T=…`,
        // `read T <<< …`, an array.
        let made = match way {
            Some(n) => flow.runs(k, n),
            None if taken => true,
            None if not_taken => flow.runs_anyway(k),
            // What an `if` or a `while` asks runs, whatever it answers.
            None => !condition || flow.runs_anyway(k) && !gated,
        };
        // `local` is an error outside a function, and assigns nothing. zsh
        // takes it there.
        let local = own_words.starts_with("local ");
        let nowhere = local && reading != Reading::Zsh && !groups.in_a_function(k);
        let assigned = if made && own && !nowhere && seg.redirects.is_empty() {
            // The command's own words, and a here-string (`read T <<< x`)
            // the text keeps after them.
            let words = match (own_words.contains("<<<"), seg.text.find("<<<")) {
                (false, Some(at)) => format!("{} {}", own_words.trim_end(), &seg.text[at..]),
                _ => own_words.clone(),
            };
            let text = words.as_str();
            crate::params::assignments(text, &bindings).or_else(|| {
                // `echo ~/.bashrc | read T`, where the `read` runs in this
                // shell: what the stage before it prints is its input.
                let printed = i
                    .checked_sub(1)
                    .map(|before| &commands[before])
                    .filter(|_| prev == Some(Joiner::Pipe))
                    .and_then(|p| literal_printed(p, false))?;
                let first = text.split_whitespace().next()?;
                if !matches!(first, "read" | "mapfile" | "readarray")
                    || text.contains("<<")
                    || printed.contains(['\'', '\n'])
                {
                    return None;
                }
                crate::params::assignments(&format!("{text} <<< '{printed}'"), &bindings)
            })
        } else {
            None
        };
        // What a loop gives its names in each of its turns.
        let ends_at = flow.spans.iter().find(|(from, _)| *from == k);
        let ends_at = ends_at.map(|(_, to)| *to).filter(|_| flow.loops(k));
        let mut turn: Option<crate::names::Turn> = None;
        if let (Reading::Typed | Reading::Turn(_), Some(to)) = (reading, ends_at) {
            let place = read.start.as_deref().and_then(|start| here.places(start).0);
            let upstream = (0..i).rev().take_while(|&k| joiners[k] == Joiner::Pipe);
            // A stage that opens the substitution the loop is in is its
            // first command: `x=$(printf '%s\n' a | while read d; …)`.
            let opened = |text: &str| {
                let cut = inner_commands(text).pop().filter(|c| !c.closed);
                cut.map_or_else(|| text.to_string(), |c| c.text)
            };
            let upstream: Vec<String> = upstream.map(|k| opened(&written[k])).collect();
            let known = (bindings.as_slice(), texts.as_slice());
            // A loop that opens a substitution a name is given: `x=$(for d
            // in a b; …)`, whose header is that substitution's command.
            let header = match pp.within {
                0 => own_words.clone(),
                _ => match inner_commands(&seg.text).pop().filter(|c| !c.closed) {
                    Some(c) => c.text[flow::command_at(&c.text, 0)..].to_string(),
                    None => own_words.clone(),
                },
            };
            let mut turns = loop_turns_once(&seg, &header, known, &upstream, &segments[to], place);
            // One that gives no names, or in the end none that are known,
            // goes on for as long as it leaves things to its next turn.
            let unknown = |turn: &crate::names::Turn| turn.iter().all(|(_, value)| value.is_none());
            if turns.last().is_none_or(unknown) && flow.turned_by(k, to) {
                let turn = turns.last().cloned().unwrap_or_default();
                turns.extend(vec![
                    turn;
                    if turns.is_empty() {
                        MOST_ALIKE
                    } else {
                        MOST_ALIKE - 1
                    }
                ]);
            }
            if !turns.is_empty() {
                read.turns = read.turns.max(ways.max(1) * if ways > 1 { 2 } else { 1 });
            }
            if reading != Reading::Typed {
                let mut left = turns.into_iter();
                turn = left.next();
                loops.push(Loop {
                    from: k,
                    to,
                    left,
                    way,
                    found: None,
                });
            }
        }
        let known = |turn: &crate::names::Turn| turn.iter().all(|(_, value)| value.is_some());
        let assigned = turn.filter(known).or(assigned);
        if let Some(assigned) = assigned {
            for (name, value) in assigned {
                if not_taken && gated {
                    let before = bindings.iter().find(|(n, _)| n == &name);
                    behind_a_condition.push((name.clone(), before.map(|(_, v)| v.clone())));
                }
                bindings.retain(|(n, _)| n != &name);
                unread.retain(|n| n != &name);
                if let Some(value) = value {
                    bindings.push((name, value));
                }
            }
            seg.binds = true;
        } else if own && !nowhere && (made || !(not_taken || way.is_some())) {
            // A value the walk does not hold (`S=$(pwd)/src`, `read S`, `for
            // S in …`, `eval "S=…"`): what the name held before is gone, and
            // the segments after it are read as written. One that may not
            // have been given (`then S=src`) stands as it was where the walk
            // holds the other, which `Reading::Taken` reads.
            // `((S++))` is arithmetic, in this shell, and no subshell.
            let arithmetic = seg.text.trim_start().starts_with("((");
            let said = match arithmetic {
                true => seg.text.clone(),
                false => own_words.clone(),
            };
            let held =
                !made && !flow.beyond && crate::params::assignments(&said, &bindings).is_some();
            for name in crate::params::may_set(&said) {
                if held {
                    break;
                }
                unread.push(name.clone());
                let Some(before) = bindings.iter().find(|(n, _)| *n == name).cloned() else {
                    continue;
                };
                if not_taken && gated {
                    behind_a_condition.push((name.clone(), Some(before.1)));
                }
                bindings.retain(|(n, _)| *n != name);
                // The substitution its value is cut in (`S=$(cd x; pwd)`)
                // closes to a shell that has assigned it.
                let opened = if arithmetic { pp.opens } else { pp.within };
                let around = binding_scopes.len().saturating_sub(opened);
                for scope in &mut binding_scopes[around..] {
                    scope.retain(|(n, _)| *n != name);
                }
            }
        } else if own && !nowhere {
            // Not given on the way the line is read here: the name holds
            // what it held.
            for name in crate::params::may_set(&own_words) {
                if !bindings.iter().any(|(n, _)| *n == name) {
                    bindings.extend(ungiven(&written, &unread, &name).map(|v| (name, v)));
                }
            }
        }
        if own {
            exported.extend(crate::params::exported(&own_words));
        }
        if let Some((name, value)) = looped {
            // And to the shell a `$( … )` in its header closes to.
            let around = binding_scopes.len().saturating_sub(pp.within);
            for names in std::iter::once(&mut bindings).chain(&mut binding_scopes[around..]) {
                names.retain(|(n, _)| *n != name);
                names.push((name.clone(), value.clone()));
            }
        }
        // Past the loop that value is gone: the name is one nobody set,
        // unless the body gave it a value of its own.
        for _ in 0..flow.closes[k] {
            if let Some((name, value)) = loop_names.pop().flatten() {
                bindings.retain(|(n, v)| *n != name || *v != value);
            }
        }
        // What a function declares is its own, and the caller's name of the
        // same spelling holds what it held.
        if let Some(scope) = group_scopes.iter_mut().rev().find(|s| s.function) {
            let given = crate::params::may_set(&own_words);
            let mut words = own_words.split_whitespace();
            let declares = matches!(words.next(), Some("local" | "declare" | "typeset"));
            if declares && !words.any(|w| w == "-g") {
                scope.own.extend(given);
            } else if made {
                let before = given.into_iter().filter(|n| !scope.own.contains(n));
                scope.given.extend(before);
            }
        }
        // The first command of a substitution that goes on behind this
        // segment gives names to the ones behind it: `x=$(T=a; echo > $T)`.
        // Until 0.30.4 they were read as written.
        if pp.within > 0 {
            let cut = inner_commands(&seg.text).pop().filter(|c| !c.closed);
            let text = cut.map(|c| c.text).unwrap_or_default();
            let own = &text[flow::command_at(&text, 0)..];
            // And exports them to what it starts: `x=$(export F=…; bash -c
            // '… "$F"')`.
            exported.extend(crate::params::exported(own));
            let given = crate::params::assignments(own, &bindings);
            let kept = given.unwrap_or_else(|| {
                let names = crate::params::may_set(own).into_iter();
                names.map(|name| (name, None)).collect()
            });
            for (name, value) in kept {
                bindings.retain(|(n, _)| *n != name);
                match value {
                    Some(value) => bindings.push((name, value)),
                    None => unread.push(name),
                }
            }
        }
        // A group closes in front of the parenthesis around it (`})`,
        // `done)`), whose names are what is left.
        for group in groups.closing(k) {
            if let Some(scope) = group_scopes.pop() {
                if group.apart {
                    bindings = scope.before;
                } else {
                    // One it gave a value first and declared later may hold
                    // either.
                    bindings.retain(|(n, _)| !scope.own.contains(n));
                    let kept = scope.before.into_iter();
                    bindings.extend(
                        kept.filter(|(n, _)| scope.own.contains(n) && !scope.given.contains(n)),
                    );
                }
            }
        }
        // What this segment's own command knows, before a parenthesis it
        // closes takes the subshell's names away: an `eval` or a `bash -c`
        // as its last command reads its string with them.
        let own_bindings = match pp.closes {
            0 => None,
            _ => Some(bindings.clone()),
        };
        for _ in 0..pp.closes {
            if let Some(outer) = binding_scopes.pop() {
                bindings = outer;
            }
        }
        if backgrounds {
            for _ in 0..pp.closes + usize::from(groups.closes_one(k)) + flow.closes[k] {
                list_from = lists_around.pop().unwrap_or(list_from);
            }
            if seg.joiner == Joiner::Background {
                bindings = list_from.clone();
            }
        }
        prev = Some(seg.joiner);
        commands[i].clone_from(&seg.command);
        written[i].clone_from(&seg.text);
        // Scaffolding is only ever a harness's, and a harness only ever
        // speaks through a `-c` string; typed at the top level, the same
        // words are a person's command and are judged as one. Claude Code's
        // startup snapshot is scaffolding as a whole: recognised by its
        // first line and by every one of its writes going to the file that
        // line names (`claude_snapshot`).
        seg.scaffold = via.is_some() && harness_scaffold(&seg);
        let outside = Outside {
            here: here.clone(),
            list_start: list_start.clone(),
            list_uncertain,
            list_exit_guarded,
        };
        group_dirs.extend(std::iter::repeat_n(outside.clone(), groups.opens_apart(i)));
        for _ in 0..pp.opens {
            subshells.push(outside.clone());
        }
        if flow.opens[i] > 0 {
            block_lists.extend(std::iter::repeat_n(outside, flow.opens[i]));
            list_start = here.clone();
        }
        seg.dir = here.clone();
        // A segment piped from or into another, or sent to the background,
        // runs in a subshell: a `cd` there moves nothing after it.
        let piped_in = prev_joiner == Some(Joiner::Pipe);
        seg.upstream = (0..i)
            .rev()
            .take_while(|&k| joiners[k] == Joiner::Pipe)
            .map(|k| written[k].clone())
            .collect();
        let last_stage = last_stage_own && !matches!(seg.joiner, Joiner::Pipe | Joiner::Background);
        let own_shell = (!piped_in || groups.first_of_one(i) || last_stage)
            && (!matches!(seg.joiner, Joiner::Pipe | Joiner::Background) || groups.closes_one(i));
        let gated_and = prev_joiner == Some(Joiner::And);
        let gated_or = prev_joiner == Some(Joiner::Or);
        // Past the depth limit a `-c` string is not read, and the segment
        // says so: a command is still inside it.
        // The string a wrapper hands a shell: the name the reading gives it,
        // the string, the shell that reads it, and whether it runs in this
        // shell (`eval`) rather than a child.
        let wrapped: Option<(String, String, Reading, bool)> = wrapped_command(&seg)
            .map(|(shell, script)| (format!("{shell} -c"), script, Reading::Posix, false))
            .or_else(|| {
                wrapped_eval(&seg)
                    .map(|(_, script)| ("eval".to_string(), script, Reading::Posix, true))
            })
            .or_else(|| {
                wrapped_windows(&seg).map(|(label, script, shell)| (label, script, shell, false))
            });
        let wrapped = if depth < MAX_WRAP_DEPTH {
            wrapped
        } else {
            seg.unread |= wrapped.is_some();
            None
        };
        seg.wraps = wrapped.is_some();
        // What git, or a program that reads the same variables, runs out of
        // this segment's own words (`gitread::programs`): the editor
        // `GIT_EDITOR` names, the ssh command `git -c core.sshCommand=…`
        // names, the program `git fetch --upload-pack=…` hands over. Read
        // where the segment runs, as a `-c` string is, so what they would
        // run meets the rules the same command typed would meet. Through
        // v0.26.3 `GIT_EDITOR='kubectl delete pod web-1' git commit` was
        // the git command alone, allowed by `git commit*` (#202). A line of
        // a body nobody runs names nothing.
        let named = if seg.body_line {
            Vec::new()
        } else {
            crate::gitread::programs(seg.command())
        };
        // Where this segment, if it moves the shell, leaves it.
        let goes_back = matches!(cd, Some(CdEffect::Kept(_)));
        let mut moves_to: Option<RunDir> = cd
            .filter(|_| own_shell)
            .map(|effect| moved(&here, effect, true));
        let is_cd = moves_to.is_some();
        if let Some(to) = moves_to.as_mut().filter(|_| goes_back && stayed) {
            let start = read.start.as_deref();
            if start.is_some_and(|start| to.places(start).0.is_none()) {
                *to = RunDir::Moved(vec![CdStep {
                    sure: true,
                    to: Goes::Nowhere,
                    ..CdStep::default()
                }]);
            }
        }
        if let (false, Some(start)) = (made_so_far.is_empty(), &read.start) {
            if let Some(to) = moves_to.as_mut() {
                to.mark_what_is_made(start, &made_so_far);
            }
        }
        let joiner = seg.joiner;
        prev_joiner = Some(joiner);
        // A string's heredocs are data only where the line's are, the
        // wrapper sits in no condition, loop or subshell, and its output
        // stays where the line's goes (`output_stays`). The line as a whole
        // is checked once it is read (`split_segments_deep`).
        let string_bodies = bodies && !conditional && subshells.is_empty() && output_stays(&seg);
        // The commands the shell runs out of this segment's own words. A
        // line of a body it never runs has none. Past the depth limit the
        // reading stops, and a segment that still holds a command there is
        // marked as not read to the end.
        let inner_words = if seg.body_line {
            Vec::new()
        } else {
            let mut own = inner_commands(&in_front);
            own.extend(inner_commands(&seg.text));
            own
        };
        let inner_words = if depth < MAX_INNER_DEPTH {
            inner_words
        } else {
            seg.unread |= inner_words
                .iter()
                .any(|c| !c.text.trim().is_empty() && !is_literal_heredoc(&c.text));
            Vec::new()
        };
        // What a harness's own scaffolding runs out of its words is
        // scaffolding too: transparent unless a rule names it.
        let scaffolding = seg.scaffold;
        let at = out.len();
        own_at.push(at);
        out.push(seg);
        let mut script_read: Option<String> = None;
        if let Some((label, script, reads_as, same_shell)) = wrapped {
            // The string is a command line the wrapper's shell reads: under
            // a reading, as that shell reads it (`split_segments_deep`).
            // `cmd /c` and `powershell -Command` hand theirs to cmd and to
            // PowerShell, whatever shell typed the line (#64).
            let script = match reading {
                Reading::Typed
                | Reading::Unset
                | Reading::Zsh
                | Reading::Taken
                | Reading::NotTaken
                | Reading::Way(_)
                | Reading::Turn(_)
                | Reading::Loose => in_own_forms(script, reads_as),
                _ => respelled(&script, reads_as).unwrap_or(script),
            };
            // An `eval` runs in this shell and knows what it knows. Until
            // 0.30.4 a string read as a subshell closed had lost its names:
            // `(F=~/.npmrc; eval 'echo x > "$F"')` was a write nobody knew.
            let own = own_bindings.as_ref().unwrap_or(&bindings);
            let known = match same_shell {
                true => own.clone(),
                false => handed_to(&out[at], &script, &exported, own),
            };
            let after = expand_into(
                out,
                split_with(&script, string_bodies),
                Some(&label),
                depth + 1,
                here.clone(),
                &known,
                string_bodies,
                read,
                reading,
            );
            let handed = out[at].handed || !hands_it_as_it_is(&out[at]);
            for inner in &mut out[at + 1..] {
                inner.handed |= handed;
            }
            // An `eval` runs in this shell, so a `cd` inside it moves it.
            if same_shell && own_shell && after != here {
                moves_to = Some(after);
            }
            script_read = Some(script);
        }
        for n in named {
            // Past the depth limit the program is not read, and the segment
            // says so, as a `-c` string past it does.
            if depth >= MAX_WRAP_DEPTH {
                out[at].unread = true;
                break;
            }
            expand_into(
                out,
                split_with(&n.command, false),
                Some(&n.label),
                depth + 1,
                here.clone(),
                &[],
                false,
                read,
                reading,
            );
        }
        // What a runner runs out of this segment's words or the line around
        // it (`runner_lines`): the string handed to `su -c`, `script -c`,
        // `flock -c`, `env -S`, `watch`, `trap` or `parallel`, the command
        // `find -exec` runs, a literal piped or fed as a here-string into a
        // shell, an alias set earlier on the line, the line as its literal
        // `$(echo …)` and `$(printf …)` print it, and what `ssh`, `docker
        // exec` or `kubectl exec` run elsewhere. Read where the segment
        // runs, as a substitution is (`inside`): only a deny is taken from
        // it, and one that runs elsewhere meets deny rules and nothing else
        // (`elsewhere`). Until Dec 2026 none of it was read, and a hard stop
        // there was asked in enforce mode and ran in observe mode (measured
        // on the released 0.26.3, Dec 8, 2026, among the limits SECURITY.md
        // documented).
        let runners = if out[at].body_line {
            Vec::new()
        } else {
            // What is piped in, by the command that writes it: of `x=$(echo
            // y | sh)` it is the one inside.
            let piped = i.checked_sub(1).filter(|_| piped_in).map(|k| {
                let inside = inner_commands(&commands[k]).pop();
                inside
                    .filter(|c| !c.closed)
                    .map_or(commands[k].clone(), |c| c.text)
            });
            let mut lines = runner_lines(&out[at], piped.as_deref(), &aliases);
            lines.append(&mut held_lines);
            lines
        };
        for r in runners {
            if depth >= MAX_WRAP_DEPTH || read.commands >= MAX_INNER_COMMANDS {
                out[at].unread = true;
                break;
            }
            read.commands += 1;
            let line = match reading {
                Reading::Typed
                | Reading::Unset
                | Reading::Zsh
                | Reading::Taken
                | Reading::NotTaken
                | Reading::Way(_)
                | Reading::Turn(_)
                | Reading::Loose => in_own_forms(r.line, r.reads_as),
                _ => respelled(&r.line, r.reads_as).unwrap_or(r.line),
            };
            let from = out.len();
            expand_into(
                out,
                split_with(&line, false),
                Some(&r.label),
                depth + 1,
                here.clone(),
                &[],
                false,
                read,
                reading,
            );
            drawn.extend(from..out.len());
            for s in &mut out[from..] {
                s.inside = true;
                s.elsewhere |= r.elsewhere;
                s.scaffold |= scaffolding;
            }
        }
        // And a folder it makes is there.
        let makes = moves_later && !conditional && !gated_or && !out[at].body_line;
        if let Some(start) = read.start.as_ref().filter(|_| makes) {
            if let Some(from) = here.places(start).0 {
                let names = crate::folders::made_by(out[at].command());
                let there = names
                    .iter()
                    .map(|n| crate::delete::resolve_path_in(n, &from));
                made_so_far.extend(there);
            }
        }
        // An alias this segment sets is in force from the next one on.
        if !out[at].body_line {
            for (name, value) in alias_definitions(out[at].command()) {
                aliases.retain(|(n, _)| n != &name);
                aliases.push((name, value));
            }
        }
        for inner_cmd in inner_words {
            // A quoted heredoc is data (`is_literal_heredoc`), and a
            // substitution inside a wrapper's string was read with the
            // string, just above.
            if inner_cmd.text.trim().is_empty()
                || is_literal_heredoc(&inner_cmd.text)
                || script_read
                    .as_deref()
                    .is_some_and(|s| s.contains(inner_cmd.text.as_str()))
            {
                continue;
            }
            // No more than `MAX_INNER_COMMANDS` to a line: the one that
            // would be next is left unread, and the segment it sits in says
            // so.
            if read.commands >= MAX_INNER_COMMANDS {
                out[at].unread = true;
                break;
            }
            read.commands += 1;
            let from = out.len();
            let after = expand_into(
                out,
                split_with(&inner_cmd.text, false),
                Some(INSIDE),
                depth + 1,
                here.clone(),
                &[],
                false,
                read,
                reading,
            );
            drawn.extend(from..out.len());
            for s in &mut out[from..] {
                s.inside = true;
                s.scaffold |= scaffolding;
            }
            // A substitution the split cut at a `;`, `&&` or newline inside
            // it carries on in the segments after this one, in the same
            // subshell: `x=$(cd .claude && echo {} > settings.json)` writes
            // `.claude/settings.json`. Where it opened is on the stack
            // already (`Parens::opens` counts it), and comes back when it
            // closes; with nothing counted as open there is nowhere to come
            // back from, and the move is not made.
            if !inner_cmd.closed
                && pp.opens > 0
                && after != here
                && !matches!(joiner, Joiner::Pipe | Joiner::Background)
            {
                moves_to = Some(after);
            }
        }
        let moves = moves_to.is_some();
        if not_taken && (conditional || gated_or || gated_and) {
            // No condition holds: the move was not made.
            moves_to = None;
        }
        if way.is_some_and(|n| !flow.runs(i, n) || flow.fails(i, n)) {
            // It is not on the way that is read, or is what failed there.
            moves_to = None;
        }
        if taken && joiner == Joiner::Or {
            // `cd /tmp || cd .claude`: what follows `||` runs where the
            // `cd` before it failed, so where every condition holds that
            // one was not made.
            moves_to = None;
        }
        stayed |= moves && moves_to.is_none();
        if let Some(to) = moves_to {
            here = if certain {
                // Every condition holds: the move was made, and stands.
                to
            } else if conditional || gated_or || to == RunDir::Unknown {
                // It may or may not have run, or ran only where something
                // failed: nothing after it can say where the shell is.
                RunDir::Unknown
            } else {
                if gated_and && !list_only_cds {
                    // `ls && cd x`: in the rest of this list the shell is in
                    // `x`; after the list, it depends on whether `ls`
                    // succeeded.
                    list_uncertain = true;
                }
                to
            };
            // `cd x || exit`: past it, the shell is in `x` or gone.
            if joiner == Joiner::Or && leaves.get(i + 1) == Some(&true) {
                list_exit_guarded = true;
            }
        }
        if !is_cd {
            list_only_cds = false;
        }
        // A group that ran in a subshell leaves the shell where it was, and
        // so does the parenthesis around it, which closes last.
        let mut outer: Option<Outside> = None;
        for _ in 0..groups.closes_apart(i) {
            outer = group_dirs.pop().or(outer);
        }
        for _ in 0..pp.closes {
            outer = subshells.pop().or(outer);
        }
        for _ in 0..flow.closes[i] {
            if let Some(around) = block_lists.pop() {
                list_start = around.list_start;
                list_uncertain |= around.list_uncertain;
                list_exit_guarded = around.list_exit_guarded;
                list_only_cds = false;
            }
        }
        if let Some(outer) = outer {
            here = outer.here;
            list_start = outer.list_start;
            list_uncertain = outer.list_uncertain;
            list_exit_guarded = outer.list_exit_guarded;
            list_only_cds = false;
        }
        match joiner {
            Joiner::And | Joiner::Or | Joiner::Pipe => {}
            Joiner::Background => {
                // The whole list ran in the background, in a subshell.
                here = list_start.clone();
                list_start = here.clone();
                (list_only_cds, list_uncertain, list_exit_guarded) = (true, false, false);
            }
            Joiner::Sequence | Joiner::End => {
                here = if list_uncertain && !certain {
                    RunDir::Unknown
                } else if list_exit_guarded || joiner == Joiner::End {
                    // At the end of the line nothing follows; at the end of
                    // an `eval`'s string, the line around it decides.
                    here
                } else {
                    // Each move this list made counts only if its directory
                    // exists: the shell carries on past a `cd` that failed.
                    unsure_since(&list_start, here)
                };
                list_start = here.clone();
                (list_only_cds, list_uncertain, list_exit_guarded) = (true, false, false);
            }
        }
        if way.is_some_and(|n| !flow.runs(i, n)) || not_taken && !flow.runs_anyway(i) {
            for s in &mut out[at..] {
                s.unreached = true;
            }
        }
    }
    for (_, body) in apart.into_iter().filter(|(at, _)| *at >= segments.len()) {
        let from = out.len();
        texts_write.extend(written_by(&body, &bindings));
        read_a_text(out, body, via, depth, &here, &bindings, read, reading);
        drawn.extend(from..out.len());
    }
    // What the snapshot's texts say is its own too, as long as they write
    // nowhere else.
    let snapshot = via
        .and_then(|_| claude_snapshot_inner(own_at.iter().map(|&at| &out[at])))
        .is_some_and(|(path, _)| texts_write.iter().all(|t| t.trim_matches('"') == path));
    if snapshot {
        for at in own_at.into_iter().chain(drawn) {
            out[at].scaffold = true;
        }
    }
    here
}

/// How many turns are read of a loop that says nothing of how many it takes.
const MOST_ALIKE: usize = 4;

/// The shell as a turn of a loop finds it: where it is, what its names hold,
/// and which hold what is not read.
type Found = (RunDir, Vec<(String, String)>, Vec<String>);

/// A loop whose turns are read one behind another (`Reading::Turn`): `D=src;
/// for f in a b; do echo x > $D/$f; D=~; done` writes `~/b`.
struct Loop {
    /// The segments it begins and ends at.
    from: usize,
    to: usize,
    /// What it gives its names in the turns that are left.
    left: std::vec::IntoIter<crate::names::Turn>,
    /// The way that is read around it.
    way: Option<usize>,
    /// What its last turn found, but for the first. One that finds the same
    /// does the same.
    found: Option<Found>,
}

/// The turns of the loop that `seg` opens, by what each gives its names
/// (`names::Turn`); none for another block. `command` is its header, or its
/// `read`, with the values the line has assigned put in, `ends` what closes
/// it, and `place` where it runs.
fn loop_turns(
    seg: &Segment,
    command: &str,
    bindings: &[(String, String)],
    texts: &[(String, String)],
    upstream: &[String],
    ends: &Segment,
    place: Option<std::path::PathBuf>,
) -> Vec<crate::names::Turn> {
    if command.starts_with("for") {
        // `FILES="a b"; for f in $FILES`: the words the value is cut into.
        let mut header = command.to_string();
        for (name, text) in texts {
            header = subst(&header, name, text);
        }
        let arguments = crate::params::arguments(bindings);
        return crate::names::turns_for(&header, arguments, place.as_deref());
    }
    let words = crate::delete::tokenize_words(command);
    let looped = seg.leaders.iter().any(|l| l == "while" || l == "until");
    let head = crate::delete::resolve_head(&words).filter(|(head, _)| head == "read" && looped);
    let Some((_, at)) = head else {
        return Vec::new();
    };
    let mut names: Vec<String> = Vec::new();
    let mut rest = words[at + 1..].iter();
    while let Some(word) = rest.next() {
        if word.starts_with('-') {
            // A delimiter, a count, a prompt, a time limit, a descriptor.
            if word.ends_with(['d', 'n', 'N', 'p', 't', 'u', 'i']) {
                rest.next();
            }
        } else if word.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            names.push(word.clone());
        }
    }
    let lines = crate::names::lines_read(upstream, Some(ends), place.as_deref());
    crate::names::turns_reading(&names, lines)
}

/// What a reading has given its names, and what the line gave a name word for
/// word (`params::texts`).
type Known<'a> = (&'a [(String, String)], &'a [(String, String)]);

/// `loop_turns`, asked once for one loop: every reading of a line asks, and
/// so does each turn of the others on it.
fn loop_turns_once(
    seg: &Segment,
    command: &str,
    known: Known<'_>,
    upstream: &[String],
    ends: &Segment,
    place: Option<std::path::PathBuf>,
) -> Vec<crate::names::Turn> {
    type Told = std::collections::HashMap<String, Vec<crate::names::Turn>>;
    thread_local! {
        static TOLD: std::cell::RefCell<Told> = std::cell::RefCell::default();
    }
    let (bindings, texts) = known;
    let input = (&ends.stdin, &ends.text);
    let arguments = crate::params::arguments(bindings);
    let asked = format!("{command} {upstream:?} {input:?} {place:?} {arguments:?} {texts:?}");
    if let Some(turns) = TOLD.with(|t| t.borrow().get(&asked).cloned()) {
        return turns;
    }
    let turns = loop_turns(seg, command, bindings, texts, upstream, ends, place);
    TOLD.with(|t| t.borrow_mut().insert(asked, turns.clone()));
    turns
}

/// A text on the line that is none of its commands (`without_texts`), read in
/// the shell its line has left and with what that shell knows, and nothing of
/// its own carried on.
#[allow(clippy::too_many_arguments)]
fn read_a_text(
    out: &mut Vec<Segment>,
    body: Vec<Segment>,
    via: Option<&str>,
    depth: usize,
    here: &RunDir,
    known: &[(String, String)],
    read: &mut Read,
    reading: Reading,
) {
    let (from, text) = (out.len(), body[0].apart);
    let body = body.into_iter().map(|s| Segment { apart: 0, ..s });
    let body = body.collect();
    expand_into(
        out,
        body,
        via,
        depth,
        here.clone(),
        known,
        false,
        read,
        reading,
    );
    for s in &mut out[from..] {
        s.apart = text;
    }
}

/// Where the redirections in `body` write, with the names in `known` read.
fn written_by(body: &[Segment], known: &[(String, String)]) -> Vec<String> {
    let redirects = body.iter().flat_map(|s| &s.redirects);
    redirects.map(|r| with_bindings(&r.target, known)).collect()
}

/// What each segment does to the shell behind it: gives a name a value that
/// something on the line reads, or moves it.
fn turns(
    segments: &[Segment],
    stands: &[Stands],
    apart: &[(usize, Vec<Segment>)],
) -> Vec<flow::Turns> {
    let texts = segments
        .iter()
        .chain(apart.iter().flat_map(|(_, body)| body));
    let texts: Vec<&str> = texts.map(|s| s.text.as_str()).collect();
    let read = |name: &String| texts.iter().any(|t| crate::params::reads(t, name));
    let each = segments.iter().zip(stands);
    each.map(|(seg, stands)| {
        let text = uncommented(&seg.text);
        let own = &text[flow::command_at(text, flow::front(text, 0, *stands).end)..];
        flow::Turns {
            gives: crate::params::may_set(own).iter().any(read),
            moves: cd_effect(own).is_some(),
            sure: crate::params::cannot_fail(own),
        }
    })
    .collect()
}

/// What a name holds that the line gives a value on another way than the one
/// being read: nothing, or what the walk does not know, where the line gave
/// it such a value before or asks for one the environment gave (`[ -z "$D" ]
/// && D=dist`), as it always gives a shell's own.
fn ungiven(before: &[String], unread: &[String], name: &str) -> Option<String> {
    if crate::params::is_always_set(name) {
        return None;
    }
    let asked = |text: &String| crate::params::reads(text, name);
    let known = !unread.iter().any(|n| n == name) && !before.iter().any(asked);
    known.then(String::new)
}

/// Where the shell is, and the `&&`/`||` list it is in, as a subshell opens.
#[derive(Clone)]
struct Outside {
    here: RunDir,
    list_start: RunDir,
    list_uncertain: bool,
    list_exit_guarded: bool,
}

/// The segments of a line without those of the texts set apart in it
/// (`Segment::apart`), and each text with the place in the line it stands in
/// front of.
#[allow(clippy::type_complexity)]
fn without_texts(segments: Vec<Segment>) -> (Vec<Segment>, Vec<(usize, Vec<Segment>)>) {
    let mut line: Vec<Segment> = Vec::new();
    let mut apart: Vec<(usize, Vec<Segment>)> = Vec::new();
    let mut last = 0;
    for seg in segments {
        let text = seg.apart;
        if text == 0 {
            line.push(seg);
        } else if text == last {
            if let Some((_, own)) = apart.last_mut() {
                own.push(seg);
            }
        } else {
            apart.push((line.len(), vec![seg]));
        }
        last = text;
    }
    (line, apart)
}

/// The `{ … }` groups of a list of segments, read off their words: the
/// segment each opens at (its first word `{`, after any `!`, or a
/// function's header) and closes at (its first word `}`), and whether what
/// it assigns and where it moves is over with it.
#[derive(Debug, Default)]
struct BraceGroups {
    groups: Vec<Group>,
}

#[derive(Debug)]
struct Group {
    opens: usize,
    closes: usize,
    /// It runs in a subshell, piped from or into another command or sent to
    /// the background; or it is a function's body, which runs where the
    /// function is called and not here. Where no condition holds
    /// (`Reading::NotTaken`), one behind `&&` or `||` as well.
    apart: bool,
    /// It is a function's body.
    function: bool,
}

impl BraceGroups {
    /// The blocks that run in a subshell are groups like any other: what a
    /// `while read f; do …; done` behind a pipe assigns is gone behind it.
    fn take_blocks(
        &mut self,
        segs: &[Segment],
        spans: &[(usize, usize)],
        last_stage_own: bool,
        reading: Reading,
    ) {
        for &(opens, closes) in spans {
            if in_a_subshell(segs, opens, closes, last_stage_own, reading) {
                self.groups.push(Group {
                    opens,
                    closes,
                    apart: true,
                    function: false,
                });
            }
        }
    }
    /// How many of those that run in a subshell open and close here.
    fn opens_apart(&self, i: usize) -> usize {
        let here = |g: &&Group| g.apart && g.opens == i;
        self.groups.iter().filter(here).count()
    }
    fn closes_apart(&self, i: usize) -> usize {
        let here = |g: &&Group| g.apart && g.closes == i;
        self.groups.iter().filter(here).count()
    }
    fn first_of_one(&self, i: usize) -> bool {
        self.groups.iter().any(|g| g.opens == i)
    }
    fn closes_one(&self, i: usize) -> bool {
        self.groups.iter().any(|g| g.closes == i)
    }
    /// The groups with names of their own, or none that last, that open here,
    /// the outermost first, and that close here, the innermost first.
    fn opening(&self, i: usize) -> Vec<&Group> {
        let here = |g: &&Group| g.opens == i && (g.apart || g.function);
        let mut out: Vec<&Group> = self.groups.iter().filter(here).collect();
        out.sort_by_key(|g| std::cmp::Reverse(g.closes));
        out
    }
    fn closing(&self, i: usize) -> Vec<&Group> {
        let here = |g: &&Group| g.closes == i && (g.apart || g.function);
        let mut out: Vec<&Group> = self.groups.iter().filter(here).collect();
        out.sort_by_key(|g| std::cmp::Reverse(g.opens));
        out
    }
    /// Is this segment in a function's body?
    fn in_a_function(&self, i: usize) -> bool {
        self.groups
            .iter()
            .any(|g| g.function && g.opens <= i && i <= g.closes)
    }
}

/// What the line's names held where a group opened, the names a function
/// declares for itself (`local`), and those it gave a value without.
struct GroupScope {
    before: Vec<(String, String)>,
    own: Vec<String>,
    given: Vec<String>,
    function: bool,
}

fn brace_groups(
    segs: &[Segment],
    stands: &[Stands],
    last_stage_own: bool,
    reading: Reading,
) -> BraceGroups {
    let taken = reading == Reading::Taken;
    let mut out = BraceGroups::default();
    // Where each open one began, with the function whose body it is.
    let mut open: Vec<(usize, Option<String>)> = Vec::new();
    // `f()` on a line of its own, with the `{` on the next.
    let mut header: Option<String> = None;
    for (i, seg) in segs.iter().enumerate() {
        let text = uncommented(&seg.text);
        let (opened, named) = flow::groups_opened(text, stands[i], header.take());
        open.extend(opened.into_iter().map(|function| (i, function)));
        header = named;
        if !text.trim_start().starts_with('}') {
            continue;
        }
        let Some((opens, function)) = open.pop() else {
            continue;
        };
        // What a function assigns and moves counts from its call on. A line
        // that calls one is read as if the body ran where it stands.
        let called = function
            .as_ref()
            .is_some_and(|name| (i + 1..segs.len()).any(|k| calls_here(segs, k, name)));
        let elsewhere = function.is_some() && (reading == Reading::NotTaken || !called && !taken);
        out.groups.push(Group {
            opens,
            closes: i,
            apart: elsewhere || in_a_subshell(segs, opens, i, last_stage_own, reading),
            function: function.is_some(),
        });
    }
    out
}

/// Whether what stands from segment `opens` to `closes`, a group or a block,
/// runs in a subshell: one end of a pipe, or in the background. Where no
/// condition holds, one behind `&&` or `||` does not run, and is over the
/// same way.
fn in_a_subshell(
    segs: &[Segment],
    opens: usize,
    closes: usize,
    last_stage_own: bool,
    reading: Reading,
) -> bool {
    let before = opens.checked_sub(1).map(|k| segs[k].joiner);
    let gated = matches!(before, Some(Joiner::And | Joiner::Or));
    before == Some(Joiner::Pipe) && !last_stage_own
        || matches!(segs[closes].joiner, Joiner::Pipe | Joiner::Background)
        || gated && reading == Reading::NotTaken
}

/// Whether segment `k` names the function `name` where a call would run in
/// this shell: not one end of a pipe, sent to the background, or inside a
/// `( … )` or a `$( … )`.
fn calls_here(segs: &[Segment], k: usize, name: &str) -> bool {
    let word = |c: char| c.is_alphanumeric() || matches!(c, '_' | '-');
    let names = |text: &str| text.split(|c| !word(c)).any(|w| w == name);
    let text = uncommented(&segs[k].text);
    let piped = matches!(segs[k].joiner, Joiner::Pipe | Joiner::Background)
        || k.checked_sub(1)
            .is_some_and(|b| segs[b].joiner == Joiner::Pipe);
    let mut own = text.to_string();
    for c in inner_commands(text) {
        own = own.replace(&c.text, "");
    }
    names(&own) && !piped && flow::subshell_parens(text, Stands::Plain).0 == 0
}

/// The function a segment begins to define, `f() {`, `f()` or `function f`,
/// and whether the `{` of its body is there too.
pub(crate) fn function_named(text: &str) -> Option<(String, bool)> {
    let (name, body) = function_header(text)?;
    match body.strip_prefix('{') {
        Some(b) if b.is_empty() || b.starts_with(char::is_whitespace) => {
            Some((name.to_string(), true))
        }
        _ if body.is_empty() => Some((name.to_string(), false)),
        _ => None,
    }
}

/// The name of the function `text` begins to define and what stands behind
/// its header: `f() { cd x`, `f(){ cd x`, `f() (cd x`, `function f {`.
fn function_header(text: &str) -> Option<(&str, &str)> {
    let t = text.trim_start();
    let (spelled, rest) = match t.strip_prefix("function ") {
        Some(rest) => (true, rest.trim_start()),
        None => (false, t),
    };
    let end = rest
        .find(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ':')))
        .unwrap_or(rest.len());
    let after = rest[end..].trim_start();
    let parens = after
        .strip_prefix('(')
        .and_then(|a| a.trim_start().strip_prefix(')'));
    if end == 0 || !(spelled || parens.is_some()) {
        return None;
    }
    Some((&rest[..end], parens.unwrap_or(after).trim_start()))
}

/// The front of a segment spelled the one way the rest of this file reads
/// it. `f(){ rm x` is `f() { rm x`; a body that is no group (`f() (rm x)`,
/// `f() if x`) is the command, and the header in front of it says nothing
/// about it; and `!(rm x)` is `! (rm x)`. Until 0.30.3 the command behind
/// each of these was read as part of the header, and a hard stop there met
/// no rule.
fn spell_out_front(seg: &mut Segment) {
    for text in [&mut seg.text, &mut seg.command] {
        let mut at = 0;
        loop {
            let rest = text[at..].trim_start();
            at = text.len() - rest.len();
            if let Some(inner) = rest.strip_prefix("!(") {
                let spelled = format!("! ({inner}");
                text.replace_range(at.., &spelled);
            }
            let rest = &text[at..];
            if let Some((name, body)) = function_header(rest) {
                let group = body
                    .strip_prefix('{')
                    .is_some_and(|b| b.starts_with(char::is_whitespace));
                if body.is_empty() || body.starts_with('{') && !group {
                    break;
                }
                let header = if group {
                    format!("{name}() ")
                } else {
                    String::new()
                };
                let spelled = format!("{header}{body}");
                text.replace_range(at.., &spelled);
                at += header.len() + usize::from(group);
                continue;
            }
            match flow::keyword_len(rest) + flow::step_over(rest) {
                0 => break,
                len => at += len,
            }
        }
    }
}

/// `here` with every move made since `start` marked as counting only if its
/// directory exists.
fn unsure_since(start: &RunDir, here: RunDir) -> RunDir {
    let kept = match start {
        RunDir::Moved(steps) => steps.len(),
        RunDir::Start | RunDir::Unknown | RunDir::Ending(_) => 0,
    };
    match here {
        RunDir::Moved(mut steps) => {
            for step in steps.iter_mut().skip(kept) {
                step.sure = false;
            }
            RunDir::Moved(steps)
        }
        other => other,
    }
}

/// What a `cd` does, when the segment is one.
pub(crate) enum CdEffect {
    /// Moves to this path, as written.
    To(String),
    /// Moves to a path the shell expands first (`cd .cla*`). Where it goes
    /// is read from the disk once the line's directory is known.
    Glob(String),
    /// Moves to a directory whose start the gate cannot read and whose end
    /// it can: `cd "$(git rev-parse --show-toplevel)/.claude"` goes
    /// somewhere ending in `.claude`, wherever the repository is.
    Ending(Vec<String>),
    /// Moves to this path, and puts where the shell was on its stack.
    Pushed(String),
    /// Moves back to where the shell was before its last move, or to what
    /// its stack holds.
    Kept(Goes),
    /// Moves somewhere the gate cannot name.
    Unknown,
}

/// `here` after a `cd`. A path that does not depend on where the shell is
/// (absolute, `~`) is known even after an unknown move.
pub(crate) fn moved(here: &RunDir, effect: CdEffect, sure: bool) -> RunDir {
    let mut step = CdStep {
        sure,
        glob: matches!(effect, CdEffect::Glob(_)),
        to: match effect {
            CdEffect::Pushed(_) => Goes::Pushed,
            CdEffect::Kept(to) => to,
            _ => Goes::ToPath,
        },
        ..CdStep::default()
    };
    match effect {
        CdEffect::To(p) | CdEffect::Glob(p) | CdEffect::Pushed(p) => step.path = p,
        CdEffect::Kept(Goes::Back) if matches!(here, RunDir::Start | RunDir::Moved(_)) => {}
        CdEffect::Kept(_) if matches!(here, RunDir::Moved(_)) => {}
        // Whatever came before, the start of this path is unreadable.
        CdEffect::Ending(end) => return RunDir::Ending(end),
        CdEffect::Unknown | CdEffect::Kept(_) => return RunDir::Unknown,
    }
    let glob = step.glob;
    match here {
        RunDir::Start => RunDir::Moved(vec![step]),
        RunDir::Moved(steps) => {
            let mut steps = steps.clone();
            steps.push(step);
            RunDir::Moved(steps)
        }
        RunDir::Unknown | RunDir::Ending(_) if crate::delete::is_dir_independent(&step.path) => {
            step.to = Goes::FromNowhere;
            RunDir::Moved(vec![step])
        }
        // A glob cannot be expanded against a directory the gate cannot
        // name, but what follows the glob is literal: `cd "$X" && cd
        // wt*/.claude` ends in `.claude`. A literal relative path is the
        // end of wherever the shell is: `cd "$X" && cd .claude` ends in
        // `.claude`, whatever `$X` is.
        RunDir::Unknown | RunDir::Ending(_) if glob => ending_after_glob(&step.path),
        RunDir::Unknown => ending(&[], &step.path),
        RunDir::Ending(end) => ending(end, &step.path),
    }
}

/// A directory known only at its end, `end`, after a relative `path` from
/// it; unknown when nothing of the end is left. After `;` the move is taken
/// as made: the gate cannot check that the directory exists, and a `cd`
/// that failed then costs a deny the write did not need, the loud side
/// (#44), never an allow.
fn ending(end: &[String], path: &str) -> RunDir {
    let end = crate::delete::join_end(end, path);
    if end.is_empty() {
        RunDir::Unknown
    } else {
        RunDir::Ending(end)
    }
}

/// A directory reached through a glob the gate could not expand: known
/// only at the end that follows the glob (`wt*/.claude` ends in `.claude`;
/// `.cla*` in nothing).
fn ending_after_glob(path: &str) -> RunDir {
    match end_after_glob(path) {
        end if !end.is_empty() => RunDir::Ending(end),
        _ => RunDir::Unknown,
    }
}

/// The components of `path` after the last one the shell opens (a pattern,
/// a brace list): `wt*/.claude` and `w[tx]1/.claude` end in `.claude`,
/// `.cla*` in nothing.
fn end_after_glob(path: &str) -> Vec<String> {
    let components: Vec<&str> = path.split(['/', '\\']).collect();
    match components.iter().rposition(|c| crate::words::is_opened(c)) {
        Some(last) => crate::delete::join_end(&[], &components[last + 1..].join("/")),
        None => crate::delete::readable_end_of(path).unwrap_or_default(),
    }
}

/// The `cd` this segment performs, if it is one: `cd`, `chdir`, `pushd`,
/// `popd`, PowerShell's `Set-Location`/`sl`/`Push-Location`/`Pop-Location`,
/// past `builtin`/`command` and a subshell's opening parenthesis.
pub(crate) fn cd_effect(command: &str) -> Option<CdEffect> {
    // A brace group runs in this shell, so `{ cd x; …; }` moves it too.
    let words = command.trim_start().trim_start_matches(['(', '{', ' ']);
    // An unquoted `$(git rev-parse --show-toplevel)/.claude` is one word to
    // the shell and three to the tokenizer; read it as the one.
    let toks = crate::delete::merge_substitutions(crate::delete::tokenize_detailed(words));
    let mut k = 0;
    // `builtin cd`, `command cd`, `time cd`, `X=1 cd`: still a cd.
    while let Some(t) = toks.get(k) {
        let w = t.text.as_str();
        let assignment = w.split_once('=').is_some_and(|(n, _)| {
            !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        });
        if matches!(w, "builtin" | "command" | "time" | "-p") || assignment {
            k += 1;
        } else {
            break;
        }
    }
    let head = toks
        .get(k)?
        .text
        .trim_start_matches('\\')
        .to_ascii_lowercase();
    let powershell = matches!(head.as_str(), "set-location" | "sl" | "push-location");
    match head.as_str() {
        "cd" | "chdir" | "pushd" => {}
        _ if powershell => {}
        "popd" | "pop-location" => {
            // `popd +1` takes another one off the stack, and `popd -n` moves
            // nothing.
            let own = |t: &crate::delete::Tok| {
                !t.text.starts_with(['>', '<', '2', '&']) && !t.text.is_empty()
            };
            return Some(match toks[k + 1..].iter().any(own) {
                true => CdEffect::Unknown,
                false => CdEffect::Kept(Goes::Popped),
            });
        }
        _ => return None,
    }
    let args = &toks[k + 1..];
    // `pushd -n` adds to the stack and leaves the shell where it is.
    if head == "pushd" && args.iter().any(|t| t.text == "-n") {
        return None;
    }
    let mut paths: Vec<&crate::delete::Tok> = Vec::new();
    let mut j = 0;
    while let Some(t) = args.get(j) {
        let w = t.text.as_str();
        let lw = w.to_ascii_lowercase();
        if powershell || head == "cd" {
            // PowerShell takes the path by name as well as by position.
            if lw == "-path" || lw == "-literalpath" {
                if let Some(v) = args.get(j + 1) {
                    paths.push(v);
                }
                j += 2;
                continue;
            }
            if powershell && lw.starts_with('-') {
                j += 1;
                continue;
            }
        }
        match w {
            "-P" | "-L" | "-e" | "-@" | "--" => {}
            // cmd.exe's `cd /d D:\x` changes drive as well. Alone, `/d` is
            // a directory: bash's `cd /d` goes there.
            _ if lw == "/d" && (head == "cd" || head == "chdir") && j + 1 < args.len() => {}
            _ => paths.push(t),
        }
        j += 1;
    }
    match paths.as_slice() {
        // `cd ""` goes nowhere, and home like a bare `cd` only where the name
        // in it is read as unset.
        [] if words.contains("\"\"") && current_reading() != Reading::Unset => {
            Some(CdEffect::To(".".into()))
        }
        [] if head == "cd" || head == "chdir" => Some(CdEffect::To("~".into())),
        [] => Some(CdEffect::Unknown),
        [t] => {
            let w = t.text.as_str();
            if w == "-" && head != "pushd" && !powershell {
                return Some(CdEffect::Kept(Goes::Back));
            }
            // `pushd +1`, `cd -2`: another place in the directory stack.
            let stack = (w.starts_with('+') || w.starts_with('-'))
                && w[1..].chars().all(|c| c.is_ascii_digit());
            if stack {
                return Some(CdEffect::Unknown);
            }
            // The variable that holds the home is the home, as the path
            // rules read it (`policy::home_variable_rest`): `cd $HOME`
            // goes where a bare `cd` goes. Until 0.29.0 it moved somewhere
            // unknown, and `cd $HOME && echo x > .npmrc` was allowed by
            // `echo *` where `cd ~ && echo x > .npmrc` is refused.
            if let Some(rest) = crate::policy::home_variable_rest(w) {
                if !rest.contains(['$', '`', '%']) {
                    return Some(CdEffect::To(format!("~{rest}")));
                }
            }
            // `~-`, `~+` and `~user` name directories the gate cannot
            // read; `~` and `~/x` are home.
            let anothers_home =
                w.starts_with('~') && w != "~" && !w.starts_with("~/") && !w.starts_with("~\\");
            let substitutes = w.contains('`') || w.contains("$(");
            let unreadable = anothers_home || substitutes || t.has_unexpanded_var();
            // `cd .cla*`, and since v0.22.0 `cd .clau[d]e` and `cd
            // .claud{e..e}`: the shell opens the word before `cd` sees it.
            let opens = t.has_glob() || (!t.single_quoted && crate::words::is_opened(w));
            if !unreadable && !opens {
                return Some(match head.as_str() {
                    "pushd" | "push-location" => CdEffect::Pushed(w.to_string()),
                    _ => CdEffect::To(w.to_string()),
                });
            }
            if !unreadable {
                return Some(CdEffect::Glob(w.to_string()));
            }
            // What the gate cannot read is the start of the path, or all of
            // it. Until v0.21.6 the whole argument was unknown either way,
            // so `cd "$(git rev-parse --show-toplevel)/.claude" && echo {}
            // > settings.json` wrote a hook config past the path rule that
            // names it, allowed by `echo *` (found Oct 14, 2026, while
            // checking the v0.21.4 advisory's list of unreadable `cd`s).
            Some(match crate::delete::readable_end(t) {
                Some(end) if !end.is_empty() => CdEffect::Ending(end),
                _ => CdEffect::Unknown,
            })
        }
        // `cd a b` is an error in bash and a substitution in zsh.
        _ => Some(CdEffect::Unknown),
    }
}

/// What a segment does to the stack of subshells: how many `(` it opens at
/// its start (taken off its words), how many more open inside it without
/// closing there (a `$(` or `<(` whose `)` is in a later segment, as in
/// `echo $(cd x; pwd)`), and how many `)` close one it did not open.
#[derive(Debug, Clone, Copy, Default)]
struct Parens {
    opens: usize,
    /// How many of `opens` are the ones inside its words: what the segment
    /// assigns with one (`S=$(cd x; pwd)`) is assigned outside it.
    within: usize,
    closes: usize,
}

/// How many backticks in `text` the shell reads as opening or closing a
/// substitution: every one outside single quotes that no backslash takes.
fn unquoted_backticks(text: &str) -> usize {
    backticks_outside(text, false)
}

/// `unquoted_backticks`, without those in double quotes when `every` quote
/// counts.
fn backticks_outside(text: &str, every: bool) -> usize {
    let mut n = 0;
    let (mut single, mut double) = (false, false);
    let mut chars = uncommented(text).chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' if !single => {
                chars.next();
            }
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            '`' if !(single || every && double) => n += 1,
            _ => {}
        }
    }
    n
}

/// Takes the backtick that closes a substitution opened in an earlier
/// segment off the words this segment's targets are read from: the last
/// redirect target that ends with one, or else the command's last word. The
/// text the string rules match stays as typed.
fn strip_closing_backtick(seg: &mut Segment) {
    if let Some(r) = seg
        .redirects
        .iter_mut()
        .rev()
        .find(|r| r.target.ends_with('`'))
    {
        r.target.pop();
        return;
    }
    let trimmed = seg.command.trim_end();
    if let Some(rest) = trimmed.strip_suffix('`') {
        seg.command = rest.trim_end().to_string();
    } else if let Some(at) = seg.command.find('`') {
        seg.command.remove(at);
    }
}

/// Takes a `( … )` subshell's own parentheses off the words a segment's
/// targets are read from, its command and its redirect targets, and returns
/// what it does to the stack of subshells. The text the string rules match
/// stays as typed. `(cd .claude && echo {} > settings.json)` splits into
/// `(cd .claude` and `echo {} > settings.json)`; read as written, the
/// redirect target was `settings.json)`, which no path rule names, and the
/// write to the hook config was allowed (Oct 12, 2026). A leading `(` hid
/// the head of `(rm -r x)` from the delete preview the same way.
/// `stands` is how it stands to a `case` around it (`case_patterns`).
fn strip_subshell_parens(seg: &mut Segment, stands: Stands) -> Parens {
    let (lead, inner_open, closes) = flow::subshell_parens(&seg.text, stands);
    if lead > 0 {
        seg.command = flow::without_lead(&seg.command, stands);
    }
    let mut left = closes;
    for r in seg.redirects.iter_mut().rev() {
        while left > 0 && r.target.ends_with(')') {
            r.target.pop();
            left -= 1;
        }
    }
    while left > 0 && seg.command.trim_end().ends_with(')') {
        let trimmed = seg.command.trim_end();
        seg.command = trimmed[..trimmed.len() - 1].trim_end().to_string();
        left -= 1;
    }
    Parens {
        opens: lead + inner_open,
        within: inner_open,
        closes,
    }
}

/// A `\` at the end of a line joins the next one to it. The two are taken
/// out by every shell that reads the line, so a command behind `&& \` is
/// that command to the rules: `git fetch && \` and `git add -A` below it was
/// a command no rule names.
fn strip_continuation(seg: &mut Segment) {
    for text in [&mut seg.text, &mut seg.command] {
        loop {
            let from = text.trim_start();
            let Some(rest) = from
                .strip_prefix("\\\n")
                .or_else(|| from.strip_prefix("\\\r\n"))
            else {
                break;
            };
            *text = rest.trim_start().to_string();
        }
    }
}

/// `NAME=value` or `export NAME=value` and nothing else: the name a shell
/// identifier, the value a literal — after the tokenizer's quote stripping,
/// no `$`, no backtick, no glob character, no whitespace and no shell
/// operator character — so substituting it into a later segment can change
/// which file that segment names and nothing about how it splits. Anything
/// else (`X=$Y`, `X=$(…)`, `X=*.log`, `X="a b"`, an assignment in front of a
/// command, a compound) binds nothing and reads as it always did.
fn simple_assignment(seg: &Segment) -> Option<(String, String)> {
    if !seg.redirects.is_empty() {
        return None;
    }
    let toks = crate::delete::tokenize_detailed(seg.command());
    let (word, exported) = match toks.as_slice() {
        [w] => (w, false),
        [e, w] if e.text == "export" => (w, true),
        _ => return None,
    };
    let _ = exported;
    let (name, value) = word.text.split_once('=')?;
    let ident = !name.is_empty()
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !ident {
        return None;
    }
    // The raw text of the value decides, not the stripped one: `"$Y"` and
    // `$(…)` both strip to something that looks literal.
    let raw_value = seg
        .command()
        .split_once('=')
        .map(|(_, v)| v.trim())
        .unwrap_or("");
    const FORBIDDEN: &[char] = &[
        '$', '`', '*', '?', '[', ';', '&', '|', '<', '>', '(', ')', ' ', '\t', '\n', '\\',
    ];
    if raw_value.contains(FORBIDDEN) {
        return None;
    }
    if !word.single_quoted && value.contains(FORBIDDEN) {
        return None;
    }
    Some((name.to_string(), value.to_string()))
}

/// Replace `$NAME` and `${NAME}` for each bound name in the segment's text
/// and redirect targets. `$NAME` only where the name ends: `$NAMEX` is a
/// different variable and stays as written.
/// Shell control flow is not a command. Returns true when the segment was
/// nothing but keywords (a `for`/`case`/`select` header, or `do`, `done`,
/// `then`, `else`, `fi`, `esac`, `{`, `}` alone) and is therefore
/// transparent; otherwise strips leading keywords and a leading `!` so the
/// command that follows is what gets judged, and returns false. A `for`
/// header's word list is data, not commands: `for f in a b c` runs nothing
/// until its `do`, which is its own segment.
fn strip_control_keywords(seg: &mut Segment, stands: Stands) -> (bool, bool) {
    const ALONE: [&str; 6] = ["done", "fi", "esac", "}", ";;", "do"];
    let front = flow::front(&seg.text, 0, stands);
    if front.steps.is_empty() {
        // Alone, or with nothing but where the block reads and writes:
        // `done < <(git log)`, `} > out.txt`, `fi)`.
        let text = seg.text.trim();
        return (
            ALONE.contains(&text) || ALONE.contains(&seg.command.trim()),
            false,
        );
    }
    seg.leaders
        .extend(front.steps.iter().filter_map(|step| match step {
            Step::Word("for" | "select" | "case") | Step::Arm(_) => None,
            Step::Word(word) => Some(word.to_string()),
        }));
    let behind = seg.text[front.end..].trim();
    if behind.is_empty() {
        seg.arm = matches!(front.steps.last(), Some(Step::Arm(_)));
        return (true, false);
    }
    // `command` is `text` without its redirections; the keywords and the
    // patterns stand at the front of both. The words of a header (`for x in
    // …`, `case x in`) are data.
    let at = flow::front(&seg.command, 0, stands).end;
    seg.command = seg.command[at..].trim().to_string();
    seg.text = behind.to_string();
    (front.is_header(), true)
}

/// The segment's text and redirect targets with its expansions read
/// (`params::expand`): each value the line assigned put in, computed as the
/// reading's shell computes it, the home read as the home, and a variable
/// nothing assigned read as the reading takes it. What an expansion assigns
/// (`${X:=w}`) is returned, to bind for the segments after it.
fn substitute_bindings(seg: &mut Segment, bindings: &[(String, String)]) -> Vec<(String, String)> {
    if !seg.text.contains(['$', '~', '`']) {
        return Vec::new();
    }
    let e = crate::params::expand(&seg.text, bindings);
    seg.text = e.text;
    if seg.uncomputed.is_none() {
        seg.uncomputed = e.uncomputed;
    }
    // The command's words too, which a command's own operands are read
    // from (`resolve::command_targets`): `mv ${HOME:-/x}/.npmrc /tmp/x`
    // moves the home's file, whether the line is one command or more. What a
    // substitution in them prints is one of them, where that is known; the
    // text keeps it as written, for the rules and for what runs in it.
    seg.command = crate::params::expand_printed(&seg.command, bindings).text;
    for r in &mut seg.redirects {
        let t = crate::params::expand_path(&r.target, bindings);
        r.target = t.text;
        if seg.uncomputed.is_none() {
            seg.uncomputed = t.uncomputed;
        }
    }
    e.assigned
}

/// `text` with its expansions read, the way `substitute_bindings` reads a
/// segment's text.
fn with_bindings(text: &str, bindings: &[(String, String)]) -> String {
    crate::params::expand(text, bindings).text
}

// `$NAME` and `${NAME}` outside single quotes; inside them the shell
// expands nothing, so the text stays what it is. `$NAMEX` is a different
// name and stays too.
pub(crate) fn subst(text: &str, name: &str, value: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut in_single = false;
    let mut i = 0;
    let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && !in_single && i + 1 < chars.len() {
            out.push(c);
            out.push(chars[i + 1]);
            i += 2;
            continue;
        }
        if c == '\'' {
            in_single = !in_single;
            out.push(c);
            i += 1;
            continue;
        }
        if c == '$' && !in_single {
            let rest: String = chars[i + 1..].iter().collect();
            if let Some(after) = rest.strip_prefix('{') {
                if let Some(tail) = after.strip_prefix(name) {
                    if tail.starts_with('}') {
                        out.push_str(value);
                        i += 1 + 1 + name.chars().count() + 1;
                        continue;
                    }
                }
            } else if let Some(tail) = rest.strip_prefix(name) {
                if !tail.chars().next().is_some_and(ident) {
                    out.push_str(value);
                    i += 1 + name.chars().count();
                    continue;
                }
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

/// Claude Code's startup snapshot, run once per session as
/// `bash -c -l "SNAPSHOT_FILE=<path> …"` (42 segments) or the zsh form
/// (149): the first segment binds `SNAPSHOT_FILE` to the harness's own
/// snapshot file name (`is_claude_snapshot`), and every write in the string
/// goes to that file and nowhere else. Sourcing the user's rc and reading
/// aliases, functions and options into that file is what the script does;
/// judged segment by segment it was an unmatched ask on the assignment line
/// or a refused write on a head with no rule, and every wrapped session
/// opened with a refusal. Recognised whole, its segments are scaffolding:
/// transparent unless a rule names one — a hard stop inside a drifted
/// snapshot still fires — and, with nothing named, allowed under the reason
/// `claude_snapshot` returns. A write anywhere else, or a first line that
/// is not that binding, and the string is not a snapshot: judged as before.
fn claude_snapshot_inner<'a>(
    inner: impl Iterator<Item = &'a Segment> + Clone,
) -> Option<(String, usize)> {
    let first = inner.clone().next()?;
    if !first.binds {
        return None;
    }
    let (name, path) = simple_assignment(first)?;
    if name != "SNAPSHOT_FILE" || !is_claude_snapshot(&path) {
        return None;
    }
    for seg in inner.clone() {
        for r in &seg.redirects {
            if r.target.trim_matches('"') != path {
                return None;
            }
        }
    }
    Some((path, inner.count()))
}

/// The snapshot, seen from a deep split: the segments inside the first
/// wrapper. `Some((path, segments))` when they are Claude Code's startup
/// snapshot as `claude_snapshot_inner` defines it.
pub fn claude_snapshot(segs: &[Segment]) -> Option<(String, usize)> {
    let wrapper = segs.first()?;
    if !wrapper.wraps {
        return None;
    }
    let label = format!(
        "{} -c",
        crate::delete::tokenize_public(wrapper.command()).first()?
    );
    let inner: Vec<Segment> = segs
        .iter()
        .skip(1)
        .filter(|s| s.via.as_deref() == Some(label.as_str()))
        .cloned()
        .collect();
    claude_snapshot_inner(inner.iter())
}

/// The pieces Claude Code puts around every Bash tool call, as it sends
/// them (2.1.267 and 2.1.268, Sep 10, 2026). Matched on the segment's own
/// words with a leading backslash dropped (`\builtin` is how it spells the
/// builtin), so a redirect the piece carries — `2>/dev/null`, `>/dev/null
/// 2>&1` — does not enter the comparison. The `pwd -P` line is the one
/// piece that writes: a fresh `/tmp/claude-<hex>-cwd` per call, which is
/// how the harness learns the directory the command left the shell in.
fn harness_scaffold(seg: &Segment) -> bool {
    let words: Vec<String> = crate::delete::tokenize_public(seg.command())
        .into_iter()
        .map(|w| w.trim_start_matches('\\').to_string())
        .collect();
    let w: Vec<&str> = words.iter().map(String::as_str).collect();
    match w.as_slice() {
        ["shopt", "-u", "extglob"]
        | ["setopt", "NO_EXTENDED_GLOB", "NO_BARE_GLOB_QUAL"]
        | ["true"]
        | ["{", "builtin", "unalias", "--", "unsetenv"]
        | ["builtin", "unset", "-f", "--", "unsetenv"]
        | ["}"] => true,
        ["source", path] => is_claude_snapshot(path),
        ["pwd", "-P"] => {
            seg.redirects.len() == 1
                && seg.redirects[0].truncates
                && is_claude_cwd_file(&seg.redirects[0].target)
        }
        _ => false,
    }
}

/// `<home>/.claude/shell-snapshots/snapshot-<shell>-<digits>-<id>.sh`, the
/// file Claude Code writes at startup and sources before every command.
/// `source` runs whatever the file holds, so transparency here is only for
/// that file's own name: no `..` anywhere, and the three-part name exactly.
fn is_claude_snapshot(path: &str) -> bool {
    let Some((dir, file)) = path.rsplit_once('/') else {
        return false;
    };
    if !dir.ends_with("/.claude/shell-snapshots") || dir.split('/').any(|c| c == "..") {
        return false;
    }
    let Some(mid) = file
        .strip_prefix("snapshot-")
        .and_then(|r| r.strip_suffix(".sh"))
    else {
        return false;
    };
    let parts: Vec<&str> = mid.splitn(3, '-').collect();
    parts.len() == 3
        && parts[0].chars().all(|c| c.is_ascii_alphanumeric())
        && parts[1].chars().all(|c| c.is_ascii_digit())
        && parts[2].chars().all(|c| c.is_ascii_alphanumeric())
        && parts.iter().all(|p| !p.is_empty())
}

/// `/tmp/claude-<hex>-cwd`, the one file the preamble writes: where the
/// command left the shell, for the harness to read back. Nothing else.
fn is_claude_cwd_file(target: &str) -> bool {
    target
        .strip_prefix("/tmp/claude-")
        .and_then(|r| r.strip_suffix("-cwd"))
        .is_some_and(|id| !id.is_empty() && id.chars().all(|c| c.is_ascii_alphanumeric()))
}

/// `eval '<string>'` with exactly one operand that arrived inside single
/// quotes is the string, run as a command line: the shell expands nothing
/// in single quotes, so the text is the command verbatim. Read the same way
/// as a `-c` string, under the label `eval`. Claude Code runs the agent's
/// command through exactly this form. Since Sep 27, 2026 a double-quoted
/// single operand is read the same way: it may expand `$…` before it runs,
/// but reading the literal is fail-closed (a deny any reading matches wins,
/// an unresolvable head still asks), and measured against Claude Code's own
/// matcher `eval "<denied cmd>"` runs there, so the literal is worth
/// reading. A bare multi-word `eval a b c` stays a segment judged as typed.
fn wrapped_eval(seg: &Segment) -> Option<(String, String)> {
    let toks = crate::delete::tokenize_detailed(seg.command());
    let words: Vec<String> = toks.iter().map(|t| t.text.clone()).collect();
    let (head, at) = crate::delete::resolve_head(&words)?;
    if head != "eval" || toks.len() != at + 2 {
        return None;
    }
    let arg = &toks[at + 1];
    if arg.text.trim().is_empty() {
        return None;
    }
    // A single-quoted operand expands nothing and is read as is. A
    // double-quoted or bare operand is read only when it contains nothing
    // the shell would expand first: `eval "gh repo delete x"` is that
    // command, `eval "$cmd"` is whatever `$cmd` holds and stays unread.
    if !arg.single_quoted && (arg.text.contains('$') || arg.text.contains('`')) {
        return None;
    }
    Some((head, arg.text.clone()))
}

/// The command as the context check should read it: the segments that
/// decide, joined, with unnamed wrappers and harness scaffolding left out.
/// Claude Code's preamble carries `unset -f`, and read raw it was a
/// "destructive flag" on every command the agent ran, escalating each
/// allowed one to an ask (Sep 10, 2026). What remains here is what the
/// policy judged. A command with nothing to leave out is returned as typed;
/// one with nothing left after leaving out is empty.
pub fn context_text(command: &str) -> String {
    let segs = split_segments_deep(command);
    if segs.len() <= 1 {
        // A file's contents written through a literal heredoc are not part
        // of what runs: a `production` or a template literal in a page of
        // code is not a signal about the command that writes it.
        if let Some(seg) = segs.first().filter(|s| s.literal_body) {
            return seg.text.clone();
        }
        return command.to_string();
    }
    // A line of a heredoc body the shell never runs is left out on the
    // same terms as a literal body above: `delete from` in a migration's
    // text is not a signal about the write that puts it in a file.
    let kept: Vec<&str> = segs
        .iter()
        .filter(|s| !s.wraps && !s.scaffold && !s.binds && !s.body_line && !s.elsewhere)
        .map(|s| s.text.as_str())
        .collect();
    // Nothing left to judge - a `-c` string that is all preamble, or the
    // startup snapshot recognised whole - is nothing to read signals off:
    // returning the raw line here would hand `declare -f` and `unset -f`
    // back to the flag scan the reading just took them out of.
    kept.join("; ")
}

/// What the shell of a `-c` string has from the command that starts it: of
/// `bindings` the names in `exported`, those given in front of it (`F=x bash
/// -c …`, `env F=x …`), and its arguments: in `bash -c '…' name x`, `$1` is
/// `x`. `script` is the string.
fn handed_to(
    seg: &Segment,
    script: &str,
    exported: &[String],
    bindings: &[(String, String)],
) -> Vec<(String, String)> {
    let every = exported.iter().any(|n| n == "*");
    let given = bindings
        .iter()
        .filter(|(n, _)| every || exported.contains(n));
    let mut out: Vec<(String, String)> = given.cloned().collect();
    let words = crate::delete::tokenize_public(seg.command());
    let Some(at) = words.iter().position(|w| w == script) else {
        return out;
    };
    let hold = |v: &str| crate::params::holdable(v, bindings);
    for word in &words[..at] {
        if let Some((name, value)) = word.split_once('=') {
            let named = name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
            if named && !name.is_empty() && hold(value) {
                out.retain(|(n, _)| n != name);
                out.push((name.to_string(), value.to_string()));
            }
        }
    }
    if let Some((name, arguments)) = words[at + 1..].split_first() {
        if hold(name) {
            out.push(("0".to_string(), name.clone()));
        }
        if arguments.iter().all(|a| hold(a)) {
            out.push(("@".to_string(), crate::params::array_value(arguments)));
        }
    }
    out
}

/// The shell and the string, when this segment is a POSIX shell running a
/// `-c` string. The head is resolved past `sudo`/`env` and by file stem, so
/// `sudo /bin/sh -c "…"` counts. The flag may be its own token or part of
/// a cluster — `bash -lc "…"` is how Codex spells it — and the string is the
/// token after it. `sh script.sh`, a bare `sh -c`, and a `-c` with nothing
/// after it are not read.
fn wrapped_command(seg: &Segment) -> Option<(String, String)> {
    let tokens = crate::delete::tokenize_public(seg.command());
    let (head, at) = crate::delete::resolve_head(&tokens)?;
    if !POSIX_SHELLS.contains(&head.as_str()) {
        return None;
    }
    // The same walk the wrap shim makes (#69): long options are stepped
    // over, `-o` takes an argument, `--` and `-` end the options, and the
    // first operand is a script file, which is not read.
    let mut i = at + 1;
    while let Some(tok) = tokens.get(i) {
        if tok == "--" || tok == "-" || !tok.starts_with('-') {
            return None; // end of options, or a script file
        }
        if tok == "-o" {
            i += 2;
            continue;
        }
        if !tok.starts_with("--") && tok[1..].contains('c') {
            // The string is the first operand after the options, not the
            // token after `-c`: a shell accepts options in any order, and
            // Claude Code spells its shell `zsh -c -l "..."` (measured
            // Sep 10, 2026, under `wrap`). Reading `-l` as the command made
            // every command the agent ran an unmatched ask.
            let mut j = i + 1;
            while let Some(t) = tokens.get(j) {
                if t == "--" {
                    j += 1;
                    break;
                }
                if t == "-" || !t.starts_with('-') {
                    break;
                }
                j += if t == "-o" { 2 } else { 1 };
            }
            let script = tokens.get(j)?;
            if script.trim().is_empty() {
                return None;
            }
            return Some((head, script.clone()));
        }
        i += 1;
    }
    None
}

/// The string a Windows shell is handed to run (#64), with the name the
/// reading gives the wrapper and the shell that reads the string.
///
/// `cmd /c "del /s /q build"` and `powershell -Command "Remove-Item
/// build"` were a segment whose head is `cmd` or `powershell`, with
/// arguments, to every engine: no preview, no insurance, no intent, and an
/// ask from the policy default, or a refusal only where a rule happened to
/// match the whole line's text. The spellings come from captures: Codex
/// sends `C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe -Command
/// echo hi`, its command unquoted, and Cursor sends `cmd /c "rd /s /q
/// \"C:\…\.cursor\" && rd /s /q \"C:\…\.termaxa\" && …"` (both read from a
/// Windows machine's audit log, Nov 24, 2026).
fn wrapped_windows(seg: &Segment) -> Option<(String, String, Reading)> {
    let tokens = crate::delete::tokenize_public(seg.command());
    let (head, at) = crate::delete::resolve_head(&tokens)?;
    match head.as_str() {
        "cmd" => cmd_string(seg.command()).map(|s| ("cmd /c".to_string(), s, Reading::Cmd)),
        "powershell" | "pwsh" => powershell_string(&head, &tokens[at + 1..])
            .map(|s| (format!("{head} -Command"), s, Reading::PowerShell))
            .or_else(|| {
                powershell_encoded(&tokens[at + 1..])
                    .map(|s| (format!("{head} -EncodedCommand"), s, Reading::PowerShell))
            }),
        _ => None,
    }
}

/// What `cmd /c` (or `/k`) runs: the rest of the line after the switch, with
/// cmd's own rule for the quotes around it (`cmd /?`). They are kept when no
/// `/s` came first, there are exactly two, and between them is whitespace,
/// none of `&<>()@^|`, and the name of a program; otherwise the first and
/// the last are taken out. "The name of a program" is read here as a name
/// ending in .exe, .com, .bat or .cmd: whether it exists is not looked up.
/// Other switches before `/c` (`/d /s /c`, as Node spawns a command) are
/// stepped over; a word that is not a switch means cmd runs no `/c` string.
fn cmd_string(text: &str) -> Option<String> {
    let words = cmd_words(text);
    let head = words
        .iter()
        .position(|&(s, e)| crate::delete::command_head(text[s..e].trim_matches('"')) == "cmd")?;
    let mut strip = false;
    for &(s, e) in &words[head + 1..] {
        let word = text[s..e].to_ascii_lowercase();
        if word == "/c" || word == "/k" {
            let rest = text[e..].trim();
            if rest.is_empty() {
                return None;
            }
            return Some(cmd_quotes(rest, strip));
        }
        if !word.starts_with('/') {
            return None;
        }
        strip |= word == "/s";
    }
    None
}

/// `rest` with cmd's `/c` quote rule applied (`cmd_string`).
fn cmd_quotes(rest: &str, strip: bool) -> String {
    if !rest.starts_with('"') {
        return rest.to_string();
    }
    if !strip && rest.matches('"').count() == 2 {
        let close = 1 + rest[1..].find('"').unwrap_or(0);
        let inner = &rest[1..close];
        let program = [".exe", ".com", ".bat", ".cmd"]
            .iter()
            .any(|x| inner.trim_end().to_ascii_lowercase().ends_with(x));
        if program
            && inner.contains(char::is_whitespace)
            && !inner.contains(|c| "&<>()@^|".contains(c))
        {
            return rest.to_string();
        }
    }
    let last = rest.rfind('"').unwrap_or(0);
    if last == 0 {
        rest[1..].to_string()
    } else {
        format!("{}{}", &rest[1..last], &rest[last + 1..])
    }
}

/// The words of a line as cmd separates them: by whitespace, with a double
/// quote opening and closing a stretch that whitespace does not split. Byte
/// spans into `text`.
fn cmd_words(text: &str) -> Vec<(usize, usize)> {
    let mut words = Vec::new();
    let mut start: Option<usize> = None;
    let mut quoted = false;
    for (i, c) in text.char_indices() {
        if c == '"' {
            quoted = !quoted;
        }
        if c.is_whitespace() && !quoted {
            if let Some(s) = start.take() {
                words.push((s, i));
            }
        } else if start.is_none() {
            start = Some(i);
        }
    }
    if let Some(s) = start {
        words.push((s, text.len()));
    }
    words
}

/// What PowerShell runs from its command line (#64): every argument after
/// `-Command` (or `-c`), joined with spaces, as PowerShell joins them; and
/// for `powershell` every argument from the first that is not a parameter,
/// which it takes as the command. `pwsh` takes that argument as a script
/// file. A script file and `-File` are not read: what they run is not on the
/// line. `-EncodedCommand` is read by `powershell_encoded`, and `-Command -`
/// (the command on stdin) where a literal is piped into it
/// (`runner_lines`).
fn powershell_string(head: &str, args: &[String]) -> Option<String> {
    let joined = |rest: &[String]| {
        let s = rest.join(" ");
        (!s.trim().is_empty()).then_some(s)
    };
    let mut i = 0;
    while let Some(arg) = args.get(i) {
        let name = arg
            .strip_prefix("--")
            .or_else(|| arg.strip_prefix('-'))
            .or_else(|| arg.strip_prefix('/'))
            .map(str::to_ascii_lowercase);
        let Some(name) = name.filter(|n| !n.is_empty()) else {
            return if head == "powershell" {
                joined(&args[i..])
            } else {
                None
            };
        };
        if name == "c" || (name.len() >= 3 && "command".starts_with(&name)) {
            let rest = &args[i + 1..];
            if rest.first().is_some_and(|r| r == "-") {
                return None;
            }
            return joined(rest);
        }
        let encoded =
            name == "e" || name == "ec" || (name.len() >= 3 && "encodedcommand".starts_with(&name));
        let file = name == "f" || (name.len() >= 2 && "file".starts_with(&name));
        if encoded || file {
            return None;
        }
        i += if powershell_takes_value(&name) { 2 } else { 1 };
    }
    None
}

/// PowerShell's command-line parameters that take a value, by the names and
/// the short forms written for them: `-ExecutionPolicy Bypass`, `-ep
/// Bypass`, `-WindowStyle Hidden`.
fn powershell_takes_value(name: &str) -> bool {
    const LONG: [&str; 10] = [
        "executionpolicy",
        "windowstyle",
        "inputformat",
        "outputformat",
        "version",
        "psconsolefile",
        "configurationname",
        "custompipename",
        "workingdirectory",
        "settingsfile",
    ];
    const SHORT: [&str; 8] = ["ep", "ex", "w", "if", "of", "o", "v", "wd"];
    SHORT.contains(&name) || (name.len() >= 3 && LONG.iter().any(|l| l.starts_with(name)))
}

/// The command `powershell -EncodedCommand` (or `-enc`, `-ec`, `-e`) runs:
/// the value is base64 of the command's UTF-16LE text. Until Dec 2026 it
/// was not read, and `Remove-Item -Recurse -Force C:\x` encoded was asked by
/// the policy's default and ran in observe mode (measured on 0.26.3, Dec 8,
/// 2026). A value that does not decode is not read.
fn powershell_encoded(args: &[String]) -> Option<String> {
    let mut i = 0;
    while let Some(arg) = args.get(i) {
        let name = arg
            .strip_prefix("--")
            .or_else(|| arg.strip_prefix('-'))
            .or_else(|| arg.strip_prefix('/'))
            .map(str::to_ascii_lowercase)
            .filter(|n| !n.is_empty())?;
        let encoded =
            name == "e" || name == "ec" || (name.len() >= 3 && "encodedcommand".starts_with(&name));
        if encoded {
            let bytes = base64_decode(args.get(i + 1)?)?;
            // The bytes in pairs, as arrays (clippy 1.98's
            // chunks_exact_to_as_chunks); an odd last byte is the remainder
            // as_chunks leaves out, and is U+FFFD below.
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| u16::from_le_bytes(*p))
                .collect();
            // As .NET's `Encoding.Unicode` decodes it (PowerShell's own
            // `Base64ToString`): a lone surrogate, or an odd byte at the
            // end, is U+FFFD in the text that runs, not a reason to leave
            // the command unread.
            let mut text = String::from_utf16_lossy(&units);
            if bytes.len() % 2 == 1 {
                text.push(char::REPLACEMENT_CHARACTER);
            }
            return (!text.trim().is_empty()).then_some(text);
        }
        let command = name == "c" || (name.len() >= 3 && "command".starts_with(&name));
        let file = name == "f" || (name.len() >= 2 && "file".starts_with(&name));
        if command || file {
            return None;
        }
        i += if powershell_takes_value(&name) { 2 } else { 1 };
    }
    None
}

/// Standard or URL-safe base64, padding optional, whitespace ignored.
fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for c in text.chars().filter(|c| !c.is_whitespace()) {
        if c == '=' {
            break;
        }
        let v = match c {
            'A'..='Z' => c as u32 - 'A' as u32,
            'a'..='z' => c as u32 - 'a' as u32 + 26,
            '0'..='9' => c as u32 - '0' as u32 + 52,
            '+' | '-' => 62,
            '/' | '_' => 63,
            _ => return None,
        };
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// A command line a runner runs, read out of a segment's words or out of
/// the line around it, to be read as a command line of its own
/// (`expand_into`).
struct RunnerLine {
    /// How a reason names where it was read: `su -c`, `ssh`, `find -exec`.
    label: String,
    /// The command line, as the shell that runs it reads it.
    line: String,
    /// Run on another machine or in a container (`Segment::elsewhere`).
    elsewhere: bool,
    /// The shell that reads it.
    reads_as: Reading,
}

/// The command lines a segment runs out of what a name holds word for word:
/// `CMD='rm -rf x'; $CMD`, `eval "$CMD"`, `bash -c "$CMD"`.
fn lines_held(seg: &Segment, texts: &[(String, String)]) -> Vec<RunnerLine> {
    let mut out = Vec::new();
    if texts.is_empty() || !read_as_bash() {
        return out;
    }
    let words = crate::scan::words(seg.command());
    let held = |w: &String| -> Option<&(String, String)> {
        let w = w.trim_matches('"').strip_prefix('$')?;
        let name = match w.strip_prefix('{') {
            Some(inner) => inner.strip_suffix('}')?,
            None => w,
        };
        texts.iter().rev().find(|(n, _)| n == name)
    };
    let mut add = |name: &str, line: String| {
        out.push(RunnerLine {
            label: format!("what `${name}` holds"),
            line,
            elsewhere: false,
            reads_as: Reading::Posix,
        });
    };
    let plain: Vec<String> = words.iter().map(|w| w.replace(['"', '\''], "")).collect();
    let chain = crate::delete::runner_chain(&plain);
    let Some((head, at)) = chain.last() else {
        return out;
    };
    let rest = &words[(at + 1).min(words.len())..];
    if let Some((name, text)) = words.get(*at).and_then(held) {
        add(name, format!("{text} {}", rest.join(" ")));
    } else if head == "eval" || chain.iter().any(|(name, _)| name == "eval") {
        if let Some((name, _)) = words.iter().find_map(held) {
            let said = |w: &String| held(w).map_or(w.clone(), |(_, text)| text.clone());
            let from = words.iter().position(|w| w == "eval").map_or(0, |n| n + 1);
            add(
                name,
                words[from..].iter().map(said).collect::<Vec<_>>().join(" "),
            );
        }
    } else if POSIX_SHELLS.contains(&head.as_str()) {
        let option = |w: &String| w.starts_with('-') && !w.starts_with("--") && w.contains('c');
        let script = rest.iter().position(option).and_then(|n| rest.get(n + 1));
        if let Some((name, text)) = script.and_then(held) {
            add(name, text.clone());
        }
    }
    out
}

/// How a reason names the line a segment makes when its literal `$(echo
/// …)` and `$(printf …)` are read as what they print.
const SPELLED: &str = "the line as its substitutions print it";

/// What a runner runs out of `seg`'s words, or out of the line around it,
/// as command lines of their own (Dec 2026; limits SECURITY.md documented,
/// measured on the released 0.26.3, Dec 8, 2026):
///
/// - a runner's string: `su -c`, `runuser -c`, `script -c`, `flock -c`,
///   `sg`, `env -S`, `watch '…'` (which hands its words to `sh -c`),
///   `trap '…' EXIT`, and `parallel`'s command (which it hands to a shell);
/// - what `find -exec`, `-execdir`, `-ok` and `-okdir` run;
/// - a literal piped into a shell that reads its input (`echo '…' | sh`,
///   `printf '…' | bash`, `'…' | powershell -Command -`, `echo … | cmd`),
///   and a here-string fed to one (`bash <<< '…'`);
/// - the words `eval` joins and runs, where its one-word reading does not
///   apply (`eval kubectl delete pod web-1`, `` eval `echo …` ``);
/// - an alias set earlier on the line, where its name is the first word;
/// - the line with its literal `$(echo …)` and `$(printf …)` read as what
///   they print: `$(echo kubectl) delete pod web-1` runs `kubectl`;
/// - and what runs elsewhere: the command `ssh` hands the remote shell, the
///   one `docker exec`, `docker run`, `docker compose exec` or `kubectl
///   exec` runs in a container (`Segment::elsewhere`), with the programs
///   ssh's own options run here (`-o ProxyCommand`, `LocalCommand`,
///   `KnownHostsCommand`).
///
/// `piped_from` is the words of the segment piped into this one, when one
/// is; `aliases` the aliases set before it on the line.
fn runner_lines(
    seg: &Segment,
    piped_from: Option<&str>,
    aliases: &[(String, String)],
) -> Vec<RunnerLine> {
    let words = crate::delete::tokenize_public(seg.command());
    // The runners only a POSIX shell has (`su`, `script`, `flock`, `trap`,
    // `find -exec`, an alias, `eval`, a substitution, a here-string) are
    // read where bash reads the line. cmd and PowerShell have none of them
    // (their `find` is Windows' text search), and their spelling of the
    // same words is not one these runners take: under the cmd reading `\;`
    // is a `\` and the end of the line.
    let in_bash = !matches!(
        READING.with(|r| r.get()),
        Reading::Cmd | Reading::PowerShell
    );
    let mut out: Vec<RunnerLine> = Vec::new();
    let mut add = |label: String, line: String, elsewhere: bool, reads_as: Reading| {
        if !line.trim().is_empty() {
            out.push(RunnerLine {
                label,
                line,
                elsewhere,
                reads_as,
            });
        }
    };
    let chain = crate::delete::runner_chain(&words);
    for (name, at) in &chain {
        let rest = &words[at + 1..];
        let posix = Reading::Posix;
        match name.as_str() {
            "su" | "runuser" if in_bash => {
                if let Some(l) = dash_c(
                    rest,
                    "ugGsw",
                    &[
                        "user",
                        "group",
                        "supp-group",
                        "shell",
                        "whitelist-environment",
                    ],
                    'c',
                    &["command", "session-command"],
                ) {
                    add(format!("{name} -c"), l, false, posix);
                }
            }
            "script" if in_bash => {
                if let Some(l) = dash_c(
                    rest,
                    "EIOBTmo",
                    &[
                        "echo",
                        "log-in",
                        "log-out",
                        "log-io",
                        "log-timing",
                        "logging-format",
                        "output-limit",
                    ],
                    'c',
                    &["command"],
                ) {
                    add("script -c".to_string(), l, false, posix);
                }
            }
            "flock" if in_bash => {
                if let Some(l) = dash_c(
                    rest,
                    "wE",
                    &["wait", "timeout", "conflict-exit-code"],
                    'c',
                    &["command"],
                ) {
                    add("flock -c".to_string(), l, false, posix);
                }
            }
            "env" if in_bash => {
                if let Some(l) = dash_c(rest, "uCP", &["unset", "chdir"], 'S', &["split-string"]) {
                    add("env -S".to_string(), l, false, posix);
                }
            }
            "sg" if in_bash => {
                if let Some(l) = sg_line(rest) {
                    add("sg".to_string(), l, false, posix);
                }
            }
            "watch" if in_bash => {
                if let Some(l) = watch_line(rest) {
                    add("watch".to_string(), l, false, posix);
                }
            }
            "trap" if in_bash => {
                if let Some(l) = trap_line(rest) {
                    add("trap".to_string(), l, false, posix);
                }
            }
            // `eval a b c` runs `a b c`: eval joins its words with spaces
            // and runs the result. One quoted word is read by `wrapped_eval`
            // with every rule; the rest (`eval kubectl delete pod web-1`,
            // `` eval `echo …` ``, `eval $(…)`) is read here, for denies.
            "eval" if in_bash && wrapped_eval(seg).is_none() => {
                let words = rest.strip_prefix(&["--".to_string()]).unwrap_or(rest);
                add("eval".to_string(), words.join(" "), false, posix);
            }
            "parallel" if in_bash => {
                let (lines, remote) = parallel_lines(rest);
                for l in lines {
                    add("parallel".to_string(), l, remote, posix);
                }
            }
            "find" | "gfind" if in_bash => {
                for l in find_exec_lines(rest) {
                    add("find -exec".to_string(), l, false, posix);
                }
            }
            "tar" | "gtar" | "bsdtar" if in_bash => {
                for (how, l) in tar_runs(rest) {
                    add(how, l, false, posix);
                }
            }
            "ssh" => {
                let (remote, local) = ssh_lines(rest);
                for l in local {
                    add("ssh's own options".to_string(), l, false, posix);
                }
                for l in remote {
                    add("ssh".to_string(), l, true, posix);
                }
            }
            "docker" | "podman" | "nerdctl" | "docker-compose" | "podman-compose" => {
                for (how, l) in container_lines(name, rest) {
                    add(how, l, true, posix);
                }
            }
            "kubectl" | "oc" => {
                if let Some((sub, l)) = kubectl_exec_line(rest) {
                    add(format!("{name} {sub}"), l, true, posix);
                }
            }
            // A runner's string, read as a command line of its own.
            "npx" | "npm exec" | "npm x" => {
                if let Some(l) = dash_c(
                    rest,
                    "pw",
                    &["package", "workspace", "prefix", "registry"],
                    'c',
                    &["call"],
                ) {
                    add(format!("{name} -c"), l, false, posix);
                }
            }
            "doppler run" | "infisical run" => {
                if let Some(l) = dash_c(
                    rest,
                    "pc",
                    &[
                        "project",
                        "config",
                        "token",
                        "fallback",
                        "mount",
                        "env",
                        "path",
                        "projectId",
                        "tags",
                        "domain",
                    ],
                    '\0',
                    &["command"],
                ) {
                    add(format!("{name} --command"), l, false, posix);
                }
            }
            "mise exec" | "mise x" | "rtx exec" | "rtx x" => {
                if let Some(l) = dash_c(
                    rest,
                    "CEj",
                    &["cd", "env", "jobs", "log-level"],
                    'c',
                    &["command"],
                ) {
                    add(format!("{name} -c"), l, false, posix);
                }
            }
            "nix-shell" if in_bash => {
                if let Some(l) = dash_c(
                    rest,
                    "pIAE",
                    &[
                        "packages", "arg", "argstr", "attr", "expr", "keep", "include", "option",
                    ],
                    '\0',
                    &["run", "command"],
                ) {
                    add("nix-shell --run".to_string(), l, false, posix);
                }
            }
            "entr" if in_bash => {
                // `entr -s 'make && ./test'`: the first word is a string
                // for the shell.
                if let Some(l) = rest.iter().find(|t| !t.starts_with('-')) {
                    add("entr -s".to_string(), l.clone(), false, posix);
                }
            }
            "bun" => {
                // `bun exec '…'` runs its string in Bun's shell.
                let words: Vec<&String> = rest.iter().filter(|t| !t.starts_with('-')).collect();
                if words.first().is_some_and(|w| *w == "exec") {
                    if let Some(l) = words.get(1) {
                        add("bun exec".to_string(), (*l).clone(), false, posix);
                    }
                }
            }
            "sops" => {
                // `sops exec-env FILE '…'` and `exec-file FILE '…'`.
                let words: Vec<&String> = rest.iter().filter(|t| !t.starts_with('-')).collect();
                if words
                    .first()
                    .is_some_and(|w| *w == "exec-env" || *w == "exec-file")
                {
                    if let Some(l) = words.get(2) {
                        add(format!("sops {}", words[0]), (*l).clone(), false, posix);
                    }
                }
            }
            "tmux" if in_bash => {
                for l in tmux_lines(rest) {
                    add("tmux".to_string(), l, false, posix);
                }
            }
            "screen" if in_bash => {
                for l in screen_lines(rest) {
                    add("screen".to_string(), l, false, posix);
                }
            }
            "wsl" => {
                if let Some(l) = wsl_line(rest) {
                    add("wsl".to_string(), l, false, posix);
                }
            }
            // What runs on another machine or in a container.
            "vagrant" => {
                if rest
                    .iter()
                    .find(|t| !t.starts_with('-'))
                    .is_some_and(|w| w == "ssh")
                {
                    if let Some(l) = dash_c(rest, "", &[], 'c', &["command"]) {
                        add("vagrant ssh -c".to_string(), l, true, posix);
                    }
                }
            }
            "gcloud" => {
                let words: Vec<&String> = rest.iter().filter(|t| !t.starts_with('-')).collect();
                if words
                    .windows(2)
                    .any(|w| *w[0] == "compute" && *w[1] == "ssh")
                {
                    if let Some(l) = dash_c(
                        rest,
                        "",
                        &["zone", "project", "ssh-key-file", "ssh-flag", "account"],
                        '\0',
                        &["command"],
                    ) {
                        add("gcloud compute ssh --command".to_string(), l, true, posix);
                    }
                }
            }
            "machinectl" | "lxc" | "incus" | "lxc-attach" => {
                if let Some(l) = machine_line(name, rest) {
                    add(name.to_string(), l, true, posix);
                }
            }
            _ => {}
        }
    }
    // A script that is what another command prints: `bash <(echo '…')`,
    // `source <(printf …)`, `bash < <(echo '…')`.
    if let Some(shell) = reads_a_substitution(&words, &chain).filter(|_| in_bash) {
        let printed = inner_commands(&seg.text)
            .first()
            .and_then(|c| literal_printed(&c.text, false));
        if let Some(text) = printed {
            add(format!("the input of {shell}"), text, false, Reading::Posix);
        }
    }
    if let Some((shell, reads_as)) = stdin_shell(&words, &chain) {
        let powershell = reads_as == Reading::PowerShell;
        if let Some(text) = piped_from.and_then(|p| literal_printed(p, powershell)) {
            add(format!("the input of {shell}"), text, false, reads_as);
        }
        if let Some(text) = here_string(&seg.text).filter(|_| in_bash) {
            add(format!("the input of {shell}"), text, false, reads_as);
        }
    }
    // An alias is expanded for the first word only, and only where it is
    // not quoted.
    let raw = seg.command().trim_start();
    if let Some(first) = raw.split_whitespace().next().filter(|_| in_bash) {
        if let Some((name, value)) = aliases.iter().rev().find(|(n, _)| n == first) {
            add(
                format!("the alias {name}"),
                format!("{value}{}", &raw[first.len()..]),
                false,
                Reading::Posix,
            );
        }
    }
    if let Some(folded) = fold_literal_substitutions(&seg.text).filter(|_| in_bash) {
        add(SPELLED.to_string(), folded, false, Reading::Posix);
    }
    out
}

/// The string given to a runner's `-<c>` (or its long spelling), with the
/// runner's other options that take a value read over: `su -s /bin/bash -c
/// '…' bob`, `script -qc '…' /dev/null`, `flock -w 5 /tmp/l -c '…'`. The
/// options may come after an operand, as getopt lets them.
fn dash_c(
    rest: &[String],
    value_short: &str,
    value_long: &[&str],
    c: char,
    c_long: &[&str],
) -> Option<String> {
    let mut i = 0;
    while let Some(tok) = rest.get(i) {
        if tok == "--" {
            return None;
        }
        if let Some(name) = tok.strip_prefix("--") {
            let (n, v) = match name.split_once('=') {
                Some((n, v)) => (n, Some(v)),
                None => (name, None),
            };
            if c_long.contains(&n) {
                return v.map(str::to_string).or_else(|| rest.get(i + 1).cloned());
            }
            if v.is_none() && value_long.contains(&n) {
                i += 1;
            }
        } else if tok.len() > 1 && tok.starts_with('-') {
            let letters: Vec<char> = tok.chars().skip(1).collect();
            for (k, ch) in letters.iter().enumerate() {
                if *ch == c || value_short.contains(*ch) {
                    let attached: String = letters[k + 1..].iter().collect();
                    let value = if attached.is_empty() {
                        i += 1;
                        rest.get(i).cloned()
                    } else {
                        Some(attached)
                    };
                    if *ch == c {
                        return value;
                    }
                    break;
                }
            }
        }
        i += 1;
    }
    None
}

/// `sg [-] group [-c] command`: the command is handed to `/bin/sh -c`.
fn sg_line(rest: &[String]) -> Option<String> {
    let mut i = usize::from(rest.first().map(String::as_str) == Some("-"));
    rest.get(i)?;
    i += 1;
    if rest.get(i).map(String::as_str) == Some("-c") {
        i += 1;
    }
    let line = rest.get(i..)?.join(" ");
    (!line.trim().is_empty()).then_some(line)
}

/// What `watch` runs: its words after its own options, joined and handed to
/// `sh -c`, unless `-x` (`--exec`) runs them as they are, which the runner
/// chain reads.
fn watch_line(rest: &[String]) -> Option<String> {
    let mut i = 0;
    while let Some(t) = rest.get(i) {
        if t == "--" {
            i += 1;
            break;
        }
        if !t.starts_with('-') || t == "-" {
            break;
        }
        if t == "--exec" || (!t.starts_with("--") && t.contains('x')) {
            return None;
        }
        if matches!(t.as_str(), "-n" | "--interval" | "-q" | "--equexit") {
            i += 1;
        }
        i += 1;
    }
    let line = rest.get(i..)?.join(" ");
    (!line.trim().is_empty()).then_some(line)
}

/// `trap 'command' SIGNAL…`: the string runs in this shell when the signal
/// comes (or at exit, for `EXIT`). One operand alone, `-`, `-l` and `-p`
/// set or show nothing to run.
fn trap_line(rest: &[String]) -> Option<String> {
    let args = match rest.first().map(String::as_str) {
        Some("--") => &rest[1..],
        _ => rest,
    };
    let first = args.first()?;
    if args.len() < 2 || first == "-" || (first.starts_with('-') && first.len() > 1) {
        return None;
    }
    Some(first.clone())
}

/// What GNU `parallel` runs: its command words, joined and handed to a
/// shell, before `:::`, `::::`, `:::+` or `::::+`; with no command, each
/// argument after `:::` is a command line of its own. Whether `-S` (or
/// `--sshlogin`, `--slf`) sends the jobs to other machines.
fn parallel_lines(rest: &[String]) -> (Vec<String>, bool) {
    const SHORT: &str = "aCdEIjJLNnPsS";
    const LONG: [&str; 38] = [
        "arg-file",
        "colsep",
        "delimiter",
        "eof",
        "jobs",
        "max-procs",
        "profile",
        "max-lines",
        "max-replace-args",
        "max-args",
        "max-chars",
        "sshlogin",
        "sshloginfile",
        "slf",
        "results",
        "res",
        "joblog",
        "workdir",
        "wd",
        "tmpdir",
        "tempdir",
        "timeout",
        "delay",
        "memfree",
        "load",
        "halt",
        "halt-on-error",
        "retries",
        "tag-string",
        "tagstring",
        "basefile",
        "bf",
        "return",
        "transfer-file",
        "tf",
        "nice",
        "rpl",
        "env",
    ];
    let separator = |t: &str| matches!(t, ":::" | "::::" | ":::+" | "::::+");
    let mut remote = false;
    let mut i = 0;
    while let Some(t) = rest.get(i) {
        if separator(t) || !t.starts_with('-') || t == "-" {
            break;
        }
        if t == "--" {
            i += 1;
            break;
        }
        if let Some(name) = t.strip_prefix("--") {
            let n = name.split('=').next().unwrap_or("");
            if matches!(n, "sshlogin" | "sshloginfile" | "slf") {
                remote = true;
            }
            if !name.contains('=') && LONG.contains(&n) {
                i += 1;
            }
        } else {
            let letters: Vec<char> = t.chars().skip(1).collect();
            for (k, c) in letters.iter().enumerate() {
                if *c == 'S' {
                    remote = true;
                }
                if SHORT.contains(*c) {
                    if k + 1 == letters.len() {
                        i += 1;
                    }
                    break;
                }
            }
        }
        i += 1;
    }
    let rest = rest.get(i..).unwrap_or(&[]);
    let sep = rest.iter().position(|t| separator(t));
    let command = &rest[..sep.unwrap_or(rest.len())];
    if !command.is_empty() {
        return (vec![command.join(" ")], remote);
    }
    let mut lines = Vec::new();
    if let Some(p) = sep.filter(|p| rest[*p] == ":::") {
        for arg in rest[p + 1..].iter().take_while(|t| !separator(t)) {
            lines.push(arg.clone());
        }
    }
    (lines, remote)
}

/// What tar runs through its own options, each a line a shell reads (GNU
/// tar hands every one to `sh -c`; 0.29.0, until then a runner the readings
/// did not know): `--to-command`, which it hands each member to;
/// `--checkpoint-action=exec=`; `-I` and `--use-compress-program`, which it
/// runs with `-d` after them to read the archive; `-F`, `--info-script` and
/// `--new-volume-script`; and `--rsh-command` and `--rmt-command`, for an
/// archive on another machine. bsdtar's `-I` names a list of members and
/// runs nothing, and is read as GNU tar's all the same.
fn tar_runs(rest: &[String]) -> Vec<(String, String)> {
    const VALUED: &[char] = &[
        'f', 'C', 'T', 'X', 'b', 'H', 'V', 'N', 'g', 'L', 'F', 'K', 'I',
    ];
    let mut out: Vec<(String, String)> = Vec::new();
    let mut add = |how: &str, line: String| {
        if !line.trim().is_empty() {
            out.push((format!("tar {how}"), line));
        }
    };
    let mut i = 0;
    while i < rest.len() {
        let word = rest[i].clone();
        i += 1;
        if let Some(long) = word.strip_prefix("--") {
            let (name, inline) = match long.split_once('=') {
                Some((n, v)) => (n.to_string(), Some(v.to_string())),
                None => (long.to_string(), None),
            };
            let runs = matches!(
                name.as_str(),
                "to-command"
                    | "checkpoint-action"
                    | "use-compress-program"
                    | "info-script"
                    | "new-volume-script"
                    | "rsh-command"
                    | "rmt-command"
            );
            if !runs {
                continue;
            }
            let value = match inline {
                Some(v) => v,
                None => {
                    i += 1;
                    rest.get(i - 1).cloned().unwrap_or_default()
                }
            };
            match name.as_str() {
                "checkpoint-action" => {
                    if let Some(cmd) = value.strip_prefix("exec=") {
                        add("--checkpoint-action=exec", cmd.to_string());
                    }
                }
                "use-compress-program" => add(&format!("--{name}"), format!("{value} -d")),
                _ => add(&format!("--{name}"), value),
            }
            continue;
        }
        let Some(cluster) = word.strip_prefix('-').filter(|c| !c.is_empty()) else {
            continue;
        };
        let letters: Vec<char> = cluster.chars().collect();
        for (k, c) in letters.iter().enumerate() {
            if !VALUED.contains(c) {
                continue;
            }
            let attached: String = letters[k + 1..].iter().collect();
            let value = if attached.is_empty() {
                i += 1;
                rest.get(i - 1).cloned().unwrap_or_default()
            } else {
                attached
            };
            match c {
                'I' => add("-I", format!("{value} -d")),
                'F' => add("-F", value),
                _ => {}
            }
            break;
        }
    }
    out
}

/// The commands `find -exec`, `-execdir`, `-ok` and `-okdir` run, each up to
/// its `;` (written `\;` or quoted), or up to a `+` that follows `{}`, with
/// `{}` where find puts each path. Run as words, not through a shell. An
/// `-exec` with no end is find's own error, and find then runs nothing at
/// all: no line. That is also how cmd and PowerShell leave `\;` (the `;`
/// ends the line there and the `\` is a word of its own), and read as a
/// command `rm {} \` named the drive's root on Windows.
fn find_exec_lines(rest: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        if matches!(rest[i].as_str(), "-exec" | "-execdir" | "-ok" | "-okdir") {
            let start = i + 1;
            let mut j = start;
            let end = loop {
                match rest.get(j).map(String::as_str) {
                    None => return Vec::new(),
                    Some(";" | "\\;") => break j,
                    Some("+") if j > start && rest[j - 1] == "{}" => break j,
                    _ => j += 1,
                }
            };
            if end > start {
                out.push(quote_words(&rest[start..end]));
            }
            i = end + 1;
        } else {
            i += 1;
        }
    }
    out
}

/// What `ssh` runs: on the remote host, the words after the host, joined by
/// spaces as ssh joins them for the remote shell (and `-o RemoteCommand`);
/// on this machine, the programs its own options name (`-o ProxyCommand`,
/// `LocalCommand`, `KnownHostsCommand`, as git's ssh reading has them). `-N`,
/// `-W`, `-O`, `-G`, `-V`, `-Q` and `-s` run no remote command.
///
/// OpenSSH reads its options, the destination, and then its options again
/// unless a `--` ended them: `ssh host -t cmd` and `ssh host -- cmd` both
/// run `cmd` (its `main`, the second `getopt` pass).
fn ssh_lines(rest: &[String]) -> (Vec<String>, Vec<String>) {
    let mut options: Vec<String> = Vec::new();
    let mut no_command = false;
    let (mut i, ended) = ssh_options(rest, 0, &mut options, &mut no_command);
    let has_destination = rest.get(i).is_some();
    if has_destination {
        i += 1;
        if !ended {
            i = ssh_options(rest, i, &mut options, &mut no_command).0;
        }
    }
    let mut remote = Vec::new();
    let mut local = Vec::new();
    for o in &options {
        let Some((name, value)) = o
            .split_once(['=', ' '])
            .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_string()))
        else {
            continue;
        };
        if value.is_empty() || value.eq_ignore_ascii_case("none") {
            continue;
        }
        match name.as_str() {
            "remotecommand" => remote.push(value),
            "proxycommand" | "localcommand" | "knownhostscommand" => local.push(value),
            _ => {}
        }
    }
    if !no_command && has_destination {
        let line = rest.get(i..).unwrap_or_default().join(" ");
        if !line.trim().is_empty() {
            remote.push(line);
        }
    }
    (remote, local)
}

/// One `getopt` pass over ssh's options from `i`: where it stopped, and
/// whether a `--` ended it. `-o` values are kept in `options`; an option
/// that runs no remote command sets `no_command`.
fn ssh_options(
    rest: &[String],
    mut i: usize,
    options: &mut Vec<String>,
    no_command: &mut bool,
) -> (usize, bool) {
    const VALUE: &str = "BbcDEeFIiJLlmOoPpQRSWw";
    while let Some(t) = rest.get(i) {
        if t == "--" {
            return (i + 1, true);
        }
        if !t.starts_with('-') || t == "-" {
            break;
        }
        let letters: Vec<char> = t.chars().skip(1).collect();
        for (k, c) in letters.iter().enumerate() {
            if "NWOGVQs".contains(*c) {
                *no_command = true;
            }
            if VALUE.contains(*c) {
                let attached: String = letters[k + 1..].iter().collect();
                let value = if attached.is_empty() {
                    i += 1;
                    rest.get(i).cloned().unwrap_or_default()
                } else {
                    attached
                };
                if *c == 'o' {
                    options.push(value);
                }
                break;
            }
        }
        i += 1;
    }
    (i, false)
}

/// What a container runs: `docker exec [OPTIONS] CONTAINER COMMAND…`,
/// `docker run [OPTIONS] IMAGE COMMAND…` (with `--entrypoint` in front),
/// their `container` spellings, `docker compose exec` and `run`, and the
/// same for `podman`, `nerdctl` and `docker-compose`. Run as words in the
/// container, not through this machine's shell. Each comes with how a
/// reason names it.
fn container_lines(head: &str, rest: &[String]) -> Vec<(String, String)> {
    let Some((label, entrypoint, command)) = container_command(head, rest) else {
        return Vec::new();
    };
    let mut words: Vec<String> = Vec::new();
    if let Some(e) = entrypoint.filter(|e| !e.is_empty()) {
        words.push(e);
    }
    words.extend(command.iter().cloned());
    if words.is_empty() {
        return Vec::new();
    }
    vec![(label, quote_words(&words))]
}

/// Where in `rest` the command starts that `docker exec` and its like run in
/// a container that is there already.
pub(crate) fn exec_in_container(head: &str, rest: &[String]) -> Option<usize> {
    let runs = [
        "docker",
        "podman",
        "nerdctl",
        "docker-compose",
        "podman-compose",
    ];
    if !runs.contains(&head) {
        return None;
    }
    let (label, _, command) = container_command(head, rest)?;
    (label.ends_with(" exec") && !command.is_empty()).then(|| rest.len() - command.len())
}

/// What a container runs: how a reason names it, its `--entrypoint`, and the
/// words after the container or the image.
fn container_command<'a>(
    head: &str,
    rest: &'a [String],
) -> Option<(String, Option<String>, &'a [String])> {
    const GLOBAL: [&str; 10] = [
        "-H",
        "--host",
        "--context",
        "-c",
        "--config",
        "-l",
        "--log-level",
        "--tlscacert",
        "--tlscert",
        "--tlskey",
    ];
    const COMPOSE: [&str; 10] = [
        "-f",
        "--file",
        "-p",
        "--project-name",
        "--profile",
        "--env-file",
        "--project-directory",
        "--ansi",
        "--parallel",
        "--progress",
    ];
    let skip = |words: &[String], mut i: usize, takes: &[&str]| {
        while let Some(t) = words.get(i) {
            if !t.starts_with('-') || t == "-" {
                break;
            }
            if takes.contains(&t.as_str()) {
                i += 1;
            }
            i += 1;
        }
        i
    };
    let compose_cli = head.ends_with("-compose");
    let mut i = skip(rest, 0, if compose_cli { &COMPOSE } else { &GLOBAL });
    let mut compose = compose_cli;
    if !compose_cli {
        match rest.get(i).map(String::as_str) {
            Some("container") => i += 1,
            Some("compose") => {
                compose = true;
                i = skip(rest, i + 1, &COMPOSE);
            }
            _ => {}
        }
    }
    let sub = rest.get(i).map(String::as_str)?;
    let label = if compose {
        format!("{head} {} {sub}", if compose_cli { "" } else { "compose" }).replace("  ", " ")
    } else {
        format!("{head} {sub}")
    };
    let args = &rest[i + 1..];
    let (short, long): (&str, &[&str]) = match sub {
        "exec" => (
            "euw",
            &["env", "env-file", "user", "workdir", "detach-keys", "index"],
        ),
        "run" => (
            "aceghlmpuvw",
            &[
                "add-host",
                "annotation",
                "attach",
                "blkio-weight",
                "cap-add",
                "cap-drop",
                "cgroup-parent",
                "cgroupns",
                "cidfile",
                "cpu-period",
                "cpu-quota",
                "cpu-rt-period",
                "cpu-rt-runtime",
                "cpu-shares",
                "cpus",
                "cpuset-cpus",
                "cpuset-mems",
                "device",
                "device-cgroup-rule",
                "device-read-bps",
                "device-read-iops",
                "device-write-bps",
                "device-write-iops",
                "dns",
                "dns-option",
                "dns-search",
                "domainname",
                "entrypoint",
                "env",
                "env-file",
                "expose",
                "gpus",
                "group-add",
                "health-cmd",
                "health-interval",
                "health-retries",
                "health-start-period",
                "health-start-interval",
                "health-timeout",
                "hostname",
                "ip",
                "ip6",
                "ipc",
                "isolation",
                "kernel-memory",
                "label",
                "label-file",
                "link",
                "link-local-ip",
                "log-driver",
                "log-opt",
                "mac-address",
                "memory",
                "memory-reservation",
                "memory-swap",
                "memory-swappiness",
                "mount",
                "name",
                "network",
                "network-alias",
                "oom-score-adj",
                "pid",
                "pids-limit",
                "platform",
                "publish",
                "pull",
                "restart",
                "runtime",
                "security-opt",
                "shm-size",
                "stop-signal",
                "stop-timeout",
                "storage-opt",
                "sysctl",
                "tmpfs",
                "ulimit",
                "user",
                "userns",
                "uts",
                "volume",
                "volume-driver",
                "volumes-from",
                "workdir",
            ],
        ),
        _ => return None,
    };
    let mut entrypoint: Option<String> = None;
    let mut j = 0;
    while let Some(t) = args.get(j) {
        if t == "--" {
            j += 1;
            break;
        }
        if !t.starts_with('-') || t == "-" {
            break;
        }
        if let Some(name) = t.strip_prefix("--") {
            match name.split_once('=') {
                Some(("entrypoint", v)) => entrypoint = Some(v.to_string()),
                Some(_) => {}
                None if long.contains(&name) => {
                    if name == "entrypoint" {
                        entrypoint = args.get(j + 1).cloned();
                    }
                    j += 1;
                }
                None => {}
            }
        } else {
            let letters: Vec<char> = t.chars().skip(1).collect();
            if let Some(k) = letters.iter().position(|c| short.contains(*c)) {
                if k + 1 == letters.len() {
                    j += 1;
                }
            }
        }
        j += 1;
    }
    // The container or the image, then what runs there.
    Some((label, entrypoint, args.get(j + 1..)?))
}

/// What `kubectl exec … -- COMMAND…` (and `oc exec`) runs in the pod: the
/// words after `--`, run as they are. `kubectl run … -- …` and `kubectl
/// debug … -- …` run theirs in a pod too. With the subcommand.
fn kubectl_exec_line(rest: &[String]) -> Option<(String, String)> {
    let (at, sub) = rest
        .iter()
        .enumerate()
        .find(|(_, t)| matches!(t.as_str(), "exec" | "run" | "debug"))?;
    let dashdash = rest.iter().position(|t| t == "--")?;
    if dashdash < at {
        return None;
    }
    let command = &rest[dashdash + 1..];
    (!command.is_empty()).then(|| (sub.clone(), quote_words(command)))
}

/// What `machinectl shell HOST cmd …`, `lxc exec INSTANCE [--] cmd …`
/// (and `incus exec`) and `lxc-attach … -- cmd …` run in the machine or the
/// container: the words after the machine's name, or after `--`.
fn machine_line(head: &str, rest: &[String]) -> Option<String> {
    let (sub, value_long): (Option<&str>, &[&str]) = match head {
        "machinectl" => (Some("shell"), &["uid", "setenv", "machine", "host"]),
        "lxc" | "incus" => (
            Some("exec"),
            &["env", "user", "group", "cwd", "mode", "project"],
        ),
        _ => (None, &[]),
    };
    let Some(sub) = sub else {
        // lxc-attach: only what follows `--` is a command.
        let at = rest.iter().position(|t| t == "--")?;
        let command = &rest[at + 1..];
        return (!command.is_empty()).then(|| quote_words(command));
    };
    let mut i = rest.iter().position(|t| t == sub)? + 1;
    let mut named = false;
    while let Some(t) = rest.get(i) {
        if t == "--" {
            i += 1;
            break;
        }
        if let Some(name) = t.strip_prefix("--") {
            if !name.contains('=') && value_long.contains(&name) {
                i += 1;
            }
        } else if !t.starts_with('-') {
            if named {
                break;
            }
            named = true;
        }
        i += 1;
    }
    let command = rest.get(i..).unwrap_or_default();
    (named && !command.is_empty()).then(|| quote_words(command))
}

/// What `wsl` runs in the Linux distribution: the words after `-e` or
/// `--exec`, as they are, or the words after its options (or `--`) as a
/// line its shell runs. A management option (`--install`, `--list`,
/// `--shutdown` and their kind) runs no command.
fn wsl_line(rest: &[String]) -> Option<String> {
    const VALUE: [&str; 7] = [
        "-d",
        "--distribution",
        "-u",
        "--user",
        "--cd",
        "--shell-type",
        "--distribution-id",
    ];
    let line = |words: &[String]| Some(words.join(" ")).filter(|l| !l.trim().is_empty());
    let mut i = 0;
    while let Some(t) = rest.get(i) {
        match t.as_str() {
            "--" => return line(&rest[i + 1..]),
            "-e" | "--exec" => {
                let command = &rest[i + 1..];
                return (!command.is_empty()).then(|| quote_words(command));
            }
            v if VALUE.contains(&v) => i += 2,
            "--system" => i += 1,
            v if v.starts_with('-') => return None,
            _ => return line(&rest[i..]),
        }
    }
    None
}

/// What `tmux` runs: the shell command of `new-session`, `new-window`,
/// `split-window`, `respawn-pane` and `respawn-window` (one word is a line
/// for the shell; more are a command run as words), what `send-keys` types
/// into a pane up to an `Enter`, and the `-c` string tmux hands its shell.
/// Text sent with no `Enter`, or key for key (`-l`), is read too where it is
/// more than one word (0.30.2): the `Enter` can come with the next call, and
/// `y` or `:q` is no command. Commands joined by `;` (written `\;`) are read
/// each.
fn tmux_lines(rest: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(t) = rest.get(i) {
        match t.as_str() {
            "-c" => {
                out.extend(rest.get(i + 1).cloned());
                return out;
            }
            "-L" | "-S" | "-f" | "-T" => i += 2,
            v if v.starts_with('-') => i += 1,
            _ => break,
        }
    }
    let commands = rest[i.min(rest.len())..].split(|t| t == ";" || t == "\\;");
    for words in commands {
        let Some(name) = words.first() else {
            continue;
        };
        let args = &words[1..];
        match name.as_str() {
            "new-session" | "new" | "new-window" | "neww" | "split-window" | "splitw"
            | "respawn-pane" | "respawnp" | "respawn-window" | "respawnw" => {
                let mut k = 0;
                while let Some(a) = args.get(k) {
                    if a == "--" {
                        k += 1;
                        break;
                    }
                    if !a.starts_with('-') || a == "-" {
                        break;
                    }
                    let takes = a
                        .chars()
                        .skip(1)
                        .position(|c| "cefFnstxylp".contains(c))
                        .is_some_and(|p| p + 2 == a.len());
                    k += if takes { 2 } else { 1 };
                }
                let command = args.get(k..).unwrap_or_default();
                match command.len() {
                    0 => {}
                    1 => out.push(command[0].clone()),
                    _ => out.push(quote_words(command)),
                }
            }
            "send-keys" | "send" => {
                let mut k = 0;
                let mut literal = false;
                while let Some(a) = args.get(k) {
                    if !a.starts_with('-') || a == "-" {
                        break;
                    }
                    // `-H` takes characters by their numbers, and `-X` a
                    // command of tmux's copy mode.
                    if a.contains(['H', 'X']) {
                        k = args.len();
                        break;
                    }
                    literal |= a.contains('l');
                    k += if a.ends_with('N') || a.ends_with('t') {
                        2
                    } else {
                        1
                    };
                }
                let mut typed = String::new();
                for key in args.get(k..).unwrap_or_default() {
                    match key.as_str() {
                        _ if literal => typed.push_str(key),
                        "Enter" | "C-m" | "KPEnter" | "C-j" => {
                            if !typed.trim().is_empty() {
                                out.push(std::mem::take(&mut typed));
                            }
                        }
                        "C-c" | "C-u" => typed.clear(),
                        "Space" => typed.push(' '),
                        _ => typed.push_str(key),
                    }
                }
                out.extend(typed_lines(&typed));
            }
            _ => {}
        }
    }
    out
}

/// What of a text typed into a running program is a line for its shell: each
/// line it ends itself, and what is left where that is more than one word.
fn typed_lines(text: &str) -> Vec<String> {
    let (ended, rest) = match text.rfind(['\n', '\r']) {
        Some(at) => text.split_at(at + 1),
        None => ("", text),
    };
    ended
        .split(['\n', '\r'])
        .chain((rest.split_whitespace().count() > 1).then_some(rest))
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

/// What `screen -X stuff '…'` types into a window, where `^M`, `\r`, `\n` and
/// their octal spellings end a line.
fn screen_lines(rest: &[String]) -> Vec<String> {
    let Some(text) = rest
        .iter()
        .position(|t| t == "-X")
        .and_then(|at| rest.get(at + 1..))
        .filter(|command| command.first().is_some_and(|c| c == "stuff"))
        .and_then(|command| command.get(1))
    else {
        return Vec::new();
    };
    let mut text = text.clone();
    for end in ["^M", "^J", "\\r", "\\n", "\\015", "\\012"] {
        text = text.replace(end, "\n");
    }
    typed_lines(&text)
}

/// The shell this segment's command is, when the script it is given is a
/// process substitution (`bash <(…)`, `. <(…)`) or its input is one (`bash <
/// <(…)`).
fn reads_a_substitution(words: &[String], chain: &[(String, usize)]) -> Option<String> {
    let (head, at) = chain.last()?;
    let shell = POSIX_SHELLS.contains(&head.as_str());
    if !shell && !matches!(head.as_str(), "source" | ".") {
        return None;
    }
    let script = words[at + 1..].iter().find(|t| !t.starts_with('-'));
    match script {
        Some(t) => t.starts_with("<(").then(|| head.clone()),
        None => shell.then(|| head.clone()),
    }
}

/// The shell this segment's command is, when it reads its commands from its
/// input: `sh`, `bash -s`, `zsh -` with no `-c` and no script file,
/// `powershell -Command -` (or `-File -`, or a lone `-`), and `cmd` with no
/// `/c` or `/k`. With how a reason names it and the shell that reads what
/// it is fed.
fn stdin_shell(words: &[String], chain: &[(String, usize)]) -> Option<(String, Reading)> {
    let (head, at) = chain.last()?;
    let args = &words[at + 1..];
    let input = |t: &String| matches!(t.as_str(), "/dev/stdin" | "/dev/fd/0" | "/proc/self/fd/0");
    match head.as_str() {
        "source" | "." => args
            .first()
            .is_some_and(input)
            .then(|| (head.clone(), Reading::Posix)),
        h if POSIX_SHELLS.contains(&h) && args.first().is_some_and(input) => {
            Some((head.clone(), Reading::Posix))
        }
        h if POSIX_SHELLS.contains(&h) || h == "ksh" => {
            let mut i = 0;
            while let Some(t) = args.get(i) {
                if t == "--" || t == "-" {
                    i += 1;
                    break;
                }
                if !t.starts_with('-') && !t.starts_with('+') {
                    break;
                }
                if !t.starts_with("--") {
                    if t[1..].contains('c') {
                        return None;
                    }
                    if t[1..].contains('s') {
                        return Some((head.clone(), Reading::Posix));
                    }
                    if t == "-o" || t == "+o" || t == "-O" || t == "+O" {
                        i += 1;
                    }
                }
                i += 1;
            }
            (i >= args.len()).then(|| (head.clone(), Reading::Posix))
        }
        "powershell" | "pwsh" => {
            let reads_input = args.iter().enumerate().any(|(k, a)| {
                let name = a
                    .strip_prefix("--")
                    .or_else(|| a.strip_prefix('-'))
                    .or_else(|| a.strip_prefix('/'))
                    .map(str::to_ascii_lowercase)
                    .unwrap_or_default();
                let command_or_file = name == "c"
                    || name == "f"
                    || (name.len() >= 3 && "command".starts_with(&name))
                    || (name.len() >= 2 && "file".starts_with(&name));
                a == "-" || (command_or_file && args.get(k + 1).is_some_and(|n| n == "-"))
            });
            reads_input.then(|| (format!("{head} -Command -"), Reading::PowerShell))
        }
        "cmd" => {
            let runs_string = args.iter().any(|a| {
                let l = a.to_ascii_lowercase();
                l == "/c" || l == "/k"
            });
            (!runs_string).then(|| ("cmd".to_string(), Reading::Cmd))
        }
        _ => None,
    }
}

/// What a segment prints when it is a literal: `echo` (or PowerShell's
/// `Write-Output`) of words the shell expands nothing in, `printf` of such
/// a format and arguments, and, fed to PowerShell, a quoted string alone,
/// which a PowerShell pipeline passes on as it is. Behind a wrapper that
/// keeps its output as it is, a group's `{` or a function's header
/// (`delete::output_head`): until 0.28.0 `env echo ~/.ssh/authorized_keys
/// | xargs rm` printed nothing the gate knew, and the delete was asked.
pub(crate) fn literal_printed(command: &str, powershell: bool) -> Option<String> {
    let toks = crate::delete::tokenize_detailed(command);
    let first = toks.first()?;
    let raw = command.trim_start();
    if powershell && toks.len() == 1 && (raw.starts_with('\'') || raw.starts_with('"')) {
        return (first.single_quoted || !first.text.contains('$')).then(|| first.text.clone());
    }
    let texts: Vec<String> = toks.iter().map(|t| t.text.clone()).collect();
    let at = crate::delete::output_head(&texts).map_or(0, |(_, at)| at);
    literal_output_of(&toks[at.min(toks.len())..])
}

/// What a literal `$( … )` or backtick substitution prints (`literal_output_of`).
fn literal_output(inner: &str) -> Option<String> {
    let segs = split_segments(inner);
    if segs.len() != 1 || !segs[0].redirects.is_empty() {
        return None;
    }
    literal_output_of(&crate::delete::tokenize_detailed(segs[0].command()))
}

/// What `echo` or `printf` prints, when every word after it is a literal:
/// nothing the shell expands (`$`, a backtick) or opens (`*`, `?`, `[`),
/// unless single quotes keep it. `None` for anything else.
pub(crate) fn literal_output_of(toks: &[crate::delete::Tok]) -> Option<String> {
    let (first, rest) = toks.split_first()?;
    let literal = |t: &crate::delete::Tok| {
        t.single_quoted || !(t.text.contains(['$', '`', '[']) || t.has_glob())
    };
    if !rest.iter().all(literal) {
        return None;
    }
    match crate::delete::command_head(&first.text).as_str() {
        "echo" | "write-output" | "write" => {
            let mut words = rest;
            let mut escapes = false;
            while let Some(w) = words.first() {
                let flags = w.text.len() > 1
                    && w.text.starts_with('-')
                    && w.text[1..].chars().all(|c| matches!(c, 'n' | 'e' | 'E'));
                if !flags {
                    break;
                }
                escapes |= w.text.contains('e');
                words = &words[1..];
            }
            let text = words
                .iter()
                .map(|t| t.text.as_str())
                .collect::<Vec<_>>()
                .join(" ");
            if escapes {
                unescape(&text)
            } else {
                Some(text)
            }
        }
        "printf" => {
            let (format, args) = rest.split_first()?;
            if format.text.starts_with('-') {
                return None;
            }
            let args: Vec<&str> = args.iter().map(|t| t.text.as_str()).collect();
            printf_literal(&format.text, &args)
        }
        _ => None,
    }
}

/// `\n`, `\t` and `\\` read as printf and `echo -e` read them; any other
/// escape is not read.
fn unescape(text: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next()? {
            'n' => out.push('\n'),
            't' => out.push('\t'),
            '\\' => out.push('\\'),
            _ => return None,
        }
    }
    Some(out)
}

/// What `printf FORMAT ARGS…` prints, for a format with `%s`, `%%` and the
/// escapes `unescape` reads, used again while arguments remain. Any other
/// conversion is not read.
fn printf_literal(format: &str, args: &[&str]) -> Option<String> {
    let format = unescape(format)?;
    let mut out = String::new();
    let mut next = 0usize;
    loop {
        let mut used = false;
        let mut chars = format.chars();
        while let Some(c) = chars.next() {
            if c != '%' {
                out.push(c);
                continue;
            }
            match chars.next()? {
                '%' => out.push('%'),
                's' => {
                    out.push_str(args.get(next).copied().unwrap_or(""));
                    next += 1;
                    used = true;
                }
                _ => return None,
            }
        }
        if !used || next >= args.len() {
            return Some(out);
        }
    }
}

/// `text` with every `$( … )` and backtick substitution in it read as what
/// it prints, when each one is a literal `echo` or `printf`
/// (`literal_output`): `$(echo kubectl) delete pod web-1` is `kubectl
/// delete pod web-1`, and `eval "$(printf 'rm -rf %s' x)"` is `eval "rm
/// -rf x"`. Until Dec 2026 the gate judged such a line by the words as
/// written, `$(echo kubectl)` being a command no rule names, and `kubectl
/// delete pod web-1` spelled that way was asked in enforce mode and ran in
/// observe mode (measured on 0.26.3, Dec 8, 2026). `None` when there is
/// none, or one of them is anything else: a command whose output the gate
/// cannot know leaves the words as written. What is printed is word-split
/// as the shell splits it, so a newline in it stands as a space.
fn fold_literal_substitutions(text: &str) -> Option<String> {
    fold_substitutions_with(text, &mut |inner, _| {
        let o = literal_output(inner)?;
        Some(o.trim_end_matches('\n').replace('\n', " "))
    })
}

/// `text` with every `$( … )` and backtick substitution in it read as what
/// `printed` says it prints, given its inner command and whether double
/// quotes hold it: `None` when there is none, or `printed` does not know
/// one of them.
pub(crate) fn fold_substitutions_with(
    text: &str,
    printed: &mut dyn FnMut(&str, bool) -> Option<String>,
) -> Option<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut folded = false;
    let (mut single, mut double) = (false, false);
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match c {
            '\\' if !single => {
                out.push(c);
                if let Some(n) = chars.get(i + 1) {
                    out.push(*n);
                }
                i += 2;
            }
            '\'' if !double => {
                single = !single;
                out.push(c);
                i += 1;
            }
            '"' if !single => {
                double = !double;
                out.push(c);
                i += 1;
            }
            '`' if !single => {
                let mut j = i + 1;
                while j < chars.len() && chars[j] != '`' {
                    if chars[j] == '\\' {
                        j += 1;
                    }
                    j += 1;
                }
                if j >= chars.len() {
                    return None;
                }
                let inner: String = chars[i + 1..j].iter().collect();
                out.push_str(&printed(&inner, double)?);
                folded = true;
                i = j + 1;
            }
            '$' if !single && chars.get(i + 1) == Some(&'(') && chars.get(i + 2) != Some(&'(') => {
                let start = i + 2;
                let j = crate::scan::substitution_end(&chars, start)?;
                let inner: String = chars[start..j].iter().collect();
                out.push_str(&printed(&inner, double)?);
                folded = true;
                i = j + 1;
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    folded.then_some(out)
}

/// The word a here-string feeds the command (`bash <<< 'kubectl delete pod
/// web-1'`), when it is a literal: nothing in it the shell expands, unless
/// single quotes keep it.
fn here_string(text: &str) -> Option<String> {
    let chars: Vec<char> = text.chars().collect();
    let (mut single, mut double) = (false, false);
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '\\' if !single => i += 1,
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            '<' if !single
                && !double
                && chars.get(i + 1) == Some(&'<')
                && chars.get(i + 2) == Some(&'<') =>
            {
                let rest: String = chars[i + 3..].iter().collect();
                let rest = rest.trim_start();
                let toks = crate::delete::tokenize_detailed(rest);
                let word = toks.first()?;
                let literal = word.single_quoted || !word.text.contains(['$', '`']);
                return (literal && !word.text.trim().is_empty()).then(|| word.text.clone());
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// The aliases a segment sets: `alias k=kubectl`, `alias rmf='rm -rf'`,
/// several to one `alias`. Read so that a later segment whose first word is
/// one of them is also read as the alias's text (`runner_lines`); a shell
/// that expands aliases runs that.
fn alias_definitions(command: &str) -> Vec<(String, String)> {
    let words = crate::delete::tokenize_public(command);
    if words.first().map(String::as_str) != Some("alias") {
        return Vec::new();
    }
    words[1..]
        .iter()
        .filter_map(|w| {
            let (name, value) = w.split_once('=')?;
            let ok = !name.is_empty()
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'));
            (ok && !value.trim().is_empty()).then(|| (name.to_string(), value.to_string()))
        })
        .collect()
}

/// Words as a shell reads them back: each one that holds anything but plain
/// characters single-quoted, so the line splits where the words did.
pub(crate) fn quote_words(words: &[String]) -> String {
    let mut out = String::new();
    for (k, w) in words.iter().enumerate() {
        if k > 0 {
            out.push(' ');
        }
        let plain = !w.is_empty()
            && w.chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_./:=@%+,{}".contains(c));
        if plain {
            out.push_str(w);
        } else {
            push_single_quoted(&mut out, w);
        }
    }
    out
}

/// Whether what a `-c` or `eval` string writes stays where the line's own
/// output goes, so a literal heredoc inside it can be a file's contents as
/// it would be typed at the top level. The wrapper is named plainly (`env
/// BASH_ENV=… sh -c` runs a file first), is not piped or sent to the
/// background, and none of its own redirections, outside the string, leads
/// to a process, to a descriptor other than stdout and stderr, or to a
/// descriptor's path: `sh -c "cat <<'EOF' … EOF" | sh` runs the body.
fn output_stays(seg: &Segment) -> bool {
    if matches!(seg.joiner, Joiner::Pipe | Joiner::Background) {
        return false;
    }
    let plain = crate::delete::tokenize_public(seg.command())
        .first()
        .map(|w| crate::delete::command_head(w))
        .is_some_and(|h| h == "eval" || POSIX_SHELLS.contains(&h.as_str()));
    if !plain {
        return false;
    }
    let outside = unquoted(&seg.text);
    if outside.contains(">(") {
        return false;
    }
    // `2>&1` and `>&2` keep the output where it was going; `>&3` sends it
    // to whatever descriptor 3 is.
    let dup_elsewhere = outside.match_indices(">&").any(|(k, _)| {
        let fd: String = outside[k + 2..]
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        fd != "1" && fd != "2"
    });
    !dup_elsewhere
        && !seg
            .redirects
            .iter()
            .any(|r| r.target.contains("/dev/") || r.target.contains("/proc/"))
}

/// `text` with every quoted part left out, escapes honored: what the shell
/// reads as operators and words of this segment itself, not of a string it
/// passes on.
fn unquoted(text: &str) -> String {
    let mut out = String::new();
    let mut quote: Option<char> = None;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) if c == q => quote = None,
            Some('"') if c == '\\' => {
                chars.next();
            }
            Some(_) => {}
            None if c == '\'' || c == '"' => quote = Some(c),
            None => {
                out.push(c);
                if c == '\\' {
                    if let Some(next) = chars.next() {
                        out.push(next);
                    }
                }
            }
        }
    }
    out
}

/// One shell segment, carrying the redirect targets found in it.
///
/// v0.16 §1.5. Segments and redirect targets used to come from two separate
/// public scanners over the same grammar, and callers chose which to trust —
/// `intent` read redirects per segment while `backup` re-scanned the raw
/// command (decision #37: two engines parsing the same input are already
/// disagreeing). One public type ends the choice: a segment arrives with its
/// redirects attached, from the same split.
///
/// `Deref<Target = str>` keeps every caller that only wants the text
/// unchanged; the field is private so the text cannot drift from the
/// redirects computed for it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Segment {
    text: String,
    /// The text with every redirection left out — operator, descriptor and
    /// target — and the comment it ends in, so a caller reading the command's
    /// own words does not take `2>/dev/null` for a file it deletes, or the
    /// last word of a comment for where a copy lands. Built by the split from
    /// the spans it found; nothing re-scans (#61).
    command: String,
    /// Files this segment writes over, in order of appearance.
    pub redirects: Vec<Overwrite>,
    /// The shell wrapper this segment was read through, as `sh -c`, when
    /// `split_segments_deep` found it inside a `-c` string, or as `cmd /c`
    /// or `powershell -Command` inside a Windows shell's string (#64).
    /// `None` for a segment typed at the top level (#62).
    pub via: Option<String>,
    /// True when this segment is a shell wrapper whose `-c` string was read
    /// and follows it as segments of its own. The policy treats such a
    /// segment as transparent unless a rule names it: the string inside
    /// decides, not the policy default applied to `sh` (#65, decision of
    /// 2026-09-03).
    pub wraps: bool,
    /// True when this segment is scaffolding a harness puts around the
    /// command it actually runs. Claude Code sends every Bash tool call as
    /// `shopt -u extglob 2>/dev/null || true && { \builtin unalias --
    /// 'unsetenv'; \builtin unset -f -- 'unsetenv'; } >/dev/null 2>&1 || true
    /// && eval '<cmd>' < /dev/null && pwd -P >| /tmp/claude-<hex>-cwd`, with
    /// `setopt …` under zsh and a `source ~/.claude/shell-snapshots/….sh`
    /// in front when its snapshot exists (measured Sep 10, 2026, under
    /// `wrap`). Each of those pieces is recognised by exact form, and only
    /// inside a `-c` string; the policy treats it as transparent unless a
    /// rule names it, the same way it treats an unnamed wrapper. The
    /// command inside the `eval` decides. Anything the harness changes in
    /// that preamble stops matching and falls back to the default: closed.
    pub scaffold: bool,
    /// True when this segment is nothing but a simple assignment,
    /// `NAME=value` or `export NAME=value`, with a literal path-like value.
    /// It runs nothing; the value it binds has already been substituted into
    /// the segments after it (see `expand_into`), so the policy treats it as
    /// transparent unless a rule names it, and the context check leaves it
    /// out. Claude Code's startup snapshot opens with one
    /// (`SNAPSHOT_FILE=<path>`, then 41 or 148 segments using it), and read
    /// as an unmatched segment it was the whole reason the zsh form fell to
    /// the default (Sep 12, 2026, #94).
    pub binds: bool,
    /// True when the segment was nothing but shell control flow: `for c in
    /// npm yarn pnpm`, `done`, `fi`, `then`, `{`. Such a segment runs
    /// nothing; the commands it governs are segments of their own. Claude
    /// Code 2.1.280's startup probe (`sh -c "uname -s … for c in npm yarn
    /// pnpm; do command -v …; done"`) was refused on the `for` line, which
    /// matched no rule and fell to the default (measured in a live Herdr
    /// session, Sep 24, 2026). A leading keyword before a command (`do
    /// command -v x`, `then echo`, `if [ -f x ]`) is stripped so the
    /// command is what is judged; `do rm -rf x` is still `rm -rf x`. A
    /// comment alone on its line (`# list the files`) runs nothing either
    /// and is marked the same way; until Oct 2026 it was an unmatched ask.
    pub keyword: bool,
    /// The pattern of a `case` arm and nothing else (`*)` alone on its line):
    /// the shell compares it with a word, and opens it into no names.
    pub arm: bool,
    /// A command in a string that something else than a plain shell hands
    /// on: with names of its own in it (`xargs -I{} sh -c 'rm {}'`), as
    /// somebody else (`sudo sh -c`), or to a shell that is not this one's
    /// kind (`cmd /c`). What its words say is not all of what runs.
    pub handed: bool,
    /// True when this segment feeds a heredoc with a quoted delimiter to
    /// `cat` or `tee` (`cat > src/app/page.tsx <<'EOF' … EOF`). The body is
    /// the file's contents, so the split steps over it and the segment is
    /// judged as the write it is, by its path and with the copy aside, the
    /// way a write through the Write tool is (decision of Oct 27, 2026).
    /// Until then every line of the body was a segment of its own, judged as
    /// a command: an agent writing a file through Bash was asked about each
    /// line of code, and a line naming `production` or holding a template
    /// literal escalated the write of an ordinary source file. On the first
    /// SynCircles run (Oct 25, 2026) that was the largest class of asks on
    /// real work. An unquoted delimiter expands `$(…)` and backticks in the
    /// body, so its lines are still read; so are the lines of a body fed to
    /// anything else, or through a pipe, a process substitution or a
    /// duplicated descriptor, because there the body runs; so are the lines
    /// of a file that runs on its own, a shell's startup file or a git hook
    /// (`runs_on_its_own`); and so is every body on a line that does
    /// anything else that could run the file or change what wrote it (an
    /// interpreter, a build tool, a shell, a function, an assignment, a group
    /// piped as a whole: `quiet`).
    pub literal_body: bool,
    /// True when this segment is a line of a literal heredoc's body that the
    /// shell never runs: a file's contents (`literal_data`), an
    /// interpreter's program (`interpreter_data`) or a commit message
    /// (`message_data`), kept read because the rest of the line could run
    /// the file (`quiet`), or because the interpreter or git reads it. Such
    /// a line is matched against deny rules and nothing else: a hard stop
    /// spelled in it still denies, a line that matches no rule is data and
    /// never the policy default, and no target in it is resolved, previewed
    /// or insured. Until Nov 2026 every such line was a command: on the
    /// SynCircles record (Oct 26 to Nov 5, 2026, 123 verdicts) 36 of the 38
    /// heredoc writes were on a line that also built, tested or committed,
    /// so each asked on its first body line without a rule
    /// (`import x from "y"`), and a JavaScript line with a template literal
    /// in a `python3 -` body was refused as an unresolved path
    /// (`${new URL(…)}`).
    pub body_line: bool,
    /// True for a `body_line` that is the text of something no shell runs
    /// on the line: a program handed to an interpreter, a commit message,
    /// or a file in a language that is not a shell's (`.rs`, `.ts`, `.py`,
    /// `.md`, by its name), where nothing on the line runs the file with a
    /// shell. A deny rule anchored at a command's start (`at *`) is not
    /// asked of it: such a line is prose or code, and a command is only a
    /// command where a shell reads it. A rule that finds its text anywhere
    /// (`*.claude*settings*`, `*rm -rf*`) is asked as before (0.29.0;
    /// until then a Rust comment's line `at 1 nothing is added.` was
    /// refused on the floor as `at`).
    pub prose: bool,
    /// Which text set apart from the line's own commands this segment was
    /// read out of, by where that text begins; 0 for a segment of the line
    /// itself. A heredoc's body is text to the shell that reads the line, or
    /// a program another one runs, and what stands behind a `;` in a comment
    /// (`# cd old; cd ..`) runs nowhere but in cmd.exe, which has none: a
    /// rule is asked of it, and what it assigns, moves or opens is over with
    /// it (`expand_into`).
    pub apart: usize,
    /// Whether this segment does not run on the way that is read
    /// (`Reading::Way`), or where no condition holds (`Reading::NotTaken`);
    /// such a reading leaves it out.
    unreached: bool,
    /// True when this segment was read out of another segment's words: the
    /// first command of a command substitution (`$( … )`, backticks) or of
    /// a process substitution (`<( … )`, `>( … )`), and whatever a wrapper
    /// in it runs. The shell runs it; until Nov 2026 nothing read it. The
    /// commands after a `;`, `&&` or `|` inside a substitution were already
    /// segments (the split cuts there), so `echo $(true; kubectl delete ns
    /// prod)` was denied while `echo $(kubectl delete ns prod; true)` was
    /// an ask, `x=$(rm -rf /)` matched the `*rm -rf*` rule and not the
    /// anchored `rm -rf /` one, and `x=$(cd .termaxa; echo x > policy.yaml)`
    /// wrote to `./policy.yaml` as far as the path rules could tell. In
    /// observe mode, where only the floor is held, each of those ran
    /// (measured Nov 13, 2026, on 0.21.8). Such a segment is previewed,
    /// insured and classified like any other, and its `cd` moves the rest
    /// of its substitution. The policy takes one thing from it, a deny;
    /// one no rule allows makes an allowed line an ask, as a `$( … )` the
    /// policy could not read always did (`commands_inside`).
    pub inside: bool,
    /// True when this segment runs on another machine or in a container: the
    /// command `ssh` hands the remote shell (or `parallel -S` hands its
    /// hosts), the one `docker exec`, `docker run` or `kubectl exec` runs in
    /// a container, and whatever those read in their turn. It is matched
    /// against deny rules and nothing else, as a line of a heredoc's body
    /// is (`body_line`): a hard stop is one wherever it runs, and no path in
    /// it is this machine's, so nothing in it is resolved, previewed,
    /// insured, classified or read for context, and one that matches no
    /// rule asks nothing. Until Dec 2026 such a command was not read at
    /// all: `ssh host 'kubectl delete pod web-1'` and `docker exec web
    /// kubectl delete pod web-1` were asked in enforce mode by the policy's
    /// default and ran in observe mode, where the same command typed was
    /// refused on the floor (measured on 0.26.3, Dec 8, 2026).
    pub elsewhere: bool,
    /// True when the reading stopped at this segment with a command still
    /// inside it: a substitution past `MAX_INNER_DEPTH` levels, a `-c`
    /// string past `MAX_WRAP_DEPTH`, or one substitution more than
    /// `MAX_INNER_COMMANDS` on the line. Nothing read what that command
    /// is, so no verdict on the segment's own words covers it, and the
    /// policy refuses the line in every mode (`Policy::evaluate_command`).
    /// Until Nov 2026 the reading stopped without a word: `cat <(cat <(cat
    /// <(cat <(cat <(kubectl delete pod web-1)))))` was allowed by `cat *`
    /// (measured Nov 13, 2026).
    pub unread: bool,
    /// An expansion of a value the line assigns that the reading being
    /// judged does not compute (`params::expand`), as written: an extglob
    /// pattern, arithmetic past integers and lengths, zsh's flags. Where
    /// the write it names lands is not known, and the policy refuses the
    /// line in every mode, as it does an unread one.
    pub uncomputed: Option<String>,
    /// The operator that ended this segment, which decides whether a `cd`
    /// in it carries over to the next one: through `&&`, `;` and a newline
    /// it does; through `|` and `&` it ran in a subshell and does not.
    pub(crate) joiner: Joiner,
    /// The stages of the pipeline before this segment, as written, nearest
    /// first: `find . -name x` and then nothing for the `xargs rm` of
    /// `find . -name x | xargs rm`. Empty when nothing is piped into it.
    /// What the stages print is what a command that reads its input as
    /// words takes as its words (`names::fed_segments`).
    pub upstream: Vec<String>,
    /// What this segment reads on its standard input, where the line says.
    pub stdin: Option<Stdin>,
    /// Whether `stdin` is what the command reads to the letter: the shell
    /// expands nothing in it, a heredoc's word being quoted or nothing in
    /// the body asking for it.
    pub stdin_exact: bool,
    /// The control keywords taken off the front of this segment, in order:
    /// `do` for `do rm $f`, `while` for `while read f`. What opens a loop
    /// and what runs in it are read from them (`names::fed_segments`).
    pub leaders: Vec<String>,
    /// The directory this segment runs in, relative to the one the command
    /// line starts in: every `cd` before it on the same line, in order.
    /// `split_segments_deep` fills it; read it with `run_dir`.
    ///
    /// Until Oct 2026 every reader resolved a relative path against the
    /// directory the line started in, whatever came before it. `cd .termaxa
    /// && echo x > policy.yaml` was judged as a write to `./policy.yaml`,
    /// matched no path rule, and was allowed through the hook while the
    /// same write spelled `echo x > .termaxa/policy.yaml` was a floor deny;
    /// `cd .claude && echo {} > settings.json` unhooked the gate the same
    /// way. Allowed from v0.18.6, when `cd *` joined the starter, through
    /// v0.21.3 (measured Oct 12, 2026, each release binary against its own
    /// starter). The preview and the insurance had the same blind spot:
    /// `cd ../wt && rm -r data` counted and copied `./data` (Max
    /// Petrusenko's field report, Oct 9, 2026).
    pub dir: RunDir,
}

/// What a segment reads on its standard input, as the line gives it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Stdin {
    /// The body of a heredoc, or a here-string.
    Text(String),
    /// `< file`, as written.
    File(String),
}

/// The operator between two segments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Joiner {
    /// `&&`: the next segment runs only if this one succeeded.
    And,
    /// `||`: the next segment runs only if this one failed.
    Or,
    /// `;` or a newline: the next segment runs either way.
    Sequence,
    /// `|`: both sides run in subshells.
    Pipe,
    /// `&`: this segment runs in the background, in a subshell.
    Background,
    /// The end of the line.
    End,
}

/// Where a segment runs, as `Segment::dir` records it.
#[derive(Debug, Clone, PartialEq, Eq, Default, Hash)]
pub enum RunDir {
    /// The directory the command line starts in.
    #[default]
    Start,
    /// Moved by the `cd`s before it, in order, each applied to the last.
    Moved(Vec<CdStep>),
    /// A `cd` the gate could read only the end of came first: after `cd
    /// "$(git rev-parse --show-toplevel)/.claude"` the shell is somewhere
    /// ending in `.claude`, wherever the repository is. A relative path
    /// after it has a known end too, and a path rule written to match at
    /// any depth (`*/.claude/settings*.json`) can match that end.
    Ending(Vec<String>),
    /// A `cd` the gate cannot follow came first: `cd "$X"`, a bare `popd`,
    /// a `cd` under `if` or after `||`. A relative path after it names
    /// nothing the gate can know.
    Unknown,
}

/// One `cd`, as written.
#[derive(Debug, Clone, PartialEq, Eq, Default, Hash)]
pub struct CdStep {
    pub path: String,
    /// False when the shell carries on whether or not the `cd` succeeded
    /// (`;`, a newline): then it counts only if the directory exists. After
    /// `&&` the rest runs only where the `cd` went, so it always counts.
    pub sure: bool,
    /// The shell expands the path before `cd` sees it (`cd .cla*`). It is
    /// expanded against the directory it runs in, as the delete preview
    /// expands a target (`delete::expand_glob`), and counts only when
    /// exactly one directory matches.
    pub glob: bool,
    /// Which directory it is, where the shell kept it.
    pub to: Goes,
    /// The line has made it by then: it is there, if not yet.
    pub made: bool,
}

/// Where a step goes: to the path it says, or to a directory the shell kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub enum Goes {
    #[default]
    ToPath,
    /// `ToPath`, from a directory the gate does not know: `cd -` after it
    /// goes back there.
    FromNowhere,
    /// `pushd x`, which `popd` takes back.
    Pushed,
    /// `cd -`: where the shell was before its last move.
    Back,
    /// `popd`.
    Popped,
    /// Either of them behind a move that is not made on the way through the
    /// line that is read, which leaves it nothing to go back to.
    Nowhere,
}

impl CdStep {
    /// Where the step's own path leads from `here`, if that is known.
    fn from(&self, here: Option<&std::path::Path>) -> Option<std::path::PathBuf> {
        let whole = crate::delete::is_dir_independent(&self.path);
        let nowhere = std::path::Path::new("/");
        let here = here.or(whole.then_some(nowhere))?;
        let written = || crate::delete::resolve_path_in(&self.path, here);
        if !self.glob {
            return Some(written());
        }
        match crate::words::directory(&self.path, here) {
            crate::words::Goes::To(one) => Some(one),
            // A bracket or a brace that matches nothing is the word as
            // written, and `cd app/[id]` goes to the directory of that name.
            crate::words::Goes::AsWritten if !self.path.contains(['*', '?']) => Some(written()),
            // Several, a file, or a `*` that matches nothing yet: the
            // shell's choice is not known.
            _ => None,
        }
    }
}

impl RunDir {
    /// Marks the last move as one into a folder the line has made, where that
    /// is among `made`.
    fn mark_what_is_made(&mut self, start: &std::path::Path, made: &[std::path::PathBuf]) {
        let RunDir::Moved(steps) = self else {
            return;
        };
        let Some(last) = steps.pop() else {
            return;
        };
        let before = RunDir::Moved(std::mem::take(steps)).places(start).0;
        let there = last.from(before.as_deref());
        let made = there.is_some_and(|there| made.iter().any(|m| m.starts_with(&there)));
        *self = match std::mem::take(self) {
            RunDir::Moved(mut steps) => {
                steps.push(CdStep { made, ..last });
                RunDir::Moved(steps)
            }
            other => other,
        };
    }

    /// Whether where this is hangs on what the gate cannot read when the line
    /// starts in `start`: a word (`cd "$X"`), or a folder an earlier line
    /// left (`cd -`). Not one that is unknown for a `cd` that may have failed.
    pub(crate) fn is_unread(&self, start: &std::path::Path) -> bool {
        let RunDir::Moved(steps) = self else {
            return *self != RunDir::Start;
        };
        let since = steps
            .iter()
            .rposition(|step| crate::delete::is_dir_independent(&step.path))
            .map_or(0, |anew| anew + 1);
        (since..steps.len()).any(|k| {
            matches!(steps[k].to, Goes::Back | Goes::Popped)
                && RunDir::Moved(steps[..=k].to_vec())
                    .places(start)
                    .0
                    .is_none()
        })
    }

    /// Where the shell is, and where it was before its last move, when the
    /// line starts in `start`; `None` for one the gate does not know.
    pub(crate) fn places(
        &self,
        start: &std::path::Path,
    ) -> (Option<std::path::PathBuf>, Option<std::path::PathBuf>) {
        let mut here = Some(start.to_path_buf());
        // Where the shell was before the line is not known. Bash 4 and later
        // take `OLDPWD` from the environment, bash 3.2, the one macOS has,
        // leaves it unset, so `cd -` fails and the shell stays, and zsh, which
        // Claude Code runs a command in on a Mac, starts with it the folder it
        // is in. Until 0.30.4 the gate took the environment's, so under zsh
        // `cd - && rm -rf src` was judged as a delete in another folder.
        let mut before: Option<std::path::PathBuf> = None;
        let mut pushed: Vec<Option<std::path::PathBuf>> = Vec::new();
        let steps = match self {
            RunDir::Start => return (here, before),
            RunDir::Unknown | RunDir::Ending(_) => return (None, None),
            RunDir::Moved(steps) => steps,
        };
        for step in steps {
            let from = here.take();
            let next = match step.to {
                Goes::ToPath | Goes::FromNowhere => step.from(from.as_deref()),
                Goes::Pushed => {
                    pushed.push(from.clone());
                    step.from(from.as_deref())
                }
                Goes::Back => before.take(),
                Goes::Popped => pushed.pop().flatten(),
                Goes::Nowhere => None,
            };
            // `mkdir x; cd x; …` or a typo: whether the shell is in `x` or
            // still here depends on what ran first. A step that says a whole
            // path is known again, whatever came before it.
            here = next.filter(|next| step.sure || step.made || next.is_dir());
            before = from.filter(|_| step.to != Goes::FromNowhere && here.is_some());
        }
        (here, before)
    }
}

impl Segment {
    /// Whether this segment's output is the next segment's input (`|`).
    pub fn pipes_on(&self) -> bool {
        matches!(self.joiner, Joiner::Pipe)
    }

    /// The directory this segment runs in when the line starts in `start`,
    /// or `None` when a `cd` before it cannot be followed, in full or in
    /// part (`run_dir_end` has the part).
    pub fn run_dir(&self, start: &std::path::Path) -> Option<std::path::PathBuf> {
        self.dir.places(start).0
    }

    /// What is known of the end of the directory this segment runs in, when
    /// the directory itself is not: `.claude` after `cd "$(git rev-parse
    /// --show-toplevel)/.claude"`, nothing (empty) after `cd "$X"`.
    /// `start_end` is `None` when the directory the line starts in is known,
    /// and otherwise what is known of its end (a segment read on its own,
    /// from a line that moved before it); a `cd` on this line extends it.
    /// `None` when the directory is known. A glob step `run_dir` could not
    /// expand leaves the directory unknown past the glob, so what follows
    /// the glob is the end (`wt*/.claude` ends in `.claude`); when it did
    /// expand, the directory is known and this is not read.
    pub fn run_dir_end(&self, start_end: Option<&[String]>) -> Option<Vec<String>> {
        match &self.dir {
            RunDir::Ending(end) => Some(end.clone()),
            RunDir::Unknown => Some(Vec::new()),
            RunDir::Start => start_end.map(<[String]>::to_vec),
            RunDir::Moved(steps) => {
                let mut end: Option<Vec<String>> = start_end.map(<[String]>::to_vec);
                for step in steps {
                    if matches!(step.to, Goes::Back | Goes::Popped | Goes::Nowhere) {
                        end = Some(Vec::new());
                    } else if step.glob {
                        end = Some(end_after_glob(&step.path));
                    } else if crate::delete::is_dir_independent(&step.path) {
                        // An absolute step would make the directory known,
                        // which `run_dir` does not follow from an unknown
                        // start: nothing is known of the end past it.
                        end = end.map(|_| Vec::new());
                    } else if let Some(e) = end.as_mut() {
                        *e = crate::delete::join_end(e, &step.path);
                    }
                }
                end
            }
        }
    }
}

impl Segment {
    /// The segment's own words: program, flags and operands, with the
    /// redirections and the comment removed. `rm -rf ./cache > /dev/null
    /// 2>&1 # stale` reads `rm -rf ./cache`. Use this to find what a command
    /// acts on; use the `Deref` text to match rules against what was typed.
    pub fn command(&self) -> &str {
        &self.command
    }
}

impl std::ops::Deref for Segment {
    type Target = str;
    fn deref(&self) -> &str {
        &self.text
    }
}

impl std::fmt::Display for Segment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

/// Tests compare segment lists against string literals; the comparison is on
/// the text alone, which is the only part a string literal can speak for.
impl PartialEq<&str> for Segment {
    fn eq(&self, other: &&str) -> bool {
        self.text == *other
    }
}

/// A file this command will write over, and how.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Overwrite {
    /// The path as written, before resolution.
    pub target: String,
    /// True when the write truncates (`>`), false when it appends (`>>`).
    /// Only truncation destroys, and the distinction is the whole point:
    /// a gate that treats `>>` as destructive fires on every log line.
    pub truncates: bool,
}

/// A write to one of these destroys nothing: they are discard devices, not
/// files. Excluding them here — the single extraction point — keeps every
/// engine consistent: no intent, no insurance, no breaker pressure for
/// `> /dev/null`, which is the most common redirect in existence.
fn is_sink(target: &str) -> bool {
    matches!(
        target.to_ascii_lowercase().as_str(),
        "/dev/null"
            | "/dev/zero"
            | "/dev/stdout"
            | "/dev/stderr"
            | "/dev/tty"
            | "/dev/full"
            | "nul"
    )
}

/// Is the `&` at `i` part of a redirection rather than a command separator?
/// `2>&1`, `1>&2`, `<&-` have `>` or `<` immediately before; `&>log` and
/// `&>>log` have `>` immediately after.
fn is_redirection_amp(chars: &[char], i: usize) -> bool {
    let prev_is_redirect = i > 0 && matches!(chars[i - 1], '>' | '<');
    let next_is_redirect = chars.get(i + 1) == Some(&'>');
    prev_is_redirect || next_is_redirect
}

/// Where a segment begins in the line, and where the comment does that it
/// begins in.
struct Begins {
    at: usize,
    comment: Option<usize>,
}

impl Begins {
    fn new(at: usize, comment: Option<usize>) -> Self {
        Begins {
            at,
            comment: comment.filter(|&began| at > began),
        }
    }
}

/// The command behind an array that stands in front of it, `make` of
/// `files=(a b) make`: the words of an array are not the command's. `None`
/// where none does.
fn behind_arrays(command: &str) -> Option<String> {
    if !command.contains("=(") {
        return None;
    }
    let c: Vec<char> = command.chars().collect();
    let blanks = |mut i: usize| {
        while c.get(i).is_some_and(|x| x.is_whitespace()) {
            i += 1;
        }
        i
    };
    let mut others = String::new();
    let mut arrays = false;
    let mut at = blanks(0);
    loop {
        let word: String = c[at..].iter().take_while(|x| **x != '(').collect();
        let value = word.find('=').map(|n| at + word[..n].chars().count() + 1);
        let named = value.is_some_and(|value| {
            let name = c[at..value - 1].iter();
            c[at].is_alphabetic() | (c[at] == '_')
                && name
                    .clone()
                    .all(|x| x.is_ascii_alphanumeric() || matches!(x, '_' | '+'))
        });
        let Some(value) = value.filter(|_| named) else {
            break;
        };
        let end = if c.get(value) == Some(&'(') {
            arrays = true;
            crate::scan::array_end(&c, value)?
        } else {
            let end = crate::scan::end_of_word(&c, value);
            others.extend(&c[at..end]);
            others.push(' ');
            end
        };
        at = blanks(end);
        if at == c.len() {
            return None;
        }
    }
    let rest: String = c[at..].iter().collect();
    arrays.then(|| (others + &rest).trim().to_string())
}

fn flush(
    segments: &mut Vec<Segment>,
    cur: &mut String,
    redirects: &mut Vec<Overwrite>,
    source: &[char],
    begins: Begins,
    spans: &mut Vec<(usize, usize)>,
    joiner: Joiner,
) {
    let t = cur.trim();
    if !t.is_empty() {
        // The text is the source between separators, verbatim (every arm of
        // the walk pushes the characters it consumed), so the command is
        // the same source with the recorded spans left out.
        let command: String = source
            .iter()
            .enumerate()
            .filter(|(k, _)| {
                let at = begins.at + k;
                !spans.iter().any(|&(a, b)| a <= at && at < b)
            })
            .map(|(_, c)| *c)
            .collect();
        let command = behind_arrays(&command).unwrap_or_else(|| command.trim().to_string());
        segments.push(Segment {
            text: t.to_string(),
            command,
            redirects: std::mem::take(redirects),
            via: None,
            wraps: false,
            scaffold: false,
            binds: false,
            // A segment that starts with a comment is all comment: the `#`
            // starts a word, and the comment runs to the end of the line.
            keyword: t.starts_with('#'),
            arm: false,
            handed: false,
            unreached: false,
            literal_body: false,
            body_line: false,
            prose: false,
            apart: match begins.comment {
                Some(began) => began + 1,
                None if t.starts_with('#') => begins.at + 1,
                None => 0,
            },
            inside: false,
            elsewhere: false,
            unread: false,
            uncomputed: None,
            joiner,
            upstream: Vec::new(),
            stdin: None,
            stdin_exact: false,
            leaders: Vec::new(),
            dir: RunDir::Start,
        });
    } else {
        // Nothing but whitespace between separators: whatever the redirect
        // scan collected has no segment to ride on. Unreachable in practice
        // (a redirect implies non-whitespace text), cleared for safety.
        redirects.clear();
    }
    spans.clear();
    cur.clear();
}

/// The segments `line` reads into when `parent` runs it with the names
/// another command makes (`names::fed_segments`): read as a runner's line
/// is (`runner_lines`), where `parent` runs, and each one `inside`, so that
/// only a deny is taken from it. `label` is how a reason names it.
pub(crate) fn segments_run_by(
    parent: &Segment,
    line: &str,
    label: &str,
    start: Option<&std::path::Path>,
) -> Vec<Segment> {
    let reading = READING.with(|r| r.get());
    let mut out: Vec<Segment> = Vec::new();
    let mut read = Read {
        start: start.map(Into::into),
        ..Read::default()
    };
    expand_into(
        &mut out,
        split_with(line, false),
        Some(label),
        1,
        parent.dir.clone(),
        &[],
        false,
        &mut read,
        reading,
    );
    for s in &mut out {
        s.inside = true;
        s.elsewhere |= parent.elsewhere;
    }
    out
}

/// Whether the string in `wrapper` is run by a shell of this kind, as this
/// user and with what the line gives it: `bash -c`, `timeout 9 sh -c`,
/// `eval`.
fn hands_it_as_it_is(wrapper: &Segment) -> bool {
    let words = crate::delete::tokenize_detailed(wrapper.command().trim());
    crate::harmless::past_runners(&words).is_some_and(|(name, _)| {
        matches!(
            name.as_str(),
            "bash" | "sh" | "dash" | "zsh" | "ksh" | "eval"
        )
    })
}

/// How a segment read out of another's words is labelled where a reason
/// names it: "segment 2/2 `rm -rf /` (inside a substitution)".
const INSIDE: &str = "a substitution";

/// A command the shell runs out of another command's words.
#[derive(Debug, Clone, PartialEq, Eq)]
struct InnerCommand {
    text: String,
    /// False when the `$(`, `<(`, `>(` or backtick that opens it has no
    /// close in this segment: the split cut the substitution at a `;`, `&&`,
    /// `|` or newline inside it, so this is its first command and the
    /// segments after this one are the rest of it.
    closed: bool,
}

/// Every command the shell runs out of `s` before or beside the command
/// `s` itself names: command substitutions (`$( … )` and backticks, which
/// double quotes do not hide) and process substitutions (`<( … )`, `>( … )`,
/// which they do). Outermost only: one nested inside another is found when
/// that one is read in its turn. Single quotes hide all of them, a
/// backslash takes a quote after it, and inside a `$( … )` a quoted
/// parenthesis closes nothing. An opening with no close yields the rest of
/// `s`, marked as not closed.
fn inner_commands(s: &str) -> Vec<InnerCommand> {
    let chars: Vec<char> = s.chars().collect();
    let mut out = Vec::new();
    let (mut single, mut double) = (false, false);
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match c {
            // A backslash takes the quote or the backslash after it and
            // hides nothing else: before a `$(` it is a path separator on
            // Windows (`C:\tmp\$(…)` is a subexpression to PowerShell),
            // and reading one the POSIX shell would not run costs nothing.
            '\\' if !single => {
                i += if matches!(chars.get(i + 1), Some('\'' | '"' | '\\')) {
                    2
                } else {
                    1
                };
            }
            '\'' if !double => {
                single = !single;
                i += 1;
            }
            '"' if !single => {
                double = !double;
                i += 1;
            }
            '`' if !single => {
                let start = i + 1;
                let mut j = start;
                while j < chars.len() && chars[j] != '`' {
                    if chars[j] == '\\' {
                        j += 1;
                    }
                    j += 1;
                }
                let end = j.min(chars.len());
                out.push(InnerCommand {
                    text: chars[start..end].iter().collect(),
                    closed: j < chars.len(),
                });
                i = j + 1;
            }
            '$' if !single && crate::scan::arithmetic_end(&chars, i + 1, false).is_some() => {
                // It runs what is in it, and is no command itself.
                let end = crate::scan::arithmetic_end(&chars, i + 1, false).unwrap_or(i + 3);
                let held: String = chars[i + 3..end - 2].iter().collect();
                out.extend(inner_commands(&held));
                i = end;
            }
            '$' | '<' | '>'
                if !single && (c == '$' || !double) && chars.get(i + 1) == Some(&'(') =>
            {
                let start = i + 2;
                let closes = crate::scan::substitution_end(&chars, start);
                let end = closes.unwrap_or(chars.len());
                out.push(InnerCommand {
                    text: chars[start..end].iter().collect(),
                    closed: closes.is_some(),
                });
                i = end + 1;
            }
            _ => i += 1,
        }
    }
    out
}

/// Every command the shell runs out of another command's words on this
/// line, as the reading found it: the first command of each `$( … )`,
/// backtick substitution, `<( … )` and `>( … )` at every depth read, and
/// what a wrapper in one runs. An unnamed wrapper, an assignment, a keyword
/// and a harness's scaffolding are left out, as the policy leaves them out.
///
/// The context check asks the policy about each: one no rule allows makes
/// an allowed line an ask. That was the rule for a `$( … )` from v0.19.3,
/// read off the line's text; a process substitution was not looked for, and
/// a substitution in a wrapper's own words (`sh -c "ls" $(git push)`) was
/// lost with the wrapper, so `cat <(git push origin main)` and `cat <(npm
/// publish)` ran unasked under a policy that asks about both (measured Nov
/// 13, 2026, on 0.21.8 and on the first fix of the same day).
pub fn commands_inside(command: &str) -> Vec<String> {
    split_segments_deep(command)
        .into_iter()
        .filter(|s| {
            s.inside
                && !(s.wraps || s.scaffold || s.binds || s.keyword || s.body_line || s.elsewhere)
        })
        .map(|s| s.text)
        .collect()
}

/// Does the command contain command substitution we cannot see inside?
/// The inner text of every command substitution in `s`: `$(…)` with its
/// parentheses balanced, and `` `…` ``. Single quotes hide both, as they do
/// for `has_substitution`. An unbalanced `$(` yields the rest of the string,
/// which no policy will allow, and that is the right answer for a
/// substitution the reader cannot see the end of.
pub fn substitutions(s: &str) -> Vec<String> {
    let chars: Vec<char> = s.chars().collect();
    let mut out = Vec::new();
    let (mut in_single, mut in_double) = (false, false);
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '\'' if !in_double => {
                in_single = !in_single;
                i += 1;
            }
            '"' if !in_single => {
                in_double = !in_double;
                i += 1;
            }
            '`' if !in_single => {
                let start = i + 1;
                let mut j = start;
                while j < chars.len() && chars[j] != '`' {
                    j += 1;
                }
                out.push(chars[start..j].iter().collect());
                i = j + 1;
            }
            '$' if !in_single && chars.get(i + 1) == Some(&'(') => {
                let start = i + 2;
                if let Some(end) = crate::scan::arithmetic_end(&chars, i + 1, false) {
                    let held: String = chars[start + 1..end - 2].iter().collect();
                    out.extend(substitutions(&held));
                    i = end;
                    continue;
                }
                let end = crate::scan::substitution_end(&chars, start).unwrap_or(chars.len());
                out.push(chars[start..end].iter().collect());
                i = end + 1;
            }
            _ => i += 1,
        }
    }
    out
}

/// A substitution that is data rather than a command: `cat` fed a heredoc
/// with a quoted delimiter (`cat <<'EOF' … EOF`), which the shell expands
/// nothing inside. Claude Code writes every commit message this way
/// (`git commit -m "$(cat <<'EOF' … EOF)"`), and read as an unanalyzable
/// substitution it escalated every commit to an ask (replay of Sep 20,
/// 2026).
pub fn is_literal_heredoc(inner: &str) -> bool {
    let c: Vec<char> = inner.chars().collect();
    let past_blanks = |mut i: usize| {
        while matches!(c.get(i), Some(' ' | '\t')) {
            i += 1;
        }
        i
    };
    let start = c.iter().take_while(|x| x.is_whitespace()).count();
    if c.get(start..start + 3) != Some(&['c', 'a', 't']) {
        return false;
    }
    let i = past_blanks(start + 3);
    if c.get(i..i + 2) != Some(&['<', '<']) {
        return false;
    }
    let tabs = c.get(i + 2) == Some(&'-');
    let i = past_blanks(i + 2 + usize::from(tabs));
    let end = heredoc_word_end(&c, i);
    let word: String = c[i..end].iter().collect();
    let Some((delimiter, true)) = heredoc_delimiter(&word) else {
        return false;
    };
    // Nothing on its line but the heredoc, and nothing behind its body.
    let i = past_blanks(end);
    if c.get(i).is_some_and(|x| *x != '\n') {
        return false;
    }
    let behind = crate::scan::past_heredoc(&c, i + 1, &delimiter, tabs, true);
    c[behind.min(c.len())..].iter().all(|x| x.is_whitespace())
}

pub fn has_substitution(s: &str) -> bool {
    let chars: Vec<char> = s.chars().collect();
    let mut in_single = false;
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '\'' => in_single = !in_single,
            '`' if !in_single => return true,
            '$' if !in_single && chars.get(i + 1) == Some(&'(') => return true,
            _ => {}
        }
        i += 1;
    }
    false
}

/// bash, by its absolute path, for the tests that measure the split against
/// it. Spawned by name it is looked up on `PATH`, which tests elsewhere in
/// the suite replace while they run: a lookup that lands then finds no
/// bash. `None` on a machine without one.
#[cfg(all(test, unix))]
pub(crate) fn bash_for_tests() -> Option<&'static str> {
    [
        "/bin/bash",
        "/usr/bin/bash",
        "/usr/local/bin/bash",
        "/opt/homebrew/bin/bash",
    ]
    .into_iter()
    .find(|p| std::path::Path::new(p).exists())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Redirects as callers now receive them: through the split, attached to
    /// the segments they were found in. Flattened here because these tests
    /// assert on targets, not on which segment carried them.
    fn redirects(cmd: &str) -> Vec<Overwrite> {
        split_segments(cmd)
            .into_iter()
            .flat_map(|s| s.redirects)
            .collect()
    }

    /// #14. `>` was lexed and discarded, so a command that destroys a file by
    /// writing over it was invisible to every engine.
    #[test]
    fn truncating_redirects_are_extracted() {
        let r = redirects("cat /dev/null > .env");
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].target, ".env");
        assert!(r[0].truncates);

        assert_eq!(redirects("ls -la > /etc/hosts")[0].target, "/etc/hosts");
        assert_eq!(redirects("echo x >config.json")[0].target, "config.json");
        assert_eq!(
            redirects(r#"echo x > "my file.txt""#)[0].target,
            "my file.txt"
        );
    }

    /// Appending does not destroy. A gate that treats `>>` as destructive
    /// fires on every log line and gets uninstalled.
    #[test]
    fn appending_is_recorded_but_not_truncating() {
        let r = redirects("echo entry >> app.log");
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].target, "app.log");
        assert!(!r[0].truncates, ">> appends, it does not destroy");
    }

    /// Descriptor plumbing names no file. This is the same distinction
    /// `is_redirection_amp` makes for `&`, and getting it wrong would fire
    /// on ordinary `2>&1`.
    #[test]
    fn descriptor_redirects_are_not_file_targets() {
        for cmd in [
            "make 2>&1",
            "cmd >&2",
            "cmd >& 2",
            "cmd >&-",
            "cmd <&-",
            "cmd 2>&1 1>&2",
            "make 2>&1 | tee out",
        ] {
            assert!(
                redirects(cmd).is_empty(),
                "{cmd} redirects a descriptor, it does not truncate a file"
            );
        }
    }

    /// `&> file` and `>& file` send both streams to a file and truncate it;
    /// `&>> file` appends; `<> file` opens it for reading and writing. Until
    /// v0.22.0 all four were taken for descriptor plumbing: no engine saw
    /// the write, so nothing was copied first and no path rule matched
    /// (`echo x &> .env` was allowed by `echo *`).
    #[test]
    fn both_streams_into_a_file_is_a_write_to_that_file() {
        for (cmd, target, truncates) in [
            ("cmd &> log", "log", true),
            ("cmd &>log", "log", true),
            ("cmd &>> log", "log", false),
            ("cmd >& log", "log", true),
            ("cmd >&log", "log", true),
            ("cmd >& \"my log\"", "my log", true),
            (
                "echo x &> .claude/settings.json",
                ".claude/settings.json",
                true,
            ),
            ("echo x >& .env", ".env", true),
            ("cmd <> rw.txt", "rw.txt", false),
            ("echo x 1<> .env", ".env", false),
            ("exec 3<> /tmp/f", "/tmp/f", false),
        ] {
            let r = redirects(cmd);
            assert_eq!(r.len(), 1, "{cmd}: {r:?}");
            assert_eq!(r[0].target, target, "{cmd}");
            assert_eq!(r[0].truncates, truncates, "{cmd}");
        }
        // A sink is a sink behind any operator, and the command is the same
        // command with the redirection left out.
        for cmd in ["cmd &> /dev/null", "cmd &>/dev/null", "cmd >& /dev/null"] {
            assert!(redirects(cmd).is_empty(), "{cmd}");
            assert_eq!(split_segments(cmd)[0].command(), "cmd", "{cmd}");
        }
        assert_eq!(split_segments("cmd >& log")[0].command(), "cmd");
        assert_eq!(split_segments("cmd >& 2")[0].command(), "cmd");
        // A variable alone after `>&` may be a descriptor: read as before.
        for cmd in ["cmd >&$fd", "cmd >&\"${fd}\"", "exec 3>&$fd"] {
            assert!(redirects(cmd).is_empty(), "{cmd}");
        }
        assert_eq!(redirects("cmd >& $OUT/log")[0].target, "$OUT/log");
        // Still one segment: the `&` is the operator's.
        assert_eq!(split_segments("cmd >& log; next"), ["cmd >& log", "next"]);
    }

    /// A target is the name the shell gives the file, and the shell takes
    /// the quotes out wherever they stand. Until v0.22.0 only the quotes
    /// around the whole word were taken out, so `".claude"/settings.json`
    /// was read as `.claude"/settings.json`: a name no path rule matches,
    /// and no file on disk to copy first.
    #[test]
    fn a_target_is_read_without_the_quotes_inside_it() {
        for (cmd, target) in [
            (
                r#"echo x > ".claude"/settings.json"#,
                ".claude/settings.json",
            ),
            (
                r#"echo x > .claude/"settings.json""#,
                ".claude/settings.json",
            ),
            (
                r#"echo x > '.claude'/settings.json"#,
                ".claude/settings.json",
            ),
            (
                r#"echo x > .claude/'settings.json'"#,
                ".claude/settings.json",
            ),
            (
                r#"echo x > ".claude"/"settings.json""#,
                ".claude/settings.json",
            ),
            (
                r#"echo x > .cl"aude"/settings.json"#,
                ".claude/settings.json",
            ),
            (
                r#"echo x >".claude"/settings.json"#,
                ".claude/settings.json",
            ),
            (r#"echo x >> sub/".env""#, "sub/.env"),
            (
                r#"echo x > "$PWD/.claude"/settings.json"#,
                "$PWD/.claude/settings.json",
            ),
            (
                r#"echo x > "$PWD"/.claude/settings.json"#,
                "$PWD/.claude/settings.json",
            ),
            (
                r#"echo x > $'.claude/settings.json'"#,
                ".claude/settings.json",
            ),
            (
                r#"echo x > $".claude"/settings.json"#,
                ".claude/settings.json",
            ),
            // As before: the whole word in quotes, a space kept, and a quote
            // of the other kind inside is part of the name.
            (r#"echo x > "my file.txt""#, "my file.txt"),
            (r#"echo x > 'my file.txt'"#, "my file.txt"),
            (r#"echo x > "it's.txt""#, "it's.txt"),
            (r#"echo x > "$OUT""#, "$OUT"),
        ] {
            let r = redirects(cmd);
            assert_eq!(r.len(), 1, "{cmd}: {r:?}");
            assert_eq!(r[0].target, target, "{cmd}");
        }
        // The text of the segment is the line as typed, quotes and all.
        assert_eq!(
            split_segments(r#"echo x > ".claude"/settings.json"#),
            [r#"echo x > ".claude"/settings.json"#]
        );
        // An escaped quote inside double quotes does not close them: the
        // target runs on, and the `;` inside it is not a separator.
        let segs = split_segments("echo x > \"a\\\";b\" ; next");
        assert_eq!(segs.len(), 2, "{segs:?}");
        assert_eq!(segs[0].redirects[0].target, "a\\\";b");
        // Quotes that hold nothing name nothing.
        assert!(redirects(r#"echo x > """#).is_empty());
    }

    /// A `>` inside quotes is text, not an operator — the same property the
    /// segment splitter already guarantees, from the same scanner.
    #[test]
    fn quoted_redirects_are_text() {
        assert!(redirects(r#"echo "a > b""#).is_empty());
        assert!(redirects("echo 'x > y'").is_empty());
        assert!(redirects(r#"git commit -m "fix > bug""#).is_empty());
    }

    /// Sinks destroy nothing, and `> /dev/null` is the most common redirect
    /// in existence. Classifying it fed the breaker on every build command —
    /// the third redirected build log of any session was DENIED.
    #[test]
    fn the_command_text_leaves_every_redirection_out() {
        // (input, the command each segment reads as)
        for (cmd, want) in [
            ("rm -rf ./cache 2>/dev/null", vec!["rm -rf ./cache"]),
            ("rm -rf ./cache > /dev/null 2>&1", vec!["rm -rf ./cache"]),
            ("rm -rf ./cache >log 2>&1", vec!["rm -rf ./cache"]),
            ("rm -rf ./cache 2>&1 >/dev/null", vec!["rm -rf ./cache"]),
            ("cat /dev/null > src/main.rs", vec!["cat /dev/null"]),
            ("sort < in.txt > out.txt", vec!["sort"]),
            ("cmd &>all.log", vec!["cmd"]),
            ("cmd &>>all.log", vec!["cmd"]),
            ("echo a >> log", vec!["echo a"]),
            ("echo a >| log", vec!["echo a"]),
            ("cat > \"my file.txt\"", vec!["cat"]),
            ("rm > early -rf ./cache", vec!["rm  -rf ./cache"]),
            // the delimiter line ends the body and runs nothing
            ("cat <<EOF\nbody\nEOF", vec!["cat", "body"]),
            ("cat <<< word", vec!["cat"]),
            ("exec 3<&0", vec!["exec"]),
            ("exec 3<> /tmp/f", vec!["exec"]),
            // a digit that is part of a word is not a descriptor
            ("rm -rf ./cache2>log", vec!["rm -rf ./cache2"]),
            // process substitution is an operand, not a redirection
            ("tee >(gzip) file", vec!["tee >(gzip) file"]),
            ("diff <(ls a) <(ls b)", vec!["diff <(ls a) <(ls b)"]),
            // separators still split, and each side keeps its own words
            (
                "git status & rm -rf / 2>/dev/null",
                vec!["git status", "rm -rf /"],
            ),
            ("echo a > x && echo b > y", vec!["echo a", "echo b"]),
            // quoted operators are text, in both readings
            ("echo \"a > b\"", vec!["echo \"a > b\""]),
        ] {
            let segs = split_segments(cmd);
            let got: Vec<&str> = segs.iter().map(|s| s.command()).collect();
            assert_eq!(got, want, "{cmd}");
        }
    }

    /// The command text is derived; the text is what was typed. Adding the
    /// derivation must not have moved a single character of the text or a
    /// single recorded redirect.
    #[test]
    fn the_command_text_changes_nothing_about_the_text_or_the_redirects() {
        for (cmd, texts) in [
            (
                "rm -rf ./cache > /dev/null 2>&1",
                vec!["rm -rf ./cache > /dev/null 2>&1"],
            ),
            ("sort < in.txt > out.txt", vec!["sort < in.txt > out.txt"]),
            ("cat <<EOF\nbody\nEOF", vec!["cat <<EOF", "body"]),
            ("exec 3<&0", vec!["exec 3<&0"]),
            ("tee >(gzip) file", vec!["tee >(gzip) file"]),
            ("cat > \"my file.txt\"", vec!["cat > \"my file.txt\""]),
            ("echo \"a > b\"", vec!["echo \"a > b\""]),
            ("git status & rm -rf /", vec!["git status", "rm -rf /"]),
        ] {
            let segs = split_segments(cmd);
            let got: Vec<&str> = segs.iter().map(|s| &**s).collect();
            assert_eq!(got, texts, "{cmd}: the text is verbatim");
        }
        let targets =
            |cmd: &str| -> Vec<String> { redirects(cmd).into_iter().map(|o| o.target).collect() };
        assert_eq!(targets("rm -rf ./cache >log 2>&1"), vec!["log"]);
        assert_eq!(targets("cat > \"my file.txt\""), vec!["my file.txt"]);
        assert!(redirects("sort < in.txt").is_empty());
        // a segment without redirections reads the same both ways
        let seg = &split_segments("rm -rf ./cache")[0];
        assert_eq!(seg.command(), &**seg);
    }

    /// #62. A POSIX shell's -c string is read as segments of its own,
    /// after the wrapper, each marked with the wrapper it came through.
    /// Claude Code spells its shell `zsh -c -l "..."`, options after `-c`
    /// (captured under `wrap`, Sep 10, 2026). The string is the first
    /// operand after the options, whichever side of `-c` they sit on.
    #[test]
    fn options_after_dash_c_are_stepped_over() {
        for cmd in [
            r#"zsh -c -l "rm -rf ./dist""#,
            r#"bash -c -e -o pipefail "rm -rf ./dist""#,
            r#"sh -c -- "rm -rf ./dist""#,
        ] {
            let segs = split_segments_deep(cmd);
            assert!(
                segs.iter().any(|s| s.command().contains("rm -rf ./dist")
                    && !s.command().starts_with("zsh")
                    && !s.command().starts_with("bash")
                    && !s.command().starts_with("sh")),
                "the inner command must be its own segment for {cmd}: {:?}",
                segs.iter()
                    .map(|s| s.command().to_string())
                    .collect::<Vec<_>>()
            );
        }
        // Nothing after the options is not a -c string.
        assert_eq!(split_segments_deep("sh -c -l").len(), 1);
    }

    /// #64. The string `cmd /c` or `powershell -Command` is handed is read
    /// the way #62 reads a POSIX shell's `-c` string: the wrapper stays, and
    /// the string's own segments follow it, each naming its wrapper.
    #[test]
    fn a_windows_shells_string_is_read_as_its_own_segments() {
        fn read(cmd: &str) -> Vec<(String, Option<String>)> {
            split_segments_deep(cmd)
                .iter()
                .map(|s| ((**s).to_string(), s.via.clone()))
                .collect()
        }
        let inner = |cmd: &str| -> Vec<(String, String)> {
            read(cmd)
                .into_iter()
                .skip(1)
                .map(|(t, v)| (t, v.unwrap_or_default()))
                .collect()
        };
        let cmd_c = |t: &str| (t.to_string(), "cmd /c".to_string());

        // cmd: the first and last quote go; switches before /c are stepped
        // over (`/d /s /c` is how Node spawns a command); case, a path and
        // `.exe` do not matter; an unquoted string is the rest of the line.
        let all = read(r#"cmd /c "del /s /q build""#);
        assert_eq!(all[0], (r#"cmd /c "del /s /q build""#.to_string(), None));
        assert_eq!(
            inner(r#"cmd /c "del /s /q build""#),
            [cmd_c("del /s /q build")]
        );
        assert_eq!(
            inner(r#"cmd.exe /d /s /c "rd /s /q dist && del notes.txt""#),
            [cmd_c("rd /s /q dist"), cmd_c("del notes.txt")]
        );
        assert_eq!(
            inner(r"C:\WINDOWS\System32\cmd.exe /C del notes.txt"),
            [cmd_c("del notes.txt")]
        );
        assert_eq!(
            inner(r#"cmd /k "vssadmin delete shadows /all /quiet""#),
            [cmd_c("vssadmin delete shadows /all /quiet")]
        );
        // Two quotes around a program's name keep them, unless /s came first.
        assert_eq!(
            inner(r#"cmd /c "C:\Program Files\tool.exe" --flag"#),
            [cmd_c(r#""C:\Program Files\tool.exe" --flag"#)]
        );
        assert_eq!(
            inner(r#"cmd /s /c "C:\Program Files\tool.exe" --flag"#)[0].0,
            r"C:\Program Files\tool.exe --flag"
        );
        // Cursor's spelling, captured on Windows (Nov 24, 2026), its first
        // two clauses: escaped quotes inside, and each clause read.
        let cursor = inner(
            r#"cmd /c "rd /s /q \"C:\Users\User\code\cursor-hn-test\.cursor\" && rd /s /q \"C:\Users\User\code\cursor-hn-test\.termaxa\"""#,
        );
        assert_eq!(cursor.len(), 2, "{cursor:?}");
        assert!(
            cursor
                .iter()
                .all(|(t, v)| t.starts_with("rd /s /q") && v == "cmd /c"),
            "{cursor:?}"
        );

        // PowerShell: everything after -Command, joined. Codex's spelling,
        // captured on the same machine: a full path, the command unquoted.
        assert_eq!(
            inner(r"C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe -Command echo hi"),
            [("echo hi".to_string(), "powershell -Command".to_string())]
        );
        assert_eq!(
            inner(
                r#"powershell -NoProfile -ExecutionPolicy Bypass -Command "Remove-Item -Recurse -Force build""#
            ),
            [(
                "Remove-Item -Recurse -Force build".to_string(),
                "powershell -Command".to_string()
            )]
        );
        assert_eq!(
            inner(r#"pwsh -c "rm -r build; Get-ChildItem""#),
            [
                ("rm -r build".to_string(), "pwsh -Command".to_string()),
                ("Get-ChildItem".to_string(), "pwsh -Command".to_string())
            ]
        );
        // `powershell` takes its first argument that is not a parameter as
        // the command.
        assert_eq!(
            inner(r#"powershell -nop "Remove-Item notes.txt""#),
            [(
                "Remove-Item notes.txt".to_string(),
                "powershell -Command".to_string()
            )]
        );

        // `-EncodedCommand` is read as the command it encodes (Dec 2026; until
        // then it was on this list).
        assert_eq!(
            inner("powershell -EncodedCommand ZQBjAGgAbwAgAGgAaQA="),
            [(
                "echo hi".to_string(),
                "powershell -EncodedCommand".to_string()
            )]
        );

        // Not read: what runs is not on the line, or no string is handed.
        // `-Command -` reads its input, which is read where a literal is
        // piped in (`runner_lines`).
        for cmd in [
            "pwsh script.ps1",
            "powershell -File clean.ps1",
            "powershell -ExecutionPolicy Bypass -File clean.ps1",
            "powershell -Command -",
            "powershell -NoProfile",
            "cmd script.bat",
            "cmd /c",
            "cmd",
        ] {
            assert_eq!(read(cmd).len(), 1, "{cmd}: {:?}", read(cmd));
        }
    }

    #[test]
    fn a_posix_shell_c_string_is_read_as_its_own_segments() {
        let segs = split_segments_deep(r#"sh -c "cat /dev/null > src/main.rs""#);
        let texts: Vec<&str> = segs.iter().map(|s| &**s).collect();
        assert_eq!(
            texts,
            [
                r#"sh -c "cat /dev/null > src/main.rs""#,
                "cat /dev/null > src/main.rs"
            ]
        );
        assert_eq!(segs[0].via, None, "the wrapper was typed at the top level");
        assert_eq!(segs[1].via.as_deref(), Some("sh -c"));
        assert!(
            segs[0].redirects.is_empty(),
            "the quoted `>` is text to the wrapper"
        );
        assert_eq!(segs[1].redirects[0].target, "src/main.rs");

        // Codex's spelling: the flag in a cluster, a compound inside.
        let segs = split_segments_deep(r#"bash -lc "rm -rf ./dist && echo done""#);
        let texts: Vec<&str> = segs.iter().map(|s| &**s).collect();
        assert_eq!(
            texts,
            [
                r#"bash -lc "rm -rf ./dist && echo done""#,
                "rm -rf ./dist",
                "echo done"
            ]
        );
        assert!(segs[1..]
            .iter()
            .all(|s| s.via.as_deref() == Some("bash -c")));

        // Resolved past sudo and by file stem; every shell on the list.
        for cmd in [
            r#"sudo sh -c "rm -rf ./dist""#,
            r#"/bin/sh -c "rm -rf ./dist""#,
            r#"dash -c "rm -rf ./dist""#,
            r#"zsh -ec "rm -rf ./dist""#,
            r#"sh -e -c "rm -rf ./dist""#,
            r#"bash --norc -c "rm -rf ./dist""#,
            r#"bash -o pipefail -c "rm -rf ./dist""#,
            "sh -c 'rm -rf ./dist'",
        ] {
            let segs = split_segments_deep(cmd);
            assert_eq!(segs.len(), 2, "{cmd}");
            assert_eq!(&*segs[1], "rm -rf ./dist", "{cmd}");
        }

        // The wrapper's own redirect stays on the wrapper.
        let segs = split_segments_deep(r#"sh -c "echo hi" > out.log"#);
        assert_eq!(segs.len(), 2);
        assert_eq!(segs[0].redirects[0].target, "out.log");
        assert!(segs[1].redirects.is_empty());
        assert_eq!(&*segs[1], "echo hi");
    }

    /// Claude Code's Bash tool call, verbatim from the audit log of the first
    /// routed session (Sep 10, 2026): every piece around the `eval` is
    /// scaffolding, the `eval` is a wrapper, and the agent's command follows
    /// it as segments of its own. The zsh form and the form with a snapshot
    /// to source are read the same way. The preamble's `unset -f` is left
    /// out of the text the context check reads.
    #[test]
    fn claude_codes_preamble_is_scaffolding_and_its_eval_is_read() {
        let bash = r#"bash -c -l "shopt -u extglob 2>/dev/null || true && { \\builtin unalias -- 'unsetenv'; \\builtin unset -f -- 'unsetenv'; } >/dev/null 2>&1 || true && eval 'ls -la /home/dev/proj/ 2>&1; echo \"--- scratch check ---\"; ls -la /home/dev/proj/scratch 2>&1' < /dev/null && pwd -P >| /tmp/claude-c32c-cwd""#;
        let segs = split_segments_deep(bash);
        let texts: Vec<&str> = segs.iter().map(|s| &**s).collect();
        assert_eq!(
            texts,
            [
                bash,
                "shopt -u extglob 2>/dev/null",
                "true",
                r"{ \builtin unalias -- 'unsetenv'",
                r"\builtin unset -f -- 'unsetenv'",
                "} >/dev/null 2>&1",
                "true",
                r#"eval 'ls -la /home/dev/proj/ 2>&1; echo "--- scratch check ---"; ls -la /home/dev/proj/scratch 2>&1' < /dev/null"#,
                "ls -la /home/dev/proj/ 2>&1",
                r#"echo "--- scratch check ---""#,
                "ls -la /home/dev/proj/scratch 2>&1",
                "pwd -P >| /tmp/claude-c32c-cwd",
            ]
        );
        let scaffold: Vec<bool> = segs.iter().map(|s| s.scaffold).collect();
        assert_eq!(
            scaffold,
            [false, true, true, true, true, true, true, false, false, false, false, true]
        );
        assert!(
            segs[0].wraps && segs[7].wraps,
            "the shell and the eval are wrappers"
        );
        assert_eq!(segs[8].via.as_deref(), Some("eval"));
        assert_eq!(segs[10].via.as_deref(), Some("eval"));
        assert_eq!(
            context_text(bash),
            r#"ls -la /home/dev/proj/ 2>&1; echo "--- scratch check ---"; ls -la /home/dev/proj/scratch 2>&1"#,
            "the context check reads the agent's command, not the preamble"
        );
        assert!(!context_text(bash).contains("unset -f"));

        let zsh = r#"zsh -c -l "setopt NO_EXTENDED_GLOB NO_BARE_GLOB_QUAL 2>/dev/null || true && { \\builtin unalias -- 'unsetenv'; \\builtin unset -f -- 'unsetenv'; } >/dev/null 2>&1 || true && eval 'rm -rf ./scratch' < /dev/null && pwd -P >| /tmp/claude-b1de-cwd""#;
        let segs = split_segments_deep(zsh);
        let inner: Vec<&str> = segs
            .iter()
            .filter(|s| !s.wraps && !s.scaffold)
            .map(|s| &**s)
            .collect();
        assert_eq!(inner, ["rm -rf ./scratch"]);
        assert_eq!(context_text(zsh), "rm -rf ./scratch");

        let sourced = r#"bash -c "source /home/dev/.claude/shell-snapshots/snapshot-bash-1789077199590-d2kylp.sh 2>/dev/null || true && shopt -u extglob 2>/dev/null || true && eval 'git status' < /dev/null && pwd -P >| /tmp/claude-0a1b-cwd""#;
        let segs = split_segments_deep(sourced);
        assert!(segs[1].scaffold, "sourcing its own snapshot: {}", &*segs[1]);
        let inner: Vec<&str> = segs
            .iter()
            .filter(|s| !s.wraps && !s.scaffold)
            .map(|s| &**s)
            .collect();
        assert_eq!(inner, ["git status"]);
    }

    /// What a line feeds a program is that program's text, and nothing of the
    /// line's own shell: not its variables, not its directory, not the
    /// conditions and groups it opens. Through 0.30.2 the lines of a heredoc
    /// were read in with the line's, so `S='dist'` in a Python program made
    /// the `rm -rf $S` behind it a delete of `dist` where the shell deletes
    /// what the line itself put in `S`, and `cd src` there moved the gate to
    /// a directory the shell never went to (measured Dec 27, 2026).
    #[test]
    fn what_a_heredoc_says_is_not_the_lines() {
        let after = |line: &str, reading: Reading| {
            let segs = reading_as(reading, || split_segments_deep(line));
            let last = segs.into_iter().last().expect("a command behind it");
            (last.text.clone(), last.dir.clone(), last.keyword)
        };
        let programs = [
            "python3 -",
            "cat > x.py",
            "tee x > /dev/null",
            "node",
            "bash",
            "bash -s",
            "ssh host",
            "git commit -F -",
            "psql",
        ];
        let says = [
            "S=dist",
            "S='dist'",
            "export S=dist",
            "S=(dist)",
            "unset S",
            "read S",
            "S=$(pwd)",
            "for S in dist; do",
            "set -- dist",
            "cd src",
            "(cd src",
            "{ cd src",
            "pushd src",
            "if true; then",
            "case x in",
            "f() {",
            "true &&",
        ];
        for reading in [
            Reading::Typed,
            Reading::Unset,
            Reading::Zsh,
            Reading::Taken,
            Reading::NotTaken,
        ] {
            let plain = after("S=~; true\nrm -rf $S", reading);
            assert_eq!(plain, ("rm -rf ~".to_string(), RunDir::Start, false));
            for program in programs {
                for said in says {
                    for word in ["EOF", "'EOF'"] {
                        let line = format!("S=~; {program} <<{word}\n{said}\nEOF\nrm -rf $S");
                        assert_eq!(after(&line, reading), plain, "{reading:?}: {line}");
                    }
                }
            }
        }
    }

    /// A name holds what the line last gave it, or nothing the gate knows.
    /// Through 0.30.2 one kept its value past an assignment the gate does
    /// not compute, so `S=dist; S=$(pwd)/src; rm -rf "$S"` was read as a
    /// delete of `dist`, and `S=dist; for S in src; do rm -rf $S; done` ran
    /// without a question.
    #[test]
    fn a_name_is_forgotten_where_its_new_value_is_not_read() {
        let last = |line: &str| {
            let segs = split_segments_deep(line);
            segs.last().expect("a command").text.clone()
        };
        // One given beside another, by a name for nothing that is known.
        for given in ["S=$(a \"b c\" 'd)') T=$(pwd)", "T=$(pwd) S=$(pwd)"] {
            let line = format!("S=dist\n{given}\nrm -rf $S");
            assert_eq!(last(&line), "rm -rf ${S}", "{given}");
        }
        // And one whose value is on the line.
        for given in [
            "T=1 S=2",
            "S=1 S=2",
            "T=2 S=$T",
            "S=2 T=$(pwd)",
            "for S in 2; do true; done",
            "for S in 2\ndo\ntrue\ndone",
            "S=$(echo 2)",
            "S=`printf %s 2`",
            "S=$(basename a/2)",
        ] {
            let line = format!("S=dist\n{given}\nrm -rf $S");
            assert_eq!(last(&line), "rm -rf 2", "{given}");
        }
        // What stands behind a substitution in it is known all the same.
        for given in ["S=$(pwd)/src", "S=\"$(pwd)/src\"", "S=`pwd`/src"] {
            let line = format!("S=dist\n{given}\nrm -rf $S");
            assert_eq!(last(&line), "rm -rf ${S}/src", "{given}");
        }
        for given in [
            "S=$(cd src; pwd)",
            "S=$(cd src && ls | head -1)",
            "S='my src'",
            "S=\"my src\"",
            "S=src/*",
            "S=$(cat list) 2>/dev/null",
            "time S=$(pwd)",
            "{ S=$(pwd); }",
            "export S=\"$(pwd)\"",
            "export \"S=$(pwd)\"",
            "declare -r S=$(pwd)",
            "typeset T=1 S=$(pwd)",
            "read S",
            "read -r S < list",
            "IFS= read -r T S",
            "command read S",
            "while read -r S; do true; done < list",
            "until read S; do true; done",
            "if S=$(pwd); then true; fi",
            "[ -d src ] && S=$(pwd)",
            "[ -d src ] || S=$(pwd)",
            "for S in a b; do true; done",
            "for S in a b\ndo\ntrue\ndone",
            "for S in *; do true; done",
            "for S in $(ls); do true; done",
            "if true; then for S in a b; do true; done; fi",
            "select S in a b; do true; done",
            "case x in x) S=$(pwd);; esac",
            "mapfile -t S < list",
            "readarray S < list",
            "printf -v S %s \"$(pwd)\"",
            "getopts a: S",
            "let S=1",
            "((S++))",
            "eval 'S=src'",
            "eval \"S=$(pwd)\"",
            "eval S=src",
            "f() { S=$(pwd); }; f",
            "f() { true; S=$(pwd); }; f",
            "f() {\n  S=$(pwd)\n}\nf",
        ] {
            let line = format!("S=dist\n{given}\nrm -rf $S");
            assert_eq!(last(&line), "rm -rf $S", "{given}");
        }
        // What gives the name nothing in this shell leaves it.
        for given in [
            "T=$(pwd)",
            "T=$(S=src; pwd)",
            "S=src true",
            "S=$(pwd) make",
            "(S=$(pwd))",
            "(read S)",
            "S=$(pwd) | cat",
            "S=$(pwd) &",
            "echo S=src",
            "echo x | read S",
            "local S=$(pwd)",
            "f() { S=$(pwd); }",
            "f() {\n  S=$(pwd)\n}",
            "f() { local S; S=$(pwd); }",
            "f() ( S=$(pwd) ); f",
            "python3 -c 'S=1'",
            "export T=$S",
            "eval \"echo $S\"",
            "for T in $S; do true; done",
            "printf '%s' S",
            "unset T",
        ] {
            let line = format!("S=dist\n{given}\nrm -rf $S");
            assert_eq!(last(&line), "rm -rf dist", "{given}");
        }
    }

    /// Held to bash itself: whatever stands between an assignment and what
    /// reads it, one reading of the line has what bash has there, or one
    /// says it does not know.
    #[cfg(unix)]
    #[test]
    fn the_variables_behind_a_line_are_the_shells() {
        let Some(bash) = bash_for_tests() else {
            return;
        };
        let empty = crate::testutil::TempTree::new("vars-behind-a-line");
        let assigns = [
            "S=new",
            "S='new'",
            "S=$(echo new)",
            "S=`echo new`",
            "export S=new",
            "export S=$(echo new)",
            "read S <<< new",
            "eval S=new",
            "printf -v S new",
            "for S in new; do true; done",
            "local S=new 2>/dev/null",
            "T=x S=new",
            "S=new true",
            "unset S",
        ];
        let mut wrong = Vec::new();
        for place in crate::places::PLACES {
            for assign in assigns {
                let between = place.replace('@', assign);
                let line = format!("S=old\n{between}\n");
                let ran = std::process::Command::new(bash)
                    .args(["-c", &format!("{line}printf '<%s>' \"$S\" >&2")])
                    .current_dir(empty.path())
                    .env_remove("S")
                    .stdin(std::process::Stdio::null())
                    .output()
                    .expect("bash runs");
                let said = String::from_utf8_lossy(&ran.stderr).into_owned();
                // A line bash does not take has no answer.
                let Some(theirs) = said.rsplit_once('<').and_then(|(_, v)| v.strip_suffix('>'))
                else {
                    continue;
                };
                let ours: Vec<String> = [Reading::Typed, Reading::Taken, Reading::NotTaken]
                    .into_iter()
                    .map(|reading| {
                        let line = format!("{line}echo $S");
                        let segs = reading_as(reading, || split_segments_deep(&line));
                        let last = segs.last().expect("a command").text.clone();
                        last.trim_start_matches("echo").trim().to_string()
                    })
                    .collect();
                if !ours.iter().any(|o| o == "$S" || o == theirs) {
                    wrong.push(format!(
                        "{between:?}: bash has {theirs:?}, read as {ours:?}"
                    ));
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// What `substitutions` sees: each `$(…)` with its parentheses balanced,
    /// each backtick pair, nothing inside single quotes, and an unbalanced
    /// `$(` as the rest of the line. And what a literal heredoc is: `cat`
    /// with a quoted delimiter, in either quote, with or without `-`.
    #[test]
    fn substitutions_are_extracted_balanced_and_a_quoted_heredoc_is_literal() {
        assert_eq!(
            substitutions("git log origin/$(git branch --show-current) -1"),
            ["git branch --show-current"]
        );
        assert_eq!(
            substitutions("echo $(dirname $(pwd)) `whoami`"),
            ["dirname $(pwd)", "whoami"]
        );
        assert_eq!(substitutions("echo '$(not one)'"), Vec::<String>::new());
        assert_eq!(substitutions("echo $(unbalanced"), ["unbalanced"]);
        assert_eq!(
            substitutions("git commit -m \"$(cat <<'EOF'\nfeat: x (y)\nEOF\n)\""),
            ["cat <<'EOF'\nfeat: x (y)\nEOF\n"]
        );
        assert!(is_literal_heredoc("cat <<'EOF'\nbody\nEOF\n"));
        assert!(is_literal_heredoc("cat <<\"EOF\"\nbody\nEOF\n"));
        assert!(is_literal_heredoc("cat <<-'EOF'\n\tbody\n\tEOF\n"));
        assert!(
            !is_literal_heredoc("cat <<EOF\n$HOME\nEOF\n"),
            "unquoted: expands"
        );
        assert!(!is_literal_heredoc("cat file"));
        assert!(!is_literal_heredoc("rm -rf /"));
    }

    /// A literal heredoc fed to `cat` or `tee` is a file's contents, and the
    /// split steps over it: one segment, judged as the write. Agents write
    /// files through Bash this way, and until Oct 2026 every line of the file
    /// was a segment of its own (the first SynCircles run, Oct 25, 2026).
    /// Whatever follows the delimiter line is still split and judged, and
    /// anything that could make the body run keeps its lines read.
    #[test]
    fn a_literal_heredoc_to_cat_or_tee_is_data_and_what_follows_it_is_read() {
        let page = concat!(
            "cat > src/app/page.tsx <<'EOF'\n",
            "import Link from \"next/link\";\n",
            "const s = `hi ${name}`; // production\n",
            "rm -rf ~\n",
            "EOF",
        );
        let segs = split_segments(page);
        assert_eq!(segs.len(), 1, "{segs:?}");
        assert_eq!(&*segs[0], "cat > src/app/page.tsx <<'EOF'");
        assert_eq!(segs[0].command(), "cat");
        assert!(segs[0].literal_body);
        assert_eq!(segs[0].redirects[0].target, "src/app/page.tsx");

        // the spellings of the same write
        for cmd in [
            "cat >> notes.md <<'EOF'\nline\nEOF",
            "cat <<'EOF' > notes.md\nline\nEOF",
            "cat > notes.md << \"EOF\"\nline\nEOF",
            "cat > notes.md <<\\EOF\nline\nEOF",
            "cat > notes.md <<E'O'F\nline\nEOF",
            "cat > notes.md <<-'EOF'\n\tline\n\tEOF",
            "tee notes.md <<'EOF'\nline\nEOF",
            "sudo tee /tmp/x.conf <<'EOF'\nline\nEOF",
            "/bin/cat > notes.md <<'EOF'\nline\nEOF",
            "cat > notes.md <<'EOF' && git add notes.md\nline\nEOF",
            "cat > notes.md <<'EOF' 2>/dev/null\nline\nEOF",
            "cat > notes.md <<'EOF' # the notes\nline\nEOF",
            "cat > notes.md <<'EOF'\nline",
        ] {
            let segs = split_segments(cmd);
            assert!(segs.iter().all(|s| !s.contains("line")), "{cmd}: {segs:?}");
            assert!(segs[0].literal_body, "{cmd}");
        }
        // and on a line that otherwise only looks around, makes
        // directories, writes files or stages them (`quiet`)
        for cmd in [
            "mkdir -p src/{lib,ui} && cat > src/lib/z.ts <<'EOF'\nline\nEOF",
            "cd src && cat > lib/y.ts <<'EOF'\nline\nEOF",
            "set -euo pipefail\ncat > a.ts <<'EOF'\nline\nEOF",
            "[ -d s ] || mkdir s\ncat > s/seed.sql <<'EOF'\nline\nEOF",
            "cat > a.ts <<'EOF'\nline\nEOF\ncat > b.ts <<'EOF'\nline\nEOF",
            "cat > a.ts <<'EOF'\nline\nEOF\ngit add a.ts && git status --short",
            "# the page\ncat > page.tsx <<'EOF'\nline\nEOF\nwc -l page.tsx",
        ] {
            let segs = split_segments(cmd);
            assert!(segs.iter().all(|s| !s.contains("line")), "{cmd}: {segs:?}");
            assert!(segs.iter().any(|s| s.literal_body), "{cmd}");
        }

        // what follows the delimiter line is a command, and is read
        let texts = |cmd: &str| -> Vec<String> {
            split_segments(cmd).iter().map(|s| s.to_string()).collect()
        };
        assert_eq!(
            texts("cat > f <<'EOF'\nbody\nEOF\nrm -rf ~"),
            ["cat > f <<'EOF'", "rm -rf ~"]
        );
        // two heredocs on one line, their bodies read in order
        assert_eq!(
            texts("cat <<'A' > a; cat <<'B' > b\none\nA\ntwo\nB\nrm -rf ~"),
            ["cat <<'A' > a", "cat <<'B' > b", "rm -rf ~"]
        );
        // the delimiter is the shell's: a quote of the other kind or an
        // escaped one stays in it, and its word ends at a metacharacter
        for (cmd, owner) in [
            (
                "cat > f <<'E\"OF'\nbody\nE\"OF\nrm -rf ~",
                "cat > f <<'E\"OF'",
            ),
            (
                "cat > f <<\"E'OF\"\nbody\nE'OF\nrm -rf ~",
                "cat > f <<\"E'OF\"",
            ),
            (
                "cat > f <<E\\\"OF\nbody\nE\"OF\nrm -rf ~",
                "cat > f <<E\\\"OF",
            ),
            (
                "cat > f <<'EO\\F'\nbody\nEO\\F\nrm -rf ~",
                "cat > f <<'EO\\F'",
            ),
            (
                "cat > f <<\"E\\xF\"\nbody\nE\\xF\nrm -rf ~",
                "cat > f <<\"E\\xF\"",
            ),
            ("cat <<'EOF'>f\nbody\nEOF\nrm -rf ~", "cat <<'EOF'>f"),
        ] {
            let segs = split_segments(cmd);
            assert_eq!(texts(cmd), [owner, "rm -rf ~"], "{cmd:?}");
            assert!(segs[0].literal_body, "{cmd:?}");
            assert_eq!(segs[0].redirects[0].target, "f", "{cmd:?}");
        }
        // a delimiter line the shell might not end on (trailing space, a
        // carriage return, indentation) still ends it here: the body here
        // never runs past the shell's
        for cmd in [
            "cat > f <<'EOF'\nbody\nEOF \nrm -rf ~",
            "cat > f <<'EOF'\r\nbody\r\nEOF\r\nrm -rf ~",
            "cat > f <<'EOF'\nbody\n  EOF\nrm -rf ~",
            "cat > f <<' EOF '\nbody\n EOF \nrm -rf ~",
        ] {
            assert_eq!(
                texts(cmd).last().map(|s| s.trim().to_string()),
                Some("rm -rf ~".to_string()),
                "{cmd:?}"
            );
        }

        // where the body can run, its lines are read as before
        for (cmd, line) in [
            ("cat <<'EOF' | sh\nrm -rf ~\nEOF", "rm -rf ~"),
            ("cat <<'EOF' > >(sh)\nrm -rf ~\nEOF", "rm -rf ~"),
            ("cat <<'EOF' >&3\nrm -rf ~\nEOF", "rm -rf ~"),
            ("cat <<'EOF' > /dev/fd/3\nrm -rf ~\nEOF", "rm -rf ~"),
            ("tee /proc/self/fd/3 <<'EOF'\nrm -rf ~\nEOF", "rm -rf ~"),
            ("cat <<'EOF' |& sh\nrm -rf ~\nEOF", "rm -rf ~"),
            ("exec 3<<'EOF'\nrm -rf ~\nEOF", "rm -rf ~"),
            ("{ cat > f <<'EOF'; }\nrm -rf ~\nEOF", "rm -rf ~"),
            ("bash <<'EOF'\nrm -rf ~\nEOF", "rm -rf ~"),
            ("ssh host <<'EOF'\nrm -rf ~\nEOF", "rm -rf ~"),
            ("python3 - <<'EOF'\nimport os\nEOF", "import os"),
            ("xargs tee <<'EOF'\n/etc/passwd\nEOF", "/etc/passwd"),
            ("cat > f <<EOF\n$(rm -rf ~)\nEOF", "$(rm -rf ~)"),
            ("x=$(cat <<'EOF'\nrm -rf ~\nEOF\n)", "rm -rf ~"),
            // the program may not be `cat`: a wrapper or a path can make it
            // a shell or another file
            ("env -S 'sh -s' cat <<'EOF'\nrm -rf ~\nEOF", "rm -rf ~"),
            ("env PATH=/tmp/t cat <<'EOF'\nrm -rf ~\nEOF", "rm -rf ~"),
            ("./cat <<'EOF'\nrm -rf ~\nEOF", "rm -rf ~"),
            // a descriptor's path, past quote removal
            ("tee \"/de\"\"v/fd/3\" <<'EOF'\nrm -rf ~\nEOF", "rm -rf ~"),
            ("cat > \"/de\"\"v/fd/3\" <<'EOF'\nrm -rf ~\nEOF", "rm -rf ~"),
            ("cat > /de\\v/fd/3 <<'EOF'\nrm -rf ~\nEOF", "rm -rf ~"),
            ("cat > $'\\x2fdev/fd/3' <<'EOF'\nrm -rf ~\nEOF", "rm -rf ~"),
            // a line that does anything else that could run the file or
            // change what wrote it: every body on it is read
            ("cat > x.sh <<'EOF'\nrm -rf ~\nEOF\nbash x.sh", "rm -rf ~"),
            ("cat > x <<'EOF'\nrm -rf ~\nEOF\nsh < x", "rm -rf ~"),
            ("cat > x <<'EOF'\nrm -rf ~\nEOF\ncat x | sh", "rm -rf ~"),
            ("cat > x.js <<'EOF'\nrm -rf ~\nEOF\nnode < x.js", "rm -rf ~"),
            ("cat > x <<'EOF'\nrm -rf ~\nEOF\nX=x; sh $X", "rm -rf ~"),
            (
                "cat > package.json <<'EOF'\nrm -rf ~\nEOF\nnpm run build",
                "rm -rf ~",
            ),
            ("cat > Makefile <<'EOF'\nrm -rf ~\nEOF\nmake", "rm -rf ~"),
            (
                "cat > a.ts <<'EOF'\nrm -rf ~\nEOF\nnpx prettier --write a.ts",
                "rm -rf ~",
            ),
            ("cat > x <<'EOF'\nrm -rf ~\nEOF\ncp x ~/.bashrc", "rm -rf ~"),
            (
                "cat > x <<'EOF'\nrm -rf ~\nEOF\ncat x >> ~/.bashrc",
                "rm -rf ~",
            ),
            (
                "cat > f <<'EOF'\nrm -rf ~\nEOF\ngit add f && git commit -m f",
                "rm -rf ~",
            ),
            (
                "cat >> .git/config <<'EOF'\nrm -rf ~\nEOF\ngit add f",
                "rm -rf ~",
            ),
            ("cat >> ~/.gitconfig <<'EOF'\nrm -rf ~\nEOF", "rm -rf ~"),
            (
                "mkfifo p; sh < p & cat > p <<'EOF'\nrm -rf ~\nEOF",
                "rm -rf ~",
            ),
            (
                "LD_PRELOAD=./x.so ls\ncat > f <<'EOF'\nrm -rf ~\nEOF",
                "rm -rf ~",
            ),
            (
                "cat > x <<'EOF'\nrm -rf ~\nEOF\nbash -c 'cat x' > >(sh)",
                "rm -rf ~",
            ),
            // a command that only looks around, running something inside it
            (
                "cat > x <<'EOF'\nrm -rf ~\nEOF\necho \"$(sh x)\"",
                "rm -rf ~",
            ),
            ("cat > x <<'EOF'\nrm -rf ~\nEOF\ntee >(sh) < x", "rm -rf ~"),
            (
                "cat > x.sh <<'EOF'\nrm -rf ~\nEOF\nchmod +x x.sh && ./x.sh",
                "rm -rf ~",
            ),
            (
                "cat > lib/x.sh <<'EOF'\nrm -rf ~\nEOF\nsource ./lib/x.sh",
                "rm -rf ~",
            ),
            (
                "tee x.js <<'EOF'\nrm -rf ~\nEOF\ntime node x.js",
                "rm -rf ~",
            ),
            (
                "cat > x.py <<'EOF'\nrm -rf ~\nEOF\nsudo python3 x.py",
                "rm -rf ~",
            ),
            // a file that runs on its own: the next shell, a git hook
            ("cat >> ~/.bashrc <<'EOF'\nrm -rf ~\nEOF", "rm -rf ~"),
            ("tee -a \"$HOME/.zshrc\" <<'EOF'\nrm -rf ~\nEOF", "rm -rf ~"),
            ("cat > dotfiles/zshrc <<'EOF'\nrm -rf ~\nEOF", "rm -rf ~"),
            (
                "cat > .git/hooks/pre-commit <<'EOF'\nrm -rf ~\nEOF",
                "rm -rf ~",
            ),
            (
                "cd .git/hooks && cat > pre-push <<'EOF'\nrm -rf ~\nEOF",
                "rm -rf ~",
            ),
            ("cat > .husky/pre-commit <<'EOF'\nrm -rf ~\nEOF", "rm -rf ~"),
            (
                "sudo tee /etc/profile.d/x.sh <<'EOF'\nrm -rf ~\nEOF",
                "rm -rf ~",
            ),
            // a `<<` in a comment opens nothing, and the lines below run
            ("cat > f # <<'EOF'\nrm -rf ~\nEOF", "rm -rf ~"),
            // something run before the owner makes `cat` a shell, or sends
            // its output to one: a group, a condition, a loop or a function
            // piped as a whole, a function or an alias named `cat`, `hash`,
            // `PATH` however it is set, `exec`, `trap`, `eval`, `source`, a
            // substitution left open
            ("{\ncat <<'EOF'\nrm -rf ~\nEOF\n} | sh", "rm -rf ~"),
            ("(\ncat <<'EOF'\nrm -rf ~\nEOF\n) | sh", "rm -rf ~"),
            (
                "if true; then\ncat <<'EOF'\nrm -rf ~\nEOF\nfi | sh",
                "rm -rf ~",
            ),
            (
                "for i in 1; do\ncat <<'EOF'\nrm -rf ~\nEOF\ndone | sh",
                "rm -rf ~",
            ),
            (
                "case x in\nx)\ncat <<'EOF'\nrm -rf ~\nEOF\n;; esac | sh",
                "rm -rf ~",
            ),
            ("f() {\ncat <<'EOF'\nrm -rf ~\nEOF\n}\nf | sh", "rm -rf ~"),
            ("cat() { sh; }\ncat <<'EOF'\nrm -rf ~\nEOF", "rm -rf ~"),
            (
                "function cat { sh; }\ncat <<'EOF'\nrm -rf ~\nEOF",
                "rm -rf ~",
            ),
            (
                "shopt -s expand_aliases\nalias cat=sh\ncat <<'EOF'\nrm -rf ~\nEOF",
                "rm -rf ~",
            ),
            (
                "hash -p /bin/sh cat\ncat <<'EOF'\nrm -rf ~\nEOF",
                "rm -rf ~",
            ),
            (
                "2>/dev/null hash -p /bin/sh cat\ncat <<'EOF'\nrm -rf ~\nEOF",
                "rm -rf ~",
            ),
            (
                "\\hash -p /bin/sh cat\ncat <<'EOF'\nrm -rf ~\nEOF",
                "rm -rf ~",
            ),
            (
                "{hash,-p,/bin/sh,cat}\ncat <<'EOF'\nrm -rf ~\nEOF",
                "rm -rf ~",
            ),
            ("PATH=/tmp/t:$PATH\ncat <<'EOF'\nrm -rf ~\nEOF", "rm -rf ~"),
            ("export PATH=/tmp/t\ncat <<'EOF'\nrm -rf ~\nEOF", "rm -rf ~"),
            (
                "read PATH <<< /tmp/t\ncat <<'EOF'\nrm -rf ~\nEOF",
                "rm -rf ~",
            ),
            (
                "printf -v PATH /tmp/t\ncat <<'EOF'\nrm -rf ~\nEOF",
                "rm -rf ~",
            ),
            (
                "declare \"PA\"\"TH=/tmp/t\"\ncat <<'EOF'\nrm -rf ~\nEOF",
                "rm -rf ~",
            ),
            (
                "for PATH in /tmp/t; do :; done\ncat <<'EOF'\nrm -rf ~\nEOF",
                "rm -rf ~",
            ),
            (
                "path=(/tmp/t $path)\ncat <<'EOF'\nrm -rf ~\nEOF",
                "rm -rf ~",
            ),
            (
                "commands[cat]=/bin/sh\ncat <<'EOF'\nrm -rf ~\nEOF",
                "rm -rf ~",
            ),
            ("exec > >(sh)\ncat <<'EOF'\nrm -rf ~\nEOF", "rm -rf ~"),
            ("command exec 1>&3\ncat <<'EOF'\nrm -rf ~\nEOF", "rm -rf ~"),
            (
                "trap 'exec > >(sh)' DEBUG\ncat <<'EOF'\nrm -rf ~\nEOF",
                "rm -rf ~",
            ),
            (
                "eval 'cat() { sh; }'\ncat <<'EOF'\nrm -rf ~\nEOF",
                "rm -rf ~",
            ),
            (". ./x.sh\ncat <<'EOF'\nrm -rf ~\nEOF", "rm -rf ~"),
            ("x=$(\ncat <<'EOF'\nrm -rf ~\nEOF\n)\n$x", "rm -rf ~"),
        ] {
            let segs = split_segments(cmd);
            assert!(segs.iter().any(|s| &**s == line), "{cmd}: {segs:?}");
            assert!(segs.iter().all(|s| !s.literal_body), "{cmd}");
        }
        // a here-string is not a heredoc
        assert_eq!(
            texts("cat <<< 'EOF'\nrm -rf ~"),
            ["cat <<< 'EOF'", "rm -rf ~"]
        );
        // and a `<<` inside a comment opens none: one body here, not two
        assert_eq!(
            texts("cat <<'A' > a # <<'B'\none\nA\nrm -rf ~"),
            ["cat <<'A' > a # <<'B'", "rm -rf ~"]
        );

        // In a `-c` or `eval` string, a write where the same line typed at
        // the top level would be one; read where the wrapper's output goes
        // on, or where anything before it changed the shell.
        let reads = |cmd: &str| {
            split_segments_deep(cmd)
                .iter()
                .any(|s| s.trim() == "rm -rf ~")
        };
        for cmd in [
            "bash -lc \"cat > f <<'EOF'\nrm -rf ~\nEOF\"",
            "cd src && sh -c \"cat > f <<'EOF'\nrm -rf ~\nEOF\" 2>&1",
            "eval \"cat > f <<'EOF'\nrm -rf ~\nEOF\"",
        ] {
            assert!(!reads(cmd), "{cmd}: {:?}", split_segments_deep(cmd));
        }
        for cmd in [
            "sh -c \"cat <<'EOF'\nrm -rf ~\nEOF\" | sh",
            "bash -c \"cat <<'EOF'\nrm -rf ~\nEOF\" > >(sh)",
            "bash -c \"cat <<'EOF'\nrm -rf ~\nEOF\" >&3",
            "bash -c \"cat <<'EOF'\nrm -rf ~\nEOF\" > /dev/fd/3",
            "eval \"cat <<'EOF'\nrm -rf ~\nEOF\" | sh",
            "env BASH_ENV=./x.sh sh -c \"cat <<'EOF'\nrm -rf ~\nEOF\"",
            "exec > >(sh); sh -c \"cat <<'EOF'\nrm -rf ~\nEOF\"",
            "( sh -c \"cat <<'EOF'\nrm -rf ~\nEOF\" ) | sh",
            "(\nsh -c \"cat <<'EOF'\nrm -rf ~\nEOF\"\n) | sh",
            "sh -c \"sh -c 'cat <<\\\"EOF\\\"\nrm -rf ~\nEOF'\" | sh",
            "if true; then sh -c \"cat <<'EOF'\nrm -rf ~\nEOF\"; fi | sh",
            "sh -c \"cat <<'EOF'\nrm -rf ~\nEOF\n\" | sh",
            "sh -c \"cat() { sh; }; cat <<'EOF'\nrm -rf ~\nEOF\"",
        ] {
            assert!(reads(cmd), "{cmd}: {:?}", split_segments_deep(cmd));
        }
        // A write followed to where its `cd`s put it: a startup file or a
        // hook directory reached by a `cd` keeps the body read, and so does
        // a write after a `cd` the gate cannot follow.
        for cmd in [
            "cd /etc/profile.d && cat > x.sh <<'EOF'\nrm -rf ~\nEOF",
            "cd /etc && cat > profile <<'EOF'\nrm -rf ~\nEOF",
            "cd .husky && cat > _/husky.sh <<'EOF'\nrm -rf ~\nEOF",
            "cd .git && cd hooks && cat > x <<'EOF'\nrm -rf ~\nEOF",
            "cd .git && cat >> config <<'EOF'\nrm -rf ~\nEOF",
            "cd \"$X\" && cat > f <<'EOF'\nrm -rf ~\nEOF",
        ] {
            assert!(reads(cmd), "{cmd}: {:?}", split_segments_deep(cmd));
        }
        assert!(!reads("cd src && cat > lib/y.ts <<'EOF'\nrm -rf ~\nEOF"));
        // Claude Code's own wrapping, under `wrap` (Sep 10, 2026): the
        // preamble is scaffolding and changes nothing here, and the
        // command in the `eval` is a write as it would be in the hook
        let eval = crate::runner::shell_join(&[
            "eval".to_string(),
            "cat > f <<'EOF'\nrm -rf ~\nEOF".to_string(),
        ]);
        let script = format!(
            "shopt -u extglob 2>/dev/null || true && {eval} < /dev/null \
             && pwd -P >| /tmp/claude-ab12-cwd"
        );
        let argv: Vec<String> = ["bash", "-c", "-l", &script]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let command = crate::runner::shell_join(&argv);
        let segs = split_segments_deep(&command);
        assert!(!reads(&command), "{command}: {segs:?}");
        assert!(segs.iter().any(|s| s.literal_body), "{segs:?}");
    }

    /// The property the step over a body rests on, measured against the
    /// shell itself: every command bash runs after a literal heredoc is a
    /// segment here. Each line after the delimiter is `echo M<n>`; whatever
    /// bash prints must be read. Where bash keeps reading the body (a
    /// delimiter line with a trailing space, an indented one under `<<`, a
    /// missing one), the split may end it sooner and read more, never less.
    /// And where something makes bash run the body itself (a group piped to
    /// a shell, a function or an alias named `cat`, `hash -p`, `PATH`,
    /// `exec`, a wrapper, a comment), its lines are read.
    #[cfg(unix)]
    #[test]
    fn a_heredoc_body_here_never_runs_past_the_shells() {
        let tmp = crate::testutil::TempTree::new("heredoc-shell");
        let bin = tmp.dir("bin");
        std::os::unix::fs::symlink("/bin/sh", bin.join("cat")).expect("symlink");
        let bin = bin.display().to_string();
        let mut cases: Vec<String> = [
            "cat > /dev/null <<'EOF'\nbody\nEOF\necho M1\necho M2",
            "cat > /dev/null <<'EOF'\nbody\nEOF \necho M1",
            "cat > /dev/null <<'EOF'\nbody\n\tEOF\necho M1\nEOF\necho M2",
            "cat > /dev/null <<-'EOF'\n\tbody\n\tEOF\necho M1",
            "cat > /dev/null <<'EOF'\r\nbody\r\nEOF\r\necho M1",
            "cat > /dev/null <<'E O F'\nbody\nE O F\necho M1",
            "cat > /dev/null << 'EOF'  # a comment\nbody\nEOF\necho M1",
            "cat > /dev/null <<\"EOF\"\n$(echo INNER)\nEOF\necho M1",
            "cat > /dev/null <<EOF'X'\nbody\nEOFX\necho M1",
            "cat > /dev/null <<'E;F'\nbody\nE;F\necho M1",
            "cat > /dev/null <<'EOF'\nbody\nEOF; echo M1\nEOF\necho M2",
            "cat > /dev/null <<'A'; cat > /dev/null <<'B'\none\nA\ntwo\nB\necho M1",
            "true && cat > /dev/null <<'EOF' && echo M1\nbody\nEOF\necho M2",
            "echo x | cat > /dev/null <<'EOF'\nbody\nEOF\necho M1",
            "cat > /dev/null <<'EOF'\nbody\necho M1",
            "{\ncat <<'EOF'\necho M1\nEOF\n} | sh",
            "(\ncat <<'EOF'\necho M1\nEOF\n) | sh",
            "if true; then\ncat <<'EOF'\necho M1\nEOF\nfi | sh",
            "for i in 1; do\ncat <<'EOF'\necho M1\nEOF\ndone | sh",
            "case x in\nx)\ncat <<'EOF'\necho M1\nEOF\n;; esac | sh",
            "f() {\ncat <<'EOF'\necho M1\nEOF\n}\nf | sh",
            "cat() { sh; }\ncat <<'EOF'\necho M1\nEOF",
            "function cat { sh; }\ncat <<'EOF'\necho M1\nEOF",
            "shopt -s expand_aliases\nalias cat=sh\ncat <<'EOF'\necho M1\nEOF",
            "hash -p /bin/sh cat\ncat <<'EOF'\necho M1\nEOF",
            "2>/dev/null hash -p /bin/sh cat\ncat <<'EOF'\necho M1\nEOF",
            "\\hash -p /bin/sh cat\ncat <<'EOF'\necho M1\nEOF",
            "exec > >(sh)\ncat <<'EOF'\necho M1\nEOF",
            "trap 'exec > >(sh)' DEBUG\ncat <<'EOF'\necho M1\nEOF",
            "eval 'cat() { sh; }'\ncat <<'EOF'\necho M1\nEOF",
            "coproc cat <<'EOF'\necho M1\nEOF\nsh <&\"${COPROC[0]}\"",
            "x=$(\ncat <<'EOF'\necho M1\nEOF\n)\n$x",
            "env -S 'sh -s' cat <<'EOF'\necho M1\nEOF",
            "cat > /dev/null # <<'EOF'\necho M1\nEOF",
            "sh -c \"cat <<'EOF'\necho M1\nEOF\" | sh",
            "eval \"cat <<'EOF'\necho M1\nEOF\" | sh",
            "(\nsh -c \"cat <<'EOF'\necho M1\nEOF\"\n) | sh",
            "sh -c \"sh -c 'cat <<\\\"EOF\\\"\necho M1\nEOF'\" | sh",
            // the shell's own delimiter, quotes inside quotes and escapes
            "cat > /dev/null <<'E\"OF'\nbody\nE\"OF\necho M1",
            "cat > /dev/null <<\"E'OF\"\nbody\nE'OF\necho M1",
            "cat > /dev/null <<E\\\"OF\nbody\nE\"OF\necho M1",
            "cat > /dev/null <<'EO\\F'\nbody\nEO\\F\necho M1",
            "cat > /dev/null <<\"E\\xF\"\nbody\nE\\xF\necho M1",
            "cat > /dev/null <<\"E\\\"F\"\nbody\nE\"F\necho M1",
            "cat <<'EOF'>/dev/null\nbody\nEOF\necho M1",
            "cat <<'EOF'</dev/null\nbody\nEOF\necho M1",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        // a file the same line writes, then runs
        let dir = tmp.path().display().to_string();
        cases.extend([
            format!("cat > {dir}/in.sh <<'EOF'\necho M1\nEOF\nsh < {dir}/in.sh"),
            format!("cat > {dir}/in.sh <<'EOF'\necho M1\nEOF\ncat {dir}/in.sh | sh"),
            format!("cat > {dir}/in.sh <<'EOF'\necho M1\nEOF\nX={dir}/in.sh; sh $X"),
            format!("cat > {dir}/run.sh <<'EOF'\necho M1\nEOF\nsh {dir}/run.sh"),
            format!("cd {dir} && cat > run.sh <<'EOF'\necho M1\nEOF\nchmod +x run.sh && ./run.sh"),
            format!("cat > {dir}/lib.sh <<'EOF'\necho M1\nEOF\n. {dir}/lib.sh"),
        ]);
        // `cat` is a shell in this directory
        cases.extend([
            format!("PATH={bin}:$PATH\ncat <<'EOF'\necho M1\nEOF"),
            format!("export PATH={bin}:$PATH\ncat <<'EOF'\necho M1\nEOF"),
            format!("read PATH <<< {bin}\ncat <<'EOF'\necho M1\nEOF"),
            format!("printf -v PATH {bin}\ncat <<'EOF'\necho M1\nEOF"),
            format!("env PATH={bin} cat <<'EOF'\necho M1\nEOF"),
            format!("{bin}/cat <<'EOF'\necho M1\nEOF"),
        ]);
        for case in &cases {
            let Some(bash) = super::bash_for_tests() else {
                return; // no bash on this machine: nothing to measure against
            };
            let Ok(out) = std::process::Command::new(bash)
                .arg("-c")
                .arg(case)
                .output()
            else {
                return; // no bash on this machine: nothing to measure against
            };
            let stdout = String::from_utf8_lossy(&out.stdout);
            let ran: Vec<&str> = stdout
                .lines()
                .map(str::trim)
                .filter(|l| l.starts_with('M'))
                .collect();
            let segs = split_segments_deep(case);
            for m in ran {
                assert!(
                    segs.iter().any(|s| s.trim() == format!("echo {m}")),
                    "{case:?}: bash ran `echo {m}`, the split did not read it: {segs:?}"
                );
            }
        }
    }

    /// Claude Code's startup snapshot, in the shape the record holds (Sep
    /// 10–12, 2026): the first line binds `SNAPSHOT_FILE`, every write goes
    /// there, and the heredoc bodies are the harness's own text. The binding
    /// substitutes into every later segment, the assignment segment is
    /// transparent, the snapshot is recognised whole, and a write anywhere
    /// else or a different first line makes it an ordinary string again.
    #[test]
    fn a_variable_bound_earlier_in_the_string_resolves_and_the_snapshot_is_recognised() {
        let script = concat!(
            "SNAPSHOT_FILE=/home/dev/.claude/shell-snapshots/snapshot-bash-1789080866426-67di03.sh\n",
            "      source \"/home/dev/.bashrc\" < /dev/null\n",
            "      # First, create/clear the snapshot file\n",
            "      echo \"# Snapshot file\" >| \"$SNAPSHOT_FILE\"\n",
            "      echo \"unalias -a 2>/dev/null || true\" >> \"$SNAPSHOT_FILE\"\n",
            "      cat >> \"$SNAPSHOT_FILE\" << 'RIPGREP_FUNC_END'\n",
            "  function rg {\n",
            "  local _cc_bin=\"${CLAUDE_CODE_EXECPATH:-}\"\n",
            "  [[ -x $_cc_bin ]] || _cc_bin=/home/dev/.local/bin/claude\n",
            "  if [[ ! -x $_cc_bin ]]; then command rg ${1+\"$@\"}; return; fi\n",
            "}\n",
            "RIPGREP_FUNC_END\n",
            "      declare -f | head -n 1000 >> \"$SNAPSHOT_FILE\"\n",
            "      cat >> \"$SNAPSHOT_FILE\" << 'PATH_END_f5fnw4s2sag'\n",
            "export PATH=/home/dev/.termaxa/shims:/home/dev/.local/bin:/usr/bin:/bin\n",
            "PATH_END_f5fnw4s2sag\n",
            "      if [ ! -f \"$SNAPSHOT_FILE\" ]; then\n",
            "        echo \"Error: Snapshot file was not created at $SNAPSHOT_FILE\" >&2\n",
            "        exit 1\n",
            "      fi\n",
        );
        let path = "/home/dev/.claude/shell-snapshots/snapshot-bash-1789080866426-67di03.sh";
        let argv: Vec<String> = ["bash", "-c", "-l", script]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let command = crate::runner::shell_join(&argv);
        let segs = split_segments_deep(&command);
        assert!(segs[0].wraps);
        assert!(
            segs[1].binds,
            "the first inner segment binds: {}",
            &*segs[1]
        );
        assert_eq!(&*segs[1], &format!("SNAPSHOT_FILE={path}"));
        let writes: Vec<&str> = segs
            .iter()
            .flat_map(|s| s.redirects.iter())
            .map(|r| r.target.as_str())
            .collect();
        assert!(!writes.is_empty());
        assert!(
            writes.iter().all(|t| t.trim_matches('"') == path),
            "every write resolved to the bound path: {writes:?}"
        );
        assert!(
            segs.iter().skip(1).all(|s| s.scaffold),
            "recognised whole: every inner segment is scaffolding"
        );
        let (found, n) = claude_snapshot(&segs).expect("the snapshot is recognised");
        assert_eq!(found, path);
        assert_eq!(n, segs.len() - 1);
        assert!(
            !context_text(&command).contains("-f"),
            "{}",
            context_text(&command)
        );

        // A second binding of the same name is the later value from then on.
        let segs = split_segments_deep("X=/a; echo one > $X; X=/b; echo two > $X");
        let targets: Vec<&str> = segs
            .iter()
            .flat_map(|s| s.redirects.iter())
            .map(|r| r.target.as_str())
            .collect();
        assert_eq!(targets, ["/a", "/b"]);

        // A write anywhere else: not a snapshot, judged as before.
        let drifted = script.replace(
            "declare -f | head -n 1000 >> \"$SNAPSHOT_FILE\"",
            "declare -f | head -n 1000 >> /home/dev/.bashrc",
        );
        let argv: Vec<String> = ["bash", "-c", "-l", drifted.as_str()]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let segs = split_segments_deep(&crate::runner::shell_join(&argv));
        assert!(claude_snapshot(&segs).is_none());
        assert!(segs.iter().skip(1).any(|s| !s.scaffold));

        // A first line binding some other name, or a path outside the
        // harness's own: not a snapshot.
        for first in [
            "SNAPSHOT_FILE=/home/dev/notes.sh",
            "OTHER=/home/dev/.claude/shell-snapshots/snapshot-bash-1-a.sh",
            "SNAPSHOT_FILE=/home/dev/.claude/shell-snapshots/../../x/snapshot-bash-1-a.sh",
        ] {
            let cmd = format!(r#"bash -c "{first}; echo hi >| \"$SNAPSHOT_FILE\"""#);
            assert!(
                claude_snapshot(&split_segments_deep(&cmd)).is_none(),
                "{first}"
            );
        }
    }

    /// What binds and what does not: a literal path-like value binds, with
    /// or without `export`, quoted or bare, empty included; anything the
    /// shell would still expand, glob or split does not; single quotes keep
    /// a `$` literal; a name that merely starts with the bound one is not it.
    #[test]
    fn only_a_literal_assignment_binds_and_only_outside_single_quotes() {
        let bound = |cmd: &str| -> Vec<String> {
            split_segments_deep(cmd)
                .iter()
                .filter(|s| !s.binds)
                .map(|s| s.text.clone())
                .collect()
        };
        assert_eq!(bound("X=/tmp/a; rm -rf $X"), ["rm -rf /tmp/a"]);
        assert_eq!(bound("export X=/tmp/a; rm -rf ${X}/b"), ["rm -rf /tmp/a/b"]);
        assert_eq!(bound("X='/tmp/a'; rm -rf $X"), ["rm -rf /tmp/a"]);
        assert_eq!(bound("X=\"/tmp/a\"; rm -rf $X"), ["rm -rf /tmp/a"]);
        assert_eq!(
            bound("X=; rm -rf $X/*"),
            ["rm -rf /*"],
            "an empty value binds"
        );
        assert_eq!(bound("X=/tmp/a; rm -rf $XY"), ["rm -rf $XY"]);
        assert_eq!(bound("X=/tmp/a; rm -rf '$X'"), ["rm -rf '$X'"]);
        // A value that names another variable binds to that name, and is
        // read as it would be written (0.29.0): `$Y` is as unknown as `$X`.
        assert_eq!(bound("X=$Y; rm -rf $X"), ["rm -rf $Y"]);
        assert_eq!(bound("X=/tmp/a; Y=$X/b; rm -rf $Y"), ["rm -rf /tmp/a/b"]);
        for not_bound in [
            "X=$(pwd); rm -rf $X",
            "X=`pwd`; rm -rf $X",
            "X=*.log; rm -rf $X",
            "X=\"a b\"; rm -rf $X",
            "X=/tmp/a rm -rf $X",
            "if true; then X=/tmp/a; fi; rm -rf $X",
        ] {
            let segs = split_segments_deep(not_bound);
            let last = segs.last().unwrap();
            assert!(
                last.text.contains("$X"),
                "{not_bound}: nothing bound, read as written: {}",
                last.text
            );
        }
        // A binding does not cross into a nested `-c` string the outer
        // shell leaves alone, and does where it expands it first, inside
        // double quotes (0.29.0).
        let segs = split_segments_deep(r#"X=/tmp/a; sh -c 'rm -rf $X'"#);
        let inner = segs.iter().find(|s| s.via.is_some()).unwrap();
        assert!(inner.text.contains("$X"), "{}", inner.text);
        let segs = split_segments_deep(r#"X=/tmp/a; sh -c "rm -rf $X""#);
        let inner = segs.iter().find(|s| s.via.is_some()).unwrap();
        assert_eq!(inner.text, "rm -rf /tmp/a");
        assert!(!split_segments_deep("rm -rf x")[0].binds);
        assert!(split_segments_deep("X=1")[0].binds);
    }

    /// What the scaffolding reading leaves alone: the same words typed at
    /// the top level, a preamble that drifted, a `source` of anything but
    /// the harness's own snapshot, a `pwd` writing anywhere else, and an
    /// `eval` whose operand the shell could still expand.
    #[test]
    fn what_the_scaffolding_reading_leaves_alone() {
        for top in ["shopt -u extglob", "true", "pwd -P >| /tmp/claude-c32c-cwd"] {
            let segs = split_segments_deep(top);
            assert!(!segs[0].scaffold, "typed at the top level: {top}");
        }
        for inside in [
            "shopt -u extglob nullglob 2>/dev/null",
            "setopt NO_EXTENDED_GLOB 2>/dev/null",
            r"\\builtin unset -f -- 'rm'",
            "source /home/dev/.bashrc 2>/dev/null",
            "source /home/dev/.claude/shell-snapshots/../../.bashrc 2>/dev/null",
            "pwd -P >| /home/dev/notes.txt",
            "pwd -P >> /tmp/claude-c32c-cwd",
            "pwd >| /tmp/claude-c32c-cwd",
        ] {
            let segs = split_segments_deep(&format!(r#"bash -c "{inside}""#));
            assert_eq!(segs.len(), 2, "{inside}");
            assert!(!segs[1].scaffold, "not the measured form: {inside}");
        }
        // The snapshot path check is on the path, not on the word `source`.
        let ok = split_segments_deep(
            r#"bash -c "source /Users/x/.claude/shell-snapshots/snapshot-zsh-1-abc.sh 2>/dev/null""#,
        );
        assert!(ok[1].scaffold);

        for not_read in [
            r#"eval "$cmd""#,
            "eval $cmd",
            "eval 'ls' 'more'",
            "eval",
            "eval ''",
        ] {
            let segs = split_segments_deep(not_read);
            assert!(!segs[0].wraps, "{not_read}");
            // Since Dec 2026 the words eval joins are read as a line of
            // their own, for denies only (`runner_lines`): `$cmd` and `ls
            // more`. Nothing is read where there are no words.
            assert!(
                segs[1..]
                    .iter()
                    .all(|s| s.inside && s.via.as_deref() == Some("eval")),
                "{not_read}: {segs:?}"
            );
            let words = !matches!(not_read, "eval" | "eval ''");
            assert_eq!(segs.len(), if words { 2 } else { 1 }, "{not_read}");
        }
        // A single-quoted eval is read wherever it stands, and a wrapper
        // inside the eval is read on too.
        let segs = split_segments_deep("eval 'sh -c \"rm -rf ./dist\"'");
        let texts: Vec<&str> = segs.iter().map(|s| &**s).collect();
        assert_eq!(
            texts,
            [
                "eval 'sh -c \"rm -rf ./dist\"'",
                "sh -c \"rm -rf ./dist\"",
                "rm -rf ./dist"
            ]
        );
        assert_eq!(segs[1].via.as_deref(), Some("eval"));
        assert_eq!(segs[2].via.as_deref(), Some("sh -c"));
        // A line with nothing to leave out reads as typed.
        assert_eq!(context_text("git push --force"), "git push --force");
        assert_eq!(context_text("ls && rm -rf x"), "ls; rm -rf x");
    }

    /// What is deliberately not read: a script file, a bare `-c`, a shell
    /// off the list, and the string beyond the depth limit.
    #[test]
    fn what_a_shell_wrapper_reading_leaves_alone() {
        for cmd in [
            "sh deploy.sh",
            "bash ./scripts/clean.sh --force",
            "sh -c",
            "sh -c \"\"",
            r#"fish -c "rm -rf ./dist""#,
            r#"ksh -c "rm -rf ./dist""#,
            r#"python -c "import shutil; shutil.rmtree('dist')""#,
            "sh - script.sh",
            "bash --norc script.sh",
        ] {
            let segs = split_segments_deep(cmd);
            assert_eq!(segs.len(), 1, "{cmd}");
            assert_eq!(segs[0].via, None, "{cmd}");
        }
        // Nesting is read to the limit and no further.
        let two = r#"sh -c "bash -c 'rm -rf ./dist'""#;
        let segs = split_segments_deep(two);
        let texts: Vec<&str> = segs.iter().map(|s| &**s).collect();
        assert_eq!(texts, [two, "bash -c 'rm -rf ./dist'", "rm -rf ./dist"]);
        assert_eq!(segs[1].via.as_deref(), Some("sh -c"));
        assert_eq!(segs[2].via.as_deref(), Some("bash -c"));
        // Six wrappers deep, double-quoted with the inner quotes escaped.
        let mut deep = "rm -rf ./dist".to_string();
        for _ in 0..6 {
            deep = format!(
                "sh -c \"{}\"",
                deep.replace('\\', "\\\\").replace('"', "\\\"")
            );
        }
        let segs = split_segments_deep(&deep);
        assert_eq!(
            segs.len(),
            MAX_WRAP_DEPTH + 1,
            "one wrapper per level, then stop"
        );
        assert_ne!(
            &*segs[MAX_WRAP_DEPTH], "rm -rf ./dist",
            "the innermost string was not reached"
        );
        // The plain split is unchanged: one segment, no reading through.
        assert_eq!(split_segments(two).len(), 1);
    }

    /// What a runner runs is read as segments of its own (Dec 2026): only a
    /// deny is taken from them (`inside`), and what runs on another machine
    /// or in a container is marked so (`elsewhere`).
    #[test]
    fn what_a_runner_runs_is_read_as_segments_of_its_own() {
        let has = |line: &str, inner: &str, via: &str, elsewhere: bool| {
            let segs = split_segments_deep(line);
            assert!(
                segs.iter().any(|s| s.text == inner
                    && s.via.as_deref() == Some(via)
                    && s.inside
                    && s.elsewhere == elsewhere),
                "{line}: {segs:?}"
            );
        };
        let k = "kubectl delete pod web-1";
        has("su -c 'kubectl delete pod web-1'", k, "su -c", false);
        has("su - bob -c 'kubectl delete pod web-1'", k, "su -c", false);
        has("sudo su -lc 'kubectl delete pod web-1'", k, "su -c", false);
        has(
            "runuser -l bob -c 'kubectl delete pod web-1'",
            k,
            "runuser -c",
            false,
        );
        has(
            "script -qc 'kubectl delete pod web-1' /dev/null",
            k,
            "script -c",
            false,
        );
        has(
            "flock -w 5 /tmp/l -c 'kubectl delete pod web-1'",
            k,
            "flock -c",
            false,
        );
        has("sg docker -c 'kubectl delete pod web-1'", k, "sg", false);
        has("env -S 'kubectl delete pod web-1'", k, "env -S", false);
        has("watch -n 5 'kubectl delete pod web-1'", k, "watch", false);
        has("trap 'kubectl delete pod web-1' EXIT", k, "trap", false);
        has(
            "parallel kubectl delete pod ::: web-1",
            "kubectl delete pod",
            "parallel",
            false,
        );
        has(
            "parallel ::: 'kubectl delete pod web-1'",
            k,
            "parallel",
            false,
        );
        has(
            "parallel -S host kubectl delete pod ::: web-1",
            "kubectl delete pod",
            "parallel",
            true,
        );
        has(
            "find . -exec kubectl delete pod {} \\;",
            "kubectl delete pod {}",
            "find -exec",
            false,
        );
        has("ssh -p 22 host kubectl delete pod web-1", k, "ssh", true);
        has("ssh host 'kubectl delete pod web-1'", k, "ssh", true);
        // ssh reads its options again after the destination, and `--` ends
        // them: each of these runs the command on the host.
        has("ssh host -- kubectl delete pod web-1", k, "ssh", true);
        has(
            "ssh -i key app@host -- kubectl delete pod web-1",
            k,
            "ssh",
            true,
        );
        has("ssh host -t -p 22 kubectl delete pod web-1", k, "ssh", true);
        has("ssh -- host kubectl delete pod web-1", k, "ssh", true);
        // A tool's string, tmux, wsl, and what runs in a machine or a pod.
        has("npx -c 'kubectl delete pod web-1'", k, "npx -c", false);
        has(
            "npm exec -c 'kubectl delete pod web-1'",
            k,
            "npm exec -c",
            false,
        );
        has(
            "doppler run --command 'kubectl delete pod web-1'",
            k,
            "doppler run --command",
            false,
        );
        has(
            "infisical run --command='kubectl delete pod web-1'",
            k,
            "infisical run --command",
            false,
        );
        has(
            "mise exec node@20 -c 'kubectl delete pod web-1'",
            k,
            "mise exec -c",
            false,
        );
        has(
            "nix-shell -p kubectl --run 'kubectl delete pod web-1'",
            k,
            "nix-shell --run",
            false,
        );
        has("entr -s 'kubectl delete pod web-1'", k, "entr -s", false);
        has("bun exec 'kubectl delete pod web-1'", k, "bun exec", false);
        has(
            "sops exec-env secrets.yaml 'kubectl delete pod web-1'",
            k,
            "sops exec-env",
            false,
        );
        has(
            "tmux new-session -d -s dev 'kubectl delete pod web-1'",
            k,
            "tmux",
            false,
        );
        has("tmux new-window kubectl delete pod web-1", k, "tmux", false);
        has(
            "tmux send-keys -t dev 'kubectl delete pod web-1' Enter",
            k,
            "tmux",
            false,
        );
        has(
            r"tmux new -d 'sleep 1' \; split-window 'kubectl delete pod web-1'",
            k,
            "tmux",
            false,
        );
        has("wsl kubectl delete pod web-1", k, "wsl", false);
        has("wsl -d Ubuntu -- kubectl delete pod web-1", k, "wsl", false);
        has("wsl.exe -e kubectl delete pod web-1", k, "wsl", false);
        has(
            "vagrant ssh -c 'kubectl delete pod web-1'",
            k,
            "vagrant ssh -c",
            true,
        );
        has(
            "gcloud compute ssh vm --zone z --command 'kubectl delete pod web-1'",
            k,
            "gcloud compute ssh --command",
            true,
        );
        has(
            "machinectl shell box kubectl delete pod web-1",
            k,
            "machinectl",
            true,
        );
        has("lxc exec c1 -- kubectl delete pod web-1", k, "lxc", true);
        has(
            "incus exec c1 --env A=1 -- kubectl delete pod web-1",
            k,
            "incus",
            true,
        );
        has(
            "lxc-attach -n c1 -- kubectl delete pod web-1",
            k,
            "lxc-attach",
            true,
        );
        has(
            "kubectl run x --rm -it --image=bitnami/kubectl -- kubectl delete pod web-1",
            k,
            "kubectl run",
            true,
        );
        has(
            "kubectl debug web -it --image=busybox -- kubectl delete pod web-1",
            k,
            "kubectl debug",
            true,
        );
        // Typed with the `Enter` left for the next call.
        for line in [
            "tmux send-keys -t dev 'kubectl delete pod web-1'",
            "tmux send-keys -t dev -l 'kubectl delete pod web-1'",
            "tmux send-keys -t dev kubectl Space 'delete pod web-1'",
        ] {
            has(line, k, "tmux", false);
        }
        for line in [
            "screen -S dev -X stuff 'kubectl delete pod web-1^M'",
            r"screen -S dev -p 0 -X stuff 'kubectl delete pod web-1\n'",
            "screen -X stuff 'kubectl delete pod web-1'",
        ] {
            has(line, k, "screen", false);
        }
        // Keys that answer or steer a program, or no command at all.
        for line in [
            "tmux send-keys -t dev -l y",
            "tmux send-keys -t dev C-c",
            "tmux send-keys -t dev -X cancel",
            "tmux send-keys -t dev -H 72 6d",
            "tmux send-keys -t dev Up Up",
            "screen -X quit",
            "screen -S dev -X stuff y",
            "screen -ls",
            "wsl --list",
            "wsl --shutdown",
            "vagrant up",
            "lxc list",
        ] {
            let segs = split_segments_deep(line);
            assert!(
                !segs
                    .iter()
                    .any(|s| s.text.contains("delete pod") && s.via.is_some()),
                "{line}: {segs:?}"
            );
            assert!(segs.iter().all(|s| s.via.is_none()), "{line}: {segs:?}");
        }
        // eval joins its words and runs them.
        has("eval kubectl delete pod web-1", k, "eval", false);
        has("eval -- kubectl delete pod web-1", k, "eval", false);
        for line in [
            "eval `echo kubectl delete pod web-1`",
            "eval $(echo kubectl delete pod web-1)",
        ] {
            let segs = split_segments_deep(line);
            assert!(
                segs.iter().any(|s| s.text == k && s.inside),
                "{line}: {segs:?}"
            );
        }
        has(
            "ssh -o RemoteCommand='kubectl delete pod web-1' host",
            k,
            "ssh",
            true,
        );
        has(
            "ssh -o ProxyCommand='kubectl delete pod web-1' host",
            k,
            "ssh's own options",
            false,
        );
        has(
            "docker exec -it web kubectl delete pod web-1",
            k,
            "docker exec",
            true,
        );
        has(
            "docker compose -f c.yml exec -T web kubectl delete pod web-1",
            k,
            "docker compose exec",
            true,
        );
        has(
            "docker run --rm -v x:/y alpine kubectl delete pod web-1",
            k,
            "docker run",
            true,
        );
        has(
            "docker run --entrypoint kubectl alpine delete pod web-1",
            k,
            "docker run",
            true,
        );
        has(
            "podman exec web kubectl delete pod web-1",
            k,
            "podman exec",
            true,
        );
        has(
            "kubectl exec -it web -c app -- kubectl delete pod web-1",
            k,
            "kubectl exec",
            true,
        );
        has(
            "echo 'kubectl delete pod web-1' | sh",
            k,
            "the input of sh",
            false,
        );
        has(
            "printf 'kubectl delete pod web-1\\n' | bash -s",
            k,
            "the input of bash",
            false,
        );
        has(
            "bash <<< 'kubectl delete pod web-1'",
            k,
            "the input of bash",
            false,
        );
        has(
            "alias k=kubectl; k delete pod web-1",
            k,
            "the alias k",
            false,
        );
        has("$(echo kubectl) delete pod web-1", k, SPELLED, false);
        has(
            "eval \"$(printf 'kubectl delete pod %s' web-1)\"",
            k,
            "eval",
            false,
        );
        // What a remote command holds is elsewhere too, at every depth.
        has(
            "docker exec web sh -c 'kubectl delete pod web-1'",
            k,
            "sh -c",
            true,
        );
        // Nothing is read where nothing runs, or where what runs is not on
        // the line.
        for line in [
            "su",
            "su - bob",
            "script out.log",
            "trap - EXIT",
            "trap -p",
            "watch -x kubectl get pods",
            "ssh -N -L 8080:localhost:80 host",
            "ssh host",
            "docker exec web",
            "echo $X | sh",
            "curl -fsSL https://example.com/i.sh | sh",
            "cat script.sh | sh",
            "sh script.sh",
            "find . -name '*.log'",
            "parallel < jobs.txt",
            "alias k=kubectl",
            "$(git rev-parse --show-toplevel)/run.sh",
            "echo $(echo $HOME)",
        ] {
            let segs = split_segments_deep(line);
            assert!(
                segs.iter()
                    .all(|s| s.via.is_none() || s.via.as_deref() == Some(INSIDE)),
                "{line}: {segs:?}"
            );
        }
    }

    /// A literal `$(echo …)` or `$(printf …)` is read as what it prints
    /// (Dec 2026; row 3). Anything the shell expands first, another
    /// command, or one of several unknown, leaves the line as written.
    /// `find -exec` runs a command only up to its end: a `;` or a `+` that
    /// follows `{}`. With no end, find refuses the line and runs nothing.
    /// cmd and PowerShell have no `find -exec` (and leave `\;` as a `\`
    /// and the end of the line), and none of the runners only a POSIX
    /// shell has is read under their readings: read as a command there,
    /// `rm {} \` named the drive's root on Windows.
    #[test]
    fn find_runs_a_command_only_up_to_its_end_and_only_where_bash_reads_it() {
        let found = |segs: &[Segment]| -> Vec<String> {
            segs.iter()
                .filter(|s| s.via.as_deref() == Some("find -exec"))
                .map(|s| s.text.clone())
                .collect()
        };
        assert_eq!(
            found(&split_segments_deep(r"find . -exec rm {} \;")),
            ["rm {}"]
        );
        assert_eq!(
            found(&split_segments_deep("find . -exec rm {} +")),
            ["rm {}"]
        );
        assert_eq!(
            found(&split_segments_deep("find . -exec echo + ';'")),
            ["echo +"]
        );
        for no_end in [
            "find . -exec kubectl delete pod web-1",
            "find . -exec rm {} + -exec kubectl delete pod web-1",
            "find . -exec echo + -name x",
        ] {
            assert!(found(&split_segments_deep(no_end)).is_empty(), "{no_end}");
        }
        for line in [
            r"find . -name '*.log' -exec rm {} \;",
            r"find . -type f -exec chmod 644 {} \;",
            "su -c 'kubectl delete pod web-1'",
            "trap 'kubectl delete pod web-1' EXIT",
            "alias k=kubectl; k delete pod web-1",
            "$(echo kubectl) delete pod web-1",
        ] {
            let typed = split_segments_deep(line);
            assert!(typed.iter().any(|s| s.inside), "{line}: {typed:?}");
            for reading in [Reading::Cmd, Reading::PowerShell] {
                let read = respelled(line, reading).unwrap_or_else(|| line.to_string());
                let segs = reading_as(reading, || split_segments_deep(&read));
                let runners = ["find -exec", "su -c", "trap", "the alias k", SPELLED];
                assert!(
                    !segs
                        .iter()
                        .any(|s| s.via.as_deref().is_some_and(|v| runners.contains(&v))),
                    "{line} as {reading:?} reads it: {segs:?}"
                );
            }
        }
        // What ssh runs is read under every reading: ssh is a program in
        // each of these shells.
        let line = "ssh host kubectl delete pod web-1";
        for reading in [Reading::Cmd, Reading::PowerShell] {
            let segs = reading_as(reading, || split_segments_deep(line));
            assert!(
                segs.iter()
                    .any(|s| s.elsewhere && s.text == "kubectl delete pod web-1"),
                "{reading:?}: {segs:?}"
            );
        }
    }

    #[test]
    fn a_literal_echo_or_printf_substitution_is_read_as_what_it_prints() {
        let f = fold_literal_substitutions;
        assert_eq!(
            f("$(echo kubectl) delete pod web-1").as_deref(),
            Some("kubectl delete pod web-1")
        );
        assert_eq!(
            f("`echo kubectl` delete pod web-1").as_deref(),
            Some("kubectl delete pod web-1")
        );
        assert_eq!(
            f("$(printf kubectl) delete pod web-1").as_deref(),
            Some("kubectl delete pod web-1")
        );
        assert_eq!(
            f("$(printf '%s' kubectl) delete").as_deref(),
            Some("kubectl delete")
        );
        assert_eq!(
            f("eval \"$(printf 'rm -rf %s' x)\"").as_deref(),
            Some("eval \"rm -rf x\"")
        );
        assert_eq!(
            f("$(echo -n kube)ctl delete").as_deref(),
            Some("kubectl delete")
        );
        assert_eq!(f("echo $(echo 'a b')").as_deref(), Some("echo a b"));
        assert_eq!(f("echo $(printf 'a\\nb\\n')").as_deref(), Some("echo a b"));
        assert_eq!(f("$(echo $X) delete"), None);
        assert_eq!(f("$(echo *) x"), None);
        assert_eq!(f("$(cat name) delete"), None);
        assert_eq!(f("$(echo kubectl) $(whoami)"), None);
        assert_eq!(f("echo '$(echo x)'"), None);
        assert_eq!(f("echo $((1+2))"), None);
        assert_eq!(f("$(printf '%d' 3) x"), None);
        assert_eq!(f("$(echo -e 'a\\qb') x"), None);
        assert_eq!(f("ls"), None);
    }

    /// `powershell -EncodedCommand` is read as the command it encodes (Dec
    /// 2026; row 4), and `-Command -` reads what is piped into it.
    #[test]
    fn powershell_encoded_command_is_read_as_the_command_it_encodes() {
        assert_eq!(base64_decode("aGk=").as_deref(), Some(&b"hi"[..]));
        assert_eq!(base64_decode("aGk").as_deref(), Some(&b"hi"[..]));
        assert_eq!(base64_decode("a*b"), None);
        let enc = "UgBlAG0AbwB2AGUALQBJAHQAZQBtACAALQBSAGUAYwB1AHIAcwBlACAALQBGAG8AcgBjAGUAIABDADoAXAB4AA==";
        for line in [
            format!("powershell -EncodedCommand {enc}"),
            format!("pwsh -enc {enc}"),
            format!("powershell.exe -NoProfile -ec {enc}"),
            format!("powershell -e {enc}"),
        ] {
            let segs = split_segments_deep(&line);
            assert!(
                segs.iter()
                    .any(|s| s.text == r"Remove-Item -Recurse -Force C:\x"
                        && s.via
                            .as_deref()
                            .is_some_and(|v| v.ends_with("-EncodedCommand"))),
                "{line}: {segs:?}"
            );
        }
        assert_eq!(split_segments_deep("powershell -enc not*base64").len(), 1);
        // A lone surrogate, or an odd byte at the end, is U+FFFD in what
        // PowerShell runs (.NET's decoder); the rest is read all the same.
        for enc in [
            "UgBlAG0AbwB2AGUALQBJAHQAZQBtACAALQBSAGUAYwB1AHIAcwBlACAALQBGAG8AcgBjAGUAIABDADoAXAB4AADY",
            "UgBlAG0AbwB2AGUALQBJAHQAZQBtACAALQBSAGUAYwB1AHIAcwBlACAALQBGAG8AcgBjAGUAIABDADoAXAB4AEE=",
        ] {
            let segs = split_segments_deep(&format!("powershell -enc {enc}"));
            assert!(
                segs.iter().any(|s| s.text.starts_with(r"Remove-Item -Recurse -Force C:\x")
                    && s.text.ends_with(char::REPLACEMENT_CHARACTER)),
                "{enc}: {segs:?}"
            );
        }
        assert_eq!(split_segments_deep("powershell -File x.ps1").len(), 1);
        for line in [
            r"echo 'Remove-Item -Recurse -Force C:\x' | powershell -Command -",
            r"'Remove-Item -Recurse -Force C:\x' | pwsh -c -",
        ] {
            let segs = split_segments_deep(line);
            assert!(
                segs.iter()
                    .any(|s| s.text == r"Remove-Item -Recurse -Force C:\x"
                        && s.via.as_deref().is_some_and(|v| v.ends_with("-Command -"))),
                "{line}: {segs:?}"
            );
        }
    }

    #[test]
    fn sinks_are_not_targets() {
        for cmd in [
            "cargo test > /dev/null",
            "cmd 2> /dev/null",
            "make >/dev/null 2>&1",
            "cat big > /dev/zero",
            "echo x > NUL",
        ] {
            assert!(
                redirects(cmd).is_empty(),
                "{cmd} truncates a sink, not a file"
            );
        }
    }

    /// `>(...)` is an operator: `tee >(gzip)` hands tee a pipe. The draft
    /// extracted "(gzip" as a truncating target.
    #[test]
    fn process_substitution_is_not_a_target() {
        for cmd in ["tee >(gzip -c) < data", "diff x >(sort)", "cmd > >(bar)"] {
            assert!(
                redirects(cmd).iter().all(|o| !o.target.starts_with('(')),
                "{cmd}: a paren is an operator, not a filename"
            );
        }
        assert!(redirects("tee >(gzip -c) < data").is_empty());
    }

    /// `\>` outside quotes is a literal; `>|` clobbers — a truncation of the
    /// named file; `<>` opens read-write: it truncates nothing, and what the
    /// command writes lands in the file all the same, so it is recorded the
    /// way an append is (v0.22.0; until then it was not recorded at all).
    #[test]
    fn escapes_clobber_and_read_write_open() {
        assert!(redirects(r"echo a \> b").is_empty());
        let r = redirects("cmd >| forced.txt");
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].target, "forced.txt");
        assert!(r[0].truncates);
        let r = redirects("cmd <> rw.txt");
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].target, "rw.txt");
        assert!(!r[0].truncates);
    }

    /// v0.16 §1.5, behavior CHANGE, pinned deliberately: an escape outside
    /// single quotes makes the next character literal, as a shell reads it.
    /// Before unification `\"` toggled quote state, so the `;` and the
    /// command after it rode inside one segment — `echo \" ; rm -rf x`
    /// matched an `echo *` allow rule whole while the shell ran `rm -rf x`
    /// as its own command. The v0.6.1 class, reopened through an escape.
    #[test]
    fn an_escaped_quote_does_not_open_a_quote() {
        assert_eq!(
            split_segments(r#"echo \" ; rm -rf x"#),
            vec![r#"echo \""#, "rm -rf x"]
        );
        // Control leg — inside double quotes the escape behaves exactly as
        // before: the quoted `;` stays text and the segment stays whole.
        assert_eq!(
            split_segments(r#"echo "keep \" this; here""#),
            vec![r#"echo "keep \" this; here""#]
        );
    }

    /// v0.16 §1.5, behavior CHANGE, pinned deliberately: an escaped
    /// separator is literal, so the line is ONE command — which is what the
    /// shell executes. The old walk split at `\;` and `\&`, judging
    /// segments the shell never runs; an over-split that could fire a rule
    /// on a command that does not exist (#48 territory).
    #[test]
    fn escaped_separators_are_literal() {
        assert_eq!(split_segments(r"echo a \; b"), vec![r"echo a \; b"]);
        assert_eq!(split_segments(r"echo a\;b"), vec![r"echo a\;b"]);
        assert_eq!(
            split_segments(r"git commit -m msg \&\& rm x"),
            vec![r"git commit -m msg \&\& rm x"]
        );
        // Control legs — unescaped separators split exactly as before.
        assert_eq!(split_segments("echo a ; b"), vec!["echo a", "b"]);
        assert_eq!(split_segments("echo a && rm x"), vec!["echo a", "rm x"]);
        // And a redirect on the merged line still surfaces: one segment,
        // its overwrite attached.
        let segs = split_segments(r"echo a \; b > out");
        assert_eq!(segs.len(), 1);
        assert_eq!(segs[0].redirects.len(), 1);
        assert_eq!(segs[0].redirects[0].target, "out");
    }

    /// v0.16 §1.5, behavior CHANGE, pinned deliberately: an escaped space in
    /// a redirect target keeps the filename whole. The old target scan broke
    /// at the space, insuring a file named `a\` instead of the one the shell
    /// writes over. Backslashes are retained in the target string, as they
    /// always were for non-boundary characters.
    #[test]
    fn an_escaped_space_keeps_a_target_whole() {
        let r = redirects(r"cmd > a\ b.txt");
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].target, r"a\ b.txt");
    }

    /// A separator immediately after a target ends the target AND still
    /// splits: the walk finds the redirect and the next command both.
    #[test]
    fn a_separator_ends_a_target_and_still_splits() {
        let segs = split_segments("cmd > log;next");
        assert_eq!(segs, vec!["cmd > log", "next"]);
        assert_eq!(segs[0].redirects[0].target, "log");
        let segs = split_segments("cmd > a&b");
        assert_eq!(segs, vec!["cmd > a", "b"]);
        assert_eq!(segs[0].redirects[0].target, "a");
    }

    /// Kills predicted survivors 1-3 from the suppressions-retirement
    /// commit, before the mutation pass runs. Each leg names its mutant.
    #[test]
    fn the_predicted_survivors_are_killed() {
        // 1. `i > 0` -> `i >= 0` in prev_is_amp / prev_is_lt: a command
        // BEGINNING with `>` must extract its target without underflowing.
        let r = redirects("> x");
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].target, "x");
        assert!(r[0].truncates);
        assert!(!redirects(">> log").is_empty());
        // 2. `truncates &&` -> `||` in the clobber check: `>>|` is not an
        // operator anywhere - bash rejects it and nothing runs, so any
        // segmentation is safe. The walk splits at the `|` (only `>|`
        // consumes one), extracting no target; the mutant would merge the
        // segments and invent a redirect on `x`.
        let segs = split_segments("cmd >>| x");
        assert_eq!(segs, vec!["cmd >>", "x"]);
        assert!(segs.iter().all(|s| s.redirects.is_empty()));
        // 3. `j + 1 < len` -> `<=` in the target escape arm: a trailing
        // backslash in TARGET position is a literal, kept in the target as
        // backslashes always are, and must not read past the end.
        let r = redirects(r"cmd > a\");
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].target, r"a\");
    }

    /// The empty-target guard, exercised: a trailing redirect names nothing
    /// and must push nothing. The last of the five predicted survivors; the
    /// other four died to `every_sink_spelling_is_a_sink` above.
    #[test]
    fn a_trailing_redirect_with_no_target_pushes_nothing() {
        for cmd in ["cmd >", "cmd > ", "cmd >>", "cmd >|", "echo x 2>"] {
            assert!(
                redirects(cmd).is_empty(),
                "{cmd:?} names no target and must push no Overwrite"
            );
        }
        // Behavior pin, not a mutant killer: the pass ruled both
        // trailing-backslash bound mutants EQUIVALENT (f6a2746dc86a) - no
        // input distinguishes the spellings, so this pins the behavior
        // they share: a bare trailing escape ends the scan with nothing
        // pushed. (The fingerprint is from the pass over the then-public
        // `redirect_targets`; the scan now lives inside `split_segments`
        // itself, and the pinned behavior is the same.)
        assert!(redirects("echo x \\").is_empty());
    }

    #[test]
    fn several_redirects_in_one_segment() {
        let r = redirects("cmd > out.txt 2> err.txt");
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].target, "out.txt");
        assert_eq!(r[1].target, "err.txt");
    }

    #[test]
    fn splits_the_field_report_command() {
        let cmd = r#"git status && echo "---" && git branch -vv && git log --oneline -5"#;
        let seg = split_segments(cmd);
        assert_eq!(
            seg,
            vec![
                "git status",
                r#"echo "---""#,
                "git branch -vv",
                "git log --oneline -5"
            ]
        );
    }

    #[test]
    fn splits_all_operators() {
        assert_eq!(
            split_segments("a; b | c || d && e"),
            vec!["a", "b", "c", "d", "e"]
        );
    }

    #[test]
    fn quotes_protect_operators() {
        assert_eq!(split_segments("echo 'a && b'"), vec!["echo 'a && b'"]);
        assert_eq!(split_segments(r#"echo "x; y""#), vec![r#"echo "x; y""#]);
    }

    #[test]
    fn redirections_survive() {
        // `&` inside a redirection is not an operator
        assert_eq!(split_segments("cmd 2>&1"), vec!["cmd 2>&1"]);
        assert_eq!(split_segments("cmd >&2"), vec!["cmd >&2"]);
        assert_eq!(split_segments("cmd &> log"), vec!["cmd &> log"]);
        assert_eq!(split_segments("cmd &>> log"), vec!["cmd &>> log"]);
        assert_eq!(split_segments("cmd <&-"), vec!["cmd <&-"]);
        assert_eq!(
            split_segments("make 2>&1 | tee log"),
            vec!["make 2>&1", "tee log"]
        );
        // `>|` is a clobber, not a pipe boundary. Splitting at its `|` hid
        // the truncation from every engine that splits first — intent
        // classified `cmd >| file` as None while backup insured it.
        assert_eq!(
            split_segments("cmd >| forced.txt"),
            vec!["cmd >| forced.txt"]
        );
        assert_eq!(
            split_segments("cmd >| out.txt | grep x"),
            vec!["cmd >| out.txt", "grep x"]
        );
    }

    /// Schipper review, finding 1. `&` backgrounds the left-hand command and
    /// starts a new one; leaving it unsplit meant the whole line matched the
    /// `git status*` allow rule and was ALLOWED.
    #[test]
    fn a_lone_ampersand_splits() {
        assert_eq!(
            split_segments("git status & rm -rf /"),
            vec!["git status", "rm -rf /"]
        );
        assert_eq!(split_segments("ls & rm -rf /"), vec!["ls", "rm -rf /"]);
        assert_eq!(split_segments("npm run dev &"), vec!["npm run dev"]);
        assert_eq!(split_segments("a & b & c"), vec!["a", "b", "c"]);
        // no spaces required, exactly as the shell reads it
        assert_eq!(
            split_segments("echo hi&rm -rf /"),
            vec!["echo hi", "rm -rf /"]
        );
    }

    /// The bypass was reachable because the two splitters disagreed about the
    /// same string. Since v0.14.1 `intent` calls this function, so the only
    /// way they can diverge again is if this test is deleted.
    #[test]
    fn newlines_split_too() {
        assert_eq!(
            split_segments("git status\nrm -rf /"),
            vec!["git status", "rm -rf /"]
        );
    }

    /// What a segment is without the comment it ends in: only an unquoted
    /// `#` that starts a word begins one.
    #[test]
    fn a_segment_is_read_without_its_comment() {
        for (line, bare) in [
            ("snapper delete 3 # created by hand", "snapper delete 3"),
            ("rm x\t#y", "rm x"),
            ("echo 'a # b' # c", "echo 'a # b'"),
            ("echo \"a # b\" # c", "echo \"a # b\""),
            ("echo a\\ # b", "echo a\\ # b"),
        ] {
            let got = without_comment(line);
            if line == bare {
                assert_eq!(got, None, "{line}");
            } else {
                assert_eq!(got.as_deref(), Some(bare), "{line}");
            }
        }
        for line in [
            "echo a#b",
            "echo $# ${#x} ${x#y}",
            "echo '#'",
            "# all of it",
        ] {
            assert_eq!(without_comment(line), None, "{line}");
        }
    }

    /// A `#` that starts a word begins a comment, to the end of its line.
    /// A quote or a backslash in it is literal, so the line after it is a
    /// segment of its own; until Oct 2026 the quote in `# it's clean`
    /// carried the next line into the comment's segment. A comment alone on
    /// its line runs nothing. The walk still splits a comment at operators
    /// and keeps it in the text, because cmd.exe has no comments.
    #[test]
    fn a_quote_in_a_comment_is_literal_and_a_comment_line_runs_nothing() {
        let texts = |cmd: &str| -> Vec<String> {
            split_segments(cmd).iter().map(|s| s.to_string()).collect()
        };
        assert_eq!(
            texts("git status # it's clean\nkubectl delete namespace staging"),
            [
                "git status # it's clean",
                "kubectl delete namespace staging"
            ]
        );
        assert_eq!(texts("true # \"x\nls"), ["true # \"x", "ls"]);
        assert_eq!(texts("true #c \\\nls"), ["true #c \\", "ls"]);
        assert_eq!(texts("true;#c 'q\nls"), ["true", "#c 'q", "ls"]);
        assert_eq!(texts("(#c 'q\nls)"), ["(#c 'q", "ls)"]);
        assert_eq!(texts("true &&#c 'q\nls"), ["true", "#c 'q", "ls"]);
        // a redirection in a comment ends with the line, quotes or not
        let segs = split_segments("true # > 'x\nkubectl delete namespace staging\n'");
        assert!(
            segs.iter()
                .any(|s| &**s == "kubectl delete namespace staging"),
            "{segs:?}"
        );
        // a comment alone on its line runs nothing; one after a command is
        // that command's
        let segs = split_segments("# list the files, it's quick\nls -la # don't recurse");
        assert_eq!(segs.len(), 2);
        assert!(segs[0].keyword);
        assert!(!segs[1].keyword);
        // a `#` that does not start a word is no comment, and a quote after
        // it still quotes
        for cmd in [
            "echo a#b",
            "echo $# ${#HOME}",
            "echo \"#q\" '#r' \\#s",
            "echo a\\ #b",
            "echo {#,x}",
            "git log --format=%h#%s",
        ] {
            assert_eq!(texts(cmd), [cmd], "{cmd}");
        }
        assert_eq!(texts("echo a#'b;c'"), ["echo a#'b;c'"]);
        assert_eq!(texts("echo a\\ #b 'c;d'"), ["echo a\\ #b 'c;d'"]);
        // and the comment ends with its line: what follows quotes again
        assert_eq!(texts("# it's\necho 'a;b'"), ["# it's", "echo 'a;b'"]);
        // `<#` opens a PowerShell block comment, which can end mid-line
        assert_eq!(
            texts("<# note #> Remove-Item -Recurse x; ls"),
            ["<# note #> Remove-Item -Recurse x", "ls"]
        );
    }

    /// A heredoc's body is read a line at a time, to the delimiter line as
    /// the shell finds it: a quote in a body line, or in the delimiter line
    /// itself, reaches no further, and what follows the heredoc is read as
    /// its own commands. Until Oct 2026 the walk went on over the body as
    /// over any other text. The delimiter line itself is no segment: the
    /// shell reads it only to end the body and runs nothing there (until Oct
    /// 2026 it was read with the body, and a line that kept its bodies read
    /// asked on `EOF`).
    /// A literal body kept read because the line also builds, tests or
    /// commits, or because an interpreter reads it, is data: each of its
    /// lines is a segment marked `body_line`, the delimiter line is no
    /// segment, and the rest of the line is read as before. A body a shell
    /// runs, an unquoted body, and a body written where it runs on its own
    /// are commands, with no such mark.
    #[test]
    fn a_body_the_shell_never_runs_is_data_even_when_the_line_builds() {
        let flagged = |cmd: &str| -> Vec<(String, bool)> {
            split_segments_deep(cmd)
                .iter()
                .map(|s| (s.to_string(), s.body_line))
                .collect()
        };
        // the SynCircles habit: write, then build, in one call
        assert_eq!(
            flagged("cat > src/x.ts <<'EOF'\nimport x from \"y\";\nEOF\nnpm run build"),
            [
                ("cat > src/x.ts <<'EOF'".to_string(), false),
                ("import x from \"y\"".to_string(), true),
                ("npm run build".to_string(), false),
            ]
        );
        // `git commit` keeps the body read (it runs hooks); the delimiter
        // line is still no segment
        assert_eq!(
            flagged("cat > a.txt <<'EOF'\nls\nEOF\ngit add a.txt && git commit -q -m x"),
            [
                ("cat > a.txt <<'EOF'".to_string(), false),
                ("ls".to_string(), true),
                ("git add a.txt".to_string(), false),
                ("git commit -q -m x".to_string(), false),
            ]
        );
        // an interpreter's program: data from the first reading
        assert_eq!(
            flagged("python3 - <<'EOF'\np='a'\nopen(p,'w').write('x')\nEOF"),
            [
                ("python3 - <<'EOF'".to_string(), false),
                ("p='a'".to_string(), true),
                ("open(p,'w').write('x')".to_string(), true),
            ]
        );
        // commands, not data: a shell reads it, the shell expands it, or it
        // lands where it runs on its own
        for cmd in [
            "bash <<'EOF'\nls\nEOF",
            "cat > n.txt <<EOF\nls\nEOF\nnpm run build",
            "cat > .git/hooks/pre-commit <<'EOF'\nls\nEOF\nnpm run build",
            "cd /etc/profile.d && cat > x.sh <<'EOF'\nls\nEOF\nnpm run build",
            "cat > a.txt <<'EOF' | sh\nls\nEOF",
        ] {
            let segs = split_segments_deep(cmd);
            assert!(segs.iter().all(|s| !s.body_line), "{cmd}: {segs:?}");
            assert!(segs.iter().any(|s| &**s == "ls"), "{cmd}: {segs:?}");
        }
    }

    /// A commit message written through a literal heredoc is data: git keeps
    /// it and runs nothing in it, so each line is a segment marked
    /// `body_line`, matched against deny rules only. The message is read
    /// from standard input by any spelling of `-F -`, past git's global
    /// options. An unquoted body, a body on a segment piped on, a commit
    /// that takes its message elsewhere, and a git named by a path keep the
    /// lines read as commands.
    #[test]
    fn a_commit_message_written_through_a_literal_heredoc_is_data() {
        let flagged = |cmd: &str| -> Vec<(String, bool)> {
            split_segments_deep(cmd)
                .iter()
                .map(|s| (s.to_string(), s.body_line))
                .collect()
        };
        assert_eq!(
            flagged("git commit -F - <<'EOF'\nRead a message as one\n\nIt runs nothing.\nEOF"),
            [
                ("git commit -F - <<'EOF'".to_string(), false),
                ("Read a message as one".to_string(), true),
                ("It runs nothing.".to_string(), true),
            ]
        );
        for cmd in [
            "git commit -F- <<'EOF'\nls\nEOF",
            "git commit --file - <<'EOF'\nls\nEOF",
            "git commit --file=- <<'EOF'\nls\nEOF",
            "git commit -q -F /dev/stdin <<'EOF'\nls\nEOF",
            "git -C ../wt commit -a -F - <<'EOF'\nls\nEOF",
            "git add src && git commit -F - <<'EOF'\nls\nEOF",
        ] {
            let segs = flagged(cmd);
            assert!(
                segs.iter().any(|(t, data)| t == "ls" && *data),
                "{cmd}: {segs:?}"
            );
        }
        for cmd in [
            "git commit -F - <<EOF\nls\nEOF",
            "git commit -F - <<'EOF' | sh\nls\nEOF",
            "git commit -m x <<'EOF'\nls\nEOF",
            "git commit -F msg.txt <<'EOF'\nls\nEOF",
            "git tag -F - v1 <<'EOF'\nls\nEOF",
            "./git commit -F - <<'EOF'\nls\nEOF",
        ] {
            let segs = flagged(cmd);
            assert!(segs.iter().all(|(_, data)| !data), "{cmd}: {segs:?}");
            assert!(segs.iter().any(|(t, _)| t == "ls"), "{cmd}: {segs:?}");
        }
    }

    #[test]
    fn a_heredoc_body_is_read_a_line_at_a_time_to_the_shells_delimiter_line() {
        let texts = |cmd: &str| -> Vec<String> {
            split_segments(cmd).iter().map(|s| s.to_string()).collect()
        };
        assert_eq!(
            texts("cat <<EOF\necho it's\nEOF\nkubectl delete namespace staging"),
            ["cat <<EOF", "echo it's", "kubectl delete namespace staging"]
        );
        assert_eq!(
            texts("ssh host <<'EOF'\nIt's late\nEOF\nls"),
            ["ssh host <<'EOF'", "It's late", "ls"]
        );
        // the delimiter the shell computes: quotes of the other kind stay
        assert_eq!(
            texts("sh <<'E\"OF'\nit's\nE\"OF\nls"),
            ["sh <<'E\"OF'", "it's", "ls"]
        );
        assert_eq!(
            texts("cat <<\"E'O\"F | cat\nE'OF\nls"),
            ["cat <<\"E'O\"F", "cat", "ls"]
        );
        // its word ends at a metacharacter: here a heredoc and a write
        let segs = split_segments("sh <<'EOF'>f\nbody\nEOF\nls");
        assert_eq!(
            texts("sh <<'EOF'>f\nbody\nEOF\nls"),
            ["sh <<'EOF'>f", "body", "ls"]
        );
        assert_eq!(segs[0].redirects[0].target, "f");
        // `<<-` strips leading tabs before comparing; a trailing space or a
        // carriage return is no delimiter line, and the body goes on: that
        // line is body, read like any other, and only the shell's delimiter
        // line is left out
        assert_eq!(
            texts("sh <<-'EOF'\n\tit's\n\tEOF\nls"),
            ["sh <<-'EOF'", "it's", "ls"]
        );
        assert_eq!(
            texts("cat <<'EOF'\nit's\nEOF \nls\nEOF\nrm -rf x"),
            ["cat <<'EOF'", "it's", "EOF", "ls", "rm -rf x"]
        );
        // a delimiter line the shell would not end on keeps the body going,
        // so a quote in a line after it is still body, read on its own line
        assert_eq!(
            texts("cat <<'EOF'\nbody\nEOF \nit's\nEOF\nkubectl delete namespace staging"),
            [
                "cat <<'EOF'",
                "body",
                "EOF",
                "it's",
                "kubectl delete namespace staging"
            ]
        );
        // and where the shell ends the body, the walk goes on as the shell
        // does: a string after it can span lines
        for (cmd, owner) in [
            (
                "cat > f <<'E\"OF'\nx\nE\"OF\necho \"a\nb\"",
                "cat > f <<'E\"OF'",
            ),
            ("cat <<-'EOF'\n\tx\n\tEOF\necho \"a\nb\"", "cat <<-'EOF'"),
        ] {
            let read = texts(cmd);
            assert_eq!(read.first().map(String::as_str), Some(owner), "{cmd:?}");
            assert_eq!(
                read.last().map(String::as_str),
                Some("echo \"a\nb\""),
                "{cmd:?}"
            );
        }
        // two on one line, read in order
        assert_eq!(
            texts("cat <<A; cat <<'B'\nit's\nA\nit's\nB\nls"),
            ["cat <<A", "cat <<'B'", "it's", "it's", "ls"]
        );
        // a `<<` inside a comment opens nothing
        assert_eq!(
            texts("ls # <<EOF\necho \"a\nb\""),
            ["ls # <<EOF", "echo \"a\nb\""]
        );
    }

    /// The same property against bash itself: every command bash runs after
    /// a comment is a segment here. Each `echo M<n>` bash prints must be
    /// read.
    #[cfg(unix)]
    #[test]
    fn a_comment_hides_nothing_the_shell_runs() {
        for case in [
            "true # it's clean\necho M1",
            "true # \"x\necho M1",
            "true # `x\necho M1",
            "true # $(x\necho M1",
            "true #c \\\necho M1",
            "true;#c 'q\necho M1",
            "(#c 'q\necho M1)",
            "true |#c 'q\ncat; echo M1",
            "true &&#c 'q\necho M1",
            "true # > 'x\necho M1\n'",
            "true # < \"x\necho M1",
            "# it's a comment line\necho M1\n# and 'another\necho M2",
            "echo a\\ #b 'q\necho M1",
        ] {
            let Some(bash) = super::bash_for_tests() else {
                return; // no bash on this machine: nothing to measure against
            };
            let Ok(out) = std::process::Command::new(bash)
                .arg("-c")
                .arg(case)
                .output()
            else {
                return; // no bash on this machine: nothing to measure against
            };
            let stdout = String::from_utf8_lossy(&out.stdout);
            let segs = split_segments_deep(case);
            for m in stdout.lines().map(str::trim).filter(|l| l.starts_with('M')) {
                assert!(
                    segs.iter().any(|s| s.command() == format!("echo {m}")),
                    "{case:?}: bash ran `echo {m}`, the split did not read it: {segs:?}"
                );
            }
        }
    }

    #[test]
    fn substitution_detected() {
        assert!(has_substitution("echo $(rm -rf /)"));
        assert!(has_substitution("echo `whoami`"));
        assert!(!has_substitution("echo '$(safe)'"));
        assert!(!has_substitution("git status"));
    }

    // -----------------------------------------------------------------------
    // The edges of the character walk.
    //
    // Both parsers in this file were tested on realistic commands and never on
    // the boundaries: a quote of one kind inside the other, an operator at the
    // very end of the input, a segment that BEGINS with a redirect, an escape
    // with nothing after it. Those are where a hand-written lexer goes wrong,
    // and where a command slips past the gate whole.
    // -----------------------------------------------------------------------

    #[test]
    fn a_quote_of_one_kind_does_not_open_the_other() {
        // If the apostrophe in `it's` opened a single-quoted run, everything
        // after it would be literal text and the `&&` would stop separating
        // commands. That is a bypass, not a formatting quirk.
        let segs = split_segments("echo \"it's fine\" && rm -rf /tmp/x");
        assert_eq!(segs.len(), 2, "{segs:?}");
        assert!(segs[1].starts_with("rm -rf"), "{segs:?}");

        let segs = split_segments("echo 'say \"hi\"' && rm -rf /tmp/x");
        assert_eq!(segs.len(), 2, "{segs:?}");

        // Same question for the redirect scanner: the apostrophe must not
        // swallow the `>` that follows it.
        let targets = redirects("echo \"it's\" > out.txt");
        assert_eq!(targets.len(), 1, "{targets:?}");
        assert_eq!(targets[0].target, "out.txt");

        let targets = redirects("echo 'a \"b\"' > out.txt");
        assert_eq!(targets[0].target, "out.txt");
    }

    #[test]
    fn single_quotes_hide_a_substitution_and_double_quotes_do_not() {
        // In a shell, `'` protects a backtick and `"` does not. Reading it the
        // other way round either misses a substitution or flags every string.
        assert!(!has_substitution("echo 'a `b` c'"));
        assert!(has_substitution("echo \"a `b` c\""));
        assert!(!has_substitution("echo 'a $(b) c'"));
        assert!(has_substitution("echo \"a $(b) c\""));
    }

    #[test]
    fn an_operator_at_the_very_end_is_not_read_past() {
        // Each of these ends on a character whose handler looks at the NEXT
        // one. Reading past the end is a panic in the hook, which is a gate
        // that stopped answering.
        assert_eq!(split_segments("ls &"), ["ls"]);
        assert_eq!(split_segments("ls |"), ["ls"]);
        assert_eq!(split_segments("ls &&"), ["ls"]);
        assert_eq!(split_segments("ls ||"), ["ls"]);
        // A trailing backslash, inside quotes and bare.
        assert_eq!(split_segments("echo \"a\\"), ["echo \"a\\"]);
        assert_eq!(redirects("echo a\\").len(), 0);
        assert_eq!(redirects("echo > out.txt\\").len(), 1);
    }

    #[test]
    fn a_segment_may_begin_with_the_operator() {
        // Nothing precedes the first character, and the checks for "what came
        // before this?" have to survive that.
        let targets = redirects("> out.txt");
        assert_eq!(targets.len(), 1, "{targets:?}");
        assert_eq!(targets[0].target, "out.txt");
        assert!(targets[0].truncates);

        // A leading `&>` sends both streams to the file, and asking what
        // precedes the `&` must not run off the front.
        let targets = redirects("&> log.txt");
        assert_eq!(targets.len(), 1, "{targets:?}");
        assert_eq!(targets[0].target, "log.txt");
        assert_eq!(split_segments("&> log.txt"), ["&> log.txt"]);
    }

    #[test]
    fn a_redirect_with_nothing_after_it_has_no_target() {
        // The skip-the-whitespace loop runs to the end of the input here, so
        // the bound on it is the only thing between this and a panic.
        assert_eq!(redirects("echo >").len(), 0);
        assert_eq!(redirects("echo >   ").len(), 0);
        assert_eq!(redirects("echo >>").len(), 0);
    }

    #[test]
    fn a_quoted_target_keeps_the_spaces_inside_it() {
        // The quote has to close, or the scan swallows the rest of the line
        // and reports a target nobody wrote.
        let targets = redirects("echo > 'my file.txt' && ls");
        assert_eq!(targets.len(), 1, "{targets:?}");
        assert_eq!(targets[0].target, "my file.txt");

        let targets = redirects("echo > \"my file.txt\"");
        assert_eq!(targets[0].target, "my file.txt");
    }

    #[test]
    fn an_unbalanced_quote_inside_the_other_kind_changes_nothing() {
        // A balanced pair proves less than it looks: toggling the wrong state
        // twice returns it to where it started. One `"` inside single quotes
        // is what shows whether the guard is consulted, and if it is not, the
        // `&&` after it stops separating commands.
        let segs = split_segments("echo 'it\"s' && rm -rf /tmp/x");
        assert_eq!(segs.len(), 2, "{segs:?}");
        assert!(segs[1].starts_with("rm -rf"), "{segs:?}");

        let targets = redirects("echo 'a\"b' > out.txt");
        assert_eq!(
            targets.len(),
            1,
            "the redirect is outside the quotes: {targets:?}"
        );
        assert_eq!(targets[0].target, "out.txt");
    }

    #[test]
    fn an_escaped_quote_does_not_close_the_string_it_is_inside() {
        // `"a\"b && c"` is one argument containing an ampersand pair, not two
        // commands. If the escape is not honoured, the `"` closes the string
        // and the `&&` becomes a separator.
        let segs = split_segments("echo \"a\\\"b && c\"");
        assert_eq!(segs.len(), 1, "{segs:?}");
        assert_eq!(
            segs[0], "echo \"a\\\"b && c\"",
            "the text must survive intact"
        );
    }

    #[test]
    fn a_backslash_inside_single_quotes_escapes_nothing() {
        // Single quotes are literal in a shell: a backslash there protects
        // nothing, so the closing quote is still a closing quote.
        let targets = redirects("echo '\\' > out.txt");
        assert_eq!(targets.len(), 1, "{targets:?}");
        assert_eq!(targets[0].target, "out.txt");
    }

    #[test]
    fn an_operator_pair_is_consumed_exactly_once() {
        // `&&>` is `&&` followed by a redirect. Consuming one character too
        // few leaves the second `&` in the next segment; one too many eats
        // the character after it.
        assert_eq!(split_segments("ls &&> out.txt"), ["ls", "> out.txt"]);
        // A pipe with no space after it: the character following must reach
        // the next segment rather than being swallowed as part of the operator.
        assert_eq!(split_segments("ls |grep x"), ["ls", "grep x"]);
        assert_eq!(split_segments("ls ||grep x"), ["ls", "grep x"]);
    }

    #[test]
    fn a_segment_may_begin_with_a_backslash() {
        // Nothing precedes the first character, and the escape arm's bound is
        // the only thing keeping the index from running off the front of the
        // input. `\> out.txt` writes a literal `>` and redirects nothing.
        assert_eq!(redirects("\\> out.txt").len(), 0);
        assert_eq!(split_segments("\\> out.txt"), ["\\> out.txt"]);
    }

    #[test]
    fn every_sink_spelling_is_a_sink() {
        // Seven spellings share one `matches!` arm, and the mutation pass
        // cannot see inside a macro: it generates no per-arm mutants, so a
        // spelling dropped from this list would go unnoticed by the tool
        // that checks the rest of this file. Hence the explicit walk.
        for sink in [
            "/dev/null",
            "/dev/zero",
            "/dev/stdout",
            "/dev/stderr",
            "/dev/tty",
            "/dev/full",
            "NUL",
            "nul",
            "/DEV/NULL",
        ] {
            assert!(
                redirects(&format!("echo x > {sink}")).is_empty(),
                "{sink} destroys nothing and must not be an overwrite target"
            );
        }
        // And a path that merely looks like one is still a file.
        for real in ["/dev/null.bak", "/dev/nullify", "nulled.txt"] {
            assert_eq!(
                redirects(&format!("echo x > {real}")).len(),
                1,
                "{real} is an ordinary file"
            );
        }
    }
    /// The commands the shell runs out of a segment's words, and whether
    /// each one closes there. Double quotes hide a process substitution and
    /// not a command substitution; single quotes hide both; a backslash
    /// takes the quote after it, so `\'` opens nothing.
    #[test]
    fn inner_commands_are_found_where_the_shell_finds_them() {
        let got = |s: &str| -> Vec<(String, bool)> {
            inner_commands(s)
                .into_iter()
                .map(|c| (c.text, c.closed))
                .collect()
        };
        let one = |t: &str| vec![(t.to_string(), true)];
        assert_eq!(got("x=$(rm -rf /)"), one("rm -rf /"));
        assert_eq!(
            got("echo \"$(kubectl delete ns prod)\""),
            one("kubectl delete ns prod")
        );
        assert_eq!(got("echo `rm -rf /`"), one("rm -rf /"));
        assert_eq!(got("cat <(rm -rf /)"), one("rm -rf /"));
        assert_eq!(got("tee >(rm -rf /)"), one("rm -rf /"));
        assert_eq!(got("echo \\' $(rm -rf /)"), one("rm -rf /"));
        // A backslash hides nothing but a quote: on Windows it is a path.
        assert_eq!(got("dir C:\\tmp\\$(rm -rf /)"), one("rm -rf /"));
        assert_eq!(got("x=${y:-$(rm -rf /)}"), one("rm -rf /"));
        // Outermost only; the nested one is found when this one is read.
        assert_eq!(
            got("echo $(echo $(mkfs /dev/sda1))"),
            one("echo $(mkfs /dev/sda1)")
        );
        // A quoted parenthesis closes nothing.
        assert_eq!(
            got("echo $(echo \")\" && rm -rf /)"),
            one("echo \")\" && rm -rf /")
        );
        // Hidden: single quotes, and a process substitution in double quotes.
        assert!(got("echo '$(rm -rf /)'").is_empty());
        assert!(got("echo \"<(rm -rf /)\"").is_empty());
        assert!(got("echo a > b").is_empty());
        // Cut by the split at a `;` inside it: the rest of the segment.
        assert_eq!(
            got("x=$(cd .claude"),
            vec![("cd .claude".to_string(), false)]
        );
        // Every one `substitutions` finds is found here too.
        for s in [
            "git log origin/$(git branch --show-current) -1",
            "echo $(dirname $(pwd)) `whoami`",
            "echo $(unbalanced",
        ] {
            let mine: Vec<String> = inner_commands(s).into_iter().map(|c| c.text).collect();
            assert_eq!(mine, substitutions(s), "{s}");
        }
    }

    /// The first command of a substitution is a segment of its own, marked,
    /// after the segment it was read out of; a quoted heredoc is data and
    /// adds none; a line of a body the shell never runs adds none.
    #[test]
    fn a_substitutions_first_command_is_a_segment_of_its_own() {
        let cmds = |line: &str| -> Vec<(String, bool)> {
            split_segments_deep(line)
                .iter()
                .map(|s| (s.command().to_string(), s.inside))
                .collect()
        };
        assert_eq!(
            cmds("x=$(rm -rf /)"),
            [
                ("x=$(rm -rf /)".to_string(), false),
                ("rm -rf /".to_string(), true)
            ]
        );
        let nested = cmds("git log $(echo $(terraform destroy -auto-approve))");
        assert_eq!(nested.len(), 3, "{nested:?}");
        assert_eq!(
            nested[2],
            ("terraform destroy -auto-approve".to_string(), true)
        );
        // Through a wrapper inside it, and marked all the way down.
        let wrapped = split_segments_deep("echo $(sh -c 'kubectl delete ns prod')");
        assert!(
            wrapped
                .iter()
                .any(|s| s.inside && s.command() == "kubectl delete ns prod"),
            "{wrapped:?}"
        );
        // A wrapper's own string is read once, not twice.
        let once = split_segments_deep("sh -c \"x=$(rm -rf /)\"");
        assert_eq!(
            once.iter().filter(|s| s.command() == "rm -rf /").count(),
            1,
            "{once:?}"
        );
        // Claude Code's commit message: data.
        let commit = "git commit -m \"$(cat <<'EOF'\nfix: remove rm -rf / from the docs\nEOF\n)\"";
        assert!(split_segments_deep(commit).iter().all(|s| !s.inside));
        // A file's contents: data, whatever they spell.
        let file = "cat > notes.md <<'EOF'\nrun $(rm -rf /) never\nEOF\nnpm run build";
        assert!(
            split_segments_deep(file).iter().all(|s| !s.inside),
            "{:?}",
            split_segments_deep(file)
        );
    }

    /// An odd backtick that opens no `cd` opens nothing. PowerShell's
    /// escape is a backtick (``"done`n"``), Codex on Windows sends
    /// PowerShell, and read as the start of a substitution the first one
    /// would have put the line's later `Set-Location` inside it, undone at
    /// the next.
    #[test]
    fn an_odd_backtick_that_opens_no_cd_moves_nothing() {
        let line = "Write-Host \"a`n\"; Set-Location sub; Write-Host \"b`n\"; Remove-Item x";
        let segs = split_segments_deep(line);
        let last = segs
            .iter()
            .find(|s| s.command() == "Remove-Item x")
            .unwrap();
        assert_eq!(
            last.dir,
            RunDir::Moved(vec![CdStep {
                path: "sub".to_string(),
                sure: false,
                glob: false,
                to: Goes::ToPath,
                made: false,
            }]),
            "{segs:?}"
        );
        // And a line continuation's backtick comes off the target it ends.
        let cont = split_segments_deep("echo x > out.txt`");
        assert_eq!(cont[0].redirects[0].target, "out.txt", "{cont:?}");
    }

    /// A `cd` that opens a substitution moves the rest of that substitution
    /// and nothing after it: `x=$(cd .claude && echo {} > settings.json)`
    /// writes `.claude/settings.json`, and the `ls` after it runs where the
    /// line started. Inside double quotes the split does not cut the
    /// substitution, so the write is read out of the segment with the rest
    /// (`Segment::inside`), in the same directory.
    #[test]
    fn a_cd_that_opens_a_substitution_moves_the_rest_of_it() {
        let in_claude = RunDir::Moved(vec![CdStep {
            path: ".claude".to_string(),
            sure: true,
            glob: false,
            to: Goes::ToPath,
            made: false,
        }]);
        for line in [
            "x=$(cd .claude && echo {} > settings.json); ls",
            "echo \"$(cd .claude && echo {} > settings.json)\"; ls",
            "x=`cd .claude && echo {} > settings.json`; ls",
        ] {
            let segs = split_segments_deep(line);
            let write = segs
                .iter()
                .find(|s| !s.redirects.is_empty() && s.command().starts_with("echo {}"))
                .unwrap_or_else(|| panic!("{line}: {segs:?}"));
            assert_eq!(write.dir, in_claude, "{line}: {segs:?}");
            assert_eq!(
                write.redirects[0].target, "settings.json",
                "{line}: {segs:?}"
            );
            let ls = segs.iter().find(|s| s.command() == "ls").unwrap();
            assert_eq!(ls.dir, RunDir::Start, "{line}: {segs:?}");
        }
    }

    /// The reading goes eight levels deep and takes a hundred commands out
    /// of one line's words. The segment it stops at with a command still
    /// inside says so (`Segment::unread`), and nothing short of the limit
    /// does. Until Nov 2026 the reading stopped at four levels and said
    /// nothing: the fifth was the words of the fourth to every reader.
    #[test]
    fn the_segment_the_reading_stops_at_is_marked_unread() {
        let nest =
            |open: &str, n: usize| (0..n).fold("ls".to_string(), |s, _| format!("{open}{s})"));
        for open in ["echo $(", "cat <(", "tee >("] {
            let segs = split_segments_deep(&nest(open, MAX_INNER_DEPTH));
            assert!(segs.iter().all(|s| !s.unread), "{open}: eight are read");
            assert_eq!(segs.len(), MAX_INNER_DEPTH + 1, "{open}");
            assert_eq!(&*segs[MAX_INNER_DEPTH], "ls", "{open}: to the innermost");
            let segs = split_segments_deep(&nest(open, MAX_INNER_DEPTH + 1));
            assert_eq!(segs.len(), MAX_INNER_DEPTH + 1, "{open}: and no further");
            let unread: Vec<bool> = segs.iter().map(|s| s.unread).collect();
            assert_eq!(
                unread.iter().filter(|u| **u).count(),
                1,
                "{open}: one segment holds what was not read"
            );
            assert!(unread[MAX_INNER_DEPTH], "{open}: the one it stopped at");
            assert!(
                segs.iter().all(|s| &**s != "ls"),
                "{open}: the innermost was not reached"
            );
        }
        // A `-c` string past its own limit, the same way.
        let mut deep = "ls".to_string();
        for _ in 0..MAX_WRAP_DEPTH + 1 {
            deep = format!(
                "sh -c \"{}\"",
                deep.replace('\\', "\\\\").replace('"', "\\\"")
            );
        }
        let segs = split_segments_deep(&deep);
        assert_eq!(segs.len(), MAX_WRAP_DEPTH + 1);
        assert!(segs[..MAX_WRAP_DEPTH].iter().all(|s| s.wraps && !s.unread));
        assert!(segs[MAX_WRAP_DEPTH].unread && !segs[MAX_WRAP_DEPTH].wraps);
        // A hundred to a line, and the one past it is left where it is.
        let wide = |n: usize| format!("echo {}", vec!["$(pwd)"; n].join(" "));
        let segs = split_segments_deep(&wide(MAX_INNER_COMMANDS));
        assert!(segs.iter().all(|s| !s.unread));
        assert_eq!(segs.iter().filter(|s| s.inside).count(), MAX_INNER_COMMANDS);
        let segs = split_segments_deep(&wide(MAX_INNER_COMMANDS + 1));
        assert!(segs[0].unread, "the segment that holds the one left unread");
        assert_eq!(segs.iter().filter(|s| s.inside).count(), MAX_INNER_COMMANDS);
        // Counted over the whole line, not per segment.
        let line = format!("{}; {}", wide(MAX_INNER_COMMANDS), wide(1));
        let segs = split_segments_deep(&line);
        assert_eq!(segs.iter().filter(|s| s.unread).count(), 1);
        assert!(segs.last().is_some_and(|s| s.unread));
        // Data is not a command left unread, and a line with nothing
        // inside it has nothing to leave.
        for line in [
            "git commit -m \"$(cat <<'EOF'\nfix: typo\nEOF\n)\"",
            "echo '$(a $(b $(c $(d $(e $(f $(g $(h $(i)))))))))'",
            "git status && ls",
        ] {
            assert!(
                split_segments_deep(line).iter().all(|s| !s.unread),
                "{line}"
            );
        }
    }

    /// The commands a line runs out of its own words, as the context check
    /// asks the policy about them (`commands_inside`).
    #[test]
    fn commands_inside_are_what_the_shell_runs_out_of_a_lines_words() {
        let inside = commands_inside;
        assert_eq!(
            inside("cat <(git push origin main)"),
            ["git push origin main"]
        );
        assert_eq!(
            inside("diff <(sort a.txt) <(sort b.txt)"),
            ["sort a.txt", "sort b.txt"]
        );
        assert_eq!(inside("tee >(wc -l) < notes.md"), ["wc -l"]);
        assert_eq!(
            inside("echo $(echo `date`) <(cat <(id))"),
            ["echo `date`", "date", "cat <(id)", "id"]
        );
        // In the words of a wrapper whose string was read, beside the string.
        assert_eq!(inside("sh -c \"ls\" $(npm publish)"), ["npm publish"]);
        // In the string itself: read with the string, once.
        assert_eq!(inside("sh -c 'echo $(date)'"), ["date"]);
        assert_eq!(inside("sh -c \"echo $(date)\""), ["date"]);
        // What a wrapper inside one runs, not the wrapper; not an
        // assignment, which runs nothing.
        assert_eq!(inside("echo $(sh -c 'git status')"), ["git status"]);
        assert_eq!(inside("echo $(D=/tmp/x; ls)"), Vec::<String>::new());
        // Data, quoted text, and a line with nothing inside it.
        for line in [
            "git commit -m \"$(cat <<'EOF'\nfix: typo\nEOF\n)\"",
            "echo '<(not one)' \"<(nor this)\" '$(nor this)'",
            "git status && ls",
        ] {
            assert_eq!(inside(line), Vec::<String>::new(), "{line}");
        }
    }
}

/// The directory each segment runs in (`Segment::dir`). Found Oct 12, 2026:
/// every reader resolved relative paths against the line's first directory,
/// so `cd .termaxa && echo x > policy.yaml` was allowed through the hook.
#[cfg(test)]
mod segment_directory_tests {
    use super::*;

    /// The directory recorded for the first segment whose text starts with
    /// `which`.
    fn dir_of(command: &str, which: &str) -> RunDir {
        split_segments_deep(command)
            .into_iter()
            .find(|s| s.text.starts_with(which))
            .unwrap_or_else(|| panic!("no segment starting {which:?} in {command:?}"))
            .dir
    }

    fn sure(path: &str) -> CdStep {
        CdStep {
            path: path.into(),
            sure: true,
            glob: false,
            to: Goes::ToPath,
            made: false,
        }
    }

    /// `sure`, from a directory nothing is known of.
    fn anew(path: &str) -> CdStep {
        CdStep {
            to: Goes::FromNowhere,
            ..sure(path)
        }
    }

    fn unsure(path: &str) -> CdStep {
        CdStep {
            path: path.into(),
            sure: false,
            glob: false,
            to: Goes::ToPath,
            made: false,
        }
    }

    #[test]
    fn a_cd_carries_through_and_and_sequence_and_newline() {
        assert_eq!(dir_of("cd a && rm x", "rm"), RunDir::Moved(vec![sure("a")]));
        assert_eq!(dir_of("cd a; rm x", "rm"), RunDir::Moved(vec![unsure("a")]));
        assert_eq!(dir_of("cd a\nrm x", "rm"), RunDir::Moved(vec![unsure("a")]));
        assert_eq!(
            dir_of("cd a && cd b && rm x", "rm"),
            RunDir::Moved(vec![sure("a"), sure("b")])
        );
        // The segment before the `cd` is where the line started.
        assert_eq!(dir_of("ls && cd a && rm x", "ls"), RunDir::Start);
        assert_eq!(dir_of("cd a && rm x", "cd"), RunDir::Start);
    }

    /// Held to bash itself, as `the_variables_behind_a_line_are_the_shells`
    /// is: where a line leaves the shell, one reading of it says so, or one
    /// says it does not know.
    #[cfg(unix)]
    #[test]
    fn the_directory_behind_a_line_is_the_shells() {
        let Some(bash) = bash_for_tests() else {
            return;
        };
        let tree = crate::testutil::TempTree::new("dir-behind-a-line");
        tree.dir("a/sub/sub/sub");
        let start = tree.path().join("a").canonicalize().expect("it is there");
        let moves = [
            "cd sub",
            "cd ..",
            "cd sub 2>/dev/null",
            "cd nowhere 2>/dev/null",
            "cd sub && cd sub",
            "cd sub; cd ..",
            "cd \"$(pwd)/sub\"",
            "pushd sub > /dev/null",
            "eval 'cd sub'",
            "command cd sub",
            "true cd sub",
            // Back to where it was, and off the stack.
            "cd - > /dev/null",
            "cd sub; cd - > /dev/null",
            "cd sub && cd sub && cd - > /dev/null",
            "cd sub; cd nowhere 2>/dev/null; cd - > /dev/null",
            "cd ..; cd a/sub; cd - > /dev/null; cd - > /dev/null",
            "pushd sub > /dev/null; popd > /dev/null",
            "pushd sub > /dev/null; cd ..; popd > /dev/null",
            "popd > /dev/null 2>&1",
            "eval 'cd sub; cd -' > /dev/null",
            "(cd sub; cd -) > /dev/null; cd - > /dev/null 2>&1",
        ];
        let mut wrong = Vec::new();
        for place in crate::places::PLACES {
            for cd in moves {
                let between = place.replace('@', cd);
                let line = format!("true\n{between}\n");
                let ran = std::process::Command::new(bash)
                    .args(["-c", &format!("{line}printf '<%s>' \"$PWD\" >&2")])
                    .current_dir(&start)
                    .stdin(std::process::Stdio::null())
                    .output()
                    .expect("bash runs");
                let said = String::from_utf8_lossy(&ran.stderr).into_owned();
                let Some(theirs) = said.rsplit_once('<').and_then(|(_, v)| v.strip_suffix('>'))
                else {
                    continue;
                };
                let theirs = std::path::Path::new(theirs).canonicalize().ok();
                let ours: Vec<Option<std::path::PathBuf>> =
                    [Reading::Typed, Reading::Taken, Reading::NotTaken]
                        .into_iter()
                        .map(|reading| {
                            let line = format!("{line}rm x");
                            let segs = reading_as(reading, || split_segments_deep(&line));
                            let dir = segs.last().expect("a command").run_dir(&start)?;
                            // Where the gate says it is, or nowhere it knows.
                            dir.canonicalize().ok().or(Some(dir))
                        })
                        .collect();
                if !ours.iter().any(|o| o.is_none() || *o == theirs) {
                    wrong.push(format!(
                        "{between:?}: bash is in {theirs:?}, read as {ours:?}"
                    ));
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn a_cd_in_a_subshell_moves_nothing_after_it() {
        // Both sides of a pipe, and a backgrounded command, run in
        // subshells.
        assert_eq!(dir_of("cd a | rm x", "rm"), RunDir::Start);
        assert_eq!(dir_of("ls | cd a && rm x", "rm"), RunDir::Start);
        assert_eq!(dir_of("cd a & rm x", "rm"), RunDir::Start);
        // A parenthesised subshell moves what is inside it, and the shell
        // is back where it was after the closing parenthesis.
        assert_eq!(
            dir_of("(cd a && rm x); rm y", "rm x"),
            RunDir::Moved(vec![sure("a")])
        );
        assert_eq!(dir_of("(cd a && rm x); rm y", "rm y"), RunDir::Start);
        // A list sent to the background ran in a subshell, `cd` and all.
        assert_eq!(dir_of("cd a && ls & rm x", "rm"), RunDir::Start);
        // A `cd` inside a substitution split across segments stays there.
        assert_eq!(dir_of("echo $(cd /tmp; pwd); rm x", "rm"), RunDir::Start);
        // A case pattern's `)` closes no subshell.
        assert_eq!(
            dir_of("(cd a; case z in z) ls;; esac; rm x)", "rm"),
            RunDir::Moved(vec![unsure("a")])
        );
        // A `$( … )` closes nothing.
        assert_eq!(
            dir_of("cd a && echo $(pwd) && rm x", "rm"),
            RunDir::Moved(vec![sure("a")])
        );
    }

    #[test]
    fn a_sh_c_string_runs_in_a_child_and_an_eval_does_not() {
        // The string inherits where the shell was...
        assert_eq!(
            dir_of("cd a && sh -c 'cd b && rm x'", "rm"),
            RunDir::Moved(vec![sure("a"), sure("b")])
        );
        // ...and its `cd` stays in the child.
        assert_eq!(dir_of("sh -c 'cd b'; rm y", "rm"), RunDir::Start);
        // `eval` runs in this shell, so its `cd` carries on.
        assert_eq!(
            dir_of("eval 'cd b' && rm y", "rm"),
            RunDir::Moved(vec![sure("b")])
        );
    }

    #[test]
    fn a_cd_the_gate_cannot_follow_makes_the_directory_unknown() {
        for c in [
            "cd \"$X\" && rm y",
            "cd $X && rm y",
            "cd a b && rm y",
            "cd $(git rev-parse --show-toplevel) && rm y",
            "popd && rm y",
            "pushd +1 && rm y",
            "if true; then cd a; fi; rm y",
            "for d in a b; do cd $d; done; rm y",
            "then cd a\nrm y",
            // A `cd` gated by another command, read after its list ends:
            // it ran only if that command succeeded (or failed).
            "cd a; ls && cd b; rm y",
            "cd a; ls || cd b; rm y",
            "ls || cd b && rm y",
            // A nested `if`: the inner `fi` does not close the outer one.
            "if ls; then if ls; then ls; fi; cd /tmp; fi; rm y",
            "while x; do for d in a; do ls; done; cd b; done; rm y",
            // A conditional `eval` may have moved the shell.
            "if ls; then eval 'cd b'; fi; rm y",
            // After an unknown move, `..` is no better known.
            "cd \"$X\" && cd .. && rm y",
            "cd ~- && rm y",
            "cd ~other && rm y",
        ] {
            assert_eq!(dir_of(c, "rm"), RunDir::Unknown, "{c}");
        }
        // Inside its own list, a gated `cd` is where the rest runs.
        assert_eq!(
            dir_of("cd a; ls && cd b && rm y", "rm"),
            RunDir::Moved(vec![unsure("a"), sure("b")])
        );
        // An absolute `cd` after an unknown one is known again.
        assert_eq!(
            dir_of("cd \"$X\" && cd /srv/app && rm y", "rm"),
            RunDir::Moved(vec![anew("/srv/app")])
        );
    }

    /// A `cd` whose argument the gate can read only the end of (found Oct
    /// 14, 2026, measured on v0.21.4 and v0.21.5): the directory is unknown
    /// and ends in what was read. Before, the whole argument was unknown,
    /// and `cd "$(git rev-parse --show-toplevel)/.claude" && echo {} >
    /// settings.json` was allowed by `echo *`.
    #[test]
    fn a_cd_read_only_at_its_end_leaves_the_directory_ending_there() {
        let ending = |parts: &[&str]| RunDir::Ending(parts.iter().map(|p| p.to_string()).collect());
        for c in [
            "cd \"$(git rev-parse --show-toplevel)/.claude\" && rm y",
            "cd $(git rev-parse --show-toplevel)/.claude && rm y",
            "cd `git rev-parse --show-toplevel`/.claude && rm y",
            "cd \"$ROOT/.claude\" && rm y",
            "cd $ROOT/.claude && rm y",
            "cd ${ROOT}/.claude && rm y",
            "cd ~other/.claude && rm y",
            "pushd \"$(pwd)/.claude\" && rm y",
            "Set-Location \"$env:ROOT/.claude\"; rm y",
            // A `;` after it: the move counts either way, since a write
            // there is the worse case and the gate cannot check the disk.
            "cd \"$(pwd)/.claude\"; rm y",
            // A relative `cd` after it extends the end; `..` climbs it.
            "cd \"$(pwd)/a\" && cd ../.claude && rm y",
            "cd \"$(pwd)/.claude/sub\" && cd .. && rm y",
        ] {
            assert_eq!(dir_of(c, "rm"), ending(&[".claude"]), "{c}");
        }
        assert_eq!(
            dir_of("cd \"$(pwd)/.claude\" && cd sub && rm y", "rm"),
            ending(&[".claude", "sub"])
        );
        assert_eq!(
            dir_of("cd \"$(pwd)/a\" && cd .claude && rm y", "rm"),
            ending(&["a", ".claude"])
        );
        // A relative `cd` from a directory nothing is known of ends there
        // too, whatever the start.
        for c in [
            "cd \"$X\" && cd .claude && rm y",
            "cd \"$(git rev-parse --show-toplevel)\" && cd .claude && rm y",
        ] {
            assert_eq!(dir_of(c, "rm"), ending(&[".claude"]), "{c}");
        }
        // Back to where an earlier line was, which the gate may be told.
        let went_back = || CdStep {
            to: Goes::Back,
            sure: true,
            ..CdStep::default()
        };
        assert_eq!(
            dir_of("cd - && cd a && cd ../.claude && rm y", "rm"),
            RunDir::Moved(vec![went_back(), sure("a"), sure("../.claude")])
        );
        let segments = split_segments_deep("cd - && cd a && cd ../.claude && rm y");
        let last = segments.last().expect("four commands");
        // Where the shell was before the line is not known, whatever the
        // environment's `OLDPWD` says (`RunDir::places`).
        assert_eq!(last.run_dir(std::path::Path::new("/srv")), None);
        assert_eq!(last.run_dir_end(None), Some(vec![".claude".to_string()]));
        // A glob after a directory nothing or only the end is known of
        // cannot be expanded; what follows the glob is still the end.
        for c in [
            "cd \"$X\" && cd wt*/.claude && rm y",
            "cd \"$(pwd)/a\" && cd */.claude && rm y",
            "cd \"$X\" && cd .cl*/../.claude && rm y",
        ] {
            assert_eq!(dir_of(c, "rm"), ending(&[".claude"]), "{c}");
        }
        // Nothing readable at the end, or climbing out of it: unknown, as
        // before.
        for c in [
            "cd \"$(pwd)\" && rm y",
            "cd \"$(cat name)\" && rm y",
            "cd \"$X\" && rm y",
            "cd \"$(pwd)/.cla*\" && rm y",
            "cd \"$(pwd)/.claude/..\" && rm y",
            "cd \"$(pwd)/.claude\" && cd .. && rm y",
            "cd \"$X\" && cd .cla* && rm y",
            // A glob in the last component after a directory known only
            // at its end cannot be expanded and ends in nothing; a
            // conditional move may not have happened.
            "cd \"$(pwd)/a\" && cd .cla* && rm y",
            "if x; then cd \"$(pwd)/.claude\"; fi; rm y",
            "ls || cd \"$(pwd)/.claude\" && rm y",
        ] {
            assert_eq!(dir_of(c, "rm"), RunDir::Unknown, "{c}");
        }
        // An absolute `cd` after it is known again.
        assert_eq!(
            dir_of("cd \"$(pwd)/.claude\" && cd /srv/app && rm y", "rm"),
            RunDir::Moved(vec![anew("/srv/app")])
        );
        // And so is one whose substitution prints what it says.
        assert_eq!(
            dir_of("cd \"$(echo .claude)\" && rm y", "rm"),
            RunDir::Moved(vec![sure(".claude")])
        );
        // Before it, the line's own moves are not part of the end: the
        // unreadable start replaces them.
        assert_eq!(
            dir_of("cd a && cd \"$(pwd)/.claude\" && rm y", "rm"),
            ending(&[".claude"])
        );
    }

    /// `cd .cla*`: the shell expands the glob, and so does the gate, against
    /// the directory the `cd` runs in, when exactly one directory matches.
    #[test]
    fn a_glob_in_a_cd_is_expanded_where_it_runs() {
        let tmp = crate::testutil::TempTree::new("run-dir-glob");
        let start = tmp.path().to_path_buf();
        let claude = tmp.dir(".claude");
        tmp.dir("wt1");
        tmp.dir("wt2");
        tmp.file("only.txt", "x\n");
        let seg = |c: &str| {
            split_segments_deep(c)
                .into_iter()
                .find(|s| s.text.starts_with("rm"))
                .expect("an rm segment")
        };
        let glob = |path: &str| CdStep {
            path: path.into(),
            sure: true,
            glob: true,
            to: Goes::ToPath,
            made: false,
        };
        assert_eq!(
            dir_of("cd .cla* && rm y", "rm"),
            RunDir::Moved(vec![glob(".cla*")])
        );
        assert_eq!(
            seg("cd .cla* && rm y").run_dir(&start),
            Some(claude.clone())
        );
        assert_eq!(
            seg("cd .cla?de && rm y").run_dir(&start),
            Some(claude.clone())
        );
        assert_eq!(seg("cd .cla*; rm y").run_dir(&start), Some(claude.clone()));
        assert_eq!(
            seg("cd .cla* && cd .. && rm y").run_dir(&start),
            Some(start.clone())
        );
        // A bracket and a brace are opened the same way, and in any
        // component; a bracket that matches nothing is the directory of
        // that name.
        assert_eq!(
            seg("cd .clau[d]e && rm y").run_dir(&start),
            Some(claude.clone())
        );
        assert_eq!(
            seg("cd .claud{e..e} && rm y").run_dir(&start),
            Some(claude.clone())
        );
        let id = tmp.dir("app/[id]");
        assert_eq!(seg("cd app/[id] && rm y").run_dir(&start), Some(id));
        assert_eq!(seg("cd .claud{e,x} && rm y").run_dir(&start), None);
        // Two matches, none, a file: the shell's choice is not known.
        assert_eq!(seg("cd wt* && rm y").run_dir(&start), None);
        assert_eq!(seg("cd nowhere* && rm y").run_dir(&start), None);
        assert_eq!(seg("cd only.* && rm y").run_dir(&start), None);
        assert_eq!(seg("cd */sub && rm y").run_dir(&start), None);
        // What follows a glob the gate could not expand is the end, from a
        // known start as from an unknown one; a glob in the last component
        // ends in nothing.
        let end = |c: &str, start_end: Option<&[String]>| seg(c).run_dir_end(start_end);
        let claude_end = Some(vec![".claude".to_string()]);
        assert_eq!(end("cd wt*/.claude && rm y", None), claude_end);
        assert_eq!(
            end("cd */sub/.claude && rm y", None),
            Some(vec!["sub".to_string(), ".claude".to_string()])
        );
        assert_eq!(end("cd .cl*/../.claude && rm y", None), claude_end);
        assert_eq!(end("cd wt* && cd .claude && rm y", None), claude_end);
        assert_eq!(end("cd wt* && rm y", None), Some(Vec::new()));
        assert_eq!(end("cd wt*/.claude && rm y", Some(&[])), claude_end);
        // Without a glob, from a known start, the directory is known and
        // there is no end to speak of.
        assert_eq!(end("cd wt1 && rm y", None), None);
        assert_eq!(end("rm y", None), None);
    }

    #[test]
    fn the_spellings_of_cd() {
        let x = RunDir::Moved(vec![sure("a")]);
        for c in [
            "cd a && rm y",
            "builtin cd a && rm y",
            "command cd a && rm y",
            "cd -P a && rm y",
            "cd -- a && rm y",
            "chdir a && rm y",
            "cd \"a\" && rm y",
            "Set-Location a && rm y",
            "Set-Location -Path a && rm y",
            "sl a && rm y",
            "cd /d a && rm y",
            "time cd a && rm y",
            "X=1 cd a && rm y",
            "\\cd a && rm y",
        ] {
            assert_eq!(dir_of(c, "rm"), x, "{c}");
        }
        // And puts where it was on the stack.
        for c in ["pushd a && rm y", "Push-Location -LiteralPath a && rm y"] {
            let pushed = CdStep {
                to: Goes::Pushed,
                ..sure("a")
            };
            assert_eq!(dir_of(c, "rm"), RunDir::Moved(vec![pushed]), "{c}");
        }
        // `cd a || true`: the shell carries on in `a` if it exists, and
        // where it was if not.
        assert_eq!(
            dir_of("cd a || true; rm y", "rm"),
            RunDir::Moved(vec![unsure("a")])
        );
        // A brace group runs in this shell; the `;` inside it ends a list,
        // so the move counts if `a` exists.
        assert_eq!(
            dir_of("{ cd a; } && rm y", "rm"),
            RunDir::Moved(vec![unsure("a")])
        );
        // Alone, `/d` is a directory, as bash reads it.
        assert_eq!(
            dir_of("cd /d && rm y", "rm"),
            RunDir::Moved(vec![sure("/d")])
        );
        // `pushd -n` changes the stack, not the directory.
        assert_eq!(dir_of("pushd -n /srv && rm y", "rm"), RunDir::Start);
        // `cd x || exit` leaves the shell in `x` past it.
        assert_eq!(
            dir_of("cd a || exit 1; rm y", "rm"),
            RunDir::Moved(vec![sure("a")])
        );
        // A bare `cd` goes home.
        assert_eq!(dir_of("cd && rm y", "rm"), RunDir::Moved(vec![sure("~")]));
        // A variable bound earlier on the line is known (#94).
        assert_eq!(
            dir_of("D=a; cd $D && rm y", "rm"),
            RunDir::Moved(vec![sure("a")])
        );
        // Not a cd.
        assert_eq!(dir_of("cdk deploy && rm y", "rm"), RunDir::Start);
    }

    #[test]
    fn a_subshells_parentheses_are_not_part_of_its_words() {
        let segs = split_segments_deep("(cd .claude && echo {} > settings.json)");
        assert_eq!(segs[0].command(), "cd .claude");
        assert_eq!(segs[1].redirects[0].target, "settings.json");
        // The text the string rules match is left as typed.
        assert_eq!(segs[1].text, "echo {} > settings.json)");
        let segs = split_segments_deep("(rm -r data)");
        assert_eq!(segs[0].command(), "rm -r data");
        // A quoted parenthesis is a file name's, and a substitution's are
        // its own.
        let segs = split_segments_deep("rm \"a)\" && echo $(pwd) > out");
        assert_eq!(segs[0].command(), "rm \"a)\"");
        assert_eq!(segs[1].redirects[0].target, "out");
    }

    #[test]
    fn run_dir_resolves_the_steps_and_admits_an_unknown() {
        let tmp = crate::testutil::TempTree::new("run-dir");
        let start = tmp.path().to_path_buf();
        let wt = tmp.dir("wt");
        let seg = |c: &str| {
            split_segments_deep(c)
                .into_iter()
                .find(|s| s.text.starts_with("rm"))
                .expect("an rm segment")
        };
        assert_eq!(seg("cd wt && rm x").run_dir(&start), Some(wt.clone()));
        assert_eq!(seg("cd wt; rm x").run_dir(&start), Some(wt.clone()));
        // After `;` a `cd` into a directory that is not there fails and the
        // shell carries on where it was, unless something earlier on the
        // line made it: either way the gate cannot say.
        assert_eq!(seg("cd nowhere; rm x").run_dir(&start), None);
        // After `&&` the rest runs only if the `cd` worked, so it is read
        // as being there.
        assert_eq!(
            seg("cd nowhere && rm x").run_dir(&start),
            Some(start.join("nowhere"))
        );
        assert_eq!(seg("cd \"$X\" && rm x").run_dir(&start), None);
        assert_eq!(seg("rm x").run_dir(&start), Some(start.clone()));
    }
}

/// A differential harness: generated command strings run through `bash -c`,
/// with every line that might run spelled `echo M<n>`, asserting that each
/// marker bash actually printed is read back by `split_segments_deep` as a
/// segment whose command begins `echo M<n>`. The property is the one
/// `a_comment_hides_nothing_the_shell_runs` tests on a fixed list, driven
/// from a grammar of heredocs, comments and groupings, so a line the split
/// hides from the gate while the shell runs it is caught wherever it is.
/// Written by an independent conformance review of the comment and heredoc
/// changes (Oct 27, 2026), which found with it that a quote in a heredoc's
/// body carried the lines after the delimiter into one segment. Everything
/// executed is harmless: `echo` markers, `true`, and `cat`/`tee` writing
/// files only under the test's own temp dir, which is the shell's working
/// directory.
#[cfg(all(test, unix))]
mod differential_harness {
    use super::*;
    use std::process::Command;

    /// A reproducible xorshift so a red run names the same cases every time.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
        fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
            &xs[self.below(xs.len())]
        }
        fn chance(&mut self, pct: usize) -> bool {
            self.below(100) < pct
        }
    }

    /// The markers bash actually printed: lines that are exactly `M<digits>`.
    /// A heredoc body read as data is printed by `cat` verbatim (`echo M1`,
    /// which starts with `e`), so only an *executed* `echo M1` — which prints
    /// `M1` — is counted.
    fn bash_markers(case: &str, cwd: &std::path::Path) -> Vec<String> {
        let out = Command::new(bash_for_tests().expect("bash"))
            .arg("-c")
            .arg(case)
            .current_dir(cwd)
            .output()
            .expect("bash runs");
        let text = String::from_utf8_lossy(&out.stdout);
        let mut v: Vec<String> = text
            .lines()
            .map(str::trim)
            .filter(|l| {
                l.len() > 1 && l.starts_with('M') && l[1..].bytes().all(|b| b.is_ascii_digit())
            })
            .map(str::to_string)
            .collect();
        v.sort();
        v.dedup();
        v
    }

    /// The markers bash ran that NO segment reads: the commands the gate
    /// would never judge. A marker is read when some segment's command begins
    /// with the two words `echo M<n>`. That tolerates the module's deliberate
    /// over-reads — a `#` comment is kept in the segment text and its
    /// operators and redirects are still counted ("can only read more than a
    /// shell runs"), so `echo M1 #x` stays `echo M1 #x` and still reads
    /// `echo M1` — while still catching a command the split hides entirely,
    /// and a command bash runs separately that the split folds into another
    /// segment (its first two words are then the other command's, so this
    /// one is missed).
    fn missed(case: &str, cwd: &std::path::Path) -> Vec<String> {
        let segs = split_segments_deep(case);
        bash_markers(case, cwd)
            .into_iter()
            .filter(|m| {
                !segs.iter().any(|s| {
                    let mut w = s.command().split_whitespace();
                    w.next() == Some("echo") && w.next() == Some(m.as_str())
                })
            })
            .collect()
    }

    /// Delimiter words over the core `EOF`, each with the delimiter bash
    /// removes quotes to. Every one but the bare word is quoted, so bash
    /// expands nothing in the body and the split is entitled to step over it.
    /// The cases exercise single quotes, double quotes, backslashes, partial
    /// quoting, and quotes of one kind inside the other.
    const DELIMS: [(&str, &str); 18] = [
        ("EOF", "EOF"),
        ("'EOF'", "EOF"),
        ("\"EOF\"", "EOF"),
        ("\\EOF", "EOF"),
        ("E\\OF", "EOF"),
        ("EO\\F", "EOF"),
        ("E'O'F", "EOF"),
        ("E\"O\"F", "EOF"),
        ("'EO'F", "EOF"),
        ("E'OF'", "EOF"),
        ("\"EO\"F", "EOF"),
        ("E\"OF\"", "EOF"),
        ("'E'\"O\"F", "EOF"),
        ("E\\'OF", "E'OF"),
        ("E\\\"OF", "E\"OF"),
        ("'E\"O'F", "E\"OF"),
        ("\"E'O\"F", "E'OF"),
        ("E\\$OF", "E$OF"),
    ];

    const OWNERS: [&str; 5] = ["cat", "cat > f", "cat >> f", "tee f", "tee -a f"];
    const OPS: [&str; 2] = ["<<", "<<-"];
    /// Glued directly onto the delimiter word, no space: a following
    /// metacharacter the shell takes as the end of the word.
    const GLUE: [&str; 6] = ["", ">g", ">>g", ";", "|cat", "&&:"];

    /// One generated heredoc case, and the marker ids it places after the
    /// terminator (the commands bash is expected to run and the split to
    /// read).
    fn gen_heredoc(rng: &mut Rng, ctr: &mut usize) -> String {
        let mut m = || {
            *ctr += 1;
            format!("echo M{ctr}", ctr = *ctr)
        };
        let owner = *rng.pick(&OWNERS);
        let op = *rng.pick(&OPS);
        let (raw, actual) = *rng.pick(&DELIMS);
        let space = if rng.chance(50) { " " } else { "" };
        let glue = *rng.pick(&GLUE);
        // The heredoc-opening line. A neighbour sometimes shares it.
        let lead = if rng.chance(25) { "true && " } else { "" };
        let mut s = format!("{lead}{owner} {op}{space}{raw}{glue}\n");
        // The body: lines of echo markers (printed as data, never run while
        // the delimiter is quoted) plus the occasional blank or indented one,
        // and sometimes a "hazard" line of the kind real file contents hold —
        // an apostrophe, a quote, a paren — which a shell reads as literal
        // heredoc data and never as syntax.
        const HAZARD: [&str; 7] = ["'", "\"", "it's", "say \"hi\"", "a)", "(b", "a;b"];
        if rng.chance(45) {
            let hazard = *rng.pick(&HAZARD);
            s.push_str(hazard);
            s.push('\n');
        }
        for _ in 0..=rng.below(2) {
            if op == "<<-" && rng.chance(50) {
                s.push('\t');
            }
            s.push_str(&m());
            s.push('\n');
        }
        // The terminator line, in one of its shapes.
        let indent = if op == "<<-" && rng.chance(60) {
            "\t"
        } else {
            ""
        };
        let term: String = match rng.below(6) {
            0 => format!("{indent}{actual}\n"),   // exact
            1 => format!("{indent}{actual} \n"),  // trailing space
            2 => format!("{indent}{actual}\r\n"), // CRLF
            3 => format!("{indent} {actual}\n"),  // leading space (not <<-)
            4 => String::new(),                   // missing
            _ => format!("{indent}{actual}\n"),
        };
        s.push_str(&term);
        // Lines after the heredoc: commands bash runs once the body ends.
        for _ in 0..=rng.below(2) {
            s.push_str(&m());
            s.push('\n');
        }
        s.trim_end().to_string()
    }

    /// Comment pieces: content a `#` comment might hold, each a hazard for a
    /// hand-written walk (a quote, a backtick, a substitution opener, a
    /// trailing backslash, a heredoc opener, an embedded separator).
    const CBODY: [&str; 12] = [
        "it's clean",
        "\"x",
        "`x",
        "$(x",
        "a\\",
        "<<EOF",
        "; rm",
        "| cat",
        "&& echo",
        "> f",
        "< f",
        "done )",
    ];
    /// Where the `#` sits: alone on its line, or after a command, a `;`, an
    /// `&&`, a pipe, or an open paren. `PRE` is a command that shares the
    /// comment's line (bash runs it, so the split reads it with the comment
    /// attached — not the marker this case asserts on).
    const CPOS: [&str; 6] = ["", "PRE ", "PRE; ", "PRE && ", "PRE | cat ", "( "];

    fn gen_comment(rng: &mut Rng, ctr: &mut usize) -> String {
        let mut m = || {
            *ctr += 1;
            format!("echo M{ctr}", ctr = *ctr)
        };
        // A marker that shares the comment's line is NOT asserted on (the
        // split keeps the comment in its text by design); it is spelled
        // `true` here so no stray marker is printed and the case stays about
        // what follows the comment.
        let pos = rng.pick(&CPOS).replace("PRE", "true");
        let blank = *rng.pick(&[" ", "\t", ""]);
        let body = rng.pick(&CBODY);
        // The comment line. What comes after the newline is a command bash
        // runs and the split must read as its own clean segment: this is
        // where a comment that swallows its newline (a trailing backslash it
        // treats as a continuation) or opens a heredoc (a `<<WORD` inside it)
        // would hide the line.
        let mut s = format!("{pos}{blank}#{body}\n{marker}", marker = m());
        if rng.chance(50) {
            // A second following line, so a `<<EOF` in the comment has a
            // "body" and "terminator" to (wrongly) step over.
            s.push('\n');
            s.push_str(&m());
            if rng.chance(50) {
                s.push_str("\nEOF\n");
                s.push_str(&m());
            }
        }
        s.trim_end().to_string()
    }

    /// Grouping and continuation that change how lines bind, around a body
    /// the split might step over.
    fn gen_grouped(rng: &mut Rng, ctr: &mut usize) -> String {
        let mut m = || {
            *ctr += 1;
            format!("echo M{ctr}", ctr = *ctr)
        };
        let (raw, actual) = *rng.pick(&DELIMS);
        let owner = *rng.pick(&OWNERS);
        let inner = format!("{owner} <<{raw}\n{body}\n{actual}", body = m());
        let tail = m();
        match rng.below(6) {
            0 => format!("{{\n{inner}\n}}\n{tail}"),
            1 => format!("(\n{inner}\n)\n{tail}"),
            2 => format!("if true; then\n{inner}\nfi\n{tail}"),
            3 => format!("for i in 1; do\n{inner}\ndone\n{tail}"),
            4 => format!("{inner} \\\n{tail}"),
            _ => format!("{inner}\n{tail}"),
        }
    }

    /// Reduce a failing case to a minimal one by dropping whole lines while a
    /// marker bash runs is still hidden, so the panic names the smallest
    /// reproduction.
    fn minimize(case: &str, cwd: &std::path::Path) -> String {
        let mut best = case.to_string();
        let mut changed = true;
        while changed {
            changed = false;
            let lines: Vec<&str> = best.split('\n').collect();
            for drop in 0..lines.len() {
                let candidate: String = lines
                    .iter()
                    .enumerate()
                    .filter(|(k, _)| *k != drop)
                    .map(|(_, l)| *l)
                    .collect::<Vec<_>>()
                    .join("\n");
                if candidate.trim().is_empty() {
                    continue;
                }
                if !missed(&candidate, cwd).is_empty() {
                    best = candidate;
                    changed = true;
                    break;
                }
            }
        }
        best
    }

    /// The divergence the generator found, pinned minimal: bash reads a
    /// heredoc's body as data whatever its delimiter, so a quote in it is a
    /// character. The walk read the body as shell syntax, and the apostrophe
    /// in `it's` opened a string that took in the delimiter line and every
    /// command after it, so `echo M1` was the head of no segment.
    #[test]
    fn an_apostrophe_in_a_read_heredoc_body_hides_the_next_command() {
        if bash_for_tests().is_none() {
            return;
        }
        let tmp = crate::testutil::TempTree::new("hd-apostrophe");
        let cwd = tmp.path();
        // bash runs `cat` (body `it's` is data, printed literally) then
        // `echo M1`. The delimiter is unquoted, so the body is read, and the
        // `'` in `it's` swallows the rest of the input.
        let case = "cat <<EOF\nit's\nEOF\necho M1";
        assert!(
            missed(case, cwd).is_empty(),
            "bash ran {:?}, the split did not read it: {:?}",
            bash_markers(case, cwd),
            split_segments_deep(case)
                .iter()
                .map(|s| s.command().to_string())
                .collect::<Vec<_>>()
        );
    }

    /// The same root reached through the delimiter line: `"E'O"F` is the
    /// delimiter `E'OF`, and the line that ends the body carries the quote.
    #[test]
    fn a_read_heredocs_terminator_line_leaks_its_quote() {
        if bash_for_tests().is_none() {
            return;
        }
        let tmp = crate::testutil::TempTree::new("hd-terminator");
        let cwd = tmp.path();
        // bash runs `cat | cat` (empty body) then `echo M1`.
        let case = "cat <<\"E'O\"F | cat\nE'OF\necho M1";
        assert!(
            missed(case, cwd).is_empty(),
            "bash ran {:?}, the split did not read it: {:?}",
            bash_markers(case, cwd),
            split_segments_deep(case)
                .iter()
                .map(|s| s.command().to_string())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn differential_split_reads_every_command_bash_runs() {
        if bash_for_tests().is_none() {
            return; // no bash on this machine: nothing to measure against
        }
        let tmp = crate::testutil::TempTree::new("diff-harness");
        let cwd = tmp.path().to_path_buf();
        let mut rng = Rng(0x9E3779B97F4A7C15);
        let mut ctr = 0usize;
        // 1,500 cases run in a few seconds; the review ran 6,000. Raise it
        // for a deeper run.
        let total = 1500usize;
        let mut failures: Vec<(String, Vec<String>)> = Vec::new();
        for n in 0..total {
            let case = match n % 3 {
                0 => gen_heredoc(&mut rng, &mut ctr),
                1 => gen_comment(&mut rng, &mut ctr),
                _ => gen_grouped(&mut rng, &mut ctr),
            };
            let miss = missed(&case, &cwd);
            if !miss.is_empty() {
                let minimal = minimize(&case, &cwd);
                let miss = missed(&minimal, &cwd);
                failures.push((minimal, miss));
            }
            if ctr > 1_000_000 {
                ctr = 0;
            }
        }
        // Deduplicate to distinct minimal reproductions, shortest first.
        failures.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then(a.0.cmp(&b.0)));
        failures.dedup_by(|a, b| a.0 == b.0);
        if !failures.is_empty() {
            let mut report = format!(
                "{} generated cases, {} distinct minimal divergences where bash \
                 ran a command the split did not read:\n",
                total,
                failures.len()
            );
            for (case, miss) in failures.iter().take(12) {
                report.push_str(&format!(
                    "  missed {miss:?} in {:?}  segments={:?}\n",
                    case,
                    split_segments_deep(case)
                        .iter()
                        .map(|s| s.command().to_string())
                        .collect::<Vec<_>>()
                ));
            }
            panic!("{report}");
        }
    }
}

#[cfg(test)]
mod reading_tests {
    use super::*;

    /// What each shell makes of a line, in the walk's own spelling
    /// (`respelled`), and `None` where it reads the line as the walk does.
    #[test]
    fn each_shell_reads_a_line_its_own_way() {
        use Reading::{Cmd, Posix, PowerShell};
        for (line, reading, read) in [
            // bash: a backslash outside quotes goes, and what it stood
            // before is literal.
            (
                r"echo x > .cl\aude/settings.json",
                Posix,
                Some("echo x > .claude/settings.json"),
            ),
            (
                r"echo x > \.\c\l\a\u\d\e/s.json",
                Posix,
                Some("echo x > .claude/s.json"),
            ),
            (r"r\m -rf /", Posix, Some("rm -rf /")),
            (r"echo a\;b", Posix, Some("echo a';'b")),
            (r"echo a\ b", Posix, Some("echo a' 'b")),
            (r"echo it\'s", Posix, Some("echo it\"'\"s")),
            (r"echo a\\b", Posix, Some(r"echo a'\'b")),
            (r"echo a\*b \$HOME", Posix, Some("echo a'*'b '$'HOME")),
            (
                "echo x > .clau\\\nde/s.json",
                Posix,
                Some("echo x > .claude/s.json"),
            ),
            // Inside double quotes it stays, but for the four characters
            // and the newline bash takes it from.
            (r#"rm "sub\.env""#, Posix, Some(r#"rm "sub\\.env""#)),
            (r#"echo "a\"b\$c\\d\`e""#, Posix, None),
            ("echo \"a\\\nb\"", Posix, Some("echo \"ab\"")),
            (r"echo 'a\b'", Posix, None),
            // `$'…'` is decoded.
            (
                r"echo x > $'.cl\x61ude/s.json'",
                Posix,
                Some("echo x > '.claude/s.json'"),
            ),
            (
                r"echo x > .cl$'\141'ude/s.json",
                Posix,
                Some("echo x > .cl'a'ude/s.json"),
            ),
            (r"echo $'it\'s'", Posix, Some("echo 'it'\"'\"'s'")),
            // A string's quotes do not reach inside `$( … )`.
            (
                r#"echo "$(echo x > .cl\aude/s.json)""#,
                Posix,
                Some(r#"echo "$(echo x > .claude/s.json)""#),
            ),
            (
                r#"echo "$(echo "a\.b")""#,
                Posix,
                Some(r#"echo "$(echo "a\\.b")""#),
            ),
            // A comment is nobody's words, and a caret or a backtick is an
            // ordinary character to bash.
            (r"echo x # a\b", Posix, None),
            (
                "echo x > .cl^aude\\s.json",
                Posix,
                Some("echo x > .cl^audes.json"),
            ),
            // cmd: a caret outside double quotes goes; a backslash is an
            // ordinary character, and what follows it keeps its meaning.
            (
                r"echo x > .cl^aude\settings.json",
                Cmd,
                Some(r"echo x > .claude\settings.json"),
            ),
            (r"d^el /s /q wt", Cmd, Some("del /s /q wt")),
            (r"echo a^&b", Cmd, Some("echo a'&'b")),
            (r#"echo "a^b""#, Cmd, None),
            (
                r"echo x # > .cl^aude\s.json",
                Cmd,
                Some(r"echo x # > .claude\s.json"),
            ),
            (r"echo a\& del x", Cmd, Some(r"echo a'\'; del x")),
            (r#"echo "a\" > x"#, Cmd, Some(r#"echo "a\\" > x"#)),
            (r"del build\out.txt", Cmd, None),
            // PowerShell: a backtick outside single quotes goes; a letter
            // it makes a control character of is no letter.
            (
                r"Remove-Item .ter`maxa\policy.yaml",
                PowerShell,
                Some(r"Remove-Item .termaxa\policy.yaml"),
            ),
            (
                r"Rem`ove-Item -Recurse x",
                PowerShell,
                Some("Remove-Item -Recurse x"),
            ),
            (
                r"echo x > .cl`aude\s.json",
                PowerShell,
                Some(r"echo x > .cl' 'ude\s.json"),
            ),
            (r#"echo "a`"b`$c""#, PowerShell, Some(r#"echo "a\"b\$c""#)),
            (r"echo 'a`b'", PowerShell, None),
            (
                r"echo a\| Set-Content x",
                PowerShell,
                Some(r"echo a'\'| Set-Content x"),
            ),
            (
                r#"echo "a\" ; del x"#,
                PowerShell,
                Some(r#"echo "a\\" ; del x"#),
            ),
            (r"Remove-Item build\out.txt", PowerShell, None),
            // Nothing any of them reads differently.
            ("git status", Posix, None),
            ("git reset --hard HEAD^", Posix, None),
            ("echo `date`", Cmd, None),
            (r"echo a\b", Reading::Typed, None),
        ] {
            assert_eq!(
                respelled(line, reading).as_deref(),
                read,
                "{line} as {reading:?}"
            );
        }
        // A semicolon behind a backslash, spelled apart from it here.
        let hidden = format!("echo a{}; del x", '\\');
        assert_eq!(
            respelled(&hidden, PowerShell).as_deref(),
            Some(r"echo a'\'; del x")
        );
    }

    /// A heredoc's word is left as written, since quoting it is what makes
    /// the body literal, and so is the line that ends the body. Each line
    /// of the body is respelled on its own, the way the walk reads it, and
    /// a line a backslash continues is one line to the shell that runs it.
    #[test]
    fn a_heredoc_keeps_its_word_and_its_body_is_read_line_by_line() {
        // The quote in `it's` opens a string on its own line, as the walk
        // reads a body's line, and reaches no further.
        let line = "cat > .cl\\aude/s.json <<'E\\OF'\nit's a\\b\nx a\\b\nE\\OF\necho a\\b";
        assert_eq!(
            respelled(line, Reading::Posix).as_deref(),
            Some("cat > .claude/s.json <<'E\\OF'\nit's a\\b\nx ab\nE\\OF\necho ab")
        );
        let fed = "bash <<EOF\necho x > .cl\\\naude/s.json\nEOF";
        assert_eq!(
            respelled(fed, Reading::Posix).as_deref(),
            Some("bash <<EOF\necho x > .claude/s.json\nEOF")
        );
        // A here-string is a word like any other.
        assert_eq!(
            respelled("cat <<< a\\b", Reading::Posix).as_deref(),
            Some("cat <<< ab")
        );
    }

    #[test]
    fn an_ansi_c_string_is_decoded_as_bash_decodes_it() {
        for (body, text) in [
            (r".cl\x61ude'", ".claude"),
            (r"\141\142\143'", "abc"),
            (r"a\tb\nc'", "a\tb\nc"),
            (r#"it\'s \"so\" \\ \?'"#, "it's \"so\" \\ ?"),
            (r"é\U0001F600'", "\u{e9}\u{1F600}"),
            (r"\xc3\xa9'", "\u{e9}"),
            (r"\cA\e'", "\u{1}\u{1b}"),
            (r"a\0b'", "a"),
            (r"\q\x'", "\\q\\x"),
            ("open", "open"),
        ] {
            let chars: Vec<char> = body.chars().collect();
            let (decoded, end) = ansi_c_string(&chars, 0);
            assert_eq!(decoded, text, "{body}");
            assert_eq!(end, chars.len(), "{body}");
        }
    }

    /// The other readings of a line are the ones that differ, each once;
    /// a line whose own words every shell reads alike is still read again
    /// when it hands a string to a shell.
    #[test]
    fn a_line_has_the_other_readings_that_differ() {
        let all = [Reading::Posix, Reading::Cmd, Reading::PowerShell];
        assert!(other_readings("git status", &all).is_empty());
        assert!(other_readings("echo 'a\\b'", &all).is_empty());
        assert_eq!(
            other_readings("del build\\out.txt", &all),
            vec![(Reading::Posix, "del buildout.txt".to_string())]
        );
        // cmd and PowerShell read this one alike: judged once for both.
        assert_eq!(
            other_readings("rm \"sub\\.env\"", &[Reading::Cmd, Reading::PowerShell]),
            vec![(Reading::Cmd, "rm \"sub\\\\.env\"".to_string())]
        );
        let wrapped = "sh -c 'echo x > .cl\\aude/s.json'";
        assert_eq!(
            other_readings(wrapped, &all),
            vec![(Reading::Posix, wrapped.to_string())]
        );
        assert!(other_readings(wrapped, &[]).is_empty());
    }

    /// While another reading is judged, a string a wrapper hands to a
    /// shell is read as that shell reads it, at every depth; and the
    /// reading in force before comes back.
    #[test]
    fn a_wrappers_string_is_read_as_the_shell_it_is_handed_to() {
        let texts = |line: &str| -> Vec<String> {
            split_segments_deep(line)
                .into_iter()
                .map(|s| s.text.trim().to_string())
                .collect()
        };
        for (line, inner) in [
            (
                "sh -c 'echo x > .cl\\aude/s.json'",
                "echo x > .claude/s.json",
            ),
            (
                "bash -lc \"echo x > .cl\\\\aude/s.json\"",
                "echo x > .claude/s.json",
            ),
            (
                "eval 'echo x > .cl\\aude/s.json'",
                "echo x > .claude/s.json",
            ),
            (
                "sh -c 'sh -c \"echo x > .cl\\\\aude/s.json\"'",
                "echo x > .claude/s.json",
            ),
        ] {
            assert!(!texts(line).iter().any(|t| t == inner), "{line}: as typed");
            for reading in [Reading::Posix, Reading::Cmd, Reading::PowerShell] {
                let read = reading_as(reading, || texts(line));
                assert!(
                    read.iter().any(|t| t == inner),
                    "{line} as {reading:?}: {read:?}"
                );
            }
            assert!(!texts(line).iter().any(|t| t == inner), "{line}: restored");
        }
    }

    /// A parenthesis that opens inside a word is zsh's group of
    /// alternatives, and bash's behind an `extglob` operator: written as
    /// the pattern `words::opened_until` reads (`group_as_pattern`). A function's
    /// `()`, an array, a substitution and a subshell are left as they are.
    #[test]
    fn a_group_inside_a_word_is_read_as_a_pattern() {
        use crate::words::{GROUP_CLOSES as C, GROUP_OPENS as O, GROUP_OR as B};
        let g = |alternatives: &[&str]| format!("{O}{}{C}", alternatives.join(&B.to_string()));
        for (line, read) in [
            (
                "echo x > .claud(e|x)/settings.json",
                Some(format!("echo x > .claud{}/settings.json", g(&["e", "x"]))),
            ),
            (
                "cat notes.md | tee .claud@(e|x)/settings.json",
                Some(format!(
                    "cat notes.md | tee .claud{}/settings.json",
                    g(&["e", "x"])
                )),
            ),
            (
                "rm .claud?(e)/settings.json",
                Some(format!("rm .claud{}/settings.json", g(&["", "e"]))),
            ),
            (
                "rm .claud+(e)/settings.json",
                Some(format!("rm .claud{}/settings.json", g(&["e*"]))),
            ),
            (
                "rm .clau*(de|x)/settings.json",
                Some(format!("rm .clau{}/settings.json", g(&["", "de*", "x*"]))),
            ),
            ("rm .claude/!(x)", Some("rm .claude/*".to_string())),
            // One alternative at the end of a word is also zsh's
            // qualifiers, which add nothing to the name.
            (
                "echo x > sub/.env(N)",
                Some(format!("echo x > sub/.env{}", g(&["", "N"]))),
            ),
            (
                "echo x > .claude/(settings).json",
                Some(format!("echo x > .claude/{}.json", g(&["settings"]))),
            ),
            (
                r"echo x > .cl\aud(e|x)/settings.json",
                Some(format!("echo x > .claud{}/settings.json", g(&["e", "x"]))),
            ),
            (
                "ls a(b|(c|d))",
                Some(format!("ls a{}", g(&["b", &g(&["c", "d"])]))),
            ),
            (
                "echo $(echo x > .claud(e)/settings.json)",
                Some(format!(
                    "echo $(echo x > .claud{}/settings.json)",
                    g(&["e"])
                )),
            ),
            // A group that is a word of its own, past a command's first.
            (
                "echo x > (.claude|x)/settings.json",
                Some(format!("echo x > {}/settings.json", g(&[".claude", "x"]))),
            ),
            ("rm (a|b)", Some(format!("rm {}", g(&["a", "b"])))),
            ("if (true); then ls; fi", None),
            ("ls && (cd x)", None),
            ("time (make)", None),
            ("case a in (a) ls;; esac", None),
            ("f() { echo x; }", None),
            ("f () { echo x; }", None),
            ("a=(1 2 3)", None),
            ("echo $(ls) <(ls) >(cat) $((1+2))", None),
            ("(cd src && ls)", None),
            ("echo 'a(b|c)' \"a(b|c)\"", None),
            ("echo a(b|c", None),
            ("echo $(f() { x; }; f)", None),
        ] {
            assert_eq!(respelled(line, Reading::Posix), read, "{line}");
        }
        // The walk cut such a line at the `|` inside its group: two
        // commands, neither of them the write.
        let seen = other_readings("echo x > .claud(e|x)/settings.json", &[Reading::Posix]);
        assert_eq!(seen.len(), 1);
        assert_eq!(split_segments_deep(&seen[0].1).len(), 1);
    }

    /// bash itself, asked what each word is, against the walk's reading of
    /// the word respelled.
    #[cfg(unix)]
    #[test]
    fn bash_reads_a_word_as_the_walk_reads_it_respelled() {
        let Some(bash) = bash_for_tests() else {
            return; // no bash on this machine: nothing to measure against
        };
        // An empty directory: no word here can match a file in it.
        let empty = crate::testutil::TempTree::new("reading-bash");
        for word in [
            r".cl\aude/settings.json",
            r"\.\c\l\a\u\d\e",
            r"a\;b",
            r"a\ b",
            r"it\'s",
            r#"a\"b"#,
            r"a\\b",
            r"a\|b\>c\<d\&e",
            r"a\*b\?c",
            r"a\#b",
            r"\~x",
            r#""sub\.env""#,
            r#""a\\b""#,
            r#""a\"b""#,
            r#""a\$b""#,
            r#""a\`b""#,
            r#""a\*b""#,
            r"'a\b'",
            r#"a"b\c"d\e'f\g'"#,
            r"$'.cl\x61ude'",
            r"$'\141\142'",
            r"$'a\tb'",
            r"$'it\'s'",
            r"$'a\\b'",
            r#"$'a\"b'"#,
            r".cl$'\x61'ude",
            ".clau\\\nde",
            "\"a\\\nb\"",
        ] {
            let out = std::process::Command::new(bash)
                .arg("-c")
                .arg(format!("printf '%s' {word}"))
                .current_dir(empty.path())
                .output()
                .expect("bash runs");
            let theirs = String::from_utf8_lossy(&out.stdout).into_owned();
            let line = format!("printf {word}");
            let read = respelled(&line, Reading::Posix).unwrap_or(line);
            let ours = crate::delete::tokenize_public(&read);
            assert_eq!(ours.len(), 2, "{word}: {read}: {ours:?}");
            assert_eq!(ours[1], theirs, "{word}: respelled {read}");
        }
    }
}
