use crate::preview::Preview;
use std::process::Command;

/// Postgres impact analysis.
///
/// Two tiers, degrading gracefully:
///   1. STATIC  — parse the SQL out of a `psql ... -c "..."` command and
///      identify destructive statements (no database needed).
///   2. LIVE    — reuse the command's own connection arguments to run
///      read-only introspection: row estimates + FK dependents.
///
/// The preview NEVER executes the analyzed statement and NEVER runs anything
/// but SELECTs against system catalogs. Row counts are planner estimates
/// (pg_class.reltuples), never COUNT(*) — a preview must not scan tables.
#[derive(Debug, PartialEq)]
pub enum Destructive {
    DropTable {
        tables: Vec<String>,
        cascade: bool,
        if_exists: bool,
    },
    Truncate {
        tables: Vec<String>,
        cascade: bool,
    },
    DeleteFrom {
        table: String,
        has_where: bool,
    },
}

/// `live` gates the catalog query only. Static analysis of the SQL always
/// runs, so a denied command still gets "DROP users" in its reason string —
/// it just doesn't cause a connection to the database it was blocked from.
pub fn preview_for(command: &str, cwd: &std::path::Path, live: bool) -> Option<Preview> {
    let sql = Call::of(command)?.sql()?;
    let stmts = parse_destructive(&sql);
    if stmts.is_empty() {
        return None; // nothing destructive found — no preview needed
    }

    let mut lines = Vec::new();
    let mut summary_parts = Vec::new();
    // What the footer may say. Until v0.17.1 a single bool collapsed five
    // situations into "(database unreachable — static analysis only)": a
    // denied command (never spawns, by design), a filtered DELETE (no cheap
    // estimate, by design), a psql that could not be started, a psql that
    // exited non-zero, and a psql whose output carried no count. Two of the
    // five never spoke to a database; the line asserted a fact about one
    // anyway. Measured against a reachable Postgres 16 on 2026-09-01: the
    // filtered DELETE and the denied DROP both printed it.
    let mut status = LiveStatus::NotAttempted;

    for stmt in stmts.iter().take(3) {
        match stmt {
            Destructive::DropTable {
                tables, cascade, ..
            } => {
                for t in tables {
                    lines.push(format!(
                        "  DROP TABLE {}{}",
                        t,
                        if *cascade { " CASCADE" } else { "" }
                    ));
                    let info = ask(live, command, t, &mut status);
                    if let Some(info) = &info {
                        lines.push(format!("    rows (estimate) : {}", info.rows_display()));
                        if info.dependents.is_empty() {
                            lines.push("    referenced by   : nothing — no FK dependents".into());
                        } else {
                            lines.push(format!(
                                "    referenced by   : {} ({} table{})",
                                info.dependents.join(", "),
                                info.dependents.len(),
                                if info.dependents.len() == 1 { "" } else { "s" }
                            ));
                            if *cascade {
                                lines.push("    CASCADE effect  : drops the FK constraints in those tables".into());
                            } else {
                                lines.push(
                                    "    without CASCADE : this DROP will FAIL (dependents exist)"
                                        .into(),
                                );
                            }
                        }
                        summary_parts.push(format!(
                            "DROP {} ~{} rows, {} dependent(s)",
                            t,
                            info.rows_display(),
                            info.dependents.len()
                        ));
                    } else {
                        summary_parts.push(format!("DROP {}", t));
                    }
                }
            }
            Destructive::Truncate { tables, cascade } => {
                for t in tables {
                    lines.push(format!(
                        "  TRUNCATE {}{}",
                        t,
                        if *cascade { " CASCADE" } else { "" }
                    ));
                    if let Some(info) = ask(live, command, t, &mut status) {
                        lines.push(format!(
                            "    rows to erase (estimate) : {}",
                            info.rows_display()
                        ));
                        if !info.dependents.is_empty() && !*cascade {
                            lines.push(format!(
                                "    without CASCADE : will FAIL — referenced by {}",
                                info.dependents.join(", ")
                            ));
                        }
                        summary_parts.push(format!("TRUNCATE {} ~{} rows", t, info.rows_display()));
                    } else {
                        summary_parts.push(format!("TRUNCATE {}", t));
                    }
                }
            }
            Destructive::DeleteFrom { table, has_where } => {
                if *has_where {
                    lines.push(format!("  DELETE FROM {} (filtered by WHERE)", table));
                    lines.push(
                        "    affected rows depend on the filter — cannot estimate cheaply".into(),
                    );
                    summary_parts.push(format!("DELETE FROM {} (filtered)", table));
                } else {
                    lines.push(format!(
                        "  DELETE FROM {} — NO WHERE CLAUSE (deletes every row)",
                        table
                    ));
                    if let Some(info) = ask(live, command, table, &mut status) {
                        lines.push(format!(
                            "    rows to delete (estimate) : {}",
                            info.rows_display()
                        ));
                        summary_parts.push(format!(
                            "DELETE ALL from {} ~{} rows",
                            table,
                            info.rows_display()
                        ));
                    } else {
                        summary_parts.push(format!("DELETE ALL from {}", table));
                    }
                }
            }
        }
    }

    // Roadmap 2.5: the same question the delete preview asks, and it already
    // had the answer - no dump of the tables IS uninsurable, and the line
    // below has said so since v0.13 without anything able to act on it.
    // The dump, and not whatever else the line copies: `psql -c 'DROP …' >
    // out.txt` has a copy of `out.txt`.
    let losses = crate::backup::losses(command, cwd);
    let dumped = losses
        .iter()
        .any(|l| matches!(l.what, crate::backup::What::Tables { .. }));
    let uninsurable = !dumped;
    match crate::backup::describe(&losses).filter(|_| dumped) {
        Some(plan) => lines.push(format!("  insurance : {} (automatic on run/hook)", plan)),
        None => lines.push("  insurance : none — not reversible without a backup".into()),
    }

    match status {
        LiveStatus::Reached => {}
        LiveStatus::NotAttempted if !live => lines.push(
            "  (database not consulted — live introspection is skipped for a denied command)"
                .into(),
        ),
        LiveStatus::NotAttempted => lines
            .push("  (database not consulted — no statement here has a cheap row estimate)".into()),
        LiveStatus::Failed(why) => {
            lines.push(format!("  (live introspection failed — {why})"));
            lines.push("  (static analysis only)".into());
        }
    }

    Some(Preview {
        title: "postgres impact".into(),
        lines,
        summary: summary_parts.join("; "),
        uninsurable,
        nothing_there: false,
        unplaced: false,
    })
}

/// The outcome of the live tier, for the footer. `Reached` wins once any
/// table answered; the first failure is kept otherwise, so a preview over
/// three tables reports the first thing that went wrong rather than the last.
enum LiveStatus {
    NotAttempted,
    Failed(LiveError),
    Reached,
}

/// Run the catalog query when the caller allows it, and record what happened.
fn ask(live: bool, command: &str, table: &str, status: &mut LiveStatus) -> Option<TableInfo> {
    if !live {
        return None;
    }
    match introspect(command, table) {
        Ok(info) => {
            *status = LiveStatus::Reached;
            Some(info)
        }
        Err(why) => {
            if matches!(status, LiveStatus::NotAttempted) {
                *status = LiveStatus::Failed(why);
            }
            None
        }
    }
}

/// Why live introspection produced no estimate — psql's own account, not a
/// guess. Rendered verbatim into the preview footer.
#[derive(Debug, PartialEq)]
pub enum LiveError {
    /// The binary could not be started: not on the hook process's PATH, or a
    /// path that does not exist. `prog` is what we tried to run.
    Spawn { prog: String, detail: String },
    /// psql ran and exited non-zero. `detail` is the first line of its stderr,
    /// which names the real reason: no password under `-w`, a table that does
    /// not exist, a connection refused.
    Exit { code: Option<i32>, detail: String },
    /// psql exited 0 but its stdout carried no row estimate. `seen` is the
    /// first line we could not read as one, or a note that there was none.
    Output { seen: String },
}

impl std::fmt::Display for LiveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LiveError::Spawn { prog, detail } => write!(f, "could not start {prog}: {detail}"),
            LiveError::Exit { code, detail } => {
                match code {
                    Some(c) => write!(f, "psql exited {c}: {detail}")?,
                    None => write!(f, "psql was killed by a signal: {detail}")?,
                }
                // `-w` is ours, so the remedy is ours to name: the preview
                // never prompts, and a shell that typed the password by hand
                // proves nothing about a child that cannot.
                if detail.contains("no password supplied") {
                    write!(
                        f,
                        " — the preview never prompts; set PGPASSWORD or ~/.pgpass"
                    )?;
                }
                Ok(())
            }
            LiveError::Output { seen } => {
                write!(
                    f,
                    "psql answered but no row estimate was found; first line: {seen}"
                )
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Tier 2: live introspection — reuse the command's own connection arguments
// ---------------------------------------------------------------------------

/// FK dependents of a table, using the command's own connection (for backup
/// scoping: a CASCADE truncate empties these too, so insurance must cover them).
pub fn fk_dependents(original_command: &str, table: &str) -> Vec<String> {
    introspect(original_command, table)
        .map(|i| i.dependents)
        .unwrap_or_default()
}

struct TableInfo {
    rows: i64, // -1 = table never analyzed; planner has no estimate
    dependents: Vec<String>,
}

impl TableInfo {
    fn rows_display(&self) -> String {
        if self.rows < 0 {
            "unknown (never analyzed)".into()
        } else {
            group_thousands(self.rows)
        }
    }
}

/// Take the original psql command, extract ONLY its connection parameters, and
/// run our own read-only catalog query against them.
///
/// SECURITY (v0.14.1). This function used to copy the user's argv wholesale and
/// merely strip `-c`. That passed every other flag through to a psql we
/// ourselves executed — and psql honours `-f` and `-c` in the same invocation.
/// So `psql -d shop -f wipe.sql -c "DROP TABLE users"` made the *preview* run
/// wipe.sql. `hook::run` generates the preview before returning a decision, so
/// it happened on commands Termaxa then denied: the gate performed the damage
/// it had just blocked. Reproduced end-to-end against a live database.
///
/// The fix is not "also strip -f". A denylist is a losing game — `-o` truncates
/// an arbitrary file, `-L` writes one, `-W` blocks on a prompt, and psql may add
/// more. We now REBUILD the argv from a small allowlist of connection
/// parameters, so nothing we did not explicitly recognise can reach the child
/// process. `-w` is forced so the preview can never hang waiting for a password.
///
/// SHAPE (v0.17.1). The three statements are sent as three `-c` flags, not one
/// string. Two measured reasons, both against PostgreSQL 16.15 on 2026-09-01:
///
///   - psql before 15 prints only the LAST result of a multi-statement `-c`
///     string (reproduced on 16 with `-v SHOW_ALL_RESULTS=off`): the count
///     never arrived and the parser saw the dependents line first. Separate
///     flags print every result on every version.
///   - A SET inside one string shares the implicit transaction with the two
///     SELECTs, and `default_transaction_read_only` governs only transactions
///     that start afterwards — a `CREATE TABLE` in the same string succeeded.
///     As its own `-c` it binds the two that follow; the same write then fails
///     with "cannot execute CREATE TABLE in a read-only transaction".
///
/// `ON_ERROR_STOP` is set so an error in the middle statement ends the run
/// with a non-zero exit and the reason on stderr; without it psql carries on
/// to the third statement and exits 0 with nothing to parse.
///
/// Every way this can fail returns the reason, because the preview prints it.
fn introspect(original_command: &str, table: &str) -> Result<TableInfo, LiveError> {
    let esc = table.replace('\'', "''"); // embed safely inside '...'
    let statements = [
        "SET default_transaction_read_only = on;".to_string(),
        format!(
            "SELECT COALESCE((SELECT reltuples::bigint FROM pg_class WHERE oid = '{esc}'::regclass), -1);"
        ),
        format!(
            "SELECT COALESCE(string_agg(DISTINCT c.conrelid::regclass::text, ','), '') \
             FROM pg_constraint c WHERE c.contype = 'f' AND c.confrelid = '{esc}'::regclass;"
        ),
    ];

    let unread = |detail: String| LiveError::Spawn {
        prog: "psql".into(),
        detail,
    };
    let call =
        Call::of(original_command).ok_or_else(|| unread("the command is not psql".into()))?;
    let mut child = call.child("psql").map_err(unread)?;
    child.args(["-w", "-t", "-A", "-X", "-v", "ON_ERROR_STOP=1"]);
    for stmt in &statements {
        child.args(["-c", stmt]);
    }
    let out = child
        .env("PGCONNECT_TIMEOUT", "3")
        .output()
        .map_err(|e| unread(e.to_string()))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let detail = stderr
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or("(nothing on stderr)")
            .to_string();
        return Err(LiveError::Exit {
            code: out.status.code(),
            detail,
        });
    }
    let text = String::from_utf8_lossy(&out.stdout);
    // psql echoes a command-status tag for the leading SET even under -t -A,
    // so it arrives as a line before the two result rows. Drop it explicitly
    // rather than positionally.
    let mut lines = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && *l != "SET");
    let first = lines.next().unwrap_or("(no output)");
    let rows: i64 = first.parse().map_err(|_| LiveError::Output {
        seen: first.to_string(),
    })?;
    let dependents: Vec<String> = lines
        .next()
        .map(|l| {
            l.trim()
                .split(',')
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect()
        })
        .unwrap_or_default();
    Ok(TableInfo { rows, dependents })
}

/// Is this word psql: a file of exactly that name, wherever it is? A test of
/// `ends_with("psql")` also took `evilpsql` for one, and left out `psql.exe`.
fn is_psql(word: &str) -> bool {
    let name = word.rsplit(['/', '\\']).next().unwrap_or(word);
    name.strip_suffix(".exe").unwrap_or(name) == "psql"
}

/// psql short options that consume a value, so a dropped flag also drops its
/// argument instead of leaving it to be mistaken for the positional dbname.
const PSQL_VALUE_SHORT: &[char] = &[
    'c', 'd', 'f', 'v', 'L', 'o', 'F', 'P', 'R', 'T', 'h', 'p', 'U',
];

/// psql long options that consume a value.
const PSQL_VALUE_LONG: &[&str] = &[
    "command",
    "dbname",
    "file",
    "set",
    "variable",
    "log-file",
    "output",
    "field-separator",
    "pset",
    "record-separator",
    "table-attr",
    "host",
    "port",
    "username",
];

/// What a psql command's options say, as far as the gate reads them.
#[derive(Default)]
struct Options {
    host: Option<String>,
    port: Option<String>,
    user: Option<String>,
    dbname: Option<String>,
    /// The SQL of every `-c`, in order: psql runs them all.
    commands: Vec<String>,
}

/// The options of a psql command, `tokens[0]` being the program.
fn options(tokens: &[String]) -> Options {
    let mut o = Options::default();
    let mut positionals: Vec<String> = Vec::new();

    let mut i = 1;
    while i < tokens.len() {
        let t = &tokens[i];

        // ---- long options -------------------------------------------------
        if let Some(body) = t.strip_prefix("--") {
            let (name, inline) = match body.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (body, None),
            };
            let takes_value = PSQL_VALUE_LONG.contains(&name);
            let value = match (inline, takes_value) {
                (Some(v), _) => Some(v),
                (None, true) => {
                    i += 1;
                    tokens.get(i).cloned()
                }
                (None, false) => None,
            };
            match name {
                "host" => o.host = value,
                "port" => o.port = value,
                "username" => o.user = value,
                "dbname" => o.dbname = value,
                "command" => o.commands.extend(value),
                _ => {} // dropped, value consumed above if it took one
            }
            i += 1;
            continue;
        }

        // ---- short option clusters (`-tAX`, `-dshop`, `-U app`, `-qc`) -----
        if t.starts_with('-') && t.len() > 1 {
            let chars: Vec<char> = t.chars().skip(1).collect();
            let mut j = 0;
            while j < chars.len() {
                let f = chars[j];
                if PSQL_VALUE_SHORT.contains(&f) {
                    // rest of this token is the value; else the next token is
                    let rest: String = chars[j + 1..].iter().collect();
                    let value = if rest.is_empty() {
                        i += 1;
                        tokens.get(i).cloned()
                    } else {
                        Some(rest)
                    };
                    match f {
                        'h' => o.host = value,
                        'p' => o.port = value,
                        'U' => o.user = value,
                        'd' => o.dbname = value,
                        'c' => o.commands.extend(value),
                        _ => {} // -f, -o, -L, -v, -F, -P, -R, -T: dropped
                    }
                    break; // value-taking flag ends the cluster
                }
                j += 1; // boolean flag (-t, -A, -X, -q, -1, -w, -W): dropped
            }
            i += 1;
            continue;
        }

        positionals.push(t.clone());
        i += 1;
    }

    // psql takes dbname then username as positionals, after the flags.
    if o.dbname.is_none() {
        o.dbname = positionals.first().cloned();
    }
    if o.user.is_none() {
        o.user = positionals.get(1).cloned();
    }
    o
}

/// Extract ONLY the connection parameters from a psql command, rebuilt into a
/// canonical form. This is an allowlist, and deliberately so.
///
/// Termaxa executes two children derived from a user's psql command: the
/// preview's catalog query, and `pg_dump` for insurance. Copying the user's
/// argv into either is unsafe in both directions:
///
///   - Into psql, `-f` executes a SQL file, `-o`/`-L` truncate arbitrary files,
///     and `-W` blocks on a password prompt.
///   - Into pg_dump, the flag namespaces disagree: psql's `-t` (tuples-only)
///     is pg_dump's `--table`, and `-X`, `-A`, `-1` are not pg_dump options at
///     all — so pg_dump exits non-zero and the backup is silently never taken.
///     A harmless `-X` on the command line decided whether insurance existed.
///
/// Only `-h/-p/-U/-d` and a positional dbname survive, re-emitted as separate
/// tokens. Everything else — including anything psql adds in future — is
/// dropped, which fails toward "no live introspection", never toward
/// "unexpected execution".
pub fn connection_args(tokens: &[String]) -> Vec<String> {
    connection_of(&options(tokens))
}

fn connection_of(o: &Options) -> Vec<String> {
    let mut out = Vec::new();
    for (flag, value) in [
        ("-h", &o.host),
        ("-p", &o.port),
        ("-U", &o.user),
        ("-d", &o.dbname),
    ] {
        if let Some(v) = value.as_ref().filter(|v| !v.is_empty()) {
            out.push(flag.to_string());
            out.push(v.clone());
        }
    }
    out
}

/// The connection settings a line may give psql in its environment, for the
/// gate's own two children. An allowlist, as the options are: some of libpq's
/// variables name a library to load or a file to write.
const CONNECTION_ENV: &[&str] = &[
    "PGHOST",
    "PGHOSTADDR",
    "PGPORT",
    "PGDATABASE",
    "PGUSER",
    "PGPASSWORD",
    "PGPASSFILE",
    "PGSERVICE",
    "PGSSLMODE",
];

/// A psql command past what stands in front of it. Through 0.30.0 psql had to
/// be the line's first word, so `PGPASSWORD=… psql -c "TRUNCATE users"` and
/// `sudo -u postgres psql …` had no preview and no dump, and of several `-c`
/// only the first was read, and none in `-qc` (measured Dec 23, 2026).
pub struct Call {
    /// The program as the line names it, then its arguments.
    tokens: Vec<String>,
    env: Vec<(String, String)>,
}

impl Call {
    /// `None` when the command is not psql.
    pub fn of(command: &str) -> Option<Call> {
        let own = crate::shell::own_words(command);
        let tokens = shell_tokens(own.as_deref().unwrap_or(command));
        let (_, at) = crate::delete::resolve_head(&tokens)?;
        if !is_psql(&tokens[at]) {
            return None;
        }
        let env = tokens[..at]
            .iter()
            .filter_map(|t| t.split_once('='))
            .filter(|(name, _)| CONNECTION_ENV.contains(name))
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect();
        Some(Call {
            tokens: tokens[at..].to_vec(),
            env,
        })
    }

    /// The SQL the command is given in its options, all of it.
    pub fn sql(&self) -> Option<String> {
        let commands = options(&self.tokens).commands;
        (!commands.is_empty()).then(|| commands.join(";\n"))
    }

    /// The connection as the line writes it, for the record: a variable
    /// stays one, and what it holds is not written down.
    pub fn connection(&self) -> Vec<String> {
        connection_args(&self.tokens)
    }

    /// `psql` or `pg_dump`, to be run against the database this command
    /// names, or why it cannot be.
    ///
    /// The one on PATH, whatever path the line gives: through 0.30.0 the
    /// preview ran the program the line named if its file was called `psql`,
    /// so an agent that had written a script of that name had it run by the
    /// hook, before anybody was asked and outside the gate (Dec 23, 2026).
    ///
    /// A connection the line takes from a variable is read from the gate's
    /// own environment, which is the harness's and so the shell's, but only
    /// a whole value, and never beside a host the line names itself: the
    /// hook connects before anybody has answered, and a value it holds is
    /// not the line's to send.
    pub fn child(&self, program: &str) -> Result<Command, String> {
        let mut o = options(&self.tokens);
        let mut env = self.env.clone();
        let mut filled = false;
        let values = [&mut o.port, &mut o.user, &mut o.dbname, &mut o.host]
            .into_iter()
            .flatten()
            .chain(env.iter_mut().map(|(_, v)| v));
        for v in values {
            if v.contains(['$', '`']) {
                *v = from_environment(v)?;
                filled = true;
            }
        }
        if let Some(host) = self.host_it_names().filter(|_| filled) {
            return Err(format!(
                "the line names the host {host} and takes the rest from a variable, which the \
                 gate does not send to it"
            ));
        }
        // A key can be an engine's, which is a library to load.
        if o.dbname.as_ref().is_some_and(|d| d.contains("sslkey")) {
            return Err("the line names a key for the connection".into());
        }
        let mut c = Command::new(program_to_run(program));
        c.args(connection_of(&o)).envs(env);
        Ok(c)
    }

    /// The host written on the line itself, when it is another machine.
    fn host_it_names(&self) -> Option<String> {
        let o = options(&self.tokens);
        let set = self.env.iter();
        let hosts = set
            .filter(|(n, _)| n == "PGHOST" || n == "PGHOSTADDR")
            .map(|(_, v)| v.clone())
            .chain(o.host);
        hosts.into_iter().find(|h| {
            !h.contains('$')
                && !h.is_empty()
                && !h.starts_with('/')
                && !matches!(h.as_str(), "localhost" | "127.0.0.1" | "::1")
        })
    }
}

/// The value of a word that is one variable and nothing else.
fn from_environment(word: &str) -> Result<String, String> {
    let name = word
        .strip_prefix("${")
        .and_then(|r| r.strip_suffix('}'))
        .or_else(|| word.strip_prefix('$'))
        .filter(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'));
    match name {
        Some(name) => std::env::var(name)
            .map_err(|_| format!("the database is in ${name}, which is not set for the gate")),
        None => Err(format!("the gate cannot read which database `{word}` is")),
    }
}

#[cfg(test)]
thread_local! {
    /// The directory a test keeps its stand-in for `psql` in.
    pub(crate) static STUBS: std::cell::RefCell<Option<std::path::PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

fn program_to_run(name: &str) -> std::path::PathBuf {
    #[cfg(test)]
    if let Some(dir) = STUBS.with(|s| s.borrow().clone()) {
        let exe = if cfg!(windows) { ".exe" } else { "" };
        return dir.join(format!("{name}{exe}"));
    }
    name.into()
}

// ---------------------------------------------------------------------------
// Tier 1: static analysis — tokenizer + destructive-statement parser
// ---------------------------------------------------------------------------

/// Split a command line into tokens, respecting single and double quotes.
pub fn shell_tokens(s: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut chars = s.chars();
    let mut in_single = false;
    let mut in_double = false;

    while let Some(c) = chars.next() {
        match c {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            // Inside double quotes a backslash escapes `"`, `\`, `$`, a
            // backtick and a newline, and stays before anything else, as in
            // bash: `"C:\Users\x"` is `C:\Users\x`. The delete preview's
            // lexer reads the same rule (`delete::tokenize_detailed`), and
            // the two move together, or the preview and the copy aside name
            // different files (#50).
            '\\' if in_double => match chars.next() {
                Some('\n') => {}
                Some(n @ ('"' | '\\' | '$' | '`')) => cur.push(n),
                Some(n) => {
                    cur.push('\\');
                    cur.push(n);
                }
                None => cur.push('\\'),
            },
            c if c.is_whitespace() && !in_single && !in_double => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

/// Find destructive statements in (possibly multi-statement) SQL.
/// Deliberately conservative: recognizes common shapes, returns nothing
/// when unsure. A missing preview is safe; the policy layer still applies.
pub fn parse_destructive(sql: &str) -> Vec<Destructive> {
    sql.split(';').filter_map(parse_one).collect()
}

fn parse_one(stmt: &str) -> Option<Destructive> {
    let words: Vec<String> = stmt.split_whitespace().map(|w| w.to_string()).collect();
    if words.is_empty() {
        return None;
    }
    let kw = |i: usize| words.get(i).map(|w| w.to_uppercase()).unwrap_or_default();

    if kw(0) == "DROP" && kw(1) == "TABLE" {
        let mut i = 2;
        let mut if_exists = false;
        if kw(i) == "IF" && kw(i + 1) == "EXISTS" {
            if_exists = true;
            i += 2;
        }
        let (tables, after) = read_table_list(&words, i);
        let cascade = words[after..].iter().any(|w| w.to_uppercase() == "CASCADE");
        if tables.is_empty() {
            return None;
        }
        return Some(Destructive::DropTable {
            tables,
            cascade,
            if_exists,
        });
    }

    if kw(0) == "TRUNCATE" {
        let mut i = 1;
        if kw(i) == "TABLE" {
            i += 1;
        }
        if kw(i) == "ONLY" {
            i += 1;
        }
        let (tables, after) = read_table_list(&words, i);
        let cascade = words[after..].iter().any(|w| w.to_uppercase() == "CASCADE");
        if tables.is_empty() {
            return None;
        }
        return Some(Destructive::Truncate { tables, cascade });
    }

    if kw(0) == "DELETE" && kw(1) == "FROM" {
        let mut i = 2;
        if kw(i) == "ONLY" {
            i += 1;
        }
        let table = clean_ident(words.get(i)?)?;
        let has_where = words.iter().any(|w| w.to_uppercase() == "WHERE");
        return Some(Destructive::DeleteFrom { table, has_where });
    }

    None
}

/// Read a comma-separated table list starting at index `i`.
/// Returns (tables, index after the list).
fn read_table_list(words: &[String], mut i: usize) -> (Vec<String>, usize) {
    let mut tables = Vec::new();
    while i < words.len() {
        let w = &words[i];
        let upper = w.to_uppercase();
        if upper == "CASCADE" || upper == "RESTRICT" {
            break;
        }
        let trailing_comma = w.ends_with(',');
        // `a,b` in one word is a list too: `TRUNCATE a,b` had reached the
        // gate as a single identifier that `clean_ident` rejected, so the
        // statement previewed and insured nothing (the known gap of #14's
        // era, closed here).
        for part in w.split(',') {
            if let Some(t) = clean_ident(part) {
                tables.push(t);
            }
        }
        i += 1;
        if !trailing_comma && !words.get(i).map(|n| n == ",").unwrap_or(false) {
            // no comma continues the list — we're done
            if words.get(i).map(|n| n.starts_with(',')).unwrap_or(false) {
                continue;
            }
            break;
        }
        if words.get(i).map(|n| n == ",").unwrap_or(false) {
            i += 1;
        }
    }
    (tables, i)
}

/// Normalize an identifier: strip commas/quotes, keep schema.name, reject junk.
fn clean_ident(raw: &str) -> Option<String> {
    let t = raw.trim_matches(',').trim_matches('"').trim();
    if t.is_empty() {
        return None;
    }
    let ok = t
        .chars()
        .all(|c| c.is_alphanumeric() || c == '_' || c == '.' || c == '$');
    if ok {
        Some(t.to_string())
    } else {
        None
    }
}

fn group_thousands(n: i64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenizer_respects_quotes() {
        let t = shell_tokens(r#"psql -h prod -c "DROP TABLE users CASCADE""#);
        assert_eq!(
            t,
            vec!["psql", "-h", "prod", "-c", "DROP TABLE users CASCADE"]
        );
        let t = shell_tokens("psql -c 'DELETE FROM orders'");
        assert_eq!(t[2], "DELETE FROM orders");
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
    fn ignores_safe_sql_and_non_psql() {
        assert!(parse_destructive("SELECT * FROM users").is_empty());
        assert!(preview_for("git push origin main", std::path::Path::new("."), true).is_none());
        assert!(preview_for("psql -c 'SELECT 1'", std::path::Path::new("."), true).is_none());
    }

    #[test]
    fn connection_args_keeps_only_connection_parameters() {
        let t = shell_tokens("psql -h db.prod -U app -d shop -c 'DROP TABLE x'");
        assert_eq!(
            connection_args(&t),
            vec!["-h", "db.prod", "-U", "app", "-d", "shop"]
        );
    }

    /// Schipper review, finding 10, confirmed against a live database: psql
    /// honours `-f` and `-c` in one invocation, so passing `-f` through to the
    /// preview's own psql call executed the user's SQL file — including on
    /// commands Termaxa then denied.
    #[test]
    fn file_flag_never_reaches_the_preview_invocation() {
        let t = shell_tokens(r#"psql -d shop -f wipe.sql -c "DROP TABLE users""#);
        assert_eq!(connection_args(&t), vec!["-d", "shop"]);
    }

    /// The same class, one step further out: a denylist would have to grow
    /// forever. `-o` truncates a file, `-L` writes one, `-W` blocks on a
    /// prompt. None of them are connection parameters, so none survive.
    #[test]
    fn side_effecting_flags_are_dropped_not_enumerated() {
        let t = shell_tokens(
            r#"psql -d shop -o /etc/passwd -L audit.log -W -f a.sql -c "TRUNCATE users""#,
        );
        assert_eq!(connection_args(&t), vec!["-d", "shop"]);
    }

    /// The attached short form is one token, so an equality check on `-c`
    /// missed it and the destructive SQL itself was re-executed.
    #[test]
    fn attached_short_forms_are_parsed_not_matched() {
        let t = shell_tokens(r#"psql -dshop "-cTRUNCATE users""#);
        assert_eq!(connection_args(&t), vec!["-d", "shop"]);
    }

    /// A cluster of booleans ending in a value-taking flag, getopt style.
    #[test]
    fn boolean_clusters_are_dropped_without_eating_the_dbname() {
        let t = shell_tokens("psql -tAX -d shop -c 'TRUNCATE users'");
        assert_eq!(connection_args(&t), vec!["-d", "shop"]);
    }

    /// A dropped flag must consume its own value, or `wipe.sql` would be left
    /// looking like the positional dbname.
    #[test]
    fn dropped_flags_consume_their_value() {
        let t = shell_tokens("psql -f wipe.sql shop app -c 'TRUNCATE users'");
        assert_eq!(connection_args(&t), vec!["-U", "app", "-d", "shop"]);
    }

    #[test]
    fn long_forms_both_spellings() {
        let t = shell_tokens("psql --host=db --port 6543 --username=app --dbname shop -c 'x'");
        assert_eq!(
            connection_args(&t),
            vec!["-h", "db", "-p", "6543", "-U", "app", "-d", "shop"]
        );
    }

    /// psql is a file of exactly that name, past what stands in front of it.
    #[test]
    fn a_psql_command_is_read_past_what_stands_in_front_of_it() {
        let conn = |line: &str| Call::of(line).map(|c| c.connection());
        for line in [
            "psql -d shop -c 'x'",
            "/usr/local/pgsql/bin/psql -d shop -c 'x'",
            "PGPASSWORD=s psql -d shop -c 'x'",
            "env PGHOST=db PGUSER=app psql -d shop -c 'x'",
            "sudo -u postgres psql -d shop -c 'x'",
            "time timeout 20 psql -d shop -c 'x'",
            "(psql -d shop -c 'x')",
            "psql -d shop -c 'x' > out.txt 2>&1 # look",
        ] {
            assert_eq!(
                conn(line).as_deref(),
                Some(&["-d".to_string(), "shop".into()][..]),
                "{line}"
            );
        }
        for line in ["evilpsql -c 'x'", "echo psql -c 'x'", "grep psql notes.md"] {
            assert_eq!(conn(line), None, "{line}");
        }
        let c = Call::of("env PGHOST=db PGSSLKEY=/tmp/k.so PGPASSWORD=s psql -c x").unwrap();
        let names: Vec<&str> = c.env.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            ["PGHOST", "PGPASSWORD"],
            "settings, and nothing to load"
        );
    }

    /// The gate's two children are the ones on PATH, whatever file the line
    /// names. An agent's own script called `psql` was run by the hook,
    /// before anybody was asked.
    #[test]
    fn a_program_at_a_path_the_line_gives_is_never_run() {
        for line in [
            "./psql -d shop -c 'TRUNCATE users'",
            "/tmp/x/psql -d shop -c 'TRUNCATE users'",
        ] {
            let call = Call::of(line).unwrap();
            for program in ["psql", "pg_dump"] {
                let child = call.child(program).unwrap();
                assert_eq!(child.get_program(), program, "{line}");
            }
        }
    }

    /// A connection in a variable is read where the variable is set, whole,
    /// and is never sent to a host the line itself names.
    #[test]
    fn a_connection_in_a_variable_is_read_or_said() {
        let args = |line: &str| -> Result<Vec<String>, String> {
            let child = Call::of(line).unwrap().child("pg_dump")?;
            Ok(child
                .get_args()
                .map(|a| a.to_string_lossy().into())
                .collect())
        };
        // Set in every environment the tests run in, and in none.
        let path = std::env::var("PATH").unwrap();
        assert_eq!(args("psql \"$PATH\" -c x").unwrap(), ["-d", &path]);
        assert_eq!(args("psql ${PATH} -c x").unwrap(), ["-d", &path]);
        let why = args("psql $TERMAXA_NO_SUCH_DB -c x").unwrap_err();
        assert!(why.contains("$TERMAXA_NO_SUCH_DB"), "{why}");
        for line in [
            "psql 'dbname=x sslkey=../../tmp/k:1' -c x",
            "psql postgres://u:$PATH@db/x -c x",
            "psql -d \"$(cat url)\" -c x",
            "psql -h db.example.com -d $PATH -c x",
            "PGHOST=db.example.com PGPASSWORD=$PATH psql -c x",
        ] {
            assert!(args(line).is_err(), "{line}");
        }
        assert!(args("psql -h localhost -d $PATH -c x").is_ok());
    }

    /// psql runs every `-c` it is given, and takes one in a cluster.
    #[test]
    fn every_statement_a_line_gives_is_read() {
        let sql = |line: &str| Call::of(line).unwrap().sql();
        assert_eq!(
            sql("psql -c 'SELECT 1' -c 'DROP TABLE a'").unwrap(),
            "SELECT 1;\nDROP TABLE a"
        );
        assert_eq!(
            sql("psql -qAtc 'TRUNCATE logs' shop").unwrap(),
            "TRUNCATE logs"
        );
        assert_eq!(sql("psql -c'TRUNCATE logs'").unwrap(), "TRUNCATE logs");
        assert_eq!(
            sql("psql --command='DROP TABLE a' -d x").unwrap(),
            "DROP TABLE a"
        );
        assert_eq!(sql("psql -d shop -f wipe.sql"), None);
    }

    use crate::testutil::TempTree;

    // -----------------------------------------------------------------------
    // The grammar, at the places it decides how much is destroyed.
    // -----------------------------------------------------------------------

    fn truncate_of(sql: &str) -> (Vec<String>, bool) {
        match parse_destructive(sql).into_iter().next() {
            Some(Destructive::Truncate { tables, cascade }) => (tables, cascade),
            other => panic!("expected a TRUNCATE, got {other:?} for {sql:?}"),
        }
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

    /// KNOWN GAP, pinned so a fix flips it deliberately rather than by
    /// accident. A comma with no space after it is valid SQL and this parser
    /// does not read it: `clean_ident` refuses `a,b` because the comma is
    /// interior rather than trailing, so the table list comes back empty and
    /// the statement is classified as nothing.
    ///
    /// The consequence is not a missing preview. `backup::pg_backup_targets`
    /// reads the same parse, so the command runs with NO pg_dump behind it:
    ///
    ///   TRUNCATE a, b   parsed, insurance planned
    ///   TRUNCATE a,b    not parsed, NO insurance
    ///
    /// The intent classifier still sees it (it matches on the text), so policy
    /// and the breaker still gate the command. It is only the safety net that
    /// is decided by whitespace, which is the same class as the v0.14 path bug
    /// in delete.rs: "path syntax must never decide whether a safety net
    /// exists". Here it is comma spacing.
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
    fn the_tokenizer_keeps_each_quote_kind_to_itself() {
        // A `"` inside single quotes is data, and a `'` inside double quotes
        // is data. Reading either as a delimiter re-splits the SQL that
        // follows it, and the statement the gate examines stops being the
        // statement that will run.
        assert_eq!(
            shell_tokens("psql -c 'it\"s fine'"),
            ["psql", "-c", "it\"s fine"]
        );
        assert_eq!(
            shell_tokens("psql -c \"it's fine\""),
            ["psql", "-c", "it's fine"]
        );
    }

    #[test]
    fn a_backslash_escapes_only_inside_double_quotes() {
        // Inside double quotes it protects the next character, so the string
        // does not end early. Outside them psql sees a literal backslash, and
        // consuming the next character there would drop it from the command.
        assert_eq!(
            shell_tokens("psql -c \"a\\\"b\""),
            ["psql", "-c", "a\"b"],
            "the escaped quote belongs to the string, not to its end"
        );
        assert_eq!(shell_tokens("psql a\\b"), ["psql", "a\\b"]);
    }

    #[test]
    fn a_psql_invocation_without_a_statement_has_nothing_to_preview() {
        // The options are walked to the end of the token list here, and the
        // bound on that walk is all that separates it from an index panic.
        assert!(preview_for("psql -d shop", std::path::Path::new("."), false).is_none());
        assert!(
            preview_for("psql -d shop -U app -tAX", std::path::Path::new("."), false).is_none()
        );
    }

    #[test]
    fn every_connection_parameter_survives_the_rebuild() {
        // The argv is rebuilt from an allowlist rather than filtered, so a
        // parameter missing from that list is one the preview silently
        // connects without: a port dropped here sends the catalog query to
        // 5432 and reports on whichever database answers there.
        let args = connection_args(&shell_tokens(
            "psql -h db.internal -p 5433 -U app -d shop -c \"TRUNCATE users\"",
        ));
        for pair in [
            ["-h", "db.internal"],
            ["-p", "5433"],
            ["-U", "app"],
            ["-d", "shop"],
        ] {
            assert!(
                args.windows(2).any(|w| w == pair),
                "{pair:?} must survive: {args:?}"
            );
        }
        // And the statement itself must not.
        assert!(!args.iter().any(|a| a.contains("TRUNCATE")), "{args:?}");
    }

    #[test]
    fn a_lone_dash_is_a_positional_not_a_flag_cluster() {
        // `-` on its own carries no flag letters. Treating it as a cluster
        // would silently drop it instead of letting it fall through to the
        // positional handling psql itself applies.
        let args = connection_args(&shell_tokens("psql -"));
        assert!(args.windows(2).any(|w| w == ["-d", "-"]), "{args:?}");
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

    #[test]
    fn thousands_are_grouped_at_every_boundary() {
        assert_eq!(group_thousands(0), "0");
        assert_eq!(group_thousands(999), "999");
        assert_eq!(group_thousands(1000), "1,000");
        assert_eq!(group_thousands(100), "100");
        assert_eq!(group_thousands(1234567), "1,234,567");
        assert_eq!(group_thousands(-1000), "-1,000");
    }

    #[test]
    fn a_row_count_that_was_never_analyzed_says_so() {
        // -1 is postgres saying "I have never counted", which is a different
        // fact from zero rows and must not be printed as one.
        let unknown = TableInfo {
            rows: -1,
            dependents: vec![],
        };
        assert_eq!(unknown.rows_display(), "unknown (never analyzed)");

        let counted = TableInfo {
            rows: 0,
            dependents: vec![],
        };
        assert_eq!(counted.rows_display(), "0");
    }

    // -----------------------------------------------------------------------
    // Introspection, against a stub psql.
    //
    // The stub is reached through `STUBS`, so nothing here touches the
    // process environment. It is the suite's stand-in program
    // (`testutil::stub_program`), so these run on Windows too (#59): there
    // the stub is `psql.exe`, the path the command names has backslashes, and
    // the spawn is CreateProcess's.
    // -----------------------------------------------------------------------

    /// The gate's own `psql` and `pg_dump` are the ones in `dir`, on this
    /// thread and until this is dropped.
    struct StubsIn;

    impl StubsIn {
        fn dir(dir: &std::path::Path) -> StubsIn {
            STUBS.with(|s| *s.borrow_mut() = Some(dir.to_path_buf()));
            StubsIn
        }
    }

    impl Drop for StubsIn {
        fn drop(&mut self) {
            STUBS.with(|s| *s.borrow_mut() = None);
        }
    }

    fn stub_psql(dir: &std::path::Path, body: &str, code: i32) -> std::path::PathBuf {
        stub_psql_full(dir, body, "", code)
    }

    /// A stub that can also speak on stderr, which is where real psql puts
    /// the reason for a non-zero exit.
    fn stub_psql_full(
        dir: &std::path::Path,
        stdout: &str,
        stderr: &str,
        code: i32,
    ) -> std::path::PathBuf {
        crate::testutil::stub_program(
            dir,
            "psql",
            &crate::testutil::StubScript {
                stdout,
                stderr,
                code,
                argv_to: None,
            },
        )
    }

    #[test]
    fn introspection_reads_the_row_count_and_the_dependents() {
        let tmp = TempTree::new("pg-introspect");
        let _stubs = StubsIn::dir(tmp.path());
        // SET lines and blanks are noise from the session setup, not data.
        let psql = stub_psql(tmp.path(), "SET\n\n120000\norders,invoices\n", 0);
        let command = format!("{} -d shop -c \"TRUNCATE users\"", psql.display());

        assert_eq!(
            fk_dependents(&command, "users"),
            ["orders", "invoices"],
            "the dependents decide what a CASCADE would also empty"
        );

        let p = preview_for(&command, std::path::Path::new("."), true)
            .expect("a truncate is previewable");
        assert!(
            p.lines.iter().any(|l| l.contains("120,000")),
            "the row estimate is the blast radius: {:?}",
            p.lines
        );
        assert!(
            p.lines
                .iter()
                .any(|l| l.contains("without CASCADE") && l.contains("orders")),
            "a truncate with dependents and no CASCADE will fail, and saying so \
             is the difference between a preview and a guess: {:?}",
            p.lines
        );
        assert!(
            !p.lines
                .iter()
                .any(|l| l.contains("static analysis only") || l.contains("not consulted")),
            "the database answered: {:?}",
            p.lines
        );

        // With CASCADE the dependents are emptied on purpose, so the warning
        // that the statement will FAIL without it must not appear.
        let with_cascade = format!("{} -d shop -c \"TRUNCATE users CASCADE\"", psql.display());
        let p = preview_for(&with_cascade, std::path::Path::new("."), true)
            .expect("a truncate is previewable");
        assert!(
            !p.lines.iter().any(|l| l.contains("without CASCADE")),
            "CASCADE was given: {:?}",
            p.lines
        );
    }

    #[test]
    fn an_empty_dependent_list_is_not_a_dependent() {
        let tmp = TempTree::new("pg-deps");
        let _stubs = StubsIn::dir(tmp.path());
        let psql = stub_psql(tmp.path(), "SET\n7\norders,,invoices\n", 0);
        let command = format!("{} -d shop -c \"TRUNCATE users\"", psql.display());

        assert_eq!(fk_dependents(&command, "users"), ["orders", "invoices"]);
    }

    #[test]
    fn a_database_that_refuses_degrades_to_static_analysis() {
        // Wrong table, no permission, database down: a quieter preview rather
        // than a missing one — and the footer carries psql's own words for
        // which of the three it was, instead of asserting "unreachable".
        let tmp = TempTree::new("pg-refused");
        let _stubs = StubsIn::dir(tmp.path());
        let psql = stub_psql_full(tmp.path(), "", "FATAL: no", 1);
        let command = format!("{} -d shop -c \"TRUNCATE users\"", psql.display());

        assert!(fk_dependents(&command, "users").is_empty());

        let p = preview_for(&command, std::path::Path::new("."), true)
            .expect("static analysis still applies");
        assert!(
            p.lines
                .iter()
                .any(|l| l.contains("psql exited 1: FATAL: no")),
            "{:?}",
            p.lines
        );
        assert!(
            p.lines.iter().any(|l| l.contains("static analysis only")),
            "{:?}",
            p.lines
        );
        assert!(
            !p.lines.iter().any(|l| l.contains("unreachable")),
            "a non-zero exit is not a claim about reachability: {:?}",
            p.lines
        );
        assert!(
            p.lines.iter().any(|l| l.contains("TRUNCATE users")),
            "{:?}",
            p.lines
        );
    }

    /// The forced `-w` means a child can never type the password a human
    /// typed. psql says so on stderr; the footer repeats it and names the
    /// remedy, because "unreachable" sent the reader to check the network.
    #[test]
    fn a_refused_password_is_reported_with_the_remedy() {
        let tmp = TempTree::new("pg-nopw");
        let _stubs = StubsIn::dir(tmp.path());
        let psql = stub_psql_full(
            tmp.path(),
            "",
            "psql: error: connection to server at localhost, port 5432 failed: fe_sendauth: no password supplied",
            2,
        );
        let command = format!("{} -d shop -c \"TRUNCATE users\"", psql.display());

        let p = preview_for(&command, std::path::Path::new("."), true)
            .expect("static analysis still applies");
        let footer = p
            .lines
            .iter()
            .find(|l| l.contains("live introspection failed"))
            .unwrap_or_else(|| panic!("no failure line: {:?}", p.lines));
        assert!(footer.contains("psql exited 2"), "{footer}");
        assert!(footer.contains("no password supplied"), "{footer}");
        assert!(footer.contains("PGPASSWORD"), "{footer}");
    }

    /// psql before 15 prints only the last result of a multi-statement `-c`
    /// string, so the dependents arrive where the count should be. The argv
    /// now avoids that shape; if a psql produces it anyway, the footer shows
    /// the line it could not read instead of blaming the database.
    #[test]
    fn an_answer_without_a_count_is_reported_as_unread() {
        let tmp = TempTree::new("pg-lastonly");
        let _stubs = StubsIn::dir(tmp.path());
        let psql = stub_psql(tmp.path(), "orders,invoices\n", 0);
        let command = format!("{} -d shop -c \"TRUNCATE users\"", psql.display());

        let p = preview_for(&command, std::path::Path::new("."), true)
            .expect("static analysis still applies");
        let footer = p
            .lines
            .iter()
            .find(|l| l.contains("live introspection failed"))
            .unwrap_or_else(|| panic!("no failure line: {:?}", p.lines));
        assert!(footer.contains("no row estimate was found"), "{footer}");
        assert!(footer.contains("orders,invoices"), "{footer}");
    }

    /// The catalog query is three `-c` flags, one statement each — the shape
    /// that prints every result on every psql version and makes the
    /// read-only SET govern the two SELECTs. Asserted on the argv the stub
    /// received, not on the SQL text, so a future "tidy-up" back into one
    /// string is caught here rather than on a psql 14 box.
    #[test]
    fn the_catalog_query_is_sent_as_three_separate_statements() {
        let tmp = TempTree::new("pg-argv");
        let _stubs = StubsIn::dir(tmp.path());
        let argv_file = tmp.path().join("argv");
        let psql = crate::testutil::stub_program(
            tmp.path(),
            "psql",
            &crate::testutil::StubScript {
                stdout: "SET\n7\n",
                stderr: "",
                code: 0,
                argv_to: Some(&argv_file),
            },
        );
        let command = format!("{} -d shop -c \"TRUNCATE users\"", psql.display());

        let p = preview_for(&command, std::path::Path::new("."), true)
            .expect("a truncate is previewable");
        assert!(
            p.lines
                .iter()
                .any(|l| l.contains("rows to erase (estimate) : 7")),
            "{:?}",
            p.lines
        );

        let argv = std::fs::read_to_string(&argv_file).expect("the stub recorded its argv");
        let argv: Vec<&str> = argv.lines().collect();
        let statements: Vec<&str> = argv
            .windows(2)
            .filter(|w| w[0] == "-c")
            .map(|w| w[1])
            .collect();
        assert_eq!(statements.len(), 3, "{argv:?}");
        assert!(
            statements[0].starts_with("SET default_transaction_read_only"),
            "{argv:?}"
        );
        assert!(statements[1].contains("reltuples"), "{argv:?}");
        assert!(statements[2].contains("pg_constraint"), "{argv:?}");
        for s in &statements {
            assert_eq!(
                s.matches(';').count(),
                1,
                "one statement per flag, or psql < 15 prints only the last: {s}"
            );
        }
        assert!(
            argv.windows(2).any(|w| w == ["-v", "ON_ERROR_STOP=1"]),
            "a failing middle statement must end the run non-zero: {argv:?}"
        );
        assert!(
            argv.contains(&"-w"),
            "the preview must never prompt: {argv:?}"
        );
    }

    /// A denied command never spawns (v0.14.2). The footer used to call that
    /// "database unreachable" — a claim about a database nobody asked.
    #[test]
    fn a_denied_command_says_the_database_was_not_consulted() {
        let p = preview_for(
            "psql -d shop -c \"DROP TABLE users\"",
            std::path::Path::new("."),
            false,
        )
        .expect("static analysis still applies");
        let footer = p.lines.last().expect("a footer");
        assert!(footer.contains("not consulted"), "{footer}");
        assert!(footer.contains("denied"), "{footer}");
        assert!(!footer.contains("unreachable"), "{footer}");
    }

    /// A filtered DELETE has no cheap estimate, so the live tier is never
    /// asked — the first sighting of the old footer on a reachable database
    /// was exactly this shape. Live is on, and nothing may be spawned: there
    /// is no psql at the path this command names.
    #[test]
    fn a_filtered_delete_says_the_database_was_not_consulted() {
        let p = preview_for(
            "/nonexistent/bin/psql -d shop -c \"DELETE FROM users WHERE id < 5\"",
            std::path::Path::new("."),
            true,
        )
        .expect("static analysis still applies");
        assert!(
            p.lines
                .iter()
                .any(|l| l.contains("cannot estimate cheaply")),
            "{:?}",
            p.lines
        );
        let footer = p.lines.last().expect("a footer");
        assert!(footer.contains("not consulted"), "{footer}");
        assert!(
            footer.contains("no statement here has a cheap row estimate"),
            "{footer}"
        );
        assert!(!footer.contains("unreachable"), "{footer}");
    }

    /// A psql that cannot be started, because the hook process has none on
    /// its PATH, is named as such. This runs on every platform: nothing is
    /// executed, because nothing can be.
    #[test]
    fn a_psql_that_cannot_be_started_is_named() {
        let tmp = TempTree::new("pg-none");
        let _stubs = StubsIn::dir(tmp.path());
        let p = preview_for(
            "/nonexistent/bin/psql -d shop -c \"TRUNCATE users\"",
            std::path::Path::new("."),
            true,
        )
        .expect("static analysis still applies");
        let footer = p
            .lines
            .iter()
            .find(|l| l.contains("live introspection failed"))
            .unwrap_or_else(|| panic!("no failure line: {:?}", p.lines));
        assert!(footer.contains("could not start psql"), "{footer}");
        assert!(
            p.lines.iter().any(|l| l.contains("static analysis only")),
            "{:?}",
            p.lines
        );
    }

    #[test]
    fn a_client_that_is_not_psql_is_not_previewed() {
        assert!(preview_for(
            "mysql -e \"DROP TABLE users\"",
            std::path::Path::new("."),
            false
        )
        .is_none());
        assert!(preview_for(
            "psqlx -c \"DROP TABLE users\"",
            std::path::Path::new("."),
            false
        )
        .is_none());
        // `ends_with("psql")` let this one through; the stem test does not.
        assert!(preview_for(
            "evilpsql -c \"DROP TABLE users\"",
            std::path::Path::new("."),
            false
        )
        .is_none());
        // An absolute path to the real client still is one.
        assert!(preview_for(
            "/usr/bin/psql -c \"DROP TABLE users\"",
            std::path::Path::new("."),
            false
        )
        .is_some());
        // And so is the Windows binary, which `ends_with("psql")` rejected —
        // no Windows install was ever previewed.
        assert!(preview_for(
            "psql.exe -c \"DROP TABLE users\"",
            std::path::Path::new("."),
            false
        )
        .is_some());
        assert!(preview_for(
            r#"C:\pg\16\bin\psql.exe -c "DROP TABLE users""#,
            std::path::Path::new("."),
            false
        )
        .is_some());
    }
}
