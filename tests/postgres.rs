//! What SQL takes from a real Postgres, what the hook copies of it first,
//! and what `rollback` puts back.
//!
//! Which rows a deletion reaches is the server's to say: its partitions, its
//! foreign keys, its views. No stand-in for `psql` knows, so this asks a
//! server, and runs where one is given:
//!
//! ```sh
//! TERMAXA_TEST_POSTGRES=postgres://postgres:secret@localhost:5432/postgres \
//!     cargo test --test postgres
//! ```
//!
//! The role has to be allowed to make a database. Each case gets one of its
//! own, dropped when it ends. Without the variable nothing is run, and CI has
//! a job that sets it.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};

/// Tables that point at each other every way a deletion follows, and two
/// that are more than one table.
const SHOP: &str = r#"
CREATE TABLE users (id serial PRIMARY KEY, name text UNIQUE);
INSERT INTO users (name) VALUES ('ann'), ('bob'), ('cy');
CREATE TABLE sessions (id int PRIMARY KEY, u int REFERENCES users ON DELETE CASCADE);
INSERT INTO sessions VALUES (100, 1), (200, 2);
CREATE TABLE notes (id int PRIMARY KEY, u int REFERENCES users ON DELETE SET NULL);
INSERT INTO notes VALUES (7, 1), (8, 2);
CREATE TABLE "User" (id int PRIMARY KEY, "the name" text);
INSERT INTO "User" VALUES (11, 'A'), (12, NULL);
CREATE TABLE tree (id int PRIMARY KEY, up int REFERENCES tree ON DELETE CASCADE);
INSERT INTO tree VALUES (1, NULL), (2, 1), (3, 2);
CREATE TABLE one (id int PRIMARY KEY, two int);
CREATE TABLE two (id int PRIMARY KEY, one int REFERENCES one ON DELETE CASCADE);
INSERT INTO one VALUES (1, 2);
INSERT INTO two VALUES (2, 1);
ALTER TABLE one ADD FOREIGN KEY (two) REFERENCES two ON DELETE CASCADE;
CREATE TABLE events (id int, at date) PARTITION BY RANGE (at);
CREATE TABLE events_24 PARTITION OF events FOR VALUES FROM ('2024-01-01') TO ('2025-01-01');
CREATE TABLE events_25 PARTITION OF events FOR VALUES FROM ('2025-01-01') TO ('2026-01-01');
INSERT INTO events VALUES (1, '2024-05-05'), (2, '2025-05-05');
CREATE TABLE animals (name text);
CREATE TABLE cats (lives int) INHERITS (animals);
INSERT INTO animals VALUES ('cow'), ('cow');
INSERT INTO cats VALUES ('tom', 9);
CREATE TABLE odd (t text, a text[], b bytea, j jsonb, g int GENERATED ALWAYS AS (1) STORED);
INSERT INTO odd VALUES (E'tab\there\\n', '{x,"y z",NULL}', '\xdeadbeef', '{"k": [1, "é"]}'),
                       (E'\\.', NULL, NULL, NULL), (NULL, '{}', '', 'null');
CREATE VIEW named AS SELECT id, name FROM users;
CREATE SCHEMA crm;
CREATE TABLE crm.users (id int PRIMARY KEY);
INSERT INTO crm.users VALUES (71), (72);
CREATE TABLE crm.only_here (i int);
INSERT INTO crm.only_here VALUES (1);
"#;

/// Every row of every table, every view, every constraint.
const EVERYTHING: &str = r#"
SELECT coalesce(string_agg(line, E'\n' ORDER BY line), '') FROM (
  SELECT format('%I.%I: %s', schemaname, tablename, (xpath('//t/text()', query_to_xml(
    format('SELECT coalesce(string_agg(x::text, '' '' ORDER BY x::text), '''') AS t FROM ONLY %I.%I x',
      schemaname, tablename), true, true, '')))[1]) AS line
  FROM pg_tables WHERE schemaname IN ('public', 'crm')
  UNION ALL
  SELECT format('view %s: %s', viewname, definition) FROM pg_views WHERE schemaname = 'public'
  UNION ALL
  SELECT format('%s on %s: %s', conname, conrelid::regclass, pg_get_constraintdef(oid))
  FROM pg_constraint WHERE connamespace IN (SELECT oid FROM pg_namespace WHERE nspname IN ('public', 'crm'))
) lines"#;

struct Shop {
    root: PathBuf,
    proj: PathBuf,
    server: String,
    /// The connection to this shop's own database.
    url: String,
    database: String,
}

impl Drop for Shop {
    fn drop(&mut self) {
        let _ = self.sql(
            &self.server,
            &format!("DROP DATABASE IF EXISTS {}", self.database),
        );
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Shop {
    /// `None` where no server is given.
    fn new(tag: &str) -> Option<Self> {
        let server = std::env::var("TERMAXA_TEST_POSTGRES").ok()?;
        let database = format!("termaxa_test_{tag}_{}", std::process::id());
        let (before, _) = server.rsplit_once('/').expect("a URL with a database");
        let url = format!("{before}/{database}");
        let root = std::env::temp_dir().join(format!("termaxa-pg-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let proj = root.join("proj");
        for dir in [root.join("home"), root.join("user"), proj.join(".termaxa")] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(
            proj.join(".termaxa").join("policy.yaml"),
            "version: 1\nmode: observe\ndefault: ask\nrules:\n  - match: \"mkfs*\"\n    \
             action: deny\n    floor: true\n",
        )
        .unwrap();
        let shop = Self {
            root,
            proj,
            server,
            url,
            database,
        };
        shop.termaxa(&["accept"], "");
        shop.open();
        Some(shop)
    }

    /// The database as it is before a case.
    fn open(&self) {
        let name = &self.database;
        self.sql(&self.server, &format!("DROP DATABASE IF EXISTS {name}"))
            .unwrap();
        self.sql(&self.server, &format!("CREATE DATABASE {name}"))
            .unwrap();
        self.sql(&self.url, SHOP).unwrap();
    }

    fn sql(&self, url: &str, sql: &str) -> Result<String, String> {
        let args = [
            url,
            "-X",
            "-q",
            "-A",
            "-t",
            "-v",
            "ON_ERROR_STOP=1",
            "-f",
            "-",
        ];
        let (ok, stdout, stderr) = self.run(self.command("psql").args(args), sql);
        ok.then(|| stdout.trim().to_string()).ok_or(stderr)
    }

    fn everything(&self) -> String {
        self.sql(&self.url, EVERYTHING).unwrap()
    }

    fn command(&self, program: &str) -> Command {
        let mut c = Command::new(program);
        c.current_dir(&self.proj)
            .env("HOME", self.root.join("user"))
            .env("TERMAXA_HOME", self.root.join("home"))
            .env("SHOP", &self.url)
            .env("NO_COLOR", "1");
        c
    }

    fn run(&self, c: &mut Command, input: &str) -> (bool, String, String) {
        let mut child = c
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the program must be on PATH");
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        let out = child.wait_with_output().unwrap();
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        (out.status.success(), text(&out.stdout), text(&out.stderr))
    }

    fn termaxa(&self, args: &[&str], input: &str) -> (bool, String, String) {
        let mut c = self.command(env!("CARGO_BIN_EXE_termaxa"));
        self.run(c.args(args), input)
    }

    /// Ask the hook, run the line where it is let through, and say which
    /// backup it left. A line that is held is not run.
    fn lose(&self, line: &str) -> Result<Option<String>, String> {
        let before = self.backups();
        let payload = serde_json::json!({
            "session_id": line, "hook_event_name": "PreToolUse", "tool_name": "Bash",
            "tool_use_id": "t", "cwd": self.proj.display().to_string(),
            "tool_input": { "command": line },
        });
        let (_, said, _) = self.termaxa(&["hook"], &payload.to_string());
        let answer: serde_json::Value = serde_json::from_str(&said).unwrap_or_default();
        let answer = &answer["hookSpecificOutput"];
        if answer["permissionDecision"] == "deny" {
            return Err(answer["permissionDecisionReason"].to_string());
        }
        let (ok, _, stderr) = self.run(self.command("bash").args(["-c", line]), "");
        assert!(ok, "{line}: {stderr}");
        let mut new = self.backups();
        new.retain(|b| !before.contains(b));
        assert!(new.len() < 2, "{line}: one line, one backup: {new:?}");
        Ok(new.pop())
    }

    fn backups(&self) -> Vec<String> {
        let (_, listed, _) = self.termaxa(&["backups"], "");
        let ids = listed.lines().filter(|l| l.starts_with("b-"));
        ids.filter_map(|l| l.split_whitespace().next().map(String::from))
            .collect()
    }

    fn rollback(&self, id: &str) -> Result<String, String> {
        let (ok, stdout, stderr) = self.termaxa(&["rollback", id], "y\n");
        ok.then_some(stdout).ok_or(stderr)
    }
}

/// Whatever a statement reaches, by its own words or by the server's, is
/// back as it was: rows, columns set to null, tables, views, constraints.
#[test]
fn what_sql_takes_is_back_as_it_was() {
    let Some(shop) = Shop::new("back") else {
        eprintln!("TERMAXA_TEST_POSTGRES is not set: nothing was run");
        return;
    };
    let sql = [
        "DELETE FROM users WHERE id = 1",
        "DELETE FROM users",
        "TRUNCATE users CASCADE",
        "TRUNCATE users, sessions, notes RESTART IDENTITY",
        "DELETE FROM \"User\" WHERE id = 11",
        "TRUNCATE \"User\"",
        "DELETE FROM public.\"User\"",
        "DELETE FROM named WHERE id = 2",
        "DELETE FROM tree WHERE id = 1",
        "DELETE FROM one",
        "DELETE FROM events WHERE id = 1",
        "TRUNCATE events",
        "TRUNCATE events_24",
        "DELETE FROM animals",
        "DELETE FROM ONLY animals",
        "TRUNCATE odd",
        "/* tidy */ DELETE FROM users -- all of them",
        "WITH gone AS (DELETE FROM sessions RETURNING *) SELECT count(*) FROM gone",
        "EXPLAIN ANALYZE DELETE FROM sessions",
        "DO $$ BEGIN DELETE FROM sessions; END $$",
        "SET search_path TO crm; DELETE FROM users",
        "SET search_path TO crm; TRUNCATE only_here",
        "DROP TABLE users CASCADE",
        "DROP TABLE sessions, notes",
        "DROP TABLE IF EXISTS nothere, \"User\"",
        "DROP TABLE events",
        "DROP TABLE animals CASCADE",
        "DROP TABLE odd",
        "DROP TABLE one CASCADE",
        "DROP SCHEMA crm CASCADE",
        "DROP SCHEMA public CASCADE",
        "DROP SCHEMA public CASCADE; CREATE SCHEMA public",
        "DELETE FROM sessions; DROP TABLE users CASCADE",
    ];
    let mut lines: Vec<String> = sql
        .iter()
        .map(|sql| format!("psql \"$SHOP\" -v ON_ERROR_STOP=1 -c '{sql}'"))
        .collect();
    lines.extend(
        [
            "psql \"$SHOP\" <<'SQL'\nBEGIN;\nDELETE FROM users;\nCOMMIT;\nSQL",
            "echo 'DELETE FROM sessions' | psql \"$SHOP\"",
            "echo 'TRUNCATE odd;' > wipe.sql && psql \"$SHOP\" -f wipe.sql",
            "psql \"$SHOP\" -c 'TRUNCATE odd' && psql \"$SHOP\" -c 'DROP TABLE users CASCADE'",
        ]
        .map(String::from),
    );
    let mut wrong = Vec::new();
    for line in &lines {
        shop.open();
        let before = shop.everything();
        let id = match shop.lose(line) {
            Ok(Some(id)) => id,
            other => {
                wrong.push(format!("{line}: {other:?}"));
                continue;
            }
        };
        assert_ne!(shop.everything(), before, "{line}: it takes something");
        let said = shop.rollback(&id);
        let after = shop.everything();
        if said.is_err() || after != before {
            let missing: Vec<&str> = before.lines().filter(|l| !after.contains(l)).collect();
            wrong.push(format!("{line}: {said:?}\n  not back: {missing:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A line that takes nothing leaves no backup and is not held.
#[test]
fn what_is_not_there_has_no_copy_and_holds_nothing() {
    let Some(shop) = Shop::new("none") else {
        return;
    };
    for sql in [
        "DROP TABLE IF EXISTS nothere",
        "CREATE TABLE new (i int); DROP TABLE new",
        "SELECT 1",
        "EXPLAIN DELETE FROM users",
    ] {
        let line = format!("psql \"$SHOP\" -c '{sql}'");
        assert_eq!(shop.lose(&line), Ok(None), "{line}");
    }
    let held = shop
        .lose("psql \"$SHOP\" -c 'DROP OWNED BY CURRENT_USER'")
        .unwrap_err();
    assert!(held.contains("no copy could be made"), "{held}");
}

/// What was made since is not lost to a rollback: rows keep their keys, a
/// table is kept before it is replaced, and what points at it or stands on it
/// does not stop it.
#[test]
fn what_was_made_since_is_kept() {
    let Some(shop) = Shop::new("since") else {
        return;
    };
    let rows = |table: &str| {
        let sql =
            format!("SELECT string_agg({table}::text, ' ' ORDER BY {table}::text) FROM {table}");
        shop.sql(&shop.url, &sql).unwrap()
    };
    let then = |sql: &str| shop.sql(&shop.url, sql).unwrap();

    let id = shop
        .lose("psql \"$SHOP\" -c 'DELETE FROM users WHERE id = 1'")
        .unwrap()
        .unwrap();
    then("INSERT INTO users VALUES (1, 'new'); UPDATE notes SET u = 3 WHERE id = 8");
    shop.rollback(&id).unwrap();
    assert_eq!(rows("users"), "(1,new) (2,bob) (3,cy)");
    assert_eq!(rows("notes"), "(7,1) (8,3)");
    assert_eq!(rows("sessions"), "(100,1) (200,2)");

    shop.open();
    let id = shop
        .lose("psql \"$SHOP\" -c 'DROP TABLE users CASCADE'")
        .unwrap()
        .unwrap();
    then(
        "CREATE TABLE users (id int PRIMARY KEY, name text); INSERT INTO users VALUES (5, 'since');
         ALTER TABLE sessions ADD CONSTRAINT mine FOREIGN KEY (u) REFERENCES users NOT VALID;
         CREATE VIEW fresh AS SELECT name FROM users",
    );
    let since = shop.everything();
    shop.rollback(&id).unwrap();
    assert_eq!(rows("users"), "(1,ann) (2,bob) (3,cy)");
    assert_eq!(rows("fresh"), "(ann) (bob) (cy)");
    // And what stood there is a backup of its own.
    let kept = shop.backups().pop().unwrap();
    assert_ne!(kept, id);
    shop.rollback(&kept).unwrap();
    assert_eq!(rows("users"), "(5,since)");
    let now = shop.everything();
    for line in since.lines().filter(|l| l.contains("mine on sessions")) {
        let line = line.trim_end_matches(" NOT VALID");
        assert!(now.contains(line), "{line}\n{now}");
    }
}
