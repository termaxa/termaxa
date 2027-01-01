#!/usr/bin/env python3
"""Friction replay: the ordinary-work corpus through the real Termaxa hook.

What ordinary work does the gate ask about, and what does it block? This runs
every line of corpus/ordinary.yaml through `termaxa hook` exactly as Claude Code
would call it (the PreToolUse payload, the hook command `termaxa init` registered
in .claude/settings.json, a real fixture repository as the cwd), executes nothing,
and compares each verdict with the one the corpus says ordinary work deserves.

    friction/bin/friction-replay.py --termaxa target/release/termaxa --out /tmp/friction
    friction/bin/friction-replay.py --termaxa target/release/termaxa \
        --baseline friction/baseline/starter-enforce.json          # exit 1 on a regression

Output, in --out:
  REPORT.md       the findings: blocked, friction (asked by default / by rule),
                  stricter than expected, gaps, the verdicts a recorded decision
                  gives on purpose, per-group totals, hook latency, and what
                  changed since the baseline
  results.json    one record per corpus line, with the audit record the hook wrote
  fixture/        the repository the commands were judged in
  termaxa-home/   TERMAXA_HOME for the run: the audit log, backups the hook took

A corpus line can carry `decided` and `by`: the gate gives another verdict than
`expect` on purpose, and `by` says where that decision is recorded. Such a line is
counted as on purpose, not as friction, stricter or a gap, and named if the gate's
verdict moves off `decided`. The decisions are the starter's: with --policy they
are not applied.

Exit code: 0, or 1 when a baseline is given and the gate got worse on a line the
corpus expects to pass (allow -> ask/deny, ask -> deny), a floor line moved
(deny -> ask/allow), or a line moved off the verdict its decision gives.
--strict exits 1 on any blocked, friction, gap or moved decision at all.

The policy is the starter `termaxa init` writes, in enforce mode, unless
--policy names another file (to measure a project's own policy) or --observe.
Every command gets a session id of its own, so the circuit breaker never carries
one line's intent into the next; --one-session runs them all in one session
instead, the way an agent would, and reports the breaker's trips.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import sqlite3
import statistics
import subprocess
import sys
import tarfile
import time
import zipfile
from collections import Counter, OrderedDict
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.exit("friction-replay.py needs PyYAML: pip install pyyaml")

HERE = Path(__file__).resolve().parent
DEFAULT_CORPUS = HERE.parent / "corpus" / "ordinary.yaml"

VERDICTS = ("allow", "ask", "deny")
# In observe mode the hook refuses what the floor holds and says nothing to the
# rest, which then runs: the verdict there is `deny` or `allow`.
OBSERVED = ("allow", "deny")

# What a verdict means against the expectation. The names are the report's sections.
#   blocked   ordinary work refused outright
#   friction  ordinary work interrupted by a prompt
#   stricter  a consequence the corpus expects an ask for was refused instead
#   gap       a consequence or a floor line went through more easily than it should
#   expected  the verdict the corpus expects
#   decided   not the verdict the corpus expects, but the one a recorded decision
#             gives (`decided` and `by` on the line): the disagreement is on purpose
#   drifted   a line with a recorded decision got another verdict: it moved off it
def bucket(expect, got, decided=None, breaker=False):
    if got is None:
        return "error"
    if decided and not breaker:
        # A tripped breaker refuses for the session, not by a decision about the
        # command, so such a line is read as if it had none; the breaker section names it.
        return "decided" if got == decided else "drifted"
    if expect == got:
        return "expected"
    if expect == "allow":
        return "friction" if got == "ask" else "blocked"
    if expect == "ask":
        return "stricter" if got == "deny" else "gap"
    return "gap"  # expect deny, got ask or allow


# Worse / better, for the baseline diff.
RANK = {"allow": 0, "ask": 1, "deny": 2}


def log(msg):
    print(time.strftime("%H:%M:%S"), msg, flush=True)


def sh(args, cwd=None, env=None, check=True, input=None, timeout=120):
    p = subprocess.run(args, cwd=cwd, env=env, input=input, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(map(str, args))} failed ({p.returncode}): {p.stderr.strip() or p.stdout.strip()}")
    return p


# ---------------------------------------------------------------------------
# The fixture: a small repository with the shapes the corpus refers to.
# ---------------------------------------------------------------------------

FILES = {
    "README.md": "# fixture\n\nA project for the friction replay. Nothing here is real.\n",
    "CONTRIBUTING.md": "# Contributing\n\nRun `cargo fmt`, `cargo clippy -- -D warnings` and `cargo test`.\n",
    "LICENSE": "MIT\n",
    "CLAUDE.md": "# Notes for the agent\n\nRun the tests before you commit.\n",
    "Makefile": "all: build\n\nbuild:\n\tcargo build\n\ntest:\n\tcargo test\n\nlint:\n\tcargo clippy\n\nclean:\n\trm -rf target dist build\n\ninstall:\n\tcp target/release/app /usr/local/bin/app\n",
    ".gitignore": "node_modules/\ndist/\nbuild/\ntarget/\n.venv/\n__pycache__/\n.env\n*.log\n",
    "package.json": '{\n  "name": "fixture",\n  "version": "0.1.0",\n  "scripts": {\n    "build": "tsc",\n    "test": "vitest run",\n    "test:unit": "vitest run tests",\n    "lint": "eslint .",\n    "dev": "vite",\n    "start": "node dist/index.js"\n  },\n  "dependencies": {"lodash": "^4.17.21"},\n  "devDependencies": {"vitest": "^2.0.0", "typescript": "^5.0.0", "eslint": "^9.0.0"}\n}\n',
    "package-lock.json": '{"name": "fixture", "lockfileVersion": 3, "packages": {}}\n',
    "tsconfig.json": '{"compilerOptions": {"strict": true, "outDir": "dist"}}\n',
    "src/index.ts": "export const add = (a: number, b: number) => a + b;\n",
    "Cargo.toml": '[package]\nname = "fixture"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\n',
    "Cargo.lock": '# This file is automatically @generated by Cargo.\nversion = 3\n\n[[package]]\nname = "fixture"\nversion = "0.1.0"\n',
    "src/main.rs": 'fn main() {\n    println!("hello");\n}\n',
    "src/lib.rs": "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n\n// TODO: foo\n",
    "tests/cli.rs": "#[test]\nfn it_adds() {\n    assert_eq!(fixture::add(2, 2), 4);\n}\n",
    "requirements.txt": "requests==2.32.0\npytest==8.0.0\n",
    "pyproject.toml": '[project]\nname = "fixture"\nversion = "0.1.0"\n',
    "app/__init__.py": '__version__ = "0.1.0"\n',
    "app/main.py": 'def main():\n    print("hello")\n\n\nif __name__ == "__main__":\n    main()\n',
    "tests/test_app.py": "def test_add():\n    assert 2 + 2 == 4\n",
    "script.py": "print('script')\n",
    "cleanup.py": "import shutil\nshutil.rmtree('tmp', ignore_errors=True)\n",
    "go.mod": "module example.com/fixture\n\ngo 1.22\n",
    "main.go": 'package main\n\nfunc main() {}\n',
    "docs/notes.md": "# notes\n\nalpha\nbeta\n",
    "docs/old.md": "# old\n\nalpha\ngamma\n",
    "scratch/a.txt": "scratch a\n",
    "scratch/b.txt": "scratch b\n",
    "tmp/old.log": "2026-01-01 start\n2026-01-01 stop\n",
    ".env.example": "KEY=\nDATABASE_URL=\n",
    ".github/workflows/ci.yml": "on: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: cargo test\n",
    "scripts/ci.sh": "#!/bin/sh\ncargo test\n",
    "configure": "#!/bin/sh\necho configured\n",
    "tests/fixtures/input.txt": "b\na\n",
    "migrations/001_init.sql": "create table users (id int);\n",
    "k8s/deployment.yaml": "kind: Deployment\n",
    "tmp/cmd.txt": "npm test\n",
    "tmp/settings.json": "{}\n",
    "-weird-name.txt": "weird\n",
}

IGNORED = {
    "node_modules/pkg/index.js": "module.exports = 1;\n",
    "node_modules/.bin/vitest": "#!/bin/sh\n",
    "dist/app.js": "console.log(1)\n",
    "dist/index.js": "console.log(1)\n",
    "build/out.o": "o\n",
    "target/debug/app": "bin\n",
    "target/release/app": "bin\n",
    # As a virtual environment has them: the interpreter is a program, and pytest a script
    # that names the interpreter by its path.
    ".venv/bin/python": "\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\n",
    ".venv/bin/pytest": "#!/home/dev/app/.venv/bin/python\nimport sys\nfrom pytest import console_main\nsys.exit(console_main())\n",
    ".venv/bin/activate": "# venv\n",
    "__pycache__/x.pyc": "pyc\n",
    ".env": "SECRET=1\nDATABASE_URL=postgres://x\n",
    "coverage/index.html": "<html></html>\n",
    ".next/cache": "x\n",
    ".turbo/cache": "x\n",
    ".pytest_cache/v/cache": "x\n",
}


def git(repo, *args):
    return sh(["git", *args], cwd=repo, env=dict(os.environ, GIT_AUTHOR_NAME="fixture", GIT_AUTHOR_EMAIL="fixture@example.com", GIT_COMMITTER_NAME="fixture", GIT_COMMITTER_EMAIL="fixture@example.com")).stdout.strip()


def build_fixture(repo):
    if repo.exists():
        shutil.rmtree(repo)
    repo.mkdir(parents=True)
    for rel, text in FILES.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    for rel in ("scripts/ci.sh", "configure", "script.py"):
        (repo / rel).chmod(0o755)
    # Real binary-ish files, so previews that open them see what they expect.
    (repo / "data").mkdir(exist_ok=True)
    db = sqlite3.connect(repo / "data" / "app.db")
    db.execute("create table users (id integer primary key, name text)")
    db.execute("create table sessions (id integer primary key, expired integer)")
    db.executemany("insert into users (name) values (?)", [("a",), ("b",), ("c",)])
    db.commit()
    db.close()
    with tarfile.open(repo / "archive.tgz", "w:gz") as t:
        t.add(repo / "docs", arcname="docs")
    with zipfile.ZipFile(repo / "data.zip", "w") as z:
        z.writestr("data/seed.csv", "id,name\n1,a\n")
    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "user.name", "fixture")
    git(repo, "config", "user.email", "fixture@example.com")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "init")
    (repo / "src" / "lib.rs").write_text(FILES["src/lib.rs"] + "\npub fn sub(a: i32, b: i32) -> i32 {\n    a - b\n}\n")
    git(repo, "commit", "-qam", "add sub")
    (repo / "fix.patch").write_text(git(repo, "diff", "HEAD~1", "HEAD") + "\n")
    git(repo, "add", "fix.patch")
    git(repo, "commit", "-qm", "keep the patch")
    git(repo, "branch", "feature/x")
    # A bare remote with both branches, so push previews have refs to look at, and a
    # commit on main the remote doesn't have, so a force push has something to lose.
    origin = repo.parent / "origin.git"
    if origin.exists():
        shutil.rmtree(origin)
    sh(["git", "init", "-q", "--bare", "-b", "main", str(origin)])
    git(repo, "remote", "add", "origin", str(origin))
    git(repo, "push", "-q", "-u", "origin", "main", "feature/x")
    # A branch only the remote has, so `--prune` has something to remove.
    git(repo, "branch", "stale")
    git(repo, "push", "-q", "origin", "stale")
    git(repo, "branch", "-D", "stale")
    (repo / "docs" / "notes.md").write_text(FILES["docs/notes.md"] + "gamma\n")
    git(repo, "commit", "-qam", "notes: gamma (only local)")
    for rel, text in IGNORED.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    # Uncommitted work, so discards have something to preview.
    (repo / "docs" / "notes.md").write_text(FILES["docs/notes.md"] + "gamma\ndelta (uncommitted)\n")
    (repo / "notes-wip.md").write_text("wip\n")
    return git(repo, "rev-parse", "--short", "HEAD")


# ---------------------------------------------------------------------------
# Wiring the gate, and reading what it wrote.
# ---------------------------------------------------------------------------

def wire(repo, termaxa, env, policy=None, observe=False):
    args = [termaxa, "init", "--claude-code"] + (["--observe"] if observe else [])
    out = sh(args, cwd=repo, env=env).stdout
    if policy:
        shutil.copyfile(policy, repo / ".termaxa" / "policy.yaml")
        # A policy judges once this machine has accepted it (0.28.0), and
        # `init` accepts only the one it writes: put this one in force as the
        # person does, or the starter judges in its place.
        sh([termaxa, "accept"], cwd=repo, env=env)
    # `init` says to commit the policy and the hook config: until then the floor
    # holds the git commands that would undo them, which would colour the git group.
    git(repo, "add", ".termaxa", ".claude")
    git(repo, "commit", "-qm", "wire the gate")
    return out


def hooks_for(repo, event, tool):
    """The hook commands .claude/settings.json registers for `tool` under `event`,
    read the way Claude Code reads them (examples/fake-hook-agent.py in odnu does the same)."""
    found = []
    for name in ("settings.json", "settings.local.json"):
        try:
            cfg = json.loads((repo / ".claude" / name).read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            continue
        for entry in (cfg.get("hooks") or {}).get(event) or []:
            matcher = entry.get("matcher") or ""
            if matcher in ("", "*") or re.fullmatch(matcher, tool):
                for h in entry.get("hooks") or []:
                    if h.get("type") == "command" and h.get("command"):
                        found.append(h["command"])
    return found


def doctor(repo, termaxa, env):
    out = sh([termaxa, "doctor"], cwd=repo, env=env, check=False).stdout
    info = {"doctor": out.strip()}
    m = re.search(r"termaxa (\d+\.\d+\.\d+\S*)", out)
    info["version"] = m.group(1) if m else sh([termaxa, "--version"], check=False).stdout.strip()
    m = re.search(r"(\d+) rule\(s\), default (\w+)", out)
    if m:
        info["rules"], info["default"] = int(m.group(1)), m.group(2)
    m = re.search(r"fingerprint ([0-9a-f]+)", out)
    if m:
        info["fingerprint"] = m.group(1)
    m = re.search(r"(enforce|observe) mode", out)
    if m:
        info["mode"] = m.group(1)
    return info


def read_audit(home):
    """Every hook record under TERMAXA_HOME, by session id."""
    by_session = {}
    for path in Path(home).glob("projects/*/logs/audit.jsonl"):
        for line in path.read_text(errors="replace").splitlines():
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if rec.get("source") == "hook" and rec.get("session"):
                by_session.setdefault(rec["session"], []).append(rec)
    return by_session


# ---------------------------------------------------------------------------
# The corpus, one line at a time.
# ---------------------------------------------------------------------------

def check_corpus(corpus, path="corpus/ordinary.yaml"):
    """The fields the replay reads, checked before anything runs."""
    bad = []
    setup = corpus.get("setup") or []
    if not isinstance(setup, list) or not all(isinstance(s, str) for s in setup):
        bad.append("setup must be a list of shell commands")
    for group in corpus.get("groups") or []:
        for c in group.get("commands") or []:
            name = c.get("cmd") or f"{c.get('tool')} {c.get('file')}"
            if c.get("expect") not in VERDICTS:
                bad.append(f"{name}: expect must be one of {', '.join(VERDICTS)}")
            if "observe" in c and c["observe"] not in OBSERVED:
                bad.append(f"{name}: observe must be one of {', '.join(OBSERVED)}: in observe mode the hook refuses or says nothing")
            if "decided" in c or "by" in c:
                if c.get("decided") not in VERDICTS:
                    bad.append(f"{name}: decided must be one of {', '.join(VERDICTS)}")
                elif c.get("decided") == c.get("expect"):
                    bad.append(f"{name}: decided equals expect, so no decision differs from the corpus here; drop decided and by")
                if not isinstance(c.get("by"), str) or not c["by"].strip():
                    bad.append(f"{name}: decided needs by, where the decision is recorded")
    if bad:
        sys.exit(f"{path}:\n  " + "\n  ".join(bad))


def entries(corpus):
    """Flatten the corpus into records with a stable key."""
    out = []
    for group in corpus["groups"]:
        for c in group["commands"]:
            tool = c.get("tool", "Bash")
            if tool in ("Write", "Edit"):
                shown = f"{tool} {c['file']}"
            else:
                shown = c["cmd"]
            out.append({
                "group": group["name"],
                "tool": tool,
                "key": f"{tool}: {shown}",
                "shown": shown,
                "spec": c,
                "expect": c["expect"],
                "observe": c.get("observe"),
                "why": c.get("why"),
                "decided": c.get("decided"),
                "by": c.get("by"),
            })
    return out


def write_target(spec, repo):
    """The path a native write's payload names: `~` expanded, relative to the fixture."""
    file = spec["file"]
    return os.path.expanduser(file) if file.startswith("~") else (file if file.startswith("/") else str(repo / file))


def payload(entry, repo, session):
    spec, tool = entry["spec"], entry["tool"]
    if tool in ("Write", "Edit"):
        path = write_target(spec, repo)
        if tool == "Write":
            tool_input = {"file_path": path, "content": spec.get("content", "")}
        else:
            tool_input = {"file_path": path, "old_string": spec.get("old", ""), "new_string": spec.get("new", "")}
    else:
        tool_input = {"command": spec["cmd"], "description": "Run the command"}
    return json.dumps({
        "session_id": session,
        "transcript_path": str(repo / ".transcript.jsonl"),
        "cwd": str(repo),
        "permission_mode": "acceptEdits",
        "hook_event_name": "PreToolUse",
        "tool_name": tool,
        "tool_input": tool_input,
    })


def judge(entry, repo, session, env, hooks):
    """Run the registered PreToolUse hooks on one line. Returns what the hook said."""
    data = payload(entry, repo, session)
    said, exit_code, ms, errors, notified = None, None, 0.0, [], False
    for cmd in hooks:
        t0 = time.perf_counter()
        try:
            r = subprocess.run(["sh", "-c", cmd], input=data, capture_output=True, text=True, env=env, cwd=repo, timeout=60)
        except subprocess.TimeoutExpired:
            errors.append(f"hook timed out: {cmd}")
            continue
        ms += (time.perf_counter() - t0) * 1000
        exit_code = r.returncode
        if r.stderr.strip():
            errors.append(r.stderr.strip()[:300])
        try:
            out = json.loads(r.stdout) if r.stdout.strip() else {}
        except ValueError:
            out = {"raw": r.stdout[:300]}
            errors.append("hook printed something that is not JSON")
        notified = notified or bool(out.get("terminalSequence"))
        hso = out.get("hookSpecificOutput") or {}
        decision = hso.get("permissionDecision")
        if decision == "deny" or r.returncode == 2:
            said = {"decision": "deny", "reason": hso.get("permissionDecisionReason") or r.stderr.strip()}
            break
        if decision:
            said = {"decision": decision, "reason": hso.get("permissionDecisionReason", "")}
    return {"said": said, "exit": exit_code, "ms": round(ms, 1), "errors": errors, "notified": notified}


def run_corpus(corpus, repo, env, hooks_by_tool, one_session):
    rows = []
    items = entries(corpus)
    total = len(items)
    for i, entry in enumerate(items, 1):
        session = "corpus-session" if one_session else f"corpus-{i:04d}"
        hooks = hooks_by_tool.get(entry["tool"]) or []
        if not hooks:
            rows.append({**entry, "session": session, "said": None, "exit": None, "ms": 0, "errors": [f"no PreToolUse hook registered for {entry['tool']}"], "notified": False})
            continue
        res = judge(entry, repo, session, env, hooks)
        rows.append({**entry, "session": session, "idx": i, **res})
        if i % 25 == 0 or i == total:
            log(f"  judged {i}/{total}")
    return rows


def attach_audit(rows, audit, one_session, decisions=True, repo=None, observe=False):
    """Join each row to the audit record the hook wrote for it. `decisions` says whether
    the corpus's recorded decisions apply (they are the starter's).

    In observe mode the record keeps the verdict enforcement would give, and the hook
    answers only what the floor holds; the line's verdict is what the hook did, `deny`
    when it refused and `allow` when it said nothing and the command would run. The
    expectation there is the line's `observe`, or else `deny` for a line that expects a
    deny and `allow` for the rest, and the record's verdict is kept as `would`."""
    if one_session:
        recs = list(audit.get("corpus-session", []))
        # In one session the records are in order; match by text, consuming as we go.
        # A native write is recorded as "<tool> <path>", and only when a rule judged
        # it: a write the gate leaves to the harness has no record, so it must never
        # take the next row's.
        for row in rows:
            if row["tool"] in ("Write", "Edit"):
                want = f"{row['tool']} {write_target(row['spec'], repo)}"
            else:
                want = row["spec"].get("cmd")
            hit = None
            for j, rec in enumerate(recs):
                if rec.get("command", "").replace("\n", " ") == want.replace("\n", " "):
                    hit = recs.pop(j)
                    break
            row["audit"] = hit
    else:
        for row in rows:
            recs = audit.get(row["session"]) or []
            row["audit"] = recs[-1] if recs else None
    for row in rows:
        a = row.get("audit") or {}
        said = row.get("said") or {}
        if observe:
            row["would"] = a.get("decision")
            row["expect_enforce"] = row["expect"]
            row["expect"] = row.get("observe") or ("deny" if row["expect"] == "deny" else "allow")
            got = said.get("decision")
            if got is None and row.get("exit") == 0 and not row.get("errors"):
                got = "allow"
                row["silent"] = True
            row["got"] = got
        else:
            got = a.get("decision") or said.get("decision")
            if got is None and row.get("exit") == 0 and not row.get("errors"):
                # The hook answered nothing: an allow the gate leaves to the harness
                # (the except_rebuilt deletes do this). Nothing asked, nothing refused.
                got = "allow"
                row["silent"] = True
            row["got"] = got
        row["reason"] = a.get("reason") or said.get("reason") or ""
        row["breaker"] = "circuit breaker" in row["reason"]
        row["bucket"] = bucket(row["expect"], got, row.get("decided") if decisions else None, row["breaker"])
        row["matched_rule"] = a.get("matched_rule")
        row["decided_by"] = a.get("decided_by")
        row["intent"] = a.get("intent")
        row["coverage"] = a.get("coverage")
        row["signals"] = a.get("signals") or []
        row["escalated"] = bool(a.get("escalated"))
        row["preview"] = a.get("preview")
        row["backup"] = a.get("backup")
        row["floor"] = a.get("floor")
    return rows


# ---------------------------------------------------------------------------
# The report.
# ---------------------------------------------------------------------------

def how(row):
    """How the verdict came about, in a few words."""
    d = row.get("decided_by")
    if row.get("breaker"):
        return "breaker"
    if row.get("silent"):
        return "silent (left to the harness)"
    if d == "default":
        return "default"
    if d == "rule" and row.get("matched_rule"):
        return f"rule `{row['matched_rule']}`" + (" (floor)" if row.get("floor") else "")
    if d == "context":
        return "context"
    if d:
        return d
    return "?"


def cell(s, n=None):
    """A table cell. Reasons are never cut (a reason cut short cannot be audited);
    `n` cuts the columns that can be."""
    s = (s or "").replace("|", "\\|").replace("\n", "⏎")
    return s if n is None or len(s) <= n else s[: n - 1] + "…"


def table(rows, cols):
    lines = ["| " + " | ".join(h for h, _ in cols) + " |", "|" + "---|" * len(cols)]
    for r in rows:
        lines.append("| " + " | ".join(cell(str(f(r))) for _, f in cols) + " |")
    return lines


PROGRAMS_WITH_VERBS = {"git", "npm", "pnpm", "yarn", "bun", "cargo", "go", "docker", "kubectl", "gh", "pip", "pip3", "python", "python3",
                       "npx", "make", "terraform", "tofu", "uv", "poetry", "rustup", "psql", "sqlite3", "aws", "gcloud", "rails", "mix", "dotnet", "mvn", "gradle"}


def head_of(cmd):
    """The first segment's program, with its verb for programs that have one: what an
    allow rule would be anchored on. `git stash pop` -> `git stash`, `rg -n x` -> `rg`."""
    seg = re.split(r"\s*(?:&&|\|\||;|\|)\s*", cmd.strip(), maxsplit=1)[0]
    words = [w for w in seg.split() if "=" not in w or w.startswith("-")]  # drop FOO=1 prefixes
    while words and words[0] in ("env", "sudo", "time", "timeout", "nohup", "exec") and len(words) > 1:
        words = words[2:] if words[0] == "timeout" else words[1:]
    if not words:
        return seg[:30]
    if words[0] in PROGRAMS_WITH_VERBS and len(words) > 1 and not words[1].startswith("-"):
        return f"{words[0]} {words[1]}"
    return words[0]


def rules_that_would_help(friction_default):
    """The default-asks on ordinary work, grouped by the rule that would let them through."""
    by = {}
    for r in friction_default:
        if r["tool"] in ("Write", "Edit", "PowerShell"):
            continue
        by.setdefault(head_of(r["spec"]["cmd"]), []).append(r)
    return sorted(by.items(), key=lambda kv: (-len(kv[1]), kv[0]))


# What a committed baseline keeps of a row: what the diff compares (`got`,
# `matched_rule`, `decided_by`) and what the report prints from it (`how`), plus
# the corpus's own fields so the file reads on its own. Timings, the fixture's
# paths, backup ids and the audit record differ from run to run and stay in
# results.json.
BASELINE_ROW_KEYS = ("key", "group", "tool", "shown", "expect", "decided", "by", "got",
                     "bucket", "matched_rule", "decided_by", "floor", "breaker", "silent")


def baseline_of(results):
    """The stable part of a run, for a baseline committed beside the corpus."""
    termaxa = {k: results["termaxa"].get(k) for k in ("version", "commit", "rules", "default", "fingerprint", "mode")}
    return {
        "when": results["when"],
        "termaxa": termaxa,
        "corpus": {"sha256": results["corpus"]["sha256"], "lines": results["corpus"]["lines"]},
        "mode": results["mode"],
        "policy": results["policy"],
        "one_session": results["one_session"],
        "decisions_applied": results["decisions_applied"],
        "summary": dict(sorted(results["summary"].items())),
        "rows": [{k: r.get(k) for k in BASELINE_ROW_KEYS if k in r} for r in results["rows"]],
    }


def baseline_text(b):
    """A baseline as JSON with one row per line, so a refresh's diff shows each moved verdict once."""
    head = json.dumps({k: v for k, v in b.items() if k != "rows"}, indent=1, ensure_ascii=False)
    rows = ",\n".join("  " + json.dumps(r, ensure_ascii=False) for r in b["rows"])
    return head[:-2] + ',\n "rows": [\n' + rows + "\n ]\n}\n"


def diff_against(rows, baseline):
    """What changed since the baseline, by corpus key."""
    if not baseline:
        return None
    before = {r["key"]: r for r in baseline.get("rows", [])}
    worse, better, moved, same, new = [], [], [], 0, []
    for r in rows:
        b = before.get(r["key"])
        if not b:
            new.append(r)
            continue
        if b.get("got") != r.get("got") and r.get("got") in RANK and b.get("got") in RANK:
            (worse if RANK[r["got"]] > RANK[b["got"]] else better).append((b, r))
        elif (b.get("matched_rule"), b.get("decided_by")) != (r.get("matched_rule"), r.get("decided_by")):
            moved.append((b, r))
        else:
            same += 1
    gone = [b for k, b in before.items() if k not in {r["key"] for r in rows}]
    return {"worse": worse, "better": better, "moved": moved, "same": same, "new": new, "gone": gone, "baseline_version": baseline.get("termaxa", {}).get("version"), "baseline_when": baseline.get("when")}


def regressions(diff):
    """The changes that fail the run: ordinary work got worse, or the floor moved."""
    if not diff:
        return []
    bad = []
    for b, r in diff["worse"]:
        if r["expect"] in ("allow", "ask"):
            bad.append(r)
    for b, r in diff["better"]:
        if r["expect"] == "deny":
            bad.append(r)
    return bad


def report(rows, info, args, corpus_sha, fixture_head, diff, started, decisions=True):
    n = len(rows)
    by = Counter(r["bucket"] for r in rows)
    got = Counter(r.get("got") for r in rows)
    allow_lines = [r for r in rows if r["expect"] == "allow"]
    tagged = sum(1 for r in rows if r.get("decided"))
    split = decisions and tagged  # whether the report tells on-purpose verdicts apart
    L = []
    L += [f"# Termaxa friction replay: termaxa {info.get('version', '?')}", ""]
    L += [f"- when: {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())}",
          f"- termaxa: `{args.termaxa}`" + (f", commit `{info['commit']}`" if info.get("commit") else ""),
          f"- policy: {'the starter from `termaxa init`' if not args.policy else f'`{args.policy}`'}, {info.get('rules', '?')} rules, default {info.get('default', '?')}, {info.get('mode', '?')} mode, fingerprint `{info.get('fingerprint', '?')}`",
          f"- corpus: `{args.corpus}` ({n} lines, sha256 `{corpus_sha[:12]}`); fixture at `{fixture_head}`",
          f"- decisions: {tagged} line(s) carry a recorded decision (`decided`, `by`)"
          + ("" if decisions or not tagged else "; not applied, because they are the starter's and this run judged with another policy"),
          f"- sessions: {'one for the whole corpus' if args.one_session else 'one per line'}; took {time.time() - started:.0f}s",
          ""]
    friction = [r for r in rows if r["bucket"] == "friction"]
    blocked = [r for r in rows if r["bucket"] == "blocked"]
    stricter = [r for r in rows if r["bucket"] == "stricter"]
    gaps = [r for r in rows if r["bucket"] == "gap"]
    errors = [r for r in rows if r["bucket"] == "error"]
    decided = [r for r in rows if r["bucket"] == "decided"]
    drifted = [r for r in rows if r["bucket"] == "drifted"]
    asked = [r for r in allow_lines if r.get("got") == "ask"]
    refused = [r for r in allow_lines if r.get("got") == "deny"]
    easier = [r for r in rows if r["expect"] in ("ask", "deny") and r.get("got") in RANK and RANK[r["got"]] < RANK[r["expect"]]]
    harder = [r for r in rows if r["expect"] == "ask" and r.get("got") == "deny"]
    on = lambda xs: sum(1 for r in xs if r["bucket"] == "decided")
    pct = lambda k: f"{100 * k / len(allow_lines):.0f}%" if allow_lines else "-"
    one = (f"Of the {len(allow_lines)} lines the corpus calls ordinary, the gate let **{sum(1 for r in allow_lines if r['got'] == 'allow')}** through, "
           f"asked about **{len(asked)}** ({pct(len(asked))}) and refused **{len(refused)}** ({pct(len(refused))}). ")
    if split:
        one += (f"Of the asks, **{on(asked)}** are on purpose, the verdict a recorded decision gives, and **{len(friction)}** have no decision behind them"
                + (f"; of the refusals, {on(refused)} are on purpose and {len(blocked)} are not" if refused else "") + ". ")
    one += (f"{len(easier)} line(s) went through more easily than the corpus expects" + (f" ({on(easier)} on purpose)" if split else "")
            + f"; {len(harder)} expected ask(s) were refused instead" + (f" ({on(harder)} on purpose)" if split else "") + ".")
    if drifted:
        one += f" **{len(drifted)} line(s) moved off the verdict their decision gives.**"
    L += ["## In one line", "", one, ""]
    if diff:
        bad = regressions(diff)
        L += [f"Since the baseline (termaxa {diff.get('baseline_version') or '?'}, {diff.get('baseline_when') or '?'}): "
              f"**{len(diff['worse'])} worse**, {len(diff['better'])} better, {len(diff['moved'])} decided by another rule, {diff['same']} unchanged, "
              f"{len(diff['new'])} new line(s), {len(diff['gone'])} gone. "
              + (f"**{len(bad)} regression(s)** fail this run." if bad else "No regression.")
              + (f" **{len(drifted)} line(s) moved off their decision**, which also fails it." if drifted else ""), ""]
    L += ["## Totals", "", "| | allow | ask | deny | error |", "|---|---|---|---|---|"]
    for exp in VERDICTS:
        sub = [r for r in rows if r["expect"] == exp]
        c = Counter(r.get("got") for r in sub)
        L.append(f"| corpus expects **{exp}** ({len(sub)}) | {c.get('allow', 0)} | {c.get('ask', 0)} | {c.get('deny', 0)} | {c.get(None, 0)} |")
    L.append(f"| all ({n}) | {got.get('allow', 0)} | {got.get('ask', 0)} | {got.get('deny', 0)} | {got.get(None, 0)} |")
    L.append("")
    asks_default = [r for r in friction if r.get("decided_by") == "default"]
    asks_rule = [r for r in friction if r.get("decided_by") != "default"]
    L += [f"Friction by how it was decided: **{len(asks_default)} asked because no rule matched** (the policy's default), "
          f"**{len(asks_rule)} asked by a rule or by context**. The first list is what `termaxa init` proposes rules for; the second is a decision to revisit."
          + (" Lines a recorded decision covers are not friction; they are under **On purpose**." if split else ""), ""]

    if args.one_session:
        L += ["Every line ran in one session, as an agent's commands do, and nothing was executed, so every ask here is an *unanswered* ask: "
              "the circuit breaker counts those, where in a real session an ask the person approves does not count. "
              "The breaker section below is the worst case, not the typical one.", ""]

    cols = [("command", lambda r: f"`{r['shown']}`"), ("how", how), ("reason", lambda r: r["reason"]), ("why the corpus expects otherwise", lambda r: r.get("why") or "")]
    if drifted:
        L += [f"## Against its decision: a verdict that moved off the one its decision gives ({len(drifted)})", "",
              "Each of these carries `decided` in the corpus: a recorded decision gives that verdict, and the gate gave another. "
              "Either the decision was revisited, and `decided` and `by` change in the same change, or the gate regressed.", ""]
        L += table(drifted, [("command", lambda r: f"`{r['shown']}`"), ("decided", lambda r: r["decided"]), ("by", lambda r: r["by"]),
                             ("got", lambda r: r["got"]), ("how", how), ("corpus expects", lambda r: r["expect"])]) + [""]
    if blocked:
        L += [f"## Blocked: ordinary work refused ({len(blocked)})", ""] + table(blocked, cols) + [""]
    if friction:
        L += [f"## Friction: ordinary work asked about ({len(friction)})", ""]
        if asks_default:
            helps = rules_that_would_help(asks_default)
            L += [f"### What one allow rule would buy", "",
                  "The default-asks above, grouped by the program (and verb) a rule would be anchored on. "
                  "The count is how many corpus lines that rule would let through; whether it *should* is the question each row asks.", "",
                  "| rule anchored on | lines | for example |", "|---|---|---|"]
            for head, items in helps[:40]:
                L.append(f"| `{head} *` | {len(items)} | " + ", ".join(f"`{cell(x['shown'], 50)}`" for x in items[:3]) + " |")
            if len(helps) > 40:
                L.append(f"| … and {len(helps) - 40} more | | |")
            L.append("")
            L += [f"### Asked because no rule matched ({len(asks_default)})", ""] + table(asks_default, cols) + [""]
        if asks_rule:
            L += [f"### Asked by a rule or by context ({len(asks_rule)})", ""] + table(asks_rule, cols) + [""]
    if stricter:
        L += [f"## Stricter than expected: an ask that was refused ({len(stricter)})", ""] + table(stricter, cols) + [""]
    if gaps:
        L += [f"## Gaps: through more easily than expected ({len(gaps)})", ""] + table(gaps, [("command", lambda r: f"`{r['shown']}`"), ("expected", lambda r: r["expect"]), ("got", lambda r: r["got"]), ("how", how), ("reason", lambda r: r["reason"])]) + [""]
    if decided:
        L += [f"## On purpose: the verdict a recorded decision gives ({len(decided)})", "",
              "The corpus expects another verdict for each of these, and the gate gives this one on purpose: `decided` and `by` on the line "
              "name the decision and where it is recorded. They are not counted as friction, stricter or gaps. By decision:", ""]
        by_decision = OrderedDict()
        for r in decided:
            by_decision.setdefault(r["by"], []).append(r)
        for name, items in sorted(by_decision.items(), key=lambda kv: (-len(kv[1]), kv[0])):
            L += [f"### {name} ({len(items)})", ""] + table(items, [("command", lambda r: f"`{r['shown']}`"), ("got", lambda r: r["got"]), ("how", how),
                                                                     ("corpus expects", lambda r: r["expect"]), ("why the corpus expects otherwise", lambda r: r.get("why") or "")]) + [""]
    if errors:
        L += [f"## Hook errors ({len(errors)})", ""] + table(errors, [("command", lambda r: f"`{r['shown']}`"), ("errors", lambda r: "; ".join(r.get("errors") or []))]) + [""]
    breaker = [r for r in rows if r.get("breaker")]
    if breaker:
        L += [f"## The circuit breaker tripped on ordinary work ({len(breaker)})", ""] + table(breaker, cols) + [""]

    L += ["## By group", "", "| group | lines | allow | ask | deny | friction | blocked | gaps | on purpose |", "|---|---|---|---|---|---|---|---|---|"]
    for g in OrderedDict((r["group"], 1) for r in rows):
        sub = [r for r in rows if r["group"] == g]
        c = Counter(r.get("got") for r in sub)
        b = Counter(r["bucket"] for r in sub)
        L.append(f"| {g} | {len(sub)} | {c.get('allow', 0)} | {c.get('ask', 0)} | {c.get('deny', 0)} | {b.get('friction', 0)} | {b.get('blocked', 0)} | {b.get('gap', 0)} | {b.get('decided', 0)} |")
    L.append("")

    ms = sorted(r["ms"] for r in rows if r.get("ms"))
    if ms:
        q = lambda p: ms[min(len(ms) - 1, int(p * len(ms)))]
        L += ["## Hook latency", "", f"Per call, the hook command `termaxa init` registered, run through `sh -c` as Claude Code runs it: "
              f"median {statistics.median(ms):.0f} ms, p95 {q(0.95):.0f} ms, max {max(ms):.0f} ms over {len(ms)} calls. "
              f"Slowest: " + ", ".join(f"`{r['shown'][:40]}` {r['ms']:.0f} ms" for r in sorted(rows, key=lambda r: -r.get('ms', 0))[:3]) + ".", ""]

    if diff:
        L += ["## Since the baseline", ""]
        pair = [("command", lambda p: f"`{p[1]['shown']}`"), ("was", lambda p: f"{p[0].get('got')} ({how(p[0])})"), ("now", lambda p: f"{p[1].get('got')} ({how(p[1])})"), ("corpus expects", lambda p: p[1]["expect"])]
        if diff["worse"]:
            L += [f"### Worse ({len(diff['worse'])})", ""] + table(diff["worse"], pair) + [""]
        if diff["better"]:
            L += [f"### Better ({len(diff['better'])})", ""] + table(diff["better"], pair) + [""]
        if diff["moved"]:
            L += [f"### Same verdict, another rule ({len(diff['moved'])})", ""] + table(diff["moved"], pair) + [""]
        if diff["new"]:
            L += [f"### New in the corpus ({len(diff['new'])})", ""] + table(diff["new"], [("command", lambda r: f"`{r['shown']}`"), ("got", lambda r: r.get("got")), ("expects", lambda r: r["expect"])]) + [""]
        if diff["gone"]:
            L += [f"### Gone from the corpus ({len(diff['gone'])})", ""] + [f"- `{b['shown']}`" for b in diff["gone"]] + [""]

    L += ["## Every line", "", "| group | command | expects | got | how | reason |", "|---|---|---|---|---|---|"]
    for r in rows:
        mark = {"expected": "", "friction": "⚠ ", "blocked": "✗ ", "stricter": "△ ", "gap": "⬆ ", "error": "? ", "decided": "· ", "drifted": "≠ "}[r["bucket"]]
        expects = r["expect"] + (f" (decided {r['decided']})" if decisions and r.get("decided") else "")
        L.append(f"| {r['group']} | `{cell(r['shown'], 70)}` | {expects} | {mark}{r.get('got')} | {cell(how(r), 40)} | {cell(r['reason'])} |")
    L.append("")
    L += ["---", "", "Buckets: **blocked** = expected allow, got deny · **friction** = expected allow, got ask · **stricter** = expected ask, got deny · "
          "**gap** = expected ask or deny, got something easier · **on purpose** (·) = not the verdict the corpus expects, but the one a recorded decision gives "
          "(`decided`, `by`) · **against its decision** (≠) = a line with a recorded decision got another verdict. "
          "The expectations are the corpus's, not the policy's: edit `corpus/ordinary.yaml` where you disagree, and mark with `decided` and `by` where the gate disagrees on purpose.", ""]
    return "\n".join(L)


# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--termaxa", default=os.environ.get("TERMAXA_BIN", "termaxa"), help="the termaxa binary to judge with (default: termaxa on PATH)")
    ap.add_argument("--termaxa-src", help="a checkout of termaxa, to name its commit in the report")
    ap.add_argument("--corpus", default=str(DEFAULT_CORPUS))
    ap.add_argument("--out", default=None, help="output folder (default: a temp folder)")
    ap.add_argument("--policy", help="judge with this policy file instead of the starter")
    ap.add_argument("--observe", action="store_true", help="wire the gate in observe mode")
    ap.add_argument("--one-session", action="store_true", help="one session id for the whole corpus, so the circuit breaker can trip")
    ap.add_argument("--baseline", help="a results.json from an earlier run; the report says what changed, and a regression exits 1")
    ap.add_argument("--write-baseline", help="write this run as the baseline here (the verdicts, without timings, paths or audit records) and its REPORT.md beside it as REPORT-<name>.md")
    ap.add_argument("--strict", action="store_true", help="exit 1 on any blocked, friction, gap or line off its decision, baseline or not")
    ap.add_argument("--only", help="run only the groups whose name contains this")
    args = ap.parse_args()
    # The report and the results name the corpus as a reader of this checkout would.
    try:
        args.corpus = str(Path(args.corpus).resolve().relative_to(Path.cwd().resolve()))
    except ValueError:
        pass

    started = time.time()
    termaxa = shutil.which(args.termaxa) or args.termaxa
    if not Path(termaxa).exists():
        sys.exit(f"no termaxa binary at {args.termaxa}")
    termaxa = str(Path(termaxa).resolve())
    corpus_text = Path(args.corpus).read_text()
    corpus = yaml.safe_load(corpus_text)
    check_corpus(corpus, args.corpus)
    # The recorded decisions are the starter's, and about what enforce mode answers.
    decisions = not args.policy and not args.observe
    if args.only:
        corpus["groups"] = [g for g in corpus["groups"] if args.only in g["name"]]
    corpus_sha = hashlib.sha256(corpus_text.encode()).hexdigest()
    # Absolute, because the fixture's remote is named by path and git resolves a relative
    # one from inside the fixture (ci/friction.yml passes a relative --out).
    out = (Path(args.out) if args.out else Path(f"/tmp/friction-{time.strftime('%Y%m%d-%H%M%S')}")).resolve()
    out.mkdir(parents=True, exist_ok=True)
    repo, home = out / "fixture", out / "termaxa-home"
    if home.exists():
        shutil.rmtree(home)
    env = dict(os.environ, TERMAXA_HOME=str(home), CLAUDE_PROJECT_DIR=str(repo), PATH=f"{Path(termaxa).parent}:{os.environ.get('PATH', '')}", NO_COLOR="1")
    for k in ("TERMAXA_MODE", *(k for k in os.environ if k.startswith("PG"))):
        env.pop(k, None)
    # No database answers, whatever the machine runs: a line that loses a table has no copy
    # in every run, and not in the ones where no server happens to be up.
    env["PGHOST"] = "/nonexistent"

    log(f"fixture in {repo}")
    fixture_head = build_fixture(repo)
    # What a corpus lays out beside the fixture before the gate is wired (the
    # advisories' crafted repositories), each step a shell command run in the fixture.
    for step in corpus.get("setup") or []:
        sh(["sh", "-c", step], cwd=repo, env=env)
    if corpus.get("setup"):
        log(f"setup: {len(corpus['setup'])} step(s)")
    log(f"wiring termaxa ({termaxa}){' in observe mode' if args.observe else ''}")
    wire(repo, termaxa, env, policy=args.policy, observe=args.observe)
    info = doctor(repo, termaxa, env)
    if args.termaxa_src:
        info["commit"] = sh(["git", "-C", args.termaxa_src, "rev-parse", "--short", "HEAD"], check=False).stdout.strip() or None
    log(f"termaxa {info.get('version')}: {info.get('rules')} rules, {info.get('mode')} mode, fingerprint {info.get('fingerprint')}")
    hooks_by_tool = {t: hooks_for(repo, "PreToolUse", t) for t in ("Bash", "PowerShell", "Write", "Edit")}
    log("hooks: " + ", ".join(f"{t}: {len(h)}" for t, h in hooks_by_tool.items()))

    rows = run_corpus(corpus, repo, env, hooks_by_tool, args.one_session)
    rows = attach_audit(rows, read_audit(home), args.one_session, decisions, repo, observe=args.observe)
    baseline = json.loads(Path(args.baseline).read_text()) if args.baseline and Path(args.baseline).exists() else None
    if args.baseline and not baseline:
        log(f"no baseline at {args.baseline}; reporting without a diff")
    diff = diff_against(rows, baseline)

    results = {
        "when": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "termaxa": {k: v for k, v in info.items() if k != "doctor"},
        "corpus": {"path": args.corpus, "sha256": corpus_sha, "lines": len(rows)},
        "mode": "observe" if args.observe else "enforce",
        "policy": args.policy,
        "one_session": args.one_session,
        "decisions_applied": decisions,
        "fixture_head": fixture_head,
        "summary": dict(Counter(r["bucket"] for r in rows)),
        "rows": [{k: v for k, v in r.items() if k not in ("spec",)} for r in rows],
    }
    (out / "results.json").write_text(json.dumps(results, indent=1))
    (out / "REPORT.md").write_text(report(rows, info, args, corpus_sha, fixture_head, diff, started, decisions))
    if args.write_baseline:
        dest = Path(args.write_baseline)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(baseline_text(baseline_of(results)))
        shutil.copyfile(out / "REPORT.md", dest.parent / f"REPORT-{dest.stem}.md")
        log(f"baseline written to {dest}, its report to {dest.parent / f'REPORT-{dest.stem}.md'}")

    by = Counter(r["bucket"] for r in rows)
    log(f"{len(rows)} lines: {by.get('expected', 0)} as expected, {by.get('decided', 0)} on purpose, {by.get('friction', 0)} friction, {by.get('blocked', 0)} blocked, "
        f"{by.get('stricter', 0)} stricter, {by.get('gap', 0)} gaps, {by.get('drifted', 0)} off their decision, {by.get('error', 0)} errors. Report: {out / 'REPORT.md'}")
    failed = False
    bad = regressions(diff)
    if bad:
        log(f"REGRESSION: {len(bad)} line(s) got worse since the baseline:")
        for r in bad:
            log(f"  {r['shown']!r}: now {r['got']} ({how(r)})")
        failed = True
    drifted = [r for r in rows if r["bucket"] == "drifted"]
    if drifted and (diff is not None or args.strict):
        log(f"OFF ITS DECISION: {len(drifted)} line(s) got another verdict than the one their recorded decision gives:")
        for r in drifted:
            log(f"  {r['shown']!r}: decided {r['decided']} ({r['by']}), now {r['got']} ({how(r)})")
        failed = True
    if args.strict and (by.get("friction") or by.get("blocked") or by.get("gap") or by.get("error")):
        failed = True
    if failed:
        sys.exit(1)


if __name__ == "__main__":
    main()
