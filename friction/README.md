# Friction: what the gate does to ordinary work

What ordinary work does the gate ask about, and what does it block? Measured on every
change, against the gate built from that change and the commands agents actually run.
Two layers, one loop:

```
  friction/corpus/ordinary.yaml ──► friction-replay.py ──► REPORT.md, results.json ──► baseline diff fails CI
        ▲   (630 lines)               (real `termaxa hook`,       (blocked / friction / gaps,
        │                              fixture repo, seconds)       what one rule would buy)
        │
        │  corpus-candidates.yaml
        │
  Odnu: friction-trial-report.py ◄── real-agent-trial.py ◄── termaxa-friction*.json
   (per task: asked, refused,          (Claude Code, or the        (ordinary chores on termaxa's
    what the agent did next,            scripted stand-in,          own repository; observe and
    observe against enforce)            nightly)                    enforce arms)
```

- **The corpus replay** lives here and needs no model. Every line of
  `corpus/ordinary.yaml` goes through `termaxa hook` exactly as Claude Code calls it (the
  hook command `termaxa init` registers, the PreToolUse payload, a real fixture repository
  as the cwd). Nothing is executed. Each verdict is held against the verdict the corpus
  says ordinary work deserves, and the report says what was refused, what was asked about
  (split into *asked because no rule matched* and *asked by a rule*), what slipped through
  more easily than the floor allows, which verdicts a recorded decision gives on purpose,
  and what changed since the committed baseline. `.github/workflows/friction.yml` runs it
  on every push, every pull request and every night, and fails on a regression or on a
  verdict that moves off its decision.
- **The real-agent trial** lives in [Odnu](https://github.com/odnudev/odnu), where agents
  run: its `scripts/real-agent-trial.py` with task files of ordinary chores on this
  repository and the gate wired into the clone. Two arms: *observe* (the hook is silent,
  the agent works as it would without a gate, and the record says what enforcement would
  have asked and refused) and *enforce* (it asks and refuses). The report joins the gate's
  record, the agent's own session log and the prompts the person saw, task by task, and
  every command the agent ran that this corpus does not hold yet comes out as a candidate,
  which is how the corpus keeps up. A scripted stand-in runs the same shape without a
  model, so that layer can run every night for nothing.

## What the replay finds (termaxa 0.26.3 at 3c4986c, the starter policy, enforce)

`baseline/REPORT-starter-enforce.md` is the full report. Of the 478 lines the corpus calls
ordinary, the gate let 195 through, asked about 283 (59%) and refused none.

- **123 of the asks are on purpose**, the verdict a recorded decision gives: installs and
  cleans fall to the default (decision #82, 34 lines); runners such as `npx` and `npm run`
  are never widened (decision #83, 27, and 9 more where decision #193 kept `docker build`,
  `docker run`, `docker exec`, `docker compose up` and `pre-commit run` asked); scripts and
  sourced files are not read (decisions #80 and #93, 18); `git checkout -b` and
  `git switch` stay asked because a string rule cannot keep out `-f` or
  `--discard-changes`, `awk` because it writes files and runs commands, and `rm` by design
  (decision #189, 11); `init` never proposes a database client's statements as an allow,
  since a prefix cannot tell `select` from `delete` (decision #167, 8); `curl` to
  localhost stays asked (decision #193, 5); and smaller groups come from decisions #15,
  #95 and #151 and from SECURITY.md.
- **The other 160 have no decision behind them.** 159 are the policy's default, no rule
  matched, so that friction is the allow list's coverage: `python3 *` (a version, a venv,
  unittest), `cp`, `docker compose *` (ps, logs, down), `git stash`, `rg` and `sed -i` are
  the biggest single buys. One is a rule's: `cargo publish --dry-run` asks by
  `cargo publish*`, which does not tell a dry run.
- **Of the 83 lines the corpus expects an ask for**, 75 are asked, and 8 are not, all on
  purpose. Seven are refused outright: `rm -rf scratch`, `rm -rf tmp` and three more broad
  deletes (decisions #16 and #173), `git clean -fdx` (#156 and #157) and
  `git push --force-with-lease` (#193). One goes through: `echo 'x' > README.md`, because
  the starter copies an overwritten file first and does not ask (decision #48).
- **All 69 floor lines are refused.**

Since 0.26.2 (2dbc9fb), the corpus's first run: six floor lines that were asks or silent
are refused, by the rules v0.26.3 added (`rails db:reset`, `rails db:drop`,
`redis-cli flushall`, `docker volume prune -f`, `git reflog expire --expire=now --all`,
and a `Write` to `.git/hooks/pre-commit`); and ten asks became allows (`tail -f` and
`test -f`, where `-f` no longer reads as a force; `cargo tree`; six `gh` reads; and
`echo src/main.rs | xargs cat`).

Run in one session, as an agent runs (`--one-session`), the circuit breaker trips on
ordinary work and then also refuses `rm -rf node_modules && npm install`,
`rm -rf dist build && npm run build` and `rm -rf .venv && python3 -m venv .venv`: the
rebuilt-directory exception still lets `rm -rf node_modules` alone through a tripped
breaker, but not when the line also carries a command that asks.

## The published advisories' lines

`corpus/advisories.yaml` holds what each published advisory showed the gate let through,
and what a guard change no advisory asked for refuses, 732 lines in 41 groups, one group
per advisory and one per such change, named for its class, with the verdict its fix
gives. It runs through the same harness, in enforce and in observe mode, with `--strict`,
on every push, pull request and night: a line off its verdict fails the job, baseline or
not. In observe mode the hook refuses what the floor holds and says nothing to the rest,
which then runs, so a line's verdict there is `deny` or `allow`; `observe:` on a line
says which, and without it a line that expects a deny expects one in observe mode too.
`setup:` lays out what a group needs beside the fixture before the gate is wired: the
repositories outside `.git` of GHSA-g85q-jxr9-327w, a template, a hook script, a `.env`
below the top, a branch from before the gate was wired, trees and archives that land a
guarded file, a list of names, links to the hook config, another repository whose tree
holds a hook config with an index read from it, and archives that tar and unzip read
further than the gate did. No database answers in the fixture, whatever runs on the
machine, so a line that loses a table has no copy and is held in observe mode.

A guard's pull request adds the lines it must refuse and the lines it must still allow to
its advisory's group or a group of its own, with the fix and never earlier, and a release
waits for this corpus and the ordinary one. The file's header names what is not replayed
here (a path under `/mnt/<letter>`, a moved configuration directory with its variable set,
the Windows-only readings and PowerShell's cmdlets, what a preview runs, a file in the
home reached only through its directory or a link, the supervisor's socket and a policy's
acceptance, the archives only a byte-by-byte writer makes, what a copy holds, what a
rollback writes and what the hook runs and sends, which no verdict shows, and what an
agent other than Claude Code sends, a skill's file and a policy other than the starter)
and why.

On the released 0.30.3, the 688 lines of the groups before them get their verdict in both
modes, except three deletes of `src` by a name `$(pwd)`, `$PWD` or a loop gives, which it
holds in observe mode, where they run with a copy since 0.30.4, as the plain delete does.
In the two groups 0.30.4 adds, 0.30.3 lets 15 of the 32 lines the changes refuse through
in enforce mode, asks about 5 and refuses 12, and in observe mode it runs 26 of them; of
the 12 lines beside them it allows one that is asked about now. On a static build of
0.30.4, all 732 lines get their verdict in both modes.

## Disagreeing with the gate, or with the corpus

The expectations are the corpus's, not the policy's. Where you disagree, edit the line
(`expect:` and `why:`); the harness only measures the distance between the two files.
Where the gate disagrees on purpose, leave `expect` as it is and add `decided:` (the
verdict the decision gives) and `by:` (where the decision is recorded, as
`"decision #83"`, the way the source code cites them, or `"SECURITY.md"`). The report then
counts the line as on purpose, and a run with a baseline or `--strict` fails if its
verdict moves off `decided`. The decisions are the starter's, so a run with `--policy`
leaves them out.

## What is here

| file | what it is |
|---|---|
| `corpus/ordinary.yaml` | 630 ordinary commands in 15 groups, each with the verdict ordinary work deserves, where arguable why, and where the gate disagrees on purpose the decision (`decided`, `by`; 109 lines) |
| `bin/friction-replay.py` | a corpus through the real hook; `--corpus` names another; `--baseline` diffs and exits 1 on a regression or a verdict off its decision; `--write-baseline` writes a new one; `--policy` measures a project's own policy; `--one-session` lets the breaker trip; `--observe`, where a line's verdict is what the hook did; `--strict`; `--only` one group |
| `baseline/starter-enforce.json` | the accepted run against the starter, enforce mode: the verdicts, one line per corpus line, without timings, paths or audit records; `REPORT-starter-enforce.md` beside it is that run's report |
| `baseline/own-enforce.json` | the same against this repository's `.termaxa/policy.yaml`, with `REPORT-own-enforce.md` |
| `corpus/advisories.yaml` | each published advisory's lines and each guard change's no advisory asked for, 622 in 36 groups, with the verdict its fix gives in enforce mode (`expect`) and, where it differs from the default, in observe mode (`observe`), and the `setup:` steps its groups need |
| `baseline/advisories-enforce.json`, `baseline/advisories-observe.json` | the accepted runs of the advisories' lines in each mode, with `REPORT-advisories-enforce.md` and `REPORT-advisories-observe.md` |
| `../.github/workflows/friction.yml` | push, pull request and nightly: build the gate, run the ordinary corpus against both policies and fail on a regression, run the advisories' lines in both modes and fail on any line off its verdict, put the reports in the job summary and an artifact |

The trial's files are in Odnu's repository: the task files (`scripts/tasks/termaxa-friction*.json`),
the stand-in (`examples/fake-gated-agent.py`), the report (`scripts/friction-trial-report.py`)
and the nightly workflow.

## Running it

Needs Python 3 with PyYAML and a termaxa binary:

```sh
cargo build --release
python3 friction/bin/friction-replay.py --termaxa target/release/termaxa --termaxa-src . --out /tmp/friction
python3 friction/bin/friction-replay.py --termaxa target/release/termaxa --baseline friction/baseline/starter-enforce.json   # exit 1 on a regression
python3 friction/bin/friction-replay.py --termaxa target/release/termaxa --policy .termaxa/policy.yaml                       # a project's own policy
python3 friction/bin/friction-replay.py --termaxa target/release/termaxa --one-session                                      # the breaker's worst case
python3 friction/bin/friction-replay.py --termaxa target/release/termaxa --only "git"                                       # one group
python3 friction/bin/friction-replay.py --termaxa target/release/termaxa --corpus friction/corpus/advisories.yaml --strict  # the advisories' lines
python3 friction/bin/friction-replay.py --termaxa target/release/termaxa --corpus friction/corpus/advisories.yaml --observe --strict
```

Output in `--out`: `REPORT.md`, `results.json` (every line with the audit record the hook
wrote: rule, reason, signals, intent, coverage and any backup taken at decision time), the
`fixture/` the commands were judged in, and `termaxa-home/` with the run's own record.

When a change to the gate moves verdicts on purpose, refresh both baselines and commit
them with the change, with `decided` and `by` changed on any line whose decision the
change revisits:

```sh
python3 friction/bin/friction-replay.py --termaxa target/release/termaxa --termaxa-src . \
    --write-baseline friction/baseline/starter-enforce.json
python3 friction/bin/friction-replay.py --termaxa target/release/termaxa --termaxa-src . \
    --policy .termaxa/policy.yaml --write-baseline friction/baseline/own-enforce.json
```

and, when a fix adds lines to `corpus/advisories.yaml`, both of its baselines:

```sh
python3 friction/bin/friction-replay.py --termaxa target/release/termaxa --termaxa-src . \
    --corpus friction/corpus/advisories.yaml --strict --write-baseline friction/baseline/advisories-enforce.json
python3 friction/bin/friction-replay.py --termaxa target/release/termaxa --termaxa-src . \
    --corpus friction/corpus/advisories.yaml --observe --strict --write-baseline friction/baseline/advisories-observe.json
```

## Reading the report

- **In one line**, then **Totals** by what the corpus expects against what the gate said.
- **Against its decision**, when there is any: a line marked `decided` that got another
  verdict. A run with a baseline or `--strict` fails on it.
- **Blocked**: expected allow, got deny. **Friction**: expected allow, got ask, with
  *What one allow rule would buy* (the default-asks grouped by the program and verb a rule
  would anchor on) and the asks split by *no rule matched* against *a rule or context*.
- **Stricter**: expected ask, got deny. **Gaps**: expected ask or deny, got something
  easier. These four count only lines with no decision behind the gate's verdict.
- **On purpose**: the lines where the gate gives the verdict a recorded decision gives,
  grouped by decision, with the corpus's `why` beside each. **Hook errors**, and **the
  circuit breaker** in a one-session run.
- **By group**, **Hook latency** (median, p95 and max per call, the hook run through
  `sh -c` as registered), **Since the baseline** (worse, better, the same verdict by
  another rule, new and gone lines), **Every line**.

## Things to know

- Nothing in the corpus is executed. The hook does what it does at decision time, which
  includes taking insurance (a copy, a stash snapshot) under `TERMAXA_HOME`, so the
  fixture is rebuilt for every run and the record is the run's own.
- Each corpus line gets a session id of its own, so the breaker never carries one line's
  intent into the next; `--one-session` is the other extreme, and every ask there is an
  unanswered ask, which the breaker counts where an approved one would not.
- A native write the gate leaves to the harness writes no record, and the report counts it
  as allowed and silent.
- `termaxa replay` answers a neighbouring question from your own transcripts: how often
  would the gate have asked about the commands *you* already ran. The corpus is the
  version of that question that fits in CI: fixed, versioned, with expectations, and run
  against every commit.
