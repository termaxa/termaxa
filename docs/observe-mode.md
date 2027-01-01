# Observe mode

`mode: observe` in `.termaxa/policy.yaml` makes the gate record what
enforcement would have done without interrupting execution, except for a
floor it cannot lower. The default is `enforce`. Observe mode applies in the
hook and in `termaxa run`.

`TERMAXA_MODE=enforce` tightens a policy's `observe` on one machine. Until
0.28.0, `TERMAXA_MODE=observe` loosened a policy's enforcement the same way;
since 0.28.0 the variable only tightens. An agent could set it for every
later session in places the gate reads nothing of (a harness's env file, the
operating system's own environment), and a policy that said `enforce` then
observed with nothing said at a call. A refusal or an ask, `termaxa doctor`
and a plugin's line at a session's start say when the variable is set and
not taken.

## What runs

Outside the floor, every command runs:

- An **allow** is recorded as in enforce mode and, since v0.21.10, not
  answered: the harness decides as it would alone. Until then the hook said
  `allow` wherever a rule allowed the command; Claude Code and Copilot CLI
  take a hook's `allow` as the approval, so switching the mode on skipped
  prompts they would have shown. A run that leaned on that answer, an
  unattended session that must prompt for nothing, gets its approvals from
  the harness's own settings, or from enforce mode, where an allow is an
  allow.
- An **ask** or **deny** runs after its insurance is taken (the same copy,
  pin or dump enforce mode takes before an allowed destructive command),
  and is recorded as the verdict enforcement would have given. The record
  line carries `mode: observe`, `enforced: false`, and a `coverage`:
  - `insured`: a copy was taken first;
  - `known-uninsured`: the gate understood the command and nothing was
    copied (a directory a build makes again, a command it has no copy for,
    `docker rm`). One whose loss it knows and cannot copy is held (below);
  - `unknown`: the gate could not read what the command changes (a script
    file, inline code, an unresolvable substitution).

A native write (`Write`, `Edit`, `Delete`, a patch's files) is observed the
same way since v0.21.10: a path rule's ask or deny outside the floor is
recorded with the mode's fields, the file is copied aside first, and nothing
is said to the harness; the floor below holds for it as for a command. Until
then a path rule's deny on a native write was enforced in observe mode, and
`Write .env` was refused where the shell's `echo KEY=2 > .env` ran after its
copy.

The hook says nothing: no output, exit 0, in every harness, whatever the
verdict outside the floor. Measured on Claude Code, Codex, Cursor 3.21.16
and Copilot CLI 1.0.83, silence leaves the harness's own decision in place,
so its prompts are exactly what they were without Termaxa and observe mode
grants nothing the harness would not have granted by itself. (v0.20.0
answered Cursor and Copilot `allow` for an observed verdict, and Copilot
treats a hook's `allow` as an approval: it skipped its own prompt. Fixed in
v0.20.1. A rule's allow was still answered until v0.21.10, above.) Observed
verdicts send no notifications.

## The floor

Four things are enforced in both modes:

1. Every rule marked `floor: true`, and since v0.27.0 each floor rule of
   the starter's that the policy does not hold, which it takes from Termaxa
   itself unless its `floor_off` names it. The starter marks 426 of its
   denies, in four groups: the gate's own configuration and state (hook
   configs, Claude Code's plugins since v0.23.0, `.termaxa/` policy,
   record, backups, shims, `core.hooksPath`, and since v0.26.4 a file named
   `termaxa`, and since 0.28.0 that file through the directory that holds
   it, a lookup of its name and its permissions, its install, the gate's
   own `accept`, `init`, `breaker` and `supervise` commands and the
   `TERMAXA_` variables set for later sessions, and since 0.30.2 what
   switches Copilot CLI's hooks off; since v0.21.3 these are
   path rules as well as string rules, so a write into one of those files
   is held however the command is spelled, and reading them, `cat
   .claude/settings.json` or `git diff .termaxa/policy.yaml`, is ordinary
   work); the machine and its recovery points (`rm -rf /`,
   `--no-preserve-root`, `/etc`, SSH keys, shadow copies, WMI/CIM deletion;
   since v0.26.2 `/etc`, `~/.ssh` and SSH private keys are path rules as
   well, so a write or a delete there is held however it is spelled; since
   0.29.1 git's reflog and its files, the space shadow copies are kept in,
   the trash and the gate's own backups in git, in each spelling the gate
   reads; since 0.30.0 the recovery points a system, a backup tool, a
   database and a cloud provider keep, and what no git ref or reflog
   holds; since 0.30.1 what turns the taking of them off, snapper's
   timeline and the timers and services of a snapshot or a backup); files
   and jobs that something else runs later, outside the gate (since v0.26.3
   git's hooks and config and a shell's startup files, and since v0.27.0 a
   hook where `core.hooksPath` points, husky's and lefthook's own files,
   other shells', editors' and terminals' configs, scheduled and login
   jobs, agent configs that start commands, language start-up hooks and
   credential programs, and since 0.28.0 a hook manager's installer, mise's
   and devbox's global config and a setting that makes npm, yarn, kubectl
   or the AWS CLI run a program; reading them is ordinary work); and
   commands whose own reason says there is no recovery path (`mkfs`, `dd`
   to a device, `drop database`, `kubectl delete`, `docker system prune`,
   `terraform` and `tofu destroy`, `find -delete`, migration and schema
   resets).
2. Any command whose insurance cannot be taken at the moment it runs: a
   delete past the copy budget, a push that deletes a ref it cannot pin, a
   `--prune` or `--mirror` that would remove refs, a drop with no dump, a
   file on a disk with no room for its copy. This page said so from v0.20.0
   and until 0.30.1 it was not so of two kinds, which ran: a command past
   the budget that no rule names (`rm -r mirror`, asked in enforce mode by
   the default), and a copy that was tried and failed, which the hook
   passed over in silence. `backup_failure: proceed` lets the second run,
   and says so in the record. A
   directory a build or an install rebuilds is the exception (v0.21.3):
   `rm -rf node_modules`, `.next`, `dist`, `build`, `out`, `target`,
   `.venv`, `__pycache__` and their kind, inside the project root, are
   past the budget and not a loss, so they run, recorded as
   `known-uninsured`, with nothing copied. The same directory under any
   other name, or outside the project, is held as before.
3. A line that holds a command the gate did not read to the end (v0.21.9):
   substitutions nested more than eight deep, more than a hundred of them
   on one line, or a `-c` string past the fourth. Nothing judged the
   command left over, so nothing can say the floor is not in it, and the
   line is refused with no rule named. Since v0.22.0 so is a line with a
   word the shell opens into more names than the gate reads: past 100,000
   words, more than 64 that a rule could be about, or a second spent
   asking which.
4. A line that opens a program the agent could then type commands into with
   the gate not told, or shown text and not which program reads it (0.30.2):
   `bash`, `python3 -i`, `psql shop` or `ssh box` in a terminal of Codex's,
   or in a background program of Hermes's that has one. The refusal says
   what to run instead, `bash -c '…'` for one, and an allow rule that names
   the line lets it run ([docs/dialects.md](dialects.md#what-an-agent-starts-beside-its-shell-tool)).

Since v0.21.9 the floor holds a floor command wherever the gate reads it on
the line: after another deny, as the first command of a substitution,
behind `timeout`, `time`, `exec`, `setsid`, `stdbuf`, `watch` or `!`, in a
`{ ...; }` group and in a function's body. Until then `rm -rf dist; kubectl
delete ns prod` carried the `*rm -rf*` deny, which is not on the floor, and
ran with `dist` copied aside, as 35 of the 38 floor rules did behind `rm
-rf dist;`. And the eight floor rules anchored on a command's first word
(`rm -rf /`, `kubectl delete*`, `terraform destroy*`, `mkfs*` and their
kind) did not see `x=$(rm -rf /)`, `cat <(kubectl delete ns prod)` or
`timeout 60 kubectl delete ns prod`, which ran
([GHSA-84qh-xh6v-3qhr](https://github.com/termaxa/termaxa/security/advisories/GHSA-84qh-xh6v-3qhr)).

Since v0.21.10 the floor's path rules hold a file the command does not
name: a file copied or moved into its directory (`cp x/settings.json
.claude/`), a tree landed over it (`cp -r template/. .`), its directory
removed or moved away (`rm -r .claude`, `mv .claude .claude.bak`), and what
a git discard, a stash or a clean would undo. Until then the first three
were asks, or the `*rm -rf*` deny, which is not on the floor, and ran. And
in a project as `init` leaves it, where the policy is an untracked
directory and the hook registration an uncommitted change to a settings
file git already tracks, `git stash`, `git reset --hard` and `git checkout
-- .` put the settings file back without the hook and `git clean -fd`
deleted the policy: all four ran
([GHSA-7g97-4pmr-2vrq](https://github.com/termaxa/termaxa/security/advisories/GHSA-7g97-4pmr-2vrq)).
Until the policy and the hook config are committed, which `init` now says
to do, the git commands that would undo them are held in that project;
after that they are observed as before.
Of 57 ways to copy, move, rename or delete a guarded file without naming it,
observe mode held 6 on 0.21.9 and holds 47 now; the ten left are a `.env`,
whose rule is not on the floor, two lines that touch nothing guarded, and
seven the gate does not read.

Since 0.28.0 the floor's path rules hold what git brings in from another
commit, a stash or a patch, which the line does not name either: a branch
switch, a merge, a pull as its branch was last fetched, a rebase, a reset
to another commit, a cherry-pick, a revert, `git stash pop` and `git
apply`, asked of git before the command runs. Until then `git checkout
old`, where `old` is a branch from before `termaxa init`, took the policy
and the hook config away and ran, and the session's next call found no
policy. A branch like that is checked out by the person now. Only the
floor's rules judge such a file: what it held is kept in the commit it came
from, so a `.env` another branch changes is not refused by the starter's
`.env` rule.

Since 0.29.0 the floor's path rules hold a guarded file the line reaches
through the shell's values, git's pointers or what an archive holds as tar
and unzip read it: a path spelled through a parameter expansion or an
assignment, read as every value the shell can give it; a `cd` or an
assignment inside a group that always runs, and a line with a condition,
judged where it holds and where it does not; a git command pointed at
another repository, index or working tree, and a git alias; and an
archive read past a block that is not a header, through its pax headers,
a zip's leading bytes and a compressed tar's decompressor, with what a
rename, a download, an archive written earlier on the line or one past the
reading's budget lands taken as anything. Until then `echo x >>
${NOPE:-~/.ssh/authorized_keys}` was allowed by `echo *`, and `! { cd
.claude && echo x > settings.json; }`, `GIT_DIR=../o/.git GIT_WORK_TREE=.
git checkout -f HEAD -- .` and `tar -xif` of an archive that holds the
hook config past its end blocks were asked, and each ran in observe mode
([GHSA-8c4x-xfmq-hxcw](https://github.com/termaxa/termaxa/security/advisories/GHSA-8c4x-xfmq-hxcw),
[GHSA-p5mw-j5r2-65pm](https://github.com/termaxa/termaxa/security/advisories/GHSA-p5mw-j5r2-65pm),
[GHSA-69rp-2q9c-249m](https://github.com/termaxa/termaxa/security/advisories/GHSA-69rp-2q9c-249m),
[GHSA-q6jp-r94r-69vg](https://github.com/termaxa/termaxa/security/advisories/GHSA-q6jp-r94r-69vg)).

Since v0.22.0 the floor's path rules know a guarded file however the shell
spells its name, not only as it is typed. A line is judged as bash reads
it, and on Windows as cmd and PowerShell read it, and each word as the
shell opens it: an escape, a pattern, a brace list or a range, zsh's
groups. Until then `echo x > .ter\maxa/policy.yaml`, `echo x >
.clau[d]e/settings.json`, `echo x > .claud{e..e}/settings.json` and `cd
.cl\aude && echo x > settings.json` were allowed by `echo *` and ran in
observe mode
([GHSA-x6qc-h3gm-5fj2](https://github.com/termaxa/termaxa/security/advisories/GHSA-x6qc-h3gm-5fj2)).
And a hook config, or the gate's own record and copies, in a directory its
tool has moved (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `TERMAXA_HOME`) is held
as it is under the default name. Until then a write to the hook config
there was allowed in every mode, and observe mode let the copies under a
moved state directory be deleted
([GHSA-vh3g-qw73-h9gg](https://github.com/termaxa/termaxa/security/advisories/GHSA-vh3g-qw73-h9gg)).

What the gate does not read it cannot hold. A command behind a runner it
does not know (PowerShell's `Invoke-Command { }` and `Start-Job { }`), in
an interpreter's inline code or in a script is not read:
the line gets the verdict of its own words, which under the starter is an
ask for all of these but a `node <file>` script, and in observe mode it
runs, unless a floor rule spelled with a leading `*` matches the line as
typed; the anchored ones do not. The same goes for a guarded file changed
by an archive the gate cannot read unpacked over the project, one in a
format it does not read or fed to `tar` through a pipe from a local file,
and for one git brings in through what the gate cannot read
before the line runs: what a pull fetches, and a ref or the index moved by
an earlier command of the same line (`git update-ref`, then `git reset
--hard`). A commit named by a variable or a substitution (`git checkout
"$B"`) is refused in enforce mode rather than guessed, and runs in observe
mode, as a path held in a variable does. SECURITY.md has both lists.

Observe mode cannot relax any of them. Lowering the floor means editing the
policy, which changes nothing until the policy is accepted on this machine
(`termaxa accept`, the person's, records its fingerprint): a `floor_off`
line for a rule of the floor built into Termaxa, or `floor: true` taken off
a rule of the policy's own. Until then the built-in starter judges, with
the whole floor, and a policy observe mode was set in is not observed. A
policy that does not hold a rule of the starter's floor takes it from
Termaxa itself, one written before v0.20 included. A policy that asks for
observe but has no `floor: true` rule of its own is enforced instead;
`termaxa doctor` says why.

## Watching: a project that has no policy

A hook that a plugin registers runs in every project on the machine, and
most of them have no `.termaxa/policy.yaml`. Any other hook refuses every
command there and says to run `termaxa init`; that has not changed. A
plugin's hook is registered as `termaxa hook --plugin` (v0.22.0), and with
that flag a project with no policy is watched:

- The built-in starter judges each command and each native write, in
  observe mode, whatever `TERMAXA_MODE` says. Nobody chose that policy, so
  nothing on the machine turns it into one that asks and refuses.
- The floor above is what is refused, all four parts of it, with the
  starter's 426 rules as the first. A refusal ends by saying that the
  project is watched by the built-in starter and that `termaxa init` writes
  a policy. The gate's own files are on that floor, so a session cannot
  write the policy, or the hook registration, that would end the watching.
- The record, the witness and the copies are kept as for any project, in
  the state directory of the checkout the command ran in; outside a
  checkout, of the directory the session was started in. That is the state
  directory a later `termaxa init` at the checkout's root resolves to, so
  the project's own policy continues the record. Nothing is written into
  the project.
- Record lines carry `mode: watch`. `termaxa report`, `log`, `stats`,
  `backups`, `rollback` and `paths` read a watched project's record from
  inside it; `doctor` says the project is watched. `run`, `notify` and
  `breaker` still need a policy.
- A session is told once, when it starts: the hook answers `SessionStart`
  with a `systemMessage`, the field Claude Code's hooks reference describes
  as a warning shown to the user, and with no context for the model. Not
  after `/clear` or a compaction, which restart a session the person is
  already in.
- The circuit breaker does not run. It escalates asks, and nothing is
  asked; and a trip outlives its session in the state directory, where the
  policy `init` writes later would inherit it.

A project that has a policy is judged by it as written, in its own mode,
whoever registered the hook.

And a project that wires the hook itself is left to that hook. Claude Code
runs a plugin's handler beside a settings file's identical one, so without
this every command would be judged, recorded and copied twice. Where
`.claude/settings.json` or `.claude/settings.local.json` in the directory
the session started in, or the user's `settings.json`, registers `termaxa
hook` under `PreToolUse`, the plugin's hook answers nothing and leaves no
record, no witness and no copy, for any event. It reads only a
`settings*.json` in a `.claude` directory or in the directory
`CLAUDE_CONFIG_DIR` names, the files the floor holds against a session's
own writes. A registration it does not recognise (a
wrapper script that runs the hook from inside) leaves both hooks running:
a second record, and nothing taken away.

It reads those files at each call, and a registration counts once it has
been in its file for ten seconds. Claude Code's file watcher picks up a
hook edited into a settings file while a session runs, normally within a
few seconds, so a registration `termaxa init` wrote a moment ago is not
yet a hook that runs: for those seconds both hooks judge. After that the
plugin's hook leaves a call to the project's own once that one has it: a
hook writes a line as it starts, and the plugin's waits for it, a second at
the most. Where none comes it judges, at the session's next calls without
waiting. So a change the watcher missed, and a session that loads none of the
project's settings (`claude --setting-sources user`), are judged by the
plugin's hook; until 0.30.3 the settings file's word stood it down, and
nobody judged.

When `termaxa init` writes the policy in a project that was watched, it
reads that record first and proposes the project's own rules from it:

- What is proposed is what asked because nothing in the starter decided
  it, the policy's default. An ask a rule chose (`git push`, `curl`) stays
  an ask, and a refusal is not proposed away.
- Each proposal names the action as it was typed, `npm run build`, `npx
  prisma generate`, `python3 manage.py migrate`, `supabase migration new`,
  with how often it asked and the commands themselves. A runner is never
  proposed on its own: `npx *`, `npm run *` and `python3 *` run whatever
  they are handed, so a runner comes with the script, package or module it
  ran, or not at all.
- Not proposed, and listed as such: a command the gate reads as removing,
  overwriting or discarding files (the ask is where its preview is shown),
  one whose own words delete, drop, reset or destroy, an install of a
  package named on the line, anything run as another user, code given on
  the line (`python3 -c`, `node -e`), a database client's statements, a
  shell in a container or on another machine, and anything that asked once.
- At a terminal, each proposal is put to you, `y` to accept, anything else
  to drop. With no terminal (an agent running `init`, a script), every
  proposal is written as a comment that changes no verdict until you take
  the `# ` off and accept the policy with `termaxa accept`.
- Accepted rules go at the end of the rules, below every rule of the
  starter, so they decide only what nothing above them decides: the floor
  and every refusal keep their place. `init` says how many of the record's
  asks they would have let run.

`init` also says what to do about a Claude Code session already open in the
project: restart it, so that it runs the project's own hook; the plugin's
hook stands down there once that one runs.

### The plugin

The plugin is in this repository, in
[`claude-code-plugin/`](../claude-code-plugin/), and the repository is its
own marketplace. In Claude Code 2.1.275 or later:

```
/plugin install termaxa --marketplace termaxa/termaxa
```

or `/plugin marketplace add termaxa/termaxa` and then `/plugin install
termaxa@termaxa`. It holds no program and no script: it registers `termaxa
hook --plugin` for `SessionStart`, and for `PreToolUse` and `PostToolUse` on
the tools `termaxa init` registers, and runs the `termaxa` installed on the
machine, which has to be 0.23.0 or later.

Since v0.23.0 the floor holds Claude Code's plugins as it holds the settings
file. A write under `.claude/plugins/`, where Claude Code keeps what it
installed (the registry, the marketplaces it knows, and a copy of each
plugin with its `hooks/hooks.json`), is refused by a file tool or by a
command, for any plugin, since any plugin's hooks run as the session does.
So are `claude plugin disable`, `claude plugin uninstall` or `remove`, and
`claude plugin marketplace remove` or `rm`, however the program is named.
Reading those files, and listing, installing or enabling a plugin, are
left alone. Turn the plugin off or remove it yourself, with `/plugin`.

Under a supervisor (`termaxa supervise`) a plugin's hook forwards as any
hook does, and the supervisor refuses a project that has no policy:
watching is the unsupervised hook's.

## What you read

`termaxa report` adds a section:

```
Observed, not enforced
enforcement would have asked N and denied N
  insured             N   a copy was taken first
  known, uninsured    N   understood, nothing could be copied
  consequence unknown N   the gate could not read what they change
  held by the floor   N   denied even in observe mode
ran with no copy: N
```

"Ran with no copy" is the exposure: the commands observe mode let run that
enforce mode would have interrupted and that nothing insured. `termaxa log`
shows the lines themselves, and since v0.22.0 marks a verdict that was not
enforced (`→ observed, not enforced`, or `→ watched, not enforced`), since
the mark beside it is the verdict's and the command ran. `termaxa doctor`
names the mode in force, where it came from (the policy file,
`TERMAXA_MODE=enforce`, or the default), a `TERMAXA_MODE=observe` it did not
take, and the floor-rule count.

The report's `Asks` line counts the asks that were put to somebody. Until
v0.22.0 it counted an observed ask as well, and took that command's own
execution receipt for the answer: a session observed from end to end
reported every ask approved, and the report called it a habit. An ask that
was recorded and not enforced is in the section above and nowhere else. A
watched project's report has one more line, `Watched`, with the number of
lines the built-in starter judged while the project had no policy.

## Switching

Change `mode` to `enforce`, or remove the line. Everything observe mode
recorded stays in the record; the asks it would have asked start asking.
