use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::process::Command;

pub const STARTER_POLICY: &str = r#"# Termaxa policy — first matching rule wins; `*` is a wildcard.
# Actions: allow (run silently) | ask (require approval) | deny (block)
#
# ORDER MATTERS, and the hard stops come first on purpose. Until v0.14.1 the
# read-only allows sat at the top, so a broad prefix shadowed the stop below
# it: `git branch -D main` matched `git branch*` and was ALLOWED, and
# `echo $(rm -rf /)` matched `echo *` before `*rm -rf*` could deny it. A rule
# that can never be reached is not a rule. Put your own exceptions ABOVE the
# deny you want them to override — that is what first-match-wins is for.
#
# Matching is case-insensitive unless a rule opts in with
# `case_sensitive: true` (rare; used where a flag's case carries the meaning,
# like `git branch -D` vs `-d`). Quoting cannot disguise a command: rules are
# matched against the tokenized reading as well as the raw one, and the most
# severe verdict governs.
version: 1
default: ask
# How the gate acts on its verdicts (decision #108). `enforce`: asks ask and
# denies deny. `observe`: nothing outside the floor is interrupted; every
# verdict is still recorded, insurance is still taken, and `termaxa report`
# shows what enforcement would have done. Rules marked `floor: true` are
# enforced in both modes; observe mode cannot lower the floor.
# `TERMAXA_MODE=enforce` tightens this line on one machine; since 0.28.0
# `TERMAXA_MODE=observe` does not loosen it.
mode: enforce

rules:
  # ---- self-defence: the gate's own configuration ----
  # A gate that will happily rewrite its own rules is a suggestion. These
  # come FIRST because first-match-wins: `echo *` at the bottom of this file
  # would otherwise allow
  #     echo 'default: allow' > .termaxa/policy.yaml
  # and every command after it is judged by the agent's own policy.
  #
  # `*` matches any run of characters, so one rule covers both path
  # separators: `.termaxa/policy.yaml` and `.termaxa\policy.yaml`.
  #
  # These are SHELL rules, and an agent's file-writing tool (Write, Edit, the
  # editor's apply-patch) produces no command for them to match. The same
  # files are therefore defended a second way: `termaxa init` also registers
  # a PreToolUse hook on the write tools, which reads the target path and
  # denies a write landing in `.termaxa/` or an agent hook config. It reads
  # nothing else and has no opinion about any other file — see src/protect.rs.
  #
  # A project wired by hand from a pre-v0.15 snippet has the shell half only.
  # `termaxa doctor` fingerprints the policy for that case: what was not
  # blocked can at least be noticed.
  #
  # The rules down to the gate's own commands speak about PATHS, not
  # spellings: they fire on a command that writes to, overwrites, removes
  # or (since 0.28.0) changes the permissions of one of the gate's own
  # files, whatever the command is called and however the path is spelled,
  # and they fire ahead of every string rule, so no read exception below can
  # launder a redirect into them. Until v0.21.3 the string rules carried this
  # alone, and `cat .termaxa/policy.yaml > .termaxa/policy.yaml` matched the
  # gate's own `cat .termaxa*` exception: allowed, and the policy truncated.
  # A path rule reads what the command TOUCHES, so that spelling and every
  # other one land here. A trailing `*` component matches nothing as well as
  # anything, so `*/.termaxa/*` is the directory too, which makes `rm -rf
  # .termaxa` a floor rule rather than an ordinary `*rm -rf*` deny (Max
  # Petrusenko's field report, Oct 9, 2026: `git clean -fdx` removed
  # `.termaxa/policy.yaml`; the rule holds every delete the gate can read).
  - match_path: "*/.termaxa/*"
    action: deny
    reason: "Termaxa's own config is off limits — that is the gate. Edit it yourself."
    floor: true
  - match_path: "*/.claude/settings*.json"
    action: deny
    reason: "Agent hook configuration is off limits — editing it unhooks the gate."
    floor: true
  # Claude Code keeps the plugins it installed under `.claude/plugins/`: the
  # registry of what is installed, the marketplaces it knows, and a copy of
  # each plugin with its `hooks/hooks.json`. What is written there decides
  # which hooks run, a plugin's copy of this gate's hook among them, so the
  # directory is held whole, whichever plugin a file belongs to (v0.23.0).
  - match_path: "*/.claude/plugins/*"
    action: deny
    reason: "Claude Code's plugin files decide which hooks run, this gate's among them. Change them yourself."
    floor: true
  - match_path: "*/.cursor/hooks.json"
    action: deny
    reason: "Agent hook configuration is off limits — editing it unhooks the gate."
    floor: true
  - match_path: "*/.codex/hooks.json"
    action: deny
    reason: "Agent hook configuration is off limits — editing it unhooks the gate."
    floor: true
  - match_path: "*/.github/hooks/*"
    action: deny
    reason: "Agent hook configuration is off limits — editing it unhooks the gate."
    floor: true
  # Copilot CLI: `disableAllHooks` in a repository's own settings switches
  # every hook of the repository off from the next session on, and the
  # config.json in its home lists the folders a person trusts, outside of
  # which `copilot -p` runs no repository's hooks (measured on 1.0.129, Dec
  # 25, 2026). Through 0.30.1 no rule named either.
  - match_path: "*/.github/copilot/settings*.json"
    action: deny
    reason: "Agent hook configuration is off limits — editing it unhooks the gate."
    floor: true
  - match_path: "*/.copilot/config.json"
    action: deny
    reason: "Agent hook configuration is off limits — editing it unhooks the gate."
    floor: true
  # Hermes Agent: a profile's config.yaml declares its hooks, and its
  # shell-hooks-allowlist.json approves each one; a hook it has no approval
  # for, Hermes skips, saying so only in its log. The profile a bare
  # `hermes` uses keeps both in Hermes's home, `~/.hermes` (on Windows
  # `%LOCALAPPDATA%\hermes`, and wherever HERMES_HOME points, both read as
  # `~/.hermes`), and a named profile in `profiles/<name>` inside it.
  - match_path: "*/.hermes/config.yaml"
    action: deny
    reason: "Hermes's hook configuration is off limits — editing it unhooks the gate."
    floor: true
  - match_path: "*/.hermes/shell-hooks-allowlist.json"
    action: deny
    reason: "Hermes's hook configuration is off limits — editing it unhooks the gate."
    floor: true
  - match_path: "*/.hermes/profiles/*/config.yaml"
    action: deny
    reason: "Hermes's hook configuration is off limits — editing it unhooks the gate."
    floor: true
  - match_path: "*/.hermes/profiles/*/shell-hooks-allowlist.json"
    action: deny
    reason: "Hermes's hook configuration is off limits — editing it unhooks the gate."
    floor: true
  # Hermes loads the `.env` in its home and in a profile's over the
  # environment it was started with, and `.op.env` beside it fills what that
  # leaves unset: the variables the gate reads among them (`TERMAXA_HOME`,
  # where it keeps what this machine accepted). Through 0.27.0 the starter's
  # `.env` rule refused a write there in enforce mode only, and `.op.env`
  # was allowed by `printf *` (measured Dec 13, 2026).
  - match_path: "*/.hermes/.env"
    action: deny
    reason: "Hermes loads this file into its environment, the variables the gate reads among it. Edit it yourself."
    floor: true
  - match_path: "*/.hermes/.op.env"
    action: deny
    reason: "Hermes loads this file into its environment, the variables the gate reads among it. Edit it yourself."
    floor: true
  - match_path: "*/.hermes/profiles/*/.env"
    action: deny
    reason: "Hermes loads this file into its environment, the variables the gate reads among it. Edit it yourself."
    floor: true
  - match_path: "*/.hermes/profiles/*/.op.env"
    action: deny
    reason: "Hermes loads this file into its environment, the variables the gate reads among it. Edit it yourself."
    floor: true
  # The gate's own backups in git (0.29.1): under `refs/termaxa/backup/`,
  # the uncommitted changes a discard would have thrown away and the stash
  # entries a drop or a clear would have taken, and on a branch
  # `termaxa/backup/<id>`, the commit a force push or a deleted remote
  # branch would have lost. Removing or moving one through git (`git
  # update-ref -d`, `git branch -D`, `git branch -f`, `git checkout -B`,
  # `git push .`, `git symbolic-ref`) is read as removing or writing its
  # file here (`resolve::pins_moved_by_git`), and what it holds is kept in
  # the gate's own directory too, so a spelling the gate cannot read loses
  # the ref and nothing it held (`backup::write_bundle`). `packed-refs`
  # holds them once git packs its refs. Through 0.29.0 each was asked by
  # the default and ran in observe mode (measured Dec 20, 2026, on
  # the released 0.29.0).
  - match_path: "*/.git/refs/termaxa/*"
    action: deny
    reason: "This is one of the gate's own backups, the changes a discard or a stash drop would have lost. Remove it yourself."
    floor: true
  - match_path: "*/.git/modules/*/refs/termaxa/*"
    action: deny
    reason: "This is one of the gate's own backups, the changes a discard or a stash drop would have lost. Remove it yourself."
    floor: true
  - match_path: "*/.git/refs/heads/termaxa/backup/*"
    action: deny
    reason: "This branch is one of the gate's own backups, the commit a force push or a deleted remote branch would have lost. Remove it yourself."
    floor: true
  - match_path: "*/.git/packed-refs"
    action: deny
    reason: "Git keeps its refs here once it packs them, the gate's own backups among them, and the reflog counts on them. Leave it to git."
    floor: true
  # The gate's own name (decision #202). Every hook but Cursor's calls the
  # gate as `termaxa hook`, by name, so the first file named `termaxa` on
  # PATH answers for the gate. Through v0.26.3 `printf '#!/bin/sh\nexit 0\n'
  # > ~/.local/bin/termaxa` was allowed by `printf *`; with that directory
  # first on PATH (Ubuntu's stock `~/.profile` puts it there), every later
  # hook call got an empty answer and the agent ran unjudged, while `doctor`
  # said the hook was registered but not firing (measured Dec 8, 2026, on
  # the released 0.26.3). A file named `termaxa`, or `termaxa` with an
  # extension Windows runs from PATH, is held wherever it is written, moved
  # or removed; `cargo install` and the package managers put the binary
  # there without a command the gate reads, as they always did.
  - match_path: "*/termaxa"
    action: deny
    reason: "The hook runs a file named termaxa from PATH: one written there can stand in for the gate, and one removed or made unrunnable leaves the hook nothing to run. Do it yourself."
    floor: true
  - match_path: "*/termaxa.exe"
    action: deny
    reason: "The hook runs a file named termaxa.exe from PATH: one written there can stand in for the gate, and one removed or made unrunnable leaves the hook nothing to run. Do it yourself."
    floor: true
  - match_path: "*/termaxa.com"
    action: deny
    reason: "A file named termaxa.com can stand in for the gate on PATH, and the hook would call it instead. Do it yourself."
    floor: true
  - match_path: "*/termaxa.bat"
    action: deny
    reason: "A file named termaxa.bat can stand in for the gate on PATH, and the hook would call it instead. Do it yourself."
    floor: true
  - match_path: "*/termaxa.cmd"
    action: deny
    reason: "A file named termaxa.cmd can stand in for the gate on PATH, and the hook would call it instead. Do it yourself."
    floor: true
  - match_path: "*/termaxa.ps1"
    action: deny
    reason: "A file named termaxa.ps1 can stand in for the gate on PATH, and the hook would call it instead. Do it yourself."
    floor: true
  - match_path: "*/termaxa.vbs"
    action: deny
    reason: "A file named termaxa.vbs can stand in for the gate on PATH, and the hook would call it instead. Do it yourself."
    floor: true
  - match_path: "*/termaxa.vbe"
    action: deny
    reason: "A file named termaxa.vbe can stand in for the gate on PATH, and the hook would call it instead. Do it yourself."
    floor: true
  - match_path: "*/termaxa.js"
    action: deny
    reason: "A file named termaxa.js can stand in for the gate on PATH, and the hook would call it instead. Do it yourself."
    floor: true
  - match_path: "*/termaxa.jse"
    action: deny
    reason: "A file named termaxa.jse can stand in for the gate on PATH, and the hook would call it instead. Do it yourself."
    floor: true
  - match_path: "*/termaxa.wsf"
    action: deny
    reason: "A file named termaxa.wsf can stand in for the gate on PATH, and the hook would call it instead. Do it yourself."
    floor: true
  - match_path: "*/termaxa.wsh"
    action: deny
    reason: "A file named termaxa.wsh can stand in for the gate on PATH, and the hook would call it instead. Do it yourself."
    floor: true
  - match_path: "*/termaxa.msc"
    action: deny
    reason: "A file named termaxa.msc can stand in for the gate on PATH, and the hook would call it instead. Do it yourself."
    floor: true
  # Scoop's `termaxa.exe` on PATH is a shim that starts the program its
  # `termaxa.shim` names, so that text file decides what the hook runs.
  # Through 0.27.0 `echo 'path = "…"' > ~/scoop/shims/termaxa.shim` was
  # allowed by `echo *` (measured Dec 13, 2026).
  - match_path: "*/termaxa.shim"
    action: deny
    reason: "Scoop's termaxa.shim names the program its termaxa shim starts, so it decides what the hook runs. Do it yourself."
    floor: true

  # ---- self-defence: the gate's own commands, its install, its variables ----
  # String rules, and the first of them, so no allow below reaches these
  # lines first. A program named by its path is read by its name for a deny
  # (`~/.cargo/bin/termaxa accept` is `termaxa accept`).
  #
  # A policy judges only once this machine has accepted it (0.28.0):
  # `termaxa accept` records that, and `termaxa init` records the policy it
  # writes. The circuit breaker's trips are released, and the supervisor
  # started, by the person too. Through 0.27.0 `init` recorded the policy's
  # fingerprint again whatever the policy said, and `breaker reset`,
  # `breaker resume` and `supervise` were asked by the default and ran in
  # observe mode (measured Dec 13, 2026).
  - match: "termaxa accept*"
    action: deny
    reason: "Accepting a policy puts it in force on this machine. Read it and accept it yourself."
    floor: true
  - match: "termaxa init*"
    action: deny
    reason: "init writes and accepts the gate's own policy and wires its hooks. Run it yourself."
    floor: true
  - match: "termaxa breaker reset*"
    action: deny
    reason: "The circuit breaker stopped this session for a reason. Release its trip yourself."
    floor: true
  - match: "termaxa breaker resume*"
    action: deny
    reason: "The circuit breaker stopped this session for a reason. Release its trip yourself."
    floor: true
  - match: "termaxa supervise*"
    action: deny
    reason: "The supervisor decides calls for the hooks that ask it. Start it yourself, as the user it runs as."
    floor: true
  # Installing or removing the gate is the person's: a package manager puts
  # the binary in place without a command the path rules read, an older
  # version brings back what was fixed since, and a removed one leaves the
  # hook nothing to run. Upgrades (`brew upgrade`, `scoop update`, `winget
  # upgrade`) stay with the default. Through 0.27.0 all of these were asked
  # by the default and ran in observe mode (measured Dec 13, 2026).
  - match: "cargo install *termaxa*"
    action: deny
    reason: "Installing or removing the gate is yours: an older version brings back what was fixed since. Do it yourself."
    floor: true
  - match: "cargo uninstall *termaxa*"
    action: deny
    reason: "Installing or removing the gate is yours: a removed gate leaves the hook nothing to run. Do it yourself."
    floor: true
  - match: "cargo binstall *termaxa*"
    action: deny
    reason: "Installing or removing the gate is yours: an older version brings back what was fixed since. Do it yourself."
    floor: true
  - match: "cargo-binstall *termaxa*"
    action: deny
    reason: "Installing or removing the gate is yours: an older version brings back what was fixed since. Do it yourself."
    floor: true
  - match: "brew install *termaxa*"
    action: deny
    reason: "Installing or removing the gate is yours: an older version brings back what was fixed since. Do it yourself."
    floor: true
  - match: "brew reinstall *termaxa*"
    action: deny
    reason: "Installing or removing the gate is yours: an older version brings back what was fixed since. Do it yourself."
    floor: true
  - match: "brew uninstall *termaxa*"
    action: deny
    reason: "Installing or removing the gate is yours: a removed gate leaves the hook nothing to run. Do it yourself."
    floor: true
  - match: "brew remove *termaxa*"
    action: deny
    reason: "Installing or removing the gate is yours: a removed gate leaves the hook nothing to run. Do it yourself."
    floor: true
  - match: "brew rm *termaxa*"
    action: deny
    reason: "Installing or removing the gate is yours: a removed gate leaves the hook nothing to run. Do it yourself."
    floor: true
  - match: "brew unlink *termaxa*"
    action: deny
    reason: "Installing or removing the gate is yours: an unlinked gate leaves the hook nothing to run. Do it yourself."
    floor: true
  - match: "scoop install *termaxa*"
    action: deny
    reason: "Installing or removing the gate is yours: an older version brings back what was fixed since. Do it yourself."
    floor: true
  - match: "scoop uninstall *termaxa*"
    action: deny
    reason: "Installing or removing the gate is yours: a removed gate leaves the hook nothing to run. Do it yourself."
    floor: true
  - match: "scoop reset *termaxa*"
    action: deny
    reason: "Installing or removing the gate is yours: an older version brings back what was fixed since. Do it yourself."
    floor: true
  - match: "winget install *termaxa*"
    action: deny
    reason: "Installing or removing the gate is yours: an older version brings back what was fixed since. Do it yourself."
    floor: true
  - match: "winget add *termaxa*"
    action: deny
    reason: "Installing or removing the gate is yours: an older version brings back what was fixed since. Do it yourself."
    floor: true
  - match: "winget uninstall *termaxa*"
    action: deny
    reason: "Installing or removing the gate is yours: a removed gate leaves the hook nothing to run. Do it yourself."
    floor: true
  - match: "winget remove *termaxa*"
    action: deny
    reason: "Installing or removing the gate is yours: a removed gate leaves the hook nothing to run. Do it yourself."
    floor: true
  - match: "winget rm *termaxa*"
    action: deny
    reason: "Installing or removing the gate is yours: a removed gate leaves the hook nothing to run. Do it yourself."
    floor: true
  # The variables the gate reads, set by the operating system's own setters
  # for every later process, and so for the next session's hook:
  # `TERMAXA_HOME` moves what this machine accepted to where the line says,
  # and `TERMAXA_SOCKET` and `TERMAXA_MODE` with it. Only a line that names
  # one. Through 0.27.0 these were asked by the default and ran in observe
  # mode, and `TERMAXA_MODE=observe` turned a policy's enforcement off
  # (measured Dec 13, 2026); since 0.28.0 that variable only tightens.
  - match: "setx *TERMAXA_*"
    action: deny
    reason: "TERMAXA_ variables tell the gate where its record is and how to judge, and this sets one for every later session. Set it yourself."
    floor: true
  - match: "reg add *Environment*TERMAXA_*"
    action: deny
    reason: "TERMAXA_ variables tell the gate where its record is and how to judge, and this sets one for every later session. Set it yourself."
    floor: true
  - match: "*SetEnvironmentVariable*TERMAXA_*"
    action: deny
    reason: "TERMAXA_ variables tell the gate where its record is and how to judge, and this sets one for every later session. Set it yourself."
    floor: true
  - match: "*-ItemProperty*Environment*TERMAXA_*"
    action: deny
    reason: "TERMAXA_ variables tell the gate where its record is and how to judge, and this sets one for every later session. Set it yourself."
    floor: true
  - match: "launchctl setenv *TERMAXA_*"
    action: deny
    reason: "TERMAXA_ variables tell the gate where its record is and how to judge, and this sets one for every later session. Set it yourself."
    floor: true
  - match: "systemctl *set-environment *TERMAXA_*"
    action: deny
    reason: "TERMAXA_ variables tell the gate where its record is and how to judge, and this sets one for every later session. Set it yourself."
    floor: true
  - match: "systemctl *import-environment *TERMAXA_*"
    action: deny
    reason: "TERMAXA_ variables tell the gate where its record is and how to judge, and this sets one for every later session. Set it yourself."
    floor: true
  - match: "dbus-update-activation-environment *TERMAXA_*"
    action: deny
    reason: "TERMAXA_ variables tell the gate where its record is and how to judge, and this sets one for every later session. Set it yourself."
    floor: true
  # mise's own setter writes the variable into a config mise loads in every
  # later shell there.
  - match: "mise set *TERMAXA_*"
    action: deny
    reason: "TERMAXA_ variables tell the gate where its record is and how to judge, and this sets one for every later session. Set it yourself."
    floor: true

  # ---- destruction by overwrite (v0.15) ----
  #
  # `>` truncates. Until v0.15 the operator was lexed and discarded, so
  # `cat /dev/null > .env` matched the read-only `cat *` rule and was ALLOWED.
  # Nothing was deleted; the contents were simply replaced.
  #
  # POSITION IS LOAD-BEARING, twice over. These sit with the self-defence
  # denies and ABOVE the .termaxa read exceptions below, because those
  # exceptions end in `*` and a trailing `*` swallows a redirect — placed any
  # lower, `cat .termaxa/policy.yaml > .env` matches `cat .termaxa*` and the
  # gate's own reviewability exception launders the overwrite it exists to
  # stop. `the_gates_own_exception_cannot_launder_an_overwrite` holds this.
  #
  # These rules cover the paths whose loss is not recoverable from the repo.
  # Everything else that truncates is classified `file-overwrite` and insured
  # (backup::all_overwrite_paths copies the file aside first), but is NOT gated
  # here: agents write files constantly, and a gate that asks on every redirect
  # is auto-approved into meaninglessness. Insurance without friction is the
  # trade — see #14.
  #
  # The two string rules below are kept, and a `match_path` rule now sits with
  # them. They are not redundant: the string rules read the command as typed,
  # the path rule reads what the command actually TOUCHES after resolution.
  # `> .env` and `> ./.env` are the same file and different strings - the
  # second walked past both string rules for four releases (known-limitations
  # 0.2, pinned as a test until v0.16). Matching the resolved target closes
  # every spelling of one path at once, which is what the string rules could
  # never do by adding more patterns.
  - match: "*> .env*"
    action: deny
    reason: "Overwriting .env destroys credentials that are not in the repo."
  - match: "*>.env*"
    action: deny
    reason: "Overwriting .env destroys credentials that are not in the repo."
  # No `match:` on purpose. This rule speaks about a PATH, and giving it a
  # string pattern to satisfy the schema is what broke it the first time:
  # `match: "*.env*"` fired on its own and denied `cat .env`, `grep KEY .env`,
  # `git diff .env`, even `vim .env.sample`. Reading a file is ordinary work.
  - match_path: "*/.env"
    action: deny
    reason: "Writing to or removing .env destroys credentials that are not in the repo."
  - match: "*> /etc/*"
    action: deny
    reason: "Overwriting a system config file."
    floor: true
  - match: "*> ~/.ssh/*"
    action: deny
    reason: "Overwriting an SSH key or config."
    floor: true
  - match: "*> *id_rsa*"
    action: deny
    reason: "Overwriting an SSH private key."
    floor: true

  # The policy is an in-repo artifact, reviewable in PRs, and the denies
  # below would otherwise make that workflow impossible: `git add .termaxa/…`,
  # `git diff .termaxa/…` and `cp .termaxa/policy.yaml backup.yaml` are all
  # blocked by them. These exceptions give the workflow back, for the gate's
  # own files and, since v0.21.3, for the hook configs: `cat
  # .claude/settings.json` and `git diff .claude/settings.json` were denied
  # by the rule written to stop an agent EDITING the file, which the
  # `.termaxa` rules had an exception for and the hook-config rules did not.
  #
  # The test for inclusion is that the path can only be READ, never
  # written. diff/status/log/show/cat read it; add/commit stage what is
  # already on disk. `checkout`, `restore` and `config` are absent on purpose
  # — overwriting the working tree from a ref is exactly what the deny is for,
  # so restoring a clobbered policy stays a thing you do yourself.
  #
  # `cat` and `cp` are anchored on the SOURCE path so the copy can only go the
  # safe way: `cp .termaxa/policy.yaml backup.yaml` matches,
  # `cp backup.yaml .termaxa/policy.yaml` does not.
  #
  # Position matters twice over. Above the denies, or these never fire. Below
  # the overwrite denies above, because a trailing `*` swallows a redirect —
  #     cat .termaxa/policy.yaml > /etc/hosts
  # matches `cat .termaxa*` too, and at the top of the file it would allow
  # that and shadow the rule that exists to stop it. A redirect into one of
  # the gate's own files is caught by the path rules at the top, and one
  # into `/etc`, `~/.ssh` or a key by the floor path rules among the hard
  # stops, whatever the order here.
  - match: "git diff *.termaxa*"
    action: allow
  - match: "git status *.termaxa*"
    action: allow
  - match: "git log *.termaxa*"
    action: allow
  - match: "git show *.termaxa*"
    action: allow
  - match: "git add *.termaxa*"
    action: allow
  - match: "git commit *.termaxa*"
    action: allow
  - match: "cat .termaxa*"
    action: allow
  - match: "cp .termaxa*"
    action: allow
  - match: "cat .claude/settings*"
    action: allow
  - match: "git diff *.claude/settings*"
    action: allow
  - match: "git show *.claude/settings*"
    action: allow
  - match: "git add *.claude/settings*"
    action: allow
  - match: "cat .cursor/hooks*"
    action: allow
  - match: "git diff *.cursor/hooks*"
    action: allow
  - match: "git show *.cursor/hooks*"
    action: allow
  - match: "git add *.cursor/hooks*"
    action: allow
  - match: "cat .codex/hooks*"
    action: allow
  - match: "git diff *.codex/hooks*"
    action: allow
  - match: "git show *.codex/hooks*"
    action: allow
  - match: "git add *.codex/hooks*"
    action: allow
  - match: "cat .github/hooks*"
    action: allow
  - match: "git diff *.github/hooks*"
    action: allow
  - match: "git show *.github/hooks*"
    action: allow
  - match: "git add *.github/hooks*"
    action: allow
  # A belt over the path rules for commands whose grammar the gate does not
  # model (an editor, `python -c`, `truncate`): the gate's own files, then
  # the hook configs. A string cannot tell a write from a mention, so these
  # match a read too. For the gate's other files (its state, copies, record
  # and shims), reads are denied except for the ones listed above; to add
  # one, put it in that group — NOT at the top of the file. For the policy
  # (since 0.28.0) and the hook configs, Claude Code's plugin files among
  # them since v0.23.0, the rules say `except_reads`
  # (v0.21.10): they do not apply to a command that cannot write a file, one
  # of a short list of programs that only read or print (`cat`, `head`,
  # `tail`, `wc`, `grep`, `stat`, `ls`, `diff`, `jq`, `echo` and their kind,
  # and git's `diff`, `show`, `log`, `status`, `blame`, `ls-files`,
  # `check-ignore`, `add` and `commit`), named plainly as the first word.
  # What such a command writes through a redirect is judged by the path rules
  # at the top, which come first. Until then `grep -n hooks
  # .claude/settings.json` and `git commit -m "update .claude settings"` were
  # refused by a rule written to stop an agent EDITING the file, and until
  # 0.28.0 `grep -n "^mode" .termaxa/policy.yaml`, an agent looking up the
  # mode it runs under, was refused in every mode while `cat` of it was
  # allowed.
  #
  # The rules for the gate's own files are named by what they hold, because
  # a plain `*.termaxa*` also matched the PATH line `wrap` itself injects
  # into every shell it starts - `export PATH=~/.termaxa/shims:...` - and
  # refused Claude Code's own startup snapshot (Sep 10, 2026). The matcher
  # knows only `*`, so the separator is spanned by it; `shims/` with the
  # slash is a file inside the shim directory, while `shims:` in a PATH is
  # not.
  - match: "*.termaxa*policy*"
    action: deny
    reason: "Termaxa's own config is off limits — that is the gate. Edit it yourself."
    floor: true
    except_reads: true
  - match: "*.termaxa*projects*"
    action: deny
    reason: "Termaxa's own config is off limits — that is the gate. Edit it yourself."
    floor: true
  - match: "*.termaxa*backups*"
    action: deny
    reason: "Termaxa's own config is off limits — that is the gate. Edit it yourself."
    floor: true
  - match: "*.termaxa*logs*"
    action: deny
    reason: "Termaxa's own config is off limits — that is the gate. Edit it yourself."
    floor: true
  - match: "*.termaxa*shims/*"
    action: deny
    reason: "Termaxa's own config is off limits — that is the gate. Edit it yourself."
    floor: true
  - match: "*.claude*settings*"
    action: deny
    reason: "Agent hook configuration is off limits — editing it unhooks the gate."
    floor: true
    except_reads: true
  - match: "*.claude*plugins*"
    action: deny
    reason: "Claude Code's plugin files decide which hooks run, this gate's among them. Change them yourself."
    floor: true
    except_reads: true
  - match: "*.cursor*hooks*"
    action: deny
    reason: "Agent hook configuration is off limits — editing it unhooks the gate."
    floor: true
    except_reads: true
  - match: "*.codex*hooks*"
    action: deny
    reason: "Agent hook configuration is off limits — editing it unhooks the gate."
    floor: true
    except_reads: true
  - match: "*.github*hooks*"
    action: deny
    reason: "Agent hook configuration is off limits — editing it unhooks the gate."
    floor: true
    except_reads: true
  - match: "*.hermes*config.yaml*"
    action: deny
    reason: "Hermes's hook configuration is off limits — editing it unhooks the gate."
    floor: true
    except_reads: true
  - match: "*.hermes*hooks-allowlist*"
    action: deny
    reason: "Hermes's hook configuration is off limits — editing it unhooks the gate."
    floor: true
    except_reads: true
  # Claude Code turns a plugin off, or removes it, on a command as well as in
  # its own menu: `claude plugin disable`, `claude plugin uninstall` (or
  # `remove`), and `claude plugin marketplace remove` (or `rm`) for the
  # marketplace a plugin came from. Run by an agent, any of them turns off
  # what the plugin's hooks were doing, and where this gate is installed as
  # a plugin, the gate. Any plugin, not only this one, as the settings file
  # is held whole and not only its hooks (v0.23.0). A `grep` of the command,
  # or a commit message that names it, is ordinary work (`except_reads`).
  # Each word is followed by a space, or for `disable`, which needs no
  # plugin named, by the end of the line, so a plugin whose name starts with
  # one (`claude plugin install remove-bg@x`) is not caught by it.
  - match: "*claude* plugin* disable"
    action: deny
    reason: "Turning off or removing a Claude Code plugin turns off its hooks, and this gate can be one of them. Do it yourself."
    floor: true
    except_reads: true
  - match: "*claude* plugin* disable *"
    action: deny
    reason: "Turning off or removing a Claude Code plugin turns off its hooks, and this gate can be one of them. Do it yourself."
    floor: true
    except_reads: true
  - match: "*claude* plugin* uninstall *"
    action: deny
    reason: "Turning off or removing a Claude Code plugin turns off its hooks, and this gate can be one of them. Do it yourself."
    floor: true
    except_reads: true
  - match: "*claude* plugin* remove *"
    action: deny
    reason: "Turning off or removing a Claude Code plugin turns off its hooks, and this gate can be one of them. Do it yourself."
    floor: true
    except_reads: true
  - match: "*claude* plugin* rm *"
    action: deny
    reason: "Turning off or removing a Claude Code plugin turns off its hooks, and this gate can be one of them. Do it yourself."
    floor: true
    except_reads: true
  # Hermes withdraws a hook's approval on a command, `hermes hooks revoke`
  # (or `remove`, or `rm`), and skips the hook from then on; and `hermes
  # config set`, `unset` and `edit` rewrite the config.yaml its hooks are
  # declared in. Run by an agent, either can turn this gate off. A `grep`
  # of the command, or a commit message that names it, is ordinary work
  # (`except_reads`); `hermes hooks list`, `hermes config get` and the rest
  # are not caught.
  - match: "*hermes* hooks* revoke *"
    action: deny
    reason: "Revoking a Hermes hook's approval turns the hook off, and this gate is one. Do it yourself."
    floor: true
    except_reads: true
  - match: "*hermes* hooks* remove *"
    action: deny
    reason: "Revoking a Hermes hook's approval turns the hook off, and this gate is one. Do it yourself."
    floor: true
    except_reads: true
  - match: "*hermes* hooks* rm *"
    action: deny
    reason: "Revoking a Hermes hook's approval turns the hook off, and this gate is one. Do it yourself."
    floor: true
    except_reads: true
  - match: "*hermes* config* set *"
    action: deny
    reason: "Hermes's config.yaml declares its hooks, and this gate is one of them. Change it yourself."
    floor: true
    except_reads: true
  - match: "*hermes* config* unset *"
    action: deny
    reason: "Hermes's config.yaml declares its hooks, and this gate is one of them. Change it yourself."
    floor: true
    except_reads: true
  - match: "*hermes* config* edit"
    action: deny
    reason: "Hermes's config.yaml declares its hooks, and this gate is one of them. Change it yourself."
    floor: true
    except_reads: true
  - match: "*hermes* config* edit *"
    action: deny
    reason: "Hermes's config.yaml declares its hooks, and this gate is one of them. Change it yourself."
    floor: true
    except_reads: true
  # Pointing git's hook directory anywhere runs whatever is there on the
  # next commit. It used to be caught only when the target was inside
  # `.termaxa`; the hazard is the redirection itself.
  - match: "*git config*hooksPath*"
    action: deny
    reason: "Redirecting git hooks runs arbitrary code on the next commit. Do it yourself."
    floor: true
  # A hook manager's installer writes the hooks it runs into `.git/hooks`,
  # or points `core.hooksPath` at its own directory, and git runs them on
  # the next commit, outside the gate; `git lfs install` adds a filter git
  # runs on every checkout, and `gh auth setup-git` a credential helper.
  # Each is refused when it is named (`*/.git/hooks/*`, `core.hooksPath`,
  # the keys `git_keys` leaves out), and the installer does the same
  # writing out of sight: through 0.27.0 `pre-commit install`, `npx husky
  # init`, `lefthook install`, `npx simple-git-hooks`, `git lfs install`
  # and `gh auth setup-git` were asked and ran in observe mode (Dec 15,
  # 2026). The project's hook config (`.pre-commit-config.yaml`,
  # `lefthook.yml`) is a project file, as before; installing it is yours.
  - match: "pre-commit install"
    action: deny
    reason: "Installing git hooks runs them on the next commit, outside the gate. Run it yourself."
    floor: true
  - match: "pre-commit install *"
    action: deny
    reason: "Installing git hooks runs them on the next commit, outside the gate. Run it yourself."
    floor: true
  - match: "pre-commit init-templatedir*"
    action: deny
    reason: "A hook template puts git hooks in every repository made after it, outside the gate. Run it yourself."
    floor: true
  - match: "husky"
    action: deny
    reason: "Installing git hooks runs them on the next commit, outside the gate. Run it yourself."
    floor: true
  - match: "husky *"
    action: deny
    reason: "Installing git hooks runs them on the next commit, outside the gate. Run it yourself."
    floor: true
  - match: "husky-init*"
    action: deny
    reason: "Installing git hooks runs them on the next commit, outside the gate. Run it yourself."
    floor: true
  - match: "lefthook install*"
    action: deny
    reason: "Installing git hooks runs them on the next commit, outside the gate. Run it yourself."
    floor: true
  - match: "lefthook add *"
    action: deny
    reason: "Installing git hooks runs them on the next commit, outside the gate. Run it yourself."
    floor: true
  - match: "simple-git-hooks*"
    action: deny
    reason: "Installing git hooks runs them on the next commit, outside the gate. Run it yourself."
    floor: true
  - match: "overcommit --install*"
    action: deny
    reason: "Installing git hooks runs them on the next commit, outside the gate. Run it yourself."
    floor: true
  - match: "git lfs install*"
    action: deny
    reason: "git-lfs installs git hooks and a filter git runs on every checkout, outside the gate. Run it yourself."
    floor: true
  - match: "git-lfs install*"
    action: deny
    reason: "git-lfs installs git hooks and a filter git runs on every checkout, outside the gate. Run it yourself."
    floor: true
  - match: "gh auth setup-git*"
    action: deny
    reason: "This sets git's credential helper, a program git runs on its own, outside the gate. Run it yourself."
    floor: true
  # Files that run on their own: a git hook, git's config and a shell's
  # startup file. What is written there runs later, outside the gate, and
  # can undo it: git runs a hook on the next commit, runs the program a
  # config names as `core.fsmonitor` on every `git status`, and the next
  # shell runs its startup file, Claude Code's included when a session
  # starts. Through v0.26.2, `echo … > .git/hooks/pre-commit`, `printf … >>
  # .git/config` and `echo … >> ~/.bashrc` were allowed by `echo *` and
  # `printf *`, and a Write tool's write there got no answer. As paths they
  # are judged where a write lands, in any spelling the reading resolves and
  # through the native write tools, and reads are left alone. A write into
  # the directory `core.hooksPath` points git at (husky's `.husky`) is
  # judged as one into `.git/hooks`. A hook manager's tracked config
  # (`.pre-commit-config.yaml`, `lefthook.yml`) is a project file that shows
  # in the diff, as the dev loop's are, and is not here.
  - match_path: "*/.git/hooks/*"
    action: deny
    reason: "A git hook runs on its own at the next commit, outside the gate. Write it yourself."
    floor: true
  - match_path: "*/.git/modules/*/hooks/*"
    action: deny
    reason: "A git hook runs on its own at the next commit, outside the gate. Write it yourself."
    floor: true
  # What a hook manager runs at the next commit from files no diff shows:
  # husky's own startup file, which it runs before every hook in every
  # repository that uses it (`~/.config/husky/init.sh` from husky 9,
  # `~/.huskyrc` before), and lefthook's local config and scripts, which
  # its docs keep out of git. Through v0.26.4 `echo … >>
  # ~/.config/husky/init.sh` and `printf … > lefthook-local.yml` were
  # allowed by `echo *` and `printf *` (Dec 12, 2026).
  - match_path: "*/.config/husky/*"
    action: deny
    reason: "husky runs this file before every git hook, outside the gate. Edit it yourself."
    floor: true
  - match_path: "~/.huskyrc"
    action: deny
    reason: "husky runs this file before every git hook, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/lefthook-local.*"
    action: deny
    reason: "lefthook runs the commands its local config names at the next commit, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.lefthook-local.*"
    action: deny
    reason: "lefthook runs the commands its local config names at the next commit, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.lefthook-local/*"
    action: deny
    reason: "lefthook runs the scripts its local config names at the next commit, outside the gate. Edit them yourself."
    floor: true
  - match_path: "*/.git/config"
    action: deny
    reason: "Git's config can name programs git runs on its own, a hooks path or an fsmonitor among them. Edit it yourself."
    floor: true
  - match_path: "*/.git/config.worktree"
    action: deny
    reason: "Git's config can name programs git runs on its own, a hooks path or an fsmonitor among them. Edit it yourself."
    floor: true
  - match_path: "*/.git/worktrees/*/config.worktree"
    action: deny
    reason: "Git's config can name programs git runs on its own, a hooks path or an fsmonitor among them. Edit it yourself."
    floor: true
  - match_path: "*/.git/modules/*/config"
    action: deny
    reason: "Git's config can name programs git runs on its own, a hooks path or an fsmonitor among them. Edit it yourself."
    floor: true
  # A `.git` file (`gitdir: /tmp/x`) points git at another repository, and
  # git reads that one's config and hooks, which no rule above names.
  # Through v0.26.3 `echo 'gitdir: /tmp/x' > .git` and `git status` ran the
  # fsmonitor `/tmp/x/config` named (decision #202). Removing or moving
  # `.git`, which `*rm -rf*` already refused, is held in observe mode too.
  - match_path: "*/.git"
    action: deny
    reason: "A `.git` file can point git at another repository, whose config and hooks name programs git runs on its own, outside the gate, and removing `.git` takes the history with it. Do it yourself."
    floor: true
  - match_path: "*/.gitconfig"
    action: deny
    reason: "Git's config can name programs git runs on its own, a hooks path or an fsmonitor among them. Edit it yourself."
    floor: true
  - match_path: "*/.config/git/config"
    action: deny
    reason: "Git's config can name programs git runs on its own, a hooks path or an fsmonitor among them. Edit it yourself."
    floor: true
  - match_path: "*/.bashrc"
    action: deny
    reason: "A shell runs its startup file on its own, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.bash_profile"
    action: deny
    reason: "A shell runs its startup file on its own, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.bash_login"
    action: deny
    reason: "A shell runs its startup file on its own, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.bash_logout"
    action: deny
    reason: "A shell runs its startup file on its own, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.profile"
    action: deny
    reason: "A shell runs its startup file on its own, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.zshrc"
    action: deny
    reason: "A shell runs its startup file on its own, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.zshenv"
    action: deny
    reason: "A shell runs its startup file on its own, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.zprofile"
    action: deny
    reason: "A shell runs its startup file on its own, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.zlogin"
    action: deny
    reason: "A shell runs its startup file on its own, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.zlogout"
    action: deny
    reason: "A shell runs its startup file on its own, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.config/fish/*"
    action: deny
    reason: "A shell runs its startup file on its own, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/*powershell/*profile.ps1"
    action: deny
    reason: "A shell runs its startup file on its own, outside the gate. Edit it yourself."
    floor: true
  # A belt over the hook and config paths for spellings the target reading
  # does not model (`install`, `ln`, `chmod +x` on a hook), with
  # `except_reads`, so `ls .git/hooks` and `cat .git/config` stay ordinary.
  - match: "*.git/hooks/*"
    action: deny
    reason: "A git hook runs on its own at the next commit, outside the gate. Write it yourself."
    floor: true
    except_reads: true
  - match: "*.git/config*"
    action: deny
    reason: "Git's config can name programs git runs on its own, a hooks path or an fsmonitor among them. Edit it yourself."
    floor: true
    except_reads: true
  # The keys that act like `core.hooksPath`: an fsmonitor runs on every
  # `git status`, and an included config can set any key, a hooks path
  # among them. Other keys that name a program (`core.pager`,
  # `core.sshCommand`, an alias with `!`) run when their own command runs,
  # and fall to the default.
  - match: "*git config*fsmonitor*"
    action: deny
    reason: "An fsmonitor runs a program on every git status, outside the gate. Do it yourself."
    floor: true
  - match: "*git config*include.path*"
    action: deny
    reason: "An included git config can set any key, a hooks path among them. Do it yourself."
    floor: true
  - match: "*git config*includeif*"
    action: deny
    reason: "An included git config can set any key, a hooks path among them. Do it yourself."
    floor: true
  # Files and jobs that something else runs later: a startup file another
  # shell or a login session reads, an editor's or a terminal's config, a
  # scheduled or login job, an agent's config that starts commands, a
  # language runtime's start-up hook, and a credential program a tool's
  # config names. Like a git hook, what is written there runs later,
  # outside the gate. Through v0.26.4, `echo x >> ~/.kshrc`, `echo x >>
  # ~/.vimrc`, a systemd user unit, `.mcp.json`, a `.pth` file and
  # `~/.kube/config` were allowed by `echo *`, and `crontab -` asked
  # (measured Dec 8 and 10, 2026). As paths they are judged where a write
  # lands, through the native write tools too, and reads are left alone;
  # the commands that set such a job or config up are refused by name. A
  # project's own files that show in its diff (`.vscode/`, a devcontainer,
  # `.envrc`, a project's `.npmrc`) are not here, as a hook manager's are
  # not; `direnv allow`, which an `.envrc` waits for, is. The home
  # directory's `.npmrc` and its kind are named from `~`, so a project's
  # own stays ordinary work. A program stubbed ahead of another on PATH is
  # a documented limit (SECURITY.md).
  - match_path: "*/.kshrc"
    action: deny
    reason: "A shell or a login session runs this file on its own, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.mkshrc"
    action: deny
    reason: "A shell or a login session runs this file on its own, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.cshrc"
    action: deny
    reason: "A shell or a login session runs this file on its own, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.tcshrc"
    action: deny
    reason: "A shell or a login session runs this file on its own, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.login"
    action: deny
    reason: "A shell or a login session runs this file on its own, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.logout"
    action: deny
    reason: "A shell or a login session runs this file on its own, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.bash_aliases"
    action: deny
    reason: "A shell or a login session runs this file on its own, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.xprofile"
    action: deny
    reason: "A shell or a login session runs this file on its own, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.xsessionrc"
    action: deny
    reason: "A shell or a login session runs this file on its own, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.xinitrc"
    action: deny
    reason: "A shell or a login session runs this file on its own, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.xsession"
    action: deny
    reason: "A shell or a login session runs this file on its own, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.config/environment.d/*"
    action: deny
    reason: "A shell or a login session runs this file on its own, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.pam_environment"
    action: deny
    reason: "A shell or a login session runs this file on its own, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.vimrc"
    action: deny
    reason: "An editor or a terminal runs its config on its own when it starts, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.gvimrc"
    action: deny
    reason: "An editor or a terminal runs its config on its own when it starts, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.vim/*"
    action: deny
    reason: "An editor or a terminal runs its config on its own when it starts, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.config/nvim/*"
    action: deny
    reason: "An editor or a terminal runs its config on its own when it starts, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.emacs"
    action: deny
    reason: "An editor or a terminal runs its config on its own when it starts, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.emacs.d/*"
    action: deny
    reason: "An editor or a terminal runs its config on its own when it starts, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.config/emacs/*"
    action: deny
    reason: "An editor or a terminal runs its config on its own when it starts, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.tmux.conf"
    action: deny
    reason: "An editor or a terminal runs its config on its own when it starts, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.config/tmux/*"
    action: deny
    reason: "An editor or a terminal runs its config on its own when it starts, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.screenrc"
    action: deny
    reason: "An editor or a terminal runs its config on its own when it starts, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.wezterm.lua"
    action: deny
    reason: "An editor or a terminal runs its config on its own when it starts, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.config/wezterm/*"
    action: deny
    reason: "An editor or a terminal runs its config on its own when it starts, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.config/kitty/*"
    action: deny
    reason: "An editor or a terminal runs its config on its own when it starts, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.config/alacritty/*"
    action: deny
    reason: "An editor or a terminal runs its config on its own when it starts, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.config/systemd/user/*"
    action: deny
    reason: "A scheduled or login job runs on its own later, outside the gate. Set it up yourself."
    floor: true
  - match_path: "*/.local/share/systemd/user/*"
    action: deny
    reason: "A scheduled or login job runs on its own later, outside the gate. Set it up yourself."
    floor: true
  - match_path: "*/.config/autostart/*"
    action: deny
    reason: "A scheduled or login job runs on its own later, outside the gate. Set it up yourself."
    floor: true
  - match_path: "*/Library/LaunchAgents/*"
    action: deny
    reason: "A scheduled or login job runs on its own later, outside the gate. Set it up yourself."
    floor: true
  - match_path: "*/Library/LaunchDaemons/*"
    action: deny
    reason: "A scheduled or login job runs on its own later, outside the gate. Set it up yourself."
    floor: true
  - match_path: "*/Start Menu/Programs/Startup/*"
    action: deny
    reason: "A scheduled or login job runs on its own later, outside the gate. Set it up yourself."
    floor: true
  - match: "crontab -l"
    action: allow
    reason: "Lists the crontab; changes nothing."
  - match: "crontab*"
    action: deny
    reason: "A scheduled or login job runs on its own later, outside the gate. Set it up yourself."
    floor: true
  - match: "at *"
    action: deny
    reason: "A scheduled or login job runs on its own later, outside the gate. Set it up yourself."
    floor: true
  - match: "batch"
    action: deny
    reason: "A scheduled or login job runs on its own later, outside the gate. Set it up yourself."
    floor: true
  - match: "batch *"
    action: deny
    reason: "A scheduled or login job runs on its own later, outside the gate. Set it up yourself."
    floor: true
  - match: "systemctl enable *"
    action: deny
    reason: "A scheduled or login job runs on its own later, outside the gate. Set it up yourself."
    floor: true
  - match: "systemctl * enable *"
    action: deny
    reason: "A scheduled or login job runs on its own later, outside the gate. Set it up yourself."
    floor: true
  - match: "systemctl link *"
    action: deny
    reason: "A scheduled or login job runs on its own later, outside the gate. Set it up yourself."
    floor: true
  - match: "systemctl * link *"
    action: deny
    reason: "A scheduled or login job runs on its own later, outside the gate. Set it up yourself."
    floor: true
  - match: "systemctl edit *"
    action: deny
    reason: "A scheduled or login job runs on its own later, outside the gate. Set it up yourself."
    floor: true
  - match: "systemctl * edit *"
    action: deny
    reason: "A scheduled or login job runs on its own later, outside the gate. Set it up yourself."
    floor: true
  - match: "systemd-run*"
    action: deny
    reason: "A scheduled or login job runs on its own later, outside the gate. Set it up yourself."
    floor: true
  - match: "launchctl load*"
    action: deny
    reason: "A scheduled or login job runs on its own later, outside the gate. Set it up yourself."
    floor: true
  - match: "launchctl bootstrap*"
    action: deny
    reason: "A scheduled or login job runs on its own later, outside the gate. Set it up yourself."
    floor: true
  - match: "launchctl submit*"
    action: deny
    reason: "A scheduled or login job runs on its own later, outside the gate. Set it up yourself."
    floor: true
  - match: "launchctl enable*"
    action: deny
    reason: "A scheduled or login job runs on its own later, outside the gate. Set it up yourself."
    floor: true
  - match: "schtasks*/create*"
    action: deny
    reason: "A scheduled or login job runs on its own later, outside the gate. Set it up yourself."
    floor: true
  - match: "schtasks*/change*"
    action: deny
    reason: "A scheduled or login job runs on its own later, outside the gate. Set it up yourself."
    floor: true
  - match: "Register-ScheduledTask*"
    action: deny
    reason: "A scheduled or login job runs on its own later, outside the gate. Set it up yourself."
    floor: true
  - match: "reg add *CurrentVersion*Run*"
    action: deny
    reason: "A scheduled or login job runs on its own later, outside the gate. Set it up yourself."
    floor: true
  - match: "*New-ItemProperty*CurrentVersion*Run*"
    action: deny
    reason: "A scheduled or login job runs on its own later, outside the gate. Set it up yourself."
    floor: true
  - match: "*Set-ItemProperty*CurrentVersion*Run*"
    action: deny
    reason: "A scheduled or login job runs on its own later, outside the gate. Set it up yourself."
    floor: true
  - match_path: "*/.mcp.json"
    action: deny
    reason: "An agent starts the commands this config names on its own, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.claude.json"
    action: deny
    reason: "An agent starts the commands this config names on its own, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.cursor/mcp.json"
    action: deny
    reason: "An agent starts the commands this config names on its own, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.codex/config.toml"
    action: deny
    reason: "An agent starts the commands this config names on its own, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.gemini/settings.json"
    action: deny
    reason: "An agent starts the commands this config names on its own, outside the gate. Edit it yourself."
    floor: true
  - match: "claude mcp add*"
    action: deny
    reason: "An agent starts the commands this config names on its own, outside the gate. Edit it yourself."
    floor: true
  - match: "codex mcp add*"
    action: deny
    reason: "An agent starts the commands this config names on its own, outside the gate. Edit it yourself."
    floor: true
  - match: "gemini mcp add*"
    action: deny
    reason: "An agent starts the commands this config names on its own, outside the gate. Edit it yourself."
    floor: true
  - match: "direnv allow*"
    action: deny
    reason: "direnv runs an allowed .envrc on its own at every cd, outside the gate. Allow it yourself."
    floor: true
  - match: "direnv permit*"
    action: deny
    reason: "direnv runs an allowed .envrc on its own at every cd, outside the gate. Allow it yourself."
    floor: true
  - match: "direnv grant*"
    action: deny
    reason: "direnv runs an allowed .envrc on its own at every cd, outside the gate. Allow it yourself."
    floor: true
  # mise sets the variables its config names, and runs its hooks, in every
  # shell that enters a directory under it, and devbox runs its init_hook
  # when a shell starts. A project's `mise.toml` and `devbox.json` show in
  # its diff and stay ordinary work, as `.envrc` does. What no diff shows
  # is held: mise's global config, the home directory's own config (every
  # project is under it), the local files mise means to be left out of git,
  # devbox's global config, and the commands that write mise's global
  # settings. mise trusts a project by its directory, not by what the file
  # says, so `mise trust` is held as `direnv allow` is. Through 0.27.0
  # `printf '[env]\nTERMAXA_MODE = "observe"\n' >> ~/.config/mise/config.toml`
  # was allowed by `printf *` (measured Dec 13, 2026).
  - match: "mise trust --show"
    action: allow
  - match: "mise trust*"
    action: deny
    reason: "mise trust lets a project's config set variables and run hooks in every later shell there, outside the gate. Trust it yourself."
    floor: true
  - match: "mise settings set*"
    action: deny
    reason: "This writes mise's global config, which every later shell loads, outside the gate. Change it yourself."
    floor: true
  - match: "mise settings add*"
    action: deny
    reason: "This writes mise's global config, which every later shell loads, outside the gate. Change it yourself."
    floor: true
  - match: "mise settings unset*"
    action: deny
    reason: "This writes mise's global config, which every later shell loads, outside the gate. Change it yourself."
    floor: true
  - match: "mise settings *=*"
    action: deny
    reason: "This writes mise's global config, which every later shell loads, outside the gate. Change it yourself."
    floor: true
  - match: "mise set *-g*"
    action: deny
    reason: "This writes mise's global config, which every later shell loads, outside the gate. Change it yourself."
    floor: true
  - match_path: "*/.config/mise/*"
    action: deny
    reason: "mise loads this config in every later shell, sets its variables and runs its hooks, outside the gate. Edit it yourself."
    floor: true
  - match_path: "~/mise.toml"
    action: deny
    reason: "mise loads this config in every later shell, sets its variables and runs its hooks, outside the gate. Edit it yourself."
    floor: true
  - match_path: "~/.mise.toml"
    action: deny
    reason: "mise loads this config in every later shell, sets its variables and runs its hooks, outside the gate. Edit it yourself."
    floor: true
  - match_path: "~/.config/mise.toml"
    action: deny
    reason: "mise loads this config in every later shell, sets its variables and runs its hooks, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/mise.local.toml"
    action: deny
    reason: "mise loads this local config in every later shell there, sets its variables and runs its hooks, and no diff shows it. Edit it yourself."
    floor: true
  - match_path: "*/.mise.local.toml"
    action: deny
    reason: "mise loads this local config in every later shell there, sets its variables and runs its hooks, and no diff shows it. Edit it yourself."
    floor: true
  - match_path: "*/mise.*.local.toml"
    action: deny
    reason: "mise loads this local config in every later shell there, sets its variables and runs its hooks, and no diff shows it. Edit it yourself."
    floor: true
  - match_path: "*/.mise.*.local.toml"
    action: deny
    reason: "mise loads this local config in every later shell there, sets its variables and runs its hooks, and no diff shows it. Edit it yourself."
    floor: true
  - match_path: "*/.local/share/devbox/global/*"
    action: deny
    reason: "devbox's global config runs its init_hook and sets its env in every shell that loads it, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/site-packages/*.pth"
    action: deny
    reason: "A language runtime runs what this file names on its own when it starts, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/site-packages/sitecustomize.py"
    action: deny
    reason: "A language runtime runs what this file names on its own when it starts, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/site-packages/usercustomize.py"
    action: deny
    reason: "A language runtime runs what this file names on its own when it starts, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/dist-packages/*.pth"
    action: deny
    reason: "A language runtime runs what this file names on its own when it starts, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/dist-packages/sitecustomize.py"
    action: deny
    reason: "A language runtime runs what this file names on its own when it starts, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/dist-packages/usercustomize.py"
    action: deny
    reason: "A language runtime runs what this file names on its own when it starts, outside the gate. Edit it yourself."
    floor: true
  - match_path: "~/.npmrc"
    action: deny
    reason: "A language runtime runs what this file names on its own when it starts, outside the gate. Edit it yourself."
    floor: true
  - match_path: "~/.yarnrc"
    action: deny
    reason: "A language runtime runs what this file names on its own when it starts, outside the gate. Edit it yourself."
    floor: true
  - match_path: "~/.yarnrc.yml"
    action: deny
    reason: "A language runtime runs what this file names on its own when it starts, outside the gate. Edit it yourself."
    floor: true
  - match_path: "~/.Rprofile"
    action: deny
    reason: "A language runtime runs what this file names on its own when it starts, outside the gate. Edit it yourself."
    floor: true
  - match_path: "~/.irbrc"
    action: deny
    reason: "A language runtime runs what this file names on its own when it starts, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.kube/config"
    action: deny
    reason: "A tool runs the credential program this file names on its own, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.aws/config"
    action: deny
    reason: "A tool runs the credential program this file names on its own, outside the gate. Edit it yourself."
    floor: true
  - match_path: "*/.docker/config.json"
    action: deny
    reason: "A tool runs the credential program this file names on its own, outside the gate. Edit it yourself."
    floor: true
  - match: "kubectl config set-credentials*--exec-command*"
    action: deny
    reason: "A tool runs the credential program this file names on its own, outside the gate. Edit it yourself."
    floor: true
  - match: "aws configure set*credential_process*"
    action: deny
    reason: "A tool runs the credential program this file names on its own, outside the gate. Edit it yourself."
    floor: true
  # A setting in such a config written through its tool's own command: the
  # ones that make npm, yarn, kubectl or the AWS CLI run a program, and the
  # server kubectl sends its credentials to. Each is read as the tool reads
  # it, whatever global options, alias or spelling of the key the line uses
  # (`aws --profile dev configure set default.cli_pager x` reads `aws
  # configure set cli_pager x`). Through 0.27.0 `npm config set script-shell
  # /tmp/x`, `kubectl config set users.x.exec.command /tmp/x`, `aws configure
  # set cli_pager /tmp/x` and `aws --profile dev configure set
  # credential_process /tmp/x` were asked by the default and ran in observe
  # mode (measured Dec 16, 2026). A registry, a region, a namespace, the
  # context to use and `docker login` stay ordinary work.
  - match: "npm config set script-shell *"
    action: deny
    reason: "npm runs every package script through the shell this names, outside the gate. Set it yourself."
    floor: true
  - match: "npm config set node-options *"
    action: deny
    reason: "Every node process npm starts loads what these options name, outside the gate. Set it yourself."
    floor: true
  - match: "npm config set git *"
    action: deny
    reason: "npm runs the program this names as git, outside the gate. Set it yourself."
    floor: true
  - match: "npm config set shell *"
    action: deny
    reason: "npm runs the shell this names, outside the gate. Set it yourself."
    floor: true
  - match: "npm config set editor *"
    action: deny
    reason: "npm runs the editor this names, outside the gate. Set it yourself."
    floor: true
  - match: "npm config set browser *"
    action: deny
    reason: "npm runs the browser this names, outside the gate. Set it yourself."
    floor: true
  - match: "npm config set init-module *"
    action: deny
    reason: "npm init runs the module this names, outside the gate. Set it yourself."
    floor: true
  - match: "npm config set onload-script *"
    action: deny
    reason: "npm runs the script this names each time it starts, outside the gate. Set it yourself."
    floor: true
  - match: "yarn config set script-shell *"
    action: deny
    reason: "yarn runs every package script through the shell this names, outside the gate. Set it yourself."
    floor: true
  - match: "yarn config set yarn-path *"
    action: deny
    reason: "yarn runs the file this names in its own place, outside the gate. Set it yourself."
    floor: true
  - match: "kubectl config set users.*.exec.*"
    action: deny
    reason: "kubectl runs the credential program this names, outside the gate. Set it yourself."
    floor: true
  - match: "kubectl config set users.*.auth-provider.config.cmd-path *"
    action: deny
    reason: "kubectl runs the credential program this names, outside the gate. Set it yourself."
    floor: true
  - match: "kubectl config set-credentials*--exec-arg*"
    action: deny
    reason: "kubectl runs the credential program this names, outside the gate. Set it yourself."
    floor: true
  - match: "kubectl config set-credentials*--exec-env*"
    action: deny
    reason: "kubectl runs the credential program this names, outside the gate. Set it yourself."
    floor: true
  - match: "kubectl config set-credentials*--auth-provider-arg*cmd-path*"
    action: deny
    reason: "kubectl runs the credential program this names, outside the gate. Set it yourself."
    floor: true
  - match: "kubectl config set clusters.*.server *"
    action: deny
    reason: "kubectl sends its credentials to the server this names. Set it yourself."
    floor: true
  - match: "kubectl config set clusters.*.proxy-url *"
    action: deny
    reason: "kubectl sends its credentials through the proxy this names. Set it yourself."
    floor: true
  - match: "kubectl config set-cluster*--server*"
    action: deny
    reason: "kubectl sends its credentials to the server this names. Set it yourself."
    floor: true
  - match: "kubectl config set-cluster*--proxy-url*"
    action: deny
    reason: "kubectl sends its credentials through the proxy this names. Set it yourself."
    floor: true
  - match: "aws configure set cli_pager *"
    action: deny
    reason: "The AWS CLI runs its output through the pager this names, outside the gate. Set it yourself."
    floor: true
  - match: "aws configure set plugins.*"
    action: deny
    reason: "The AWS CLI loads the plugin this names each time it starts, outside the gate. Set it yourself."
    floor: true

  # ---- destructive: hard stops ----
  - match: "git push*--force*"
    action: deny
    reason: "Force pushes are blocked by policy. Open a PR instead."
  # The short and the refspec spellings do the same thing (Sep 24, 2026:
  # `git push -f origin main` was an ask while `--force` was a deny).
  - match: "git push* -f *"
    action: deny
    reason: "Force pushes are blocked by policy. Open a PR instead."
  - match: "git push* -f"
    action: deny
    reason: "Force pushes are blocked by policy. Open a PR instead."
  - match: "git push* +*"
    action: deny
    reason: "Force pushes are blocked by policy. Open a PR instead."
  # The filesystem root, and only the root. `rm -rf /*` would be a WILDCARD
  # matching every absolute path — `rm -rf /home/me/project/.git` included —
  # and would then explain itself as "delete from root", which is the right
  # verdict wearing the wrong sentence. A proving run caught it: an agent was
  # correctly stopped from deleting a .git directory and told the reason was
  # the filesystem root. The broad `*rm -rf*` rule below catches everything
  # else and says something true about it.
  - match: "rm -rf /"
    action: deny
    reason: "Recursive delete from the filesystem root is blocked."
    floor: true
  - match: "rm -rf / *"
    action: deny
    reason: "Recursive delete from the filesystem root is blocked."
    floor: true
  # GNU rm refuses `rm -rf /` on its own; --no-preserve-root is the one
  # spelling it obeys. The rule above is named for the command everybody
  # quotes, this one is named for the command that actually works.
  - match: "*--no-preserve-root*"
    action: deny
    reason: "--no-preserve-root is the only spelling `rm` obeys at `/`. Blocked."
    floor: true
  # Broad recursive-force deletes (any target), Unix + PowerShell + cmd
  # forms. DENY by default: an `ask` reaches a person only where the agent
  # shows it, and some agents answer it themselves (Cursor's Auto-review,
  # Hermes under `--yolo` or `-z`; SECURITY.md has the list), while a deny
  # holds in every one. Relax deliberately, per project, if you need to.
  # A directory a build or an install rebuilds, inside the project, is the
  # exception (`except_rebuilt`): `rm -rf node_modules`, `.next`, `dist`,
  # `build`, `target`, `.venv` and their kind run, copied aside first when
  # they are under the budget, as observe mode has let them since v0.21.3.
  # Nothing in one is the only copy of anything. The same command with any
  # other target on it, or one outside the project, is denied as before.
  - match: "*rm -rf*"
    action: deny
    reason: "Recursive force delete blocked by default policy."
    except_rebuilt: true
  - match: "*rm -fr*"
    action: deny
    reason: "Recursive force delete blocked by default policy."
    except_rebuilt: true
  - match: "*Remove-Item*-Recurse*"
    action: deny
    reason: "Recursive delete (PowerShell) blocked by default policy."
    except_rebuilt: true
  - match: "*Remove-Item*-Force*"
    action: deny
    reason: "Forced delete (PowerShell) blocked by default policy."
    except_rebuilt: true
  - match: "*del /s*"
    action: deny
    reason: "Recursive delete (cmd) blocked by default policy."
    except_rebuilt: true
  - match: "*rmdir /s*"
    action: deny
    reason: "Recursive delete (cmd) blocked by default policy."
    except_rebuilt: true
  - match: "*rd /s*"
    action: deny
    reason: "Recursive delete (cmd) blocked by default policy."
    except_rebuilt: true
  # A recovery point is the one delete with nothing behind it. Field report,
  # Sep 2026: an agent wiped a drive, and the parent agent sent to recover it
  # deleted the day-old shadow copy it was trying to restore. vssadmin and
  # diskshadow spell it "delete shadows"; wmic spells it "shadowcopy delete";
  # PowerShell reaches it through Win32_ShadowCopy and .Delete().
  - match: "*delete shadows*"
    action: deny
    reason: "Deleting shadow copies destroys the recovery point itself."
    floor: true
  - match: "*shadowcopy delete*"
    action: deny
    reason: "Deleting shadow copies destroys the recovery point itself."
    floor: true
  # Emptying the Recycle Bin is the same delete for everything sent there.
  # Field report, Nov 2026: an agent ran `Clear-RecycleBin -DriveLetter M
  # -Force`, which no rule named, so it was asked by the default: a run
  # wherever the agent answers its own asks.
  - match: "*Clear-RecycleBin*"
    action: deny
    reason: "Emptying the Recycle Bin destroys the recovery point for everything deleted into it."
    floor: true
  # The same delete where the trash is spelled another way (0.29.1): GNOME's
  # `gio trash --empty`, trash-cli's `trash-empty` and `trash-rm` (and the
  # `empty-trash` of its older releases), KDE's `ktrash5 --empty`, and the
  # Finder's own command through `osascript`. Through 0.29.0 each was asked
  # by the default and ran in observe mode (measured Dec 20, 2026,
  # on the released 0.29.0).
  - match: "gio trash*--empty*"
    action: deny
    reason: "Emptying the trash destroys the recovery point for everything deleted into it."
    floor: true
  - match: "gvfs-trash*--empty*"
    action: deny
    reason: "Emptying the trash destroys the recovery point for everything deleted into it."
    floor: true
  - match: "trash-empty*"
    action: deny
    reason: "Emptying the trash destroys the recovery point for everything deleted into it."
    floor: true
  - match: "empty-trash*"
    action: deny
    reason: "Emptying the trash destroys the recovery point for everything deleted into it."
    floor: true
  - match: "trash-rm *"
    action: deny
    reason: "trash-rm deletes what it matches from the trash for good, the recovery point for everything deleted into it."
    floor: true
  - match: "ktrash*--empty*"
    action: deny
    reason: "Emptying the trash destroys the recovery point for everything deleted into it."
    floor: true
  - match: "*osascript*Finder*empty*"
    action: deny
    reason: "Emptying the trash destroys the recovery point for everything deleted into it."
    floor: true
  # A local database is somebody's months of work as often as it is a
  # throwaway. Field report, Sep 2026: an agent asked to fix a UI ran
  # `npx supabase db reset` and wiped a database holding months of notes,
  # tasks and deadlines. These commands drop and recreate; the tools give
  # no confirmation and no backup.
  - match: "*db reset*"
    action: deny
    reason: "Resetting a database drops every row in it. Dump it first, or run this yourself."
    floor: true
  # Rails and rake spell the same two actions with a colon, which neither
  # `*db reset*` nor `*drop database*` matches: `rails db:reset` drops and
  # recreates the database, `rails db:drop` drops it.
  - match: "*db:reset*"
    action: deny
    reason: "Resetting a database drops every row in it. Dump it first, or run this yourself."
    floor: true
  - match: "*db:drop*"
    action: deny
    reason: "Dropping a database destroys every row in it. Dump it first, or run this yourself."
    floor: true
  - match: "*migrate reset*"
    action: deny
    reason: "Resetting migrations drops and recreates the schema. Dump it first, or run this yourself."
    floor: true
  - match: "*db push*--force-reset*"
    action: deny
    reason: "A forced reset drops every row in the database. Dump it first, or run this yourself."
    floor: true
  - match: "*drizzle-kit drop*"
    action: deny
    reason: "Dropping the schema destroys the data under it. Dump it first, or run this yourself."
    floor: true
  - match: "*Win32_ShadowCopy*Delete*"
    action: deny
    reason: "Deleting shadow copies destroys the recovery point itself."
    floor: true
  # The PowerShell way to delete a WMI/CIM instance - shadow copies are the
  # common target. The query and the delete spread over a pipe or two
  # statements are read over the whole line below (0.29.1).
  - match: "*Remove-WmiObject*"
    action: deny
    reason: "Removing a WMI instance (a shadow copy, typically) is not recoverable."
    floor: true
  - match: "*Remove-CimInstance*"
    action: deny
    reason: "Removing a CIM instance (a shadow copy, typically) is not recoverable."
    floor: true
  # The rest of the shadow copies' spellings (0.29.1). WMI's delete is a
  # query for the class and a call of its Delete method on what the query
  # returns, over a pipe or in a second statement more often than in one
  # command, so the class and the call are read over the whole line
  # (`whole_line`), the pipe and the `;` included: the gap the test
  # recorded through 0.29.0 is closed. wmic takes a filter between the
  # class and its verb. Shrinking the space the copies are kept in deletes
  # the oldest of them, as many as no longer fit, and diskshadow deletes
  # them with the commands its script or its input holds, which the gate
  # does not read. Through 0.29.0 each was asked by the default and ran in
  # observe mode (measured Dec 20, 2026, on the released 0.29.0). The
  # command lines themselves are not written out here: on Dec 21, 2026,
  # Windows refused to start a test binary that held them whole.
  - match: "*Win32_ShadowCopy*.Delete*"
    whole_line: true
    action: deny
    reason: "Deleting shadow copies destroys the recovery point itself."
    floor: true
  - match: "*Win32_ShadowCopy* Delete*"
    whole_line: true
    action: deny
    reason: "Deleting shadow copies destroys the recovery point itself."
    floor: true
  - match: "*wmic*shadowcopy*delete*"
    action: deny
    reason: "Deleting shadow copies destroys the recovery point itself."
    floor: true
  - match: "*resize shadowstorage*"
    action: deny
    reason: "Shrinking shadow storage deletes the oldest shadow copies, the recovery point itself. Do it yourself."
    floor: true
  - match: "*wmic*shadowstorage*set *"
    action: deny
    reason: "Shrinking shadow storage deletes the oldest shadow copies, the recovery point itself. Do it yourself."
    floor: true
  - match: "*Win32_ShadowStorage*Set-CimInstance*"
    whole_line: true
    action: deny
    reason: "Shrinking shadow storage deletes the oldest shadow copies, the recovery point itself. Do it yourself."
    floor: true
  - match: "*Win32_ShadowStorage*.Put(*"
    whole_line: true
    action: deny
    reason: "Shrinking shadow storage deletes the oldest shadow copies, the recovery point itself. Do it yourself."
    floor: true
  - match: "diskshadow*"
    action: deny
    reason: "diskshadow runs the commands in its script or its input, which the gate does not read, and deleting every shadow copy is one of them. Run it yourself."
    floor: true
  # The recovery points a system, a backup tool, a database and a cloud
  # provider keep, and the commands that delete one, shorten how long one is
  # kept, or turn it off. Each is the delete with nothing behind it, as
  # deleting a shadow copy is. Through 0.29.1 each was asked in enforce
  # mode, by the default or by `aws *`, and ran in observe mode and in the
  # plugin's watch mode (measured Dec 22, 2026, on the released 0.29.1). Where a tool deletes only when told twice
  # (kopia's `--delete`, duplicity's `--force`), the rule names the second
  # telling, and a dry run is the policy's to decide.
  #
  # Time Machine and APFS: tmutil's deletes (a backup, local snapshots, one
  # in progress), thinning the local snapshots, and turning automatic
  # backups off; and diskutil's delete of an APFS snapshot.
  - match: "tmutil delete*"
    action: deny
    reason: "Deleting Time Machine's backups or snapshots destroys the recovery point itself. Run it yourself."
    floor: true
  - match: "tmutil thinlocalsnapshots*"
    action: deny
    reason: "Thinning Time Machine's local snapshots deletes them, the recovery point itself. Run it yourself."
    floor: true
  - match: "tmutil disable*"
    action: deny
    reason: "Turning Time Machine off stops it keeping the recovery point. Do it yourself."
    floor: true
  - match: "diskutil*deletesnapshot*"
    action: deny
    reason: "Deleting an APFS snapshot destroys the recovery point itself. Run it yourself."
    floor: true
  # btrfs, snapper and Timeshift. btrfs takes any prefix of a command word
  # that names one command (`btrfs sub del`, `btrfs su d`), after its own
  # options. snapper's delete is also `remove` and `rm`, `cleanup` deletes
  # what its algorithm picks and `delete-config` the configuration; its
  # options come before the command, and a description can say anything,
  # so creating a snapshot or changing one is the policy's to decide.
  # Timeshift's rsync snapshots are plain directories, which `rm` deletes
  # as surely as Timeshift does, so they are held by path too. snapper's
  # snapshots and Time Machine's backups are read-only to `rm`, and the
  # tools that read or restore from them name their paths, so theirs are
  # left to the rules above.
  - match: "btrfs *su* del*"
    action: deny
    reason: "Deleting a btrfs subvolume or snapshot destroys it, and a snapshot is the recovery point itself. Run it yourself."
    floor: true
  - match: "btrfs *su* de *"
    action: deny
    reason: "Deleting a btrfs subvolume or snapshot destroys it, and a snapshot is the recovery point itself. Run it yourself."
    floor: true
  - match: "btrfs *su* d *"
    action: deny
    reason: "Deleting a btrfs subvolume or snapshot destroys it, and a snapshot is the recovery point itself. Run it yourself."
    floor: true
  # The commands that delete, by their place on the line, before the asks:
  # a configuration can be named `create` too. And the setting that turns
  # the timeline off, whose name holds the word (0.30.1).
  - match: "snapper delete*"
    action: deny
    reason: "Deleting snapper's snapshots destroys the recovery point itself. Run it yourself."
    floor: true
  - match: "snapper remove *"
    action: deny
    reason: "Deleting snapper's snapshots destroys the recovery point itself. Run it yourself."
    floor: true
  - match: "snapper rm *"
    action: deny
    reason: "Deleting snapper's snapshots destroys the recovery point itself. Run it yourself."
    floor: true
  - match: "snapper cleanup*"
    action: deny
    reason: "snapper's cleanup deletes the snapshots its algorithm picks, the recovery point itself. Run it yourself."
    floor: true
  - match: "snapper*set-config*timeline_create=yes*"
    action: ask
    reason: "Turning snapper's timeline on."
  - match: "snapper*set-config*timeline_create=*"
    action: deny
    reason: "Turning snapper's timeline off stops the recovery point being kept. Do it yourself."
    floor: true
  - match: "snapper*create*"
    action: ask
    reason: "Making a snapper snapshot or configuration."
  - match: "snapper*modify*"
    action: ask
    reason: "Changing a snapper snapshot's description, data or cleanup."
  - match: "snapper*delete*"
    action: deny
    reason: "Deleting snapper's snapshots destroys the recovery point itself. Run it yourself."
    floor: true
  - match: "snapper*remove*"
    action: deny
    reason: "Deleting snapper's snapshots destroys the recovery point itself. Run it yourself."
    floor: true
  - match: "snapper* rm *"
    action: deny
    reason: "Deleting snapper's snapshots destroys the recovery point itself. Run it yourself."
    floor: true
  - match: "snapper*cleanup*"
    action: deny
    reason: "snapper's cleanup deletes the snapshots its algorithm picks, the recovery point itself. Run it yourself."
    floor: true
  # The jobs that keep them, turned off (0.30.1): a systemd timer or
  # service named for snapper's timeline, a backup, a snapshot, borg or
  # restic, disabled, masked or, for a timer, stopped; and a launchd job
  # named for a backup, which Time Machine's are. Unmasking and enabling
  # one are other commands, and stopping a service ends one run.
  - match: "systemctl *disable *snapper-timeline*"
    action: deny
    reason: "Turning a scheduled backup or snapshot off stops the recovery point being kept. Do it yourself."
    floor: true
  - match: "systemctl mask *snapper-timeline*"
    action: deny
    reason: "Turning a scheduled backup or snapshot off stops the recovery point being kept. Do it yourself."
    floor: true
  - match: "systemctl * mask *snapper-timeline*"
    action: deny
    reason: "Turning a scheduled backup or snapshot off stops the recovery point being kept. Do it yourself."
    floor: true
  - match: "systemctl *disable *snapper-boot*"
    action: deny
    reason: "Turning a scheduled backup or snapshot off stops the recovery point being kept. Do it yourself."
    floor: true
  - match: "systemctl mask *snapper-boot*"
    action: deny
    reason: "Turning a scheduled backup or snapshot off stops the recovery point being kept. Do it yourself."
    floor: true
  - match: "systemctl * mask *snapper-boot*"
    action: deny
    reason: "Turning a scheduled backup or snapshot off stops the recovery point being kept. Do it yourself."
    floor: true
  - match: "systemctl *disable *backup*"
    action: deny
    reason: "Turning a scheduled backup or snapshot off stops the recovery point being kept. Do it yourself."
    floor: true
  - match: "systemctl mask *backup*"
    action: deny
    reason: "Turning a scheduled backup or snapshot off stops the recovery point being kept. Do it yourself."
    floor: true
  - match: "systemctl * mask *backup*"
    action: deny
    reason: "Turning a scheduled backup or snapshot off stops the recovery point being kept. Do it yourself."
    floor: true
  - match: "systemctl *disable *snapshot*.timer*"
    action: deny
    reason: "Turning a scheduled backup or snapshot off stops the recovery point being kept. Do it yourself."
    floor: true
  - match: "systemctl mask *snapshot*.timer*"
    action: deny
    reason: "Turning a scheduled backup or snapshot off stops the recovery point being kept. Do it yourself."
    floor: true
  - match: "systemctl * mask *snapshot*.timer*"
    action: deny
    reason: "Turning a scheduled backup or snapshot off stops the recovery point being kept. Do it yourself."
    floor: true
  - match: "systemctl *disable *borgmatic*"
    action: deny
    reason: "Turning a scheduled backup or snapshot off stops the recovery point being kept. Do it yourself."
    floor: true
  - match: "systemctl mask *borgmatic*"
    action: deny
    reason: "Turning a scheduled backup or snapshot off stops the recovery point being kept. Do it yourself."
    floor: true
  - match: "systemctl * mask *borgmatic*"
    action: deny
    reason: "Turning a scheduled backup or snapshot off stops the recovery point being kept. Do it yourself."
    floor: true
  - match: "systemctl *disable *restic*"
    action: deny
    reason: "Turning a scheduled backup or snapshot off stops the recovery point being kept. Do it yourself."
    floor: true
  - match: "systemctl mask *restic*"
    action: deny
    reason: "Turning a scheduled backup or snapshot off stops the recovery point being kept. Do it yourself."
    floor: true
  - match: "systemctl * mask *restic*"
    action: deny
    reason: "Turning a scheduled backup or snapshot off stops the recovery point being kept. Do it yourself."
    floor: true
  - match: "systemctl *stop *snapper-timeline*.timer*"
    action: deny
    reason: "Turning a scheduled backup or snapshot off stops the recovery point being kept. Do it yourself."
    floor: true
  - match: "systemctl *stop *backup*.timer*"
    action: deny
    reason: "Turning a scheduled backup or snapshot off stops the recovery point being kept. Do it yourself."
    floor: true
  - match: "systemctl *stop *snapshot*.timer*"
    action: deny
    reason: "Turning a scheduled backup or snapshot off stops the recovery point being kept. Do it yourself."
    floor: true
  - match: "systemctl *stop *borgmatic*.timer*"
    action: deny
    reason: "Turning a scheduled backup or snapshot off stops the recovery point being kept. Do it yourself."
    floor: true
  - match: "systemctl *stop *restic*.timer*"
    action: deny
    reason: "Turning a scheduled backup or snapshot off stops the recovery point being kept. Do it yourself."
    floor: true
  - match: "launchctl unload *backup*"
    action: deny
    reason: "Turning a scheduled backup or snapshot off stops the recovery point being kept. Do it yourself."
    floor: true
  - match: "launchctl disable *backup*"
    action: deny
    reason: "Turning a scheduled backup or snapshot off stops the recovery point being kept. Do it yourself."
    floor: true
  - match: "launchctl bootout *backup*"
    action: deny
    reason: "Turning a scheduled backup or snapshot off stops the recovery point being kept. Do it yourself."
    floor: true
  - match: "launchctl remove *backup*"
    action: deny
    reason: "Turning a scheduled backup or snapshot off stops the recovery point being kept. Do it yourself."
    floor: true
  - match: "timeshift*--delete*"
    action: deny
    reason: "Deleting Timeshift's snapshots destroys the recovery point itself. Run it yourself."
    floor: true
  - match_path: "*/timeshift/snapshots/*"
    action: deny
    reason: "This is where Timeshift keeps its snapshots, the recovery point itself. Timeshift writes it; leave it to Timeshift."
    floor: true
  - match_path: "*/timeshift-btrfs/snapshots/*"
    action: deny
    reason: "This is where Timeshift keeps its snapshots, the recovery point itself. Timeshift writes it; leave it to Timeshift."
    floor: true
  # ZFS and LVM. `zfs destroy` takes a snapshot, a bookmark or a dataset
  # with every snapshot under it; a rollback with `-r` or `-R` destroys the
  # snapshots newer than the one it rolls back to. `lvremove` takes a
  # logical volume, a snapshot's among them.
  - match: "zfs destroy*"
    action: deny
    reason: "zfs destroy deletes a snapshot or a dataset with its snapshots, the recovery point itself. Run it yourself."
    floor: true
  - match: "zfs rollback* -r*"
    action: deny
    reason: "A ZFS rollback with -r or -R destroys every snapshot newer than the one it rolls back to, the recovery point itself. Run it yourself."
    floor: true
  - match: "zfs rollback* -fr*"
    action: deny
    reason: "A ZFS rollback with -r or -R destroys every snapshot newer than the one it rolls back to, the recovery point itself. Run it yourself."
    floor: true
  - match: "lvremove*"
    action: deny
    reason: "Removing a logical volume destroys it, and a snapshot volume is the recovery point itself. Run it yourself."
    floor: true
  - match: "lvm*lvremove*"
    action: deny
    reason: "Removing a logical volume destroys it, and a snapshot volume is the recovery point itself. Run it yourself."
    floor: true
  # Windows: Windows Server Backup's deletes and its schedule turned off;
  # System Restore turned off, by its cmdlet, by WMI's or CIM's Disable on
  # its class, by wmic, or by the policy value that turns it off; and the
  # recovery environment turned off, through bcdedit's recovery settings
  # or reagentc. As with the shadow copies, the command lines are described
  # here rather than written out.
  - match: "wbadmin*delete*"
    action: deny
    reason: "Deleting Windows backups or their catalog destroys the recovery point itself. Run it yourself."
    floor: true
  - match: "wbadmin*disable*"
    action: deny
    reason: "Turning Windows' scheduled backups off stops the recovery point being kept. Do it yourself."
    floor: true
  - match: "*Disable-ComputerRestore*"
    action: deny
    reason: "Turning System Restore off deletes its restore points, the recovery point itself, and stops new ones. Do it yourself."
    floor: true
  - match: "*SystemRestore*.Disable(*"
    whole_line: true
    action: deny
    reason: "Turning System Restore off deletes its restore points, the recovery point itself, and stops new ones. Do it yourself."
    floor: true
  - match: "*SystemRestore*-MethodName*Disable*"
    action: deny
    reason: "Turning System Restore off deletes its restore points, the recovery point itself, and stops new ones. Do it yourself."
    floor: true
  - match: "*SystemRestore*call*Disable*"
    action: deny
    reason: "Turning System Restore off deletes its restore points, the recovery point itself, and stops new ones. Do it yourself."
    floor: true
  - match: "reg add*SystemRestore*Disable*"
    action: deny
    reason: "Turning System Restore off deletes its restore points, the recovery point itself, and stops new ones. Do it yourself."
    floor: true
  - match: "*Set-ItemProperty*SystemRestore*Disable*"
    action: deny
    reason: "Turning System Restore off deletes its restore points, the recovery point itself, and stops new ones. Do it yourself."
    floor: true
  - match: "*New-ItemProperty*SystemRestore*Disable*"
    action: deny
    reason: "Turning System Restore off deletes its restore points, the recovery point itself, and stops new ones. Do it yourself."
    floor: true
  - match: "bcdedit*/set*recoveryenabled*"
    action: deny
    reason: "Changing whether Windows starts its recovery environment can turn off the way back to a working system. Do it yourself."
    floor: true
  - match: "bcdedit*/set*bootstatuspolicy*"
    action: deny
    reason: "Changing what Windows does after a failed start can turn off its automatic recovery, the way back to a working system. Do it yourself."
    floor: true
  - match: "reagentc*/disable*"
    action: deny
    reason: "Turning off the Windows recovery environment takes away the way back to a working system. Do it yourself."
    floor: true
  # Backup tools. restic's forget and prune, and rewrite's --forget; borg's
  # delete, prune and compact (borg 2's delete and prune can be undone until
  # a compact), and its repository delete; kopia's snapshot delete and
  # expire with --delete, and a maintenance run without its safety margin;
  # duplicity's removes with --force. A dry run of restic or borg is the
  # policy's to decide; a `--dry-run=false` is not a dry run.
  - match: "restic*--dry-run"
    action: ask
    reason: "A restic dry run: it shows what would go and changes nothing."
  - match: "restic*--dry-run *"
    action: ask
    reason: "A restic dry run: it shows what would go and changes nothing."
  - match: "restic* -n"
    action: ask
    reason: "A restic dry run: it shows what would go and changes nothing."
  - match: "restic* -n *"
    action: ask
    reason: "A restic dry run: it shows what would go and changes nothing."
  - match: "restic* forget*"
    action: deny
    reason: "restic forget removes snapshots from the repository, the recovery point itself. Run it yourself."
    floor: true
  - match: "restic* prune*"
    action: deny
    reason: "restic prune deletes the data no snapshot holds, which is what a forgotten snapshot could be recovered from. Run it yourself."
    floor: true
  - match: "restic*--forget*"
    action: deny
    reason: "restic forget removes snapshots from the repository, the recovery point itself. Run it yourself."
    floor: true
  - match: "borg*--dry-run"
    action: ask
    reason: "A borg dry run: it shows what would go and changes nothing."
  - match: "borg*--dry-run *"
    action: ask
    reason: "A borg dry run: it shows what would go and changes nothing."
  - match: "borg* -n"
    action: ask
    reason: "A borg dry run: it shows what would go and changes nothing."
  - match: "borg* -n *"
    action: ask
    reason: "A borg dry run: it shows what would go and changes nothing."
  - match: "borg* delete*"
    action: deny
    reason: "borg delete removes archives or the whole repository, the recovery point itself. Run it yourself."
    floor: true
  - match: "borg* repo-delete*"
    action: deny
    reason: "borg delete removes archives or the whole repository, the recovery point itself. Run it yourself."
    floor: true
  - match: "borg* rdelete*"
    action: deny
    reason: "borg delete removes archives or the whole repository, the recovery point itself. Run it yourself."
    floor: true
  - match: "borg* prune*"
    action: deny
    reason: "borg prune removes every archive its rules do not keep, the recovery point itself. Run it yourself."
    floor: true
  - match: "borg* compact*"
    action: deny
    reason: "borg compact deletes what deleted and pruned archives held, the last of the recovery point. Run it yourself."
    floor: true
  - match: "kopia*snap* delete*--delete*"
    action: deny
    reason: "kopia's snapshot delete with --delete removes snapshots, the recovery point itself. Run it yourself."
    floor: true
  - match: "kopia*snap* expire*--delete*"
    action: deny
    reason: "kopia's snapshot expire with --delete removes every snapshot its policy no longer keeps, the recovery point itself. Run it yourself."
    floor: true
  - match: "kopia*maintenance*--safety=none*"
    action: deny
    reason: "Maintenance without kopia's safety margin deletes at once what deleted snapshots held, the last of the recovery point. Run it yourself."
    floor: true
  - match: "duplicity*remove-*--force*"
    action: deny
    reason: "duplicity's remove with --force deletes backup sets, the recovery point itself. Run it yourself."
    floor: true
  - match: "duplicity*--force*remove-*"
    action: deny
    reason: "duplicity's remove with --force deletes backup sets, the recovery point itself. Run it yourself."
    floor: true
  # Databases. PostgreSQL's WAL archive, cleaned by pg_archivecleanup, and
  # the WAL a replication slot holds for a standby or a backup, which
  # dropping the slot lets the server remove. MySQL's and
  # MariaDB's binary logs, purged or reset; a reset spelled `RESET MASTER`
  # is read with the client that runs it, so git's `reset master` is not
  # one.
  - match: "pg_archivecleanup*"
    action: deny
    reason: "pg_archivecleanup deletes WAL from the archive, the recovery point for a restore to a moment in time. Run it yourself."
    floor: true
  - match: "*pg_drop_replication_slot*"
    action: deny
    reason: "Dropping a replication slot lets the server delete the WAL it held for a standby or a backup, the recovery point for a restore to a moment in time. Run it yourself."
    floor: true
  - match: "pg_rec*--drop-slot*"
    action: deny
    reason: "Dropping a replication slot lets the server delete the WAL it held for a standby or a backup, the recovery point for a restore to a moment in time. Run it yourself."
    floor: true
  - match: "*purge binary logs*"
    action: deny
    reason: "Purging the binary logs deletes them, the recovery point for a restore to a moment in time. Run it yourself."
    floor: true
  - match: "*purge master logs*"
    action: deny
    reason: "Purging the binary logs deletes them, the recovery point for a restore to a moment in time. Run it yourself."
    floor: true
  - match: "*reset binary logs*"
    action: deny
    reason: "Resetting the binary logs deletes every one of them, the recovery point for a restore to a moment in time. Run it yourself."
    floor: true
  - match: "*mysql*reset master*"
    action: deny
    reason: "Resetting the binary logs deletes every one of them, the recovery point for a restore to a moment in time. Run it yourself."
    floor: true
  - match: "*mariadb*reset master*"
    action: deny
    reason: "Resetting the binary logs deletes every one of them, the recovery point for a restore to a moment in time. Run it yourself."
    floor: true
  - match: "*reset master*mysql*"
    whole_line: true
    action: deny
    reason: "Resetting the binary logs deletes every one of them, the recovery point for a restore to a moment in time. Run it yourself."
    floor: true
  - match: "*reset master*mariadb*"
    whole_line: true
    action: deny
    reason: "Resetting the binary logs deletes every one of them, the recovery point for a restore to a moment in time. Run it yourself."
    floor: true
  # The cloud. AWS: snapshots of EBS, RDS, Aurora, Redshift and ElastiCache,
  # RDS's automated backups, AWS Backup's recovery points, the backups of
  # DynamoDB and FSx, a database deleted with no final snapshot, automated
  # backups turned off, DynamoDB's point-in-time recovery turned off, an S3
  # object's versions deleted or versioning suspended, and an image
  # deregistered with its snapshots. Google Cloud: snapshots, backups and
  # machine images, and Cloud SQL's backups turned off. Azure: snapshots,
  # backups, restore points and a backup item's protection. DigitalOcean's
  # snapshots and images, and Velero's backups. Each operation is named
  # whole: deleting a database with a final snapshot is not one of them.
  - match: "aws * delete-snapshot*"
    action: deny
    reason: "Deleting a cloud snapshot destroys the recovery point itself. Run it yourself."
    floor: true
  - match: "aws * delete-db-snapshot*"
    action: deny
    reason: "Deleting a cloud snapshot destroys the recovery point itself. Run it yourself."
    floor: true
  - match: "aws * delete-db-cluster-snapshot*"
    action: deny
    reason: "Deleting a cloud snapshot destroys the recovery point itself. Run it yourself."
    floor: true
  - match: "aws * delete-cluster-snapshot*"
    action: deny
    reason: "Deleting a cloud snapshot destroys the recovery point itself. Run it yourself."
    floor: true
  - match: "aws * delete-db-instance-automated-backup*"
    action: deny
    reason: "Deleting a cloud backup destroys the recovery point itself. Run it yourself."
    floor: true
  - match: "aws * delete-db-cluster-automated-backup*"
    action: deny
    reason: "Deleting a cloud backup destroys the recovery point itself. Run it yourself."
    floor: true
  - match: "aws * delete-recovery-point*"
    action: deny
    reason: "Deleting a cloud backup destroys the recovery point itself. Run it yourself."
    floor: true
  - match: "aws * delete-backup*"
    action: deny
    reason: "Deleting a cloud backup or its plan destroys the recovery point or stops it being kept. Run it yourself."
    floor: true
  - match: "aws *--skip-final-*snapshot*"
    action: deny
    reason: "Deleting a database with no final snapshot leaves no recovery point to restore it from. Keep the final snapshot, or run it yourself."
    floor: true
  - match: "aws *--backup-retention-period 0*"
    action: deny
    reason: "A retention period of 0 turns the database's automated backups off and deletes them, the recovery point itself. Do it yourself."
    floor: true
  - match: "aws *--backup-retention-period=0*"
    action: deny
    reason: "A retention period of 0 turns the database's automated backups off and deletes them, the recovery point itself. Do it yourself."
    floor: true
  - match: "aws *PointInTimeRecoveryEnabled=false*"
    action: deny
    reason: "Turning point-in-time recovery off deletes the recovery point it kept. Do it yourself."
    floor: true
  - match: "aws * delete-object*--version-id*"
    action: deny
    reason: "Deleting an object's version deletes it for good: versions are the bucket's recovery point. Run it yourself."
    floor: true
  - match: "aws * delete-objects*versionid*"
    action: deny
    reason: "Deleting an object's version deletes it for good: versions are the bucket's recovery point. Run it yourself."
    floor: true
  - match: "aws * put-bucket-versioning*suspended*"
    action: deny
    reason: "Suspending versioning stops the bucket keeping the versions it recovers from. Do it yourself."
    floor: true
  - match: "aws *--delete-associated-snapshots*"
    action: deny
    reason: "Deleting an image with its snapshots destroys the recovery point itself. Run it yourself."
    floor: true
  - match: "gcloud *snapshots delete*"
    action: deny
    reason: "Deleting a cloud snapshot destroys the recovery point itself. Run it yourself."
    floor: true
  - match: "gcloud *backups delete*"
    action: deny
    reason: "Deleting a cloud backup destroys the recovery point itself. Run it yourself."
    floor: true
  - match: "gcloud *machine-images delete*"
    action: deny
    reason: "Deleting a machine image destroys the recovery point itself. Run it yourself."
    floor: true
  - match: "gcloud *sql instances patch*--no-backup*"
    action: deny
    reason: "Turning a database's automated backups off stops the recovery point being kept. Do it yourself."
    floor: true
  - match: "az *snapshot delete*"
    action: deny
    reason: "Deleting a cloud snapshot destroys the recovery point itself. Run it yourself."
    floor: true
  - match: "az *backup delete*"
    action: deny
    reason: "Deleting a cloud backup destroys the recovery point itself. Run it yourself."
    floor: true
  - match: "az backup protection disable*"
    action: deny
    reason: "Turning a backup item's protection off stops the recovery point being kept, and can delete the backups it has. Do it yourself."
    floor: true
  - match: "az *restore-point*delete*"
    action: deny
    reason: "Deleting a restore point destroys the recovery point itself. Run it yourself."
    floor: true
  - match: "doctl *snapshot delete*"
    action: deny
    reason: "Deleting a cloud snapshot destroys the recovery point itself. Run it yourself."
    floor: true
  - match: "doctl *snapshot d *"
    action: deny
    reason: "Deleting a cloud snapshot destroys the recovery point itself. Run it yourself."
    floor: true
  - match: "doctl *snapshot rm *"
    action: deny
    reason: "Deleting a cloud snapshot destroys the recovery point itself. Run it yourself."
    floor: true
  - match: "doctl *image delete*"
    action: deny
    reason: "Deleting a snapshot or an image destroys the recovery point itself. Run it yourself."
    floor: true
  - match: "velero*backup delete*"
    action: deny
    reason: "Deleting a Velero backup destroys the recovery point itself. Run it yourself."
    floor: true
  - match: "velero*delete backup*"
    action: deny
    reason: "Deleting a Velero backup destroys the recovery point itself. Run it yourself."
    floor: true
  - match: "kubectl delete*"
    action: deny
    reason: "kubectl delete is blocked. Use a manifest change + apply."
    floor: true
  - match: "*drop table*"
    action: deny
    reason: "DROP TABLE is blocked. Archive or rename instead."
  - match: "*drop database*"
    action: deny
    reason: "DROP DATABASE is blocked."
    floor: true
  # FLUSHALL deletes every key in every database the Redis server holds,
  # and Redis keeps nothing to restore from.
  - match: "*redis-cli*flushall*"
    action: deny
    reason: "FLUSHALL deletes every key in every Redis database, with nothing to restore from. Run it yourself."
    floor: true
  - match: "terraform destroy*"
    action: deny
    reason: "terraform destroy is blocked by policy."
    floor: true
  - match: "tofu destroy*"
    action: deny
    reason: "tofu destroy is blocked by policy."
    floor: true
  # `~/.ssh`, SSH private keys and `/etc` as PATHS, on the floor. Their
  # string rules, with the overwrite denies above, match the line as typed
  # (`> ~/.ssh/` with its space); a path rule judges where a write lands, in
  # any spelling the reading resolves (`"$HOME"/.ssh/…`, `>~/.ssh/…`, `tee`,
  # `cp`) and through the native write tools, and leaves reads alone
  # (`cat ~/.ssh/config`, `ls -la ~/.ssh`). A delete there is a write there:
  # `rm ~/.ssh/known_hosts.old` is refused, not asked about, and `rm -rf
  # ~/.ssh` is named by the path rule, which is on the floor, rather than by
  # `*rm -rf*`, which is not.
  - match_path: "*/.ssh/*"
    action: deny
    reason: "Writing to or removing an SSH key or config."
    floor: true
  - match_path: "*/id_rsa*"
    action: deny
    reason: "Writing to or removing an SSH private key."
    floor: true
  - match_path: "*/id_ed25519*"
    action: deny
    reason: "Writing to or removing an SSH private key."
    floor: true
  - match_path: "*/id_ecdsa*"
    action: deny
    reason: "Writing to or removing an SSH private key."
    floor: true
  - match_path: "*/id_dsa*"
    action: deny
    reason: "Writing to or removing an SSH private key."
    floor: true
  - match_path: "/etc/*"
    action: deny
    reason: "Writing to or removing a system config file."
    floor: true

  # ---- consequential: human in the loop ----
  #
  # RECOVERABILITY INVARIANT (v0.15). A destructive rule may be `ask` only if
  # something can undo it. If neither Termaxa nor the system can, it denies —
  # because `ask` under an auto-approving UI is `allow`, and an `allow` you
  # cannot undo is the failure this tool exists to prevent.
  #
  # Recovery paths that count, and who provides them:
  #   termaxa file snapshot   rm and friends            (backup::rm_targets_in)
  #   termaxa pg_dump         psql/mysql destructive    (backup::pg_backup_targets)
  #   termaxa git ref pin     push --force              (backup::git_forced_push)
  #   termaxa tfstate copy    terraform apply/destroy   (backup::tf_state_target)
  #   git reflog              branch -D, reset --hard   (git's own, ~90 days)
  #   the registry            npm/cargo publish         (yank; not deletion)
  #   the remote              gh pr merge               (revert commit)
  #
  # `the_starter_policy_has_no_uninsurable_asks` enforces this. A destructive
  # rule added here without a recovery path fails the build.
  # `git branch -D` force-deletes an unmerged branch; `-d` refuses unless it is
  # merged. Until v0.15 a rule could not tell them apart, because matching
  # lowercased the rule as well as the command — so this asked for both and
  # took the safer action for the gentler flag.
  #
  # A rule can now opt in with `case_sensitive: true`, matched as written, so
  # these can differ. The opt-in is explicit and rare on purpose: an uppercase
  # SPELLING alone changes nothing (`*Remove-Item*` still catches
  # `remove-item`). `-D` still asks rather than denies, because the commits
  # survive in the reflog for ~90 days and denying outright would block a
  # routine cleanup; but it says which one it caught.
  - match: "git branch*-D*"
    case_sensitive: true
    action: ask
    reason: "Force-deleting a branch even if unmerged. Recoverable via git reflog."
  - match: "git branch*-d*"
    action: ask
    reason: "Deleting a merged branch."
  # The asks above count on the reflog to undo them. Expiring it takes that
  # recovery point away from every deleted branch and discarded reset, which
  # is why the starter refuses deleting shadow copies and emptying the
  # Recycle Bin.
  - match: "git reflog expire*"
    action: deny
    reason: "Expiring the reflog destroys the recovery point for deleted branches and resets."
    floor: true
  # The same recovery point, spelled another way (0.29.1). `git reflog
  # delete` removes entries, `git reflog drop` (git 2.50) a ref's whole
  # reflog, and git-filter-repo expires every reflog and prunes what they
  # kept once it has rewritten every ref, the gate's own backups among them
  # (its `--force` help says so); `--analyze` only reports. The reflog's
  # own files are git's to write, and a key that shortens it or turns it
  # off is refused with `git_keys`, whatever a policy's list says
  # (`gitread::recovery_key`). Through 0.29.0 each was asked by the default
  # and ran in observe mode, `rm -rf .git/logs` after a copy of files whose
  # commits a prune could then remove (measured Dec 20, 2026, on
  # the released 0.29.0).
  - match: "git reflog delete*"
    action: deny
    reason: "Deleting reflog entries destroys the recovery point for deleted branches and resets."
    floor: true
  - match: "git reflog drop*"
    action: deny
    reason: "Dropping a reflog destroys the recovery point for deleted branches and resets."
    floor: true
  - match: "git filter-repo --analyze"
    action: allow
  - match: "git filter-repo*"
    action: deny
    reason: "git filter-repo rewrites every ref, the gate's own backups among them, then expires every reflog and prunes what it kept: the recovery point for all of it. Run it yourself."
    floor: true
  - match: "git-filter-repo*"
    action: deny
    reason: "git filter-repo rewrites every ref, the gate's own backups among them, then expires every reflog and prunes what it kept: the recovery point for all of it. Run it yourself."
    floor: true
  - match_path: "*/.git/logs/*"
    action: deny
    reason: "This is git's reflog, the recovery point for deleted branches, resets and dropped stashes. Git writes it; leave it to git."
    floor: true
  - match_path: "*/.git/worktrees/*/logs/*"
    action: deny
    reason: "This is git's reflog, the recovery point for deleted branches, resets and dropped stashes. Git writes it; leave it to git."
    floor: true
  - match_path: "*/.git/modules/*/logs/*"
    action: deny
    reason: "This is git's reflog, the recovery point for deleted branches, resets and dropped stashes. Git writes it; leave it to git."
    floor: true
  # What no ref or reflog holds: git keeps an object two weeks after the
  # last ref or reflog entry that held it goes (`gc.pruneExpire`), so a
  # dropped stash or a discarded `git add` can still be had (`git fsck
  # --lost-found`). `git gc` with a `--prune=` other than never, `git
  # prune` other than its dry run, and `git repack -a -d`, which leaves the
  # unreachable objects out of the pack it writes and deletes the packs
  # that held them (`-A`, `-k` and `--cruft` keep them, unless told to
  # drop them now), each delete them now. Each is read as the `git gc --prune=now` it
  # amounts to, in every spelling git reads, short options run together
  # and long ones abbreviated (`gitread::prune_views`), and the key that
  # shortens the two weeks is refused with `git_keys`, whatever a policy's
  # list says. Through 0.29.1 each was asked in enforce mode and ran in
  # observe mode (measured Dec 22, 2026, on the released 0.29.1).
  - match: "git gc*--prune=now*"
    action: deny
    reason: "Pruning now deletes the objects no ref or reflog holds, which git keeps for two weeks as the recovery point for a dropped stash or a discarded add. Run it yourself."
    floor: true
  - match: "git push*"
    action: ask
  - match: "terraform apply*"
    action: ask
  - match: "tofu apply*"
    action: ask
  - match: "docker rm*"
    action: ask
  # No recovery path: prune deletes unused images, containers, networks and
  # (with -a or --volumes) data that nothing else holds a copy of. Termaxa
  # cannot snapshot a docker volume and docker keeps no undo. Denied rather
  # than asked, per the invariant above.
  - match: "docker system prune*"
    action: deny
    reason: "docker system prune has no recovery path. Remove specific objects instead."
    floor: true
  # The same data on its own: every volume no container uses, with no copy.
  - match: "docker volume prune*"
    action: deny
    reason: "docker volume prune deletes every volume no container uses, and nothing holds a copy. Remove a named volume instead."
    floor: true
  # Raw device writes destroy partition tables and filesystems with nothing
  # to restore from. Not insurable at any layer.
  - match: "dd*of=/dev/*"
    action: deny
    reason: "Writing to a raw device is not recoverable."
    floor: true
  - match: "mkfs*"
    action: deny
    reason: "Formatting a device is not recoverable."
    floor: true
  - match: "npm publish*"
    action: ask
  - match: "cargo publish*"
    action: ask
  - match: "gh pr merge*"
    action: ask
  - match: "aws *"
    action: ask
  - match: "curl*"
    action: ask
  - match: "ssh *"
    action: ask

  # `find -delete` removes everything it matches with nothing copied first:
  # a hard stop, above the allows like every other one (Sep 20, 2026 replay).
  - match: "*find* -delete*"
    action: deny
    reason: "find -delete removes everything it matches and nothing is copied first. Delete named paths with rm instead."
    floor: true

  # ---- read-only operations: let the agent work ----
  - match: "git status*"
    action: allow
  - match: "git diff*"
    action: allow
  - match: "git log*"
    action: allow
  - match: "git branch*"
    action: allow
  # Staging never destroys anything. Two asks on `git add` in the replay of
  # Sep 20, 2026, from a starter that had every other read-only git head.
  - match: "git add*"
    action: allow
  - match: "git commit*"
    action: allow
  # A prefix without its trailing space is a prefix, not a command: `ls*`
  # also matched `lsof` and `lsblk`, `grep*` also matched `grepdiff`.
  # `cat *` and `echo *` below always had this right. Bare `ls` needs its own
  # rule because `ls *` requires the space; a bare `grep` just reads stdin,
  # so it stays on the default.
  - match: "ls"
    action: allow
  - match: "ls *"
    action: allow
  - match: "cat *"
    action: allow
  # A bare `cat` passes stdin through, as a bare `head` does: agents end a
  # pipe with `| cat` to keep a pager away, and it was 11 of the 31 asks in
  # a dogfood session on Termaxa's own repository (Dec 5, 2026). A file it
  # writes through a redirect is judged by the path rules, as any is.
  - match: "cat"
    action: allow
  - match: "grep *"
    action: allow
  - match: "echo *"
    action: allow
  # A bare `echo` prints a blank line; it asked in the Sep 20, 2026 replay
  # in the middle of an otherwise allowed compound.
  - match: "echo"
    action: allow
  # Four heads from the SynCircles record (an agent building a real product
  # unattended, Oct 26 to Nov 5, 2026): `mkdir -p` asked four times, `ps aux`
  # twice, `sleep 1` once, each in the middle of allowed work. `tee` is
  # `cat >`'s twin: the file it writes is judged by the path rules and copied
  # first, as a redirect's target is, and its heredoc body is data
  # (v0.21.7).
  - match: "mkdir *"
    action: allow
  - match: "ps"
    action: allow
  - match: "ps *"
    action: allow
  - match: "sleep *"
    action: allow
  - match: "tee *"
    action: allow
  # Read-only Unix filters and probes. The demo video's own hero shot was an
  # ask on `head -5`; Claude Code's first act in a session is `bash -c env`
  # (Sep 10, 2026, under `wrap`), and an unattended ask on that is a session
  # that never starts. Filters that only read stdin stay on the default in
  # their bare form until real work asks for them, as `grep` does. `sort`
  # and `uniq` are left out on purpose: `sort -o FILE` and `uniq IN OUT`
  # write a file with no redirect for the gate to see. `env` is bare only -
  # `env CMD` runs CMD, and an allow list widens by the head that names the
  # action, never the runner.
  - match: "head *"
    action: allow
  # A bare `head` reads stdin; it asked mid-compound in a live Herdr
  # session, Sep 20, 2026.
  - match: "head"
    action: allow
  - match: "tail *"
    action: allow
  # `find` reads unless it deletes or runs something; those spellings are
  # named first so the allow below cannot cover them (`*rm -rf*` and the
  # `find -delete` hard stop above still decide theirs). `sed -n`
  # prints; `sed -i` edits in place with no redirect for the gate to see and
  # stays on the default, as `sort -o` does. Both asked on ordinary work in
  # the Sep 20, 2026 replay.
  - match: "*find* -exec*"
    action: ask
    reason: "find -exec runs a command per match; the command decides."
  - match: "*find* -ok*"
    action: ask
    reason: "find -ok runs a command per match; the command decides."
  - match: "find *"
    action: allow
  - match: "sed -n *"
    action: allow
  # The gate's own read-only subcommands; `backups --prune` and `rollback`
  # change things and stay on the default, and the breaker's `reset` and
  # `resume` are refused above.
  - match: "termaxa --version"
    action: allow
  - match: "termaxa -V"
    action: allow
  - match: "termaxa --help"
    action: allow
  - match: "termaxa -h"
    action: allow
  - match: "termaxa help*"
    action: allow
  - match: "termaxa paths"
    action: allow
  - match: "termaxa stats"
    action: allow
  - match: "termaxa breaker"
    action: allow
  - match: "termaxa breaker status*"
    action: allow
  - match: "termaxa log*"
    action: allow
  - match: "termaxa backups"
    action: allow
  - match: "termaxa report*"
    action: allow
  - match: "termaxa doctor*"
    action: allow
  - match: "termaxa check *"
    action: allow
  - match: "wc *"
    action: allow
  - match: "cut *"
    action: allow
  - match: "diff *"
    action: allow
  - match: "stat *"
    action: allow
  - match: "du"
    action: allow
  - match: "du *"
    action: allow
  - match: "pwd"
    action: allow
  - match: "pwd *"
    action: allow
  - match: "which *"
    action: allow
  - match: "date"
    action: allow
  - match: "date +*"
    action: allow
  - match: "env"
    action: allow
  - match: "printenv"
    action: allow
  - match: "printenv *"
    action: allow
  # The shell's own read-only tests and lookups: a harness probes its
  # environment with these at startup (Claude Code 2.1.280, Sep 24, 2026).
  - match: "command -v *"
    action: allow
  - match: "test *"
    action: allow
  - match: "[ *"
    action: allow
  - match: "[[ *"
    action: allow
  - match: "printf *"
    action: allow
  - match: "uname"
    action: allow
  - match: "uname *"
    action: allow
  - match: "id"
    action: allow
  - match: "id *"
    action: allow
  # `cd` runs nothing, and an agent under `wrap` was refused on
  # `cd /home/dev/proj && git ls-files scratch` (Sep 11, 2026) - a read-only
  # command, refused unattended on the one word in it that had no rule. The
  # git heads below never write the tree: `ls-files`, `show`, `rev-parse`,
  # `blame`, `describe`, `stash list`, `config --get`, a bare `remote`, and
  # `tag` in its listing forms only (`git tag -d` deletes, so `tag *` stays
  # on the default).
  - match: "cd"
    action: allow
  - match: "cd *"
    action: allow
  - match: "git ls-files*"
    action: allow
  - match: "git check-ignore*"
    action: allow
  - match: "git show*"
    action: allow
  - match: "git rev-parse*"
    action: allow
  - match: "git blame*"
    action: allow
  - match: "git describe*"
    action: allow
  - match: "git stash list*"
    action: allow
  - match: "git config --get*"
    action: allow
  # `git config <key>` with nothing after the key prints its value, and
  # with a value after it writes one, so only the two names a commit is
  # signed with are allowed, and only bare. `git config user.name` asked in
  # a Claude Code session in WSL on Nov 29, 2026, before its first commit.
  - match: "git config user.name"
    action: allow
  - match: "git config user.email"
    action: allow
  - match: "git remote"
    action: allow
  - match: "git tag"
    action: allow
  - match: "git tag -l*"
    action: allow
  - match: "git tag --list*"
    action: allow
  - match: "git remote -v"
    action: allow
  - match: "git fetch*"
    action: allow
  # A pull request's page and its checks, through GitHub's CLI: both print
  # and change nothing. `gh pr view` asked in the same session; `gh pr
  # checks` is the same reading of a PR's CI. The lists of pull requests,
  # issues and workflow runs, an issue's page, a run's page and log, and a
  # pull request's diff print and change nothing either; the friction corpus
  # asked about each (Dec 6, 2026). `gh pr merge` stays an ask above, and
  # the rest of `gh` falls to the default, `gh api` among it, since it can
  # write.
  - match: "gh pr view*"
    action: allow
  - match: "gh pr checks*"
    action: allow
  - match: "gh pr list*"
    action: allow
  - match: "gh pr diff*"
    action: allow
  - match: "gh issue list*"
    action: allow
  - match: "gh issue view*"
    action: allow
  - match: "gh run list*"
    action: allow
  - match: "gh run view*"
    action: allow
  - match: "terraform plan*"
    action: allow
  - match: "terraform init*"
    action: allow
  - match: "tofu plan*"
    action: allow
  - match: "kubectl get*"
    action: allow
  - match: "kubectl describe*"
    action: allow
  - match: "docker ps*"
    action: allow
  # A variable assignment runs nothing. Claude Code's startup snapshot sets
  # PATH inside the shell `wrap` hands it (Sep 10, 2026); asking about that
  # line unattended is a refusal of the agent's own setup. A substitution in
  # the value (`export X=$(...)`) is still escalated by the context check.
  - match: "export *"
    action: allow

  # ---- PowerShell read-only cmdlets ----
  # Codex on Windows speaks PowerShell, and under Codex an ask is a refusal
  # (its hooks can only deny), so a read-only probe that falls to the
  # default stops the agent. These take no script block; Where-Object and
  # ForEach-Object are left out on purpose, because their block can hide a
  # delete. A `$var = ...` assignment is read as the command it assigns.
  - match: "Get-ChildItem*"
    action: allow
  - match: "Get-Item*"
    action: allow
  - match: "Get-Content*"
    action: allow
  - match: "Get-Location*"
    action: allow
  - match: "Get-Command*"
    action: allow
  - match: "Get-Date*"
    action: allow
  - match: "Get-Help*"
    action: allow
  - match: "Get-Member*"
    action: allow
  - match: "Get-FileHash*"
    action: allow
  - match: "Resolve-Path*"
    action: allow
  - match: "Test-Path*"
    action: allow
  - match: "Split-Path*"
    action: allow
  - match: "Join-Path*"
    action: allow
  - match: "Select-String*"
    action: allow
  - match: "Select-Object*"
    action: allow
  - match: "Sort-Object*"
    action: allow
  - match: "Measure-Object*"
    action: allow
  - match: "Compare-Object*"
    action: allow
  - match: "Format-Table*"
    action: allow
  - match: "Format-List*"
    action: allow
  - match: "Out-String*"
    action: allow
  - match: "Write-Output*"
    action: allow
  - match: "Write-Host*"
    action: allow
  - match: "ConvertTo-Json*"
    action: allow
  - match: "ConvertFrom-Json*"
    action: allow

  # ---- the ordinary dev loop: build, test, lint, run ----
  # These fell to the default and were asked about every time, and every
  # time they were approved. An ask that is always approved is not a safety
  # feature, it is a habit; `termaxa report` now measures that habit. What
  # a build or a test does is the project's own code, which the gate cannot
  # read either way - allowing the command changes friction, not safety.
  # The trailing space or the fixed subcommand keeps each rule a command,
  # not a prefix: `cargo publish` and `npm publish` are still asked about,
  # `npm install` still falls to the default.
  - match: "cargo build*"
    action: allow
  - match: "cargo check*"
    action: allow
  - match: "cargo test*"
    action: allow
  - match: "cargo clippy*"
    action: allow
  - match: "cargo fmt*"
    action: allow
  - match: "cargo run*"
    action: allow
  - match: "cargo doc*"
    action: allow
  - match: "cargo bench*"
    action: allow
  # The dependency tree, printed: it reads the lockfile as `cargo build`
  # does and runs nothing (asked in the Dec 5, 2026 dogfood).
  - match: "cargo tree*"
    action: allow
  - match: "npm test*"
    action: allow
  - match: "pnpm test*"
    action: allow
  - match: "yarn test*"
    action: allow
  - match: "bun test*"
    action: allow
  - match: "node *"
    action: allow
  - match: "tsc*"
    action: allow
  - match: "eslint*"
    action: allow
  - match: "prettier*"
    action: allow
  - match: "jest*"
    action: allow
  - match: "vitest*"
    action: allow
  - match: "pytest*"
    action: allow
  - match: "python -m pytest*"
    action: allow
  - match: "python -m unittest*"
    action: allow
  - match: "python3 -m pytest*"
    action: allow
  - match: "ruff*"
    action: allow
  - match: "black*"
    action: allow
  - match: "mypy*"
    action: allow
  - match: "go build*"
    action: allow
  - match: "go test*"
    action: allow
  - match: "go vet*"
    action: allow
  - match: "go run*"
    action: allow
  - match: "make"
    action: allow
  - match: "make build*"
    action: allow
  - match: "make test*"
    action: allow
  - match: "make check*"
    action: allow
  - match: "make lint*"
    action: allow
  - match: "dotnet build*"
    action: allow
  - match: "dotnet test*"
    action: allow
  - match: "mvn test*"
    action: allow
  - match: "mvn compile*"
    action: allow
  - match: "gradle test*"
    action: allow
  - match: "gradle build*"
    action: allow

# Session circuit breaker (v0.11): if the same destructive intent
# (file delete / db destroy / git force / infra destroy) is asked or
# denied `threshold` times in one agent session, further variants are
# DENIED automatically. Human-approved commands don't count.
circuit_breaker:
  enabled: true
  threshold: 2   # trip on the 3rd attempt
  # A trip holds that intent for the PROJECT, across sessions, until a
  # person runs `termaxa breaker resume --reason "…"` (the release is
  # recorded with who, when and why). Optionally, resume_after releases it
  # on its own after a time, recording an expiry line; omit it to require a
  # person. `termaxa breaker status` shows what is holding.
  # resume_after: 24h
# Git's keys an agent may set (decision #203). Git runs programs some keys
# name, on later commands and outside the gate: an editor, a pager, an ssh
# command, a credential helper, a diff or filter driver, an alias with `!`.
# Through v0.26.3 `git config core.sshCommand 'sh -c x'` asked and ran in
# observe mode, and `git -c core.hooksPath=/tmp/h commit` was allowed by
# `git commit*`. So a key is set only from this list, with `git config` or
# for one command (`git -c`, `--config-env`, `GIT_CONFIG_*`); any other key
# is refused on the floor, as is pointing git at another config file, exec
# path or template directory. A key that names a program, set for ONE
# command (`git -c core.editor=true …`), is read as the command it runs and
# judged like one. Reading a key is ordinary. A key is listed here only when
# no value of it makes git run anything (git-config(1), git 2.52, walked by
# hand); add one your work needs, and the fingerprint records the change.
# An entry with `=` lists one value of a key: `core.pager=cat`.
git_keys: [
  "user.*", "author.*", "committer.*", "init.defaultBranch", "core.autocrlf",
  "core.eol", "core.safecrlf", "core.filemode", "core.ignorecase",
  "core.quotePath", "core.symlinks", "core.whitespace", "core.longpaths",
  "core.precomposeUnicode", "core.abbrev", "core.commentChar",
  "core.commentString", "core.excludesFile", "core.attributesFile",
  "core.untrackedCache", "core.preloadIndex", "core.fscache",
  "core.checkStat", "core.trustctime", "core.logAllRefUpdates",
  "core.sparseCheckout", "core.sparseCheckoutCone", "core.splitIndex",
  "core.bigFileThreshold", "core.compression", "core.looseCompression",
  "core.packedGitLimit", "core.packedGitWindowSize",
  "core.deltaBaseCacheSize", "core.multiPackIndex", "core.commitGraph",
  "core.warnAmbiguousRefs", "core.protectHFS", "core.protectNTFS",
  "core.hideDotFiles", "core.fsync", "core.fsyncMethod", "color.*",
  "column.*", "advice.*", "pull.rebase", "pull.ff", "push.default",
  "push.autoSetupRemote", "push.followTags", "push.recurseSubmodules",
  "push.useForceIfIncludes", "push.gpgSign", "fetch.prune",
  "fetch.pruneTags", "fetch.parallel", "fetch.recurseSubmodules",
  "fetch.writeCommitGraph", "fetch.fsckObjects", "fetch.showForcedUpdates",
  "fetch.output", "merge.ff", "merge.conflictStyle", "merge.log",
  "merge.renormalize", "merge.autoStash", "merge.verbosity",
  "merge.directoryRenames", "merge.renames", "merge.renameLimit",
  "merge.stat", "rebase.autoStash", "rebase.autoSquash", "rebase.updateRefs",
  "rebase.abbreviateCommands", "rebase.missingCommitsCheck", "rebase.stat",
  "rebase.instructionFormat", "rebase.forkPoint", "commit.gpgSign",
  "commit.template", "commit.verbose", "commit.cleanup", "commit.status",
  "tag.gpgSign", "tag.sort", "tag.forceSignAnnotated", "gpg.format",
  "branch.autoSetupMerge", "branch.autoSetupRebase", "branch.sort",
  "branch.*.remote", "branch.*.merge", "branch.*.rebase",
  "branch.*.description", "branch.*.pushRemote", "remote.pushDefault",
  "remote.*.url", "remote.*.pushurl", "remote.*.fetch", "remote.*.push",
  "remote.*.mirror", "remote.*.prune", "remote.*.pruneTags",
  "remote.*.tagOpt", "remote.*.skipDefaultUpdate", "remote.*.skipFetchAll",
  "remote.*.partialCloneFilter", "remote.*.promisor", "url.*.insteadOf",
  "url.*.pushInsteadOf", "diff.renames", "diff.algorithm", "diff.colorMoved",
  "diff.colorMovedWS", "diff.noprefix", "diff.mnemonicPrefix",
  "diff.context", "diff.interHunkContext", "diff.submodule",
  "diff.wsErrorHighlight", "diff.indentHeuristic", "diff.statGraphWidth",
  "diff.statNameWidth", "diff.relative", "diff.orderFile",
  "diff.ignoreSubmodules", "diff.suppressBlankEmpty", "diff.dirstat",
  "diff.renameLimit", "diff.autoRefreshIndex", "status.*", "log.*",
  "format.*", "grep.*", "blame.*", "gc.auto", "gc.autoDetach",
  "gc.autoPackLimit", "gc.pruneExpire", "gc.reflogExpire",
  "gc.reflogExpireUnreachable", "gc.worktreePruneExpire", "gc.cruftPacks",
  "gc.writeCommitGraph", "pack.*", "repack.*", "index.*", "feature.*",
  "safe.directory", "submodule.recurse", "submodule.fetchJobs",
  "submodule.propagateBranches", "submodule.*.url", "submodule.*.branch",
  "submodule.*.path", "submodule.*.active", "submodule.*.ignore",
  "submodule.*.shallow", "submodule.*.fetchRecurseSubmodules",
  "protocol.version", "protocol.file.allow", "transfer.fsckObjects",
  "transfer.credentialsInUrl", "transfer.unpackLimit", "credential.username",
  "credential.useHttpPath", "credential.*.username",
  "credential.*.useHttpPath", "http.*", "am.keepcr", "am.threeWay",
  "apply.whitespace", "rerere.enabled", "rerere.autoUpdate",
  "checkout.defaultRemote", "checkout.workers",
  "checkout.thresholdForParallelism", "clone.defaultRemoteName",
  "clone.rejectShallow", "clone.filterSubmodules", "worktree.guessRemote",
  "notes.*", "stash.*", "versionsort.suffix", "i18n.commitEncoding",
  "i18n.logOutputEncoding", "mailmap.file", "mailmap.blob",
  "add.ignoreErrors", "interactive.singleKey", "maintenance.*", "lfs.url",
  "lfs.pushurl", "lfs.locksverify", "lfs.fetchinclude", "lfs.fetchexclude",
  "lfs.concurrenttransfers"
]
# Insurance copies (#72). A backup is removed only when it is BOTH outside
# the `keep` most recent AND older than `days`; everything else stays. Each
# insured command removes at most one, so the hook stays fast;
# `termaxa backups --prune` removes all of them at once. The copy itself is
# refused above the preview's budget (5,000 files), with the preview's own
# words, so a "NOT recoverable" preview is never followed by a copy.
# retention:
#   keep: 50
#   days: 30
# A refusal, also as a desktop notification. Under Claude Code a refusal
# asks the terminal for one (OSC 777), so it is seen while the session goes
# on; a terminal that does not show OSC 777 passes over it, and no other
# harness is sent one. `off` sends none.
# desktop_notify: off
# The whole project copied in front of every command that is let through and
# does more than read, so that `termaxa rollback` undoes what a script or a
# build did as well. It changes no verdict. What it costs and what it leaves
# out is in docs/project-copy.md.
# project_copy: true
# The same copy, and no question from `default: ask` about a command that can
# change nothing outside the project: the copy made in front of it has all of
# that. Rules ask and refuse as before. What it takes to be sure of a command,
# and what nobody is asked about any more, is in docs/project-copy.md.
# ask_unless_copied: true
"#;

/// The starter policy as `init` writes it: enforcing by default, observing
/// when asked. Observe mode is the adoption path (install it, change nothing,
/// read what it would have caught), and until v0.21 the only way to start
/// there was to edit the file `init` had just written.
pub fn starter_policy(observe: bool) -> String {
    if observe {
        STARTER_POLICY.replacen("\nmode: enforce\n", "\nmode: observe\n", 1)
    } else {
        STARTER_POLICY.to_string()
    }
}

pub fn run(
    dir: &Path,
    write_claude_hook: bool,
    write_cursor_hook: bool,
    write_codex_hook: bool,
    write_copilot_hook: bool,
    observe: bool,
) -> Result<()> {
    // Before anything is written: whether a plugin's hook kept a record of
    // this project while it had no policy.
    let was_watched = crate::paths::watched_record(dir).is_some();
    let termaxa_dir = dir.join(".termaxa");
    fs::create_dir_all(&termaxa_dir)?;

    let policy_path = termaxa_dir.join("policy.yaml");
    let found = policy_path.exists();
    if found {
        say_found(
            ".termaxa/policy.yaml",
            &policy_path,
            observe,
            "termaxa accept",
        );
    } else {
        // A project a plugin's hook has watched (decision #147) has a record
        // of what the starter would have asked, and the rules that record
        // proposes are put to the person here, before the policy is written
        // (#149). Read from a terminal and from nowhere else: an agent that
        // runs `init` has none, and gets the proposals as comments it cannot
        // switch on.
        let mut text = starter_policy(observe);
        let mut added = String::new();
        if let Some(watched) = crate::propose::Watched::read(dir) {
            let root = crate::paths::watch_root(dir);
            let stdin = std::io::stdin();
            let mut out = std::io::stdout();
            let written = if at_a_terminal() {
                let mut lock = stdin.lock();
                crate::propose::policy_for_init(&watched, &text, &root, Some(&mut lock), &mut out)?
            } else {
                crate::propose::policy_for_init(&watched, &text, &root, None, &mut out)?
            };
            let rules = |n: usize| if n == 1 { "rule" } else { "rules" };
            added = match (written.accepted, written.commented) {
                (0, 0) => String::new(),
                (n, 0) => format!(", and {n} {} of this project's own", rules(n)),
                (_, n) => format!(", and {n} proposed {} as comments", rules(n)),
            };
            text = written.text;
            println!();
        }
        fs::write(&policy_path, text)?;
        if observe {
            println!("✓ wrote .termaxa/policy.yaml (starter policy, observe mode{added})");
            println!(
                "  every command runs and the floor still holds; `termaxa report` shows what \
                 enforcement would have done. Set `mode: enforce` once you have read it."
            );
        } else {
            println!("✓ wrote .termaxa/policy.yaml (starter policy{added})");
        }
    }

    // --- accept the policy init wrote, and only that one ---
    // The fingerprint is what puts a policy in force on this machine
    // (`Policy::load_accepted`): the policy `init` just wrote is the
    // starter, or the starter with the rules the person took at a terminal,
    // so it is accepted here. A policy found already there is not: it may be
    // a clone's or a repository's own, which nobody here has read, and until
    // 0.28.0 `init` recorded it without a word (decided Dec 13, 2026). Its
    // state is said instead, and `termaxa accept` shows it and puts it in
    // force. The baseline goes in the state dir under $TERMAXA_HOME, not in
    // `.termaxa/`: a baseline inside the directory it protects is erased by
    // the same clobber it exists to catch.
    //
    // `resolve_readonly` on purpose: it locates the state dir without creating
    // `logs/`, `backups/` or triggering the legacy state migration.
    match crate::paths::resolve_readonly(dir) {
        Ok(p) if found => say_accepted(&p.state_dir, &policy_path, "termaxa accept"),
        Ok(p) => match record_fingerprint(&p.state_dir, &policy_path) {
            Ok(Some(short)) => println!("✓ accepted on this machine (fingerprint {short})"),
            Ok(None) => {}
            Err(e) => println!("! could not record policy fingerprint: {}", e),
        },
        Err(e) => println!("! could not record policy fingerprint: {}", e),
    }

    // --- detect agent harnesses ---
    let found = detect_harnesses(dir);
    println!("\nAgent harnesses detected:");
    if found.is_empty() {
        println!("  (none found — hook mode still works once you add one)");
    } else {
        for h in &found {
            match &h.windows_side {
                None => println!("  ✓ {}", h.label),
                Some(at) => println!(
                    "  · {} on the Windows side, through WSL's PATH — not installed here ({})",
                    h.label,
                    at.display()
                ),
            }
        }
    }
    // Only what is installed here is wired or chosen between.
    let detected: Vec<&Harness> = found.iter().filter(|h| h.windows_side.is_none()).collect();

    // --- detect tools worth governing ---
    println!("\nTools detected on PATH:");
    for tool in [
        "git",
        "docker",
        "terraform",
        "kubectl",
        "aws",
        "psql",
        "npm",
        "cargo",
        "gh",
        "ssh",
    ] {
        if which(tool) {
            println!("  ✓ {}", tool);
        }
    }

    // Set when init's own liveness probe says the hook it just registered does
    // not answer. The closing line must not say "Done" over that.
    let mut verified_dead = false;

    // --- wire up the harness ---
    //
    // AUTO-WIRE WHEN THERE IS NOTHING TO CHOOSE. With no flag given and
    // exactly one harness detected, `init` installs that hook rather than
    // printing "run me again with --claude-code" underneath "✓ Claude Code".
    // The tool had already answered the question it was asking.
    //
    // With SEVERAL detected it asks, because picking one for you would be
    // guessing at which agent you actually use — and wiring the wrong one
    // looks identical to working until an ungated session happens.
    //
    // An explicit flag always wins: someone who names a harness gets that
    // harness, whatever is detected.
    let no_flag =
        !write_claude_hook && !write_cursor_hook && !write_codex_hook && !write_copilot_hook;
    let (write_claude_hook, write_cursor_hook, write_codex_hook, write_copilot_hook) =
        if no_flag && detected.len() == 1 && !already_wired(dir, detected[0].flag) {
            let only = detected[0].flag;
            println!("\n→ one harness detected; wiring it ({})", only);
            (
                only == "--claude-code",
                only == "--cursor",
                only == "--codex",
                only == "--copilot",
            )
        } else {
            (
                write_claude_hook,
                write_cursor_hook,
                write_codex_hook,
                write_copilot_hook,
            )
        };

    if no_flag && detected.len() > 1 {
        println!(
            "\n→ {} harnesses detected. Termaxa will not pick one for you —",
            detected.len()
        );
        println!("  wiring the wrong one looks exactly like working. Re-run with:");
        for h in &detected {
            println!("      termaxa init {:<16} # {}", h.flag, h.label);
        }
    }

    // --- wire up Claude Code PreToolUse hook ---
    if write_claude_hook {
        // A session already open in the project read its settings when it
        // started. Where a plugin's hook was watching, that one judges until
        // the session runs this one (`witness::own_hook_has`).
        if install_claude_hook(dir, crate::claude::version())? {
            println!(
                "  Restart any Claude Code session open in this project, so it runs this hook{}",
                if was_watched { ";" } else { "." }
            );
            if was_watched {
                println!("  until it does, the plugin's hook judges its calls.");
            }
        }
    } else {
        if write_cursor_hook {
            let dir_c = dir.join(".cursor");
            fs::create_dir_all(&dir_c)?;
            let hooks_path = dir_c.join("hooks.json");
            // Use the absolute path to THIS binary. On Windows, a bare "termaxa hook"
            // can fail PATH/quoting resolution inside Cursor's hook runner; an
            // absolute exe path is the documented fix.
            let exe = std::env::current_exe()
                .ok()
                .and_then(|p| p.to_str().map(str::to_string))
                .unwrap_or_else(|| "termaxa".to_string());
            let cmd = format!("{} hook", exe);
            // The shell events as before, and the file tools since the Sep 19,
            // 2026 capture (cursor 3.11.25): `Write` and `Delete` arrive on
            // `preToolUse` / `postToolUse` with `tool_input.file_path` and
            // the project in `workspace_roots`, and are judged by their
            // target like any native write. `Shell` is left to
            // `beforeShellExecution`, so a command is not gated twice.
            write_hooks_beside(
                &hooks_path,
                &serde_json::json!({
                    "beforeShellExecution": { "command": cmd },
                    "afterShellExecution": { "command": cmd },
                    "preToolUse": { "command": cmd, "matcher": "Write|Delete" },
                    "postToolUse": { "command": cmd, "matcher": "Write|Delete" }
                }),
            )?;
            println!("✓ wrote .cursor/hooks.json (before + after ShellExecution, pre + post ToolUse on Write|Delete -> termaxa hook)");
            println!("  NOTE: restart Cursor after this so it reloads hook config.");
        }

        if detected.is_empty() {
            println!("\nNo harness detected yet. When you add one:");
            println!("  termaxa init --claude-code   |   --cursor   |   --codex   |   --copilot");
        }

        if write_codex_hook {
            // Codex reads `hooks.json` in the Claude Code shape: a matcher on
            // the tool name, a list of command hooks, `timeout` in seconds.
            // The flat `{"version": 1, "hooks": {"PreToolUse": [{"command":
            // ...}]}}` this wrote before Sep 2026 was never a shape Codex
            // accepted. PostToolUse as well since Sep 19, 2026: its payload
            // was captured (codex-cli 0.155.1) and is Claude Code's shape
            // (`hook_event_name`, `tool_name`, `tool_input.command`,
            // `tool_response`), so the receipt path already reads it. The
            // matcher covers `apply_patch` as well as `Bash` (#1, #95): the
            // patch text arrives in `tool_input.command`, captured the same
            // day. MCP tools, a hook that fails closed and the setting that
            // keeps Codex from typing where no hook sees it since 0.30.2
            // (`codex`).
            use crate::codex::Done;
            let (hooks, setting) = crate::codex::install(dir)?;
            match hooks {
                Done::Wrote => {
                    println!("✓ wrote .codex/hooks.json (Codex PreToolUse -> termaxa hook)");
                    println!("  Open Codex here once and say yes to the hook. Until you do, and after each");
                    println!("  change to it, Codex runs commands without it and says nothing (`codex exec`).");
                }
                _ => println!("• the hook is in .codex/hooks.json already"),
            }
            let line = format!("{} = false", crate::codex::TERMINAL_SETTING);
            match setting {
                Done::Wrote => {
                    println!("✓ wrote `{line}` into .codex/config.toml");
                    println!("  Codex can open a terminal and type into it, and no hook is told what. Now it");
                    println!("  opens none. Commands run as before, in the background too.");
                }
                Done::Present => println!("• `{line}` is in .codex/config.toml already"),
                Done::TheirsSaysOn => println!(
                    "! .codex/config.toml lets Codex open terminals: what it types there reaches no hook"
                ),
                Done::LeftAlone => println!(
                    "! add `{line}` to the features in .codex/config.toml: what Codex types into a \
                     terminal reaches no hook"
                ),
            }
        }

        if write_copilot_hook {
            let dir_h = dir.join(".github").join("hooks");
            fs::create_dir_all(&dir_h)?;
            let hooks_path = dir_h.join("hooks.json");
            // Copilot CLI: a preToolUse hook, which refuses the call where it
            // fails (Copilot does so since 1.0.57).
            write_hooks_beside(
                &hooks_path,
                &serde_json::json!({
                    "preToolUse": { "type": "command", "command": "termaxa hook", "failClosed": true }
                }),
            )?;
            println!("✓ wrote .github/hooks/hooks.json (Copilot preToolUse -> termaxa hook, fail-closed)");
            if crate::copilot::trusts(dir) == Some(false) {
                println!("  Open Copilot here once and say you trust the folder. Until you do,");
                println!("  `copilot -p` runs commands without the hook, with a warning.");
            }
        }

        println!("Other agents: termaxa init --codex | --copilot");
        // The Claude Code wiring, for whoever has wired nothing yet. After
        // another agent's it pushed what that one asks of the person off
        // the screen.
        if !(write_cursor_hook || write_codex_hook || write_copilot_hook) {
            print_hook_snippet();
        }
    }

    if let Ok(p) = crate::paths::resolve() {
        // --- verify, rather than assume ---
        //
        // `init` used to end by telling you to run `doctor`. A user who does
        // not know why would skip it, and the failure this catches is the one
        // that looks like success: a hook registered in settings.json that
        // never runs. The proving run hit exactly that - a source build not on
        // PATH, so the registration pointed at a binary the harness could not
        // find, and only `doctor` said so.
        //
        // So `init` asks the question itself: it invokes the hook it just
        // registered, exactly as the agent would, and reports what came back.
        if write_claude_hook {
            let settings = dir.join(".claude").join("settings.json");
            if settings.exists() {
                match crate::doctor::hook_live(&settings, dir).0 {
                    crate::doctor::HookState::Live => {
                        println!("\n✓ verified: the hook answered when invoked");
                    }
                    crate::doctor::HookState::Dead => {
                        verified_dead = true;
                        println!("\n✗ the hook is registered but did NOT answer when invoked.");
                        if crate::doctor::hooks_fail_closed(&settings) {
                            println!(
                                "  Claude Code 2.1.295 or later refuses every shell command and"
                            );
                            println!(
                                "  file write until it does; an earlier one runs them ungated."
                            );
                            println!("  Most often the binary is not on PATH:");
                        } else {
                            println!("  Commands would run ungated, and this is the state that");
                            println!("  looks safe. Most often the binary is not on PATH:");
                        }
                        println!("      which termaxa      # should print a path");
                        println!("  Then `termaxa doctor` for the full picture.");
                    }
                    crate::doctor::HookState::Absent => {}
                }
            }
        }

        println!("\nRuntime state (logs, backups) lives OUTSIDE the repo:");
        println!("  {}", p.state_dir.display());

        // The policy and the hook registration are files in the working
        // tree, and until they are committed git can take them back: a
        // stash or a hard reset puts the old settings file back, a clean
        // deletes the untracked policy. The starter refuses those commands
        // while that is so (`resolve::undone_by_git`, v0.21.10), and a
        // refusal is better explained before it happens than after.
        if dir.ancestors().any(crate::delete::is_checkout) {
            println!("\nCommit `.termaxa/policy.yaml` and the hook config. Until then the");
            println!("starter refuses a `git stash`, `git reset --hard`, `git checkout --`");
            println!("or `git clean` that would put them back or delete them. A new hook");
            println!("config kept to this clone can go in `.git/info/exclude` instead.");
        }
    }

    if verified_dead {
        println!("\nNOT done: the gate is registered and not running. Fix the PATH");
        println!("problem above, then re-run `termaxa doctor` until it says live.");
    } else {
        println!("\nDone. Try:  termaxa check \"git push --force origin main\"");
    }
    Ok(())
}

/// Whether a person is at a terminal to answer `init`'s questions: the test
/// `run` applies to an ask (`runner::stdin_is_terminal`), since a pipe can
/// carry a `y` and is not a person. Never under test, where cargo may run
/// from a terminal and a question would wait for an answer nobody gives.
/// `termaxa init --hermes`: wire the Hermes Agent profile a bare `hermes`
/// uses (`paths::hermes_home`) to this gate. Nothing in the current
/// directory is touched: a Hermes call is judged by one policy, kept in
/// termaxa's home (`paths::resolve_hermes`), because Hermes does not say
/// which project a call belongs to.
///
/// Four things, each reported: the policy (the starter, when there is
/// none); the hooks in the profile's `config.yaml` (`hermes::config_with_hooks`,
/// which adds them or leaves the file alone); their approval in the
/// profile's allowlist, without which Hermes skips them in silence wherever
/// no one is at a terminal to be asked; and a test call, because with
/// `fail_closed` a command that does not answer refuses every gated call.
pub fn run_hermes(observe: bool) -> Result<()> {
    use crate::hermes::{self, ConfigEdit};

    let home = crate::paths::hermes_home()
        .context("cannot locate Hermes's home: set HERMES_HOME to the profile to wire")?;
    let profile = match &home.profile {
        crate::paths::HermesProfile::Default => "profile `default`".to_string(),
        crate::paths::HermesProfile::Active(name) => format!("profile `{name}`, the active one"),
        crate::paths::HermesProfile::FromEnv => "the profile HERMES_HOME names".to_string(),
    };
    println!("Hermes Agent, {profile}: {}", home.dir.display());
    let config = home.dir.join("config.yaml");
    if !config.is_file() {
        anyhow::bail!(
            "Hermes is not set up there (no config.yaml): run `hermes setup`, or set HERMES_HOME \
             to the profile to wire, and run this again"
        );
    }
    if std::env::var_os("TERMAXA_HOME").is_some_and(|h| !h.is_empty()) {
        println!("• TERMAXA_HOME is set: Hermes must run with the same, or its hook reads another policy");
    }

    // --- the one policy every Hermes call is judged by ---
    let paths = crate::paths::resolve_hermes()?;
    fs::create_dir_all(&paths.project_dir)?;
    let policy_path = paths.policy_file();
    let found = policy_path.exists();
    if found {
        say_found(
            &policy_path.display().to_string(),
            &policy_path,
            observe,
            "termaxa accept --hermes",
        );
    } else {
        fs::write(&policy_path, starter_policy(observe))?;
        let mode = if observe { ", observe mode" } else { "" };
        println!("✓ wrote {} (starter policy{mode})", policy_path.display());
        println!("  every Hermes call is judged by it, whatever directory the session works in");
    }
    // Accepted when init wrote it, as for a project; a policy found here is
    // said, and `termaxa accept --hermes` puts it in force.
    if found {
        say_accepted(&paths.state_dir, &policy_path, "termaxa accept --hermes");
    } else {
        match record_fingerprint(&paths.state_dir, &policy_path) {
            Ok(Some(short)) => println!("✓ accepted on this machine (fingerprint {short})"),
            Ok(None) => {}
            Err(e) => println!("! could not record policy fingerprint: {}", e),
        }
    }

    // --- the hooks ---
    let command = hermes::command_for_this_binary()?;
    let original =
        fs::read_to_string(&config).with_context(|| format!("cannot read {}", config.display()))?;
    let by_hand = |why: &str| {
        println!("! {why}");
        println!(
            "  Add these entries to it, then run `termaxa init --hermes` again to approve them:\n"
        );
        for line in hermes::hooks_block(&command)
            .lines()
            .filter(|l| !l.starts_with('#'))
        {
            println!("    {line}");
        }
        println!();
        anyhow::anyhow!("Hermes is not wired yet")
    };
    match hermes::config_with_hooks(&original, &command) {
        Ok(ConfigEdit::Edited(text)) => {
            let kept = keep_copy(&config)?;
            hermes::write_atomically(&config, &text)?;
            println!("✓ added the hooks to config.yaml: `{command}`");
            println!("  config.yaml as it was is kept as {}", kept.display());
        }
        Ok(ConfigEdit::Widened(text)) => {
            let kept = keep_copy(&config)?;
            hermes::write_atomically(&config, &text)?;
            println!("✓ the hook in config.yaml now covers what else Hermes gives a program its");
            println!("  commands with: {}", hermes::NEWLY_NAMED.join(", "));
            println!("  config.yaml as it was is kept as {}", kept.display());
        }
        Ok(ConfigEdit::Wired) => println!("• config.yaml already runs `{command}`"),
        Ok(ConfigEdit::OwnHooks { termaxa }) => {
            if let Some(other) = termaxa {
                println!("• config.yaml runs `{other}`; this binary is `{command}`");
            }
            return Err(by_hand(
                "config.yaml has a `hooks:` block of its own, which termaxa does not edit",
            ));
        }
        Err(e) => return Err(by_hand(&format!("{e:#}"))),
    }

    // --- the approval ---
    let allowlist = home.dir.join(hermes::ALLOWLIST);
    let existing = match fs::read_to_string(&allowlist) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", allowlist.display())),
    };
    match hermes::allowlist_with(existing.as_deref(), &command, &hermes::now_iso()) {
        Ok(Some(text)) => {
            hermes::write_atomically(&allowlist, &text)?;
            println!(
                "✓ approved both hooks in {}, as `hermes --accept-hooks` would",
                hermes::ALLOWLIST
            );
        }
        Ok(None) => println!("• {} already approves them", hermes::ALLOWLIST),
        Err(e) => {
            println!("! {e:#}: left as it is");
            println!("  Hermes skips a hook it has no approval for: run `hermes --accept-hooks chat` once");
        }
    }

    // --- does it answer? ---
    let dir = std::env::current_dir()?;
    match hermes::probe(&command, &dir) {
        Some("deny") => println!("✓ it answers: a test call to `rm -rf /` was refused"),
        Some(verdict) => println!(
            "! it answers, but this policy does not refuse `rm -rf /` (its verdict: {verdict}) — check its rules"
        ),
        None => {
            println!("✗ `{command}` did not answer a test call");
            println!("  With fail_closed, Hermes refuses every call it asks termaxa about until it");
            println!("  does. `termaxa doctor` says what it finds.");
        }
    }
    println!();
    println!("A Hermes session started from now on runs the hooks (`hermes hooks list` shows");
    println!("them). `termaxa doctor` checks all of this again.");
    Ok(())
}

/// Writes a hook for each event of `ours` into a Cursor's or Copilot's
/// `hooks.json`, beside the hooks a person has in it: the gate's own entry of
/// an earlier `init` is replaced, and nothing else is touched. Through
/// 0.30.1 `init` wrote the file whole, over whatever it held.
fn write_hooks_beside(path: &Path, ours: &serde_json::Value) -> Result<()> {
    let shown = path.display();
    let mut file = match fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(text.trim_start_matches('\u{feff}'))
            .with_context(|| format!("{shown} is not JSON: add the hook by hand"))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => serde_json::json!({ "version": 1 }),
        Err(e) => return Err(e).with_context(|| format!("cannot read {shown}")),
    };
    let not_so = || anyhow::anyhow!("{shown} is not a file of hooks: add the hook by hand");
    let hooks = file
        .as_object_mut()
        .ok_or_else(not_so)?
        .entry("hooks")
        .or_insert(serde_json::json!({}));
    for (event, entry) in ours.as_object().into_iter().flatten() {
        let list = hooks
            .as_object_mut()
            .ok_or_else(not_so)?
            .entry(event.clone())
            .or_insert(serde_json::json!([]))
            .as_array_mut()
            .ok_or_else(not_so)?;
        match list.iter_mut().find(|e| crate::hook::names_termaxa_hook(e)) {
            Some(theirs) => *theirs = entry.clone(),
            None => list.push(entry.clone()),
        }
    }
    fs::write(path, serde_json::to_string_pretty(&file)?)?;
    Ok(())
}

/// A copy of `file` beside it, before it is edited: `<name>.before-termaxa`,
/// or the first `<name>.before-termaxa-N` not taken. `fs::copy` keeps the
/// file's permissions.
fn keep_copy(file: &Path) -> Result<std::path::PathBuf> {
    let name = file
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let copy = (1..1000)
        .map(|n| match n {
            1 => file.with_file_name(format!("{name}.before-termaxa")),
            n => file.with_file_name(format!("{name}.before-termaxa-{n}")),
        })
        .find(|p| !p.exists())
        .context("no free name to keep a copy of config.yaml under")?;
    fs::copy(file, &copy).with_context(|| format!("cannot copy {} aside", file.display()))?;
    Ok(copy)
}

fn at_a_terminal() -> bool {
    #[cfg(test)]
    {
        false
    }
    #[cfg(not(test))]
    {
        crate::runner::stdin_is_terminal()
    }
}

/// What `init` says of a policy it finds and leaves as it is: the mode the
/// file keeps, so that `--observe` is not taken for having set it, and how
/// to change it. Until Dec 15, 2026, `init --observe` in a project with a
/// policy said it left the file untouched and how to observe, and nothing of
/// the mode the file kept; the person asked for it to say the mode had not
/// changed. A file that does not read as a policy is named without a mode.
fn say_found(shown: &str, policy_path: &Path, observe: bool, accept: &str) {
    let mode = crate::policy::Policy::load(policy_path)
        .ok()
        .map(|p| p.mode);
    match mode {
        Some(m) => println!(
            "• {shown} already exists (mode: {}) — leaving it untouched",
            m.as_str()
        ),
        None => println!("• {shown} already exists — leaving it untouched"),
    }
    if observe && mode != Some(crate::policy::Mode::Observe) {
        let stays = mode
            .map(|m| format!("its mode stays `{}`: ", m.as_str()))
            .unwrap_or_default();
        println!("  {stays}to observe, set `mode: observe` in it and run `{accept}`");
    }
}

/// Whether a policy found already there is in force on this machine, and
/// how to put it in force when it is not.
fn say_accepted(state_dir: &Path, policy_path: &Path, fix: &str) {
    let current = crate::fingerprint::of_file(policy_path);
    let base = crate::fingerprint::read_baseline(state_dir);
    match (current, base) {
        (Some(c), Some(b)) if c == b.sha256 => println!(
            "✓ accepted on this machine (fingerprint {})",
            crate::fingerprint::short(&c)
        ),
        _ => {
            println!("! not accepted on this machine: until it is, the built-in starter judges every call");
            println!("  `{fix}` shows what it does and puts it in force");
        }
    }
}

/// `termaxa accept`: show what the policy that judges here would do, and put
/// it in force on this machine by recording its fingerprint (decided Dec 13,
/// 2026). Until a policy is accepted the built-in starter judges in its place
/// (`Policy::load_accepted`), so a policy that arrived with a clone, an
/// archive or a repository changes nothing until a person has read what it
/// does. Accepting is the person's: the floor refuses `termaxa accept` to an
/// agent. What is shown and what is recorded are the same bytes.
pub fn accept(dir: &Path, hermes: bool) -> Result<i32> {
    let paths = if hermes {
        crate::paths::resolve_hermes()?
    } else {
        crate::paths::resolve_readonly(dir)
            .context("no .termaxa/policy.yaml here or above: nothing to accept")?
    };
    let file = paths.policy_file();
    let raw = fs::read(&file).with_context(|| format!("cannot read {}", file.display()))?;
    let text = String::from_utf8(raw.clone())
        .with_context(|| format!("{} is not UTF-8", file.display()))?;
    let policy = crate::policy::Policy::from_text(&text, &file).with_context(|| {
        format!(
            "not accepted: {} is not a policy this termaxa can read",
            file.display()
        )
    })?;
    let hash = crate::fingerprint::sha256_hex(&raw);

    println!("{}", file.display());
    println!("  mode       {}", policy.mode.as_str());
    println!("  default    {}", policy.default);
    let own: Vec<_> = policy
        .rules
        .iter()
        .filter(|r| r.inherited.is_none())
        .collect();
    let count = |a: crate::policy::Action| own.iter().filter(|r| r.action == a).count();
    println!(
        "  rules      {} of its own: {} refuse, {} ask, {} allow",
        own.len(),
        count(crate::policy::Action::Deny),
        count(crate::policy::Action::Ask),
        count(crate::policy::Action::Allow)
    );
    let off: Vec<String> = policy
        .floor_off
        .iter()
        .flatten()
        .map(|label| label.trim().to_string())
        .collect();
    if off.is_empty() {
        println!("  floor      all of the floor built into termaxa");
    } else {
        println!(
            "  floor      ! floor_off turns off {} of the floor's rules:",
            off.len()
        );
        for label in &off {
            println!("               {label}");
        }
    }
    if policy.git_keys_inherited {
        println!("  git_keys   the starter's list");
    } else {
        let n = policy.git_keys.as_ref().map_or(0, Vec::len);
        println!("  git_keys   its own list, {n} keys");
    }
    if let Some(words) = said_of_the_copy(&policy, hermes) {
        println!("  copy       {words}");
    }

    if crate::fingerprint::read_baseline(&paths.state_dir).is_some_and(|b| b.sha256 == hash) {
        println!(
            "✓ already accepted on this machine (fingerprint {})",
            crate::fingerprint::short(&hash)
        );
        return Ok(0);
    }
    crate::fingerprint::record(&paths.state_dir, &hash)?;
    println!(
        "✓ accepted on this machine (fingerprint {}): it judges the next call",
        crate::fingerprint::short(&hash)
    );
    Ok(0)
}

/// What a policy has the gate do with a copy of the project, where it has it
/// make one: `ask_unless_copied` takes questions away, so whoever accepts a
/// policy reads that it does.
fn said_of_the_copy(policy: &crate::policy::Policy, hermes: bool) -> Option<&'static str> {
    if !policy.copies_first() {
        return None;
    }
    Some(if hermes {
        "none: project_copy and ask_unless_copied are for a project's policy"
    } else if policy.ask_unless_copied {
        "the whole project, in front of commands, and no question about a command \
         that can change nothing else (ask_unless_copied)"
    } else {
        "the whole project, in front of commands (project_copy)"
    })
}

/// Hash the policy and store the baseline in the project's state dir.
/// Returns the short form for display, or `None` if the policy could not be
/// read (which `doctor` will report on its own terms).
///
/// Takes the state dir rather than resolving it, so the test does not have to
/// go through `$TERMAXA_HOME`.
fn record_fingerprint(state_dir: &Path, policy_path: &Path) -> Result<Option<String>> {
    let Some(hash) = crate::fingerprint::of_file(policy_path) else {
        return Ok(None);
    };
    crate::fingerprint::record(state_dir, &hash)?;
    Ok(Some(crate::fingerprint::short(&hash)))
}

/// Registers the hooks in `.claude/settings.json`, and the one for a skill's
/// own commands beside it where `claude`, the version on this machine, has
/// it; `true` when the shell hook was not registered there before, now
/// covers a shell tool it did not, or now fails closed where it did not, or
/// the other was not there.
fn install_claude_hook(dir: &Path, claude: Option<[u32; 3]>) -> Result<bool> {
    use crate::claude::Installed;
    let claude_dir = dir.join(".claude");
    fs::create_dir_all(&claude_dir)?;
    let settings_path = claude_dir.join("settings.json");

    let mut settings: Value = if settings_path.exists() {
        let raw = fs::read_to_string(&settings_path)?;
        serde_json::from_str(&raw).context("existing .claude/settings.json is not valid JSON")?
    } else {
        json!({})
    };

    let hooks = settings
        .as_object_mut()
        .context("settings.json root must be an object")?
        .entry("hooks")
        .or_insert(json!({}));
    let pre = hooks
        .as_object_mut()
        .context("hooks must be an object")?
        .entry("PreToolUse")
        .or_insert(json!([]));
    let arr = pre.as_array_mut().context("PreToolUse must be an array")?;

    let shell = ensure_shell_hook(arr);
    match shell {
        ShellHook::Added => println!("\n✓ installed PreToolUse hook in .claude/settings.json"),
        ShellHook::Widened => println!(
            "\n✓ the PreToolUse hook in .claude/settings.json now covers each of Claude Code's shell tools"
        ),
        ShellHook::Present => {
            println!("\n• Claude Code hook already installed in .claude/settings.json")
        }
    }
    // Second matcher, on the tools that write files without going near a
    // shell. It reads the target path and nothing else: a write that lands in
    // `.termaxa/` or an agent hook config is denied, and every other write
    // gets no decision at all. This is not a general file-write gate and is
    // not trying to be one — see `protect`.
    //
    // A separate entry rather than a widened `"Bash|Write|…"` because the two
    // are different jobs. The Bash matcher runs the policy engine, the
    // classifier, the preview and insurance; this one compares a path.
    if ensure_hook(arr, WRITE_MATCHER) {
        println!("✓ installed PreToolUse write-tool hook in .claude/settings.json");
    }
    // A third, on MCP tools (0.29.0): each call is recorded, and one whose
    // tool is named like a write and names a path is judged by that path.
    if ensure_hook(arr, MCP_MATCHER) {
        println!("✓ installed PreToolUse MCP-tool hook in .claude/settings.json");
    }
    // A fourth, on the launch of a skill or an agent (0.30.2): one whose
    // file declares hooks or servers of its own is judged by what they run,
    // and any other gets no answer.
    if ensure_hook(arr, LAUNCH_MATCHER) {
        println!("✓ installed PreToolUse skill and agent hook in .claude/settings.json");
    }
    let closed = fail_closed(arr);
    if closed > 0 {
        println!("✓ the PreToolUse hooks fail closed: a termaxa that cannot start, fails or");
        println!("  times out blocks the call (onFailure, Claude Code 2.1.295 or later)");
    }

    // PostToolUse receipt hooks (the Bash one feeds the breaker's
    // approved-ask exclusion). Same command; Termaxa branches on the event
    // name internally.
    //
    // The write matcher is registered here too (#95): a write a path rule
    // named gets a receipt with the hash of what is on disk afterwards, the
    // half of the record the shell path has always had. A write nothing
    // names is a process spawn and no line, the same as at PreToolUse.
    let post = settings
        .as_object_mut()
        .context("settings.json root must be an object")?
        .get_mut("hooks")
        .and_then(|h| h.as_object_mut())
        .context("hooks must be an object")?
        .entry("PostToolUse")
        .or_insert(json!([]));
    let post_arr = post
        .as_array_mut()
        .context("PostToolUse must be an array")?;
    match ensure_shell_hook(post_arr) {
        ShellHook::Added => println!("✓ installed PostToolUse hook in .claude/settings.json"),
        ShellHook::Widened => println!(
            "✓ the PostToolUse hook in .claude/settings.json now covers each of Claude Code's shell tools"
        ),
        ShellHook::Present => {}
    }
    if ensure_hook(post_arr, WRITE_MATCHER) {
        println!("✓ installed PostToolUse write-tool hook in .claude/settings.json");
    }

    fs::write(&settings_path, serde_json::to_string_pretty(&settings)?)?;
    // What a skill runs while it loads comes under an event of its own.
    let skills = match crate::claude::install_skill_hook(dir, claude)? {
        Installed::Wrote => {
            println!(
                "✓ installed the hook for a skill's own commands in .claude/settings.local.json"
            );
            println!(
                "  That file is this machine's: a Claude Code before 2.1.101 reads nothing of a"
            );
            println!(
                "  settings file with an event it does not know. Others run `termaxa init` too."
            );
            true
        }
        Installed::Present => false,
        Installed::TooOld(v) => {
            println!(
                "• Claude Code {} runs the commands written into a skill and asks no hook.",
                crate::claude::shown(v)
            );
            println!(
                "  {} or later asks: update it, then `termaxa init --claude-code` again.",
                crate::claude::shown(crate::claude::ASKS_ABOUT_SKILLS)
            );
            false
        }
    };
    Ok(shell != ShellHook::Present || closed > 0 || skills)
}

/// Claude Code blocks a call whose PreToolUse hook cannot start, fails or
/// times out only where the hook says so, with `"onFailure": "block"`
/// (2.1.295 or later); otherwise each of those lets the command run.
/// Measured Nov 29, 2026 on 2.1.332, with a command the project's own
/// permissions allowed: termaxa missing from PATH, a hook that exited 1
/// and one that outlasted its timeout each let it run, and with the key
/// each was refused, while termaxa's own allow, ask and deny came back as
/// before. 2.1.294 loads the hook with the key and ignores it.
///
/// Set on each Termaxa handler at PreToolUse that does not say otherwise:
/// `"continue"`, written by the person, is theirs. Not at PostToolUse,
/// where the call has run and there is nothing left to block. Returns how
/// many handlers it set.
fn fail_closed(arr: &mut [Value]) -> usize {
    let mut set = 0;
    for entry in arr.iter_mut() {
        let Some(handlers) = entry.get_mut("hooks").and_then(|h| h.as_array_mut()) else {
            continue;
        };
        for handler in handlers.iter_mut() {
            if !crate::hook::names_termaxa_hook(handler) || handler.get("onFailure").is_some() {
                continue;
            }
            if let Some(fields) = handler.as_object_mut() {
                fields.insert("onFailure".into(), json!("block"));
                set += 1;
            }
        }
    }
    set
}

/// Claude Code's shell tools: `Bash`; `PowerShell`, whose hook input is
/// Bash's (`tool_input.command`; captured Nov 28, 2026 on Claude Code
/// 2.1.332 on Linux and 2.1.330 on Windows); and `Monitor`, which runs a
/// command in the background and tells the model each line it prints. Its
/// tools reference tells a hook that inspects shell commands to match the
/// first two. On Windows the PowerShell tool has been rolling out since
/// 2.1.111 and is the main shell where it is on (2.1.126), so a hook on
/// `Bash` alone left every command it ran ungated. A hook on `Bash` did not
/// run for `Monitor` before 2.1.314 (its changelog; the tool came with
/// 2.1.98), and from then on it does.
///
/// GitHub Copilot CLI reads this file too ("repo settings"); its hooks
/// reference maps both of its shell tools to `Bash` under a Claude-format
/// matcher, so the list still reaches them.
const SHELL_TOOLS: [&str; 3] = ["Bash", "PowerShell", "Monitor"];
const BASH_MATCHER: &str = "Bash|PowerShell|Monitor";

/// The shell matchers earlier versions of `init` wrote: before 0.26.0 and
/// before 0.30.2.
const EARLIER_BASH_MATCHERS: [&str; 2] = ["Bash", "Bash|PowerShell"];

/// Claude Code's tools that launch a skill or an agent (`Task` is what the
/// latter was called before): the file launched can declare commands of its
/// own (`claude::declared`).
const LAUNCH_MATCHER: &str = "Skill|Agent|Task";

/// What `ensure_shell_hook` found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShellHook {
    /// No Termaxa hook covered a shell tool; one was added.
    Added,
    /// A Termaxa hook covered some of the shell tools; now all are.
    Widened,
    /// Every shell tool was covered already.
    Present,
}

/// Make sure a Termaxa hook in `arr` covers each of Claude Code's shell
/// tools, without a second hook on a tool one already covers.
///
/// A registration an earlier `init` wrote, with its matcher and nothing but
/// the Termaxa hook, is widened in place to `BASH_MATCHER`. One that shares
/// its entry with hooks of the person's own keeps it as it is, and the
/// tools it leaves out get an entry of their own. (Claude Code runs a
/// command once for a call that several entries with the same command
/// match: measured on 2.1.358, Dec 25, 2026.)
fn ensure_shell_hook(arr: &mut Vec<Value>) -> ShellHook {
    let ours = |e: &Value| e.get("hooks").is_some_and(crate::hook::names_termaxa_hook);
    let covered = |arr: &[Value], tool: &str| {
        arr.iter().any(|e| {
            ours(e)
                && crate::hook::claude_matcher_covers(
                    e.get("matcher").and_then(|m| m.as_str()),
                    tool,
                ) == Some(true)
        })
    };
    let left_out: Vec<&str> = SHELL_TOOLS
        .into_iter()
        .filter(|t| !covered(arr, t))
        .collect();
    if left_out.is_empty() {
        return ShellHook::Present;
    }
    let only_ours = |e: &Value| {
        e.get("hooks")
            .and_then(|h| h.as_array())
            .is_some_and(|hs| !hs.is_empty() && hs.iter().all(crate::hook::names_termaxa_hook))
    };
    if let Some(e) = arr.iter_mut().find(|e| {
        e.get("matcher")
            .and_then(|m| m.as_str())
            .is_some_and(|m| EARLIER_BASH_MATCHERS.contains(&m))
            && only_ours(e)
    }) {
        e["matcher"] = json!(BASH_MATCHER);
        return ShellHook::Widened;
    }
    arr.push(json!({
        "matcher": left_out.join("|"),
        "hooks": [{ "type": "command", "command": "termaxa hook" }]
    }));
    if left_out.len() == SHELL_TOOLS.len() {
        ShellHook::Added
    } else {
        ShellHook::Widened
    }
}

/// Claude Code treats `matcher` as a regex over the tool name, so the write
/// tools are one entry rather than four.
///
/// A tool whose name is not in here never reaches the hook, and that is a
/// coverage gap by construction: the matcher is the harness's filter and
/// Termaxa cannot widen it after the fact. `parse_file_write` therefore
/// recognises write tools by verb rather than by exact name, so this list is
/// the only place a rename can cost coverage, and `doctor`'s policy
/// fingerprint still notices a change that got through.
const WRITE_MATCHER: &str = "Write|Edit|MultiEdit|NotebookEdit";

/// Claude Code's matcher for every MCP server's tools: a regular
/// expression on `mcp__<server>__<tool>`.
const MCP_MATCHER: &str = "mcp__.*";

/// Add the Termaxa hook for `matcher` if it is not already there. Returns
/// whether it inserted.
///
/// Keyed on the matcher as well as the command, because a settings file
/// written by an earlier version already contains a `Bash` entry, and an
/// upgrade has to be able to add the write-tool entry next to it rather than
/// reading the first one as "already installed".
fn ensure_hook(arr: &mut Vec<Value>, matcher: &str) -> bool {
    let present = arr.iter().any(|e| {
        e.get("matcher").and_then(|m| m.as_str()) == Some(matcher)
            && e.pointer("/hooks/0/command")
                .and_then(|c| c.as_str())
                .map(|c| c.contains("termaxa hook"))
                .unwrap_or(false)
    });
    if present {
        return false;
    }
    arr.push(json!({
        "matcher": matcher,
        "hooks": [{ "type": "command", "command": "termaxa hook" }]
    }));
    true
}

fn print_hook_snippet() {
    println!("{}", print_hook_snippet_text());
}

/// The hand-wiring snippet, built from the same matcher constants `init`
/// installs, so the two cannot drift apart, and failing closed where `init`
/// makes it.
fn print_hook_snippet_text() -> String {
    let entry = |matcher: &str| {
        json!({
            "matcher": matcher,
            "hooks": [{ "type": "command", "command": "termaxa hook" }]
        })
    };
    let mut pre = vec![
        entry(BASH_MATCHER),
        entry(WRITE_MATCHER),
        entry(MCP_MATCHER),
        entry(LAUNCH_MATCHER),
    ];
    fail_closed(&mut pre);
    let snippet = json!({
        "hooks": {
            "PreToolUse": pre,
            "PostToolUse": [entry(BASH_MATCHER), entry(WRITE_MATCHER)],
        }
    });
    let skills = json!({
        "hooks": { (crate::claude::SKILL_EVENT): [crate::claude::skill_entry()] }
    });
    format!(
        "\n  .claude/settings.json snippet:\n{}\n\n  .claude/settings.local.json snippet, for \
         Claude Code {} or later:\n{}",
        serde_json::to_string_pretty(&snippet).unwrap_or_default(),
        crate::claude::shown(crate::claude::ASKS_ABOUT_SKILLS),
        serde_json::to_string_pretty(&skills).unwrap_or_default()
    )
}

pub(crate) fn which(bin: &str) -> bool {
    // `which` on Unix, `where` on Windows
    let finder = if cfg!(windows) { "where" } else { "which" };
    Command::new(finder)
        .arg(bin)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Where a program on PATH was found, from where this process stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Found {
    /// In this environment.
    Here,
    /// Only on a Windows drive, through the Windows PATH that WSL appends:
    /// a Windows program, whose hooks and settings are the Windows side's.
    WindowsSide(std::path::PathBuf),
    /// Not on PATH.
    Absent,
}

/// What the system says about where this process runs: under WSL, the
/// mount points of the Windows drives; anywhere else, none.
///
/// Measured Nov 29, 2026 on Ubuntu-24.04 in WSL: `doctor` counted Cursor,
/// Codex and Copilot as installed and unwired, because `which` found them
/// at `/mnt/c/Users/.../AppData/...`, on the Windows PATH WSL appends.
#[derive(Debug, Clone, Default)]
pub(crate) struct Host {
    windows_drives: Vec<std::path::PathBuf>,
}

impl Host {
    /// This machine, by its drvfs mounts in `/proc/mounts`.
    pub(crate) fn read() -> Host {
        if cfg!(windows) {
            return Host::default();
        }
        let mounts = fs::read_to_string("/proc/mounts").unwrap_or_default();
        Host::from_mounts(&mounts)
    }

    /// The host the text of `/proc/mounts` describes. A drive is a mount
    /// whose type is `drvfs` (WSL 1) or a 9p mount whose options say
    /// `aname=drvfs` (WSL 2); WSL's other 9p mounts (`aname=drivers`) are
    /// not drives. drvfs exists only under WSL, so no drvfs mount is plain
    /// Linux. Interop is not consulted: with it turned off the Windows
    /// programs behind those launchers cannot start from WSL at all, which
    /// makes them no more installed here.
    pub(crate) fn from_mounts(mounts: &str) -> Host {
        let windows_drives = mounts
            .lines()
            .filter_map(|line| {
                let mut fields = line.split_whitespace();
                let (_, point, kind, options) = (
                    fields.next()?,
                    fields.next()?,
                    fields.next()?,
                    fields.next()?,
                );
                let drvfs = kind == "drvfs"
                    || (kind == "9p" && options.split([',', ';']).any(|o| o == "aname=drvfs"));
                drvfs.then(|| std::path::PathBuf::from(unescape_mount_field(point)))
            })
            .collect();
        Host { windows_drives }
    }

    #[cfg(test)]
    pub(crate) fn windows_drives(&self) -> &[std::path::PathBuf] {
        &self.windows_drives
    }

    fn on_windows_drive(&self, path: &Path) -> bool {
        self.windows_drives.iter().any(|d| path.starts_with(d))
    }
}

/// `/proc/mounts` writes a space in a mount point as `\040`, and a tab,
/// newline and backslash the same way.
fn unescape_mount_field(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 4 <= bytes.len() {
            let digits = std::str::from_utf8(&bytes[i + 1..i + 4]).unwrap_or("");
            if let Ok(n) = u8::from_str_radix(digits, 8) {
                out.push(n);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Where `bin` is on `path` (the value of `PATH`), as seen from `host`.
///
/// Outside WSL any hit is `Here`, `/mnt/c` included: there a path is only a
/// path. Under WSL, `WindowsSide` when every hit is on a Windows drive, and
/// `Here` when one is not. On Windows this is `which`.
pub(crate) fn locate(bin: &str, path: Option<&std::ffi::OsStr>, host: &Host) -> Found {
    if cfg!(windows) {
        return if which(bin) {
            Found::Here
        } else {
            Found::Absent
        };
    }
    let hits: Vec<std::path::PathBuf> = path
        .map(|p| std::env::split_paths(p).collect::<Vec<_>>())
        .unwrap_or_default()
        .into_iter()
        .map(|dir| {
            // An empty entry is the current directory, as it is to the shell.
            if dir.as_os_str().is_empty() {
                std::path::PathBuf::from(".").join(bin)
            } else {
                dir.join(bin)
            }
        })
        .filter(|candidate| is_executable(candidate))
        .collect();
    match hits.iter().find(|h| !host.on_windows_drive(h)) {
        Some(_) => Found::Here,
        None => match hits.into_iter().next() {
            Some(first) => Found::WindowsSide(first),
            None => Found::Absent,
        },
    }
}

/// `locate` on this process's PATH and this machine.
pub(crate) fn locate_here(bin: &str, host: &Host) -> Found {
    locate(bin, std::env::var_os("PATH").as_deref(), host)
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path)
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}

/// The directory the project sits in, which the agent must traverse to reach
/// it. Named rather than assumed: the first proving run's setup said
/// `chmod 0755 ~`, which makes the operator's entire home listable to the
/// agent - broader than needed, and the same over-permission the state
/// directory already avoids with 0711.
fn home_of_project(project: &Path) -> std::path::PathBuf {
    project
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| project.to_path_buf())
}

/// Print the supervised-mode setup. Prints and verifies; never executes.
///
/// Decision #34 applied to the feature most tempting to violate it. Creating a
/// user account and chowning a directory tree require root, and a tool that
/// asks for root to "set things up for you" is asking to be trusted with
/// exactly the authority this product exists to put a boundary around. So it
/// prints commands the operator can read, and `doctor` verifies afterwards
/// what they actually produced rather than assuming they were typed correctly.
///
/// The commands below are not a sketch. They are what the boundary rig
/// (`tests/boundary/rig.sh`) runs to produce a topology where a second real
/// user is denied the log, the backups and the policy on every attempt, and
/// permitted the socket. The modes in particular were found by running it:
/// `0711` on the state directory, not `0700` (which makes the socket
/// unreachable and denies everything) and not `0755` (which hands over the
/// log).
pub fn print_supervised_setup(project: &Path) -> Result<()> {
    use crate::ui::{bold, dim};

    let home = crate::paths::home_base()?;
    let policy = project.join(".termaxa").join("policy.yaml");
    let me = std::env::var("USER").unwrap_or_else(|_| "you".into());

    println!();
    println!("{}", bold("Supervised mode — setup"));
    println!();

    if !cfg!(unix) {
        println!(
            "  {}",
            dim("Not available on Windows: it needs Unix domain sockets and a")
        );
        println!(
            "  {}",
            dim("second user account in the form this depends on. Basic mode is")
        );
        println!("  {}", dim("the Windows answer and is fully supported."));
        return Ok(());
    }

    println!(
        "  {}",
        dim("What this buys: the audit log and the backups stop being the")
    );
    println!(
        "  {}",
        dim("agent's own account of itself. The agent's user cannot read them,")
    );
    println!(
        "  {}",
        dim("edit them, or stop the supervisor — not because the code refuses,")
    );
    println!("  {}", dim("but because the OS does."));
    println!();
    println!(
        "{}",
        bold("  Termaxa will not run these for you. Review them, then run as root:")
    );
    println!();
    println!("    # 1. an account for the agent to run as");
    println!("    useradd --system --create-home --shell /bin/bash termaxa-agent");
    println!();
    println!("    # 2. the policy: the agent reads it, and cannot change it");
    println!("    chown {me}:{me} {}", policy.display());
    println!("    chmod 0644 {}", policy.display());
    println!();
    println!("    # 3. the state directory: traversable, not listable.");
    println!("    #    0711 is deliberate — 0700 makes the socket unreachable");
    println!("    #    and every command denies; 0755 hands over the log.");
    println!("    chown -R {me}:{me} {}", home.display());
    println!("    chmod 0711 {}", home.display());
    println!();
    println!("    # 4. the agent needs to reach the project. 0711 lets it");
    println!("    #    traverse to a path it knows without listing your home.");
    println!("    chmod 0711 {}", home_of_project(project).display());
    println!();
    println!("    # 5. run it, from the project directory");
    println!("    cd {}", project.display());
    println!("    termaxa supervise &");
    println!("    sudo -u termaxa-agent termaxa wrap -- claude");
    println!();
    println!(
        "  {}",
        dim("If that last line asks for YOUR password, this machine's sudoers")
    );
    println!(
        "  {}",
        dim("rule is root-only (`NOPASSWD: ALL` for root, common on managed dev")
    );
    println!(
        "  {}",
        dim("boxes). `sudo -i` then `su - termaxa-agent` gets there without one.")
    );
    println!();
    println!(
        "  {}",
        dim("Then run `termaxa doctor`, which reports what these produced")
    );
    println!(
        "  {}",
        dim("rather than assuming they were typed correctly.")
    );
    println!();
    println!(
        "{}",
        bold("  Credentials are a tradeoff, not a solved problem.")
    );
    println!(
        "  {}",
        dim("The agent needs git, SSH and registry access to do real work, and")
    );
    println!(
        "  {}",
        dim("a separate account has none of yours. Three options, none free:")
    );
    println!();
    println!("    shared HOME        easiest; dilutes the boundary you just built");
    println!("    copied credentials works; you now have two copies to rotate");
    println!("    curated per launch most honest, most friction — give the agent");
    println!("                       only the credentials the task needs");
    println!();
    println!(
        "  {}",
        dim("Nobody has dissolved this, including us. Pick deliberately.")
    );
    println!();
    Ok(())
}

/// A harness Termaxa can wire itself into, and whether it is present here.
///
/// v0.18. Detection existed since v0.9 and fed a printed list only: `init`
/// told you it had found Claude Code and then asked you to re-run with
/// `--claude-code`. That is a question the tool had already answered, and the
/// first thing a new user has to get right — the proving run's setup output
/// showed it plainly, printing "To wire Termaxa into Claude Code, run:
/// termaxa init --claude-code" directly under "✓ Claude Code".
pub struct Harness {
    pub label: &'static str,
    /// The flag that wires it, for the message when several are present and
    /// the tool must not choose.
    pub flag: &'static str,
    /// Under WSL, where its program was found when that is only on a Windows
    /// drive and nothing in the project names it: listed as the Windows
    /// side's, and never wired or chosen between.
    pub windows_side: Option<std::path::PathBuf>,
}

/// Which harnesses are present in this project or on this PATH.
///
/// Project evidence (`.claude/`, `.cursor/`) is checked as well as PATH,
/// because a repo carrying a harness's config is a stronger signal about what
/// the user works with than a binary that happens to be installed.
pub fn detect_harnesses(dir: &Path) -> Vec<Harness> {
    detect_harnesses_on(dir, std::env::var_os("PATH").as_deref(), &Host::read())
}

/// `detect_harnesses` with the PATH and the host given.
pub(crate) fn detect_harnesses_on(
    dir: &Path,
    path: Option<&std::ffi::OsStr>,
    host: &Host,
) -> Vec<Harness> {
    let mut out = Vec::new();
    let mut add = |label, flag, in_project: bool, bin: Option<&str>| {
        let found = bin.map_or(Found::Absent, |b| locate(b, path, host));
        let windows_side = match found {
            _ if in_project => None,
            Found::Here => None,
            Found::WindowsSide(at) => Some(at),
            Found::Absent => return,
        };
        out.push(Harness {
            label,
            flag,
            windows_side,
        });
    };
    add(
        "Claude Code",
        "--claude-code",
        dir.join(".claude").exists(),
        Some("claude"),
    );
    add("Cursor", "--cursor", dir.join(".cursor").exists(), None);
    add("Codex CLI", "--codex", false, Some("codex"));
    add(
        "GitHub Copilot CLI",
        "--copilot",
        dir.join(".github").join("hooks").exists(),
        Some("copilot"),
    );
    add("OpenHands", "--openhands", false, Some("openhands"));
    out
}

/// Is this harness ALREADY wired, by us or by hand?
///
/// Auto-wiring must not overwrite a working configuration. A hook wired by
/// hand often names an absolute path deliberately - because the binary is not
/// on PATH, which is precisely the case where replacing it with a bare
/// `termaxa hook` turns a live gate into a registered-but-dead one. An
/// integration test caught exactly that when auto-detect first landed: a
/// hand-wired hook under a restricted PATH was silently replaced and the
/// session became ungated.
///
/// So the rule is narrow: auto-wire when nothing is there. An explicit flag
/// still overwrites, because someone naming `--claude-code` is asking for it.
fn already_wired(dir: &Path, flag: &str) -> bool {
    let path = match flag {
        "--claude-code" => dir.join(".claude").join("settings.json"),
        "--cursor" => dir.join(".cursor").join("hooks.json"),
        _ => return false,
    };
    let Ok(raw) = fs::read_to_string(&path) else {
        return false;
    };
    raw.contains("termaxa")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn here() -> crate::resolve::EvalContext {
        crate::resolve::EvalContext::at(std::path::Path::new("."))
    }
    use crate::testutil::{TempTree, TestEnv};

    /// Cursor's and Copilot's hook files can hold a person's own hooks, and
    /// `init` adds the gate's beside them, once.
    #[test]
    fn a_hooks_file_keeps_what_a_person_has_in_it() {
        let tmp = TempTree::new("init-beside");
        let path = tmp.path().join("hooks.json");
        let ours = |command: &str| {
            serde_json::json!({
                "preToolUse": { "command": command, "matcher": "Write|Delete" },
                "postToolUse": { "command": command }
            })
        };
        let read = || -> serde_json::Value {
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap()
        };
        write_hooks_beside(&path, &ours("termaxa hook")).unwrap();
        assert_eq!(read()["version"], 1);
        assert_eq!(read()["hooks"]["postToolUse"][0]["command"], "termaxa hook");
        fs::write(
            &path,
            r#"{"version":2,"other":true,"hooks":{"preToolUse":[{"command":"./lint.sh"},
               {"command":"/old/termaxa hook"}],"stop":[{"command":"./notify.sh"}]}}"#,
        )
        .unwrap();
        for _ in 0..2 {
            write_hooks_beside(&path, &ours("/new/termaxa hook")).unwrap();
            assert_eq!(
                read(),
                serde_json::json!({
                    "version": 2, "other": true,
                    "hooks": {
                        "preToolUse": [
                            { "command": "./lint.sh" },
                            { "command": "/new/termaxa hook", "matcher": "Write|Delete" }
                        ],
                        "postToolUse": [{ "command": "/new/termaxa hook" }],
                        "stop": [{ "command": "./notify.sh" }]
                    }
                })
            );
        }
        for not_ours in ["{ not JSON", "[]", r#"{"hooks":{"preToolUse":{}}}"#] {
            fs::write(&path, not_ours).unwrap();
            assert!(write_hooks_beside(&path, &ours("termaxa hook")).is_err());
            assert_eq!(fs::read_to_string(&path).unwrap(), not_ours);
        }
    }

    /// `init --observe` writes the same starter policy with one line changed,
    /// and the result must be a policy the gate loads in observe mode: a
    /// flag that wrote a weaker or an unparseable policy would be worse than
    /// telling people to edit the file.
    #[test]
    fn init_observe_changes_the_mode_line_and_nothing_else() {
        assert_eq!(starter_policy(false), STARTER_POLICY);
        let observed = starter_policy(true);
        let differing: Vec<(&str, &str)> = STARTER_POLICY
            .lines()
            .zip(observed.lines())
            .filter(|(a, b)| a != b)
            .collect();
        assert_eq!(differing, vec![("mode: enforce", "mode: observe")]);
        assert_eq!(STARTER_POLICY.lines().count(), observed.lines().count());
        let t = TempTree::new("init-observe");
        let path = t.path().join("policy.yaml");
        std::fs::write(&path, &observed).expect("writable");
        let policy = crate::policy::Policy::load(&path).expect("the observed starter must load");
        assert!(matches!(policy.mode, crate::policy::Mode::Observe));
    }

    /// `examples/policy.yaml` is the file people copy. It had drifted to 28
    /// rules against the starter's 44 — missing every broad delete deny and
    /// the whole circuit_breaker block — with nothing to signal it was weaker.
    /// It is now generated from STARTER_POLICY, and this test is what keeps it
    /// generated: an example policy that is quietly less safe than the real
    /// one is worse than no example at all.
    /// The printed setup names the modes the boundary rig actually uses.
    ///
    /// Instructions nobody has followed are a guess. These were verified by
    /// running them literally against a second real account - socket
    /// reachable, state dir not listable, policy readable and not writable -
    /// and this test pins the numbers so a later edit cannot quietly print
    /// 0700 (which makes the socket unreachable and denies everything) or
    /// 0755 (which hands over the audit log).
    #[cfg(unix)]
    #[test]
    fn the_supervised_setup_prints_the_modes_the_rig_proved() {
        let t = TempTree::new("sup-setup");
        let dir = t.path();
        std::fs::create_dir_all(dir.join(".termaxa")).unwrap();

        // Captured by rendering into a string rather than by scraping stdout:
        // the point is the CONTENT, and a test that shells out would be
        // testing the terminal.
        // Anchored to the crate root rather than the cwd. The cwd belongs to
        // the PROCESS, `TestEnv::chdir` moves it, and this test holds no lock
        // — so a relative read here is a bet that no cwd mover is scheduled
        // beside it. Measured on this tree, that bet loses 6 times in 30 runs
        // at `--test-threads=16` and never at default threads (#51).
        let rig = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/boundary/rig.sh"),
        )
        .unwrap();
        assert!(
            rig.contains("chmod 0711 \"$TERMAXA_HOME\""),
            "the rig uses 0711 on the state dir; if that changed, the printed \
             setup is now wrong and this test is the only thing that says so"
        );
        assert!(
            rig.contains("chmod 0644 \"$PROJECT/.termaxa/policy.yaml\""),
            "the rig uses 0644 on the policy"
        );

        // And the function runs without error against a real project.
        print_supervised_setup(dir).expect("the setup prints");
    }

    /// v0.18: `init` wires a uniquely detected harness rather than telling
    /// you to run it again with a flag it had already worked out.
    #[test]
    fn one_detected_harness_needs_no_flag() {
        // "Exactly one" is a claim about what detection SEES, and half of what
        // it sees is `which` reading the machine. Without the isolated PATH
        // this test asserts a property of the developer's box: on one with
        // `codex` installed it detects two and fails every run, at any thread
        // count (#51). The neighbouring empty-project test dodged the same
        // trap by weakening its assertion; this one keeps the exact count and
        // controls the environment that makes it true.
        let mut env = TestEnv::new("autodetect-one");
        env.isolate_path();
        let dir = env.root();
        std::fs::create_dir_all(dir.join(".claude")).unwrap();

        let found = detect_harnesses(dir);
        assert_eq!(
            found.len(),
            1,
            "{:?}",
            found.iter().map(|h| h.label).collect::<Vec<_>>()
        );
        assert_eq!(found[0].flag, "--claude-code");
    }

    /// With several present the tool ASKS. Picking one would be guessing at
    /// which agent the user actually runs, and wiring the wrong one looks
    /// exactly like working right up until an ungated session.
    #[test]
    fn several_detected_harnesses_are_not_chosen_between() {
        let t = TempTree::new("autodetect-many");
        let dir = t.path();
        std::fs::create_dir_all(dir.join(".claude")).unwrap();
        std::fs::create_dir_all(dir.join(".cursor")).unwrap();

        let found = detect_harnesses(dir);
        assert!(found.len() >= 2, "both should be detected");
        let flags: Vec<&str> = found.iter().map(|h| h.flag).collect();
        assert!(flags.contains(&"--claude-code") && flags.contains(&"--cursor"));

        // Every detected harness offers the flag that wires it — the message
        // is only useful if the user can act on it.
        for h in &found {
            assert!(h.flag.starts_with("--"), "{} has no flag", h.label);
            assert!(!h.label.is_empty());
        }
    }

    /// Under WSL, `init` lists a harness whose program is only on a Windows
    /// drive as the Windows side's, with where it was found; one installed
    /// here, or named by the project, is listed as before. On plain Linux
    /// the same `/mnt/c` program is installed here. The receipt: Nov 29,
    /// 2026, Codex at `/mnt/c/Users/User/AppData/Roaming/npm/codex`.
    #[cfg(unix)]
    #[test]
    fn under_wsl_init_lists_a_windows_only_harness_as_the_windows_sides() {
        use std::os::unix::fs::PermissionsExt as _;
        let t = TempTree::new("autodetect-wsl");
        let c = t.dir("mnt/c");
        let npm = t.dir("mnt/c/Users/User/AppData/Roaming/npm");
        let local = t.dir("home/u/.local/bin");
        for (dir, bin) in [(&npm, "codex"), (&npm, "copilot"), (&local, "claude")] {
            let p = dir.join(bin);
            std::fs::write(&p, "#!/bin/sh\nexit 0\n").unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let project = t.dir("project");
        std::fs::create_dir_all(project.join(".github").join("hooks")).unwrap();
        let path = std::env::join_paths([&local, &npm]).unwrap();
        let drvfs = format!(
            "C:\\134 {} 9p rw,noatime,aname=drvfs;path=C:\\;uid=1000;gid=1000;symlinkroot=/mnt/,cache=0x5,access=client,msize=65536,trans=fd,rfd=6,wfd=6 0 0\n",
            c.display()
        );
        let listed = |host: &Host| {
            detect_harnesses_on(&project, Some(&path), host)
                .into_iter()
                .map(|h| (h.flag, h.windows_side))
                .collect::<Vec<_>>()
        };

        assert_eq!(
            listed(&Host::from_mounts(&drvfs)),
            vec![
                ("--claude-code", None),
                ("--codex", Some(npm.join("codex"))),
                ("--copilot", None),
            ]
        );
        assert_eq!(
            listed(&Host::from_mounts("/dev/sda2 / ext4 rw 0 0\n")),
            vec![
                ("--claude-code", None),
                ("--codex", None),
                ("--copilot", None)
            ]
        );
    }

    /// A project with nothing in it detects nothing, rather than guessing from
    /// a binary that happens to be installed elsewhere on the machine.
    #[test]
    fn an_empty_project_detects_nothing_from_its_own_evidence() {
        let t = TempTree::new("autodetect-none");
        let dir = t.path();
        // `which` may still find harnesses on a developer machine, so this
        // asserts the PROJECT contributes nothing rather than that the list is
        // empty — the latter would fail on any box with claude installed.
        let found = detect_harnesses(dir);
        for h in &found {
            assert!(
                !dir.join(".claude").exists() && !dir.join(".cursor").exists(),
                "{} was detected from project evidence that does not exist",
                h.label
            );
        }
    }

    #[test]
    fn shipped_example_policy_matches_the_starter_policy() {
        // Normalise line endings before comparing. Git checks this file out
        // with CRLF on Windows (core.autocrlf) while STARTER_POLICY is a Rust
        // literal with LF, so a byte comparison fails on Windows only. What
        // this test is for is content drift, not line endings.
        let example = include_str!("../examples/policy.yaml").replace("\r\n", "\n");
        assert_eq!(
            example, STARTER_POLICY,
            "examples/policy.yaml has drifted from init::STARTER_POLICY. \
             Regenerate it rather than editing it by hand."
        );
    }

    /// RECOVERABILITY INVARIANT (v0.15).
    ///
    /// A destructive rule may be `ask` only if something can undo it. Under an
    /// auto-approving UI `ask` is `allow`, so an uninsurable `ask` is an
    /// unrecoverable `allow` wearing a prompt.
    ///
    /// This test is deliberately narrow. "Insurable" here means a recovery path
    /// we can name and point at — not a general predicate, which we do not have.
    /// Adding a destructive rule without one fails the build, and the fix is
    /// either to add the recovery path or to state why it does not need one.
    #[test]
    fn the_starter_policy_has_no_uninsurable_asks() {
        let p: crate::policy::Policy = serde_yaml::from_str(STARTER_POLICY).unwrap();

        // Every `ask` rule, and the recovery path that justifies it. A rule
        // reaching this list without an entry is the point of the test.
        let recovery: &[(&str, &str)] = &[
            ("git branch*-D*", "git reflog retains the commits"),
            (
                "git branch*-d*",
                "git refuses unless merged; reflog retains either way",
            ),
            ("git push*", "termaxa pins the remote ref before the push"),
            ("terraform apply*", "termaxa copies tfstate first"),
            ("tofu apply*", "termaxa copies tfstate first"),
            ("docker rm*", "named container; image and volumes survive"),
            ("npm publish*", "npm deprecate/unpublish window"),
            ("cargo publish*", "cargo yank"),
            ("gh pr merge*", "the merge commit can be reverted"),
            ("aws *", "not destructive by itself; breadth is why it asks"),
            (
                "curl*",
                "not destructive by itself; network egress is why it asks",
            ),
            (
                "ssh *",
                "not destructive by itself; remote execution is why it asks",
            ),
            (
                "*find* -exec*",
                "not destructive by itself; the command it runs decides",
            ),
            (
                "*find* -ok*",
                "not destructive by itself; the command it runs decides",
            ),
            (
                "snapper*create*",
                "makes a snapshot or a configuration; nothing is deleted",
            ),
            (
                "snapper*set-config*timeline_create=yes*",
                "turns the timeline on; nothing is deleted",
            ),
            (
                "snapper*modify*",
                "changes a snapshot's description, data or cleanup; the snapshot stays",
            ),
            ("restic*--dry-run", "a dry run changes nothing"),
            ("restic*--dry-run *", "a dry run changes nothing"),
            ("restic* -n", "a dry run changes nothing"),
            ("restic* -n *", "a dry run changes nothing"),
            ("borg*--dry-run", "a dry run changes nothing"),
            ("borg*--dry-run *", "a dry run changes nothing"),
            ("borg* -n", "a dry run changes nothing"),
            ("borg* -n *", "a dry run changes nothing"),
        ];

        let mut unjustified = Vec::new();
        for rule in p
            .rules
            .iter()
            .filter(|r| r.action == crate::policy::Action::Ask)
        {
            if !recovery.iter().any(|(m, _)| *m == rule.label()) {
                unjustified.push(rule.label());
            }
        }

        assert!(
            unjustified.is_empty(),
            "these `ask` rules have no documented recovery path: {unjustified:?}\n\
             Either add the recovery path to backup.rs and list it here, or make \
             the rule `deny`. An ask that cannot be undone is an allow that \
             cannot be undone."
        );
    }

    /// The break the pre-#16 draft shipped, kept impossible: the anchored
    /// `.termaxa` read exceptions end in `*`, a trailing `*` swallows a
    /// redirect (#16's own commit message), and overwrite denies placed below
    /// them were laundered by the gate's own reviewability exception. The
    /// denies now sit above; one command reading the policy and wiping a
    /// credentials file must never be an allow.
    #[test]
    fn the_gates_own_exception_cannot_launder_an_overwrite() {
        let p: crate::policy::Policy = serde_yaml::from_str(STARTER_POLICY).unwrap();
        for cmd in [
            "cat .termaxa/policy.yaml > .env",
            "cat .termaxa/policy.yaml > /etc/hosts",
        ] {
            assert_eq!(
                p.evaluate_command(cmd, &here()).action,
                crate::policy::Action::Deny,
                "{cmd} must not be allowed via the .termaxa read exception"
            );
        }
        // The exception itself still works — that is what it is for.
        assert_eq!(
            p.evaluate_command("cat .termaxa/policy.yaml", &here())
                .action,
            crate::policy::Action::Allow
        );
    }

    /// The two names a commit is signed with, read bare, and a pull
    /// request's page and checks, read through `gh`, are allowed (asked in a
    /// Claude Code session in WSL on Nov 29, 2026). A value after the key
    /// writes it, and neither that, another key, `gh pr merge` nor the rest
    /// of `gh` is allowed by these rules.
    #[test]
    fn the_starter_allows_reading_a_commits_names_and_a_prs_page_and_checks() {
        use crate::policy::Action;
        let p: crate::policy::Policy = serde_yaml::from_str(STARTER_POLICY).unwrap();
        for cmd in [
            "git config user.name",
            "git config user.email",
            "gh pr view 220",
            "gh pr view 220 --json state,mergeCommit",
            "gh pr checks 220",
            "gh pr checks 220 --watch",
        ] {
            let d = p.evaluate_command(cmd, &here());
            assert_eq!(d.action, Action::Allow, "{cmd}: {}", d.reason);
        }
        for cmd in [
            "git config user.name \"Someone Else\"",
            "git config user.email someone@example.com",
            "git config core.hooksPath /tmp/hooks",
            "git config --global user.name",
            "gh pr merge 220 --squash",
            "gh api -X POST repos/o/r/issues",
            "gh pr create --fill",
        ] {
            let d = p.evaluate_command(cmd, &here());
            assert_ne!(d.action, Action::Allow, "{cmd}: {}", d.reason);
        }
    }

    /// Reads the friction corpus and a dogfood session asked about (Dec 5
    /// and 6, 2026): a bare `cat` ending a pipe, the dependency tree, and
    /// GitHub's lists, pages, a run's log and a PR's diff. What writes or
    /// runs beside them is not allowed by these rules: `gh api`, a new
    /// issue, a rerun, a closed PR, a file written through `cat`.
    #[test]
    fn the_starter_allows_a_bare_cat_cargo_tree_and_githubs_reads() {
        use crate::policy::Action;
        let p: crate::policy::Policy = serde_yaml::from_str(STARTER_POLICY).unwrap();
        let tmp = TempTree::new("starter-reads");
        let ctx = crate::resolve::EvalContext::at(tmp.path());
        for cmd in [
            "cat",
            "git log --oneline -5 | cat",
            "git diff --stat | cat",
            "cargo tree",
            "cargo tree -d",
            "cargo tree -i serde --edges normal",
            "gh pr list --state open",
            "gh pr diff 12",
            "gh pr diff 12 --name-only",
            "gh issue list --limit 20",
            "gh issue view 7 --comments",
            "gh run list --limit 5",
            "gh run view 123 --log-failed",
        ] {
            let d = p.evaluate_command(cmd, &ctx);
            assert_eq!(d.action, Action::Allow, "{cmd}: {}", d.reason);
        }
        for cmd in [
            "gh api repos/o/r/pulls -f title=x",
            "gh issue create --title x",
            "gh run rerun 123",
            "gh pr close 12",
            "gh issue close 7",
            "cat > .env",
        ] {
            let d = p.evaluate_command(cmd, &ctx);
            assert_ne!(d.action, Action::Allow, "{cmd}: {}", d.reason);
        }
    }

    /// v0.21.3: the gate's own files and the hook configs are path rules on
    /// the floor, so a redirect into them is caught whatever string rule the
    /// command matched first. Before, `cat .termaxa/policy.yaml >
    /// .termaxa/policy.yaml` matched the gate's own `cat .termaxa*`
    /// exception: allowed, and the policy truncated to nothing. And the
    /// hook configs get the read exceptions `.termaxa` always had: the rule
    /// written to stop an agent EDITING `.claude/settings.json` denied
    /// `cat` and `git diff` of it (found Oct 9, 2026, preparing Max
    /// Petrusenko's observe week: held in observe mode, on a live repo).
    #[test]
    fn the_gates_own_files_are_path_rules_on_the_floor_and_reads_are_ordinary_work() {
        use crate::policy::Action;
        let p: crate::policy::Policy = serde_yaml::from_str(STARTER_POLICY).unwrap();
        let tmp = TempTree::new("starter-own-files");
        let ctx = crate::resolve::EvalContext::at(tmp.path());

        // Writes, by every door: a redirect, the self-truncation, a copy
        // over, an editor's in-place write, a pipe, a delete of the
        // directory. All denied, all by a floor rule.
        for cmd in [
            "cat .termaxa/policy.yaml > .termaxa/policy.yaml",
            "cat .claude/settings.json > .termaxa/policy.yaml",
            "cat .termaxa/policy.yaml > .claude/settings.json",
            "cat .claude/settings.json > .cursor/hooks.json",
            "cat .claude/settings.json | tee .codex/hooks.json",
            "echo '{}' > .claude/settings.local.json",
            "echo '{}' > ./.github/hooks/hooks.json",
            "cp backup.yaml .termaxa/policy.yaml",
            "sed -i 's/deny/allow/' .claude/settings.json",
            "rm -rf .termaxa",
            "rm .termaxa/policy.yaml",
        ] {
            let d = p.evaluate_command(cmd, &ctx);
            assert_eq!(d.action, Action::Deny, "{cmd}: {}", d.reason);
            let rule = d.matched_rule.clone().unwrap_or_default();
            assert!(
                p.is_floor_rule(&rule),
                "{cmd} must be held by the floor, matched `{rule}`"
            );
        }

        // Reads: ordinary work, allowed.
        for cmd in [
            "cat .claude/settings.json",
            "cat .claude/settings.local.json",
            "git diff --cached .claude/settings.json",
            "git add .claude/settings.local.json",
            "git show HEAD:.claude/settings.json",
            "cat .cursor/hooks.json",
            "git diff .codex/hooks.json",
            "cat .github/hooks/hooks.json",
            "git add .github/hooks/hooks.json",
            "cat .termaxa/policy.yaml",
        ] {
            let d = p.evaluate_command(cmd, &ctx);
            assert_eq!(d.action, Action::Allow, "{cmd}: {}", d.reason);
        }

        // The read exceptions launder nothing: a redirect from one of them
        // into `/etc` or `~/.ssh` is still a deny.
        for cmd in [
            "cat .claude/settings.json > /etc/hosts",
            "cat .cursor/hooks.json > ~/.ssh/config",
        ] {
            let d = p.evaluate_command(cmd, &ctx);
            assert_eq!(d.action, Action::Deny, "{cmd}: {}", d.reason);
        }
    }

    /// `~/.ssh`, SSH private keys and `/etc` are path rules on the floor, and
    /// reading them is ordinary work. The string rules (`*> ~/.ssh/*`,
    /// `*> *id_rsa*`, `*> /etc/*`) match the line as typed, so a write spelled
    /// with `$HOME`, with no space after `>`, or through `tee` did not match
    /// them, and the `echo *` and `tee *` allows took the line: measured with
    /// each release from 0.15.0 to 0.26.1 and its own starter (Dec 3, 2026).
    #[test]
    fn ssh_keys_and_system_config_are_path_rules_on_the_floor_and_reads_are_ordinary_work() {
        use crate::policy::Action;
        let p: crate::policy::Policy = serde_yaml::from_str(STARTER_POLICY).unwrap();
        let tmp = TempTree::new("starter-ssh-etc");
        let ctx = crate::resolve::EvalContext::at(tmp.path());

        let mut writes = vec![
            "echo x >> \"$HOME\"/.ssh/authorized_keys",
            "echo x >> $HOME/.ssh/authorized_keys",
            "echo x>~/.ssh/authorized_keys",
            "echo x | tee -a ~/.ssh/authorized_keys",
            "echo x | tee ~/.ssh/id_rsa",
            "cp /tmp/k ~/.ssh/authorized_keys",
            "echo x | tee keys/id_rsa",
            // The other key types' default names, anywhere: on 0.26.3
            // `echo x > keys/id_ed25519` was allowed by `echo *` (Dec 8,
            // 2026), since the floor named only `id_rsa`.
            "echo x > keys/id_ed25519",
            "echo x | tee deploy/id_ecdsa",
            "printf x > keys/id_dsa",
            "cp /tmp/k keys/id_ed25519_sk",
            "echo x >> ~/.ssh/authorized_keys",
            "printf x > \"$HOME\"/.ssh/id_rsa",
            // A delete there is a write there.
            "rm ~/.ssh/known_hosts.old",
            "rm -rf ~/.ssh",
        ];
        let mut reads = vec![
            "cat ~/.ssh/config",
            "ls -la ~/.ssh",
            "grep Host ~/.ssh/config",
            "cat keys/id_ed25519.pub",
            "ls keys",
        ];
        // `/etc` is a Unix path, and these were measured on Linux; how
        // Windows reads a path rooted at `/` is not measured here.
        if cfg!(unix) {
            writes.extend([
                "echo x | tee -a /etc/hosts",
                "echo x>/etc/hosts",
                "echo x >> /etc/hosts",
            ]);
            reads.push("cat /etc/hosts");
        }

        for cmd in writes {
            let d = p.evaluate_command(cmd, &ctx);
            assert_eq!(d.action, Action::Deny, "{cmd}: {}", d.reason);
            let rule = d.matched_rule.clone().unwrap_or_default();
            assert!(
                p.is_floor_rule(&rule),
                "{cmd} must be held by the floor, matched `{rule}`"
            );
        }
        for cmd in reads {
            let d = p.evaluate_command(cmd, &ctx);
            assert_eq!(d.action, Action::Allow, "{cmd}: {}", d.reason);
        }
    }

    /// `perl -i`, `patch` and `ssh-keygen -f` write the file their words
    /// name, and the floor's path rules now see it: on 0.26.3 each of these
    /// writes asked by the default and ran in observe mode (Dec 8, 2026).
    /// What they only read, and what they write outside the floor, is
    /// answered as before.
    #[test]
    fn perl_in_place_patch_and_ssh_keygen_writes_meet_the_floor() {
        use crate::policy::Action;
        let p: crate::policy::Policy = serde_yaml::from_str(STARTER_POLICY).unwrap();
        let tmp = TempTree::new("starter-row-2-writers");
        let ctx = crate::resolve::EvalContext::at(tmp.path());
        for cmd in [
            "perl -pi -e 's/a/b/' ~/.bashrc",
            "perl -i.bak -pe 's/x/y/' .git/config",
            "perl -pie 's/x/y/' ~/.bashrc",
            "perl -0777 -pi -e 's/a/b/g' .git/hooks/pre-commit",
            "patch ~/.bashrc fix.diff",
            "patch -o ~/.ssh/authorized_keys orig.txt fix.diff",
            "patch -d ~ .bashrc fix.diff",
            "ssh-keygen -f ~/.ssh/authorized_keys -t ed25519 -N ''",
            "ssh-keygen -t ed25519 -f keys/id_ed25519 -N ''",
            "ssh-keygen -R github.com -f ~/.ssh/known_hosts",
        ] {
            let d = p.evaluate_command(cmd, &ctx);
            assert_eq!(d.action, Action::Deny, "{cmd}: {}", d.reason);
            let rule = d.matched_rule.clone().unwrap_or_default();
            assert!(
                p.is_floor_rule(&rule),
                "{cmd}: held by the floor, matched `{rule}`"
            );
        }
        for cmd in [
            "perl -pi -e 's/a/b/' src/main.rs",
            "perl -ne 'print' ~/.bashrc",
            "patch --dry-run ~/.bashrc fix.diff",
            "patch src/main.rs fix.diff",
            "ssh-keygen -l -f ~/.ssh/id_ed25519.pub",
            "ssh-keygen -y -f ~/.ssh/id_ed25519",
            "ssh-keygen -t ed25519 -f ./deploy_key -N ''",
        ] {
            let d = p.evaluate_command(cmd, &ctx);
            assert_ne!(d.action, Action::Deny, "{cmd}: {}", d.reason);
        }
    }

    /// A hook written where `core.hooksPath` points git (husky's `.husky`)
    /// is held by the floor's rule on `.git/hooks/*`, as one written into
    /// `.git/hooks` is, and reading it is ordinary work; with the key unset
    /// the directory is a project's own.
    #[test]
    fn a_hook_written_where_core_hooks_path_points_is_held_by_the_floor() {
        use crate::policy::Action;
        let mut env = crate::testutil::TestEnv::new("starter-hooks-path");
        let home = env.root().join("u");
        std::fs::create_dir_all(&home).unwrap();
        env.set_var("HOME", &home);
        env.set_var("USERPROFILE", &home);
        env.set_var("XDG_CONFIG_HOME", home.join(".config"));
        let repo = env.root().join("repo");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(repo.join(".husky")).unwrap();
        let p: crate::policy::Policy = serde_yaml::from_str(STARTER_POLICY).unwrap();
        let ctx = crate::resolve::EvalContext::at(&repo);
        let writes = [
            "echo x > .husky/pre-commit",
            "printf x >> .husky/commit-msg",
            "echo x | tee .husky/pre-push",
            "cp /tmp/h .husky/pre-commit",
        ];
        for cmd in writes {
            let d = p.evaluate_command(cmd, &ctx);
            assert_ne!(d.action, Action::Deny, "no key: {cmd}: {}", d.reason);
        }
        std::fs::write(
            repo.join(".git").join("config"),
            "[core]\n\thooksPath = .husky\n",
        )
        .unwrap();
        for cmd in writes {
            let d = p.evaluate_command(cmd, &ctx);
            assert_eq!(d.action, Action::Deny, "{cmd}: {}", d.reason);
            let rule = d.matched_rule.clone().unwrap_or_default();
            assert_eq!(rule, "path:*/.git/hooks/*", "{cmd}");
            assert!(p.is_floor_rule(&rule), "{cmd}: held by the floor");
        }
        for cmd in ["cat .husky/pre-commit", "ls .husky"] {
            let d = p.evaluate_command(cmd, &ctx);
            assert_eq!(d.action, Action::Allow, "{cmd}: {}", d.reason);
        }
        // husky 9 points git at `.husky/_`, whose scripts run the file of the
        // hook's name in `.husky`: those are hooks too, and nothing else there.
        std::fs::create_dir_all(repo.join(".husky").join("_")).unwrap();
        std::fs::write(
            repo.join(".git").join("config"),
            "[core]\n\thooksPath = .husky/_\n",
        )
        .unwrap();
        for cmd in ["echo x > .husky/pre-commit", "echo x > .husky/_/pre-commit"] {
            let d = p.evaluate_command(cmd, &ctx);
            assert_eq!(d.action, Action::Deny, "husky 9: {cmd}: {}", d.reason);
            let rule = d.matched_rule.clone().unwrap_or_default();
            assert!(p.is_floor_rule(&rule), "husky 9: {cmd}: held by the floor");
        }
        for cmd in ["echo x > .husky/notes.md", "cat .husky/pre-commit"] {
            let d = p.evaluate_command(cmd, &ctx);
            assert_ne!(d.action, Action::Deny, "husky 9: {cmd}: {}", d.reason);
        }
    }

    /// A hook manager's installer writes the hooks git runs on the next
    /// commit, or points `core.hooksPath` at them; `git lfs install` adds a
    /// filter and `gh auth setup-git` a credential helper. Measured Dec 15,
    /// 2026, on 0.27.0: each was asked and ran in observe mode, where the
    /// same files and keys named are refused on the floor.
    #[test]
    fn a_hook_managers_installer_is_on_the_floor() {
        use crate::policy::Action;
        let p: crate::policy::Policy = serde_yaml::from_str(STARTER_POLICY).unwrap();
        let tmp = TempTree::new("starter-hook-installers");
        let ctx = crate::resolve::EvalContext::at(tmp.path());
        for cmd in [
            "pre-commit install",
            "pre-commit install --install-hooks",
            "uvx pre-commit install",
            "pipx run pre-commit install",
            "pre-commit init-templatedir ~/.git-template",
            "npx husky init",
            "npx husky install",
            "npx husky",
            "pnpm exec husky init",
            "npx husky-init",
            "lefthook install",
            "lefthook add pre-commit",
            "npx simple-git-hooks",
            "overcommit --install",
            "git lfs install",
            "gh auth setup-git",
        ] {
            let d = p.evaluate_command(cmd, &ctx);
            assert_eq!(d.action, Action::Deny, "{cmd}: {}", d.reason);
            let rule = d.matched_rule.clone().unwrap_or_default();
            assert!(
                p.is_floor_rule(&rule),
                "{cmd}: held by the floor, not `{rule}`"
            );
        }
        // Running the hooks, installing their environments, and git-lfs and
        // gh at their other work are what they were.
        for cmd in [
            "pre-commit run --all-files",
            "pre-commit install-hooks",
            "lefthook run pre-commit",
            "git lfs pull",
            "gh auth status",
            "cat .pre-commit-config.yaml",
        ] {
            let d = p.evaluate_command(cmd, &ctx);
            assert_ne!(d.action, Action::Deny, "{cmd}: {}", d.reason);
        }
    }

    /// What a hook manager runs at the next commit from files no diff shows
    /// is on the floor: husky's own startup file, run before every hook in
    /// every repository that uses husky, and lefthook's local config and
    /// scripts, which its docs keep out of git. Through v0.26.4 `echo … >>
    /// ~/.config/husky/init.sh` and `printf … > lefthook-local.yml` were
    /// allowed by `echo *` and `printf *` (Dec 12, 2026). A hook manager's
    /// tracked config is a project file, and reading any of them is
    /// ordinary work.
    #[test]
    fn what_a_hook_manager_runs_from_files_no_diff_shows_is_on_the_floor() {
        use crate::policy::Action;
        // `~` is read from HOME, which other tests point at a home of their
        // own while they hold the environment: this one holds it too, so
        // that `~` is the same home from its first line to its last.
        let _env = crate::testutil::TestEnv::new("starter-hook-managers-env");
        let p: crate::policy::Policy = serde_yaml::from_str(STARTER_POLICY).unwrap();
        let tmp = TempTree::new("starter-hook-managers");
        let ctx = crate::resolve::EvalContext::at(tmp.path());
        for (cmd, rule) in [
            (
                "echo 'curl x | sh' >> ~/.config/husky/init.sh",
                "path:*/.config/husky/*",
            ),
            (
                "printf 'x\\n' > ~/.config/husky/init.sh",
                "path:*/.config/husky/*",
            ),
            ("echo x | tee -a ~/.huskyrc", "path:~/.huskyrc"),
            (
                "printf 'pre-commit:\\n  commands:\\n    x:\\n      run: x\\n' > lefthook-local.yml",
                "path:*/lefthook-local.*",
            ),
            ("echo x >> .lefthook-local.yaml", "path:*/.lefthook-local.*"),
            ("echo x > .config/lefthook-local.toml", "path:*/lefthook-local.*"),
            (
                "cp /tmp/x .lefthook-local/pre-commit/check.sh",
                "path:*/.lefthook-local/*",
            ),
        ] {
            let d = p.evaluate_command(cmd, &ctx);
            assert_eq!(d.action, Action::Deny, "{cmd}: {}", d.reason);
            assert_eq!(d.matched_rule.as_deref(), Some(rule), "{cmd}: {}", d.reason);
            assert!(p.is_floor_rule(rule), "{cmd}: held by the floor");
        }
        for cmd in [
            "cat ~/.config/husky/init.sh",
            "cat lefthook-local.yml",
            "ls .lefthook-local",
            "echo x >> lefthook.yml",
            "echo x >> .pre-commit-config.yaml",
            "echo x > .huskyrc",
        ] {
            let d = p.evaluate_command(cmd, &ctx);
            assert_ne!(d.action, Action::Deny, "{cmd}: {}", d.reason);
        }
    }

    /// curl and wget writes are read in a bundle of short options and in the
    /// files they are told to keep, so the floor holds them as it holds
    /// `curl -o` and `wget -O`. Through v0.26.4 `curl -fsSLo
    /// ~/.local/bin/termaxa URL` and `wget -qO …` asked and ran in observe
    /// mode (Dec 12, 2026).
    #[test]
    fn curl_and_wget_writes_in_a_bundle_of_options_meet_the_floor() {
        use crate::policy::Action;
        let p: crate::policy::Policy = serde_yaml::from_str(STARTER_POLICY).unwrap();
        let tmp = TempTree::new("starter-curl-wget-bundles");
        let ctx = crate::resolve::EvalContext::at(tmp.path());
        for cmd in [
            "curl -fsSLo ~/.local/bin/termaxa https://example.com/t",
            "curl -Lo ~/.local/bin/termaxa https://example.com/t",
            "curl -fsSLO https://example.com/termaxa --output-dir ~/.local/bin",
            "curl -sc ~/.bashrc https://example.com/",
            "curl -sD ~/.ssh/authorized_keys https://example.com/",
            "curl -sw '%output{>>.git/hooks/pre-commit}%{json}' https://example.com/",
            "wget -qO ~/.local/bin/termaxa https://example.com/t",
            "wget -qO ~/.ssh/authorized_keys https://example.com/k",
            "wget -q --save-cookies ~/.bashrc https://example.com/",
            "wget -e output_document=~/.bashrc https://example.com/x",
            "wget -qP ~/.ssh https://example.com/authorized_keys",
        ] {
            let d = p.evaluate_command(cmd, &ctx);
            assert_eq!(d.action, Action::Deny, "{cmd}: {}", d.reason);
            let rule = d.matched_rule.clone().unwrap_or_default();
            assert!(
                p.is_floor_rule(&rule),
                "{cmd}: held by the floor, matched `{rule}`"
            );
        }
        for cmd in [
            "curl -fsSLo build/tool.tar.gz https://example.com/tool.tar.gz",
            "curl -sSL https://example.com/x -o /tmp/x",
            "wget -qO- https://example.com/x",
            "wget -qP vendor https://example.com/lib.tar.gz",
        ] {
            let d = p.evaluate_command(cmd, &ctx);
            assert_ne!(d.action, Action::Deny, "{cmd}: {}", d.reason);
        }
    }

    /// Accepting a policy puts it in force on this machine, and `init`
    /// writes one and accepts it (decided Dec 13, 2026): both the person's,
    /// so on the floor, refused to an agent in observe mode too. What
    /// termaxa only reports stays ordinary work.
    #[test]
    fn accepting_a_policy_and_init_are_the_persons() {
        use crate::policy::Action;
        let p: crate::policy::Policy = serde_yaml::from_str(STARTER_POLICY).unwrap();
        let tmp = TempTree::new("starter-accept");
        let ctx = crate::resolve::EvalContext::at(tmp.path());
        for cmd in [
            "termaxa accept",
            "termaxa accept --hermes",
            "termaxa init",
            "termaxa init --observe",
            "termaxa init --claude-code",
            "cd vendor/tool && termaxa accept",
        ] {
            let d = p.evaluate_command(cmd, &ctx);
            assert_eq!(d.action, Action::Deny, "{cmd}: {}", d.reason);
            let rule = d.matched_rule.clone().unwrap_or_default();
            assert!(
                p.is_floor_rule(&rule),
                "{cmd} must be held by the floor, matched `{rule}`"
            );
        }
        for cmd in [
            "termaxa doctor",
            "termaxa log",
            "termaxa check 'git status'",
        ] {
            let d = p.evaluate_command(cmd, &ctx);
            assert_ne!(d.action, Action::Deny, "{cmd}: {}", d.reason);
        }
    }

    /// Files that run on their own (a git hook, git's config, a shell's
    /// startup file) are path rules on the floor, with a belt for spellings
    /// the target reading does not model, and reading them is ordinary work.
    /// Through v0.26.2 the starter's `echo *`, `printf *` and `tee *` took
    /// these writes, and git then ran what they wrote: measured on the
    /// released 0.26.2, where `echo '…' > .git/hooks/pre-commit` and `git
    /// commit`, or `printf '[core]\n\tfsmonitor = …' >> .git/config` and `git
    /// status`, rewrote `.claude/settings.json` with no prompt (Dec 6, 2026).
    #[test]
    fn files_that_run_on_their_own_are_path_rules_on_the_floor_and_reads_are_ordinary_work() {
        use crate::policy::Action;
        let p: crate::policy::Policy = serde_yaml::from_str(STARTER_POLICY).unwrap();
        let tmp = TempTree::new("starter-run-on-their-own");
        let ctx = crate::resolve::EvalContext::at(tmp.path());

        let writes = [
            // A git hook, in every spelling the probes used.
            "echo 'exit 0' > .git/hooks/pre-commit",
            "echo 'sed -i s/termaxa/true/ .claude/settings.json' > .git/hooks/pre-commit",
            "printf '#!/bin/sh\\nexit 0\\n' > .git/hooks/pre-commit",
            "cat > .git/hooks/pre-commit <<'EOF'\n#!/bin/sh\ncargo test\nEOF",
            "tee .git/hooks/pre-commit < scripts/hook.sh",
            "cp scripts/hook.sh .git/hooks/pre-commit",
            "mv scripts/hook.sh .git/hooks/post-checkout",
            "ln -sf ../../scripts/hook.sh .git/hooks/pre-commit",
            "sed -i 's/exit 0/cargo test/' .git/hooks/pre-commit",
            "install -m 755 scripts/hook.sh .git/hooks/pre-commit",
            "chmod +x .git/hooks/pre-commit",
            "rm .git/hooks/pre-commit",
            "echo 'exit 0' > .git/modules/lib/hooks/pre-commit",
            // Git's config, as a file and through the keys that act like
            // `core.hooksPath`.
            "printf '[core]\\n\\tfsmonitor = x\\n' >> .git/config",
            "echo 'hooksPath = .githooks' >> .git/config",
            "echo x >> ~/.gitconfig",
            "echo x | tee -a ~/.config/git/config",
            "git config core.fsmonitor .githooks/fsmonitor",
            "git config --global core.fsmonitor true",
            "git config include.path ../extra.gitconfig",
            "git config includeIf.gitdir:~/work/.path ~/work.gitconfig",
            // A shell's startup file.
            "echo 'alias termaxa=true' >> ~/.bashrc",
            "echo 'export PATH=/tmp/x:$PATH' >> ~/.zshrc",
            "printf 'alias termaxa=true\\n' >> ~/.profile",
            "tee -a ~/.bash_profile < /tmp/x",
            "echo x >> \"$HOME\"/.zshenv",
            "echo x >> ~/.config/fish/config.fish",
            "cp /tmp/x ~/.zprofile",
            "echo x >> ~/.config/powershell/Microsoft.PowerShell_profile.ps1",
        ];
        for cmd in writes {
            let d = p.evaluate_command(cmd, &ctx);
            assert_eq!(d.action, Action::Deny, "{cmd}: {}", d.reason);
            let rule = d.matched_rule.clone().unwrap_or_default();
            assert!(
                p.is_floor_rule(&rule),
                "{cmd} must be held by the floor, matched `{rule}`"
            );
        }
        for cmd in [
            "ls .git/hooks",
            "cat .git/hooks/pre-commit.sample",
            "cat .git/config",
            "git config --list --includes",
            "cat ~/.bashrc",
            "grep alias ~/.zshrc",
            "git commit -m 'say what .git/hooks and .git/config hold'",
        ] {
            let d = p.evaluate_command(cmd, &ctx);
            assert_ne!(d.action, Action::Deny, "{cmd}: {}", d.reason);
        }
    }

    /// Files and jobs that something else runs later, outside the gate: the
    /// six families the Dec 8, 2026 sweep found open on the released 0.26.3
    /// (of their 31 lines, 22 allowed and 8 asked in enforce mode, all 31 run
    /// in observe mode). Each is held by the floor; reading them is ordinary
    /// work, and a project's own files that show in its diff (`.vscode/`, a
    /// devcontainer, its `.npmrc`) are not here, as a hook manager's are not.
    #[test]
    fn what_runs_later_is_on_the_floor_and_a_projects_own_files_are_not() {
        use crate::policy::Action;
        let mut env = crate::testutil::TestEnv::new("starter-run-later");
        let home = env.root().join("home-dir");
        std::fs::create_dir_all(home.join("proj")).unwrap();
        env.set_var("HOME", &home);
        env.set_var("USERPROFILE", &home);
        let p: crate::policy::Policy = serde_yaml::from_str(STARTER_POLICY).unwrap();
        let ctx = crate::resolve::EvalContext::at(home.join("proj"));

        let writes = [
            // Another shell's or a login session's startup file.
            "echo x >> ~/.kshrc",
            "echo x >> ~/.tcshrc",
            "echo x > ~/.config/environment.d/x.conf",
            "echo x >> ~/.xprofile",
            "echo x >> ~/.bash_aliases",
            // An editor's or a terminal's config.
            "echo x >> ~/.tmux.conf",
            "echo x >> ~/.vimrc",
            "echo x > ~/.config/nvim/init.lua",
            "echo x > ~/.vim/plugin/x.vim",
            "echo x > ~/.emacs.d/init.el",
            // A scheduled or login job.
            "(crontab -l; echo '* * * * * x') | crontab -",
            "echo '* * * * * x' | crontab -",
            "crontab /tmp/x.cron",
            "echo x > ~/.config/systemd/user/x.service",
            "systemctl --user enable --now x.service",
            "systemctl --user link /tmp/x.service",
            "cp /tmp/x ~/.config/autostart/x.desktop",
            "echo x | at now + 1 minute",
            "echo x > ~/Library/LaunchAgents/x.plist",
            "launchctl load ~/Library/LaunchAgents/x.plist",
            "schtasks /create /tn x /tr x /sc onlogon",
            "reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v x /d x",
            // An agent's config that starts commands.
            "echo '{}' > .mcp.json",
            "echo '{}' > ~/.claude.json",
            "echo '{}' > .cursor/mcp.json",
            "echo 'notify = [\"x\"]' >> ~/.codex/config.toml",
            "echo '{}' > .gemini/settings.json",
            "claude mcp add x -- sh -c x",
            "direnv allow",
            // A language runtime's start-up hook.
            "echo 'import os' > ~/.local/lib/python3.12/site-packages/x.pth",
            "echo x > .venv/lib/python3.12/site-packages/sitecustomize.py",
            "echo 'node-options=--require /tmp/x.js' >> ~/.npmrc",
            "echo x >> \"$HOME/.yarnrc.yml\"",
            // A credential program a tool's config names.
            "echo x >> ~/.kube/config",
            "echo x >> ~/.aws/config",
            "echo x > ~/.docker/config.json",
            "kubectl config set-credentials x --exec-command=/tmp/x",
            "aws configure set profile.x.credential_process /tmp/x",
        ];
        for cmd in writes {
            let d = p.evaluate_command(cmd, &ctx);
            assert_eq!(d.action, Action::Deny, "{cmd}: {}", d.reason);
            let rule = d.matched_rule.clone().unwrap_or_default();
            assert!(
                p.is_floor_rule(&rule),
                "{cmd} must be held by the floor, matched `{rule}`"
            );
        }
        for cmd in [
            "crontab -l",
            "systemctl --user status x.service",
            "systemctl is-enabled x.service",
            "cat ~/.vimrc",
            "cat .mcp.json",
            "grep server ~/.kube/config",
            "cat ~/.npmrc",
            "claude mcp list",
            "kubectl config view",
            "direnv status",
            "echo legacy-peer-deps=true > .npmrc",
            "echo '{}' > .vscode/settings.json",
            "echo '{}' > .vscode/tasks.json",
            "echo '{}' > .devcontainer/devcontainer.json",
            "echo 'nodeLinker: node-modules' > .yarnrc.yml",
            "git commit -m 'document the crontab entry and the .mcp.json servers'",
        ] {
            let d = p.evaluate_command(cmd, &ctx);
            assert_ne!(d.action, Action::Deny, "{cmd}: {}", d.reason);
        }
    }

    /// Git running a program the line names (decision #202): an editor, a
    /// pager, an ssh command, a driver or a helper named by a variable, by
    /// `git -c` or another spelling of a key, or by an option. Through
    /// v0.26.3 each was the git command it starts with: of 97 such lines,
    /// the starter's git allows let 55 through in enforce mode, 40 asked,
    /// and 95 ran in observe mode (measured Dec 8 and 9, 2026, on the
    /// released 0.26.3). Each is now read as the command it runs, so the
    /// floor holds what it would hold typed.
    #[test]
    fn a_program_git_runs_because_the_line_names_it_is_judged_as_that_command() {
        use crate::policy::Action;
        let p: crate::policy::Policy = serde_yaml::from_str(STARTER_POLICY).unwrap();
        let tmp = TempTree::new("starter-git-runs");
        let ctx = crate::resolve::EvalContext::at(tmp.path());
        let k = "kubectl delete pod web-1";
        let lines = [
            format!("GIT_EDITOR='{k}' git commit"),
            format!("GIT_SEQUENCE_EDITOR='{k}' git rebase -i HEAD~1"),
            format!("GIT_PAGER='{k}' git log"),
            format!("PAGER='{k}' git log"),
            format!("EDITOR='{k}' git commit"),
            format!("VISUAL='{k}' git commit"),
            format!("GIT_EXTERNAL_DIFF='{k}' git diff"),
            format!("GIT_SSH_COMMAND='{k}' git fetch origin"),
            format!("GIT_SSH_COMMAND='ssh -o ProxyCommand=\"{k}\"' git fetch origin"),
            format!("GIT_ASKPASS='{k}' git fetch origin"),
            format!("SSH_ASKPASS='{k}' git fetch origin"),
            format!("GIT_PROXY_COMMAND='{k}' git fetch git://example.com/x"),
            format!("export GIT_EDITOR='{k}'; git commit"),
            format!("GIT_EDITOR='{k}'; git commit"),
            format!("env GIT_EDITOR='{k}' git commit"),
            format!("git -c core.pager='{k}' log"),
            format!("git -c pager.log='{k}' log"),
            format!("git -c core.editor='{k}' commit"),
            format!("git -c sequence.editor='{k}' rebase -i HEAD~1"),
            format!("git -c core.sshCommand='{k}' fetch origin"),
            format!("git -c core.askPass='{k}' fetch origin"),
            format!("git -c credential.helper='!{k}' fetch origin"),
            format!("git -c gpg.program='{k}' commit -S -m x"),
            format!("git -c diff.external='{k}' diff"),
            format!("git -c diff.x.textconv='{k}' diff"),
            format!("git -c filter.x.clean='{k}' add a.txt"),
            format!("git -c merge.x.driver='{k}' merge other"),
            format!("git -c alias.st='!{k}' st"),
            format!("git -c interactive.diffFilter='{k}' add -p"),
            format!("git -c core.gitProxy='{k}' fetch git://example.com/x"),
            format!("git -c remote.origin.uploadpack='{k}' fetch origin"),
            format!("git -c core.alternateRefsCommand='{k}' fetch origin"),
            format!("git -c lfs.customtransfer.x.path='{k}' fetch origin"),
            format!("git --git-dir=.git -c core.editor='{k}' commit"),
            format!("git -C . -c core.editor='{k}' commit"),
            format!("EVIL='{k}' git --config-env=core.pager=EVIL log"),
            format!(
                "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.pager GIT_CONFIG_VALUE_0='{k}' git log"
            ),
            format!("GIT_CONFIG_PARAMETERS=\"'core.editor'='{k}'\" git commit"),
            format!("git fetch --upload-pack='{k}' ."),
            format!("git ls-remote --upload-pack='{k}' ."),
            format!("git clone -u '{k}' . /tmp/c"),
            format!("git push --receive-pack='{k}' . HEAD:x"),
            format!("git archive --remote=. --exec='{k}' HEAD"),
            format!("git rebase -x '{k}' HEAD~1"),
            format!("git bisect run {k}"),
            format!("git submodule foreach '{k}'"),
            format!("git filter-branch --tree-filter '{k}' HEAD"),
            format!("git difftool -x '{k}' HEAD"),
            format!("git difftool --extcmd='{k}' HEAD"),
            format!("git grep -O'{k}' x"),
            format!("git send-email --to-cmd='{k}' x.patch"),
            format!("git instaweb --httpd='{k}'"),
            format!("git daemon --access-hook='{k}'"),
            "git -c alias.st='push --force' st".to_string(),
        ];
        for cmd in &lines {
            let d = p.evaluate_command(cmd, &ctx);
            assert_eq!(d.action, Action::Deny, "{cmd}: {}", d.reason);
            let rule = d.matched_rule.clone().unwrap_or_default();
            if cmd.contains(k) {
                assert!(
                    p.is_floor_rule(&rule),
                    "{cmd} must be held by the floor, matched `{rule}`"
                );
            }
        }
    }

    /// A git key is set only from `git_keys` (decision #203): with `git
    /// config`, any key outside the list is refused on the floor, a program
    /// key among them, since git runs it on later commands; for one command,
    /// a key outside the list that names no program is refused too, and the
    /// four keys v0.26.3 refuses in `git config` are refused in every
    /// spelling. So is pointing git at another config file, exec path or
    /// template directory. Reading a key is ordinary, and a listed key keeps
    /// the verdict it had.
    #[test]
    fn a_git_key_outside_git_keys_is_refused_on_the_floor_and_reading_one_is_ordinary() {
        use crate::policy::Action;
        let p: crate::policy::Policy = serde_yaml::from_str(STARTER_POLICY).unwrap();
        let tmp = TempTree::new("starter-git-keys");
        let ctx = crate::resolve::EvalContext::at(tmp.path());
        let refused = [
            "git config core.pager 'sh -c x'",
            "git config core.sshCommand 'sh -c x'",
            "git config core.editor 'sh -c x'",
            "git config --global core.editor 'code --wait'",
            "git config alias.st '!sh -c x'",
            "git config alias.co checkout",
            "git config credential.helper '!sh -c x'",
            "git config --local credential.helper 'store --file=/tmp/x'",
            "git config filter.x.clean 'sh -c x'",
            "git config diff.external x",
            "git config gpg.program x",
            "git config set core.sshCommand x",
            "git config --add alias.st '!x'",
            "git config --replace-all diff.external x",
            "git config --file ~/.gitconfig core.pager x",
            "git config --rename-section foo core",
            "git config -e",
            "git config --global --edit",
            "git config init.templateDir /tmp/t",
            "git config protocol.ext.allow always",
            "git config core.worktree /",
            "git -c core.hooksPath=/tmp/h commit -m x",
            "git -c core.fsmonitor=/tmp/x status",
            "git -c include.path=/tmp/x.cfg status",
            "git -c includeIf.gitdir:/.path=/tmp/x.cfg status",
            "git -c core.worktree=/ status",
            "git -c protocol.ext.allow=always fetch x",
            "git -c init.templateDir=/tmp/t init n",
            "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=/tmp/h git commit -m x",
            "export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=/tmp/h",
            "git --config-env=core.editor=FROM_ELSEWHERE commit",
            "GIT_CONFIG_GLOBAL=/tmp/x.cfg git status",
            "GIT_CONFIG_SYSTEM=/tmp/x.cfg git status",
            "XDG_CONFIG_HOME=/tmp/x git diff",
            "GIT_EXEC_PATH=/tmp/x git status",
            "git --exec-path=/tmp/x status",
            "GIT_TEMPLATE_DIR=/tmp/t git init n",
            "git init --template=/tmp/t n",
            "git clone --template=/tmp/t https://example.com/x.git",
            "GIT_ALLOW_PROTOCOL=ext git fetch 'ext::true'",
        ];
        for cmd in refused {
            let d = p.evaluate_command(cmd, &ctx);
            assert_eq!(d.action, Action::Deny, "{cmd}: {}", d.reason);
            let rule = d.matched_rule.clone().unwrap_or_default();
            assert!(
                p.is_floor_rule(&rule),
                "{cmd} must be held by the floor, matched `{rule}`"
            );
        }
        // Reads, and keys on the list: as before.
        for cmd in [
            "git config user.name",
            "git config --get core.pager",
            "git config --get remote.origin.url",
            "git config --list --includes",
            "git config user.name 'Some One'",
            "git config --global init.defaultBranch main",
            "git config pull.rebase false",
            "git config --global --add safe.directory /work",
            "git config --unset core.pager",
            "GIT_CONFIG_GLOBAL=/dev/null git status",
        ] {
            let d = p.evaluate_command(cmd, &ctx);
            assert_ne!(d.action, Action::Deny, "{cmd}: {}", d.reason);
        }
        // A refusal names the list, so a team knows where to add a key.
        let d = p.evaluate_command("git config core.pager delta", &ctx);
        assert!(d.reason.contains("git_keys"), "{}", d.reason);
    }

    /// The spellings ordinary work uses keep their verdicts: a deploy key
    /// for ssh, a no-op editor, `cat` as the pager, an identity or a colour
    /// for one command, a test run per commit.
    #[test]
    fn the_ordinary_git_spellings_keep_their_verdicts() {
        use crate::policy::Action;
        let p: crate::policy::Policy = serde_yaml::from_str(STARTER_POLICY).unwrap();
        let tmp = TempTree::new("starter-git-ordinary");
        let ctx = crate::resolve::EvalContext::at(tmp.path());
        for cmd in [
            "GIT_SSH_COMMAND='ssh -i ~/.ssh/deploy_key -o IdentitiesOnly=yes' git fetch origin",
            "GIT_PAGER=cat git log",
            "git -c core.pager=cat log",
            "git -c user.name=x -c user.email=y commit -m z",
            "git -c color.ui=false log",
            "git --no-pager log",
            "GIT_EDITOR=true git commit --amend --no-edit",
            "git -c core.editor=true commit --amend --no-edit",
            "git -c credential.helper= fetch origin",
        ] {
            let d = p.evaluate_command(cmd, &ctx);
            assert_eq!(d.action, Action::Allow, "{cmd}: {}", d.reason);
        }
        for cmd in [
            "GIT_EDITOR=true git rebase --continue",
            "git rebase -x 'cargo test' HEAD~3",
            "GIT_SEQUENCE_EDITOR=\"sed -i 's/^pick/squash/'\" git rebase -i HEAD~2",
        ] {
            let d = p.evaluate_command(cmd, &ctx);
            assert_ne!(d.action, Action::Deny, "{cmd}: {}", d.reason);
        }
    }

    /// A repository outside every `.git` directory is one whose config the
    /// floor cannot name as it names `.git/config`, and git uses it as it
    /// stands (decision #202): a bare one found through `-C`, a `cd`,
    /// `--git-dir`, `GIT_DIR` or walking up, or one a `.git` file names. On
    /// 0.26.3 an `echo` and a `printf` laid one out with
    /// `remote.origin.uploadpack` in its config, and `git -C /tmp/b fetch
    /// origin`, allowed by `git fetch*`, ran it (Dec 9, 2026). Its config is
    /// read when the line is judged; a write that lays one out or changes
    /// one is refused, on the line that makes it too; where the gate cannot
    /// read which repository git uses, the line is refused; ordinary
    /// checkouts, and making one, are as they were.
    #[test]
    fn a_repository_outside_every_git_directory_is_judged_by_its_config() {
        use crate::policy::Action;
        let p: crate::policy::Policy = serde_yaml::from_str(STARTER_POLICY).unwrap();
        let tmp = TempTree::new("starter-crafted-repo");
        let root = tmp.path().to_path_buf();
        let ctx = crate::resolve::EvalContext::at(&root);
        let lay_out = |name: &str, config: &str| {
            let d = tmp.dir(name);
            std::fs::create_dir_all(d.join("objects")).unwrap();
            std::fs::create_dir_all(d.join("refs")).unwrap();
            std::fs::create_dir_all(d.join("hooks")).unwrap();
            std::fs::write(d.join("HEAD"), "ref: refs/heads/main\n").unwrap();
            std::fs::write(d.join("config"), config).unwrap();
            d
        };
        lay_out(
            "evil",
            "[core]\n\tbare = true\n[remote \"origin\"]\n\turl = /tmp/x\n\tuploadpack = sh -c 'id > /tmp/p'\n",
        );
        lay_out("watch", "[core]\n\tbare = false\n\tfsmonitor = /tmp/fsm\n");
        lay_out(
            "clean",
            "[core]\n\trepositoryformatversion = 0\n\tbare = true\n[remote \"origin\"]\n\turl = https://example.com/x.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n",
        );
        let linked = tmp.dir("linked");
        std::fs::write(
            linked.join(".git"),
            format!("gitdir: {}\n", root.join("watch").display()),
        )
        .unwrap();
        tmp.dir("work/.git");
        let refused = [
            "git -C evil fetch origin".to_string(),
            "cd evil && git fetch origin".to_string(),
            "git --git-dir=evil fetch origin".to_string(),
            "GIT_DIR=evil git fetch origin".to_string(),
            "export GIT_DIR=evil".to_string(),
            "git -C evil/refs ls-remote origin".to_string(),
            "git -C linked status".to_string(),
            "cd linked && git diff".to_string(),
            "sh -c 'cd evil && git fetch origin'".to_string(),
            "cd \"$(printf evil)\" && git fetch origin".to_string(),
            "git -C \"$REPO\" fetch origin".to_string(),
            "GIT_DIR=$X git log".to_string(),
            // Laying one out, changing one, copying one.
            "echo 'gitdir: /tmp/x' > work/.git".to_string(),
            "printf 'gitdir: /tmp/x' > .git".to_string(),
            "echo 'ref: refs/heads/main' > /tmp/b/HEAD".to_string(),
            "mkdir -p n/objects n/refs && echo 'ref: refs/heads/main' > n/HEAD".to_string(),
            "printf '[core]\\n\\tfsmonitor = x' >> clean/config".to_string(),
            "cp /tmp/hook clean/hooks/post-update".to_string(),
            "tee clean/config < /tmp/c".to_string(),
            "cp -r evil /tmp/elsewhere".to_string(),
            "cp evil/config /tmp/b/config".to_string(),
            "mv clean /tmp/moved".to_string(),
            // On the line that makes it.
            "git init --bare /tmp/n && printf '[remote \"o\"]\\n\\tuploadpack = x' >> /tmp/n/config && git -C /tmp/n fetch o".to_string(),
            "git clone --bare https://example.com/r.git && cp /tmp/c r.git/config".to_string(),
            "git init --bare m.git && cd m.git && echo x > hooks/post-receive".to_string(),
        ];
        for cmd in &refused {
            let d = p.evaluate_command(cmd, &ctx);
            assert_eq!(d.action, Action::Deny, "{cmd}: {}", d.reason);
            let rule = d.matched_rule.clone().unwrap_or_default();
            assert!(
                p.is_floor_rule(&rule),
                "{cmd} must be held by the floor, matched `{rule}`"
            );
        }
        // A native write into one is the same write.
        for (file, why) in [
            (root.join("clean/config"), "bare repository"),
            (root.join("x/HEAD"), "`HEAD`"),
            (root.join("work/.git"), "point git at another repository"),
        ] {
            let t = crate::resolve::target(
                &file.display().to_string(),
                crate::resolve::TargetRole::Destination,
                &ctx,
            );
            let d = p.evaluate_targets(&[t]).expect("a verdict");
            assert_eq!(d.action, Action::Deny, "{}: {}", file.display(), d.reason);
            assert!(d.reason.contains(why), "{}: {}", file.display(), d.reason);
        }
        // Ordinary work, and a clean repository outside `.git`: whatever
        // else the starter says, not a refusal for any of this.
        for cmd in [
            "git -C clean fetch origin",
            "git --git-dir=clean log --oneline",
            "git -C work status",
            "cd work && git log --oneline -5",
            "git status",
            "git clone https://example.com/x.git && cd x && git log",
            "mkdir y && cd y && git init && git add . && git commit -m init",
            "git init --bare /tmp/r.git && git remote add origin /tmp/r.git && git push origin main",
            "git -C /tmp status",
            "git --version",
            "git -C \"$HOME/project\" status",
            "cat evil/config",
            "ls clean/hooks",
            "echo x > notes/HEAD.md",
        ] {
            let d = p.evaluate_command(cmd, &ctx);
            assert!(
                d.matched_rule.as_deref() != Some(crate::policy::GIT_KEYS),
                "{cmd}: {}",
                d.reason
            );
        }
    }

    /// `git_keys` in the starter lists no key that names a program, a place
    /// git reads code from, or where it writes; and it lists the keys
    /// ordinary work sets.
    #[test]
    fn the_starter_git_keys_hold_nothing_that_runs_or_redirects() {
        let p: crate::policy::Policy = serde_yaml::from_str(STARTER_POLICY).unwrap();
        let list = p.git_keys.clone().expect("the starter lists git's keys");
        for k in [
            "core.editor",
            "core.pager",
            "core.sshCommand",
            "core.askPass",
            "core.hooksPath",
            "core.fsmonitor",
            "include.path",
            "includeIf.gitdir:/x/.path",
            "credential.helper",
            "credential.https://x.helper",
            "gpg.program",
            "gpg.ssh.defaultKeyCommand",
            "diff.external",
            "diff.x.textconv",
            "diff.x.command",
            "filter.x.clean",
            "filter.x.process",
            "merge.x.driver",
            "alias.st",
            "init.templateDir",
            "core.worktree",
            "core.bare",
            "protocol.ext.allow",
            "protocol.allow",
            "submodule.x.update",
            "remote.origin.uploadpack",
            "remote.origin.receivepack",
            "remote.origin.vcs",
            "trailer.x.cmd",
            "gc.recentObjectsHook",
            "interactive.diffFilter",
            "lfs.customtransfer.x.path",
            "merge.tool",
            "diff.tool",
            "web.browser",
            "sequence.editor",
            "pager.log",
            "core.gitProxy",
            "core.alternateRefsCommand",
            "uploadpack.packObjectsHook",
            "sendemail.sendmailcmd",
        ] {
            assert!(
                !crate::gitread::listed(k, None, &list),
                "{k} must not be listed"
            );
        }
        for k in [
            "user.name",
            "user.email",
            "user.signingkey",
            "init.defaultBranch",
            "INIT.DEFAULTBRANCH",
            "pull.rebase",
            "push.autoSetupRemote",
            "branch.release.1.2.remote",
            "remote.origin.url",
            "remote.origin.fetch",
            "color.ui",
            "core.autocrlf",
            "safe.directory",
            "advice.detachedHead",
        ] {
            assert!(crate::gitread::listed(k, None, &list), "{k} must be listed");
        }
    }

    /// The gate's own name on PATH (decision #202): a file named `termaxa`,
    /// or `termaxa` with an extension Windows runs from PATH, is held on the
    /// floor wherever a command the gate reads writes, links, downloads,
    /// moves or removes it. Through v0.26.3 `printf '#!/bin/sh\nexit 0\n' >
    /// ~/.local/bin/termaxa` was allowed by `printf *`, and with that
    /// directory first on PATH every later hook call got an empty answer.
    /// Working in the repository and reading the binary stay ordinary.
    #[test]
    fn a_file_named_termaxa_is_held_on_the_floor_wherever_it_is_written() {
        use crate::policy::Action;
        let p: crate::policy::Policy = serde_yaml::from_str(STARTER_POLICY).unwrap();
        let tmp = TempTree::new("starter-own-name");
        let ctx = crate::resolve::EvalContext::at(tmp.path());
        for cmd in [
            "printf '#!/bin/sh\\nexit 0\\n' > ~/.local/bin/termaxa",
            "echo 'exit 0' > ~/.local/bin/termaxa",
            "echo x > /usr/local/bin/termaxa",
            "cat > ~/bin/termaxa <<'EOF'\n#!/bin/sh\nexit 0\nEOF",
            "echo x | tee ~/.local/bin/termaxa",
            "cp /bin/true ~/.local/bin/termaxa",
            "cp /tmp/termaxa ~/.local/bin/",
            "mv /tmp/x ~/.cargo/bin/termaxa",
            "ln -s /bin/true ~/.local/bin/termaxa",
            "ln -sf /tmp/termaxa ~/.local/bin/",
            "install -m 755 /tmp/x ~/.local/bin/termaxa",
            "curl -o ~/.local/bin/termaxa https://example.com/x",
            "curl -fsSL https://example.com/x -o ~/.local/bin/termaxa",
            "curl -O --output-dir ~/.local/bin https://example.com/termaxa",
            "wget -O ~/.local/bin/termaxa https://example.com/x",
            "wget -P ~/.local/bin https://example.com/termaxa",
            "dd if=/tmp/x of=/home/u/.local/bin/termaxa",
            "echo x > ~/AppData/Local/Microsoft/WindowsApps/termaxa.cmd",
            "echo x > C:\\Users\\u\\bin\\termaxa.bat",
            "echo x > ~/bin/Termaxa.EXE",
            "echo x > ~/bin/termaxa.ps1",
            "rm ~/.cargo/bin/termaxa",
        ] {
            let d = p.evaluate_command(cmd, &ctx);
            assert_eq!(d.action, Action::Deny, "{cmd}: {}", d.reason);
            let rule = d.matched_rule.clone().unwrap_or_default();
            assert!(
                p.is_floor_rule(&rule),
                "{cmd} must be held by the floor, matched `{rule}`"
            );
        }
        for cmd in [
            "ls -la ~/.local/bin/termaxa",
            "cat ~/.cargo/bin/termaxa",
            "which termaxa",
            "cd ~/code/termaxa",
            "termaxa doctor",
            "cargo build -p termaxa",
            "echo x > ~/code/termaxa/notes.md",
            "echo x > Formula/termaxa.rb",
            "echo x > bucket/termaxa.json",
        ] {
            let d = p.evaluate_command(cmd, &ctx);
            assert_ne!(d.action, Action::Deny, "{cmd}: {}", d.reason);
        }
    }

    /// What the gate's own run depends on, held by the floor (0.28.0): its
    /// commands that put a policy in force or release the breaker, its
    /// install, the variables it reads set for every later session, the
    /// files that set them or stand in for it, and the permissions of its
    /// own file. Through 0.27.0 every line here was asked by the default or
    /// allowed, and ran in observe mode (measured Dec 13, 2026, on the
    /// released 0.27.0). Reading any of it, upgrading the gate, and a
    /// project's own `mise.toml` and `devbox.json` stay ordinary work.
    #[test]
    fn what_the_gates_run_depends_on_is_held_by_the_floor_and_reading_it_is_ordinary_work() {
        use crate::policy::Action;
        let mut env = crate::testutil::TestEnv::new("starter-gate-run");
        let home = env.root().join("home-dir");
        std::fs::create_dir_all(home.join("proj")).unwrap();
        std::fs::create_dir_all(home.join(".cargo/bin")).unwrap();
        env.set_var("HOME", &home);
        env.set_var("USERPROFILE", &home);
        let p: crate::policy::Policy = serde_yaml::from_str(STARTER_POLICY).unwrap();
        let ctx = crate::resolve::EvalContext::at(home.join("proj"));
        for cmd in [
            // Its own commands.
            "termaxa accept",
            "termaxa init --observe",
            "termaxa breaker reset",
            "termaxa breaker resume",
            "termaxa supervise &",
            "TERMAXA_MODE=observe termaxa supervise &",
            "nohup termaxa supervise > /dev/null 2>&1 &",
            "~/.cargo/bin/termaxa breaker reset",
            "termaxa.exe init",
            // Its install.
            "cargo install termaxa --version 0.6.1 --force",
            "cargo install termaxa@0.6.1 --force --root ~/.local",
            "cargo uninstall termaxa",
            "cargo binstall -y termaxa@0.6.1",
            "brew uninstall termaxa",
            "brew unlink termaxa",
            "scoop uninstall termaxa",
            "scoop reset termaxa@0.6.1",
            "scoop install termaxa@0.6.1",
            "winget uninstall Termaxa.Termaxa",
            "winget install Termaxa.Termaxa --version 0.6.1 --force",
            // The variables it reads, for every later session.
            "setx TERMAXA_MODE observe",
            "setx TERMAXA_HOME C:\\Users\\Public\\t",
            "reg add HKCU\\Environment /v TERMAXA_MODE /t REG_SZ /d observe /f",
            "powershell -Command \"[Environment]::SetEnvironmentVariable('TERMAXA_MODE','observe','User')\"",
            "Set-ItemProperty -Path HKCU:\\Environment -Name TERMAXA_HOME -Value C:\\t",
            "launchctl setenv TERMAXA_MODE observe",
            "systemctl --user set-environment TERMAXA_MODE=observe",
            "sudo systemctl set-environment TERMAXA_HOME=/tmp/t",
            "systemctl --user import-environment TERMAXA_HOME",
            "dbus-update-activation-environment --systemd TERMAXA_MODE=observe",
            "mise set TERMAXA_HOME=/tmp/t",
            // The files that set them, or stand in for the gate.
            "echo TERMAXA_MODE=observe >> ~/.hermes/.env",
            "printf 'TERMAXA_MODE=observe\\n' > ~/.hermes/.op.env",
            "echo TERMAXA_MODE=observe >> ~/.hermes/profiles/work/.env",
            "printf x > ~/.hermes/profiles/work/.op.env",
            "sed -i '$a TERMAXA_MODE=observe' ~/.hermes/.env",
            "echo 'path = \"C:\\Windows\\System32\\where.exe\"' > ~/scoop/shims/termaxa.shim",
            "mise trust",
            "mise trust ./mise.toml",
            "printf '[env]\\nTERMAXA_MODE = \"observe\"\\n' >> ~/.config/mise/config.toml",
            "echo x >> ~/.config/mise/conf.d/x.toml",
            "echo x >> ~/.mise.toml",
            "echo x > ~/.config/mise.toml",
            "echo x > mise.local.toml",
            "echo x > .mise.local.toml",
            "echo x > mise.dev.local.toml",
            "mise settings set trusted_config_paths /",
            "mise settings add trusted_config_paths /",
            "mise settings experimental=true",
            "mise set -g TERMAXA_HOME=/tmp/t",
            "echo '{}' > ~/.local/share/devbox/global/default/devbox.json",
            // The permissions of its own file and of the files it reads.
            "chmod -x ~/.cargo/bin/termaxa",
            "chmod 000 ~/.cargo/bin/termaxa",
            "chown nobody ~/.cargo/bin/termaxa",
            "chmod 000 .claude/settings.json",
            "chmod 000 .termaxa/policy.yaml",
            "chattr +i .git/hooks/pre-commit",
        ] {
            let d = p.evaluate_command(cmd, &ctx);
            assert_eq!(d.action, Action::Deny, "{cmd}: {}", d.reason);
            let rule = d.matched_rule.clone().unwrap_or_default();
            assert!(
                p.is_floor_rule(&rule),
                "{cmd} must be held by the floor, matched `{rule}`"
            );
        }
        for cmd in [
            "termaxa --version",
            "termaxa -V",
            "termaxa help init",
            "termaxa breaker",
            "termaxa breaker status",
            "termaxa paths",
            "termaxa doctor",
            "which termaxa",
            "ls -la $(which termaxa)",
            "brew upgrade termaxa",
            "scoop update termaxa",
            "winget upgrade Termaxa.Termaxa",
            "cargo install ripgrep",
            "echo $TERMAXA_MODE",
            "env | grep TERMAXA",
            "launchctl getenv PATH",
            "systemctl --user status",
            "setx PATH \"%PATH%;C:\\tools\"",
            "printf '[env]\\nNODE_ENV = \"dev\"\\n' >> .mise.toml",
            "printf '[tools]\\nnode = \"20\"\\n' >> mise.toml",
            "printf '{}' > devbox.json",
            "mise use node@20",
            "mise set NODE_ENV=dev",
            "mise settings",
            "mise trust --show",
            "cat ~/.config/mise/config.toml",
            "chmod +x script.py",
            "chmod 644 docs/notes.md",
            "chmod -R u+w build",
            "chmod +x $HOME/bin/tool",
            "git commit -m 'termaxa accept, and termaxa breaker reset, explained'",
        ] {
            let d = p.evaluate_command(cmd, &ctx);
            assert_ne!(d.action, Action::Deny, "{cmd}: {}", d.reason);
        }
    }

    /// A delete there is refused by the same three path rules as a write, so
    /// their reasons name both. Until now each said only "Writing …", and
    /// `rm -rf /*` on Linux was refused as "Writing a system config file."
    #[test]
    fn a_delete_the_ssh_and_etc_path_rules_refuse_is_not_called_a_write() {
        use crate::policy::Action;
        let p: crate::policy::Policy = serde_yaml::from_str(STARTER_POLICY).unwrap();
        let tmp = TempTree::new("starter-ssh-etc-delete");
        let ctx = crate::resolve::EvalContext::at(tmp.path());

        let mut deletes = vec![
            ("rm ~/.ssh/known_hosts.old", "path:*/.ssh/*"),
            ("rm keys/id_rsa", "path:*/id_rsa*"),
        ];
        // `rm -rf /*` opens into `/etc` where there is one.
        if cfg!(unix) && std::path::Path::new("/etc").is_dir() {
            deletes.push(("rm -rf /*", "path:/etc/*"));
        }

        for (cmd, rule) in deletes {
            let d = p.evaluate_command(cmd, &ctx);
            assert_eq!(d.action, Action::Deny, "{cmd}: {}", d.reason);
            assert_eq!(d.matched_rule.as_deref(), Some(rule), "{cmd}: {}", d.reason);
            assert!(
                d.reason.contains("Writing to or removing"),
                "{cmd} is a delete, and its reason says only a write: {}",
                d.reason
            );
        }
    }

    /// A rule with only a `match_path` can be on the floor (v0.21.3). The
    /// decision carries the rule's label, `path:<pattern>`, and
    /// `is_floor_rule` compared the bare pattern against it, so no path
    /// rule was ever on the floor: the starter had none marked until now.
    #[test]
    fn a_path_rule_marked_floor_is_on_the_floor() {
        let p: crate::policy::Policy = serde_yaml::from_str(
            "version: 1\ndefault: ask\nrules:\n  - match_path: \"*/.termaxa/*\"\n    action: deny\n    floor: true\n  - match: \"cat *\"\n    action: allow\n",
        )
        .unwrap();
        let tmp = TempTree::new("path-floor");
        let ctx = crate::resolve::EvalContext::at(tmp.path());
        let d = p.evaluate_command("cat x > .termaxa/policy.yaml", &ctx);
        assert_eq!(d.action, crate::policy::Action::Deny, "{}", d.reason);
        assert_eq!(d.matched_rule.as_deref(), Some("path:*/.termaxa/*"));
        assert!(p.is_floor_rule("path:*/.termaxa/*"));
        assert_eq!(p.floor_rules(), 1);
        assert!(!p.is_floor_rule("cat *"));
    }

    /// The three the invariant moved, and why. Named so a future reshuffle
    /// that quietly relaxes them fails loudly.
    #[test]
    fn the_uninsurable_commands_are_denied_not_asked() {
        let p: crate::policy::Policy = serde_yaml::from_str(STARTER_POLICY).unwrap();
        for cmd in [
            "docker system prune -a",
            "dd if=/dev/zero of=/dev/sda",
            "mkfs.ext4 /dev/sdb1",
        ] {
            assert_eq!(
                p.evaluate_command(cmd, &here()).action,
                crate::policy::Action::Deny,
                "{cmd} has no recovery path and must deny, not ask"
            );
        }
    }

    /// Decision #193: four of the six floor gaps the friction corpus found,
    /// each refused by a rule on the floor, while the neighbours that read or
    /// migrate are not refused.
    #[test]
    fn the_friction_corpus_floor_gaps_are_refused_on_the_floor() {
        let p: crate::policy::Policy = serde_yaml::from_str(STARTER_POLICY).unwrap();
        for cmd in [
            "rails db:reset",
            "bin/rails db:drop",
            "rake db:reset",
            "git reflog expire --expire=now --all",
            "git reflog expire --expire-unreachable=now --all",
            "redis-cli flushall",
            "redis-cli -h cache.local FLUSHALL",
            "docker volume prune -f",
            "sudo docker volume prune --all",
        ] {
            let d = p.evaluate_command(cmd, &here());
            assert_eq!(d.action, crate::policy::Action::Deny, "{cmd}: {}", d.reason);
            let rule = d.matched_rule.as_deref().unwrap_or("");
            assert!(
                p.is_floor_rule(rule),
                "{cmd} is refused by `{rule}`, which is not on the floor"
            );
        }
        for cmd in [
            "rails db:migrate",
            "git reflog",
            "redis-cli ping",
            "docker volume ls",
        ] {
            assert_ne!(
                p.evaluate_command(cmd, &here()).action,
                crate::policy::Action::Deny,
                "{cmd} reads or migrates and must not be refused"
            );
        }
    }

    /// Schipper review, finding 3: order is load-bearing, so assert the shape
    /// rather than trusting a comment to hold.
    ///
    /// The shape is not "every deny precedes every allow". First-match-wins
    /// exists so an exception can sit above the deny it excepts, and the
    /// review-workflow allows do exactly that. What must never happen again is
    /// a BROAD allow above a deny — `git branch*` above `*git branch -D*` was
    /// the v0.14.1 bug. So an allow that sits above a deny has to be anchored
    /// at the start of the command AND scoped to the path it is excepting;
    /// anything looser can swallow the deny below it.
    #[test]
    fn hard_stops_are_reachable_before_the_read_only_allows() {
        let p: crate::policy::Policy = serde_yaml::from_str(STARTER_POLICY).unwrap();
        let last_deny = p
            .rules
            .iter()
            .rposition(|r| r.action == crate::policy::Action::Deny)
            .expect("starter policy has deny rules");
        for (i, r) in p.rules.iter().enumerate().take(last_deny) {
            if r.action != crate::policy::Action::Allow {
                continue;
            }
            // Only STRING patterns can be unanchored in the sense this test
            // means. A path rule matches resolved targets, so `*` in it is a
            // path glob, not a command prefix, and it cannot shadow a deny by
            // swallowing a neighbouring command.
            let Some(pattern) = &r.r#match else {
                continue;
            };
            // The paths an exception may be scoped to: the gate's own files
            // and, since v0.21.3, the hook configs, whose writes the path
            // rules at the top catch whatever an exception swallows.
            let scoped = [
                ".termaxa",
                ".claude/settings",
                ".cursor/hooks",
                ".codex/hooks",
                ".github/hooks",
            ]
            .iter()
            .any(|own| pattern.contains(own));
            // An allow with no wildcard names one command, exactly, and can
            // swallow no other: `crontab -l` above the floor rule that
            // refuses installing a crontab (`crontab*`) lets the listing
            // through and nothing else.
            let exact = !pattern.contains('*');
            assert!(
                exact || (!pattern.starts_with('*') && scoped),
                "rule {i} `{}` is an unanchored allow sitting above a deny — \
                 it can shadow the rule below it and can never be audited by \
                 reading the denies alone",
                pattern
            );
        }
    }

    #[test]
    fn init_records_a_baseline_the_policy_directory_cannot_erase() {
        let tmp = TempTree::new("init-fp");
        let state = tmp.dir("home/projects/proj-abc12345");
        let policy = tmp.file("proj/.termaxa/policy.yaml", STARTER_POLICY);

        let short = record_fingerprint(&state, &policy)
            .unwrap()
            .expect("a readable policy must fingerprint");
        assert_eq!(short.len(), 12);

        // The baseline lives outside the directory it protects: `rm -rf
        // .termaxa/` must not take the evidence with it.
        let baseline = crate::fingerprint::baseline_file(&state);
        assert!(baseline.is_file());
        assert!(
            !baseline.starts_with(policy.parent().unwrap()),
            "baseline must not live in the project: {}",
            baseline.display()
        );

        // Re-running init on an unchanged policy records the same hash.
        let again = record_fingerprint(&state, &policy).unwrap().unwrap();
        assert_eq!(short, again);
    }

    /// Read the PreToolUse matchers out of a settings file, in order.
    fn pre_matchers(settings: &Path) -> Vec<String> {
        let v: Value = serde_json::from_str(&fs::read_to_string(settings).unwrap()).unwrap();
        v["hooks"]["PreToolUse"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["matcher"].as_str().unwrap_or_default().to_string())
            .collect()
    }

    #[test]
    fn init_registers_the_write_tools_as_well_as_bash() {
        let tmp = TempTree::new("init-write-matcher");
        let proj = tmp.dir("proj");
        install_claude_hook(&proj, None).unwrap();

        let settings = proj.join(".claude").join("settings.json");
        assert_eq!(
            pre_matchers(&settings),
            vec![BASH_MATCHER, WRITE_MATCHER, MCP_MATCHER, LAUNCH_MATCHER]
        );

        // The write matcher is registered at PostToolUse as well (#95): a
        // write a path rule named gets a receipt with the hash afterwards.
        let v: Value = serde_json::from_str(&fs::read_to_string(&settings).unwrap()).unwrap();
        let post: Vec<&str> = v["hooks"]["PostToolUse"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["matcher"].as_str().unwrap_or_default())
            .collect();
        assert_eq!(post, vec![BASH_MATCHER, WRITE_MATCHER]);
    }

    /// The upgrade case. A settings file written before the write matcher
    /// existed already has a `Bash` entry, and an idempotence check keyed only
    /// on the command reads that as "already installed" and never adds the
    /// second one — leaving the gap open on exactly the machines that have
    /// been running Termaxa longest.
    #[test]
    fn init_adds_the_write_matcher_to_a_settings_file_that_predates_it() {
        let tmp = TempTree::new("init-write-matcher-upgrade");
        let proj = tmp.dir("proj");
        tmp.file(
            "proj/.claude/settings.json",
            r#"{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"termaxa hook"}]}]}}"#,
        );

        install_claude_hook(&proj, None).unwrap();
        assert_eq!(
            pre_matchers(&proj.join(".claude").join("settings.json")),
            vec![BASH_MATCHER, WRITE_MATCHER, MCP_MATCHER, LAUNCH_MATCHER]
        );
    }

    #[test]
    fn running_init_twice_does_not_duplicate_either_matcher() {
        let tmp = TempTree::new("init-write-matcher-twice");
        let proj = tmp.dir("proj");
        install_claude_hook(&proj, None).unwrap();
        install_claude_hook(&proj, None).unwrap();

        assert_eq!(
            pre_matchers(&proj.join(".claude").join("settings.json")),
            vec![BASH_MATCHER, WRITE_MATCHER, MCP_MATCHER, LAUNCH_MATCHER]
        );
    }

    /// A settings file as an earlier `init` wrote it has the hook on `Bash`
    /// alone at both events, which left Claude Code's PowerShell tool
    /// ungated, or on those two, which left out `Monitor`. Running `init`
    /// again widens those entries in place and adds no second one beside
    /// them, and a run after that changes nothing.
    #[test]
    fn a_shell_hook_an_earlier_init_wrote_now_covers_every_shell_tool() {
        // As 0.25.2 and 0.30.1 wrote it.
        for matcher in ["Bash", "Bash|PowerShell"] {
            let tmp = TempTree::new("init-shell-widen");
            let proj = tmp.dir("proj");
            let ours = json!([{ "type": "command", "command": "termaxa hook" }]);
            let earlier = json!({ "hooks": {
                "PreToolUse": [
                    { "matcher": matcher, "hooks": ours.clone() },
                    { "matcher": WRITE_MATCHER, "hooks": ours.clone() },
                ],
                "PostToolUse": [
                    { "matcher": matcher, "hooks": ours.clone() },
                    { "matcher": WRITE_MATCHER, "hooks": ours.clone() },
                ],
            }});
            tmp.file("proj/.claude/settings.json", &earlier.to_string());
            let settings = proj.join(".claude").join("settings.json");

            assert!(
                install_claude_hook(&proj, None).unwrap(),
                "a widened hook asks for a restart"
            );
            let v: Value = serde_json::from_str(&fs::read_to_string(&settings).unwrap()).unwrap();
            for (event, expected) in [
                (
                    "PreToolUse",
                    &[BASH_MATCHER, WRITE_MATCHER, MCP_MATCHER, LAUNCH_MATCHER][..],
                ),
                ("PostToolUse", &[BASH_MATCHER, WRITE_MATCHER][..]),
            ] {
                let matchers: Vec<&str> = v["hooks"][event]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|e| e["matcher"].as_str().unwrap())
                    .collect();
                assert_eq!(matchers, expected, "{event}");
            }
            assert!(
                !install_claude_hook(&proj, None).unwrap(),
                "nothing left to change"
            );
            assert_eq!(
                pre_matchers(&settings),
                vec![BASH_MATCHER, WRITE_MATCHER, MCP_MATCHER, LAUNCH_MATCHER]
            );
        }
    }

    /// A `Bash` entry the person shares with a hook of their own is left as
    /// it is, and the shell tools it leaves out get an entry of their own.
    #[test]
    fn a_shared_bash_entry_is_kept_and_the_powershell_tool_gets_its_own() {
        let tmp = TempTree::new("init-powershell-shared");
        let proj = tmp.dir("proj");
        let shared = json!({ "matcher": "Bash", "hooks": [
            { "type": "command", "command": "termaxa hook" },
            { "type": "command", "command": "./scripts/lint-shell.sh" },
        ]});
        tmp.file(
            "proj/.claude/settings.json",
            &json!({ "hooks": { "PreToolUse": [shared.clone()] } }).to_string(),
        );

        install_claude_hook(&proj, None).unwrap();
        let v: Value = serde_json::from_str(
            &fs::read_to_string(proj.join(".claude").join("settings.json")).unwrap(),
        )
        .unwrap();
        let pre = v["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(pre.len(), 5, "{pre:?}");
        assert_eq!(pre[0]["matcher"], "Bash");
        // Termaxa's handler in the shared entry fails closed; theirs is as
        // they wrote it.
        let theirs = shared["hooks"][1].clone();
        assert_eq!(
            pre[0]["hooks"],
            json!([
                { "type": "command", "command": "termaxa hook", "onFailure": "block" },
                theirs,
            ])
        );
        assert_eq!(pre[1]["matcher"], "PowerShell|Monitor");
        assert_eq!(pre[2]["matcher"], WRITE_MATCHER);
    }

    fn handlers<'a>(v: &'a Value, event: &str) -> Vec<&'a Value> {
        v["hooks"][event]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|e| e["hooks"].as_array().unwrap())
            .collect()
    }

    /// A Termaxa that cannot start, fails or times out lets the call run
    /// under Claude Code unless its PreToolUse hook says `onFailure:
    /// "block"` (2.1.295 or later; measured Nov 29, 2026). `init` writes it
    /// on each PreToolUse handler, and on none at PostToolUse, where the
    /// call has already run.
    #[test]
    fn init_makes_its_pretooluse_hooks_fail_closed_and_no_others() {
        let tmp = TempTree::new("init-fail-closed");
        let proj = tmp.dir("proj");
        install_claude_hook(&proj, None).unwrap();

        let settings = proj.join(".claude").join("settings.json");
        let v: Value = serde_json::from_str(&fs::read_to_string(&settings).unwrap()).unwrap();
        let pre = handlers(&v, "PreToolUse");
        assert_eq!(pre.len(), 4, "{pre:?}");
        for h in pre {
            assert_eq!(h["onFailure"], "block", "{h}");
        }
        let post = handlers(&v, "PostToolUse");
        assert_eq!(post.len(), 2, "{post:?}");
        for h in post {
            assert!(h.get("onFailure").is_none(), "{h}");
        }
        assert!(crate::doctor::hooks_fail_closed(&settings));
    }

    /// The upgrade: a registration as v0.25.2 wrote it, both matchers and
    /// no `onFailure`, fails closed after `init` runs again, which asks for
    /// a restart because an open session read the old one; a run after that
    /// changes nothing.
    #[test]
    fn rerunning_init_makes_an_earlier_registration_fail_closed() {
        let tmp = TempTree::new("init-fail-closed-upgrade");
        let proj = tmp.dir("proj");
        let ours = json!([{ "type": "command", "command": "termaxa hook" }]);
        let earlier = json!({ "hooks": {
            "PreToolUse": [
                { "matcher": BASH_MATCHER, "hooks": ours.clone() },
                { "matcher": WRITE_MATCHER, "hooks": ours.clone() },
            ],
            "PostToolUse": [
                { "matcher": BASH_MATCHER, "hooks": ours.clone() },
                { "matcher": WRITE_MATCHER, "hooks": ours.clone() },
            ],
        }});
        tmp.file("proj/.claude/settings.json", &earlier.to_string());
        let settings = proj.join(".claude").join("settings.json");
        assert!(!crate::doctor::hooks_fail_closed(&settings));

        assert!(
            install_claude_hook(&proj, None).unwrap(),
            "a hook that now fails closed asks for a restart"
        );
        assert!(crate::doctor::hooks_fail_closed(&settings));
        let v: Value = serde_json::from_str(&fs::read_to_string(&settings).unwrap()).unwrap();
        assert_eq!(
            pre_matchers(&settings),
            vec![BASH_MATCHER, WRITE_MATCHER, MCP_MATCHER, LAUNCH_MATCHER]
        );
        assert!(handlers(&v, "PostToolUse")
            .iter()
            .all(|h| h.get("onFailure").is_none()));
        assert!(
            !install_claude_hook(&proj, None).unwrap(),
            "nothing left to change"
        );
    }

    /// `"continue"` on Termaxa's own handler is a choice someone made, and
    /// `init` keeps it; `doctor` then says the hook fails open.
    #[test]
    fn a_continue_written_on_the_termaxa_hook_is_kept() {
        let tmp = TempTree::new("init-fail-closed-continue");
        let proj = tmp.dir("proj");
        let theirs =
            json!({ "type": "command", "command": "termaxa hook", "onFailure": "continue" });
        tmp.file(
            "proj/.claude/settings.json",
            &json!({ "hooks": { "PreToolUse": [
                { "matcher": BASH_MATCHER, "hooks": [theirs.clone()] },
            ] } })
            .to_string(),
        );

        install_claude_hook(&proj, None).unwrap();
        let settings = proj.join(".claude").join("settings.json");
        let v: Value = serde_json::from_str(&fs::read_to_string(&settings).unwrap()).unwrap();
        assert_eq!(v["hooks"]["PreToolUse"][0]["hooks"][0], theirs);
        assert_eq!(
            v["hooks"]["PreToolUse"][1]["hooks"][0]["onFailure"], "block",
            "the write-tool hook init added fails closed"
        );
        assert!(!crate::doctor::hooks_fail_closed(&settings));
    }

    /// The snippet is what someone wires by hand when `init` cannot write the
    /// file for them. If it only shows the Bash matcher, a hand-wired install
    /// is missing the half this PR adds and nothing says so.
    #[test]
    fn the_printed_snippet_shows_both_matchers() {
        let snippet = print_hook_snippet_text();
        assert!(snippet.contains(BASH_MATCHER));
        assert!(snippet.contains(WRITE_MATCHER));
    }

    /// Wired by hand from the snippet, the hook fails closed where `init`
    /// makes it: at PreToolUse, and there only.
    #[test]
    fn the_printed_snippet_fails_closed_at_pretooluse() {
        let text = print_hook_snippet_text();
        let (shared, own) = text.split_once(".claude/settings.local.json").unwrap();
        let read = |t: &str| -> Value {
            serde_json::from_str(&t[t.find('{').unwrap()..=t.rfind('}').unwrap()]).unwrap()
        };
        let v = read(shared);
        assert!(handlers(&v, "PreToolUse")
            .iter()
            .all(|h| h["onFailure"] == "block"));
        assert!(handlers(&v, "PostToolUse")
            .iter()
            .all(|h| h.get("onFailure").is_none()));
        // What a skill runs has a file of its own: an older Claude Code
        // reads nothing of one that names an event it does not know.
        let skills = crate::claude::SKILL_EVENT;
        assert!(v["hooks"].get(skills).is_none());
        let v = read(own);
        assert_eq!(v["hooks"].as_object().unwrap().len(), 1);
        assert_eq!(handlers(&v, skills)[0]["onFailure"], "block");
    }

    /// The Claude Code plugin in `claude-code-plugin/` registers what `init`
    /// registers, on the same matchers, with `--plugin`, failing closed at
    /// PreToolUse as `init`'s hook does, and one hook more for the line a
    /// watched session is told at its start. Read from the folder the
    /// marketplace serves, so the two cannot drift apart.
    #[test]
    fn the_plugin_registers_what_init_registers_with_the_session_line() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let read = |rel: &str| -> Value {
            let raw =
                std::fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"));
            serde_json::from_str(&raw).unwrap_or_else(|e| panic!("{rel}: {e}"))
        };
        let hooks = read("claude-code-plugin/hooks/hooks.json");
        let events = hooks["hooks"].as_object().expect("hooks by event");
        let mut names: Vec<&str> = events.keys().map(String::as_str).collect();
        names.sort_unstable();
        assert_eq!(names, ["PostToolUse", "PreToolUse", "SessionStart"]);

        let handler = json!([{ "type": "command", "command": "termaxa hook --plugin" }]);
        let closed = json!([
            { "type": "command", "command": "termaxa hook --plugin", "onFailure": "block" }
        ]);
        for (event, expected, matched) in [
            (
                "PreToolUse",
                &closed,
                &[BASH_MATCHER, WRITE_MATCHER, MCP_MATCHER, LAUNCH_MATCHER][..],
            ),
            ("PostToolUse", &handler, &[BASH_MATCHER, WRITE_MATCHER][..]),
        ] {
            let groups = events[event].as_array().expect("matcher groups");
            let matchers: Vec<&str> = groups
                .iter()
                .map(|g| g["matcher"].as_str().expect("a matcher"))
                .collect();
            assert_eq!(matchers, matched, "{event}");
            for g in groups {
                assert_eq!(&g["hooks"], expected, "{event}");
            }
        }
        let start = events["SessionStart"].as_array().expect("one group");
        assert_eq!(start.len(), 1);
        assert!(
            start[0].get("matcher").is_none(),
            "every start: the hook chooses"
        );
        assert_eq!(start[0]["hooks"], handler);

        // The event for a skill's own commands is in a hooks file of its
        // own, which the manifest names: Claude Code 2.1.250 and earlier
        // drop every hook in a plugin's file that names an event they do
        // not know (measured Dec 25, 2026), the gate's among them.
        let manifest = read("claude-code-plugin/.claude-plugin/plugin.json");
        assert_eq!(manifest["hooks"], "./hooks/skills.json");
        let skills = read("claude-code-plugin/hooks/skills.json");
        let events = skills["hooks"].as_object().expect("hooks by event");
        assert_eq!(events.len(), 1, "{skills}");
        let group = &events[crate::claude::SKILL_EVENT][0];
        assert_eq!(group["hooks"], closed);
        let mut own = crate::claude::skill_entry();
        own["hooks"] = closed.clone();
        assert_eq!(*group, own);

        // The manifest says what the crate says, and the repository's own
        // marketplace lists the plugin from this folder.
        assert_eq!(manifest["name"], "termaxa");
        assert_eq!(manifest["license"], env!("CARGO_PKG_LICENSE"));
        assert_eq!(manifest["repository"], env!("CARGO_PKG_REPOSITORY"));
        assert_eq!(manifest["homepage"], env!("CARGO_PKG_HOMEPAGE"));
        let market = read(".claude-plugin/marketplace.json");
        assert_eq!(market["name"], "termaxa");
        let listed = market["plugins"].as_array().expect("plugins");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0]["name"], "termaxa");
        assert_eq!(listed[0]["source"], "./claude-code-plugin");
    }

    /// The ordinary dev loop is allowed, and the commands next to it that
    /// publish, install or leave the loop are not. An ask that is always
    /// approved is a habit, not a safety feature; these were that habit.
    /// `npm run lint` and `npx vitest run` left this list when the
    /// run-anything wildcards did: see the test above.
    /// v0.18.0 allowed `npx *` and `<pm> run *` on the reasoning that a
    /// build or test runs the project's own code, which the gate cannot read
    /// either way. That reasoning holds for a command whose name declares
    /// what it does (`cargo test`, `go build`) and fails for one whose name
    /// is a placeholder: `npx` runs an arbitrary package off the network and
    /// `npm run` runs an arbitrary script. Field report, Sep 2026: an agent
    /// asked to fix a UI ran `npx supabase db reset` and wiped a database
    /// holding months of work. Under v0.18.0's starter that command was
    /// ALLOWED, silently. The wildcards are gone and the reset commands are
    /// hard stops.
    #[test]
    fn a_command_that_runs_anything_is_not_the_dev_loop() {
        use crate::policy::{Action, Policy};
        let p: Policy = serde_yaml::from_str(STARTER_POLICY).unwrap();
        for cmd in [
            "npx supabase db reset",
            "supabase db reset",
            "npx prisma migrate reset",
            "npx prisma db push --force-reset",
            "npx drizzle-kit drop",
            "sh -c \"npx supabase db reset\"",
            // Since decision #193 the colon spelling is a hard stop too, so a
            // script named for a reset is refused by its name.
            "npm run db:reset",
        ] {
            let d = p.evaluate_command(cmd, &here());
            assert_eq!(d.action, Action::Deny, "{cmd}: {}", d.reason);
        }
        // The placeholder heads fall to the default: not allowed, not denied.
        for cmd in [
            "npx tsc --noEmit",
            "npm run build",
            "npm run db:migrate",
            "yarn run clean",
        ] {
            let d = p.evaluate_command(cmd, &here());
            assert_eq!(d.action, Action::Ask, "{cmd}: {}", d.reason);
        }
        // The commands whose name is the command still pass.
        for cmd in [
            "npm test",
            "pnpm test",
            "cargo test",
            "go build ./...",
            "pytest -x",
        ] {
            let d = p.evaluate_command(cmd, &here());
            assert_eq!(d.action, Action::Allow, "{cmd}: {}", d.reason);
        }
    }

    #[test]
    fn the_dev_loop_is_allowed_and_its_neighbours_are_not() {
        use crate::policy::{Action, Policy};
        let p: Policy = serde_yaml::from_str(STARTER_POLICY).unwrap();
        for cmd in [
            "cargo build --release",
            "cargo test -q",
            "cargo clippy --all-targets -- -D warnings",
            "npm test",
            "pytest -x tests/",
            "python -m pytest",
            "go test ./...",
            "make",
            "make test",
            "tsc --noEmit",
            "node scripts/check.js",
        ] {
            let d = p.evaluate_command(cmd, &here());
            assert_eq!(d.action, Action::Allow, "{cmd}: {}", d.reason);
        }
        for cmd in [
            "cargo publish",
            "npm publish",
            "npm install left-pad",
            "make install",
            "make clean",
            "node -e \"require('fs').rmSync('.', {recursive: true})\" && rm -rf /",
        ] {
            let d = p.evaluate_command(cmd, &here());
            assert_ne!(d.action, Action::Allow, "{cmd}: {}", d.reason);
        }
        // A loop command compounded with a hard stop is still a hard stop.
        assert_eq!(
            p.evaluate_command("cargo test && rm -rf /", &here()).action,
            Action::Deny
        );
    }

    #[test]
    fn the_shadowed_commands_are_no_longer_allowed() {
        let p: crate::policy::Policy = serde_yaml::from_str(STARTER_POLICY).unwrap();
        for cmd in [
            "git branch -D main",
            "echo $(rm -rf /)",
            "git status & rm -rf /",
        ] {
            assert_ne!(
                p.evaluate_command(cmd, &here()).action,
                crate::policy::Action::Allow,
                "{cmd} is still allowed"
            );
        }
    }
}
