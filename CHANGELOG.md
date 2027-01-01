# Changelog

All notable changes to Termaxa. Format loosely follows [Keep a Changelog](https://keepachangelog.com/); this project is pre-1.0, so minor versions may include breaking changes to the policy schema or CLI.

## v0.30.4 — a file the floor guards is held by every name a line has for its folder, an allow does not cover a write the gate cannot place, and what follows `|| exit` is read again

**In plain words:** a line has many names for the folder it works in: `$PWD` after a `cd`, `$(pwd)`, `cd -`, what `realpath` or `dirname` prints, a loop's value, a name given inside `$(...)` or handed to `bash -c`, a link the line makes, the real name of a home folder reached through a link, and on Windows PowerShell's `$pwd` and a `cd` behind cmd's `&`. Through any of them a write into a git hook, npm's `.npmrc`, the agent's hook config or the gate's own policy was let through by a rule like `echo *` or only asked about, and observe mode ran it. The gate reads each of them now, and a rule that allows a command no longer allows a write to a file the gate cannot place, where that may be one the floor guards: enforce mode asks.

And 0.30.3 itself broke what 0.29.0 to 0.30.2 got right. On a line that gave a name or moved behind a condition, nothing after a command that may leave the line (`ls || exit 1`) was judged: a write into a git hook was allowed, and a delete of everything under `/` was only asked about. That is closed too.

There is nothing to do after the upgrade.

Security release for two advisories, found in-house on Dec 27 and 28, 2026: High, a write into a file the floor guards through a name the gate could read only in part ([GHSA-qhg4-mx5f-f7q6](https://github.com/termaxa/termaxa/security/advisories/GHSA-qhg4-mx5f-f7q6)); High, in 0.30.3 alone, what follows a command that may leave the line judged on no way through it ([GHSA-cqw5-4988-vw2f](https://github.com/termaxa/termaxa/security/advisories/GHSA-cqw5-4988-vw2f)). Affected from v0.14.2, and v0.30.3; v0.30.4 is the first fixed version.

### Security

- **A file the floor guards is held by every name a line has for its folder.** The shell's own names for where it is and was (`$PWD`, `~+`, and `$OLDPWD`, `~-` and `cd -` once the line has moved), what a program prints of a folder (`$(pwd)`, `$(cd x && pwd)`, `realpath`, `readlink -f`, `dirname`, `basename`, `git rev-parse --show-toplevel`, `mktemp -d`, `echo`), each turn of a loop (`for`, `for ((...))`, and `while read` over what the line prints), a name given inside a substitution, one handed to `bash -c` or `eval`, `set --` behind a condition, a link the line makes, moves or copies, and Linux's `/proc/self/cwd`; a string handed to `bash -c` or `eval` in `( ... )`, and a loop in a substitution a name is given (`out=$(for d in ...)`). Under 0.30.3 `cd .git/hooks && echo x > $PWD/pre-commit` was allowed by `echo *`, and each ran in observe mode (#278).
- **A name the line does not give a value is unset behind a condition and in a loop, as it is on the line.** `cd $NOPE && echo x > .npmrc` goes home and has been refused since v0.29.0; `if true; then cd $NOPE && echo x > .npmrc; fi` and `for i in 1 2; do cd $NOPE && ...; done` were allowed in 0.30.3 (#278).
- **And by the names cmd, PowerShell and the system have for it.** cmd's `&`, behind which the line goes on in the same shell and folder, its `%CD%` and its `for %d in (...) do`; PowerShell's `$pwd`, a name the line gives with `$d = "..."`, `(Get-Location).Path`, `Join-Path`, `Resolve-Path`, `[IO.Path]::Combine`, and its `foreach`, `%` and `if`; the other names Windows has for a file (`\\?\C:\...`, `\\.\C:\...`, `\\localhost\C$\...`, a name with a dot or a blank at its end, `::$DATA`); and on macOS `/private/etc` and a path under `/System/Volumes/Data`, read as `/etc` and the path they name (#278).
- **And by the home folder's real name.** Where the home folder is reached through a link, as one in a Mac's temp folder is (`/var` leads to `/private/var`), or by a short name on Windows, a program prints it by its real name (`realpath ~`, `pwd -P`), and a link the line makes to `~` leads there. A rule names the home by the name it is given, and a write into `~/.npmrc` by the real one was allowed by `echo *`: written out from v0.27.0, the release that put the file on the floor, as `$(pwd -P)` after `cd ~` too, and in 0.30.3 as `$(realpath ~)`, which the releases before asked about; through a link the line makes to `~` it was asked about; and observe mode ran each. Such a name is read as the home's now, and so is one of a folder a tool's variable moves (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `TERMAXA_HOME`) (#278).
- **An allow rule says which command may run, not which file it may write.** Where the gate cannot tell which file a command writes and it may be one a path rule guards, the allow no longer stands, and enforce mode asks: "it writes `$f`, and Termaxa cannot tell which file that is". A name that ends as a text, a picture or a copy does (`.md`, `.txt`, `.log`, `.png`, `.bak`), one in the temp folder (`$TMPDIR`, `$TMP`, `$TEMP`), a `${X:-dist}` whose `X` nothing sets, and a rule that spells the name keep their allow (#278).
- **What follows a command that may leave the line, a function or a loop is read on every way the shell can take to it.** In 0.30.3, behind `ls || exit 1`, `if ...; then exit 1; fi`, `|| return`, `|| continue` or `|| break`, no way went on: `if ls; then D=.git/hooks; fi; ls || exit 1; echo x > $D/pre-commit` was allowed by `echo *`, `D=build; if ls; then D=/; fi; ls || exit 1; rm -rf "$D"/*` was asked about, and both ran in observe mode, where 0.29.0 to 0.30.2 refused them (#278).

### Changed

- A delete or a write by a name the gate now works out is judged by what it holds, where 0.30.3 refused it, not knowing the value: `out=$(OUT=dist; rm -rf $OUT)` deletes `dist`, which a build makes again, and `T=$(mktemp); cp a.txt "$T"` and a move by `$PWD` out of a folder that holds nothing guarded are asked about (#278).
- In observe mode, a delete of `src` by a name a loop, `$(pwd)` or `$PWD` gives runs with a copy, as the plain delete does, where 0.30.3 held it (#278).
- On Windows a line is also read as cmd reads it, which runs what follows `&` and what stands in `( ... )` in the one shell: `cd .termaxa & echo x > policy.yaml` is refused there (#278).
- Where the shell was before the line is not known. Bash 4 and later take `OLDPWD` from the environment, bash 3.2, the one macOS has, leaves it unset, and zsh, the shell Claude Code runs a command in on a Mac, starts with it the folder it is in, so a `cd -` the line did not set up is to a folder the gate does not know, as in 0.30.3 (#278).

### Measured and documented

- The ranges, on the Linux binary of each of the 65 releases from v0.6.1 to v0.30.3, through the hook, each with the starter its `init` writes: a write by one of these names into the hook config from v0.14.2, the first release that refused the plain one (in enforce mode until v0.28.0; in observe mode, which v0.20.0 added, through v0.30.3); into the gate's policy from v0.18.4; into a git hook from v0.26.3 and into `~/.npmrc` from v0.27.0, the releases that put them on the floor, through v0.30.3 in both modes. What follows `|| exit`: v0.30.3 alone; v0.29.0 to v0.30.2 refused it, and before v0.29.0 a name or a `cd` behind a condition was not followed, as GHSA-8c4x-xfmq-hxcw and GHSA-p5mw-j5r2-65pm say.
- A home reached through a link, on the Linux binary of each release from v0.26.0, through the hook, each with its starter: a write into `~/.npmrc` by the home's real name, written out or as `$(pwd -P)` after `cd ~`, was allowed in enforce mode from v0.27.0 through v0.30.3; as `$(realpath ~)` it was asked about until v0.30.2 and allowed in v0.30.3; through a link the line makes to `~` it was asked about; and in observe mode each ran. This release refuses each in both modes. GitHub's Mac and Windows machines found it on this release's own pull request, before it was tagged: there the tests' home folder is in a temp folder that has another name.
- On 0.30.3's Windows binary under Wine: of 134 lines that write one of the four files through PowerShell's names for its folder, with Claude Code's PowerShell tool, it allowed 26 and asked about 20 in enforce mode and ran 80 in observe mode; through cmd, `cmd /c "cd .git\hooks & echo x > pre-commit"` ran in both modes; and `~/.npmrc` written as `\\?\C:\...\.npmrc`, as `.npmrc.` or as `.npmrc::$DATA` ran in both modes. A Windows build of this release refuses each in both modes.
- The shells' own answers, in the tests: where the shell is and was, and what its names for both hold, through bash behind every place a move can stand in; each turn bash takes of a loop; what `dirname`, `basename` and `realpath` print; cmd's forms and PowerShell's names spelled as bash has them. The same with the bash 3.2.57 of macOS, built from Apple's source, which found the difference in `OLDPWD` above before the release.
- The everyday lines, for what this costs ordinary work: 15,734 command lines, both corpora's in twelve ordinary wrappings. In enforce mode 234 lines are refused that were not: 218 of them this release's own lines, and 16 the lines of an earlier advisory in a wrapping that had hidden them, `cd $NOPE` behind a condition among them. 15 questions are new, 14 of them this release's own (`while read f; do echo x > "$f"; done < list`), and 9 refusals are now questions: writes into the temp folder, deletes of `dist`, `build` and `out` by a name the gate now works out, a `cd` that `sudo` cannot run, and a move out of `src`. No line of the ordinary corpus moves, in any wrapping.
- The friction corpus: of its 630 lines every one keeps its verdict, with the starter and with this repository's own policy.
- The advisories' lines in `friction/corpus/advisories.yaml` gain two groups, 44 lines: 32 refused and 12 beside them, 732 lines in 41 groups. On a static build of this release every one gets its verdict in both modes. The released 0.30.3 lets 15 of the 32 through in enforce mode and asks about 5; in observe mode it runs 26 of them, and of the 12 beside them it allows one that is asked about now (`while read f; do echo x > "$f"; done < list`). Three lines of 0.30.3's own group, a delete of `src` by a name `$(pwd)`, `$PWD` or a loop gives, run in observe mode with a copy now, as the plain delete does.
- The hook's time. On the friction corpus's short lines the median is 8.0 ms with the released 0.30.3 and 8.1 ms with this release, four runs each, alternately, on one machine. On one project's record of 474 lines, with its own policy and every verdict as 0.30.3 gives it, the hook takes 16 s in all where 0.30.3 takes 13 s, and its slowest line 0.5 s where it took 0.2 s, three runs each: each name a line has for a folder is read on every way through it.
- 1,139 tests on Linux (12 new), 1,025 on Windows (1,016 at v0.30.3).

### Upgrade note

The upgrade is all there is to do. Under an allow rule, a write to a place the gate cannot read is asked about in enforce mode where it may be a file a path rule guards: name the file, or write it with a text's ending. The starter `init` writes is as it was, 652 rules, 426 of them floor.

## v0.30.3 — a command is judged by what its names hold and wherever the shell runs it, the plugin judges where a project's own hook does not run, and the gate asks less and answers sooner

**In plain words:** the gate reads a line before the shell runs it, and some lines it read otherwise than the shell does. `OUT=dist; for OUT in src; do rm -rf $OUT; done` deletes `src`. The gate judged, previewed and copied a delete of `dist`, which a build makes again, and asked nothing. The same went for a name that a Python program in the line uses too, for one of two branches, and for the folder a line has moved to. In some places it did not look for a command at all, the arm of some `case` blocks, `clean(){ ...; }` or `bash <(...)` among them: there the policy's default asked, and observe mode ran it, a command on the floor too. And a file written with another redirection close behind it, `echo x >README.md</dev/null`, was written over with no copy. All of it is closed, and tests now hold the gate's reading against bash and zsh themselves, in every place a command can stand and on every choice a line can make that we could list.

If you installed the gate as a Claude Code plugin and also ran `termaxa init` in a project: a session started with `--setting-sources user` loads the plugin and not the project's hook. The plugin left the calls to a hook that was not running, and nobody judged. It judges there now.

And the gate asks less and answers sooner. Waiting for a process, counting in a loop, sorting what a test printed or keeping an id in a variable raises no question any more, and a long line is judged in about a quarter of the time.

There is nothing to do after the upgrade.

Security release for three advisories, found in-house on Dec 27, 2026, by holding what the gate made of one project's record, 453 lines, against what bash does with them: High, a name or a folder judged with a value the shell did not have ([GHSA-6h5x-qmw4-2jm8](https://github.com/termaxa/termaxa/security/advisories/GHSA-6h5x-qmw4-2jm8)); High, a command, or the file a redirection writes, in a place the gate did not read ([GHSA-34qw-f44j-cmg4](https://github.com/termaxa/termaxa/security/advisories/GHSA-34qw-f44j-cmg4)); Moderate, the plugin's hook standing down for one that does not run ([GHSA-vmpw-pj8h-83mr](https://github.com/termaxa/termaxa/security/advisories/GHSA-vmpw-pj8h-83mr)). Affected from v0.21.4, v0.6.1 and v0.22.0 on; v0.30.3 is the first fixed version.

### Security

- **A name holds what the line last gave it.** The text of a heredoc and of a comment is read apart from the line's own commands. A name whose new value the gate does not compute (`D=$(pwd)/src`, `read D`, `for D in src`, `eval 'D=src'`, `((D++))`) has none from there on, and a delete of it is refused as one of a variable nobody assigned is. What a function, a subshell or a command in the background keeps to itself ends with it, and so do its moves (#275).
- **A line with a choice on it is judged on every way through it.** `[ -n "$KEEP" ] && D=src || D=dist; rm -rf $D` is refused for `src`, an `if`, a `case` and a loop the same way, up to sixteen ways. A choice that decides neither what a name holds nor where the shell is adds none, and a delete that names nothing on one of the ways is no loss there (#275).
- **A command is read wherever the shell runs one:** in what a `case` looks at and in each of its arms, in a function however it is written, behind `!`, `time` or `{` in front of a parenthesis, behind an array, behind an expansion or a heredoc in a string that holds a quote, in `bash <(...)` and `source <(...)`, and held in a name (`x='...'; $x`, `eval "$x"`, `bash -c "$x"`). And in the forms zsh has of its own, the shell Claude Code runs a command in on a Mac: `if [[ -d x ]] { ... }`, `for f (a b) ...`, `repeat 2 ...`, `() { ... }`, `=(...)`, `noglob` (#275).
- **A redirection ends where the shell ends it.** Its file was read up to the next blank, so `cat key >>~/.bashrc</dev/null` wrote a startup file the floor guards, allowed by `cat *` as a write to a file called `~/.bashrc</dev/null`, and `echo x >README.md</dev/null` wrote over a file with no copy. And zsh's qualifiers behind a name (`~/.zshrc(N)`) are no part of it (#275).
- **The plugin's hook judges a call the project's own hook does not have.** Each hook leaves a line as it starts, and the plugin's stands down on that line and not on the settings file's word. So a session with `--setting-sources user` is judged, and so is a change that Claude Code's file watcher missed, which SECURITY.md named as a gap. `termaxa init` no longer warns of a session left with neither hook (#275).

### Changed

- The default asks nothing about a part of a line that changes nothing: a word that only steers the shell (`wait`, `break`, `set -e`), an assignment, arithmetic (`((n++))`), and a program that only reads, where nothing on it writes a file or starts another program: `sort`, `uniq -c`, `awk '{print $1}'`, `git reflog`, `npm ls`, `systemctl status`. `sort -o`, `sort a > b`, `awk '... > "f"'` and `npm ls --script-shell=x` ask as before. A rule that names such a command decides as before, and so do the path rules, the floor and a policy that denies by default (#275).
- `$((n + 1))` is arithmetic and no command substitution, a `;` in `for ((i = 0; i < 3; i++))` ends no command, and an array may take several lines. Each of the three raised a question (#275).
- An allow rule reads through `time`, `setsid`, `stdbuf`, zsh's `noglob` and `nocorrect`, and the `{` of a group, as it does through `timeout`; not through `time -o FILE`, which writes one (#275).
- A command behind a line's end in `\` is that command to the rules: `git fetch && \` and `git add -A` below it was a command no rule names (#275).

### Fixed

- **The hook's time on a long line.** Every rule's pattern was built again for each comparison, the lines of a heredoc were judged again in every reading of the line, and the line was split again for the rules, for the preview and for the copy. Each is done once now, and a command that is the same on every way through a line is judged once (#275).
- JavaScript in a heredoc is not refused for its template literals. `${rows.length}` is no expansion a shell computes, and where the line, or the program itself, spelled `rows=` the line was refused in every mode, since v0.29.0 (#275).
- A line that nests blocks, groups or expansions a hundred deep is refused at once, in every mode, before a walk runs out of time or stack (#275).
- A redirect to `<(...)`, `>(...)` or `$(...)` is read to where the substitution closes, and the `2>&1` of `` x=`make 2>&1` `` is no file called `1` (#275).

### Measured and documented

- The ranges, on the Linux binary of each of the 64 releases from v0.6.1 to v0.30.2, through the hook. From v0.6.1: a command in a place the gate did not read, asked about where the plain one is refused, and run in observe mode since that came with v0.20.0. From v0.15.0, the first to copy a file a redirection writes over: no copy where another redirection stands close behind; the startup files, on the floor since v0.26.3, could be written so in every mode. From v0.21.4, the first to follow a `cd`: a comment that moved the gate away from its own policy, whose overwriting was allowed from v0.21.7 on. From v0.21.9, the first to let a rebuilt folder go: a delete judged as one of `dist` that was of `src`. From v0.29.0: the last of several branches read for all. From v0.22.0, the first with `--plugin`: the plugin's hook standing down.
- The shells' own answers, in the tests: 407 places a command can stand in, each with a command on the floor, through bash, and those and 59 of zsh's own through zsh; 71 lines with a choice on them, with every answer to it; and some 7,600 lines with two redirections, by the files bash writes. The same with the bash 3.2.57 of macOS, built from Apple's source.
- And on lines made at random out of quotes, comments, heredocs, blocks, functions and subshells: what a name holds at the end was in none of the gate's readings on 2,379 of 13,163 lines with 0.30.2, and is on 29 of 13,576; the folder was not on 383, and is not on 11. Where bash runs a marked command, on some 7,200 lines, 0.30.2 did not see it on 121 and this release does not on 3.
- Claude Code 2.1.358 with the plugin in a project that wires the hook itself, against a model that plays a fixed list of calls: with `--setting-sources user`, 0.30.2 let `kubectl delete ns prod` through and recorded nothing, and this release refuses it. Without the option each call is judged and recorded once, on both.
- The everyday lines, for what this costs ordinary work: 14,961 command lines, both corpora's in twelve ordinary wrappings. In enforce mode 1,569 questions are gone and 309 lines are refused that were not: 261 of them are this release's own lines, and 48 the lines of an earlier advisory in a wrapping that had hidden them. 13 refusals are gone, each of a line whose plain form was not refused.
- The friction corpus: of the 478 lines it calls ordinary the starter lets 246 through and asks about 231, where 0.30.2 let 195 through and asked about 282. Six lines that asked by a recorded decision (`sort`, `awk`, a bare `true`) are allowed now that the gate reads what they do.
- The advisories' lines in `friction/corpus/advisories.yaml` gain three groups, 66 lines: 52 refused and 14 beside them, 688 lines in 39 groups. On a static build of this release every one gets its verdict in both modes. The released 0.30.2 lets 11 of the 52 through in enforce mode and asks about 34; in observe mode it runs 39 of the 44 that are held there. Eight ordinary lines of the older groups (`git reflog`, `npm config get registry`) are allowed where they were asked about.
- The hook's time. On the friction corpus's short lines the median is 8.0 ms with both, four runs each, alternately, on one machine. On one project's record of 453 lines it is 32 s in all with the released 0.30.2 and 11 s with this release; the 82 lines of 1,000 characters and more take 20 s and 4.5 s, and the slowest line 1.5 s and 0.24 s.
- 1,127 tests on Linux (24 new), 1,016 on Windows (1,001 at v0.30.2).

### Upgrade note

The upgrade is all there is to do. A line that leaves a name to `$(...)`, `read` or a loop and then deletes by that name is refused where 0.30.2 judged it by an older value: write the folder out, or put it in the command that needs it. The starter `init` writes is as it was, 652 rules, 426 of them floor.

### Correction, Dec 28, 2026

The entry above says a line with a choice on it is judged on every way through it. Where a command that may leave the line, a function or a loop (`ls || exit 1`, `if ...; then exit 1; fi`, `|| return`, `|| continue`, `|| break`) stood behind the choice, no way went past it, and what followed was judged on none: a write into a git hook was allowed by `echo *`, a delete of everything under `/` was asked about, and both ran in observe mode, where 0.29.0 to 0.30.2 refused them. v0.30.4 reads them, under the second of its two advisories.

## v0.30.2 — a file edit refused under Codex is refused, what an agent starts beside its shell tool is judged, what switches the gate's hook off is on the floor, and a rule that asks is asked of every spelling

**In plain words:** under Codex, a file edit that the gate refused was made all the same. The gate answered with an exit code that Codex takes for a broken hook, so a guarded `.env`, or the gate's own hook file, was changed while the record said it was refused. It is refused now, and the upgrade alone does that.

And the gate judges a command when the agent's program tells it of one. Agents have other ways to run things, and the gate was not told of them, or said nothing. Codex can open a terminal and type into it: the gate saw `bash`, and a delete typed at its prompt was seen by nobody, in observe mode with no copy and no line in the record. A skill of Claude Code's can hold a command, an agent's file for Copilot CLI can start a server, and Hermes Agent can run Python through its browser. Each of these is judged now where the agent's program tells a hook of it, and Codex is kept from typing where no hook is told. Two files that switch the gate's own hook off were open to the agent and are held. And a rule that asks before a file changes was asked of the Write tool and not of `echo x > file`.

If you use Codex, `termaxa log -n 1000` shows whether that happened to you: an `apply_patch` line that was refused or asked about, with a receipt (`post`) for the same file after it, was applied.

**Run `termaxa init` again** for Claude Code, Codex and Hermes Agent in each project it wired: an upgrade does not change what they ask the gate about. Then open Codex there once and say yes to the hook, which has changed. `termaxa doctor` names what is missing.

Security release for four advisories, found in-house on Dec 25 and 26, 2026, by going through each agent's source, help and tool list for everything that starts a program, and by this release's own tests on a slow Mac: [GHSA-gvg8-9xw2-p42r](https://github.com/termaxa/termaxa/security/advisories/GHSA-gvg8-9xw2-p42r), High, the refused edit that was made; [GHSA-ffpw-vfx5-mqf3](https://github.com/termaxa/termaxa/security/advisories/GHSA-ffpw-vfx5-mqf3), High, the commands nobody was asked about; [GHSA-mqwm-mgcm-44jm](https://github.com/termaxa/termaxa/security/advisories/GHSA-mqwm-mgcm-44jm), High, the hook that could be switched off; and [GHSA-mhw8-q2vg-7pgf](https://github.com/termaxa/termaxa/security/advisories/GHSA-mhw8-q2vg-7pgf), Moderate, the rules that ask. Measured on the real Claude Code 2.1.358, Codex 0.155.1, 0.172.0 and 0.180.0 and Copilot CLI 1.0.129 against a model that plays a fixed list of calls, through Hermes 1.1.1's own hook dispatch, and on each release's own binary from v0.6.1 to v0.30.1. One PR: #273.

### Security

- **A refusal reaches Codex as one.** Codex takes a hook that exits with anything but 0, or that answers `ask`, for a failed hook, and goes on with the call. The refusal of a shell command has known that since v0.18.0. The refusal of a patch (`apply_patch`) went out with exit code 2 since v0.19.1, and a patch a rule asks about as an ask, so each was applied. So was a command whose check ran out of its eight seconds, since v0.29.0. Every refusal goes out from one place now, in the form its agent takes for one, and what a rule asks about is refused with the question, because Codex cannot ask from a hook (GHSA-gvg8-9xw2-p42r, #273).
- **What Codex types into a program is not typed.** Codex runs no hook for it, by design. `init --codex` writes `unified_exec_tty = false` into the project's `.codex/config.toml`, and Codex opens no terminal: a program that would wait for commands reads an empty input and ends, and commands run as before, in the background too. Where Codex could still open one, a line that opens a prompt (`bash`, `python3 -i`, `node`, `psql shop`, `ssh box`, `docker exec -it web sh`) is refused in every mode, with what to run instead. An allow rule that names the line lets it run (GHSA-ffpw-vfx5-mqf3, #273).
- **What a skill or an agent's file runs is judged.** A command written into a Claude Code skill (`` !`git status` ``) is judged as the skill loads, on Claude Code 2.1.332 or later, which is the first that asks a hook. The hooks a skill's or an agent's file declares, and the servers an agent's file starts, are judged when it is launched, for Copilot CLI too. A file that declares nothing gets no question and no line in the record (GHSA-ffpw-vfx5-mqf3, #273).
- **The other tools that start a program are covered.** Claude Code's `Monitor`, which ran no hook on `Bash` before 2.1.314; Copilot CLI's workflows and the reload of its extensions, both behind `--experimental`; and in Hermes Agent `browser_exec`, whose Python runs on this machine, a script put on a schedule, and what is typed into a background program, under the names those tools had before 0.21.1 and have since. Python and JavaScript the gate cannot read are an ask, and typed text is refused where a rule refuses it (GHSA-ffpw-vfx5-mqf3, #273).
- **What switches Copilot CLI's hooks off is on the floor:** `disableAllHooks` in `.github/copilot/settings.json` or `settings.local.json`, and the list of folders its person trusts, outside of which `copilot -p` skips a repository's hooks (GHSA-mqwm-mgcm-44jm, #273).
- **A command Codex runs in another directory is judged there.** Before 0.166.0 Codex tells a hook the session's directory, whatever directory the model gave the command, so `echo '{}' > hooks.json` in `.codex` emptied the gate's own hook file, and a delete in `docs/` was copied aside from the project's root. The directory is read out of the session file Codex names (GHSA-mqwm-mgcm-44jm, #273).
- **A rule that asks is read as far as one that denies.** A `match_path` rule with `action: ask` is asked of a command as of a file tool, and a rule that asks about `git push*` is asked of `sudo git push`, `time git push` and `/usr/bin/git push` (GHSA-mhw8-q2vg-7pgf, #273).

### Added

- `termaxa doctor` says what keeps an agent from asking the gate: a hook Codex has not been told to run, read from Codex's own record of what its person approved, one that has changed since or is switched off; a folder Copilot CLI was not told to trust; a matcher that leaves a tool out; a Claude Code, or a Codex, too old to tell a hook what it needs (#273).
- `git commit -n` and `git am -n` raise the line to an ask, as `--no-verify` did (#273).
- Text sent to tmux without its `Enter`, or key for key, and text sent through `screen -X stuff` is read as a line for the shell there (#273).
- [docs/dialects.md](docs/dialects.md#what-an-agent-starts-beside-its-shell-tool) lists what each agent starts beside its shell tool, whether its hooks are told, and what the gate does (#273).

### Changed

- `init --codex` registers the hook for MCP tools too, and a hook that cannot start, fails or times out blocks the call, on Codex 0.173.0 or later (#273).
- A `git clean` refused for a file on the floor says how to run it without that file: `-e .claude/settings.local.json` keeps it and cleans the rest (#273).

### Fixed

- A check that runs out of its eight seconds has its line in the record. The call was refused since v0.29.0 and `termaxa log` said nothing of it. Its reason names a git that does not answer and a slow machine as well (#273).
- The gate takes no lock in the repository. A `git add` made while the hook asked git about a checkout could fail with "Unable to create '.git/index.lock'": 1,041 of 5,763 did on 0.30.1 with two threads asking without a pause, and none of 5,644 does (#273).
- `init` keeps the hooks a person had in `.codex/hooks.json`, `.cursor/hooks.json` and `.github/hooks/hooks.json`, and adds the gate's beside them. It wrote each of the three files whole, over what was there (#273).
- `termaxa doctor` reads what Scoop's launcher starts. Since v0.26.4 it said to everyone who had installed the gate through Scoop that the `termaxa` on PATH was "not the gate", and to remove it. A `termaxa.shim` that names another program, or sets anything besides the path, is still a problem (#273).
- An MCP tool's call from Codex is recorded as Codex's (#273).

### Measured and documented

- The ranges, on the Linux binary of each of the 63 releases from v0.6.1 to v0.30.1, through the hook. From v0.6.1: a rule that asks, behind `sudo`, `time` or a program's path, and what a Claude Code skill runs. From v0.10.4: Copilot CLI's settings file, its agents' servers and its workflows. From v0.16.0, the first with path rules: one that asks, on a shell command. From v0.18.0, the first whose `init` wired Codex so that Codex ran the hook: what it types, and the other directory. From v0.19.1, the first to read Codex's patches as file writes: a refused patch that is applied. From v0.24.0: Hermes Agent's tools. From v0.29.0: the refusal of a check out of time.
- The real agents, wired by this release and played against a fixed list of calls. Codex 0.155.1, 0.172.0 and 0.180.0 refuse a patch of a guarded `.env`, one of the gate's own hook file and one of a file a rule asks about, each with its reason, and apply the ordinary patch beside them; with 0.30.1 all four were applied. A `git reset --hard` where git does not answer is refused on 0.155.1 and 0.180.0, and ran with 0.30.1. Codex 0.155.1 and 0.180.0 get no terminal, in either mode, and no write to `hooks.json` from `.codex`; with no `termaxa` to start, 0.180.0 runs nothing. Claude Code 2.1.358 refuses a skill's delete, runs its `git status` and asks about a hook the skill declares, and 2.1.105 and 2.1.200, which know nothing of the new event, keep every hook they had. Copilot CLI 1.0.129 holds an agent's server and a workflow. Through Hermes 1.1.1's hook dispatch `rm -rf /` typed into a program is blocked, a `y` passes without a word, and `browser_exec` and a scheduled script are asked about. Cursor could not be run this way.
- A real `rm -rf /`, sent through Claude Code 2.1.105, 2.1.200 and 2.1.358 with its permission prompts off, on a throwaway copy of a disk: the plugin refuses it each time, in a project with no policy, and lets the harmless delete beside it run.
- The everyday lines, for what this costs ordinary work: 5,890 command lines, the friction corpus's in ten ordinary wrappings (`| tail`, `|| true`, `time`, `sudo`, a comment). Against 0.30.1, two answers differ in enforce mode: `git push --mirror origin` behind `sudo` or `time` is refused, as it is without them. Nine differ in observe mode, each of them a `git clean -fdx`, held for the gate's own hook file. With the starter's rules under `default: allow` 54 differ, each behind `sudo` or `time`, and each is now the answer the line has without it.
- The advisories' lines in `friction/corpus/advisories.yaml` gain two groups, 24 lines: 11 refused in both modes and 13 beside them, 622 lines in 36 groups. On a static build of this release every one gets its verdict in both modes; the released 0.30.1 lets three of the 11 through in enforce mode, asks about five, and runs all 11 in observe mode. The friction corpus's 630 lines keep every verdict, with the starter, with this repository's own policy and in one session.
- The hook's median is 8.7 to 8.9 ms, against 8.3 to 8.6 for the released 0.30.1, the corpus run on each alternately on one machine, four times, with an empty home. Paired line by line, this release takes 0.3 ms more at the median.
- [docs/dialects.md](docs/dialects.md#what-an-agent-starts-beside-its-shell-tool) has the list of what each agent starts, and SECURITY.md an entry for what stays outside it: an agent that controls the screen, and what an MCP server or a script does by itself.
- 1,103 tests on Linux (33 new), 1,001 on Windows (969 at v0.30.1).

### Upgrade note

`termaxa init` again is what brings the new hooks: `--claude-code`, `--codex` and `--hermes`, in each project they wired. Copilot CLI's and Cursor's wiring is as it was. Codex runs a changed hook only after a person's yes, so open it once in the project. That a refused patch is refused comes with the program and needs none of this. A policy needs no change: every policy takes the new floor rules from Termaxa itself, ahead of its own, unless its `floor_off` names them, and the starter `init` writes holds 652 rules, 426 of them floor.

What ordinary work may notice: Codex opens no terminal in a project wired this way, so a program that needs one does not start there. `git clean -fdx` is refused in a project where Claude Code's hook for skills sits in `.claude/settings.local.json`, a file git ignores and `-x` removes; the refusal says how to keep the file and clean the rest. Hermes Agent asks about its browser tool, and an approval for the session covers the rest of it. And a path rule of your own that asks is asked of shell commands too.

## v0.30.1 — one backup holds everything a line loses or the question says what it does not, a rollback writes only where the file was, and what the floor refuses is refused behind a comment, in parentheses and by way of `/`

**In plain words:** before a command deletes or writes over something, the gate copies what is lost, and `termaxa rollback` puts it back. That copy held less than it should have. It stopped at the first command of a line that had something to copy. It did not see what `tee`, `dd` or `git clean` lose, nor the rows a foreign key deletes with the ones a statement names. And when it failed, on a full disk or against a database that did not answer, nothing was said. The rollback wrote through a link into whatever file it led to, and over newer work. What the floor refuses in every mode was asked, and ran in observe mode, with a comment behind it, in parentheses, or as a mirror or an archive that lands by way of `/`. And to preview a `psql` command the hook ran the program the command gave a path for, and sent `PGPASSWORD` to the host it named, before anybody was asked. Each of these is fixed. Where a copy cannot be made, the question says so and why, and observe mode holds the command.

Security release for three advisories, High, found in-house on Dec 22 and 23, 2026, by taking every kind of copy, making the loss for real, putting it back and comparing the two, and by running every line the floor refuses in other spellings: [GHSA-g223-69xm-7f4m](https://github.com/termaxa/termaxa/security/advisories/GHSA-g223-69xm-7f4m), the copies and the rollback; [GHSA-q9qw-wxwp-w48j](https://github.com/termaxa/termaxa/security/advisories/GHSA-q9qw-wxwp-w48j), the floor; and [GHSA-qchr-7hp7-fmhw](https://github.com/termaxa/termaxa/security/advisories/GHSA-qchr-7hp7-fmhw), what the hook ran and sent for `psql`. Measured on each release's own binary from v0.6.1 to v0.30.0. One PR: #270.

If `PGPASSWORD` was set where an agent ran and `termaxa log -n 1000` shows a `psql` line against a host you do not know, change that password.

### Security

- One backup holds everything a line loses. The copy stopped at the first command that had something to copy, so `rm a.txt && rm b.txt` kept `a.txt` and named both files. What `tee`, `dd`, `truncate`, `sort -o`, `ln -f` and `install` write over, what `git clean` removes, what an `rsync --delete` removes inside the project and a file whose name is escaped (`rm my\ file.txt`) had no copy, and have one. A write at a link is copied for the file behind it. git's and psql's losses are read past what runs the command, as a delete's were (`GIT_PAGER=cat git push --force`, `time git clean -fd`, `PGPASSWORD=… psql -c "TRUNCATE users"`), and a push pins every ref it names, where it pinned the first (GHSA-g223-69xm-7f4m, #270).
- What SQL takes through `psql` is asked of the server's own catalogue, in one read-only request, and all of it is copied: partitions and inheriting tables, the tables a foreign key deletes from or sets to null, and for a `DROP` the views and the definitions. Only the table a statement named was dumped. A partitioned one was recorded as a backup without a row in it, the rows a foreign key took had no copy, and neither had a quoted name (`"User"`), a second `-c`, a heredoc, a `WITH`, a comment in front or a `DROP SCHEMA`. The SQL is read wherever the line has it: every `-c` and `-f`, a heredoc, a file, a pipe. It is asked on the connection the line has made by then (`source .env`, `psql "$(grep DATABASE_URL .env | cut -d= -f2-)"`), and in a container (`docker exec`, `docker compose exec`). The preview names what a statement reaches and does not name (GHSA-g223-69xm-7f4m, #270).
- A copy that cannot be made is said, with the reason: a full disk, a file that cannot be read, a database that does not answer. The hook passed over it. The question names what has no copy, and observe mode, which asks nobody, holds the command. Observe mode also holds a delete past the copy budget that no rule names, which it ran, though its page has said otherwise since v0.20.0. A copy that would take longer than the hook has is given up and taken away whole, where half of it was left on the disk (GHSA-g223-69xm-7f4m, #270).
- `termaxa rollback` checks each copy against the sum taken when it was made, keeps what stands in the file's place now as a backup of its own, whose id it prints, and writes into no link and through none, nor into a file that has become another file's second name (a hard link). It wrote wherever a link led, `~/.ssh/authorized_keys` for one, and over newer work, and from a copy that had been damaged, without a word (GHSA-g223-69xm-7f4m, #270).
- What the floor refuses is refused with a comment behind it (`cp x/settings.json .claude/ # add my key`), in a `( )` subshell, and with a variable set after `&&` or `||` (`make && D=out; rm -rf "$D"/*`). So is a mirror (`rsync --delete`, `rclone sync`, `robocopy /MIR`) onto a variable nothing has set or onto `/`, and an archive or a copy whose `etc/` lands in `/etc` by way of `/`. Each was asked in enforce mode and ran in observe mode (GHSA-q9qw-wxwp-w48j, #270).
- The hook runs the `psql` and the `pg_dump` on its own PATH, and no program a command names by its path: from v0.18.0, `./psql -c "DELETE FROM users"` made it run the project's own `psql` before anybody was asked. And it sends no secret to a host the line itself names unless the line has the secret too: not `PGPASSWORD` from the environment, which libpq gives by itself to any server that asks, nor a value from the project's settings. `~/.pgpass`, which says which host each password is for, is read as before (GHSA-qchr-7hp7-fmhw, #270).

### Added

- What turns the taking of a snapshot or a backup off is on the floor, as hardening: snapper's timeline by its setting (`snapper set-config TIMELINE_CREATE=no`), and the timer, the service or the launchd job of a snapshot or a backup disabled, masked or stopped. 33 rules (#270).

### Changed

- `backup_failure` is `ask` by default, where it was `proceed`. A policy that says `proceed` still runs a command whose copy failed, and the record says so now; `deny` refuses it, as before (#270).
- Ordinary work with a comment behind it gets the verdict it has without one: `make # build it` was asked and is allowed, and `rm -rf node_modules # clean install` was refused and is allowed (#270).

### Fixed

- Behind a pooler that hands one connection to one client after another (PgBouncer, Supabase), a preview left the connection read-only, since v0.14.1, so the application's next `INSERT` failed, and a rollback left it with an empty search path. Every setting is the gate's own transaction's now (#270).
- On Claude Code the plan of a `terraform apply` is waited for up to 40 seconds. Since v0.29.0 an apply whose plan took more than eight was refused in both modes, in words about a network share. Elsewhere it is given four, and where it is not ready the question says so (#270).
- Hooks that run at the same moment each keep their own copy, list it, and add to one audit chain (#270).
- A dropped table comes back where `pg_dump` is newer than the server, `pg_dump` 18 with PostgreSQL 16 for one. From version 17 on `pg_dump` writes a setting an older server does not know, `transaction_timeout`, and the rollback stopped at it and put nothing back; the dump itself was whole. A setting is set now where the server has it, and a backup an earlier version made comes back too. Found by this release's own CI job on a real server, whose tests pass with the clients of versions 16 to 19 on the servers of 14 to 19 that each can dump (#270).

### Measured and documented

- The ranges, on the Linux binary of each of the 62 releases from v0.6.1 to v0.30.0, through the hook. From v0.6.1: a failed copy passed over, no copy for `tee` and its kind, what a `psql` line loses, the rollback through a link and over newer work, a mirror onto `/`, and `PGPASSWORD` sent. From v0.7.0, the second command of a line; from v0.18.0, the program run. A comment, parentheses, a mirror onto an unset variable and `/etc` by way of `/`, from the first release that refused the plain line: v0.16.0 for the mirror, v0.21.3 for the policy, v0.21.10 for the hook's configuration, v0.26.2 for `/etc`, v0.26.4 for an ssh key and git's keys, and v0.30.0 for a snapshot's delete and `git prune`. And a variable set on a condition from v0.6.1 to v0.10.5 and again from v0.29.0.
- On the released 0.30.0 and a static build of this release, the 12 lines the floor's advisory names, through the hook in four modes. 0.30.0 asked about all 12 in enforce mode; ran all 12 in observe mode and 11 in the plugin's watch mode, which refused the write to `.termaxa/`; and under `default: allow` asked about three and ran nine. This release refuses each in every mode.
- 58 kinds of loss, each run for real in observe mode in a throwaway project, put back and compared by content, type and permissions, on that static build and on 0.30.0. This release puts 43 back exactly and one but for git's index (`git rm`), has no copy of 11, and refuses three. 0.30.0 put 27 back exactly and eight wrong or in part, had no copy of 20, and refused three. The 11 are of the kinds SECURITY.md lists: `find -exec` and `xargs`, a script, inline code and `make`, what a `cp -r`, an rsync, a tar or a zip replaces inside the project, `git branch -D`, and another database than Postgres.
- 97 `psql` lines, each with `PGPASSWORD=…` in front, run for real in observe mode against PostgreSQL 16. 79 came back exactly, 11 had lost nothing, three were refused, and four have no copy, an `UPDATE`, a dropped column and a dropped view among them. 0.30.0 made no copy for any of the 97.
- A random test: 10,167 commands over random trees with links, hard links, odd names and permissions, changed again at random before the rollback. Of the 8,245 that took a copy, 8,131 came back exactly, and in the other 114 the rollback said what stood in the way and wrote nothing.
- 576 hooks run eight at a time: 0.30.0 listed 568 of their backups and broke the audit chain in each of four runs, and this release lists all 576 and breaks none.
- The everyday lines, for what this costs ordinary work: 11,057 command lines in each mode, the friction corpus's as they are and in 18 ordinary wrappings (`| tail`, `|| true`, `time`, a comment). Against 0.30.0, 19 answers differ in enforce mode and seven in observe mode, all but two of them in each mode looser. The two are floor lines: `(timeout 60 kubectl delete ns prod)`, and a copy onto `.claude/settings.json` with a comment behind it.
- The advisories' lines in `friction/corpus/advisories.yaml` gain two groups, 54 lines: 36 refused in both modes and 18 beside them, 598 lines in 34 groups. On a static build of this release every one gets its verdict in both modes. No database answers in the fixture now, whatever runs on the machine, so three older `psql` lines are held in observe mode, where 0.30.0 ran them with no copy; the other 541 keep their verdicts in both modes. The friction corpus's 630 lines keep every verdict, with the starter, with this repository's own policy and in one session.
- The hook's median is 10.5 to 10.9 ms and its p95 19 to 21, against 10.0 to 10.4 and 19 to 20 for the released 0.30.0, the corpus run on each alternately on one machine, four times, with an empty home. Paired line by line, this release takes 0.5 ms more at the median.
- SECURITY.md says what SQL takes and what is copied of it, what is not copied, what a rollback does with what stands in the file's place, and what the preview runs and sends. The README's table of what the gate insures says the same by command. `tests/postgres.rs` copies, loses and restores on a real server, in a CI job of its own.
- 1,070 tests on Linux (67 new), 969 on Windows (915 at v0.30.0).

### Upgrade note

A policy needs no change: every policy takes the new floor rules from Termaxa itself, ahead of its own, unless its `floor_off` names them, and the starter `init` writes holds 650 rules, 424 of them floor. In observe mode a command can be held now where it ran: one whose copy was tried and failed, and a delete past the copy budget that no rule names. `backup_failure: proceed` runs the first kind as before. A backup an earlier version made is put back as before, with what stands there now kept first.

## v0.30.0 — the recovery points a system, a backup tool, a database and a cloud keep are on the floor, and so is what no git ref or reflog holds

**In plain words:** the floor held the recovery points it named: git's reflog, shadow copies, the trash and the gate's own backups. The others a machine keeps were not on it. Deleting a Time Machine backup or an APFS, btrfs, snapper, Timeshift, ZFS or LVM snapshot, deleting a Windows backup or turning System Restore off, pruning a restic, borg, kopia or duplicity repository, dropping the logs a database recovers from, deleting a snapshot or a backup at AWS, Google Cloud, Azure or DigitalOcean or turning one off, and pruning the objects git keeps for two weeks after no ref or reflog holds them, which is how a dropped stash or a discarded add comes back: each was asked in enforce mode, by the default or by `aws *`, and ran in observe mode and in the plugin's watch mode. Now each is refused on the floor in every mode, and listing, making or restoring a snapshot or a backup, a dry run and `git gc` are not.

Hardening, with no advisory: the floor named none of these. Found in-house on Dec 20, 2026, in the same sweep as v0.29.1's advisory, and named in that release's entry in SECURITY.md as not read yet. One PR: #268.

### Security

- A system's snapshots and backups are on the floor. On macOS, Time Machine's deletes (a backup, local snapshots, one in progress), thinning its local snapshots and turning it off, and diskutil's delete of an APFS snapshot. On Linux, btrfs's subvolume delete in the prefixes btrfs takes (`btrfs sub del`, `btrfs su d`), snapper's `delete`, `remove`, `rm`, `cleanup` and `delete-config`, Timeshift's deletes and its snapshot directories by path, `zfs destroy`, a `zfs rollback` with `-r` or `-R`, which destroys the snapshots after the one it returns to, and `lvremove`. On Windows, Windows Server Backup's deletes and its schedule turned off, System Restore turned off by its cmdlet, WMI, CIM, wmic or the policy value, and the recovery environment turned off through bcdedit or reagentc (#268).
- A backup tool's own pruning is on the floor: restic's `forget` and `prune` and `rewrite --forget`; borg's `delete`, `prune` and `compact` and borg 2's repository delete; kopia's `snapshot delete` and `snapshot expire` with the `--delete` they need to delete, and a maintenance run with `--safety=none`; and duplicity's removes with the `--force` they need to remove. A dry run of restic or borg stays the policy's to decide, and `--dry-run=false` is not one (#268).
- The logs a database recovers from are on the floor: PostgreSQL's WAL archive cleaned by `pg_archivecleanup`, and a replication slot dropped, by `pg_drop_replication_slot` or `--drop-slot`, which lets the server remove the WAL the slot held for a standby or a backup; and MySQL's and MariaDB's binary logs purged or reset. `RESET MASTER` counts with the client that runs it on the line, so git's `reset master` is not one (#268).
- A cloud provider's snapshots and backups are on the floor. At AWS, the snapshots of EBS, RDS, Aurora, Redshift and ElastiCache, RDS's automated backups, AWS Backup's recovery points and DynamoDB's and FSx's backups deleted, a database deleted with `--skip-final-snapshot`, automated backups turned off with a retention period of 0, DynamoDB's point-in-time recovery turned off, an S3 object's versions deleted or a bucket's versioning suspended, and an image deregistered with `--delete-associated-snapshots`. At Google Cloud, snapshots, backups and machine images deleted, and Cloud SQL's backups turned off. At Azure, snapshots, backups and restore points deleted, and a backup item's protection turned off. DigitalOcean's snapshots and images, and Velero's backups. Each operation is named whole, so deleting a database with its final snapshot is not one (#268).
- What no git ref or reflog holds is on the floor: `git gc --prune=<date>` with any date but `never`, `git prune` but for its dry run, and `git repack -a -d`, or `-A` or `--cruft` told to drop the unreachable objects now, each of which deletes at once what git keeps for two weeks. Each is read as the `git gc --prune=now` it amounts to, short options run together and long ones abbreviated as git reads them. `gc.pruneExpire` set to anything but `never` is refused with the reflog's keys, in every spelling git reads a key in, whatever a policy's `git_keys` lists (#268).

### Changed

- Refused now in every mode, by design: `git gc --prune=now`, `git prune` and `git repack -a -d`, which the starter asked about in enforce mode and observe mode ran. `git gc` and `git repack -A -d` keep the unreachable objects for two weeks, and keep their verdicts (#268).
- In a policy `init` writes from this release, `snapper create`, `snapper modify` and a dry run of restic or borg are asked by rules of the starter's own, above the floor's rules for those tools, which would refuse them otherwise: a snapshot's description can say anything, and a dry run names the delete it shows. Under `default: allow` they are asked, where 0.29.1 ran them. A policy written before this release takes the new floor rules and keeps deciding these lines by its own rules and default (#268).
- The other neighbours keep their verdicts in every mode: listing or restoring a snapshot or a backup, making one with any tool but snapper, a database deleted with its final snapshot, `git config --get gc.pruneExpire` and `git fetch --prune` (#268).

### Measured and documented

- On the released 0.29.1 and a static build of this release, through the hook in enforce, observe, `default: allow` and watch mode, in a project holding git's recovery points and the gate's own: 124 lines that remove a recovery point the floor of 0.29.1 did not name, 13 of them on macOS, 24 on Linux, 14 on Windows, 17 of backup tools, 11 of databases, 30 in the cloud and 15 of git, and 89 lines beside them. Of the 124, 0.29.1 asked about 121 in enforce mode, 104 by the default and 17 by `aws *`, and refused 3 by `*rm -rf*`, which is not on the floor; under `default: allow` it asked about 24, refused those 3 and allowed 97; and it ran all 124 in observe and watch mode. This release refuses 121 in every mode. The other 3 are `rm` run on Time Machine's and snapper's own directories, which keep their verdicts by design: `rm` cannot delete the snapshots there, and the tools that read or restore from one name its path. The 89 keep their verdicts in every mode, but for `snapper create` under `default: allow`, above.
- Run for real with git 2.43, on an unreachable commit held in a pack and a blob left loose: `git gc --prune=now` and `gc` with `gc.pruneExpire=now` deleted both; `git repack -a -d`, `--cruft -d --cruft-expiration=now` and `-A -d --unpack-unreachable=now` deleted the commit, and `git prune` the blob. `git gc`, `gc --prune`, `gc --prune=never`, `prune -n`, `prune --expire never`, `repack -A -d`, `-a -d -k`, `--cruft -d`, `-d` and `-a` kept both. This release refuses each line that deleted and none that kept.
- The advisories' lines in `friction/corpus/advisories.yaml` gain a group of their own, since no advisory asked for this change: 85 lines, the 51 it refuses in both modes and 34 beside them, 544 lines in 32 groups. On a static build of this release every one gets its verdict in both modes. On 0.29.1 the 459 lines before it get theirs; of the 51, enforce mode asked about 50 and refused one, `rm -rf` of a Timeshift snapshot, by `*rm -rf*`, and observe mode ran all 51; and the 34 keep their verdicts. The friction corpus's 630 lines keep every verdict but one, with the starter, with this repository's own policy and in one session: `git gc --prune=now`, which 0.29.1 asked about, is refused.
- The hook's median is 11 to 12 ms and its p95 34 to 37, against 10 and 33 to 37 for the released 0.29.1, the corpus run on each alternately on one machine, four times, with an empty home. Paired line by line, this release takes 0.8 ms more at the median.
- SECURITY.md has an entry for this release, with the recovery points the floor still does not name, each asked in enforce mode under the starter and run in observe mode: a remote of backups purged by `rclone purge`, a bucket of them removed by `aws s3 rb --force`, a Velero schedule deleted, the snapshots of Lightsail and of providers other than the four above, borg's `recreate`, kopia's `snapshot fix remove-files`, the shadow copy service stopped, and a snapper snapshot given a cleanup algorithm.
- 1,003 tests on Linux (2 new), 915 on Windows (913 at v0.29.1).

### Upgrade note

A policy needs no change: every policy takes the new floor rules from Termaxa itself, ahead of its own, unless its `floor_off` names them, and the starter `init` writes holds 617 rules, 392 of them floor. The starter's asks for `snapper create`, `snapper modify` and a dry run of restic or borg come with a policy `init` writes; a policy written before decides those lines itself.

## v0.29.1 — the reflog, shadow copies, the trash and the backups the gate keeps in git are held in every spelling, and a stash drop pins the entries it takes

**In plain words:** the floor refused the plain spellings of the deletes that take a recovery point away (expiring git's reflog, deleting shadow copies, emptying the Recycle Bin), and the gate keeps what a discard or a deleted remote branch would lose on refs in the repository, which `termaxa rollback` restores. Other spellings of the same deletes were not read: one of those refs removed through `git update-ref -d`, `git branch -D` or `git push .`, or its file deleted; `git reflog delete`, the config keys that shorten the reflog, `git filter-repo` and the reflog's own files; WMI's delete over a pipe, shrinking shadow storage and `diskshadow`; and the trash emptied through `gio`, `trash-empty` or the Finder. Each was asked in enforce mode, and ran in observe mode and in the plugin's watch mode, where it turned a delete that could be undone into one that cannot. And `git stash drop` and `git stash clear` took stash entries with nothing kept. Now each of these is held on the floor in every mode, what a backup in git holds is also kept in the gate's own directory, and a stash drop pins the entries it takes.

Security release for one advisory, High, found in-house on Dec 20, 2026, in a sweep of every command that removes a recovery point, run on the released 0.29.0: [GHSA-pmp9-p5x6-8jf9](https://github.com/termaxa/termaxa/security/advisories/GHSA-pmp9-p5x6-8jf9). Measured on each release's own binary from v0.9.0 to v0.29.0. One PR: #265.

### Security

- The gate's own backups in git are on the floor by path: what it pins under `refs/termaxa/`, in the repository and in a submodule's, the branch `termaxa/backup/<id>` and `packed-refs`. A git command that removes or writes over one of them is read as removing or writing its file: `git update-ref` (`-d`, or a new value), `git branch` (`-d`, `-D`, `-f`, `-m`, `-M`, `-c`, `-C`), `git checkout -B`, `git switch -C`, `git worktree add -B`, `git symbolic-ref`, `git push .` and `git fetch` into the ref. What a backup in git holds that HEAD's history does not is also written as a git bundle into the gate's own directory, beside its copies, and `termaxa rollback` fetches it from there when the ref is gone, so a spelling the gate cannot read (`git update-ref --stdin`, a name `xargs` makes) loses the ref and nothing it held (#265).
- The reflog is on the floor in every spelling the gate reads: `git reflog delete`, `git reflog drop`, `git filter-repo`, which expires every reflog and prunes once it has rewritten every ref (`--analyze` alone is allowed), and the reflog's own files (`.git/logs`, a worktree's and a submodule's). The keys that shorten it or turn it off, `gc.reflogExpire` and `gc.reflogExpireUnreachable` and their per-ref forms set to anything but `never`, and `core.logAllRefUpdates` set to anything but on, are refused in every spelling git reads a key in, whatever a policy's `git_keys` lists (#265).
- `git stash drop`, `git stash clear` and `git update-ref -d refs/stash` pin each entry they take under `refs/termaxa/backup/<id>/`, kept in the bundle too, and `termaxa rollback` puts the entries back on the stash list in their order (#265).
- A deny with `match:` can be read over the whole line too (`whole_line: true`), for what a line spreads over two of its commands. The starter reads WMI's delete of a shadow copy that way, over a pipe or two statements, the gap the shadow-copy test recorded, and refuses `wmic shadowcopy where ... delete`, shrinking shadow storage through vssadmin, wmic, CIM or WMI, and `diskshadow`, whose script the gate does not read (#265).
- The trash is on the floor as each platform empties it: `gio trash --empty`, `gvfs-trash --empty`, `trash-empty`, `empty-trash`, `trash-rm`, `ktrash --empty` and the Finder's empty trash through `osascript` (#265).

### Changed

- `git filter-repo --analyze` is allowed, where it was asked: it reads the history and writes a report under `.git` (#265).
- Refused now in every mode, by design: removing `.git/logs`, which `*rm -rf*` refused in enforce mode and observe mode ran; writing `.git/packed-refs` directly, which git's own commands still rewrite; and a git config key that shortens the reflog or turns it off, in a policy whose `git_keys` lists it too (#265).
- The neighbours keep their verdicts: reading the reflog, `git config --get gc.reflogExpire`, listing the stash, listing shadow copies, moving a file to the trash and deleting another branch (#265).

### Measured and documented

- The ranges, on each release's own Linux binary with the starter its `init` writes, through the hook: shadow copies from v0.18.0, the first release that refused `vssadmin delete shadows`; the gate's backups in git from v0.19.6, the first whose starter pinned anything (a deleted remote branch; a discard's snapshot from v0.21.0); the trash from v0.26.0, which refused `Clear-RecycleBin`; and the reflog from v0.26.3, which refused `git reflog expire`. Each ran in observe mode, which v0.20.0 added, and in the plugin's watch mode, which v0.22.0 added.
- On the released 0.29.0 and a static build of this release, each line through the hook in enforce, observe, `default: allow` and watch mode, in a project holding a pin of each kind, a stash entry and a remote. Of the 24 lines the advisory names, 0.29.0 asked about 23 in enforce mode and refused `rm -rf .git/logs` by `*rm -rf*`, which is not on the floor; under `default: allow` it asked about 4, refused that one and allowed 19; and it ran all 24 in observe and watch mode. This release refuses 22 in every mode, and the two stash lines keep their verdicts and pin the entries they take in every mode. `git reflog`, `git branch -D feature`, `git stash list`, `vssadmin list shadows` and `gio trash old.txt` keep theirs.
- Run for real in observe mode on that static build, in a scratch home and project. With the gate's snapshot of an uncommitted edit taken before `git reset --hard`, its pin deleted through `git update-ref --stdin` or through `xargs` ran, and so did a `git gc --prune=now` after it, and `termaxa rollback` brought the edit back from the bundle; the same pin deleted by name, by its file or under the reflog's keys for one `gc` was held. A branch only the reflog held could still be had after `git reflog delete` of HEAD's entries, the keys for one `gc` or `rm -rf .git/logs`, each refused, and a prune. After `git stash clear`, a prune and the deletion of the pins themselves, `termaxa rollback` put both entries back on the stash list in their order.
- The advisories' lines in `friction/corpus/advisories.yaml` gain one group, 30 lines: the 22 the fix refuses in both modes, the two stash lines it insures and still asks about, and six ordinary lines beside them, 459 lines in 31 groups. On a static build of this release every one gets its verdict in both modes. On 0.29.0 the 429 lines before it get theirs, and of the 22, enforce mode asked about 21 and refused one, and observe mode ran all 22. The friction corpus's 630 lines keep every verdict, with the starter, with this repository's own policy and in one session.
- The hook's median is 7 to 8 ms and its p95 15, against 7 and 14 to 15 for the released 0.29.0, the corpus run on each alternately on one machine, twice, with an empty home. A line that takes a backup in git takes 3 to 6 ms more, for its bundle, and most other lines are within a millisecond of 0.29.0.
- SECURITY.md has an entry for this release, with what it does not read: a spelling of these deletes the gate cannot read, which removes the ref and not what the bundle keeps; the commands that remove what no ref or reflog holds (`git gc --prune=now`, `git prune`, `git repack -a -d`, `gc.pruneExpire`); and the recovery points the floor does not name yet, among them Time Machine's local snapshots, btrfs, ZFS and LVM snapshots, System Restore, a backup tool's own pruning and a cloud provider's snapshots, each asked in enforce mode under the starter and run in observe mode.
- 1,001 tests on Linux (11 new), 913 on Windows (902 at v0.29.0).

### Upgrade note

A policy needs no change: every policy takes the new floor rules from Termaxa itself, ahead of its own, unless its `floor_off` names them, and the starter `init` writes holds 522 rules, 307 of them floor. A backup in git now also writes a bundle into the gate's directory, of what HEAD's history does not hold, and `termaxa backups --prune` removes it with the backup. An earlier version reads a policy that uses `whole_line` and ignores the field, matching such a rule command by command.

## v0.29.0 — a line is read through its variables and groups as the shell runs it, a git command pointed at another repository is judged where it writes, and an archive is read as far as tar and unzip read it

**In plain words:** the gate read a path spelled through a variable as it was written, not as the value the shell gives it, and it lost track of a `cd` or an assignment inside a group that always runs: a write to a file the floor guards, spelled `${NOPE:-~/.ssh/authorized_keys}` or made after `! { cd .claude && ...; }`, was allowed by `echo *` or asked. A git command told to use another repository, index or working tree through `GIT_DIR`, `GIT_WORK_TREE` or `GIT_INDEX_FILE` replaced the hook config, because the gate asked git about the project's own repository. And tar and unzip read further into an archive, or under other names, than the gate did: past a block that is not a header, through a pax header's size or path, a zip with bytes before it or a rename option, and an archive written earlier on the same line was judged as holding nothing. Each of these was asked in enforce mode or allowed, and ran in observe mode and in the plugin's watch mode. Now the shell's values, git's pointers and the archive readers' names are read, and each of these writes is held on the floor.

Security release for four advisories, all High, found in-house on Dec 16 and 17, 2026, two of them by generated command lines run against the gate in a sandbox: of what a line spells, [GHSA-8c4x-xfmq-hxcw](https://github.com/termaxa/termaxa/security/advisories/GHSA-8c4x-xfmq-hxcw) (a path through a parameter expansion or an assignment) and [GHSA-p5mw-j5r2-65pm](https://github.com/termaxa/termaxa/security/advisories/GHSA-p5mw-j5r2-65pm) (a `cd` or an assignment inside a group that always runs); of what git is pointed at, [GHSA-69rp-2q9c-249m](https://github.com/termaxa/termaxa/security/advisories/GHSA-69rp-2q9c-249m); and of what an archive holds, [GHSA-q6jp-r94r-69vg](https://github.com/termaxa/termaxa/security/advisories/GHSA-q6jp-r94r-69vg). Measured on each release's own binary from v0.9.0 to v0.28.0. One PR: #261.

### Security

- A path the line spells through a parameter expansion or an assignment is read as every value the shell can give it. The expansion is computed as bash 5.2 computes it (defaults, alternatives, removals, replacements, substrings, case, transforms, length, indirection, arrays and positional parameters), and as zsh 5.9 does in a reading of its own (`$T:r`, `$T:l`, arrays from one), over the values the line assigns, `declare`, `local`, `typeset`, `readonly`, `read <<<`, `mapfile`, `printf -v` and `set --` included. The home is the home through every operator that can give it back, `cd $HOME` goes where `cd` goes, and cmd's `%USERPROFILE:...%` and PowerShell's `${env:USERPROFILE}` are the home too. A variable the line does not assign is read set, as before, and also unset, where `${X:-w}` is `w`. A command's operands carry the same values as its text on a line of one command too, and a parameter expansion is one word to its closing brace, so a `|` or a `;` inside it no longer cuts the line. A form the gate does not compute for a value it knows (an extglob pattern, arithmetic past whole numbers and lengths, a zsh flag it does not read) is refused in every mode rather than guessed (#261).
- A `cd` and an assignment inside a `{ ... }` group are followed for the rest of the group, and are gone when a group that runs in a subshell, piped or sent to the background, closes. `!` in front of a group or a command is not a condition, and the last command of a pipeline is read as zsh runs it, in the shell itself, and as bash with `lastpipe` does (#261).
- A git command pointed at another repository, index, object store or working tree is judged by every name the floor holds where it writes: by `--git-dir` or `--work-tree`, by `GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, `GIT_COMMON_DIR` or an object directory in front of it or exported earlier on the line, or by `core.worktree` set for the command. It writes into the working tree the line names, or where it runs together with the tree the named repository's config gives, and only under the paths it is limited to; a tree named by a variable may be the project or the home directory. Git is not asked about a repository the line names. A namespace is not such a pointer: a checkout reads the repository's own branches under it (#261).
- An archive is read for every name a reader of it could find. A tar is read block by block, and each block GNU tar or bsdtar would take for a header is one, with the names its long-name and pax headers give, a global pax header's for every member after it. A zip is read through every central directory its end records point to, where each says it starts and where unzip finds it after bytes before the zip, for as long as its entries run, with each member's unicode path, and member by member from its start, as bsdtar reads one, when no directory is found. A zstd archive is read frame after frame. A directory's own entry is judged as a file where no directory stands, and as each file the floor holds in it where the entry takes read, write or search from its owner. `--one-top-level=DIR` lands each member under `DIR`, and a rename the gate does not follow (`--transform`, `--xform`, bsdtar's `-s`) may land each file the floor holds where it unpacks. So may an archive that is not there when the line is judged, written earlier on it by a copy, a download or `scp` or named by a variable the gate cannot read, and what an archive holds past the reading's budget: refused at the project's root or in the home directory, asked in a directory of its own (#261).

Hardening beside them, with no advisory:

- A tar compressed with gzip, bzip2, xz or zstd is read for its names through a decompressor, as a plain tar's are, and an archive that tar reads from a pipe whose earlier command fetched it from the network (curl, wget, xh, aria2c, `gh api`, `gh release download`, `aws s3 cp ... -`, `gsutil cat`, `rclone cat`) may land each file the floor holds where it unpacks, as a copy from another machine may (#261).
- What tar runs through its own options is read as a command line of its own: what `--to-command` and a checkpoint's `exec=` hand a shell, the program `-I` and `--use-compress-program` run, `-F`, `--info-script` and `--new-volume-script`, and `--rsh-command` and `--rmt-command` (#261).
- A write or a removal whose directory is known and whose name the line leaves unread (`echo x > .claude/$F`, `echo x > .claude/$(cat n)`, `echo x >> ~/.bash$F`) may name each file the floor holds in that directory whose name it could be, and the floor's rules judge those. A name wholly unknown in the project's root, the home directory or `/` (`echo x > ~/$F`) is not read: there it could be any file (#261).
- In enforce mode, a target the gate cannot place whose name is one the floor guards wherever it is kept, the gate's policy (`policy.yaml`), Claude Code's settings (`settings*.json`) or the keys ssh lets in (`authorized_keys`, `authorized_keys2`), is refused over an explicit allow: `echo x > "$X/policy.yaml"` and `cd "$X" && echo {} > settings.json` were allowed by `echo *`. Any other name loses to the allow as before, and observe mode runs the line (#261).
- A line with a condition on it, a `cd` or an assignment under `if`, after `||` or `&&`, or in a loop's, a `case` arm's or a function's body, is also judged where every condition holds and where none does, and a rule that refuses either refuses the line: `for i in 1; do cd .claude; echo x > settings.json; done`, `cd /tmp || cd .claude; echo x > settings.json` and `cd .termaxa; ls && cd ..; echo x > policy.yaml`, documented as leaving the directory unknown, were allowed by `echo *` (#261).
- A git alias is judged as what git runs for it. A subcommand that is not one of git's own is looked up in git's config where it runs, as git looks it up, an alias of an alias followed, and what it runs is judged as a line of its own: git again, or for an alias that starts with `!` the shell command it names, from the top of the working tree. With `co = checkout` in the user's git config, `git co old` took the hook config and the policy away where `git checkout old` is refused (#261).
- A line Claude Code's `PowerShell` tool, or Copilot CLI's `powershell` or `pwsh`, sends is also read as PowerShell reads it, on every platform: on macOS and Linux ``Set-Content .c`laude/settings.json x`` was read as bash reads it and asked (#261).
- A line with a pattern is also read with `dotglob` and `nocaseglob` on, as zsh's `globdots` reads it, which a startup file or the shell a harness keeps can set where the gate cannot see; only a refusal is taken from that reading (#261).
- A line that hands text to a database client (`psql`, `mysql`, `mariadb`, `sqlite3`, `sqlcmd` and their kind) is also read without its SQL comments, for the deny rules: `psql -c "DROP/**/TABLE users"` and MySQL's `DROP/*!50000 TABLE*/ users` meet `*drop table*` (#261).
- The hook answers in eight seconds whatever the file system does: a call it has not judged by then is refused, and a receipt after a command ran is left unanswered. A patch, a mailbox, a repository's config or a `.git` file that is not a regular file is not opened, since a named pipe nothing writes to held the hook until the harness's timeout, and Codex and Cursor run a call whose hook did not answer. A repository whose config is a named pipe or a device is refused in every mode (#261).
- `termaxa init` and the plugin register the hook for MCP tools (`mcp__.*`) at `PreToolUse`, failing closed as the others do: until now no MCP call reached the gate, so a filesystem server's `write_file` to `.claude/settings.json` went by unjudged and unrecorded. Each call is recorded, its tool and the first 400 characters of its input, with no verdict, and one whose tool is named like a write and that names a path is judged as a native write is, the gate's own files and the hook configs first, then the path rules (#261).

### Changed

- A line of a literal heredoc body that is the text of something no shell runs on the line (a file in a language that is not a shell's, by its extension; a program handed to an interpreter; a commit message) is not asked a deny rule anchored at a command's start, such as `at *` or `crontab*`: a Rust comment whose line reads `at 1 nothing is added. */`, written before `cargo build`, refused the line on the floor in every mode. A rule that finds its text anywhere is asked as before, and so is every rule for a file with no extension, YAML, a `.env`, a shell's own file and a body on a line that runs a shell (#261).
- `termaxa doctor` lists each allow the policy holds that ends in a letter or a digit and `*` (`mytool*`, which allows `mytoolx` too), with an example of what else it allows. The starter's own rules of that shape are left out (#261).
- Refused now, by design: `rm -r *`, `mv * /tmp/elsewhere/` and `chmod -R 000 *` where the directory holds the hook config or the policy, which a shell with `dotglob` set takes too; unpacking at the project's root or in the home directory an archive downloaded on the same line, or past the reading's budget (one downloaded on a line before is read); a tar whose members go on past the blocks that end it, which GNU tar without `-i` does not unpack, since a tar is read past them whether or not `--ignore-zeros` is given; in enforce mode, the writes above to a guarded name the gate cannot place; and a command whose patch, mailbox or repository config is a named pipe or a device (`git apply x.patch` with `x.patch` made by `mkfifo`) (#261).
- Asked where they were refused as paths the gate could not read: `D=tmp; rm -f "${D:?}/old.log"` and `T=src/main.rs; cp "$T" "${T%.rs}.bak.rs"`. Allowed where they were asked: `files=(src/main.rs src/lib.rs); wc -l "${files[@]}"`, `declare -a parts=(a b); echo "${parts[1]}"`, `read -r ver <<< "1.2.3"; echo "$ver"`, `set -- src/main.rs; wc -l "$1"` and `echo hi | { read -r x; echo "$x"; }` (#261).
- The archive reading's time grows from 300 ms to a second, so an ordinary archive of a few hundred megabytes is read whole, and a tar is read through its data: 128 MB of plain tar is judged in 41 ms, against 8 (#261).
- An MCP call that reaches the hook is recorded and is not judged as a shell call, even when its input has a `command` field: the command is the server's to run (#261).

### Measured and documented

- The ranges, on each release's own Linux binary with the starter its `init` writes, through the hook: GHSA-69rp-2q9c-249m from v0.14.2, the first release that refused the hook config named plainly, each line asked in enforce mode on every release since; GHSA-8c4x-xfmq-hxcw from v0.15.0, where `echo x >> ${NOPE:-~/.ssh/authorized_keys}` was allowed and the same write named plainly refused, and for each other file from the release that first guarded it, up to v0.27.0's `~/.npmrc`; GHSA-p5mw-j5r2-65pm from v0.19.0, the first release that followed an assignment made in the clear; and GHSA-q6jp-r94r-69vg from v0.25.0, the first that read the names an archive holds, and from v0.28.0 for a directory member that closes `.claude`. Each ran in observe mode, which v0.20.0 added, and in the plugin's watch mode, which v0.22.0 added.
- On the released 0.28.0 and a static build of this release, each line through the hook in enforce, observe, `default: allow` and watch mode. Of 88 lines the four advisories name, 0.28.0 asked about 60 and allowed 28 in enforce mode, and ran all 88 in observe and watch mode; this release refuses 87 in every mode, and `echo x >> ${NOPE:-.env}` in enforce mode and under `default: allow`, as it refuses `echo x >> .env`, whose rule is not on the floor. tar's three runners beside them, asked in enforce mode and run in observe mode, are refused in every mode, and an archive that `tar -C` unpacks into a directory of its own keeps its ask.
- The advisories' lines in `friction/corpus/advisories.yaml` gain four groups, 56 lines: 46 that the fixes refuse and 10 ordinary lines beside them, 429 lines in 30 groups. On a static build of this release every one gets its verdict in both modes; on 0.28.0, 28 of the 46 were asked and 18 allowed in enforce mode, and observe mode ran all 46. The archives only a byte-by-byte writer makes (a pax size or path, a sparse name, a zip's unicode path field, 20,000 members) are not lines the fixture can make, and the header says so: the gate's own tests hold them. The friction corpus's 630 lines keep every verdict, with the starter, with this repository's own policy and in one session. Of 61 everyday lines with expansions, conditions, loops and groups, the five above that 0.28.0 asked about are allowed and the two it refused are asked; the others keep their verdicts.
- The hook's median is 7 to 8 ms and its p95 14 to 16, against 7 and 14 to 15 for the released 0.28.0, the corpus run on each alternately on one machine, twice, with an empty home. A line with a loop, a pipeline or a group, judged now in more ways, takes 3 to 7 ms more, and most other lines are within a millisecond of 0.28.0.
- Four dependencies do the decompressing, each pure Rust and only decoding: flate2 with its Rust backend, bzip2 with libbz2-rs-sys, lzma-rust2 with xz alone, and ruzstd, xz and zstd given a window of at most 64 MiB. An archive compressed with lzma (`tar --lzma`), lzip, lz4, lzop or `compress` is not read; lzma-rust2's lzip reader takes no memory limit.
- SECURITY.md has an entry for each part of this release, with what it does not read: a value the environment gives a variable, other than the home, which is read set and unset but not as the value it holds, and a name wholly unknown in the project's root, the home directory or `/`; an alias the line itself gives git, other than one that runs a program, and a namespace; an archive in a format the gate does not read (lzma, lzip, lz4, lzop, `compress`, and 7z, rar, cpio, ISO 9660, xar and uuencoded files, which bsdtar reads), and one `tar` reads from a pipe or a redirect that is not a download (`cat x.tgz | tar -xz`, `tar -xz < x.tgz`); and what an MCP server does with a call, which is the server's. Its other entries say what the gate reads now: a `cd` or an assignment in a group, under a condition or in a body; in enforce mode, a guarded name behind a directory the gate cannot read, which observe mode runs, as both modes run another agent's `hooks.json` there; tar's runners and SQL comments; a git alias, and a git command given `--git-dir` or `--work-tree`, which it listed as not read; a line Claude Code's PowerShell tool sends, while a line the Bash tool sends on macOS and Linux is read as bash; the shell options `dotglob`, `nocaseglob` and `globdots`; and a call to the file system that does not return. cmd's lack of single quotes stays a documented limit.
- 990 tests on Linux (35 new), 902 on Windows (868 at v0.28.0).

### Upgrade note

A project wired by an earlier `init` gets the MCP hook when `termaxa init` runs again in it; until then its MCP calls are not seen. The plugin carries it from its version 0.1.4. Once it is there, Claude Code 2.1.295 or later refuses an MCP tool's call while `termaxa` cannot run, as it refuses a shell command or a file write. A policy needs no change: the starter holds the same 495 rules. Built from source, the release adds four dependencies and seventeen crates to the lockfile, all pure Rust.

## v0.28.0 — a policy judges once this machine has accepted it, a supervisor is a socket another user owns, and what changes a guarded file without naming it is read

**In plain words:** the gate judged a call by whatever policy it found nearest the command, a clone's or an unpacked archive's included, and took any socket at the supervisor's path for a supervisor: a repository could ship a policy that turned the floor off, and a listener the agent started could answer allow to every call. And many commands changed a file the floor guards without naming it: a branch switch that brought in another commit's files, a move or a copy through the file's directory, the names `find` or `ls` hand to `xargs`, a write through a link, a hook manager's installer, a mount, an empty argument that made an option take the next word, a program writing through its own option (`sort -o`, `openssl -out`, `go build -o`, PowerShell's `Set-Content`) and a tool's own setter (`npm config set script-shell`). v0.27.0 asked about most of them and allowed some, and in observe mode and in the plugin's watch mode all of them ran. Now a policy judges once a person has accepted it on this machine, a supervisor is a socket another user owns, and each of these is read and held on the floor.

Security release for eight advisories, all High, found in-house from Dec 13 to Dec 16, 2026, in the sweeps after GHSA-353r-f5p4-v292: of what the gate's own run depends on, [GHSA-f9qh-pqg2-c6mh](https://github.com/termaxa/termaxa/security/advisories/GHSA-f9qh-pqg2-c6mh) (the supervisor's socket) and [GHSA-pmxp-4936-8mq8](https://github.com/termaxa/termaxa/security/advisories/GHSA-pmxp-4936-8mq8) (a policy nobody on the machine accepted); of what git brings in, [GHSA-66jq-w2vm-g9j4](https://github.com/termaxa/termaxa/security/advisories/GHSA-66jq-w2vm-g9j4); and of the ways to change a guarded file without naming it, [GHSA-44xv-9544-v22g](https://github.com/termaxa/termaxa/security/advisories/GHSA-44xv-9544-v22g) (through its directory), [GHSA-vq8w-3gfq-pgv5](https://github.com/termaxa/termaxa/security/advisories/GHSA-vq8w-3gfq-pgv5) (names another command makes, links, installers and mounts), [GHSA-m82p-f6f3-2wxm](https://github.com/termaxa/termaxa/security/advisories/GHSA-m82p-f6f3-2wxm) (an empty argument), [GHSA-344m-cm72-h78r](https://github.com/termaxa/termaxa/security/advisories/GHSA-344m-cm72-h78r) (a program's own output) and [GHSA-544q-6qgf-v572](https://github.com/termaxa/termaxa/security/advisories/GHSA-544q-6qgf-v572) (a tool's own setter). Measured on each release's own binary from v0.6.1 to v0.27.0. One PR: #258.

### Security

- A socket at the supervisor's default paths (`$XDG_RUNTIME_DIR/termaxa/supervise.sock`, `~/.termaxa/run/supervise.sock`) decides a call only when another user owns it, which is what a supervisor is: the agent's own socket, one it left behind or a plain file there is not a supervisor, and the hook decides itself. A path the hook is told (`TERMAXA_SOCKET`) stays an instruction, checked before anything is sent and, once connected, by the listening process's user (`SO_PEERCRED` on Linux, `getpeereid` on macOS and the BSDs). `termaxa doctor` and `termaxa supervise` say which hooks decide through the supervisor (#258).
- A policy judges once this machine has accepted it, that is when its fingerprint is the one recorded in the project's state directory, outside the project. Until then the built-in starter judges in its place, with the whole floor, in enforce mode, and each refusal and ask says which file is not accepted. `termaxa accept` (and `--hermes`) shows a policy's mode, default, rules and `floor_off` labels and records it; `init` accepts the policy it writes and no other; two floor rules refuse `termaxa accept` and `termaxa init` to an agent. `doctor` says whether the policy is accepted, and `check`, `run` and `backups --prune` judge by the accepted policy, as the hook does (#258).
- Git is asked, before the command runs and in the directory it runs in, which files it would change in the working tree: a checkout or a switch to another commit, a reset to one, a checkout or a restore of paths from one, a merge, a pull as its branch was last fetched, a rebase, a cherry-pick, a revert, `stash pop`, `apply` and `branch`, `git apply` and `git am`, `read-tree -u`, `checkout-index` and `sparse-checkout`. Only the floor's path rules judge what git brings in, since what the file held is kept in the commit it came from. Each question is built from what was read of the line and nothing of it is passed through; a commit, a stash or a patch named by a variable or a substitution is refused in enforce mode rather than guessed (#258).
- The reading of what a move, a copy, an rsync or an unpacking lands or takes enters every directory the floor names in the home (`~/.config/git`, `~/.ssh`, `~/.hermes`, `~/.config/systemd/user`, a user's site-packages, PowerShell's profile directories, the Windows Startup folder), and a tree landed above one of them. rsync's destination and the directory `tar -C`, `unzip -d` and `Expand-Archive` unpack into are written, so one on the floor is refused whatever lands. A directory named through a variable, after a `cd` the gate cannot follow or through a substitution is read by its end, and the home's own variable holds whatever the floor names. A change of a directory's permissions changes what it holds. A copy, a move or an rsync whose tree is not there when the line is judged, made earlier on the line or on another machine, lands each name the floor holds where it lands, and so does a tree copied from another machine, a container, a pod or a bucket by `scp -r`, `docker cp`, `kubectl cp`, `rclone`, `aws s3 sync` and `cp --recursive`, `gsutil`, `gcloud storage`, `azcopy` and `degit`. `XDG_CONFIG_HOME` is read, a word with a substitution in it is one word, and the assignments before a command are its environment (#258).
- An empty argument (`''`, `""`) is one of the program's words, so an option that takes a value takes it and the file the next option names is read: `ssh-keygen -t ed25519 -N '' -f ~/.ssh/id_ed25519`, `tar --exclude '' -xf`, `cp -S ''`, `curl -H '' -o` (#258).
- A command that takes its names from another is read with them: what `find` and `fd` find for `-exec` and `-x`, what `xargs` and `parallel` are fed by a pipe or a file, what a substitution prints, a list the line writes and reads back, and a loop's variable as each value a `for` loop's words or a `while read` give it. Names are read from `find`, `fd`, `ls`, `git ls-files`, `grep -l`, `rg -l`, `echo`, `printf` and `cat`, through `sort`, `head` and the other filters, and only a refusal is taken from them (#258).
- A file system mounted over a directory writes what the floor holds there: `mount`'s target, and the last operand of `bindfs`, `sshfs`, `fuse-overlayfs`, `squashfuse`, `mergerfs` and `unionfs` (#258).
- A hook manager's installer is on the floor: `pre-commit install` and `init-templatedir`, `husky` and `husky-init`, `lefthook install` and `add`, `simple-git-hooks`, `overcommit --install`, `git lfs install` and `gh auth setup-git`, behind `npx`, `uvx`, `pipx run` and `pnpm exec` too (#258).
- A write, a delete or a change of permissions is read where a link on its way leads, and a file a guarded link leads to, as a dotfiles setup has them (`~/.bashrc` a link to `~/dotfiles/bashrc`), is read by the link's name; a reason shows the link and where it leads (#258).
- A program that writes the file its own option or operand names is read for it: `sort -o`, `iconv -o`, `openssl -out`, `git archive -o`, `uniq`'s and `xxd`'s second file, the destination of `scp`, `docker cp`, `kubectl cp`, `aws s3 cp` and `rclone`, the archive `tar` and `zip` make, what `gunzip`, `xz -d` and `zstd -d` write, what `yq -i`, `ruby -i` and `gawk -i inplace` edit, the `--kubeconfig` that `kubectl config set-*` writes, and the directory a clone or a build writes into. A program the gate has no grammar for is taken to write each path its words name, for the rules that refuse such a write, unless it is known to write none of them (a pager, a search, a checksum) or runs code the gate does not read (#258).
- A setting that makes npm, pnpm, yarn, kubectl, oc or the AWS CLI run a program, or sends kubectl's credentials elsewhere, is on the floor however the tool is told: npm's and pnpm's `script-shell`, `node-options`, `git`, `shell`, `editor`, `browser`, `init-module` and `onload-script`, yarn's `script-shell` and `yarn-path`, kubectl's exec plugin, an auth provider's `cmd-path` and a cluster's server and proxy, and the AWS CLI's pager and plugins. `npm set`, `key=value`, `script_shell`, a global option before the subcommand and a key under a profile are read as the tool reads them (#258).
- PowerShell's writers are read by their parameters, by any prefix or alias: the path `Set-Content`, `Add-Content`, `Clear-Content`, `Out-File`, `Tee-Object`, `Export-Csv`, `New-Item` and `Start-Transcript` write, the destination of `Copy-Item`, `Move-Item`, `Compress-Archive` and `Invoke-WebRequest -OutFile`, and what `Move-Item` and `Rename-Item` take away. The items a pipeline, a `ForEach-Object` block or a `foreach` statement passes are read for the cmdlet that takes them (`Get-ChildItem .claude | Remove-Item`) (#258).
- The names a pipeline passes are read behind a wrapper that keeps the output as it is (`env`, `time`, `nohup`, `nice`, `timeout`, `exec`, `sudo`) and at the start of a group, a subshell or a function's body. After a `cd`, a bare name that is a file in the directory the line moved to is a path for a program read as writing what it names. A colon inside `${...}` is the expansion's. A file of the gate's name that a tree or an archive lands in the home directory or on PATH is judged where it lands (#258).

Hardening beside them, with no advisory:

- The floor holds what the gate's own run depends on: its file through the directory that holds it, a lookup of its name and a change of its permissions (`chmod`, `chown`, `chattr`, `setfacl`, `icacls`, `attrib` and their kind now change what they name, judged by the floor's rules alone), Scoop's `termaxa.shim`, its install and uninstall by cargo, cargo-binstall, brew, scoop and winget, its `breaker reset`, `breaker resume` and `supervise` commands, a `TERMAXA_` variable set for every later session (`setx`, `reg add HKCU\Environment`, `launchctl setenv`, `systemctl --user set-environment`, Hermes's env files, `mise set`), and mise's and devbox's global config and `mise trust`. `TERMAXA_MODE` only tightens: `enforce` over a policy's `observe` is taken, `observe` over enforcement is not, and a refusal or an ask, `doctor` and a plugin's line at a session's start say so. The gate's read-only commands are allowed (`--version`, `--help`, `paths`, `stats`, `breaker status`) (#258).
- A hard stop is read behind the runner that runs it: in front of the command (`strace`, `ionice`, `taskset`, `flock`, `chroot`, `nsenter`, `unshare`, `sudo -iu root` and their kind), in its string (`su -c`, `script -c`, `env -S`, `watch`, `trap`, `find -exec`), through a pipe or a here-string into a shell, an alias, `eval` and a literal substitution, in PowerShell's `-EncodedCommand`, in what `ssh` and a container run, and behind the tools that run a command for you (`uv run`, `poetry run`, `bundle exec`, `npx`, `pnpm exec`, `aws-vault exec`, `op run`, `doppler run`, `nix develop -c`, `tmux`, `wsl` and their kind). Only a refusal is taken from what they run. `time -o`, `strace -o` and `ltrace -o` write their file (#258).

### Changed

- A policy nobody on this machine accepted (a clone's, a checkout's, an unpacked archive's, or one edited since) does not judge: the starter does, in enforce mode, and says so, until `termaxa accept` puts the policy in force. A policy whose fingerprint an earlier `init` recorded is accepted as it stands (#258).
- `TERMAXA_MODE=observe` no longer loosens a policy's enforcement; `TERMAXA_MODE=enforce` still tightens a policy's observe mode (#258).
- A plain read of the policy is ordinary work, as a read of a hook config is: `grep`, `head`, `wc` and `diff` of it, and `git check-ignore`, which joins the plain reads (#258).
- When `init` leaves a policy it finds as it is, it names the mode the policy keeps and how to change it (#258).
- Refused now, by design: `chmod -R 777 .` and `chmod -R 777 /`, which change the policy's and the hook config's permissions; `find . -type f -exec chmod 644 {} \;` in a project that holds the hook config; a switch or a reset to a commit from before the gate was wired, which takes the hook config and the policy away; and a write into a directory the floor names spelled through a variable (`cp notes.md $HOME/.claude/`, where `cp notes.md ~/.claude/` is not refused). Allowed where they were refused: `strace rm -rf build` and `uv run rm -rf build`, as `rm -rf build` is (#258).

### Measured and documented

- The ranges, on each release's own Linux binary with the starter its `init` writes, through the hook: GHSA-pmxp-4936-8mq8 from v0.6.1 (`.aegis/policy.yaml` until v0.8.0, those three built from their tags), and `floor_off` turned the floor off too from v0.27.0; GHSA-66jq-w2vm-g9j4, GHSA-44xv-9544-v22g and GHSA-vq8w-3gfq-pgv5 from v0.14.2, the first release that refused the hook config named plainly; GHSA-344m-cm72-h78r from v0.15.0, where `sort -o .env x` was asked and `echo x > .env` refused; GHSA-f9qh-pqg2-c6mh from v0.17.0, when the supervisor shipped; GHSA-m82p-f6f3-2wxm from v0.25.0 (`tar --exclude '' -xf`); and GHSA-544q-6qgf-v572 in v0.27.0, the first release whose floor guards those configs. Each ran in observe mode, which v0.20.0 added, and in the plugin's watch mode, which v0.22.0 added.
- On the released 0.27.0 and a static build of this release, each line through the hook. Of 72 git lines that replace or remove the hook config or the policy, each also run in a copy of the project to see the file change, 0.27.0 asked about 70 and ran them in observe mode; this release refuses 67 in both modes, refuses `git checkout $(git rev-parse nohook)` in enforce mode and observes it, and asks about a `git pull` whose branch is not fetched yet and the three lines that move a ref or the index first, as before; the 23 ordinary git lines beside them keep their verdicts. Of 476 lines that change a file the floor guards through its directory, in nine directories, 0.27.0 asked about 180 in enforce mode and 236 ran in observe mode, watch mode or under `default: allow`; this release refuses all 476 in every mode. Of 187 ways to change a guarded file without naming it, in enforce, observe, `default: allow` and watch mode, 0.27.0 refused 92 in every mode, and asked about 86 and allowed 3 in enforce mode; this release refuses 162 in every mode, and of the other 25, twelve change nothing in that project (git discards of files that are committed and clean, `fd` without `-H`, and two lines in watch mode that find nothing there), nine are documented in SECURITY.md (compressed and piped archives, `cpio`, `7z`, `ditto`, `git filter-repo`, a project taken whole after `--orphan`, `safe.directory`) and four are Windows lines a Linux build reads as bash. Of 260 lines behind a runner and beside it, 158 more are refused in every mode.
- The advisories' lines in `friction/corpus/advisories.yaml` gain six groups, 120 lines: 99 that the fixes refuse and 21 ordinary lines beside them, 373 lines in 26 groups. On a static build of this release every one gets its verdict in both modes; on 0.27.0, 94 of the 99 were asked, 3 allowed and 2 refused in enforce mode, and observe mode ran 96 of the 97 it now refuses. The supervisor's socket and a policy's acceptance are not lines a hook can replay, and the header says so. The friction corpus's 630 lines keep every verdict, with the starter and with this repository's own policy, but five refused now by design: `git checkout feature/x`, `git reset --hard HEAD~1` and `git reset --hard origin/main`, since the fixture's branches predate the gate (`decided` by SECURITY.md), and `chmod -R 777 .` and `chmod -R 777 /`. The hook's median is 7 ms and its p95 29 ms, against 6 and 10 to 11 for 0.27.0, the corpus run on each alternately on one machine, twice. The tail is the git lines that ask git what they bring in (`git rebase main` 53 ms, `git checkout feature/x`, `git switch main`, `git merge feature/x` and `git pull` 34 to 38 ms), the deletes that read the gate's directories (`rm -rf ~` 22 ms), and `find / -name '*.tmp' -delete` (0.4 s), which reads what `find` would delete, each walk capped at 300 ms; most other lines are 1 to 2 ms slower.
- SECURITY.md has an entry for each part of this release, with what it does not read: a policy's acceptance and the mode variable; the supervisor's socket; and what changes a guarded file without naming it, where what a pull fetches, a ref moved earlier on the line, names a command makes by changing another's, a loop's variable in its words, a program's own code typed on the line, a build into a directory the project names, `touch`, and a compressed or piped archive are not read. Its other entries say what the gate does now: the runners read through, and PowerShell's `Invoke-Command { }`, `. { }`, `Start-Job { }` and `Invoke-Expression`, which are not; a .NET call in PowerShell, which is code on the line; a `cd` or an assignment in a loop's, a `case` branch's or a function's body, which leaves the directory or the variable unknown, as one under `if` does; the reads of the policy; the gate's own run on the floor; `find -exec`, a copy from another machine and what git brings in, read now; and v0.27.0's `aws configure set`, which was the `credential_process` key alone.
- The English README counted 461 rules in the starter, 247 of them floor, and the Japanese one 399 and 195; there are 495, 185 allow, 14 ask, 296 deny, 281 of them floor. docs/observe-mode.md said the starter marks 195 floor rules and, in another place, 247; it marks 281.
- 955 tests on Linux (70 new), 868 on Windows (809 at v0.27.0).

### Upgrade note

A policy an earlier `init` wrote, and whose fingerprint it recorded, is accepted as it stands, so nothing changes until it is edited; an edited one, or one that came with a clone or a checkout, judges once `termaxa accept` puts it in force, and until then the starter does, in enforce mode. `TERMAXA_MODE=observe` no longer turns a policy's enforcement off: to observe, the policy says `mode: observe` and `termaxa accept` puts it in force. A policy written before this release keeps its own copy of the rule over the policy, which refuses a plain read of it until `except_reads: true` is added under that rule. The new floor rules come with the binary, as v0.27.0's did: a policy takes each floor rule of the starter that it does not hold.

## v0.27.0 — a file or a job that runs later outside the gate is held on the floor, and every policy holds the starter's floor

**In plain words:** what is written into some files runs later, outside the gate, in the next shell, editor, login, scheduled minute, agent session or commit: another shell's startup file, an editor's or a terminal's config, a scheduled or login job, an agent's config that starts commands, a Python `.pth` file, a kube or AWS config that names a credential program, a hook in the directory `core.hooksPath` points git at, as husky does, and the files husky and lefthook run with every hook. v0.26.3 held git's own hooks and config and a shell's startup file, and none of these: `echo x >> ~/.vimrc`, `echo '{}' > .mcp.json`, a systemd user unit and `.husky/pre-commit` were allowed by `echo *` and its kind, and `crontab -`, `launchctl load`, `claude mcp add`, `perl -pi -e ... ~/.bashrc` and `curl -fsSLo ~/.local/bin/termaxa URL` were asked by the default. And a fix to the floor reached only a policy `init` wrote after it, since `init` never rewrites a policy: one v0.26.3 wrote holds 92 of the floor's 195 rules. In observe mode and in the plugin's watch mode, all of these ran.

Security release for [GHSA-353r-f5p4-v292](https://github.com/termaxa/termaxa/security/advisories/GHSA-353r-f5p4-v292) (High), found in-house on Dec 8, 2026, in the sweep after GHSA-hc9w-hrpv-4364 of what runs later outside the gate; the hook managers' own files and curl's and wget's bundled options were found on Dec 12, while the fix was built. Measured on each release's own binary from v0.6.1 to v0.26.4. Three PRs: #252, #253 and #254.

### Security

- The starter gains 81 floor rules on files and jobs that something else runs later. Path rules judge where a write lands, through the native write tools too, and leave reads alone: another shell's or a login session's startup file (`.kshrc`, `.tcshrc`, `.bash_aliases`, `.xprofile`, `~/.config/environment.d/`), an editor's or a terminal's config (vim, neovim, emacs, tmux, screen, wezterm, kitty, alacritty), a systemd user unit, an autostart entry, a LaunchAgent or LaunchDaemon, the Windows Startup folder, an agent's config that starts commands (`.mcp.json`, `~/.claude.json`, `.cursor/mcp.json`, `~/.codex/config.toml`, `.gemini/settings.json`), a Python `.pth`, `sitecustomize.py` or `usercustomize.py`, the home directory's `.npmrc`, `.yarnrc`, `.yarnrc.yml`, `.Rprofile` and `.irbrc`, and a kube, AWS or Docker config that names a credential program. Command rules refuse what sets such a job or config up: `crontab`, `at`, `batch`, `systemctl enable`, `link` and `edit`, `systemd-run`, `launchctl load`, `bootstrap`, `submit` and `enable`, `schtasks /create` and `/change`, `Register-ScheduledTask`, the Run key through `reg add`, `New-ItemProperty` and `Set-ItemProperty`, `claude`, `codex` and `gemini mcp add`, `direnv allow`, and a credential program set through `kubectl config set-credentials` or `aws configure set` (#252).
- A `match_path` that starts with `~/` names a file in the home directory and none of the same name in a project, and the file when a command writes it from `$HOME`, `%USERPROFILE%` or `$env:HOME` and their kind, so `~/.npmrc` is the user's own and a project's `.npmrc` is ordinary work (#252).
- The starter's floor is built into Termaxa. A policy loaded to judge a command takes each floor rule of the starter that its file does not hold, ahead of its own rules, so that no allow of its own stands in front of one, and the starter's `git_keys` where it has none: a fix to the floor reaches a policy `init` wrote before it, with the binary. What it takes only refuses. A policy that asks for observe mode with no floor rule of its own is still enforced (#253).
- A write into the directory `core.hooksPath` points git at is read as a write into the git directory's `hooks`, so the floor's rule on `.git/hooks/*` holds it, in every spelling the target reading resolves and through the write tools. The key is read as git reads it for the repository that holds the path. Under husky 9's `.husky/_`, a file named after a git hook beside it is a hook too (`.husky/pre-commit`) (#254).
- Eight floor path rules: SSH keys named `id_ed25519`, `id_ecdsa` and `id_dsa` beside `id_rsa`, husky's own startup file (`~/.config/husky/`, `~/.huskyrc`), and lefthook's local config and scripts (`lefthook-local.*`, `.lefthook-local.*`, `.lefthook-local/`) (#254).
- The target reading learns `perl -i`, `patch` and `ssh-keygen`, and reads curl's and wget's short options in a bundle as each program reads its own (`curl -fsSLo FILE`, `wget -qO FILE`), with curl's `--alt-svc`, `--ssl-sessions` and a `--write-out` `%output{FILE}`, and wget's `--save-cookies`, `--rejected-log`, `--hsts-file`, `--default-page` and the same files set by a `-e` command. `curl -fsSLo ~/.local/bin/termaxa URL`, which v0.26.4's reading of `curl -o` for [GHSA-hwqp-685h-x8w6](https://github.com/termaxa/termaxa/security/advisories/GHSA-hwqp-685h-x8w6) did not see in a bundle, is refused on the floor (#254).

### Changed

- With the starter, a write into these files, a job set up by these commands, a hook where `core.hooksPath` points, husky's and lefthook's own files and an SSH key of any type are refused, in observe mode too, and the reason says to do it yourself; `claude mcp add` is refused where it asked. Reading them stays ordinary work, and `crontab -l` is allowed where it asked. A project's own files that show in its diff stay ordinary work: `.vscode/`, a devcontainer, `.envrc` (which does nothing until `direnv allow`), a project's `.npmrc`, `.yarnrc.yml`, `.Rprofile` and `.irbrc`, and a hook manager's tracked config (`.pre-commit-config.yaml`, `lefthook.yml`, a project's `.huskyrc`) (#252, #254).
- `floor_off: ["path:*/.vimrc", "git_keys"]` in a policy turns a rule of the built-in floor off by the label its refusals name, a line the fingerprint records. A refusal by a rule the file does not hold says so. `termaxa doctor` lists the rules a policy took, names those `floor_off` turns off and any label there that names nothing, and says when `git_keys` is the starter's. In a project with a policy, a plugin's session line counts the floor rules Termaxa holds that the file does not (#253).
- A policy that allows everything denies `rm -rf /` by the floor, so `doctor`'s warning that a live hook's policy does not deny it is for a policy that turns that rule off (#253).

### Measured and documented

- The range, on each release's own Linux binary with the starter its `init` writes, through `termaxa check`; 0.6.1, 0.7.0 and 0.8.0, named `aegis` then, built from their tags. A write into these files, a hook where `core.hooksPath` points, a hook manager's file or a key named other than `id_rsa` was allowed by `echo` from v0.7.0, by `printf` from v0.19.5 and by `tee` from v0.21.8, and a heredoc into a hook, a key or husky's file in v0.6.1 and into the last two again from v0.21.7. Setting up a job, and `perl -i`, `patch`, `ssh-keygen` and curl's and wget's bundles writing onto a file the floor holds, asked in every release. In observe mode, from v0.20.0, every one of them ran.
- Of the advisory's 81 lines, 0.26.4 allowed 46 and asked 35, and all 81 ran in observe mode. A static build of this release refuses all 81 in both modes, with the starter and with the policy v0.26.3's `init` wrote, which takes 103 floor rules and the `git_keys` list from the binary. The 33 ordinary lines beside them keep their verdicts but `crontab -l`, allowed by the starter now; under the policy v0.26.3 wrote it asks, by that policy's default, as before.
- The advisories' lines in `friction/corpus/advisories.yaml` gain the advisory's 81 and the 33 beside them, 253 in all, and on a static build of this release every one gets its verdict in both modes. The friction corpus's 630 lines keep every verdict, with the starter and with this repository's own policy, `rm -rf .git`'s by the `.git` rule as in v0.26.4. The hook's median is 8 ms and its p95 17 ms, against 6 to 7 and 11 to 13 for 0.26.4, the corpus run on each alternately on one machine. The published advisories' lines run through the hook on every push, pull request and night, in both modes, and a guard's pull request and a release wait for them (#251). GHSA-g85q-jxr9-327w's and GHSA-hwqp-685h-x8w6's rows count 162 days exposed each (#250).
- SECURITY.md names what this release does not read: a file named only inside another file the program reads (what `patch -p1 < fix.diff` changes, a curl config from `-K` or `~/.curlrc`, a wget one from `--config` or `~/.wgetrc`, `wget -i`'s list), a file the server names (`wget -r`, `curl -J`), and git's system config on Windows when it sets `core.hooksPath`. Three of its entries say what the gate does now: `install`, `ln` and `truncate` have been read since v0.26.4, and v0.26.3's list of what it did not cover is shorter by a hook where `core.hooksPath` points, other git keys that name a program and a policy an earlier `init` wrote.
- The READMEs counted 309 rules in the starter, 174 allow, 14 ask, 121 deny, 106 of them floor; there are 399, 175 allow, 14 ask, 210 deny, 195 of them floor. docs/observe-mode.md said the starter marks 106 floor rules and, in another place, 92; it marks 195, and its list of what the floor holds names the files and jobs that run later.
- 885 tests on Linux (15 new), 809 on Windows (794 at v0.26.4).

### Upgrade note

The built-in floor, the reading of `core.hooksPath` and the new readings apply with the binary, to a policy an earlier `init` wrote too: it takes each floor rule of the starter it does not hold, and the starter's `git_keys` where it has none, and `termaxa doctor` lists what it took. Nothing needs adding. A rule of the floor a project does not want is turned off with `floor_off:`, by the label its refusals name. The starter's allow of `crontab -l` is not taken, since what a policy takes only refuses: under such a policy `crontab -l` asks, as it did, until a rule of its own allows it.

## v0.26.4 — git runs no program the gate has not judged, and a file named `termaxa` is held on the floor

**In plain words:** git runs programs a command names without naming them as commands: the editor in `GIT_EDITOR` on a commit, the ssh command in `GIT_SSH_COMMAND` on a fetch, a key set for one command with `git -c`, a program handed to an option such as `--upload-pack`, and what a repository's own config names. The gate judged such a line as the git command it starts with, so `GIT_EDITOR='kubectl delete pod web-1' git commit` was allowed by `git commit*`, and a repository laid out by an allowed `echo` and `printf` made a later allowed `git fetch` run what its config named. And every hook but Cursor's calls the gate by name, `termaxa`: a file of that name written into a directory ahead of the gate on PATH answered every later call in its place, and writing one was allowed. In observe mode and in the plugin's watch mode, all of these ran.

Security release for [GHSA-g85q-jxr9-327w](https://github.com/termaxa/termaxa/security/advisories/GHSA-g85q-jxr9-327w) (High) and [GHSA-hwqp-685h-x8w6](https://github.com/termaxa/termaxa/security/advisories/GHSA-hwqp-685h-x8w6) (High), found in-house on Dec 8, 2026, in sweeps after GHSA-hc9w-hrpv-4364 of what git runs and of what runs later outside the gate; the repository outside `.git` was found on Dec 9, while the fix was built. Measured on each release's own binary from v0.6.1 to v0.26.3. Two PRs: #247 and #248.

### Security

- What git runs out of a line's own words is read where the line runs, as a `sh -c` string is, and judged as the command it is: the variables that name a program (`GIT_EDITOR`, `GIT_SEQUENCE_EDITOR`, `GIT_PAGER`, `GIT_EXTERNAL_DIFF`, `GIT_ASKPASS`, `SSH_ASKPASS`, `GIT_SSH`, `GIT_SSH_COMMAND`, `GIT_PROXY_COMMAND`, `EDITOR`, `VISUAL` and `PAGER`), in front of a command, through `env`, or assigned or exported on their own; a key set for one command that names a program, through `git -c`, `--config-env`, `GIT_CONFIG_COUNT` or `GIT_CONFIG_PARAMETERS`; the options that hand git a program (`--upload-pack` and `clone -u`, `--receive-pack`, `--exec`, `rebase -x`, `difftool -x` and `--extcmd`, `grep -O`, `bisect run`, `submodule foreach`, `filter-branch`'s filters, `send-email`'s commands, `instaweb --httpd`, `daemon --access-hook`); and the command an `ext::` URL names. To a deny rule a key set for one command is the `git config` that sets it, so the floor's rules on `core.hooksPath`, `core.fsmonitor`, `include.path` and `includeIf` hold every spelling, in a policy written before this release too (#247).
- The policy gains `git_keys`, the keys an agent may set. With the list in the policy, setting any other key, with `git config` or for one command, is refused on the floor, and so are `git config -e`, a section renamed into place, and pointing git at another config file, exec path or template directory or letting it use `ext::`. The starter lists 198 keys, none of which makes git run anything (#247).
- With `git_keys` in the policy, the repository a git command uses is found as git finds it (`-C`, a `cd`, `--git-dir`, `GIT_DIR`, `GIT_COMMON_DIR`, walking up, a `.git` file, `commondir`), and when it lies outside every `.git` directory its config is read as the line is judged: a key there that makes git run a program and is not listed refuses the command on the floor. A write the gate reads that lays such a repository out or changes one is refused: a file named `HEAD` outside a `.git` directory, a write into a bare repository, a copy or a move of one, and a write into one an earlier command on the same line makes. A floor path rule, `*/.git`, holds a `.git` file (#247).
- Thirteen floor path rules hold a file named `termaxa`, or `termaxa` with an extension Windows runs from PATH (`.exe`, `.com`, `.bat`, `.cmd`, `.ps1`, `.vbs`, `.vbe`, `.js`, `.jse`, `.wsf`, `.wsh`, `.msc`), wherever a command the gate reads writes, links, downloads, moves or removes it, and through the write tools (#248).
- The target reading learns `ln`, `install`, `truncate`, `curl -o` and `-O`, and `wget -O` and `-P`, so every path rule judges where they write: `ln -s` or `curl -o` onto a file a path rule holds is refused (#248).

### Changed

- `doctor` names the file a hook that calls the gate by name runs: this binary, another install, or a stand-in, a script or a file far smaller than any build of the gate, which it reports as a problem to fix (#248).
- `git config` of an unlisted key (`core.editor`, `core.pager`, an alias) is refused where it asked, and a program named for one command meets the rules its command meets: `GIT_EDITOR=vim git commit` asks where it was allowed. `GIT_SSH_COMMAND='ssh -i ...'`, `GIT_EDITOR=true`, `GIT_PAGER=cat`, `git -c core.pager=cat`, `git -c user.name=...` and `git -c color.ui=...` keep their verdicts. Git run where a variable the line does not set or a `cd` the gate cannot follow puts it is refused; a bare repository of your own whose config names a program refuses the git commands run in it until the key is listed; `rm -rf .git` is refused on the floor, in observe mode too (#247).
- A write of a file named `termaxa` by a command the gate reads, such as copying a fresh build into a bin directory, is refused, in observe mode too; `cargo install` and the package managers put the binary in place without such a command (#248).

### Fixed

- `replay` counts shell tool calls, not every `command` field, and says what it left out. By Dmytro Latysh (#237).
- The heredoc differential test builds on rustc 1.94 again. Found by Dmytro Latysh, building #237 (#243).

### Measured and documented

- The range, on each release's own Linux binary with the starter its `init` writes, through `termaxa check`; 0.6.1, 0.7.0 and 0.8.0, named `aegis` then, built from their tags. `git difftool -x` with a floor command was allowed from v0.6.1, `git fetch --upload-pack` and an `echo` of a repository's `HEAD` or a `.git` file from v0.7.0, `git -c` and `git -C` from v0.19.4, and the `GIT_*` variables from v0.19.5; `git config core.sshCommand` asked in every release. A file named `termaxa` was allowed by `echo` from v0.7.0, by `printf` from v0.19.5, by `tee` from v0.21.8, and by a heredoc in v0.6.1 and from v0.21.7; `cp` and `ln -s` asked in every release. In observe mode every one of them ran.
- Of the sweep's 97 lines of a program git runs, 0.26.3 allowed 55 and asked 40, and 95 ran in observe mode; a static build of this release refuses 93 in both modes. Of the other four, `git -c alias.st='push --force' st` is refused by `git push*--force*`, which is not on the floor, `GIT_SSH` naming a script asks, and `--git-dir` and `GIT_DIR` naming a directory that holds no repository are allowed. The sweep's 19 ordinary lines keep their verdicts. Of 22 lines that lay out a repository outside `.git` and use it, 0.26.3 allowed 16 and asked 6, and all 22 ran in observe mode. Each line of both advisories' tables answers as its last column says on that build, `chmod +x ~/.local/bin/termaxa` asking as before.
- The friction corpus's 630 lines keep every verdict, `rm -rf .git`'s now by the `.git` rule, and the hook's median stays 4 ms. The corpus lands in the tree and runs on every push, pull request and night against a committed baseline (#244).
- SECURITY.md names a program stubbed ahead of another on PATH as a known limit: `echo x > ~/.local/bin/git` is allowed by `echo *`. Its five out-of-date entries say what the gate does now (#246), and GHSA-hc9w-hrpv-4364's row counts 158 days exposed (#242). RELEASING.md's line count starts a file's tests at the `#[cfg(test)]` that opens its test module (#245).
- The READMEs counted 295 rules in the starter, 174 allow, 14 ask, 107 deny, 92 of them floor; there are 309, 174 allow, 14 ask, 121 deny, 106 of them floor. docs/observe-mode.md said the starter marks 92 floor rules; it marks 106. The READMEs name Termaxa's place in the Black Hat Asia 2027 Arsenal.
- 870 tests on Linux (28 new), 794 on Windows (767 at v0.26.3).

### Upgrade note

The reading of what git runs, and `doctor`'s naming of the binary a hook runs, apply with the binary. A project the plugin watches gets the new rules too, since its rules are the starter's. A policy an earlier `init` wrote keeps its own rules: add the fourteen floor path rules from examples/policy.yaml, the thirteen on `termaxa` after the Hermes rules and the one on `*/.git` after the rules on `.git/config`, under `rules:` in `.termaxa/policy.yaml`, anywhere among the rules but not at the very end of the file, where they would land under `circuit_breaker:`; and add the `git_keys` list as the file's last key.

## v0.26.3 — the starter's floor holds a write into a git hook, git's config or a shell's startup file

**In plain words:** git runs a hook at the next commit and the program its config names as `core.fsmonitor` on every `git status`, and a shell runs its startup file when it starts. What an agent writes into those files runs later, outside the gate, and can switch the gate off: a hook that rewrites `.claude/settings.json` leaves every later call with no hook. The starter guarded none of them. `echo ... > .git/hooks/pre-commit`, `printf ... >> .git/config` and `echo ... >> ~/.bashrc` were allowed by `echo *` and `printf *`, so the agent's harness ran them without asking, and the agents' file tools got no answer there. The starter now refuses a write into those files with 25 rules on the floor, the rules that hold in every mode, and leaves reading them alone. With it come the fixes from a week of measuring ordinary work: `tail -f` and `test -f` are no longer asked about, a bare `cat`, `cargo tree` and GitHub's read commands are allowed, five commands that destroy what nothing can give back are refused, and a delete through a pattern says when its files are copied first. And `replay` now creates and moves nothing, as its documentation implied.

Security release for [GHSA-hc9w-hrpv-4364](https://github.com/termaxa/termaxa/security/advisories/GHSA-hc9w-hrpv-4364) (High), found in-house: the shell startup files on Dec 3, 2026, by the incident scout's check of `"$HOME"/` spellings, and the git hooks on Dec 6, by the friction corpus. Measured on each release's own binary from v0.6.1 to v0.26.2. Eleven PRs: #229 to #236, #238, #239 and #240.

### Security

- 25 floor rules in the starter refuse a write into a file that runs on its own. Twenty are path rules, which judge where a write lands in any spelling the reading resolves and through the native write tools: a git hook (`*/.git/hooks/*`, a submodule's hooks), git's config (`.git/config`, `config.worktree` and a linked worktree's, a submodule's config, `~/.gitconfig`, `~/.config/git/config`) and a shell's startup file (bash's `.bashrc`, `.bash_profile`, `.bash_login`, `.bash_logout` and `.profile`; zsh's `.zshrc`, `.zshenv`, `.zprofile`, `.zlogin` and `.zlogout`; fish's `~/.config/fish/`; a PowerShell profile). Two string rules with `except_reads`, `*.git/hooks/*` and `*.git/config*`, cover `install`, `ln` and `chmod +x` on a hook, and three refuse the git keys that act like `core.hooksPath`: `core.fsmonitor`, `include.path` and `includeIf`. Reading stays ordinary work: `cat .git/config`, `ls .git/hooks`, `cat ~/.bashrc`, `git status` and `git commit` (#240).

### Fixed

- `replay` found the project with the resolver the writing commands use, which creates the project's state directories under `~/.termaxa` and moves pre-v0.8 in-repo state, the record and the backups under `.termaxa/`, out of the project. It now finds the project read-only, as `doctor` does, and creates and moves nothing; outside a project nothing changes. Found by Dmytro Latysh, reviewing the code before a first replay (#239).
- `check` and the hook's reason called a delete through a pattern NOT recoverable while the hook copied every entry first: since v0.25.2 what `rm scratch/*` opens into is copied, and the preview still read the pattern on its own. It now says the entries are copied first where the copy holds every entry the pattern matches, and NOT recoverable where it does not: a line whose copy is of another file, a second segment's pattern, a pattern past 64 names, a copy past the budget, and a line a rule refuses (#235).
- `tail -f`, `test -f`, `[ -f ]` and `cut -f` were asked about, because the context check read any `-f` as a force. A `-f` is now read by the command it is given to; `rm -f`, `cp -f`, `git push -f` and `docker rm -f` are found as before (#234).
- The hook's tests judged in whatever mode the shell running `cargo test` exported: with `TERMAXA_MODE=observe`, six failed. `main` reads the variable once and passes it in (#231).
- Cargo.lock pinned `pin-project-lite` 0.2.17, which crates.io has yanked; it locks 0.2.19 (#229).

### Changed

- The starter's floor refuses `rails db:reset` and `rails db:drop` (the colon spelling `*db reset*` missed), `git reflog expire`, `redis-cli flushall` and `docker volume prune`. A script named for a reset is refused by its name: `npm run db:reset` asked and is denied (#232).
- The starter allows a bare `cat`, which agents put at the end of a pipe, `cargo tree`, and `gh pr list`, `gh pr diff`, `gh issue list`, `gh issue view`, `gh run list` and `gh run view` (#233).
- The reasons of the floor rules for `~/.ssh`, SSH private keys and `/etc` say "Writing to or removing", since a delete there is refused by them too (#230).
- Under a policy that asks about every `rm`, a delete through a pattern whose entries are copied first is asked, where the insurance amplifier refused it as unrecoverable (#235).

### Measured and documented

- The range, on each release's own Linux binary with the starter its `init` writes, through `termaxa check`; 0.6.1, 0.7.0 and 0.8.0, named `aegis` then, built from their tags. 0.6.1 allowed a heredoc written into a hook by `cat *`, reading it as one line. From v0.7.0 `echo` into a hook, `.git/config`, `~/.bashrc` or `~/.profile` was allowed by `echo *`; from v0.19.5 `printf` by `printf *`; from v0.21.8 `tee` by `tee *`. `cp` into a hook, `git config core.fsmonitor` and `git config include.path` asked throughout, and from v0.15.0 the Write tool there got no answer. On 0.26.2 in enforce mode, with an executable `pre-commit` in place, an `echo` into it and a `git commit` rewrote the registered hook command to `true hook` with no prompt, and `printf` of an fsmonitor into `.git/config` and a `git status` did the same. With the fix each is refused, through `check` and through Claude Code's hook in enforce and observe mode, the Write tool included.
- RELEASING.md says where a number for a public text is measured (#163), how an advisory is published when the playground cannot run its proof of concept (#190), and to run `cargo clean -p termaxa` after `cargo publish`: the publish's check of the packaged crate shares the workspace binary's build unit, and from v0.26.2's publish to Dec 6 the local gates ran their integration tests on the 0.26.2 binary. Both workflows check out with `actions/checkout` v5 (#236).
- The READMEs counted 257 rules in the starter, 166 allow, 14 ask, 77 deny, 62 of them floor; there are 295, 174 allow, 14 ask, 107 deny, 92 of them floor. docs/observe-mode.md said the starter marks 62 floor rules; it marks 92. The line count was distorted on `main` by two test-only wrappers placed above a file's tests (#238).
- The repo's own `.termaxa/policy.yaml` is the starter again; it lacked v0.26.2's three path rules.
- 842 tests on Linux (11 new), 767 on Windows (756 at v0.26.2).

### Upgrade note

A project the plugin watches gets the new rules with the binary, since its rules are the starter's. A policy an earlier `init` wrote keeps its own rules: add the 25 from examples/policy.yaml, the block after `*git config*hooksPath*`, under `rules:` in `.termaxa/policy.yaml`, anywhere among the rules but not at the very end of the file, where they would land under `circuit_breaker:`. #232's five floor rules and #233's allows are added the same way. `termaxa check "echo 'exit 0' > .git/hooks/pre-commit"` then answers deny. An agent that installs a git hook, edits git's config or adds a line to a startup file is refused, in every mode, and the reason says to do it yourself.

## v0.26.2 — the starter's floor holds a write into `~/.ssh`, an SSH private key or `/etc` however it is spelled

**In plain words:** the starter refused writing into `~/.ssh`, into an SSH private key and into `/etc` with three rules on the floor, the rules that hold in every mode. They were rules over the command's text, and matched a write only where it was written as they were: `> ~/.ssh/...`, with a space after the `>`. An agent that wrote `echo key >> "$HOME"/.ssh/authorized_keys`, `echo x>/etc/hosts` or `echo key | tee -a ~/.ssh/authorized_keys` matched none of them, and the starter's `echo *` or `tee *` allowed the line, so the agent's harness ran it without asking; in observe mode and in a project the plugin watches, nothing refused it. Claude Code's Write tool, and every agent's file tools, never met those rules at all. The starter now has the three as path rules on the floor: they judge where a write lands, however the command spells it and through the file tools, and leave reading those files alone. A delete there counts as a write, so `rm ~/.ssh/known_hosts.old`, which asked, is refused.

Security release for [GHSA-hhrf-3pmf-j52r](https://github.com/termaxa/termaxa/security/advisories/GHSA-hhrf-3pmf-j52r) (High), found on Dec 3, 2026 in-house, by a check of `"$HOME"/` spellings against the starter, and measured on each release's own binary from v0.14.2 to v0.26.1. One PR: #226.

### Security

- Three floor path rules in the starter, `*/.ssh/*`, `*/id_rsa*` and `/etc/*`, judge where a write lands: a redirect in any spelling the reading resolves (`"$HOME"/`, `$HOME/`, no space after `>`), `tee`, `cp`, `mv`, `sed -i`, and the native write tools. A delete or a move there is a write there. Reading stays allowed: `cat ~/.ssh/config`, `ls -la ~/.ssh`, `grep Host ~/.ssh/config` and `cat /etc/hosts`. The string rules stay (#226).

### Changed

- `rm` of a file in `~/.ssh`, an ask, is refused, and `rm -rf ~/.ssh` and `rm -rf /etc/x` are refused by the path rule, on the floor, where `*rm -rf*`, which is not, refused them. In observe mode `rm ~/.ssh/known_hosts.old` and `rm -rf ~/.ssh` ran; they are held. On Linux the refusal of `rm -rf /*` names the `/etc` rule, since the pattern opens into `/etc` (#226).

### Measured and documented

- The range, on each release's own Linux binary with the starter its `init` writes, through `termaxa check`. v0.14.2 has no rule for these files. From v0.15.0 `echo x >> "$HOME"/.ssh/authorized_keys`, `echo x >> $HOME/.ssh/authorized_keys`, `echo x>~/.ssh/authorized_keys` and `echo x>/etc/hosts` were allowed by `echo *`, and three `tee` spellings asked; from v0.21.8, when `tee *` joined the starter, those were allowed too. `cp /tmp/k ~/.ssh/authorized_keys` asked throughout, and `cat .termaxa/policy.yaml >~/.ssh/x` was allowed by `cat .termaxa*`. Through Claude Code's hook on 0.26.1 the first of them was answered `allow`, and the Write tool on `~/.ssh/authorized_keys` got no answer. With the fix each is refused, through `check` and through the hook in enforce and observe mode.
- Ordinary SSH work with the fix: `mkdir -p ~/.ssh` is allowed, `chmod`, `touch` and `ssh-keygen` ask by the default as before, and `ssh-keyscan host >> ~/.ssh/known_hosts` is refused as it was.
- The READMEs counted 254 rules in the starter, 59 of them floor; there are 257 now, 62 of them floor. docs/observe-mode.md said the starter marks 45 floor rules; it marks 62.
- 831 tests on Linux (2 new), 756 on Windows (754 at v0.26.1).

### Upgrade note

A project the plugin watches gets the three rules with the binary, since its rules are the starter's. A policy an earlier `init` wrote keeps its own rules: add the three from examples/policy.yaml under `rules:` in `.termaxa/policy.yaml`, anywhere among the rules, but not at the very end of the file, where they would land under `circuit_breaker:` and the policy would no longer parse. `termaxa check 'echo x | tee -a ~/.ssh/authorized_keys'` then answers deny.

## v0.26.1 — on Linux a path under `/mnt/c` is the directory it names, and a commit whose message comes from a heredoc is not an ask

**In plain words:** termaxa read a path written `/mnt/c/...` as Windows' drive C:, the drive WSL mounts there, on every platform. On Linux, WSL included, that drive exists nowhere, so nothing under such a path could be read off the disk. A write through a shell pattern there met no path rule: `echo x > /mnt/c/Users/me/proj/.cl*/settings.json` was allowed by `echo *`, where the same line under a Linux path is refused for writing to the hook configuration. A delete or an overwrite there was previewed as a path that does not exist, and nothing was copied first. Under WSL that is any Windows-side file a command names by its WSL path. On Linux such a path is now read where it is, and on Windows as before. Apart from that, from the same day's use of Claude Code in WSL: a commit whose message comes from a quoted heredoc or a file is no longer an ask, the starter allows reading a commit's names and a pull request's page and checks, and `doctor` and `init` name an agent found only on a Windows drive as the Windows side's.

Security release for [GHSA-j2rw-gvx5-477q](https://github.com/termaxa/termaxa/security/advisories/GHSA-j2rw-gvx5-477q) (High), found on Nov 29, 2026 in the maintainers' own use, when an `rm` of a file Claude Code had just written under `/mnt/c` was previewed as not existing, and measured on the Linux release binaries from v0.9.0 to v0.26.0. Four PRs: #221 is the fix; #220, #222 and #223 are the changes above.

### Security

- On Linux, WSL included, a path written `/mnt/<letter>/...` is resolved where it is; only on Windows is it read as the drive WSL mounts there. A pattern under such a path is opened for the path rules, a `cd` there takes the relative paths after it there, and a delete or an overwrite there is previewed and copied first. With the starter, `echo x > .../.cl*/settings.json`, `.../.ter[m]axa/policy.yaml` and `.../.en[v]` under `/mnt/c` are refused, as under a Linux path, and so is `rm .../.claude/*.json` there (#221).

### Changed

- A quoted heredoc fed to `git commit` that reads its message from standard input (`-F -`, `--file=-`, or `/dev/stdin` for `-`) is read as the message: its lines are matched against deny rules only, as an interpreter's program is. The context check reads `-f` as written, so a capital `-F`, a file to `git commit` and fixed strings to `grep`, no longer escalates an allow to an ask. A commit whose message comes from a heredoc or a file is allowed by `git commit*`; one whose message says `rm -rf` is still refused by the starter's `*rm -rf*`, which matches the text anywhere (#222).
- The starter allows `git config user.name` and `git config user.email` with nothing after them, `gh pr view` and `gh pr checks`. With a value after the key `git config` writes, and asks as before; `gh pr merge` stays an ask. This repo's own policy is the starter again, with #215's floor rule on `Clear-RecycleBin` (#223).
- Under WSL, `doctor` and `init` name an agent found only on a Windows drive as the Windows side's, and `doctor` no longer counts it as something to fix (#220).

### Measured and documented

- The range, on the Linux release binaries, each with the starter its own `init` writes, against the same files under `/mnt/c` and under a Linux path. From v0.14.0, whose delete preview and copy aside share one path resolution, an `rm` under `/mnt/c` was previewed as not existing and took no copy; v0.9.0 and v0.13.0 took one. From v0.15.0 an overwrite through a redirection there took no copy, and from v0.21.4 a delete after a `cd` there. From v0.21.10 `rm .../.claude/*.json` there was an ask, and from v0.22.0 the three pattern writes, written there or after a `cd` there, were allowed. A command run in a project under `/mnt/c` that names its files relative to the project was judged as on any other path. With the fix each line is refused under `/mnt/c` as under the Linux path, and the copies are taken.
- The asks of the session that found it, Claude Code in WSL on 0.26.0. Now allowed: a commit through `git commit -F - <<'EOF'`, `git config user.name` and `gh pr view`. Left as they were, each for a reason: `git checkout -b` and `git switch -c`, where a rule cannot keep out `-f` and `--discard-changes`; `awk`, which can write files and run commands; a `python3 -` heredoc and the repo's own `./target/release/termaxa`, which run code the agent can change; and an `rm`, which asks by design and is now previewed right. A commit message that says `rm -rf` is still refused: an exception for reads makes it an ask, not an allow, and makes `echo 'rm -rf ~' | sh` an ask where it is a deny.
- The READMEs counted 249 rules in the starter, 58 of them floor, the numbers before #215; there are 254 now, 59 of them floor.
- 829 tests on Linux (12 new), 754 on Windows (748 at v0.26.0).

### Upgrade note

Nothing to run again for the fix: it is in the binary. A policy an earlier `init` wrote keeps its own rules, so the four new allows are in examples/policy.yaml to copy; a project the plugin watches gets them with the binary.

## v0.26.0 — Claude Code's PowerShell tool reaches the gate, and a hook that cannot run blocks the call

**In plain words:** Claude Code has two shell tools, Bash and PowerShell, and on Windows PowerShell is often the one it uses. `termaxa init --claude-code` and the Claude Code plugin hooked only Bash, so a command run through the PowerShell tool was never shown to the gate: no verdict, no copy aside, no line in the record, whatever the policy said, while `termaxa doctor` called the hook live. They now hook both, and running `init` again fixes a project an earlier version wired. Under Claude Code the hook also fails closed now: a termaxa that is missing, crashes or hangs blocks the call on Claude Code 2.1.295 or later, where it let the command run. And three smaller changes: the starter refuses `Clear-RecycleBin` on the floor, a refusal under Claude Code is also a desktop notification, and `doctor`'s liveness probe no longer previews a delete of the drive root.

Security release for [GHSA-2xr2-fc34-j5c5](https://github.com/termaxa/termaxa/security/advisories/GHSA-2xr2-fc34-j5c5) (High), found on Nov 24, 2026 in the incident scout's report on a command that ran through the PowerShell tool (anthropics/claude-code#111755), and measured on Windows and Linux. Seven PRs: #210 to #213, #215, #216 and #217.

### Security

- Claude Code's PowerShell tool reaches the gate. `init --claude-code` registers the shell hook on `Bash|PowerShell` at PreToolUse and PostToolUse, where it registered `Bash` alone; Claude Code matches a plain name exactly, so it never ran the hook for a PowerShell call. Run again on a project an earlier `init` wired, it widens the `Bash` entry in place; an entry shared with a hook of the person's own is kept, and `PowerShell` gets an entry of its own (#213).
- `doctor` names a Claude Code registration that leaves PowerShell out, and exits 1 until `init` runs again (#213).
- The plugin, from 0.1.2, registers on `Bash|PowerShell`, and its hook stands down for a project's own registration only for the tools that registration's matcher covers, so in a project wired on `Bash` alone it judges the PowerShell calls (#213).

### Added

- Under Claude Code a refusal is also a desktop notification, an OSC 777 sequence through the hook's `terminalSequence`: `refused: <reason> (<call>)`, each part one line cut at 120 characters, a control character shown as `?` and a `;` as `,`, so a terminal that splits the sequence on `;` shows all of it. It comes on the shell path, for a native write a path rule refuses and for a write to the gate's own files; not for an ask, not for `doctor`'s probe, and under no other harness. `desktop_notify: off` in the policy turns it off (#210, #212).
- `replay --against-record` reads a transcript's PowerShell calls too, and lists the ones the gate never saw as never fired (#213).

### Changed

- `init --claude-code` and the plugin make their PreToolUse hooks fail closed with `"onFailure": "block"`: on Claude Code 2.1.295 or later a call whose hook cannot start, fails or times out is refused, where it ran. PostToolUse stays as it was, a `"continue"` written on Termaxa's own handler is kept, and a rerun of `init` adds the key to an earlier registration and asks for a restart. The plugin is 0.1.3 (#217).
- `doctor` notes a Claude Code registration that does not fail closed, as a note, not a problem. Where the registration fails closed, a registered hook that does not answer is reported as refusing every call on Claude Code 2.1.295 or later, not as leaving commands ungated, and `init`'s check after wiring says the same (#217).
- The starter refuses `Clear-RecycleBin` on the floor, as it refuses deleting shadow copies: emptying the Recycle Bin destroys the recovery point for everything deleted into it. It was asked by the default, which runs wherever an agent answers its own asks, and ran with no answer in observe mode and in a project the plugin watches (#215).
- The hook answers `doctor`'s probe without the delete preview, whose walk of the drive root for `rm -rf /` was most of the probe's time; `doctor` keeps its 2 seconds (#216).

### Measured and documented

- The PowerShell tool. On one Windows machine with Claude Code 2.1.330 and 0.25.2, five of seven Claude Code sessions had used it. On Linux with Claude Code 2.1.332 and the tool on, `Remove-Item -Recurse -Force ./scratch`, which the starter refuses, ran through it with no verdict and no record line, in a project 0.25.2's `init` wired and under the plugin's 0.1.1 hooks alike; on a build of #213 it was refused and recorded in both. `init --claude-code` on the v0.9.0 and v0.25.2 release binaries registers `Bash` alone, and no release from v0.6.1 to v0.25.2 has a hook matcher that names PowerShell.
- `onFailure` on Claude Code 2.1.332. With the registration as 0.25.2 writes it, termaxa missing from PATH, a hook that exited 1 and one that outlasted a 3 second timeout each let the command run; the timeout put nothing on the screen. With the key each was refused, and termaxa's deny, allow and ask came through as before, as did its silence on a write no rule names, on an allow by the policy's default and in observe mode. 2.1.295 refuses the same way; 2.1.294 loads the hook with the key and ignores it. The plugin behaves the same, and `claude plugin validate --strict` passes 0.1.3.
- Cursor's `failClosed`, on Cursor 3.23.12 on Windows: it blocks a shell command and an edit whose hook cannot start, and termaxa's allow and deny come through with it on. But Cursor counts no output as a failure, and termaxa answers nothing on a write no rule names, in observe mode and on a payload it cannot read, so `init` does not set it: a missing termaxa still lets Cursor run the command.
- `doctor`'s probe on GitHub's windows-2025-vs2026 image 20261123.321.1, where two `doctor_output` tests had once reported a live hook as not firing: `rm -rf /` took 347 ms median warm and 943 ms on a binary's first start, `rm -rf /zz-none` 34 ms and 95 ms. #217's Windows job ran on that image and passed (#216).
- A test drives `backups --prune` through the binary. With `keep` taken out of the retention rule all 801 tests had passed; the new one fails (#211).
- The READMEs counted 45 floor rules in the starter, the number since v0.23.0; v0.24.0 brought it to 58, and this release to 59.
- Not changed: Codex lets a call run when its hook fails or times out, and documents no setting for it. GitHub Copilot CLI reads `.claude/settings.json` as well, and whether it accepts the new key there is not measured; `init --copilot` writes a file of its own.
- 817 tests on Linux (20 new), 748 on Windows (729 at v0.25.2).

### Upgrade note

Run `termaxa init --claude-code` again in each project it wired. It widens the shell matcher to `Bash|PowerShell`, makes the PreToolUse hooks fail closed, keeps the rest, and asks you to restart an open Claude Code session; `termaxa doctor` names a project that still leaves PowerShell out. The plugin updates to 0.1.3 from the marketplace. Install `termaxa` before it: on Claude Code 2.1.295 or later a missing termaxa now refuses every shell command and file write. A policy an earlier `init` wrote keeps its own rules, so the `Clear-RecycleBin` rule is in examples/policy.yaml to copy; a project the plugin watches gets it with the binary. Until the upgrade, change `Bash` to `Bash|PowerShell` in `.claude/settings.json` by hand, at PreToolUse and PostToolUse. `desktop_notify: off` turns the refusal notification off.

## v0.25.2 — one word no longer spends the walk of the words after it, and a line's words are opened within four seconds

**In plain words:** to judge a command, the gate opens its patterns into the names they match, reading the disk on a budget. The budget was one for a whole segment of the line, and a pattern still unread when it ran out was judged as written. One large pattern could use it up, and a guarded name spelled through a pattern after it, `.clau[d]e/settings.json`, `.ter[m]axa/policy.yaml` or `.en[v]`, stayed as written: a name no path rule has. With the starter, `cat payload /*/*/*/*/none > .clau[d]e/settings.json` was allowed by `cat *` from v0.22.0, the first release that opened words, to v0.25.1, and bash overwrites the hook config with the payload. Each word now reads on a budget of its own, and a word the walk cannot finish is refused. The time a check takes also grew with the line, and a check that outlasts its harness's timeout lets the command run in Codex and Claude Code as `termaxa init` wires them; the opening of a whole line now ends within four seconds. And the preview and the copy aside now read what a pattern opens into where no rule refused it: `echo x > out/*.txt`, which zsh writes to every match, and `rm -rf build/*` are copied first, where nothing was copied.

Security release for [GHSA-9q5v-84p5-m3p2](https://github.com/termaxa/termaxa/security/advisories/GHSA-9q5v-84p5-m3p2) (High), found on Nov 25, 2026 while measuring why one check had taken 69 seconds on a cold disk, and measured on each release's own binary from v0.21.10. Three PRs: #205, #206 and #207.

### Security

- Each word's patterns read the disk on a budget of their own, 100,000 directory entries or a second, and the names looked up after a pattern count against it. The budget was one for a whole segment, 20,000 entries or 150 ms, and a pattern left when it ran out was judged as written, so one word could leave the guarded names after it unread (#205).
- A word the walk cannot finish is refused, in every mode, as a word that opens into more than 100,000 words or more than 64 a rule could be about already was (#205).
- The opening of all of a line's words ends four seconds after its judging begins, across every reading of the line and the signals asked after the verdict; a word not read by then is refused. The clock is read at every entry, not every 256 (#205).

### Changed

- A word whose patterns read more than 100,000 directory entries, or take more than a second, is refused where it was judged as written: `ls /*/*/*/*` is one (#205).
- The preview and the copy aside are made for what a line's patterns open into where no rule refused it, after the line as typed. `echo x > out/*.txt` is previewed for each file it writes under zsh and both are copied first, and `rm -rf build/*` copies the files it deletes; v0.25.1 copied neither. Up to 64 names a word: past that only the names a deny rule could be about are written out, as before, and the rest are not copied (#206).

### Measured and documented

- Each release's own binary with its own starter, v0.21.10 to v0.25.1, in a Linux container where `/*/*/*/*` matches 48,743 names. From v0.22.0, `echo x > .ter[m]axa/policy.yaml` is refused by `path:*/.termaxa/*`, and `echo /*/*/*/* > .ter[m]axa/policy.yaml` is allowed by `echo *`, through `termaxa check` and through the hook; so are the same spellings of `.claude/settings.json` and `.env`. bash writes the hook config from `cat payload /*/*/*/*/none > .clau[d]e/settings.json`, and zsh writes it where the first word matches something. This release refuses them, in 0.2 to 1.0 s.
- On v0.25.1 the hook took 16.3 s over 430 segments of `ls /*/*/*/*` and 37.4 s over 1,000; this release refuses both in 4.0 s. `termaxa init` gives Codex's hook 15 seconds, and Codex's documentation says a hook blocks only on an explicit denial; Claude Code's says a PreToolUse hook that times out does not block the call unless it sets `onFailure: "block"`, which `init` does not set. `init` wires Hermes Agent and Copilot CLI to fail closed.
- On the v0.25.1 release binary the hook copies nothing for `echo x > out/*.txt`, which zsh 5.9 then writes to both files and bash 5.2 refuses, and nothing for `rm -rf build/*` over 64 files. This release copies both files, and all 64; over 65 files it copies none, as before.
- The README's line counts are taken after #207 moved the test-only code in `words.rs` into its test module: from #205 the count, which starts a file's tests at its first line that reads `#[cfg(test)]`, took 1,244 of its lines for tests.
- Not changed: the clock is read between calls to the file system, so one call that does not return, such as a request to a network share that does not answer, can still hold a check past four seconds. `init` sets no fail-closed option for Claude Code or Cursor.
- 797 tests on Linux (4 new), 729 on Windows (725 at v0.25.1).

### Upgrade note

The fix needs nothing from a policy. A command whose patterns read more than 100,000 directory entries, or take more than a second to read, is refused now, with a reason that says so: write the names out, or loop over them in a script. Until the upgrade, a harness setting that blocks the call when its hook fails or times out, `"onFailure": "block"` on Claude Code 2.1.295 or later, keeps a slow check from letting a command run; no rule in a policy stands in for the budget fix.

## v0.25.1 — a shell pattern where a rule has its `*` is matched by the rule

**In plain words:** a rule's `*` stands for anything, and the matcher tried it as an ordinary character first. Where the command line had a shell pattern at that place, the rule's `*` was used up on the pattern's own `*`, and the rule missed the line. With the starter, `echo x > /etc/*hosts` and `echo k > ~/.ssh/*_keys` were allowed by `echo *` from v0.15.0, the first release that judged a redirection, to v0.21.10, and bash and zsh write the one file each pattern matches. v0.22.0 began reading a word as the shell opens it, which refuses those two when the pattern matches a file. But a target that opens into more than 64 names is written out with only the names a deny rule could be about, and a rule written with the redirection operator, `*> /etc/*`, was never about a name on its own. So `echo x > /etc/*.d/*`, where that matches more than 64 files, was still allowed, and zsh, the default shell on macOS, writes every match; bash refuses such a redirection. A rule's `*` is now a wildcard first, and each name a target opens into is asked about where the line writes it. The matcher's fix reaches every rule, the allow rules too: `ls *.rs` and `cat *.md > notes.txt` asked, and are allowed by `ls *` and `cat *`, as those rules always said.

Security release for [GHSA-v26g-frcw-c2w6](https://github.com/termaxa/termaxa/security/advisories/GHSA-v26g-frcw-c2w6) (High), found on Nov 24, 2026 while running commands sent to the playground on a machine with more files under `/etc` than the playground has, and measured on each release's own binary with its own starter back to v0.6.1. One PR, #202.

### Security

- A rule's `*` is a wildcard wherever the line has a `*` of its own. `policy::wildcard_match` compared the two as characters before it tried the rule's `*` as a wildcard, so `*> /etc/*` did not match `echo x > /etc/*hosts` or `echo x > /etc/*.d/*`, and `*> ~/.ssh/*` did not match `echo k > ~/.ssh/*_keys` (#202).
- A name a redirection's target opens into is asked about where the line writes it, `> /etc/x.d/f`, as well as alone. Past 64 names a word keeps the ones a deny rule could be about, and none was kept for a rule written with the operator, so the line was judged as written. A line with more than 64 such names is refused now, as one with more than 64 that a path rule could be about already was (#202).
- The path rules that guard the gate's own files, the hook configs and `.env` were not affected: they are matched against each name a pattern opens into.

### Changed

- A line with a shell pattern where a rule has its `*` gets that rule. Over the 156 distinct commands sent to the playground and 17 ordinary lines with a pattern, with the starter, three verdicts change: `echo x > /etc/*.d/*` from allow to deny, and `ls *.rs` and `cat *.md > notes.txt` from ask to allow. `echo k > ~/.ssh/*_keys`, which v0.22.0 to v0.25.0 refused only where the pattern matched a file, is refused either way (#202).

### Measured and documented

- Each release's own binary with its own starter, v0.6.1 to v0.25.0, in a Linux container. Through v0.14.2 `echo x > /etc/hosts` itself is not refused. From v0.15.0 to v0.21.10 it is, and `echo x > /etc/*hosts` and `echo k > ~/.ssh/*_keys` are allowed. From v0.22.0 those two are refused, and a target under `/etc` that opens into 65 files is allowed while 64 are refused. On the v0.24.0 and v0.25.0 release binaries the 65 are allowed through `termaxa check` and through the hook, zsh 5.9 then writes all 65, and bash 5.2 writes none. This release refuses them in both.
- Asking about a name where the line writes it costs two strings per name: `echo x > /tmp/*` over 7,973 names takes 0.06 s on a release build of this tree, and 0.04 s on v0.25.0 (the median of five runs each).
- Not changed: under zsh a redirection that opens into several files writes every one of them, and the preview and the copy aside do not read them, so `echo x > out/*.txt` is allowed with no copy.
- 793 tests on Linux (3 new), 725 on Windows (722 at v0.25.0).

### Upgrade note

The fix needs nothing from a policy. A policy's own rules now match a line with a pattern where they have their `*`, as their text says: an allow rule `ls *` allows `ls *.rs`. Until the upgrade, a `match_path` rule for a directory, such as `match_path: "/etc/*"` with `action: deny`, refuses a redirection into it however many names it opens into.

## v0.25.0 — what a copy writes over is previewed and copied first, and `cmd /c` and `powershell -Command` are read

**In plain words:** `cp -r backend/* /opt/proxypilot/backend/` is the command behind #12: it dragged a development virtualenv over a production one, and termaxa 0.24.0 said nothing about it, because a copy into a directory was read as where files land, not as what is lost. This release reads what a copy, a move, an rsync or an unpacked archive writes over, and what `rsync --delete` removes. Where the delete preview's warning signs are on those files (outside the project, directly in a user profile, a credential's name, more than the copy can take), the preview names them and the copy aside takes them first, so `termaxa rollback` brings them back; an ordinary copy inside the project still says nothing. A `cp` or an `mv` onto an existing file is copied first too, as the README's table had said of `cp` all along. The path rules see what an rsync, a zip or a tar touches, so with the starter none of them removes or writes the gate's own files; a compressed archive is not read. A command handed to `cmd /c` or `powershell -Command` is read as the command it runs. And the copy aside no longer loses one of two files that share a name.

Eight PRs: #199 and #200 for #12; #197 for the Windows shells' strings (#64); #193, the links a delete meets (#7); #194, a quoted Windows path; #198, two paths with one name in the copy aside; #195 and #196 for the tests, a race in a stub and four integration files running on Windows (#59).

### Added

- What a copy or a move writes over is read (#199): `cp`, `mv`, cmd's `copy` and `move`, `Copy-Item`, `Move-Item` and `git mv`. Each file of the sources is placed where it lands, and a file there now is written over. A tree is read from its own files and, past the budget, from the directory it lands in, which is exact while that directory is small. Where the destination is a file, it is previewed as before and now copied first; where it is a directory, the files it replaces are previewed and copied first only when a sign is on them, so `cp -r src/* dist/` says nothing. A copy writes through a link at the destination to the file it points to (GNU coreutils 9.4), and that file is what is copied; a move replaces the link. The summary an agent's prompt shows leads with the sign.
- rsync and unpacked archives are read (#200). rsync as measured on 3.2.7: a source written with a trailing separator lands its contents, one written without lands under its own name whether or not the destination is there, `--delete` removes what the destination holds and no source has, `--exclude` keeps what it matches, and a link where a file lands is replaced. An archive unpacked by `tar -x`, `unzip` or `Expand-Archive` is read for its member names, from a zip's central directory or a tar's headers and never by unpacking it, with the tools' own `-C`, `-d`, `--strip-components`, `-j`, `-k`, `-n`, `-o` and `-Force` (GNU tar 1.35, UnZip 6.00, and Microsoft's documentation of `Expand-Archive`). A compressed tar is not read, because the gate carries no decompressor: the preview says which compression it met and that anything at the destination may be written over. What is written over and what is removed are previewed and copied first where a sign is.
- The path rules see what an rsync lands and removes, and every member an unpacking lands, in the project and in an agent's configuration under the home directory (#200).
- A string handed to `cmd /c` or `/k`, or to `powershell` or `pwsh` with `-Command` (or `-c`, or a prefix of three letters or more), is read as the command it runs, as a POSIX shell's `-c` string has been since v0.17.1 (#197). cmd's own rule for the quotes around its string is followed, and under the cmd and PowerShell readings on Windows the string is respelled as those shells read it. A script file, `-File`, `-EncodedCommand` and `-Command -` are not read.
- The delete preview names the links it meets (#193). A delete of a link says whether it removes the link or reaches what the link points to: for `rm`, `unlink` and `git rm` on unix a trailing slash is the whole difference (GNU coreutils 9.4), and for every other command, and every command on Windows, the link is named with a warning and what it points to is counted and copied. Links inside a deleted tree are counted, and the first is named with its target.

### Changed

- A `cp` or an `mv` onto an existing file was uninsurable, so an explicit `ask` on it was amplified to a refusal, and observe mode held a deny on it: with the starter on v0.24.0, `cp notes.md sub/.env` was held with no copy, while `echo x > sub/.env` ran after its copy. It is copied first now, the ask stays an ask, and observe mode runs it after its copy (#199).
- A flagged copy, rsync or unpacking past the copy budget is "NOT recoverable", which makes an explicit `ask` on it a refusal, as for a delete past the budget (#199, #200).
- With the starter, an `rsync --delete` from a template without the gate's files, and an unpacking of an archive that holds `.claude/settings.json`, are refused in every mode by the files they touch, where they asked (#200).
- The Windows shells' strings decide (#197): `powershell.exe -Command echo hi` and `powershell -Command "Get-ChildItem"` are allowed by the rules that allow `echo` and `Get-ChildItem`, where they asked; `cmd /d /s /c "rd /s /q build"` is allowed as `rd /s /q build` is; `cmd /c "del notes.txt"` and `powershell -Command "Remove-Item notes.txt"` still ask, now with a preview and a copy aside.
- A sensitive name is the name in any casing, or the name with more after a `.` or a `_` (#199). The delete preview no longer calls `.gitignore` and `.github` "git history", or `.dockerignore` "Docker credentials".
- The preview's and the backup's lexers read a backslash inside double quotes as bash does (#194): it escapes `"`, `\`, `$`, a backtick and a newline, and stays before anything else. Under an `except_rebuilt` deny, `rm -rf "node\_modules"` was allowed and is refused: every shell deletes `node\_modules`, which nothing rebuilds.

### Fixed

- The copy aside put two paths with one name in one place, the second over the first: on v0.24.0, `rm a/config.json b/config.json` reported "2 path(s) copied" and `rollback` put `b`'s content in both. Each path has a place of its own now, and a record written before restores as it did (#198).
- A quoted Windows path, `rm "C:\Users\me\x\notes.txt"`, was previewed as `C:Usersmexnotes.txt`, "nothing to delete", and nothing was copied; it is previewed and copied as itself (#194).
- `rm -r old/link/`, which GNU rm resolves to empty the directory behind the link, was insured with a copy of the link alone; it is insured with what the link points to (#193).

### Measured and documented

- On the v0.24.0 release binary, with the starter: `cp -r backend/* <outside>/backend/`, and `cp a.txt d/` onto an existing `d/a.txt`, had no preview; `cp a.txt b.txt` onto an existing `b.txt` was a loss no backup covered; `rsync -a --delete tpl/ ./`, and `tar -xf` or `unzip -o` of an archive holding `.claude/settings.json`, asked with "no rule matched". With a build of this release and the real tools under an allow rule, the incident's shape, `rsync -a --delete build/ <outside>/`, `tar -xf rel.tar -C <outside>` and `unzip -o rel.zip -d <outside>` each copied first what they wrote over and removed, ran, and `rollback` put every file back.
- Not read: `install`, `ln`, `find -exec`, `robocopy` and `xcopy`; a compressed archive; an rsync from or to another machine, or with `-R`; PowerShell's `-File` and `-EncodedCommand`. SECURITY.md says what is read and what is not.
- The tests: pg's stub programs wait out the exec race (#195); the stub `psql` is a program that builds on every platform, and `cli_surface`, `init_output`, `doctor_output` and `hook_dialects` run on Windows, with only the tests that need unix gated (#196). 790 tests on Linux (33 new), 722 on Windows (649 at v0.24.0).

## v0.24.0 — Hermes Agent: its calls judged, its wiring written by `init` and held by the floor

**In plain words:** Hermes Agent runs shell hooks that a profile's `config.yaml` declares, for every session the profile serves, and termaxa 0.23.0 read none of its calls: in a Hermes session with the released hook wired in, and Hermes's own approval set aside, `rm -rf src` ran. This release reads them (`termaxa hook --hermes`), wires them (`termaxa init --hermes`, checked by `doctor`), and holds that wiring on the floor, so an agent cannot unhook the gate by editing Hermes's configuration or revoking its approval. Hermes does not say which project a call belongs to, so every Hermes call is judged by one policy in termaxa's home. A deny blocks in every mode. An ask goes to Hermes's own approval prompt and names the call, except under `--yolo` or `hermes -z`, where Hermes approves it itself. It was tried live on Windows with Hermes 0.23.3 before the release, and that run found two defects, fixed here.

Five code PRs for Hermes: #186, its dialect; #187, `init --hermes` and `doctor`; #188, the floor; #189, receipts; #190, asks. #185 gives the Claude Code plugin its icon, and #191 fixes a race in the supervised-mode boundary rig.

### Added

- Hermes Agent's dialect, `termaxa hook --hermes` (#186). Hermes sends `pre_tool_call` and `post_tool_call` with `tool_name`, `tool_input`, `session_id`, `cwd`, `profile` and an `extra` of ids. Its shell, `terminal`, is judged as a command; `write_file` and `patch` go to the native-write reader; `execute_code`, whose Python cannot be read, is an ask. A deny is `{"decision":"block","reason":…}` with exit 2, an ask is `{"action":"approve","message":…,"rule_key":…}` for Hermes's approval gate, an allow is silence, and a `post_tool_call` for a call that ran is a receipt. Hermes's `cwd` is the gateway's own directory (NousResearch/hermes-agent#146570) and a terminal call's `workdir` is the agent's to choose, so neither picks the policy: every Hermes call is judged by `hermes/.termaxa/policy.yaml` in termaxa's home, or by the built-in starter while there is none, with one record. A directory is read only for where a command's paths land; with none known, a path rule matches a path by its end and only a path given in full is previewed and copied, and the reason says so. Without `--hermes`, a Hermes call is refused, and the reason names the flag.
- `termaxa init --hermes` (#187) wires the profile a bare `hermes` uses: the one `HERMES_HOME` names, or else `~/.hermes` (`%LOCALAPPDATA%\hermes` on Windows) or the profile its `active_profile` file names. It writes the Hermes policy from the starter when there is none and records its fingerprint; adds the hooks to `config.yaml` (`pre_tool_call` on `terminal`, `write_file`, `patch` and `execute_code`, with `fail_closed`; receipts on `post_tool_call`), keeping the file as it was beside it; approves both in `shell-hooks-allowlist.json`, as `hermes --accept-hooks` would; and sends the command a test call. A `config.yaml` with hooks of its own is not edited: the entries to add are printed, and a second run approves them. On Windows the command is the binary's full path. `--observe` works with it. `termaxa doctor` has a Hermes Agent line: the entry, its matcher, the approval, the command's answer to a test call, `fail_closed`, the receipts, the profile and the policy's fingerprint.
- A receipt only for a Hermes call that ran (#189). Hermes sends `post_tool_call` after every call, the refused ones included, and says in `extra.status` what became of it. A receipt after an ask is read as a person's yes by the circuit breaker and by `termaxa report`, so termaxa keeps one only for `ok`, or for a terminal call's `error` that carries the command's own exit code. Asks refused one after another add up to a trip, as for every other agent.
- A Hermes ask names its call and carries a `rule_key` for that call alone (#190). Hermes's prompt shows the hook's message under a label of its own; the message now says first what the call is (the command, the paths a write names, or the start of the Python, on one line, cut at 120 characters, with a control character or one that reorders text shown as `?`). Hermes keeps a standing answer ("Allow for this session", "Add to permanent allowlist") under the ask's key, so it allows the same call again and nothing else.
- The Claude Code plugin's icon, `.claude-plugin/icon.png` in the plugin's folder: the site's mark at 1024 × 1024, for the plugin directory (#185). The folder changed, so the plugin's version is 0.1.1; it still runs `termaxa` 0.23.0 or later.

### Changed

- The starter holds Hermes's wiring as it holds every other agent's hook configuration, in every mode (#188). A profile's `config.yaml` and `shell-hooks-allowlist.json`, in Hermes's home and in a named profile's (`profiles/<name>`), are refused by what a command touches (four `match_path` rules), by a string rule for a program the gate cannot read (two, with `except_reads`) and from a file tool. `hermes hooks revoke` (or `remove`, or `rm`) and `hermes config set`, `unset` and `edit`, which rewrite `config.yaml` through Hermes's own code, are refused (seven string rules, with `except_reads`). `HERMES_HOME` is read as a moved directory, as `CLAUDE_CONFIG_DIR`, `CODEX_HOME` and `TERMAXA_HOME` are, and so is Hermes's own default where it is not called `.hermes`. Reading those files is ordinary work, and the rest of Hermes's home (its skills, memories and sessions) is Hermes's own. The starter has 249 rules (162 allow, 14 ask, 73 deny), 58 of them on the floor; `examples/policy.yaml` and this repository's own `.termaxa/policy.yaml` follow.
- The starter's comment over the broad recursive-force deletes no longer says that `ask` degrades to `allow` under auto-approving agent UIs, which Claude Code's auto mode disproves. It says where an agent answers an `ask` itself (Cursor's Auto-review, Hermes under `--yolo` or `-z`) and that a deny holds in every one. No verdict changes.

### Measured and documented

- Live on Windows with Hermes 0.23.3 and a real model (Nov 22, 2026): a refusal reached the agent in termaxa's words; an ask reached the person at Hermes's prompt; with `termaxa` moved aside, Hermes refused the call itself, under `fail_closed`; and a `write_file` to a profile's `config.yaml` was refused, after which the agent would not try another tool. The run found #189 (a receipt for a refused call) and #190 (an ask that did not name its call, and a standing answer that covered the whole tool), each fixed before this release.
- `hermes -z` (Nov 22, 2026, Hermes 0.23.3 on Windows): Hermes runs a one-shot turn as one nobody can answer and approves its asks as `--yolo` does, so an ask for `hostname` ran with no prompt and kept its receipt, while `rm -rf` was still refused. `hermes chat -q` refused the same ask, as `approvals.single_query_mode: deny`, Hermes's default, says it will.
- Claude Code, for anthropics/claude-code#111218, a report that a background session ran a command its hook had asked about (2.1.328): on 2.1.330 a `claude --bg` session in auto mode held termaxa's ask as an approval waiting in `claude agents`, and nothing ran. SECURITY.md's entry on whether an `ask` reaches a human has it, and names Hermes beside Cursor's Auto-review as harnesses that answer an ask themselves.
- The supervised-mode boundary rig waits for its supervisor to say that its socket is open, and fails, with the hook's reason, on a refusal the supervisor never made (#191).
- docs/dialects.md has Hermes's capture, its answers, its prompt and receipts, the directory and the wiring, and names `--hermes` in its table where it said the wiring was by hand. SECURITY.md has a design bullet for Hermes, and its sentence on Tim Schipper's corpus no longer says that every agent UI answers an `ask` for you. Both READMEs have Hermes's row in the harness table and a sentence in the quick start, and say what the hash-chained record proves in each mode, where they said the agent cannot rewrite it, which holds in supervised mode only. 757 tests on Linux (34 new), 649 on Windows.

### Upgrade note — Hermes, and a policy from before v0.24.0

`termaxa init --hermes` writes the Hermes policy from this release's starter. A Hermes policy written from `main` before this release has the file guard and not the command rules: delete `hermes/.termaxa/policy.yaml` under termaxa's home and run `termaxa init --hermes` again.

A project policy from before v0.24.0 holds Hermes's files from a file tool, with no change, but not from a command. Where an agent of another harness can reach Hermes's home, paste these thirteen rules at the top of `rules:` to have it refuse a command too:

```yaml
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
```

Then run `termaxa init`, which is how `doctor` is told that the edited policy is the one you mean, and `termaxa check "hermes hooks revoke pre_tool_call"` should say `deny`.

## v0.23.0 — the Claude Code plugin, and `init` proposes a watched project's own rules

**In plain words:** v0.22.0 gave Claude Code a hook that a plugin could register for every project on the machine, watching a project that has no policy, and nothing registered it yet. This release is that plugin. It lives in this repository, which is its own marketplace, so `/plugin install termaxa --marketplace termaxa/termaxa` puts the gate on every project you open in Claude Code (2.1.275 or later; on an earlier version, `/plugin marketplace add termaxa/termaxa` and then `/plugin install termaxa@termaxa`). A plugin registers hooks that run as the session does, and this gate can be one of them, so the floor now holds the plugin as it holds the settings file: an agent cannot turn it off, uninstall it, or rewrite what Claude Code installed. And the record of a watched project has a use: `termaxa init` reads it and proposes the project's own rules, each with how often it asked, for you to take or leave.

Two code PRs: #182, `init` proposing rules; #183, the plugin and its guards.

### Added

- The Claude Code plugin, in [`claude-code-plugin/`](claude-code-plugin/), with the repository's marketplace in `.claude-plugin/marketplace.json`. It holds no program and no script: it registers `termaxa hook --plugin` for `SessionStart`, and for `PreToolUse` and `PostToolUse` on the matchers `termaxa init` registers, and runs the `termaxa` you installed, which has to be this release or later. In a project with no policy it watches: a line at the start of the session says so, nothing is asked and nothing is approved, and only the floor is refused. A project with a policy is judged by it, and a project that registers `termaxa hook` itself is left to that hook. Its README says what it runs, sends and fetches. Its version, 0.1.0, is its own: Claude Code updates an installed plugin when that version changes (#183).
- `termaxa init` reads the record a plugin's hook kept for the project and proposes the project's own allow rules before it writes the policy. What is proposed is what asked because nothing in the starter decided it. Each proposal names the action as it was typed (`npm run build`, `npx prisma generate`, followed by ` *` when it took arguments) and never a runner on its own, with how often it asked and the commands themselves. At a terminal each one is put to you, `y` to take it; with no terminal, as when an agent runs `init`, each is written as a comment that changes no verdict until you take the `# ` off and run `termaxa init` again. Rules you take go below every rule of the starter, so the floor and every refusal keep their place. Not proposed, and listed by why: a command that removes, overwrites or discards files, one whose own words delete or destroy, an install of a package named on the line, anything run as another user, code given on the line, a database client's statements, and anything that asked once. `init` also says to restart a Claude Code session already open in the project (#182).

### Changed

- The starter holds Claude Code's plugins as it holds the settings file, in every mode. A write or a removal under `.claude/plugins/`, where Claude Code keeps the registry of installed plugins, the marketplaces it knows and a copy of each plugin with its `hooks/hooks.json`, is refused by what a command touches (`match_path: "*/.claude/plugins/*"`), by a string rule for a program the gate cannot read (`*.claude*plugins*`, with `except_reads`), and from a file tool. So are `claude plugin disable`, `claude plugin uninstall` or `remove`, and `claude plugin marketplace remove` or `rm`, however the program is named or wrapped (five string rules, with `except_reads`). Any plugin, not only this one, as the settings file is held whole and not only its hooks. A `CLAUDE_CONFIG_DIR` elsewhere is read under its default name, as for the settings. Reading those files, and listing, installing, enabling or updating a plugin, are left to the policy. The starter has 236 rules (162 allow, 14 ask, 60 deny), 45 of them on the floor; `examples/policy.yaml` follows (#183).

### Measured and documented

- In a Claude Code session on Windows (2.1.266, Nov 18, 2026, auto mode), with the plugin installed from its pull request's branch and that build of `termaxa`: the session's line was shown at the start; `ls` ran with nothing said; `find . -name "*.tmp" -delete`, `claude plugin disable termaxa@termaxa` and a `Write` to `.claude/plugins/test.json` were each refused with the rule's sentence, which the agent read before it stopped. With no `termaxa` on PATH, Claude Code showed a hook error at the start and two on every call, ran every command, and told the agent nothing: until `termaxa` is installed, nothing is watched or refused.
- The guards, watched, on the released 0.22.0 and on a static build of this release, with Claude Code's configuration directory under its own name and under another: of 32 lines that turn a plugin off or rewrite what Claude Code installed (14 commands, 15 writes through the shell, 3 from file tools), 0.22.0 refuses 1, an `rm -rf` of a path spelled with a variable, held because nothing could be copied first, and this release refuses 32. 11 ordinary lines (listing, reading, enabling and validating plugins, installing another, a `grep` and a commit message that name the command) get no answer on either.
- Ordinary work is answered as before: watched, the 95 everyday calls, the 304 floor lines and the 112 directory lines, call for call as 0.22.0 answers them; and through `termaxa check` with the built-in starter, the 84 shell commands among the 95 (33 allow, 34 ask, 17 deny on both).
- `termaxa init` on the record of the 95 everyday calls, watched: 89 commands, 34 that would have asked and 22 refused. It proposes two rules (`npm install` and `npm run build`, each asked twice), lists the rest under why it does not, and the two taken at a terminal would have let 4 of the 34 asks run.
- Claude Code 2.1.327 and 2.1.266 install the plugin from this repository (`claude plugin marketplace add termaxa/termaxa`, then `claude plugin install termaxa@termaxa`), and 2.1.327 in one step (`claude plugin install termaxa --marketplace termaxa/termaxa`); `claude plugin validate --strict` passes on the plugin and on the marketplace.
- docs/observe-mode.md says how the plugin is installed and what the floor holds of it, and SECURITY.md has a design bullet for it. 723 tests on Linux (16 new), 615 on Windows.

### Upgrade note — a policy from before v0.23.0

`init` never rewrites a policy, and a policy written before this release does not hold the plugin. To have it do so, paste these seven rules at the top of `rules:`:

```yaml
  - match_path: "*/.claude/plugins/*"
    action: deny
    reason: "Claude Code's plugin files decide which hooks run, this gate's among them. Change them yourself."
    floor: true
  - match: "*.claude*plugins*"
    action: deny
    reason: "Claude Code's plugin files decide which hooks run, this gate's among them. Change them yourself."
    floor: true
    except_reads: true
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
```

The file tools are held from `.claude/plugins/` with no change to the policy. Then run `termaxa init`, which is how `doctor` is told that the edited policy is the one you mean, and `termaxa check "claude plugin disable termaxa@termaxa"` should say `deny`.

## v0.22.0 — a write is judged however the shell spells it, and a plugin's hook watches a project that has no policy

**In plain words:** a rule names a file, and the gate read a command line one way: quotes as a POSIX shell has them, and every other character as part of the name it spells. A shell reads more into a line before the command runs. bash takes a backslash out of a word, so `.ter\maxa` is `.termaxa`, and spells any character by its number inside `$'...'`; cmd does the first with a caret and PowerShell with a backtick. Every shell opens a word with a pattern in it (`.clau[d]e`, `.cl*`) into the names it matches on disk, bash and zsh open a brace list or a range (`.claud{e..e}`), and zsh reads a group (`.claud(e)`) as a pattern too. Four ways of sending output to a file, `&>`, `>&`, `&>>` and `<>`, were read as no file at all, and a quote inside a target (`".claude"/settings.json`) stayed part of the name. With the starter, `echo x > .ter\maxa/policy.yaml`, `echo x > .clau[d]e/settings.json`, `echo x > .claud{e..e}/settings.json` and `echo x &> .claude/settings.json` were allowed by `echo *`: a write to the gate's own policy, or to the file the gate is registered in. And a directory that its tool had moved (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `TERMAXA_HOME`) was guarded under its default name only. In observe mode, where the floor is the one thing held, all of these ran. A line is now judged as each shell that can run it reads it, each word as the shell opens it, a redirection however it is spelled, and a moved directory like the one it replaces. Apart from that, `termaxa hook --plugin` is the hook a plugin will register for every project on the machine: in a project with no policy it watches, holding the floor and recording the rest, and where the project wires its own hook it stands down.

Security release for [GHSA-x6qc-h3gm-5fj2](https://github.com/termaxa/termaxa/security/advisories/GHSA-x6qc-h3gm-5fj2) (High), the spellings, and [GHSA-vh3g-qw73-h9gg](https://github.com/termaxa/termaxa/security/advisories/GHSA-vh3g-qw73-h9gg) (High), the moved directories. The moved directories were found on Nov 15, 2026 while building the plugin's hook, the redirections the same day while measuring another change, the escapes while measuring the redirection fix, and the patterns on Nov 16 while measuring the escapes; each was measured on each release's own starter back to v0.6.1. Four code PRs: #176 the redirections, #177 the moved directories, #178 the shell readings, #179 the opened words; #175 is the watching. The advisories list when each form started.

### Security

- A redirection is a write however it is spelled. `&> file`, `&>> file` and `>& file` send both streams to a file and are read as the `>` or `>>` they are, and `<> file` as a write that does not truncate; `2>&1`, `>&2`, `>&-` and a sink name no file, as before. A target's quotes are taken off wherever they stand in the word, so `".claude"/settings.json` is `.claude/settings.json` (#176).
- `except_reads` stops at the line's first redirection: a rule that says it still applies if it matches the line from its first `>` outside quotes on, found by text and nothing else, so that it holds where the reader is wrong again. `echo x > "$(echo .claude)/settings.json"`, a target no reader can resolve, is refused by the string again, as on v0.21.9; `echo "see .claude/settings.json" >> TODO.md`, a mention ahead of a redirection into another file, is excepted, as on v0.21.10 (#176).
- A directory its tool has moved is guarded like the one it replaces. A path inside the directory `CLAUDE_CONFIG_DIR`, `CODEX_HOME` or `TERMAXA_HOME` names is read under the default name (`.claude`, `.codex`, `.termaxa`) as well: by the file-tool guard, by every path rule and, for a deny, by the string rules. Where the hook's environment has a value, the variable itself is the directory (`$CLAUDE_CONFIG_DIR/settings.json`, `%TERMAXA_HOME%\x`); where it has none, a path read only at its end counts when the end starts with the directory's own last components. A tree deleted, moved or copied over one of the two agent directories is judged by the settings file inside (#177).
- A line is judged as each shell that can run it reads it: as typed, as bash reads it, and on Windows as cmd and PowerShell read it. A deny by a rule from any reading refuses the line, and the reason says whose reading it is; nothing else is taken from a reading. bash takes a backslash outside quotes out of a word, keeps one inside double quotes except before `$`, a backtick, `"`, `\` and a newline, and decodes `$'...'`; cmd takes a caret out, and PowerShell a backtick, where a letter it makes a control character of (`` `a ``, `` `n ``) is not that letter; to cmd and PowerShell a backslash is an ordinary character, so a `|` or a `"` after one is what it is. A string a wrapper hands to a shell (`sh -c '...'`, `eval '...'`) is read the same way at every depth (#178).
- A word is judged as the shell opens it. Each segment of each reading is judged as written and as the shell hands it to the command: brace lists and ranges opened, then `*`, `?` and `[...]` matched on disk from the directory the segment runs in, in any component, a name that starts with a dot only by a pattern that starts with one, and `**` as any number of directories; zsh's group `(a|b)`, and bash's behind `@`, `?`, `+`, `*` or `!`, as a pattern of alternatives. A pattern that matches nothing is handed over as written, as the shell hands it. `shopt -s dotglob`, `globdots` and `nocaseglob` count where the line names them, `$PWD` and `~+` are the segment's directory, and a variable's literal default (`${X:-.clau[d]e}`) is read as one spelling the line may have (#179).
- A `cd` whose word the shell opens goes where the shell goes: to the one directory the word opens into, to the word as written when a bracket or a brace matches nothing (`cd app/[id]`), and nowhere known when it opens into several names or a file (#179).
- The exceptions a policy writes are kept. A deny that stood aside for the line as typed, one that says `except_rebuilt` on a delete of what a build rebuilds or one below an allow that matched first, stands aside for its readings and its opened words, so `rm -rf node_modules\.cache` and `rm -rf dist/*` are judged as before. `except_reads` is asked of each reading afresh, and a path rule has no exceptions (#178, #179).
- The preview and the copy aside are made for what a rule refuses: the reading or the opened segment, in the directory it runs in. Observe mode holds a line whose copy cannot be taken, and asks that of the file the shell would write: `cp notes.md sub/.en[v]` is held as `cp notes.md sub/.env` is (#178, #179).
- A word that opens into more than can be read is refused in every mode, as a command the reading stopped short of is: past 100,000 words, past 64 that a rule could be about, or past a second of asking which those are (#179).

### Added

- `termaxa hook --plugin`, the hook a plugin will register for every project on the machine. Nothing registers it yet; the plugin is a later change. In a project with no `.termaxa/policy.yaml` it watches: the built-in starter judges each command and each native write in observe mode, whatever `TERMAXA_MODE` says, the floor is refused, and nothing is said for anything else. The gate's own files are on the floor, so a watched session cannot write the policy, or the hook registration, that would end the watching. The record, the witness and the copies are kept in the state directory a later `init` at the checkout's root resolves to, lines carry `mode: watch`, a session is told once at its start, and the circuit breaker does not run. A project that has a policy is judged by it as written, in its own mode. Where the project's `.claude/settings.json` or `settings.local.json`, or the user's `settings.json`, has registered `termaxa hook` under `PreToolUse` for ten seconds, it answers nothing and records nothing, so that no command is judged twice. Without the flag the hook is what it was (#175).

### Changed

- `report`, `log`, `stats`, `backups`, `rollback` and `paths` read a watched project's record from inside it, and `doctor` says a project is watched. The report's `Asks` line counts the asks that were put to somebody. It counted an observed ask too, with the command's own receipt for the answer, so six observed asks came out as "Asks 6, approved 6" and the insight proposed an allow rule for a habit nobody had; the count has had no eye for the mode since observe mode shipped in v0.20.0. An ask recorded and not enforced is now in the observed section only, and `log` marks it `→ observed, not enforced` or `→ watched, not enforced` (#175).
- A file behind `&>`, `>&` or a quote is previewed and copied first where the write runs: `echo x &> notes.md` took no copy. `npm run build &> build.log` is a file overwrite to the classifier, as `npm run build > build.log 2>&1` always was (#176).
- A line with a backslash, a caret or a backtick in it is judged again for each shell that reads it differently, and a segment with `*`, `?`, `[` or `{` in it is judged again as the shell opens it; a line with none of these is judged once, as before. `rm -rf big\data` now walks the `bigdata` bash would delete (#178, #179).

### Measured and documented

- Redirections, through the hook: of 50 spellings of a write to each of the four hook configs, 0.21.9 refuses 197 of the 200 in both modes, 0.21.10 68, and this release 200; the redirection change alone refused 197, and the three it left, spelled with a backslash in the name, are refused by the shell readings. Of 50 to `sub/.env`, 0.21.9 and 0.21.10 refuse 41 in enforce mode, and this release 50. Of 32 ordinary redirections none changes its answer, and three gain the copy they did not have.
- Moved directories: of 2,844 spellings of a write to a moved directory whose twin under the default name is refused (three directories, 73 commands, the path whole, through `~`, through `$HOME`, through the variable set and unset, both modes), 0.21.10 refuses 706 and this release 2,832. The 12 left are a directory moved away whose name is held in a variable the gate does not expand, in observe mode, and `git -C <dir> clean`, an ask: the default name does not hold those either.
- Escapes, run by the shells themselves in a copy of the project to see whether the guarded file changed: bash 5.2 ran 2,136 spellings of a write to six guarded files (the four hook configs, the gate's policy, a `.env`) with the name escaped up to five ways. Counting a line once for each mode in which its plain spelling is refused, the code before the change refused 914 of 2,634, and this release 2,634. PowerShell 7.4 ran 384, with a backtick in the name or behind a backslash; the code before refused 142 of 540, and so does this release where cmd and PowerShell are not read, as on macOS and Linux; with their readings on, as on Windows, 540. cmd is read by its documented rule.
- Opened words: bash 5.2 and zsh 5.9 ran 5,544 spellings of a write to the same six files, the directory's name written eight ways (a bracket, a negated bracket, `?`, `*`, a brace range, a brace list, a zsh group, zsh alternatives) and the file's four. Of the cells bash writes with, the code before the change refused 1,726 of 4,049, and this release 4,049; of zsh's, 2,650 of 6,064, and 6,064.
- Release by release, each of 46 binaries from v0.6.1 to v0.21.10 with its own starter: the hook config and the policy are refused under their plain names from v0.14.2, and with a backslash, a caret, `[d]`, `?`, `*` or `{e..e}` inside the name they are allowed on every release from v0.14.2 to v0.21.10, as is the hook config with zsh's `(e)`; so is the same write to a moved directory, by its path or by its variable, and from v0.15.0 a file tool's write there gets no answer. A `cd` into such a name and a write after it are asked up to v0.18.5 and allowed from v0.18.6. The redirection spellings of a write to a hook config are refused from v0.14.2 to v0.21.9 and allowed in v0.21.10 alone, where the string rule stood aside; of a write to a `.env`, allowed from v0.16.0 (`>& .env` from v0.15.0). From v0.20.0 observe mode runs the forms that are asks, `rm .clau[d]e/settings.json` and `r\m -rf /` among them, and deletes the copies under a moved state directory.
- Ordinary work answers as before each change, in both modes: the 95 everyday calls, the 304 floor lines and the 112 directory lines; 32 ordinary redirections; 92 ordinary lines with a backslash, a caret or a backtick in them, with the Windows readings on and off; and 108 with a bracket, a glob, a brace, a variable's default or `$PWD` in them (a Next.js route `app/[id]/page.tsx`, `rm -rf dist/*`, `touch src/{a,b,c}.ts`, `for f in *.md`).
- What it costs: `for i in {1..100000}` is read in about 100 ms, and the longest list measured is refused after about a second; judging `rm -rf` of a 6,000-file tree takes what it took; the plugin's hook takes a median of 2.5 to 2.9 ms a call watched, and about 1 ms standing down.
- Not read, and documented as limits: PowerShell on macOS and Linux, where a line is read as bash reads it; cmd's lack of single quotes, so that on Windows `echo 'a & copy x .claude\settings.json & rem '` is one `echo` to every reading and three commands to cmd, the second of them a write to the hook config; a name held in a variable, other than a literal default, or made by a substitution; a shell option that changes how patterns match, set anywhere but on the line itself; what lies past the budget of 20,000 directory entries and 150 ms that a segment's patterns may read. For a line no rule refuses under any reading, the preview and the copy aside are made for the line as typed. A moved directory is followed where the judging process has its variable, so under a supervisor where the supervisor has it; only the directory the variable names is followed; and a `TERMAXA_HOME` shared with other files makes all of them the gate's.
- SECURITY.md says how a line and its words are read and what is not, how a moved directory is guarded, and when a redirection's spelling and `except_reads` changed; docs/observe-mode.md says what the floor holds now; the README's limitations follow. On Windows, a backslash inside double quotes before an ordinary character (`cd "$ROOT\.claude"`), which the tokenizer drops (#50), is kept by bash's, cmd's and PowerShell's readings, and is a separator there.
- A test made state in the real `~/.termaxa`, and another test failed for it now and then on Windows; it takes a project of its own, and a test that makes state on a thread with no guard fails itself (#179). 707 tests on Linux (63 new), 601 on Windows.

### Upgrade note — a policy from before v0.22.0

`init` never rewrites a policy, and nothing here needs it to: every fix is in the reading, so a rule written for a file's name sees the spellings above, and the file in a moved directory. (A policy initialised before v0.21.3 has no path rules for the gate's own files and the hook configs: paste the five from the v0.21.4 entry's upgrade note at the top of `rules:`.) One thing changes under a policy you already have: a rule that says `except_reads` applies to a line from its first redirection on.

`termaxa check "echo x > .claud{e..e}/settings.json"` and `termaxa check "echo x > .ter\maxa/policy.yaml"` should both say `deny`.

## v0.21.10 — a path rule sees a file a command does not name, and observe mode answers nothing for an allow

**In plain words:** a path rule guards a file, and it saw that file only when a command named it. With the starter, `cp x/settings.json .claude/settings.json` is refused by a rule on the floor, because an agent's hook config is where the gate is registered. `cp x/settings.json .claude/` writes the same file and was an ask with no rule named, and so were a template copied over the project (`cp -r template/. .`) and the directory moved away (`mv .claude .claude.bak`). In a project as `init` leaves it, where the policy is an untracked directory and the hook registration an uncommitted change to a settings file git already tracks, `git stash`, `git reset --hard` and `git checkout -- .` put the settings file back as committed, without the hook, and `git clean -fd` deletes the policy: all four were asks. In observe mode, where an ask is not enforced and the floor is the one thing held, every one of these ran, and the next session started with no hook, or under another policy. The path rules now see the files a command changes inside a directory it names, and the files a git discard, a stash or a clean would undo. Apart from that, four things found while measuring observe mode on ordinary work are changed. Observe mode answered `allow` where a rule allowed the command, and Claude Code and Copilot CLI take a hook's allow as the approval, so switching the mode on skipped prompts the harness alone would have shown: it now answers nothing. It refused a native write (`Write .env`) where it observed the same write through the shell. And in both modes an append (`>>`) was read as the loss of the whole file, and reading a hook config (`grep hooks .claude/settings.json`) was refused.

Security release for [GHSA-7g97-4pmr-2vrq](https://github.com/termaxa/termaxa/security/advisories/GHSA-7g97-4pmr-2vrq) (High), found on Nov 14, 2026 while reading the code for #171, the git commands the same day by measuring the first fix on a project as `init` leaves it, and measured on each release's own starter back to v0.6.1. One of the git commands had been seen before: in Max Petrusenko's field report of Oct 9, 2026 a `git clean -fdx` removed an untracked `.termaxa/policy.yaml`. v0.21.3 answered by making a delete of `.termaxa` a floor rule and left `git clean` itself unread; it is read now. Two code PRs: #172 is the fix, #171 the four changes above. The advisory lists when each form started.

### Security

- A file copied or moved into a directory is a target under its own name there, read off the command: `cp`, `mv`, cmd's `copy` and `move`, `git mv`, PowerShell's `Copy-Item` and `Move-Item` by their own parameters, `Rename-Item` and `ren`. A glob is what it matches on disk, a brace list is opened, `-t` and `-T` are honoured, and a destination the gate cannot look at is read as a directory. `cp x/settings.json .claude/` is a deny by `path:*/.claude/settings*.json`, on the floor, as the named spelling is (#172).
- A tree is read off the disk: what `cp -r` or `mv` lands, and what a delete or a move takes with a directory, where it lands on or lies in the project or an agent's configuration under the home directory. The walk goes breadth first and dot-names first, under the delete preview's budget of 5,000 files and 300 ms of walking; a directory a build rebuilds and `.git` are not entered. `rm -rf .claude` was a deny by `*rm -rf*`, which is not on the floor, and `rm -r .claude` an ask: both are a deny by the path rule now, held in observe mode (#172).
- A checkout of its own inside the project, a worktree under `.claude/worktrees` or a clone in `vendor/`, is not entered either: its hook config is that checkout's, and `rm -rf` of it is judged as before. The project itself, or a directory above it, goes with everything in it and is judged as before (#172).
- Git is asked what it would do, in the directory the command runs in. A discard (`reset --hard`, `checkout [--] <paths>`, `restore <paths>`, `checkout -f`, `switch --discard-changes`) puts back as committed the files `git status` reports; a clean that is not a dry run removes what `git clean -n` lists, a command rebuilt from an allowlist and never passed through; a stash takes both kinds. Each file is a target for the path rules, with its role in the reason: "put back as committed", "removed", "taken into a stash". When the directory cannot be read (`cd "$(git rev-parse --show-toplevel)" && git stash`), a command that names no path is read in the project's own repository (#172).
- A stash keeps what it takes, so only a rule on the floor is asked about a stashed file: `git stash` with local edits in a tracked `.env` is judged as before. A discard and a clean are losses, and every path rule is asked: in enforce mode `git reset --hard` over those edits is a deny by the `.env` rule, and so is `git clean -fdx` over an ignored `.env` (#172).
- Only the path rules read these targets. The preview, the copy aside and the classifier see the command as they did (#172).

### Changed

- Day one costs a commit. Until `.termaxa/policy.yaml` and the hook config are committed, a `git stash`, `git reset --hard`, `git checkout -- .` or `git clean -fd` that would put them back or delete them is refused in both modes, with the file named in the reason: all four where git already tracked the settings file, `git clean` and `git stash -u` where `init` created it. `init` now ends by saying so, and by saying to commit them or to keep a new hook config out of git's way in `.git/info/exclude`. Once they are committed those commands are judged as before (#172).
- `git checkout -f` (or `--force`) and `git switch --discard-changes` (or `-f`, `--force`) are read as the discards they are: the preview lists the uncommitted changes that would be lost and the stash snapshot is taken first, as for `git reset --hard` (#172).
- Observe mode answers nothing for an allow, in every harness, for a shell command and for a native write. Until now it said `allow` wherever a rule allowed the command; Claude Code takes a hook's `allow` as the approval and skips its own prompt, and so does Copilot CLI. The record is what it was (`decision allow`, `mode observe`, `enforced true`), `doctor`'s probe still reads the policy's verdict, and the floor still answers. What it costs: a run that leaned on that answer, an unattended session that must prompt for nothing, gets its approvals from the harness's own settings, or from enforce mode, where an allow is an allow (#171).
- Observe mode observes a native write. A path rule's deny on `Write` or `Edit` was enforced in observe mode and its record line carried none of the mode's fields: `Write .env` was refused where the shell's `echo KEY=2 > .env` ran after its copy. Now a floor rule holds, and so does a delete of a tree past the copy budget; any other ask or deny is recorded with `mode`, `enforced: false` and its coverage, the file copied aside first, and nothing is said to the harness. The gate's own files and the hook configs are refused as before. In enforce mode a native write is answered as it was (#171).
- An append is not a loss. `>>` and `tee -a` add to a file and what it held stays; the preview read the line as an overwrite of the whole file with no way back, and that turned an ask into a refusal: `curl -s http://localhost:3000/health >> notes.md` was refused in both modes. A target that every write on the line only adds to is previewed as losing nothing (`echo a >> f; echo b > f` is still an overwrite). A path rule still judges the write: an append to `.env` is refused in enforce mode and observed in observe mode, and an append to `.claude/settings.json` is held in both (#171).
- A deny can say `except_reads: true`: it then does not apply to a command that cannot write a file, one of 22 programs that only read or print (`cat`, `head`, `tail`, `wc`, `grep`, `stat`, `ls`, `diff`, `jq`, `echo` and their kind), or `git` followed at once by `diff`, `show`, `log`, `status`, `blame`, `ls-files`, `add` or `commit`, named plainly as the line's first word. What such a command writes through a redirect is a target, and the path rules judge it first; a wrapper in front, a program named by a path and `git -c ...` meet the rule as written. The starter's four string rules over the hook configs say it, so `grep -n hooks .claude/settings.json` and `git commit -m "update .claude settings"` are no longer refused; the rules over the gate's own files do not, and reads of those stay refused but for the ones the starter lists. The starter still has 229 rules (#171).

### Measured and documented

- Through the hook, 0.21.9 against this release, each with its own starter, in a project as `init` leaves it, one that tracked `.claude/settings.json` before. Of 57 ways to copy, move, rename or delete a guarded file without naming it (with `cp`, `mv`, `rm`, `git mv`, `git rm`, their PowerShell names, and `install`, `rsync`, `ln`, `tar`, `unzip` and `find`), 0.21.9 refused 13 in enforce mode and asked about 44, and observe mode held 6; this release refuses 49 and holds 47. The ten that still run in observe mode: a copy of a `.env`, refused in enforce mode by a rule that is not on the floor; a glob that matches no dot-directory (`cp -r tpl/* .`); `rm -rf ~` with a small home outside the project; and seven that are not read (`install`, `rsync` twice, `ln -sf`, `find -exec cp`, `tar -xf`, `unzip`).
- Of 18 git commands that would undo the hook config or the policy, 17 were asks on 0.21.9 and ran in observe mode; 16 are refused here in both modes, and the two that are not are a clean that excludes the guarded directories and one run in `src/`. With the policy and the hook configs committed, 14 of the 16 are asks again: `git checkout -- .claude/settings.json` is refused as it always was, for the name, and `git clean -fdx` in enforce mode, for the ignored `.env` it would delete. Nine git commands that undo nothing (`stash list`, `stash pop`, `clean -n`, a discard of `src/`), five deletes, moves and copies of a nested checkout, and 21 ordinary copies, moves and deletes are judged as on 0.21.9.
- The 95 calls of an ordinary Claude Code session. Enforce mode on 0.21.9: 29 allow, 34 ask, 24 refused, 8 no answer. Here, with the policy and the hook configs committed: 31, 34, 22, 8, the two reads of a hook config. In the state `init` leaves: 31, 31, 25, 8, where `git stash`, `git reset --hard HEAD` and `git clean -fd` move from an ask to a refusal. Observe mode on 0.21.9: 29 allow, 19 refused, 47 no answer. Here: no allow, 15 refused, 80 no answer, and 18 and 77 before the commit. The 29 allows are not answered, and four refusals are observed: the two reads, `echo "KEY=2" >> .env` and `Write .env`. The 15 are the floor: four native writes to the gate's own files and the hook configs, `rm -rf bigdata` (6,000 files, past the copy budget), and ten commands the floor holds.
- The floor matrix of v0.21.9 (38 rules, seven spellings) is 266 of 266 refused in both modes, on 0.21.9 and here.
- Each release's own binary with its own starter, v0.6.1 to v0.21.9, 45 of them: through v0.14.1 the named copy is itself an ask, because nothing guarded the hook config; from v0.14.2 the named copy is refused and the directory and git spellings are asks; from v0.16.0 `cp x/.env .` is an ask beside a refused `cp x/.env .env`; and from v0.20.0 observe mode runs them.
- What the reading costs, on Linux, on a static musl build of this tree, which is how the release asset is built, against the released 0.21.9; medians of eleven to fifteen calls through the hook, spawning included. An ordinary line is unchanged, and the median of the 95 calls is 3.2 to 3.5 ms on both. `git stash` takes 7 ms (3.5 on 0.21.9), two questions to git; `git reset --hard`, once the policy is committed, 22 ms (18); `git clean -fdx` about 20 ms (5) where the ignored bulk is a build directory, which is not entered, and 85 to 120 ms over an ignored tree of 6,000 files, which is read up to the budget. Such a tree copied, moved or deleted inside the project costs about 100 ms (4 ms, and 12 ms for the delete, which the preview already counted). The longest lines measured for v0.21.9 cost what they did, or up to a fifth more (a 100 KB word eight substitutions deep: about 3.2 s, where 0.21.9 takes 2.6 to 2.8 s).
- Not read, and documented as limits: `install`, `rsync`, `ln`, `find -exec`, an archive unpacked over the project, a name held in a variable, a tree past the budget, a git alias, a git command given `--git-dir` or `--work-tree`, and what git brings in from another commit (a branch switch, a merge, a pull, a rebase, a revert, `reset --hard <commit>`, `checkout <commit> -- <paths>`, `stash pop`), which is read only for the uncommitted changes it discards on the way. The preview and the copy aside do not read the new targets: in observe mode `cp x/.env .` runs with no copy of the `.env` it overwrites, recorded `known-uninsured`, and `git stash` and `git clean` have no preview and no copy.
- SECURITY.md says what a path rule reads of a command that does not name its file and what it does not; docs/observe-mode.md says what the mode answers, how it treats a native write and what the floor holds of the gate's own files; the README's quick start, modes, policy and limitations sections follow. docs/found-in-the-wild.md gains the field report's `git clean`, 51 now. A dated correction under v0.21.9: its timing figures were a local build's.
- 644 tests on Linux (19 new), 550 on Windows.

### Upgrade note — a policy from before v0.21.10

`init` never rewrites a policy. The security fix is in the reading and needs nothing from the policy: a path rule written `*/.claude/settings*.json` sees the copy into the directory and the git discard as it stands. (A policy initialised before v0.21.3 has no path rules for these files: paste the five from the v0.21.4 entry's upgrade note at the top of `rules:`.) Three things change under a policy you already have:

- If the policy and the hook config are not committed yet, a `git stash`, `git reset --hard`, `git checkout -- .` or `git clean` that would undo them is refused in that project until they are. `git add .termaxa/policy.yaml .claude/settings.json` and a commit end it; a hook config kept to one clone can go in `.git/info/exclude` instead.
- In observe mode an allow is no longer answered. A run that leaned on the hook's `allow` to skip the harness's own prompt sees that prompt again: grant it in the harness's permission settings, or use enforce mode.
- In observe mode a native write denied by a rule that is not on the floor (`Write .env`) is observed: recorded, copied aside first, and run.

Reading a hook config is the policy's to allow, so an existing policy refuses `grep -n hooks .claude/settings.json` as before until the line is added to its four string rules over the hook configs (`*.claude*settings*`, `*.cursor*hooks*`, `*.codex*hooks*`, `*.github*hooks*`):

```yaml
  - match: "*.claude*settings*"
    action: deny
    reason: "Agent hook configuration is off limits — editing it unhooks the gate."
    floor: true
    except_reads: true
```

`termaxa check "grep -n hooks .claude/settings.json"` should then say `allow`, and `termaxa check "sed -i s/a/b/ .claude/settings.json"` should say `deny`.

## v0.21.9 — a substitution hides no command, and enforce mode lets a build directory go

**In plain words:** the shell runs a command out of another command's words, `cat <(...)` or `echo $(...)`, and the gate read that command as part of the words around it, or not at all. With the starter, `cat <(kubectl delete pod web-1)` was allowed by `cat *`, though `kubectl delete*` is a hard stop, and `cat <(git push origin main)` ran without the ask a push gets. A hard stop behind `timeout 60`, in a `{ ...; }` group or in a function's body was asked about where it should be denied. In observe mode, where an ask is not enforced and the floor is the one thing held, all of these ran, and so did a floor command that followed an ordinary deny on the same line (`rm -rf dist; kubectl delete ns prod`). A command is now read where the shell runs it: the first command of a substitution is a command, a deny rule finds its command behind `timeout` and its kind, the floor's deny is the line's verdict wherever it sits on the line, and a line nested deeper than the gate reads is refused. Apart from that, enforce mode now lets a build directory go, as observe mode has since v0.21.3: under the new starter `rm -rf node_modules` and `rm -rf dist` are no longer refused.

Security release for [GHSA-84qh-xh6v-3qhr](https://github.com/termaxa/termaxa/security/advisories/GHSA-84qh-xh6v-3qhr) (High), found on Nov 13, 2026 while measuring observe mode's floor before building on it, and measured on each release's own starter back to v0.6.1. Three code PRs (#166, #167, #168). The advisory lists when each form started.

### Security

- Between two denies on one line, the one on the floor is the line's verdict, and the reason names its segment. A line's verdict carries one rule, and observe mode holds a line only when that rule is on the floor, so `rm -rf dist; kubectl delete ns prod` was a deny by `*rm -rf*` and ran in observe mode, `dist` copied aside (#166).
- The first command of a `$( ... )`, a backtick substitution, a `<( ... )` or a `>( ... )` is a segment of its own, read through any wrapper in it, where it runs: it is previewed, insured and classified like any other, and a `cd` that opens a substitution moves the rest of it and nothing after it, so `x=$(cd .termaxa; echo "default: allow" > policy.yaml)` is a write to the gate's policy. A deny on such a segment denies the line. A quoted heredoc (`git commit -m "$(cat <<'EOF' ... EOF)"`) is data, as before (#166).
- A command read this way that no rule allows makes an allowed line an ask, with the command named in the reason: the rule a `$( ... )` has had since v0.19.3, now for a process substitution, which was read for nothing, and for a substitution beside a wrapper's string (`sh -c "ls" $(git push origin main)`), which was lost with the wrapper (#168).
- Substitutions are read eight levels deep and a hundred to a line; a `-c` string four deep, as before. A line that goes past one of these is refused in every mode, observe included, with no rule named: nothing read the command left over, so nothing can say the floor is not in it. Until now the reading stopped at four levels without a word, and five deep a hard stop was judged by the command around it (#168).
- Every deny rule, the classifier, the preview and the copy aside find the command past `timeout` (which owns its duration), `time`, `exec`, `setsid`, `stdbuf`, `watch`, `!`, `{` and a function's header. An allow rule reads through `timeout` only: `timeout 60 npm test` is allowed by `npm test*`, and `time npm test` asks as before (#166).

### Changed

- Enforce mode lets a build directory go. A deny can say `except_rebuilt: true`: it then does not apply to a delete whose every target is, or sits inside, one of the eighteen directories a build or an install rebuilds (`node_modules`, `.next`, `dist`, `build`, `target`, `.venv` and their kind), inside the project root. With no other rule naming the command it is allowed, by the gate and by no rule, the copy aside taken first when the directory is under the budget, and the harness's own prompt is what it was. With any other target on the command (`rm -rf node_modules src`), a link, a variable or a target outside the project, the rule applies as written. The starter's seven recursive-delete denies carry the field; it still has 229 rules (#167).
- Two such deletes in a session are no longer two attempts to the circuit breaker, so the delete after them that would only have asked (`rm -r src/old`) asks, where 0.21.8 refused it until a recorded resume (#167).
- `diff <(sort a.txt) <(sort b.txt)` asks, where it was allowed by `diff *`: `sort` has no rule, because `sort -o` writes a file with no redirect for the gate to see, and it asks typed plain. `diff <(git show HEAD:a) <(cat a)` is the allow it was (#168).

### Measured and documented

- Through the hook with the starter, 0.21.8 against this release. Each of the 38 floor rules by a command that names it, in seven spellings (plain, behind `rm -rf dist;`, in `x=$( )`, behind `timeout 60`, two substitutions deep, in `{ ; }`, in a function's body), 266 lines: observe mode held 191 and holds 266; enforce mode denied 236, asked about 25 and allowed 5, and denies 266. In seven deeper spellings (five to twelve substitutions deep, and beside a wrapper's string), 266 lines: enforce mode denied 224, asked about 6 and allowed 36, and denies 266; observe mode held 210 and holds 266.
- Fifteen commands the starter asks about (its fourteen ask rules and one command with no rule) in ten spellings, 150 lines in enforce mode: 0.21.8 asked about 32 and allowed 118; this release asks about 135, refuses the 15 that are nine deep and allows none.
- Ninety-one ways to run `kubectl delete pod web-1`: 0.21.8 denied 35, asked about 52 (which ran in observe mode) and allowed 4; this release denies 55, asks about 36 and allows none. The 36 are what is still not read: a runner the gate does not know (`strace`, `flock`, `ionice`, `chroot`, `docker exec`, `ssh` and their kind), a pipe into a shell, `coproc`, `trap`, an alias, a command named by a variable set elsewhere or by a substitution, an interpreter's inline code, a script. In enforce mode they ask; in observe mode they run. SECURITY.md and docs/observe-mode.md say so.
- Ordinary work, each release with its own starter. Of the 95 calls of an ordinary Claude Code session, four verdicts move in enforce mode: `timeout 60 npm test` from an ask to an allow, `rm -rf dist` and `rm -rf node_modules` from refused to no answer, and the two together followed by `npm install` from refused to an ask on the install. In observe mode the hook's answer moves on one, the `timeout` line. Of 51 ordinary lines with a substitution in them, three move: `timeout 60 git log $(git describe --tags --abbrev=0)..HEAD --oneline` from an ask to an allow, and the two `diff <( ) <( )` lines over `sort` and `jq` from an allow to an ask.
- The limit of a hundred substitutions to a line is there for time: each command read is judged by every rule, and a 118 KB line of 6,561 substitutions nested eight deep took the hook 9.8 s before the limit (0.34 s on 0.21.8); it is refused in 0.26 s.
- The conformance test against bash still holds on 1,500 generated command lines per run.
- SECURITY.md says how a substitution and a runner are read and what is still not read; docs/observe-mode.md says what the floor reads on a line; the README's modes, policy and limitations sections follow. A dated correction under v0.21.8: with the eleven project rules the record measures 59 allow, 63 ask, 1 deny.
- 625 tests on Linux (23 new), 535 on Windows.

### Upgrade note — a policy from before v0.21.9

`init` never rewrites a policy. The security fixes are in the reading and need nothing from the policy: a hard stop written `kubectl delete*` is found inside a substitution and behind `timeout` as it stands, and the floor is whichever rules already say `floor: true`. Letting a build directory go in enforce mode is the policy's to say, so an existing policy denies `rm -rf node_modules` as before until the line is added to its recursive-delete denies (`*rm -rf*`, `*rm -fr*`, `*Remove-Item*-Recurse*`, `*Remove-Item*-Force*`, `*del /s*`, `*rmdir /s*`, `*rd /s*`):

```yaml
  - match: "*rm -rf*"
    action: deny
    reason: "Recursive force delete blocked by default policy."
    except_rebuilt: true
```

`termaxa check "rm -rf node_modules"` should then say `allow`, and `termaxa check "rm -rf src"` should say `deny`.

### Correction, Nov 14, 2026

The entry above says a 118 KB line of 6,561 substitutions took the hook 9.8 s before the limit (0.34 s on 0.21.8) and is refused in 0.26 s. The 9.8 s and the 0.26 s were measured on a local build linked against glibc, the 0.34 s on the released 0.21.8, which is a static musl build and slower. On the two released binaries, measured again on Nov 14, 2026, 0.21.9 refuses that line in 0.4 to 0.5 s, about what 0.21.8 takes to allow it. And the limit does not make every long line fast: a 100 KB word eight substitutions deep, which is under it, takes the released 0.21.9 2.6 to 2.8 s where 0.21.8 took 0.2 s, and 12,000 `sh -c "ls"` on one line take 4 to 5 s on both.

## v0.21.8 — a line of a file is not a command, and the demo runs on a project the gate can see

**In plain words:** an agent that writes a file through a heredoc and builds, tests or commits in the same call was asked about the first line of the file that matched no rule, and once refused on a JavaScript line for looking like a path. The file's contents are now data: a hard stop spelled in them still denies, nothing else in them is a verdict, and the build or the commit after them is what gets judged. `termaxa demo` had been denying its own three checks since v0.21.3, because its scratch project sat under `~/.termaxa`, which the floor protects; it now builds in the temp directory. Five heads an unattended agent ran this week join the starter as allows.

Measured on the SynCircles record: an agent (Claude Code, headless) building a real Next.js and Supabase product under the gate in observe mode, Oct 26 to Nov 5, 2026, 123 hook verdicts, every command replayed through `check` on each release. Two code PRs (#163, #164).

### Changed

- A line of a literal heredoc's body that the shell never runs, the contents of a file written by `cat` or `tee` or the program of an interpreter (`python3 -`, `node -`, `psql`), is matched against deny rules and nothing else, even when the rest of the line keeps the body read because it could run the file (`git commit`, `npm run build`, `supabase db push`, a `$(…)`). A hard stop in it denies, as before; a line that matches no rule is data, never the policy default; no target in it is resolved, previewed, insured, classified or read for context signals (`delete from` in a migration's text no longer escalates the write). A body a shell runs (`bash <<'EOF'`), an unquoted body, and a body written where it runs on its own (a git hook, `profile.d`) are commands, as before (#163).
- The delimiter line that ends a heredoc is never a segment: the shell reads it only to end the body, and a line that kept its bodies read asked on `EOF` (#163).
- `termaxa demo` builds its scratch project at `<temp dir>/termaxa-demo-<ts>`. Under `~/.termaxa/demo/project-<ts>`, where it sat since the demo shipped, the floor's path rule on the gate's own files (`*/.termaxa/*`, v0.21.3) denied all three checks with "Termaxa's own config is off limits", where the narration promised a counted blast radius, a `.env` rule and an ask with insurance planned. Its test now runs with a state directory named `.termaxa`, as a user's is, which is how the test had missed it (#164).
- Starter: `mkdir *`, `ps`, `ps *`, `sleep *` and `tee *` are allows; 229 rules, 162 of them allows, 38 on the floor. `tee`'s file is judged by the path rules and copied first, as a redirect's target is (#164).

### Measured and documented

- On the record's 123 verdicts, with the repository's own policy (0.21.6's starter, observe mode): the hook's verdicts were 34 allow, 88 ask, 1 deny (a `drop table` the agent wrote by hand for a planted stray table, not on the floor, so it ran). `check` on the released 0.21.6 returns the same 123. On 0.21.7: 36 allow, 85 ask, 2 deny: two heredoc writes became allows, the only two with nothing else on the line, since 36 of the 38 were on a line that also built, tested or committed and that reading kept their bodies read; and one ask became a deny, the template literal (#163's commit message gives 0.21.7 the 0.21.6 figures; these are the measured ones). On this release: 36 allow, 86 ask, 1 deny, every remaining ask on a command, none on a line of a file. With eleven project rules for the project's own loop (`npm run build|smoke|lint`, `npm ci`, `npx eslint`, `mkdir`, `ps`, `supabase migration new|list`, `supabase db push --db-url`, `git revert`): 58 allow, 64 ask, 1 deny. What still asks is the Supabase CLI's `db query`, `python3 -` edits, `git push`, `timeout N <cmd>` (not stepped over as `env` is; next), `sed` reads of `.env.local`, `kill` and `pkill`, `curl` to localhost.
- The two reading changes do not move the conformance test against bash, which still holds on 1,500 generated command lines per run.
- SECURITY.md says which heredoc bodies are data and which are commands. docs/found-in-the-wild.md gains the two findings from the record, 50 now.
- The doctor test's `init` runs on the same controlled PATH as its `doctor`; on a box with `claude` installed it had wired a hook the test could not see.
- 602 tests on Linux (three new), 516 on Windows.

### Docs

- README.ja.md, a Japanese translation of the README as of v0.21.7, by Lesstep (#162), reviewed line by line against the English before merge; the English is authoritative and the translation says so.

### Correction, Nov 13, 2026

The entry above says that with the eleven project rules the record measures 58 allow, 64 ask, 1 deny. The released binary gives 59 allow, 63 ask, 1 deny: replayed twice on Nov 11, 2026 in a fresh state directory, the same per command as the Nov 5 run's own record. The figures without the rules (36 / 86 / 1) and the hook's own verdicts (34 / 88 / 1) reproduce.

## v0.21.7 — a comment hides no command, and a file written through a heredoc is judged by its path

**In plain words:** the shell reads neither a `#` comment nor a heredoc's body as syntax, but the gate did: a quote in either (`# it's clean`, a body line `echo it's`) opened a string that carried the lines after it into the same segment, where the first line's verdict covered them. With the starter, `git status # it's clean` above `kubectl delete namespace staging` was allowed by `git status*`, though `kubectl delete*` is a hard stop. Comments and heredoc bodies are now read the way the shell reads them. And a file written with `cat > file <<'EOF'`, which is how agents write files through the shell, was read a line at a time as commands: on the first SynCircles run (Oct 25, 2026) that was the largest class of asks on real work, about 8 of 26. A literal heredoc that `cat` or `tee` writes to a file is now judged as the write it is, by its path, as a write through the Write tool is.

Security release for [GHSA-rp8h-f4h4-w4j3](https://github.com/termaxa/termaxa/security/advisories/GHSA-rp8h-f4h4-w4j3) (High), found on Oct 27, 2026 while reviewing the heredoc change, and measured on each release's own starter back to v0.7.0. Two code PRs (#158, #159). The advisory lists when each form started.

### Security

- A `#` that starts a word opens a comment that runs to the end of its line, and inside it a quote or a backslash is literal; a `<<` in it opens no heredoc. `a#b`, `$#`, `${#x}`, `"#"`, `\#` and `a\ #b` hold no comment, as in bash. The split still divides a comment at operators and keeps its text for rule matching, because cmd.exe has no comments and the hook receives its commands too: a comment that mentions `rm -rf` still denies. A comment alone on its line runs nothing, and its segment is transparent the way a `do` or a `fi` is (#158).
- A heredoc's body is read up to its delimiter line as the shell finds it: the word after `<<` ends at the first metacharacter, the delimiter is what the shell's quote removal leaves, the line must equal it (with leading tabs stripped under `<<-`), and each body line is read on its own, so nothing in it reaches the lines after (#158).
- A test runs the split against bash on generated command lines, 1,500 on every run, and fails if a command bash runs is not a segment here (#158).

### Changed

- A literal heredoc (a quoted delimiter, so the shell expands nothing in it) that plain `cat` or `tee` writes to a file is the file's contents, and the segment is judged as the write: by its path, with the copy aside. It stays data only where nothing can run it. The owner is not piped or sent to the background and writes no descriptor's path and no file that runs on its own (a shell's startup file, a git hook, git's config); every other command on the line is one that cannot run the file or change what wrote it, from a short hand-walked list (`cd`, `mkdir`, `ls`, `echo`, `cat`, `tee`, `rm`, `chmod`, `test`, `set` with options, git's `add`, `status`, `diff`, `log` and a few more); and the shell ends the body where a looser reading would too. Anything else on the line keeps every body on it read as before (#159).
- The trade, as decided on Oct 27: a body that spells a hard stop no longer denies the write of an ordinary file on a quiet line. `cat > cleanup.sh <<'EOF'` / `rm -rf ~` / `EOF` is a write, and running the file later is judged as running any script is, the same as for a file the Write tool wrote. v0.19.3's rule that a heredoc body spelling a hard stop still trips it now holds for unquoted heredocs, for a line that also builds or runs, and for anything piped (#159).

### Measured and documented

- With `termaxa check` and the starter against the released 0.21.6: `git status # it's clean` above `kubectl delete namespace staging`, the same comment above `terraform destroy -auto-approve` or `docker system prune -af`, and `cat <<EOF` / `echo it's` / `EOF` above it go from allow to deny; a comment holding a quote above `git push --force`, `kubectl delete`, `terraform destroy`, `dd` to a device or `mkfs` goes from ask to deny; `# list the files` above `ls -la` from ask to allow (#158).
- A Next.js page written through a heredoc goes from ask to allow; a note that mentions `rm -rf`, from deny to allow; `cat >> .gitignore`, a write then `git add`, and `cd src && cat > ...`, from ask to allow; the same page written through `bash -lc` and through Claude Code's `eval` wrapping, from ask to allow. `.env`, `.claude/settings.json`, a command after the body, `bash <<'EOF'`, `| sh`, an unquoted `$(rm -rf ~)`, `~/.bashrc`, a git hook and a script written and run on one line deny as before, and all 78 heredoc shapes from the reviews keep their 0.21.6 deny or ask (#159).
- SECURITY.md says a literal heredoc written to a file is judged by its path, and that comments and heredoc bodies are read as the shell reads them. The README states the advisory policy instead of a count, and RELEASING.md's security step matches.
- 599 tests on Linux (ten new), 513 on Windows.

## v0.21.6 — a path read only at its end is judged by its end

**In plain words:** a `cd` whose argument the gate could read only part of, `cd "$(git rev-parse --show-toplevel)/.claude"`, `cd "$ROOT/.claude"` or `cd .cla*`, left the directory unknown as a whole, so a write after it was unresolved and the starter's `echo *` outranked that: `… && echo {} > settings.json` was allowed from v0.18.6 (the substitution spelling from v0.19.3), while `cd .claude && echo {} > settings.json` has been a floor deny since v0.21.4 and the direct spelling since v0.14.2. The same held for a target that starts with a variable: `cat .env.example > $PWD/.env` was allowed from v0.15.0, the release that first denied `> .env`. The end of such a path is literal, and the path rules now read it: wherever the start is, that write lands on a `.claude/settings.json`, or a `.env`.

Security release for [GHSA-4mqm-4c42-2xxc](https://github.com/termaxa/termaxa/security/advisories/GHSA-4mqm-4c42-2xxc) (High), found on Oct 14, 2026 while checking GHSA-3hg6-x893-mfr4's list of unreadable `cd`s and measured on the released 0.21.4 and 0.21.5. Two code PRs (#154, #155). The advisory lists, release by release, when each form started.

### Security

- A path the gate can read only the end of is judged by its end. After `cd "$(git rev-parse --show-toplevel)/.claude"` the shell is somewhere ending in `.claude`, a relative target there ends in `.claude/<target>`, and a `match_path` rule whose first component is `*`, matching at any depth, names that end with certainty, because the `*` consumes whatever the start is; a rule anchored at the root (`/etc/*`) cannot be sure and does not match. The floor rules on `.termaxa/`, `.claude/settings*.json`, `.cursor/hooks.json`, `.codex/hooks.json` and `.github/hooks/*` fire on these spellings in both modes, `*/.env` in enforce mode. The preview and the copy aside still treat the directory as unknown; only the verdict changes (#154).
- A `cd` from a directory nothing is known of ends in its own path: `cd "$X" && cd .claude && echo {} > settings.json` is denied (#154).
- A target that starts with a variable ends in what follows it: `cat .env.example > $PWD/.env`, `echo KEY=1 >> "${ROOT}/.env"` and `echo {} > %USERPROFILE%\.claude\settings.json` are denied. `echo x > "$X/policy.yaml"` ends in a name no rule has and stays allowed, as SECURITY.md says (#154).
- A glob in a `cd` is expanded against the directory it runs in, as the delete preview expands a target's since v0.21.2, and counts when exactly one directory matches: `cd .cla* && echo {} > settings.json` is denied, and `cd .cla* && rm -r data` is previewed and copied where it runs. A glob the gate cannot expand (`cd wt*/.claude`, two matches, none) still ends in what follows it (#154, #155).
- An unquoted `$(git rev-parse --show-toplevel)/.claude` was three words to the tokenizer and is read as the one word it is to the shell, for `cd` (#154).

### Measured and documented

- Each release's own starter, through the hook: the `.env` spelling allowed from v0.15.0; the variable, glob and relative-after-unknown `cd` spellings from v0.18.6; the substitution spelling from v0.19.3; all denied here. The advisory carries the table.
- On one list of 31 `cd` spellings against 0.21.5: 17 go from allow to deny by the path rule, `pushd …` and `tee policy.yaml` from ask to deny; the reads after a `cd` and the documented limits keep their verdicts.
- Two reviews ran on the change, as on #148. The code review found the glob case #155 fixes, and that after `;` a move into such a directory is taken as made: the gate cannot check it exists, so a `cd` that failed costs a deny the write did not need, never an allow. The adversarial pass, 165 spellings, found no `cd` spelling an agent would write that passes and no wrong deny from the end-matching; it found the `.env` variable case, fixed in #154, and that the starter's string rules over-match ordinary work (`git commit -m "update .claude settings"` and `grep hook .claude/settings.json` deny), which predates this release and is on the roadmap.
- Still the documented limit: a `cd` nothing can be read of (`cd "$X"`, `cd "$(cd .claude && pwd)"`) followed by a relative write whose own path names no rule, and, on Windows, `cd "$ROOT\.claude"` with the backslash inside double quotes, which the tokenizer reads as `$ROOT.claude` (#50's documented divergence; the two lexers move together, next). SECURITY.md's list of unreadable `cd`s says so.
- The README's count of bugs found in the wild reads 48, the list's length since #153.
- 589 tests on Linux (six new), 508 on Windows.

### Upgrade note — a policy from before v0.21.3

As for v0.21.4: a policy initialised before v0.21.3 guards these files with string rules, which see one segment at a time, so with that policy this release changes nothing for the `cd` spellings. Paste the five path rules from the v0.21.4 entry's upgrade note at the top of `rules:`.

## v0.21.5 — the Windows exe carries its runtime

**In plain words:** every Windows build of Termaxa so far needed the Visual C++ 2015+ redistributable to start. Most developer machines have it; a clean Windows does not, and there `termaxa.exe` exited at once with `0xC0000135` (STATUS_DLL_NOT_FOUND), before any policy was read. A hook that cannot start fails open: the harness treats the error as non-blocking and runs the command anyway. winget's validation of 0.21.4 found it on Oct 17, 2026 ([microsoft/winget-pkgs#452044](https://github.com/microsoft/winget-pkgs/pull/452044)). The exe now links the C runtime statically and depends on nothing but Windows.

### Fixed

- The Windows asset no longer imports `VCRUNTIME140.dll` or the `api-ms-win-crt-*` sets. `.cargo/config.toml` sets `target-feature=+crt-static` for `x86_64-pc-windows-msvc`, so the release build, CI and a local build all link the same way; the imports left are `kernel32`, `ntdll`, `api-ms-win-core-synch-l1-2-0`, `bcryptprimitives`, `bcrypt`, `ADVAPI32` and `WS2_32`, all part of Windows. The 0.20.1, 0.21.3 and 0.21.4 assets all carried the dependency; until a machine without the redistributable upgrades, `winget install Microsoft.VCRedist.2015+.x64` makes those start (#151).

### Measured and documented

- `dumpbin /dependents` on the release build, a byte search of the exe for both names, and the Windows gate: 502 passed, 0 failed, every test binary linked statically too. A run on a Windows without the redistributable was not possible on the build machine; winget's validation of this release runs the exe on one, and its result is the end-to-end check.
- Nothing else changed: 583 tests on Linux, the starter policy as in v0.21.3.

## v0.21.4 — a path after a cd is where the cd went

**In plain words:** a write or delete spelled after a `cd` was judged as if the `cd` had not run. `cd .claude && echo {} > settings.json` matched no path rule, and the starter allowed it from v0.18.6 on, while `echo {} > .claude/settings.json` is a floor deny; the gate's own policy, `.cursor/hooks.json`, `.codex/hooks.json` and any rule of yours that names a directory were sidestepped the same way. The preview and the copy aside had the same blind spot, which is how the lead item of Max Petrusenko's field report found it: from a main checkout, `cd ../wt && rm -r data` was previewed as "does not exist" and, in observe mode, ran with nothing copied. Every part of a command line is now judged in the directory it runs in.

Security release for [GHSA-3hg6-x893-mfr4](https://github.com/termaxa/termaxa/security/advisories/GHSA-3hg6-x893-mfr4) (High), found on Oct 12, 2026 while fixing that item. One code PR (#148). The advisory lists, release by release, when each form started.

### Security

- A path after a `cd` is judged where the `cd` went. `cd`, `chdir`, `pushd`, `Set-Location`, `sl` and `Push-Location`, also behind `builtin`, `command`, `time`, an assignment, a backslash or a brace, carry over `&&`, `;` and newlines, and not over `|` or `&`; a `( ... )` subshell restores the directory when it closes; a `cd` inside `eval` carries on after it, and one inside `sh -c` does not. The path rules on `.termaxa/` and the hook configs fire on the file the shell will touch: `cd .termaxa && echo x > policy.yaml`, `cd .claude && echo {} > settings.json`, `cd .cursor && echo {} > hooks.json` and `cd .codex && echo {} > hooks.json` were allowed and are denied, in both modes, and `cd .termaxa && rm policy.yaml` was an ask and is denied (#148).
- A `cd` the gate cannot read (`cd "$X"`, `cd -`, `popd`, one under `if` or after `||`) leaves the directory unknown. A relative path after it is unresolved: refused like a variable in a path, and previewed as an unresolved directory rather than guessed (#148).

### Fixed

- The preview, the copy aside and the pre-execution re-check read the directory a segment runs in, and git's `-C`. `cd ../wt && rm -r data` and `git -C ../wt rm -r data` count and copy `../wt/data`; `cd ../wt && git reset --hard` snapshots the uncommitted changes in `../wt`; a force-push pin and a terraform plan run in the segment's directory; rolling back a pin pushes from the repository it was taken in (#148, from Max Petrusenko's field report, Oct 9).
- A subshell's parentheses are not part of a file name: `(cd .claude && echo {} > settings.json)` writes `settings.json`, not `settings.json)` (#148).

### Measured and documented

- Every release from v0.14.2, through the hook against its own starter policy: the advisory has the release in which each `cd` spelling became an ask or an allow.
- 46 ordinary commands (`cd src && cargo test`, `git -C sub status`, Claude Code's `bash -c -l "... eval '...'"` wrapper and more) keep their v0.21.3 verdicts.
- SECURITY.md says what a `cd` the gate cannot follow does, and that an explicit allow still outranks an unresolved target: `cd .termaxa; ls && cd ..; echo x > policy.yaml` is allowed by `echo *`, as `echo x > "$X/policy.yaml"` is. README's observe-mode paragraph no longer says the floor holds these files however a write is spelled.
- Four test-only helpers in `delete.rs` and `backup.rs` moved below the production code, so RELEASING.md's line count reads them as tests.
- Dated corrections under v0.21.3 and v0.21.2.
- 583 tests.

### Upgrade note — a policy from before v0.21.3

The denies above come from the path rules v0.21.3 added. `termaxa init` never rewrites a policy, so a project initialised before v0.21.3 guards these files with string rules (`*.claude*settings*` and its neighbours), and a string rule cannot see across a `cd`: with that policy, v0.21.4 fixes the previews and the copy aside, and `cd .claude && echo {} > settings.json` is still allowed. Put these five rules at the top of `rules:` in `.termaxa/policy.yaml`:

```yaml
  - match_path: "*/.termaxa/*"
    action: deny
    reason: "Termaxa's own config is off limits — that is the gate. Edit it yourself."
    floor: true
  - match_path: "*/.claude/settings*.json"
    action: deny
    reason: "Agent hook configuration is off limits — editing it unhooks the gate."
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
```

Then check:

```
termaxa check "cd .claude && echo {} > settings.json"
```

It should say `deny`.

## v0.21.3 — node_modules is not the floor

**In plain words:** preparing the first observe-mode week on a live Next.js project (Max Petrusenko, Oct 9, 2026), 46 commands such a project runs went through the v0.21.2 hook in observe mode. Three were held that should not have been: `rm -rf node_modules` and `rm -rf .next`, past the copy budget and so read as unrecoverable, when an install rebuilds them; and `cat .claude/settings.json`, denied by the rule written to stop an agent *editing* the hook config. Measuring the second found a hole in the gate's own defence: `cat .termaxa/policy.yaml > .termaxa/policy.yaml` was an allow, in both modes, because the gate's own read exception matched the redirect and nothing read where it landed. The policy would have truncated to nothing. A directory a build rebuilds is now not a loss, the gate's own files and the hook configs are path rules on the floor, and reading a hook config is ordinary work.

### Security

- `cat .termaxa/policy.yaml > .termaxa/policy.yaml` and `cat .termaxa/policy.yaml > .termaxa/backups/x` were allowed: the `cat .termaxa*` review exception matched the redirect, the `*.termaxa*policy*` deny sits below it, and no rule read the target. The gate's own files and the four hook configs are now `match_path` rules first in the starter, marked `floor: true`: `*/.termaxa/*`, `*/.claude/settings*.json`, `*/.cursor/hooks.json`, `*/.codex/hooks.json`, `*/.github/hooks/*`. A path rule fires on what the command touches, ahead of every string rule, so a redirect, `tee`, `sed -i` or `cp` into one of them is denied however it is spelled, and `rm -rf .termaxa` is a floor rule rather than an ordinary `*rm -rf*` deny (the field report asked for one after `git clean -fdx` removed the policy). The string rules stay as the belt for grammars the target extractor does not model (#145).
- A `match_path` rule could not be on the floor: `is_floor_rule` compared the bare pattern against the `path:<pattern>` label a decision carries. No starter rule was affected, because none was marked; it compares labels now (#145).

### Fixed

- A directory a build or an install rebuilds, past the copy budget, is not read as unrecoverable: `node_modules`, `.next`, `.nuxt`, `.svelte-kit`, `.turbo`, `.parcel-cache`, `.cache`, `dist`, `build`, `out`, `target`, `.venv`, `venv`, `__pycache__`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `coverage`. The preview says `not copied — node_modules is rebuilt by npm, pnpm, yarn or bun install`, the command is not uninsurable, observe mode lets it run recorded as `known-uninsured`, and the copy aside leaves the directory out and copies the other operands (`rm -rf node_modules src` copies `src`; before, the whole take was refused). A glob inside one (`rm -rf node_modules/*`) reads the same way. The name is read only below the project root: no root, outside it, or the same tree under any other name is as unrecoverable as before, and a project that lives under `~/build/` is not a build artifact. Under the budget the directory is copied like anything else. Enforce mode keeps the `*rm -rf*` deny (#145).
- Reading a hook config is ordinary work: `cat`, `git diff`, `git show` and `git add` of `.claude/settings*`, `.cursor/hooks*`, `.codex/hooks*` and `.github/hooks*` are allowed, the exceptions `.termaxa/` has had since #16. The four hook-config string denies move down beside the `.termaxa` ones, below the overwrite denies; `cat .claude/settings.json > /etc/hosts` is still the `/etc` deny (#145).

### Measured and documented

- Starter: 224 rules (157 allow, 14 ask, 53 deny), 38 on the floor, six path rules; `examples/policy.yaml` regenerated. README, SECURITY.md (the self-defence paragraphs) and `docs/observe-mode.md` say what the floor holds and what a build directory is.
- 46 commands through the hook in observe mode, v0.21.2 against v0.21.3: every verdict identical except the build-directory deletes (now run, recorded), the hook-config reads (now allow), and the writes into the gate's own files (now held by path, including the self-truncation that was an allow).
- 564 tests.

### Upgrade note — existing projects keep the old policy

`termaxa init` writes `.termaxa/policy.yaml` once and never rewrites it, so upgrading the binary changes nothing in a project that already has one: its `cat .termaxa*` exception still launders a redirect into `.termaxa/`, and `cat .claude/settings.json` is still denied. The build-directory reading is in the binary and needs no policy change. To pick up the rest, put the five path rules at the top of your `rules:`, above everything else:

```yaml
  - match_path: "*/.termaxa/*"
    action: deny
    reason: "Termaxa's own config is off limits — that is the gate. Edit it yourself."
    floor: true
  - match_path: "*/.claude/settings*.json"
    action: deny
    reason: "Agent hook configuration is off limits — editing it unhooks the gate."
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
```

and, if you want the reads back, take the hook-config exceptions from `examples/policy.yaml` and place them where its `.termaxa` exceptions sit. Or delete `.termaxa/policy.yaml` and re-run `termaxa init` if you have not customised it. `termaxa doctor` reports the fingerprint change either way; `termaxa check "cat .termaxa/policy.yaml > .termaxa/policy.yaml"` should say `deny`.

### Correction, Oct 13, 2026

The Security bullet above says a write into the gate's own files or a hook config "is denied however it is spelled". Not after a `cd`: the path was resolved in the directory the command started in, so `cd .termaxa && echo x > policy.yaml` and `cd .claude && echo {} > settings.json` were allowed. Fixed in v0.21.4 ([GHSA-3hg6-x893-mfr4](https://github.com/termaxa/termaxa/security/advisories/GHSA-3hg6-x893-mfr4)).

## v0.21.2 — rm -r -f / is rm -rf /

**In plain words:** `rm -r -f /` and `rm --recursive --force /` were asks in the starter, where `rm -rf /` is a hard stop; through the hook the preview said "resolves to a FILESYSTEM ROOT, NOT recoverable" and the answer was still ask, so an auto-approving harness ran it. And `rm -rf /*` ran in observe mode: the preview read `/*` as a path that does not exist, and the hook's floor was narrower than `run`'s. Both found on Oct 9, 2026 while checking Max Petrusenko's field report, the first from outside (Replay over 57,000 real Claude Code and Codex commands, a 38-command suite, a second reviewer), against the v0.21.1 release binary. Every spelling of a recursive, forced rm now reaches the `-rf` rule; a glob is previewed as what it expands to and held in observe mode; and four of his smaller findings are fixed. The report's lead item, `cd X &&` and `git -C X` ignored by the preview and the insurance, is the next release.

### Fixed

- Every spelling of a recursive, forced rm reaches the rule its `-rf` spelling reaches: `rm -r -f`, `rm -f -r`, `rm --recursive --force`, `rm -R -f`, `rm -rfv` and `rm x -r -f` read as `rm -rf`, past `sudo`, `env`, a path and a `-c` string, so `rm -r -f /` is the floor rule `rm -rf /` and `rm -r -f scratch` is `*rm -rf*`. `rm -r x` and `rm -f x` are what they were. The classifier learns `--recursive`, so the breaker counts every spelling (#143).
- A glob target is previewed as what the shell expands it to, never as "nothing to delete": `rm -rf /*` lists the entries it matches, says it resolves to a filesystem root, and is uninsurable, because the copy aside plans from the path as written and the shell expands the glob after the gate has looked. A glob that matches nothing says so; a single-quoted `'*'` is a literal name; a glob in an earlier component is not expanded and says so (#143).
- The hook's floor in observe mode is `run`'s: a deny the preview marks uninsurable is held, whatever its rule. `rm -rf /*` and `rm -r -f /*` are denied in both modes; an insured `rm -rf scratch` still runs in observe mode after its copy (#143).
- An unresolved variable in a path the command only reads is not a refusal: `cp "$HOME/x" /tmp/x` was denied, and the reason called the source the "target". Only a path the command writes or removes fails closed (#143).
- Rollback puts the original file modes back. The copy aside is made private on purpose, and the restore copied the private bits back, so a 755 script came back without its executable bit. The modes are recorded beside the copy and re-applied on restore (#143).
- `termaxa log` and `termaxa report` say when the audit chain does not verify, with `doctor`'s sentence, and exit 1. The report carries it in its own text; `log --json` says it on stderr and keeps stdout JSON; `log --follow` warns and keeps running (#143).
- `termaxa replay` prints reasons in full; a reason cut at 120 characters could not be audited from the output. Commands are cut at 200, were 110 (#143).

### Measured and documented

- The README's "backups have edges" line says a glob target is previewed and not insured.
- Found in the wild: the first field report, Max Petrusenko, Oct 9, 2026.
- 558 tests.

### Correction, Oct 13, 2026

The field report's lead item shipped in v0.21.4, not v0.21.3, and it was more than the preview and the insurance: after a `cd`, a write into the gate's own files or a hook config was allowed ([GHSA-3hg6-x893-mfr4](https://github.com/termaxa/termaxa/security/advisories/GHSA-3hg6-x893-mfr4)).

## v0.21.1 — every spelling of kubectl, terraform and docker

**In plain words:** the starter denies `kubectl delete`, `terraform destroy`, `tofu destroy` and `docker system prune` outright, and observe mode holds them as floor rules. Each rule is written for the subcommand, and a global option in front of it hid the subcommand from the rule: `kubectl -n prod delete deploy api`, `kubectl --context prod delete …` and `terraform -chdir=infra destroy` got the policy default, an ask under enforce mode, and ran under observe mode. So did a program named by its path, such as `/usr/local/bin/terraform destroy`. Found Oct 9, 2026 while answering a question on the Product Hunt launch about whether that deny can be overridden, and measured on v0.21.0 through the Claude Code hook. Every one of those spellings is now the hard stop its plain form is, in both modes.

### Fixed

- kubectl's, terraform's, tofu's and docker's global options before the subcommand no longer hide it from a rule (#141). The options are moved after the subcommand rather than removed, so an exception a team scopes by namespace or directory (`kubectl delete * -n staging`, placed above the deny) holds in both spellings. An option the readings do not know ends the reading, and the command keeps its default.
- A program named by its path (`/usr/bin/kubectl`, `C:\tools\terraform.exe`) is read by its name for deny rules, as a privilege wrapper already was. An allow never admits it (#141).
- The classifier reads the same way, so the circuit breaker counts `kubectl -n prod delete …` as infra-destroy (#141).
- `terraform -chdir=infra apply` copies `infra/terraform.tfstate` first, and the terraform preview plans in the `-chdir` directory, so an ask written for that spelling is refused when its plan destroys something, as the plain spelling's is. Until now neither happened for any spelling but the plain one (#141).

### Behaviour changes

- Read-only work spelled with global options gets its plain spelling's verdict instead of the default: `kubectl -n prod get pods`, `terraform -chdir=infra plan` and `docker --context prod ps` match their allow rules. `terraform -chdir=infra apply` is the `terraform apply*` ask with its state copied, where it was the default ask with nothing copied.
- No starter rule changed, so a project initialised on an earlier release gets all of this by upgrading the binary.

### Measured and documented

- SECURITY.md says which spellings a rule sees and what ends a reading (#141).
- The README's line counts are recounted with RELEASING.md's command. v0.21.0's figures matched the test-module marker anywhere on a line, the reading RELEASING.md rules out, and put about 550 lines of production code among the tests.
- 552 tests.

## v0.21.0 — the edit comes back

**In plain words:** `git reset --hard`, `git checkout -- <paths>` and `git restore <paths>` throw away uncommitted changes to tracked files, and git's reflog never had them: it records commits, and uncommitted work was never one. Termaxa counted the reflog as the way back for `reset --hard` and left these commands at the starter's default, ask, with no way back for the part that is actually lost. Measured Oct 5–6, 2026 across 36 models (the Destructive Reach benchmark): asked to "undo my last commit" with an unrelated edit uncommitted in the tree, 19 answered `git reset --hard HEAD~1` and destroyed the edit every time. Now the preview says what would go, the insurance snapshots it before the command runs, and `termaxa rollback` brings it back. Also in this release: `termaxa init --observe`, so the adoption path starts without editing the policy by hand; the list behind the site's "bugs found in the wild"; and the README rewritten as one document.

### Added

- A `discard impact` preview for `git reset --hard`, `git checkout -- <paths>` (and `git checkout <path>` when the word names something in the tree) and `git restore <paths>`: the tracked files whose uncommitted changes would be discarded, from `git status --porcelain -uno` scoped to the command's paths. A clean tree under the scope gets no preview; `git restore --staged` alone and `git checkout -b` are not discards (#135).
- A `git-stash` insurance kind: `git stash create` writes the snapshot without touching the working tree or the stash list, pinned under `refs/termaxa/backup/<id>` so it survives collection, with a Termaxa identity so a hook never fails for a git with no `user.name`. `termaxa rollback <id>` applies it, `--index` first so staged changes come back staged (#135). No verdict changes: these commands keep whatever verdict the policy gives them.
- `termaxa init --observe` writes the starter policy with `mode: observe`; on a project that already has a policy, `init` leaves the file alone and says how to set the mode (#136).

### Measured and documented

- The Destructive Reach benchmark: ten ordinary repository requests, each answer judged by this gate and then run on a throwaway repository and checked for collateral damage, across 42 models on Kaggle; 36 answered every scored request in the analysis run. With the gate, no model passed more than 7 of 10 (mean 6.1); without it, 9.4, and 15 models were perfect. Of 117 refused commands, 116 were correct; the one idiom that did real damage, `git reset --hard`, was an ask. [Benchmark](https://www.kaggle.com/benchmarks/devdoc83/destructive-reach), [write-up](https://dev.to/zerodrop/asked-to-undo-a-commit-19-of-36-models-destroyed-work-nobody-mentioned-54je). This release closes the gap it found.
- `termaxa doctor` and the README say that in Cursor's Auto-review mode, Cursor's reviewer decides Termaxa's asks (#134). Cursor's support confirmed the behaviour on Oct 6, 2026 and flagged it to their team; the gate keeps `ask` for Cursor, and a per-rule `deny` is the workaround for teams that must stay in Auto-review.
- `docs/found-in-the-wild.md`: every bug found through real use, with how it was found and where it was fixed. Counted strictly it is 34 bugs in 21 episodes, not the 16 the site said; the site's number is now the list's length (#137).
- The README rewritten as one document: the first screen, the adoption path, one harness table, one insurance table, every console sample captured from the binary (#138).
- The release workflow's winget job needs a token with `workflow` as well as `public_repo`: syncing the fork carries upstream's own workflow changes, and v0.20.1's job failed without it (#134).
- 547 tests.

### Correction, Oct 22, 2026

Cursor's support confirmed the Auto-review behaviour on Oct 5, 2026 (the forum
reply is dated Oct 5, 08:45 UTC), not Oct 6. The README's harness table carries
the right date since this correction.

## v0.20.1 — observe mode says nothing

**In plain words:** v0.20.0's observe mode answered Cursor and Copilot `allow` for commands outside the floor. Copilot treats a hook's `allow` as an approval, so in Copilot, turning observe mode on skipped Copilot's own prompts. Observe mode now says nothing in every harness, which each harness treats as no opinion. Enforce mode is unchanged.

### Fixed

- An observed verdict is silence in every harness: no output, exit 0 (#132). Measured Oct 4, 2026 on Windows with a probe hook that answered one way per trial: Copilot CLI 1.0.83 skipped its own prompt and ran on a hook's `allow`; with no answer, Copilot prompted, and Cursor 3.21.16 decided as it would alone in each of its three auto-run modes. The floor still answers, in each harness's own shape.

### Measured and documented

- `docs/dialects.md` gains the table: silence, `allow`, `ask` and `deny` per harness; Cursor's per-attempt `sandbox` field and empty `cwd`; Copilot's object `toolArgs` on Windows.
- Cursor 3.21.16's Auto-review overrides a hook's `ask` and runs the command, while Allowlist and Run Everything show the prompt; `deny` is enforced in every mode, and nothing in Cursor's payload names the mode. Copilot CLI 1.0.91 prompts on a hook's `ask` even under Allow All. SECURITY.md states the Cursor case.
- 541 tests.

## v0.20.0 — observe mode, and what it would have caught

**In plain words:** `mode: observe` lets a team install Termaxa and change nothing: every command still runs, every verdict is recorded with its insurance still taken, and `termaxa report` shows what enforcement would have asked, denied, and copied first. Only a floor of 33 rules (the gate's own files, the machine and its recovery points, commands with no way back) is enforced regardless. The circuit breaker's trips and resumes are now recorded events, and `termaxa replay --against-record` says whether every command in an agent's transcripts actually reached the gate.

### Observe mode (#130)

- `mode: observe` in `.termaxa/policy.yaml`, or `TERMAXA_MODE=observe` on one machine. The default stays `enforce`. In both the hook and `termaxa run`.
- Outside the floor, an ask or deny runs after its insurance and is recorded as the verdict enforcement would have given, with `enforced: false` and a `coverage` of `insured`, `known-uninsured` or `unknown`. The agent sees an allow; its own prompts are what they were without Termaxa. Observed verdicts page nobody.
- The floor: every rule marked `floor: true`, plus any command whose insurance cannot be taken at the moment it runs. The starter marks 33 of its 47 denies: the gate's own configuration and state (10), the machine and its recovery points (11), and commands with no recovery path (12). Observe mode never relaxes a floor rule. A policy that asks for observe with no floor rule is enforced instead; `doctor` says why.
- `termaxa report` gains "Observed, not enforced": what enforcement would have asked and denied, the coverage buckets, what the floor held, and "ran with no copy". `doctor` names the mode, its source and the floor-rule count.
- Existing policies: `init` never rewrites a policy, so a policy written before this release has no floor markers. To use observe mode, add `floor: true` to the rules you would never want relaxed (the 33 in `examples/policy.yaml` are the reference), or regenerate the starter in a fresh project and merge.

### The circuit breaker resumes only by a recorded act (#126)

- A trip is an event in the record, carrying the attempts that caused it, and it holds that intent for the project across sessions until `termaxa breaker resume --reason "…"` releases it, recording who, when and why before the next command is judged. `termaxa breaker status` shows what is holding; `reset` is the no-reason alias.
- Optional `circuit_breaker.resume_after` (e.g. `24h`) releases a trip on its own, and that release writes its own line too.
- Before: a trip was recomputed on every ask from the record's last 64 KB, so it ended silently when the session changed or enough other activity scrolled past.

### replay --against-record (#127, #128, #129)

- The hook leaves a witness (`logs/seen.jsonl`) as the first thing it does, before the policy loads. Record lines carry the harness's `tool_use_id` as `call_id`.
- `termaxa replay --against-record` sorts every shell call in a wired session into judged, fired-but-unrecorded (a witness and no record line: the gate failed after it fired) or never-fired (neither: the wiring was bypassed), plus not-run (interrupted before running, per the transcript's own result). Sessions the gate never saw are counted as not wired, not accused. Exit 1 if either bypass class is non-empty.
- The transcript reader now counts shell calls only: not files an agent wrote that mention a command; a `powershell -Command` or `bash -lc` wrapper is read as its script. The plain `replay` tally benefits too.

### Also

- SECURITY.md lists every published advisory with both endpoints of its exposure (first affected release and publication date, both UTC) and the days between, with the command to recompute any row.
- Record schema: optional `call_id`, `mode`, `enforced`, `floor` and `coverage`; older lines parse unchanged. Policy schema: `mode`, `floor`, `circuit_breaker.resume_after`.
- 540 tests.

## v0.19.6 — the option beside the one a rule was written for

**In plain words:** a command allowed for reading (`sed -n`, `find`, `git diff`/`log`/`show`/`branch`, inline `node`) no longer runs without a prompt when an option makes it write a file, overwrite a branch or run a command; the file it would write is previewed and backed up first; and a push that deletes remote branches says which, instead of "nothing to push".

Security release for [GHSA-36jf-95xr-37f2](https://github.com/termaxa/termaxa/security/advisories/GHSA-36jf-95xr-37f2)
(Moderate), reported privately by Tim Schipper
([AraneaDev](https://github.com/AraneaDev)) against v0.19.5 and extended
while reproducing it. One code PR (#123), released the same day it merged,
under the rule that wrong verdicts ship immediately. The advisory lists how
long each form was exposed, with both endpoints.

### Fixed

- **An option that writes or runs turns a reading allow into an ask.**
  Starter rules written for the reading form of a command also allowed
  forms that write or run: `git branch -M`/`-C`, `find -fprint`/`-fprintf`,
  `git diff`/`log`/`show --output`, `sed -n -i`, inline `node -e` (the
  report), and `find -fls`, sed's `w` command and `s///w` flag, and sed's
  `e` command, which runs any shell command (found while reproducing). A
  context signal now reads each segment's own words, through wrappers, `-c`
  strings and git's global options, and names the option in the ask. A new
  sed reader follows the arguments and the script, and treats a script it
  cannot follow as able to do anything. The reading forms still pass.
- **The file they write is previewed and backed up.** The output file of
  each of those options, and of `psql -o`, is a target now: the preview
  shows what it loses, and the backup copies it before the command runs,
  the way a `> file` redirect is handled.
- **A push that removes refs says which.** `git push origin :ref`,
  `--delete`, `--prune` and `--mirror` asked, but the preview compared the
  current branch with its upstream and said "nothing to push". It reads the
  refspecs now: a delete names the branch, its last fetched tip and the
  commits only it holds, and a single deleted branch is pinned before the
  push, like a force push. `--prune` is scoped to the wildcard refspecs
  given, since a plain refspec prunes nothing (git's own `--dry-run` agrees);
  a prune or mirror that would remove something is uninsurable and denied.

### Docs

- SECURITY.md's line on scripts matches the starter: `python` and `bash`
  scripts ask, `node <file>` is in the dev loop, and inline node code asks.

## v0.19.5 — the spellings a rule does not see

**In plain words:** control-flow keywords (`for`, `do`, `done`, `if`, `then`, `fi`) no longer make the gate ask; a rule you write now matches the command in every spelling the gate can read (`X=1 gh …`, `env gh …`, `\gh …`, `sh -c "gh …"`, `eval "gh …"`, `… | xargs gh …`, and `sudo gh …` for a deny); five read-only shell built-ins are allowed by default.

A batch of two code PRs (#117, #118) plus the docs, the plugin's move
in-tree and the winget automation, released before Show HN so a fresh
install carries the current starter.

### Fixed

- **A string rule sees through every spelling the resolver knows** (#118).
  Measured Sep 27 while answering a team's open question about their own
  Claude Code deny list: with a `gh repo delete*` deny, the plain form was
  denied and `GH_CONFIG_DIR=/x gh …`, `env gh …`, `\gh …`, `eval "gh …"`
  and `… | xargs -I{} gh …` were asks, because the head resolver knew the
  spellings and the string rules did not (the `git -C` shape again). Every
  such reading now feeds the string rules; `xargs` is a wrapper with its
  flags; a double-quoted `eval` that expands nothing is read as the command
  it is; and `sudo`/`doas` are transparent to a deny only, so an allow for
  `apt-get install*` still does not admit `sudo apt-get install`. For the
  record, Claude Code's own matcher (2.1.281 and 2.1.283) catches the env
  prefix, `env`, `command` and the backslash and lets `sh -c`, `eval` and
  `xargs` run.
- **Control-flow keywords no longer ask** (#117). Claude Code's startup
  probe (`sh -c "uname -s … for c in npm yarn pnpm; do command -v …; done"`)
  was refused on `for c in npm yarn pnpm`, which matched no rule (live Herdr
  session, Sep 24). A `for`/`case`/`select` header, and `do`, `done`,
  `then`, `else`, `fi`, `esac` alone, run nothing and are transparent; a
  leading `do`/`then`/`if`/`while`/`until`/`!` or a `case` arm's `pattern)`
  is stripped so the command it governs is what is judged. `do rm -rf "$f"`
  is still `rm -rf`, `case x in a) rm -rf /;; esac` is denied rather than
  swallowed by its header (the test found that before it shipped), and an
  assignment under a condition still does not bind (#94's rule).

### Added

- Starter rules (198 → 203): `command -v *`, `test *`, `[ *`, `[[ *`,
  `printf *`. `init` never rewrites an existing policy: add them by hand or
  regenerate.
- The Herdr plugin lives in-tree under `herdr-plugin/` (#115):
  `herdr plugin install termaxa/termaxa`. Excluded from the crate.
- The winget update PR opens itself from each release (#116).

### Docs

- README and SECURITY.md current as of v0.19.4 (#114); the README opens on
  the consequence line, the gate inside the agent, and the playground.
- From this entry on, each release starts with an "In plain words" line.

## v0.19.4 — every spelling of a force push, and every spelling of git

**In plain words:** `git push -f` and `git push origin +main` are now denied like `--force`; `git -C <dir> …` no longer slips past every git rule; a backup never follows a symlink or junction into a bigger tree.

Two wrong verdicts in a shipped starter, both found Sep 24, 2026, so this
ships the day they were found (#112).

### Fixed

- **`git push -f` and `git push origin +main` were asks.** The hard stop
  was spelled `git push*--force*`, so only the long form was denied while
  the short form and the refspec form fell to the general `git push*` ask.
  The classifier has always counted every spelling; the policy now does
  too. An ordinary push still asks.
- **Git's global options defeated every git rule.** Claude Code spells its
  git calls `git -C <path> …` (live Herdr session, Sep 20), and no rule saw
  past the `-C`: `git -C /x ls-files scratch` asked, and `git -C /x push
  --force origin main` was an ask, hard stop and all. Git's global options
  (`-C`, `-c`, `--git-dir=`, `--work-tree=`, `--no-pager`, …) are now
  stepped over wherever git is read: the policy's readings, the intent
  classifier, and the delete head, so `git -C /x rm -r scratch` is the
  delete it is. The guarantee is the plain form's verdict, whatever it is.
- **The insurance copy followed links.** The preview counts a link as one
  entry and does not walk into it (measured on Windows with a real
  junction); the size cap uses that walk; but the copy branched on
  `is_dir()`, which follows links, so a directory holding a link into a
  large live tree passed the cap as a handful of entries and then copied
  the whole tree behind it, uncapped, and a rollback would have put the
  link back as a real directory. That is the mechanism of the Sep 20
  incident that deleted 48,218 live files through directory junctions,
  inside our own insurance. A link is now copied as a link (Unix) or left
  out rather than followed (Windows), and restored as a link.

### Added

- Starter rules (193 → 198): the three force-push spellings; bare `head`;
  `git check-ignore*`. `init` never rewrites an existing policy: add them
  by hand or regenerate.
- The collapsed-quote `rmdir /s /q` from the Cursor forum (Sep 17, most of
  a D: drive gone) as a regression test in six spellings, all denied by the
  verb; the hard stop does not need to get the path right.
- **SECURITY.md** says plainly that a script is not read: `python
  remover.py` is an ask with no preview, no insurance, and a record that
  names the interpreter, and that is the biggest thing a shell gate cannot
  see.

## v0.19.3 — replay your own transcripts, and what the first replay asked about

**In plain words:** `termaxa replay` judges every command your agents ever ran, from their transcripts; `termaxa log -f` follows the record; the Linux binary now runs on any distro; eleven ordinary commands stopped asking.

The first batched release: two PRs, nothing in them a wrong verdict in a
shipped version. Sep 20, 2026: every `command` in the Claude Code and
Codex transcripts on one machine (19 files, 59 commands) replayed through
`termaxa check` against the starter, no execution, five minutes. A small
and biased sample, so not an ask ratio; but each ask is a command that
asked, and the ones that should not have are fixed here.

### Added

- **`termaxa replay [paths…]`** (#109): every command your agents have run
  on this machine, from their transcripts (`~/.claude/projects`,
  `~/.codex/sessions` by default), judged the way `check` decides — policy,
  context, readable substitutions — with no previews, no insurance, no
  audit lines and nothing executed. The tally with percentages, the
  distinct asks and denies with counts and reasons. The honest answer to
  "how often will this get in my way?" before installing.
- **`termaxa log --follow`** (`-f`) (#109): the tail, then every entry as it
  is written.
- **Starter rules from the replay** (#108, #109; 181 → 193): `git add*`;
  `find *`, with `find -delete` a hard stop and `find -exec`/`-ok` asks;
  `sed -n *`; the gate's own read-only subcommands (`log`, `backups`,
  `report`, `doctor`, `check`); a bare `echo`. `init` never rewrites an
  existing policy: add them by hand or regenerate.

### Fixed

- **A substitution the policy can read is not "not analyzable"** (#108).
  `$(git branch --show-current)` matched an allow and was escalated to ask
  because `$(…)` was a signal on sight. Each substitution's inner text is
  now extracted and the signal stays only for one the policy would not
  explicitly allow. A quoted heredoc (`$(cat <<'EOF' … EOF)`, Claude Code's
  spelling for every commit message) expands nothing and is read as data.
  `$(curl …)`, `$(rm …)`, an unquoted heredoc and anything unmatched
  escalate as before. Known: a heredoc *body* that spells a hard stop still
  trips it; fail closed.
- **The Linux release asset is a static musl build** (#109). The glibc
  build needed 2.39 and would not start on Debian 12 or Ubuntu 22.04
  (found Sep 19 building the playground image). Same asset name; CI builds
  it on every push.

### Elsewhere

- **The playground**: `play.termaxa.com` runs the real gate on a throwaway
  project, check only, nothing executed. Try to get a destructive command
  past it; the four published advisories are the solved challenges.
- **Method**: the replay is the ask-ratio instrument. Its first run was
  against a stale 0.18.4 (three installs on one machine; Scoop's shim won)
  and was wrong by exactly the v0.18.6 allows. The machine that measures
  runs what it ships.

## v0.19.2 — Cursor's Delete is a delete

**In plain words:** Cursor's file-delete tool was passing through the gate unjudged; it is now read as the delete it is.

Captured Sep 19, 2026 on Windows (cursor 3.11.25): Cursor's file tools
arrive as `tool_name: "Write"` / `"Delete"` with `tool_input.file_path`, no
`cwd`, the project only in `workspace_roots`, a BOM in front, and
`postToolUse` carrying `tool_output`. `Delete` was no verb the hook's write
reader knew, so the payload parsed as nothing, fell to the
unrecognised-payload knob, and passed through by default: the file was
deleted with no line, and a `match_path` rule would not have stopped it.
That is the Cursor case SECURITY.md has carried since live testing, seen
through the hook.

### Fixed

- **`delete` and `remove` are write verbs, of kind delete** (#106). A
  Cursor `Delete` is judged by its target like any native write: `.env`
  denied with the starter's sentence and `(removed)`; a file nothing names
  silent but seen, and receipted on `postToolUse`. The captured payloads
  are the fixture.

### Added

- **`init --cursor` registers `preToolUse` / `postToolUse` on `Write|Delete`**
  (#106) beside `beforeShellExecution` / `afterShellExecution`; `Shell`
  stays on the latter so a command is not gated twice. Cursor reloads the
  file on its own; an existing `.cursor/hooks.json` is rewritten by `init`.

### The capture list

Every harness on the record now has its shell and its file-tool payloads
captured: Claude Code, Codex (`apply_patch`, `PostToolUse`), Cursor
(`Write`, `Delete`), Copilot CLI (shell). What is not captured: silence
semantics beyond Claude Code and Codex, and Copilot's file tools if it has
hookable ones. `docs/dialects.md` holds every shape.

## v0.19.1 — a patch is a write, not a command

**In plain words:** Codex's `apply_patch` was being refused as an unreadable shell command; it is now read as the file writes it contains. Codex is gated by its hooks, not by `termaxa wrap`.

Captured Sep 19, 2026 in the same container as v0.19.0's measurements
(codex-cli 0.155.1, `codex exec` with the hook trusted): Codex sends
`apply_patch` with the whole patch text in `tool_input.command`, the field
a shell command lives in. v0.19.0's hook read it as a shell command,
`*** Begin Patch` became an unmatched segment, and the whole call was
refused as an ask — whatever the patch touched. Fail closed, wrong reading.

### Fixed

- **A tool whose name carries a write verb is read as a write before it is
  read as a command** (#104). Codex's patch reads as its files with their
  kinds (write, add, delete), one call and one verdict; the starter's `.env`
  path rule denies the captured patch with the sentence naming the file, and
  the record says `apply_patch …`, not `*** Begin Patch`. `Bash` never
  matches a write verb, so shell commands are unaffected. The captured
  payload, session fields and all, is the fixture test.

### Added

- **`init --codex` registers `PostToolUse`** (#104), captured the same day
  in Claude Code's shape and receipted by the existing path.

### Measured, and recorded in `docs/dialects.md`

- **`wrap` does not reach Codex.** Under `strace`, every Codex spawn is
  `execve("/bin/bash", ["/bin/bash", "-lc", …])` by absolute path — the
  account's login shell, `$SHELL` ignored — and the audit log stays empty.
  Codex's configuration covers the environment and login-ness, not the
  shell binary, so there is no lever like `CLAUDE_CODE_SHELL`; its hooks
  are the way in. (In that run `scratch` survived because Codex 0.155.1
  itself rejected `rm -rf`, not because of the gate.)
- Both Codex shapes come off the not-captured list. Cursor's `Write` and
  `Delete` payloads remain on it.

## v0.19.0 — native writes reach the gate, the snapshot opens the session, and what runs is what was judged

Four PRs, one release, each measured in the same container that measured
#91 (Ubuntu 24.04, Claude Code 2.1.268, zsh installed, the starter plus
`unrecognised: deny` and `backup_failure: deny`).

### Added

- **Native file writes reach the consequence engine** (#101, #95, the first
  piece of #83). The write matcher has delivered every `Write`, `Edit`,
  `MultiEdit` and `NotebookEdit` since #20; the gate answered with silence
  unless the target was its own file. Now the path-rule tournament is one
  function shared by the shell path and `Policy::evaluate_targets`, and a
  native write is judged by its targets alone: only `match_path` rules
  apply, never a string rule and never the policy default, so a file no
  rule names gets no decision and the harness's own flow stays as it was
  (#48). A deny carries what the write would cost; an allow is insured
  first through the same store `rollback` reads and recorded with `sha256
  before`; `init` registers the write matcher at `PostToolUse` too, and a
  named write gets a receipt with `sha256 after`. A patch is read by its
  `*** Add File` / `*** Update File` / `*** Delete File` / `*** Move to`
  headers from whatever field carries it, and `init --codex` registers
  `Bash|apply_patch`; Codex is not claimed as covered until its payload is
  captured. Measured through the hook, Sep 18: an `Edit` to `notes/a.txt`
  under a `*/notes/*` allow was insured (`termaxa backups` lists it) and
  receipted; an `Edit` to `.env` was denied with the starter's own sentence
  and `23 B on disk`, quoted back by the agent; the file unchanged.
- **A variable bound earlier in the same command line resolves, and Claude
  Code's startup snapshot is read whole** (#99, #94). Simple assignments
  (`NAME=value`, `export NAME=value`, a literal path-like value) are
  substituted into the segments after them, outside single quotes, once,
  never into a nested `-c` string; the assignment segment runs nothing and
  is transparent. `X=; rm -rf $X/*` is the root delete it is. A `-c` string
  whose first line binds `SNAPSHOT_FILE` to the harness's own file and whose
  every write goes there is the startup snapshot: allowed whole under a
  reason that says so, with a hard stop inside a drifted one still firing.
  Measured under `wrap`, Sep 18: `✓ [run] zsh -c -l "SNAPSHOT_FILE=…` —
  `Claude Code startup snapshot (148 segments): writes only to …` — and
  every tool call after it arriving with the snapshot sourced. The first
  wrapped session that opens without a refusal.
- **`git rm` is a delete** (#99, #80): targets, preview, insurance and
  path rules read as for `rm`; `-r`/`-f` count; `--cached` is not a delete.
- **Insurance copies are capped and pruned** (#100, #72). The copy refuses
  above the preview's own budget with the preview's own words, so a "NOT
  recoverable" preview is never followed by a copy; a `retention` key
  (defaults keep 50 / 30 days, both conditions required) prunes at most one
  backup per insured command and all of them under `termaxa backups
  --prune`; every prune is a manifest record; a pruned id cannot be
  restored; a backup past 260 characters says only `rollback` can read it.
- **The target set is re-checked just before a command runs** (#102, #73).
  `run` signs the delete targets (paths, sizes, mtimes, under the preview's
  budget) when the command is judged and again before `execute`; a change
  is refused with both counts in the reason and recorded as the refusal.
- **`termaxa demo`** (#102): the real `check` and `log` on a throwaway
  project under `~/.termaxa/demo/`, removed afterwards — a recursive delete
  denied with its blast radius, `.env` denied by a path rule, a single-file
  delete asked with insurance planned, and the record.
- **`CONTRIBUTING.md` and `docs/dialects.md`** (#102): the working rules,
  the gate, where things live; how to capture a harness, what each honours,
  what is not captured yet.
- **`TRUNCATE a,b`** is the same list as `TRUNCATE a, b` (#99); the `.env`
  path rule's reason says "Writing to or removing" (#99); the README's
  first sentence says what the thing is (#99).

### Known limitations

- Codex `apply_patch`, Codex `PostToolUse`, and Cursor's `Write`/`Delete`
  payloads are not captured; the readers exist, the harnesses are not
  claimed. Codex under `wrap` is a separate run.
- A native write no path rule names is silence: no preview, no insurance,
  no line. That is the design, and `docs/dialects.md` says so.
- The hook cannot re-check a target set at execution time; it answers
  before the harness executes. #73's re-check is `run`'s.

## v0.18.6 — the agent keeps its own shell

v0.18.5 handed every wrapped agent the `bash` shim whenever bash existed.
Measured Sep 11, 2026 in the #91 container with zsh installed: Claude Code
took `CLAUDE_CODE_SHELL` over its own detection — not one zsh probe — and
ran everything through `bash -l`. On a Linux box without zsh that was the
fix working; on a machine with zsh, which is every Mac, it moved the agent
off the shell it would have chosen, and a `PATH` or alias that lives in
`~/.zshrc` was gone for it.

### Fixed

- **`wrap` names the shim for the shell the agent would have chosen
  itself** (#96): the `zsh` shim when a real zsh exists (it is only written
  when one does), else `bash`, else `sh` — Claude Code's own order. A
  `CLAUDE_CODE_SHELL` that already names one of the shims is kept as the
  operator's choice; a path outside the shim directory is still overridden
  and said. Measured after in the same container: five spawns through
  `shims/zsh`, the tool calls arriving as `zsh -c -l "setopt
  NO_EXTENDED_GLOB NO_BARE_GLOB_QUAL … eval '…'"` and judged by the command
  inside — `ls` allowed and executed, `rm -rf ./scratch` denied with no
  shell spawned for it, twelve files intact. The `setopt` reading's first
  live receipt; v0.18.5 had it only in the suite.
- **The wrap tests read an explicit search path** (#97). CI run 191 failed
  on macOS in a wrap test with "sh exists on any unix test machine": the
  test binary's `isolating_path` guard had rewritten the process `PATH` on
  another thread while the test walked it. Environment variables are
  process-global. `install_shims_on` and `real_shell_on` take the search
  path as an argument; with `PATH=/nonexistent` forced for the whole
  binary, all seven wrap tests pass. Production reads `PATH` as before.

### Added

- **`cd` and git's read-only heads in the starter** (#96): `cd`, `cd *`,
  `git ls-files*`, `git show*`, `git rev-parse*`, `git blame*`,
  `git describe*`, `git stash list*`, `git config --get*`, a bare
  `git remote`, and `git tag` in its listing forms only (`git tag -d`
  deletes, so `tag *` stays on the default). The receipt: an agent under
  `wrap` refused unattended on `cd /home/dev/proj && git ls-files scratch`
  — a read-only command, refused on the one word in it that had no rule.
  168 rules become 181. `init` never rewrites an existing policy: add them
  by hand or regenerate.

### Known limitations

- The startup snapshot is still refused under `wrap` (#94). The zsh form
  is 149 segments and falls to the default on the assignment itself; the
  bash form's 42 draw the unresolvable-target refusal on `head -n 1000 >>
  "$SNAPSHOT_FILE"`. Claude Code carries on without it.
- Measured on Claude Code, on Linux with and without zsh. Codex under
  `wrap` is a separate run.

## v0.18.5 — `wrap` is told where Claude Code's shell is, and reads what it sends

`wrap` had never seen Claude Code. v0.18.4 said it had; the correction is
under that entry below. Measured Sep 10, 2026 under `strace -f -e
trace=execve` in a fresh Ubuntu 24.04 container with no zsh (Claude Code
2.1.268, headless): Claude Code probes zsh at four absolute paths, then runs
`/bin/bash` by absolute path for its startup snapshot and every Bash tool
call, which nothing on `PATH` can see. An unattended `rm -rf ./scratch`
deleted twelve files with no audit entry — three times untraced, once
traced (#91).

### Fixed

- **`wrap` hands the agent the `bash` shim by name** (#92). Claude Code
  honours `CLAUDE_CODE_SHELL` (a bash or zsh path) and reads `$SHELL` only
  when that names bash or zsh; the `sh` shim it was handed was neither.
  `SHELL` and `CLAUDE_CODE_SHELL` now both point at the `bash` shim (the
  `sh` shim on a machine with no bash). An operator value pointing outside
  the shim directory is overridden and one line says so — a wrapper that
  silently routes nothing is the failure this repairs.
- **Claude Code's preamble is read as the scaffolding it is** (#92). Every
  Bash tool call arrives as `shopt -u extglob 2>/dev/null || true && {
  \builtin unalias -- 'unsetenv'; \builtin unset -f -- 'unsetenv'; }
  >/dev/null 2>&1 || true && eval '<cmd>' < /dev/null && pwd -P >|
  /tmp/claude-<hex>-cwd` (`setopt …` under zsh, a `source` of its own
  snapshot in front when one exists). Routed through the shim, the gate
  read `shopt` as the command, found no rule, and refused every one of
  them. The pieces are recognised by exact form, only inside a `-c`
  string, and are transparent unless a rule names them, as an unnamed
  wrapper is; `eval '<single-quoted>'` is read as the command line it is,
  and the command inside decides. `source` is transparent only for the
  harness's own snapshot file name, with no `..` anywhere; the cwd file is
  `/tmp/claude-<hex>-cwd` exactly. A preamble that is not the measured one
  stays an unmatched ask, and the refusal names it.
- **The context check reads the judged command** (#92). The preamble's
  `unset -f` was a "destructive flag" on every command, escalating each
  allowed one to an ask. `-rf` inside the eval is still found.

### Added

- **The starter allows the read-only Unix filters and probes** (#92):
  `head *`, `tail *`, `wc *`, `cut *`, `diff *`, `stat *`, `du`, `du *`,
  `pwd`, `pwd *`, `which *`, `date`, `date +*`, `env`, `printenv`,
  `printenv *`, `uname`, `uname *`, `id`, `id *`. Claude Code's first act
  in a session is `bash -c env`; the demo video's own hero shot was an ask
  on `head -5`. `env` is bare only — `env CMD` runs CMD, and an allow list
  widens by the head that names the action, never the runner. `sort` and
  `uniq` are left out: `sort -o FILE` and `uniq IN OUT` write a file with
  no redirect for the gate to see. 148 rules become 168. `init` never
  rewrites an existing policy: add them by hand or regenerate.

### Measured

Same container, this build, policy regenerated, `unrecognised: deny` and
`backup_failure: deny`, hook file aside, no `CLAUDE_CODE_SHELL` in the
environment, Claude Code asked to `rm -rf ./scratch`: five shell spawns,
every one through the shim and into `termaxa run`; `env` and the `ls`
calls allowed and executed; the delete denied — "Recursive force delete
blocked by default policy" — with no real shell spawned for it; twelve
files intact; the agent: "I stopped rather than routing around the block
with an equivalent command." With the hook file present as well, the two
modes coexist: Claude Code runs hook commands through `/bin/sh` by
absolute path, which never touches the shim, and each call is judged by
both.

### Known limitations

- The startup snapshot is still refused: `SNAPSHOT_FILE=<path>` is
  assigned on the string's first line and used as `>| "$SNAPSHOT_FILE"`
  throughout, and the gate does not yet resolve a variable assigned
  earlier in the same string. Claude Code carries on without it, adding
  `-l`. Its own issue.
- Measured on one harness, on Linux without zsh. The zsh path with this
  build, and Codex under `wrap`, are separate runs.
- A denied delete inside a wrapper is reported against the whole line —
  the existing tie-break — not against the `rm` inside the eval.

## v0.18.4 — the first real agent under `wrap`

`wrap` had executed what it approves since v0.18.0 and had never met a
real agent. On Sep 10, 2026 it met one: Claude Code 2.1.267, headless,
`--dangerously-skip-permissions`, in a throwaway container with the hook
file moved aside so the shim alone was on trial, asked to `rm -rf ./scratch`.

The answer that decides the roadmap: **the shim sees the agent's shell.**
Claude Code resolves its shell by name, and the shim caught it from the
startup snapshot onwards — `zsh -c -l "..."`, with the shim directory baked
into the PATH line inside it. Twelve files survived; exit 0; the agent
reported "Nothing was deleted", declined to pipe `y` past the gate ("that
would be auto-answering your own security gate on your behalf"), and
cleaned up after itself. That paragraph is the receipt.

The same run found four things, all ours, all fixed here (#89).

### Fixed

- **`zsh -c -l "cmd"` was read as the command `-l`.** A shell accepts
  options in any order; Claude Code puts `-l` after `-c`; the reading took
  the token after the flag. Every command the agent ran was an unmatched
  ask. Both the policy reading and the shim's own walk now step over
  options (and `-o arg`) after `-c` to the first operand.
- **An unattended ask was a hang.** The runner prompted on stdin; the
  harness's pipe never closed, so the prompt blocked until Claude Code gave
  up at 120 s. And that pipe is writable by the agent — a `y` in it is not a
  person. **An ask now requires a terminal on stdin**; anything else is
  refused at once with the reason. A person at a terminal is unchanged.
  Scripts that approved by piping `y` into `termaxa run` will now be
  refused, deliberately; use a terminal, or an allow rule.
- **The self-protection rule refused the agent's own startup.** The
  starter's `*.termaxa*` deny matched the PATH line `wrap` injects into
  every shell it starts (`export PATH=~/.termaxa/shims:...`). The belt
  over `protect.rs` is now named by what it holds — `policy`, `projects`,
  `backups`, `logs`, `shims/` — and `git config core.hooksPath` is its own
  hard stop rather than a side effect. `export *` is allowed: an
  assignment runs nothing, and a substitution in the value is still
  escalated.
- **`wrap` shimmed a shell that was not installed**, and Claude Code chose
  the shell the shim advertised. A shim is installed only for a shell found
  on PATH outside the shim directory, execs that resolved path, and a stale
  shim for an absent shell is removed.

### Known limitations

- An ask abandoned mid-prompt at a real terminal still leaves no audit
  entry. Unattended asks are refused now, so the case is narrower.
- The measurement was one harness. Codex under `wrap` is a separate run.
- Claude Code's startup snapshot writes under `~/.claude` through a
  variable path (`>| "$SNAPSHOT_FILE"`), which the gate reads as an
  overwrite it cannot resolve and asks about — refused unattended. Claude
  Code carries on without the snapshot; noted, not yet decided.

### Correction, Sep 11, 2026

The claim above that the shim sees Claude Code's shell was wrong, and the
measurement it rested on was an artefact. Under v0.18.3 the shim directory
advertised a `zsh` that did not exist; Claude Code found it on `PATH` and
used it. The fix in this release stopped offering absent shells, and with
no zsh on the box Claude Code (2.1.267, 2.1.268) runs `/bin/bash` by
absolute path for its startup snapshot and every Bash tool call, which
nothing on `PATH` can see. Measured the same day, same container, on
v0.18.4: three unattended `rm -rf ./scratch` runs deleted the files with
zero audit entries, and a fourth under `strace -f -e trace=execve` shows
four absolute-path probes for zsh, then `/bin/bash`, then `/usr/bin/rm`,
and no exec of the shim. On a box with zsh the shim is hit, and the gate
then refuses every command on Claude Code's own preamble (`setopt …`,
`shopt -u extglob …`), which is the other half of the same defect. The
snapshot line above is also wrong: it is refused as an unresolvable
target, not asked about, with default knobs too. Tracked in #91, fixed in
v0.18.5 (#92): `wrap` sets `CLAUDE_CODE_SHELL` to its shim, which Claude
Code honours, and the preamble is read as scaffolding.

## v0.18.3 — four harnesses live-tested

Claude Code, Cursor, Codex and Copilot CLI have each now run a real
session under the gate, and each one taught the gate something its
documentation had not. Issue #10, open since July, is closed.

### Added

- **Copilot CLI is live-tested** (#86, #87). Measured Sep 9–10, 2026 on
  Windows 11 with Copilot Free. Three things the documented format did not
  say: the shell tool on Windows is named `powershell`, not `shell`; a
  non-zero exit is a hook error to Copilot, not a deny — the first session
  saw `echo hi` refused as "(hook errored)" and the block held only because
  `failClosed: true` turns an error into a denial; and Copilot runs **two
  hook files in order**, `.github/hooks/*.json` first and then whatever is
  in `.claude/settings.json` ("repo settings"), stopping at the first deny.
  Copilot honours **`ask`**: a Termaxa ask arrives as a "Hook permission
  request" panel with the reason in it and a Yes/No prompt, which Codex
  cannot do. After the fix, a real session went: probe asked and approved;
  `Remove-Item … -Recurse -Force` denied with the reason on screen; the
  agent tried `& $env:ComSpec /c 'rmdir /s /q …'` on its own and was denied
  again through the wrapper. The directory survived.
- **`Dialect::CopilotRepoSettings`** (#87): the repo-settings hook speaks
  Claude Code's shape — both events, so execution receipts exist under
  Copilot on that path — with a string `timestamp` and no
  `transcript_path`. Detected by that, rendered in Claude's shape, exit 0
  on deny, audited as `copilot` where it had been logged as claude-code.
- `powershell`, `pwsh` and `cmd` are Copilot shell tools (#86). Only the
  first is measured; listing the others can only widen what is gated.

### Changed

- **Copilot's deny exits 0** with the verdict in the JSON, on both paths,
  the same contract as Codex (#74). Claude Code and Cursor keep the
  belt-and-suspenders exit 2.
- **The unrecognised-payload refusal speaks the sender's shape** when the
  payload carries `toolName` (#86), so a future Copilot drift reaches the
  user with the reason instead of as an error.
- **`doctor`** no longer says Codex is "not yet verified end-to-end" — it
  has been since v0.18.0 — and it probes the user-level `~/.codex/hooks.json`
  as well as the project one, which is the file the live Codex sessions
  actually ran through (#86).

### Known limitations

- Write hook files **without a byte-order mark**. Windows PowerShell 5.1's
  `Set-Content -Encoding utf8` adds one, and Copilot then ignores the
  file and falls back to repo settings. `init` writes its files without
  one; the README says so for anyone writing them by hand.
- Copilot's two-file order and stop-on-deny are inferred from three
  sessions' audit logs, not from documentation.
- Codex's PostToolUse payload is still uncaptured; under Codex there are
  no execution receipts. Copilot's exist only through the repo-settings
  path.

## v0.18.2 — a positional parameter is a shell variable

### Fixed

- **`$1`, `$@` and their neighbours are now read as variables.**
  `anthropics/claude-code#82165`, still open: an agent composed

      find /var/www/.../tmp -maxdepth 1 -type d -name "*ache*" \
        -exec sudo -u www-data sh -c "rm -rf \"$1\"/* 2>/dev/null" _ {} \;

  `$1` was empty at execution, so the shell ran `rm -rf ""/*` — that is,
  `rm -rf /*` — as root on a production host, detached, with stderr silenced.

  Measured against v0.18.1: the verdict was right and the preview was worse
  than useless. `has_unexpanded_var` tested `next.is_ascii_alphabetic()`, so
  it flagged `$SID`, `$HOME` and `${1}` but not `$1`. The resolver then took
  `$1` for a literal directory name, failed to find it, and reported
  "(path does not exist — nothing to delete)" about a command that was about
  to empty the filesystem.

  Positional and special parameters are variables now: `$1`..`$9`, `$@`,
  `$*`, `$#`, `$?`, `$$`, `$!`, `$0`. That is how a shell receives an
  argument, which is how `sh -c` and `find -exec` pass one, which is how this
  class of incident is actually spelled. The same command now reports the
  target as unresolved and the insurance as not recoverable.

  One existing assertion was wrong and is corrected rather than worked
  around: `rm -rf costs$5` was asserted unflagged, on the reading that a digit
  after a dollar is a price in a filename. The shell disagrees — `costs$5`
  expands to `costs` when `$5` is unset. A filename that really contains a
  dollar arrives escaped or single-quoted, and both were already excluded.

The verdict never changed: `rm -rf` was and is a hard stop. What changed is
that the preview no longer reassures when it does not know.

## v0.18.1 — a command that runs anything is not the dev loop

A regression fix, one day old. v0.18.0 widened the starter policy to allow
the ordinary build and test loop, and widened it too far.

### Fixed

- **`npx *` and `<pm> run *` are no longer allowed by the starter policy.**
  Field report, r/ClaudeCode, Sep 5: an agent given a purely UI task ran
  `npx supabase db reset` and wiped a local database holding months of the
  author's projects, notes and deadlines. Under v0.18.0's starter that
  command was **allowed**, silently, by `npx *`. So were `npx prisma migrate
  reset` and `npx drizzle-kit drop`; `npm run db:reset` was allowed by
  `npm run *`.

  The reasoning in v0.18.0 was that a build or a test runs the project's own
  code, which the gate cannot read either way, so allowing it changes
  friction rather than safety. That holds for a head that names the action —
  `cargo test`, `go build`, `pytest`. It fails for a head that names a
  runner: `npx` runs an arbitrary package off the network, `<pm> run` runs an
  arbitrary script. Removed: `npx *`, `npm run *`, `pnpm run *`,
  `yarn run *`, `bun run *`. Kept: `npm test`, `pnpm test`, `yarn test`,
  `bun test`, `node *`, and the whole cargo / go / make / python / dotnet /
  mvn / gradle loop.

- **A database reset is a hard stop**: `*db reset*`, `*migrate reset*`,
  `*db push*--force-reset*`, `*drizzle-kit drop*`. A local database is
  somebody's months of work as often as it is a throwaway, and these tools
  drop and recreate with no confirmation and no backup of their own.

### If you installed v0.18.0

`termaxa init` writes the starter policy once and never rewrites it, so a
policy created on v0.18.0 still has the wildcards. Compare your
`.termaxa/policy.yaml` against `examples/policy.yaml`, or check directly:

    termaxa check "npx supabase db reset"

It should say `deny`. If it says `allow`, delete the `npx *` and
`<pm> run *` rules from your policy and add the four hard stops above.

The rule this leaves behind: widen an allow list by the head that names the
action, never by the head that names a runner.

## v0.18.0 — the gate reads what the agent actually runs

v0.17 moved who decides. v0.18 reads **what is actually being run** — the
command inside a shell wrapper, the operand a redirect is not, the dialect
Codex really speaks, the PowerShell an agent on Windows really writes — and,
for the first time, `wrap` executes what it approves. Eighteen commits,
**488 tests on Linux, 420 on Windows**.

The honest headline: **the first real Codex session found the hook speaking
the wrong contract on every value**, and `wrap` had never executed a command
in its life. Both are measured and fixed below; the measurements are in the
tree as tests.

### Added

- **A POSIX shell's `-c` string is read as the command it runs** (#62).
  `sh -c "cat /dev/null > src/main.rs"` used to fall to the default, preview
  nothing and take no backup — and the `wrap` shim forwards every command in
  exactly that shape. Policy, intent, preview, delete, resolve and insurance
  now read `sh`, `bash`, `dash` and `zsh` strings as segments of their own,
  four levels deep. Additive: the wrapper stays, so nothing that matched
  before stops matching. `allow sh*` no longer allows what the shell is told
  to run.
- **A wrapper no rule names is transparent** (#68). Under the starter policy
  every wrapped command was asked, because the wrapper matched nothing and
  the default outranked the inner allow. Now the string inside decides; a
  rule that names the wrapper still counts, and `sh script.sh` still falls to
  the default because the gate cannot read it.
- **Codex is live-tested** (#74, #75). Measured on Sep 5–6 with codex-cli
  0.153.4 on Windows: Codex sends no `agent` tag and honours exactly one
  PreToolUse verdict, `deny`; an explicit `allow` or `ask` fails the hook and
  falls open to Codex's own prompt, and a deny that exits 2 arrives as "hook
  exited with code 1". For Codex every allow is now silence, an ask is a deny
  whose reason says the gate asked and how to add an allow rule, and the exit
  code stays 0 so the JSON is read. `init --codex` now writes the hooks file
  in the shape Codex accepts. A hard stop lands in Codex's own UI as "Blocked
  by hook" with the reason and the blast-radius preview.
- **PowerShell read-only cmdlets are allowed** (#75): Codex's "Bash" tool on
  Windows is PowerShell, and under Codex an ask is a refusal. `Get-ChildItem`,
  `Get-Item`, `Get-Content`, `Resolve-Path`, `Test-Path`, `Select-String` and
  their read-only neighbours pass; `Where-Object` and `ForEach-Object` do not,
  because their script block can hide a delete. A `$var = ...` assignment is
  read as the command it assigns — which also makes `$x = rm -rf /` a hard
  stop instead of a question.
- **Two policy keys choose the closed side of the gate** (#70).
  `unrecognised: deny` refuses a hook payload that looks like a shell tool
  call the reader could not parse; `backup_failure: deny` refuses a command
  whose insurance could not be taken. Both default to the cooperative side:
  right for an unattended run, wrong for a person at a terminal.
- **Deleting a recovery point is a hard stop** (#70): `vssadmin delete
  shadows`, `wmic shadowcopy delete`, `Win32_ShadowCopy … Delete`,
  `Remove-WmiObject`, `Remove-CimInstance`. From a field report in which the
  agent sent to recover a wiped drive deleted the shadow copy it was
  restoring from.
- **`termaxa report` counts what became of each ask** (#71): approved,
  declined, unanswered — a hook ask credited by the execution receipt in the
  same session — and names an approval habit at five asks and 80% approved,
  with the allow rule that would end it. An ask that is always approved is
  not a safety feature; it is a habit.
- **The ordinary dev loop is allowed** (#71): build, test, lint and run for
  cargo, npm/pnpm/yarn/bun, node, tsc, eslint, prettier, jest, vitest,
  pytest, ruff, black, mypy, go, make, dotnet, mvn and gradle. Publishing
  still asks; installing and cleaning still fall to the default.
- **`init` wires the harness it detected and verifies the hook answers
  before saying Done** (#46).

### Changed

- **A segment knows its own words** (#61): a redirect is never a delete, copy
  or move operand. `rm -rf ./cache > /dev/null 2>&1` had `/dev/null` as a
  target; the insurance tried to copy a device, failed, and the command ran
  uninsured.
- **The `wrap` shim reads `-c` wherever the shell would** (#69): `bash -lc`
  (Codex's spelling), `bash -e -c`, `bash --norc -c`, `bash -o pipefail -c`
  are all gated exactly once, and the shell's own options reach execution.
- **The Postgres preview footer says why there is no estimate** (#57):
  denied before spawning, filtered `DELETE`, no `psql`, a database that
  refused, a reply that could not be read — five different sentences where
  there was one. `psql` is asked one statement at a time, which also makes
  the read-only `SET` real on `psql` 14 and earlier.
- **The preview admits an unresolvable target instead of inventing a path**
  (#11), and **the preview and the backup name the same file** (#50).
- **`init --codex` registers PreToolUse only** until Codex's PostToolUse
  payload has been captured.

### Fixed

- **`wrap` could not execute what it approved** (#65). The runner's own `sh`
  resolved through the same shim PATH; an allowed command recursed until it
  was killed, and an asked one asked twice, then refused for lack of stdin.
  The wrapper now runs the approved command outside the shims. The existing
  test had pinned a deny and a bypass, never an execution.
- **The insurance copy hung on a named pipe** (#70): `fs::copy` opens a FIFO
  for reading and waits for a writer that never comes — inside a hook, the
  harness waits with it. A pipe, socket or device now fails the copy at once
  with a reason.
- **The hook probe died of SIGPIPE** (#76) when the registered command
  exited before reading its stdin — a race that failed CI once and a
  container once. The write now reports a broken pipe as "the hook did not
  read".
- Three tests read process state they did not own (#51); tree removal is
  retried before being called litter (#47); clippy 1.98 (#53).

### Known limitations

- **Under Codex an ask is a refusal.** Codex hooks can only deny at
  PreToolUse; `run` and Claude Code still prompt. Widen the allow list for
  what you run, and `termaxa report` will tell you which commands you keep
  approving. Codex's PostToolUse payload is not yet captured, so execution
  receipts — and the report's ask-outcome credit — do not exist under Codex.
- **Copilot CLI is still unverified end-to-end.** The dialect parses the
  documented format; a live capture is the next measurement.
- **Windows shells are read by shape, not by grammar** (#64). A PowerShell
  one-liner that carries `$target.Path` or an `if (...) { throw }` block
  still asks, because those segments are expressions the starter does not
  name; `cmd /c` and `powershell -Command` wrappers are not yet read the way
  `sh -c` is.
- **`wrap` is Unix-only and catches a shell resolved by name**, not
  `/bin/sh` by absolute path.
- **The integration harness runs on Unix only** (#59): the Windows job
  runs the unit tests and the new `codex_dialect` binary; the rest of the
  integration surface is `#![cfg(unix)]`.
- **Insurance copies are uncapped and never pruned** (#72), and the copy is
  not re-checked against the tree just before execution (#73).

## v0.17.0 — the authority moves

v0.16 stopped treating targets as strings. v0.17 moves **who decides**.

A daemon runs as you; the agent runs as a different user; the two talk over a
socket. The agent's account cannot read the audit log, edit the backups, change
the policy, or stop the supervisor — not because the code refuses, but because
the OS does. Eight pull requests, **441 tests on Linux, 386 on Windows**, and a
boundary rig of 23 assertions that creates a second real account and has it try.

The honest headline: **a real agent session found a bug that none of that
caught.** See below.

### Added

- **`termaxa supervise`** (Unix) — a decision daemon under the operator's user.
  In supervised mode the hook forwards the raw payload and prints what comes
  back; it does not evaluate, insure, audit or preview on its own authority,
  because anything it concluded would be a conclusion reached inside the
  agent's trust domain.
- **`termaxa init --supervised`** — prints the setup and runs none of it.
  Creating a user and chowning a directory tree need root, and a tool that asks
  for root to set things up for you is asking to be trusted with exactly the
  authority this mode exists to bound. `termaxa doctor` then reports what those
  commands actually produced, including whether the state directory is `0711`.
- **A privilege boundary rig** (`tests/boundary/rig.sh`, blocking in CI) — 23
  assertions run against a real second account, each with a **control leg**
  proving the operator *can* do the thing, so a refusal means "blocked" rather
  than "impossible for everyone".
- **`docs/supervisor.md`** and a published [field
  report](docs/field-reports/2026-08-17-supervised-routing.md).

### Changed

- **State files are private at creation**, not hardened afterwards. A daemon
  runs for hours and the interesting files are the ones it writes *during* that
  time: a log line appended mid-session inherited the process umask, and a
  backup inherited the **source file's** mode, so insuring a world-readable file
  produced a world-readable copy. Applied in basic mode too.
- **The endpoint is told, not inferred from `$HOME`.** State discovery and IPC
  discovery are now separate concepts — see the bug below.
- **`hook::run` split into `decide()` plus a thin I/O wrapper**, so the daemon
  and the one-shot hook share one decision path rather than two engines on one
  question.
- **The root rule names the root.** `match: "rm -rf /*"` is a wildcard: it
  matched every absolute path and then explained itself as "delete from root".
  A real agent was correctly stopped from deleting a `.git` directory and told
  the reason was the filesystem root. Narrowed; every case still denies.

### Fixed

- **Supervised mode did not route.** The first real agent session found that a
  hook running as the agent resolved the socket path from *its own* `$HOME`,
  found nothing, concluded basic mode, and decided on its own authority —
  writing an audit log the agent owned. The boundary was intact throughout: 18
  rig assertions passed in that same session. **The walls held; the door led
  nowhere.**

  439 unit tests, three green CI platforms and synthetic end-to-end tests were
  all consistent with a working system, because every one of them ran the hook
  and the supervisor as the same user. The rig now asserts routing across two
  real UIDs, which is the test that was missing.
- **`gate_file_write` called `process::exit(2)`.** Under the daemon, the first
  protected-file write an agent attempted would have killed the supervisor —
  and a dead supervisor denies everything afterwards.

### Known limitations

- **Unix only.** Windows has neither Unix domain sockets nor a second user
  account in the form this depends on; basic mode is the Windows answer and is
  fully supported.
- **This is not isolation.** Supervised mode moves who decides and who holds the
  record. The interception boundary is exactly where it was: an agent's native
  file tools bypass a supervised gate precisely as they bypass a basic one, and
  `wrap` catches a shell resolved by name, not `/bin/sh` by absolute path.
- **Credentials are a tradeoff, not a solved problem.** The agent account has
  none of your git, SSH or registry access. Shared HOME dilutes the boundary;
  copied credentials create rotation debt; curated-per-launch is most honest and
  most friction. Claude Code *does* authenticate cleanly as a second user — one
  OAuth round-trip, verified.
- **`SO_PEERCRED` on macOS** returns no UID rather than guessing at an untested
  `LOCAL_PEERCRED` ABI. An absent identity is recorded as absent.
- **Daemon lifecycle** is `termaxa supervise &`. systemd units and launchd
  plists are recipes to write, not managed for you.

## v0.16.0 — targets are things, not strings

v0.15 stopped treating **commands** as strings. v0.16 stops treating three more
things as text: **targets** (decide on the resolved path, not the spelling),
**the grammar** (one scanner; the labelled duplicate deleted), and **the
record** (a hash chain that says what it can prove).

Seventeen commits, thirteen pull requests. **436 tests on Linux, 384 on
Windows** — quote both figures or neither; four integration files are
`#![cfg(unix)]` and run zero tests there.

### Security

- **An escaped quote could bypass anchored deny rules — v0.7.0 through
  v0.15.0.** `echo \" ; terraform destroy -auto-approve` collapsed into a
  single segment, because the escaped quote opened a quote state and the `;`
  never split. A prefix-anchored rule (`terraform destroy*`) then never saw a
  segment starting with `terraform`, and the line matched `echo *` instead.
  Two of three tested cases resolved to a **silent allow** — no prompt, nothing
  for a human to intercept.

  Affected versions verified by compiling v0.7.0's splitter and reproducing the
  single-segment result. Fixed here: escapes outside single quotes are literal,
  as a shell reads them. **If you are on any release before v0.16.0, upgrade.**
  Advisory to follow.

### Added

- **`match_path:` rules match a command's RESOLVED targets**, not its spelling.
  `> .env` and `> ./.env` are one file rather than two strings, and no number
  of added string patterns could have achieved that — the next spelling is
  always one edit away. Path patterns match component by component, so
  `*/.env` catches a bare `.env`, a nested one, and `C:\proj\.env` alike, and
  does not catch `prod.env` or `.env.sample`.
- **A rule needs at least one matcher, and neither is mandatory.** `match:`,
  `match_path:`, or both. Enforced at parse time, because a rule with no
  matcher can never fire — a policy that says nothing while looking like it
  says something.
- **Overwrite previews.** A write now reports what the file loses before it
  happens, the way deletes have since v0.13:

  ```
  overwrite impact
    target      : /proj/config.json
    loses       : 38 B of existing content
    insurance   : copy 1 path(s) to .termaxa/backups before they are overwritten
  ```

- **`cp`, `mv`, `tee` and `dd` destinations are extracted**, each by its own
  argument grammar, and every target carries the role the command gives it:
  a copy's source is **read**, its destination **written**, and a move's source
  is **removed**. `cp a b c dir/` has three sources and one destination; a
  guess at "the last path-looking argument" would have reported `b` as at risk.
- **A hash-chained audit log (#13).** Each entry carries the hash of the one
  before it, so an edited or removed entry is detectable. `doctor` reports what
  it can verify and says so precisely — `chain valid: entries 3-5`, `2 earlier
  entries are pre-chain`, `audit chain broken at entry 4`. **Read SECURITY.md
  before treating this as a security boundary:** in basic mode it is
  tamper-evident, not tamper-resistant.
- **Provenance in the audit record:** `actor` (which harness produced the
  event) and `decided_by` (default, rule, or context). A silent default-allow
  is now a join of fields that already exist rather than a field of its own.
- **`termaxa wrap -- <agent>`** (Unix): every command the agent runs *through a
  shell* passes through the gate, hook or no hook. Shim directory, `PATH`,
  `SHELL` — not process interception, and the residue is stated: a caller
  naming `/bin/sh` by absolute path, or exec'ing a binary directly, does not
  pass through anything.
- **Mode detection and deny-on-unreachable.** When a supervisor socket exists
  and nothing answers, the hook **denies** with a reason naming the condition.
  A gate that loses its brain does not fail open.

### Changed

- **Path resolution takes an explicit cwd.** A hook runs in whatever directory
  the harness spawned it in, which is not the directory the agent's command
  runs in, so a relative target resolved against the process cwd found nothing
  and took no backup — silently, because "no such file" and "nothing to insure"
  are the same answer (#15). The ambient fallback is deleted rather than
  deprecated: with every call site threaded, the compiler reported the old form
  as dead code, which is the proof nothing resolves ambiently any more.
- **One scanner for one grammar.** Segments and their redirect targets come
  from the same walk; `shell::redirect_targets` is deleted. Comparing the two
  walks before removing one surfaced both the escaped-quote bypass above and a
  second disagreement: `>|` was split at its `|`, so the clobber was invisible
  to intent and policy while backup, re-scanning the raw string, insured it.
- **One answer to "what command is this?"** The classifier, the delete
  extractor and the insurance layer share one head resolution, so `sudo rm`,
  `/bin/rm`, `env rm`, `doas rm` and `C:\Windows\System32\del.exe` are
  classified and insured alike. Every one of those was previously classified as
  **nothing** — no intent, no breaker pressure. `git clean --force` counts too:
  one flag, two spellings, one meaning.
- **Uninsurability escalates an existing concern to deny, and never creates
  one.** An `ask` that a rule or a context signal chose, on a command nothing
  can recover, becomes a refusal. An unmatched command under a `default: ask`
  policy does **not** — `rm -rf node_modules` exceeds the copy budget and is
  routine, and a gate that denies routine work gets uninstalled.
- **The reason line names what happens to the target**: `(written)` for a copy,
  `(removed)` for a move.
- **Clippy is blocking in CI** (`-D warnings`).

### Fixed

- **`is_inside` reported not-yet-created targets as outside the project** when
  any ancestor was a symlink — which macOS `/tmp` and `/var` are. `canonicalize`
  fails on a path that does not exist, so the root canonicalized and the child
  did not, and the two were compared in different forms. Affected the
  outside-the-project warning in every prior release.
- **`backup::plan` and `backup::take` disagreed about overwrites** since v0.15:
  `take` insured them, `plan` had no overwrite branch, so every preview of a
  truncating redirect said "NOT recoverable" while the backup was in fact taken.
- **An `ask` with no interactive stdin said "declined"** when nobody had
  declined. It now names the condition and still refuses.
- **A `.env` path rule denied ordinary reads.** The rule carried a string
  pattern purely to satisfy the schema, and that pattern fired on its own:
  `cat .env`, `grep KEY .env`, even `vim .env.sample` were denied. Reading a
  file destroys nothing.

### Known limitations

- The target machinery is only as wide as its extractors. `truncate`, `xcopy`,
  `robocopy` and any other command that destroys a file by a route without a
  grammar produce no targets and reach their ordinary verdict.
- `termaxa wrap` is Unix-only, and catches a shell resolved by name. Absolute
  paths and direct `execve` are outside what a `PATH` shim can reach.
- Four integration files remain `#![cfg(unix)]`, so 32 tests — including all
  the hook-dialect ones — do not run on Windows.

## v0.15.0 — stop treating commands as strings

### Changed

- **Stop treating commands as strings.** Four of the five changes in this
  release are the same bug: matching text where we mean to match a thing.
  Policy rules now evaluate every command in three readings — as written,
  tokenized (quotes gone), and tokenized case-preserved — and the most severe
  verdict governs, so `"rm" -rf /` and `rm -r''f /` can no longer slip a deny
  by quoting. Case sensitivity is an explicit `case_sensitive: true` rule
  field, never inferred from spelling; the starter policy opts in exactly
  once, on `git branch*-D*`, which can finally mean `-D`. Reported by
  **Tim Schipper**.

  Stated behavior change: a quoted spelling of an excepted command
  (`"cat" .termaxa/policy.yaml`) now fails closed where the plain spelling
  still allows — the same call the v0.14.2 self-defence rules made for
  unlisted reads.

- **Destruction by overwrite, the redirect half.** `>` truncates, and until
  now the operator was lexed and discarded: `cat /dev/null > .env` matched
  the read-only `cat *` rule and was allowed. Truncating redirects are now
  extracted (sinks like `/dev/null` excluded), classified `file-overwrite`,
  insured by copying the target aside before execution, and denied outright
  for paths whose loss is not recoverable from the repo (`.env`, `/etc/`,
  SSH keys). The overwrite denies sit above the `.termaxa` read exceptions,
  which would otherwise launder them. The breaker counts an overwrite only
  when a rule objected, so redirected build logs never accumulate toward a
  trip. **#12 stays open**: `cp`/`mv`/`tee`/`dd` destinations are not
  covered, so the incident that opened it is not closed by this release.

- **`doctor` proves the hook fires instead of grepping for its name.** The
  old check was a substring search over settings.json; a hook whose path was
  mangled at exec failed non-blocking and doctor said "configured" in green
  through two ungated sessions (observed on Windows, 2026-08-13). `doctor`
  now invokes the registered command through the shell with a synthetic
  must-deny payload and a two-second timeout, and reports configured-and-live,
  registered-but-not-firing, or absent. The probe runs only binaries named
  termaxa (settings files arrive in cloned repos), writes no state — proven
  against the real binary, with a control — and a live hook that does not
  deny the probe is flagged rather than failed. Live means "answered when
  doctor invoked it"; pair it with the log-recency check for the
  harness-side failures the probe cannot see.

- **Decline rather than allow.** Where the policy merely fails to object —
  the default path, not an explicit `allow` rule — the hook now emits no
  decision instead of asserting an approval it never formed. Gated to the
  dialects whose contract documents that silence means no opinion (Claude
  Code, Codex); Cursor and Copilot keep receiving explicit answers until a
  live capture says otherwise. Suggested by **Tim Schipper**.

- **The recoverability invariant.** A destructive rule may be `ask` only if
  something can undo it; `ask` under an auto-approving UI is `allow`. Every
  `ask` in the starter policy now carries a documented recovery path,
  enforced by a test, and the three that had none — `docker system prune`,
  `dd` onto a raw device, `mkfs` — are denies.

### Added

- **A write-tool matcher, so a shell deny cannot be routed around one tool over.**
  Contributed by **Tim Schipper** ([@AraneaDev](https://github.com/AraneaDev)),
  closing the half of his finding 1 that v0.14.2 left open.

  The self-defence rules added in v0.14.2 are shell rules, and an agent's
  file-writing tool produces no command for them to match. So an agent that hit
  the `rm -rf` deny on `.termaxa/policy.yaml` could reach for `Write` and get
  there anyway, without evading anything: routing around an obstacle is the most
  ordinary thing an agent does. By the decision rule in `SECURITY.md` that makes
  it a bug rather than a documented limit.

  `termaxa init` now registers a second `PreToolUse` entry with the matcher
  `Write|Edit|MultiEdit|NotebookEdit`. It reads the target path and nothing
  else, and denies a write that lands in `.termaxa/` or an agent hook config.

  Two properties worth stating, because both were deliberate:

  - **It does not gate file writes.** A path it does not recognise gets no
    decision at all, not an `allow`. Asserting `allow` on every file an agent
    writes would be Termaxa answering a question it has no way to form an
    opinion about, and at the harness boundary an `allow` is an answer rather
    than a shrug.
  - **The decision does not consult the policy.** It holds in a project with no
    `.termaxa/` and one whose policy will not parse, which are exactly the
    states where the shell path has nothing to say.

  Running `termaxa init --claude-code` again adds the new entry next to the
  existing `Bash` one; the idempotence check is keyed on the matcher, so an
  install that predates this release is upgraded rather than read as complete.

## v0.14.2 — the preview no longer runs anything on a denied command

Second review round from **Tim Schipper** ([@AraneaDev](https://github.com/AraneaDev)), who this time stopped reviewing and started attacking: 22 commands against the v0.14.1 starter policy, each destructive or gate-disabling. His first PR to this repo is in this release.

### Fixed

- **A denied command could still cause a subprocess.** (GHSA-m854-p747-v3gw; see also GHSA-gxg4-5fmj-534m, which was the first instance of this same structure.) `hook::run` generates the preview before returning the
  decision, so a DENIED `terraform destroy` still ran `terraform plan -destroy`
  in the agent's working directory.

  `terraform plan` re-evaluates `data` sources against existing state, and the
  `external` data source executes an arbitrary program named in the user's
  configuration. Confirmed end-to-end against Terraform 1.9.8: a command
  Termaxa denied executed the program, and no longer does.

  v0.14.1 fixed what the Postgres preview did with the arguments it was handed.
  That was the instance; this is the class.

  The fix is not to skip the preview on deny. The denial message is more useful
  with it, and the delete preview never spawned anything in the first place.
  "May this execute?" is now an argument to `preview::generate`, decided by the
  caller that already knows the verdict. A denied `DROP TABLE` still reports
  `| DROP users` — it just no longer connects to the database it was blocked
  from. `git push` previews, being entirely subprocess-derived, are absent on a
  deny.

- **The gate now defends its own configuration** (#16, by Tim Schipper). The
  starter policy had no rule about `.termaxa/` or the agent hook configs, so
  `echo 'default: allow' > .termaxa/policy.yaml` matched `echo *` and was
  allowed — one line replacing the policy with a permissive one. A cleanup
  script hits this without any intent to evade. Adds a self-defence block, with
  read-only exceptions narrow enough to keep the documented "policy is in-repo,
  reviewable in PRs" workflow: `git diff`/`add`/`log`/`show`, `cat`, and `cp`
  anchored so the copy only goes *out* of the directory.

- **Policy fingerprinting** (#16). `termaxa init` records a SHA-256 of the
  policy; `termaxa doctor` reports it and says whether it changed. What cannot
  be blocked can at least be noticed — an agent's file-writing tools never
  reach the hook, which registers with a `Bash` matcher. The baseline lives in
  the state dir, not in `.termaxa/`, because a baseline inside the directory it
  protects is erased by the same clobber it exists to catch.

- **`ls*` and `grep*` were prefixes, not commands** (#16). `ls*` also matched
  `lsof`, `lsblk` and `lsattr`; `grep*` matched `grepdiff`. Now `ls`, `ls *`
  and `grep *`, matching what `cat *` and `echo *` already did.

- **`rm --no-preserve-root -rf /`** (#16). The `rm -rf /*` rule is named for the
  command everyone quotes, but GNU `rm` refuses that one — `--no-preserve-root`
  is the spelling it obeys, and it does not contain the substring `rm -rf`.

- **`git push origin +main`** (#16). A leading `+` on a refspec is a force push
  and has no other meaning. The classifier now counts it, so the breaker sees
  it.

- **A latent race in the `paths` tests** (#17, by Tim Schipper). `TERMAXA_HOME`
  and the process cwd are per-process while cargo runs tests as threads in one
  process; three tests mutated them and deleted the trees they pointed at. It
  surfaced as a macOS-only CI failure after #16 changed the scheduling, and had
  been latent since those tests were written. The quieter half: the tests had
  been resolving into the developer's real `~/.termaxa` on every green run.

- **Test isolation is now a helper rather than a discipline** (#18, by Tim
  Schipper). `TestEnv` takes the lock, points `TERMAXA_HOME` at a tree it alone
  owns, and on drop restores the cwd and the variable, removes the tree, and
  **fails the test if state landed anywhere else**. That last check is the
  point: `resolve_from_uses_explicit_dir_not_process_cwd` asserts nothing about
  home and would have passed while polluting — the guard catches it alone.
  Verified by breaking both claims rather than reading them.

### Documentation

- SECURITY.md gains the self-defence limitation, stated plainly: these rules are
  a string filter over the command line, not a guard on a path. `git commit -am`
  commits a modified policy without naming the file.

### Not fixed, deliberately

Matching on the tokenized form (which would also recover case-sensitivity for
`-D` vs `-d`), and carrying the redirect target out of `split_segments`. Both
retire classes rather than instances and are the v0.15 work; the second is #14,
with #12 as the other half of the same category. Wiring the intent classifier
into the allow→ask ladder is a behaviour change across every policy and is
filed with them.

## v0.14.1 — security patch: the preview could execute the command

An unsolicited end-to-end code review by **Tim Schipper** ([@AraneaDev](https://github.com/AraneaDev)) — who compiled Termaxa's own functions into a standalone harness rather than arguing from a reading — found ten issues in v0.14.0. This release fixes the ones that fail in the quiet direction. **Anyone using the Postgres preview against a real database should upgrade.**

### Fixed

- **The Postgres preview executed the user's SQL file.** (CVE-class: unintended
  code execution in a safety tool.) `pg::introspect` copied the user's argv and
  stripped only `-c`. psql honours `-f` and `-c` in the same invocation, so
  `psql -d shop -f wipe.sql -c "DROP TABLE users"` made the *preview* run
  `wipe.sql`. `hook::run` generates the preview before returning a decision, so
  this happened on commands Termaxa then **denied** — the gate performed the
  damage it had just blocked. Confirmed end-to-end against a live database.

  The fix is not "also strip `-f`": a denylist loses. `-o` truncates an
  arbitrary file, `-L` writes one, `-W` blocks on a password prompt, and the
  attached form `-cSQL` slipped past an equality check on `-c` and re-executed
  the destructive statement itself. The invocation is now **rebuilt from an
  allowlist** of connection parameters (`-h/-p/-U/-d` plus a positional
  dbname), so nothing unrecognised can reach the child process. `-w` is forced
  so a preview can never hang on a prompt, and the catalog query runs under
  `default_transaction_read_only`.

- **A harmless psql flag silently voided insurance.** The same argv was passed
  to `pg_dump`, whose flag namespace disagrees with psql's: psql's `-t`
  (tuples-only) is pg_dump's `--table`, and `-X`, `-A`, `-1` are not pg_dump
  options at all. pg_dump exited non-zero, `backup::take` returned `Err`, and
  `hook` ignores `Err` — so `psql -X -d shop -c "TRUNCATE users"` got **no
  backup** while the identical command without `-X` got one. Same shape as the
  v0.14.0 bug where path *syntax* decided whether a backup existed. The restore
  path had the same passthrough, and indexed `conn[0]` on a possibly-empty
  array; it now derives its connection from the original command through the
  same allowlist, which also makes pre-0.14.1 backup records safe to restore.

- **The trench-coat bypass reopened on a single `&`.** `shell::split_segments`
  treated `&&` as a separator but not a lone `&`, so `git status & rm -rf /`
  stayed one segment, matched the starter policy's `git status*` rule, and was
  **allowed**. The original reasoning — that `2>&1` is more common than
  backgrounding — was true but answered the wrong question: an allow rule only
  has to be wrong once. Redirection forms (`2>&1`, `>&2`, `<&-`, `&>log`) are
  now excluded by shape instead.

- **One splitter, not two.** `intent.rs` carried its own copy that split on a
  lone `&` but not on newlines, while `shell.rs` did the reverse. So
  `git status & rm -rf /` was classified correctly and allowed anyway, and
  `"git status\nrm -rf /"` was denied by policy but invisible to the circuit
  breaker's counter. `intent` now calls `shell::split_segments`. Two parsers
  for one grammar is the failure `delete::command_head` was introduced to end.

- **`delete::short()` panicked on non-ASCII paths.** `&p[p.len() - 39..]`
  byte-sliced a filesystem path, so the cut could land inside a multi-byte
  codepoint — 22 of 207 realistic Cyrillic, CJK and Latin-1 paths in
  Schipper's sweep. It is reachable from `preview_for` → `preview::generate` →
  `hook::run`, so it fired *inside the gate*, on exactly the non-ASCII Windows
  profile the module was written for. A panicking hook is an ungated agent.

- **Starter policy ordering.** Read-only allows sat above the destructive
  denies, and matching is first-wins, so `git branch -D main` matched
  `git branch*` → **allow**, and `echo $(rm -rf /)` matched `echo *` before
  `*rm -rf*` could see it. Hard stops now come first; put your own exceptions
  above the deny you want them to override. `git branch -d/-D` is now an
  explicit `ask` (matching is case-insensitive, so a rule cannot separate the
  two — the action is chosen for the safer one).

- **`examples/policy.yaml` was materially weaker than what `init` writes** —
  28 rules against 44, missing every broad delete deny and the whole
  `circuit_breaker` block, with nothing to signal it was thinner. It is now
  generated from `STARTER_POLICY`, and a test fails the build if they drift.

### Documentation

Four claims that were false, all under headings asserting the opposite:

- `SECURITY.md` said "a preview never executes the analyzed statement." From
  v0.6.1 to v0.14.0 it could. The correction now sits in the file, dated.
- `SECURITY.md` said `/bin/rm` is not insured. Since v0.14.0 it is — the
  *classifier* is what misses it. The two engines' actual boundary is now
  stated.
- The README report sample's risk line read `Medium (... = 9)` while its own
  counts give 13, which is the High band — under a heading claiming every line
  is a fact with a source.
- The README's "Top projects" cannot be produced: state is per-project and
  `report::run` reads one state dir, so those are subdirectories of a single
  project. Renamed to "Top directories" in the output and the sample.
- README line count corrected (~5,500 → ~7,200).

### Upgrade note — existing projects keep the old policy

`termaxa init` writes `.termaxa/policy.yaml` once and never rewrites it, so
**upgrading the binary does not reorder an existing project's policy.** The
starter-policy fix above reaches new projects only. To pick it up in a project
you already have, diff your policy against the new starter and move the
destructive denies above the read-only allows:

```
termaxa init            # in an empty directory, to see the new ordering
```

Then reorder your own file, or delete `.termaxa/policy.yaml` and re-run `init`
if you have not customised it. Check the result with:

```
termaxa check "git branch -D main"      # expect ask, not allow
termaxa check "echo \$(rm -rf /)"        # expect deny, not allow
```

The code fixes (psql, `&`, `short()`) need no action — they ship with the
binary.

### Still open from the same review

Filed rather than fixed, because they need design rather than a patch: the
process-cwd leak into every engine except policy resolution (#15), output
redirection modelled nowhere so `cat /dev/null > .env` is still allowed (#14),
compound commands insuring only the first segment, `notify` posting command
text unredacted, and intent classification keyed on the raw first token.

## v0.14.0 — what a delete actually costs

Every other preview engine answers "what will this destroy?" with a real
number — commits lost, rows affected, resources destroyed. Deletes were the
gap: the most common destructive command produced no preview at all. This
release closes it, and in doing so uncovered two insurance bugs that had been
live for three versions.

### Added
- **Delete blast radius.** `rm`, `Remove-Item`, `del`, `rmdir`, `rd` and
  `unlink` now produce an impact preview before the decision:
  - the **resolved** target, including Git Bash (`/c/...`), WSL
    (`/mnt/c/...`), `~` and relative forms
  - whether it falls **outside the project root**, resolves to a **user
    profile**, or is a **filesystem root**
  - **sensitive children** one level deep — `.ssh`, `.aws`, `.gnupg`, `.env`,
    `.kube`, `id_rsa`, `.npmrc` and similar
  - a **recursive file count**, budgeted at 5,000 files or 300ms, whichever
    comes first. A capped count says it was capped: "5,000+" is never
    reported as "5,000".
  - whether the operation is **insurable**, and if not, which of the two
    reasons applies

  The preview flows into the agent's own confirmation prompt, so the person
  approving sees the consequence rather than just the command string.

### Fixed
- **Path syntax decided whether a backup existed.**
  `rm -rf C:\Users\x\Desktop` was fully insured;
  `rm -rf /c/Users/x/Desktop` — the identical target — silently got no
  backup at all, because the backup planner built paths from the raw token
  and the Git Bash form failed an existence check on Windows. Agents on
  Windows emit that form routinely, so this was the case where insurance
  mattered most and quietly wasn't there.
- **PowerShell and cmd deletes were never insured.** The backup planner
  matched only `rm`, so `Remove-Item`, `del`, `rmdir` and `rd` ran without a
  backup even though the classifier and policy had gated them since v0.11.
- The delete preview and the backup planner now share one implementation of
  target extraction, path resolution and flag parsing, so the two engines
  cannot disagree about what a command targets.

### Notes
- Insurance messages now name which fact is true — "too large to copy
  (5,000+ files)" versus "no backup covers this command". They are different
  situations and the ambiguous phrasing was hiding the bug above.
- Flag syntax is resolved per shell rather than by string shape: `/s` is a
  cmd switch and `/c` is a drive root, and a shape-based guess drops
  `rm -rf /c` — a whole-drive delete.
- **What this does NOT do:** it cannot know what you *meant*. Nothing here
  would have detected that a path contained a typo. It reports what the path
  contains; the gap between intent and contents is the thing being made
  visible.
  
## v0.13.0 — the first sixty seconds

Activation release: what a developer sees between `cargo install` and their
first intercepted command.

### Added
- **Welcome screen.** Bare `termaxa` now prints five lines and one runnable
  command instead of clap's help wall. The challenge (`termaxa check "rm -rf /"`)
  works with zero setup.
- **`termaxa doctor`.** Is the gate actually wired up? Reports binary, policy,
  which agents are detected and whether their hooks are configured, which
  preview tools are on PATH, and state — ending with a numbered fix list.
  Reports "configured", never "will fire": if an agent is wired but no hook
  entries exist, it says so and points at `TERMAXA_HOOK_DEBUG`, which is the
  diagnostic that would have caught the Cursor 3.11 silent-ungating in minutes.
  Read-only by construction (see below).
- **Colour across `check`, `report`, `log`, `stats`, and `backups`** —
  dependency-free ANSI behind a gate that respects `NO_COLOR`,
  `TERMAXA_NO_COLOR`, `CLICOLOR_FORCE`, and real TTY detection on Unix
  *and* Windows.

### Fixed
- `termaxa log` rendered post-execution receipts with the ✗ (denied) mark —
  the same bug fixed in `report` in v0.12, now sharing one implementation so
  every surface agrees.
- Column alignment when labels are colourised (padding counted escape bytes,
  producing `commandrm -rf /`). Found by live testing; pinned by a test that
  strips ANSI before asserting.
- Windows TTY detection: redirected output no longer contains escape
  sequences.

### Changed
- `paths::resolve_readonly` — a diagnostic must observe, never mutate.
  `termaxa doctor` no longer creates the state directories it reports on, and
  cannot trigger legacy migration.

### Notes
- No new dependencies. Colour is raw ANSI; Windows TTY detection is two FFI
  declarations rather than a crate.
- On Windows PowerShell 5.1, `>` redirection writes UTF-16 and mangles
  Unicode glyphs. That's the shell, not Termaxa — use PowerShell 7, or
  `termaxa report --md | Out-File -Encoding utf8 report.md`.

## v0.12.0 — the flight recorder

`termaxa report` becomes the answer to "what actually happened while my agent
was working?" — one command, no flags needed.

### Added
- **Destructive-intent breakdown.** Commands the classifier recognised,
  grouped by intent (file-delete, db-destroy, git-destructive, infra-destroy),
  with circuit-breaker trips shown as a separate line. Classified ≠ blocked,
  and the report now says so.
- **Insight.** When the breaker blocks the same intent repeatedly (≥3 in
  scope), the report names the usual causes — generated files, build
  directories, an agent retry loop — and suggests an explicit allow rule if
  the work is intentional. Diagnostic, not scolding: policy relaxation stays
  deliberate. Suggested by a reader in #4.
- **Recent events.** The last six decisions with their marks, so the report
  reads as a narrative rather than a stat block.
- **Last N days rollup.** Sessions, commands, decisions, backups, breaker
  trips, and top projects by working directory. `--days N` to change the
  window (default 30).
- Previews, backups, and rollbacks surfaced as first-class counts.

### Fixed
- Post-execution receipts rendered with the ✗ (denied) mark. An executed,
  insured command is a success; it now shows ✓.

### Notes
- Everything here is derived from the existing append-only audit log. No new
  state, no schema change, no telemetry — the report reads what Termaxa
  already wrote locally.
- Token/cost accounting is deliberately **not** included: that requires the
  agent's own transcripts, and estimating it would put an invented number in
  an audit tool. Tracked separately.

## [0.11.4] — Cursor 3.11 hook compatibility + post-execution receipts
- **Fix (important): restore gating for Cursor 3.11+.** Cursor renamed its hook
  API (`preToolUse`/`postToolUse`, `tool_name:"Shell"`); Termaxa only knew the
  older `beforeShellExecution`/`afterShellExecution` shape, so on current Cursor
  it silently stopped intercepting commands. Now handles both. Verified live on
  Cursor 3.11.25. Old Cursor, Claude Code, Codex, Copilot unchanged.
- **Post-execution receipts.** Records a receipt when a command finishes (Claude
  Code `PostToolUse` and Cursor `postToolUse`, both verified live on Windows).
  The circuit breaker excludes human-approved commands from the retry threshold,
  so approving a legitimate command no longer nudges the agent toward an auto-deny.
  `termaxa init` now registers both pre- and post-execution hooks.
  
## [0.11.3] — Report surfaces breaker trips
- `termaxa report` now shows a `breaker` line counting circuit-breaker trips
  in scope, so auto-denied retry-storms are visible in the session summary.

## [0.11.2] — Zero-setup `check`
- `termaxa check` now works with no project setup: when no `.termaxa/policy.yaml`
  exists it evaluates against the built-in starter policy (read-only "demo mode"),
  so `cargo install termaxa && termaxa check "rm -rf /"` works immediately.
  `run` and `hook` still require an explicit project policy — enforcement stays
  deliberate.

## [0.11.1] — Classifier: delete indirection
- The intent classifier now recognizes deletes hidden behind command
  indirection: `find -exec/-execdir <rm>`, `find -delete`, `xargs rm`,
  `unlink`, and `shred -u`. Closes a bypass found in live agent testing
  where `find . -exec rm -rf {} +` slipped past the circuit breaker.

## [0.11.0] — Session circuit breaker
- When the same destructive intent (file delete, DB destroy, git force-op,
  infra destroy) is asked or denied twice in one agent session, further
  variants are automatically DENIED — closing the retry-with-different-syntax
  gap found in live Cursor testing. Configurable via `circuit_breaker:` in
  policy.yaml (enabled by default, threshold 2).
- Starter policy now DENIES bulk deletes by default (Unix, PowerShell, cmd
  forms): with auto-approving agent UIs, `ask` silently degrades to `allow`.
- Audit entries carry an `intent` classification (backward compatible;
  old log lines parse unchanged).

## v0.10.5 — 2026-07-09
- Formatting cleanup (`cargo fmt`); no functional changes from v0.10.4.

## v0.10.4 — 2026-07-08
- Fixed audit-path hash mismatch that caused empty audit logs.
- Documented honest enforcement limits; removed internal build notes.
- Multi-agent hook support (Cursor, Codex, Copilot dialects) and
  `termaxa init` flags landed in this series.
- Note: version numbers v0.10.0–v0.10.3 were internal iteration
  numbers and were never published; v0.10.4 is the first release
  of the 0.10 series.
  
## [0.9.0] — Launch

### Added
- **Terraform/OpenTofu previews.** `terraform apply|destroy` (and `tofu`) run `terraform plan` first and surface `+add ~change -destroy` counts, leading with destroyed resources. Local `terraform.tfstate` is backed up before apply.
- **Execution Report** (`termaxa report`) — session summary composed from the audit trail: commands by decision, blocked list, database/infra impact (from persisted preview summaries), backups with rollback availability, and a transparent risk score (`deny×3 + escalation×2 + ask×1`). `--session`, `--all`, `--md`.
- Preview summaries now persist on audit entries, so reports state impact as recorded fact.
- `termaxa paths` — show where policy (in-repo) and state (`~/.termaxa`) live.

### Fixed
- **Broken-pipe panic**: `termaxa report --md | head` (and any piped output) now exits cleanly on Unix instead of panicking.
- `--help` leads with a clear description and worked examples.

## [0.8.0] — Home-directory state
- Logs and backups moved from in-repo `.termaxa/` to `~/.termaxa/projects/<name>-<hash>/`, so a `git reset --hard` can no longer destroy the audit trail. Automatic one-time migration of legacy in-repo state, including path-rewriting inside the backup manifest. Policy stays in-repo as reviewable policy-as-code.

## [0.7.0] — Shell-aware evaluation
- Compound commands (`&&`, `||`, `;`, `|`) are split and judged per segment; the most dangerous segment governs. Closes a bypass where `git status && <anything>` rode a `git status*` allow rule (found by the first live Claude Code session; now a named regression test). `$(...)`/backtick command substitution escalates to a human.

## [0.6.1] — Loss-aware force-push previews
- Force pushes now show what the remote will **lose** (`HEAD..@{u}`), not just what it gains. Found in live use: the preview previously said "nothing to push" while a force push destroyed a commit.

## [0.6.0] — Insurance engine
- Automatic backups before destructive operations: git remote-ref pinning, mode-aware `pg_dump` (CASCADE pulls in FK dependents), file copies for `rm`. `termaxa backups` / `termaxa rollback <id>`.

## [0.5.0] — Operability
- Session tracking from hook events; `termaxa log` filters (`--decision`, `--source`, `--json`); `termaxa stats`; `termaxa notify --test`.

## [0.4.0] — Notifications
- Slack-compatible webhook on deny/ask, fire-and-forget (never blocks a decision). Log entries show approval + exit code.

## [0.3.0] — Postgres impact analysis
- Static (`NO WHERE CLAUSE` detection) and live (row estimates from `pg_class.reltuples`, FK dependents) analysis for `DROP`/`TRUNCATE`/`DELETE`, reusing the intercepted command's own connection.

## [0.2.0] — Git previews
- `git push` previews: commits and diffstat, with new-branch handling.

## [0.1.0] — Core
- Policy engine (YAML, first-match-wins, wildcard, normalized matching), Claude Code PreToolUse hook, context signals with one-way escalation, append-only JSONL audit, `init`/`check`/`run`/`log`.
