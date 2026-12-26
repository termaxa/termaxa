# Termaxa for Claude Code

This plugin puts Termaxa's hook on every project you open in Claude Code.
Termaxa judges each shell command and file write an agent makes before it
runs, copies aside what a command would destroy, and keeps a record on your
machine.

In a project with no `.termaxa/policy.yaml`, it **watches**. The built-in
starter policy judges every call. Nothing is asked and nothing is approved,
and only the floor is refused: the gate's own files, agent hook
configuration (Claude Code's settings and plugins among them), and the hard
stops such as `rm -rf /` and `kubectl delete`. `termaxa report` shows what a
policy would have asked or refused, and `termaxa init` writes a policy,
offering rules for what asked in the record.

In a project with a policy, the policy decides, in its own mode. In a
project that registers `termaxa hook` itself, the plugin's hook steps
aside, so each command is judged once.

## Install

First install the `termaxa` binary, version 0.23.0 or later (0.26.0 or
later for its hook to judge a PowerShell call in a project wired on
`Bash` alone, 0.29.0 or later for it to record an MCP tool's call, and
0.30.2 or later for it to judge what a skill runs by itself),
with Homebrew, cargo, winget or Scoop, or from a release:
see [Quick start](https://github.com/termaxa/termaxa#quick-start). Then,
in Claude Code 2.1.275 or later:

```
/plugin install termaxa --marketplace termaxa/termaxa
```

On an earlier version with plugins:

```
/plugin marketplace add termaxa/termaxa
/plugin install termaxa@termaxa
```

## What it runs, sends and fetches

- It registers one command, `termaxa hook --plugin`, for `SessionStart`,
  and for `PreToolUse` and `PostToolUse` on `Bash`, `PowerShell`, `Write`,
  `Edit`, `MultiEdit` and `NotebookEdit`. `PowerShell` is Claude Code's
  other shell tool, the main one on Windows where it is on; until 0.1.2
  the plugin left it out. At `PreToolUse` the hook fails closed: on Claude
  Code 2.1.295 or later a call whose hook cannot start, fails or times out
  is refused (`onFailure`, from 0.1.3). From 0.1.4 it also registers it
  for `PreToolUse` on MCP tools (`mcp__.*`): `termaxa` 0.29.0 or later
  records each MCP call and judges one whose tool is named like a write by
  the path it names, and nothing else a server does. From 0.1.5 it also
  registers it for `Monitor`, which runs a command and watches it, for
  the launch of a skill or an agent, whose file can declare commands of its
  own, and for the commands written into a skill (`PreSkillShellCommand`,
  which Claude Code has from 2.1.332). The plugin holds no program and no
  script: this file, `.claude-plugin/plugin.json`, `hooks/hooks.json` and
  `hooks/skills.json`.
- `termaxa` reads what Claude Code sends the hook (the command, the path a
  tool writes, or an MCP tool's input), the project's policy if there is
  one, and the files a command would change. It writes its record and its
  copies under `~/.termaxa`, or the directory `TERMAXA_HOME` names, and
  nothing into the project.
- Nothing is sent or fetched over the network, unless a project's policy
  sets a `notify` webhook, which then receives the commands it names.

Without `termaxa` on `PATH` the hook cannot run: until it is installed,
Claude Code 2.1.295 or later refuses every shell command and file write,
and from 0.1.4 every MCP tool's call, and an earlier version runs them
unwatched.

## Turning it off

Disable or uninstall it yourself, with `/plugin`. An agent that runs
`claude plugin disable` or `uninstall`, or writes under `~/.claude/plugins/`,
is refused by the floor.

Termaxa: [termaxa.com](https://termaxa.com) ·
[github.com/termaxa/termaxa](https://github.com/termaxa/termaxa) ·
[how watching works](https://github.com/termaxa/termaxa/blob/main/docs/observe-mode.md#watching-a-project-that-has-no-policy)

## License

MIT OR Apache-2.0, at your option, as Termaxa itself.
