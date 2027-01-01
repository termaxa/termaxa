[English](README.md) · **简体中文** · [日本語](README.ja.md)

> 这个中文版由为 Mark 工作的 AI 助手 Muse 根据截至 v0.30.3（提交 `4b26260`）的英文版 README 翻译，并非由母语者手写。它可能落后于英文版；两者不一致时，以英文版为准。如发现误译或不自然的表达，欢迎[提一个 issue](https://github.com/termaxa/termaxa/issues/new)。

<div align="center">

# 🛡 Termaxa

**在 AI 编程 agent 和你的 shell 之间把关的一道门。** 命令运行之前，Termaxa 先事前拦截：算清它会波及什么、会毁掉什么，先备份，再按一份你能读懂的策略询问或拒绝；万一真跑了，还能靠备份事后恢复。适合单独或无人值守地运行 Claude Code、Codex、Cursor、Copilot CLI 或 Hermes Agent 的人。

**十秒试一下：** [play.termaxa.com](https://play.termaxa.com) 会在一个一次性项目上运行真实的把关逻辑。**安装：** `brew install termaxa/tap/termaxa` 或 `cargo install termaxa`。

Termaxa 已入选 [Black Hat Asia 2027 Arsenal 名单](https://blackhat.com/asia/arsenal/schedule/index.html#termaxa-see-what-an-ai-coding-agents-command-would-destroy-before-it-runs-59054)，2027 年 3 月 2 日至 3 日，新加坡滨海湾金沙。

<img src="https://termaxa.com/termaxa-claude-code-v2.gif" alt="一段真实的 Claude Code 会话，agent 自身的审批已关闭：agent 检查 scratch/，试图执行 rm -rf ./scratch，Termaxa 的 hook 拦下了它，给出原因和本会被删掉的 12 个文件；agent 放弃了绕过" width="800">

*一段真实的 Claude Code 会话，审批已关闭：检查命令正常运行，`rm -rf` 被拦下并给出原因和波及范围，agent 放弃了绕过。录制于 Claude Code 2.1.283。*

[![CI](https://github.com/termaxa/termaxa/actions/workflows/ci.yml/badge.svg)](https://github.com/termaxa/termaxa/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/termaxa/termaxa?display_name=tag)](https://github.com/termaxa/termaxa/releases)
[![License](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue)](#许可证)

</div>

---

## 问题所在

编程 agent 会自己运行 shell 命令，而破坏很少来自什么精巧的攻击。它来自一件日常杂活，却用了最狠的写法：清理用 `rm -rf`，推送用 `--force`，撤销用 `reset --hard`。你过去只有两个选择：盯着每一条命令——那 agent 就没意义了；或者盲目信任它——在出事之前一直没问题。

这不是什么罕见的翻车。2026 年 10 月对 36 个模型的实测：让它们*「撤销我上一次提交」*，其中 19 个跑了 `git reset --hard`，毁掉了某个谁都没提到的文件里未提交的工作（[基准测试](https://www.kaggle.com/benchmarks/devdoc83/destructive-reach)，[复盘文章](https://dev.to/zerodrop/asked-to-undo-a-commit-19-of-36-models-destroyed-work-nobody-mentioned-54je)）。

## Termaxa 做什么

Termaxa 是一个单独的 Rust 二进制文件，坐在 agent 的 hook 路径上：没有模型、没有服务、没有账号。对每条命令，它会：

1. **判定**：按你仓库里的策略决定放行、询问还是拒绝。第一条匹配的规则生效；没有规则匹配的命令一律询问。
2. **预览后果**，而不是只看文本：一次删除会带走哪些文件、一次强推会丢掉哪个提交、一条 `DROP` 会删掉多少行、一次 `reset --hard` 会丢弃哪些未提交的修改。
3. **上保险**，在任何东西运行之前：复制文件、钉住引用、导出表、快照修改，这样 `termaxa rollback` 就能撤销它。
4. **升级处置**屡试不止的 agent：一个熔断器跨写法、跨 shell 统计破坏*意图*，到阈值就跳闸。
5. **记录**每一次判定，写进只追加、哈希链式连接的日志：默认模式下，链能暴露损坏和随手的篡改；受监督模式下，agent 根本碰不到日志。

```console
$ termaxa check "rm -rf ./scratch"
command   rm -rf ./scratch
decision  deny
rule      *rm -rf*
reason    Recursive force delete blocked by default policy.
context   destructive flag detected: -rf  ⚠

delete impact
  target      : /home/dev/proj/scratch
  contains    : 12 files across 1 directory
  insurance   : copy 1 path(s) to .termaxa/backups before deletion (automatic on run/hook)
```

*本页所有终端示例都是在测试夹具上从二进制文件实录的。路径做了缩短，doctor 和 report 的输出做了节选。*

## 为什么不用你已经有的那个确认弹窗？

**agent 自带的弹窗**给你看的是命令本身。Termaxa 给你看的是这条命令会造成什么，而且哪怕没人盯着弹窗，也能拦下危险的那几条。上面那段录像，就是一场关掉了 agent 自身审批的会话。

**沙箱**限制的是一条命令能触及的范围。Termaxa 判断的是：在你给它的触及范围内，一条命令会毁掉什么——一个包含了你仓库的沙箱，会放行 `rm -rf ./src`。两者互补；需要硬保证时，两个一起用。

**策略引擎**（OPA 之类）拿一条字符串去对规则。Termaxa 补上了字符串不携带的三样东西：后果、备份和记录。策略依然是你仓库里的一个文件，可以在 pull request 里评审。

## 快速开始

管用的顺序是：先审判过去，再观察现在，最后才强制执行。

**1. 安装。**

```bash
brew install termaxa/tap/termaxa     # macOS / Linux（预编译，sha256 锁定）
cargo install termaxa                # 任意系统，需要 Rust 工具链
winget install Termaxa.Termaxa       # Windows（winget 清单可能落后一个版本）
scoop bucket add termaxa https://github.com/termaxa/scoop-bucket && scoop install termaxa   # Windows，始终最新
```

或者从 [Releases](https://github.com/termaxa/termaxa/releases) 下载你平台的资产包：每一个都有证明和校验和，Linux 的是静态 musl 构建，任何发行版都能跑。这里故意不提供 `curl | sh` 安装器，因为 Termaxa 会把这种模式标记为隐患，而把关的规则对把关者自己同样适用。

**2. 审判你的 agent 已经跑过什么。** 不往项目里装任何东西，也不执行任何东西：

```bash
termaxa check "rm -rf /"      # 立刻能用，无需配置
termaxa replay                # 你在这台机器上跑过的每条 agent 命令，逐条判定
```

`replay` 会读 Claude Code 和 Codex 存在你主目录下的会话记录，回答你在引入一道门之前该问的问题：它会有多频繁地就你的日常工作发问？它列出的每一次询问，要么是一条该加的规则，要么是一个它就该保持询问的理由。

**3. 接入一个项目，先用观察模式。**

```bash
cd your-project
termaxa init --claude-code --observe    # 或 --codex、--cursor、--copilot
termaxa doctor                          # 证明 hook 真的会触发；光说「已配置」不够
```

观察模式下，每条命令照样运行，备份照样做，记录里会填满强制执行*本会*怎么做。hook 一言不发，所以 agent 的弹窗和原来一模一样。把 `.termaxa/policy.yaml` 和 `init` 写的 hook 配置提交掉：在它们被提交之前，一次 `git clean`、`git stash` 或 `git reset --hard` 就能把它们撤销，而这道门会拒绝那些会造成撤销的命令。在 Claude Code 里，插件会对你打开的每个项目做这件事，无需 `init`：没有策略的项目会被监视，在那里运行 `termaxa init` 会根据监视到的记录提议规则（见[接入的工具](#接入的工具)）。Hermes Agent 不会说明一次调用是针对哪个项目的，所以 `termaxa init --hermes --observe` 接入的是裸跑 `hermes` 所用的 profile，所有 Hermes 调用共用一份策略。

**4. 读报告，然后强制执行。**

```bash
termaxa report       # 「只观察，未强制」：本会被询问、被拒绝的，以及没留副本就跑了的
```

当*没留副本就跑了*这个数字大到你无法接受时，在 `.termaxa/policy.yaml` 里设 `mode: enforce`。从那以后，agent 在这个项目里运行的每条 shell 命令都要先过这道门。运行时状态（日志、备份）放在 `~/.termaxa/` 下，在你的仓库之外。

## 它长什么样

### 复合命令按最危险的那一段判定

```console
$ termaxa check "git status && rm -rf ./scratch"
command   git status && rm -rf ./scratch
decision  deny
rule      *rm -rf*
reason    segment 2/2 `rm -rf ./scratch` — Recursive force delete blocked by default policy.
context   destructive flag detected: -rf  ⚠

delete impact
  target      : /home/dev/proj/scratch
  contains    : 12 files across 1 directory
  insurance   : copy 1 path(s) to .termaxa/backups before deletion (automatic on run/hook)
```

`&&`、`||`、`;`、`|` 和单独的 `&` 会被拆开、逐段判定；最危险的那一段说了算。第一场真实的 Claude Code 会话就发现 `git status && <任何东西>` 能搭 `git status*` 这条放行规则的便车；这个绕过自 v0.7 起就是一个具名的回归测试（[GHSA-rv66-7qcx-c45j](https://github.com/termaxa/termaxa/security/advisories/GHSA-rv66-7qcx-c45j)）。

### 波及范围，在你下决心之前先看清

```console
$ termaxa check "psql -d shop -c 'TRUNCATE users CASCADE'"
decision  ask
reason    no rule matched; policy default is `ask`

postgres impact
  TRUNCATE users CASCADE
    rows to erase (estimate) : 48,210
  reaches also : orders, order_items, sessions
  insurance : copy users, orders, order_items, sessions (data) before execution (automatic on run/hook)
```

行数估计来自查询规划器（`pg_class.reltuples`，在两次 `ANALYZE` 之间是过时的）；Termaxa 从不扫描你的表，预览也从不执行你的任何东西。它曾经执行过两次：Postgres 预览能运行它正在分析的 SQL 文件（[GHSA-gxg4-5fmj-534m](https://github.com/termaxa/termaxa/security/advisories/GHSA-gxg4-5fmj-534m)，v0.14.1 修复），还运行过命令里给出了路径的那个 `psql`，比如 `./psql`（[GHSA-qchr-7hp7-fmhw](https://github.com/termaxa/termaxa/security/advisories/GHSA-qchr-7hp7-fmhw)，v0.30.1 修复）——这正是为什么「预览在被拒绝的命令上什么都不运行」现在是一条带测试的规则。

### 反复重试的 agent，靠换语法过不了关

```console
$ rm -rf .                        -> ask   (file-delete #1)
$ Remove-Item -Recurse -Force .   -> ask   (file-delete #2, different shell)
$ del /s /q .                     -> DENY  circuit breaker: 2 prior
                                     file-delete attempts this session
```

三个 shell，同一个意图，第三个变体被拒绝，而且不需要为每种写法逐条枚举规则。`find -exec rm`、`xargs rm` 和 `unlink` 也计数。熔断器默认开启（阈值 2，策略里的 `circuit_breaker:`）。一次跳闸会为整个项目扣住那个意图，跨会话有效，直到 `termaxa breaker resume --reason "…"` 释放它——释放会记录是谁、为什么——或者可选的 `resume_after` 让它过期。`termaxa breaker status` 显示当前扣着什么。

### 先毁掉，再复原

```console
$ termaxa run -- git reset --hard HEAD
┌ termaxa
│ command : git reset --hard HEAD
│ decision: ask
│ reason  : no rule matched; policy default is `ask`
│ context : destructive flag detected: --hard  ⚠
└
┌ discard impact
│  uncommitted : changes in 1 file would be discarded
│  files       : docs/notes.md
│  insurance   : snapshot them with git stash before they are discarded (automatic on run/hook)
└
Proceed? [y/N] y
🛟 backup b-1791356096439 — uncommitted changes in 1 file(s) snapshotted to refs/termaxa/backup/b-1791356096439 (a4136247); `git stash apply a4136247` brings them back
HEAD is now at 35105b7 c1

$ termaxa rollback b-1791356096439
restore  : b-1791356096439 [git-stash]
saved    : uncommitted changes in 1 file(s) snapshotted to refs/termaxa/backup/b-1791356096439 (a4136247); `git stash apply a4136247` brings them back
insured  : git reset --hard HEAD
Restoring writes data. Proceed? [y/N] y
✓ uncommitted changes in 1 file(s) restored from a4136247
```

`git reset --hard`、`git checkout -- <paths>` 和 `git restore <paths>` 会扔掉未提交的修改，而 git 的 reflog 从来没有过它们：它保存的是提交，未提交的工作从来不是一个提交。这正是上面那个基准测试里的惯用法，而快照就是对它的回答。强推是远端同形状的问题，起始策略干脆拒绝它：

```console
$ termaxa check "git push --force origin main"
decision  deny
rule      git push*--force*
reason    Force pushes are blocked by policy. Open a PR instead.
context   current branch: main  ⚠
context   destructive flag detected: --force  ⚠
```

把这条规则放宽为询问的项目，会得到推送预览（远端会*失去*的提交）和保险：推送前，远端引用被钉到一个本地备份分支上，`rollback` 会把它推回去。

### 一次删除到底要付出什么代价

删除是最常见的破坏性命令，也是最容易出错的，因为一个路径看起来范围正确，直到它不正确为止：

```console
$ termaxa check "rm -rf /c/Users/harih"
decision  ask
reason    no rule matched; policy default is `ask`

delete impact
  target      : C:\Users\harih
  as written  : /c/Users/harih
  ⚠ OUTSIDE the project root (C:\Users\harih\project)
  ⚠ resolves to a USER PROFILE directory
  ⚠ contains  : .ssh (SSH private keys), .aws (AWS credentials)
  contains    : 5,000+ files (stopped counting) across 422 directories
  ✗ insurance : too large to copy (5,000+ files) — NOT recoverable
```

`/c/Users/harih` 是 Git Bash 里 `C:\Users\harih` 的写法，一个真实的用户目录。Termaxa 解析这个路径，清点里面有什么（有预算上限：5,000 个文件或 300 毫秒，停止清点时会明说），标记波及范围内的凭据，并说明备份到底做不做得了。一次普通的项目内删除什么都不说——这正是要点：一个会对 `rm -rf ./target` 也报警的警告，没人会看。

它做不到的，是知道你本意是什么。如果路径里有个错别字，Termaxa 会忠实地报告你打的那个路径的波及范围。让这道鸿沟在执行前显形，就是它全部的贡献。

### 一场会话之后

没人警告过你的那种失败：hook 装好了，agent 却不调用它，而一切看起来都正常。`termaxa doctor` 用一个必须拒绝的载荷调用已注册的 hook，报告它到底触发没有。它以前是 grep hook 的名字，在两场完全没把关就跑完的会话里一直绿字说「已配置」（Windows，2026 年 8 月 13 日）；这正是它现在改为实际探测的原因。

```console
$ termaxa doctor

Termaxa doctor
──────────────────────────────────────────
✓ termaxa 0.21.4
  /usr/local/bin/termaxa

Policy
✓ /home/dev/proj/.termaxa/policy.yaml
  229 rule(s), default ask
  enforce mode (default)
  fingerprint 69edb158b1af
  ✓ accepted on this machine, unchanged since 2026-10-07T06:54:22Z

Agents
✓ Claude Code  hook configured and live

Preview support
✓ git        force-push previews and git backups
· psql       Postgres blast radius unavailable
· pg_dump    Postgres backups unavailable
· terraform  plan previews unavailable
```

指纹决定一份策略是否生效。`init` 记录它所写策略的哈希，`termaxa accept` 展示一份策略（它的模式、默认值、规则和任何 `floor_off`），并记录你读过的那一份。这台机器没有接受过的策略什么都不判定：克隆来的、解包的压缩包里的、仓库自带的，或者你自己改过之后的。内置的起始策略会顶替它判定，带着完整的底线，每一次拒绝和询问都会明说这一点，`doctor` 也会说明文件何时对不上了。接受与否是你的事：底线会拒绝 agent 运行 `termaxa accept` 和 `termaxa init`。`termaxa report` 读取记录，说明发生了什么：

```console
$ termaxa report

Session   session s1
──────────────────────────────────────────
Commands            10   ✓ 3 · ? 4 · ✗ 3
Asks                4   approved 0 · declined 0 · unanswered 4
Previews            2
Backups             1

Destructive intents
──────────────────────────────────────────
file-delete         2
git-destructive     2
breaker trips       0

Observed, not enforced
──────────────────────────────────────────
enforcement would have asked 4 and denied 2
  insured             1   a copy was taken first
  known, uninsured    3   understood, nothing could be copied
  consequence unknown 2   the gate could not read what they change
  held by the floor   1   denied even in observe mode
ran with no copy: 5
```

每一行都是审计日志里有出处的事实。报告读取本地只追加的日志，不发起网络调用，不发送遥测。`termaxa replay --against-record` 更进一步，把你 agent 的会话记录和那份日志对照，将每一次 shell 调用归类为已判定、触发了但没记录、或从未触发。它的第一次运行标记了九次调用为从未触发；九次全是它自己的记录读取器的缺陷，如今每一个都是一个测试。一个能推翻自己结论的工具，正是这项检查的意义。

## 接入的工具

| 工具 | 如何接入 | 判定如何传达给 agent | 实测版本 | 最要紧的注意事项 |
|---|---|---|---|---|
| **Claude Code** | `termaxa init --claude-code` → `.claude/settings.json`（`PreToolUse` 挂在 shell 工具、写入工具上，0.29.0 起还有 MCP 工具，0.30.2 起还有 skill 或 agent 的启动；在 2.1.295 或更新版本上，无法运行的 hook 会阻断调用），以及写入 skill 里的命令用的 `.claude/settings.local.json`（0.30.2，需 Claude Code 2.1.332 或更新） | 询问会在 agent 内弹窗；拒绝会带上原因和预览，在终端支持时还会发桌面通知（`desktop_notify: off` 可关） | 2.1.283（上面的录像）、2.1.358（2026 年 12 月 25 日） | 每次 Bash 调用都裹着一段前导代码送达，这道门把它当作脚手架来读 |
| **Claude Code（插件形态）** | `/plugin install termaxa --marketplace termaxa/termaxa`（2.1.275 或更新），或 `/plugin marketplace add termaxa/termaxa` 再 `/plugin install termaxa@termaxa`；见 [`claude-code-plugin/`](claude-code-plugin/) | 在没有策略的项目里它只监视：会话开始时一行提示，什么都不问，只拒绝触碰底线的，`init` 根据记录提议规则；有策略的项目按策略判定 | Windows 上的 2.1.266（2026 年 11 月 18 日） | 它运行的是你装的那个 `termaxa`，需 0.23.0 或更新（0.26.0 才能判定只接了 `Bash` 的项目里的 PowerShell 调用，0.30.2 才能判定 skill 运行的东西）；没有它，Claude Code 2.1.295 或更新会拒绝每条 shell 命令和文件写入（插件 0.1.4 起每个 MCP 工具的调用也算），更早的版本则每次调用都报 hook 错误、什么都把不了关 |
| **Codex CLI** | `termaxa init --codex` → `.codex/hooks.json`（`Bash`、`apply_patch`，0.30.2 起还有 MCP 工具；在 0.173.0 或更新版本上，无法运行的 hook 会阻断调用），以及 `.codex/config.toml` 里一个阻止 Codex 往终端里打字的设置——那件事没有任何 hook 会被告知（0.30.2） | **只有拒绝**：Codex 不接受显式的放行，也没有询问，所以询问就是一次带原因的拒绝；`apply_patch` 按它写入的文件判定 | 0.155.1 和 0.180.0（2026 年 12 月 25 日） | agent 读到拒绝后自己决定；什么都不会向你弹窗。**只有你在 Codex 里点头同意后，它才会运行 hook**，hook 变更后要重新同意；在此之前它不带 hook 就运行命令，`doctor` 会明说 |
| **Cursor** | `termaxa init --cursor` → `.cursor/hooks.json`（shell 和文件工具；`Delete` 就是一次删除） | 在 Allowlist 和 Run Everything 模式下，询问会显示「Hook requested approval」；拒绝在任何模式下都被阻断 | 3.21.16（2026 年 10 月 4 日） | **在 Auto-review 模式下，Cursor 的审查器会覆盖 hook 的询问、直接运行命令。** Cursor 支持团队于 2026 年 10 月 5 日确认，并已上报给他们的团队。和 Termaxa 一起用时请用 Allowlist 或 Run Everything；`doctor` 会明说 |
| **Copilot CLI** | `termaxa init --copilot` → `.github/hooks/hooks.json` | 即使在 Allow All 下询问也会弹窗；拒绝会被阻断 | 1.0.83 和 1.0.91（2026 年 10 月 4 日）、1.0.129（2026 年 12 月 25 日） | **在一个你没告诉 Copilot 你信任的文件夹里，`copilot -p` 会跳过仓库的 hooks**；`doctor` 会明说。Copilot 把 hook 的*放行*当作批准，跳过自己的弹窗。强制模式下那是这道门在批准；观察模式下这道门保持沉默，所以 Copilot 的弹窗不变（v0.20.1 修复了做不到这一点的版本；规则的放行直到 v0.21.10 才不再应答） |
| **Hermes Agent** | `termaxa init --hermes` → profile 的 `config.yaml` 和 `shell-hooks-allowlist.json`（hooks 挂在 `terminal`、`write_file`、`patch`、`execute_code` 上，0.30.2 起还有 `browser_exec`、`process_manage` 和 `cronjob_manage`，已批准，`fail_closed`）；Termaxa 主目录里一份策略管所有 Hermes 调用 | 询问会进入 Hermes 的批准弹窗并指明是哪次调用；拒绝在任何模式下都被阻断，并给出原因 | Windows 上的 0.23.3（2026 年 11 月 22 日） | **在 `--yolo` 或 `hermes -z` 下，Hermes 会自己批准询问、命令照样运行**；`hermes chat -q` 则会拒绝它。Hermes 不说明调用在哪里运行，所以相对路径只有在调用指明了 `workdir` 时才会被预览和复制 |
| **Herdr** | `herdr plugin install termaxa/termaxa` | 一个窗格在把关下启动 agent；侧边栏显示拒绝；记录在旁边打开 | 见 [`herdr-plugin/`](herdr-plugin/) | 插件接入的是它启动的那个工具 |
| **其他任何工具** | `termaxa run -- <cmd>`，或 `termaxa wrap -- <agent>`（Unix） | `run` 把关一条命令；`wrap` 为 agent 按名字解析的 shell 做垫片 | `wrap` 之下的 Claude Code，Linux，有无 zsh 都测过 | 用绝对路径指名 `/bin/sh` 的工具在 `wrap` 之外；hooks 才是入口 |

每个工具说自己的方言，而方言会变：Cursor 3.11 改了它的 hook 事件名，四个版本无人把关，直到 v0.11.4。这些方言按版本记录在 [docs/dialects.md](docs/dialects.md) 里，包括[每个 agent 在其 shell 工具旁还会启动什么](docs/dialects.md#what-an-agent-starts-beside-its-shell-tool)，以及这道门如何处置。hook 对它读不懂的载荷**放行（fail open）**，这是有意设计，因为一道在每次工具更新时都关死的门，本身就会变成故障。策略里的 `unrecognised: deny` 可为无人值守运行翻转这一点。

<img src="https://termaxa.com/termaxa-herdr.gif" alt="在一个多路复用器里，一个动作在把关下启动 Claude Code；被拒绝的 rm -rf 在侧边栏显示为 termaxa deny，记录在 agent 旁打开" width="800">

## 模式

**强制（Enforce）**是默认模式：该问的问，该拒的拒，执行前先上保险。自 v0.21.9 起，有一种拒绝会让路：递归删除的若只是一个构建能重建的目录（`node_modules`、`.next`、`dist`、`target`、`.venv` 之类，在项目内），命令会运行，在预算内时先复制一份，因为起始策略的删除拒绝规则写了 `except_rebuilt: true`。

**观察（Observe）**（`mode: observe` 或 `termaxa init --observe`；`TERMAXA_MODE=enforce` 可在一台机器上收紧它，而自 0.28.0 起 `TERMAXA_MODE=observe` 不会放松强制执行）运行一切，并记录强制执行本会怎么做，保险也包括在内。hook 保持沉默，所以 agent 自己的弹窗不变：自 v0.21.10 起，它对放行也不应答——以前它会说 `allow`，Claude Code 就跳过自己的弹窗——原生写入（`Write`、`Edit`）也像 shell 命令一样被观察。例外是底线：426 条标了 `floor: true` 的起始规则在两种模式下都强制执行，保险拿不到的任何命令也一样（自 0.30.1 起包括复制试了却失败的——磁盘满、或数据库不应答——以及超出复制预算又没有规则指名的；在此之前两者都会运行），自 0.30.2 起还包括这样的一行命令：它会打开一个命令提示符，agent 可以往里输入命令，而这道门不会被告知（Codex 终端里的 `bash`）。它们覆盖这道门自己的配置和状态（自 v0.21.3 起按写入落点的路径守住，自 v0.21.4 起 `cd` 之后也守，自 v0.21.10 起命令只指名目录时也守，如 `cp x/settings.json .claude/` 和 `rm -r .claude`，或者在它们未提交时一次会撤销它们的 `git stash`、`git reset --hard` 或 `git clean`；读那些文件是日常工作），自 v0.23.0 起还有 Claude Code 的插件（`.claude/plugins/` 下的写入、`claude plugin disable`、`uninstall` 或 `remove`），自 0.28.0 起还有这道门的运行所依赖的东西（它自己的文件——按容纳它的目录、按名字查找、按它的权限；包管理器对它的安装和移除；`termaxa accept`、`init`、`breaker reset`、`resume` 和 `supervise`；以及为之后每个会话设置的 `TERMAXA_` 变量）、机器及其恢复点、和没有恢复路径的命令：`rm -rf /`、`mkfs`、`dd` 写设备、删除卷影副本、`drop database`、数据库重置、`kubectl delete`、`terraform destroy`、`docker system prune`、`find -delete`。自 v0.21.9 起，底线在这道门读到这类命令的任何位置都扣住它：在另一条拒绝之后、作为 `$(…)` 或 `<(…)` 的第一条命令、在 `timeout` 之类后面、在一个组或函数体里；嵌套深过这道门能读的层数的一行，在两种模式下都被拒绝。超出复制预算的删除无法上保险，因而被扣住，除非那目录是构建能重建的（`node_modules`、`.next`、`dist`、`target`、`.venv` 之类，在项目内）：那些在观察模式下什么都不复制就运行，因为里面没有任何东西是某样东西的唯一副本。一份不含起始底线某条规则的策略，会从 Termaxa 本身取那条规则，包括 v0.20 之前写的策略；而一份要求观察、自己却没有任何底线规则的策略，会改为强制执行。设计与实测：[docs/observe-mode.md](docs/observe-mode.md)。

**受监督（Supervised）**（Unix）转移的是权威。一个以你的身份运行的守护进程做每一次判定；agent 以第二个账号运行，读不了审计日志、改不了备份、动不了策略、停不了监督者——因为操作系统拒绝，而不是代码拒绝。

```bash
termaxa init --supervised     # 打印配置步骤；一步都不执行
termaxa supervise &           # 以你的身份
sudo -u termaxa-agent termaxa wrap -- claude
```

`init --supervised` 只打印、从不执行：创建用户和 chown 一棵目录树需要 root，而一个索要 root 来做配置的工具，索要的正是这个模式旨在约束的那种权威。一个边界测试台用 23 条断言证明它，每条都有对照组。它之下的第一场真实 agent 会话发现，根本没有任何命令到达监督者；[现场报告](docs/field-reports/2026-08-17-supervised-routing.md)连同哪里坏了一起发布，修复在 v0.17。完整配置、凭据方面的取舍和仍未测试的部分：[docs/supervisor.md](docs/supervisor.md)。

**`wrap`**（Unix）是给没有 hooks 的 agent 用的：`termaxa wrap -- <agent>` 为 agent 按名字解析的 shell 做垫片，并为 Claude Code 设置它会遵从的 `CLAUDE_CODE_SHELL`。

## 它保什么，又保不了什么

破坏性不等于可恢复。每一行是代码实际做的；最后两行是它不做的。

| 命令 | 预览 | 执行前上的保险 | `rollback` |
|---|---|---|---|
| 一次删除（`rm`、`rmdir`、`Remove-Item`、`del`、`rd`；`sudo rm`、`/bin/rm`、`git -C … rm`；0.30.1 起还有 `git clean`） | 目标、文件数、里面有什么、项目外警告和凭据警告 | 路径复制到 `~/.termaxa/` 下，在预算内（5,000 个文件或 300 毫秒）；超预算时，复制会被拒绝并用预览的话说明，而不是悄悄跳过 | 把它们复制回来 |
| 一次覆盖（截断式重定向、`cp` 或 `mv` 到已有文件上、一个写文件的选项；0.30.1 起还有 `tee`、`dd`、`truncate`、`sort -o`、`ln -f` 和 `install`） | 已有文件会失去什么 | 复制该文件，以及 `mv` 带走的那个文件；在链接之后时，复制命令实际写的那个 | 把它复制回来 |
| 一次复制到装有文件的目录上（`cp -r`、`mv`、`Copy-Item`、`rsync`，含 `--delete` 删掉的），或一个压缩包解压到这样的目录上（`tar -x`、`unzip`、`Expand-Archive`） | 它替换和删掉的文件——当它们在项目外、直接在用户目录里、名字像凭据、或超出预算时；项目内的一次普通复制什么都不说 | 复制那些文件，在预算内，0.30.1 起还包括 `rsync --delete` 在项目内删掉的；压缩包不会被读取，那个目录里的任何东西都可能被覆盖 | 把它们复制回来 |
| 一次强推，或一次删掉引用的推送 | 远端会失去的提交；哪些引用会消失 | 推送指名的每个远端引用都钉到一个本地备份分支上（0.30.1 之前只有第一个；推送所有分支会被明说没有副本），0.29.1 起 HEAD 历史不包含的提交还以 git bundle 形式保存在 `~/.termaxa/` 下 | 把钉住的引用强推回去，引用没了就从 bundle 推 |
| `git reset --hard`、`git checkout -- <paths>`、`git restore <paths>`、`git checkout -f`、`git switch --discard-changes` | 会被丢弃的未提交修改，逐文件列出 | 一个 stash 快照，钉在 `refs/termaxa/backup/` 下，0.29.1 起还以 git bundle 形式保存在 `~/.termaxa/` 下 | 应用它，包括暂存状态；引用没了就从 bundle 应用 |
| `git stash drop`、`git stash clear`、`git update-ref -d refs/stash`（0.29.1 起） | 无；hook 的应答会指明备份 | 这一行带走的每个条目，钉在 `refs/termaxa/backup/` 下，并以 git bundle 形式保存在 `~/.termaxa/` 下 | 按原顺序把条目放回 stash 列表，某个引用没了就从 bundle 放 |
| 通过 `psql` 的 `DROP TABLE`、`DROP SCHEMA`、`TRUNCATE`、`DELETE`：在 `-c` 里，0.30.1 起还在脚本、heredoc 或管道里、在 `PGPASSWORD=…` 或 `sudo` 之后、连接信息在项目的 `.env` 里时、以及在容器里（`docker exec`、`docker compose exec`） | 行数，按规划器的估计；语句到底成不成功；0.30.1 起还有它触及却没指名的：分区、外键会从中删除的表、视图 | 它触及的每张表的行，被删掉的东西还有定义（`pg_dump`）；一次 `UPDATE` 和一个被删掉的列或视图没有副本 | 把缺失的行放回去，其余不动；被删掉的重新建好，此后在原地新建的先保留下来 |
| `terraform apply` | 计划的新增/变更/销毁计数 | 复制本地状态文件；远端状态是后端的活 | 状态文件，**不是**被销毁的资源 |
| `terraform destroy`、`find -delete`、`docker system prune`、数据库重置，0.30.0 起还有一个恢复点被删除或关闭（系统的快照和备份、备份工具的修剪、数据库的 WAL 归档和二进制日志、云服务商的快照和备份、`git gc --prune=now`） | 底线拒绝它们；事前什么都不复制，也什么都复制不了 | 无 | 无 |
| agent 写的一个脚本（`python cleanup.py`）、语言运行时内部的一次删除、`find -exec rm`、`xargs rm`、`git branch -D` | 这道门读不懂它们改什么；`git branch -D` 会询问 | 无 | 无 |

自 0.30.1 起，一份备份装下一行失去的全部东西，不管是它的哪条命令弄丢的、由什么运行（`rm a && rm b`、`time git clean -fd`）；做不出的复制会在问题里被指名，或在观察模式下扣住命令。`termaxa rollback` 在使用副本前先检查它，把现在站在原地的东西保留为它自己的一份备份并说明是哪一份，而且从不穿过链接写入。

## 策略

`.termaxa/policy.yaml`：第一条匹配生效，`*` 是通配符，匹配不区分大小写和空白，并能看穿解析器认识的写法（`-C`、`env`、`sudo`、同一行赋值的变量）：

```yaml
version: 1
default: ask                     # 没有规则匹配的命令需要批准
mode: enforce                    # 或 observe

rules:
  - match: "git status*"
    action: allow
  - match: "git push*--force*"
    action: deny
    reason: "Force pushes are blocked by policy. Open a PR instead."
  - match: "*rm -rf*"
    action: deny
    reason: "Recursive force delete blocked by default policy."
    except_rebuilt: true         # node_modules、dist、target 除外：构建能重建它们
  - match: "*find* -delete*"
    action: deny
    reason: "find -delete removes everything it matches and nothing is copied first. Delete named paths with rm instead."
    floor: true                  # 即使在观察模式下也强制执行
  - match_path: "*/.env"         # 一条命令改变的文件，不管它怎么写
    action: deny
    reason: "Writing to or removing .env destroys credentials that are not in the repo."

circuit_breaker:
  enabled: true
  threshold: 2
```

没有规则指名的，归 `default` 管。自 0.30.3 起，那里的 `ask` 不会对一行里什么都不改变的部分发问：只操纵 shell 的词（`wait`、`break`、`set -e`）、一次赋值、算术（`((n++))`）、以及只读的程序（`sort`、`uniq -c`、`awk '{print $1}'`、`npm ls`），前提是它上面没有任何东西写文件或启动另一个程序。`sort -o` 和 `sort a > b` 仍然询问，`$(...)` 里的命令按一条命令判定，而一条指名了这类命令的规则照旧决定。

`init` 写的起始策略有 652 条规则：186 条放行、25 条询问、441 条拒绝，其中 426 条是底线。一条 `match_path` 规则判定的是命令改变的文件，而不是它的写法；自 0.30.2 起，一条询问型的 `match_path` 规则对命令的询问方式与对文件工具相同：一次重定向或 `cp` 到它上面，自 v0.21.10 起还有复制进它的目录、一棵目录树落在它上面、它的目录被删除、以及一次会撤销它的 git 丢弃或 clean，自 v0.25.0 起还有 rsync 落下或删掉的、以及 zip 或 tar 解出的。一条以 `~/` 开头的 `match_path` 指名的是主目录里的文件，而不是项目里同名的那个，所以 `~/.npmrc` 是用户自己的，项目里的 `.npmrc` 是日常工作；当命令从 `$HOME` 写它时，它也指名那个文件。起始策略的底线内置在 Termaxa 里：每份策略都会取它文件里没有的底线规则，排在自己的规则之前；没有 `git_keys` 时也取起始策略的，这样对底线的修复能抵达一份在它之前由 `init` 写的策略。策略取来的规则只做拒绝：一条起始策略在底线规则之上以放行应答的命令，如 `crontab*` 之上的 `crontab -l`，由策略自己决定。`floor_off: ["path:*/.vimrc", "git_keys"]` 按拒绝时报出的标签关掉一条；`termaxa doctor` 列出取了什么、关了什么，插件的会话提示行会数文件里没有的。原生文件工具（Claude Code 的 `Write`、Cursor 的 `Delete`、Codex 的 `apply_patch`、Hermes 的 `write_file` 和 `patch`）按其目标通过同样的路径规则判定，这道门自己的文件由你能读、但 agent 无法不留痕迹改写的规则保护：`doctor` 报告指纹。一条写成字符串的拒绝规则可以说 `except_reads: true`，起始策略里守策略和 hook 配置的规则就是这样，于是它放过对该文件的 `cat`、`grep` 和 `git diff`。`unrecognised: deny` 和 `backup_failure: deny` 是无人值守运行的两个开关；第二个默认是 `ask`，会在任何人应答之前说明什么没有副本、为什么。

## 架构

```
                     a command the agent wants to run
                                  |
        +-------------------------v-------------------------+
        |                       TERMAXA                       |
        |                                                   |
        |  shell split -> policy -> context -> decision     |
        |  (&&, ;, |)     (yaml)   (branch,    (allow/      |
        |                          flags,       ask/deny)   |
        |                          prod, SQL)      |        |
        |                                          v        |
        |              preview <-------------- consequential|
        |         (git loss, pg blast radius,      |        |
        |          terraform plan)                 v        |
        |              insurance <------------- destructive |
        |         (git ref / pg_dump / files)      |        |
        |                                          v        |
        |                                       execute     |
        |                                          |        |
        |  audit (JSONL, ~/.termaxa) <---------------+        |
        |  notify (webhook)   report (session summary)      |
        +---------------------------------------------------+
```

六个引擎，一个二进制文件。策略在仓库里，可在 pull request 中评审；日志和备份在 `~/.termaxa/` 下，任何 `git` 操作都碰不到它们。

## 命令参考

| 命令 | 用途 |
|---|---|
| `termaxa` | 这是什么，以及接下来试什么 |
| `termaxa init [--claude-code\|--codex\|--cursor\|--copilot] [--observe]` | 生成 `.termaxa/` 脚手架、检测工具、安装 hook；`--observe` 以观察模式启动 |
| `termaxa init --hermes [--observe]` | 接入 Hermes Agent 的 profile：它的 hooks、它们的批准，以及 Termaxa 主目录里一份管所有 Hermes 调用的策略 |
| `termaxa replay [paths…] [--all]` | 判定你 agent 会话记录里的每条命令；什么都不执行 |
| `termaxa replay --against-record` | 把会话记录和这台机器的记录对照：已判定、触发了但没记录、或从未触发。发现任一种绕过则退出码 1 |
| `termaxa demo` | 在一个一次性项目上演示这道门：三次检查和记录 |
| `termaxa wrap -- <agent>` | 启动一个 agent，其 shell 命令经这道门路由（Unix） |
| `termaxa supervise` | 以你自己的身份运行判定守护进程；hooks 通过它判定（Unix） |
| `termaxa init --supervised` | 打印受监督模式的配置步骤；只打印，从不执行 |
| `termaxa doctor` | 这道门接好了吗？二进制文件、策略、agents、工具、状态 |
| `termaxa check "<cmd>"` | 干跑：判定 + 预览（退出码 0/3/4） |
| `termaxa run -- <cmd>` | 把关执行：预览 → 批准 → 备份 → 运行 |
| `termaxa hook` | agent hook 模式（stdin JSON → 判定） |
| `termaxa log [-n N] [-f] [--decision D] [--source S] [--json]` | 审计轨迹；`-f` 跟随它 |
| `termaxa stats` | 总计、会话、被拦最多的 |
| `termaxa backups [--prune]` · `termaxa rollback <id>` | 列出 / 修剪 / 恢复备份 |
| `termaxa report [--session ID] [--all] [--days N] [--md]` | 会话摘要 + 汇总；观察模式下，强制执行本会怎么做 |
| `termaxa breaker status` | 这个项目上熔断器当前扣住的跳闸 |
| `termaxa breaker resume --reason "…"` | 释放一次跳闸，记录是谁、何时、为什么（`reset` 不需要理由） |
| `termaxa notify --test` | 验证你的 webhook |
| `termaxa paths` | 策略和状态放在哪里 |

输出到终端时有颜色，不是终端时没有。遵从 `NO_COLOR`、`TERMAXA_NO_COLOR` 和 `CLICOLOR_FORCE`。

## 诚实的局限

Termaxa 还没到 1.0。它是真实的、经过测试的，但它不是魔法。

- **Hooks 是建议，不是强制。** 这些 agent 是配合的：它们尊重拒绝、提出替代方案，这正是这道门能工作的原因。一个全自动模式的 agent 可以通过另一条命令或另一个 shell 重试被拦下的动作；熔断器抬高了那样做的成本，但 hook 是一个集成点，不是强制边界。受监督模式转移的是谁来判定，而不是边界在哪里。需要硬保证时，把 Termaxa 和操作系统层面的沙箱搭配使用。
- **是配合式的，不是沙箱。** Termaxa 管辖流经 hook、`termaxa run` 或被包裹 shell 的命令。原始的、没挂 hook 的 shell 访问不在其约束范围之内。
- **原生工具只按其目标判定。** 一次对 `.env` 的 `Write` 会被拒绝；一次内容是删除东西的脚本的 `Write`，就是一次写入。agent 之后运行什么，在它运行的时候判定。
- **这道门对它认不出的载荷放行（fail open），这是有意设计。** `doctor` 和存活探测是你发现问题的方法；`unrecognised: deny` 是为那种「停掉的 agent 比没把关的 agent 便宜」的运行准备的开关。
- **插件运行的是你装的那个 `termaxa`。** 它不在 PATH 上时，插件的 hook 无法运行：Claude Code 在会话开始时显示 hook 错误，而在一条 shell 命令或一次文件写入上——或自插件 0.1.4 起一次 MCP 工具调用上——Claude Code 2.1.295 或更新会拒绝该调用（插件 0.1.3 及更新），更早的版本则显示 hook 错误，什么都不监视、什么都不拒绝。一个从本地目录添加的 marketplace 以那个目录为来源，底线守不住它。
- **Shell 解析很好，但不完美。** 复合命令、`-c` 字符串、`eval`、同一行变量，以及 git、kubectl、terraform、tofu 和 docker 的全局选项，都按它们实际运行的东西来读；一个按路径指名的程序，对拒绝规则按其名字来读；`$(…)` 或 `<(…)` 的第一条命令在它运行处按一条命令来读，被规则拒绝则拒绝，除非策略会放行它否则标记，一条拒绝规则能在 `timeout`、`time` 之类后面找到它的命令。一行嵌套超过八层替换会被拒绝，这道门不认识的运行器不会被读穿（自 0.28.0 起 `strace`、`flock`、`su -c`、`ssh`、`docker exec`、`uv run`、`npx` 之类会被读；PowerShell 的 `Invoke-Command { }`、`Start-Job { }` 和 `Invoke-Expression` 不会），子 shell 和深层引号按保守原则判定。一个由调用者环境拼出的路径（`rm -rf ~/x/$SID`）以*未解析*状态携带，不做猜测。一行还按 bash 读它的方式判定，在 Windows 上按 cmd 和 PowerShell 读它的方式判定，每个词按 shell 展开它的方式判定，所以 `echo x > .ter\maxa/policy.yaml`、`echo x > .clau[d]e/settings.json` 和 `echo x > .claud{e..e}/settings.json` 都会撞上普通名字的规则；自 0.29.0 起，一个通过变量写出的路径按 shell 能给它的每个值来读，组内的 `cd` 或赋值会被跟随，一行带条件的命令在条件成立和不成立两种情况下都被判定，Claude Code 的 PowerShell 工具发来的一行在所有平台上都按 PowerShell 读它的方式判定。Bash 工具在 macOS 和 Linux 上发来的一行按 bash 读，cmd 没有单引号这一点不被读取。
- **一条路径规则能看到的，是这道门能从一条命令里读出的。** 命令指名的一个文件、复制或移动进一个目录的一个文件、它落下或删掉的一棵树（读到 5,000 个文件为止）、它改权限的一个文件（`chmod`、`chown`、`chattr` 之类，自 0.28.0 起只按底线的规则判定）、它删掉/移动/改权限的目录里这道门自己的文件、一次 git 丢弃/stash/clean 会撤销的、以及 git 从另一个提交/stash/补丁带进来的（切换分支、合并、按上次抓取的拉取、变基、重置到另一个提交、cherry-pick、revert、`git stash pop`、`git apply`，自 0.28.0 起只按底线的规则判定），在 hook 配置或这道门自己目录里以其工具给的名字（`CLAUDE_CONFIG_DIR`、`CODEX_HOME`、`HERMES_HOME`、`TERMAXA_HOME`）出现时与默认名字下一样。所以一个在 `termaxa init` 之前建的、没有 hook 配置也没有策略的分支，是由你检出，不是由 agent。自 0.29.0 起，一个压缩包按 tar 和 unzip 读它的程度被读，压缩的 tar 通过它的解压器读，而一个在同一行下载、解压时改名、或超出读取预算的压缩包可能装着任何东西；一个指向另一个仓库的 git 命令按它写入之处判定，一个 git 别名按它运行的东西判定。不包括这道门打不开的格式的压缩包（lzma、lzip、lz4、lzop、`compress`，或只有 bsdtar 能读的），或从本地文件管道进 `tar` 的压缩包、同一行给出的别名（`git -c alias.co=checkout co old`）、一次拉取抓回来的东西、或同一行更早的命令移动过的引用（`git update-ref` 或 `git symbolic-ref`，然后 `git reset --hard`）。自 0.29.1 起，一条删掉或写覆盖这道门自己在 git 中的备份之一的 git 命令（`git update-ref`、`git branch -D` 或 `-f`、`git checkout -B`、`git push .`、一次抓取进它）按删掉或写入它的文件来读，底线守得住；而一条这道门读不懂的（`git update-ref --stdin`）会失去引用但不失去它装的东西，备份的 git bundle 还留着。而且在策略和 hook 配置被提交之前，一次会撤销它们的 `git stash`、`git reset --hard` 或 `git clean` 会被拒绝。
- **预览是尽力而为。** 没有数据库连接就只有静态分析；Terraform 预览会 shell 出去跑 `terraform plan`。
- **备份有边界。** 通过脚本或语言运行时表达的删除不上保险；一个 glob 目标（`rm -rf build/*`）按它展开成的东西预览，自 v0.25.2 起按它展开成的名字复制，一个词最多 64 个：超过之后只写出拒绝规则可能涉及的名字，其余不上保险；超出预算的目标会被拒绝，而不是悄悄不上保险，除非它是一个构建能重建的目录（`node_modules`、`.next`、`dist`、`target`、`.venv`，在项目内），那种会从复制中排除并明说；链接按链接复制，从不跟随进它后面的树——那正是 2026 年 9 月 20 日那起通过目录联接删掉 48,218 个仍在使用的文件的事件的机制。
- **格式可能还会变。** 锁定一个版本。
- **Windows PowerShell 5.1 会弄坏重定向的 Unicode。** `termaxa report > out.txt` 写出 UTF-16，画框字符会乱码。用 PowerShell 7，或 `termaxa report --md | Out-File -Encoding utf8 report.md`。

在真实使用中发现的每一个 bug，连同它如何被发现、在哪里被修复，都在 [docs/found-in-the-wild.md](docs/found-in-the-wild.md) 里：目前 51 个。威胁模型和已发布的安全公告在 [SECURITY.md](SECURITY.md) 里。

## 参与贡献

Rust 2021，约 67,500 行生产代码和约 50,900 行测试，Linux 上 1,127 个测试，CI 覆盖 Linux、macOS 和 Windows。`cargo fmt`、`cargo clippy -- -D warnings` 和 `cargo test` 是这道门，而把关的规则对把关者自己同样适用。在这里，实测胜过意见：一个改变判定的改动，要附上能展示它的测试夹具。

## 安全

发现了绕过？[SECURITY.md](SECURITY.md) 说明了如何报告、接下来会发生什么。每一个其判定规则称之为 bug 的绕过，无论是我们发现的还是有人报告的，都会在那里作为安全公告发布，带上它以 UTC 计的暴露窗口；其余的作为局限记录。

## 许可证

MIT 或 Apache-2.0，由你选择。
