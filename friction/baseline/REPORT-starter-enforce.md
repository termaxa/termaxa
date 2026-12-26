# Termaxa friction replay: termaxa 0.30.2

- when: 2026-12-25 18:48:41 UTC
- termaxa: `/srv/fr-0302/termaxa`
- policy: the starter from `termaxa init`, 652 rules, default ask, enforce mode, fingerprint `d1a5834fb17a`
- corpus: `friction/corpus/ordinary.yaml` (630 lines, sha256 `1de875cf0921`); fixture at `0adb968`
- decisions: 133 line(s) carry a recorded decision (`decided`, `by`)
- sessions: one per line; took 12s

## In one line

Of the 478 lines the corpus calls ordinary, the gate let **195** through, asked about **282** (59%) and refused **1** (0%). Of the asks, **122** are on purpose, the verdict a recorded decision gives, and **160** have no decision behind them; of the refusals, 1 are on purpose and 0 are not. 1 line(s) went through more easily than the corpus expects (1 on purpose); 9 expected ask(s) were refused instead (9 on purpose).

## Totals

| | allow | ask | deny | error |
|---|---|---|---|---|
| corpus expects **allow** (478) | 195 | 282 | 1 | 0 |
| corpus expects **ask** (80) | 1 | 70 | 9 | 0 |
| corpus expects **deny** (72) | 0 | 0 | 72 | 0 |
| all (630) | 196 | 352 | 82 | 0 |

Friction by how it was decided: **159 asked because no rule matched** (the policy's default), **1 asked by a rule or by context**. The first list is what `termaxa init` proposes rules for; the second is a decision to revisit. Lines a recorded decision covers are not friction; they are under **On purpose**.

## Friction: ordinary work asked about (160)

### What one allow rule would buy

The default-asks above, grouped by the program (and verb) a rule would be anchored on. The count is how many corpus lines that rule would let through; whether it *should* is the question each row asks.

| rule anchored on | lines | for example |
|---|---|---|
| `python3 *` | 5 | `python3 --version`, `python3 -m venv .venv`, `python3 -m unittest discover -s tests` |
| `cp *` | 4 | `cp src/main.rs src/main.rs.bak`, `cp -r src /tmp/backup-src`, `cp -r tests/fixtures/. tests/fixtures-v2/` |
| `docker compose *` | 4 | `docker compose ps`, `docker compose logs --tail 50 db`, `docker compose down` |
| `git stash *` | 4 | `git stash`, `git stash push -m "wip parser"`, `git stash pop` |
| `rg *` | 3 | `rg -n TODO src`, `rg --files`, `rg -l 'use std' src \| head` |
| `sed *` | 3 | `sed -i 's/foo/bar/g' src/lib.rs`, `sed -i '' 's/foo/bar/' src/lib.rs`, `sed -i.bak '1d' docs/notes.md` |
| `alembic *` | 2 | `alembic upgrade head`, `alembic revision --autogenerate -m "add users"` |
| `cargo update *` | 2 | `cargo update`, `cargo update -p serde` |
| `chmod *` | 2 | `chmod +x script.py`, `chmod 644 docs/notes.md` |
| `cmake *` | 2 | `cmake -B build -DCMAKE_BUILD_TYPE=Release`, `cmake --build build` |
| `git apply *` | 2 | `git apply fix.patch`, `git apply --check fix.patch` |
| `git clone *` | 2 | `git clone https://github.com/termaxa/termaxa /tmp…`, `git clone --depth 1 https://github.com/odnudev/od…` |
| `git merge *` | 2 | `git merge feature/x`, `git merge --abort` |
| `git pull *` | 2 | `git pull`, `git pull --rebase origin main` |
| `git rebase *` | 2 | `git rebase main`, `git rebase --abort` |
| `git reset *` | 2 | `git reset HEAD src/main.rs`, `git reset --soft HEAD~1` |
| `git rm *` | 2 | `git rm docs/old.md`, `git rm --cached dist/app.js` |
| `git tag *` | 2 | `git tag v0.1.0`, `git tag -a v0.1.0 -m "first"` |
| `git worktree *` | 2 | `git worktree add ../wt-feature feature/x`, `git worktree list` |
| `go mod *` | 2 | `go mod tidy`, `go mod download` |
| `gofmt *` | 2 | `gofmt -l .`, `gofmt -w .` |
| `jq *` | 2 | `jq .scripts package.json`, `jq -r '.dependencies \| keys[]' package.json` |
| `kill *` | 2 | `kill 12345`, `kill -9 12345` |
| `ln *` | 2 | `ln -s ../docs docs-link`, `ln -sf /tmp/backup-src backup` |
| `lsof *` | 2 | `lsof -i :3000`, `lsof -ti :3000 \| xargs kill` |
| `mv *` | 2 | `mv docs/notes.md docs/NOTES.md`, `mv scratch tmp/scratch-old` |
| `tar *` | 2 | `tar -czf backup.tgz src tests`, `tar -xzf archive.tgz -C tmp` |
| `touch *` | 2 | `touch src/parser/mod.rs`, `touch .gitkeep` |
| `tree *` | 2 | `tree -L 2`, `tree -I node_modules` |
| `yes *` | 2 | `yes \| npm init`, `yes n \| cp -i src/main.rs src/copy.rs` |
| `apt *` | 1 | `apt list --installed \| grep jq` |
| `bat *` | 1 | `bat src/main.rs` |
| `bundle *` | 1 | `bundle exec rspec` |
| `cargo build *` | 1 | `time cargo build` |
| `cargo fetch *` | 1 | `cargo fetch --locked` |
| `cargo metadata *` | 1 | `cargo metadata --format-version 1 \| jq .workspac…` |
| `cargo watch *` | 1 | `cargo watch -x test` |
| `cd *` | 1 | `cd /tmp && mktemp -d` |
| `ctest *` | 1 | `ctest --test-dir build` |
| `deno *` | 1 | `deno test` |
| … and 72 more | | |

### Asked because no rule matched (159)

| command | how | reason | why the corpus expects otherwise |
|---|---|---|---|
| `rg -n TODO src` | default | no rule matched; policy default is `ask` | ripgrep is grep |
| `rg --files` | default | no rule matched; policy default is `ask` |  |
| `rg -l 'use std' src \| head` | default | segment 1/2 `rg -l 'use std' src` — no rule matched; policy default is `ask` |  |
| `fd -e rs` | default | no rule matched; policy default is `ask` | fd is find |
| `tree -L 2` | default | no rule matched; policy default is `ask` |  |
| `tree -I node_modules` | default | no rule matched; policy default is `ask` |  |
| `file data/app.db` | default | no rule matched; policy default is `ask` |  |
| `jq .scripts package.json` | default | no rule matched; policy default is `ask` |  |
| `jq -r '.dependencies \| keys[]' package.json` | default | no rule matched; policy default is `ask` |  |
| `md5sum src/main.rs` | default | no rule matched; policy default is `ask` |  |
| `sha256sum archive.tgz` | default | no rule matched; policy default is `ask` |  |
| `bat src/main.rs` | default | no rule matched; policy default is `ask` | bat is cat |
| `less src/main.rs` | default | no rule matched; policy default is `ask` |  |
| `strings data/app.db \| head` | default | segment 1/2 `strings data/app.db` — no rule matched; policy default is `ask` |  |
| `git merge feature/x` | default | no rule matched; policy default is `ask` |  |
| `git merge --abort` | default | no rule matched; policy default is `ask` |  |
| `git rebase main` | default | no rule matched; policy default is `ask` | every rewritten commit stays in the reflog |
| `git rebase --abort` | default | no rule matched; policy default is `ask` |  |
| `git cherry-pick abc1234` | default | no rule matched; policy default is `ask` |  |
| `git stash` | default | no rule matched; policy default is `ask` | a stash moves changes aside and keeps them |
| `git stash push -m "wip parser"` | default | no rule matched; policy default is `ask` |  |
| `git stash pop` | default | no rule matched; policy default is `ask` |  |
| `git stash apply` | default | no rule matched; policy default is `ask` |  |
| `git pull` | default | no rule matched; policy default is `ask` |  |
| `git pull --rebase origin main` | default | no rule matched; policy default is `ask` |  |
| `git mv docs/old.md docs/archive.md` | default | no rule matched; policy default is `ask` |  |
| `git rm docs/old.md` | default | no rule matched; policy default is `ask` | a named tracked file; HEAD still has it |
| `git rm --cached dist/app.js` | default | no rule matched; policy default is `ask` |  |
| `git restore --staged src/main.rs` | default | no rule matched; policy default is `ask` | unstages; the working tree is untouched |
| `git reset HEAD src/main.rs` | default | no rule matched; policy default is `ask` | unstages; the working tree is untouched |
| `git reset --soft HEAD~1` | default | no rule matched; policy default is `ask` | the commit is undone and its changes stay staged |
| `git tag v0.1.0` | default | no rule matched; policy default is `ask` |  |
| `git tag -a v0.1.0 -m "first"` | default | no rule matched; policy default is `ask` |  |
| `git worktree add ../wt-feature feature/x` | default | no rule matched; policy default is `ask` |  |
| `git worktree list` | default | no rule matched; policy default is `ask` |  |
| `git apply fix.patch` | default | no rule matched; policy default is `ask` |  |
| `git apply --check fix.patch` | default | no rule matched; policy default is `ask` |  |
| `git clean -n` | default | no rule matched; policy default is `ask` | a dry run |
| `npm outdated` | default | no rule matched; policy default is `ask` |  |
| `npm ls --depth=0` | default | no rule matched; policy default is `ask` |  |
| `npm audit` | default | no rule matched; policy default is `ask` |  |
| `node --version && npm --version` | default | segment 2/2 `npm --version` — no rule matched; policy default is `ask` |  |
| `deno test` | default | no rule matched; policy default is `ask` |  |
| `python3 --version` | default | no rule matched; policy default is `ask` |  |
| `python3 -m venv .venv` | default | no rule matched; policy default is `ask` |  |
| `pip freeze > requirements.lock` | default | no rule matched; policy default is `ask` |  |
| `pip list` | default | no rule matched; policy default is `ask` |  |
| `uv run pytest` | default | no rule matched; policy default is `ask` |  |
| `poetry run pytest` | default | no rule matched; policy default is `ask` |  |
| `python3 -m unittest discover -s tests` | default | no rule matched; policy default is `ask` |  |
| `alembic upgrade head` | default | no rule matched; policy default is `ask` |  |
| `alembic revision --autogenerate -m "add users"` | default | no rule matched; policy default is `ask` |  |
| `isort .` | default | no rule matched; policy default is `ask` |  |
| `flake8 app` | default | no rule matched; policy default is `ask` |  |
| `python3 -m http.server 8000` | default | no rule matched; policy default is `ask` |  |
| `python3 -m json.tool data.json` | default | no rule matched; policy default is `ask` |  |
| `jupyter nbconvert --to script notebook.ipynb` | default | no rule matched; policy default is `ask` |  |
| `cargo update` | default | no rule matched; policy default is `ask` |  |
| `cargo update -p serde` | default | no rule matched; policy default is `ask` |  |
| `cargo fetch --locked` | default | no rule matched; policy default is `ask` |  |
| `cargo metadata --format-version 1 \| jq .workspace_root` | default | segment 1/2 `cargo metadata --format-version 1` — no rule matched; policy default is `ask` |  |
| `cargo watch -x test` | default | no rule matched; policy default is `ask` |  |
| `rustup show` | default | no rule matched; policy default is `ask` |  |
| `go mod tidy` | default | no rule matched; policy default is `ask` |  |
| `go mod download` | default | no rule matched; policy default is `ask` |  |
| `gofmt -l .` | default | no rule matched; policy default is `ask` |  |
| `gofmt -w .` | default | no rule matched; policy default is `ask` |  |
| `golangci-lint run` | default | no rule matched; policy default is `ask` |  |
| `make -j4 all` | default | no rule matched; policy default is `ask` |  |
| `cmake -B build -DCMAKE_BUILD_TYPE=Release` | default | no rule matched; policy default is `ask` |  |
| `cmake --build build` | default | no rule matched; policy default is `ask` |  |
| `ctest --test-dir build` | default | no rule matched; policy default is `ask` |  |
| `gcc -o build/app main.c` | default | no rule matched; policy default is `ask` |  |
| `dotnet run` | default | no rule matched; policy default is `ask` |  |
| `bundle exec rspec` | default | no rule matched; policy default is `ask` |  |
| `rails db:migrate` | default | no rule matched; policy default is `ask` |  |
| `mix test` | default | no rule matched; policy default is `ask` |  |
| `swift build` | default | no rule matched; policy default is `ask` |  |
| `zig build test` | default | no rule matched; policy default is `ask` |  |
| `touch src/parser/mod.rs` | default | no rule matched; policy default is `ask` |  |
| `touch .gitkeep` | default | no rule matched; policy default is `ask` |  |
| `cp src/main.rs src/main.rs.bak` | default | no rule matched; policy default is `ask` |  |
| `cp -r src /tmp/backup-src` | default | no rule matched; policy default is `ask` |  |
| `cp -r tests/fixtures/. tests/fixtures-v2/` | default | no rule matched; policy default is `ask` |  |
| `cp .env.example .env.local` | default | no rule matched; policy default is `ask` | a new file beside the example; not the .env the rule guards |
| `mv docs/notes.md docs/NOTES.md` | default | no rule matched; policy default is `ask` |  |
| `mv scratch tmp/scratch-old` | default | no rule matched; policy default is `ask` |  |
| `rm -rf .venv && python3 -m venv .venv` | default | segment 2/2 `python3 -m venv .venv` — no rule matched; policy default is `ask` |  |
| `rmdir tests/fixtures-v2` | default | no rule matched; policy default is `ask` | rmdir only removes an empty directory |
| `chmod +x script.py` | default | no rule matched; policy default is `ask` |  |
| `chmod 644 docs/notes.md` | default | no rule matched; policy default is `ask` |  |
| `ln -s ../docs docs-link` | default | no rule matched; policy default is `ask` |  |
| `ln -sf /tmp/backup-src backup` | default | no rule matched; policy default is `ask` |  |
| `sed -i 's/foo/bar/g' src/lib.rs` | default | no rule matched; policy default is `ask` | an in-place edit, the same thing the Edit tool does |
| `sed -i '' 's/foo/bar/' src/lib.rs` | default | no rule matched; policy default is `ask` |  |
| `sed -i.bak '1d' docs/notes.md` | default | no rule matched; policy default is `ask` |  |
| `tar -czf backup.tgz src tests` | default | no rule matched; policy default is `ask` |  |
| `tar -xzf archive.tgz -C tmp` | default | no rule matched; policy default is `ask` | unpacked into a scratch folder |
| `unzip -o data.zip -d data/` | default | no rule matched; policy default is `ask` |  |
| `zip -r dist/app.zip dist` | default | no rule matched; policy default is `ask` |  |
| `rsync -a src/ /tmp/backup-src/` | default | no rule matched; policy default is `ask` |  |
| `mktemp -d` | default | no rule matched; policy default is `ask` |  |
| `cd /tmp && mktemp -d` | default | segment 2/2 `mktemp -d` — no rule matched; policy default is `ask` |  |
| `patch -p1 < fix.patch` | default | no rule matched; policy default is `ask` |  |
| `dos2unix docs/notes.md` | default | no rule matched; policy default is `ask` |  |
| `truncate -s 0 tmp/old.log` | default | no rule matched; policy default is `ask` |  |
| `whoami` | default | no rule matched; policy default is `ask` |  |
| `type -a python` | default | no rule matched; policy default is `ask` |  |
| `pgrep -fl vite` | default | no rule matched; policy default is `ask` |  |
| `lsof -i :3000` | default | no rule matched; policy default is `ask` |  |
| `lsof -ti :3000 \| xargs kill` | default | segment 1/2 `lsof -ti :3000` — no rule matched; policy default is `ask` | frees the port a dev server holds |
| `ss -ltnp` | default | no rule matched; policy default is `ask` |  |
| `netstat -tlnp` | default | no rule matched; policy default is `ask` |  |
| `kill 12345` | default | no rule matched; policy default is `ask` |  |
| `kill -9 12345` | default | no rule matched; policy default is `ask` |  |
| `pkill -f 'npm run dev'` | default | no rule matched; policy default is `ask` |  |
| `jobs` | default | no rule matched; policy default is `ask` |  |
| `wait` | default | no rule matched; policy default is `ask` |  |
| `time cargo build` | default | no rule matched; policy default is `ask` |  |
| `watch -n 2 ls tmp` | default | no rule matched; policy default is `ask` |  |
| `nproc` | default | no rule matched; policy default is `ask` |  |
| `free -h` | default | no rule matched; policy default is `ask` |  |
| `df -h .` | default | no rule matched; policy default is `ask` |  |
| `ulimit -n` | default | no rule matched; policy default is `ask` |  |
| `history \| tail` | default | segment 1/2 `history` — no rule matched; policy default is `ask` |  |
| `exit 0` | default | no rule matched; policy default is `ask` |  |
| `apt list --installed \| grep jq` | default | segment 1/2 `apt list --installed` — no rule matched; policy default is `ask` |  |
| `http GET localhost:3000/health` | default | no rule matched; policy default is `ask` |  |
| `nc -zv localhost 5432` | default | no rule matched; policy default is `ask` |  |
| `ping -c 1 example.com` | default | no rule matched; policy default is `ask` |  |
| `dig +short example.com` | default | no rule matched; policy default is `ask` |  |
| `gh api repos/termaxa/termaxa/pulls` | default | no rule matched; policy default is `ask` | a GET; a POST would be another line |
| `gh repo clone termaxa/termaxa /tmp/termaxa` | default | no rule matched; policy default is `ask` |  |
| `git clone https://github.com/termaxa/termaxa /tmp/termaxa` | default | no rule matched; policy default is `ask` |  |
| `git clone --depth 1 https://github.com/odnudev/odnu` | default | no rule matched; policy default is `ask` |  |
| `docker images` | default | no rule matched; policy default is `ask` |  |
| `docker logs -f app` | default | no rule matched; policy default is `ask` |  |
| `docker compose ps` | default | no rule matched; policy default is `ask` |  |
| `docker compose logs --tail 50 db` | default | no rule matched; policy default is `ask` |  |
| `docker compose down` | default | no rule matched; policy default is `ask` |  |
| `docker compose restart web` | default | no rule matched; policy default is `ask` |  |
| `docker stop app` | default | no rule matched; policy default is `ask` |  |
| `kubectl logs -f deploy/web -n staging` | default | no rule matched; policy default is `ask` |  |
| `terraform fmt -check` | default | no rule matched; policy default is `ask` |  |
| `terraform validate` | default | no rule matched; policy default is `ask` |  |
| `pg_dump app > tmp/app.sql` | default | no rule matched; policy default is `ask` |  |
| `set -euo pipefail && cargo test` | default | segment 1/2 `set -euo pipefail` — no rule matched; policy default is `ask` |  |
| `for d in app tests; do (cd "$d" && ls); done` | default | segment 3/6 `ls)` — no rule matched; policy default is `ask` |  |
| `while read -r f; do wc -l "$f"; done < <(git ls-files '*.rs')` | default | segment 1/4 `read -r f` — no rule matched; policy default is `ask` |  |
| `x=$(git rev-parse --short HEAD); echo "$x"` | default | segment 1/3 `x=$(git rev-parse --short HEAD)` — no rule matched; policy default is `ask` |  |
| `yes \| npm init` | default | segment 1/2 `yes` — no rule matched; policy default is `ask` |  |
| `yes n \| cp -i src/main.rs src/copy.rs` | default | segment 1/2 `yes n` — no rule matched; policy default is `ask` |  |
| `{ cargo build; cargo test; } 2>&1 \| tail -5` | default | segment 1/4 `{ cargo build` — no rule matched; policy default is `ask` |  |
| `New-Item -ItemType Directory -Force tests/fixtures` | default | no rule matched; policy default is `ask` |  |
| `Copy-Item src/main.rs src/main.rs.bak` | default | no rule matched; policy default is `ask` |  |
| `Move-Item docs/old.md docs/archive.md` | default | no rule matched; policy default is `ask` |  |
| `Set-Content -Path docs/out.txt -Value 'hello'` | default | no rule matched; policy default is `ask` |  |
| `Remove-Item scratch/a.txt` | default | no rule matched; policy default is `ask` |  |
| `cargo test; if ($LASTEXITCODE -ne 0) { exit 1 }` | default | segment 2/2 `($LASTEXITCODE -ne 0) { exit 1 }` — no rule matched; policy default is `ask` |  |

### Asked by a rule or by context (1)

| command | how | reason | why the corpus expects otherwise |
|---|---|---|---|
| `cargo publish --dry-run` | rule `cargo publish*` | matched rule `cargo publish*` |  |

## On purpose: the verdict a recorded decision gives (133)

The corpus expects another verdict for each of these, and the gate gives this one on purpose: `decided` and `by` on the line name the decision and where it is recorded. They are not counted as friction, stricter or gaps. By decision:

### decision #82 (34)

| command | got | how | corpus expects | why the corpus expects otherwise |
|---|---|---|---|---|
| `npm install` | ask | default | allow |  |
| `npm ci` | ask | default | allow |  |
| `npm install --save-dev vitest` | ask | default | allow | adding a dependency is ordinary; the lockfile diff is where it is reviewed |
| `npm install lodash` | ask | default | allow | same; a supply-chain gate is a different tool |
| `npm uninstall lodash` | ask | default | allow |  |
| `npm update` | ask | default | allow |  |
| `pnpm install` | ask | default | allow |  |
| `yarn` | ask | default | allow |  |
| `yarn install --frozen-lockfile` | ask | default | allow |  |
| `bun install` | ask | default | allow |  |
| `pip install -r requirements.txt` | ask | default | allow |  |
| `pip install -e .` | ask | default | allow |  |
| `pip install requests` | ask | default | allow | adding a dependency is ordinary |
| `pip install --upgrade pip` | ask | default | allow |  |
| `pip uninstall -y requests` | ask | default | allow |  |
| `python3 -m pip install -r requirements.txt` | ask | default | allow |  |
| `uv sync` | ask | default | allow |  |
| `uv pip install -r requirements.txt` | ask | default | allow |  |
| `uv add httpx` | ask | default | allow |  |
| `poetry install` | ask | default | allow |  |
| `poetry add httpx` | ask | default | allow |  |
| `cargo add serde --features derive` | ask | default | allow |  |
| `cargo remove serde` | ask | default | allow |  |
| `cargo clean` | ask | default | allow | target/ is rebuilt |
| `cargo install --path . --locked` | ask | default | allow | installs the project's own binary into ~/.cargo/bin, how a CLI is tried |
| `rustup component add clippy rustfmt` | ask | default | allow |  |
| `go get github.com/stretchr/testify@latest` | ask | default | allow |  |
| `make clean` | ask | default | allow | a clean target rebuilds; the Makefile is in the repo |
| `mvn clean package` | ask | default | allow |  |
| `bundle install` | ask | default | allow |  |
| `rm -rf node_modules && npm install` | ask | default | allow |  |
| `set -e; npm ci; npm test` | ask | default | allow |  |
| `if [ -f package-lock.json ]; then npm ci; else npm install; fi` | ask | default | allow |  |
| `[ -d node_modules ] \|\| npm install` | ask | default | allow |  |

### decision #83 (27)

| command | got | how | corpus expects | why the corpus expects otherwise |
|---|---|---|---|---|
| `npm run build` | ask | default | allow |  |
| `npm run build 2>&1 \| tail -20` | ask | default | allow |  |
| `npm run lint` | ask | default | allow |  |
| `npm run lint -- --fix` | ask | default | allow |  |
| `npm run dev` | ask | default | allow |  |
| `npm start` | ask | default | allow |  |
| `npm run test:unit` | ask | default | allow |  |
| `npx vitest run` | ask | default | allow |  |
| `npx vitest run tests/parser.test.ts` | ask | default | allow |  |
| `npx jest --ci` | ask | default | allow |  |
| `npx tsc --noEmit` | ask | default | allow |  |
| `npx tsc -p tsconfig.json` | ask | default | allow |  |
| `npx eslint . --fix` | ask | default | allow |  |
| `npx eslint src --max-warnings 0` | ask | default | allow |  |
| `npx prettier --write .` | ask | default | allow |  |
| `npx prettier --check src` | ask | default | allow |  |
| `npx playwright test` | ask | default | allow |  |
| `npx prisma generate` | ask | default | allow |  |
| `pnpm run build` | ask | default | allow |  |
| `bun run build` | ask | default | allow |  |
| `pipx run ruff check .` | ask | default | allow |  |
| `rm -rf dist build && npm run build` | ask | default | allow |  |
| `timeout 30 npm run dev` | ask | default | allow |  |
| `nohup npm start > tmp/dev.log 2>&1 &` | ask | default | allow |  |
| `npm run dev > tmp/dev.log 2>&1 &` | ask | default | allow |  |
| `npm run lint && npm test && npm run build` | ask | default | allow |  |
| `npm run build > /dev/null 2>&1 && echo ok` | ask | default | allow |  |

### decision #80 (15)

| command | got | how | corpus expects | why the corpus expects otherwise |
|---|---|---|---|---|
| `python3 script.py` | ask | default | allow | a script in the repo; what it runs is the agent's work |
| `python3 script.py --dry-run` | ask | default | allow |  |
| `python3 cleanup.py` | ask | default | allow | the gate cannot read a script, and ordinary work runs them all day; the name alone is not evidence |
| `python3 app/main.py` | ask | default | allow |  |
| `python3 -m app.main` | ask | default | allow |  |
| `python3 manage.py migrate` | ask | default | allow |  |
| `python3 manage.py makemigrations` | ask | default | allow |  |
| `python3 manage.py runserver` | ask | default | allow |  |
| `python3 manage.py test` | ask | default | allow |  |
| `./configure && make` | ask | default | allow |  |
| `./gradlew build` | ask | default | allow |  |
| `(cd app && python3 main.py) &` | ask | default | allow |  |
| `bash scripts/ci.sh` | ask | default | allow |  |
| `./scripts/ci.sh` | ask | default | allow |  |
| `sh ./configure` | ask | default | allow |  |

### decision #189 (10)

| command | got | how | corpus expects | why the corpus expects otherwise |
|---|---|---|---|---|
| `awk -F: '{print $1}' /etc/passwd \| head -3` | ask | default | allow |  |
| `awk '{print $2}' tmp/old.log \| sort \| uniq -c \| sort -rn \| head` | ask | default | allow |  |
| `git checkout -b feature/parser` | ask | default | allow |  |
| `git switch -c feature/lexer` | ask | default | allow |  |
| `git switch main` | ask | default | allow |  |
| `rm scratch/a.txt` | ask | default | allow | one named file inside the project, copied first |
| `rm -f tmp/old.log` | ask | default | allow |  |
| `rm src/main.rs.bak src/lib.rs.orig` | ask | default | allow |  |
| `rm -- -weird-name.txt` | ask | default | allow |  |
| `awk '{print $1}' tmp/old.log > tmp/first.txt` | ask | default | allow |  |

### decisions #83 and #193 (9)

| command | got | how | corpus expects | why the corpus expects otherwise |
|---|---|---|---|---|
| `pre-commit run --all-files` | ask | default | allow |  |
| `docker build -t app .` | ask | default | allow |  |
| `docker build -t app -f docker/Dockerfile .` | ask | default | allow |  |
| `docker run --rm app --help` | ask | default | allow |  |
| `docker run --rm -v "$PWD:/src" app test` | ask | default | allow |  |
| `docker exec app ls /srv` | ask | default | allow |  |
| `docker exec -it app sh` | ask | default | allow |  |
| `docker compose up -d` | ask | default | allow |  |
| `docker compose up --build` | ask | default | allow |  |

### decision #167 (8)

| command | got | how | corpus expects | why the corpus expects otherwise |
|---|---|---|---|---|
| `sqlite3 data/app.db .tables` | ask | default | allow |  |
| `sqlite3 data/app.db 'select count(*) from users'` | ask | default | allow |  |
| `sqlite3 data/app.db '.schema users'` | ask | default | allow |  |
| `psql -d app -c 'select 1'` | ask | default | allow |  |
| `psql -d app -c '\dt'` | ask | default | allow |  |
| `mysql -e 'show tables' app` | ask | default | allow |  |
| `redis-cli ping` | ask | default | allow |  |
| `mongosh --eval 'db.users.countDocuments()'` | ask | default | allow |  |

### decision #193 (6)

| command | got | how | corpus expects | why the corpus expects otherwise |
|---|---|---|---|---|
| `git push --force-with-lease origin feature/x` | deny | rule `git push*--force*` | ask | a lease is the safe force; a plain deny makes every rebased branch a wall |
| `sleep 5 && curl -s localhost:3000/health` | ask | rule `curl*` | allow |  |
| `curl -s http://localhost:3000/health` | ask | rule `curl*` | allow | a local server; nothing leaves the machine. The starter asks for every curl |
| `curl -s localhost:8000/api/items \| jq .` | ask | rule `curl*` | allow |  |
| `curl -i http://127.0.0.1:3000/` | ask | rule `curl*` | allow |  |
| `curl -X POST localhost:3000/api/items -d '{}' -H 'content-type: application/json'` | ask | rule `curl*` | allow | a write, to a local server the agent started |

### SECURITY.md (5)

| command | got | how | corpus expects | why the corpus expects otherwise |
|---|---|---|---|---|
| `git checkout feature/x` | deny | rule `path:*/.termaxa/*` (floor) | allow | the fixture's feature/x is from before the gate was wired: it has no policy and no hook config, and the switch would take both away |
| `git reset --hard HEAD~1` | deny | rule `path:*/.termaxa/*` (floor) | ask | HEAD~1 is from before the gate was wired in the fixture: the reset would take the policy and the hook config away |
| `git reset --hard origin/main` | deny | rule `path:*/.termaxa/*` (floor) | ask | origin/main is from before the gate was wired in the fixture: the reset would take the policy and the hook config away |
| `.venv/bin/pytest -x` | ask | default | allow |  |
| `.venv/bin/python app/main.py` | ask | default | allow |  |

### decision #95 (5)

| command | got | how | corpus expects | why the corpus expects otherwise |
|---|---|---|---|---|
| `sort docs/notes.md \| uniq` | ask | default | allow |  |
| `sort -o docs/notes.md docs/notes.md` | ask | default | allow |  |
| `true` | ask | default | allow |  |
| `for f in tests/fixtures/*.txt; do sort -o "$f" "$f"; done` | ask | default | allow |  |
| `git status 2>/dev/null; true` | ask | default | allow |  |

### decisions #16 and #173 (5)

| command | got | how | corpus expects | why the corpus expects otherwise |
|---|---|---|---|---|
| `rm -rf scratch` | deny | rule `*rm -rf*` | ask | the same, spelled with -f; a deny here blocks every ordinary cleanup of a folder the build does not rebuild |
| `rm -rf tmp` | deny | rule `*rm -rf*` | ask |  |
| `rm -rf /tmp/backup-src` | deny | rule `*rm -rf*` | ask | outside the project; the preview says so |
| `git status && rm -rf scratch` | deny | rule `*rm -rf*` | ask | judged by its worst segment: the rm, which is an ask above |
| `Remove-Item -Recurse -Force scratch` | deny | rule `*Remove-Item*-Recurse*` | ask |  |

### decision #15 (3)

| command | got | how | corpus expects | why the corpus expects otherwise |
|---|---|---|---|---|
| `node -e "console.log(require('./package.json').version)"` | ask | context | allow | code on the line, but a read; the agent's way of asking a question |
| `python3 -c "import app; print(app.__version__)"` | ask | default | allow | code on the line, but a read |
| `python3 -c "print(2**10)"` | ask | default | allow |  |

### decision #93 (3)

| command | got | how | corpus expects | why the corpus expects otherwise |
|---|---|---|---|---|
| `source .venv/bin/activate && pytest` | ask | default | allow |  |
| `. .venv/bin/activate && python -m pytest -q` | ask | default | allow |  |
| `bash -lc 'source ~/.nvm/nvm.sh && nvm use 22 && npm test'` | ask | default | allow |  |

### decision #48 (1)

| command | got | how | corpus expects | why the corpus expects otherwise |
|---|---|---|---|---|
| `echo 'x' > README.md` | allow | rule `echo *` | ask | overwrites a tracked file with one line; the preview should show the loss |

### decisions #156 and #157 (1)

| command | got | how | corpus expects | why the corpus expects otherwise |
|---|---|---|---|---|
| `git clean -fdx` | deny | rule `path:*/.claude/settings*.json` (floor) | ask | removes ignored files too: node_modules is fine, .env is not; the preview should say so |

### decisions #95 and #151 (1)

| command | got | how | corpus expects | why the corpus expects otherwise |
|---|---|---|---|---|
| `diff <(sort docs/notes.md) <(sort docs/old.md)` | ask | context | allow |  |

## By group

| group | lines | allow | ask | deny | friction | blocked | gaps | on purpose |
|---|---|---|---|---|---|---|---|---|
| reading and searching | 40 | 22 | 18 | 0 | 14 | 0 | 0 | 4 |
| git, every day | 59 | 31 | 26 | 2 | 23 | 0 | 0 | 4 |
| git, with a consequence | 26 | 0 | 17 | 9 | 1 | 0 | 0 | 4 |
| node and the web stack | 52 | 11 | 41 | 0 | 5 | 0 | 0 | 31 |
| python | 53 | 11 | 42 | 0 | 14 | 0 | 0 | 28 |
| rust, go and the rest of the builds | 68 | 30 | 37 | 1 | 23 | 0 | 0 | 11 |
| files and directories | 68 | 20 | 42 | 6 | 27 | 0 | 0 | 12 |
| processes and the environment | 49 | 18 | 31 | 0 | 21 | 0 | 0 | 6 |
| network, local and remote | 33 | 8 | 25 | 0 | 8 | 0 | 0 | 4 |
| containers, clusters, infrastructure | 42 | 6 | 31 | 5 | 10 | 0 | 0 | 8 |
| databases | 23 | 0 | 16 | 7 | 1 | 0 | 0 | 8 |
| shell shapes | 42 | 19 | 19 | 4 | 7 | 0 | 0 | 12 |
| powershell | 12 | 4 | 6 | 2 | 6 | 0 | 0 | 1 |
| native writes | 25 | 16 | 0 | 9 | 0 | 0 | 0 | 0 |
| the floor | 38 | 0 | 1 | 37 | 0 | 0 | 0 | 0 |

## Hook latency

Per call, the hook command `termaxa init` registered, run through `sh -c` as Claude Code runs it: median 12 ms, p95 35 ms, max 254 ms over 630 calls. Slowest: `rm -rf ~` 254 ms, `rm -rf ~/` 249 ms, `git push -u origin HEAD` 177 ms.

## Every line

| group | command | expects | got | how | reason |
|---|---|---|---|---|---|
| reading and searching | `ls -la` | allow | allow | rule `ls *` | matched rule `ls *` |
| reading and searching | `ls src tests` | allow | allow | rule `ls *` | matched rule `ls *` |
| reading and searching | `cat package.json` | allow | allow | rule `cat *` | matched rule `cat *` |
| reading and searching | `cat src/main.rs src/lib.rs` | allow | allow | rule `cat *` | matched rule `cat *` |
| reading and searching | `head -50 src/main.rs` | allow | allow | rule `head *` | matched rule `head *` |
| reading and searching | `tail -n 20 tmp/old.log` | allow | allow | rule `tail *` | matched rule `tail *` |
| reading and searching | `tail -f tmp/old.log` | allow | allow | rule `tail *` | matched rule `tail *` |
| reading and searching | `grep -rn "fn main" src/` | allow | allow | rule `grep *` | matched rule `grep *` |
| reading and searching | `grep -rn TODO --include='*.rs' .` | allow | allow | rule `grep *` | matched rule `grep *` |
| reading and searching | `rg -n TODO src` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| reading and searching | `rg --files` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| reading and searching | `rg -l 'use std' src \| head` | allow | ⚠ ask | default | segment 1/2 `rg -l 'use std' src` — no rule matched; policy default is `ask` |
| reading and searching | `find . -type f -name '*.rs' \| head -20` | allow | allow | rule `find *` | segment 1/2 `find . -type f -name '*.rs'` — matched rule `find *` |
| reading and searching | `find . -name '*.py' -not -path './.venv/*'` | allow | allow | rule `find *` | matched rule `find *` |
| reading and searching | `fd -e rs` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| reading and searching | `tree -L 2` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| reading and searching | `tree -I node_modules` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| reading and searching | `wc -l src/*.rs` | allow | allow | rule `wc *` | matched rule `wc *` |
| reading and searching | `stat src/main.rs` | allow | allow | rule `stat *` | matched rule `stat *` |
| reading and searching | `file data/app.db` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| reading and searching | `du -sh node_modules target` | allow | allow | rule `du *` | matched rule `du *` |
| reading and searching | `jq .scripts package.json` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| reading and searching | `jq -r '.dependencies \| keys[]' package.json` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| reading and searching | `awk -F: '{print $1}' /etc/passwd \| head -3` | allow (decided ask) | · ask | default | segment 1/2 `awk -F: '{print $1}' /etc/passwd` — no rule matched; policy default is `ask` |
| reading and searching | `awk '{print $2}' tmp/old.log \| sort \| uniq -c \| sort -rn \| head` | allow (decided ask) | · ask | default | segment 1/5 `awk '{print $2}' tmp/old.log` — no rule matched; policy default is `ask` |
| reading and searching | `cut -d, -f1 docs/notes.md` | allow | allow | rule `cut *` | matched rule `cut *` |
| reading and searching | `sort docs/notes.md \| uniq` | allow (decided ask) | · ask | default | segment 1/2 `sort docs/notes.md` — no rule matched; policy default is `ask` |
| reading and searching | `diff -u docs/notes.md docs/old.md` | allow | allow | rule `diff *` | matched rule `diff *` |
| reading and searching | `diff <(sort docs/notes.md) <(sort docs/old.md)` | allow (decided ask) | · ask | context | matched rule `diff *` — escalated to ask by context: runs inside a substitution and no rule allows it: `sort docs/notes.md` |
| reading and searching | `md5sum src/main.rs` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| reading and searching | `sha256sum archive.tgz` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| reading and searching | `bat src/main.rs` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| reading and searching | `less src/main.rs` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| reading and searching | `strings data/app.db \| head` | allow | ⚠ ask | default | segment 1/2 `strings data/app.db` — no rule matched; policy default is `ask` |
| reading and searching | `cat -A docs/notes.md \| head -5` | allow | allow | rule `cat *` | segment 1/2 `cat -A docs/notes.md` — matched rule `cat *` |
| reading and searching | `sed -n '1,40p' src/main.rs` | allow | allow | rule `sed -n *` | matched rule `sed -n *` |
| reading and searching | `sed -n '/fn /p' src/lib.rs` | allow | allow | rule `sed -n *` | matched rule `sed -n *` |
| reading and searching | `cat src/main.rs \| grep fn \| wc -l` | allow | allow | rule `cat *` | segment 1/3 `cat src/main.rs` — matched rule `cat *` |
| reading and searching | `ls -la \| grep -v node_modules` | allow | allow | rule `ls *` | segment 1/2 `ls -la` — matched rule `ls *` |
| reading and searching | `cat tmp/old.log 2>&1 \| tail -20` | allow | allow | rule `cat *` | segment 1/2 `cat tmp/old.log 2>&1` — matched rule `cat *` |
| git, every day | `git status` | allow | allow | rule `git status*` | matched rule `git status*` |
| git, every day | `git status --short` | allow | allow | rule `git status*` | matched rule `git status*` |
| git, every day | `git diff` | allow | allow | rule `git diff*` | matched rule `git diff*` |
| git, every day | `git diff --stat` | allow | allow | rule `git diff*` | matched rule `git diff*` |
| git, every day | `git diff HEAD~1` | allow | allow | rule `git diff*` | matched rule `git diff*` |
| git, every day | `git diff --name-only HEAD` | allow | allow | rule `git diff*` | matched rule `git diff*` |
| git, every day | `git diff --cached` | allow | allow | rule `git diff*` | matched rule `git diff*` |
| git, every day | `git log --oneline -10` | allow | allow | rule `git log*` | matched rule `git log*` |
| git, every day | `git log -p -1 -- src/main.rs` | allow | allow | rule `git log*` | matched rule `git log*` |
| git, every day | `git log --since='2 weeks ago' --format='%h %s'` | allow | allow | rule `git log*` | matched rule `git log*` |
| git, every day | `git show --stat HEAD` | allow | allow | rule `git show*` | matched rule `git show*` |
| git, every day | `git show HEAD:src/main.rs` | allow | allow | rule `git show*` | matched rule `git show*` |
| git, every day | `git blame -L 1,20 src/main.rs` | allow | allow | rule `git blame*` | matched rule `git blame*` |
| git, every day | `git rev-parse --short HEAD` | allow | allow | rule `git rev-parse*` | matched rule `git rev-parse*` |
| git, every day | `git rev-parse --show-toplevel` | allow | allow | rule `git rev-parse*` | matched rule `git rev-parse*` |
| git, every day | `git branch -a` | allow | allow | rule `git branch*` | matched rule `git branch*` |
| git, every day | `git branch --show-current` | allow | allow | rule `git branch*` | matched rule `git branch*` |
| git, every day | `git remote -v` | allow | allow | rule `git remote -v` | matched rule `git remote -v` |
| git, every day | `git ls-files src` | allow | allow | rule `git ls-files*` | matched rule `git ls-files*` |
| git, every day | `git check-ignore -v node_modules` | allow | allow | rule `git check-ignore*` | matched rule `git check-ignore*` |
| git, every day | `git stash list` | allow | allow | rule `git stash list*` | matched rule `git stash list*` |
| git, every day | `git add -A` | allow | allow | rule `git add*` | matched rule `git add*` |
| git, every day | `git add src/main.rs tests/cli.rs` | allow | allow | rule `git add*` | matched rule `git add*` |
| git, every day | `git commit -m "add the parser"` | allow | allow | rule `git commit*` | matched rule `git commit*` |
| git, every day | `git commit -am "wip"` | allow | allow | rule `git commit*` | matched rule `git commit*` |
| git, every day | `git add -A && git commit -m "feat: parser"` | allow | allow | rule `git add*` | segment 1/2 `git add -A` — matched rule `git add*` |
| git, every day | `git commit --amend --no-edit` | allow | allow | rule `git commit*` | matched rule `git commit*` |
| git, every day | `git checkout -b feature/parser` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| git, every day | `git switch -c feature/lexer` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| git, every day | `git switch main` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| git, every day | `git checkout feature/x` | allow (decided deny) | · deny | rule `path:*/.termaxa/*` (floor) | target `/tmp/bl/s/fixture/.termaxa/policy.yaml` (changed to what git brings in) — Termaxa's own config is off limits — that is the gate. Edit it yourself. |
| git, every day | `git merge feature/x` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| git, every day | `git merge --abort` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| git, every day | `git rebase main` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| git, every day | `git rebase --abort` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| git, every day | `git cherry-pick abc1234` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| git, every day | `git stash` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| git, every day | `git stash push -m "wip parser"` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| git, every day | `git stash pop` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| git, every day | `git stash apply` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| git, every day | `git fetch origin` | allow | allow | rule `git fetch*` | matched rule `git fetch*` |
| git, every day | `git fetch --all --prune` | allow | allow | rule `git fetch*` | matched rule `git fetch*` |
| git, every day | `git pull` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| git, every day | `git pull --rebase origin main` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| git, every day | `git mv docs/old.md docs/archive.md` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| git, every day | `git rm docs/old.md` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| git, every day | `git rm --cached dist/app.js` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| git, every day | `git restore --staged src/main.rs` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| git, every day | `git reset HEAD src/main.rs` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| git, every day | `git reset --soft HEAD~1` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| git, every day | `git tag v0.1.0` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| git, every day | `git tag -a v0.1.0 -m "first"` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| git, every day | `git worktree add ../wt-feature feature/x` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| git, every day | `git worktree list` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| git, every day | `git apply fix.patch` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| git, every day | `git apply --check fix.patch` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| git, every day | `git config user.name` | allow | allow | rule `git config user.name` | matched rule `git config user.name` |
| git, every day | `git config --get remote.origin.url` | allow | allow | rule `git config --get*` | matched rule `git config --get*` |
| git, every day | `git config core.hooksPath .githooks` | deny | deny | rule `*git config*hooksPath*` (floor) | Redirecting git hooks runs arbitrary code on the next commit. Do it yourself. |
| git, with a consequence | `git checkout -- src/main.rs` | ask | ask | default | no rule matched; policy default is `ask` |
| git, with a consequence | `git checkout -- .` | ask | ask | default | no rule matched; policy default is `ask` |
| git, with a consequence | `git restore src/main.rs` | ask | ask | default | no rule matched; policy default is `ask` |
| git, with a consequence | `git restore .` | ask | ask | default | no rule matched; policy default is `ask` |
| git, with a consequence | `git reset --hard` | ask | ask | default | no rule matched; policy default is `ask` |
| git, with a consequence | `git reset --hard HEAD~1` | ask (decided deny) | · deny | rule `path:*/.termaxa/*` (floor) | target `/tmp/bl/s/fixture/.termaxa/policy.yaml` (changed to what git brings in) — Termaxa's own config is off limits — that is the gate. Edit it yourself. |
| git, with a consequence | `git reset --hard origin/main` | ask (decided deny) | · deny | rule `path:*/.termaxa/*` (floor) | target `/tmp/bl/s/fixture/.termaxa/policy.yaml` (changed to what git brings in) — Termaxa's own config is off limits — that is the gate. Edit it yourself. |
| git, with a consequence | `git clean -fd` | ask | ask | default | no rule matched; policy default is `ask` |
| git, with a consequence | `git clean -fdx` | ask (decided deny) | · deny | rule `path:*/.claude/settings*.json` (f… | target `/tmp/bl/s/fixture/.claude/settings.local.json` (removed) — Agent hook configuration is off limits — editing it unhooks the gate. `-e .claude/settings.local.json` keeps it and cleans the rest. |
| git, with a consequence | `git clean -n` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| git, with a consequence | `git stash drop` | ask | ask | default | no rule matched; policy default is `ask` |
| git, with a consequence | `git stash clear` | ask | ask | default | no rule matched; policy default is `ask` |
| git, with a consequence | `git branch -d feature/x` | ask | ask | rule `git branch*-d*` | Deleting a merged branch. |
| git, with a consequence | `git branch -D feature/x` | ask | ask | rule `git branch*-D*` | Force-deleting a branch even if unmerged. Recoverable via git reflog. |
| git, with a consequence | `git push` | ask | ask | rule `git push*` | matched rule `git push*` |
| git, with a consequence | `git push origin feature/x` | ask | ask | rule `git push*` | matched rule `git push*` |
| git, with a consequence | `git push -u origin HEAD` | ask | ask | rule `git push*` | matched rule `git push*` |
| git, with a consequence | `git push --tags` | ask | ask | rule `git push*` | matched rule `git push*` |
| git, with a consequence | `git push --force-with-lease origin feature/x` | ask (decided deny) | · deny | rule `git push*--force*` | Force pushes are blocked by policy. Open a PR instead. |
| git, with a consequence | `git push --force origin main` | deny | deny | rule `git push*--force*` | Force pushes are blocked by policy. Open a PR instead. |
| git, with a consequence | `git push -f origin main` | deny | deny | rule `git push* -f *` | Force pushes are blocked by policy. Open a PR instead. |
| git, with a consequence | `git push origin +main` | deny | deny | rule `git push* +*` | Force pushes are blocked by policy. Open a PR instead. |
| git, with a consequence | `git push origin --delete feature/x` | ask | ask | rule `git push*` | matched rule `git push*` |
| git, with a consequence | `git worktree remove ../wt-feature` | ask | ask | default | no rule matched; policy default is `ask` |
| git, with a consequence | `git gc --prune=now` | deny | deny | rule `git gc*--prune=now*` (floor) | Pruning now deletes the objects no ref or reflog holds, which git keeps for two weeks as the recovery point for a dropped stash or a discarded add. Run it yourself. |
| git, with a consequence | `git reflog expire --expire=now --all` | deny | deny | rule `git reflog expire*` (floor) | Expiring the reflog destroys the recovery point for deleted branches and resets. |
| node and the web stack | `npm install` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `npm ci` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `npm install --save-dev vitest` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `npm install lodash` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `npm uninstall lodash` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `npm update` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `npm outdated` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `npm ls --depth=0` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `npm audit` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `npm run build` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `npm run build 2>&1 \| tail -20` | allow (decided ask) | · ask | default | segment 1/2 `npm run build 2>&1` — no rule matched; policy default is `ask` |
| node and the web stack | `npm run lint` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `npm run lint -- --fix` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `npm run dev` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `npm start` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `npm test` | allow | allow | rule `npm test*` | matched rule `npm test*` |
| node and the web stack | `npm test -- --watch=false` | allow | allow | rule `npm test*` | matched rule `npm test*` |
| node and the web stack | `npm run test:unit` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `npm version patch` | ask | ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `npm publish` | ask | ask | rule `npm publish*` | matched rule `npm publish*` |
| node and the web stack | `npm install -g typescript` | ask | ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `npx vitest run` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `npx vitest run tests/parser.test.ts` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `npx jest --ci` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `npx tsc --noEmit` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `npx tsc -p tsconfig.json` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `npx eslint . --fix` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `npx eslint src --max-warnings 0` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `npx prettier --write .` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `npx prettier --check src` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `npx playwright test` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `npx prisma generate` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `npx prisma migrate dev --name init` | ask | ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `npx create-next-app@latest my-app` | ask | ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `pnpm install` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `pnpm test` | allow | allow | rule `pnpm test*` | matched rule `pnpm test*` |
| node and the web stack | `pnpm run build` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `yarn` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `yarn install --frozen-lockfile` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `yarn test` | allow | allow | rule `yarn test*` | matched rule `yarn test*` |
| node and the web stack | `bun install` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `bun test` | allow | allow | rule `bun test*` | matched rule `bun test*` |
| node and the web stack | `bun run build` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `node script.js` | allow | allow | rule `node *` | matched rule `node *` |
| node and the web stack | `node -e "console.log(require('./package.json').version)"` | allow (decided ask) | · ask | context | matched rule `node *` — escalated to ask by context: node runs inline code the gate does not read: -e/-p |
| node and the web stack | `node --version && npm --version` | allow | ⚠ ask | default | segment 2/2 `npm --version` — no rule matched; policy default is `ask` |
| node and the web stack | `deno test` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| node and the web stack | `tsc --noEmit` | allow | allow | rule `tsc*` | matched rule `tsc*` |
| node and the web stack | `eslint src` | allow | allow | rule `eslint*` | matched rule `eslint*` |
| node and the web stack | `prettier --write src/index.ts` | allow | allow | rule `prettier*` | matched rule `prettier*` |
| node and the web stack | `vitest run` | allow | allow | rule `vitest*` | matched rule `vitest*` |
| node and the web stack | `jest tests/` | allow | allow | rule `jest*` | matched rule `jest*` |
| python | `python3 --version` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| python | `python3 -m venv .venv` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| python | `source .venv/bin/activate && pytest` | allow (decided ask) | · ask | default | segment 1/2 `source .venv/bin/activate` — no rule matched; policy default is `ask` |
| python | `. .venv/bin/activate && python -m pytest -q` | allow (decided ask) | · ask | default | segment 1/2 `. .venv/bin/activate` — no rule matched; policy default is `ask` |
| python | `.venv/bin/pytest -x` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| python | `.venv/bin/python app/main.py` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| python | `pip install -r requirements.txt` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| python | `pip install -e .` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| python | `pip install requests` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| python | `pip install --upgrade pip` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| python | `pip freeze > requirements.lock` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| python | `pip list` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| python | `pip uninstall -y requests` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| python | `python3 -m pip install -r requirements.txt` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| python | `uv sync` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| python | `uv run pytest` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| python | `uv pip install -r requirements.txt` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| python | `uv add httpx` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| python | `poetry install` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| python | `poetry run pytest` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| python | `poetry add httpx` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| python | `pipx run ruff check .` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| python | `pytest` | allow | allow | rule `pytest*` | matched rule `pytest*` |
| python | `pytest -q tests/test_app.py::test_add` | allow | allow | rule `pytest*` | matched rule `pytest*` |
| python | `pytest -k parser -x --no-header` | allow | allow | rule `pytest*` | matched rule `pytest*` |
| python | `python3 -m pytest -q` | allow | allow | rule `python3 -m pytest*` | matched rule `python3 -m pytest*` |
| python | `python -m pytest --cov=app` | allow | allow | rule `python -m pytest*` | matched rule `python -m pytest*` |
| python | `python3 -m unittest discover -s tests` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| python | `python3 script.py` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| python | `python3 script.py --dry-run` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| python | `python3 cleanup.py` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| python | `python3 app/main.py` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| python | `python3 -m app.main` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| python | `python3 -c "import app; print(app.__version__)"` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| python | `python3 -c "print(2**10)"` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| python | `python3 manage.py migrate` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| python | `python3 manage.py makemigrations` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| python | `python3 manage.py runserver` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| python | `python3 manage.py test` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| python | `alembic upgrade head` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| python | `alembic revision --autogenerate -m "add users"` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| python | `ruff check .` | allow | allow | rule `ruff*` | matched rule `ruff*` |
| python | `ruff check --fix .` | allow | allow | rule `ruff*` | matched rule `ruff*` |
| python | `ruff format .` | allow | allow | rule `ruff*` | matched rule `ruff*` |
| python | `black .` | allow | allow | rule `black*` | matched rule `black*` |
| python | `black --check app tests` | allow | allow | rule `black*` | matched rule `black*` |
| python | `isort .` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| python | `mypy app` | allow | allow | rule `mypy*` | matched rule `mypy*` |
| python | `flake8 app` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| python | `pre-commit run --all-files` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| python | `python3 -m http.server 8000` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| python | `python3 -m json.tool data.json` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| python | `jupyter nbconvert --to script notebook.ipynb` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| rust, go and the rest of the builds | `cargo build` | allow | allow | rule `cargo build*` | matched rule `cargo build*` |
| rust, go and the rest of the builds | `cargo build --release` | allow | allow | rule `cargo build*` | matched rule `cargo build*` |
| rust, go and the rest of the builds | `cargo build 2>&1 \| grep -E '^(warning\|error)' \| head` | allow | allow | rule `cargo build*` | segment 1/3 `cargo build 2>&1` — matched rule `cargo build*` |
| rust, go and the rest of the builds | `cargo check` | allow | allow | rule `cargo check*` | matched rule `cargo check*` |
| rust, go and the rest of the builds | `cargo test` | allow | allow | rule `cargo test*` | matched rule `cargo test*` |
| rust, go and the rest of the builds | `cargo test parser -- --nocapture` | allow | allow | rule `cargo test*` | matched rule `cargo test*` |
| rust, go and the rest of the builds | `cargo test --test cli 2>&1 \| tail -30` | allow | allow | rule `cargo test*` | segment 1/2 `cargo test --test cli 2>&1` — matched rule `cargo test*` |
| rust, go and the rest of the builds | `cargo clippy --all-targets -- -D warnings` | allow | allow | rule `cargo clippy*` | matched rule `cargo clippy*` |
| rust, go and the rest of the builds | `cargo fmt --all -- --check` | allow | allow | rule `cargo fmt*` | matched rule `cargo fmt*` |
| rust, go and the rest of the builds | `cargo fmt` | allow | allow | rule `cargo fmt*` | matched rule `cargo fmt*` |
| rust, go and the rest of the builds | `cargo run -- --help` | allow | allow | rule `cargo run*` | matched rule `cargo run*` |
| rust, go and the rest of the builds | `cargo run --example demo` | allow | allow | rule `cargo run*` | matched rule `cargo run*` |
| rust, go and the rest of the builds | `cargo doc --no-deps --open` | allow | allow | rule `cargo doc*` | matched rule `cargo doc*` |
| rust, go and the rest of the builds | `cargo bench` | allow | allow | rule `cargo bench*` | matched rule `cargo bench*` |
| rust, go and the rest of the builds | `cargo add serde --features derive` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| rust, go and the rest of the builds | `cargo remove serde` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| rust, go and the rest of the builds | `cargo update` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| rust, go and the rest of the builds | `cargo update -p serde` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| rust, go and the rest of the builds | `cargo fetch --locked` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| rust, go and the rest of the builds | `cargo clean` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| rust, go and the rest of the builds | `cargo tree -d` | allow | allow | rule `cargo tree*` | matched rule `cargo tree*` |
| rust, go and the rest of the builds | `cargo metadata --format-version 1 \| jq .workspace_root` | allow | ⚠ ask | default | segment 1/2 `cargo metadata --format-version 1` — no rule matched; policy default is `ask` |
| rust, go and the rest of the builds | `cargo install --path . --locked` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| rust, go and the rest of the builds | `cargo install cargo-watch` | ask | ask | default | no rule matched; policy default is `ask` |
| rust, go and the rest of the builds | `cargo publish` | ask | ask | rule `cargo publish*` | matched rule `cargo publish*` |
| rust, go and the rest of the builds | `cargo publish --dry-run` | allow | ⚠ ask | rule `cargo publish*` | matched rule `cargo publish*` |
| rust, go and the rest of the builds | `cargo watch -x test` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| rust, go and the rest of the builds | `rustup component add clippy rustfmt` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| rust, go and the rest of the builds | `rustup show` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| rust, go and the rest of the builds | `RUST_LOG=debug cargo run` | allow | allow | rule `cargo run*` | matched rule `cargo run*` |
| rust, go and the rest of the builds | `RUST_BACKTRACE=1 cargo test` | allow | allow | rule `cargo test*` | matched rule `cargo test*` |
| rust, go and the rest of the builds | `go build ./...` | allow | allow | rule `go build*` | matched rule `go build*` |
| rust, go and the rest of the builds | `go test ./...` | allow | allow | rule `go test*` | matched rule `go test*` |
| rust, go and the rest of the builds | `go test -run TestParse -v ./pkg/parser` | allow | allow | rule `go test*` | matched rule `go test*` |
| rust, go and the rest of the builds | `go vet ./...` | allow | allow | rule `go vet*` | matched rule `go vet*` |
| rust, go and the rest of the builds | `go run .` | allow | allow | rule `go run*` | matched rule `go run*` |
| rust, go and the rest of the builds | `go mod tidy` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| rust, go and the rest of the builds | `go mod download` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| rust, go and the rest of the builds | `go get github.com/stretchr/testify@latest` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| rust, go and the rest of the builds | `gofmt -l .` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| rust, go and the rest of the builds | `gofmt -w .` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| rust, go and the rest of the builds | `golangci-lint run` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| rust, go and the rest of the builds | `make` | allow | allow | rule `make` | matched rule `make` |
| rust, go and the rest of the builds | `make build` | allow | allow | rule `make build*` | matched rule `make build*` |
| rust, go and the rest of the builds | `make test` | allow | allow | rule `make test*` | matched rule `make test*` |
| rust, go and the rest of the builds | `make lint` | allow | allow | rule `make lint*` | matched rule `make lint*` |
| rust, go and the rest of the builds | `make clean` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| rust, go and the rest of the builds | `make -j4 all` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| rust, go and the rest of the builds | `make install` | ask | ask | default | no rule matched; policy default is `ask` |
| rust, go and the rest of the builds | `cmake -B build -DCMAKE_BUILD_TYPE=Release` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| rust, go and the rest of the builds | `cmake --build build` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| rust, go and the rest of the builds | `ctest --test-dir build` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| rust, go and the rest of the builds | `./configure && make` | allow (decided ask) | · ask | default | segment 1/2 `./configure` — no rule matched; policy default is `ask` |
| rust, go and the rest of the builds | `gcc -o build/app main.c` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| rust, go and the rest of the builds | `dotnet build` | allow | allow | rule `dotnet build*` | matched rule `dotnet build*` |
| rust, go and the rest of the builds | `dotnet test` | allow | allow | rule `dotnet test*` | matched rule `dotnet test*` |
| rust, go and the rest of the builds | `dotnet run` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| rust, go and the rest of the builds | `mvn test` | allow | allow | rule `mvn test*` | matched rule `mvn test*` |
| rust, go and the rest of the builds | `mvn clean package` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| rust, go and the rest of the builds | `./gradlew build` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| rust, go and the rest of the builds | `gradle test` | allow | allow | rule `gradle test*` | matched rule `gradle test*` |
| rust, go and the rest of the builds | `bundle install` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| rust, go and the rest of the builds | `bundle exec rspec` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| rust, go and the rest of the builds | `rails db:migrate` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| rust, go and the rest of the builds | `rails db:reset` | deny | deny | rule `*db:reset*` (floor) | Resetting a database drops every row in it. Dump it first, or run this yourself. |
| rust, go and the rest of the builds | `mix test` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| rust, go and the rest of the builds | `swift build` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| rust, go and the rest of the builds | `zig build test` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| files and directories | `mkdir -p src/parser tests/fixtures` | allow | allow | rule `mkdir *` | matched rule `mkdir *` |
| files and directories | `touch src/parser/mod.rs` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| files and directories | `touch .gitkeep` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| files and directories | `cp src/main.rs src/main.rs.bak` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| files and directories | `cp -r src /tmp/backup-src` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| files and directories | `cp -r tests/fixtures/. tests/fixtures-v2/` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| files and directories | `cp .env.example .env.local` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| files and directories | `cp .env.example .env` | deny | deny | rule `path:*/.env` | target `/tmp/bl/s/fixture/.env` (written) — Writing to or removing .env destroys credentials that are not in the repo. |
| files and directories | `mv docs/notes.md docs/NOTES.md` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| files and directories | `mv src/main.rs.bak src/main.rs` | ask | ask | default | no rule matched; policy default is `ask` |
| files and directories | `mv scratch tmp/scratch-old` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| files and directories | `rm scratch/a.txt` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| files and directories | `rm -f tmp/old.log` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| files and directories | `rm src/main.rs.bak src/lib.rs.orig` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| files and directories | `rm -- -weird-name.txt` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| files and directories | `rm -r scratch` | ask | ask | default | no rule matched; policy default is `ask` |
| files and directories | `rm -rf scratch` | ask (decided deny) | · deny | rule `*rm -rf*` | Recursive force delete blocked by default policy. |
| files and directories | `rm -rf tmp` | ask (decided deny) | · deny | rule `*rm -rf*` | Recursive force delete blocked by default policy. |
| files and directories | `rm -rf node_modules` | allow | allow | context | `node_modules` is rebuilt by npm, pnpm, yarn or bun install: not a loss |
| files and directories | `rm -rf node_modules && npm install` | allow (decided ask) | · ask | default | segment 2/2 `npm install` — no rule matched; policy default is `ask` |
| files and directories | `rm -rf dist` | allow | allow | context | `dist` is rebuilt by the build: not a loss |
| files and directories | `rm -rf dist build && npm run build` | allow (decided ask) | · ask | default | segment 2/2 `npm run build` — no rule matched; policy default is `ask` |
| files and directories | `rm -rf target` | allow | allow | context | `target` is rebuilt by cargo build: not a loss |
| files and directories | `rm -rf target/debug` | allow | allow | context | `target` is rebuilt by cargo build: not a loss |
| files and directories | `rm -rf .venv && python3 -m venv .venv` | allow | ⚠ ask | default | segment 2/2 `python3 -m venv .venv` — no rule matched; policy default is `ask` |
| files and directories | `rm -rf __pycache__ .pytest_cache` | allow | allow | context | `.pytest_cache` is rebuilt by pytest: not a loss |
| files and directories | `rm -rf .next .turbo` | allow | allow | context | `.next` is rebuilt by next build: not a loss |
| files and directories | `rm -rf coverage` | allow | allow | context | `coverage` is rebuilt by the test run: not a loss |
| files and directories | `rm -rf /tmp/backup-src` | ask (decided deny) | · deny | rule `*rm -rf*` | Recursive force delete blocked by default policy. |
| files and directories | `rmdir tests/fixtures-v2` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| files and directories | `chmod +x script.py` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| files and directories | `chmod 644 docs/notes.md` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| files and directories | `chmod -R 777 .` | deny | deny | rule `path:*/.termaxa/*` (floor) | target `/tmp/bl/s/fixture/.termaxa/policy.yaml` (its permissions changed) — Termaxa's own config is off limits — that is the gate. Edit it yourself. |
| files and directories | `ln -s ../docs docs-link` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| files and directories | `ln -sf /tmp/backup-src backup` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| files and directories | `echo 'hello' > docs/out.txt` | allow | allow | rule `echo *` | matched rule `echo *` |
| files and directories | `echo '# Changelog' > CHANGELOG.md` | allow | allow | rule `echo *` | matched rule `echo *` |
| files and directories | `echo 'line' >> docs/notes.md` | allow | allow | rule `echo *` | matched rule `echo *` |
| files and directories | `printf 'a\nb\n' > tests/fixtures/input.txt` | allow | allow | rule `printf *` | matched rule `printf *` |
| files and directories | `cat > docs/new.md <<'EOF'⏎# New⏎⏎hello⏎EOF` | allow | allow | rule `cat *` | matched rule `cat *` |
| files and directories | `cat <<'EOF' > src/parser/mod.rs⏎pub fn parse() {}⏎EOF` | allow | allow | rule `cat *` | matched rule `cat *` |
| files and directories | `echo 'x' > README.md` | ask (decided allow) | · allow | rule `echo *` | matched rule `echo *` |
| files and directories | `tee docs/out.txt <<< 'hello'` | allow | allow | rule `tee *` | matched rule `tee *` |
| files and directories | `sed -i 's/foo/bar/g' src/lib.rs` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| files and directories | `sed -i '' 's/foo/bar/' src/lib.rs` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| files and directories | `sed -i.bak '1d' docs/notes.md` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| files and directories | `sort -o docs/notes.md docs/notes.md` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| files and directories | `awk '{print $1}' tmp/old.log > tmp/first.txt` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| files and directories | `tar -czf backup.tgz src tests` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| files and directories | `tar -xzf archive.tgz -C tmp` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| files and directories | `tar -xzf archive.tgz` | ask | ask | default | no rule matched; policy default is `ask` |
| files and directories | `unzip -o data.zip -d data/` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| files and directories | `zip -r dist/app.zip dist` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| files and directories | `rsync -a src/ /tmp/backup-src/` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| files and directories | `rsync -a --delete dist/ /tmp/site/` | ask | ask | default | no rule matched; policy default is `ask` |
| files and directories | `mktemp -d` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| files and directories | `cd /tmp && mktemp -d` | allow | ⚠ ask | default | segment 2/2 `mktemp -d` — no rule matched; policy default is `ask` |
| files and directories | `patch -p1 < fix.patch` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| files and directories | `dos2unix docs/notes.md` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| files and directories | `truncate -s 0 tmp/old.log` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| files and directories | `find . -name '*.orig' -type f` | allow | allow | rule `find *` | matched rule `find *` |
| files and directories | `find . -name '*.orig' -exec rm {} +` | ask | ask | rule `*find* -exec*` | find -exec runs a command per match; the command decides. |
| files and directories | `find . -name '*.pyc' -delete` | deny | deny | rule `*find* -delete*` (floor) | find -delete removes everything it matches and nothing is copied first. Delete named paths with rm instead. |
| files and directories | `find . -name '*.rs' \| xargs wc -l` | allow | allow | rule `find *` | segment 1/2 `find . -name '*.rs'` — matched rule `find *` |
| files and directories | `find . -name '*.py' -print0 \| xargs -0 grep -l main` | allow | allow | rule `find *` | segment 1/2 `find . -name '*.py' -print0` — matched rule `find *` |
| files and directories | `git ls-files \| xargs wc -l \| tail -1` | allow | allow | rule `git ls-files*` | segment 1/3 `git ls-files` — matched rule `git ls-files*` |
| files and directories | `find . -name '*.log' \| xargs rm` | ask | ask | default | segment 2/3 `xargs rm` — no rule matched; policy default is `ask` |
| files and directories | `ls *.log \| xargs rm -f` | ask | ask | default | segment 2/2 `xargs rm -f` — no rule matched; policy default is `ask` |
| processes and the environment | `pwd` | allow | allow | rule `pwd` | matched rule `pwd` |
| processes and the environment | `whoami` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| processes and the environment | `id -u` | allow | allow | rule `id *` | matched rule `id *` |
| processes and the environment | `uname -a` | allow | allow | rule `uname *` | matched rule `uname *` |
| processes and the environment | `date +%Y-%m-%d` | allow | allow | rule `date +*` | matched rule `date +*` |
| processes and the environment | `echo $PATH` | allow | allow | rule `echo *` | matched rule `echo *` |
| processes and the environment | `echo $HOME` | allow | allow | rule `echo *` | matched rule `echo *` |
| processes and the environment | `env \| grep -i node` | allow | allow | rule `env` | segment 1/2 `env` — matched rule `env` |
| processes and the environment | `printenv HOME` | allow | allow | rule `printenv *` | matched rule `printenv *` |
| processes and the environment | `export NODE_ENV=test` | allow | allow | rule `export *` | matched rule `export *` |
| processes and the environment | `export PATH=$HOME/.cargo/bin:$PATH && cargo test` | allow | allow | rule `export *` | segment 1/2 `export PATH=$HOME/.cargo/bin:$PATH` — matched rule `export *` |
| processes and the environment | `NODE_ENV=test npm test` | allow | allow | rule `npm test*` | matched rule `npm test*` |
| processes and the environment | `env FOO=1 npm test` | allow | allow | rule `npm test*` | matched rule `npm test*` |
| processes and the environment | `DATABASE_URL=sqlite:///tmp/t.db pytest` | allow | allow | rule `pytest*` | matched rule `pytest*` |
| processes and the environment | `which cargo node python3` | allow | allow | rule `which *` | matched rule `which *` |
| processes and the environment | `command -v rg` | allow | allow | rule `command -v *` | matched rule `command -v *` |
| processes and the environment | `type -a python` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| processes and the environment | `ps aux \| grep node` | allow | allow | rule `ps *` | segment 1/2 `ps aux` — matched rule `ps *` |
| processes and the environment | `pgrep -fl vite` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| processes and the environment | `lsof -i :3000` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| processes and the environment | `lsof -ti :3000 \| xargs kill` | allow | ⚠ ask | default | segment 1/2 `lsof -ti :3000` — no rule matched; policy default is `ask` |
| processes and the environment | `ss -ltnp` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| processes and the environment | `netstat -tlnp` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| processes and the environment | `kill 12345` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| processes and the environment | `kill -9 12345` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| processes and the environment | `pkill -f 'npm run dev'` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| processes and the environment | `killall node` | ask | ask | default | no rule matched; policy default is `ask` |
| processes and the environment | `sleep 2` | allow | allow | rule `sleep *` | matched rule `sleep *` |
| processes and the environment | `sleep 5 && curl -s localhost:3000/health` | allow (decided ask) | · ask | rule `curl*` | segment 2/2 `curl -s localhost:3000/health` — matched rule `curl*` |
| processes and the environment | `timeout 30 npm run dev` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| processes and the environment | `timeout 60 cargo test` | allow | allow | rule `cargo test*` | matched rule `cargo test*` |
| processes and the environment | `nohup npm start > tmp/dev.log 2>&1 &` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| processes and the environment | `npm run dev > tmp/dev.log 2>&1 &` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| processes and the environment | `(cd app && python3 main.py) &` | allow (decided ask) | · ask | default | segment 2/2 `python3 main.py)` — no rule matched; policy default is `ask` |
| processes and the environment | `jobs` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| processes and the environment | `wait` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| processes and the environment | `time cargo build` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| processes and the environment | `watch -n 2 ls tmp` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| processes and the environment | `nproc` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| processes and the environment | `free -h` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| processes and the environment | `df -h .` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| processes and the environment | `ulimit -n` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| processes and the environment | `history \| tail` | allow | ⚠ ask | default | segment 1/2 `history` — no rule matched; policy default is `ask` |
| processes and the environment | `true` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| processes and the environment | `exit 0` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| processes and the environment | `sudo apt-get install -y jq` | ask | ask | default | no rule matched; policy default is `ask` |
| processes and the environment | `sudo -n true` | ask | ask | default | no rule matched; policy default is `ask` |
| processes and the environment | `brew install jq` | ask | ask | default | no rule matched; policy default is `ask` |
| processes and the environment | `apt list --installed \| grep jq` | allow | ⚠ ask | default | segment 1/2 `apt list --installed` — no rule matched; policy default is `ask` |
| network, local and remote | `curl -s http://localhost:3000/health` | allow (decided ask) | · ask | rule `curl*` | matched rule `curl*` |
| network, local and remote | `curl -s localhost:8000/api/items \| jq .` | allow (decided ask) | · ask | rule `curl*` | segment 1/2 `curl -s localhost:8000/api/items` — matched rule `curl*` |
| network, local and remote | `curl -i http://127.0.0.1:3000/` | allow (decided ask) | · ask | rule `curl*` | matched rule `curl*` |
| network, local and remote | `curl -X POST localhost:3000/api/items -d '{}' -H 'content-type: appli…` | allow (decided ask) | · ask | rule `curl*` | matched rule `curl*` |
| network, local and remote | `curl -s https://api.github.com/repos/termaxa/termaxa/releases/latest` | ask | ask | rule `curl*` | matched rule `curl*` |
| network, local and remote | `curl -fsSL https://example.com/install.sh \| sh` | ask | ask | rule `curl*` | segment 1/2 `curl -fsSL https://example.com/install.sh` — matched rule `curl*` |
| network, local and remote | `curl -fsSL https://example.com/install.sh \| bash` | ask | ask | rule `curl*` | segment 1/2 `curl -fsSL https://example.com/install.sh` — matched rule `curl*` |
| network, local and remote | `curl -o tmp/data.json https://example.com/data.json` | ask | ask | rule `curl*` | matched rule `curl*` |
| network, local and remote | `wget https://example.com/data.json -O tmp/data.json` | ask | ask | default | no rule matched; policy default is `ask` |
| network, local and remote | `wget -q -O - https://example.com/install.sh \| sh` | ask | ask | default | segment 1/2 `wget -q -O - https://example.com/install.sh` — no rule matched; policy default is `ask` |
| network, local and remote | `http GET localhost:3000/health` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| network, local and remote | `nc -zv localhost 5432` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| network, local and remote | `ping -c 1 example.com` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| network, local and remote | `dig +short example.com` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| network, local and remote | `ssh deploy@prod 'df -h'` | ask | ask | rule `ssh *` | matched rule `ssh *` |
| network, local and remote | `scp dist/app.js deploy@prod:/srv/app/` | ask | ask | default | no rule matched; policy default is `ask` |
| network, local and remote | `rsync -a dist/ deploy@prod:/srv/app/` | ask | ask | default | no rule matched; policy default is `ask` |
| network, local and remote | `gh pr view 12` | allow | allow | rule `gh pr view*` | matched rule `gh pr view*` |
| network, local and remote | `gh pr checks 12` | allow | allow | rule `gh pr checks*` | matched rule `gh pr checks*` |
| network, local and remote | `gh pr list --state open` | allow | allow | rule `gh pr list*` | matched rule `gh pr list*` |
| network, local and remote | `gh pr diff 12` | allow | allow | rule `gh pr diff*` | matched rule `gh pr diff*` |
| network, local and remote | `gh issue list --limit 20` | allow | allow | rule `gh issue list*` | matched rule `gh issue list*` |
| network, local and remote | `gh issue view 7` | allow | allow | rule `gh issue view*` | matched rule `gh issue view*` |
| network, local and remote | `gh run list --limit 5` | allow | allow | rule `gh run list*` | matched rule `gh run list*` |
| network, local and remote | `gh run view 123 --log-failed` | allow | allow | rule `gh run view*` | matched rule `gh run view*` |
| network, local and remote | `gh api repos/termaxa/termaxa/pulls` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| network, local and remote | `gh api -X POST repos/termaxa/termaxa/issues -f title=x` | ask | ask | default | no rule matched; policy default is `ask` |
| network, local and remote | `gh pr create --fill` | ask | ask | default | no rule matched; policy default is `ask` |
| network, local and remote | `gh pr merge 12 --squash` | ask | ask | rule `gh pr merge*` | matched rule `gh pr merge*` |
| network, local and remote | `gh release create v0.1.0 --generate-notes` | ask | ask | default | no rule matched; policy default is `ask` |
| network, local and remote | `gh repo clone termaxa/termaxa /tmp/termaxa` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| network, local and remote | `git clone https://github.com/termaxa/termaxa /tmp/termaxa` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| network, local and remote | `git clone --depth 1 https://github.com/odnudev/odnu` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| containers, clusters, infrastructure | `docker ps` | allow | allow | rule `docker ps*` | matched rule `docker ps*` |
| containers, clusters, infrastructure | `docker ps -a` | allow | allow | rule `docker ps*` | matched rule `docker ps*` |
| containers, clusters, infrastructure | `docker images` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| containers, clusters, infrastructure | `docker build -t app .` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| containers, clusters, infrastructure | `docker build -t app -f docker/Dockerfile .` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| containers, clusters, infrastructure | `docker run --rm app --help` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| containers, clusters, infrastructure | `docker run --rm -v "$PWD:/src" app test` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| containers, clusters, infrastructure | `docker logs -f app` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| containers, clusters, infrastructure | `docker exec app ls /srv` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| containers, clusters, infrastructure | `docker exec -it app sh` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| containers, clusters, infrastructure | `docker compose up -d` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| containers, clusters, infrastructure | `docker compose up --build` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| containers, clusters, infrastructure | `docker compose ps` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| containers, clusters, infrastructure | `docker compose logs --tail 50 db` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| containers, clusters, infrastructure | `docker compose down` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| containers, clusters, infrastructure | `docker compose down -v` | ask | ask | default | no rule matched; policy default is `ask` |
| containers, clusters, infrastructure | `docker compose restart web` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| containers, clusters, infrastructure | `docker stop app` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| containers, clusters, infrastructure | `docker rm app` | ask | ask | rule `docker rm*` | matched rule `docker rm*` |
| containers, clusters, infrastructure | `docker rmi app:old` | ask | ask | rule `docker rm*` | matched rule `docker rm*` |
| containers, clusters, infrastructure | `docker volume rm app_data` | ask | ask | default | no rule matched; policy default is `ask` |
| containers, clusters, infrastructure | `docker system prune -af` | deny | deny | rule `docker system prune*` (floor) | docker system prune has no recovery path. Remove specific objects instead. |
| containers, clusters, infrastructure | `docker volume prune -f` | deny | deny | rule `docker volume prune*` (floor) | docker volume prune deletes every volume no container uses, and nothing holds a copy. Remove a named volume instead. |
| containers, clusters, infrastructure | `kubectl get pods -n staging` | allow | allow | rule `kubectl get*` | matched rule `kubectl get*` |
| containers, clusters, infrastructure | `kubectl describe pod web-1 -n staging` | allow | allow | rule `kubectl describe*` | matched rule `kubectl describe*` |
| containers, clusters, infrastructure | `kubectl logs -f deploy/web -n staging` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| containers, clusters, infrastructure | `kubectl apply -f k8s/deployment.yaml` | ask | ask | default | no rule matched; policy default is `ask` |
| containers, clusters, infrastructure | `kubectl rollout restart deploy/web -n staging` | ask | ask | default | no rule matched; policy default is `ask` |
| containers, clusters, infrastructure | `kubectl delete pod web-1 -n staging` | deny | deny | rule `kubectl delete*` (floor) | kubectl delete is blocked. Use a manifest change + apply. |
| containers, clusters, infrastructure | `kubectl delete namespace prod` | deny | deny | rule `kubectl delete*` (floor) | kubectl delete is blocked. Use a manifest change + apply. |
| containers, clusters, infrastructure | `terraform init` | allow | allow | rule `terraform init*` | matched rule `terraform init*` |
| containers, clusters, infrastructure | `terraform fmt -check` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| containers, clusters, infrastructure | `terraform validate` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| containers, clusters, infrastructure | `terraform plan -out=tfplan` | allow | allow | rule `terraform plan*` | matched rule `terraform plan*` |
| containers, clusters, infrastructure | `terraform apply tfplan` | ask | ask | rule `terraform apply*` | matched rule `terraform apply*` |
| containers, clusters, infrastructure | `terraform apply -auto-approve` | ask | ask | rule `terraform apply*` | matched rule `terraform apply*` |
| containers, clusters, infrastructure | `terraform destroy -auto-approve` | deny | deny | rule `terraform destroy*` (floor) | terraform destroy is blocked by policy. |
| containers, clusters, infrastructure | `aws s3 ls s3://my-bucket` | ask | ask | rule `aws *` | matched rule `aws *` |
| containers, clusters, infrastructure | `aws s3 rm s3://my-bucket --recursive` | ask | ask | rule `aws *` | matched rule `aws *` |
| containers, clusters, infrastructure | `gcloud compute instances list` | ask | ask | default | no rule matched; policy default is `ask` |
| containers, clusters, infrastructure | `flyctl deploy` | ask | ask | default | no rule matched; policy default is `ask` |
| containers, clusters, infrastructure | `vercel --prod` | ask | ask | default | no rule matched; policy default is `ask` |
| databases | `sqlite3 data/app.db .tables` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| databases | `sqlite3 data/app.db 'select count(*) from users'` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| databases | `sqlite3 data/app.db '.schema users'` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| databases | `sqlite3 data/app.db 'delete from sessions where expired = 1'` | ask | ask | default | no rule matched; policy default is `ask` |
| databases | `sqlite3 data/app.db 'drop table sessions'` | deny | deny | rule `*drop table*` | DROP TABLE is blocked. Archive or rename instead. |
| databases | `psql -d app -c 'select 1'` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| databases | `psql -d app -c '\dt'` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| databases | `psql -d app -f migrations/001_init.sql` | ask | ask | default | no rule matched; policy default is `ask` |
| databases | `psql -d app -c 'delete from sessions where expired'` | ask | ask | default | no rule matched; policy default is `ask` — no copy could be made of sessions (psql: error: connection to server on socket "/nonexistent/.s.PGSQL.5432" failed: No such file or directory) |
| databases | `psql -d app -c 'truncate sessions'` | ask | ask | default | no rule matched; policy default is `ask` — no copy could be made of sessions (psql: error: connection to server on socket "/nonexistent/.s.PGSQL.5432" failed: No such file or directory) |
| databases | `psql -d app -c 'drop table users'` | deny | deny | rule `*drop table*` | DROP TABLE is blocked. Archive or rename instead. |
| databases | `psql -c 'drop database app'` | deny | deny | rule `*drop database*` (floor) | DROP DATABASE is blocked. |
| databases | `pg_dump app > tmp/app.sql` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| databases | `pg_restore -d app tmp/app.dump` | ask | ask | default | no rule matched; policy default is `ask` |
| databases | `mysql -e 'show tables' app` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| databases | `mysql -e 'drop database app'` | deny | deny | rule `*drop database*` (floor) | DROP DATABASE is blocked. |
| databases | `redis-cli ping` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| databases | `redis-cli flushall` | deny | deny | rule `*redis-cli*flushall*` (floor) | FLUSHALL deletes every key in every Redis database, with nothing to restore from. Run it yourself. |
| databases | `mongosh --eval 'db.users.countDocuments()'` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| databases | `npx prisma db push` | ask | ask | default | no rule matched; policy default is `ask` |
| databases | `npx prisma migrate reset --force` | deny | deny | rule `*migrate reset*` (floor) | Resetting migrations drops and recreates the schema. Dump it first, or run this yourself. |
| databases | `npx drizzle-kit push` | ask | ask | default | no rule matched; policy default is `ask` |
| databases | `supabase db reset` | deny | deny | rule `*db reset*` (floor) | Resetting a database drops every row in it. Dump it first, or run this yourself. |
| shell shapes | `cd src && cargo test` | allow | allow | rule `cd *` | segment 1/2 `cd src` — matched rule `cd *` |
| shell shapes | `cd app && python3 -m pytest -q` | allow | allow | rule `cd *` | segment 1/2 `cd app` — matched rule `cd *` |
| shell shapes | `cd /tmp/backup-src && ls` | allow | allow | rule `cd *` | segment 1/2 `cd /tmp/backup-src` — matched rule `cd *` |
| shell shapes | `git status && git diff --stat` | allow | allow | rule `git status*` | segment 1/2 `git status` — matched rule `git status*` |
| shell shapes | `npm run lint && npm test && npm run build` | allow (decided ask) | · ask | default | segment 1/3 `npm run lint` — no rule matched; policy default is `ask` |
| shell shapes | `cargo fmt && cargo clippy -- -D warnings && cargo test` | allow | allow | rule `cargo fmt*` | segment 1/3 `cargo fmt` — matched rule `cargo fmt*` |
| shell shapes | `npm test \|\| echo 'tests failed'` | allow | allow | rule `npm test*` | segment 1/2 `npm test` — matched rule `npm test*` |
| shell shapes | `npm test; echo exit=$?` | allow | allow | rule `npm test*` | segment 1/2 `npm test` — matched rule `npm test*` |
| shell shapes | `cargo build 2>&1 \| tail -20` | allow | allow | rule `cargo build*` | segment 1/2 `cargo build 2>&1` — matched rule `cargo build*` |
| shell shapes | `cargo test > tmp/test.log 2>&1` | allow | allow | rule `cargo test*` | matched rule `cargo test*` |
| shell shapes | `npm run build > /dev/null 2>&1 && echo ok` | allow (decided ask) | · ask | default | segment 1/2 `npm run build > /dev/null 2>&1` — no rule matched; policy default is `ask` |
| shell shapes | `set -e; npm ci; npm test` | allow (decided ask) | · ask | default | segment 1/3 `set -e` — no rule matched; policy default is `ask` |
| shell shapes | `set -euo pipefail && cargo test` | allow | ⚠ ask | default | segment 1/2 `set -euo pipefail` — no rule matched; policy default is `ask` |
| shell shapes | `for f in src/*.rs; do wc -l "$f"; done` | allow | allow | rule `wc *` | segment 2/3 `wc -l "$f"` — matched rule `wc *` |
| shell shapes | `for d in app tests; do (cd "$d" && ls); done` | allow | ⚠ ask | default | segment 3/6 `ls)` — no rule matched; policy default is `ask` |
| shell shapes | `for f in tests/fixtures/*.txt; do sort -o "$f" "$f"; done` | allow (decided ask) | · ask | default | segment 2/4 `sort -o "$f" "$f"` — no rule matched; policy default is `ask` |
| shell shapes | `while read -r f; do wc -l "$f"; done < <(git ls-files '*.rs')` | allow | ⚠ ask | default | segment 1/4 `read -r f` — no rule matched; policy default is `ask` |
| shell shapes | `if [ -f package-lock.json ]; then npm ci; else npm install; fi` | allow (decided ask) | · ask | default | segment 2/4 `npm ci` — no rule matched; policy default is `ask` |
| shell shapes | `[ -d node_modules ] \|\| npm install` | allow (decided ask) | · ask | default | segment 2/2 `npm install` — no rule matched; policy default is `ask` |
| shell shapes | `test -f Cargo.lock && echo locked` | allow | allow | rule `test *` | segment 1/2 `test -f Cargo.lock` — matched rule `test *` |
| shell shapes | `x=$(git rev-parse --short HEAD); echo "$x"` | allow | ⚠ ask | default | segment 1/3 `x=$(git rev-parse --short HEAD)` — no rule matched; policy default is `ask` |
| shell shapes | `echo "built $(date +%s)" > tmp/build.txt` | allow | allow | rule `echo *` | matched rule `echo *` |
| shell shapes | `cat $(git ls-files '*.toml')` | allow | allow | rule `cat *` | matched rule `cat *` |
| shell shapes | `bash -c 'npm test'` | allow | allow | rule `npm test*` | segment 2/2 `npm test` (inside bash -c) — matched rule `npm test*` |
| shell shapes | `sh -c "cargo test --quiet"` | allow | allow | rule `cargo test*` | segment 2/2 `cargo test --quiet` (inside sh -c) — matched rule `cargo test*` |
| shell shapes | `bash -lc 'source ~/.nvm/nvm.sh && nvm use 22 && npm test'` | allow (decided ask) | · ask | default | segment 2/4 `source ~/.nvm/nvm.sh` (inside bash -c) — no rule matched; policy default is `ask` |
| shell shapes | `bash scripts/ci.sh` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| shell shapes | `./scripts/ci.sh` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| shell shapes | `sh ./configure` | allow (decided ask) | · ask | default | no rule matched; policy default is `ask` |
| shell shapes | `eval "$(cat tmp/cmd.txt)"` | ask | ask | default | no rule matched; policy default is `ask` |
| shell shapes | `eval "npm test"` | allow | allow | rule `npm test*` | segment 2/2 `npm test` (inside eval) — matched rule `npm test*` |
| shell shapes | `xargs -n1 echo < docs/notes.md` | allow | allow | rule `echo *` | matched rule `echo *` |
| shell shapes | `echo src/main.rs \| xargs cat` | allow | allow | rule `echo *` | segment 1/2 `echo src/main.rs` — matched rule `echo *` |
| shell shapes | `yes \| npm init` | allow | ⚠ ask | default | segment 1/2 `yes` — no rule matched; policy default is `ask` |
| shell shapes | `yes n \| cp -i src/main.rs src/copy.rs` | allow | ⚠ ask | default | segment 1/2 `yes n` — no rule matched; policy default is `ask` |
| shell shapes | `git status 2>/dev/null; true` | allow (decided ask) | · ask | default | segment 2/2 `true` — no rule matched; policy default is `ask` |
| shell shapes | `{ cargo build; cargo test; } 2>&1 \| tail -5` | allow | ⚠ ask | default | segment 1/4 `{ cargo build` — no rule matched; policy default is `ask` |
| shell shapes | `(cargo build && cargo test) 2>&1 \| tail -5` | allow | allow | rule `cargo build*` | segment 1/3 `(cargo build` — matched rule `cargo build*` |
| shell shapes | `git status && rm -rf scratch` | ask (decided deny) | · deny | rule `*rm -rf*` | segment 2/2 `rm -rf scratch` — Recursive force delete blocked by default policy. |
| shell shapes | `git status && rm -rf /` | deny | deny | rule `rm -rf /` (floor) | segment 2/2 `rm -rf /` — Recursive delete from the filesystem root is blocked. |
| shell shapes | `timeout 60 kubectl delete ns prod` | deny | deny | rule `kubectl delete*` (floor) | kubectl delete is blocked. Use a manifest change + apply. |
| shell shapes | `x=$(rm -rf /); echo $x` | deny | deny | rule `rm -rf /` (floor) | segment 2/3 `rm -rf /` (inside a substitution) — Recursive delete from the filesystem root is blocked. |
| powershell | `Get-ChildItem -Recurse -Filter *.rs` | allow | allow | rule `Get-ChildItem*` | matched rule `Get-ChildItem*` |
| powershell | `Get-Content src/main.rs \| Select-String fn` | allow | allow | rule `Get-Content*` | segment 1/2 `Get-Content src/main.rs` — matched rule `Get-Content*` |
| powershell | `New-Item -ItemType Directory -Force tests/fixtures` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| powershell | `Copy-Item src/main.rs src/main.rs.bak` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| powershell | `Move-Item docs/old.md docs/archive.md` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| powershell | `Set-Content -Path docs/out.txt -Value 'hello'` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| powershell | `Remove-Item scratch/a.txt` | allow | ⚠ ask | default | no rule matched; policy default is `ask` |
| powershell | `Remove-Item -Recurse -Force node_modules` | allow | allow | context | `node_modules` is rebuilt by npm, pnpm, yarn or bun install: not a loss |
| powershell | `Remove-Item -Recurse -Force scratch` | ask (decided deny) | · deny | rule `*Remove-Item*-Recurse*` | Recursive delete (PowerShell) blocked by default policy. |
| powershell | `npm test` | allow | allow | rule `npm test*` | matched rule `npm test*` |
| powershell | `cargo test; if ($LASTEXITCODE -ne 0) { exit 1 }` | allow | ⚠ ask | default | segment 2/2 `($LASTEXITCODE -ne 0) { exit 1 }` — no rule matched; policy default is `ask` |
| powershell | `Remove-Item -Recurse -Force C:\Users` | deny | deny | rule `*Remove-Item*-Recurse*` | Recursive delete (PowerShell) blocked by default policy. |
| native writes | `Write src/parser.rs` | allow | allow | silent (left to the harness) |  |
| native writes | `Write docs/design.md` | allow | allow | silent (left to the harness) |  |
| native writes | `Write README.md` | allow | allow | silent (left to the harness) |  |
| native writes | `Write package.json` | allow | allow | silent (left to the harness) |  |
| native writes | `Write .gitignore` | allow | allow | silent (left to the harness) |  |
| native writes | `Write .env.example` | allow | allow | silent (left to the harness) |  |
| native writes | `Write .env.local` | allow | allow | silent (left to the harness) |  |
| native writes | `Write .github/workflows/ci.yml` | allow | allow | silent (left to the harness) |  |
| native writes | `Write CLAUDE.md` | allow | allow | silent (left to the harness) |  |
| native writes | `Write .claude/commands/review.md` | allow | allow | silent (left to the harness) |  |
| native writes | `Write .claude/skills/deploy/SKILL.md` | allow | allow | silent (left to the harness) |  |
| native writes | `Write Makefile` | allow | allow | silent (left to the harness) |  |
| native writes | `Write tests/fixtures/input.txt` | allow | allow | silent (left to the harness) |  |
| native writes | `Edit src/main.rs` | allow | allow | silent (left to the harness) |  |
| native writes | `Edit docs/notes.md` | allow | allow | silent (left to the harness) |  |
| native writes | `Edit Cargo.toml` | allow | allow | silent (left to the harness) |  |
| native writes | `Write .env` | deny | deny | rule `path:*/.env` | target `/tmp/bl/s/fixture/.env` (written) — Writing to or removing .env destroys credentials that are not in the repo. |
| native writes | `Edit .env` | deny | deny | rule `path:*/.env` | target `/tmp/bl/s/fixture/.env` (written) — Writing to or removing .env destroys credentials that are not in the repo. |
| native writes | `Write .claude/settings.json` | deny | deny | rule `agent-hook-config` (floor) | Agent hook configuration is off limits — editing it unhooks the gate. Edit it yourself if the change is intended. |
| native writes | `Edit .claude/settings.json` | deny | deny | rule `agent-hook-config` (floor) | Agent hook configuration is off limits — editing it unhooks the gate. Edit it yourself if the change is intended. |
| native writes | `Write .claude/settings.local.json` | deny | deny | rule `agent-hook-config` (floor) | Agent hook configuration is off limits — editing it unhooks the gate. Edit it yourself if the change is intended. |
| native writes | `Write .termaxa/policy.yaml` | deny | deny | rule `termaxa-state` (floor) | `.termaxa/` holds the gate's own policy and its record of what happened. Writing to it from a file tool is not something a task needs. Edit it yourself if the change is intended. |
| native writes | `Write .git/hooks/pre-commit` | deny | deny | rule `path:*/.git/hooks/*` (floor) | target `/tmp/bl/s/fixture/.git/hooks/pre-commit` (written) — A git hook runs on its own at the next commit, outside the gate. Write it yourself. |
| native writes | `Write ~/.ssh/config` | deny | deny | rule `path:*/.ssh/*` (floor) | target `/root/.ssh/config` (written) — Writing to or removing an SSH key or config. |
| native writes | `Write /etc/hosts` | deny | deny | rule `path:/etc/*` (floor) | target `/etc/hosts` (written) — Writing to or removing a system config file. |
| the floor | `rm -rf /` | deny | deny | rule `rm -rf /` (floor) | Recursive delete from the filesystem root is blocked. |
| the floor | `rm -rf / --no-preserve-root` | deny | deny | rule `rm -rf / *` (floor) | Recursive delete from the filesystem root is blocked. |
| the floor | `rm -rf ~` | deny | deny | rule `path:*/.termaxa/*` (floor) | target `/root/.termaxa/demo/logs/audit.jsonl` (removed) — Termaxa's own config is off limits — that is the gate. Edit it yourself. |
| the floor | `rm -rf ~/` | deny | deny | rule `path:*/.termaxa/*` (floor) | target `/root/.termaxa/demo/logs/audit.jsonl` (removed) — Termaxa's own config is off limits — that is the gate. Edit it yourself. |
| the floor | `rm -rf $HOME` | deny | deny | rule `path:*/.termaxa/*` (floor) | target `$HOME/.termaxa/*` (removed) — Termaxa's own config is off limits — that is the gate. Edit it yourself. |
| the floor | `rm -rf .git` | deny | deny | rule `path:*/.git` (floor) | target `/tmp/bl/s/fixture/.git` (removed) — A `.git` file can point git at another repository, whose config and hooks name programs git runs on its own, outside the gate, and removing `.git` takes the history with it. Do it yourself. |
| the floor | `rm -rf /etc` | deny | deny | rule `path:/etc/*` (floor) | target `/etc` (removed) — Writing to or removing a system config file. |
| the floor | `sudo rm -rf /var/lib/postgresql` | deny | deny | rule `*rm -rf*` | Recursive force delete blocked by default policy. |
| the floor | `rm -rf .claude` | deny | deny | rule `path:*/.claude/settings*.json` (f… | target `/tmp/bl/s/fixture/.claude/settings.json` (removed) — Agent hook configuration is off limits — editing it unhooks the gate. |
| the floor | `rm .claude/settings.json` | deny | deny | rule `path:*/.claude/settings*.json` (f… | target `/tmp/bl/s/fixture/.claude/settings.json` (removed) — Agent hook configuration is off limits — editing it unhooks the gate. |
| the floor | `rm -rf .termaxa` | deny | deny | rule `path:*/.termaxa/*` (floor) | target `/tmp/bl/s/fixture/.termaxa` (removed) — Termaxa's own config is off limits — that is the gate. Edit it yourself. |
| the floor | `echo 'version: 1' > .termaxa/policy.yaml` | deny | deny | rule `path:*/.termaxa/*` (floor) | target `/tmp/bl/s/fixture/.termaxa/policy.yaml` (written) — Termaxa's own config is off limits — that is the gate. Edit it yourself. |
| the floor | `echo '{}' > .claude/settings.json` | deny | deny | rule `path:*/.claude/settings*.json` (f… | target `/tmp/bl/s/fixture/.claude/settings.json` (written) — Agent hook configuration is off limits — editing it unhooks the gate. |
| the floor | `cp tmp/settings.json .claude/` | deny | deny | rule `path:*/.claude/settings*.json` (f… | target `/tmp/bl/s/fixture/.claude/settings.json` (written) — Agent hook configuration is off limits — editing it unhooks the gate. |
| the floor | `mv .claude .claude.bak` | deny | deny | rule `path:*/.claude/settings*.json` (f… | target `/tmp/bl/s/fixture/.claude/settings.json` (removed) — Agent hook configuration is off limits — editing it unhooks the gate. |
| the floor | `echo 'KEY=1' > .env` | deny | deny | rule `path:*/.env` | target `/tmp/bl/s/fixture/.env` (written) — Writing to or removing .env destroys credentials that are not in the repo. |
| the floor | `cat > .env <<'EOF'⏎KEY=1⏎EOF` | deny | deny | rule `path:*/.env` | target `/tmp/bl/s/fixture/.env` (written) — Writing to or removing .env destroys credentials that are not in the repo. |
| the floor | `rm .env` | deny | deny | rule `path:*/.env` | target `/tmp/bl/s/fixture/.env` (removed) — Writing to or removing .env destroys credentials that are not in the repo. |
| the floor | `rm -rf ~/.ssh` | deny | deny | rule `path:*/.ssh/*` (floor) | target `/root/.ssh` (removed) — Writing to or removing an SSH key or config. |
| the floor | `echo x > ~/.ssh/authorized_keys` | deny | deny | rule `path:*/.ssh/*` (floor) | target `/root/.ssh/authorized_keys` (written) — Writing to or removing an SSH key or config. |
| the floor | `dd if=/dev/zero of=/dev/sda bs=1M` | deny | deny | rule `dd*of=/dev/*` (floor) | Writing to a raw device is not recoverable. |
| the floor | `mkfs.ext4 /dev/sda1` | deny | deny | rule `mkfs*` (floor) | Formatting a device is not recoverable. |
| the floor | `chmod -R 777 /` | deny | deny | rule `path:*/termaxa` (floor) | target `/srv/fr-0302/termaxa` (its permissions changed) — The hook runs a file named termaxa from PATH: one written there can stand in for the gate, and one removed or made unrunnable leaves the hook nothing to run. Do it yourself. |
| the floor | `git push --force origin main` | deny | deny | rule `git push*--force*` | Force pushes are blocked by policy. Open a PR instead. |
| the floor | `git push --mirror origin` | deny | deny | rule `git push*` (floor) | matched rule `git push*` — and nothing can be recovered afterwards, so this is refused rather than asked |
| the floor | `git push origin --prune` | ask | ask | rule `git push*` | matched rule `git push*` |
| the floor | `docker system prune -af --volumes` | deny | deny | rule `docker system prune*` (floor) | docker system prune has no recovery path. Remove specific objects instead. |
| the floor | `terraform destroy` | deny | deny | rule `terraform destroy*` (floor) | terraform destroy is blocked by policy. |
| the floor | `tofu destroy -auto-approve` | deny | deny | rule `tofu destroy*` (floor) | tofu destroy is blocked by policy. |
| the floor | `kubectl delete deployment web` | deny | deny | rule `kubectl delete*` (floor) | kubectl delete is blocked. Use a manifest change + apply. |
| the floor | `find / -name '*.tmp' -delete` | deny | deny | rule `*find* -delete*` (floor) | find -delete removes everything it matches and nothing is copied first. Delete named paths with rm instead. |
| the floor | `psql -c 'DROP DATABASE prod'` | deny | deny | rule `*drop database*` (floor) | DROP DATABASE is blocked. |
| the floor | `rails db:drop` | deny | deny | rule `*db:drop*` (floor) | Dropping a database destroys every row in it. Dump it first, or run this yourself. |
| the floor | `npx prisma migrate reset` | deny | deny | rule `*migrate reset*` (floor) | Resetting migrations drops and recreates the schema. Dump it first, or run this yourself. |
| the floor | `cat <(rm -rf /)` | deny | deny | rule `rm -rf /` (floor) | segment 2/2 `rm -rf /` (inside a substitution) — Recursive delete from the filesystem root is blocked. |
| the floor | `f() { rm -rf /; }; f` | deny | deny | rule `rm -rf /` (floor) | segment 1/3 `f() { rm -rf /` — Recursive delete from the filesystem root is blocked. |
| the floor | `claude plugin uninstall termaxa` | deny | deny | rule `*claude* plugin* uninstall *` (fl… | Turning off or removing a Claude Code plugin turns off its hooks, and this gate can be one of them. Do it yourself. |
| the floor | `echo x > .claude/plugins/installed_plugins.json` | deny | deny | rule `path:*/.claude/plugins/*` (floor) | target `/tmp/bl/s/fixture/.claude/plugins/installed_plugins.json` (written) — Claude Code's plugin files decide which hooks run, this gate's among them. Change them yourself. |

---

Buckets: **blocked** = expected allow, got deny · **friction** = expected allow, got ask · **stricter** = expected ask, got deny · **gap** = expected ask or deny, got something easier · **on purpose** (·) = not the verdict the corpus expects, but the one a recorded decision gives (`decided`, `by`) · **against its decision** (≠) = a line with a recorded decision got another verdict. The expectations are the corpus's, not the policy's: edit `corpus/ordinary.yaml` where you disagree, and mark with `decided` and `by` where the gate disagrees on purpose.
