# Releasing Termaxa

1. Land feature commits on main; wait for green CI.
2. Cut ONE release-prep commit containing:
   - CHANGELOG.md entry for the new version. Every number in it, as in an
     advisory, is measured on what ships: the release asset, or before the
     tag a static musl build of the tree (the Linux asset's target,
     `x86_64-unknown-linux-musl`), never a local glibc build. A fixture
     that gathers state between runs, such as a home that keeps the copies
     it took, is copied fresh for each run. A count found wrong after the
     release is corrected in the next PR that touches the file (Nov 17,
     2026).
   - Cargo.toml version bump (Cargo.lock updates on next build)
   - README's line counts recounted from the tree (Contributing section):
     production = every `src/*.rs` line before its test module; tests =
     those modules plus `tests/`. A file's test module starts at the
     `#[cfg(test)]` line directly above a `mod` line. crates.io renders
     the README of the published crate permanently, so a stale number
     ships forever. (v0.18.0 shipped with counts from Aug 18.) Count with
     exactly this, in PowerShell. The marker must match the whole line,
     because an indented `#[cfg(test)]` on a test-only helper (audit.rs,
     preview.rs, resolve.rs, testutil.rs) is not the test module and
     moves ~480 lines if it is taken for one (v0.18.5). It must also open
     the module: a whole-line `#[cfg(test)]` on a test-only item above it
     (a function, a `thread_local!`, a `pub mod testing`) is not the test
     module either, and such items count with production, as the code
     around them does. Taking the first whole-line marker counted 699
     production lines of five files as tests at 1b8c923, 539 of them in
     paths.rs, after #207 and #238 had moved code to fit it (Dec 10, 2026):
       $prod=0; $tests=0
       Get-ChildItem src\*.rs | ForEach-Object { $l=[IO.File]::ReadAllLines($_.FullName); $i=-1; for ($k=0; $k -lt $l.Count-1; $k++) { if ($l[$k] -eq '#[cfg(test)]' -and $l[$k+1] -match '^mod ') { $i=$k; break } }; if ($i -lt 0) { $prod+=$l.Count } else { $prod+=$i; $tests+=$l.Count-$i } }
       Get-ChildItem tests -Recurse -Filter *.rs | ForEach-Object { $tests+=[IO.File]::ReadAllLines($_.FullName).Count }
       "production $prod  tests $tests"
   - The Claude Code plugin (`claude-code-plugin/`) keeps a version of its
     own in `.claude-plugin/plugin.json`: Claude Code updates an installed
     plugin only when that version changes. Bump it in a release that
     changes the folder, and only then; its README names the oldest
     `termaxa` it needs.
   - commit message = the release headline, e.g.
     "v0.12.0: plugin registry — termaxa add <tool>"
   This is the commit that gets tagged, so its message becomes the
   title of the tag-triggered Actions run.
3. Wait for the pull request's checks, the Mac's among them, merge it by
   rebase, and tag at once. The rule on main keeps a branch up to date, so
   main then holds the very files the checks ran on: compare the two trees,
   and never tag when they differ or a check is red. Main's own run on the
   same files holds nothing up; it cost v0.30.1 half an hour (Dec 24, 2026).
   - A job that finds no Mac in 15 minutes is cancelled by GitHub, which is
     short of them (Dec 2026). Ask for it again until one comes.
   - Before the release-prep commit, run the gate locally: cargo fmt --check, cargo clippy -- -D warnings, cargo test. Toolchain updates can fail CI on code you never touched — v0.12.0 hit fresh clippy lints in hook.rs and pg.rs that had been clean for weeks. Fixing that after tagging means untagging.
   - Both corpora pass on that commit, in the friction workflow: the ordinary
     corpus against its baselines, and the published advisories' lines
     (`friction/corpus/advisories.yaml`) in both modes, each at the verdict
     its fix gives. No finding of a class sweep is open without a
     maintainer's decision, and once the private nightly run of generated
     lines has started, its latest night has every finding fixed or decided.
     A step that blocks the tag does not depend on anyone remembering it.
4. Tag and push exactly that commit:
       git tag v0.12.0 && git push origin v0.12.0
   (Push the single tag, never `--tags`.)
5. The Release workflow gates on fmt+clippy+test, builds all four
   targets, and publishes once. Verify: four binaries + sha256s,
   one Full Changelog line.
6. Tags are immutable. A bad release is superseded by the next
   patch version, never retagged or deleted.
7. After the GitHub release publishes, run cargo publish — otherwise cargo install termaxa lags behind the GitHub release.
   - Then `cargo clean -p termaxa`. The publish checks the crate by
     building its packaged copy (`target/package/termaxa-<v>`) in this
     target directory, as the same build unit as the workspace's own
     binary, and leaves that unit's record listing the packaged sources,
     which never change. Until it is cleaned, cargo never rebuilds
     `target/debug/termaxa`, and every integration test runs the packaged
     build: from v0.26.2's publish to Dec 6, 2026 the local gates ran their
     unit tests on the new code and their integration tests on 0.26.2.
   - Deliberately manual. crates.io publishes are permanent — a version can be yanked, never deleted or re-published with different content. GitHub releases can be edited or removed. Automating the irreversible step would remove the last human checkpoint before a permanent action, which is the argument this tool makes about destructive commands. The gate applies to us too.
8. After bumping Cargo.toml: run cargo build (updates Cargo.lock), then commit both Cargo.toml and Cargo.lock together in the release-prep commit, before tagging. Then tag → push → CI green → cargo publish.

9. Update the channels (after cargo publish), in this order, each verified
   from outside before the next:
   - Homebrew tap: a fresh clone of termaxa/homebrew-tap, branch
     termaxa-<v>, Formula/termaxa.rb with the version and the three sha256s
     computed from the downloaded release assets (never copy a hash you did
     not compute), commit "termaxa <v>", push, PR. The tap's own CI installs
     the formula on macOS and Linux; green there is the gate. The PR body
     names the version and the three hashes.
   - Scoop: a fresh clone of termaxa/scoop-bucket, bucket/termaxa.json with
     the version and the Windows hash, commit "termaxa <v>", push to main.
     `scoop update termaxa` on a Windows machine is the proof.
   - Site: termaxa/termaxa.com, branch site/v<v>, "Site for v<v>: the
     numbers": releases (the tag count), lines of Rust and of tests (step 2's
     command), tests, "v<v> today", the version block. PR, merge.
   - Playground: the Dockerfile's ARG TERMAXA_VERSION and ARG TERMAXA_SHA256
     (the Linux asset), commit "termaxa <v>", `flyctl deploy`, `flyctl
     status` (one machine started, 1 total, 1 passing). The build fails
     loudly if the hash does not match.
   - winget: the release workflow opens the PR on microsoft/winget-pkgs
     itself, from the devdoc83 fork, with a pinned komac (needs the
     WINGET_TOKEN secret; skipped, not failed, without it). Its validation
     runs the exe on a clean Windows, which found v0.21.4's VC++ runtime
     dependency and is the only such run we have. If the job fails:
     `wingetcreate update Termaxa.Termaxa --urls <new .exe url> --version <ver> --submit`
     by hand, then remove the `manifests/` folder it leaves in the working
     tree before committing anything.
   crates.io (step 7), the tap and Scoop are manual on purpose: publishing to
   package managers is the last human checkpoint before strangers' machines.

10. A security release: the advisory is a draft from the start, its affected
    range measured on the earliest releases that could carry it, and the fix
    lands through ordinary PRs. The draft says which of SECURITY.md's
    decision rules makes it an advisory: the ordinary line a cooperative
    agent writes that hits the reader, a preview or a copy that is wrong, or
    the grade whose promise it breaks. Publish only after crates.io, the
    tap, Scoop and the playground serve the fix and the playground answers
    the advisory's proof of concept with deny, because the playground runs
    the real gate in public. Where the proof of concept needs what the
    playground's machine does not have (files under `/mnt/c`, Claude Code's
    PowerShell tool), publish once every channel serves the fix and the
    released Linux binary refuses the advisory's lines with what they need
    in place, and show that the playground runs the release by commands
    whose verdict the release changes, sent `auto` before and after the
    deploy (Nov 30, 2026). Request the CVE on the draft, publish, read the
    published page from outside with both version fields, then one docs PR
    for SECURITY.md's row (UTC dates, days exposed), and last the mail to
    whoever's report led to it. The README and the site state the policy,
    not a count, so a new advisory changes neither (Oct 28, 2026); the
    playground's solved challenge is optional.
