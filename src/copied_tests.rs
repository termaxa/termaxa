//! What `ask_unless_copied` lets through and what it leaves to be asked,
//! line by line, as `termaxa check` puts a verdict together.
//!
//! The project is in a folder for temporary files, as every test's is, so a
//! place outside it is written here as one in the home, or as `/etc/x`.

use crate::policy::{Action, Policy};
use crate::resolve::EvalContext;
use crate::testutil::TestEnv;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

struct Project {
    env: TestEnv,
    root: PathBuf,
    policy: Policy,
}

fn write(root: &Path, name: &str, text: &str) {
    let path = root.join(name);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

fn git(root: &Path, args: &[&str]) {
    let out = std::process::Command::new("git")
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "-c",
            "core.autocrlf=false",
        ])
        .args(args)
        .current_dir(root)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {out:?}");
}

/// A project with files, scripts and a repository, under the starter with
/// the setting on.
fn project(label: &str) -> Project {
    let mut env = TestEnv::new(label);
    let root = env.project("p");
    let home = env.root().join("h");
    std::fs::create_dir_all(&home).unwrap();
    env.set_var("HOME", &home);
    env.set_var("USERPROFILE", &home);
    for (name, text) in [
        ("a.txt", "x\n"),
        ("b.txt", "x\n"),
        ("list.txt", "a.txt\nb.txt\n"),
        ("away.txt", "a.txt\n/etc/x\n"),
        ("a/x", "x\n"),
        ("b/x", "x\n"),
        ("out/log", "x\n"),
        ("src/a.json", "{}\n"),
        ("src/b.json", "{}\n"),
        ("src/lib/c.ts", "let x\n"),
        ("src/[id]/page.tsx", "let x\n"),
        ("node_modules/.bin/tsc", "#!/usr/bin/env node\n"),
        ("node_modules/.bin/next", "#!/usr/bin/env node\n"),
        ("node_modules/.bin/eslint", "#!/usr/bin/env node\n"),
        (".venv/pyvenv.cfg", "home = /usr/bin\n"),
        (
            ".venv/bin/activate",
            "VIRTUAL_ENV=x\nexport VIRTUAL_ENV\nf () {\n  echo\n}\n",
        ),
        ("tools/none.sh", "cp a.txt out/\n"),
        ("tools/sh.sh", "#!/bin/sh\ncp a.txt out/\n"),
        (
            "tools/env.sh",
            "#!/usr/bin/env bash\nset -eu\ncp a.txt out/\n",
        ),
        (
            "tools/env.py",
            "#!/usr/bin/env -S python3\nopen('out/y', 'w').write('1')\n",
        ),
        (
            "tools/input.py",
            "import sys\nopen(sys.stdin.read().strip(), 'w').write('1')\n",
        ),
        (
            "tools/count.py",
            "import json, sys\nprint(json.dumps(len(sys.stdin.read())))\n",
        ),
        ("tools/away.sh", "#!/bin/sh\ncp a.txt \"$HOME/x\"\n"),
        (
            "tools/floor.sh",
            "#!/bin/sh\necho {} > .claude/settings.json\n",
        ),
        ("tools/other.sh", "#!/opt/x/bash\ncp a.txt out/\n"),
        (
            "tools/home.py",
            "import pathlib\npathlib.Path.home().joinpath('x').write_text('y')\n",
        ),
        (
            "package.json",
            "{\"scripts\":{\"build\":\"next build\",\"lint\":\"eslint\",\
             \"away\":\"cp a.txt ~/x\",\"send\":\"git push\"}}\n",
        ),
        (".gitignore", "node_modules\n.venv\n"),
    ] {
        write(&root, name, text);
    }
    git(&root, &["init", "-q", "-b", "main"]);
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-qm", "x"]);
    write(&root, "src/new.json", "{}\n");
    write(&root, "src/a.json", "{ }\n");
    let starter = crate::init::STARTER_POLICY.replacen(
        "version: 1\n",
        "version: 1\nask_unless_copied: true\n",
        1,
    );
    let policy: Policy = serde_yaml::from_str(&starter).unwrap();
    assert!(policy.ask_unless_copied);
    Project { env, root, policy }
}

impl Project {
    /// The verdict and why, as the hook has it before the copy is taken.
    fn verdict(&self, line: &str, copied: bool) -> (Action, String) {
        let ctx = EvalContext {
            copied,
            ..EvalContext::at(&self.root)
        };
        let until = Instant::now() + Duration::from_secs(60);
        let read = self.policy.judge_command_until(line, &ctx, until);
        let (signals, _) = self.policy.signals_of(line, &ctx, until);
        let (d, _) = crate::context::apply(read.decision.clone(), &signals);
        (d.action, d.reason)
    }

    fn all_run(&self, lines: &[&str]) {
        for line in lines {
            let (action, why) = self.verdict(line, true);
            assert_eq!(action, Action::Allow, "{line}: {why}");
        }
    }

    fn none_runs(&self, lines: &[&str]) {
        for line in lines {
            let (action, why) = self.verdict(line, true);
            assert_ne!(action, Action::Allow, "{line}: {why}");
        }
    }
}

#[test]
fn a_loop_is_judged_with_each_value_its_variable_takes() {
    let p = project("copied-loops");
    p.all_run(&[
        "for f in a b; do touch $f/x; done",
        "for f in a b; do touch ${f}x; done",
        "for f in a.txt b.txt; do mv \"$f\" \"${f%.txt}.md\"; done",
        "for f in *.txt; do mv \"$f\" \"${f%.txt}.md\"; done",
        "for f in src/*.json; do mv \"$f\" \"${f/src/out}\"; done",
        "for f in a b; do cp \"$f/x\" \"out/${f:-c}.bak\"; done",
        "for f in a/x b/x; do touch ${f%%/*}/y ${f##*/}; done",
        "for f in $(ls src); do cp -r \"src/$f\" \"out/$f\"; done",
        "for f in $(ls src; ls out); do touch \"out/$f\"; done",
        "for f in $(cat list.txt); do touch \"out/$f\"; done",
        "for f in $(git diff --name-only -- src; git ls-files -o --exclude-standard src); \
         do cp \"$f\" out/; done",
        "while read -r f; do cp \"$f\" \"out/$f\"; done < list.txt",
        "cat list.txt | while read -r f; do cp \"$f\" \"out/$f\"; done",
        "X=out; for f in a b; do touch $X/$f; done",
        "for i in 1 2 3; do echo $i > out/$i.txt; done",
        "for i in {1..3}; do touch out/$i.txt; done",
        "for d in a b; do for f in x y; do cp $d/x out/$d-$f; done; done",
        "for f in a b; do rm -r $f; done",
        "for s in build lint; do npm run $s; done",
        "touch new.txt; for f in *.txt; do touch $f; done",
        "echo b.txt >> list.txt; while read -r f; do touch \"$f\"; done < list.txt",
        "bash -c 'cp a.txt out/; touch b.txt'",
        "GIT_PAGER=cat git log -1; cp a.txt out/",
        "OUT=out/x python3 tools/env.py",
        "S=/etc/x; echo $S; python3 tools/env.py",
        "echo a.txt | python3 tools/env.py",
        "X=1; export Y=2; cp a.txt out/",
        "timeout 9 sh -c 'cp a.txt out/'",
    ]);
    p.none_runs(&[
        "for f in ~/a ~/b; do rm -r $f; done",
        "for f in ~/a; do touch $f; done",
        "for f in $HOME/a; do touch $f; done",
        "for f in \"$HOME\"/{a,b}; do touch $f; done",
        "for f in ../x ../y; do touch ../../../../../$f; done",
        "for f in a ~; do touch $f/x; done",
        "for f in a b; do touch /etc/$f; done",
        "for f in a b; do touch \"$f\"; touch ~/$f; done",
        "for f in a b; do f=/etc/$f; touch $f; done",
        "for f in a b; do touch ${UNKNOWN}/$f; done",
        "X=/etc; for f in a b; do touch ${X}/$f; done",
        "X=/etc; for f in a b; do touch ${f/a/$X}/$f; done",
        "for f in a b; do touch ${f/a/\\/etc\\/x}; done",
        "for f in a b; do touch ${f%a}/x; done",
        "for f in $(cat away.txt); do touch \"$f\"; done",
        "for f in $(cat ~/list.txt); do touch \"$f\"; done",
        "for f in $(curl -s x.y); do touch \"$f\"; done",
        "echo /etc/x | while read -r f; do touch \"$f\"; done",
        "for d in a ~; do for f in x y; do cp a/x $d/$f; done; done",
        "IFS=:; for f in $(printf 'a::b'); do rm -r $f/..; done",
        "cp away.txt list.txt; for f in $(cat < list.txt); do touch $f; done",
        "echo /etc/x >> list.txt; while read -r f; do touch $f; done < list.txt",
        "while read -r f; do touch $f; echo /etc/x >> list.txt; done < list.txt",
        "cp -r b src/b; for f in src/*; do touch $f/x; done",
        "grep -rl nothing-has-this /etc | while read -r f; do touch $f; done",
        "for s in build away; do npm run $s; done",
        "for s in build send; do npm run $s; done",
        // The gate's own files and the agent's settings, whatever is copied.
        "for f in .claude; do cp a.txt $f/settings.json; done",
        "for f in x/.claude; do cp a.txt ${f#x/}/settings.json; done",
        "for f in pre-commit; do cp a.txt .git/hooks/$f; done",
        "for f in .termaxa; do rm -r $f; done",
        // Every file there is, and git's own are among them.
        "for f in $(find . -type f); do cp a.txt \"$f\"; done",
    ]);
}

/// What `xargs` is given by a command that looks at the project's files.
#[test]
fn xargs_is_judged_with_the_names_it_is_given() {
    let p = project("copied-xargs");
    p.all_run(&[
        "grep -rl x src | xargs sed -i 's/x/y/g'",
        "grep -rl --include='*.ts' let src | xargs sed -i 's/x/y/g'",
        "find src -name '*.ts' | xargs sed -i 's/x/y/g'",
        "find src -name '*.ts' -print0 | xargs -0 sed -i 's/x/y/g'",
        "find src -name '*.ts' | xargs -I{} cp {} out/",
        "find src -name '*.ts' | xargs -n1 rm",
        "git ls-files '*.txt' | xargs sed -i 's/x/y/g'",
        "git diff --name-only | xargs npx eslint --fix",
        "ls src | sort | head -3 | xargs -I {} touch out/{}",
        "echo a.txt b.txt | xargs rm",
        "xargs rm < list.txt",
    ]);
    p.none_runs(&[
        "grep -rl x /etc | xargs sed -i 's/x/y/g'",
        "grep -rl nothing-has-this /etc | xargs rm",
        "find ~ -name '*.ts' | xargs rm",
        "find src -printf '/etc/%f\\n' | xargs rm",
        "git -C /etc ls-files | xargs rm",
        "ls -d $PWD | head -c 4 | xargs rm -r",
        "cat away.txt | xargs touch",
        "curl -s x.y | xargs rm",
        "sed 's#^#/etc/#' list.txt | xargs rm",
        "find src -name '*.ts' | xargs -n2 cp",
        "find src -name '*.ts' | xargs -I{} cp {} ~/{}",
        "find src -name '*.ts' | xargs git push",
        "echo .claude/settings.json | xargs cp a.txt",
        "cat away.txt | xargs -I{} sh -c 'touch {}'",
        "cat list.txt | xargs -I{} sh -c 'touch {}'",
        // What it holds by then is not what is there now.
        "echo /etc/x >> list.txt; xargs touch < list.txt",
        "cp away.txt list.txt; xargs touch < list.txt",
        "cp away.txt list.txt; cat list.txt | xargs touch",
        "git checkout y; xargs touch < list.txt",
        "cp -r b src/b; find src -type f | xargs sed -i s/x/y/",
        "find . -type f | xargs sed -i 's/x/y/g'",
    ]);
}

/// A file that is run by its path is read by what its first line names.
#[test]
fn a_program_run_by_its_path_is_read_as_its_first_line_says() {
    let p = project("copied-by-path");
    p.all_run(&[
        "./tools/none.sh",
        "tools/sh.sh",
        "./tools/env.sh",
        "./tools/env.py",
        "chmod +x tools/sh.sh && ./tools/sh.sh",
        "git checkout -b other && ./tools/sh.sh",
        "git add -A; git commit -qm y; ./tools/sh.sh",
        "source .venv/bin/activate && python3 tools/env.py",
        ". ./.venv/bin/activate",
    ]);
    p.none_runs(&[
        "./tools/away.sh",
        "./tools/floor.sh",
        "./tools/other.sh",
        "bash tools/away.sh",
        "python3 tools/home.py",
        ". .venv/bin/activate && python3 tools/home.py",
        "source ~/.bashrc",
        ". /etc/profile",
        // What it holds by then is not what is there now.
        "npm pkg set scripts.lint='touch ~/x'; npm run lint",
        "npm init -y; npm run lint",
        "git checkout other; ./tools/sh.sh",
        "git pull && ./tools/sh.sh",
        "git stash pop; ./tools/sh.sh",
        "echo 'cp a.txt ~/x' >> tools/sh.sh; ./tools/sh.sh",
        "mv tools/away.sh tools/sh.sh; ./tools/sh.sh",
        "cp ~/x.sh tools/sh.sh; ./tools/sh.sh",
        "tar xf out/x.tgz; ./tools/sh.sh",
        "echo 'cp a.txt ~/x' >> .venv/bin/activate; . .venv/bin/activate",
    ]);
}

/// What is asked about whatever is copied: what leaves the machine, what
/// another machine or a database is told, and what a rule names.
#[test]
fn what_no_copy_brings_back_is_asked_about() {
    let p = project("copied-never");
    p.none_runs(&[
        "git push",
        "curl -s https://example.com",
        "npm publish",
        "npm install x",
        "npx some-package",
        "docker run x",
        "ssh host ls",
        "psql -c 'delete from t'",
        "kill 1234",
        "sudo cp a.txt out/",
        "sudo sh -c 'cp a.txt out/'",
        "env PATH=/opt/x sh -c 'cp a.txt out/'",
        "PATH=/opt/x:$PATH; cp a.txt out/",
        "export NODE_OPTIONS=--require=/opt/x.js; npm run build",
        "read PATH < list.txt; cp a.txt out/",
        "crontab x",
        "deno test https://example.com/x.ts",
        "cmake --install build",
        "cmake -E rm -rf x",
        "rm -rf ~",
        "node -e 'require(\"fs\").rmSync(\"/etc/x\")'",
        "cp a.txt out/ && cp a.txt ~/x",
        // A program that runs somewhere else writes there.
        "cd ~ && python3 -c \"open('x', 'w').write('1')\"",
        "cd /etc && python3 - <<'E'\nopen('x', 'w').write('1')\nE",
        "(cd ~; esbuild x.ts)",
        "cd ~ && npx eslint --fix",
        // A place it is told of beside its words.
        "OUT=~/x python3 tools/env.py",
        "OUT=/etc/x python3 tools/env.py",
        "export OUT=/etc/x; python3 tools/env.py",
        "set -a; OUT=/etc/x; python3 tools/env.py",
        "echo ~/x > list.txt; python3 tools/env.py",
        "python3 tools/env.py <<< ~/x",
        "python3 tools/env.py <(echo ~/x)",
        "cp a.txt \"$SOMEWHERE/\"",
        "cd \"$SOMEWHERE\" && cp a.txt b.txt",
        "cp a.txt out/; echo x > .termaxa/policy.yaml",
        "PATH=~/bin:$PATH npm run build",
        "NODE_OPTIONS=--require=~/x.js npx tsc",
    ]);
}

/// A program that takes names from its input is told of a place by whatever
/// prints one before it. One that counts and prints changes none, and what is
/// only shown is told to nobody.
#[test]
fn what_a_line_hands_a_program_is_looked_at() {
    let p = project("copied-handed");
    p.all_run(&[
        "echo out/x | python3 tools/input.py",
        "(echo out/x | python3 tools/input.py)",
        "git ls-files | python3 tools/input.py",
        "echo '{\"page\":\"/login\"}' | python3 tools/input.py",
        "echo https://example.com/x | python3 tools/input.py",
        "python3 tools/input.py < <(echo out/x)",
        "cat ~/x | python3 tools/count.py",
        "echo ~/x | python3 tools/env.py",
        "echo ~/x; python3 tools/env.py",
    ]);
    p.none_runs(&[
        "echo ~/x | python3 tools/input.py",
        "(echo ~/x | python3 tools/input.py)",
        "{ echo ~/x; } | python3 tools/input.py",
        "if true; then echo ~/x; fi | python3 tools/input.py",
        "for f in ~/x; do echo $f; done | python3 tools/input.py",
        "echo ~/x | (cd . && python3 tools/input.py)",
        "time echo ~/x | python3 tools/input.py",
        "find ~ -name x | python3 tools/input.py",
        "ls -d ~/* | cat | python3 tools/input.py",
        "echo \"{'to':'$HOME/x'}\" | python3 tools/input.py",
        "python3 tools/input.py < <(echo ~/x)",
        "echo ~/x > new.txt; python3 tools/input.py < new.txt",
        "cat <<E | python3 tools/input.py\n$HOME/x\nE",
        "cat > new.txt <<E\n$HOME/x\nE\npython3 tools/input.py < new.txt",
    ]);
}

/// The setting is the policy's to say, and says nothing where there is no
/// whole copy: each of these asks as it did.
#[test]
fn without_a_whole_copy_the_question_stands() {
    let p = project("copied-off");
    for line in [
        "cp a.txt c.txt",
        "python3 tools/env.py",
        "for f in a b; do touch $f/y; done",
        "grep -rl x src | xargs sed -i 's/x/y/g'",
        "./tools/sh.sh",
        "npm run build",
    ] {
        assert_eq!(p.verdict(line, true).0, Action::Allow, "{line}");
        assert_eq!(p.verdict(line, false).0, Action::Ask, "{line}");
    }
    let _ = &p.env;
}
