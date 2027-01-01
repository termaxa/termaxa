# The whole project, copied first

```yaml
# .termaxa/policy.yaml
project_copy: true
```

With this line, Termaxa copies the project in front of every command that is let through and does more than read, and `termaxa rollback` puts it back. It changes no verdict and asks nothing. It is off unless the policy turns it on, and works on Linux, macOS and Windows.

A command already gets a copy of what the gate can tell it loses: the files an `rm` names, the changes a `git checkout` discards. What a script deletes, or `make clean`, or a line of Python, is not in the command's text. A copy of the project has it.

## Turning it on

Add the line, then accept the policy, as after any change to it:

```bash
termaxa accept
termaxa project-copy     # makes one now, and says what is in it
```

`termaxa doctor` says how the copies stand, `termaxa log` names the copy made in front of each command, and `termaxa report` adds them up: how many commands had a whole one, why the others had not, how long they waited, and how many questions were about files that were all in one.

## Asking less, because there is one

```yaml
# .termaxa/policy.yaml
ask_unless_copied: true
```

This line turns the copy on and takes one question away: the one `default: ask` asks about a command that no rule names. If all the command can change is in the project, or in a folder for temporary files, it runs, with the copy made in front of it. If that copy is not whole, the question is asked after all, and says why. The question is Termaxa's: an agent that asks for itself, as Claude Code does unless you have switched that off, goes on asking.

These run without a question then:

- commands that change the files they name: `cp`, `mv`, `rm`, `mkdir`, `touch`, `chmod`, `ln`, `sed -i`, `rsync` between folders, `git` in this repository;
- the same in a loop or behind `xargs`, where every name they are given can be worked out;
- the tools a project is built, checked and tested with, by their names (`next build`, `tsc`, `eslint`, `vitest`, `cargo`, `go`, `pytest`, `gradle` and the others the gate knows), and what the project was built into;
- a Python program, once it has been read: it takes in no module that starts programs or opens connections, and names no place outside the project.

These are asked about, or refused, as before:

- everything a rule says: with the starter `git push` and `curl` ask, and `rm -rf` is refused;
- whatever leaves the project: a file in your home directory, a running process, another machine, a database, a package that would be installed;
- a command Termaxa cannot read to the end, and one it does not know.

`termaxa log` shows such a command with the id of its copy, and `termaxa report` says how many questions were not asked.

What it rests on is worth knowing before you turn it on. A test suite, a build or a program of your own can do anything your account can, and reading its text is no proof of what it does: a path put together from pieces can lead anywhere. With this line nobody is asked about those programs any more. The copy brings back the project, and nothing outside it.

## Putting one back

```console
$ termaxa rollback p-1798140723127
copy     : p-1798140723127 2026-12-24T19:32:03Z
made     : before `make clean`
project  : /home/dev/app
differs  : 43
  gone     .env
  changed  data/dev.db
  gone     src  and the 40 in it
stays    : new since then: notes.md
left out : node_modules
The project as it is now is copied first. Put these back? [y/N]
```

- What is gone comes back, what changed is as it was, and what came since stays. The one thing that goes is a folder that stands where something else was, with what is in it. That is named before you answer.
- `termaxa rollback p-… src/app.ts docs` puts back only those files and folders. If a file has two names and you ask for one of them, the other stays as it is, and they are two files from then on.
- The project as it is now is copied before anything is touched, and its id is printed: a rollback can be rolled back.
- Every file to be put back is checked against its sum first. If one is damaged, nothing is changed.
- A link that stands in the way is replaced, never written through. If something stands there that no copy has, nothing is changed.
- To Windows and to most Macs' disks `Readme.md` and `README.md` are one file. If only the capitals of a name were changed, it gets its old name back.
- On Windows a file that another program has open, or that is a program and runs, cannot be replaced. It is named, and nothing is changed.
- What was put back is read again and compared.
- It works from any directory, and when the project's folder is gone.

## What is in a copy

The project's top folder and everything under it: `.git`, what git ignores, `.env`, empty folders. With each file its mode, its time, its extended attributes and which names are one file. On Windows: its attributes (read-only, hidden, system), its time, its permissions, up to 1 MB in other streams, and which names are one file.

Left out, and named each time:

- a folder a build fills (`node_modules`, `target`, `.next`, `dist`, `.venv` and the others the gate knows) once it holds more than 5,000 things or 64 MB;
- a folder that is another disk's, and Termaxa's own;
- git's own folder where it is not in the project: a worktree's is in the repository it was made from.

## When it is whole

The record says of every copy whether it was whole, and if not, what it lacks. Whole means all three:

1. Everything is in it but what is named as left out.
2. Every file was read back from the store and is what was read from the project.
3. It is the project at one moment. A program that moves things while the project is read could leave a copy of something that never was. Every file and folder carries the time of its last change. If all of them had come to rest before the reading began, that beginning is the moment; if not, the project is read again until it stands still. On a Mac a file's time moves when a write is over, not when it begins, so what was just read there is looked at once more a little later. On Windows no time is compared: NTFS keeps a record of every change to the disk, its journal, which every user may read. A copy reads there what was changed since the last one, and is of one moment when nothing was changed while it was made.

A file that cannot be read, that is larger than 1 GB, or that never stands still makes a copy that is kept and not called whole. On Windows that is also one that a program has locked or shares with nobody, one that Windows encrypted, and one that is only in the cloud (OneDrive).

## What it costs

A command waits a second for its copy, and half a second more for one that ran out of time to stop. What takes longer is copied by a process beside the session, and the commands until then are recorded as having no copy.

Only what changed is read again. Measured on Dec 25, 2026, on Linux (ext4, 2 cores), the time a command waits:

| Project | Files and folders | Size | First copy | Nothing changed | One file edited |
|---|---|---|---|---|---|
| A website's repository | 147 | 5 MB | 46 ms | 1 ms | 2 ms |
| A small Rust program | 278 | 10 MB | 67 ms | 2 ms | 3 ms |
| Termaxa, its `target` left out | 4,025 | 1.1 GB | 176 ms | 5 ms | 8 ms |
| React | 8,044 | 75 MB | 632 ms | 22 ms | 30 ms |
| Django | 10,431 | 86 MB | 573 ms | 38 ms | 46 ms |

For 40 seconds after many files change at once, each command reads them again: about 20 ms for a thousand. On a Mac a command waits up to 50 ms longer when something has changed, and a changed file of more than 1 MB is read twice.

On Windows a new file costs far more, and so does one that is read for the first time, when the virus scanner looks into it. Measured three times on Dec 26 and 27, 2026, on a laptop with Windows 11 and Defender, where the first copy is made beside the session:

| Project | First copy | Nothing changed | One new file | All of it put back |
|---|---|---|---|---|
| Termaxa's repository, freshly cloned: 130 files | 3 to 7 s | 7 to 11 ms | 27 to 48 ms | 0.6 to 1.6 s |
| 3,000 small files in 90 folders | 28 to 55 s | 15 to 22 ms | 33 to 55 ms | 9 to 24 s |

Many drives other than `C:` keep no record of their changes. Every file is then asked for in front of each command, 5,000 of them in 0.4 seconds. `termaxa doctor` says so, and what an administrator runs to turn the record on.

The copies take about the project's size on the disk once, and after that only what is new: a file that has not changed is stored once for all of them, and one that is written to all the time once for each. The copies of one project take 5 GB at most, and none is made when less than 2 GB of the disk is left (under WSL, of the Windows drive). `retention` in the policy holds for them too, and the oldest go first.

## Where they are

In `~/.termaxa/projects/<project>/project`, outside the project, readable by you alone. Between copies the folders cannot be written to and the files are read-only. In our tests that stopped `rm -rf` on them and on all of `~`, `find -delete`, Python's `rmtree`, Node's `rmSync`, `git clean`, `>`, `truncate`, `sed -i`, `cp -f` and `mv`: everything came back afterwards. It does not stop a program that changes permissions first. `rsync --delete` and Perl's `remove_tree` do that by themselves, and `chmod -R u+w` followed by `rm -rf` does. `mv ~/.termaxa` takes them along. The gate refuses a command it can read that writes there. To delete the copies yourself: `chmod -R u+w` that folder, then remove it.

On Windows the permissions of the folders let you read and add, and nothing else. In our tests that stopped `Remove-Item`, `rd /s /q`, `del /f /s /q`, `robocopy /MIR`, `Set-Content` and `Copy-Item` over a file, .NET's `Directory.Delete`, Python's `rmtree`, Node's `rmSync`, and `rm -rf` from Git Bash and from WSL, also after `chmod -R u+w`. `Move-Item` takes the folder along whole. `icacls /reset /T` opens it, which is also how you delete the copies yourself.

Copies that were moved or deleted are missed: `termaxa doctor` and `termaxa backups` say so, and the next command has a new one.

## What it does not do

- **Undo anything outside the project.** A push, a database server, a cloud account, a file in your home directory.
- **Copy in front of anything but a shell command.** Not before an agent's `Write` or `Edit`, and not before an MCP tool's call.
- **Restore a socket**, a file's owner unless you are root, or a file's flags and access list on a Mac. On Windows: who owns a file, when it was made, that it was compressed or left out of the search index, and what WSL keeps with it.
- **Make a symbolic link on Windows** where you may not. That takes Developer Mode or an administrator; a junction takes neither. Where one is to be put back and cannot be, nothing is changed.
- **See a write through memory (`mmap`) at once.** Such a write can show in no time of the file until the system writes it out. A file is therefore read again in every copy for 40 seconds after it changed. One larger than 64 MB is read once more when they are over, beside the session, and until then a copy can have an older state of it. That covers Linux as it is set up by default, but not tmpfs, where such a write may show in no time at all, and we have not measured it on a Mac. On Windows such a write shows when the system writes it out, and on a drive that keeps no record not at all.
- **Notice every write that is still going on, on a Mac.** A file that was just read is looked at again after the time a single write of its size takes at 20 MB a second, which is 50 ms for a megabyte. A larger one is read a second time after those 50 ms. A single write that is slower than that, or stands still between the two readings, can leave the file half written in the copy. The next copy has it as it is then.
- **Wait for the disk.** The copy is on its way to the disk when the command runs. After a power cut in those seconds a part of it may be missing, which `rollback` finds before it changes anything.
- **See what another system wrote** to a Windows drive while Windows was not running.
- **Work under a supervisor**, yet.
