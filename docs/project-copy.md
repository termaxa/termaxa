# The whole project, copied first

```yaml
# .termaxa/policy.yaml
project_copy: true
```

With this line, Termaxa copies the project in front of every command that is let through and does more than read, and `termaxa rollback` puts it back. It changes no verdict and asks nothing. It is off unless the policy turns it on, and works on Linux and macOS.

A command already gets a copy of what the gate can tell it loses: the files an `rm` names, the changes a `git checkout` discards. What a script deletes, or `make clean`, or a line of Python, is not in the command's text. A copy of the project has it.

## Turning it on

Add the line, then accept the policy, as after any change to it:

```bash
termaxa accept
termaxa project-copy     # makes one now, and says what is in it
```

`termaxa doctor` says how the copies stand, `termaxa log` names the copy made in front of each command, and `termaxa report` adds them up: how many commands had a whole one, why the others had not, how long they waited, and how many questions were about files that were all in one.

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
- `termaxa rollback p-… src/app.ts docs` puts back only those files and folders.
- The project as it is now is copied before anything is touched, and its id is printed: a rollback can be rolled back.
- Every file to be put back is checked against its sum first. If one is damaged, nothing is changed.
- A link that stands in the way is replaced, never written through. If something stands there that no copy has, nothing is changed.
- To most Macs' disks `Readme.md` and `README.md` are one file. If only the capitals of a name were changed, it gets its old name back.
- What was put back is read again and compared.
- It works from any directory, and when the project's folder is gone.

## What is in a copy

Everything under the project's top folder: `.git`, what git ignores, `.env`, empty folders. With each file its mode, its time, its extended attributes and which names are one file.

Left out, and named each time:

- a folder a build fills (`node_modules`, `target`, `.next`, `dist`, `.venv` and the others the gate knows) once it holds more than 5,000 things or 64 MB;
- a folder that is another disk's, and Termaxa's own;
- git's own folder where it is not in the project: a worktree's is in the repository it was made from.

## When it is whole

The record says of every copy whether it was whole, and if not, what it lacks. Whole means all three:

1. Everything is in it but what is named as left out.
2. Every file was read back from the store and is what was read from the project.
3. It is the project at one moment. A program that moves things while the project is read could leave a copy of something that never was. Every file and folder carries the time of its last change. If all of them had come to rest before the reading began, that beginning is the moment; if not, the project is read again until it stands still. On a Mac a file's time moves when a write is over, not when it begins, so what was just read there is looked at once more a little later.

A file that cannot be read, that is larger than 1 GB, or that never stands still makes a copy that is kept and not called whole.

## What it costs

A command waits for its copy, one second at most. What takes longer is copied by a process beside the session, and the commands until then are recorded as having no copy.

Only what changed is read again. Measured on Dec 25, 2026, on Linux (ext4, 2 cores), the time a command waits:

| Project | Files and folders | Size | First copy | Nothing changed | One file edited |
|---|---|---|---|---|---|
| A website's repository | 147 | 5 MB | 46 ms | 1 ms | 2 ms |
| A small Rust program | 278 | 10 MB | 67 ms | 2 ms | 3 ms |
| Termaxa, its `target` left out | 4,025 | 1.1 GB | 176 ms | 5 ms | 8 ms |
| React | 8,044 | 75 MB | 632 ms | 22 ms | 30 ms |
| Django | 10,431 | 86 MB | 573 ms | 38 ms | 46 ms |

For 40 seconds after many files change at once, each command reads them again: about 20 ms for a thousand. On a Mac a command waits up to 50 ms longer when something has changed, and a changed file of more than 1 MB is read twice.

The copies take about the project's size on the disk once, and after that only what is new: a file that has not changed is stored once for all of them, and one that is written to all the time once for each. The copies of one project take 5 GB at most, and none is made when less than 2 GB of the disk is left (under WSL, of the Windows drive). `retention` in the policy holds for them too, and the oldest go first.

## Where they are

In `~/.termaxa/projects/<project>/project`, outside the project, readable by you alone. Between copies the folders cannot be written to and the files are read-only. In our tests that stopped `rm -rf` on them and on all of `~`, `find -delete`, Python's `rmtree`, Node's `rmSync`, `git clean`, `>`, `truncate`, `sed -i`, `cp -f` and `mv`: everything came back afterwards. It does not stop a program that changes permissions first. `rsync --delete` and Perl's `remove_tree` do that by themselves, and `chmod -R u+w` followed by `rm -rf` does. `mv ~/.termaxa` takes them along. The gate refuses a command it can read that writes there. To delete the copies yourself: `chmod -R u+w` that folder, then remove it.

## What it does not do

- **Undo anything outside the project.** A push, a database server, a cloud account, a file in your home directory.
- **Copy in front of anything but a shell command.** Not before an agent's `Write` or `Edit`, and not before an MCP tool's call.
- **Restore a socket**, a file's owner unless you are root, or a file's flags and access list on a Mac.
- **See a write through memory (`mmap`) at once.** Such a write can show in no time of the file until the system writes it out. A file is therefore read again in every copy for 40 seconds after it changed. One larger than 64 MB is read once more when they are over, beside the session, and until then a copy can have an older state of it. That covers Linux as it is set up by default, but not tmpfs, where such a write may show in no time at all, and we have not measured it on a Mac.
- **Notice every write that is still going on, on a Mac.** A file that was just read is looked at again after the time a single write of its size takes at 20 MB a second, which is 50 ms for a megabyte. A larger one is read a second time after those 50 ms. A single write that is slower than that, or stands still between the two readings, can leave the file half written in the copy. The next copy has it as it is then.
- **Wait for the disk.** The copy is on its way to the disk when the command runs. After a power cut in those seconds a part of it may be missing, which `rollback` finds before it changes anything.
- **Work on Windows**, or under a supervisor, yet.
