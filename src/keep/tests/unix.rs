//! What the project copy's tests do and see with Linux's and macOS's own
//! means.
use super::*;
use crate::keep::disk::{c_path, clock};
use std::os::unix::ffi::OsStringExt;
pub use std::os::unix::fs::{FileExt, MetadataExt};

thread_local! {
    /// Take the disk for one with another machine's clock.
    pub static OTHERS_CLOCK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Take it for one that shows a write only when it is over.
    pub static SHOWS_LATE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Take it for one that keeps a record of its changes, as Windows does.
    pub static RECORD: std::cell::RefCell<Option<Vec<Line>>> =
        const { std::cell::RefCell::new(None) };
}

/// A thing, the folder it is in, and whether a name came or went in another
/// one that nothing tells of.
type Line = (u64, u64, bool);

pub fn another_clock() {
    OTHERS_CLOCK.set(true);
}

/// Whether what was changed at `began` was over by `start`, as far as times
/// tell that here.
pub fn rested(root: &Path, began: Time, start: Time) -> Option<bool> {
    let (tick, ours) = clock(root);
    ours.then(|| began.plus(tick) < start)
}

/// A path as the system names it.
pub fn real(path: &Path) -> PathBuf {
    path.to_path_buf()
}

pub fn write_at(file: &fs::File, all: &[u8], at: u64) {
    file.write_all_at(all, at).unwrap();
}

/// Why a file that is `Kept` from being read is not in a copy.
pub fn unread() -> String {
    "permission denied".into()
}

pub struct Kept(PathBuf);

impl Kept {
    pub fn from_reading(path: &Path) -> Kept {
        set_mode(path, 0o000).unwrap();
        Kept(path.to_path_buf())
    }
}

impl Drop for Kept {
    fn drop(&mut self) {
        set_mode(&self.0, 0o644).unwrap();
    }
}

/// Let a file of the store be written to.
pub fn let_write(path: &Path) {
    set_mode(path, 0o600).unwrap();
}

/// Whether the store keeps this one from being changed between copies.
pub fn is_shut(store: &Path, path: &Path) -> bool {
    !path.ends_with("lock") && !path.starts_with(store.join("tmp"))
}

/// Have the disk keep a record, or keep none any more.
pub fn keeps_a_record(it_does: bool) {
    RECORD.set(it_does.then(Vec::new));
}

/// Do `change` to a project, with what it does in the disk's record. Whether
/// it did anything is the answer.
pub fn written_down(root: &Path, change: impl FnOnce()) -> bool {
    let was = scan(root);
    change();
    let lines = lines_between(&was, &scan(root));
    let any = !lines.is_empty();
    RECORD.with_borrow_mut(|record| record.as_mut().unwrap().extend(lines));
    any
}

/// The lines of that record are numbered from far above any time a file has
/// here.
const FIRST: i64 = 1 << 40;

/// Where it ends.
pub fn the_end() -> Option<Spot> {
    RECORD.with_borrow(|record| {
        let lines = record.as_ref()?.len();
        Some((7, FIRST + lines as i64))
    })
}

/// What was written into it since `spot`.
pub fn since(spot: &mut Option<Spot>) -> Option<Since> {
    let end = the_end()?;
    RECORD.with_borrow(|record| {
        let lines = record.as_deref().unwrap_or_default();
        let from = spot.replace(end).filter(|(id, _)| *id == 7)?.1;
        let mut out = Since::default();
        let lines = lines.iter().enumerate();
        for (n, (thing, folder, anywhere)) in lines.skip((from - FIRST) as usize) {
            out.things.insert(*thing, FIRST + n as i64);
            out.folders.insert(*folder);
            out.anywhere |= anywhere;
        }
        Some(out)
    })
}

pub fn open_all(dir: &Path) {
    let _ = set_mode(dir, 0o700);
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        if entry.file_type().is_ok_and(|t| t.is_dir()) {
            open_all(&entry.path());
        }
    }
}

pub fn root_user() -> bool {
    unsafe { libc::geteuid() == 0 }
}

pub fn seen(root: &Path) -> Seen {
    let (mut out, mut names) = (Seen::new(), HashMap::<u64, Vec<PathBuf>>::new());
    let folder = |path: &Path| format!("folder {:o} {:?}", mode_of(path), attr(path));
    out.insert(PathBuf::new(), folder(root));
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).expect("a folder of the project") {
            let path = entry.unwrap().path();
            let m = fs::symlink_metadata(&path).unwrap();
            let rel = path.strip_prefix(root).unwrap().to_path_buf();
            let time = (m.mtime(), m.mtime_nsec());
            let mode = m.mode() & 0o7777;
            let told = if m.is_symlink() {
                format!("link to {:?} {time:?}", fs::read_link(&path).unwrap())
            } else if m.is_dir() {
                stack.push(path.clone());
                folder(&path)
            } else if m.is_file() {
                if m.nlink() > 1 {
                    names.entry(m.ino()).or_default().push(rel.clone());
                }
                let tag = attr(&path);
                format!("file {mode:o} {time:?} {tag:?} {:?}", fs::read(&path).ok())
            } else {
                format!("other {mode:o}")
            };
            out.insert(rel, told);
        }
    }
    for mut one in names.into_values().filter(|n| n.len() > 1) {
        one.sort();
        for name in &one {
            out.get_mut(name)
                .unwrap()
                .push_str(&format!(" one of {one:?}"));
        }
    }
    out
}

const TAG: &std::ffi::CStr = c"user.tag";

fn attr(path: &Path) -> Option<Vec<u8>> {
    let mut value = vec![0u8; 64];
    let n = unsafe {
        #[cfg(target_os = "macos")]
        let n = libc::getxattr(
            c_path(path).as_ptr(),
            TAG.as_ptr(),
            value.as_mut_ptr().cast(),
            64,
            0,
            0,
        );
        #[cfg(not(target_os = "macos"))]
        let n = libc::getxattr(
            c_path(path).as_ptr(),
            TAG.as_ptr(),
            value.as_mut_ptr().cast(),
            64,
        );
        n
    };
    value.truncate(usize::try_from(n).ok()?);
    Some(value)
}

pub fn set_tag(path: &Path, value: &[u8]) {
    unsafe {
        #[cfg(target_os = "macos")]
        libc::setxattr(
            c_path(path).as_ptr(),
            TAG.as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
            0,
        );
        #[cfg(not(target_os = "macos"))]
        libc::setxattr(
            c_path(path).as_ptr(),
            TAG.as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
        );
    }
}

pub fn mode_of(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().mode() & 0o7777
}

fn open_up(path: &Path) {
    let dir = path.parent().unwrap();
    set_mode(dir, mode_of(dir) | 0o700).unwrap();
}

pub fn remove(path: &Path) {
    open_up(path);
    if is_folder(path) {
        open_all(path);
        fs::remove_dir_all(path).unwrap();
    } else {
        fs::remove_file(path).unwrap();
    }
}

pub fn make(dice: &mut Dice, root: &Path) {
    let mut dirs: Vec<PathBuf> = all(root).into_iter().filter(|p| is_folder(p)).collect();
    dirs.push(root.to_path_buf());
    let path = dice.of(&dirs).join(name(dice));
    open_up(&path);
    if fs::symlink_metadata(&path).is_ok() {
        return;
    }
    match dice.roll(100) {
        0..=61 => {
            fs::write(&path, dice.content()).unwrap();
            set_mode(
                &path,
                *dice.of(&[0o644, 0o644, 0o600, 0o755, 0o444, 0o400, 0o664]),
            )
            .unwrap();
            if dice.one_in(5) {
                let secs = 1_000_000_000 + dice.roll(700_000_000) as i64;
                set_mtime(&path, Time(secs, dice.roll(1_000_000_000) as u32));
            }
            if dice.one_in(10) {
                set_tag(&path, &dice.0.to_le_bytes());
            }
        }
        62..=77 => fs::create_dir(&path).unwrap(),
        78..=91 => {
            let outside = root.parent().unwrap().join("outside");
            let to = [
                PathBuf::from("a"),
                PathBuf::from("../b"),
                PathBuf::from("nowhere"),
                outside.join("o.txt"),
                outside,
                PathBuf::from("."),
            ];
            std::os::unix::fs::symlink(dice.of(&to), &path).unwrap();
        }
        92..=96 => {
            let files: Vec<PathBuf> = all(root).into_iter().filter(|p| is_file(p)).collect();
            if !files.is_empty() {
                fs::hard_link(dice.of(&files), &path).unwrap();
            }
        }
        _ => {
            unsafe { libc::mkfifo(c_path(&path).as_ptr(), 0o644) };
        }
    }
}

pub fn damage(dice: &mut Dice, root: &Path) {
    let things = all(root);
    if things.is_empty() {
        return make(dice, root);
    }
    let files: Vec<PathBuf> = things.iter().filter(|p| is_file(p)).cloned().collect();
    let path = dice.of(&things).clone();
    let outside = root.parent().unwrap().join("outside");
    match dice.roll(18) {
        0..=2 => remove(&path),
        3 => make(dice, root),
        4 => {
            let mut dirs: Vec<&PathBuf> = things.iter().filter(|p| is_folder(p)).collect();
            let top = root.to_path_buf();
            dirs.push(&top);
            let dir = (*dice.of(&dirs)).clone();
            set_mode(&dir, mode_of(&dir) | 0o700).unwrap();
            for entry in fs::read_dir(&dir).unwrap().flatten().collect::<Vec<_>>() {
                remove(&entry.path());
            }
        }
        5 => {
            remove(&path);
            open_up(&path);
            match dice.roll(4) {
                0 => fs::write(&path, dice.content()).unwrap(),
                1 => fs::create_dir(&path).unwrap(),
                2 => std::os::unix::fs::symlink(&outside, &path).unwrap(),
                _ => std::os::unix::fs::symlink(outside.join("o.txt"), &path).unwrap(),
            }
        }
        6 => {
            let to = dice.of(&things).clone();
            if to != path && !to.starts_with(&path) && !path.starts_with(&to) {
                if is_folder(&path) {
                    remove(&to);
                }
                if !is_folder(&to) {
                    open_up(&path);
                    open_up(&to);
                    fs::rename(&path, &to).unwrap();
                }
            }
        }
        7 if is_folder(&path) => {
            // The project's own too.
            let path = if dice.one_in(3) { root } else { &path };
            match dice.one_in(4) {
                true => set_tag(path, &dice.0.to_le_bytes()),
                false => set_mode(path, *dice.of(&[0o700, 0o755, 0o555, 0o500, 0o2775])).unwrap(),
            }
        }
        17 => {
            // The same name in other capitals.
            let mut name = path.file_name().unwrap().to_os_string().into_vec();
            for b in &mut name {
                *b = match b.is_ascii_lowercase() {
                    true => b.to_ascii_uppercase(),
                    false => b.to_ascii_lowercase(),
                };
            }
            let to = path.with_file_name(std::ffi::OsString::from_vec(name));
            let ino = |path: &Path| fs::symlink_metadata(path).map(|m| m.ino()).ok();
            if to != path && ino(&to).is_none_or(|there| Some(there) == ino(&path)) {
                open_up(&path);
                fs::rename(&path, &to).unwrap();
            }
        }
        n if !files.is_empty() => {
            let path = dice.of(&files).clone();
            let m = fs::symlink_metadata(&path).unwrap();
            let old = fs::read(&path).unwrap_or_default();
            set_mode(&path, mode_of(&path) | 0o600).unwrap();
            let other = |dice: &mut Dice| -> Vec<u8> {
                (0..old.len()).map(|_| dice.roll(256) as u8).collect()
            };
            match n {
                7..=9 => fs::write(&path, dice.content()).unwrap(),
                10 => {
                    let mut to = fs::OpenOptions::new().append(true).open(&path).unwrap();
                    to.write_all(b"more\n").unwrap();
                }
                11 => fs::write(&path, other(dice)).unwrap(),
                12..=13 => {
                    // As large as it was, with its time put back.
                    fs::write(&path, other(dice)).unwrap();
                    set_mtime(&path, Time(m.mtime(), m.mtime_nsec() as u32));
                }
                14 => {
                    let to = fs::OpenOptions::new().write(true).open(&path).unwrap();
                    to.set_len(old.len() as u64 / 2).unwrap();
                }
                15 => set_tag(&path, &dice.0.to_le_bytes()),
                _ => {
                    // Another file, with the same in it.
                    open_up(&path);
                    let mut name = path.clone().into_os_string();
                    name.push(".tmp");
                    fs::write(&name, &old).unwrap();
                    fs::rename(&name, &path).unwrap();
                }
            }
            if !dice.one_in(5) {
                set_mode(&path, m.mode() & 0o7777).unwrap();
            }
        }
        _ => {}
    }
}

/// Every name in a project: the folder it is in and what it is itself, by
/// their numbers, and what a change of moves.
type Scan = BTreeMap<(u64, Vec<u8>), (u64, Facts, Attrs)>;

fn scan(root: &Path) -> Scan {
    let ino = |path: &Path| fs::symlink_metadata(path).unwrap().ino();
    let own = std::iter::once(root.to_path_buf());
    let each = own.chain(all(root)).map(|path| {
        let folder = ino(path.parent().unwrap());
        let (kind, mut facts) = crate::keep::disk::ask(&path).unwrap();
        let mut attrs = Attrs::default();
        if kind == Kind::Folder {
            // What comes and goes in it is written down of that.
            facts = Facts {
                ino: facts.ino,
                mode: facts.mode,
                ..Facts::default()
            };
            attrs = crate::keep::disk::attrs_of(&path);
        }
        let name = path.file_name().unwrap().to_os_string().into_vec();
        ((folder, name), (facts.ino, facts, attrs))
    });
    each.collect()
}

/// What Windows would write down of what lies between the two: a line for
/// every name that came or went, with the folder that is in, and one for
/// each other thing that was changed. Of a file with several names each line
/// has the folder of one of them, here never the right one.
fn lines_between(was: &Scan, now: &Scan) -> Vec<Line> {
    const ANOTHER: u64 = u64::MAX;
    let id = |of: &Scan, key: &(u64, Vec<u8>)| of.get(key).map(|(ino, ..)| *ino);
    let several = |ino: u64| {
        let mut both = was.values().chain(now.values());
        both.any(|(thing, facts, _)| *thing == ino && facts.links > 1)
    };
    let mut lines: Vec<Line> = Vec::new();
    for (key, (ino, ..)) in was.iter().chain(now) {
        let line = match several(*ino) {
            true => (*ino, ANOTHER, true),
            false => (*ino, key.0, false),
        };
        if id(was, key) != id(now, key) && !lines.contains(&line) {
            lines.push(line);
        }
    }
    for (key, is) in now {
        let told = |lines: &[Line]| lines.iter().any(|(thing, ..)| *thing == is.0);
        if was.get(key).is_some_and(|w| w != is) && !told(&lines) {
            let folder = if several(is.0) { ANOTHER } else { key.0 };
            lines.push((is.0, folder, false));
        }
    }
    lines
}

/// Rename a file, over another one too.
pub fn give_the_name(from: &Path, to: &Path) {
    fs::rename(from, to).unwrap();
}

/// How often that was refused at first.
pub fn refused() -> &'static str {
    ""
}

/// The first page of a file, written through memory.
#[cfg(target_os = "linux")]
pub struct Map(*mut libc::c_void);

#[cfg(target_os = "linux")]
impl Map {
    pub fn of(path: &Path) -> Map {
        use std::os::fd::AsRawFd;
        let file = fs::OpenOptions::new().read(true).write(true).open(path);
        let file = file.unwrap();
        let how = libc::PROT_READ | libc::PROT_WRITE;
        let fd = file.as_raw_fd();
        let map = unsafe { libc::mmap(std::ptr::null_mut(), 4096, how, libc::MAP_SHARED, fd, 0) };
        assert_ne!(map, libc::MAP_FAILED);
        Map(map)
    }

    pub fn set(&self, first: u8) {
        unsafe { std::ptr::write_volatile(self.0.cast::<u8>(), first) };
    }
}

#[cfg(target_os = "linux")]
impl Drop for Map {
    fn drop(&mut self) {
        unsafe { libc::munmap(self.0, 4096) };
    }
}

pub fn name(dice: &mut Dice) -> std::ffi::OsString {
    const NAMES: [&str; 13] = [
        "a",
        "b",
        "c",
        "notes.md",
        "x y",
        "-rf",
        "new\nline",
        "\u{fc}\u{2603}",
        "tab\t",
        "q'\"",
        "back\\slash",
        "$HOME",
        ".hid",
    ];
    let mut name = dice.of(&NAMES).as_bytes().to_vec();
    if dice.one_in(3) {
        name.extend(dice.roll(9).to_string().bytes());
    }
    // macOS takes no name that is not UTF-8.
    if cfg!(target_os = "linux") && dice.one_in(20) {
        name.extend([0xff, 0xfe]);
    }
    std::ffi::OsString::from_vec(name)
}
