//! What the project copy's tests do and see with Windows's own means, and
//! what holds for Windows alone.
use super::*;
use crate::keep::disk;
use std::ffi::{c_void, OsString};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::{FileExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

thread_local! {
    /// Take the disk for one that keeps no record of its changes.
    pub static NO_RECORD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateFileMappingW(
        file: *mut c_void,
        who: *const c_void,
        how: u32,
        high: u32,
        low: u32,
        name: *const u16,
    ) -> *mut c_void;
    fn MapViewOfFile(map: *mut c_void, how: u32, high: u32, low: u32, size: usize) -> *mut u8;
    fn UnmapViewOfFile(at: *const u8) -> i32;
    fn FlushViewOfFile(at: *const u8, size: usize) -> i32;
    fn CloseHandle(what: *mut c_void) -> i32;
    fn MoveFileExW(from: *const u16, to: *const u16, how: u32) -> i32;
    fn ReadDirectoryChangesW(
        dir: *mut c_void,
        out: *mut u8,
        size: u32,
        below: i32,
        what: u32,
        got: *mut u32,
        over: *mut c_void,
        then: *const c_void,
    ) -> i32;
    fn GetModuleHandleA(name: *const u8) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
    fn LocalFree(at: *mut c_void) -> *mut c_void;
}

#[link(name = "advapi32")]
extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        text: *const u16,
        revision: u32,
        out: *mut *mut c_void,
        size: *mut u32,
    ) -> i32;
    fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
        descriptor: *const c_void,
        revision: u32,
        what: u32,
        out: *mut *mut u16,
        size: *mut u32,
    ) -> i32;
    fn GetFileSecurityW(
        path: *const u16,
        what: u32,
        out: *mut c_void,
        size: u32,
        need: *mut u32,
    ) -> i32;
    fn SetFileSecurityW(path: *const u16, what: u32, descriptor: *const c_void) -> i32;
}

/// Whether this is Windows and not Wine, which runs these tests as well and
/// has no other streams, no locks that are asked back, no permissions that
/// hold and not every name.
fn windows() -> bool {
    static WINE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let wine = WINE.get_or_init(|| {
        println!("under Wine, what that does not have is not tested");
        let ntdll = unsafe { GetModuleHandleA(c"ntdll.dll".as_ptr().cast()) };
        let name = c"wine_get_version".as_ptr().cast();
        !unsafe { GetProcAddress(ntdll, name) }.is_null()
    });
    !wine
}

fn wide(text: &std::ffi::OsStr) -> Vec<u16> {
    text.encode_wide().chain([0]).collect()
}

/// The permissions of a file or a folder, as the system writes them down.
fn permissions(path: &Path) -> String {
    if !windows() {
        return String::new();
    }
    let mut buf = vec![0u64; 8 << 10];
    let (mut need, mut text, mut size) = (0, std::ptr::null_mut(), 0);
    let at = buf.as_mut_ptr().cast();
    unsafe {
        let got = GetFileSecurityW(wide(path.as_os_str()).as_ptr(), 4, at, 64 << 10, &mut need);
        assert_ne!(got, 0, "{path:?}: {}", io::Error::last_os_error());
        let told =
            ConvertSecurityDescriptorToStringSecurityDescriptorW(at, 1, 4, &mut text, &mut size);
        assert_ne!(told, 0, "{path:?}: {}", io::Error::last_os_error());
        let all = std::slice::from_raw_parts(text, size as usize);
        let told = String::from_utf16_lossy(all);
        LocalFree(text.cast());
        told.trim_end_matches('\0').to_string()
    }
}

/// Lists of permissions with which the tests can go on: as a file has them
/// that was made in an older folder, that takes nothing from its folder,
/// whose are marked as from there, and with one of its own. With the last
/// one everybody may change and delete a thing, and not who may do what.
const LISTS: [&str; 5] = [
    "D:(A;;FA;;;WD)",
    "D:P(A;;FA;;;WD)",
    "D:ARAI(A;ID;FA;;;WD)",
    "D:ARAI(A;;FR;;;AN)(A;ID;FA;;;WD)",
    "D:P(A;;0x1301bf;;;WD)",
];

/// Give a file or a folder this list, and nothing to what is in a folder.
fn permit(path: &Path, list: &str) {
    // What the system calls here follows a link, and it has none to give.
    if !windows() || fs::symlink_metadata(path).unwrap().is_symlink() {
        return;
    }
    let list = match is_folder(path) {
        true => list.replace("(A;", "(A;OICI"),
        false => list.to_string(),
    };
    let (text, mut out) = (wide(list.as_ref()), std::ptr::null_mut());
    let alone = if list.starts_with("D:P") {
        0x8000_0000
    } else {
        0x2000_0000
    };
    unsafe {
        let read = ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text.as_ptr(),
            1,
            &mut out,
            std::ptr::null_mut(),
        );
        assert_ne!(read, 0, "{list}: {}", io::Error::last_os_error());
        let set = SetFileSecurityW(wide(path.as_os_str()).as_ptr(), 4 | alone, out);
        assert_ne!(set, 0, "{path:?}: {}", io::Error::last_os_error());
        LocalFree(out);
    }
}

pub fn another_clock() {
    NO_RECORD.set(true);
}

/// Whether the disk a project is on keeps a record, without which what is
/// about that is not tested.
fn has_a_record(root: &Path) -> bool {
    let has = disk::Watch::open(root).is_some();
    if !has {
        println!("no record of changes on this disk, or none this user may read");
    }
    has
}

/// Whether what was changed at `began` was over by `start`: always where
/// there is a record, which tells it by itself.
pub fn rested(root: &Path, _: Time, _: Time) -> Option<bool> {
    has_a_record(root).then_some(true)
}

/// A path as the system names it, which takes every name there can be.
pub fn real(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

pub fn write_at(file: &fs::File, all: &[u8], at: u64) {
    assert_eq!(file.seek_write(all, at).unwrap(), all.len());
}

/// Why a file that is `Kept` from being read is not in a copy.
pub fn unread() -> String {
    words(&io::Error::from_raw_os_error(32))
}

/// Opened by a program that shares it with nobody.
pub struct Kept(#[allow(dead_code)] fs::File);

impl Kept {
    pub fn from_reading(path: &Path) -> Kept {
        let mut how = fs::OpenOptions::new();
        Kept(how.read(true).share_mode(0).open(path).unwrap())
    }
}

/// Let a file of the store be written to.
pub fn let_write(path: &Path) {
    disk::let_all(path);
}

/// Whether the store keeps this one from being changed between copies.
pub fn is_shut(store: &Path, path: &Path) -> bool {
    !path.starts_with(disk::work(store))
}

pub fn keeps_a_record(it_does: bool) {
    NO_RECORD.set(!it_does);
}

/// Do `change` to a project. The disk writes down by itself what that does.
pub fn written_down(_: &Path, change: impl FnOnce()) -> bool {
    change();
    true
}

/// The store's folders let nothing out of them.
pub fn open_all(dir: &Path) {
    disk::let_all(dir);
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if is_folder(&path) {
            open_all(&path);
        } else if entry.metadata().is_ok_and(|m| m.permissions().readonly()) {
            let _ = set_mode(&path, 0);
        }
    }
}

pub fn root_user() -> bool {
    false
}

fn attributes(path: &Path) -> u32 {
    // Read-only, hidden and system: what is put back.
    fs::symlink_metadata(path).unwrap().file_attributes() & 7
}

/// The names that are one file, as `fsutil` tells them.
fn links(path: &Path) -> Vec<String> {
    let plain = path.to_string_lossy().replace(r"\\?\", "");
    let out = std::process::Command::new("fsutil")
        .args(["hardlink", "list", &plain])
        .output();
    let out = out.map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
    let mut all: Vec<String> = out
        .unwrap_or_default()
        .lines()
        .filter_map(|l| Some(l.trim().rsplit_once(r"\p\")?.1.to_string()))
        .collect();
    all.sort();
    all
}

pub fn seen(root: &Path) -> Seen {
    let mut out = Seen::new();
    let folder = |path: &Path| {
        let (mode, who) = (attributes(path), permissions(path));
        format!("folder {mode:x} {who} {:?}", tag(path))
    };
    out.insert(PathBuf::new(), folder(root));
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).expect("a folder of the project") {
            let path = entry.unwrap().path();
            let m = fs::symlink_metadata(&path).unwrap();
            let rel = path.strip_prefix(root).unwrap().to_path_buf();
            // To be cut to nothing moves the time of an empty file, and the
            // disk does not write that down: there is nothing to it.
            let empty = m.is_file() && m.len() == 0;
            let time = if empty { 0 } else { m.last_write_time() };
            let mode = attributes(&path);
            let t = m.file_type();
            let told = if t.is_symlink() {
                let kind = match (t.is_symlink_dir(), t.is_symlink_file()) {
                    (_, true) => "file",
                    _ => "folder",
                };
                let to = fs::read_link(&path).unwrap();
                format!("link to the {kind} {to:?} {time}")
            } else if m.is_dir() {
                stack.push(path.clone());
                folder(&path)
            } else {
                let read = fs::read(&path).ok();
                let (who, tag) = (permissions(&path), tag(&path));
                format!("file {mode:x} {time} {who} {tag:?} {read:?}")
            };
            out.insert(rel, told);
        }
    }
    out
}

fn stream(path: &Path, name: &str) -> PathBuf {
    let mut full = path.as_os_str().to_os_string();
    full.push(name);
    full.into()
}

fn tag(path: &Path) -> Option<Vec<u8>> {
    fs::read(stream(path, ":tag")).ok()
}

pub fn set_tag(path: &Path, value: &[u8]) {
    if windows() {
        fs::write(stream(path, ":tag"), value).unwrap();
    }
}

pub fn remove(path: &Path) {
    let m = fs::symlink_metadata(path).unwrap();
    if m.is_dir() && !m.file_type().is_symlink() {
        for entry in fs::read_dir(path).unwrap() {
            remove(&entry.unwrap().path());
        }
    }
    if attributes(path) & 1 != 0 {
        set_mode(path, 0).unwrap();
    }
    match m.file_attributes() & 0x10 {
        0 => at_last(|| fs::remove_file(path)),
        _ => at_last(|| fs::remove_dir(path)),
    }
}

/// Whether this user may make symbolic links.
fn links_can_be_made(place: &Path) -> bool {
    let path = place.join("a link");
    let made = std::os::windows::fs::symlink_file("nowhere", &path);
    let can = made.is_ok() && fs::symlink_metadata(&path).is_ok();
    let _ = fs::remove_file(path);
    can
}

fn junction(to: &Path, path: &Path) {
    let plain = |p: &Path| p.to_string_lossy().replace(r"\\?\", "");
    at_last(|| {
        let mut cmd = std::process::Command::new("cmd");
        let made = cmd.args(["/c", "mklink", "/J", &plain(path), &plain(to)]);
        let made = made.output()?;
        if made.status.success() || !windows() {
            return Ok(());
        }
        println!("mklink: {made:?}");
        Err(io::Error::from_raw_os_error(5))
    });
}

/// A link to a folder: a symbolic one, or a junction, which anybody may
/// make and which leads to where it leads and not to a name.
fn link(dice: &mut Dice, root: &Path, path: &Path) {
    let outside = root.parent().unwrap().join("outside");
    if dice.one_in(2) || !links_can_be_made(root.parent().unwrap()) {
        // `mklink` takes no name that only `\\?\` can say.
        let below = path.strip_prefix(root).unwrap();
        let plain = |c: std::path::Component| {
            let name = c.as_os_str().to_string_lossy().into_owned();
            let odd = name.ends_with('.') || name.starts_with("aux") || name.starts_with("con");
            !odd && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '.')
        };
        if below.components().all(plain) && path.as_os_str().len() < 230 {
            junction(&outside, path);
        }
        return;
    }
    use std::os::windows::fs::{symlink_dir, symlink_file};
    match dice.roll(5) {
        0 => symlink_file("a", path),
        1 => symlink_file("..\\b", path),
        2 => symlink_file("nowhere", path),
        3 => symlink_file(outside.join("o.txt"), path),
        _ => symlink_dir(&outside, path),
    }
    .unwrap();
}

pub fn name(dice: &mut Dice) -> OsString {
    const NAMES: [&str; 16] = [
        "a",
        "b",
        "c",
        "notes.md",
        "x y",
        "-rf",
        "\u{fc}\u{2603}",
        "\u{1f600}",
        "q'",
        "$HOME",
        "%PATH%",
        ".hid",
        // Names that only a path beginning with `\\?\` can say.
        "aux.txt",
        "con",
        "space ",
        "dot.",
    ];
    let all = if windows() { NAMES.len() } else { 12 };
    let mut name = OsString::from(*dice.of(&NAMES[..all]));
    if dice.one_in(3) {
        name.push(dice.roll(9).to_string());
    }
    if dice.one_in(15) {
        name.push("x".repeat(200));
    }
    if dice.one_in(20) && all == NAMES.len() {
        // Half of a pair, which is no character.
        let mut wide: Vec<u16> = name.encode_wide().collect();
        wide.push(0xD83D);
        name = OsString::from_wide(&wide);
    }
    name
}

pub fn make(dice: &mut Dice, root: &Path) {
    let mut dirs: Vec<PathBuf> = all(root).into_iter().filter(|p| is_folder(p)).collect();
    dirs.push(root.to_path_buf());
    let path = dice.of(&dirs).join(name(dice));
    if fs::symlink_metadata(&path).is_ok() {
        return;
    }
    match dice.roll(100) {
        0..=66 => {
            let text = dice.content();
            at_last(|| fs::write(&path, &text));
            if dice.one_in(5) {
                let secs = 1_000_000_000 + dice.roll(700_000_000) as i64;
                set_mtime(&path, Time(secs, dice.roll(10_000_000) as u32 * 100));
            }
            if dice.one_in(10) {
                set_tag(&path, &dice.0.to_le_bytes());
            }
            if dice.one_in(8) {
                permit(&path, dice.of(&LISTS));
            }
            set_mode(&path, *dice.of(&[0, 0, 0, 0, 1, 2, 3, 4])).unwrap();
        }
        67..=82 => {
            at_last(|| fs::create_dir(&path));
            if dice.one_in(4) {
                permit(&path, dice.of(&LISTS));
            }
        }
        83..=94 => link(dice, root, &path),
        _ => {
            let files: Vec<PathBuf> = all(root).into_iter().filter(|p| is_file(p)).collect();
            if !files.is_empty() {
                fs::hard_link(dice.of(&files), &path).unwrap();
            }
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
    match dice.roll(20) {
        0..=2 => remove(&path),
        3 => make(dice, root),
        4 => {
            let mut dirs: Vec<&PathBuf> = things.iter().filter(|p| is_folder(p)).collect();
            let top = root.to_path_buf();
            dirs.push(&top);
            let dir = (*dice.of(&dirs)).clone();
            for entry in fs::read_dir(&dir).unwrap().flatten().collect::<Vec<_>>() {
                remove(&entry.path());
            }
        }
        5 => {
            remove(&path);
            match dice.roll(4) {
                0 => {
                    let text = dice.content();
                    at_last(|| fs::write(&path, &text));
                }
                1 => at_last(|| fs::create_dir(&path)),
                2 => link(dice, root, &path),
                _ => {
                    at_last(|| fs::create_dir(&path));
                    fs::write(path.join("o.txt"), "in a new folder").unwrap();
                }
            }
        }
        6 => {
            let to = dice.of(&things).clone();
            if to != path && !to.starts_with(&path) && !path.starts_with(&to) {
                remove(&to);
                give_the_name(&path, &to);
            }
        }
        7 => {
            // The project's own folder too.
            let path = if dice.one_in(3) { root } else { &path };
            if is_folder(path) {
                let mode = attributes(path);
                if dice.one_in(3) {
                    set_mode(path, 0).unwrap();
                    set_tag(path, &dice.0.to_le_bytes());
                }
                set_mode(path, *dice.of(&[mode, 0, 1, 2, 4])).unwrap();
            }
        }
        17 => {
            // The same name in other capitals.
            let name = path.file_name().unwrap().encode_wide().map(|c| match c {
                0x61..=0x7a => c - 32,
                0x41..=0x5a => c + 32,
                c => c,
            });
            let name = OsString::from_wide(&name.collect::<Vec<u16>>());
            give_the_name(&path, &path.with_file_name(name));
        }
        18 => permit(&path, dice.of(&LISTS)),
        19 => match dice.one_in(3) {
            true => permit(root, dice.of(&LISTS)),
            false => permit(&path, dice.of(&LISTS)),
        },
        n if !files.is_empty() => {
            let path = dice.of(&files).clone();
            let was = fs::symlink_metadata(&path).unwrap();
            let mode = attributes(&path);
            let old = fs::read(&path).unwrap_or_default();
            set_mode(&path, 0).unwrap();
            let other = |dice: &mut Dice| -> Vec<u8> {
                (0..old.len()).map(|_| dice.roll(256) as u8).collect()
            };
            // One that is hidden takes no `fs::write`, which makes it anew.
            let write = |all: &[u8]| {
                let mut to = at_last(|| fs::OpenOptions::new().write(true).open(&path));
                to.set_len(0).unwrap();
                to.write_all(all).unwrap();
            };
            match n {
                8 | 9 => write(&dice.content()),
                10 => {
                    let mut to = fs::OpenOptions::new().append(true).open(&path).unwrap();
                    to.write_all(b"more\n").unwrap();
                }
                11 => write(&other(dice)),
                12..=13 => {
                    // As large as it was, with its time put back.
                    write(&other(dice));
                    let to = fs::OpenOptions::new().write(true).open(&path).unwrap();
                    let time = fs::FileTimes::new().set_modified(was.modified().unwrap());
                    to.set_times(time).unwrap();
                }
                14 => {
                    let to = fs::OpenOptions::new().write(true).open(&path).unwrap();
                    to.set_len(old.len() as u64 / 2).unwrap();
                }
                15 => set_tag(&path, &dice.0.to_le_bytes()),
                _ => {
                    // Another file, with the same in it.
                    let new = path.with_file_name("new.tmp");
                    fs::write(&new, &old).unwrap();
                    give_the_name(&new, &path);
                }
            }
            if !dice.one_in(5) {
                set_mode(&path, mode).unwrap();
            }
        }
        _ => {}
    }
}

/// How much was done, and how many times something was refused.
static DONE: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];

/// Do this, and as git does it here: again where it is refused, which what
/// looks for viruses may do by itself.
fn at_last<T>(mut go: impl FnMut() -> io::Result<T>) -> T {
    DONE[0].fetch_add(1, Ordering::Relaxed);
    let began = Instant::now();
    loop {
        match go() {
            Err(e)
                if matches!(e.raw_os_error(), Some(5 | 32 | 145 | 303))
                    && began.elapsed().as_secs() < 5 =>
            {
                DONE[1].fetch_add(1, Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(1));
            }
            done => return done.unwrap(),
        }
    }
}

/// Rename a file, over another one too.
pub fn give_the_name(from: &Path, to: &Path) {
    at_last(|| fs::rename(from, to));
}

pub fn refused() -> String {
    let [all, refused] = [0, 1].map(|n| DONE[n].load(Ordering::Relaxed));
    format!(", {refused} times something was refused at first, in {all}")
}

/// The first page of a file, written through memory.
pub struct Map(*mut c_void, *mut u8);

impl Map {
    pub fn of(file: &fs::File) -> Map {
        unsafe {
            let none = std::ptr::null();
            let map = CreateFileMappingW(file.as_raw_handle(), none, 4, 0, 0, std::ptr::null());
            assert!(!map.is_null(), "{}", io::Error::last_os_error());
            let at = MapViewOfFile(map, 2, 0, 0, 0);
            assert!(!at.is_null(), "{}", io::Error::last_os_error());
            Map(map, at)
        }
    }

    pub fn set(&self, first: u8) {
        unsafe { std::ptr::write_volatile(self.1, first) };
    }

    pub fn flush(&self) {
        assert!(unsafe { FlushViewOfFile(self.1, 0) } != 0);
    }
}

impl Drop for Map {
    fn drop(&mut self) {
        unsafe {
            UnmapViewOfFile(self.1);
            CloseHandle(self.0);
        }
    }
}

fn to_write(path: &Path) -> fs::File {
    let mut how = fs::OpenOptions::new();
    how.read(true).write(true).open(path).unwrap()
}

/// What all of this goes by: whatever is done to a file or a folder is in
/// the disk's record the moment it is done, with the thing and the folder it
/// is in, and a file has the number of its last line.
#[test]
fn whatever_is_done_is_written_down() {
    let place = Place::new();
    let root = place.root();
    if !has_a_record(&root) {
        return;
    }
    let (a, d) = (place.file("a", "one"), root.join("d"));
    fs::create_dir(&d).unwrap();
    let number = |path: &Path| disk::ask(path).unwrap().1;
    let mut watch = disk::Watch::open(&root).unwrap();
    let mut spot = watch.now();
    let mut told = |what: &str, thing: u64, folder: &Path, change: &dyn Fn()| {
        watch.since(&mut spot, None).unwrap().unwrap();
        change();
        let since = watch.since(&mut spot, None).unwrap().unwrap();
        assert!(since.things.contains_key(&thing), "{what}: not the thing");
        let folder = number(folder).ino;
        assert!(since.folders.contains(&folder), "{what}: not its folder");
        since.things[&thing]
    };
    let ino = number(&a).ino;
    type Change<'a> = (&'a str, &'a dyn Fn());
    let changes: [Change; 8] = [
        ("a write", &|| write_at(&to_write(&a), b"two", 0)),
        ("a write that adds", &|| write_at(&to_write(&a), b"two", 30)),
        ("a cut", &|| to_write(&a).set_len(3).unwrap()),
        ("another stream", &|| set_tag(&a, b"x")),
        ("an attribute", &|| set_mode(&a, 2).unwrap()),
        ("a time put back", &|| set_mtime(&a, Time(1_000, 0))),
        ("another name", &|| {
            fs::hard_link(&a, root.join("b")).unwrap()
        }),
        ("that gone", &|| fs::remove_file(root.join("b")).unwrap()),
    ];
    for (what, change) in changes {
        let line = told(what, ino, &root, change);
        assert_eq!(number(&a).ctime, Time(line, 0), "{what}: another number");
    }
    told("a rename", ino, &d, &|| {
        fs::rename(&a, d.join("a")).unwrap()
    });
    told("and back", ino, &root, &|| {
        fs::rename(d.join("a"), &a).unwrap()
    });
    let folder = number(&d).ino;
    told("a folder renamed", folder, &root, &|| {
        fs::rename(&d, root.join("e")).unwrap()
    });
    told("a file gone", ino, &root, &|| fs::remove_file(&a).unwrap());
    // One that is written to again and again by a program that keeps it open
    // has a line for the first time only, and one for each time after ours.
    let c = place.file("c", "one");
    let file = to_write(&c);
    let ino = number(&c).ino;
    told("the first of many", ino, &root, &|| {
        write_at(&file, b"1", 0)
    });
    for n in 0..3u8 {
        let (root, store) = (place.root(), place.store());
        let mut store = Store::open(&store, None).unwrap();
        let facts = number(&c);
        assert!(matches!(store.keep(&c, &facts), Ok(Got::Kept { .. })));
        drop(store);
        told("one after ours", ino, &root, &|| write_at(&file, &[n], 0));
    }
}

/// By hand (`--ignored --nocapture`): what of all that can be done to a file
/// or a folder this disk writes down, and what of it moves then. Whatever
/// changes what is in a file has a line.
#[test]
#[ignore]
fn what_is_written_down() {
    use std::os::windows::fs::FileTimesExt;
    let place = Place::new();
    let root = place.root();
    if !has_a_record(&root) {
        return;
    }
    let mut watch = disk::Watch::open(&root).unwrap();
    let mut spot = watch.now();
    let mut n = 0;
    let mut tell = |what: &str, text: Option<&str>, change: &dyn Fn(&Path)| {
        n += 1;
        let path = match text {
            Some(text) => place.file(&format!("t{n}"), text),
            None => place.tree.dir(&format!("p/t{n}")),
        };
        let (was, held) = (disk::ask(&path).unwrap().1, fs::read(&path).ok());
        watch.since(&mut spot, None).unwrap().unwrap();
        change(&path);
        let since = watch.since(&mut spot, None).unwrap().unwrap();
        let line = since.things.contains_key(&was.ino);
        let is = disk::ask(&path).map_or(Facts::default(), |(_, facts)| facts);
        let other = fs::read(&path).ok() != held;
        let moved = [
            ("content", other),
            ("size", is.size != was.size),
            ("attributes", is.mode != was.mode),
            ("time", is.mtime != was.mtime),
            ("last line", is.ctime != was.ctime),
            ("names", is.links != was.links),
            ("file", is.ino != was.ino),
        ];
        let moved: Vec<&str> = moved.iter().filter(|m| m.1).map(|m| m.0).collect();
        let kind = if text.is_none() { "a folder: " } else { "" };
        let line = if line { "a line" } else { "NO line" };
        println!("  {kind}{what}: {line}; moved: {}", moved.join(", "));
        assert!(
            line == "a line" || !other || what.contains("memory"),
            "{what}"
        );
    };
    let plain = |p: &Path| p.to_string_lossy().replace(r"\\?\", "");
    let run = |program: &str, args: &[&str]| {
        let done = std::process::Command::new(program).args(args).output();
        done.is_ok_and(|o| o.status.success())
    };
    let times = |p: &Path, times: fs::FileTimes| to_write(p).set_times(times).unwrap();
    let day = std::time::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
    println!("what is done, whether it is written down, and what has moved:");
    let some = Some("some text");
    tell("read", some, &|p| drop(fs::read(p).unwrap()));
    tell("opened to be written to", some, &|p| drop(to_write(p)));
    tell("the same written again", some, &|p| {
        write_at(&to_write(p), b"some", 0)
    });
    tell("nothing written", some, &|p| write_at(&to_write(p), b"", 0));
    tell("written to", some, &|p| write_at(&to_write(p), b"none", 0));
    tell("cut to the size it has", some, &|p| {
        to_write(p).set_len(9).unwrap()
    });
    tell("cut shorter", some, &|p| to_write(p).set_len(4).unwrap());
    tell("made longer", some, &|p| to_write(p).set_len(99).unwrap());
    tell("made anew with the same", some, &|p| {
        fs::write(p, "some text").unwrap()
    });
    tell("made anew, empty as it was", Some(""), &|p| {
        fs::write(p, "").unwrap()
    });
    tell("cut to nothing, empty as it was", Some(""), &|p| {
        to_write(p).set_len(0).unwrap()
    });
    tell("opened, empty", Some(""), &|p| drop(to_write(p)));
    for text in [some, None] {
        tell("hidden", text, &|p| set_mode(p, 2).unwrap());
        tell("read-only", text, &|p| set_mode(p, 1).unwrap());
        tell("not to be indexed", text, &|p| {
            assert!(run("attrib", &["+i", &plain(p)]));
        });
        tell("its attributes as they were", text, &|p| {
            set_mode(p, 0).unwrap()
        });
        tell("its time", text, &|p| set_mtime(p, Time(1_000_000_000, 0)));
        tell("permissions", text, &|p| {
            icacls(p, &["/grant", "*S-1-1-0:(R)"])
        });
        tell("another stream", text, &|p| set_tag(p, b"x"));
        tell("its name in capitals", text, &|p| {
            let name = p.file_name().unwrap().to_ascii_uppercase();
            fs::rename(p, p.with_file_name(name)).unwrap()
        });
    }
    tell("its time as it was", some, &|p| {
        set_mtime(p, disk::ask(p).unwrap().1.mtime)
    });
    tell("when it was made", some, &|p| {
        times(p, fs::FileTimes::new().set_created(day))
    });
    tell("when it was read", some, &|p| {
        times(p, fs::FileTimes::new().set_accessed(day))
    });
    tell("compressed", some, &|p| {
        println!("  compact: {}", run("compact", &["/c", &plain(p)]))
    });
    tell("compressed for good", some, &|p| {
        let args = ["/c", "/f", "/exe:xpress4k", &plain(p)];
        println!("  compact /exe: {}", run("compact", &args))
    });
    tell("a part made zeros", some, &|p| {
        disk::zeros(p, 0, 4).unwrap()
    });
    tell("locked and let go of", some, &|p| {
        let file = to_write(p);
        file.lock().unwrap();
        file.unlock().unwrap()
    });
    let other = place.file("other", "another text");
    tell("copied over", some, &|p| {
        fs::copy(&other, p).unwrap();
    });
    tell("another in its place", some, &|p| {
        fs::write(root.join("new"), "new").unwrap();
        fs::rename(root.join("new"), p).unwrap()
    });
    tell("one more name", some, &|p| {
        fs::hard_link(p, root.join("one more")).unwrap()
    });
    tell("written in memory, and to the disk", some, &|p| {
        let map = Map::of(&to_write(p));
        map.set(b'x');
        map.flush();
    });
    tell("written in memory", some, &|p| {
        Map::of(&to_write(p)).set(b'x')
    });
    tell("a file made in it", None, &|p| {
        fs::write(p.join("f"), "").unwrap()
    });
    tell("moved into another", None, &|p| {
        fs::rename(p, root.join("t1.d")).unwrap()
    });
}

/// By hand (`--ignored --nocapture`): what this Windows makes of permissions
/// when a file is made, changed by `icacls`, and given a list to the letter.
/// Another one that is given what the copy has of it has the same.
#[test]
#[ignore]
fn what_permissions_are() {
    let place = Place::new();
    let tell = |what: &str, path: &Path| println!("  {what}: {}", permissions(path));
    tell("the folder of the tests", place.tree.path());
    let dir = place.tree.dir("p/d");
    let one = place.file("d/one", "x");
    tell("a folder in it", &dir);
    tell("a file in that", &one);
    icacls(&one, &["/grant", "*S-1-1-0:(R)"]);
    tell("the file, granted to more", &one);
    icacls(&one, &["/reset"]);
    tell("the file, reset", &one);
    icacls(&dir, &["/reset"]);
    tell("the folder, reset", &dir);
    let two = place.file("d/two", "x");
    tell("a file made in it then", &two);
    icacls(&dir, &["/grant", "*S-1-5-11:(OI)(CI)(M)"]);
    tell("the folder, granted to more with all in it", &dir);
    tell("the file from before", &one);
    tell("the file made then", &two);
    icacls(&one, &["/inheritance:d"]);
    tell("the file, nothing from its folder", &one);
    icacls(&two, &["/inheritance:r", "/grant:r", "*S-1-1-0:(F)"]);
    tell("the file, but one entry taken away", &two);
    for (n, list) in LISTS.iter().enumerate() {
        for (kind, folder) in [("file", false), ("folder", true)] {
            let new = |which: &str| match folder {
                true => place.tree.dir(&format!("p/{which}{n}.d")),
                false => place.file(&format!("{which}{n}"), "x"),
            };
            let (path, other) = (new("as"), new("so"));
            permit(&path, list);
            disk::set_permissions(&other, &disk::attrs_of(&path));
            tell(&format!("a {kind} given {list}"), &path);
            assert_eq!(permissions(&other), permissions(&path));
        }
    }
}

/// A program that keeps a file open, as a database does, and writes to it
/// between the copies: each has what is in it then.
#[test]
fn a_file_that_stays_open_is_copied_each_time() {
    for record in [true, false] {
        keeps_a_record(record);
        let place = Place::new();
        let path = place.file("data.db", &"0".repeat(20_000));
        place.file("other", "at rest");
        let file = to_write(&path);
        let mut ids = vec![place.whole()];
        for n in 1..12u8 {
            write_at(&file, &[n; 16], n as u64 * 1000);
            if n % 3 == 0 {
                write_at(&file, &[n; 16], 9);
            }
            let id = place.whole();
            assert!(!ids.contains(&id), "write {n} was not seen");
            let store = Store::open(&place.store(), None).unwrap();
            let folders = store.folders(&store.moment(&id).unwrap()).unwrap();
            let item = folders[0].find(b"data.db").unwrap();
            let kept = fs::read(store.object(&item.sum)).unwrap();
            assert!(kept == fs::read(&path).unwrap(), "write {n}");
            ids.push(id);
        }
    }
}

/// A file that was deleted while a program has it open is in its folder's
/// list until that closes it, and nobody can ask it or open it any more. The
/// rest is copied.
#[test]
fn a_file_on_its_way_out_is_named() {
    extern "system" {
        fn SetFileInformationByHandle(
            file: *mut c_void,
            what: i32,
            from: *const c_void,
            size: u32,
        ) -> i32;
    }
    for record in [true, false] {
        keeps_a_record(record);
        let place = Place::new();
        let going = place.file("d/going", "x");
        place.file("d/other", "one");
        place.whole();
        let held = fs::File::open(&going).unwrap();
        let mut how = fs::OpenOptions::new();
        let gone = how.access_mode(0x1_0000).share_mode(7).open(&going);
        // `FileDispositionInfo`, as programs deleted a file before Windows 10.
        let (gone, yes) = (gone.unwrap(), 1u8);
        let file = gone.as_raw_handle();
        let done = unsafe { SetFileInformationByHandle(file, 4, (&raw const yes).cast(), 1) };
        assert!(done != 0, "{}", io::Error::last_os_error());
        drop(gone);
        place.file("d/other", "two");
        let copy = place.take();
        assert_eq!(copy.new_files, 1);
        let named = copy.lacks.as_ref().is_none_or(|l| l.contains("d/going"));
        assert!(named, "{:?}", copy.lacks);
        drop(held);
        assert_eq!(place.take().lacks, None);
        assert!(!going.exists());
    }
}

/// One that Windows compressed for good, and keeps in a form of its own, is
/// copied as everybody reads it.
#[test]
fn a_file_windows_compressed_is_copied() {
    let place = Place::new();
    let text = "what can be compressed well ".repeat(9_000);
    let path = place.file("d/large.txt", &text);
    let plain = path.to_string_lossy().replace(r"\\?\", "");
    let mut compact = std::process::Command::new("compact");
    let done = compact.args(["/c", "/exe:xpress4k", &plain]).output();
    let raw = disk::read_link(&path).map(|link| link.len());
    println!(
        "compressed: {}, {raw:?}",
        done.is_ok_and(|o| o.status.success())
    );
    let before = seen(&place.root());
    let id = place.whole();
    assert_eq!(place.whole(), id);
    fs::remove_file(&path).unwrap();
    place.back(&id).unwrap();
    assert!(fs::read(&path).unwrap() == text.as_bytes());
    assert_eq!(seen(&place.root()), before);
}

/// One that a program reads, and with another stream that a second program
/// shares with nobody, is named with the reason, and stands still.
#[test]
fn a_file_with_a_stream_nobody_may_read_is_named() {
    if !windows() {
        return;
    }
    let place = Place::new();
    let path = place.file("a.txt", "one");
    place.file("b.txt", "two");
    set_tag(&path, b"x");
    let id = place.whole();
    let reads = fs::File::open(&path).unwrap();
    let kept = Kept::from_reading(&stream(&path, ":tag"));
    set_mode(&path, 2).unwrap();
    let lacks = Some(format!("without a.txt ({})", unread()));
    assert_eq!(place.take().lacks, lacks);
    assert_eq!(place.take().lacks, lacks);
    drop((reads, kept));
    assert_ne!(place.whole(), id);
}

/// A file that is only there to be locked, as builds have one, is no reason
/// not to have the rest. One with something in it that is locked is named.
#[test]
fn a_locked_file_is_copied_where_it_is_empty() {
    let place = Place::new();
    let (empty, other) = (place.file("a.lock", ""), place.file("b.lock", "text"));
    let held = to_write(&empty);
    held.lock().unwrap();
    let id = place.whole();
    assert_eq!(place.whole(), id);
    let locked = to_write(&other);
    locked.lock().unwrap();
    // Wine lets others read it.
    if windows() {
        let why = words(&io::Error::from_raw_os_error(33));
        set_mode(&other, 2).unwrap();
        let lacks = Some(format!("without b.lock ({why})"));
        assert_eq!(place.take().lacks, lacks);
        let root = place.root();
        if has_a_record(&root) {
            let mut watch = disk::Watch::open(&root).unwrap();
            let mut spot = watch.now();
            assert_eq!(place.take().lacks, lacks);
            let since = watch.since(&mut spot, None).unwrap().unwrap();
            let line = since.things.contains_key(&disk::ask(&other).unwrap().1.ino);
            println!("trying again writes a line about it: {line}");
        }
    }
    drop((held, locked));
    fs::remove_file(&empty).unwrap();
    place.back(&id).unwrap();
    assert_eq!(fs::read(&empty).unwrap(), b"");
}

/// What is written through memory shows in the record when the system has
/// written it out, and a file that a program has open that way is read again
/// each time.
#[test]
fn a_file_changed_through_memory_is_seen() {
    let place = Place::new();
    if !has_a_record(&place.root()) {
        return;
    }
    let path = place.file("a.db", &"0".repeat(4096));
    let file = to_write(&path);
    let map = Map::of(&file);
    map.set(b'1');
    let first = place.whole();
    let had = |id: &str| {
        let store = Store::open(&place.store(), None).unwrap();
        let folders = store.folders(&store.moment(id).unwrap()).unwrap();
        fs::read(store.object(&folders[0].find(b"a.db").unwrap().sum)).unwrap()[0]
    };
    assert_eq!(had(&first), b'1');
    map.set(b'2');
    let at_once = had(&place.whole()) == b'2';
    println!("open through memory: read again before it is written out: {at_once}");
    map.flush();
    assert_eq!(had(&place.whole()), b'2');
    // And after the program let go of it.
    drop(map);
    drop(file);
    let map = Map::of(&to_write(&path));
    map.set(b'3');
    map.flush();
    assert_eq!(had(&place.whole()), b'3');
}

/// Reading a file does not keep another program from what it wants with it,
/// or with the folder it is in, for longer than it takes to let go of it.
/// What else on the machine opens a new file is counted first.
#[test]
fn nobody_is_kept_waiting() {
    if windows() {
        kept_waiting(false);
        kept_waiting(true);
    }
}

fn kept_waiting(copying: bool) {
    let place = Place::new();
    let root = place.root();
    for i in 0..40 {
        place.file(&format!("d/small/{i}"), &"x".repeat(i * 100));
    }
    let (large, spare) = (root.join("d/large.bin"), root.join("spare.bin"));
    fs::write(&large, vec![7; 60 * PIECE]).unwrap();
    let done = AtomicBool::new(false);
    // Of each thing that is wanted: how often it was tried, how often that
    // was refused, and the longest wait until it was done. A folder that is
    // being listed, or a file that was opened and is not locked yet, is
    // refused at once.
    let mut told: BTreeMap<String, (u64, u64, Duration)> = BTreeMap::new();
    let mut copies = 0;
    std::thread::scope(|scope| {
        let copier = scope.spawn(|| {
            let mut n = 0;
            while copying && !done.load(Ordering::SeqCst) {
                n += 1;
                let (root, store) = (place.root(), place.tree.path().join(format!("s{n}")));
                let _ = take(&how(&root, &store, Some(Instant::now() + IN_ONE_GO)));
                open_all(&store);
                let _ = fs::remove_dir_all(&store);
            }
            n
        });
        let _ends = Ends(&done);
        let start = Instant::now();
        let (one, other) = (root.join("d"), root.join("e"));
        let mut wants = |what: &str, it: &dyn Fn() -> io::Result<()>| {
            let began = Instant::now();
            let (times, refused, longest) = told.entry(what.into()).or_default();
            loop {
                *times += 1;
                match it() {
                    Ok(()) => break,
                    Err(e) if matches!(e.raw_os_error(), Some(5 | 32)) => *refused += 1,
                    Err(e) => panic!("{what}: {e}"),
                }
            }
            *longest = began.elapsed().max(*longest);
        };
        let alone = |path: PathBuf| {
            let mut how = fs::OpenOptions::new();
            let how = how.read(true).write(true).share_mode(0);
            how.open(path).map(drop)
        };
        let long = Duration::from_secs(if copying { 6 } else { 2 });
        while start.elapsed() < long {
            wants("a folder renamed", &|| fs::rename(&one, &other));
            wants("and back", &|| fs::rename(&other, &one));
            wants("a file alone", &|| alone(one.join("large.bin")));
            wants("a small one", &|| alone(one.join("small/7")));
            // As git and node put a new file in the place of an old one.
            fs::write(root.join("new"), "x").unwrap();
            let small = one.join("small/9");
            wants("one replaced", &|| replace(&root.join("new"), &small));
            fs::write(root.join("new"), "y").unwrap();
            wants("and by std", &|| fs::rename(root.join("new"), &small));
            fs::copy(&large, &spare).unwrap();
            wants("a large one replaced", &|| replace(&spare, &large));
            std::thread::sleep(Duration::from_millis(7));
        }
        done.store(true, Ordering::SeqCst);
        copies = copier.join().unwrap();
    });
    println!("beside {copies} copies:");
    for (what, (times, refused, longest)) in &told {
        println!("  {what}: {refused} of {times} tries refused, longest wait {longest:.1?}");
    }
    let sum = |of: fn(&(u64, u64, Duration)) -> u64| told.values().map(of).sum::<u64>();
    assert!(told.values().all(|t| t.2 < Duration::from_secs(5)));
    assert!(sum(|t| t.1) * 2 < sum(|t| t.0));
}

/// A copy leaves nothing behind in the project that a program which watches
/// it is told of: a development server would build again for each command.
#[test]
fn who_watches_the_project_is_told_nothing() {
    let place = Place::new();
    let root = place.root();
    let open = place.file("d/open.db", &"0".repeat(5_000));
    for i in 0..20 {
        place.file(&format!("d/{i}"), &format!("file {i}"));
    }
    fs::write(root.join("large.bin"), vec![7; 3 * PIECE]).unwrap();
    // Written to by a program that still has it open. What Windows has not
    // told of that yet is not what this is about.
    let held = to_write(&open);
    write_at(&held, b"1", 0);
    held.sync_all().unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let was = seen(&root);
    let mut how = fs::OpenOptions::new();
    let watched = how.access_mode(1).custom_flags(0x0200_0000).open(&root);
    let watched = watched.unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let told = std::thread::spawn(move || {
        let mut out = [0u64; 512];
        tx.send(()).unwrap();
        let mut got = 0;
        // Names, attributes, sizes, writes, when it was made, permissions.
        let (to, what) = (out.as_mut_ptr().cast(), 0x15F);
        let (none, then) = (std::ptr::null_mut(), std::ptr::null());
        let dir = watched.as_raw_handle();
        let done = unsafe { ReadDirectoryChangesW(dir, to, 4096, 1, what, &mut got, none, then) };
        assert!(done != 0, "{}", io::Error::last_os_error());
        let size = (out[1] & 0xFFFF_FFFF) as usize / 2;
        let name = unsafe { std::slice::from_raw_parts(out.as_ptr().cast::<u16>().add(6), size) };
        String::from_utf16_lossy(name)
    });
    rx.recv().unwrap();
    std::thread::sleep(Duration::from_millis(100));
    for record in [true, false] {
        keeps_a_record(record);
        place.whole();
        place.whole();
    }
    std::thread::sleep(Duration::from_millis(100));
    fs::write(root.join("the end"), "").unwrap();
    assert_eq!(told.join().unwrap(), "the end", "the first it was told of");
    fs::remove_file(root.join("the end")).unwrap();
    assert_eq!(seen(&root), was);
}

const IN_ONE_GO: Duration = Duration::from_secs(20);

/// `MoveFileExW`, over what is there.
fn replace(new: &Path, old: &Path) -> io::Result<()> {
    let (new, old) = (wide(new.as_os_str()), wide(old.as_os_str()));
    match unsafe { MoveFileExW(new.as_ptr(), old.as_ptr(), 1) } {
        0 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}

fn icacls(path: &Path, args: &[&str]) {
    let plain = path.to_string_lossy().replace(r"\\?\", "");
    let mut icacls = std::process::Command::new("icacls");
    let done = icacls.arg(plain).args(args).output().unwrap();
    assert!(done.status.success() || !windows(), "{done:?}");
}

/// Links are put back as links, and nothing goes through one. A file has its
/// other streams again, its attributes, and its permissions to the letter,
/// also those it had from its folder.
#[test]
fn links_streams_and_permissions_come_back() {
    let place = Place::new();
    let root = place.root();
    let outside = place.tree.file("outside/b.txt", "not the project's");
    place.file("a.txt", "one");
    place.file("d/b.txt", "two");
    junction(outside.parent().unwrap(), &root.join("j"));
    let symbolic = links_can_be_made(place.tree.path());
    println!("symbolic links can be made: {symbolic}");
    if symbolic {
        std::os::windows::fs::symlink_dir("d", root.join("l")).unwrap();
        std::os::windows::fs::symlink_file("d\\b.txt", root.join("f")).unwrap();
        std::os::windows::fs::symlink_file(&outside, root.join("o")).unwrap();
        // As git makes one, and one with the other slash.
        std::os::windows::fs::symlink_file("d/b.txt", root.join("g")).unwrap();
        std::os::windows::fs::symlink_dir(real(&root.join("d")), root.join("v")).unwrap();
    }
    set_tag(&root.join("a.txt"), b"[ZoneTransfer]");
    set_tag(&root.join("d"), b"of a folder");
    // Marked as from their folder, as in most folders, and not marked: `e`
    // marks what is made in it, and `d` does as the folder does it is in.
    fs::create_dir(root.join("e")).unwrap();
    icacls(&root.join("e"), &["/reset"]);
    for name in ["c", "g", "n", "r"] {
        place.file(&format!("e/{name}.txt"), "in a folder that marks them");
    }
    let me = std::env::var("USERNAME").unwrap_or_default();
    for name in ["d/b.txt", "e/g.txt"] {
        icacls(&root.join(name), &["/grant", "*S-1-1-0:(R)"]);
    }
    for name in ["a.txt", "e/n.txt"] {
        let all = format!("{me}:(F)");
        icacls(&root.join(name), &["/inheritance:r", "/grant:r", &all]);
    }
    // As one does it with a key, which not even its time can be set of then.
    icacls(
        &root.join("e/r.txt"),
        &["/inheritance:r", "/grant:r", &format!("{me}:(R)")],
    );
    let told = |when: &str| {
        println!("{when}:");
        for name in [
            "a.txt", "d", "d/b.txt", "e", "e/c.txt", "e/g.txt", "e/n.txt", "e/r.txt",
        ] {
            println!("  {name}: {}", permissions(&root.join(name)));
        }
    };
    told("permissions");
    let (before, id) = (seen(&root), place.whole());
    for gone in all(&root).iter().filter(|p| p.parent() == Some(&root)) {
        remove(gone);
    }
    place.back(&id).unwrap();
    assert_eq!(seen(&root), before);
    // `icacls` gives this to what is in the folders as well.
    for name in ["d", "e"] {
        icacls(&root.join(name), &["/grant", "*S-1-5-11:(OI)(CI)(M)"]);
    }
    icacls(&root.join("e/r.txt"), &["/grant", "*S-1-5-11:(M)"]);
    told("granted to more");
    assert!(seen(&root) != before || !windows());
    place.back(&id).unwrap();
    assert_eq!(seen(&root), before);
    // All of it gone, the project's own folder too.
    remove(&root);
    place.back(&id).unwrap();
    assert_eq!(seen(&root), before);
    // A folder that became a link is made a folder again, and what the link
    // leads to is left alone.
    remove(&root.join("d"));
    junction(outside.parent().unwrap(), &root.join("d"));
    place.back(&id).unwrap();
    assert_eq!(seen(&root), before);
    assert_eq!(fs::read_to_string(&outside).unwrap(), "not the project's");
}

/// As on a drive that is not Windows's own, where who works there may only
/// change what is there: with a key that nobody may change any more, and
/// folders that nothing may be put into.
#[test]
fn what_nobody_may_change_comes_back() {
    let place = Place::new();
    let root = place.root();
    permit(&root, LISTS[4]);
    for name in ["a.txt", "keys/id", "shut/b.txt", "shut/d/c.txt", "z.txt"] {
        place.file(name, name);
    }
    let shut = [root.join("shut/d"), root.join("shut")];
    let key = root.join("keys/id");
    let close = || {
        permit(&key, "D:P(A;;FR;;;WD)");
        shut.iter().for_each(|dir| permit(dir, "D:P(A;;FRFX;;;WD)"));
    };
    let open = || {
        permit(&key, LISTS[0]);
        shut.iter().for_each(|dir| permit(dir, LISTS[0]));
    };
    close();
    let (before, id) = (seen(&root), place.whole());
    if windows() {
        assert!(fs::write(&key, "another").is_err());
        assert!(fs::write(shut[1].join("new"), "x").is_err());
    }
    // Something else in each of them, with the permissions they had.
    open();
    fs::write(&key, "another").unwrap();
    fs::write(shut[1].join("b.txt"), "another").unwrap();
    fs::remove_file(shut[0].join("c.txt")).unwrap();
    close();
    place.back(&id).unwrap();
    assert_eq!(seen(&root), before);
    // And all of it gone.
    open();
    for gone in all(&root).iter().filter(|p| p.parent() == Some(&root)) {
        remove(gone);
    }
    place.back(&id).unwrap();
    assert_eq!(seen(&root), before);
}

/// One that is made to lead elsewhere is another one, also where it is still
/// the same thing in its folder.
#[test]
fn a_link_that_leads_elsewhere_is_seen() {
    if !windows() {
        return;
    }
    for record in [true, false] {
        keeps_a_record(record);
        let place = Place::new();
        let (link, other) = (place.root().join("d/j"), place.tree.path().join("other"));
        let leads = [place.tree.dir("one"), place.tree.dir("two")];
        fs::create_dir(place.root().join("d")).unwrap();
        junction(&leads[0], &link);
        junction(&leads[1], &other);
        let id = place.whole();
        let (was, facts) = (fs::read_link(&link).unwrap(), disk::ask(&link).unwrap().1);
        disk::point(&link, &disk::read_link(&other).unwrap()).unwrap();
        set_mtime(&link, facts.mtime);
        assert_ne!(fs::read_link(&link).unwrap(), was);
        assert_ne!(place.whole(), id, "it was not seen");
        place.back(&id).unwrap();
        assert_eq!(fs::read_link(&link).unwrap(), was);
    }
}

/// Files that are one under several names are one again.
#[test]
fn names_of_one_file_are_one_again() {
    let place = Place::new();
    let root = place.root();
    let a = place.file("a", "one");
    place.file("d/other", "two");
    fs::hard_link(&a, root.join("d/b")).unwrap();
    let (before, names) = (seen(&root), links(&a));
    let id = place.whole();
    remove(&root.join("d"));
    fs::remove_file(&a).unwrap();
    place.file("a", "another");
    place.back(&id).unwrap();
    assert_eq!((seen(&root), links(&a)), (before, names));
}

/// What another program has open and does not share stands in the way of a
/// restore: it is named, and nothing is changed.
#[test]
fn a_file_in_use_stops_a_restore_before_it_begins() {
    let place = Place::new();
    let used = place.file("b.txt", "two");
    place.file("a.txt", "one");
    let id = place.whole();
    fs::write(&used, "changed").unwrap();
    fs::remove_file(place.root().join("a.txt")).unwrap();
    // To be read and written to by others, and not to be taken away.
    let mut how = fs::OpenOptions::new();
    let held = how.read(true).share_mode(3).open(&used).unwrap();
    let refused = place.back(&id).unwrap_err().to_string();
    let said = "nothing was put back: b.txt is in use by another program";
    assert!(refused.contains(said), "{refused}");
    assert!(!place.root().join("a.txt").exists());
    drop(held);
    place.back(&id).unwrap();
    assert!(place.root().join("a.txt").is_file());
    // Nobody is in the way of a folder's attributes by working in it.
    let dir = place.root().join("d");
    fs::create_dir(&dir).unwrap();
    let id = place.whole();
    set_mode(&dir, 2).unwrap();
    // As a shell has the folder it is in.
    let mut how = fs::OpenOptions::new();
    let how = how.access_mode(0x10_0020).share_mode(3);
    let held = how.custom_flags(0x0200_0000).open(&dir).unwrap();
    assert!(disk::in_use(&dir) || !windows());
    place.back(&id).unwrap();
    assert_eq!(attributes(&dir), 0);
    drop(held);
}

/// So does a program that runs, which Windows lets nobody replace, and not
/// one that only looks at a file for a moment.
#[test]
fn a_program_that_runs_stops_a_restore_before_it_begins() {
    extern "system" {
        fn LoadLibraryExW(path: *const u16, none: *mut c_void, how: u32) -> *mut c_void;
        fn FreeLibrary(what: *mut c_void) -> i32;
    }
    let place = Place::new();
    let root = place.root();
    let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
    let tool = root.join("tool.dll");
    place.file("tool.dll", "an older one");
    place.file("a.txt", "one");
    let id = place.whole();
    fs::copy(system.join("version.dll"), &tool).unwrap();
    fs::remove_file(root.join("a.txt")).unwrap();
    let name = tool.to_string_lossy().replace(r"\\?\", "");
    let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
    // `LOAD_LIBRARY_AS_IMAGE_RESOURCE`: as one that runs, and none of it does.
    let loaded = unsafe { LoadLibraryExW(name.as_ptr(), std::ptr::null_mut(), 0x20) };
    assert!(!loaded.is_null(), "{}", io::Error::last_os_error());
    let refused = place.back(&id).unwrap_err().to_string();
    let said = "nothing was put back: tool.dll is in use by another program";
    assert!(refused.contains(said), "{refused}");
    assert!(!root.join("a.txt").exists());
    assert!(unsafe { FreeLibrary(loaded) } != 0);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let mut how = fs::OpenOptions::new();
            let held = how.read(true).share_mode(3).open(&tool).unwrap();
            tx.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(400));
            drop(held);
        });
        rx.recv().unwrap();
        place.back(&id).unwrap();
    });
    assert_eq!(fs::read(&tool).unwrap(), b"an older one");
    assert!(root.join("a.txt").is_file());
}

/// The store lets names in and none out, however it is asked: the folders it
/// is made of cannot be renamed, and what is in them cannot be moved,
/// written over or given other attributes.
#[test]
fn the_wall_holds() {
    if !windows() {
        return;
    }
    let place = Place::new();
    place.file("a.txt", "one");
    let id = place.whole();
    let store = place.store();
    let files = all(&store).into_iter().filter(|p| is_file(p));
    let files: Vec<PathBuf> = files.filter(|p| is_shut(&store, p)).collect();
    assert!(files.len() >= 3, "{files:?}");
    for file in &files {
        assert!(fs::rename(file, place.tree.path().join("out")).is_err());
        assert!(set_mode(file, 2).is_err());
        assert!(fs::OpenOptions::new().append(true).open(file).is_err());
        assert!(fs::write(stream(file, ":x"), "x").is_err());
    }
    for part in ["objects", "moments"] {
        let to = place.tree.path().join("out");
        assert!(fs::rename(store.join(part), to).is_err(), "{part}");
        assert!(fs::remove_dir_all(store.join(part)).is_err(), "{part}");
    }
    fs::remove_file(place.root().join("a.txt")).unwrap();
    place.back(&id).unwrap();
    // One that somebody wrote to, having let himself in, is copied again.
    let object = files
        .iter()
        .find(|p| fs::read(p).is_ok_and(|b| b == b"one"));
    let object = object.unwrap();
    let_write(object);
    fs::write(object, "1ne").unwrap();
    assert_eq!(place.take().new_files, 1);
    assert_eq!(fs::read(object).unwrap(), b"one");
    assert!(fs::write(object, "x").is_err());
    // Without what it keeps outside the wall it starts again from nothing,
    // but for what is stored.
    let kept = moments(&store).len();
    fs::remove_dir_all(disk::work(&store)).unwrap();
    assert_eq!(place.take().new_files, 0);
    assert_eq!(moments(&store).len(), kept + 1);
    // And what comes in after that is behind the wall as well.
    place.file("b.txt", "two");
    let id = place.whole();
    assert!(fs::remove_file(store.join("moments").join(id)).is_err());
}

/// A line that is no longer in the record, or is of another one, sends the
/// next copy through all of the project, and it finds what was changed.
#[test]
fn a_record_that_went_on_without_us_costs_a_look() {
    for (n, line) in [Some(0), Some(1), None].into_iter().enumerate() {
        let place = Place::new();
        let root = place.root();
        if !has_a_record(&root) {
            return;
        }
        for i in 0..30 {
            place.file(&format!("d{}/f{i}", i % 4), &format!("file {i}"));
        }
        let first = place.take();
        let went_on = || {
            let mut store = Store::open(&place.store(), None).unwrap();
            let mut index = store.index(&root).unwrap();
            let (id, _) = index.spot.unwrap();
            // Its first line, one of another record, or none at all.
            index.spot = line.map(|line| (id ^ line as u64, 0));
            store.write_index(&mut index).unwrap();
        };
        went_on();
        let same = place.take();
        assert_eq!((&same.id, same.new_files), (&first.id, 0), "{n}");
        went_on();
        place.file("d1/f1", "changed");
        fs::remove_file(root.join("d2/f2")).unwrap();
        let next = place.take();
        assert_eq!((next.lacks, next.new_files), (None, 1), "{n}");
        place.back(&first.id).unwrap();
        assert_eq!(fs::read(root.join("d1/f1")).unwrap(), b"file 1");
        assert_eq!(fs::read(root.join("d2/f2")).unwrap(), b"file 2");
    }
}

/// A path longer than the 260 characters that old programs stop at.
#[test]
fn a_long_path_is_copied() {
    let place = Place::new();
    let mut dir = place.root();
    for i in 0..9 {
        dir.push(format!("{i}{}", "deep ".repeat(12).trim_end()));
        fs::create_dir(&dir).unwrap();
    }
    fs::write(dir.join("a.txt"), "one").unwrap();
    assert!(dir.as_os_str().len() > 500);
    let before = seen(&place.root());
    let id = place.whole();
    let top = fs::read_dir(place.root()).unwrap().next().unwrap().unwrap();
    remove(&top.path());
    place.back(&id).unwrap();
    assert_eq!(seen(&place.root()), before);
}

/// Names are the same after they went through bytes and back.
#[test]
fn every_name_survives() {
    let half = OsString::from_wide(&[0x61, 0xD83D, 0x62, 0xDE00, 0xD83D]);
    for name in ["a", "\u{fc}\u{2603}\u{1f600}", "x y."].map(OsString::from) {
        assert_eq!(disk::path(&bytes(&name)).as_os_str(), name);
    }
    assert_eq!(disk::path(&bytes(&half)).as_os_str(), half);
    let both = Path::new("a").join("b");
    assert_eq!(bytes(both.as_os_str()), b"a/b");
    assert_eq!(disk::path(b"a/b"), both);
}

/// Not a test: what a command waits for, on this machine. Run by hand, with
/// `--ignored --nocapture`.
#[test]
#[ignore]
fn what_it_costs() {
    let place = Place::new();
    let root = place.root();
    let ms = |of: &dyn Fn()| {
        let mut all: Vec<f64> = (0..15)
            .map(|_| {
                let start = Instant::now();
                of();
                start.elapsed().as_secs_f64() * 1000.0
            })
            .collect();
        all.sort_by(f64::total_cmp);
        format!("{:.1} ms ({:.1} to {:.1})", all[7], all[0], all[14])
    };
    println!("a record of changes: {}", has_a_record(&root));
    for files in [100, 1000, 5000] {
        for i in 0..files {
            place.file(
                &format!("n{files}/d{}/f{i}", i % (files / 20)),
                &format!("file {i} of {files} ").repeat(1 + i % 200),
            );
        }
        let start = Instant::now();
        let copy = place.take();
        println!(
            "{files} new files in {} folders: {:.0} ms, {} stored",
            files / 20,
            start.elapsed().as_secs_f64() * 1000.0,
            copy.new_files
        );
        let same = ms(&|| assert_eq!(place.take().id, copy.id));
        let count = std::cell::Cell::new(0);
        let edited = ms(&|| {
            count.set(count.get() + 1);
            let text = format!("{files} {}", count.get());
            fs::write(root.join(format!("n{files}/d1/f1")), text).unwrap();
            assert_eq!(place.take().new_files, 1);
        });
        NO_RECORD.set(true);
        place.take();
        let slow = ms(&|| drop(place.take()));
        NO_RECORD.set(false);
        place.take();
        println!(
            "  nothing changed: {same}; one file edited: {edited}; without the record: {slow}"
        );
    }
    // Whether a line of ours in the record makes the next reader wait.
    let files: Vec<PathBuf> = all(&root).into_iter().filter(|p| is_file(p)).collect();
    let read = || {
        let start = Instant::now();
        files.iter().for_each(|f| drop(fs::read(f).unwrap()));
        start.elapsed().as_secs_f64() * 1000.0
    };
    let (first, second) = (read(), read());
    for file in &files {
        disk::a_line_of_ours(file);
    }
    let after = read();
    println!(
        "reading {} files: {first:.0} ms, again {second:.0} ms, after a line of ours for each \
         {after:.0} ms, again {:.0} ms",
        files.len(),
        read()
    );
    // Which lock is granted, and to whom.
    let path = place.file("lock", "text");
    let granted = |what: &str| println!("  {what}: {}", disk::locks_granted(&path));
    println!("locks granted (alone, shared), and whether all that is done meanwhile shows:");
    granted("nobody has it open");
    let reader = fs::File::open(&path).unwrap();
    granted("a reader has it open");
    drop(reader);
    let writer = to_write(&path);
    granted("a writer has it open");
    let map = Map::of(&writer);
    granted("and through memory");
    drop(writer);
    granted("through memory alone");
    map.set(b'x');
    granted("and written to");
    drop(map);
    granted("nobody again");
    if !has_a_record(&root) {
        return;
    }
    // Which folder a line has, of a file that has names in two.
    let [a, b, c] = ["la", "lb", "lc"].map(|d| {
        fs::create_dir(root.join(d)).unwrap();
        root.join(d)
    });
    let x = place.file("la/x", "text");
    let mut watch = disk::Watch::open(&root).unwrap();
    let mut spot = watch.now();
    println!("the folders on the lines about a file with the names la\\x and lb\\y:");
    let mut lines = |what: &str, change: &dyn Fn()| {
        watch.since(&mut spot, None).unwrap().unwrap();
        change();
        let since = watch.since(&mut spot, None).unwrap().unwrap();
        let has = |d: &PathBuf| since.folders.contains(&disk::ask(d).unwrap().1.ino);
        let named = [("la", has(&a)), ("lb", has(&b)), ("lc", has(&c))];
        let named: Vec<&str> = named.iter().filter(|n| n.1).map(|n| n.0).collect();
        println!(
            "  {what}: {named:?}, all folders are listed: {}",
            since.anywhere
        );
    };
    lines("lb\\y is made", &|| fs::hard_link(&x, b.join("y")).unwrap());
    lines("lb\\y becomes lc\\y", &|| {
        fs::rename(b.join("y"), c.join("y")).unwrap()
    });
    lines("lc\\y is written to", &|| {
        write_at(&to_write(&c.join("y")), b"x", 0)
    });
    lines("lc\\y goes", &|| fs::remove_file(c.join("y")).unwrap());
}
