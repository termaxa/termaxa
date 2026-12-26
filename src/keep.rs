//! A project as it stood at one moment, kept outside it.
//!
//! What a command does to a project's files is undone by putting back what
//! was there before it ran, and this keeps that: every file and folder under
//! the project's top, `.git` and what git ignores among them. A copy is
//! whole when
//!
//!   * everything in the project is in it, but for what it names as left out;
//!   * every file was read back from the store and is what was read from the
//!     project;
//!   * it is the project at one moment, and not some files from before a
//!     change and some from after it (`take`).
//!
//! One that is less is kept as well, and says what it lacks.
//!
//! The store is a folder outside the project:
//!
//!   objects/ab/cdef..  a file's content, or a folder's list, by its SHA-256
//!   moments/p-..       one copy: when, for what, the list of the top folder
//!   seen               what the last copy saw of every file, so that the
//!                      next one reads only what has changed since
//!   lock, tmp/
//!
//! Between copies its folders take no new names and lose none (0500), and
//! its files are read-only (0400). That stops an ordinary `rm -rf`, `mv` out
//! of it and `>`; it does not stop a program that changes the permissions
//! first.
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

type Sum = [u8; 32];
type Attrs = Vec<(Vec<u8>, Vec<u8>)>;

/// A file up to this size is read, stored and compared in one piece.
const PIECE: usize = 1 << 20;
/// A build's folder past either is left out, and named.
const BUILD_FILES: u64 = 5_000;
const BUILD_BYTES: u64 = 64 << 20;
/// How long a folder left out stays left out before it is measured again.
const BUILD_AGAIN: u64 = 24 * 60 * 60 * 1000;
/// A file larger than this is named and not copied, and the rest is.
const LARGEST: u64 = 1 << 30;
/// More files than this is not a project, it is a disk.
const MOST_FILES: u64 = 300_000;
/// How many stored files each copy looks at again.
const LOOKED_AT_AGAIN: usize = 300;
/// The time every stored file is given, so that one written to since shows.
const STAMP: i64 = 1_000_000_000;

/// Why there is no copy, or what one lacks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Why {
    /// The project was never copied whole, and there is not the time to do
    /// it now.
    First,
    /// Another copy has the store.
    Busy,
    /// More has changed than there was time for.
    Time {
        files: u64,
        bytes: u64,
    },
    /// The disk is nearly full: what is left on it.
    Room(u64),
    /// With this one the copies would take more than they may.
    Full(u64, u64),
    /// The project is too large to be copied at all.
    Size(String),
    /// Files that cannot be copied, the first of them and why.
    Without {
        files: usize,
        first: String,
    },
    /// Files that did not stand still, the first of them.
    Moving(String),
    Broke(String),
}

impl std::fmt::Display for Why {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Why::First => write!(f, "the first copy of the project is still to be made"),
            Why::Busy => write!(f, "another copy was being made"),
            Why::Time { files: 0, .. } => {
                write!(f, "there was no time to look through the project")
            }
            Why::Time { files, bytes } => write!(
                f,
                "too much had changed to copy in time: {files} file(s), {}",
                size(*bytes)
            ),
            Why::Room(left) => write!(f, "the disk is nearly full: {} left", size(*left)),
            Why::Full(all, cap) => write!(
                f,
                "its copies would take {} and may take {}",
                size(*all),
                size(*cap)
            ),
            Why::Size(what) => write!(f, "the project is too large to copy: {what}"),
            Why::Without { files: 1, first } => write!(f, "without {first}"),
            Why::Without { files, first } => {
                write!(f, "without {files} files, {first} among them")
            }
            Why::Moving(first) => write!(f, "{first} kept changing while it was copied"),
            Why::Broke(what) => write!(f, "{what}"),
        }
    }
}

pub fn size(bytes: u64) -> String {
    match bytes {
        b if b >= 1 << 30 => format!("{:.1} GB", b as f64 / (1u64 << 30) as f64),
        b if b >= 1 << 20 => format!("{} MB", b >> 20),
        b if b >= 1 << 10 => format!("{} KB", b >> 10),
        b => format!("{b} B"),
    }
}

fn broke(what: &str, e: &io::Error) -> Why {
    match e.raw_os_error() {
        Some(libc::ENOSPC | libc::EDQUOT) => Why::Room(0),
        _ => Why::Broke(format!("{what}: {e}")),
    }
}

// ---- what the file system says of a thing ----

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
struct Time(i64, u32);

impl Time {
    fn plus(self, d: Duration) -> Time {
        let nanos = self.1 as u64 + d.subsec_nanos() as u64;
        Time(
            self.0 + d.as_secs() as i64 + (nanos / 1_000_000_000) as i64,
            (nanos % 1_000_000_000) as u32,
        )
    }

    fn now() -> Time {
        let d = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        Time(d.as_secs() as i64, d.subsec_nanos())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    File,
    Folder,
    Link,
    Pipe,
    Socket,
    Device,
}

impl Kind {
    fn of(m: &fs::Metadata) -> Kind {
        let t = m.file_type();
        if t.is_symlink() {
            Kind::Link
        } else if t.is_dir() {
            Kind::Folder
        } else if t.is_file() {
            Kind::File
        } else if t.is_fifo() {
            Kind::Pipe
        } else if t.is_socket() {
            Kind::Socket
        } else {
            Kind::Device
        }
    }

    fn code(self) -> u64 {
        self as u64
    }

    fn read(code: u64) -> Option<Kind> {
        [
            Kind::File,
            Kind::Folder,
            Kind::Link,
            Kind::Pipe,
            Kind::Socket,
            Kind::Device,
        ]
        .into_iter()
        .find(|k| k.code() == code)
    }
}

/// What tells that a thing is the one it was, unchanged: any write to a
/// file, change of its mode or name, or another file in its place moves one
/// of these. Not the disk's number, which is another after a restart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Facts {
    ino: u64,
    links: u64,
    size: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: Time,
    ctime: Time,
}

impl Facts {
    fn of(m: &fs::Metadata) -> Facts {
        Facts {
            ino: m.ino(),
            links: m.nlink(),
            size: m.size(),
            mode: m.mode() & 0o7777,
            uid: m.uid(),
            gid: m.gid(),
            mtime: Time(m.mtime(), m.mtime_nsec() as u32),
            ctime: Time(m.ctime(), m.ctime_nsec() as u32),
        }
    }
}

/// Whether a thing's content is in the store.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Held {
    /// Not looked into yet.
    No,
    /// It is, under `sum`.
    Yes(Sure),
    /// It cannot be, and why.
    Never(String),
    /// A folder that was not gone into, and since when (milliseconds): one a
    /// build fills, past the limits, another disk's (0), or the store's own.
    LeftOut(u64),
}

/// Whether a file whose facts are what they were still holds what was read
/// of it (`sure`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sure {
    /// It may not. It is read again in every copy.
    No,
    /// It does, but for what a program may have written through memory. It
    /// is too large to be read again in every copy, and is read once more.
    Once,
    Yes,
}

#[derive(Debug, Clone)]
struct Item {
    name: Vec<u8>,
    kind: Kind,
    facts: Facts,
    held: Held,
    /// A file's content; a folder's list.
    sum: Sum,
    /// Where a link leads.
    to: Vec<u8>,
    /// A file's; a folder's are its own (`Folder::attrs`).
    attrs: Attrs,
}

#[derive(Debug, Clone)]
struct Folder {
    /// Below the project's top, with no slash at either end.
    path: Vec<u8>,
    facts: Facts,
    attrs: Attrs,
    /// By name.
    items: Vec<Item>,
    /// Its place in the folder it is in. The top has none.
    up: Option<(usize, usize)>,
}

impl Folder {
    fn find(&self, name: &[u8]) -> Option<&Item> {
        let at = self.items.binary_search_by(|i| i.name.as_slice().cmp(name));
        at.ok().map(|at| &self.items[at])
    }
}

fn below(folder: &[u8], name: &[u8]) -> Vec<u8> {
    let mut path = Vec::with_capacity(folder.len() + 1 + name.len());
    if !folder.is_empty() {
        path.extend_from_slice(folder);
        path.push(b'/');
    }
    path.extend_from_slice(name);
    path
}

fn at(root: &Path, path: &[u8]) -> PathBuf {
    if path.is_empty() {
        root.to_path_buf()
    } else {
        root.join(OsStr::from_bytes(path))
    }
}

fn shown(path: &[u8]) -> String {
    String::from_utf8_lossy(path).into_owned()
}

fn over(until: Option<Instant>) -> bool {
    until.is_some_and(|until| Instant::now() >= until)
}

fn hash(all: &[u8]) -> Sum {
    Sha256::digest(all).into()
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    let digits = text.as_bytes();
    let pair = |p: &[u8]| u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok();
    digits
        .len()
        .is_multiple_of(2)
        .then(|| digits.chunks(2).map(pair).collect())?
}

// ---- extended attributes ----

/// The attributes a person or a program set on a file, and its access list.
/// Not the system's own (`security.*`, macOS's provenance), which cannot be
/// put back by who owns the file.
fn ours(name: &[u8]) -> bool {
    if cfg!(target_os = "macos") {
        !name.starts_with(b"com.apple.provenance")
            && !name.starts_with(b"com.apple.macl")
            && !name.starts_with(b"com.apple.lastuseddate")
    } else {
        name.starts_with(b"user.") || name.starts_with(b"system.posix_acl_")
    }
}

fn c_path(path: &Path) -> std::ffi::CString {
    std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap_or_default()
}

/// The attributes of what stands at `path`, which is no link.
fn attrs_of(path: &Path) -> Attrs {
    let path = c_path(path);
    let list = |to: *mut libc::c_char, len: usize| unsafe {
        #[cfg(target_os = "macos")]
        return libc::listxattr(path.as_ptr(), to, len, libc::XATTR_NOFOLLOW);
        #[cfg(not(target_os = "macos"))]
        return libc::llistxattr(path.as_ptr(), to, len);
    };
    let get = |name: &std::ffi::CStr, to: *mut libc::c_void, len: usize| unsafe {
        #[cfg(target_os = "macos")]
        return libc::getxattr(
            path.as_ptr(),
            name.as_ptr(),
            to,
            len,
            0,
            libc::XATTR_NOFOLLOW,
        );
        #[cfg(not(target_os = "macos"))]
        return libc::lgetxattr(path.as_ptr(), name.as_ptr(), to, len);
    };
    // Asked for with room for most, and again with as much as it says.
    let mut names = vec![0u8; 1024];
    let mut n = list(names.as_mut_ptr().cast(), names.len());
    if n < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ERANGE) {
        n = list(std::ptr::null_mut(), 0);
        names = vec![0u8; n.max(0) as usize];
        n = list(names.as_mut_ptr().cast(), names.len());
    }
    if n <= 0 {
        return Vec::new();
    }
    let mut out: Attrs = Vec::new();
    for name in names[..n as usize].split(|b| *b == 0) {
        if name.is_empty() || !ours(name) {
            continue;
        }
        let Ok(c) = std::ffi::CString::new(name) else {
            continue;
        };
        let len = get(&c, std::ptr::null_mut(), 0);
        if len < 0 {
            continue;
        }
        let mut value = vec![0u8; len as usize];
        let len = get(&c, value.as_mut_ptr().cast(), value.len());
        if len >= 0 {
            value.truncate(len as usize);
            out.push((name.to_vec(), value));
        }
    }
    out.sort();
    out
}

/// Give what stands at `path`, which is no link, these attributes and no
/// others. What cannot be set shows when the restore is checked.
fn set_attrs(path: &Path, attrs: &Attrs) {
    let now = attrs_of(path);
    let path = c_path(path);
    for (name, value) in attrs.iter().filter(|a| !now.contains(a)) {
        let Ok(name) = std::ffi::CString::new(name.as_slice()) else {
            continue;
        };
        unsafe {
            #[cfg(target_os = "macos")]
            libc::setxattr(
                path.as_ptr(),
                name.as_ptr(),
                value.as_ptr().cast(),
                value.len(),
                0,
                libc::XATTR_NOFOLLOW,
            );
            #[cfg(not(target_os = "macos"))]
            libc::lsetxattr(
                path.as_ptr(),
                name.as_ptr(),
                value.as_ptr().cast(),
                value.len(),
                0,
            );
        }
    }
    for (name, _) in now
        .iter()
        .filter(|(n, _)| !attrs.iter().any(|(m, _)| m == n))
    {
        let Ok(name) = std::ffi::CString::new(name.as_slice()) else {
            continue;
        };
        unsafe {
            #[cfg(target_os = "macos")]
            libc::removexattr(path.as_ptr(), name.as_ptr(), libc::XATTR_NOFOLLOW);
            #[cfg(not(target_os = "macos"))]
            libc::lremovexattr(path.as_ptr(), name.as_ptr());
        }
    }
}

fn set_mtime(path: &Path, t: Time) {
    let t = libc::timespec {
        tv_sec: t.0 as _,
        tv_nsec: t.1 as _,
    };
    unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            c_path(path).as_ptr(),
            [t, t].as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        );
    }
}

fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

// ---- how a list and what was seen are written down ----

#[derive(Default)]
struct Out(Vec<u8>);

impl Out {
    fn n(&mut self, mut v: u64) {
        while v >= 0x80 {
            self.0.push(v as u8 | 0x80);
            v >>= 7;
        }
        self.0.push(v as u8);
    }

    fn time(&mut self, t: Time) {
        self.n(((t.0 << 1) ^ (t.0 >> 63)) as u64);
        self.n(t.1 as u64);
    }

    fn bytes(&mut self, b: &[u8]) {
        self.n(b.len() as u64);
        self.0.extend_from_slice(b);
    }

    fn attrs(&mut self, attrs: &Attrs) {
        self.n(attrs.len() as u64);
        for (name, value) in attrs {
            self.bytes(name);
            self.bytes(value);
        }
    }

    fn facts(&mut self, f: &Facts) {
        for v in [
            f.ino,
            f.links,
            f.size,
            f.mode as u64,
            f.uid as u64,
            f.gid as u64,
        ] {
            self.n(v);
        }
        self.time(f.mtime);
        self.time(f.ctime);
    }
}

/// Reads what `Out` wrote, and gives `None` for anything that is not that.
struct In<'a>(&'a [u8]);

impl<'a> In<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if n > self.0.len() {
            return None;
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(head)
    }

    fn n(&mut self) -> Option<u64> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let b = self.take(1)?[0];
            v |= ((b & 0x7f) as u64) << shift;
            if b < 0x80 {
                return Some(v);
            }
        }
        None
    }

    fn time(&mut self) -> Option<Time> {
        let v = self.n()?;
        let secs = (v >> 1) as i64 ^ -((v & 1) as i64);
        Some(Time(secs, u32::try_from(self.n()?).ok()?))
    }

    fn bytes(&mut self) -> Option<Vec<u8>> {
        let n = usize::try_from(self.n()?).ok()?;
        Some(self.take(n)?.to_vec())
    }

    fn attrs(&mut self) -> Option<Attrs> {
        let n = self.n()?;
        (0..n)
            .map(|_| Some((self.bytes()?, self.bytes()?)))
            .collect()
    }

    fn sum(&mut self) -> Option<Sum> {
        self.take(32)?.try_into().ok()
    }

    fn facts(&mut self) -> Option<Facts> {
        Some(Facts {
            ino: self.n()?,
            links: self.n()?,
            size: self.n()?,
            mode: self.n()? as u32,
            uid: self.n()? as u32,
            gid: self.n()? as u32,
            mtime: self.time()?,
            ctime: self.time()?,
        })
    }
}

/// A folder's list, as it is stored: what a restore needs of each thing in
/// it, and nothing that differs where the project is the same.
fn list(folders: &[Folder], at: usize, inside: &HashMap<(usize, usize), usize>) -> Vec<u8> {
    let mut out = Out(vec![1]);
    let folder = &folders[at];
    out.n(folder.items.len() as u64);
    for (i, item) in folder.items.iter().enumerate() {
        out.n(item.kind.code());
        out.bytes(&item.name);
        // A folder's own facts were asked after it was listed (`look`).
        let own = inside.get(&(at, i)).map(|&f| &folders[f]);
        let facts = own.map_or(&item.facts, |f| &f.facts);
        for v in [facts.mode, facts.uid, facts.gid] {
            out.n(v as u64);
        }
        out.time(facts.mtime);
        out.attrs(own.map_or(&item.attrs, |f| &f.attrs));
        match &item.held {
            Held::Yes(_) => out.n(1),
            Held::LeftOut(_) => out.n(2),
            Held::Never(_) | Held::No => out.n(3),
        }
        match item.kind {
            Kind::File => {
                out.n(item.facts.size);
                // Which names are one file, where there is more than one.
                out.n(if item.facts.links > 1 {
                    item.facts.ino
                } else {
                    0
                });
                out.0.extend_from_slice(&item.sum);
            }
            Kind::Folder => out.0.extend_from_slice(&item.sum),
            Kind::Link => out.bytes(&item.to),
            _ => {}
        }
    }
    out.0
}

fn read_list(all: &[u8]) -> Option<Vec<Item>> {
    let mut from = In(all);
    if from.take(1)? != [1] {
        return None;
    }
    let n = from.n()?;
    let mut items = Vec::new();
    for _ in 0..n {
        let kind = Kind::read(from.n()?)?;
        let name = from.bytes()?;
        // It goes into a path. No list of ours holds one of these.
        if name.is_empty() || name == b"." || name == b".." || name.contains(&b'/') {
            return None;
        }
        let mut facts = Facts {
            mode: from.n()? as u32 & 0o7777,
            uid: from.n()? as u32,
            gid: from.n()? as u32,
            ..Facts::default()
        };
        facts.mtime = from.time()?;
        let attrs = from.attrs()?;
        let held = match from.n()? {
            1 => Held::Yes(Sure::Yes),
            2 => Held::LeftOut(0),
            3 => Held::Never(String::new()),
            _ => return None,
        };
        let (mut sum, mut to) = ([0; 32], Vec::new());
        match kind {
            Kind::File => {
                facts.size = from.n()?;
                facts.ino = from.n()?;
                sum = from.sum()?;
            }
            Kind::Folder => sum = from.sum()?,
            Kind::Link => to = from.bytes()?,
            _ => {}
        }
        items.push(Item {
            name,
            kind,
            facts,
            held,
            sum,
            to,
            attrs,
        });
    }
    from.0.is_empty().then_some(items)
}

// ---- looking at the project ----

/// The project as one look saw it.
struct Look {
    /// A folder before what is in it; the top first.
    folders: Vec<Folder>,
    /// The files whose content is to be read, by their folder and place.
    todo: Vec<(usize, usize)>,
    /// Something is not as it was before.
    changed: bool,
    /// When the last change of anything in it was over.
    latest: Time,
    files: u64,
    bytes: u64,
    /// Something that went away between its folder's list and its turn.
    moved: Option<Vec<u8>>,
    /// It is time to read a large file once more (`Sure::Once`), and this
    /// is not the copy to do it.
    again: bool,
}

/// Where a folder that may be left out for its size began.
struct Build {
    up: (usize, usize),
    stack: usize,
    folders: usize,
    todo: usize,
    files: u64,
    bytes: u64,
    latest: Time,
}

/// Go through the project once, against `before`, what was seen of it last.
///
/// A folder's own facts are asked for after it was listed and everything in
/// it was asked about, so that whatever came, went or was put in another's
/// place meanwhile shows in them.
fn look(how: &How, before: &[Folder]) -> Result<Look, Why> {
    let late = || Why::Time { files: 0, bytes: 0 };
    let top = fs::metadata(how.root).map_err(|e| broke("the project cannot be read", &e))?;
    let own = how.leave.and_then(|p| fs::metadata(p).ok());
    let own = own.map(|m| (m.dev(), m.ino()));
    let known: HashMap<&[u8], &Folder> = before.iter().map(|f| (f.path.as_slice(), f)).collect();
    let now = Time::now();
    let now_ms = now.0 as u64 * 1000;

    let mut out = Look {
        folders: Vec::with_capacity(before.len() + 1),
        todo: Vec::new(),
        changed: false,
        latest: Time::default(),
        files: 0,
        bytes: 0,
        moved: None,
        again: false,
    };
    let mut build: Option<Build> = None;
    // A folder to go into: its path, its place in the one it is in, and
    // whether a build fills it.
    type Next = (Vec<u8>, Option<(usize, usize)>, bool);
    let mut stack: Vec<Next> = vec![(Vec::new(), None, false)];
    while let Some((path, up, built)) = stack.pop() {
        if over(how.until) {
            return Err(late());
        }
        if build.as_ref().is_some_and(|b| stack.len() < b.stack) {
            build = None;
        }
        if let (true, None, Some(up)) = (built, &build, up) {
            build = Some(Build {
                up,
                stack: stack.len(),
                folders: out.folders.len(),
                todo: out.todo.len(),
                files: out.files,
                bytes: out.bytes,
                latest: out.latest,
            });
        }
        let dir = at(how.root, &path);
        let was = known.get(path.as_slice()).copied();
        let in_git = path == b".git" || path.starts_with(b".git/") || {
            path.ends_with(b"/.git") || path.windows(6).any(|w| w == b"/.git/")
        };
        let listed = (|| -> io::Result<Option<(Vec<Item>, Facts)>> {
            let mut items = Vec::with_capacity(was.map_or(8, |w| w.items.len() + 1));
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                if items.len() % 512 == 511 && over(how.until) {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                let m = match entry.metadata() {
                    Ok(m) => m,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        let name = entry.file_name().into_vec();
                        out.moved.get_or_insert_with(|| below(&path, &name));
                        continue;
                    }
                    Err(e) => return Err(e),
                };
                let name = entry.file_name().into_vec();
                let (kind, mut facts) = (Kind::of(&m), Facts::of(&m));
                let was = was.and_then(|w| w.find(&name)).filter(|w| w.kind == kind);
                let mut item = Item {
                    name,
                    kind,
                    facts,
                    held: Held::Yes(Sure::Yes),
                    // What it held, where it is still the same: of a file
                    // that changed nothing is known.
                    sum: was
                        .filter(|w| kind == Kind::Folder || w.facts == facts)
                        .map_or([0; 32], |w| w.sum),
                    to: Vec::new(),
                    attrs: Vec::new(),
                };
                if kind == Kind::Folder {
                    let left = match was.map(|w| &w.held) {
                        _ if m.dev() != top.dev() || own == Some((m.dev(), m.ino())) => Some(0),
                        Some(Held::LeftOut(since))
                            if was.is_some_and(|w| w.facts.ino == facts.ino)
                                && now_ms.saturating_sub(*since) < BUILD_AGAIN =>
                        {
                            Some(*since)
                        }
                        _ => None,
                    };
                    if let Some(since) = left {
                        // Nothing of it that changes by itself is kept.
                        facts = Facts {
                            ino: facts.ino,
                            mode: facts.mode,
                            uid: facts.uid,
                            gid: facts.gid,
                            ..Facts::default()
                        };
                        (item.held, item.facts) = (Held::LeftOut(since), facts);
                        out.changed |= was.is_none_or(|w| w.held != item.held || w.facts != facts);
                    }
                    out.changed |= was.is_none();
                    items.push(item);
                    continue;
                }
                out.latest = out.latest.max(match kind {
                    Kind::File => facts.ctime.plus(writing(facts.size)),
                    _ => facts.ctime,
                });
                let same = was.filter(|w| w.facts == facts);
                out.changed |= same.is_none();
                match kind {
                    Kind::File => {
                        out.bytes += facts.size.min(LARGEST);
                        let later = facts.ctime.plus(how.rest) < now;
                        item.held = match same.map(|w| &w.held) {
                            _ if facts.size > LARGEST => {
                                Held::Never(format!("{}, too large to copy", size(facts.size)))
                            }
                            // By a copy that nothing waits for.
                            Some(Held::Yes(Sure::Once)) if later && how.until.is_none() => Held::No,
                            Some(held @ (Held::Yes(Sure::Once | Sure::Yes) | Held::Never(_))) => {
                                out.again |= later && *held == Held::Yes(Sure::Once);
                                held.clone()
                            }
                            _ => Held::No,
                        };
                        item.attrs = same.map(|w| w.attrs.clone()).unwrap_or_default();
                    }
                    Kind::Link => match same {
                        Some(w) => item.to = w.to.clone(),
                        None => match fs::read_link(entry.path()) {
                            Ok(to) => item.to = to.into_os_string().into_vec(),
                            Err(_) => {
                                // Gone, or no link any more.
                                out.moved.get_or_insert_with(|| below(&path, &item.name));
                                continue;
                            }
                        },
                    },
                    Kind::Device => item.held = Held::Never("a device".into()),
                    _ => {}
                }
                items.push(item);
            }
            items.sort_unstable_by(|a, b| a.name.cmp(&b.name));
            match fs::symlink_metadata(&dir) {
                Ok(m) if m.is_dir() => Ok(Some((items, Facts::of(&m)))),
                Ok(_) => Ok(None),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            }
        })();
        let (items, facts) = match (listed, up) {
            (Ok(Some(listed)), _) => listed,
            (Err(e), _) if e.kind() == io::ErrorKind::TimedOut => return Err(late()),
            (Ok(None), None) => return Err(Why::Broke("the project is gone".into())),
            (Err(e), None) => return Err(broke("the project cannot be read", &e)),
            (gone, Some((folder, place))) => {
                let item = &mut out.folders[folder].items[place];
                let went = |e: &io::Error| {
                    let kind = e.kind();
                    kind == io::ErrorKind::NotFound || kind == io::ErrorKind::NotADirectory
                };
                match gone {
                    Err(e) if !went(&e) => {
                        // One that was listed before is another project.
                        out.changed |= was.is_some();
                        item.held = Held::Never(words(&e));
                    }
                    _ => {
                        item.held = Held::No;
                        out.moved.get_or_insert(path);
                    }
                }
                continue;
            }
        };
        out.files += items.len() as u64;
        out.latest = out.latest.max(facts.ctime);
        out.changed |= was.is_none_or(|w| w.facts != facts || w.items.len() != items.len());
        let attrs = match was {
            Some(w) if w.facts == facts => w.attrs.clone(),
            _ => attrs_of(&dir),
        };
        let place = out.folders.len();
        for (i, item) in items.iter().enumerate().rev() {
            match (item.kind, &item.held) {
                (Kind::File, Held::No) => out.todo.push((place, i)),
                // It could not be read, and nothing of it tells when it can.
                (Kind::File, Held::Never(_)) if item.facts.size <= LARGEST => {
                    out.todo.push((place, i))
                }
                (Kind::Folder, Held::Yes(_)) => {
                    let name = OsStr::from_bytes(&item.name);
                    let built = !in_git && crate::delete::a_build_fills(name);
                    stack.push((below(&path, &item.name), Some((place, i)), built));
                }
                _ => {}
            }
        }
        out.folders.push(Folder {
            path,
            facts,
            attrs,
            items,
            up,
        });
        if out.files > MOST_FILES {
            return Err(Why::Size(format!("more than {MOST_FILES} files")));
        }
        let past =
            |b: &Build| out.files - b.files > BUILD_FILES || out.bytes - b.bytes > BUILD_BYTES;
        if let Some(b) = build.take_if(|b| past(b)) {
            out.folders.truncate(b.folders);
            out.todo.truncate(b.todo);
            stack.truncate(b.stack);
            (out.files, out.bytes, out.latest) = (b.files, b.bytes, b.latest);
            let item = &mut out.folders[b.up.0].items[b.up.1];
            item.held = Held::LeftOut(now_ms);
            item.facts = Facts {
                ino: item.facts.ino,
                mode: item.facts.mode,
                uid: item.facts.uid,
                gid: item.facts.gid,
                ..Facts::default()
            };
            item.sum = [0; 32];
            out.changed = true;
        }
    }
    out.changed |= out.folders.len() != before.len();
    Ok(out)
}

/// An error, as a person reads it: without the number behind it.
fn words(e: &io::Error) -> String {
    let all = e.to_string();
    let end = all.find(" (os error").unwrap_or(all.len());
    all[..end].to_lowercase()
}

/// What is left out of a look, and what of it cannot be copied.
fn lacking(folders: &[Folder]) -> (Vec<String>, Option<Why>) {
    let (mut left, mut files, mut first) = (Vec::new(), 0usize, None);
    for folder in folders {
        for item in &folder.items {
            let path = || shown(&below(&folder.path, &item.name));
            match &item.held {
                Held::LeftOut(_) => left.push(path()),
                Held::Never(why) => {
                    files += 1;
                    first.get_or_insert_with(|| format!("{} ({why})", path()));
                }
                _ => {}
            }
        }
    }
    left.sort();
    (left, first.map(|first| Why::Without { files, first }))
}

/// What the clock of the project's file system is worth: how much later than
/// a change its time may read, and whether that clock is this machine's.
fn clock(root: &Path) -> (Duration, bool) {
    let others = (Duration::from_secs(2), false);
    #[cfg(test)]
    if tests::OTHERS_CLOCK.get() {
        return others;
    }
    let mut s = std::mem::MaybeUninit::<libc::statfs>::uninit();
    let ok = unsafe { libc::statfs(c_path(root).as_ptr(), s.as_mut_ptr()) } == 0;
    let fine = ok && {
        let s = unsafe { s.assume_init() };
        #[cfg(target_os = "macos")]
        {
            let name: Vec<u8> = s.f_fstypename.iter().map(|c| *c as u8).collect();
            name.starts_with(b"apfs\0")
        }
        #[cfg(not(target_os = "macos"))]
        {
            // ext4, xfs, btrfs, tmpfs, overlayfs, f2fs, zfs, bcachefs.
            const OWN: [u32; 8] = [
                0xEF53,
                0x5846_5342,
                0x9123_683E,
                0x0102_1994,
                0x794C_7630,
                0xF2F5_2010,
                0x2FC1_2FC1,
                0xCA45_1A4E,
            ];
            OWN.contains(&(s.f_type as u32))
        }
    };
    if fine {
        // A file's times are read from a clock that moves every tick, ten
        // milliseconds at the longest.
        (Duration::from_millis(20), true)
    } else {
        others
    }
}

/// How long after the time a file carries it may still be being written. A
/// call to write sets that time once, when it begins: one of 600 MB left the
/// file half written for 116 ms with nothing in its times to show it
/// (measured on ext4, Dec 25, 2026). At twenty megabytes a second, which is
/// a slow disk that everything waits for.
fn writing(size: u64) -> Duration {
    Duration::from_nanos(size.saturating_mul(50))
}

/// How long after its time a file may still change without showing it. A
/// program that writes through memory (`mmap`) moves a file's time once, and
/// again only after the system has written the page out, half a minute later
/// at most. Until then the file is read again in every copy.
pub const REST: Duration = Duration::from_secs(40);
/// But not one larger than this, which would cost more than it is worth: it
/// is read once more when that time is over.
pub const REST_SIZE: u64 = 64 << 20;

/// What is known of a file that was read at `read` and had `facts` before
/// and after.
fn sure(facts: &Facts, read: Time, tick: Duration, how: &How) -> Sure {
    let past = |wait| facts.ctime.plus(wait) < read;
    match past(tick + writing(facts.size)) {
        true if past(how.rest) => Sure::Yes,
        true if facts.size > how.rest_size => Sure::Once,
        _ => Sure::No,
    }
}

/// Whether a write shows in a file's times only when it is over, and not
/// when it begins, so that a file can be read in the middle of one and look
/// untouched. It is so on a Mac's disk (APFS, seen on Dec 25, 2026).
fn shows_late() -> bool {
    #[cfg(test)]
    if tests::SHOWS_LATE.get() {
        return true;
    }
    cfg!(target_os = "macos")
}

// ---- the store ----

/// A file of the project, for reading: never through a link, and without
/// waiting for whoever is at the other end of a pipe.
fn open(path: &Path) -> io::Result<fs::File> {
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

/// What one attempt to copy a file came to.
enum Got {
    Kept {
        sum: Sum,
        attrs: Attrs,
        wrote: u64,
    },
    /// It is not the file that was looked at any more.
    Moved,
    Not(String),
}

struct Store {
    top: PathBuf,
    lock: fs::File,
    until: Option<Instant>,
    /// The folders made writable, to be closed again.
    opened: BTreeSet<PathBuf>,
    tmp: u32,
    added: u64,
}

impl Store {
    /// The store at `top`, made when it is not there, with its lock held.
    fn open(top: &Path, until: Option<Instant>) -> Result<Store, Why> {
        let bad = |e: &io::Error| broke("the copies' folder cannot be written to", e);
        let name = top.join("lock");
        let mut how = fs::OpenOptions::new();
        how.read(true).write(true).mode(0o600);
        let mut opened = BTreeSet::new();
        let lock = match how.open(&name) {
            Ok(lock) => lock,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let mut make = fs::DirBuilder::new();
                make.recursive(true).mode(0o700);
                make.create(top).map_err(|e| bad(&e))?;
                set_mode(top, 0o700).map_err(|e| bad(&e))?;
                opened.insert(top.to_path_buf());
                how.create(true).open(&name).map_err(|e| bad(&e))?
            }
            Err(e) => return Err(bad(&e)),
        };
        let mut store = Store {
            top: top.to_path_buf(),
            lock,
            until: Some(until.unwrap_or_else(|| Instant::now() + Duration::from_secs(60))),
            opened,
            tmp: 0,
            added: 0,
        };
        use std::os::fd::AsRawFd;
        while unsafe { libc::flock(store.lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            if over(store.until) {
                // Whoever has it closes what it opened.
                store.opened.clear();
                return Err(Why::Busy);
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        store.until = until;
        // What a copy that was cut short left behind: nobody else has the
        // lock, so nobody is writing it.
        let left = fs::read_dir(top.join("tmp"))
            .into_iter()
            .flatten()
            .flatten();
        for file in left {
            let _ = fs::remove_file(file.path());
        }
        Ok(store)
    }

    /// Let new names into `dir`, until the store is let go.
    fn writable(&mut self, dir: &Path) -> io::Result<()> {
        if self.opened.contains(dir) {
            return Ok(());
        }
        match set_mode(dir, 0o700) {
            Err(e) if e.kind() == io::ErrorKind::NotFound && dir != self.top => {
                let parent = dir.parent().unwrap_or(&self.top).to_path_buf();
                self.writable(&parent)?;
                fs::DirBuilder::new().mode(0o700).create(dir)?;
            }
            done => done?,
        }
        self.opened.insert(dir.to_path_buf());
        Ok(())
    }

    fn close(&mut self) {
        for dir in std::mem::take(&mut self.opened).iter().rev() {
            // What is being written stays where it can be taken away.
            if !dir.ends_with("tmp") {
                let _ = set_mode(dir, 0o500);
            }
        }
    }

    fn shelf(&self, first: u8) -> PathBuf {
        self.top.join("objects").join(format!("{first:02x}"))
    }

    fn object(&self, sum: &Sum) -> PathBuf {
        self.shelf(sum[0]).join(hex(&sum[1..]))
    }

    /// Whether the store holds this, as it was left: not a proof of what is
    /// in it, which is read again before anything is put back from it.
    fn holds(&self, sum: &Sum, size: Option<u64>) -> bool {
        fs::symlink_metadata(self.object(sum)).is_ok_and(|m| {
            m.is_file()
                && size.is_none_or(|size| m.size() == size)
                && m.mode() & 0o777 == 0o400
                && m.mtime() == STAMP
        })
    }

    /// A new file to write into.
    fn sheet(&mut self) -> Result<(PathBuf, fs::File), Why> {
        let bad = |e: &io::Error| broke("the copy cannot be written", e);
        let dir = self.top.join("tmp");
        self.writable(&dir).map_err(|e| bad(&e))?;
        self.tmp += 1;
        let path = dir.join(format!("{}-{}", std::process::id(), self.tmp));
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|e| bad(&e))?;
        Ok((path, file))
    }

    /// Finish a file: its time, its mode, and on its way to the disk.
    fn seal(&self, file: &fs::File) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        // Its data goes out now, unwaited for. On ext4 what a rename and a
        // delete do to the disk is written in the order it was done, so a
        // power cut does not leave the delete without the copy.
        #[cfg(target_os = "linux")]
        unsafe {
            libc::sync_file_range(file.as_raw_fd(), 0, 0, libc::SYNC_FILE_RANGE_WRITE);
        }
        let t = libc::timespec {
            tv_sec: STAMP as _,
            tv_nsec: 0,
        };
        if unsafe { libc::futimens(file.as_raw_fd(), [t, t].as_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        file.set_permissions(fs::Permissions::from_mode(0o400))
    }

    fn place(&mut self, from: &Path, sum: &Sum, size: u64) -> io::Result<()> {
        self.writable(&self.shelf(sum[0]))?;
        fs::rename(from, self.object(sum))?;
        self.added += size;
        if !self.holds(sum, Some(size)) {
            // A Windows drive under WSL that is mounted without them.
            let said = "its disk keeps no permissions or no times, which a copy is told by";
            return Err(io::Error::other(said));
        }
        Ok(())
    }

    /// Take away what this copy `wrote` and none of `folders` has any more: a
    /// file that is written to all the time is kept once, and not once for
    /// each look at it. What that was in files and bytes is the answer.
    fn let_go(&mut self, wrote: &mut Vec<(Sum, u64)>, folders: &[Folder]) -> (u64, u64) {
        if wrote.is_empty() {
            return (0, 0);
        }
        let items = folders.iter().flat_map(|f| &f.items);
        let has: HashSet<Sum> = items.map(|i| i.sum).collect();
        let (mut files, mut bytes) = (0, 0);
        wrote.retain(|(sum, size)| {
            let stays = has.contains(sum) || fs::remove_file(self.object(sum)).is_err();
            if !stays {
                files += 1;
                bytes += size;
            }
            stays
        });
        self.added -= bytes;
        (files, bytes)
    }

    /// Store `all`, unless it is there already, and read it back.
    fn put(&mut self, all: &[u8]) -> Result<(Sum, u64), Why> {
        let sum = hash(all);
        let size = all.len() as u64;
        if self.holds(&sum, Some(size)) {
            return Ok((sum, 0));
        }
        let (tmp, mut file) = self.sheet()?;
        let done = (|| {
            file.write_all(all)?;
            self.seal(&file)?;
            if fs::read(&tmp)? != all {
                return Err(io::Error::other(
                    "what was read back is not what was written",
                ));
            }
            self.place(&tmp, &sum, size)
        })();
        if let Err(e) = done {
            let _ = fs::remove_file(&tmp);
            return Err(broke("the copy cannot be written", &e));
        }
        Ok((sum, size))
    }

    /// Copy the file at `path`, which is to be the one `facts` are of.
    fn keep(&mut self, path: &Path, facts: &Facts) -> Result<Got, Why> {
        let is = |f: &fs::File| f.metadata().is_ok_and(|m| Facts::of(&m) == *facts);
        let mut from = match open(path) {
            Ok(f) => f,
            Err(e) => {
                let gone = [libc::ENOENT, libc::ENOTDIR, libc::ELOOP];
                return Ok(match e.raw_os_error() {
                    Some(n) if gone.contains(&n) => Got::Moved,
                    _ => Got::Not(words(&e)),
                });
            }
        };
        if !is(&from) {
            return Ok(Got::Moved);
        }
        if facts.size <= PIECE as u64 {
            let mut all = Vec::with_capacity(facts.size as usize + 1);
            if let Err(e) = (&mut from).take(facts.size + 1).read_to_end(&mut all) {
                return Ok(Got::Not(words(&e)));
            }
            let attrs = attrs_of(path);
            if !is(&from) || all.len() as u64 != facts.size {
                return Ok(Got::Moved);
            }
            let (sum, wrote) = self.put(&all)?;
            return Ok(Got::Kept { sum, attrs, wrote });
        }
        let (tmp, mut to) = self.sheet()?;
        let done = self.keep_large(path, facts, &mut from, &tmp, &mut to);
        if !matches!(done, Ok(Got::Kept { wrote: 1.., .. })) {
            let _ = fs::remove_file(&tmp);
        }
        done
    }

    fn keep_large(
        &mut self,
        path: &Path,
        facts: &Facts,
        from: &mut fs::File,
        tmp: &Path,
        to: &mut fs::File,
    ) -> Result<Got, Why> {
        let bad = |e: &io::Error| broke("the copy cannot be written", e);
        let late = Why::Time {
            files: 1,
            bytes: facts.size,
        };
        let mut piece = vec![0u8; PIECE];
        let (mut hasher, mut size) = (Sha256::new(), 0u64);
        loop {
            if over(self.until) {
                return Err(late);
            }
            match from.read(&mut piece) {
                Ok(0) => break,
                Ok(n) => {
                    hasher.update(&piece[..n]);
                    to.write_all(&piece[..n]).map_err(|e| bad(&e))?;
                    size += n as u64;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Ok(Got::Not(words(&e))),
            }
        }
        let sum: Sum = hasher.finalize().into();
        let attrs = attrs_of(path);
        let still = from.metadata().is_ok_and(|m| Facts::of(&m) == *facts);
        if !still || size != facts.size {
            return Ok(Got::Moved);
        }
        if self.holds(&sum, Some(size)) {
            let wrote = 0;
            return Ok(Got::Kept { sum, attrs, wrote });
        }
        self.seal(to).map_err(|e| bad(&e))?;
        if self.sum_of(tmp)? != sum {
            return Err(Why::Broke(format!(
                "what was read back of {} is not what was written",
                path.display()
            )));
        }
        self.place(tmp, &sum, size).map_err(|e| bad(&e))?;
        let wrote = size;
        Ok(Got::Kept { sum, attrs, wrote })
    }

    /// The SHA-256 of a file of the store.
    fn sum_of(&self, path: &Path) -> Result<Sum, Why> {
        let from = fs::File::open(path);
        let from = from.map_err(|e| broke("the copy cannot be read back", &e))?;
        self.sum_read(from)
    }

    fn sum_read(&self, mut from: fs::File) -> Result<Sum, Why> {
        let bad = |e: &io::Error| broke("the copy cannot be read back", e);
        let mut piece = vec![0u8; PIECE];
        let mut hasher = Sha256::new();
        loop {
            if over(self.until) {
                return Err(Why::Time { files: 1, bytes: 0 });
            }
            match from.read(&mut piece).map_err(|e| bad(&e))? {
                0 => return Ok(hasher.finalize().into()),
                n => hasher.update(&piece[..n]),
            }
        }
    }

    /// Where a write shows late (`shows_late`), the first of the files just
    /// `read` that was written to meanwhile, and none of what was read of it
    /// is taken for sure. Each comes with the time its reading was over.
    ///
    /// A write that was under way then is over after as long as one of the
    /// file's size takes (`writing`), and shows. A file larger than a piece is
    /// not waited for that long: it is read again after as long as a piece
    /// takes, and has other bytes in it if a write went on. Where the copy
    /// has `stopped`, nothing is waited for or read again, and what that
    /// leaves open is not taken for sure either.
    fn settle(
        &self,
        how: &How,
        folders: &mut [Folder],
        read: &[((usize, usize), Instant)],
        stopped: bool,
    ) -> Result<Option<Vec<u8>>, Why> {
        let mut first = None;
        for (n, &((f, i), done)) in read.iter().enumerate() {
            let item = &folders[f].items[i];
            let path = below(&folders[f].path, &item.name);
            let here = at(how.root, &path);
            let large = item.facts.size > PIECE as u64;
            let due = done + writing(item.facts.size.min(PIECE as u64));
            let still = if stopped {
                Ok(!large && Instant::now() >= due && self.is_still(&here, item) == Ok(true))
            } else if how.until.is_some_and(|until| due >= until) {
                Err(Why::Time { files: 0, bytes: 0 })
            } else {
                std::thread::sleep(due.saturating_duration_since(Instant::now()));
                self.is_still(&here, item)
            };
            // Not taken for sure, it is read again in the next look.
            let open = match still {
                Ok(true) => continue,
                Ok(false) => &read[n..=n],
                Err(_) => &read[n..],
            };
            for &((f, i), _) in open {
                folders[f].items[i].held = Held::Yes(Sure::No);
            }
            still?;
            first.get_or_insert(path);
        }
        Ok(first)
    }

    /// Whether the file at `path` is the one that was read, as far as its
    /// facts tell, and a large one its content.
    fn is_still(&self, path: &Path, item: &Item) -> Result<bool, Why> {
        let same = |m: io::Result<fs::Metadata>| m.is_ok_and(|m| Facts::of(&m) == item.facts);
        if item.facts.size <= PIECE as u64 {
            return Ok(same(fs::symlink_metadata(path)));
        }
        let Ok(from) = open(path) else {
            return Ok(false);
        };
        if !same(from.metadata()) {
            return Ok(false);
        }
        match self.sum_read(from) {
            Err(why @ Why::Time { .. }) => Err(why),
            sum => Ok(sum.is_ok_and(|sum| sum == item.sum) && same(fs::symlink_metadata(path))),
        }
    }

    /// A folder's list, read and checked.
    fn list(&self, sum: &Sum) -> Option<Vec<Item>> {
        let all = fs::read(self.object(sum)).ok()?;
        (hash(&all) == *sum).then(|| read_list(&all))?
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        self.close();
        use std::os::fd::AsRawFd;
        unsafe { libc::flock(self.lock.as_raw_fd(), libc::LOCK_UN) };
    }
}

// ---- what was seen last, and the copies made ----

/// What the last copy saw of the project, and how it left the store.
struct Index {
    root: Vec<u8>,
    folders: Vec<Folder>,
    last: Option<Last>,
    /// Whether the project was still as `last` has it when it was last seen.
    current: bool,
    /// Every folder of objects as it was left: a file that was taken out of
    /// one, or put in, moves its times.
    shelves: BTreeMap<u8, (Time, Time)>,
    stored: u64,
    /// Until when the project is not tried again in front of a command,
    /// having been found too large to copy, and why.
    refused: Option<(u64, String)>,
    /// When old copies were last taken away.
    tidied: u64,
}

/// The newest copy.
#[derive(Clone, PartialEq, Eq)]
struct Last {
    id: String,
    top: Sum,
    lacks: Option<String>,
    left_out: Vec<String>,
}

fn millis() -> u64 {
    let now = Time::now();
    now.0 as u64 * 1000 + now.1 as u64 / 1_000_000
}

impl Index {
    fn new(root: &Path) -> Index {
        Index {
            root: root.as_os_str().as_bytes().to_vec(),
            folders: Vec::new(),
            last: None,
            current: false,
            shelves: BTreeMap::new(),
            stored: 0,
            refused: None,
            tidied: millis(),
        }
    }

    fn write(&self) -> Vec<u8> {
        let mut out = Out(vec![1]);
        out.bytes(&self.root);
        out.n(self.current as u64);
        out.n(self.stored);
        out.n(self.last.is_some() as u64);
        if let Some(last) = &self.last {
            out.bytes(last.id.as_bytes());
            out.0.extend_from_slice(&last.top);
            out.bytes(last.lacks.as_deref().unwrap_or("").as_bytes());
            out.n(last.left_out.len() as u64);
            for name in &last.left_out {
                out.bytes(name.as_bytes());
            }
        }
        let (at, what) = self.refused.clone().unwrap_or_default();
        out.n(at);
        out.bytes(what.as_bytes());
        out.n(self.tidied);
        out.n(self.shelves.len() as u64);
        for (first, (mtime, ctime)) in &self.shelves {
            out.n(*first as u64);
            out.time(*mtime);
            out.time(*ctime);
        }
        out.n(self.folders.len() as u64);
        for folder in &self.folders {
            out.bytes(&folder.path);
            out.facts(&folder.facts);
            out.attrs(&folder.attrs);
            out.n(folder.items.len() as u64);
            for item in &folder.items {
                out.n(item.kind.code());
                out.bytes(&item.name);
                out.facts(&item.facts);
                match &item.held {
                    Held::No => out.n(0),
                    Held::Yes(Sure::No) => out.n(1),
                    Held::Yes(Sure::Yes) => out.n(2),
                    Held::Yes(Sure::Once) => out.n(5),
                    Held::Never(why) => {
                        out.n(3);
                        out.bytes(why.as_bytes());
                    }
                    Held::LeftOut(since) => {
                        out.n(4);
                        out.n(*since);
                    }
                }
                match item.kind {
                    Kind::File | Kind::Folder => out.0.extend_from_slice(&item.sum),
                    Kind::Link => out.bytes(&item.to),
                    _ => {}
                }
                out.attrs(&item.attrs);
            }
        }
        let sum = hash(&out.0);
        out.0.extend_from_slice(&sum);
        out.0
    }

    fn read(all: &[u8]) -> Option<Index> {
        let (body, sum) = all.split_at_checked(all.len().checked_sub(32)?)?;
        if hash(body) != sum {
            return None;
        }
        let mut from = In(body);
        let text = |b: Vec<u8>| String::from_utf8(b).ok();
        if from.take(1)? != [1] {
            return None;
        }
        let root = from.bytes()?;
        let current = from.n()? == 1;
        let stored = from.n()?;
        let last = match from.n()? {
            0 => None,
            _ => Some(Last {
                id: text(from.bytes()?)?,
                top: from.sum()?,
                lacks: text(from.bytes()?).filter(|t| !t.is_empty()),
                left_out: (0..from.n()?)
                    .map(|_| text(from.bytes()?))
                    .collect::<Option<_>>()?,
            }),
        };
        let (at, what) = (from.n()?, text(from.bytes()?)?);
        let tidied = from.n()?;
        let shelves = (0..from.n()?)
            .map(|_| Some((from.n()? as u8, (from.time()?, from.time()?))))
            .collect::<Option<_>>()?;
        let folders = (0..from.n()?)
            .map(|_| {
                let (path, facts, attrs) = (from.bytes()?, from.facts()?, from.attrs()?);
                let items = (0..from.n()?)
                    .map(|_| {
                        let kind = Kind::read(from.n()?)?;
                        let (name, facts) = (from.bytes()?, from.facts()?);
                        let held = match from.n()? {
                            0 => Held::No,
                            1 => Held::Yes(Sure::No),
                            2 => Held::Yes(Sure::Yes),
                            5 => Held::Yes(Sure::Once),
                            3 => Held::Never(text(from.bytes()?)?),
                            4 => Held::LeftOut(from.n()?),
                            _ => return None,
                        };
                        let (mut sum, mut to) = ([0; 32], Vec::new());
                        match kind {
                            Kind::File | Kind::Folder => sum = from.sum()?,
                            Kind::Link => to = from.bytes()?,
                            _ => {}
                        }
                        Some(Item {
                            name,
                            kind,
                            facts,
                            held,
                            sum,
                            to,
                            attrs: from.attrs()?,
                        })
                    })
                    .collect::<Option<_>>()?;
                Some(Folder {
                    path,
                    facts,
                    attrs,
                    items,
                    up: None,
                })
            })
            .collect::<Option<_>>()?;
        from.0.is_empty().then_some(Index {
            root,
            folders,
            last,
            current,
            shelves,
            stored,
            refused: (at > 0).then_some((at, what)),
            tidied,
        })
    }
}

/// One copy of the project.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Moment {
    pub id: String,
    pub ts_ms: u64,
    pub ts: String,
    /// The project's top folder.
    pub root: String,
    /// The command it was made in front of.
    pub before: String,
    pub files: u64,
    pub bytes: u64,
    /// What it lacks. `None` when it is whole.
    pub lacks: Option<String>,
    pub left_out: Vec<String>,
    /// The stored list whose one entry is the top folder.
    top: String,
}

impl Store {
    /// What the last copy saw, when it was of the project at `root`.
    fn index(&self, root: &Path) -> Option<Index> {
        let all = fs::read(self.top.join("seen")).ok()?;
        Index::read(&all).filter(|i| i.root == root.as_os_str().as_bytes())
    }

    /// Put `all` at `name` in the store, in one step.
    fn write(&mut self, dir: &Path, name: &str, all: &[u8]) -> Result<(), Why> {
        let (tmp, mut file) = self.sheet()?;
        let done = (|| {
            file.write_all(all)?;
            self.seal(&file)?;
            self.writable(dir)?;
            fs::rename(&tmp, dir.join(name))
        })();
        done.map_err(|e| {
            let _ = fs::remove_file(&tmp);
            broke("the copy's record cannot be written", &e)
        })
    }

    /// Write down what was seen, after closing the folders of objects that
    /// were opened, whose times are part of it.
    fn write_index(&mut self, index: &mut Index) -> Result<(), Why> {
        let objects = self.top.join("objects");
        let shelves: Vec<PathBuf> = self
            .opened
            .iter()
            .filter(|d| d.parent() == Some(&objects))
            .cloned()
            .collect();
        for shelf in shelves {
            let first = shelf.file_name().and_then(|n| n.to_str());
            let first = first.and_then(|n| u8::from_str_radix(n, 16).ok());
            let _ = set_mode(&shelf, 0o500);
            self.opened.remove(&shelf);
            if let (Some(first), Ok(m)) = (first, fs::symlink_metadata(&shelf)) {
                let facts = Facts::of(&m);
                index.shelves.insert(first, (facts.mtime, facts.ctime));
            }
        }
        index.stored += std::mem::take(&mut self.added);
        let top = self.top.clone();
        self.write(&top, "seen", &index.write())
    }

    /// Whether anything in the store is not as it was left, and if so
    /// which of the project's files are to be copied again: every folder of
    /// objects is looked at, and some of the files, others each time.
    fn disturbed(&mut self, index: &mut Index) -> bool {
        let mut odd: HashSet<u8> = HashSet::new();
        for (first, times) in &index.shelves {
            let now = fs::symlink_metadata(self.shelf(*first)).map(|m| Facts::of(&m));
            if !now.is_ok_and(|f| (f.mtime, f.ctime) == *times && f.mode == 0o500) {
                odd.insert(*first);
            }
        }
        let files = |i: &&Item| i.kind == Kind::File && matches!(i.held, Held::Yes(_));
        let all: usize = index.folders.iter().map(|f| f.items.len()).sum();
        let from = millis() as usize % all.max(1);
        let ring = index.folders.iter().flat_map(|f| &f.items);
        for item in ring
            .clone()
            .skip(from)
            .chain(ring.take(from))
            .filter(files)
            .take(LOOKED_AT_AGAIN)
        {
            if !odd.contains(&item.sum[0]) && !self.holds(&item.sum, Some(item.facts.size)) {
                odd.insert(item.sum[0]);
            }
        }
        if odd.is_empty() {
            return false;
        }
        for item in index.folders.iter_mut().flat_map(|f| &mut f.items) {
            if files(&&*item)
                && odd.contains(&item.sum[0])
                && !self.holds(&item.sum, Some(item.facts.size))
            {
                item.held = Held::No;
            }
        }
        for first in odd {
            // Closed again, and its times taken, when all is written.
            index.shelves.remove(&first);
            let _ = self.writable(&self.shelf(first));
        }
        true
    }
}

fn read_moment(path: &Path) -> Option<Moment> {
    let all = fs::read_to_string(path).ok()?;
    let (body, sum) = all.trim_end().rsplit_once('\n')?;
    if hex(&hash(body.as_bytes())) != sum {
        return None;
    }
    let moment: Moment = serde_json::from_str(body).ok()?;
    (path.file_name()? == moment.id.as_str()).then_some(moment)
}

/// Every copy of a project, the oldest first.
pub fn moments(store: &Path) -> Vec<Moment> {
    let names = fs::read_dir(store.join("moments")).into_iter().flatten();
    let mut all: Vec<Moment> = names
        .flatten()
        .filter_map(|e| read_moment(&e.path()))
        .collect();
    all.sort_by(|a, b| (a.ts_ms, &a.id).cmp(&(b.ts_ms, &b.id)));
    all
}

/// What the copies in a store take, as last written down.
pub fn stored(store: &Path) -> Option<u64> {
    let all = fs::read(store.join("seen")).ok()?;
    Index::read(&all).map(|i| i.stored)
}

/// What is left on the disk the store is on. Under WSL that disk is a file
/// on a Windows drive, which is full long before Linux says so.
fn room(store: &Path) -> u64 {
    let left = |path: &Path| {
        let mut s = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        let ok = unsafe { libc::statvfs(c_path(path).as_ptr(), s.as_mut_ptr()) } == 0;
        ok.then(|| {
            let s = unsafe { s.assume_init() };
            #[allow(clippy::unnecessary_cast)]
            (s.f_bavail as u64).saturating_mul(s.f_frsize as u64)
        })
    };
    let here = left(store).unwrap_or(u64::MAX);
    let wsl = fs::read_to_string("/proc/sys/kernel/osrelease")
        .is_ok_and(|v| v.to_ascii_lowercase().contains("microsoft"));
    let drive = Path::new("/mnt/c");
    match wsl && drive.is_dir() {
        true => here.min(left(drive).unwrap_or(u64::MAX)),
        false => here,
    }
}

// ---- taking a copy ----

/// What to copy, where to, and how much it may cost.
pub struct How<'a> {
    pub root: &'a Path,
    pub store: &'a Path,
    /// When a copy in front of a command is given up. `None` for one that
    /// nothing waits for.
    pub until: Option<Instant>,
    /// The command it is made in front of.
    pub before: &'a str,
    /// A folder never to go into: Termaxa's own.
    pub leave: Option<&'a Path>,
    /// How much all the copies of this project may take.
    pub cap: u64,
    /// How much is to stay free on the disk.
    pub spare: u64,
    /// `REST` and `REST_SIZE`.
    pub rest: Duration,
    pub rest_size: u64,
}

/// The copy that holds the project as it is.
#[derive(Debug, Clone)]
pub struct Copy {
    /// The last one's, when nothing has changed since.
    pub id: String,
    /// What it lacks. `None` when it is whole.
    pub lacks: Option<String>,
    pub left_out: Vec<String>,
    pub files: u64,
    pub new_files: u64,
    pub new_bytes: u64,
    /// What all copies of the project take on the disk.
    pub stored: u64,
    /// It is time to take old ones away (`tidy`).
    pub untidy: bool,
    /// It is time for a copy that nothing waits for: a large file is to be
    /// read once more.
    pub again: bool,
}

/// How many times a project that does not stand still is looked through
/// again, where no time ends it. It ends sooner once what was copied again
/// for that comes to an eighth of what all copies may take.
const LOOKS: u32 = 60;

/// Copy the project as it is now, or say that the last copy still is it.
///
/// **One moment.** Files are read one after the other, and a program that
/// moves what is in one into another meanwhile would leave a copy of
/// something that never was. Everything carries the time of its last change,
/// set by the system. When every change there was is over before a look
/// begins, every file and every folder's list was, at the time it began,
/// what the look then found: that is the moment. Where something was, or where
/// the times are another machine's, the project is looked through again
/// until two looks one after the other find the same, and the moment is the
/// one between them. One that never stands still is kept as it was read, and
/// says so.
///
/// Where a write shows only when it is over (`shows_late`), the moment is
/// before every write that was still under way: a file it goes to is held as
/// it was, and one that was read in the middle of it is read again (`settle`).
pub fn take(how: &How) -> Result<Copy, Why> {
    let mut store = Store::open(how.store, how.until)?;
    Ok(take_into(&mut store, how)?.0)
}

fn take_into(store: &mut Store, how: &How) -> Result<(Copy, Vec<Folder>), Why> {
    let known = store.index(how.root);
    let mut index = known.unwrap_or_else(|| Index::new(how.root));
    let copy = copy_into(store, how, &mut index);
    if copy.is_err() && store.added > 0 {
        // What was stored stays, and the next copy goes on from there.
        index.current = false;
        let _ = store.write_index(&mut index);
    }
    Ok((copy?, index.folders))
}

fn copy_into(store: &mut Store, how: &How, index: &mut Index) -> Result<Copy, Why> {
    if let (Some((until, what)), true) = (&index.refused, how.until.is_some()) {
        if millis() < *until {
            return Err(Why::Size(what.clone()));
        }
    }
    let first = index.last.is_none();
    let no_time = |files, bytes| match first {
        true => Why::First,
        false => Why::Time { files, bytes },
    };
    let mut odd = store.disturbed(index);
    if let Some(last) = &index.last {
        let record = store.top.join("moments").join(&last.id);
        if !store.holds(&last.top, None) || fs::symlink_metadata(record).is_err() {
            (index.last, odd) = (None, true);
        }
    }
    let (tick, ours) = clock(how.root);
    let late = shows_late();
    let (mut new_files, mut new_bytes) = (0, 0);
    // What this copy wrote, and how much it copied after its first look.
    let (mut wrote_here, mut copied_again) = (Vec::new(), 0);
    // Whether the project is not what the last copy has, and whether what
    // was seen of it is worth writing down anew.
    let (mut other, mut anew) = (odd || !index.current, odd || !index.current);
    let mut looks = 0;
    // The look before this one, and what of it did not stand still. Where
    // the time is over in the middle of another, it is the copy.
    let mut last: Option<Look> = None;
    let kept_moving = |look: Look| {
        let moved = look.moved.clone();
        let moved = moved.or_else(|| last_changed(&look.folders));
        let why = Why::Moving(shown(&moved.unwrap_or_default()));
        (look, Some(why))
    };
    let (mut seen, moving) = loop {
        let start = Time::now();
        let before = last.as_ref().map_or(&index.folders, |look| &look.folders);
        let mut look = match (look(how, before), last.take()) {
            (Err(Why::Size(what)), _) => return Err(too_large(store, index, what)),
            (Err(Why::Time { .. }), Some(last)) => break kept_moving(last),
            (Err(Why::Time { files, bytes }), None) => return Err(no_time(files, bytes)),
            (looked, before) => {
                last = before;
                looked?
            }
        };
        let todo = std::mem::take(&mut look.todo);
        let cost = |left: &[(usize, usize)], folders: &[Folder]| {
            let items = left.iter().map(|&(f, i)| &folders[f].items[i]);
            let sizes = items.filter(|i| i.held == Held::No).map(|i| i.facts.size);
            sizes.fold((0u64, 0u64), |(n, all), size| (n + 1, all + size))
        };
        let (files, bytes) = cost(&todo, &look.folders);
        // Not what is only read again (`sure`): that is there already.
        let new = |&&(f, i): &&(usize, usize)| look.folders[f].items[i].sum == [0; 32];
        let new: Vec<(usize, usize)> = todo.iter().filter(new).copied().collect();
        let (_, more) = cost(&new, &look.folders);
        if more > 0 {
            let left = room(how.store);
            let all = index.stored + store.added + more;
            let why = match left < how.spare.saturating_add(more) {
                true => Some(Why::Room(left)),
                false if all > how.cap => Some(Why::Full(all, how.cap)),
                false => None,
            };
            if let Some(why) = why {
                match last {
                    Some(last) => break kept_moving(last),
                    None => return Err(why),
                }
            }
        }
        if let Some(until) = how.until {
            // A gigabyte and twenty thousand files a second, which is more
            // than most disks do: what cannot be done even so is not begun.
            let best = Duration::from_nanos(bytes.saturating_add(files * 50_000));
            if Instant::now() + best > until {
                match last {
                    Some(last) => break kept_moving(last),
                    None => return Err(no_time(files, bytes)),
                }
            }
        }
        let mut content = false;
        let mut stopped = None;
        // What this look read that was not in the store, where that is to be
        // settled.
        let mut read = Vec::new();
        for (n, &(f, i)) in todo.iter().enumerate() {
            let folder = &look.folders[f];
            let path = below(&folder.path, &folder.items[i].name);
            let facts = folder.items[i].facts;
            let read_at = Time::now();
            let got = match over(how.until) {
                true => Err(Why::Time { files: 0, bytes: 0 }),
                false => store.keep(&at(how.root, &path), &facts),
            };
            copied_again += match &got {
                Ok(Got::Kept { wrote, .. }) if looks > 0 => *wrote,
                // Read for nothing.
                Ok(Got::Moved) if looks > 0 => facts.size,
                _ => 0,
            };
            let item = &mut look.folders[f].items[i];
            match got {
                Ok(Got::Kept { sum, attrs, wrote }) => {
                    if late && item.sum != sum {
                        read.push(((f, i), Instant::now()));
                    }
                    content |= item.sum != sum || item.attrs != attrs;
                    let sure = sure(&facts, read_at, tick, how);
                    anew |= sure != Sure::No;
                    item.held = Held::Yes(sure);
                    (item.sum, item.attrs) = (sum, attrs);
                    if wrote > 0 {
                        wrote_here.push((sum, wrote));
                        new_files += 1;
                        new_bytes += wrote;
                    }
                }
                Ok(Got::Moved) => {
                    look.moved.get_or_insert(path);
                }
                Ok(Got::Not(why)) => {
                    let held = Held::Never(why);
                    content |= item.held != held;
                    item.held = held;
                }
                Err(why) => {
                    stopped = Some((n, why));
                    break;
                }
            }
        }
        match store.settle(how, &mut look.folders, &read, stopped.is_some()) {
            Ok(None) => {}
            Ok(Some(path)) => {
                look.moved.get_or_insert(path);
            }
            Err(why) => stopped = Some((todo.len(), why)),
        }
        match (stopped, last.take()) {
            (Some((_, Why::Time { .. })), Some(last)) => break kept_moving(last),
            (Some((n, why)), _) => {
                let (files, bytes) = cost(&todo[n..], &look.folders);
                index.folders = look.folders;
                return Err(match why {
                    Why::Time { .. } => no_time(files, bytes),
                    why => why,
                });
            }
            // The look before this one is needed no more. Where the store was
            // found disturbed, what was written may be what an older copy
            // had lost.
            (None, Some(_)) if !odd => {
                let (files, bytes) = store.let_go(&mut wrote_here, &look.folders);
                (new_files, new_bytes) = (new_files - files, new_bytes - bytes);
            }
            (None, _) => {}
        }
        other |= look.changed || content;
        let quiet = ours && look.latest.plus(tick) < start;
        let still = looks > 0 && !look.changed && !content;
        if look.moved.is_none() && (quiet || still) {
            break (look, None);
        }
        looks += 1;
        if over(how.until) || looks > LOOKS || copied_again > how.cap / 8 {
            break kept_moving(look);
        }
        last = Some(look);
        std::thread::sleep(tick.min(Duration::from_millis(20)));
        #[cfg(test)]
        tests::BETWEEN_LOOKS.with_borrow_mut(|go| go.iter_mut().for_each(|go| go()));
    };
    if moving.is_some() && !odd {
        // What a look that was not finished had written.
        let (files, bytes) = store.let_go(&mut wrote_here, &seen.folders);
        (new_files, new_bytes) = (new_files - files, new_bytes - bytes);
    }

    let (left_out, without) = lacking(&seen.folders);
    let lacks = moving.clone().or(without).map(|why| why.to_string());
    let same = |last: &Last| last.lacks == lacks && last.left_out == left_out;
    let (files, again, tidied) = (seen.files, seen.again, index.tidied);
    let done = |last: Last, stored| {
        Ok(Copy {
            id: last.id,
            lacks: last.lacks,
            left_out: last.left_out,
            files,
            new_files,
            new_bytes,
            stored,
            untidy: stored > how.cap / 10 * 9 || millis() > tidied + BUILD_AGAIN,
            again,
        })
    };
    if let (false, Some(last)) = (other, index.last.clone().filter(same)) {
        index.folders = seen.folders;
        if anew {
            store.write_index(index)?;
        }
        return done(last, index.stored);
    }

    // The lists, from the innermost folders out: a folder's holds the names
    // of its folders' lists.
    let places = seen.folders.iter().enumerate();
    let inside: HashMap<(usize, usize), usize> = places
        .filter_map(|(f, folder)| Some((folder.up?, f)))
        .collect();
    let mut top = [0; 32];
    for f in (0..seen.folders.len()).rev() {
        let all = list(&seen.folders, f, &inside);
        let sum = hash(&all);
        let up = seen.folders[f].up;
        let known = up.map(|(folder, place)| seen.folders[folder].items[place].sum);
        if odd || known != Some(sum) {
            store.put(&all)?;
        }
        match up {
            Some((folder, place)) => seen.folders[folder].items[place].sum = sum,
            None => top = sum,
        }
    }
    let own = Folder {
        path: Vec::new(),
        facts: Facts::default(),
        attrs: Vec::new(),
        items: vec![Item {
            name: b"top".to_vec(),
            kind: Kind::Folder,
            facts: seen.folders[0].facts,
            held: Held::Yes(Sure::Yes),
            sum: top,
            to: Vec::new(),
            attrs: seen.folders[0].attrs.clone(),
        }],
        up: None,
    };
    let (top, _) = store.put(&list(&[own], 0, &HashMap::new()))?;
    let last = index.last.take().filter(|l| same(l) && l.top == top);
    let last = match last {
        Some(last) => last,
        None => {
            let dir = store.top.join("moments");
            let mut ts_ms = millis();
            while fs::symlink_metadata(dir.join(format!("p-{ts_ms}"))).is_ok() {
                ts_ms += 1;
            }
            let moment = Moment {
                id: format!("p-{ts_ms}"),
                ts_ms,
                ts: crate::audit::now().1,
                root: how.root.display().to_string(),
                before: how.before.chars().take(300).collect(),
                files,
                bytes: seen.bytes,
                lacks: lacks.clone(),
                left_out: left_out.clone(),
                top: hex(&top),
            };
            let body = serde_json::to_string(&moment)
                .map_err(|e| Why::Broke(format!("the copy's record: {e}")))?;
            let all = format!("{body}\n{}\n", hex(&hash(body.as_bytes())));
            store.write(&dir, &moment.id, all.as_bytes())?;
            Last {
                id: moment.id,
                top,
                lacks,
                left_out,
            }
        }
    };
    index.last = Some(last.clone());
    index.folders = seen.folders;
    index.current = moving.is_none();
    index.refused = None;
    store.write_index(index)?;
    done(last, index.stored)
}

/// Remember that the project is too large, so that it is not tried again in
/// front of every command.
fn too_large(store: &mut Store, index: &mut Index, what: String) -> Why {
    index.refused = Some((millis() + BUILD_AGAIN, what.clone()));
    let _ = store.write_index(index);
    Why::Size(what)
}

/// The same, where no copy but this one is left to be taken away for it.
pub fn give_up(how: &How, why: &Why) -> Result<(), Why> {
    let mut store = Store::open(how.store, None)?;
    let known = store.index(how.root);
    let mut index = known.unwrap_or_else(|| Index::new(how.root));
    too_large(&mut store, &mut index, why.to_string());
    Ok(())
}

/// The thing in the project that changed last.
fn last_changed(folders: &[Folder]) -> Option<Vec<u8>> {
    let items = folders
        .iter()
        .flat_map(|f| f.items.iter().map(move |i| (f, i)));
    items
        .filter(|(_, i)| i.kind != Kind::Folder)
        .max_by_key(|(_, i)| i.facts.ctime)
        .map(|(f, i)| below(&f.path, &i.name))
}

// ---- taking old copies away ----

/// What a tidying left: how many copies went, and what the rest take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tidied {
    pub went: usize,
    pub stored: u64,
}

/// Take away the copies that are older than `days` and not among the `keep`
/// newest, and then, where the store is close to `cap`, the oldest there are
/// until it is well under it. The newest always stays.
pub fn tidy(how: &How, keep: usize, days: u64) -> Result<Tidied, Why> {
    let bad = |e: io::Error| broke("an old copy cannot be taken away", &e);
    let mut store = Store::open(how.store, None)?;
    let mut index = store
        .index(how.root)
        .unwrap_or_else(|| Index::new(how.root));
    let mut left = moments(how.store);
    let before = left.len();
    let day = 24 * 60 * 60 * 1000;
    let since = millis().saturating_sub(days.saturating_mul(day));
    let old = left.len().saturating_sub(keep.max(1));
    let mut go = left[..old].iter().take_while(|m| m.ts_ms < since).count();
    let full = index.stored > how.cap / 10 * 9;
    loop {
        let dir = store.top.join("moments");
        for moment in left.drain(..go) {
            store.writable(&dir).map_err(bad)?;
            fs::remove_file(dir.join(&moment.id)).map_err(bad)?;
        }
        index.stored = store.sweep(&index, &left).map_err(bad)?;
        if !full || index.stored <= how.cap / 10 * 7 || left.len() <= 1 {
            break;
        }
        go = (left.len() / 4).max(1);
    }
    index.tidied = millis();
    store.write_index(&mut index)?;
    Ok(Tidied {
        went: before - left.len(),
        stored: index.stored,
    })
}

impl Store {
    /// Take away what no copy in `moments` holds and the project, as it was
    /// last seen, does not either; and say what the rest takes.
    fn sweep(&mut self, index: &Index, moments: &[Moment]) -> io::Result<u64> {
        // Apart from the lists gone through: a file may hold the very bytes
        // of a list, and what that list names is not in the file's name.
        let (mut held, mut gone_through) = (HashSet::new(), HashSet::new());
        for item in index.folders.iter().flat_map(|f| &f.items) {
            if matches!(item.held, Held::Yes(_)) {
                held.insert(item.sum);
            }
        }
        let tops = moments.iter().filter_map(|m| sum_from(&m.top));
        let mut lists: Vec<Sum> = tops.chain(index.last.as_ref().map(|l| l.top)).collect();
        while let Some(sum) = lists.pop() {
            if !gone_through.insert(sum) {
                continue;
            }
            held.insert(sum);
            for item in self.list(&sum).into_iter().flatten() {
                match (item.kind, &item.held) {
                    (Kind::Folder, Held::Yes(_)) => lists.push(item.sum),
                    (Kind::File, Held::Yes(_)) => {
                        held.insert(item.sum);
                    }
                    _ => {}
                }
            }
        }
        let mut stored = 0;
        for shelf in fs::read_dir(self.top.join("objects"))? {
            let shelf = shelf?.path();
            for file in fs::read_dir(&shelf)? {
                let file = file?;
                let (first, rest) = (shelf.file_name().unwrap_or_default(), file.file_name());
                let name = format!("{}{}", first.to_string_lossy(), rest.to_string_lossy());
                if sum_from(&name).is_some_and(|sum| held.contains(&sum)) {
                    stored += file.metadata()?.size();
                } else {
                    self.writable(&shelf)?;
                    fs::remove_file(file.path())?;
                }
            }
        }
        Ok(stored)
    }
}

fn sum_from(text: &str) -> Option<Sum> {
    unhex(text)?.try_into().ok()
}

// ---- putting one back ----

/// How a thing in the project differs from what a copy has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Is {
    /// Not there any more.
    Gone,
    /// There, and not as it was.
    Changed,
    /// Something of another kind stands in its place.
    Another,
    /// There, as it was, under a name with other capitals (`Names`).
    Renamed,
}

/// What putting a copy back would do, or did.
#[derive(Debug, Clone)]
pub struct Back {
    /// The copy of the project as it was just before.
    pub present: Copy,
    /// What differs, by its path in the project.
    pub different: Vec<(String, Is)>,
    /// What came since, and stays.
    pub newer: Vec<String>,
    /// What came since and does not: it is in a folder that stands where
    /// something else was.
    pub goes: Vec<String>,
    /// What is gone and was never in the copy.
    pub without: Vec<String>,
}

/// Every thing in a project by its path, with the folder it is when it is
/// one.
type Things<'a> = BTreeMap<Vec<u8>, (&'a Item, Option<&'a Folder>)>;

fn things(folders: &[Folder]) -> Things<'_> {
    let by_path: HashMap<&[u8], &Folder> = folders.iter().map(|f| (f.path.as_slice(), f)).collect();
    let mut out = BTreeMap::new();
    for folder in folders {
        for item in &folder.items {
            let path = below(&folder.path, &item.name);
            let own = (item.kind == Kind::Folder)
                .then(|| by_path.get(path.as_slice()).copied())
                .flatten();
            out.insert(path, (item, own));
        }
    }
    out
}

/// The names that are one file, by any of them, where there is more than one
/// in the project.
fn shared(things: &Things) -> HashMap<Vec<u8>, BTreeSet<Vec<u8>>> {
    let mut files: HashMap<u64, BTreeSet<Vec<u8>>> = HashMap::new();
    for (path, (item, _)) in things {
        // In a list, the number is there only for a file of several names.
        let several = item.facts.links > 1 || (item.facts.links == 0 && item.facts.ino != 0);
        if item.kind == Kind::File && several {
            files
                .entry(item.facts.ino)
                .or_default()
                .insert(path.clone());
        }
    }
    let sets = files.into_values().filter(|names| names.len() > 1);
    sets.flat_map(|names| {
        let each: Vec<Vec<u8>> = names.iter().cloned().collect();
        each.into_iter().map(move |name| (name, names.clone()))
    })
    .collect()
}

/// What a disk that does not tell capitals apart has under another name than
/// a copy, as most Macs' do: `Readme.md` was made `README.md`, and to that disk
/// both are the one file there is. Whatever reads or writes the one gets the
/// other, so the copy's `Readme.md` is not gone, and cannot come back beside
/// what is there.
struct Names {
    /// The copy's name of each, by the one it has now.
    was: BTreeMap<Vec<u8>, Vec<u8>>,
}

impl Names {
    fn of(root: &Path, then: &Things, now: &Things, now_folders: &[Folder]) -> Names {
        let folders = now_folders.iter().map(|f| (f.path.as_slice(), f));
        let folders: HashMap<&[u8], &Folder> = folders.collect();
        let small = |name: &[u8]| String::from_utf8_lossy(name).to_lowercase();
        let (mut was, mut is) = (BTreeMap::new(), HashMap::<&[u8], Vec<u8>>::new());
        // A folder comes before what is in it.
        for path in then.keys().filter(|p| !now.contains_key(*p)) {
            let Ok(m) = fs::symlink_metadata(at(root, path)) else {
                continue;
            };
            let (folder, name) = split(path);
            let folder = is.get(folder).map_or(folder, |f| f.as_slice());
            let Some(there) = folders.get(folder) else {
                continue;
            };
            let same = || there.items.iter().filter(|i| i.facts.ino == m.ino());
            let own = same().find(|i| small(&i.name) == small(name));
            if let Some(item) = own.or_else(|| same().next()) {
                let now = below(folder, &item.name);
                was.insert(now.clone(), path.clone());
                is.insert(path, now);
            }
        }
        Names { was }
    }

    /// `path`, as it is now, by the copy's names.
    fn then(&self, path: &[u8]) -> Vec<u8> {
        let mut end = path.len();
        loop {
            if let Some(was) = self.was.get(&path[..end]) {
                return [was, &path[end..]].concat();
            }
            match path[..end].iter().rposition(|b| *b == b'/') {
                Some(slash) => end = slash,
                None => return path.to_vec(),
            }
        }
    }

    fn things<'a>(&self, now: Things<'a>) -> Things<'a> {
        match self.was.is_empty() {
            true => now,
            false => now.into_iter().map(|(p, t)| (self.then(&p), t)).collect(),
        }
    }

    /// What has another name itself, and not only a folder it is in: the
    /// copy's path of it, and the name it has now.
    fn renamed<'a>(&'a self, only: &'a [Vec<u8>]) -> impl Iterator<Item = (&'a Vec<u8>, &'a [u8])> {
        let each = self.was.iter().map(|(now, was)| (was, split(now).1));
        each.filter(move |(was, name)| split(was).1 != *name && chosen(was, only))
    }

    /// What differs, a folder before what is in it.
    fn compare(&self, then: &Things, now: &Things, only: &[Vec<u8>]) -> Vec<(Vec<u8>, Is)> {
        let mut out = compare(then, now, only);
        for (path, _) in self.renamed(only) {
            if !out.iter().any(|(p, _)| p == path) {
                out.push((path.clone(), Is::Renamed));
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }
}

/// A path's folder, and its name in it.
fn split(path: &[u8]) -> (&[u8], &[u8]) {
    match path.iter().rposition(|b| *b == b'/') {
        Some(slash) => (&path[..slash], &path[slash + 1..]),
        None => (&[], path),
    }
}

/// Whether `path` is one of `only` or under one, or `only` is empty.
fn chosen(path: &[u8], only: &[Vec<u8>]) -> bool {
    only.is_empty()
        || only.iter().any(|o| {
            path == o.as_slice() || (path.starts_with(o) && path.get(o.len()) == Some(&b'/'))
        })
}

/// What of `then` is not so in `now`, a folder before what is in it.
fn compare(then: &Things, now: &Things, only: &[Vec<u8>]) -> Vec<(Vec<u8>, Is)> {
    let (one_then, one_now) = (shared(then), shared(now));
    let root = unsafe { libc::geteuid() } == 0;
    let owner = |a: &Facts, b: &Facts| !root || (a.uid, a.gid) == (b.uid, b.gid);
    let mut out = Vec::new();
    for (path, (was, was_folder)) in then {
        if !chosen(path, only) || !matches!(was.held, Held::Yes(_)) || was.kind == Kind::Socket {
            continue;
        }
        let Some((is, is_folder)) = now.get(path) else {
            out.push((path.clone(), Is::Gone));
            continue;
        };
        if is.kind != was.kind {
            out.push((path.clone(), Is::Another));
            continue;
        }
        let same = match was.kind {
            Kind::File => {
                matches!(is.held, Held::Yes(_))
                    && is.sum == was.sum
                    && is.facts.mode == was.facts.mode
                    && is.facts.mtime == was.facts.mtime
                    && is.attrs == was.attrs
                    && one_then.get(path) == one_now.get(path)
                    && owner(&is.facts, &was.facts)
            }
            Kind::Link => is.to == was.to && is.facts.mtime == was.facts.mtime,
            // One that is left out now is the one it was, by its name.
            Kind::Folder => match (is_folder, was_folder) {
                (Some(is), Some(was)) => {
                    is.facts.mode == was.facts.mode
                        && is.attrs == was.attrs
                        && owner(&is.facts, &was.facts)
                }
                _ => is.facts.mode == was.facts.mode,
            },
            _ => is.facts.mode == was.facts.mode,
        };
        if !same {
            out.push((path.clone(), Is::Changed));
        }
    }
    out
}

/// What is in `now` and was not in `then`, and not what is in that: what
/// stays, and what goes with a folder that stands where something else was.
fn newer(
    then: &Things,
    now: &Things,
    different: &[(Vec<u8>, Is)],
    only: &[Vec<u8>],
) -> (Vec<String>, Vec<String>) {
    let others = different.iter().filter(|(_, is)| *is == Is::Another);
    let others: HashSet<&[u8]> = others.map(|(p, _)| p.as_slice()).collect();
    let mut out: Vec<Vec<u8>> = Vec::new();
    for path in now.keys() {
        let inside = |o: &Vec<u8>| chosen(path, std::slice::from_ref(o));
        if !then.contains_key(path) && chosen(path, only) && !out.last().is_some_and(inside) {
            out.push(path.clone());
        }
    }
    let goes = |path: &Vec<u8>| {
        let mut up = split(path).0;
        while !up.is_empty() && !others.contains(up) {
            up = split(up).0;
        }
        !up.is_empty()
    };
    let (go, stay): (Vec<_>, Vec<_>) = out.into_iter().partition(goes);
    let names = |of: Vec<Vec<u8>>| of.iter().map(|p| shown(p)).collect();
    (names(stay), names(go))
}

impl Store {
    fn moment(&self, id: &str) -> anyhow::Result<Moment> {
        // It is part of a path.
        let named = id
            .strip_prefix("p-")
            .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()));
        let path = self.top.join("moments").join(id);
        if !named || fs::symlink_metadata(&path).is_err() {
            anyhow::bail!("there is no copy of the project named `{id}`");
        }
        read_moment(&path).ok_or_else(|| anyhow::anyhow!("the record of `{id}` is damaged"))
    }

    /// The project as a copy has it: every list read and checked, or none.
    fn folders(&self, moment: &Moment) -> anyhow::Result<Vec<Folder>> {
        let damaged = || anyhow::anyhow!("a part of the copy {} is gone or damaged", moment.id);
        let top = sum_from(&moment.top).ok_or_else(damaged)?;
        let own = self.list(&top).ok_or_else(damaged)?;
        let [own] = <[Item; 1]>::try_from(own).map_err(|_| damaged())?;
        let mut out: Vec<Folder> = Vec::new();
        let mut stack = vec![(Vec::new(), own, None)];
        while let Some((path, own, up)) = stack.pop() {
            let items = self.list(&own.sum).ok_or_else(damaged)?;
            let place = out.len();
            for (i, item) in items.iter().enumerate().rev() {
                if item.kind == Kind::Folder && matches!(item.held, Held::Yes(_)) {
                    stack.push((below(&path, &item.name), item.clone(), Some((place, i))));
                }
            }
            out.push(Folder {
                path,
                facts: own.facts,
                attrs: own.attrs,
                items,
                up,
            });
        }
        Ok(out)
    }
}

/// What putting the copy `id` back would do, with the project copied as it
/// is first. `only` names what to put back; nothing named is everything.
pub fn difference(how: &How, id: &str, only: &[Vec<u8>]) -> anyhow::Result<Back> {
    let mut store = Store::open(how.store, None).map_err(|why| anyhow::anyhow!("{why}"))?;
    let moment = store.moment(id)?;
    let then = store.folders(&moment)?;
    let (present, now_folders) = present(&mut store, how)?;
    let (then, now) = (things(&then), things(&now_folders));
    let names = Names::of(how.root, &then, &now, &now_folders);
    let now = names.things(now);
    let only: &[Vec<u8>] = &only.iter().map(|p| names.then(p)).collect::<Vec<_>>();
    let different = names.compare(&then, &now, only);
    let (newer, goes) = newer(&then, &now, &different, only);
    Ok(Back {
        different: named(&different),
        newer,
        goes,
        without: without(&then, &now, only),
        present,
    })
}

fn named(different: &[(Vec<u8>, Is)]) -> Vec<(String, Is)> {
    different.iter().map(|(p, is)| (shown(p), *is)).collect()
}

/// What the copy says was there and does not hold, and is gone.
fn without(then: &Things, now: &Things, only: &[Vec<u8>]) -> Vec<String> {
    let not_held = |i: &Item| !matches!(i.held, Held::Yes(_));
    then.iter()
        .filter(|(p, (i, _))| not_held(i) && chosen(p, only) && !now.contains_key(*p))
        .map(|(p, _)| shown(p))
        .collect()
}

/// The project as it is now, copied.
fn present(store: &mut Store, how: &How) -> anyhow::Result<(Copy, Vec<Folder>)> {
    if fs::symlink_metadata(how.root).is_err() {
        fs::create_dir_all(how.root)?;
    }
    take_into(store, how).map_err(|why| {
        anyhow::anyhow!(
            "nothing was put back: the project as it is now could not be copied first: {why}"
        )
    })
}

/// Put back what differs from the copy `id`: what is gone, what is not as it
/// was, and what something else stands in the place of.
///
/// Nothing is touched before everything to be put back has been read from
/// the store and is what was saved, and everything it will replace is in a
/// copy of its own. No link is followed: one that stands in the way is
/// replaced, not written through. What came since stays where it is. And
/// what was put back is read again.
pub fn put_back(how: &How, id: &str, only: &[Vec<u8>]) -> anyhow::Result<Back> {
    let mut store = Store::open(how.store, None).map_err(|why| anyhow::anyhow!("{why}"))?;
    let moment = store.moment(id)?;
    let then_folders = store.folders(&moment)?;
    let gone = fs::symlink_metadata(how.root).is_err();
    let (present, now_folders) = present(&mut store, how)?;
    let (then, now) = (things(&then_folders), things(&now_folders));
    let names = Names::of(how.root, &then, &now, &now_folders);
    let now = names.things(now);
    let only: &[Vec<u8>] = &only.iter().map(|p| names.then(p)).collect::<Vec<_>>();
    let mut different = names.compare(&then, &now, only);
    // What is chosen goes into folders that may be gone too.
    let mut also: Vec<(Vec<u8>, Is)> = Vec::new();
    for (path, _) in &different {
        let mut up = path.as_slice();
        while let Some(slash) = up.iter().rposition(|b| *b == b'/') {
            up = &up[..slash];
            let there = now.get(up).map(|(i, _)| i.kind);
            if there != Some(Kind::Folder) && !chosen(up, only) {
                also.push((
                    up.to_vec(),
                    if there.is_none() {
                        Is::Gone
                    } else {
                        Is::Another
                    },
                ));
            }
        }
    }
    different.extend(also);
    different.sort_by(|a, b| a.0.cmp(&b.0));
    different.dedup();

    for (path, is) in &different {
        let (was, _) = then[path];
        if was.kind == Kind::File && store.sum_of(&store.object(&was.sum)).ok() != Some(was.sum) {
            anyhow::bail!(
                "nothing was put back: the copy of {} is gone or damaged",
                shown(path)
            );
        }
        if *is == Is::Gone {
            continue;
        }
        let under = |p: &Vec<u8>| {
            p == path || (*is == Is::Another && chosen(p, std::slice::from_ref(path)))
        };
        let not_held = now
            .iter()
            .find(|(p, (i, _))| under(p) && !matches!(i.held, Held::Yes(_)));
        if let Some((p, _)) = not_held {
            anyhow::bail!(
                "nothing was put back: {} would be lost, and no copy of it could be made. Move it \
                 away, and roll back again",
                shown(p)
            );
        }
    }

    let mut hand = Hand {
        root: how.root,
        store: &store,
        then: &then,
        now: &now,
        made: HashMap::new(),
        touched: BTreeMap::new(),
        count: 0,
    };
    let mut failed: Option<(Vec<u8>, String)> = None;
    let mut put = |path: &Vec<u8>, done: io::Result<()>| {
        failed = done.err().map(|e| (path.clone(), e.to_string()));
        failed.is_none()
    };
    let _ = names
        .renamed(only)
        .all(|(path, name)| put(path, hand.rename(path, name)))
        && different.iter().all(|(path, _)| put(path, hand.put(path)));
    hand.finish(&different);
    if gone {
        let own = &then_folders[0].facts;
        let _ = set_mode(how.root, own.mode);
        set_mtime(how.root, own.mtime);
    }

    let after = take_into(&mut store, how);
    let left = match &after {
        Ok((_, folders)) => {
            let now = things(folders);
            let names = Names::of(how.root, &then, &now, folders);
            names.compare(&then, &names.things(now), only)
        }
        Err(_) => Vec::new(),
    };
    let kept = format!("The project as it was before is kept as {}", present.id);
    if let Some((path, why)) = failed {
        anyhow::bail!(
            "{} could not be put back ({why}), and what comes after it was not tried. {kept}",
            shown(&path)
        );
    }
    if let Err(why) = after {
        anyhow::bail!("everything was put back, and could not be checked: {why}. {kept}");
    }
    if let Some((path, _)) = left.first() {
        let more = match left.len() {
            1 => String::new(),
            n => format!(" and {} more", n - 1),
        };
        anyhow::bail!(
            "{}{more} is still not as it was after the restore. {kept}",
            shown(path)
        );
    }
    let (newer, goes) = newer(&then, &now, &different, only);
    Ok(Back {
        different: named(&different),
        newer,
        goes,
        without: without(&then, &now, only),
        present,
    })
}

/// Puts things back one by one.
struct Hand<'a> {
    root: &'a Path,
    store: &'a Store,
    then: &'a Things<'a>,
    now: &'a Things<'a>,
    /// The first name made of each file that had several.
    made: HashMap<u64, PathBuf>,
    /// The folders something was put into, as they stood before that.
    touched: BTreeMap<Vec<u8>, Facts>,
    count: u32,
}

impl Hand<'_> {
    /// Open a folder that something is to be put into. It was put back
    /// before what is in it. A link there is somebody's doing since, and is
    /// not followed.
    fn enter(&mut self, folder: &[u8]) -> io::Result<PathBuf> {
        let dir = at(self.root, folder);
        let m = fs::symlink_metadata(&dir)?;
        if !m.is_dir() {
            return Err(io::Error::other("its folder is not a folder"));
        }
        self.touched
            .entry(folder.to_vec())
            .or_insert_with(|| Facts::of(&m));
        if m.mode() & 0o300 != 0o300 {
            set_mode(&dir, m.mode() & 0o7777 | 0o700)?;
        }
        Ok(dir)
    }

    /// Give what is `name` now the name it had (`Names`).
    fn rename(&mut self, path: &[u8], name: &[u8]) -> io::Result<()> {
        let dir = self.enter(split(path).0)?;
        fs::rename(dir.join(OsStr::from_bytes(name)), at(self.root, path))
    }

    fn put(&mut self, path: &[u8]) -> io::Result<()> {
        let (was, was_folder) = self.then[path];
        let dir = self.enter(split(path).0)?;
        let place = at(self.root, path);
        let there = fs::symlink_metadata(&place).ok();
        // Changed since it was copied, a moment ago: what is in it now is in
        // no copy.
        let copied = self
            .now
            .get(path)
            .map(|(i, f)| f.map_or(i.facts, |f| f.facts));
        let expected = match (&there, copied) {
            (None, _) => true,
            (Some(m), Some(facts)) if m.is_dir() => m.ino() == facts.ino,
            (Some(m), Some(facts)) => {
                let now = Facts::of(m);
                (now.ino, now.size, now.mtime) == (facts.ino, facts.size, facts.mtime)
                    || self.made.values().any(|p| *p == place)
            }
            (Some(_), None) => false,
        };
        if !expected {
            return Err(io::Error::other(
                "it was changed while the copy was put back",
            ));
        }
        let folder_there = there.as_ref().is_some_and(|m| m.is_dir());
        if folder_there && was.kind != Kind::Folder {
            take_away(&place)?;
        }
        if was.kind == Kind::Folder {
            if !folder_there {
                if there.is_some() {
                    fs::remove_file(&place)?;
                }
                fs::DirBuilder::new().mode(0o700).create(&place)?;
            } else {
                // Its own mode is given back when all is in it (`finish`).
                set_mode(&place, 0o700)?;
            }
            if let Some(own) = was_folder {
                set_attrs(&place, &own.attrs);
                self.own(&place, &own.facts);
            }
            return Ok(());
        }
        self.count += 1;
        let tmp = dir.join(format!(".termaxa-{}-{}", std::process::id(), self.count));
        let done = self.make(was, &tmp).and_then(|()| fs::rename(&tmp, &place));
        // Also after a rename that did nothing, as one onto another name of
        // the same file does.
        let _ = fs::remove_file(&tmp);
        done?;
        if was.kind == Kind::File && was.facts.ino != 0 {
            self.made.entry(was.facts.ino).or_insert(place);
        }
        Ok(())
    }

    /// Make at `tmp` what `was` describes.
    fn make(&self, was: &Item, tmp: &Path) -> io::Result<()> {
        match was.kind {
            Kind::File => {
                if let Some(first) = self.made.get(&was.facts.ino).filter(|_| was.facts.ino != 0) {
                    return fs::hard_link(first, tmp);
                }
                let mut from = fs::File::open(self.store.object(&was.sum))?;
                let mut to = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(tmp)?;
                io::copy(&mut from, &mut to)?;
                drop(to);
                self.own(tmp, &was.facts);
                // Before the mode: a file that cannot be written to takes no
                // attribute either.
                set_attrs(tmp, &was.attrs);
                set_mode(tmp, was.facts.mode)?;
                set_mtime(tmp, was.facts.mtime);
            }
            Kind::Link => {
                std::os::unix::fs::symlink(OsStr::from_bytes(&was.to), tmp)?;
                set_mtime(tmp, was.facts.mtime);
            }
            Kind::Pipe => {
                if unsafe { libc::mkfifo(c_path(tmp).as_ptr(), 0o600) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                set_mode(tmp, was.facts.mode)?;
            }
            _ => return Err(io::Error::other("it cannot be made again")),
        }
        Ok(())
    }

    /// Give it to who had it, where that is this user's to do.
    fn own(&self, path: &Path, was: &Facts) {
        if unsafe { libc::geteuid() } == 0 {
            unsafe { libc::lchown(c_path(path).as_ptr(), was.uid, was.gid) };
        }
    }

    /// The folders last, from the innermost out: what goes into one moves
    /// its time, and one that nothing may be put into has to stay open until
    /// all is in it.
    fn finish(&self, different: &[(Vec<u8>, Is)]) {
        let restored = different.iter().map(|(p, _)| p);
        let mut folders: BTreeSet<&Vec<u8>> = self.touched.keys().collect();
        folders.extend(restored.filter(|p| self.then[*p].0.kind == Kind::Folder));
        for path in folders.into_iter().rev() {
            let place = at(self.root, path);
            let own = self.then.get(path).and_then(|(_, f)| *f);
            let chosen = different.iter().any(|(p, _)| p == path);
            let stood = self.touched.get(path);
            let (mode, was) = match (own, stood) {
                (Some(own), _) if chosen => (own.facts.mode, Some(own)),
                (own, Some(stood)) => (stood.mode, own),
                (Some(own), None) => (own.facts.mode, Some(own)),
                (None, None) => continue,
            };
            // Its time is of the names in it. Where newer ones are, the time
            // it had goes with them.
            let names = fs::read_dir(&place).into_iter().flatten().flatten();
            let names: BTreeSet<Vec<u8>> = names.map(|e| e.file_name().into_vec()).collect();
            let same = |own: &Folder| own.items.iter().map(|i| &i.name).eq(&names);
            let time = match (was, stood) {
                (Some(own), _) if same(own) => Some(own.facts.mtime),
                (_, Some(stood)) if self.now.contains_key(path) || path.is_empty() => {
                    Some(stood.mtime)
                }
                _ => None,
            };
            let _ = set_mode(&place, mode);
            if let Some(time) = time {
                set_mtime(&place, time);
            }
        }
    }
}

/// Take a folder away with all that is in it, whatever its modes.
fn take_away(dir: &Path) -> io::Result<()> {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        set_mode(&dir, 0o700)?;
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                stack.push(entry.path());
            }
        }
    }
    fs::remove_dir_all(dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempTree;

    thread_local! {
        /// Take the disk for one with another machine's clock.
        pub(super) static OTHERS_CLOCK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        /// Take it for one that shows a write only when it is over.
        pub(super) static SHOWS_LATE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        /// What is done to the project before each further look at it.
        pub(super) static BETWEEN_LOOKS: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
            const { std::cell::RefCell::new(None) };
    }

    /// A project and a store, and what is beside them. The store's folders
    /// are closed between copies, so they are opened before the tree goes.
    struct Place {
        tree: TempTree,
    }

    impl Place {
        fn new() -> Place {
            let tree = TempTree::new("keep");
            tree.dir("p");
            Place { tree }
        }

        fn root(&self) -> PathBuf {
            self.tree.path().join("p")
        }

        fn store(&self) -> PathBuf {
            self.tree.path().join("s")
        }

        fn file(&self, name: &str, text: &str) -> PathBuf {
            self.tree.file(&format!("p/{name}"), text)
        }

        fn take_until(&self, until: Option<Instant>) -> Result<Copy, Why> {
            let (root, store) = (self.root(), self.store());
            take(&how(&root, &store, until))
        }

        fn take(&self) -> Copy {
            self.take_until(None).expect("a copy")
        }

        fn whole(&self) -> String {
            let copy = self.take();
            assert_eq!(copy.lacks, None);
            copy.id
        }

        fn back(&self, id: &str) -> anyhow::Result<Back> {
            let (root, store) = (self.root(), self.store());
            put_back(&how(&root, &store, None), id, &[])
        }
    }

    impl Drop for Place {
        fn drop(&mut self) {
            open_all(self.tree.path());
        }
    }

    fn how<'a>(root: &'a Path, store: &'a Path, until: Option<Instant>) -> How<'a> {
        How {
            root,
            store,
            until,
            before: "a command",
            leave: None,
            cap: 1 << 30,
            spare: 0,
            rest: REST,
            rest_size: REST_SIZE,
        }
    }

    fn open_all(dir: &Path) {
        let _ = set_mode(dir, 0o700);
        for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                open_all(&entry.path());
            }
        }
    }

    fn root_user() -> bool {
        unsafe { libc::geteuid() == 0 }
    }

    /// Everything a project is, seen without any of the code above: what is
    /// in every file, its mode, its time, its attributes, and which names
    /// are one file.
    type Seen = BTreeMap<PathBuf, String>;

    fn seen(root: &Path) -> Seen {
        let (mut out, mut names) = (Seen::new(), HashMap::<u64, Vec<PathBuf>>::new());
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
                    format!("folder {mode:o}")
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

    fn set_tag(path: &Path, value: &[u8]) {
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

    // ---- a random project, damaged at random ----

    struct Dice(u64);

    impl Dice {
        fn roll(&mut self, sides: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 11) as usize % sides.max(1)
        }

        fn one_in(&mut self, n: usize) -> bool {
            self.roll(n) == 0
        }

        fn of<'a, T>(&mut self, from: &'a [T]) -> &'a T {
            let n = self.roll(from.len());
            &from[n]
        }

        fn name(&mut self) -> std::ffi::OsString {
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
            let mut name = self.of(&NAMES).as_bytes().to_vec();
            if self.one_in(3) {
                name.extend(self.roll(9).to_string().bytes());
            }
            // macOS takes no name that is not UTF-8.
            if cfg!(target_os = "linux") && self.one_in(20) {
                name.extend([0xff, 0xfe]);
            }
            std::ffi::OsString::from_vec(name)
        }

        fn content(&mut self) -> Vec<u8> {
            let n = self.roll(3000);
            match self.roll(5) {
                0 => Vec::new(),
                1 => b"x".to_vec(),
                2 => (0..n).map(|_| self.roll(256) as u8).collect(),
                3 => b"line\n".repeat(n / 8),
                _ => vec![0; n * 50],
            }
        }
    }

    fn all(root: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if is_folder(&path) {
                    stack.push(path.clone());
                }
                out.push(path);
            }
        }
        out.sort();
        out
    }

    fn is_folder(path: &Path) -> bool {
        fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
    }

    fn is_file(path: &Path) -> bool {
        fs::symlink_metadata(path).is_ok_and(|m| m.is_file())
    }

    fn mode_of(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().mode() & 0o7777
    }

    fn open_up(path: &Path) {
        let dir = path.parent().unwrap();
        set_mode(dir, mode_of(dir) | 0o700).unwrap();
    }

    fn remove(path: &Path) {
        open_up(path);
        if is_folder(path) {
            open_all(path);
            fs::remove_dir_all(path).unwrap();
        } else {
            fs::remove_file(path).unwrap();
        }
    }

    fn make(dice: &mut Dice, root: &Path) {
        let mut dirs: Vec<PathBuf> = all(root).into_iter().filter(|p| is_folder(p)).collect();
        dirs.push(root.to_path_buf());
        let path = dice.of(&dirs).join(dice.name());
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

    fn damage(dice: &mut Dice, root: &Path) {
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
                set_mode(&path, *dice.of(&[0o700, 0o755, 0o555, 0o500, 0o2775])).unwrap();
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

    /// Random projects of awkward things, copied, damaged at random, and put
    /// back as they were at a moment picked at random: everything there was
    /// then is there again exactly, and nothing outside the project moved.
    /// `TERMAXA_TEST_SECONDS` runs it for longer, `TERMAXA_TEST_SEED` from
    /// another start.
    #[test]
    fn a_damaged_project_comes_back_exactly() {
        let number = |name: &str| std::env::var(name).ok()?.parse::<u64>().ok();
        let first = number("TERMAXA_TEST_SEED").unwrap_or(1);
        let end = number("TERMAXA_TEST_SECONDS").map(|s| Instant::now() + Duration::from_secs(s));
        let (mut restores, mut things, mut project) = (0, 0, 0);
        while end.map_or(project < 120, |end| Instant::now() < end) {
            let seed = first + project;
            project += 1;
            let mut dice = Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
            let place = Place::new();
            let root = place.root();
            place.tree.file("outside/o.txt", "outside\n");
            place.tree.file("outside/d/p.txt", "outside too\n");
            let outside = seen(&place.tree.path().join("outside"));
            for _ in 0..4 + dice.roll(26) {
                make(&mut dice, &root);
            }
            let mut kept = Vec::new();
            for _ in 0..1 + dice.roll(4) {
                let then = seen(&root);
                let copy = place.take();
                // As root everything can be read; as another user a file
                // made with no read permission cannot, and none is.
                assert_eq!(copy.lacks, None, "seed {seed}");
                kept.push((copy.id, then));
                for _ in 0..1 + dice.roll(5) {
                    damage(&mut dice, &root);
                }
            }
            for _ in 0..1 + dice.roll(3) {
                let (id, then) = dice.of(&kept);
                if let Err(e) = place.back(id) {
                    panic!("seed {seed}: {e}");
                }
                restores += 1;
                let now = seen(&root);
                for (path, was) in then {
                    things += 1;
                    let is = now.get(path);
                    let cut = |s: &String| s.chars().take(160).collect::<String>();
                    assert!(
                        is == Some(was),
                        "seed {seed}: {path:?}\nwas {}\nis  {:?}",
                        cut(was),
                        is.map(cut)
                    );
                }
                let still = seen(&place.tree.path().join("outside"));
                assert!(
                    still == outside,
                    "seed {seed}: something outside the project changed"
                );
                if dice.one_in(2) {
                    damage(&mut dice, &root);
                }
            }
        }
        eprintln!("{project} projects, {restores} restores, {things} things compared, no failure");
    }

    /// What is in the store, added up from the disk.
    fn on_disk(store: &Path) -> u64 {
        let objects = all(&store.join("objects"));
        let files = objects.iter().filter(|p| is_file(p));
        files.map(|p| fs::metadata(p).unwrap().len()).sum()
    }

    #[test]
    fn a_project_as_it_was_is_the_copy_it_had() {
        let place = Place::new();
        place.file("a.txt", "one");
        place.file("d/b.txt", "two");
        let first = place.take();
        assert!(first.lacks.is_none() && first.new_files == 2, "{first:?}");
        let again = place.take();
        assert!(again.id == first.id && again.new_files == 0, "{again:?}");
        // The same bytes under another name are stored once.
        place.file("d/c.txt", "one");
        let third = place.take();
        assert!(third.id != first.id && third.new_files == 0, "{third:?}");
        assert_eq!(moments(&place.store()).len(), 2);
        assert_eq!(third.stored, on_disk(&place.store()));
    }

    /// A copy that ran out of time is taken up where it was left, and what
    /// it had stored counts.
    #[test]
    fn a_copy_with_no_time_goes_on_where_it_stopped() {
        let place = Place::new();
        for i in 0..400 {
            place.file(
                &format!("d{}/f{i}.txt", i % 9),
                &format!("file {i} ").repeat(300),
            );
        }
        let start = Instant::now();
        let mut tries = 0;
        let copy = loop {
            tries += 1;
            assert!(tries < 400, "it never got to the end");
            match place.take_until(Some(Instant::now() + Duration::from_millis(60))) {
                Ok(copy) if copy.lacks.is_none() => break copy,
                Ok(_) => {}
                Err(why) => assert_eq!(why, Why::First, "after {:?}", start.elapsed()),
            }
        };
        assert_eq!(copy.stored, on_disk(&place.store()));
        assert_eq!(moments(&place.store()).last().unwrap().id, copy.id);
        // And where there was a copy before, it says how much there was.
        for i in 0..400 {
            place.file(
                &format!("d{}/f{i}.txt", i % 9),
                &format!("other {i} ").repeat(300),
            );
        }
        match place.take_until(Some(Instant::now() + Duration::from_millis(15))) {
            Err(Why::Time { .. }) => {}
            other => panic!("{other:?}"),
        }
        let copy = place.take();
        assert_eq!((copy.lacks, copy.stored), (None, on_disk(&place.store())));
    }

    /// Written over with as many bytes and its time put back, a file looks
    /// as it did to anything that asks for its size and time.
    #[test]
    fn a_file_changed_behind_its_time_is_seen() {
        let place = Place::new();
        let file = place.file("a.txt", "one");
        set_mtime(&file, Time(1_700_000_000, 5));
        let before = seen(&place.root());
        let id = place.whole();
        fs::write(&file, "two").unwrap();
        set_mtime(&file, Time(1_700_000_000, 5));
        assert_ne!(place.whole(), id);
        place.back(&id).unwrap();
        assert_eq!(seen(&place.root()), before);
    }

    /// Ends a thread that is at work beside a test when the test ends, by a
    /// failure too.
    struct Ends<'a>(&'a std::sync::atomic::AtomicBool);

    impl Drop for Ends<'_> {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Take copies for a while with `mover` at work on the project, in
    /// bursts with a rest of so many milliseconds between them, and give each
    /// that says it is whole to `check`, as the text of its files by their
    /// names.
    fn while_it_moves(
        place: &Place,
        rest: impl Fn(u64) -> u64 + Sync,
        mover: impl Fn(u64) + Sync,
        check: impl Fn(&BTreeMap<String, Vec<u8>>),
    ) {
        use std::sync::atomic::{AtomicBool, Ordering};
        let done = AtomicBool::new(false);
        let (mut whole, mut others) = (0, 0);
        // Three seconds, and on a machine with much else to do for as long
        // as it takes to have some, with longer and longer rests.
        let start = Instant::now();
        std::thread::scope(|scope| {
            let _ends = Ends(&done);
            scope.spawn(|| {
                let mut n = 0;
                while !done.load(Ordering::SeqCst) {
                    for _ in 0..12 {
                        n += 1;
                        mover(n);
                    }
                    let longer = 1 + start.elapsed().as_secs() / 10;
                    std::thread::sleep(Duration::from_millis(rest(n) * longer));
                }
            });
            let some = |whole| start.elapsed().as_secs() < if whole < 9 { 90 } else { 3 };
            while some(whole) {
                let copy = place.take();
                if copy.lacks.is_some() {
                    others += 1;
                    continue;
                }
                whole += 1;
                let store = Store::open(&place.store(), None).unwrap();
                let folders = store.folders(&store.moment(&copy.id).unwrap()).unwrap();
                let small = |i: &&Item| i.kind == Kind::File && i.facts.size > 0;
                let files = folders.iter().flat_map(|f| {
                    f.items
                        .iter()
                        .filter(small)
                        .map(|i| (below(&f.path, &i.name), i.sum))
                });
                let text = |sum: Sum| fs::read(store.object(&sum)).unwrap();
                check(&files.map(|(name, sum)| (shown(&name), text(sum))).collect());
            }
        });
        println!("{whole} whole copies, {others} others");
        assert!(whole > 8, "only {whole} whole copies, {others} others");
    }

    /// A program that moves things about while the project is read: no copy
    /// that says it is whole has something that never was.
    #[test]
    fn a_whole_copy_is_of_one_moment() {
        let place = Place::new();
        for i in 0..150 {
            place.file(&format!("m{}/f{i}", i % 7), "a file between the others");
        }
        place.file("a/token", "it is in one folder or in the other");
        // `first` is written before `second`, so it is never behind.
        place.file("a/first", "0");
        place.file("z/second", "0");
        let root = place.root();
        let write = |name: &str, n: u64| {
            let tmp = root.join(format!("{name}.new"));
            fs::write(&tmp, n.to_string()).unwrap();
            fs::rename(&tmp, root.join(name)).unwrap();
        };
        let mover = |n: u64| {
            fs::rename(root.join("a/token"), root.join("z/token")).unwrap();
            write("a/first", n);
            write("z/second", n);
            fs::rename(root.join("z/token"), root.join("a/token")).unwrap();
        };
        while_it_moves(
            &place,
            |n| 5 + n % 70,
            mover,
            |files| {
                assert!(files.contains_key("a/token") != files.contains_key("z/token"));
                let number =
                    |name: &str| -> u64 { String::from_utf8_lossy(&files[name]).parse().unwrap() };
                let (first, second) = (number("a/first"), number("z/second"));
                assert!(
                    first == second || first == second + 1,
                    "{first} and {second}"
                );
            },
        );
    }

    /// What all of this goes by. Nothing changes in a file or a folder that
    /// does not show in what the disk says of it, and a write shows there
    /// before it shows in the file, or when it is over (`shows_late`).
    #[test]
    fn a_disk_says_what_changed() {
        use std::os::unix::fs::FileExt;
        let place = Place::new();
        let root = place.root();
        let (a, d) = (place.file("a", "one"), place.tree.dir("p/d"));
        let facts = |path: &Path| Facts::of(&fs::symlink_metadata(path).unwrap());
        let (tick, _) = clock(&root);
        let shows = |what: &str, of: &Path, change: &dyn Fn()| {
            std::thread::sleep(2 * tick);
            let before = facts(of);
            change();
            assert_ne!(facts(of), before, "{what} does not show");
        };
        shows("a write", &a, &|| fs::write(&a, "two").unwrap());
        shows("a mode", &a, &|| set_mode(&a, 0o600).unwrap());
        shows("an attribute", &a, &|| set_tag(&a, b"x"));
        shows("a time put back", &a, &|| set_mtime(&a, Time(1, 1)));
        shows("another name", &a, &|| {
            fs::hard_link(&a, d.join("a")).unwrap()
        });
        shows("a name gone", &a, &|| fs::remove_file(d.join("a")).unwrap());
        shows("a new file", &d, &|| fs::write(d.join("b"), "").unwrap());
        shows("a file renamed", &d, &|| {
            fs::rename(d.join("b"), d.join("c")).unwrap()
        });
        shows("another in its place", &d, &|| {
            fs::write(root.join("e"), "").unwrap();
            fs::rename(root.join("e"), d.join("c")).unwrap();
        });
        shows("a file gone", &d, &|| fs::remove_file(d.join("c")).unwrap());

        // One long call to write, seen from beside it.
        let long = 64 << 20;
        fs::write(&a, vec![0; long]).unwrap();
        std::thread::sleep(2 * tick);
        let before = facts(&a);
        let file = fs::OpenOptions::new().read(true).write(true).open(&a);
        let file = file.unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| file.write_all_at(&vec![1; long], 0).unwrap());
            for at in [0, long as u64 / 2] {
                let mut there = [0];
                while there == [0] {
                    file.read_exact_at(&mut there, at).unwrap();
                }
                let now = facts(&a);
                assert!(shows_late() || now != before, "a write shows late: at {at}");
            }
        });
        assert_ne!(facts(&a), before, "a write that is over does not show");
    }

    /// Copy while `writer` is at work on the files, each time into a store that
    /// has none of them yet, and look at each copy that says it is whole: a
    /// file in it has one byte from its beginning to its end, as every write
    /// there leaves it, or it was copied half written. Then the writer stops,
    /// and the next copy is whole.
    fn never_half_written(place: &Place, writer: impl Fn(&dyn Fn() -> bool) + Sync) {
        use std::sync::atomic::{AtomicBool, Ordering};
        let done = AtomicBool::new(false);
        let mut n = 0;
        let mut copy = |until: Option<Instant>| {
            n += 1;
            let (root, to) = (place.root(), place.tree.path().join(format!("s{n}")));
            // What is taken for sure stays so (`REST`).
            let rest = Duration::ZERO;
            let copy = take(&How {
                rest,
                ..how(&root, &to, until)
            });
            let whole = copy.is_ok_and(|copy| copy.lacks.is_none());
            if whole {
                let store = Store::open(&to, None).unwrap();
                let moment = moments(&to).pop().unwrap();
                for item in &store.folders(&moment).unwrap()[0].items {
                    let all = fs::read(store.object(&item.sum)).unwrap();
                    let half = all.iter().position(|b| *b != all[0]);
                    let name = shown(&item.name);
                    assert_eq!(half, None, "{name}, {} bytes, is half written", all.len());
                }
            }
            open_all(&to);
            fs::remove_dir_all(&to).unwrap();
            whole
        };
        let mut whole = 0;
        std::thread::scope(|scope| {
            let _ends = Ends(&done);
            scope.spawn(|| writer(&|| done.load(Ordering::SeqCst)));
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(4) {
                whole += copy(Some(Instant::now() + Duration::from_secs(1))) as usize;
            }
        });
        println!("{whole} whole copies beside the writer");
        assert!(copy(None));
    }

    /// A file written to in one long call, over and over, with a rest between.
    #[test]
    fn a_write_that_goes_on_is_not_copied_half() {
        use std::os::unix::fs::FileExt;
        let place = Place::new();
        let sizes = [300 << 10, 2 << 20, 12 << 20];
        let files = sizes.map(|size| {
            let path = place.file(&format!("f{size}"), "");
            fs::write(&path, vec![b'a'; size]).unwrap();
            fs::OpenOptions::new().write(true).open(path).unwrap()
        });
        never_half_written(&place, |stop| {
            let mut n = 0usize;
            while !stop() {
                n += 1;
                let at = n % sizes.len();
                let all = vec![b'a' + (n % 26) as u8; sizes[at]];
                files[at].write_all_at(&all, 0).unwrap();
                std::thread::sleep(Duration::from_millis(n as u64 * 37 % 260));
            }
        });
    }

    /// What was just read is looked at again when a write that was under way
    /// then must have shown. With no time for that, or in a copy that has
    /// stopped, it is not taken for sure.
    #[test]
    fn what_was_just_read_is_given_the_time_a_write_takes() {
        let place = Place::new();
        let path = place.file("f", &"x".repeat(PIECE));
        let folder = Folder {
            path: Vec::new(),
            facts: Facts::default(),
            attrs: Vec::new(),
            items: vec![Item {
                name: b"f".to_vec(),
                kind: Kind::File,
                facts: Facts::of(&fs::symlink_metadata(&path).unwrap()),
                held: Held::Yes(Sure::Yes),
                sum: hash(&fs::read(&path).unwrap()),
                to: Vec::new(),
                attrs: Vec::new(),
            }],
            up: None,
        };
        let (root, to) = (place.root(), place.store());
        let store = Store::open(&to, None).unwrap();
        let settle = |time: Option<Duration>, stopped| {
            let mut folders = vec![folder.clone()];
            let now = Instant::now();
            let how = how(&root, &to, time.map(|time| now + time));
            let said = store.settle(&how, &mut folders, &[((0, 0), now)], stopped);
            (said, folders[0].items[0].held.clone(), now.elapsed())
        };
        let (said, held, took) = settle(None, false);
        assert_eq!((said, held), (Ok(None), Held::Yes(Sure::Yes)));
        assert!(took >= writing(PIECE as u64), "after {took:?}");
        let short = Some(writing(PIECE as u64) / 2);
        let (said, held, _) = settle(short, false);
        assert!(matches!(said, Err(Why::Time { .. })), "{said:?}");
        assert_eq!(held, Held::Yes(Sure::No));
        let (said, held, _) = settle(short, true);
        assert_eq!((said, held), (Ok(Some(b"f".to_vec())), Held::Yes(Sure::No)));
    }

    /// What a disk that shows a write late leaves untold is told by reading a
    /// large file twice: here its bytes change through memory, which moves
    /// its time once and then not for a while.
    #[test]
    fn a_large_file_is_read_twice_where_a_write_shows_late() {
        SHOWS_LATE.set(true);
        let place = Place::new();
        let path = place.file("f", "");
        let size = 3 << 20;
        fs::write(&path, vec![b'a'; size]).unwrap();
        let file = fs::OpenOptions::new().read(true).write(true).open(&path);
        let file = file.unwrap();
        let all = unsafe {
            use std::os::fd::AsRawFd;
            let how = libc::PROT_READ | libc::PROT_WRITE;
            let none = std::ptr::null_mut();
            libc::mmap(none, size, how, libc::MAP_SHARED, file.as_raw_fd(), 0)
        };
        assert_ne!(all, libc::MAP_FAILED);
        let all = all as usize;
        never_half_written(&place, |stop| {
            let mut n = 0u8;
            while !stop() {
                n = (n + 1) % 26;
                for piece in 0..size >> 12 {
                    let at = (all + (piece << 12)) as *mut u8;
                    unsafe { std::ptr::write_bytes(at, b'a' + n, 1 << 12) };
                    if piece % 64 == 0 {
                        std::thread::sleep(Duration::from_micros(200));
                    }
                }
            }
            // It ends with a write that is over.
            unsafe { std::ptr::write_bytes(all as *mut u8, b'z', size) };
        });
        unsafe { libc::munmap(all as *mut libc::c_void, size) };
    }

    /// Look at something for as long as `once` takes, with one change made at
    /// a random point in it, over and over. What is changed has stood still
    /// for a while each time, as the times of files are told apart by.
    /// `check` says whether it was a case that shows something, and on a
    /// machine with much else to do it goes on until there was one.
    fn changed_meanwhile<T>(
        once: impl Fn() -> T,
        change: impl Fn(usize) + Sync,
        mut check: impl FnMut(Time, T) -> bool,
    ) {
        let begin = Instant::now();
        once();
        let long = begin.elapsed().as_micros() as usize;
        let mut dice = Dice(11);
        let mut shown = 0;
        for n in 0..CHANGES {
            if n >= 80 && shown > 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(30));
            let wait = Duration::from_micros(dice.roll(long + 50) as u64);
            let change = &change;
            let go = std::sync::Barrier::new(2);
            let (start, seen) = std::thread::scope(|scope| {
                scope.spawn(|| {
                    go.wait();
                    let since = Instant::now();
                    while since.elapsed() < wait {
                        std::hint::spin_loop();
                    }
                    change(n);
                });
                go.wait();
                (Time::now(), once())
            });
            shown += check(start, seen) as usize;
        }
        assert!(shown > 0, "it never came to what this is about");
    }

    /// The most that are made in one test.
    const CHANGES: usize = 1500;

    /// A network's disk has another machine's clock, and so has a Windows
    /// drive under WSL. What tells there is that two looks find the same.
    #[test]
    fn a_disk_with_another_clock_is_looked_at_twice() {
        OTHERS_CLOCK.set(true);
        let place = Place::new();
        place.file("a.txt", "one");
        let closed = place.file("closed", "a key");
        let before = seen(&place.root());
        let first = place.whole();
        assert_eq!(place.whole(), first);
        place.file("a.txt", "two");
        place.file("d/new", "");
        let second = place.whole();
        assert_ne!(first, second);
        if !root_user() {
            // One that cannot be read is no change each time.
            set_mode(&closed, 0o000).unwrap();
            let lacks = "without closed (permission denied)";
            assert_eq!(place.take().lacks.as_deref(), Some(lacks));
            assert_eq!(place.take().lacks.as_deref(), Some(lacks));
            set_mode(&closed, 0o644).unwrap();
        }
        place.back(&first).unwrap();
        fs::remove_dir_all(place.root().join("d")).unwrap();
        assert_eq!(seen(&place.root()), before);
        // One file that is never at rest is said to be so, and the rest is
        // there. On a machine with much else to do it is at rest at times.
        let done = std::sync::atomic::AtomicBool::new(false);
        let lacks = std::thread::scope(|scope| {
            scope.spawn(|| {
                let mut n = 0;
                while !done.load(std::sync::atomic::Ordering::SeqCst) {
                    n += 1;
                    fs::write(place.root().join("a.txt"), n.to_string()).unwrap();
                }
            });
            let copy = || {
                let copy = place.take_until(Some(Instant::now() + Duration::from_millis(300)));
                copy.map_or_else(|why| Some(why.to_string()), |copy| copy.lacks)
            };
            let lacks = (0..200).find_map(|_| copy());
            done.store(true, std::sync::atomic::Ordering::SeqCst);
            lacks
        });
        let said = "a.txt kept changing while it was copied";
        assert_eq!(lacks.as_deref(), Some(said));
    }

    /// Two files are written, one after the other, when the first one's
    /// folder was looked at and the second one's was not. The look finds the
    /// first as it was and the second as it is, which never was.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_change_between_two_folders_is_seen() {
        use std::os::fd::{FromRawFd, OwnedFd};
        let place = Place::new();
        for i in 0..6000 {
            place.file(&format!("m/f{i}"), "");
        }
        place.file("a/first", "0");
        place.file("z/second", "0");
        let (root, store) = (place.root(), place.store());
        let (tick, _) = clock(&root);
        let take = || {
            let how = How {
                rest: Duration::ZERO,
                ..how(&root, &store, None)
            };
            let copy = take(&how).unwrap();
            assert_eq!(copy.lacks, None);
            copy.id
        };
        std::thread::sleep(2 * tick);
        take();
        for n in 1..6 {
            std::thread::sleep(2 * tick);
            // It is told when the folder between the two is opened.
            let watch = unsafe {
                let fd = libc::inotify_init1(libc::IN_CLOEXEC);
                let on = c_path(&root.join("m"));
                assert!(fd >= 0 && libc::inotify_add_watch(fd, on.as_ptr(), libc::IN_OPEN) >= 0);
                fs::File::from(OwnedFd::from_raw_fd(fd))
            };
            let id = std::thread::scope(|scope| {
                scope.spawn(|| {
                    let mut event = [0; 4096];
                    assert!((&watch).read(&mut event).unwrap() > 0);
                    fs::write(root.join("a/first"), n.to_string()).unwrap();
                    fs::write(root.join("z/second"), n.to_string()).unwrap();
                });
                take()
            });
            let store = Store::open(&store, None).unwrap();
            let folders = store.folders(&store.moment(&id).unwrap()).unwrap();
            let things = things(&folders);
            let number = |name: &str| -> u32 {
                let text = fs::read(store.object(&things[name.as_bytes()].0.sum)).unwrap();
                String::from_utf8_lossy(&text).parse().unwrap()
            };
            let (first, second) = (number("a/first"), number("z/second"));
            assert!(first >= second, "{first} and {second}");
        }
    }

    /// The new file is there before the old one goes, so one of the two
    /// always is. The old one goes while its folder is being listed.
    #[test]
    fn a_folder_that_changes_while_it_is_listed_is_not_quiet() {
        let place = Place::new();
        place.tree.dir("p/a");
        for i in 0..2500 {
            place.file(&format!("b/{i}"), "");
        }
        for i in 0..CHANGES {
            place.file(&format!("b/old{i}"), "x");
        }
        let (root, store) = (place.root(), place.store());
        let (tick, ours) = clock(&root);
        let change = |n| {
            fs::write(root.join(format!("a/old{n}")), "x").unwrap();
            fs::remove_file(root.join(format!("b/old{n}"))).unwrap();
        };
        let once = || look(&how(&root, &store, None), &[]).unwrap();
        changed_meanwhile(once, change, |start, look| {
            if !ours || look.latest.plus(tick) >= start {
                return !ours;
            }
            let things = things(&look.folders);
            for i in 0..CHANGES {
                let there = |dir| things.contains_key(format!("{dir}/old{i}").as_bytes());
                assert!(there("a") || there("b"), "old{i} is in neither");
            }
            true
        });
    }

    /// A file written over where it stands is kept as the one or as the
    /// other, or not at all. Not so one that was being written when its
    /// facts were taken: they carry the time that began (the next test).
    #[test]
    fn a_file_that_changes_while_it_is_read_is_not_kept() {
        use std::os::unix::fs::FileExt;
        // One that is read at once, and one that is read in pieces.
        for size in [PIECE - 1, 3 * PIECE] {
            let place = Place::new();
            let text = |n: usize| vec![(n % 200) as u8; size];
            let path = place.root().join("a.bin");
            fs::write(&path, text(199)).unwrap();
            let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
            let (tick, ours) = clock(&place.root());
            let store = std::cell::RefCell::new(Store::open(&place.store(), None).unwrap());
            let once = || {
                let facts = Facts::of(&fs::metadata(&path).unwrap());
                let got = store.borrow_mut().keep(&path, &facts).unwrap();
                (facts.ctime, got)
            };
            let whole: HashSet<Sum> = (0..200).map(|n| hash(&text(n))).collect();
            let change = |n| file.write_all_at(&text(n), 0).unwrap();
            changed_meanwhile(once, change, |start, (began, got)| match got {
                _ if !ours || began.plus(tick) >= start => !ours,
                Got::Kept { sum, .. } => {
                    assert!(whole.contains(&sum), "two of them in one");
                    false
                }
                _ => true,
            });
        }
    }

    /// One call to write goes through a file from its beginning to its end.
    /// So a file that is written over again and again is, at any moment, the
    /// newer one up to some place and the older one after it, and nothing
    /// else is in a copy that says it is whole.
    #[test]
    fn a_file_written_over_is_of_one_moment() {
        written_over_is_of_one_moment();
    }

    /// The same on a disk that shows a write late, as a Mac's does.
    #[test]
    fn a_file_written_over_is_of_one_moment_where_a_write_shows_late() {
        SHOWS_LATE.set(true);
        written_over_is_of_one_moment();
    }

    fn written_over_is_of_one_moment() {
        use std::os::unix::fs::FileExt;
        let place = Place::new();
        for i in 0..40 {
            place.file(&format!("m{}/f{i}", i % 3), "a file between the others");
        }
        let text = |n: u64| n.to_le_bytes().repeat(3 * PIECE / 8);
        let path = place.root().join("n.bin");
        fs::write(&path, text(0)).unwrap();
        let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
        let mover = |n| file.write_all_at(&text(n), 0).unwrap();
        // Where a write shows late, a look at a file this large takes ten
        // times as long.
        let late = shows_late();
        let rest = move |n| match late {
            true => n * 7 % 600,
            false => 5 + n % 70,
        };
        while_it_moves(&place, rest, mover, |files| {
            let all = &files["n.bin"];
            let old = u64::from_le_bytes(all[all.len() - 8..].try_into().unwrap());
            let same = |n: u64| all.iter().zip(text(n)).take_while(|(a, b)| *a == b).count();
            let new = same(old + 1);
            assert!(all[new..] == text(old)[new..], "{old} after {new} bytes");
        });
    }

    /// Do `change` before each further look a copy takes at the project, and
    /// give back how often that was, from here on.
    fn between_looks(mut change: impl FnMut(u64) + 'static) -> std::rc::Rc<std::cell::Cell<u64>> {
        let count = std::rc::Rc::new(std::cell::Cell::new(0));
        let counted = count.clone();
        BETWEEN_LOOKS.set(Some(Box::new(move || {
            counted.set(counted.get() + 1);
            change(counted.get());
        })));
        count
    }

    /// The store has every file its copies name, and nothing else, and says
    /// how much that is.
    fn nothing_is_left_over(how: &How) -> u64 {
        for moment in moments(how.store) {
            let store = Store::open(how.store, None).unwrap();
            for folder in store.folders(&moment).unwrap() {
                for item in folder.items.iter().filter(|i| i.kind == Kind::File) {
                    assert!(store.holds(&item.sum, None), "{}", shown(&item.name));
                }
            }
        }
        let there = on_disk(how.store);
        assert_eq!(stored(how.store), Some(there));
        let tidied = tidy(how, usize::MAX, u64::MAX).unwrap();
        assert_eq!((tidied.went, tidied.stored), (0, there));
        there
    }

    /// A file that is never at rest is in the store once for each copy, and
    /// not once for each look at it, and there is an end to the looks.
    #[test]
    fn a_file_that_never_stands_still_is_kept_once() {
        // With another clock nothing is at rest for the time it carries.
        OTHERS_CLOCK.set(true);
        let place = Place::new();
        place.file("other", "at rest");
        let path = place.file("log", "");
        let size = 200_000;
        let write = move |n: u64| {
            let text = format!("{n:08}").repeat(size / 8);
            fs::write(&path, text).unwrap()
        };
        write(0);
        let (root, store) = (place.root(), place.store());
        let take = |how: &How| {
            let copy = take(how)?;
            let lacks = copy.lacks.clone().unwrap_or_default();
            assert_eq!(lacks, "log kept changing while it was copied");
            assert_eq!(copy.stored, nothing_is_left_over(how));
            Ok::<Copy, Why>(copy)
        };
        let how = |cap| How {
            cap,
            ..how(&root, &store, None)
        };
        let size = size as u64;
        let looks = between_looks(write.clone());
        let copy = take(&how(1 << 30)).unwrap();
        assert_eq!((copy.new_files, looks.get()), (2, LOOKS as u64));
        // One more is an eighth of what all may take.
        let copy = take(&how(copy.stored + 5 * size)).unwrap();
        assert_eq!((copy.new_files, copy.new_bytes), (1, size));
        assert_eq!(looks.get(), LOOKS as u64 + 1);
        // There is no room for one more.
        let copy = take(&how(copy.stored + size / 2)).unwrap();
        assert_eq!((copy.new_files, copy.new_bytes), (0, 0));
        assert_eq!(looks.get(), LOOKS as u64 + 2);
        // The time is over when a further look has written its version, and
        // is not yet sure of it. On a slow machine it is over sooner.
        SHOWS_LATE.set(true);
        for n in 1..6 {
            let until = Instant::now() + Duration::from_millis(150);
            let almost = until - Duration::from_millis(n);
            let write = write.clone();
            between_looks(move |look| {
                write(n * 1_000 + look);
                std::thread::sleep(almost.saturating_duration_since(Instant::now()));
            });
            let store = place.tree.path().join(format!("s{n}"));
            let how = How {
                until: Some(until),
                store: &store,
                ..how(1 << 30)
            };
            match take(&how) {
                Ok(copy) => assert_eq!(copy.new_files, 2),
                Err(why) => assert_eq!(why, Why::First),
            }
        }
    }

    /// What changes while it is read is not kept, and reading it again comes
    /// to an end as well.
    #[test]
    fn a_file_that_changes_all_the_time_is_not_read_for_ever() {
        use std::os::unix::fs::FileExt;
        use std::sync::atomic::{AtomicBool, Ordering};
        let place = Place::new();
        let file = fs::File::create(place.root().join("log")).unwrap();
        let size = 2 * PIECE;
        let write = |n: u64| {
            let all = n.to_le_bytes().repeat(size / 8);
            file.write_all_at(&all, 0).unwrap()
        };
        write(0);
        let done = AtomicBool::new(false);
        let looks = between_looks(|_| {});
        std::thread::scope(|scope| {
            let _ends = Ends(&done);
            scope.spawn(|| {
                let mut n = 0;
                while !done.load(Ordering::SeqCst) {
                    n += 1;
                    write(n);
                }
            });
            let (root, store) = (place.root(), place.store());
            let how = How {
                cap: 8 * 3 * size as u64,
                ..how(&root, &store, None)
            };
            take(&how).unwrap();
        });
        assert!(looks.get() <= 4, "{} further looks", looks.get());
    }

    /// What an older copy had lost, and a copy writes again, stays there
    /// when the file has gone on to something else in the next look.
    #[test]
    fn what_an_older_copy_lost_is_not_let_go() {
        // With another clock there is always a further look.
        OTHERS_CLOCK.set(true);
        let place = Place::new();
        let path = place.file("f", "one");
        let id = place.whole();
        let object = {
            let store = Store::open(&place.store(), None).unwrap();
            store.object(&hash(b"one"))
        };
        open_all(&place.store());
        fs::remove_file(&object).unwrap();
        between_looks(move |n| {
            if n == 1 {
                fs::write(&path, "two").unwrap();
            }
        });
        assert_ne!(place.whole(), id);
        BETWEEN_LOOKS.set(None);
        place.back(&id).unwrap();
        assert_eq!(fs::read(place.root().join("f")).unwrap(), b"one");
    }

    /// A file still being written carries the time that began.
    #[test]
    fn a_large_file_rests_for_longer() {
        let place = Place::new();
        let (root, store) = (place.root(), place.store());
        let how = how(&root, &store, None);
        let after = |size: u64, millis: u64| {
            let facts = Facts {
                size,
                ..Facts::default()
            };
            let read = Time::default().plus(Duration::from_millis(millis));
            sure(&facts, read, Duration::from_millis(20), &how)
        };
        assert_eq!((after(9, 39_000), after(9, 41_000)), (Sure::No, Sure::Yes));
        let large = 600 << 20;
        assert_eq!(after(large, 20_000), Sure::No, "it may still be written");
        assert_eq!(after(large, 35_000), Sure::Once);
        assert_eq!(after(large, 41_000), Sure::Yes);
        assert_eq!(after(LARGEST, 41_000), Sure::No, "it may still be written");
        // And the project is not at rest before that.
        let path = place.file("a.bin", "");
        let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.set_len(large).unwrap();
        let began = Facts::of(&fs::metadata(&path).unwrap()).ctime;
        let seen = look(&how, &[]).unwrap();
        assert_eq!(seen.latest, began.plus(writing(large)));
    }

    /// What is written through memory shows in no time of the file, until
    /// the system has written it out.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_file_changed_through_memory_is_seen() {
        let place = Place::new();
        let path = place.file("a.db", &"0".repeat(4096));
        let map = Map::of(&path);
        let set = |b| map.set(b);
        set(b'1');
        let first = place.whole();
        let facts = || Facts::of(&fs::metadata(&path).unwrap());
        let before = facts();
        set(b'2');
        assert_eq!(facts(), before, "or this tests nothing");
        let second = place.whole();
        assert_ne!(first, second);
        place.back(&first).unwrap();
        assert_eq!(fs::read(&path).unwrap()[0], b'1');
        place.back(&second).unwrap();
        assert_eq!(fs::read(&path).unwrap()[0], b'2');
    }

    /// The first page of a file, written through memory.
    #[cfg(target_os = "linux")]
    struct Map(*mut libc::c_void);

    #[cfg(target_os = "linux")]
    impl Map {
        fn of(path: &Path) -> Map {
            use std::os::fd::AsRawFd;
            let file = fs::OpenOptions::new().read(true).write(true).open(path);
            let file = file.unwrap();
            let how = libc::PROT_READ | libc::PROT_WRITE;
            let fd = file.as_raw_fd();
            let map =
                unsafe { libc::mmap(std::ptr::null_mut(), 4096, how, libc::MAP_SHARED, fd, 0) };
            assert_ne!(map, libc::MAP_FAILED);
            Map(map)
        }

        fn set(&self, first: u8) {
            unsafe { std::ptr::write_volatile(self.0.cast::<u8>(), first) };
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for Map {
        fn drop(&mut self) {
            unsafe { libc::munmap(self.0, 4096) };
        }
    }

    /// A file too large to be read again in every copy is read once more,
    /// when no such write can be missing, by the copy nothing waits for.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_large_file_is_read_once_more() {
        let place = Place::new();
        let path = place.file("a.db", &"0".repeat(8192));
        let (root, store) = (place.root(), place.store());
        let (tick, _) = clock(&root);
        let rest = 2 * tick + Duration::from_millis(800);
        let take = |front: bool| {
            let until = front.then(|| Instant::now() + Duration::from_secs(60));
            let how = How {
                rest,
                rest_size: 4096,
                ..how(&root, &store, until)
            };
            let copy = take(&how).unwrap();
            assert_eq!(copy.lacks, None);
            (copy.id, copy.again)
        };
        let map = Map::of(&path);
        map.set(b'1');
        let began = Instant::now();
        let facts = || Facts::of(&fs::metadata(&path).unwrap());
        let before = facts();
        let at =
            |d: Duration| std::thread::sleep((began + d).saturating_duration_since(Instant::now()));
        at(2 * tick);
        let (first, again) = take(true);
        assert!(!again);
        map.set(b'2');
        assert_eq!(facts(), before, "or this tests nothing");
        assert_eq!(take(true), (first.clone(), false), "it is not read yet");
        at(rest + 2 * tick);
        assert_eq!(take(true), (first.clone(), true), "it is time to read it");
        let (second, again) = take(false);
        assert!(second != first && !again);
        assert_eq!(take(true), (second.clone(), false), "and that was it");
        place.back(&first).unwrap();
        assert_eq!(fs::read(&path).unwrap()[0], b'1');
        place.back(&second).unwrap();
        assert_eq!(fs::read(&path).unwrap()[0], b'2');
    }

    /// What is missing from the store is copied again, and what was changed
    /// in it is never put back.
    #[test]
    fn a_disturbed_store_is_noticed() {
        let place = Place::new();
        place.file("a.txt", "one");
        place.file("d/b.txt", "two");
        let (root, store) = (place.root(), place.store());
        // The project is not read again, so nothing but the store can show it.
        let how = How {
            rest: Duration::ZERO,
            ..how(&root, &store, None)
        };
        let id = take(&how).unwrap().id;
        let before = seen(&place.root());
        open_all(&place.store());
        let object = |text: &str| {
            let sum = hex(&hash(text.as_bytes()));
            place
                .store()
                .join("objects")
                .join(&sum[..2])
                .join(&sum[2..])
        };
        fs::remove_file(object("one")).unwrap();
        // Nothing in the project changed, and its copy is whole again.
        let copy = take(&how).unwrap();
        assert_eq!((copy.lacks, copy.new_files), (None, 1));
        assert!(object("one").is_file());
        assert_eq!(take(&how).unwrap().new_files, 0);
        // One that was written to, in a folder that shows nothing of it.
        set_mode(&object("one"), 0o600).unwrap();
        fs::write(object("one"), "1ne").unwrap();
        assert_eq!(take(&how).unwrap().new_files, 1);
        assert_eq!(fs::read_to_string(object("one")).unwrap(), "one");

        open_all(&place.store());
        set_mode(&object("two"), 0o600).unwrap();
        fs::write(object("two"), "2wo").unwrap();
        fs::remove_file(place.root().join("d/b.txt")).unwrap();
        fs::remove_file(place.root().join("a.txt")).unwrap();
        let damaged = seen(&place.root());
        let refused = place.back(&id).unwrap_err().to_string();
        assert!(
            refused.contains("nothing was put back: the copy of d/b.txt"),
            "{refused}"
        );
        assert_eq!(seen(&place.root()), damaged);
        // The same file in the project again puts the copy right.
        place.file("d/b.txt", "two");
        assert_eq!(place.take().lacks, None);
        fs::remove_file(place.root().join("d/b.txt")).unwrap();
        place.back(&id).unwrap();
        let files = |s: &Seen| s.keys().cloned().collect::<Vec<_>>();
        assert_eq!(files(&seen(&place.root())), files(&before));
    }

    /// Nothing changed since the last copy, and its record or its lists are
    /// gone: it is no copy any more, whatever was seen of the project.
    #[test]
    fn a_copy_whose_record_is_gone_is_made_again() {
        let place = Place::new();
        place.file("d/a.txt", "one");
        let (root, store) = (place.root(), place.store());
        let how = How {
            rest: Duration::ZERO,
            ..how(&root, &store, None)
        };
        for part in ["moments", "objects"] {
            let id = take(&how).unwrap().id;
            assert_eq!(take(&how).unwrap().id, id);
            open_all(&store);
            for path in all(&store.join(part)).iter().filter(|p| is_file(p)) {
                fs::remove_file(path).unwrap();
            }
            let copy = take(&how).unwrap();
            assert_eq!(copy.lacks, None);
            fs::remove_file(root.join("d/a.txt")).unwrap();
            put_back(&how, &copy.id, &[]).unwrap();
            assert_eq!(fs::read_to_string(root.join("d/a.txt")).unwrap(), "one");
        }
    }

    /// One file nobody could copy in front of a command does not cost the
    /// others their copy.
    #[test]
    fn a_very_large_file_is_named_and_the_rest_is_copied() {
        let place = Place::new();
        place.file("a.txt", "one");
        let disk = fs::File::create(place.root().join("disk.img")).unwrap();
        disk.set_len(LARGEST + 1).unwrap();
        let copy = place.take();
        assert_eq!(
            copy.lacks.as_deref(),
            Some("without disk.img (1.0 GB, too large to copy)")
        );
        assert_eq!(place.take().id, copy.id);
        fs::remove_file(place.root().join("a.txt")).unwrap();
        place.back(&copy.id).unwrap();
        assert!(place.root().join("a.txt").is_file());
        disk.set_len(10).unwrap();
        assert_eq!(place.take().lacks, None);
    }

    /// What was seen of the project is not believed when it is damaged, and
    /// is nothing that a copy depends on.
    #[test]
    fn a_damaged_index_is_no_index() {
        let place = Place::new();
        place.file("a.txt", "one");
        let id = place.whole();
        let index = place.store().join("seen");
        let good = fs::read(&index).unwrap();
        assert!(Index::read(&good).is_some_and(|i| i.write() == good));
        for at in [0, 1, good.len() / 2, good.len() - 1] {
            let mut bad = good.clone();
            bad[at] ^= 1;
            assert!(Index::read(&bad).is_none(), "byte {at}");
        }
        for cut in [0, 5, 31, 32, 40, good.len() - 1] {
            assert!(Index::read(&good[..cut]).is_none(), "cut to {cut}");
        }
        open_all(&place.store());
        fs::remove_file(&index).unwrap();
        place.file("a.txt", "two");
        assert_eq!(place.take().lacks, None);
        place.back(&id).unwrap();
        assert_eq!(
            fs::read_to_string(place.root().join("a.txt")).unwrap(),
            "one"
        );
    }

    #[test]
    fn a_folder_a_build_fills_is_left_out_when_it_is_large() {
        let place = Place::new();
        place.file("src/a.ts", "one");
        place.file("dist/a.js", "one, built");
        place.file("docs/build/notes.md", "a small one");
        // A branch named `build/x` is a file in a folder of that name.
        for i in 0..=BUILD_FILES {
            place.file(&format!("web/node_modules/m/{i}"), "");
            place.file(&format!(".git/refs/heads/build/{i}"), "");
        }
        let copy = place.take();
        assert_eq!(copy.lacks, None);
        assert_eq!(copy.left_out, ["web/node_modules"]);
        // What an install puts there makes no other copy of the project.
        place.file("web/node_modules/more", "");
        assert_eq!(place.take().id, copy.id);
        place.file("dist/b.js", "more");
        let id = place.whole();
        assert_ne!(id, copy.id);
        for gone in ["dist", "docs", "web"] {
            remove(&place.root().join(gone));
        }
        let back = place.back(&id).unwrap();
        assert_eq!(back.without, ["web/node_modules"]);
        assert!(place.root().join("dist/b.js").is_file());
        assert!(place.root().join("docs/build/notes.md").is_file());
        assert!(!place.root().join("web/node_modules").exists());
    }

    /// Something stands in the way that no copy has: it is not taken away.
    #[test]
    fn nothing_that_has_no_copy_is_replaced() {
        let place = Place::new();
        let file = place.file("web", "a file of this name");
        place.file("a.txt", "one");
        let id = place.whole();
        fs::remove_file(&file).unwrap();
        fs::remove_file(place.root().join("a.txt")).unwrap();
        for i in 0..=BUILD_FILES {
            place.file(&format!("web/node_modules/m/{i}"), "");
        }
        let refused = place.back(&id).unwrap_err().to_string();
        assert!(
            refused.contains("nothing was put back: web/node_modules would be lost"),
            "{refused}"
        );
        assert!(place.root().join("web/node_modules/m/1").is_file());
        assert!(!place.root().join("a.txt").exists());
    }

    #[test]
    fn a_file_that_cannot_be_read_is_named() {
        if root_user() {
            return;
        }
        let place = Place::new();
        let secret = place.file("keys/a.pem", "a key");
        place.file("b.txt", "two");
        set_mode(&secret, 0o000).unwrap();
        let copy = place.take();
        assert_eq!(
            copy.lacks.as_deref(),
            Some("without keys/a.pem (permission denied)")
        );
        assert_eq!(place.take().id, copy.id, "it is the same project");
        let folder = place.tree.dir("p/closed");
        set_mode(&folder, 0o000).unwrap();
        let lacks = place.take().lacks.unwrap();
        assert!(lacks.starts_with("without 2 files, "), "{lacks}");
        // The rest is there to be put back.
        fs::remove_file(place.root().join("b.txt")).unwrap();
        place.back(&copy.id).unwrap();
        assert!(place.root().join("b.txt").is_file());
        set_mode(&secret, 0o600).unwrap();
        set_mode(&folder, 0o700).unwrap();
        assert_eq!(place.take().lacks, None);
    }

    /// Nor is it given up on: what kept it from being read may be over with
    /// nothing in the file's times to tell.
    #[test]
    fn a_file_that_could_not_be_read_is_tried_again() {
        let place = Place::new();
        place.file("a.txt", "one");
        place.file("b.txt", "two");
        let first = place.whole();
        let (root, dir) = (place.root(), place.store());
        let mut store = Store::open(&dir, None).unwrap();
        let mut index = store.index(&root).unwrap();
        let item = &mut index.folders[0].items[1];
        (item.held, item.sum) = (Held::Never("input/output error".into()), [0; 32]);
        store.write_index(&mut index).unwrap();
        drop(store);
        let copy = place.take_until(Some(Instant::now() + Duration::from_secs(60)));
        let copy = copy.unwrap();
        assert_eq!((copy.id, copy.lacks), (first, None));
    }

    /// `Readme.md` is made `README.md`, `Src` is made `src`. A disk that does
    /// not tell capitals apart has one thing there, which gets its name back.
    /// On any other these are two, and the new one stays.
    #[test]
    fn a_name_in_other_capitals_is_given_back() {
        type Change = (&'static str, fn(&Path), &'static [&'static str]);
        let changes: [Change; 7] = [
            (
                "a file renamed",
                |p| fs::rename(p.join("Readme.md"), p.join("README.md")).unwrap(),
                &[],
            ),
            (
                "and written to",
                |p| {
                    fs::rename(p.join("Readme.md"), p.join("README.md")).unwrap();
                    fs::write(p.join("README.md"), "new").unwrap();
                },
                &[],
            ),
            (
                "a folder in its place",
                |p| {
                    fs::remove_file(p.join("Readme.md")).unwrap();
                    fs::create_dir(p.join("README.md")).unwrap();
                    fs::write(p.join("README.md/x"), "new").unwrap();
                },
                &[],
            ),
            (
                "a folder renamed",
                |p| fs::rename(p.join("Src"), p.join("src")).unwrap(),
                &[],
            ),
            (
                "and much in it",
                |p| {
                    fs::rename(p.join("Src"), p.join("src")).unwrap();
                    fs::rename(p.join("src/a.ts"), p.join("src/A.ts")).unwrap();
                    fs::write(p.join("src/deep/b.ts"), "new").unwrap();
                    fs::remove_file(p.join("src/deep/c.ts")).unwrap();
                    fs::write(p.join("src/new.ts"), "mine").unwrap();
                },
                &["Src/new.ts"],
            ),
            (
                "a file in its place",
                |p| {
                    fs::remove_dir_all(p.join("Src")).unwrap();
                    fs::write(p.join("src"), "new").unwrap();
                },
                &[],
            ),
            (
                "a folder renamed that nothing may be put into",
                |p| {
                    fs::rename(p.join("Src/deep"), p.join("Src/Deep")).unwrap();
                    set_mode(&p.join("Src"), 0o500).unwrap();
                },
                &[],
            ),
        ];
        for (what, change, stays) in changes {
            let place = Place::new();
            let root = place.root();
            for name in ["Readme.md", "Src/a.ts", "Src/deep/b.ts", "Src/deep/c.ts"] {
                place.file(name, name);
            }
            let one = root.join("readme.MD").exists();
            let then = seen(&root);
            let id = place.whole();
            change(&root);
            if one && what == "a file renamed" {
                // Asked for by the name it has now.
                let store = place.store();
                let how = how(&root, &store, None);
                let back = difference(&how, &id, &[b"README.md".to_vec()]).unwrap();
                assert_eq!(back.different, [("Readme.md".to_string(), Is::Renamed)]);
            }
            let back = match place.back(&id) {
                Ok(back) => back,
                Err(e) => panic!("{what}: {e}"),
            };
            let now = seen(&root);
            for (path, was) in &then {
                assert_eq!(now.get(path), Some(was), "{what}: {path:?}");
            }
            if one {
                assert_eq!(back.newer, stays, "{what}");
                assert_eq!(now.len(), then.len() + stays.len(), "{what}: {now:?}");
            }
        }
    }

    /// What came since stays, but for what is in a folder that stands where
    /// something else was: that is named.
    #[test]
    fn what_makes_way_is_named() {
        let place = Place::new();
        place.file("a", "one");
        place.file("d/b", "two");
        let id = place.whole();
        fs::remove_file(place.root().join("a")).unwrap();
        for name in ["a/x", "a/deep/y", "d/c", "new"] {
            place.file(name, "since then");
        }
        let (root, store) = (place.root(), place.store());
        let back = difference(&how(&root, &store, None), &id, &[]).unwrap();
        assert_eq!(back.different, [("a".to_string(), Is::Another)]);
        assert_eq!(
            (back.newer, back.goes),
            (
                vec!["d/c".into(), "new".into()],
                vec!["a/deep".into(), "a/x".into()]
            )
        );
        let back = place.back(&id).unwrap();
        assert_eq!(back.goes, ["a/deep", "a/x"]);
        assert_eq!(fs::read(root.join("a")).unwrap(), b"one");
        assert!(root.join("d/c").exists() && root.join("new").exists());
        place.back(&back.present.id).unwrap();
        assert!(root.join("a/deep/y").exists());
    }

    /// An ordinary delete does not reach the copies, nor does a write.
    #[test]
    fn the_store_is_closed_between_copies() {
        if root_user() {
            return;
        }
        let place = Place::new();
        place.file("a.txt", "one");
        let id = place.whole();
        assert!(fs::remove_dir_all(place.store()).is_err());
        for path in all(&place.store()) {
            let inside = !path.ends_with("lock") && !path.starts_with(place.store().join("tmp"));
            if is_file(&path) && inside {
                assert!(fs::write(&path, "x").is_err(), "{path:?}");
                assert!(fs::remove_file(&path).is_err(), "{path:?}");
            }
        }
        fs::remove_file(place.root().join("a.txt")).unwrap();
        place.back(&id).unwrap();
        assert!(place.root().join("a.txt").is_file());
    }

    #[test]
    fn old_copies_go_and_the_others_stay_whole() {
        let place = Place::new();
        let mut kept = Vec::new();
        for i in 0..12 {
            place.file("a.txt", &format!("version {i}"));
            place.file(
                &format!("d{i}/b.txt"),
                &format!("only in {i}: {}", "x".repeat(i * 500)),
            );
            if i > 0 {
                remove(&place.root().join(format!("d{}", i - 1)));
            }
            // A file with the very bytes of a list the store has.
            let lists = place.tree.dir("s/objects");
            let list = all(&lists).into_iter().find(|p| {
                is_file(p) && fs::read(p).is_ok_and(|b| read_list(&b).is_some_and(|l| l.len() > 1))
            });
            if let Some(list) = list {
                fs::write(place.root().join("list"), fs::read(list).unwrap()).unwrap();
            }
            let then = seen(&place.root());
            kept.push((place.whole(), then));
        }
        let (root, store) = (place.root(), place.store());
        let before = on_disk(&place.store());
        let how = how(&root, &store, None);
        // Not old enough, whatever their number.
        assert_eq!(tidy(&how, 3, 30).unwrap().went, 0);
        assert_eq!(on_disk(&place.store()), before);
        let left = tidy(&how, 5, 0).unwrap();
        assert_eq!((left.went, moments(&store).len()), (7, 5));
        assert_eq!(left.stored, on_disk(&place.store()));
        assert!(left.stored < before);
        for (id, then) in &kept[7..] {
            place.back(id).unwrap();
            let now = seen(&root);
            assert!(then.iter().all(|(p, was)| now.get(p) == Some(was)), "{id}");
        }
        assert!(place.back(&kept[0].0).is_err());
        assert_eq!(place.take().lacks, None);
    }

    #[test]
    fn a_full_store_loses_its_oldest() {
        let place = Place::new();
        let (root, store) = (place.root(), place.store());
        let mut how = how(&root, &store, None);
        how.cap = 100_000;
        let mut last = String::new();
        for i in 0..9u8 {
            fs::write(root.join("a.bin"), vec![i; 10_000]).unwrap();
            last = take(&how).unwrap().id;
        }
        assert!(take(&how).unwrap().untidy);
        let left = tidy(&how, 50, 30).unwrap();
        assert!(left.went > 0 && left.stored <= 70_000, "{left:?}");
        assert_eq!(moments(&store).last().unwrap().id, last);
        // More than there may ever be is not tried in front of a command,
        // once that is known.
        fs::write(root.join("b.bin"), vec![1; 200_000]).unwrap();
        let why = take(&how).unwrap_err();
        assert!(matches!(why, Why::Full(..)), "{why}");
        give_up(&how, &why).unwrap();
        fs::remove_file(root.join("b.bin")).unwrap();
        how.until = Some(Instant::now() + Duration::from_secs(5));
        assert_eq!(take(&how).unwrap_err(), Why::Size(why.to_string()));
        // One made with no command waiting ends that.
        how.until = None;
        take(&how).unwrap();
        how.until = Some(Instant::now() + Duration::from_secs(5));
        take(&how).unwrap();
        // Nor is the disk filled.
        (how.until, how.spare) = (None, u64::MAX / 2);
        fs::write(root.join("a.bin"), "a change").unwrap();
        assert!(matches!(take(&how), Err(Why::Room(_))));
    }

    #[test]
    fn a_part_of_a_copy_is_put_back() {
        let place = Place::new();
        for name in ["a.txt", "d/b.txt", "d/e/c.txt", "d2/f.txt"] {
            place.file(name, name);
        }
        let id = place.whole();
        for gone in ["d", "d2"] {
            remove(&place.root().join(gone));
        }
        place.file("a.txt", "newer work");
        let (root, store) = (place.root(), place.store());
        let how = how(&root, &store, None);
        let only = [b"d/e".to_vec()];
        let shown = difference(&how, &id, &only).unwrap();
        assert_eq!(shown.different.len(), 2, "{:?}", shown.different);
        let done = put_back(&how, &id, &only).unwrap();
        assert!(root.join("d/e/c.txt").is_file());
        assert!(!root.join("d/b.txt").exists() && !root.join("d2").exists());
        assert_eq!(
            fs::read_to_string(root.join("a.txt")).unwrap(),
            "newer work"
        );
        // All of it, and then back to what it was before that.
        place.back(&id).unwrap();
        assert_eq!(fs::read_to_string(root.join("a.txt")).unwrap(), "a.txt");
        place.back(&done.present.id).unwrap();
        assert_eq!(
            fs::read_to_string(root.join("a.txt")).unwrap(),
            "newer work"
        );
    }

    #[test]
    fn a_project_that_is_gone_comes_back() {
        let place = Place::new();
        place.file("a.txt", "one");
        place.file("d/b.txt", "two");
        std::os::unix::fs::symlink("d", place.root().join("l")).unwrap();
        set_mode(&place.root(), 0o750).unwrap();
        let before = seen(&place.root());
        let id = place.whole();
        fs::remove_dir_all(place.root()).unwrap();
        place.back(&id).unwrap();
        assert_eq!(seen(&place.root()), before);
        assert_eq!(mode_of(&place.root()), 0o750);
        // A folder that became a link is made a folder again, and what the
        // link leads to is left alone.
        let outside = place.tree.file("outside/b.txt", "not the project's");
        fs::remove_dir_all(place.root().join("d")).unwrap();
        std::os::unix::fs::symlink(outside.parent().unwrap(), place.root().join("d")).unwrap();
        place.back(&id).unwrap();
        assert_eq!(seen(&place.root()), before);
        assert_eq!(fs::read_to_string(&outside).unwrap(), "not the project's");
    }

    #[test]
    fn a_large_file_is_copied_as_it_is_read() {
        let place = Place::new();
        let mut dice = Dice(7);
        let mut large: Vec<u8> = (0..3 * PIECE + 17).map(|_| dice.roll(256) as u8).collect();
        let file = place.root().join("large.bin");
        fs::write(&file, &large).unwrap();
        let before = seen(&place.root());
        let copy = place.take();
        assert_eq!((copy.lacks, copy.new_bytes), (None, large.len() as u64));
        large[2 * PIECE] ^= 1;
        fs::write(&file, &large).unwrap();
        assert_eq!(place.take().new_bytes, large.len() as u64);
        place.back(&copy.id).unwrap();
        assert_eq!(seen(&place.root()), before);
    }

    #[test]
    fn a_store_in_use_is_waited_for_no_longer_than_there_is() {
        let place = Place::new();
        place.file("a.txt", "one");
        place.whole();
        let held = Store::open(&place.store(), None).unwrap();
        let start = Instant::now();
        let busy = place.take_until(Some(Instant::now() + Duration::from_millis(80)));
        assert_eq!(busy.unwrap_err(), Why::Busy);
        assert!(start.elapsed() < Duration::from_secs(5));
        drop(held);
        let long = Some(Instant::now() + Duration::from_secs(30));
        assert_eq!(place.take_until(long).unwrap().lacks, None);
    }

    /// No name in a list leads out of the project.
    #[test]
    fn a_list_names_nothing_outside() {
        let item = |name: &[u8]| Item {
            name: name.to_vec(),
            kind: Kind::Pipe,
            facts: Facts::default(),
            held: Held::Yes(Sure::Yes),
            sum: [0; 32],
            to: Vec::new(),
            attrs: Vec::new(),
        };
        let folder = |name: &[u8]| Folder {
            path: Vec::new(),
            facts: Facts::default(),
            attrs: Vec::new(),
            items: vec![item(name)],
            up: None,
        };
        let read = |name: &[u8]| read_list(&list(&[folder(name)], 0, &HashMap::new()));
        assert!(read(b"a name").is_some());
        for name in [&b".."[..], b".", b"", b"a/b", b"/etc"] {
            assert!(read(name).is_none(), "{:?}", shown(name));
        }
    }
}
