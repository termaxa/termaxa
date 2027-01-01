//! What the project copy (`keep`) asks of Windows.
//!
//! **What tells that a file was changed.** Not its times alone. A folder's
//! list is behind its files for as long as a program has them open, and what
//! is written through memory moves no time at all. But NTFS keeps a record
//! of every change, its journal, which every user may read, and gives each
//! file the number of the last line about it. So a copy reads what was
//! written there since the one before (`Watch`), and a file's `ctime` is
//! that number (measured on Windows 11, Dec 26, 2026).
//!
//! **Out of other programs' way.** A file that is open, however much is
//! shared, keeps every folder it is in from being renamed, and others from
//! opening it for themselves alone. The project's files are read under a
//! lock that asks for them back (an oplock): who wants one waits for as long
//! as it takes to let go of it.
//!
//! **The wall.** Whoever owns the store may read it and add to it, and
//! nothing else: not delete, not write over, not rename. That is in the
//! permissions of its folders, which new files take on, and it holds against
//! programs that do not change permissions first.
use super::{Attr, Attrs, Facts, Item, Kind, Since, Spot, Time, PIECE, STAMP};
use std::collections::HashSet;
use std::ffi::{c_void, OsStr, OsString};
use std::fs;
use std::io::{self, Read, Write};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

/// How many stored files each copy looks at again, where the disk does not
/// say what was changed.
pub(super) const LOOKED_AT_AGAIN: usize = 30;

// ---- the calls ----

type Handle = *mut c_void;

#[repr(C)]
struct Overlapped {
    internal: [usize; 2],
    offset: u64,
    event: Handle,
}

/// `FILE_BASIC_INFO`.
#[repr(C)]
#[derive(Default)]
struct Basic {
    made: i64,
    read: i64,
    written: i64,
    changed: i64,
    attributes: u32,
}

/// `BY_HANDLE_FILE_INFORMATION`, its times left out.
#[repr(C)]
#[derive(Default)]
struct Plain {
    attributes: u32,
    times: [u32; 6],
    volume: u32,
    size: [u32; 2],
    links: u32,
    number: [u32; 2],
}

/// `FILE_ID_DESCRIPTOR`.
#[repr(C)]
struct ById {
    size: u32,
    kind: u32,
    id: [u64; 2],
}

#[repr(C)]
struct SecurityAttributes {
    length: u32,
    descriptor: *const c_void,
    inherit: i32,
}

// `backup` declares the first with a structure of its own.
#[allow(clashing_extern_declarations)]
#[link(name = "kernel32")]
extern "system" {
    fn GetFileInformationByHandle(file: Handle, out: *mut Plain) -> i32;
    fn GetFileInformationByHandleEx(file: Handle, what: i32, out: *mut c_void, size: u32) -> i32;
    fn SetFileInformationByHandle(file: Handle, what: i32, from: *const c_void, size: u32) -> i32;
    fn DeviceIoControl(
        file: Handle,
        code: u32,
        from: *const c_void,
        from_size: u32,
        out: *mut c_void,
        out_size: u32,
        got: *mut u32,
        over: *mut Overlapped,
    ) -> i32;
    fn ReadFile(file: Handle, out: *mut u8, size: u32, got: *mut u32, over: *mut Overlapped)
        -> i32;
    fn GetOverlappedResult(file: Handle, over: *mut Overlapped, got: *mut u32, wait: i32) -> i32;
    fn CreateEventW(who: *const c_void, manual: i32, set: i32, name: *const u16) -> Handle;
    fn WaitForSingleObject(event: Handle, millis: u32) -> u32;
    fn OpenFileById(
        near: Handle,
        id: *const ById,
        access: u32,
        shared: u32,
        who: *const c_void,
        flags: u32,
    ) -> Handle;
    fn CreateDirectoryW(path: *const u16, who: *const SecurityAttributes) -> i32;
    fn CreateSymbolicLinkW(new: *const u16, to: *const u16, how: u32) -> u8;
    fn GetDiskFreeSpaceExW(dir: *const u16, mine: *mut u64, all: *mut u64, free: *mut u64) -> i32;
    fn GetVolumePathNameW(path: *const u16, out: *mut u16, size: u32) -> i32;
    fn GetVolumeNameForVolumeMountPointW(at: *const u16, out: *mut u16, size: u32) -> i32;
    fn GetVolumeInformationW(
        root: *const u16,
        name: *mut u16,
        name_size: u32,
        serial: *mut u32,
        longest: *mut u32,
        flags: *mut u32,
        system: *mut u16,
        system_size: u32,
    ) -> i32;
    fn GetCurrentProcess() -> Handle;
    fn LocalFree(what: *mut c_void) -> *mut c_void;
}

#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(process: Handle, access: u32, out: *mut Handle) -> i32;
    fn GetTokenInformation(
        token: Handle,
        what: i32,
        out: *mut c_void,
        size: u32,
        got: *mut u32,
    ) -> i32;
    fn ConvertSidToStringSidW(sid: *const c_void, out: *mut *mut u16) -> i32;
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        text: *const u16,
        revision: u32,
        out: *mut *mut c_void,
        size: *mut u32,
    ) -> i32;
    fn SetKernelObjectSecurity(file: Handle, what: u32, descriptor: *const c_void) -> i32;
    fn GetKernelObjectSecurity(
        file: Handle,
        what: u32,
        out: *mut c_void,
        size: u32,
        need: *mut u32,
    ) -> i32;
}

/// `FILE_READ_ATTRIBUTES`, which asks about a file and takes nothing from
/// who has it open.
const TO_ASK: u32 = 0x80;
/// `FILE_WRITE_ATTRIBUTES`.
const TO_SET: u32 = 0x100;
/// To take it away, or give it another name.
const DELETE: u32 = 0x0001_0000;
/// Reading, writing and deleting by others.
const ALL_SHARED: u32 = 7;
/// `FILE_FLAG_BACKUP_SEMANTICS`: folders are opened too.
const FOLDERS_TOO: u32 = 0x0200_0000;
/// `FILE_FLAG_OPEN_REPARSE_POINT`: a link and not where it leads.
const NO_LINK: u32 = 0x0020_0000;
/// `FILE_FLAG_OVERLAPPED`.
const NO_WAIT: u32 = 0x4000_0000;

const READ_ONLY: u32 = 0x1;
const DIRECTORY: u32 = 0x10;
const REPARSE_POINT: u32 = 0x400;
/// What of a file's attributes is a person's or a program's to set, and to
/// be put back: read-only, hidden, system.
const SETTABLE: u32 = READ_ONLY | 0x2 | 0x4;
/// What a mode is made of here.
pub(super) const MODES: u32 = SETTABLE | DIRECTORY;
/// The file is somewhere else, and comes when it is read.
const IN_THE_CLOUD: u32 = 0x1000 | 0x40_0000;
const ENCRYPTED: u32 = 0x4000;

const SYMLINK: u32 = 0xA000_000C;
const JUNCTION: u32 = 0xA000_0003;
/// A link that WSL made on a Windows drive.
const WSL_LINK: u32 = 0xA000_001D;
const SOCKET: u32 = 0x8000_0023;

fn asked(done: i32) -> io::Result<()> {
    match done {
        0 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}

struct Event(OwnedHandle);

impl Event {
    fn new() -> io::Result<Event> {
        let event = unsafe { CreateEventW(null(), 1, 0, null()) };
        match event.is_null() {
            true => Err(io::Error::last_os_error()),
            false => Ok(Event(unsafe { OwnedHandle::from_raw_handle(event) })),
        }
    }

    fn within(&self, millis: u32) -> bool {
        unsafe { WaitForSingleObject(self.0.as_raw_handle(), millis) == 0 }
    }
}

/// Make a call that may be answered later, and wait for the answer: how much
/// it read or wrote.
fn waited(
    file: Handle,
    at: u64,
    call: impl FnOnce(*mut u32, *mut Overlapped) -> i32,
) -> io::Result<usize> {
    thread_local! {
        static DONE: Option<Event> = Event::new().ok();
    }
    DONE.with(|done| {
        let done = done.as_ref().ok_or(io::ErrorKind::OutOfMemory)?;
        let mut over = Overlapped {
            internal: [0; 2],
            offset: at,
            event: done.0.as_raw_handle(),
        };
        let mut got = 0;
        let answer = asked(call(&mut got, &mut over));
        match answer {
            // `ERROR_IO_PENDING`.
            Err(e) if e.raw_os_error() == Some(997) => {
                asked(unsafe { GetOverlappedResult(file, &mut over, &mut got, 1) })?;
            }
            answer => answer?,
        }
        Ok(got as usize)
    })
}

/// A call to a disk's own code, with `from` in and `out` out. How much of
/// `out` was written is the answer.
fn control(file: &impl AsRawHandle, code: u32, from: &[u8], out: &mut [u64]) -> io::Result<usize> {
    let file = file.as_raw_handle();
    let input = match from {
        [] => null(),
        from => from.as_ptr().cast(),
    };
    let (to, size) = (out.as_mut_ptr().cast(), size_of_val(out) as u32);
    waited(file, 0, |got, over| unsafe {
        DeviceIoControl(file, code, input, from.len() as u32, to, size, got, over)
    })
}

fn as_bytes(of: &[u64]) -> &[u8] {
    unsafe { std::slice::from_raw_parts(of.as_ptr().cast(), size_of_val(of)) }
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u16_at(b, at) as u32 | (u16_at(b, at + 2) as u32) << 16
}

fn i64_at(b: &[u8], at: usize) -> i64 {
    (u32_at(b, at) as u64 | (u32_at(b, at + 4) as u64) << 32) as i64
}

// ---- names ----

/// A name, or a path below a folder, as bytes: UTF-8, but for the halves of
/// pairs that Windows lets stand alone, and `/` between names.
pub fn bytes(name: &OsStr) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len());
    for c in char::decode_utf16(name.encode_wide()) {
        match c {
            Ok('\\') => out.push(b'/'),
            Ok(c) => out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
            Err(half) => {
                let n = half.unpaired_surrogate();
                out.extend([0xED, 0x80 | (n >> 6 & 0x3F) as u8, 0x80 | (n & 0x3F) as u8]);
            }
        }
    }
    out
}

/// A path below a project's top, as `bytes` has it.
pub(super) fn path(below: &[u8]) -> PathBuf {
    let mut wide: Vec<u16> = Vec::with_capacity(below.len());
    let mut rest = below;
    loop {
        let end = match std::str::from_utf8(rest) {
            Ok(_) => rest.len(),
            Err(e) => e.valid_up_to(),
        };
        let (text, more) = rest.split_at(end);
        let text = std::str::from_utf8(text).unwrap_or_default();
        wide.extend(text.replace('/', "\\").encode_utf16());
        match more {
            [0xED, a, b, tail @ ..] => {
                wide.push(0xD000 | ((a & 0x3F) as u16) << 6 | (b & 0x3F) as u16);
                rest = tail;
            }
            [_, tail @ ..] => rest = tail,
            [] => break,
        }
    }
    OsString::from_wide(&wide).into()
}

/// Whether a name may be put into a path as it is.
pub(super) fn a_name(name: &[u8]) -> bool {
    !name.iter().any(|b| b"/\\:\0".contains(b))
}

/// A path for the system, as it is, however long.
fn wide(path: &Path) -> Vec<u16> {
    let plain = path.as_os_str().encode_wide().map(|c| match c {
        0x2F => 0x5C,
        c => c,
    });
    let (before, skip) = match path.components().next() {
        Some(Component::Prefix(p)) => match p.kind() {
            Prefix::Disk(_) => (r"\\?\", 0),
            Prefix::UNC(..) => (r"\\?\UNC\", 2),
            _ => ("", 0),
        },
        _ => ("", 0),
    };
    let all = before.encode_utf16().chain(plain.skip(skip));
    all.chain([0]).collect()
}

fn narrow(wide: &[u16]) -> OsString {
    let end = wide.iter().position(|c| *c == 0).unwrap_or(wide.len());
    OsString::from_wide(&wide[..end])
}

// ---- what it says of a thing ----

const TO_1970: i64 = 11_644_473_600;

/// From tenths of a millionth of a second since 1601.
fn time(t: i64) -> Time {
    let (secs, part) = (t.div_euclid(10_000_000), t.rem_euclid(10_000_000));
    Time(secs - TO_1970, part as u32 * 100)
}

fn from_time(t: Time) -> i64 {
    (t.0 + TO_1970) * 10_000_000 + (t.1 / 100) as i64
}

fn kind(attributes: u32, tag: u32) -> Kind {
    let folder = attributes & DIRECTORY != 0;
    match attributes & REPARSE_POINT {
        0 if folder => Kind::Folder,
        0 => Kind::File,
        _ => match tag {
            SYMLINK | JUNCTION | WSL_LINK => Kind::Link,
            SOCKET => Kind::Socket,
            // OneDrive's and others', which Windows mostly hides, and files
            // it compressed or stored once for several.
            t if t & 0xFFFF_0FFF == 0x9000_001A && folder => Kind::Folder,
            t if t & 0xFFFF_0FFF == 0x9000_001A => Kind::File,
            0x8000_0013 | 0x8000_0017 if !folder => Kind::File,
            _ => Kind::Device,
        },
    }
}

/// Why what is neither file, folder nor link is in no copy.
pub(super) const ODD: &str = "a kind of link that is not known";

/// What is kept of attributes: of a link also whether it is a folder's.
fn mode(kind: Kind, attributes: u32) -> u32 {
    match kind {
        Kind::Link => attributes & (SETTABLE | DIRECTORY),
        _ => attributes & SETTABLE,
    }
}

fn to_ask(path: &Path, links: u32) -> io::Result<fs::File> {
    fs::OpenOptions::new()
        .access_mode(TO_ASK)
        .share_mode(ALL_SHARED)
        .custom_flags(FOLDERS_TOO | links)
        .open(path)
}

/// A file's attributes, all of them.
struct Asked {
    kind: Kind,
    facts: Facts,
    attributes: u32,
    disk: u64,
}

fn ask_open(file: &impl AsRawHandle) -> io::Result<Asked> {
    let handle = file.as_raw_handle();
    let (mut plain, mut basic) = (Plain::default(), Basic::default());
    let mut tag = [0u32; 2];
    unsafe {
        asked(GetFileInformationByHandle(handle, &mut plain))?;
        let to: *mut Basic = &mut basic;
        let size = size_of::<Basic>() as u32;
        asked(GetFileInformationByHandleEx(handle, 0, to.cast(), size))?;
        if basic.attributes & REPARSE_POINT != 0 {
            let to = tag.as_mut_ptr().cast();
            asked(GetFileInformationByHandleEx(handle, 9, to, 8))?;
        }
    }
    let kind = kind(basic.attributes, tag[1]);
    let both = |[high, low]: [u32; 2]| (high as u64) << 32 | low as u64;
    // The number of the last line about it (`FSCTL_READ_FILE_USN_DATA`).
    let mut line = [0u64; 128];
    let line = match control(file, 0x900EB, &[], &mut line) {
        Ok(got) if got >= 60 => {
            let line = as_bytes(&line);
            i64_at(line, if u16_at(line, 4) == 2 { 24 } else { 40 })
        }
        _ => 0,
    };
    // Where there is none, the time of its last change, below nothing: every
    // line is later than that (`changed`).
    let ctime = Time(if line == 0 { -basic.changed } else { line }, 0);
    Ok(Asked {
        kind,
        facts: Facts {
            ino: both(plain.number),
            links: plain.links as u64,
            size: match kind {
                Kind::File => both(plain.size),
                _ => 0,
            },
            mode: mode(kind, basic.attributes),
            uid: 0,
            gid: 0,
            mtime: time(basic.written),
            ctime,
        },
        attributes: basic.attributes,
        disk: plain.volume as u64,
    })
}

/// When a thing was changed last, where the disk keeps no record of that.
pub(super) fn changed(facts: &Facts) -> Time {
    match facts.ctime.0 {
        at if at < 0 => time(-at),
        _ => facts.mtime,
    }
}

/// What stands at `path`: a link itself, and not where it leads.
pub(super) fn ask(path: &Path) -> io::Result<(Kind, Facts)> {
    let is = ask_open(&to_ask(path, NO_LINK)?)?;
    Ok((is.kind, is.facts))
}

/// The disk a folder is on, and its number there.
pub(super) fn whereabouts(path: &Path) -> io::Result<(u64, u64)> {
    let is = ask_open(&to_ask(path, 0)?)?;
    Ok((is.disk, is.facts.ino))
}

/// One name in a folder, with what the folder's list says of it.
pub(super) struct Entry {
    path: PathBuf,
    name: Vec<u8>,
    kind: Kind,
    facts: Facts,
    disk: u64,
}

pub(super) fn entries(dir: &Path) -> io::Result<impl Iterator<Item = io::Result<Entry>>> {
    /// To list it, and to wait for the answer.
    const TO_LIST: u32 = 0x0010_0001;
    let file = fs::OpenOptions::new()
        .access_mode(TO_LIST | TO_ASK)
        .share_mode(ALL_SHARED)
        .custom_flags(FOLDERS_TOO | NO_LINK)
        .open(dir)?;
    let mut plain = Plain::default();
    asked(unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut plain) })?;
    let mut all = Vec::new();
    let mut buf = vec![0u64; 8 << 10];
    loop {
        // `FileIdBothDirectoryInfo`.
        let size = size_of_val(&buf[..]) as u32;
        let to = buf.as_mut_ptr().cast();
        let done = unsafe { GetFileInformationByHandleEx(file.as_raw_handle(), 10, to, size) };
        match asked(done) {
            Ok(()) => {}
            // `ERROR_NO_MORE_FILES`.
            Err(e) if e.raw_os_error() == Some(18) => break,
            Err(e) => return Err(e),
        }
        let (all_of_it, mut at) = (as_bytes(&buf), 0);
        loop {
            let e = &all_of_it[at..];
            let name = &e[104..104 + u32_at(e, 60) as usize];
            let name: Vec<u16> = name.chunks(2).map(|c| u16_at(c, 0)).collect();
            let name = OsString::from_wide(&name);
            if name != "." && name != ".." {
                let attributes = u32_at(e, 56);
                // Where a link's tag is, a file has the size of something
                // else.
                let kind = kind(attributes, u32_at(e, 64));
                all.push(Entry {
                    path: dir.join(&name),
                    name: bytes(&name),
                    kind,
                    facts: Facts {
                        ino: i64_at(e, 96) as u64,
                        links: 1,
                        size: match kind {
                            Kind::File => i64_at(e, 40) as u64,
                            _ => 0,
                        },
                        mode: mode(kind, attributes),
                        uid: 0,
                        gid: 0,
                        mtime: time(i64_at(e, 24)),
                        ctime: Time::default(),
                    },
                    disk: plain.volume as u64,
                });
            }
            match u32_at(e, 0) {
                0 => break,
                next => at += next as usize,
            }
        }
    }
    Ok(all.into_iter().map(Ok))
}

impl Entry {
    pub(super) fn name(&self) -> Vec<u8> {
        self.name.clone()
    }

    /// What it is, its facts, and the disk it is on. The list is behind for
    /// a file that a program has open, so one that was known before is asked
    /// itself, unless nothing was written down of it `since`. A file that is
    /// new is asked when it is read.
    pub(super) fn ask(
        &self,
        was: Option<&Item>,
        since: Option<&Since>,
    ) -> io::Result<(Kind, Facts, u64)> {
        let known = was.filter(|w| (w.kind, w.facts.ino) == (self.kind, self.facts.ino));
        // Where the disk has no numbers for its files, or longer ones.
        let numbered = !matches!(self.facts.ino, 0 | u64::MAX);
        let (kind, facts) = match (self.kind, known) {
            (Kind::Folder, _) if numbered => (self.kind, self.facts),
            (_, Some(w)) if since.is_some_and(|s| s.same(&w.facts)) => (w.kind, w.facts),
            (Kind::File, None) if numbered => (self.kind, self.facts),
            _ => super::ask(&self.path, self.kind, self.facts)?,
        };
        Ok((kind, facts, self.disk))
    }
}

/// Where the link at `path` leads: of a symbolic one its kind and where to,
/// of another all that makes it one, as the disk has it.
pub(super) fn read_link(path: &Path) -> io::Result<Vec<u8>> {
    let mut out = vec![0u64; 2 << 10];
    // `FSCTL_GET_REPARSE_POINT`.
    let got = control(&to_ask(path, NO_LINK)?, 0x900A8, &[], &mut out)?;
    let all = &as_bytes(&out)[..got];
    if all.len() < 20 || u32_at(all, 0) != SYMLINK {
        return Ok(all.to_vec());
    }
    // `SymbolicLinkReparseBuffer`: the name for the system, which for one
    // that says all of the way begins with `\??\`.
    let (at, size) = (u16_at(all, 8) as usize, u16_at(all, 10) as usize);
    let name = all.get(20 + at..20 + at + size).unwrap_or_default();
    let name: Vec<u16> = name.chunks(2).map(|c| u16_at(c, 0)).collect();
    let (whole, share) = (r"\??\".encode_utf16(), r"UNC\".encode_utf16());
    let (whole, share): (Vec<u16>, Vec<u16>) = (whole.collect(), share.collect());
    let name = match name.strip_prefix(&whole[..]) {
        Some(rest) if u32_at(all, 16) & 1 == 0 => match rest.strip_prefix(&share[..]) {
            Some(rest) => r"\\".encode_utf16().chain(rest.iter().copied()).collect(),
            None => rest.to_vec(),
        },
        _ => name,
    };
    let name = name.iter().flat_map(|c| c.to_le_bytes());
    Ok(SYMLINK.to_le_bytes().into_iter().chain(name).collect())
}

/// Where a symbolic link leads, as `read_link` gives it.
fn link_to(link: &[u8]) -> Option<OsString> {
    let name = link.strip_prefix(&SYMLINK.to_le_bytes())?;
    let name: Vec<u16> = name.chunks(2).map(|c| u16_at(c, 0)).collect();
    Some(OsString::from_wide(&name))
}

/// Whether what was to be opened is not there any more, or somebody else
/// wants it.
pub(super) fn went(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::WouldBlock
        || e.kind() == io::ErrorKind::NotFound
        // `ERROR_DELETE_PENDING`.
        || e.raw_os_error() == Some(303)
}

/// Do what another program may stand in the way of for a moment, as one that
/// looks for viruses does with every new file: again, for up to a second.
fn patiently<T>(mut go: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let until = Instant::now() + Duration::from_secs(1);
    loop {
        match go() {
            // `ERROR_ACCESS_DENIED`, `ERROR_SHARING_VIOLATION`,
            // `ERROR_DIR_NOT_EMPTY`, of a folder whose last file is going, and
            // `ERROR_DELETE_PENDING`.
            Err(e)
                if matches!(e.raw_os_error(), Some(5 | 32 | 145 | 303))
                    && Instant::now() < until =>
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            done => return done,
        }
    }
}

/// Give a file another name, or put it in the place of another.
pub(super) fn rename(from: &Path, to: &Path) -> io::Result<()> {
    patiently(|| fs::rename(from, to))
}

pub(super) fn is_full(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(39 | 112 | 1295))
}

// ---- a file's other streams, and its permissions ----

/// What a file's other streams may come to. Most have none, and one that
/// came from the internet has a few lines.
const MOST_BESIDE: u64 = 1 << 20;
/// Under this name, its permissions (`access`).
const ACCESS: &[u8] = b"access";

/// Open what stands at `path`, a folder and a link as well, for this alone.
fn open_for(path: &Path, access: u32) -> io::Result<fs::File> {
    fs::OpenOptions::new()
        .access_mode(access)
        .share_mode(ALL_SHARED)
        .custom_flags(FOLDERS_TOO | NO_LINK)
        .open(path)
}

fn to_read(path: &Path) -> io::Result<fs::File> {
    // `GENERIC_READ`.
    open_for(path, 0x8000_0000)
}

fn stream(path: &Path, name: &[u8]) -> PathBuf {
    let mut full = path.as_os_str().to_os_string();
    full.push(self::path(name));
    full.into()
}

/// The streams of the open file at `path` but its content, each with how
/// much is in it.
fn streams(file: &impl AsRawHandle) -> io::Result<Vec<(Vec<u8>, u64)>> {
    let mut buf = vec![0u64; 8 << 10];
    let size = size_of_val(&buf[..]) as u32;
    let to = buf.as_mut_ptr().cast();
    // `FileStreamInfo`.
    match asked(unsafe { GetFileInformationByHandleEx(file.as_raw_handle(), 7, to, size) }) {
        Ok(()) => {}
        // `ERROR_HANDLE_EOF`: a folder has none. And a disk that knows none.
        Err(e) if matches!(e.raw_os_error(), Some(1 | 38 | 50 | 87)) => return Ok(Vec::new()),
        Err(e) => return Err(e),
    }
    let (all, mut at, mut out) = (as_bytes(&buf), 0, Vec::new());
    loop {
        let e = &all[at..];
        let name = &e[24..24 + u32_at(e, 4) as usize];
        let name: Vec<u16> = name.chunks(2).map(|c| u16_at(c, 0)).collect();
        let name = bytes(&OsString::from_wide(&name));
        if let Some(name) = name.strip_suffix(b":$DATA").filter(|n| *n != b":") {
            out.push((name.to_vec(), i64_at(e, 8) as u64));
        }
        match u32_at(e, 0) {
            0 => return Ok(out),
            next => at += next as usize,
        }
    }
}

/// Who may do what with an open file: a byte of how its list stands to its
/// folder's, the list's version, and every entry in it. What it has from its
/// folder is there too. That is written down with each file, and stays as it
/// is when a file is moved, or the folder alone is changed.
fn access(file: &impl AsRawHandle) -> io::Result<Option<Vec<u8>>> {
    let (mut buf, mut need) = (vec![0u64; 512], 0);
    loop {
        let (to, size) = (buf.as_mut_ptr().cast(), size_of_val(&buf[..]) as u32);
        // `DACL_SECURITY_INFORMATION`.
        let done = unsafe { GetKernelObjectSecurity(file.as_raw_handle(), 4, to, size, &mut need) };
        match asked(done) {
            Ok(()) => break,
            // `ERROR_INSUFFICIENT_BUFFER`.
            Err(e) if e.raw_os_error() == Some(122) && need > size => {
                buf = vec![0; need as usize / 8 + 1];
            }
            // A disk that knows none.
            Err(e) if matches!(e.raw_os_error(), Some(1 | 50 | 87)) => return Ok(None),
            Err(e) => return Err(e),
        }
    }
    let all = as_bytes(&buf);
    let (control, list) = (u16_at(all, 2), u32_at(all, 16) as usize);
    if list == 0 {
        return Ok(None);
    }
    // That it takes nothing from its folder (`SE_DACL_PROTECTED`), and that
    // what it has from there is marked as that (`SE_DACL_AUTO_INHERITED`),
    // as it is in most folders and not in all.
    let mut out = vec![(control >> 8) as u8 & 0x14, all[list]];
    let mut at = list + 8;
    for _ in 0..u16_at(all, list + 4) {
        let size = u16_at(all, at + 2) as usize;
        out.extend_from_slice(&all[at..at + size]);
        at += size;
    }
    Ok(Some(out))
}

/// Give what stands at `path` the permissions that `access` told of, to the
/// letter. The files in a folder are not given what it has now, as `icacls`
/// would do: each has its own in the copy.
fn set_access(path: &Path, access: &[u8]) -> io::Result<()> {
    let [how, version, entries @ ..] = access else {
        return Ok(());
    };
    let (mut at, mut n) = (0, 0u16);
    while at + 4 <= entries.len() {
        at += (u16_at(entries, at + 2) as usize).max(4);
        n += 1;
    }
    // A descriptor in one piece with nothing in it but the list. The mark of
    // `SE_DACL_AUTO_INHERITED` is taken over with `SE_DACL_AUTO_INHERIT_REQ`
    // beside it, and not without.
    let marks = (how >> 2 & 1) as u16 * 0x100;
    let control = 0x8004 | (*how as u16) << 8 | marks;
    let mut out = vec![1u8, 0];
    out.extend(control.to_le_bytes());
    out.extend([0u8; 12]);
    out.extend(20u32.to_le_bytes());
    out.extend([*version, 0]);
    out.extend((8 + entries.len() as u16).to_le_bytes());
    out.extend(n.to_le_bytes());
    out.extend([0u8; 2]);
    out.extend_from_slice(entries);
    let what = match how & 0x10 {
        0 => 0x2000_0004,
        _ => 0x8000_0004,
    };
    set_list(path, what, out.as_ptr().cast())
}

/// Give what stands at `path`, and not what a link there leads to, the
/// permissions in `descriptor`, and nothing to what is in it.
fn set_list(path: &Path, what: u32, descriptor: *const c_void) -> io::Result<()> {
    // `WRITE_DAC`.
    let file = open_for(path, 0x0004_0000)?;
    asked(unsafe { SetKernelObjectSecurity(file.as_raw_handle(), what, descriptor) })
}

/// Let this user do everything with what is at `path`, which is no link,
/// where its permissions do not let him do `this`. They are its owner's to
/// change. Where that cannot be, what comes next says so.
fn open_up(path: &Path, this: u32) {
    let refused = |e: io::Error| e.raw_os_error() == Some(5);
    if open_for(path, this).is_err_and(refused) {
        let _ = set_door(path, Door::Work);
    }
}

/// What stands at `path` has beside its content: what is in these streams of
/// it, and these permissions.
fn attrs(
    path: &Path,
    streams: Vec<(Vec<u8>, u64)>,
    access: Option<Vec<u8>>,
) -> Result<Attrs, String> {
    let words = |e: io::Error| super::words(&e);
    let mut out = Vec::new();
    let all: u64 = streams.iter().map(|(_, size)| size).sum();
    if all > MOST_BESIDE {
        return Err(format!("{} in its other streams", super::size(all)));
    }
    for (name, _) in streams {
        let mut value = Vec::new();
        let from = fs::File::open(stream(path, &name)).map_err(words)?;
        let mut from = from.take(MOST_BESIDE + 1);
        from.read_to_end(&mut value).map_err(words)?;
        out.push((name, value));
    }
    out.extend(access.map(|access| (ACCESS.to_vec(), access)));
    Ok(out.into())
}

/// The attributes of what stands at `path`, which is no link.
pub(super) fn attrs_of(path: &Path) -> Attrs {
    let of = |file: fs::File| {
        let access = access(&file).unwrap_or_default();
        attrs(path, streams(&file).unwrap_or_default(), access)
    };
    to_read(path)
        .map(|file| of(file).unwrap_or_default())
        .unwrap_or_default()
}

/// Give what stands at `path`, which is no link, these attributes and no
/// others, but for its permissions (`set_permissions`). It is no longer
/// read-only then. What cannot be set shows when the restore is checked.
pub(super) fn set_attrs(path: &Path, attrs: &Attrs) {
    let now = attrs_of(path);
    let not_in = |of: &[Attr], a: &&Attr| a.0 != ACCESS && !of.contains(a);
    let wrong: Vec<&Attr> = now.iter().filter(|a| not_in(attrs, a)).collect();
    let right: Vec<&Attr> = attrs.iter().filter(|a| not_in(&now, a)).collect();
    if wrong.is_empty() && right.is_empty() {
        return;
    }
    if ask(path).is_ok_and(|(_, facts)| facts.mode & READ_ONLY != 0) {
        let _ = set_mode(path, 0);
    }
    for (name, _) in wrong {
        if !right.iter().any(|(m, _)| m == name) {
            let _ = patiently(|| fs::remove_file(stream(path, name)));
        }
    }
    for (name, value) in right {
        let _ = patiently(|| {
            // `fs::write` makes one anew, which nobody may of a hidden thing.
            let mut how = fs::OpenOptions::new();
            let how = how.write(true).create(true).truncate(false);
            let mut to = how.open(stream(path, name))?;
            to.set_len(0)?;
            to.write_all(value)
        });
    }
}

/// Give what stands at `path` the permissions among these attributes, where
/// it has others. That is the last thing done with it: they may not let this
/// user set its time, give it a name or put anything into it.
pub(super) fn set_permissions(path: &Path, attrs: &Attrs) {
    let now = to_read(path).and_then(|file| access(&file));
    let now = now.ok().flatten();
    let then = attrs.iter().find(|(name, _)| name == ACCESS);
    if let Some((_, then)) = then.filter(|(_, then)| now.as_ref() != Some(then)) {
        let _ = set_access(path, then);
    }
}

fn set_basic(path: &Path, basic: &Basic) -> io::Result<()> {
    let file = open_for(path, TO_SET)?;
    let from: *const Basic = basic;
    let size = size_of::<Basic>() as u32;
    asked(unsafe { SetFileInformationByHandle(file.as_raw_handle(), 0, from.cast(), size) })
}

pub(super) fn set_mtime(path: &Path, t: Time) {
    let _ = set_basic(
        path,
        &Basic {
            written: from_time(t),
            ..Basic::default()
        },
    );
}

pub(super) fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    let now = ask_open(&to_ask(path, NO_LINK)?)?.attributes;
    let attributes = match now & !SETTABLE | mode & SETTABLE {
        // `FILE_ATTRIBUTE_NORMAL`: none is said by a name of its own.
        0 => 0x80,
        some => some,
    };
    set_basic(
        path,
        &Basic {
            attributes,
            ..Basic::default()
        },
    )
}

// ---- when a change shows ----

/// The disk `path` is on, by the name the system has for it, with what its
/// files are kept by.
fn volume(path: &Path) -> Option<(Vec<u16>, OsString)> {
    let (mut at, mut name, mut system) = ([0u16; 1024], [0u16; 64], [0u16; 64]);
    unsafe {
        asked(GetVolumePathNameW(
            wide(path).as_ptr(),
            at.as_mut_ptr(),
            1024,
        ))
        .ok()?;
        // `C:\` and not `\\?\C:\`.
        let plain = r"\\?\".encode_utf16().collect::<Vec<_>>();
        if at.starts_with(&plain) && at[5] == 0x3A {
            at.copy_within(4.., 0);
        }
        let to = name.as_mut_ptr();
        asked(GetVolumeNameForVolumeMountPointW(at.as_ptr(), to, 64)).ok()?;
        let (none, numbers) = (null_mut(), null_mut());
        let to = system.as_mut_ptr();
        let done = GetVolumeInformationW(
            name.as_ptr(),
            none,
            0,
            numbers,
            null_mut(),
            null_mut(),
            to,
            64,
        );
        asked(done).ok()?;
    }
    Some((name.to_vec(), narrow(&system)))
}

/// What the clock of the project's file system is worth: here a file's time
/// is never what tells. Where the disk keeps no record, two looks one after
/// the other that find the same do.
pub(super) fn clock(_: &Path) -> (Duration, bool) {
    (Duration::from_secs(2), false)
}

/// A call to write shows when it is over, and who reads or asks meanwhile
/// waits until it is: nothing is ever read in the middle of one.
pub(super) fn shows_late() -> bool {
    false
}

/// The record NTFS keeps of the changes on a disk, its journal.
pub(super) struct Watch {
    disk: fs::File,
    /// Something on that disk.
    path: PathBuf,
}

/// Of a line's reasons, that a file got a name more or lost one, and that one
/// was changed.
const NAME_MORE_OR_LESS: u32 = 0x1_0000;
const NAME_CHANGED: u32 = 0x1000 | 0x2000;
/// With more files than this renamed, all folders are listed sooner than each
/// was asked for its names.
const MANY: usize = 500;

/// `FSCTL_QUERY_USN_JOURNAL`: its number, its first line, and the next.
fn journal(disk: &fs::File) -> io::Result<(u64, i64, i64)> {
    let mut out = [0u64; 10];
    control(disk, 0x900F4, &[], &mut out)?;
    Ok((out[0], out[1] as i64, out[2] as i64))
}

impl Watch {
    /// The record of the disk that `path` is on. `None` where there is none,
    /// as on most drives but the system's until it is turned on, or this
    /// user may not read it.
    pub(super) fn open(path: &Path) -> Option<Watch> {
        #[cfg(test)]
        if super::tests::on::NO_RECORD.get() {
            return None;
        }
        let (name, system) = volume(path)?;
        // Another's files have longer numbers than fit into the facts.
        if system != "NTFS" {
            return None;
        }
        // The disk itself and not its top folder.
        let name = narrow(&name);
        let name = name.to_str()?.trim_end_matches('\\');
        /// `FILE_TRAVERSE`, and to wait for the answer: what a user who is no
        /// administrator may open a disk for.
        const TO_FOLLOW: u32 = 0x0010_0020;
        let disk = fs::OpenOptions::new()
            .access_mode(TO_FOLLOW)
            .share_mode(ALL_SHARED)
            .custom_flags(FOLDERS_TOO)
            .open(name)
            .ok()?;
        let watch = Watch {
            disk,
            path: path.to_path_buf(),
        };
        let (id, _, next) = journal(&watch.disk).ok()?;
        watch.lines(id, next, &mut [0u64; 128]).ok()?;
        Some(watch)
    }

    /// Lines of the record `id` from `at` on, and before them where the next
    /// ones are. How much of `out` they take is the answer.
    fn lines(&self, id: u64, at: i64, out: &mut [u64]) -> io::Result<usize> {
        // `READ_USN_JOURNAL_DATA_V0`: from where, all reasons, also of files
        // that are still open, without waiting, of this record.
        let mut ask = Vec::with_capacity(40);
        ask.extend(at.to_le_bytes());
        ask.extend(u32::MAX.to_le_bytes());
        ask.extend([0u8; 20]);
        ask.extend(id.to_le_bytes());
        // `FSCTL_READ_UNPRIVILEGED_USN_JOURNAL`.
        control(&self.disk, 0x903AB, &ask, out)
    }

    /// Where the record ends now.
    pub(super) fn now(&mut self) -> Option<Spot> {
        journal(&self.disk).ok().map(|(id, _, next)| (id, next))
    }

    /// What was written into the record since `spot`, which is moved to its
    /// end. `None` where that is no line of this record, or one that is not
    /// in it any more.
    pub(super) fn since(
        &mut self,
        spot: &mut Option<Spot>,
        until: Option<Instant>,
    ) -> io::Result<Option<Since>> {
        let (id, first, next) = journal(&self.disk)?;
        let from = spot.replace((id, next));
        let Some((_, mut at)) = from.filter(|(i, at)| *i == id && (first..=next).contains(at))
        else {
            return Ok(None);
        };
        let mut out = Since::default();
        let mut renamed = HashSet::new();
        let mut buf = vec![0u64; 32 << 10];
        while at < next {
            if super::over(until) {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let got = match self.lines(id, at, &mut buf) {
                Ok(got) => got,
                // `ERROR_JOURNAL_ENTRY_DELETED`: it went on meanwhile.
                Err(e) if e.raw_os_error() == Some(1181) => return Ok(None),
                Err(e) => return Err(e),
            };
            let all = &as_bytes(&buf)[..got];
            let mut line = 8;
            while line + 60 <= got {
                let of = &all[line..];
                let (thing, folder) = (i64_at(of, 8) as u64, i64_at(of, 16) as u64);
                out.things.insert(thing, i64_at(of, 24));
                out.folders.insert(folder);
                let (why, attributes) = (u32_at(of, 40), u32_at(of, 52));
                out.anywhere |= why & NAME_MORE_OR_LESS != 0 || folder == 0;
                if why & NAME_CHANGED != 0 && attributes & DIRECTORY == 0 {
                    renamed.insert(thing);
                }
                line += (u32_at(of, 0) as usize).max(60);
            }
            let to = i64_at(all, 0);
            if to <= at {
                break;
            }
            at = to;
        }
        *spot = Some((id, at.max(next)));
        out.anywhere = out.anywhere || self.several_names(&renamed);
        Ok(Some(out))
    }

    /// Whether one of these files has another name as well.
    fn several_names(&self, files: &HashSet<u64>) -> bool {
        if files.is_empty() || files.len() > MANY {
            return !files.is_empty();
        }
        let Ok(near) = to_ask(&self.path, 0) else {
            return true;
        };
        files.iter().any(|file| {
            let id = ById {
                size: size_of::<ById>() as u32,
                kind: 0,
                id: [*file, 0],
            };
            let (near, flags) = (near.as_raw_handle(), FOLDERS_TOO | NO_LINK);
            let file = unsafe { OpenFileById(near, &id, TO_ASK, ALL_SHARED, null(), flags) };
            // Gone since then, or not for this user.
            if file as isize == -1 {
                return false;
            }
            let file = unsafe { OwnedHandle::from_raw_handle(file) };
            let mut plain = Plain::default();
            let done = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut plain) };
            done == 0 || plain.links > 1
        })
    }
}

/// Have the journal take what was done to a file so far as finished, so that
/// whatever is done from here on has a line of its own, also by a program
/// that has it open and wrote to it before. The number of ours is the answer.
fn draw_a_line(file: &fs::File) -> io::Result<i64> {
    let mut line = [0u64; 1];
    // `FSCTL_WRITE_USN_CLOSE_RECORD`.
    control(file, 0x900EF, &[], &mut line)?;
    Ok(line[0] as i64)
}

/// What to say of a project on a disk that keeps no record of its changes.
pub(super) fn slow(root: &Path) -> Option<String> {
    if Watch::open(root).is_some() {
        return None;
    }
    let (_, system) = volume(root)?;
    let drive = root
        .components()
        .next()?
        .as_os_str()
        .to_string_lossy()
        .into_owned();
    let drive = drive.trim_start_matches(r"\\?\");
    Some(match system == "NTFS" {
        true => format!(
            "{drive} keeps no record of its changes, so each command waits until every file was \
             asked. An administrator turns that on: fsutil usn createjournal m=33554432 \
             a=4194304 {drive}"
        ),
        false => format!(
            "{drive} is {} and keeps no record of its changes, so each command waits until every \
             file was asked",
            system.to_string_lossy()
        ),
    })
}

// ---- reading a file of the project ----

/// A lock on a file that the system asks back when another program wants
/// what it stands in the way of, and has that wait meanwhile.
struct Lock {
    over: Overlapped,
    out: [u32; 6],
    asked_back: Event,
}

impl Lock {
    /// On `file`. `alone` is granted only where nobody else has it open.
    fn on(file: &fs::File, alone: bool) -> io::Result<Box<Lock>> {
        let asked_back = Event::new()?;
        let mut lock = Box::new(Lock {
            over: Overlapped {
                internal: [0; 2],
                offset: 0,
                event: asked_back.0.as_raw_handle(),
            },
            out: [0; 6],
            asked_back,
        });
        // `REQUEST_OPLOCK_INPUT_BUFFER`: to read, to keep it open, and to
        // write, which one alone may; asked for and not given back.
        let ask = [1u32 | 12 << 16, if alone { 7 } else { 3 }, 1];
        let mut got = 0;
        // It is answered when the lock is asked back. Until then `lock` stays
        // where it is (`Drop for Source`).
        let done = unsafe {
            DeviceIoControl(
                file.as_raw_handle(),
                0x90240,
                ask.as_ptr().cast(),
                12,
                lock.out.as_mut_ptr().cast(),
                24,
                &mut got,
                &mut lock.over,
            )
        };
        let e = io::Error::last_os_error();
        match done == 0 && e.raw_os_error() == Some(997) {
            true => Ok(lock),
            false => Err(e),
        }
    }
}

/// A file, open to be read: never through a link, and under a lock.
pub(super) struct Source {
    file: Option<fs::File>,
    path: PathBuf,
    lock: Option<Box<Lock>>,
    unseen: bool,
    size: u64,
    at: u64,
}

impl Source {
    fn open_with(path: &Path, links: u32) -> io::Result<fs::File> {
        fs::OpenOptions::new()
            .read(true)
            .share_mode(ALL_SHARED)
            .custom_flags(FOLDERS_TOO | NO_WAIT | links)
            .open(path)
    }

    pub(super) fn open(path: &Path) -> io::Result<Source> {
        Ok(Source {
            file: Some(Source::open_with(path, NO_LINK)?),
            path: path.to_path_buf(),
            lock: None,
            unseen: false,
            size: 0,
            at: 0,
        })
    }

    /// Its facts while it is read, when it still is the file that `was` are
    /// of. Whatever is done to it from here on shows in them.
    pub(super) fn begin(&mut self, was: &Facts) -> Result<Option<Facts>, String> {
        let words = |e: io::Error| super::words(&e);
        let Some(file) = &self.file else {
            return Ok(None);
        };
        let mut is = ask_open(file).map_err(words)?;
        if is.attributes & IN_THE_CLOUD != 0 {
            return Err("it is only in the cloud".into());
        }
        if is.kind == Kind::File && is.attributes & REPARSE_POINT != 0 {
            // What Windows compressed, or has once for several files, reads
            // as nothing but zeros unless it is opened as everybody does.
            let file = Source::open_with(&self.path, 0).map_err(words)?;
            is = ask_open(&file).map_err(words)?;
            self.file = Some(file);
        }
        let Some(file) = &self.file else {
            return Ok(None);
        };
        if is.kind != Kind::File || is.facts.ino != was.ino {
            return Ok(None);
        }
        if is.attributes & ENCRYPTED != 0 {
            return Err("encrypted by Windows".into());
        }
        self.size = is.facts.size;
        // Nobody else has it open, where that is granted. Not asked for a
        // large one: everybody who only opens it would have to wait.
        if is.facts.size <= PIECE as u64 {
            self.lock = Lock::on(file, true).ok();
        }
        if self.lock.is_some() {
            return ask_open(file).map(|is| Some(is.facts)).map_err(words);
        }
        // Who has it open may have written to it before, and has then no new
        // line for writing again. Nor has who wrote after ours, before it was
        // asked for.
        self.lock = Lock::on(file, false).ok();
        self.unseen = true;
        // Without that lock it is in another program's memory, and may be
        // written to there with nothing to show for it, or it is locked. A
        // line of ours is of no use then, and would only be one more change.
        for _ in 0..if self.lock.is_some() { 3 } else { 0 } {
            let Ok(line) = draw_a_line(file) else {
                break;
            };
            let is = ask_open(file).map_err(words)?;
            if line == is.facts.ctime.0 {
                self.unseen = false;
                return Ok(Some(is.facts));
            }
        }
        ask_open(file).map(|is| Some(is.facts)).map_err(words)
    }

    /// Whether nothing was done to it since it had these facts.
    pub(super) fn still(&self, facts: &Facts) -> bool {
        let now = match &self.file {
            Some(file) => ask_open(file).map(|is| is.facts),
            None => ask(&self.path).map(|(_, facts)| facts),
        };
        now.is_ok_and(|now| now == *facts)
    }

    /// What it has beside its content. The file is let go of for its other
    /// streams, which are opened by its name.
    pub(super) fn attrs(&mut self) -> Result<Attrs, String> {
        let Some(file) = &self.file else {
            return Err("it was let go of".into());
        };
        let names = streams(file).map_err(|e| super::words(&e))?;
        let access = access(file).map_err(|e| super::words(&e))?;
        if !names.is_empty() {
            self.let_go();
        }
        attrs(&self.path, names, access)
    }

    fn let_go(&mut self) {
        self.file = None;
        // The system answers the lock when the file is closed, into memory
        // that is given back only after that.
        if let Some(lock) = self.lock.take() {
            if !lock.asked_back.within(1000) {
                Box::leak(lock);
            }
        }
    }

    /// Whether something may write to it that shows nowhere.
    pub(super) fn unseen(&self) -> bool {
        self.unseen
    }
}

impl Read for Source {
    /// Another program that wants the file waits for as long as one piece
    /// takes.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let back = |lock: &Lock| lock.asked_back.within(0);
        if self.at >= PIECE as u64 && self.lock.as_deref().is_some_and(back) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let Some(file) = &self.file else {
            return Err(io::ErrorKind::WouldBlock.into());
        };
        let (file, to) = (file.as_raw_handle(), buf.as_mut_ptr());
        let size = buf.len().min(PIECE) as u32;
        let got = waited(file, self.at, |got, over| unsafe {
            ReadFile(file, to, size, got, over)
        });
        match got {
            Ok(got) => {
                self.at += got as u64;
                Ok(got)
            }
            // `ERROR_HANDLE_EOF`.
            Err(e) if e.raw_os_error() == Some(38) => Ok(0),
            // `ERROR_LOCK_VIOLATION`, of a file that is only there to be
            // locked.
            Err(e) if e.raw_os_error() == Some(33) && self.size == 0 => Ok(0),
            Err(e) => Err(e),
        }
    }
}

impl Drop for Source {
    fn drop(&mut self) {
        self.let_go();
    }
}

// ---- the store ----

/// Where the store has what changes with every copy: its lock, what was
/// seen last, and files on their way in. It is outside the wall.
pub(super) fn work(store: &Path) -> PathBuf {
    store.join("work")
}

pub(super) fn open_lock(name: &Path, new: bool) -> io::Result<fs::File> {
    let mut how = fs::OpenOptions::new();
    how.read(true).write(true).create(new).open(name)
}

pub(super) fn try_lock(lock: &fs::File) -> bool {
    lock.try_lock().is_ok()
}

pub(super) fn unlock(lock: &fs::File) {
    let _ = lock.unlock();
}

/// Rights, as the system reads them from text.
struct Rights(*mut c_void);

impl Drop for Rights {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

/// This user, as permissions name one.
fn me() -> io::Result<&'static str> {
    static ME: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    if let Some(me) = ME.get() {
        return Ok(me);
    }
    let mut token = null_mut();
    let mut buf = [0u64; 32];
    let mut text = null_mut();
    let me = unsafe {
        // `TOKEN_QUERY`, and `TokenUser`.
        asked(OpenProcessToken(GetCurrentProcess(), 8, &mut token))?;
        let token = OwnedHandle::from_raw_handle(token);
        let (to, size) = (buf.as_mut_ptr().cast(), size_of_val(&buf) as u32);
        let got = &mut 0;
        asked(GetTokenInformation(token.as_raw_handle(), 1, to, size, got))?;
        let sid = buf[0] as usize as *const c_void;
        asked(ConvertSidToStringSidW(sid, &mut text))?;
        let mut end = 0;
        while *text.add(end) != 0 {
            end += 1;
        }
        let me = String::from_utf16_lossy(std::slice::from_raw_parts(text, end));
        LocalFree(text.cast());
        me
    };
    Ok(ME.get_or_init(|| me))
}

/// What may be done with a folder of the store, by whom.
#[derive(Clone, Copy, PartialEq)]
enum Door {
    /// Its owner may read, and add files and folders. The system may do
    /// everything, and nobody else may do anything. What is made in it takes
    /// this on.
    Wall,
    /// And take names out of this one folder, which is a right to the folder
    /// (`FILE_DELETE_CHILD`) and not to what is in it.
    Open,
    /// Everything, also with what is made in it.
    Work,
    /// Everything with the folder, and with the files made in it what `Wall`
    /// allows. They keep that where they are moved to.
    OnTheWay,
}

fn rights(door: Door) -> io::Result<Rights> {
    let me = me()?;
    let own = match door {
        Door::Wall => format!("(A;OICI;FRFX;;;{me})(A;CI;0x6;;;{me})"),
        Door::Open => format!("(A;OICI;FRFX;;;{me})(A;CI;0x6;;;{me})(A;;0x40;;;{me})"),
        Door::Work => format!("(A;OICI;FA;;;{me})"),
        Door::OnTheWay => format!("(A;;FA;;;{me})(A;OIIO;FRFX;;;{me})"),
    };
    let text = format!("O:{me}D:P{own}(A;OICI;FA;;;SY)");
    let text: Vec<u16> = text.encode_utf16().chain([0]).collect();
    let mut out = null_mut();
    asked(unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(text.as_ptr(), 1, &mut out, null_mut())
    })?;
    Ok(Rights(out))
}

fn new_door(dir: &Path, door: Door) -> io::Result<()> {
    let rights = rights(door)?;
    let who = SecurityAttributes {
        length: size_of::<SecurityAttributes>() as u32,
        descriptor: rights.0,
        inherit: 0,
    };
    match asked(unsafe { CreateDirectoryW(wide(dir).as_ptr(), &who) }) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        done => done,
    }
}

fn set_door(dir: &Path, door: Door) -> io::Result<()> {
    /// `DACL_SECURITY_INFORMATION`, and that it takes none from above.
    const RIGHTS_ALONE: u32 = 4 | 0x8000_0000;
    set_list(dir, RIGHTS_ALONE, rights(door)?.0)
}

/// Make the store's top folder, with the wall around it, and the one for
/// work.
pub(super) fn make_store(top: &Path) -> io::Result<()> {
    fs::create_dir_all(top.parent().unwrap_or(top))?;
    new_door(top, Door::Wall)?;
    new_door(&work(top), Door::Work)?;
    new_door(&work(top).join("tmp"), Door::OnTheWay)
}

pub(super) fn new_folder(dir: &Path) -> io::Result<()> {
    patiently(|| fs::create_dir(dir))
}

/// A new folder of the store. It is this user's, also where an administrator
/// makes it, whose things are the administrators'.
pub(super) fn new_shelf(dir: &Path) -> io::Result<()> {
    match dir.ends_with("tmp") {
        true => new_door(dir, Door::OnTheWay),
        false => new_door(dir, Door::Wall),
    }
}

/// Whether nothing in the store takes the place of something else there.
pub(super) const ONLY_IN: bool = true;

/// Let names into a folder of the store. The wall does, always.
pub(super) fn let_in(dir: &Path) -> io::Result<()> {
    fs::metadata(dir).map(|_| ())
}

pub(super) fn let_out(dir: &Path) -> io::Result<()> {
    set_door(dir, Door::Open)
}

/// Let nothing out of it again, where that was `loose`.
pub(super) fn shut(dir: &Path, loose: bool) {
    if loose {
        let _ = set_door(dir, Door::Wall);
    }
}

pub(super) fn new_file(path: &Path) -> io::Result<fs::File> {
    let mut how = fs::OpenOptions::new();
    how.read(true).write(true).create_new(true).open(path)
}

/// Finish a file, which nothing is written to after its time is set.
pub(super) fn seal(file: &fs::File) -> io::Result<()> {
    let stamp = std::time::UNIX_EPOCH + Duration::from_secs(STAMP as u64);
    file.set_times(fs::FileTimes::new().set_modified(stamp))
}

/// Whether these are the facts of a file that was finished, and not written
/// to since.
pub(super) fn is_sealed(facts: &Facts) -> bool {
    facts.mtime == Time(STAMP, 0)
}

/// What is left on the disk the store is on.
pub(super) fn room(store: &Path) -> u64 {
    let (mut mine, mut all, mut free) = (0, 0, 0);
    let dir = wide(store);
    match unsafe { GetDiskFreeSpaceExW(dir.as_ptr(), &mut mine, &mut all, &mut free) } {
        0 => u64::MAX,
        _ => mine,
    }
}

// ---- putting back ----

/// Whether this user may give a file to another.
pub(super) fn gives_away() -> bool {
    false
}

pub(super) fn give(_: &Path, _: &Facts) {}

/// Let names into a folder of the project. No attribute keeps them out, and
/// it gets its own permissions again when all is in it.
pub(super) fn let_into(dir: &Path, _: u32) -> io::Result<()> {
    // `FILE_ADD_FILE`, and `FILE_ADD_SUBDIRECTORY`.
    open_up(dir, 0x6);
    Ok(())
}

fn new_symlink(path: &Path, to: &OsStr, folder: bool) -> io::Result<()> {
    // And without being an administrator, where the machine allows it.
    let how = folder as u32 | 2;
    let to: Vec<u16> = to.encode_wide().chain([0]).collect();
    match unsafe { CreateSymbolicLinkW(wide(path).as_ptr(), to.as_ptr(), how) } {
        0 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}

/// Why this user cannot make what `was` describes, tried in `work`.
pub(super) fn cannot_make(was: &Item, work: &Path) -> Option<&'static str> {
    static CAN: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    link_to(&was.to).filter(|_| was.kind == Kind::Link)?;
    let can = CAN.get_or_init(|| {
        let tried = work.join("link");
        let done = new_symlink(&tried, OsStr::new("nowhere"), false);
        let there = fs::symlink_metadata(&tried).is_ok();
        let _ = fs::remove_file(&tried);
        done.is_ok() && there
    });
    (!can).then_some(
        "Windows lets only an administrator make symbolic links, or anybody once Developer Mode \
         is on",
    )
}

/// Make what stands at `path` a link, as `read_link` gives one that is not
/// symbolic.
pub(super) fn point(path: &Path, link: &[u8]) -> io::Result<()> {
    let file = open_for(path, TO_SET)?;
    // `FSCTL_SET_REPARSE_POINT`.
    control(&file, 0x900A4, link, &mut []).map(|_| ())
}

/// Make at `tmp` what `was` describes, a file with the content of `object`.
pub(super) fn make(was: &Item, tmp: &Path, object: &Path) -> io::Result<()> {
    match was.kind {
        Kind::File => {
            let mut from = fs::File::open(object)?;
            let mut to = new_file(tmp)?;
            io::copy(&mut from, &mut to)?;
            to.flush()?;
            drop(to);
            if was.attrs.iter().any(|(name, _)| name != ACCESS) {
                set_attrs(tmp, &was.attrs);
            }
        }
        Kind::Link => {
            let folder = was.facts.mode & DIRECTORY != 0;
            if let Some(to) = link_to(&was.to) {
                new_symlink(tmp, &to, folder)?;
            } else {
                match folder {
                    true => fs::create_dir(tmp)?,
                    false => drop(new_file(tmp)?),
                }
                point(tmp, &was.to)?;
            }
        }
        _ => return Err(io::Error::other("it cannot be made again")),
    }
    set_mtime(tmp, was.facts.mtime);
    set_mode(tmp, was.facts.mode)
}

/// Put what was made at `tmp` in the place of what is at `place`, which is
/// no folder.
pub(super) fn put_in(tmp: &Path, place: &Path) -> io::Result<()> {
    match ask(place) {
        // A file does not take the place of a link to a folder.
        Ok((Kind::Link, _)) => remove(place)?,
        Ok((_, facts)) => let_go_of(place, &facts)?,
        _ => {}
    }
    rename(tmp, place)
}

/// See to it that what is at `path`, which is no link, can be taken away.
fn let_go_of(path: &Path, facts: &Facts) -> io::Result<()> {
    if facts.mode & READ_ONLY == 0 {
        open_up(path, DELETE);
        return Ok(());
    }
    open_up(path, DELETE | TO_SET);
    set_mode(path, 0)
}

/// Take away what is no folder.
pub(super) fn remove(path: &Path) -> io::Result<()> {
    let (kind, facts) = ask(path)?;
    match kind {
        Kind::Link if facts.mode & READ_ONLY != 0 => set_mode(path, 0)?,
        Kind::Link => {}
        _ => let_go_of(path, &facts)?,
    }
    match facts.mode & DIRECTORY {
        0 => patiently(|| fs::remove_file(path)),
        _ => patiently(|| fs::remove_dir(path)),
    }
}

/// Whether another program keeps what is at `path` from being replaced: it
/// has it open, or is it.
pub(super) fn in_use(path: &Path) -> bool {
    /// To put another there, and `FILE_WRITE_DATA`, which nobody gets to a
    /// program that runs.
    const EACH: [u32; 2] = [DELETE, 0x2];
    let free = |access| match open_for(path, access) {
        // `ERROR_SHARING_VIOLATION`.
        Err(e) if e.raw_os_error() == Some(32) => Err(e),
        _ => Ok(()),
    };
    patiently(|| EACH.into_iter().try_for_each(free)).is_err()
}

/// Take a folder away with all that is in it, whatever its attributes.
pub(super) fn take_away(dir: &Path) -> io::Result<()> {
    for entry in entries(dir)? {
        let entry = entry?;
        match entry.kind {
            Kind::Folder => take_away(&entry.path)?,
            _ => remove(&entry.path)?,
        }
    }
    let_go_of(dir, &ask(dir)?.1)?;
    patiently(|| fs::remove_dir(dir))
}

// ---- for the tests ----

/// Let this user do everything with a folder or a file of the store.
#[cfg(test)]
pub(super) fn let_all(path: &Path) {
    let _ = set_door(path, Door::Work);
}

#[cfg(test)]
pub(super) fn a_line_of_ours(path: &Path) {
    let _ = to_read(path).and_then(|file| draw_a_line(&file));
}

/// Make a part of a file zeros, without writing any.
#[cfg(test)]
pub(super) fn zeros(path: &Path, from: u64, to: u64) -> io::Result<()> {
    let file = fs::OpenOptions::new().read(true).write(true).open(path)?;
    // `FSCTL_SET_ZERO_DATA`.
    let part: Vec<u8> = [from, to].iter().flat_map(|n| n.to_le_bytes()).collect();
    control(&file, 0x980C8, &part, &mut []).map(|_| ())
}

/// Whether a file is locked for us alone, whether with others, and whether
/// all that is done to it while it is read shows.
#[cfg(test)]
pub(super) fn locks_granted(path: &Path) -> String {
    let try_it = |alone| {
        let mut source = Source::open(path).unwrap();
        let lock = Lock::on(source.file.as_ref().unwrap(), alone);
        let said = match &lock {
            Ok(_) => "yes".to_string(),
            Err(e) => format!("no ({})", e.raw_os_error().unwrap_or(0)),
        };
        source.lock = lock.ok();
        said
    };
    let (alone, shared) = (try_it(true), try_it(false));
    let mut source = Source::open(path).unwrap();
    let begun = source.begin(&ask(path).unwrap().1);
    let shows = matches!(begun, Ok(Some(_))) && !source.unseen();
    format!("{alone}, {shared}, {}", if shows { "yes" } else { "NO" })
}
