//! What the project copy (`keep`) asks of Linux and macOS.
use super::{Attrs, Facts, Item, Kind, Since, Spot, Time, STAMP};
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// How many stored files each copy looks at again.
pub(super) const LOOKED_AT_AGAIN: usize = 300;

// ---- names ----

pub fn bytes(name: &OsStr) -> Vec<u8> {
    name.as_bytes().to_vec()
}

/// A path below a project's top, as `bytes` has it.
pub(super) fn path(below: &[u8]) -> PathBuf {
    OsStr::from_bytes(below).into()
}

/// What a mode is made of.
pub(super) const MODES: u32 = 0o7777;

/// Whether a name may be put into a path as it is.
pub(super) fn a_name(name: &[u8]) -> bool {
    !name.contains(&b'/')
}

pub(super) fn c_path(path: &Path) -> std::ffi::CString {
    std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap_or_default()
}

// ---- what it says of a thing ----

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
}

impl Facts {
    pub(super) fn of(m: &fs::Metadata) -> Facts {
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

/// Why what is neither file, folder nor link is in no copy.
pub(super) const ODD: &str = "a device";

/// When a thing was changed last.
pub(super) fn changed(facts: &Facts) -> Time {
    facts.ctime
}

/// What stands at `path`: a link itself, and not where it leads.
pub(super) fn ask(path: &Path) -> io::Result<(Kind, Facts)> {
    let m = fs::symlink_metadata(path)?;
    Ok((Kind::of(&m), Facts::of(&m)))
}

/// The disk a folder is on, and its number there.
pub(super) fn whereabouts(path: &Path) -> io::Result<(u64, u64)> {
    fs::metadata(path).map(|m| (m.dev(), m.ino()))
}

/// One name in a folder.
pub(super) struct Entry(fs::DirEntry);

pub(super) fn entries(dir: &Path) -> io::Result<impl Iterator<Item = io::Result<Entry>>> {
    Ok(fs::read_dir(dir)?.map(|entry| entry.map(Entry)))
}

impl Entry {
    pub(super) fn name(&self) -> Vec<u8> {
        self.0.file_name().into_vec()
    }

    /// What it is, its facts, and the disk it is on. All of it is asked for
    /// each time.
    pub(super) fn ask(
        &self,
        _: Option<&Item>,
        _: Option<&Since>,
    ) -> io::Result<(Kind, Facts, u64)> {
        let m = self.0.metadata()?;
        Ok((Kind::of(&m), Facts::of(&m), m.dev()))
    }
}

/// Where the link at `path` leads.
pub(super) fn read_link(path: &Path) -> io::Result<Vec<u8>> {
    Ok(fs::read_link(path)?.into_os_string().into_vec())
}

/// Whether what was to be opened is not there any more, or is a link by now.
pub(super) fn went(e: &io::Error) -> bool {
    let gone = [libc::ENOENT, libc::ENOTDIR, libc::ELOOP];
    e.raw_os_error().is_some_and(|n| gone.contains(&n))
}

/// Give a file another name, or put it in the place of another.
pub(super) fn rename(from: &Path, to: &Path) -> io::Result<()> {
    fs::rename(from, to)
}

pub(super) fn is_full(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT))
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

/// The attributes of what stands at `path`, which is no link.
pub(super) fn attrs_of(path: &Path) -> Attrs {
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
        return Attrs::default();
    }
    let mut out = Vec::new();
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
    out.into()
}

/// Give what stands at `path`, which is no link, these attributes and no
/// others. What cannot be set shows when the restore is checked.
pub(super) fn set_attrs(path: &Path, attrs: &Attrs) {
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

/// The mode and the attributes are all there is, here.
pub(super) fn set_permissions(_: &Path, _: &Attrs) {}

pub(super) fn set_mtime(path: &Path, t: Time) {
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

pub(super) fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

// ---- when a change shows ----

/// What the clock of the project's file system is worth: how much later than
/// a change its time may read, and whether that clock is this machine's.
pub(super) fn clock(root: &Path) -> (Duration, bool) {
    let others = (Duration::from_secs(2), false);
    #[cfg(test)]
    if super::tests::on::OTHERS_CLOCK.get() {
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

/// Whether a write shows in a file's times only when it is over, and not
/// when it begins, so that a file can be read in the middle of one and look
/// untouched. It is so on a Mac's disk (APFS, seen on Dec 25, 2026).
pub(super) fn shows_late() -> bool {
    #[cfg(test)]
    if super::tests::on::SHOWS_LATE.get() {
        return true;
    }
    cfg!(target_os = "macos")
}

/// Neither of the two keeps a record of its changes that any program may
/// read. The tests write one for themselves.
pub(super) enum Watch {
    #[cfg(test)]
    Told,
}

impl Watch {
    pub(super) fn open(_: &Path) -> Option<Watch> {
        #[cfg(test)]
        if super::tests::on::RECORD.with_borrow(|r| r.is_some()) {
            return Some(Watch::Told);
        }
        None
    }

    /// What was written into the record since `spot`, which is moved to its
    /// end. `None` where that is no line of this record.
    pub(super) fn since(
        &mut self,
        _spot: &mut Option<Spot>,
        _: Option<Instant>,
    ) -> io::Result<Option<Since>> {
        match *self {
            #[cfg(test)]
            Watch::Told => Ok(super::tests::on::since(_spot)),
        }
    }

    /// Where the record ends now.
    pub(super) fn now(&mut self) -> Option<Spot> {
        match *self {
            #[cfg(test)]
            Watch::Told => super::tests::on::the_end(),
        }
    }
}

/// What to say of a project on a disk where a copy takes longer than it has
/// to.
pub(super) fn slow(_: &Path) -> Option<String> {
    None
}

// ---- reading a file of the project ----

/// A file, open to be read: never through a link, and without waiting for
/// whoever is at the other end of a pipe.
pub(super) struct Source {
    file: fs::File,
    path: PathBuf,
}

impl Source {
    pub(super) fn open(path: &Path) -> io::Result<Source> {
        let mut how = fs::OpenOptions::new();
        let how = how
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        Ok(Source {
            file: how.open(path)?,
            path: path.to_path_buf(),
        })
    }

    /// Its facts while it is read, when it still is the file that `was` are
    /// of.
    pub(super) fn begin(&mut self, was: &Facts) -> Result<Option<Facts>, String> {
        Ok(self.still(was).then_some(*was))
    }

    /// Whether nothing was done to it since it had these facts.
    pub(super) fn still(&self, facts: &Facts) -> bool {
        let now = self.file.metadata();
        now.is_ok_and(|m| Facts::of(&m) == *facts)
    }

    pub(super) fn attrs(&mut self) -> Result<Attrs, String> {
        Ok(attrs_of(&self.path))
    }

    /// Whether something may write to it that shows nowhere. That is told by
    /// its time here (`sure`).
    pub(super) fn unseen(&self) -> bool {
        false
    }
}

impl Read for Source {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.file.read(buf)
    }
}

// ---- the store ----

/// Where the store has what changes with every copy: its lock, what was
/// seen last, and files on their way in.
pub(super) fn work(store: &Path) -> PathBuf {
    store.to_path_buf()
}

pub(super) fn open_lock(name: &Path, new: bool) -> io::Result<fs::File> {
    let mut how = fs::OpenOptions::new();
    how.read(true).write(true).create(new).mode(0o600);
    how.open(name)
}

pub(super) fn try_lock(lock: &fs::File) -> bool {
    use std::os::fd::AsRawFd;
    unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 }
}

pub(super) fn unlock(lock: &fs::File) {
    use std::os::fd::AsRawFd;
    unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_UN) };
}

/// Make the store's top folder, open.
pub(super) fn make_store(top: &Path) -> io::Result<()> {
    let mut make = fs::DirBuilder::new();
    make.recursive(true).mode(0o700).create(top)?;
    set_mode(top, 0o700)
}

/// A folder only this user may look into.
pub(super) fn new_folder(dir: &Path) -> io::Result<()> {
    fs::DirBuilder::new().mode(0o700).create(dir)
}

/// A new folder of the store.
pub(super) fn new_shelf(dir: &Path) -> io::Result<()> {
    new_folder(dir)
}

/// Whether nothing in the store takes the place of something else there.
pub(super) const ONLY_IN: bool = false;

/// Let names into a folder of the store.
pub(super) fn let_in(dir: &Path) -> io::Result<()> {
    set_mode(dir, 0o700)
}

/// And out of it: one mode does both.
pub(super) fn let_out(_: &Path) -> io::Result<()> {
    Ok(())
}

/// Let nothing into it or out of it.
pub(super) fn shut(dir: &Path, _: bool) {
    // What is being written stays where it can be taken away.
    if !dir.ends_with("tmp") {
        let _ = set_mode(dir, 0o500);
    }
}

pub(super) fn new_file(path: &Path) -> io::Result<fs::File> {
    let mut how = fs::OpenOptions::new();
    how.read(true).write(true).create_new(true).mode(0o600);
    how.open(path)
}

/// Finish a file: its time, its mode, and on its way to the disk.
pub(super) fn seal(file: &fs::File) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    // Its data goes out now, unwaited for. On ext4 what a rename and a
    // delete do to the disk is written in the order it was done, so a power
    // cut does not leave the delete without the copy.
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

/// Whether these are the facts of a file that was finished, and not written
/// to since.
pub(super) fn is_sealed(facts: &Facts) -> bool {
    facts.mode & 0o777 == 0o400 && facts.mtime.0 == STAMP
}

/// What is left on the disk the store is on. Under WSL that disk is a file
/// on a Windows drive, which is full long before Linux says so.
pub(super) fn room(store: &Path) -> u64 {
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

// ---- putting back ----

/// Whether this user may give a file to another.
pub(super) fn gives_away() -> bool {
    unsafe { libc::geteuid() == 0 }
}

/// Give what stands at `path` to who had it, where that is this user's to
/// do.
pub(super) fn give(path: &Path, was: &Facts) {
    if gives_away() {
        unsafe { libc::lchown(c_path(path).as_ptr(), was.uid, was.gid) };
    }
}

/// Let names into a folder of the project whose mode is `mode`.
pub(super) fn let_into(dir: &Path, mode: u32) -> io::Result<()> {
    match mode & 0o300 {
        0o300 => Ok(()),
        _ => set_mode(dir, mode | 0o700),
    }
}

/// Why this user cannot make what `was` describes. Whoever owns the folder
/// can, here.
pub(super) fn cannot_make(_: &Item, _: &Path) -> Option<&'static str> {
    None
}

/// Make at `tmp` what `was` describes, a file with the content of `object`.
pub(super) fn make(was: &Item, tmp: &Path, object: &Path) -> io::Result<()> {
    match was.kind {
        Kind::File => {
            let mut from = fs::File::open(object)?;
            let mut to = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(tmp)?;
            io::copy(&mut from, &mut to)?;
            drop(to);
            give(tmp, &was.facts);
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

/// Put what was made at `tmp` in the place of what is at `place`, which is
/// no folder.
pub(super) fn put_in(tmp: &Path, place: &Path) -> io::Result<()> {
    fs::rename(tmp, place)
}

/// Take away what is no folder.
pub(super) fn remove(path: &Path) -> io::Result<()> {
    fs::remove_file(path)
}

/// Whether another program keeps what is at `path` from being replaced.
/// None can, here.
pub(super) fn in_use(_: &Path) -> bool {
    false
}

/// Take a folder away with all that is in it, whatever its modes.
pub(super) fn take_away(dir: &Path) -> io::Result<()> {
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
