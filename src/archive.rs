//! What an archive holds, read from its own index and never unpacked (#12):
//! the names a `tar -x`, an `unzip` or an `Expand-Archive` would write.
//!
//! A zip keeps a central directory at its end, and a tar a header before
//! each member. A tar compressed with gzip, bzip2, xz or zstd is read
//! through the matching decompressor, as `tar` reads it (0.29.0; until then
//! the gate carried no decompressor, and `tar -xzf x.tgz` was asked about
//! whatever it held). Another compression is named rather than guessed at.
//!
//! The readers of a format do not agree on where its members are, and the
//! gate reads every name any of them could find (0.29.0): each block of a
//! tar that GNU tar or bsdtar would take for a header, wherever it stands,
//! with the names its long-name and pax headers give, and each central
//! directory a zip's end records point to, read for as long as its entries
//! run, with the unicode name Info-ZIP's unzip unpacks a member under.
//! Until 0.29.0 a tar was read header by header from its start and a zip by
//! the one directory its last end record names, and a member past a block
//! the gate could not read, past a pax `size`, under a pax or unicode name,
//! or after bytes before the zip, was unpacked unjudged.
//!
//! The reading has the delete preview's budget, counted in entries and in
//! time, and says when it stopped.

use std::collections::HashSet;
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::Path;
use std::time::{Duration, Instant};

/// How many entries one reading takes before it stops, and for how long it
/// reads: the delete preview's 5,000 files are a count of what is copied,
/// and a name costs far less to read than a file does to copy. A second of
/// reading takes in an ordinary archive of a few hundred megabytes whole
/// (0.29.0; it was 300 ms), and what an archive holds past either is judged
/// as anything where it lands.
const MOST_ENTRIES: usize = 20_000;
const MOST_TIME: Duration = Duration::from_secs(1);

/// What an archive was found to hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Listing {
    /// Every name a member could unpack under, `/` between components, as
    /// the archive stores it; a directory's own entry is among `dirs`.
    /// `capped` when the reading stopped at its budget, and there are names
    /// it did not reach.
    Names {
        names: Vec<String>,
        dirs: Vec<Dir>,
        capped: bool,
    },
    /// Not read, and why, in words a preview can say: "gzip-compressed",
    /// "in a format the gate does not read".
    Unread(&'static str),
}

/// A directory's own entry: where it unpacks, and whether the permissions
/// it carries take read, write or search from the owner. tar gives them to
/// a directory that is already there (GNU tar's default `--overwrite-dir`),
/// and puts a directory in place of a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dir {
    pub name: String,
    pub closes: bool,
}

/// Why an archive is not read when it is not there: made earlier on the
/// line, by a download or a copy, it may hold anything.
pub const NOT_THERE: &str = "not there to read";

/// What `path` holds. `zip_first` for `unzip` and `Expand-Archive`, which
/// read only zips and find one by its end (a self-extracting zip starts with
/// a program); `tar` is told the format by the first bytes.
pub fn list(path: &Path, zip_first: bool) -> Listing {
    let Ok(meta) = std::fs::metadata(path) else {
        return Listing::Unread(NOT_THERE);
    };
    if !meta.is_file() {
        return Listing::Unread("not a file the gate can open");
    }
    // The preview, the copy aside and each of the path rules' readings ask
    // of the same archive in one run of the gate: it is read once, and
    // read again only when it has changed.
    type Seen = (
        std::path::PathBuf,
        bool,
        u64,
        Option<std::time::SystemTime>,
        Listing,
    );
    static SEEN: std::sync::OnceLock<std::sync::Mutex<Vec<Seen>>> = std::sync::OnceLock::new();
    let key = (
        path.to_path_buf(),
        zip_first,
        meta.len(),
        meta.modified().ok(),
    );
    let seen = SEEN.get_or_init(|| std::sync::Mutex::new(Vec::new()));
    if let Ok(seen) = seen.lock() {
        if let Some((.., listing)) = seen
            .iter()
            .find(|(p, z, len, at, _)| (p, *z, *len, *at) == (&key.0, key.1, key.2, key.3))
        {
            return listing.clone();
        }
    }
    let listing = read_listing(path, zip_first, &meta);
    if let Ok(mut seen) = seen.lock() {
        if seen.len() >= 8 {
            seen.remove(0);
        }
        seen.push((key.0, key.1, key.2, key.3, listing.clone()));
    }
    listing
}

fn read_listing(path: &Path, zip_first: bool, meta: &std::fs::Metadata) -> Listing {
    let Ok(mut file) = File::open(path) else {
        return Listing::Unread("not a file the gate can open");
    };
    let mut head = [0u8; 512];
    let got = read_up_to(&mut file, &mut head);
    let head = &head[..got];
    let started = Instant::now();
    if zip_first || head.starts_with(b"PK\x03\x04") || head.starts_with(b"PK\x05\x06") {
        // bsdtar, the `tar` that unpacks a zip, reads one without its end
        // member by member from its start, as unzip does not.
        if let Some(found) = zip_names(&mut file, meta.len(), started, !zip_first) {
            return found.listing();
        }
        if zip_first {
            return Listing::Unread("not a zip the gate can read");
        }
    }
    if let Some(kind) = compression(head) {
        if file.seek(SeekFrom::Start(0)).is_err() {
            return Listing::Unread(kind);
        }
        return match decompressed(kind, BufReader::new(file)) {
            Some(stream) => {
                match tar_names(&mut BufReader::with_capacity(64 << 10, stream), started) {
                    Some(found) => found.listing(),
                    None => Listing::Unread(kind),
                }
            }
            None => Listing::Unread(kind),
        };
    }
    if file.seek(SeekFrom::Start(0)).is_ok() {
        if let Some(found) = tar_names(&mut BufReader::with_capacity(64 << 10, &mut file), started)
        {
            return found.listing();
        }
    }
    Listing::Unread("in a format the gate does not read")
}

/// The most memory a decompressor's window may ask for: xz's and zstd's
/// own presets stay within it (xz -9 uses 64 MiB). A file that asks for
/// more is not read, rather than read at that cost.
const MOST_WINDOW: u64 = 64 << 20;

/// A reader of what `kind` decompresses to, for the four compressions a
/// tar is commonly found in, each stream after another as the compressor's
/// own tool reads them; `None` for another compression.
fn decompressed<R: Read + 'static>(kind: &str, file: R) -> Option<Box<dyn Read>> {
    Some(match kind {
        "gzip-compressed" => Box::new(flate2::read::MultiGzDecoder::new(file)),
        "bzip2-compressed" => Box::new(bzip2::read::MultiBzDecoder::new(file)),
        "xz-compressed" => Box::new(lzma_rust2::XzReader::new_mem_limit(
            file,
            true,
            u32::try_from(MOST_WINDOW >> 10).unwrap_or(u32::MAX),
        )),
        "zstd-compressed" => Box::new(Zstd::new(file)),
        _ => return None,
    })
}

/// zstd's frames one after another, as `zstd -d` decodes them, with a frame
/// meant to be skipped stepped over: ruzstd's own reader stops at the end
/// of the first frame.
struct Zstd<R: Read> {
    source: R,
    decoder: ruzstd::decoding::FrameDecoder,
    in_frame: bool,
    done: bool,
}

impl<R: Read> Zstd<R> {
    fn new(source: R) -> Self {
        let mut decoder = ruzstd::decoding::FrameDecoder::new();
        decoder.set_max_window_size(MOST_WINDOW);
        Zstd {
            source,
            decoder,
            in_frame: false,
            done: false,
        }
    }

    /// Starts the next frame there is; false at the end of the stream, or
    /// where what follows is no frame.
    fn next_frame(&mut self) -> bool {
        use ruzstd::decoding::errors::{FrameDecoderError, ReadFrameHeaderError};
        loop {
            match self.decoder.init(&mut self.source) {
                Ok(()) => return true,
                Err(FrameDecoderError::ReadFrameHeaderError(ReadFrameHeaderError::SkipFrame {
                    length,
                    ..
                })) => {
                    let skipped = std::io::copy(
                        &mut (&mut self.source).take(u64::from(length)),
                        &mut std::io::sink(),
                    );
                    if skipped.ok() != Some(u64::from(length)) {
                        return false;
                    }
                }
                Err(_) => return false,
            }
        }
    }
}

impl<R: Read> Read for Zstd<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use ruzstd::decoding::BlockDecodingStrategy;
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if !self.in_frame {
                if self.done || !self.next_frame() {
                    self.done = true;
                    return Ok(0);
                }
                self.in_frame = true;
            }
            while self.decoder.can_collect() < buf.len() && !self.decoder.is_finished() {
                let more = buf.len() - self.decoder.can_collect();
                self.decoder
                    .decode_blocks(&mut self.source, BlockDecodingStrategy::UptoBytes(more))
                    .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            }
            let n = self.decoder.read(buf)?;
            if n > 0 {
                return Ok(n);
            }
            if !self.decoder.is_finished() {
                return Ok(0);
            }
            self.in_frame = false;
        }
    }
}

/// The compression a file starts with, by its magic number. A zstd file may
/// start with a frame meant to be skipped (bsdtar reads past one).
fn compression(head: &[u8]) -> Option<&'static str> {
    const KINDS: &[(&[u8], &str)] = &[
        (b"\x1f\x8b", "gzip-compressed"),
        (b"BZh", "bzip2-compressed"),
        (b"\xfd7zXZ\x00", "xz-compressed"),
        (b"\x28\xb5\x2f\xfd", "zstd-compressed"),
        (b"LZIP", "lzip-compressed"),
        (b"\x04\x22\x4d\x18", "lz4-compressed"),
        (b"\x1f\x9d", "compress-compressed"),
        (b"\x89LZO", "lzop-compressed"),
    ];
    if head.len() >= 4 && head[0] & 0xf0 == 0x50 && head[1..4] == *b"\x2a\x4d\x18" {
        return Some("zstd-compressed");
    }
    KINDS
        .iter()
        .find(|(magic, _)| head.starts_with(magic))
        .map(|(_, kind)| *kind)
}

fn read_up_to(file: &mut File, buf: &mut [u8]) -> usize {
    let mut got = 0;
    while got < buf.len() {
        match file.read(&mut buf[got..]) {
            Ok(0) | Err(_) => break,
            Ok(n) => got += n,
        }
    }
    got
}

fn spent(started: Instant, entries: usize) -> bool {
    entries >= MOST_ENTRIES || started.elapsed() > MOST_TIME
}

fn u16_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?) as u64)
}

fn u32_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?) as u64)
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// The names a reading found, each once.
#[derive(Default)]
struct Found {
    names: Vec<String>,
    dirs: Vec<Dir>,
    capped: bool,
    seen: HashSet<(bool, String)>,
}

impl Found {
    fn count(&self) -> usize {
        self.names.len() + self.dirs.len()
    }

    /// A member that unpacks as a file, a link or a device. A name with a
    /// `\` is also read with `/` there, as bsdtar on Windows and unzip for a
    /// zip made on MS-DOS read it.
    fn file(&mut self, name: &str) {
        for name in spellings(name) {
            if self.seen.insert((false, name.clone())) {
                self.names.push(name);
            }
        }
    }

    fn dir(&mut self, name: &str, closes: bool) {
        for name in spellings(name) {
            let name = name.trim_end_matches('/').to_string();
            if name.is_empty() && !closes {
                continue;
            }
            if self.seen.insert((true, format!("{closes}{name}"))) {
                self.dirs.push(Dir { name, closes });
            }
        }
    }

    fn listing(self) -> Listing {
        Listing::Names {
            names: self.names,
            dirs: self.dirs,
            capped: self.capped,
        }
    }
}

fn spellings(name: &str) -> Vec<String> {
    let mut out = Vec::new();
    if !name.is_empty() {
        out.push(name.to_string());
        if name.contains('\\') {
            out.push(name.replace('\\', "/"));
        }
    }
    out
}

/// A zip's member names, from each central directory its end records point
/// to: every end record in the file's last 64 KiB (an archive's comment may
/// hold one, and readers differ on which they take), with its zip64 form for
/// an archive past 4 GiB or 65,535 entries; each directory where the record
/// says it starts and where unzip finds it, the record's own place less the
/// directory's size, after bytes before the zip; each read for as long as
/// its entries run, as unzip reads past the count a record gives. A name
/// ending in `/` is a directory's own entry. `members_too` for bsdtar, which
/// reads a zip without an end record member by member from its start.
fn zip_names(file: &mut File, len: u64, started: Instant, members_too: bool) -> Option<Found> {
    let mut found = Found::default();
    let mut any = false;
    let tail_len = len.min(65_557 + 20);
    let tail_at = len - tail_len;
    file.seek(SeekFrom::Start(tail_at)).ok()?;
    let mut tail = vec![0u8; tail_len as usize];
    file.read_exact(&mut tail).ok()?;
    let mut starts: Vec<u64> = Vec::new();
    for eocd in (0..tail.len().saturating_sub(21)).rev() {
        if !tail[eocd..].starts_with(b"PK\x05\x06") {
            continue;
        }
        let at = tail_at + eocd as u64;
        let (Some(entries), Some(size), Some(offset)) = (
            u16_at(&tail, eocd + 10),
            u32_at(&tail, eocd + 12),
            u32_at(&tail, eocd + 16),
        ) else {
            continue;
        };
        let mut found_at = vec![offset, at.saturating_sub(size)];
        if entries == 0xFFFF || size == 0xFFFF_FFFF || offset == 0xFFFF_FFFF {
            // The zip64 locator stands just before the record, and points
            // to the zip64 record, which stands just before the locator.
            if let Some(locator) = eocd.checked_sub(20) {
                if tail[locator..].starts_with(b"PK\x06\x07") {
                    let pointed = u64_at(&tail, locator + 8);
                    for record_at in pointed.into_iter().chain((at - 20).checked_sub(56)) {
                        let mut record = [0u8; 56];
                        if file.seek(SeekFrom::Start(record_at)).is_ok()
                            && file.read_exact(&mut record).is_ok()
                            && record.starts_with(b"PK\x06\x06")
                        {
                            if let (Some(size), Some(offset)) =
                                (u64_at(&record, 40), u64_at(&record, 48))
                            {
                                found_at.push(offset);
                                found_at.push(record_at.saturating_sub(size));
                            }
                        }
                    }
                }
            }
        }
        for start in found_at {
            if !starts.contains(&start) {
                starts.push(start);
            }
        }
    }
    for start in starts {
        if file.seek(SeekFrom::Start(start)).is_err() {
            continue;
        }
        let mut reader = BufReader::new(&mut *file);
        let mut fixed = [0u8; 46];
        loop {
            if spent(started, found.count()) {
                found.capped = true;
                return Some(found);
            }
            if reader.read_exact(&mut fixed).is_err() || !fixed.starts_with(b"PK\x01\x02") {
                break;
            }
            let (Some(name_len), Some(extra_len), Some(comment_len)) =
                (u16_at(&fixed, 28), u16_at(&fixed, 30), u16_at(&fixed, 32))
            else {
                break;
            };
            let mut name = vec![0u8; name_len as usize];
            let mut extra = vec![0u8; extra_len as usize];
            if reader.read_exact(&mut name).is_err()
                || reader.read_exact(&mut extra).is_err()
                || reader.seek_relative(comment_len as i64).is_err()
            {
                break;
            }
            any = true;
            // The permissions of a member made on Unix stand in the high
            // half of its external attributes.
            let unix = fixed[5] == 3;
            let mode = u32_at(&fixed, 38).map(|a| (a >> 16) as u32);
            zip_member(&mut found, &name, &extra, unix.then_some(mode).flatten());
        }
    }
    if members_too && !any && zip_local_names(file, len, started, &mut found) {
        any = true;
    }
    any.then_some(found)
}

/// Each name a zip member is unpacked under: its own, and the Info-ZIP
/// unicode path in its extra field, which unzip takes in its place.
fn zip_member(found: &mut Found, name: &[u8], extra: &[u8], mode: Option<u32>) {
    let mut names = vec![String::from_utf8_lossy(name).to_string()];
    let mut at = 0;
    while at + 4 <= extra.len() {
        let id = u16::from_le_bytes([extra[at], extra[at + 1]]);
        let size = u16::from_le_bytes([extra[at + 2], extra[at + 3]]) as usize;
        let data = &extra[at + 4..(at + 4 + size).min(extra.len())];
        if id == 0x7075 && data.len() > 5 {
            names.push(String::from_utf8_lossy(&data[5..]).to_string());
        }
        at += 4 + size;
    }
    let closes = mode.is_some_and(|m| m & 0o700 != 0o700);
    for name in names {
        if name.ends_with('/') || name.ends_with('\\') {
            found.dir(&name, closes);
        } else {
            found.file(&name);
        }
    }
}

/// The members of a zip read from its start, as bsdtar reads one it finds
/// no end record for: every local header in the file, wherever it stands.
/// True when one was found.
fn zip_local_names(file: &mut File, len: u64, started: Instant, found: &mut Found) -> bool {
    let mut any = false;
    let mut at: u64 = 0;
    let mut chunk = vec![0u8; 64 << 10];
    let mut headers: Vec<u64> = Vec::new();
    while at < len {
        if spent(started, found.count() + headers.len()) {
            found.capped = true;
            break;
        }
        if file.seek(SeekFrom::Start(at)).is_err() {
            break;
        }
        let got = read_up_to(file, &mut chunk);
        if got < 4 {
            break;
        }
        for i in 0..got - 3 {
            if chunk[i..i + 4] == *b"PK\x03\x04" {
                headers.push(at + i as u64);
            }
        }
        at += (got - 3) as u64;
    }
    for header in headers {
        let mut fixed = [0u8; 30];
        if file.seek(SeekFrom::Start(header)).is_err() || file.read_exact(&mut fixed).is_err() {
            continue;
        }
        let (Some(name_len), Some(extra_len)) = (u16_at(&fixed, 26), u16_at(&fixed, 28)) else {
            continue;
        };
        let mut name = vec![0u8; name_len as usize];
        let mut extra = vec![0u8; extra_len as usize];
        if file.read_exact(&mut name).is_err() || file.read_exact(&mut extra).is_err() {
            continue;
        }
        any = true;
        zip_member(found, &name, &extra, None);
    }
    any
}

/// A number in a tar header as GNU tar reads it: after one NUL and any
/// spaces, octal digits that end the field or are followed by a NUL or a
/// space; or, where `octal_only` is false, the base-256 form it writes for
/// a size past 8 GiB (a first byte of 0x80) and its old base-64 form. `None`
/// where GNU tar takes the field for no number and the block for no header.
fn gnu_number(field: &[u8], octal_only: bool) -> Option<u64> {
    let space = |b: u8| matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r');
    let mut i = usize::from(field.first() == Some(&0));
    while i < field.len() && space(field[i]) {
        i += 1;
    }
    if i == field.len() {
        return None;
    }
    let mut value: u64 = 0;
    if (b'0'..=b'7').contains(&field[i]) {
        while i < field.len() && (b'0'..=b'7').contains(&field[i]) {
            value = value
                .checked_mul(8)?
                .checked_add(u64::from(field[i] - b'0'))?;
            i += 1;
        }
    } else if !octal_only && (field[i] == b'+' || field[i] == b'-') {
        if field[i] == b'-' {
            return None;
        }
        i += 1;
        const DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        while let Some(d) = field
            .get(i)
            .and_then(|c| DIGITS.iter().position(|x| x == c))
        {
            value = value.checked_mul(64)?.checked_add(d as u64)?;
            i += 1;
        }
    } else if !octal_only && field[i] == 0x80 && i + 2 <= field.len() {
        value = u64::from(field[i] & 0x3f);
        i += 1;
        while i < field.len() {
            value = value.checked_mul(256)?.checked_add(u64::from(field[i]))?;
            i += 1;
        }
    }
    if i < field.len() && field[i] != 0 && !space(field[i]) {
        return None;
    }
    Some(value)
}

/// A number in a tar header as bsdtar reads it: base-256 where the first
/// byte has its top bit set, else octal digits after spaces and tabs, as
/// many as there are, whatever follows them.
fn bsd_number(field: &[u8]) -> Option<u64> {
    if field.first().is_some_and(|b| b & 0x80 != 0) {
        if field[0] & 0x40 != 0 {
            return None;
        }
        let mut n: u64 = u64::from(field[0] & 0x7f);
        for b in &field[1..] {
            n = n.checked_mul(256)?.checked_add(u64::from(*b))?;
        }
        return Some(n);
    }
    let digits = field
        .iter()
        .skip_while(|b| **b == b' ' || **b == b'\t')
        .take_while(|b| (b'0'..=b'7').contains(*b));
    let mut n: u64 = 0;
    for b in digits {
        n = n.checked_mul(8)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(n)
}

/// A 512-byte block as a tar header, where GNU tar or bsdtar would read it
/// as one: its checksum, read as either reads it, is the sum of its bytes
/// with the checksum's own as spaces, unsigned or, as old tars wrote it,
/// signed. The size is the larger either reads.
fn tar_header(block: &[u8]) -> Option<(u8, u64)> {
    let field = &block[148..156];
    let gnu = gnu_number(field, true);
    let bsd = bsd_number(field);
    let plausible = |n: &u64| (1..=512 * 255).contains(n);
    if !gnu.iter().chain(bsd.iter()).any(plausible) {
        return None;
    }
    let (mut unsigned, mut signed) = (0i64, 0i64);
    for (i, b) in block.iter().enumerate() {
        let b = if (148..156).contains(&i) { b' ' } else { *b };
        unsigned += i64::from(b);
        signed += i64::from(b as i8);
    }
    let matches = |n: Option<u64>| n.is_some_and(|n| n as i64 == unsigned || n as i64 == signed);
    if !matches(gnu) && !matches(bsd) {
        return None;
    }
    let size = gnu_number(&block[124..136], false)
        .into_iter()
        .chain(bsd_number(&block[124..136]))
        .max()
        .unwrap_or(0);
    Some((block[156], size))
}

/// The names a header block gives its member: the name field, after POSIX
/// ustar's prefix where the magic says ustar. GNU tar takes the prefix only
/// for the magic `ustar` and a NUL, and bsdtar for any magic that starts
/// `ustar` but GNU tar's own: where they differ, both.
fn header_names(block: &[u8]) -> Vec<String> {
    let text = |f: &[u8]| {
        let end = f.iter().position(|b| *b == 0).unwrap_or(f.len());
        String::from_utf8_lossy(&f[..end]).to_string()
    };
    let name = text(&block[0..100]);
    let prefix = text(&block[345..500]);
    let posix = block[257..263] == *b"ustar\0";
    let bsd = block[257..262] == *b"ustar" && block[257..265] != *b"ustar  \0";
    if prefix.is_empty() || !(posix || bsd) {
        return vec![name];
    }
    let joined = format!("{prefix}/{name}");
    if posix {
        vec![joined]
    } else {
        vec![joined, name]
    }
}

/// The names a pax extended header gives: its `path` and its
/// `GNU.sparse.name`, under which GNU tar and bsdtar unpack the member,
/// read by the length each record starts with and, as a reader that does
/// not count may read them, line by line.
fn pax_names(data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut take = |record: &[u8]| {
        for key in [&b"path="[..], &b"GNU.sparse.name="[..]] {
            if let Some(value) = record.strip_prefix(key) {
                let value = String::from_utf8_lossy(value).to_string();
                if !value.is_empty() && !out.contains(&value) {
                    out.push(value);
                }
            }
        }
    };
    let mut at = 0;
    while at < data.len() {
        let Some(space) = data[at..].iter().position(|b| *b == b' ') else {
            break;
        };
        let Some(length) = std::str::from_utf8(&data[at..at + space])
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
        else {
            break;
        };
        if length <= space + 1 || at + length > data.len() {
            break;
        }
        let record = &data[at + space + 1..at + length];
        take(record.strip_suffix(b"\n").unwrap_or(record));
        at += length;
    }
    for line in data.split(|b| *b == b'\n') {
        if let Some(space) = line.iter().position(|b| *b == b' ') {
            take(&line[space + 1..]);
        }
    }
    out
}

/// Every name a tar stream holds, wherever it stands in it (0.29.0). Each
/// 512-byte block is read as a header where GNU tar or bsdtar would take it
/// for one, since a reader may come to it however its walk goes: GNU tar
/// skips a block it cannot read as a header and reads on, from the start of
/// the archive too, a pax `size` moves where the next header is (GNU tar
/// takes one from a global header as well, bsdtar does not), and with
/// `--ignore-zeros` either reads past the blocks that end an archive. A long
/// name (`L`) and a pax `path` or `GNU.sparse.name` (`x`, `X`, and from a
/// global header `g` for every member after it, as GNU tar reads it) name
/// the next member; each is also read as a file's name of its own. A
/// directory's own entry (`5`, `D`, or a name ending in `/`) is a `Dir`.
/// `None` when no block is a header.
fn tar_names(reader: &mut dyn Read, started: Instant) -> Option<Found> {
    let mut found = Found::default();
    let mut any = false;
    // Data being read for a long-name or pax header: its type, how much is
    // left, and what has been read.
    let mut reading: Vec<(u8, u64, Vec<u8>)> = Vec::new();
    let mut next: Vec<String> = Vec::new();
    let mut global: Vec<String> = Vec::new();
    let mut block = [0u8; 512];
    let mut blocks: u64 = 0;
    loop {
        if blocks.is_multiple_of(64) && spent(started, found.count()) {
            found.capped = true;
            return Some(found);
        }
        blocks += 1;
        if reader.read_exact(&mut block).is_err() {
            break;
        }
        let mut done: Vec<usize> = Vec::new();
        for (k, (_, left, data)) in reading.iter_mut().enumerate() {
            let take = (*left).min(512) as usize;
            if data.len() < 1 << 20 {
                data.extend_from_slice(&block[..take]);
            }
            *left -= take as u64;
            if *left == 0 {
                done.push(k);
            }
        }
        for k in done.into_iter().rev() {
            let (kind, _, data) = reading.remove(k);
            let names = if kind == b'L' {
                let end = data.iter().position(|b| *b == 0).unwrap_or(data.len());
                vec![String::from_utf8_lossy(&data[..end]).to_string()]
            } else {
                pax_names(&data)
            };
            for name in names {
                found.file(&name);
                if kind == b'g' {
                    global.push(name);
                } else {
                    next.push(name);
                }
            }
        }
        if block.iter().all(|b| *b == 0) {
            continue;
        }
        let Some((kind, size)) = tar_header(&block) else {
            continue;
        };
        any = true;
        match kind {
            b'L' | b'x' | b'X' | b'g' => {
                if size > 0 {
                    reading.push((kind, size.min(1 << 20), Vec::new()));
                }
            }
            b'K' | b'V' => {}
            _ => {
                let mut names = header_names(&block);
                names.append(&mut next);
                names.extend(global.iter().cloned());
                let directory = kind == b'5' || kind == b'D' || names[0].ends_with('/');
                if directory {
                    let modes = [
                        gnu_number(&block[100..108], false),
                        bsd_number(&block[100..108]),
                    ];
                    let closes = modes.iter().flatten().any(|m| m & 0o700 != 0o700);
                    for name in &names {
                        found.dir(name, closes);
                    }
                } else {
                    for name in &names {
                        found.file(name);
                    }
                }
            }
        }
    }
    any.then_some(found)
}

#[cfg(test)]
pub mod testing {
    //! Archives made in a test, byte by byte: a POSIX ustar and a stored
    //! (uncompressed) zip, each a valid archive the real tools unpack.

    /// A ustar archive of `entries`: a name ending in `/` is a directory.
    pub fn tar_of(entries: &[(&str, &str)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, data) in entries {
            let mut h = [0u8; 512];
            // A name past 100 bytes is split at a `/` into ustar's prefix
            // and name fields.
            let (prefix, base) = match name
                .match_indices('/')
                .map(|(i, _)| i)
                .find(|&i| name.len() > 100 && name.len() - i - 1 <= 100)
            {
                Some(i) => (&name[..i], &name[i + 1..]),
                None => ("", *name),
            };
            h[..base.len()].copy_from_slice(base.as_bytes());
            h[100..108].copy_from_slice(b"0000644\0");
            h[108..116].copy_from_slice(b"0000000\0");
            h[116..124].copy_from_slice(b"0000000\0");
            let size = if name.ends_with('/') { 0 } else { data.len() };
            h[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
            h[136..148].copy_from_slice(b"00000000000\0");
            h[156] = if name.ends_with('/') { b'5' } else { b'0' };
            h[257..263].copy_from_slice(b"ustar\0");
            h[263..265].copy_from_slice(b"00");
            h[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
            h[148..156].copy_from_slice(b"        ");
            let sum: u32 = h.iter().map(|b| *b as u32).sum();
            h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
            out.extend_from_slice(&h);
            if size > 0 {
                out.extend_from_slice(data.as_bytes());
                out.resize(out.len().div_ceil(512) * 512, 0);
            }
        }
        out.resize(out.len() + 1024, 0);
        out
    }

    /// One ustar header block: `kind` is the type flag, `mode` the
    /// permissions.
    pub fn header(name: &str, size: usize, kind: u8, mode: u32) -> Vec<u8> {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
        h[108..116].copy_from_slice(b"0000000\0");
        h[116..124].copy_from_slice(b"0000000\0");
        h[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
        h[136..148].copy_from_slice(b"00000000000\0");
        h[156] = kind;
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        h[148..156].copy_from_slice(b"        ");
        let sum: u32 = h.iter().map(|b| *b as u32).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        h.to_vec()
    }

    /// A member's header and its data, padded to its blocks.
    pub fn member(name: &str, data: &[u8]) -> Vec<u8> {
        let mut out = header(name, data.len(), b'0', 0o644);
        out.extend_from_slice(data);
        out.resize(out.len().div_ceil(512) * 512, 0);
        out
    }

    /// A pax extended header of `kind` (`x` for the next member, `g` for
    /// every member after it) holding `records`.
    pub fn pax(kind: u8, records: &[(&str, &str)]) -> Vec<u8> {
        let mut body = Vec::new();
        for (key, value) in records {
            let rest = format!(" {key}={value}\n");
            let mut n = rest.len() + 1;
            while n.to_string().len() + rest.len() != n {
                n = n.to_string().len() + rest.len();
            }
            body.extend_from_slice(format!("{n}{rest}").as_bytes());
        }
        let mut out = header("PaxHeaders/x", body.len(), kind, 0o644);
        out.extend_from_slice(&body);
        out.resize(out.len().div_ceil(512) * 512, 0);
        out
    }

    /// The two blocks of zeros that end a tar.
    pub const END: [u8; 1024] = [0; 1024];

    /// A zip of `entries`, stored without compression.
    pub fn zip_of(entries: &[(&str, &str)]) -> Vec<u8> {
        let crc = |data: &[u8]| -> u32 {
            let mut c = 0xFFFF_FFFFu32;
            for b in data {
                c ^= *b as u32;
                for _ in 0..8 {
                    c = if c & 1 != 0 {
                        (c >> 1) ^ 0xEDB8_8320
                    } else {
                        c >> 1
                    };
                }
            }
            !c
        };
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, data) in entries {
            let offset = out.len() as u32;
            let (sum, len) = (crc(data.as_bytes()), data.len() as u32);
            let mut local = Vec::new();
            local.extend_from_slice(b"PK\x03\x04");
            local.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            local.extend_from_slice(&sum.to_le_bytes());
            local.extend_from_slice(&len.to_le_bytes());
            local.extend_from_slice(&len.to_le_bytes());
            local.extend_from_slice(&(name.len() as u16).to_le_bytes());
            local.extend_from_slice(&0u16.to_le_bytes());
            local.extend_from_slice(name.as_bytes());
            local.extend_from_slice(data.as_bytes());
            out.extend_from_slice(&local);
            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&[20, 3, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            central.extend_from_slice(&sum.to_le_bytes());
            central.extend_from_slice(&len.to_le_bytes());
            central.extend_from_slice(&len.to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let at = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(b"PK\x05\x06\0\0\0\0");
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&at.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{tar_of, zip_of};
    use super::*;
    use crate::testutil::TempTree;

    fn names(l: Listing) -> Vec<String> {
        match l {
            Listing::Names { names, capped, .. } => {
                assert!(!capped);
                names
            }
            other => panic!("not read: {other:?}"),
        }
    }

    /// A zip's names come from its central directory and a tar's from its
    /// headers, a long ustar name with its prefix; a directory's own entry
    /// is not a member that unpacks as a file.
    #[test]
    fn a_zip_and_a_tar_are_read_for_their_member_names() {
        let tmp = TempTree::new("archive-names");
        let long = format!("deep/{}/file.txt", "d".repeat(120));
        let entries = [
            ("app.py", "new"),
            ("pkg/", ""),
            ("pkg/__init__.py", "x"),
            (long.as_str(), "y"),
        ];
        std::fs::write(tmp.path().join("a.zip"), zip_of(&entries)).unwrap();
        std::fs::write(tmp.path().join("a.tar"), tar_of(&entries)).unwrap();
        let want = vec!["app.py".to_string(), "pkg/__init__.py".to_string(), long];
        assert_eq!(names(list(&tmp.path().join("a.zip"), true)), want);
        assert_eq!(names(list(&tmp.path().join("a.zip"), false)), want);
        assert_eq!(names(list(&tmp.path().join("a.tar"), false)), want);
    }

    /// A tar compressed with gzip, bzip2, xz or zstd is read through its
    /// decompressor for its member names (0.29.0): the xz and zstd archives
    /// are Python's `tarfile` of `app.py` and `pkg/__init__.py`, compressed
    /// by its `lzma` and by `zstandard`.
    #[test]
    fn a_compressed_tar_is_read_for_its_member_names() {
        use std::io::Write;
        let tmp = TempTree::new("archive-compressed");
        let entries = [("app.py", "new"), ("pkg/", ""), ("pkg/__init__.py", "x")];
        let tar = tar_of(&entries);
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&tar).unwrap();
        std::fs::write(tmp.path().join("a.tgz"), gz.finish().unwrap()).unwrap();
        let mut bz = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::fast());
        bz.write_all(&tar).unwrap();
        std::fs::write(tmp.path().join("a.tbz2"), bz.finish().unwrap()).unwrap();
        std::fs::write(tmp.path().join("a.txz"), XZ).unwrap();
        std::fs::write(tmp.path().join("a.tzst"), ZSTD).unwrap();
        let want = vec!["app.py".to_string(), "pkg/__init__.py".to_string()];
        for name in ["a.tgz", "a.tbz2", "a.txz", "a.tzst"] {
            assert_eq!(names(list(&tmp.path().join(name), false)), want, "{name}");
        }
        // As unzip reads it: a zip, and these are none.
        assert_eq!(
            list(&tmp.path().join("a.tgz"), true),
            Listing::Unread("not a zip the gate can read")
        );
    }

    const XZ: &[u8] = b"\xfd\x37\x7a\x58\x5a\x00\x00\x04\xe6\xd6\xb4\x46\x02\x00\x21\x01\x0c\x00\x00\x00\x8f\x98\x41\x9c\xe0\x27\xff\x00\x7f\x5d\x00\x30\x9c\x0a\x40\x9e\x46\x17\xcc\x0e\x96\x61\x86\x9e\xf0\x0d\xab\xe8\x45\x90\xf2\x83\xb9\x69\x0c\x79\x37\xa0\x34\x91\xa3\x59\x38\xa5\x89\xe8\x15\xce\xba\x99\x31\xe7\x8a\xd7\x4d\x0b\xb8\xeb\x46\x6c\x3d\x44\xda\xb1\x25\x63\x4f\xc6\x15\x1b\x69\x79\xfd\x46\x36\x8c\xca\x90\xc7\x2e\x9a\x84\x34\xed\x9c\x2d\x80\x81\x17\x8c\x95\x94\xf4\xc1\x89\x68\x79\xec\x98\x6e\x51\x83\x3a\x2a\xc3\x41\xbe\xa8\x6e\xbe\x67\xab\x0b\x95\x34\x92\xb8\x2f\x5c\x53\x46\x2d\x37\x7a\xa9\x49\x93\x4c\x86\x77\xe4\xb2\xf1\x5f\xf9\xbe\xa3\xa4\x00\x00\xc4\x7b\x82\xcb\x09\x9d\x35\xa3\x00\x01\x9b\x01\x80\x50\x00\x00\x66\x83\x71\x08\xb1\xc4\x67\xfb\x02\x00\x00\x00\x00\x04\x59\x5a";
    const ZSTD: &[u8] = b"\x28\xb5\x2f\xfd\x00\x20\x75\x03\x00\xe4\x03\x61\x70\x70\x2e\x70\x79\x00\x30\x30\x30\x30\x36\x34\x34\x00\x30\x00\x30\x00\x30\x00\x30\x30\x37\x30\x37\x31\x00\x20\x30\x00\x75\x73\x74\x61\x72\x00\x30\x6e\x65\x77\x0a\x00\x70\x6b\x67\x2f\x5f\x5f\x69\x6e\x69\x74\x5f\x5f\x32\x31\x30\x36\x32\x37\x78\x10\x00\xff\x9f\xeb\x41\x3f\x80\xac\xde\x31\xa0\x2a\x90\x79\x80\xec\xd8\x62\x20\x4f\x09\x1f\xa8\x0a\x01\x2a\x88\x37\xa4\x06\x80\x74\xb0\xe2\xa7\x06\xa0\x60\x30\x30\x18\x8e\x4e\xc0\x08";

    /// A compressed file that does not decompress into a tar is not read,
    /// and the reading says which compression it met; nor is anything that
    /// is no archive, or not there.
    #[test]
    fn a_compressed_or_unknown_file_is_not_read_and_says_why() {
        let tmp = TempTree::new("archive-unread");
        std::fs::write(tmp.path().join("a.tgz"), b"\x1f\x8b\x08\0rest").unwrap();
        std::fs::write(tmp.path().join("a.txz"), b"\xfd7zXZ\0rest").unwrap();
        std::fs::write(tmp.path().join("notes.txt"), "just text").unwrap();
        assert_eq!(
            list(&tmp.path().join("a.tgz"), false),
            Listing::Unread("gzip-compressed")
        );
        assert_eq!(
            list(&tmp.path().join("a.txz"), false),
            Listing::Unread("xz-compressed")
        );
        assert_eq!(
            list(&tmp.path().join("notes.txt"), false),
            Listing::Unread("in a format the gate does not read")
        );
        assert_eq!(
            list(&tmp.path().join("notes.txt"), true),
            Listing::Unread("not a zip the gate can read")
        );
        assert_eq!(
            list(&tmp.path().join("gone.tar"), false),
            Listing::Unread("not there to read")
        );
    }

    fn read(bytes: &[u8], zip_first: bool) -> (Vec<String>, Vec<Dir>) {
        let tmp = TempTree::new("archive-read");
        let path = tmp.path().join("a");
        std::fs::write(&path, bytes).unwrap();
        match list(&path, zip_first) {
            Listing::Names {
                names,
                dirs,
                capped,
            } => {
                assert!(!capped);
                (names, dirs)
            }
            other => panic!("not read: {other:?}"),
        }
    }

    /// Where readers of a tar part ways, each name any of them could find is
    /// read (0.29.0), as GNU tar 1.35 unpacked each of these: past a block
    /// that is no header, at the start or between members; past the blocks
    /// that end an archive, which `--ignore-zeros` reads on from; where a
    /// pax `size`, the member's own or a global one, puts the next header;
    /// and under a global `path` or a `GNU.sparse.name`.
    #[test]
    fn a_tar_is_read_for_every_name_a_reader_of_it_finds() {
        use testing::{header, member, pax, END};
        let settings = member(".claude/settings.json", b"{}\n");
        let readme = member("README", b"x\n");
        let hidden = header("a.txt", 1024, b'0', 0o644);
        let pad = |b: &[u8]| {
            let mut v = b.to_vec();
            v.resize(1024, 0);
            v
        };
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "garbage first",
                [&[b'A'; 512][..], &settings, &END].concat(),
            ),
            (
                "garbage after",
                [&readme[..], &[b'A'; 512], &settings, &END].concat(),
            ),
            (
                "after the end",
                [&readme[..], &END, &settings, &END].concat(),
            ),
            (
                "pax size",
                [
                    &pax(b'x', &[("size", "0")])[..],
                    &hidden,
                    &pad(&settings),
                    &readme,
                    &END,
                ]
                .concat(),
            ),
            (
                "global pax size",
                [
                    &pax(b'g', &[("size", "0")])[..],
                    &hidden,
                    &pad(&settings),
                    &readme,
                    &END,
                ]
                .concat(),
            ),
            (
                "global pax path",
                [
                    &pax(b'g', &[("path", ".claude/settings.json")])[..],
                    &readme,
                    &END,
                ]
                .concat(),
            ),
            (
                "sparse name",
                [
                    &pax(b'x', &[("GNU.sparse.name", ".claude/settings.json")])[..],
                    &readme,
                    &END,
                ]
                .concat(),
            ),
        ];
        for (case, bytes) in cases {
            let (names, _) = read(&bytes, false);
            assert!(
                names.contains(&".claude/settings.json".to_string()),
                "{case}: {names:?}"
            );
        }
    }

    /// A directory's own entry is read with whether it closes the directory
    /// to its owner: tar puts a directory in place of a file of its name,
    /// and gives one already there the entry's permissions (0.29.0).
    #[test]
    fn a_directory_entry_is_read_with_what_it_does_to_the_directory() {
        use testing::{header, END};
        let (names, dirs) = read(
            &[
                &header(".claude/settings.json", 0, b'5', 0o755)[..],
                &header(".claude", 0, b'5', 0o000),
                &header("src/", 0, b'5', 0o755),
                &header("ro/", 0, b'5', 0o555),
                &END,
            ]
            .concat(),
            false,
        );
        assert!(names.is_empty(), "{names:?}");
        let dir = |name: &str, closes: bool| Dir {
            name: name.into(),
            closes,
        };
        assert_eq!(
            dirs,
            vec![
                dir(".claude/settings.json", false),
                dir(".claude", true),
                dir("src", false),
                dir("ro", true),
            ]
        );
    }

    /// A zip is read through each directory a reader finds: where its end
    /// record says, and after bytes before it, as unzip finds it; for as
    /// long as its entries run, past the count the record gives; and each
    /// member also under the unicode path unzip takes in place of its name
    /// (0.29.0).
    #[test]
    fn a_zip_is_read_through_every_directory_and_its_unicode_names() {
        let zip = zip_of(&[(".claude/settings.json", "{}"), ("README", "x")]);
        let prepended = [&b"#!/bin/sh\nexit 0\n"[..], &zip].concat();
        let mut short = zip.clone();
        let n = short.len();
        short[n - 12..n - 10].copy_from_slice(&1u16.to_le_bytes());
        short[n - 14..n - 12].copy_from_slice(&1u16.to_le_bytes());
        let (names, _) = read(&prepended, true);
        assert!(names.contains(&".claude/settings.json".into()), "{names:?}");
        let (names, _) = read(&short, true);
        assert_eq!(
            names,
            vec![".claude/settings.json".to_string(), "README".into()]
        );
        // A member `README` whose unicode path names the hook config.
        let name = b"README";
        let upath = b".claude/settings.json";
        let crc = |data: &[u8]| -> u32 {
            let mut c = 0xFFFF_FFFFu32;
            for b in data {
                c ^= *b as u32;
                for _ in 0..8 {
                    c = if c & 1 != 0 {
                        (c >> 1) ^ 0xEDB8_8320
                    } else {
                        c >> 1
                    };
                }
            }
            !c
        };
        let mut extra = Vec::new();
        extra.extend_from_slice(&0x7075u16.to_le_bytes());
        extra.extend_from_slice(&(5 + upath.len() as u16).to_le_bytes());
        extra.push(1);
        extra.extend_from_slice(&crc(name).to_le_bytes());
        extra.extend_from_slice(upath);
        let data = b"{}";
        let mut out = Vec::new();
        out.extend_from_slice(b"PK\x03\x04\x14\0\0\0\0\0\0\0\0\0");
        out.extend_from_slice(&crc(data).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(&extra);
        out.extend_from_slice(data);
        let central_at = out.len() as u32;
        let mut central = Vec::new();
        central.extend_from_slice(b"PK\x01\x02\x14\x03\x14\0\0\0\0\0\0\0\0\0");
        central.extend_from_slice(&crc(data).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        central.extend_from_slice(&[0; 10]);
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(name);
        central.extend_from_slice(&extra);
        out.extend_from_slice(&central);
        out.extend_from_slice(b"PK\x05\x06\0\0\0\0\x01\0\x01\0");
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&central_at.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        for zip_first in [true, false] {
            let (names, _) = read(&out, zip_first);
            assert_eq!(
                names,
                vec!["README".to_string(), ".claude/settings.json".into()]
            );
        }
    }

    /// zstd's frames are read one after another, as `zstd -d` reads them,
    /// and a frame meant to be skipped is stepped over, at the start too:
    /// ruzstd's own reader stops after the first frame (0.29.0).
    #[test]
    fn a_zstd_archive_is_read_frame_after_frame() {
        let tar = tar_of(&[("README", "x"), (".claude/settings.json", "{}")]);
        // A frame of one raw block: no checksum, a window of 2 MiB.
        let frame = |data: &[u8]| {
            let mut f = b"\x28\xb5\x2f\xfd\x00\x58".to_vec();
            let head = ((data.len() as u32) << 3) | 1;
            f.extend_from_slice(&head.to_le_bytes()[..3]);
            f.extend_from_slice(data);
            f
        };
        let skip = [&b"\x50\x2a\x4d\x18\x04\0\0\0"[..], b"junk"].concat();
        let bytes = [&skip[..], &frame(&tar[..512]), &skip, &frame(&tar[512..])].concat();
        let (names, _) = read(&bytes, false);
        assert_eq!(
            names,
            vec!["README".to_string(), ".claude/settings.json".into()]
        );
    }
}
