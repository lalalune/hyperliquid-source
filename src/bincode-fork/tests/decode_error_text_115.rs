//! The text of `DecodeError` against #115: `Display` 0x1609a70, `Debug` 0x16087a0 and the field formatters below them.
//!
//! Rows come from research/work-items/RE-005-i3907-decode-error-text-emulation/verify.py, which interprets the target's
//! formatters, core::fmt included, on errors laid out in memory. Compared: the text for every format option, the number
//! of writer calls, and the text left behind when the n-th call fails. `drop` rows are the inner I/O error; there only
//! whether the boxed error is dropped is compared.

use bincode_fork::DecodeError;
use bincode_fork::error::{AllowedEnumVariants, IntegerType};
use std::collections::BTreeMap;
use std::fmt::{self, Write};
use std::io::{self, Read};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

const ROWS: &str =
    include_str!("../../../research/work-items/RE-005-i3907-decode-error-text-emulation/vectors.tsv");
const COUNTS: &str = "drop=11, err=2072, not compared=108, ok=3294";

/// Keeps the text and fails at one call.
struct Sink {
    text: String,
    writes: usize,
    stop_at: usize,
}

impl Write for Sink {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.writes += 1;
        if self.writes == self.stop_at {
            return Err(fmt::Error);
        }
        self.text.push_str(s);
        Ok(())
    }

    fn write_char(&mut self, c: char) -> fmt::Result {
        self.write_str(c.encode_utf8(&mut [0; 4]))
    }
}

/// The value of a row: a tag octet, numbers as eight bytes, texts as a number and their bytes.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn n(&mut self) -> u64 {
        let (head, rest) = self.0.split_first_chunk().unwrap();
        self.0 = rest;
        u64::from_le_bytes(*head)
    }

    fn to<T: TryFrom<u64>>(&mut self) -> T {
        T::try_from(self.n()).ok().unwrap()
    }

    fn text(&mut self) -> &'static str {
        let n = self.to();
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        String::from_utf8(head.to_vec()).unwrap().leak()
    }

    fn integer(&mut self) -> IntegerType {
        IntegerType::from_raw(self.to()).unwrap()
    }

    fn io(&mut self) -> io::Error {
        match self.n() {
            0 => {
                let (text, kind) = (self.text(), self.n());
                if text == "failed to fill whole buffer" {
                    let e = (&[][..]).read_exact(&mut [0]).unwrap_err();
                    assert_eq!(e.kind() as u64, kind);
                    e
                } else {
                    kinds().into_iter().find(|k| *k as u64 == kind).unwrap().into()
                }
            }
            1 => {
                let (_, _, _) = (self.n(), self.n(), self.n());
                io::Error::other(Counted)
            }
            2 => io::Error::from_raw_os_error(self.to()),
            3 => {
                let kind = self.n();
                kinds().into_iter().find(|k| *k as u64 == kind).unwrap().into()
            }
            other => panic!("unknown form {other}"),
        }
    }
}

/// The stable kinds; rows with another kind number are counted as not compared.
fn kinds() -> Vec<io::ErrorKind> {
    use io::ErrorKind::*;
    vec![
        NotFound, PermissionDenied, ConnectionRefused, ConnectionReset, HostUnreachable, NetworkUnreachable,
        ConnectionAborted, NotConnected, AddrInUse, AddrNotAvailable, NetworkDown, BrokenPipe, AlreadyExists, WouldBlock,
        NotADirectory, IsADirectory, DirectoryNotEmpty, ReadOnlyFilesystem, StaleNetworkFileHandle, InvalidInput,
        InvalidData, TimedOut, WriteZero, StorageFull, NotSeekable, QuotaExceeded, FileTooLarge, ResourceBusy,
        ExecutableFileBusy, Deadlock, TooManyLinks, ArgumentListTooLong, Interrupted, Unsupported, UnexpectedEof,
        OutOfMemory, Other,
    ]
}

#[derive(Debug)]
struct Counted;

static DROPS: AtomicUsize = AtomicUsize::new(0);

impl Drop for Counted {
    fn drop(&mut self) {
        DROPS.fetch_add(1, Ordering::Relaxed);
    }
}

impl fmt::Display for Counted {
    fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
        Ok(())
    }
}

impl std::error::Error for Counted {}

/// A real `Utf8Error` with the given fields.
fn utf8(valid_up_to: usize, error_len: u64) -> std::str::Utf8Error {
    let mut bytes = vec![b'a'; valid_up_to];
    bytes.extend_from_slice(match error_len {
        0 => b"\xe2\x82",
        1 => b"\xff",
        2 => b"\xe2\x82a",
        3 => b"\xf0\x90\x80a",
        other => panic!("no error of length {other}"),
    });
    let e = String::from_utf8(bytes).unwrap_err().utf8_error();
    assert_eq!((e.valid_up_to(), e.error_len().unwrap_or(0) as u64), (valid_up_to, error_len));
    e
}

fn value(raw: &[u8]) -> Option<DecodeError> {
    let mut f = Fields(&raw[1..]);
    let e = match raw[0] {
        0 => DecodeError::UnexpectedEnd { additional: f.to() },
        1 => DecodeError::InvalidBytesLength,
        2 => DecodeError::LimitExceeded,
        3 => DecodeError::InvalidIntegerType { expected: f.integer(), found: f.integer() },
        4 => DecodeError::NonZeroTypeIsZero { non_zero_type: f.integer() },
        5 => {
            let (type_name, found) = (f.text(), f.to());
            let allowed = if f.n() == 1 {
                AllowedEnumVariants::Range { min: f.to(), max: f.to() }
            } else {
                AllowedEnumVariants::Allowed((0..f.n()).map(|_| f.to()).collect::<Vec<u32>>().leak())
            };
            DecodeError::UnexpectedVariant { type_name, allowed: Box::leak(Box::new(allowed)), found }
        }
        6 => DecodeError::Utf8 { inner: utf8(f.to(), f.n()) },
        7 => DecodeError::InvalidCharEncoding([f.to(), f.to(), f.to(), f.to()]),
        8 => DecodeError::InvalidBooleanValue(f.to()),
        9 => DecodeError::ArrayLengthMismatch { required: f.to(), found: f.to() },
        10 => DecodeError::OutsideUsizeRange(f.n()),
        11 => DecodeError::EmptyEnum { type_name: f.text() },
        12 => DecodeError::InvalidDuration { secs: f.n(), nanos: f.to() },
        13 => DecodeError::InvalidSystemTime { duration: Duration::new(f.n(), f.to()) },
        14 => DecodeError::CStringNulError { position: f.to() },
        15 => {
            let additional = f.to();
            let mut form = Fields(f.0);
            let known = match form.n() {
                3 => form.n(),
                0 if form.text().is_empty() => return None, // a static message needs std
                _ => 0,
            };
            if !kinds().iter().any(|k| *k as u64 == known) {
                return None;
            }
            DecodeError::Io { inner: f.io(), additional }
        }
        16 => DecodeError::Other(f.text()),
        17 => DecodeError::OtherString(f.text().into()),
        other => panic!("unknown tag {other}"),
    };
    assert!(f.0.is_empty());
    Some(e)
}

fn print(what: &str, e: &DecodeError, stop_at: usize) -> (fmt::Result, Sink) {
    let mut out = Sink { text: String::new(), writes: 0, stop_at };
    let result = match what {
        "display" => write!(out, "{e}"),
        "display:#" => write!(out, "{e:#}"),
        "display:12.1" => write!(out, "{e:12.1}"),
        "debug:" => write!(out, "{e:?}"),
        "debug:#" => write!(out, "{e:#?}"),
        "debug:x" => write!(out, "{e:x?}"),
        "debug:X" => write!(out, "{e:X?}"),
        "debug:#x" => write!(out, "{e:#x?}"),
        "debug:#X" => write!(out, "{e:#X?}"),
        "debug:+" => write!(out, "{e:+?}"),
        "debug:7" => write!(out, "{e:7?}"),
        "debug:<7" => write!(out, "{e:<7?}"),
        "debug:^7" => write!(out, "{e:^7?}"),
        "debug:*>7" => write!(out, "{e:*>7?}"),
        "debug:07" => write!(out, "{e:07?}"),
        "debug:#09x" => write!(out, "{e:#09x?}"),
        "debug:.2" => write!(out, "{e:.2?}"),
        "debug:12.1" => write!(out, "{e:12.1?}"),
        other => panic!("unknown options {other}"),
    };
    (result, out)
}

fn escape(text: &str) -> String {
    text.replace('\\', "\\\\").replace('\n', "\\n").replace('\t', "\\t").replace('\r', "\\r").replace('\0', "\\0")
}

#[test]
fn decode_error_text_matches_node115() {
    let mut last = Vec::new();
    let mut counts = BTreeMap::<&str, usize>::new();
    let mut different = Vec::new();
    let mut lines = ROWS.lines();
    assert_eq!(lines.next().unwrap(), "case\tkind\tinput\tlimit\trefuse\tstatus\toutput\twrites");
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 8, "{line}");
        let raw: Vec<u8> = match f[2].strip_prefix('^') {
            Some(n) => last[..n.parse().unwrap()].to_vec(),
            None => {
                last = (0..f[2].len()).step_by(2).map(|i| u8::from_str_radix(&f[2][i..i + 2], 16).unwrap()).collect();
                last.clone()
            }
        };
        let what = f[1].split('/').next().unwrap();
        if what == "drop" {
            let e = Fields(&raw[9..]).io();
            let before = DROPS.load(Ordering::Relaxed);
            drop(e);
            let boxed = raw[9] == 1;
            assert_eq!(DROPS.load(Ordering::Relaxed) - before, usize::from(boxed), "{line}");
            assert_eq!(f[7].contains("dealloc(24)"), boxed, "{line}");
            *counts.entry("drop").or_default() += 1;
            continue;
        }
        let Some(e) = value(&raw) else {
            *counts.entry("not compared").or_default() += 1;
            continue;
        };
        *counts.entry(f[5]).or_default() += 1;
        let stop_at = if f[4] == "-" { 0 } else { f[4].parse().unwrap() };
        let (result, out) = print(what, &e, stop_at);
        let got = match result {
            Ok(()) => ["ok".into(), escape(&out.text), out.writes.to_string()],
            Err(_) => ["err".into(), format!("stopped({})", escape(&out.text)), out.writes.to_string()],
        };
        if got != f[5..8] {
            different.push(format!("case {} {}: {got:?} != {:?}", f[0], f[1], &f[5..8]));
        }
    }
    assert!(different.is_empty(), "{} rows differ, first: {:#?}", different.len(), &different[..different.len().min(8)]);
    let counts: Vec<String> = counts.iter().map(|(k, n)| format!("{k}={n}")).collect();
    assert_eq!(counts.join(", "), COUNTS);
}
