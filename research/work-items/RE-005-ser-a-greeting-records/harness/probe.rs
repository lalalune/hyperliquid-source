#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::hint::black_box;

pub enum EncodeError {
    UnexpectedEnd,
    RefCellAlreadyBorrowed {
        inner: core::cell::BorrowError,
        type_name: &'static str,
    },
    Other(&'static str),
    OtherString(String),
    InvalidPathCharacters,
    Io {
        inner: std::io::Error,
        index: usize,
    },
    LockFailed {
        type_name: &'static str,
    },
    InvalidSystemTime {
        inner: std::time::SystemTimeError,
        time: Box<std::time::SystemTime>,
    },
}
type Res = Result<(), EncodeError>;

#[repr(C)]
pub struct Writer {
    config: Option<usize>,
    bytes: Vec<u8>,
}
#[no_mangle]
#[inline(never)]
pub fn raw(e: &mut Vec<u8>, bytes: &[u8]) {
    e.extend_from_slice(bytes)
}
#[no_mangle]
#[inline(never)]
pub fn words(e: &mut Vec<u64>, words: &[u64]) {
    e.extend_from_slice(words)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Endian {
    Little,
    Big,
}
trait Write {
    fn write(&mut self, bytes: &[u8]) -> Res;
}
impl Write for Vec<u8> {
    fn write(&mut self, bytes: &[u8]) -> Res {
        self.extend_from_slice(bytes);
        Ok(())
    }
}
#[inline(never)]
pub fn varint_u64_ordered(w: &mut Vec<u8>, order: Endian, v: u64) -> Res {
    macro_rules! payload {
        ($marker:expr,$value:expr) => {{
            w.write(&[$marker])?;
            match order {
                Endian::Little => w.write(&$value.to_le_bytes()),
                Endian::Big => w.write(&$value.to_be_bytes()),
            }
        }};
    }
    match v {
        0..=250 => w.write(&[v as u8]),
        251..=65535 => payload!(251, (v as u16)),
        65536..=4294967295 => payload!(252, (v as u32)),
        _ => payload!(253, v),
    }
}

#[repr(C)]
pub struct Record {
    bytes: [u8; 2048],
    fields: [usize; 2],
}
#[inline(always)]
fn record(r: &Record, e: &mut Writer) -> Res {
    varint_u64_ordered(&mut e.bytes, Endian::Little, r.fields[0] as u64)?;
    varint_u64_ordered(&mut e.bytes, Endian::Little, r.fields[1] as u64)?;
    e.bytes.write(&r.bytes)
}
#[no_mangle]
#[inline(never)]
pub fn looped(rows: &[Record; 3], e: &mut Writer) -> Res {
    for r in rows {
        record(r, e)?;
    }
    Ok(())
}
#[no_mangle]
#[inline(never)]
pub fn triple(rows: &[Record; 3], e: &mut Writer) -> Res {
    record(&rows[0], e)?;
    record(&rows[1], e)?;
    record(&rows[2], e)?;
    Ok(())
}

// Keep the primitive and generic reserve paths live across element sizes.
fn main() {
    black_box([
        triple as *const (),
        looped as *const (),
        varint_u64_ordered as *const (),
        raw as *const (),
        words as *const (),
    ]);
}
