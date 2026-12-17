//! Clean-room reconstruction of the node #115 consensus QC error type, limited to what its
//! drop glue (0x59539d0) and the QC check (0x595fd20) show: a one-byte tag, 46 variants
//! (0x00..=0x2d, Ok(()) of Result<(), QcError> takes the niche 0x2e), and owned strings only in
//! tags 0x10 (two), 0x13 and 0x20. Variant names other than those observed are placeholders.
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Hardfork {
    pub version: u64,
    pub round: u64,
}

#[allow(dead_code)]
pub enum QcError {
    HardforkMismatch { observed: Hardfork, current: Hardfork },
    V01 { hash: [u8; 32], round: u64, a: u64, b: u64, c: u64 },
    V02(u8),
    V03,
    V04,
    Behind,
    NotGenesis,
    V07,
    V08,
    V09,
    V0a,
    V0b,
    V0c,
    V0d,
    V0e,
    V0f,
    BadSigner(String, String),
    V11,
    V12,
    BadA(String),
    V14,
    V15,
    V16,
    V17,
    V18,
    V19,
    V1a,
    V1b,
    V1c,
    V1d,
    V1e,
    V1f,
    BadB { msg: String, n: u32 },
    V21,
    V22,
    V23,
    V24,
    V25,
    V26,
    V27,
    V28,
    V29,
    V2a,
    V2b,
    V2c,
    OutOfOrder { round: u64, parent: u64, grandparent: u64 },
}

fn main() {
    let d: unsafe fn(*mut QcError) = std::ptr::drop_in_place::<QcError>;
    let d = black_box(d);
    let n = std::env::args().count();
    let mut e = if n > 2 {
        QcError::BadSigner("a".repeat(n), "b".repeat(n))
    } else if n > 1 {
        QcError::BadA("c".repeat(n))
    } else {
        QcError::BadB { msg: "d".repeat(n), n: n as u32 }
    };
    unsafe { d(&mut e) };
    std::mem::forget(e);
}
