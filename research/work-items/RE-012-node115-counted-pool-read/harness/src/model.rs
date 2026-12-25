//! Protected data, owner of the pool and result. Only sizes, offsets and field types of the copied fields are modeled.
use chrono::{DateTime, Utc};

/// Record reached through the protected value. Only the fields the reader copies are named.
#[repr(C)]
pub struct Record {
    pub head: [u64; 2],
    pub x10: u64,
    pub x18: u64,
    pub x20: u64,
    pub x28: u64,
    pub gap: [u64; 6],
    pub x60: DateTime<Utc>,
    pub opaque: [u8; 0x10e8 - 0x6c],
    pub x10e8: (f64, f64),
}
const _: () = assert!(std::mem::offset_of!(Record, x10e8) == 0x10e8);
/// 0x470-byte protected value with the record pointer at +0x450.
#[repr(C)]
pub struct Engine {
    pub opaque: [u64; 0x8a],
    pub record: &'static Record,
    pub tail: [u64; 3],
}
/// Holder of the rayon pool (+0xb48) the operation is installed on.
#[repr(C)]
pub struct Owner {
    pub opaque: [std::sync::atomic::AtomicU64; 0x169],
    pub pool: rayon_core::ThreadPool,
}
const _: () = assert!(std::mem::offset_of!(Owner, pool) == 0xb48);

/// 0x40-byte value the reader returns.
pub struct Status {
    pub c: u64,
    pub d: u64,
    pub e: u64,
    pub ab: (f64, f64),
    pub f: DateTime<Utc>,
    pub now: DateTime<Utc>,
}
