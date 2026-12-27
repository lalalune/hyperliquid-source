//! Protected data. Only sizes, offsets and ownership are modeled; the two lookups are placeholders.
pub use sampler::Db;
use std::{hint::black_box, mem::offset_of, sync::LazyLock};

/// Forced after a read that waited and held for more than three seconds. Its own module makes it its own codegen unit.
pub static REPORT: LazyLock<[u64; 3]> = LazyLock::new(|| black_box([0; 3]));

/// 0x470-byte state: the chain box sits at +0x450.
#[repr(C)]
pub struct State {
    pub opaque: [u64; 138],
    pub chain: Box<Chain>,
    pub tail: [u64; 3],
}
#[repr(C)]
pub struct Chain {
    pub pad0: [u8; 0x1c98],
    pub db: Db,
}
const _: () = assert!(offset_of!(Chain, db) == 0x1c98 && offset_of!(Db, codes) == 0x25a0 - 0x1c98);
