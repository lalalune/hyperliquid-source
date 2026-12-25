//! State rows and the lookup of a perpetual book set. In a crate of their own because the node drops the
//! error of that lookup with another copy of the drop glue than the lookups of the clearinghouse rows use.
use core::hint::black_box;
use std::collections::BTreeSet;

/// Node error envelope: 0x70 bytes, 16-aligned, `u16` tag. Only the tags used here are modelled.
#[repr(u16)]
pub enum L1Err {
    Pad([u128; 6]) = 0,
    Msg1(String) = 1,
    List2(Vec<String>) = 2,
    Dyn3(Box<dyn core::any::Any + Send>) = 3,
    Msg4(String) = 4,
    List5(Vec<String>) = 5,
    Dyn6(Box<dyn core::any::Any + Send>) = 6,
    UnknownPdi = 0x156,
    Last = 0x1a1,
}
const _: [(); 0x70] = [(); size_of::<Result<u64, L1Err>>()];

impl core::fmt::Debug for L1Err {
    #[inline(never)]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("L1Err")
    }
}

unsafe extern "Rust" {
    #[link_name = "ob_release"]
    safe fn release(e: &mut Payload);
}

/// Payload with an opaque, out-of-line destructor.
pub struct Payload(pub u64);
impl Drop for Payload {
    #[inline(never)]
    fn drop(&mut self) {
        release(self)
    }
}

/// Pending book event (0x2b8 B); only its size and its out-of-line drop are modelled.
#[repr(C)]
pub struct Event(pub Payload, pub [u64; 0x2b0 / 8]);
const _: [(); 0x2b8] = [(); size_of::<Event>()];

/// Perp book (0x120 B).
#[repr(C)]
pub struct Book([u64; 0x120 / 8]);

/// Object at `+0x188` of the per-dex book set.
#[repr(C)]
pub struct Triggers([u64; 4]);

/// Per-dex book set (0x200 B).
#[repr(C)]
pub struct PerpDex {
    pub books: Vec<Book>,
    _p0: [u8; 0x188 - 24],
    pub triggers: Triggers,
    _p1: [u8; 0x200 - 0x1a8],
}
const _: [(); 0x200] = [(); size_of::<PerpDex>()];

/// Per-dex metadata (0x510 B); `halted` is the asset set at `+0x4c8`.
#[repr(C)]
pub struct MetaDex {
    _p0: [u64; 0x4c8 / 8],
    pub halted: BTreeSet<usize>,
    _p1: [u64; 6],
}
const _: [(); 0x510] = [(); size_of::<MetaDex>()];

/// Origin of a settlement: tag byte plus a 32-byte hash.
#[repr(u8)]
pub enum Origin {
    None = 0,
    Tx([u8; 32]) = 1,
}

#[repr(C)]
pub struct Context {
    pub index: Option<u64>,
    _p: [u64; 3],
    pub height: u64,
}

/// The chain, one byte. 0x421dc00 compares it with 2; the number of variants is not known.
#[derive(Clone, Copy)]
pub enum Chain {
    Main,
    Test,
    Local,
    Other,
}

/// The parts of the state (short layout) that the function reads.
#[repr(C)]
pub struct Ex {
    pub ctx: Context,
    _p1: [u8; 0x7c0 - 0x30],
    pub metas: Vec<MetaDex>,
    _p2: [u8; 0xb9a - 0x7c0 - 24],
    pub chain: Chain,
    _p3: [u8; 0x3ac0 - 0xb9a - 1],
    pub perp_dexes: Vec<PerpDex>,
}

impl Ex {
    /// `l1/src/dex_registry/perp_dex.rs:34:33`
    pub fn dex(&self, asset: usize) -> &PerpDex {
        self.perp_dexes.get(asset / 10_000).ok_or(L1Err::UnknownPdi).unwrap()
    }
}

/// Another user of the error's drop glue in this crate, so that the crate keeps its own copy.
#[inline(never)]
pub fn discard(e: L1Err) {
    drop(e);
}
