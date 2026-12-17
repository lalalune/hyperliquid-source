//! Stand-in for node #115 code outside the `l1` crate (GOT-indirect calls in
//! the target). Bodies are placeholders; only the call boundary is modelled.
#![forbid(unsafe_code)]
use std::hint::black_box;

#[track_caller]
#[inline(never)]
pub fn qty_alert(kind: u32) {
    black_box((kind, std::panic::Location::caller()));
}

/// Field whose destructor may unwind.
/// Event payload released by value: its destructor does not capture the payload address.
pub struct Released(pub u64);
impl Drop for Released {
    #[inline]
    fn drop(&mut self) { release(self.0) }
}
#[inline(never)]
pub fn release(x: u64) {
    if black_box(x) == 0xdead_beef {
        panic!("drop");
    }
}

pub struct UnwindDrop(pub u64);
impl Drop for UnwindDrop {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(self.0) == 0xdead_beef {
            panic!("drop");
        }
    }
}

/// Batch marker payload; `End2` is the niche value `0x8000000000000002`.
pub enum Tail {
    End0,
    End1,
    End2,
    Full(String, [u64; (0x2c0 - 24) / 8]),
}

/// Pending book event (0x2c8 B); the batch marker is discriminant 3.
#[repr(C, u64)]
pub enum Event2c8 {
    A(UnwindDrop) = 0,
    B(UnwindDrop) = 1,
    C(UnwindDrop) = 2,
    Tail(Tail) = 3,
}
const _: [(); 0x2c8] = [(); std::mem::size_of::<Event2c8>()];

/// Instantiates `RawVec::<Event2c8>::grow_one` upstream.
#[inline(never)]
pub fn push_event2c8(v: &mut Vec<Event2c8>, x: Event2c8) {
    v.push(x);
}

/// Instantiate `RawVec::grow_one` upstream for the two vectors the level walks fill.
#[inline(never)]
pub fn push_oid(v: &mut Vec<u64>, x: u64) { v.push(x); }
#[inline(never)]
pub fn push_own(v: &mut Vec<(usize, u64)>, x: (usize, u64)) { v.push(x); }

// ---------------------------------------------------------------------------
// Book order records shared with other crates
// ---------------------------------------------------------------------------

/// Heap-owning payload with many variants, so its drop glue stays out of line.
pub enum Owned {
    S0(String),
    L1(Vec<String>),
    D2(Box<dyn std::any::Any + Send>),
    S3(String, Box<Owned>),
    L4(Vec<Owned>),
    D5(Box<dyn std::any::Any + Send>, String),
    S6(Vec<Vec<u64>>),
    L7(Vec<(u64, String)>),
    D8(Box<[String; 4]>),
    S9(std::collections::BTreeMap<u64, String>),
    L10(Vec<Box<dyn std::any::Any + Send>>),
    N11,
}

/// What happened to the order; `Modify` / `Remove` are niche values 2 / 3 of `before`.
pub enum DiffKind {
    New { before: Option<u64>, sz: u64 },
    Modify { old_sz: u64, new_sz: u64 },
    Remove,
}

/// Book side.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Side {
    A = 0,
    B = 1,
}

#[repr(C)]
pub struct OrderDiff {
    pub kind: DiffKind,
    pub limit_px: i64,
    pub asset: usize,
    pub oid: u64,
    pub user: [u8; 20],
    pub side: Side,
}

macro_rules! book_event {
    ($t:ident, $size:expr, $push:ident) => {
        #[repr(C, u64)]
        pub enum $t {
            A(Released) = 0,
            B(Released) = 1,
            Order(OrderDiff) = 2,
            Big([u64; $size / 8 - 2], Released) = 3,
            Pair(Released, Released) = 5,
        }
        const _: [(); $size] = [(); std::mem::size_of::<$t>()];
        impl From<OrderDiff> for $t {
            #[inline]
            fn from(d: OrderDiff) -> Self {
                $t::Order(d)
            }
        }
        #[inline(never)]
        pub fn $push(v: &mut Vec<$t>, x: $t) {
            v.push(x);
        }
    };
}
book_event!(BookEvent2b8, 0x2b8, push_book_event2b8);
book_event!(BookEvent2c8, 0x2c8, push_book_event2c8);

/// Alert sink called with an explicit location.
#[inline(never)]
pub fn bug_log(kind: u32, loc: &'static std::panic::Location<'static>) {
    if black_box(kind) != 0 {
        panic!("{}", loc);
    }
}

/// 12-byte time value.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Stamp {
    pub date: i32,
    pub secs: u32,
    pub frac: u32,
}

/// Key of the per-level priority map. Declared priority first: the target
/// stores that field first, while the layout places `oid` at 0.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PriorityKey {
    pub priority: u32,
    pub oid: u64,
}

/// Element of a level's insertion ring (0x20 B).
pub type RingEntry = (PriorityKey, Stamp);

/// Instantiates `VecDeque::<RingEntry>::grow` upstream.
#[inline(never)]
pub fn push_ring(v: &mut std::collections::VecDeque<RingEntry>, x: RingEntry) {
    v.push_back(x);
}
impl PriorityKey {
    #[inline]
    pub fn new(oid: u64, priority: u32) -> Self {
        Self { priority, oid }
    }
}

/// Outcome metadata; `0x3c06980` reads its parts at `+0x10` and `+0x58`.
#[repr(C)]
pub struct OutcomeMeta {
    _p0: [u64; 2],
    pub assets: [u64; 9],
    pub outcomes: [u64; 2],
}
/// Why an asset has no mirror price. Only the observed byte values are modelled.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MirrorErr { E0 = 0, E1 = 1, E3 = 3, E4 = 4, E8 = 8, E9 = 9 }
/// `GOT 0x64e4ee8` (`0x3c06980`): the paired outcome asset and `100_000_000 - px`.
#[inline(never)]
pub fn mirror(outcomes: &[u64; 2], asset: usize, px: std::num::NonZeroU64, assets: &[u64; 9]) -> Result<(usize, std::num::NonZeroU64), MirrorErr> {
    black_box((outcomes, assets));
    match black_box(asset) {
        1 => return Err(MirrorErr::E1),
        3 => return Err(MirrorErr::E3),
        4 => return Err(MirrorErr::E4),
        8 => return Err(MirrorErr::E8),
        9 => return Err(MirrorErr::E9),
        _ => {}
    }
    std::num::NonZeroU64::new(100_000_000u64.saturating_sub(px.get())).map(|px| (asset ^ 1, px)).ok_or(MirrorErr::E0)
}
