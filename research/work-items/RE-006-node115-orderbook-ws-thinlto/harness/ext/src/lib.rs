//! Stand-in for node #115 code outside the `l1` crate (GOT-indirect calls in
//! the target). Bodies are placeholders; only the call boundary is modelled.
#![forbid(unsafe_code)]
use std::hint::black_box;
use std::num::NonZeroU64;

#[track_caller]
#[inline(never)]
pub fn qty_alert(kind: u32) {
    black_box((kind, std::panic::Location::caller()));
}

/// Reference-price adjustment: `(raw, adjusted)` or a rejection reason.
/// The zero niche of `adjusted` encodes `Err`.
#[inline(never)]
pub fn adjust_px(a: u64, asset: usize, px: u64, b: u64) -> Result<(u64, NonZeroU64), u8> {
    black_box((a, asset, b));
    NonZeroU64::new(black_box(px)).map(|x| (px, x)).ok_or(black_box(3))
}

/// Field whose destructor may unwind.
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

#[repr(C)]
pub struct OrderDiff {
    pub kind: DiffKind,
    pub limit_px: i64,
    pub asset: usize,
    pub oid: u64,
    pub user: [u8; 20],
    pub side: u8,
}

macro_rules! book_event {
    ($t:ident, $size:expr, $push:ident) => {
        #[repr(C, u64)]
        pub enum $t {
            A(UnwindDrop) = 0,
            B(UnwindDrop) = 1,
            Order(OrderDiff) = 2,
            Big([u64; $size / 8 - 1 - std::mem::size_of::<Owned>() / 8], Owned) = 3,
            Many(Vec<Owned>) = 4,
            Pair(Owned, Owned) = 5,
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
