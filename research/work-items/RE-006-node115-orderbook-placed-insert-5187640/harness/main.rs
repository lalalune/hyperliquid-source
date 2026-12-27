//! Clean-room stand-in reconstruction of node #115 0x5187640 / 0x5187ac0:
//! clone a 0xe0-byte placed resting order, pass the clone to the book insert
//! (0x590da50 / 0x5905cf0 in node #115; `inner` here is an ABI stand-in),
//! convert the Result to Option<BookInsertSuccess> (dropping the original two
//! heap buffers afterward). Compiled only to post-ThinLTO objects; never run.
#![allow(dead_code)]

use core::num::NonZeroU64;
use std::alloc::{GlobalAlloc, Layout};
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

struct Jemalloc;

fn flags(layout: Layout) -> i32 {
    if layout.align() <= 16 && layout.align() <= layout.size() {
        0
    } else {
        layout.align().trailing_zeros() as i32
    }
}

unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() == 0 {
            unsafe { core::hint::unreachable_unchecked() };
        }
        let f = flags(layout);
        if f == 0 {
            unsafe { _rjem_malloc(layout.size()) }
        } else {
            unsafe { _rjem_mallocx(layout.size(), f) }
        }
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() || layout.size() == 0 {
            unsafe { core::hint::unreachable_unchecked() };
        }
        unsafe { _rjem_sdallocx(ptr, layout.size(), flags(layout)) };
    }
}

#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Side {
    Bid,
    Ask,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Tpsl {
    Tp,
    Sl,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum OrderDescription {
    Limit,
    Market,
    TakeProfitMarket,
    TakeProfitLimit,
    StopMarket,
    StopLimit,
    CloseForVaultWithdrawal,
    SpotDustConversion,
    BoleLiquidation,
    TwapSlice(u64),
    TrailingStopMarket,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Oid(pub u64);

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Head {
    A(u64),
    B(&'static u64),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Px(pub NonZeroU64);

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub [u8; 20]);

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time(pub u64);

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SubBuilder {
    pub builder: User,
    pub share: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderBuilderInfo {
    pub fee_rate: u64,
    pub sub_builders: Vec<SubBuilder>,
    pub builder: User,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Relationships {
    pub children: Vec<Oid>,
    pub parent: Option<Oid>,
    pub sibling: Option<Oid>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Trigger {
    pub is_market: bool,
    pub trigger_px: Px,
    pub tpsl: Tpsl,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderCore {
    pub timestamp: Time,
    pub head: Head,
    pub reduce_only: bool,
    pub relationships: Relationships,
    pub description: OrderDescription,
    pub cloid: Option<[u8; 16]>,
    pub builder: Option<OrderBuilderInfo>,
    pub side: Side,
    pub limit_px: Px,
}

pub struct Placed {
    pub core: OrderCore,
    pub user: User,
    pub flag: bool,
    pub trigger: Trigger,
}

impl Clone for Placed {
    fn clone(&self) -> Self {
        Placed {
            trigger: self.trigger.clone(),
            core: self.core.clone(),
            user: self.user.clone(),
            flag: self.flag.clone(),
        }
    }
}

/// Ordered small-ring / large-tree map matching the 0x20-byte field dropped at
/// +0x18..+0x38 in node #115 `drop_in_place<BookInsertSuccess>` (0x51b2f70).
pub enum NonUserCancels {
    Small(VecDeque<(u64, u64, u64, Vec<u64>)>),
    Large(BTreeMap<u64, Vec<u64>>),
}

impl NonUserCancels {
    #[inline]
    pub fn len(&self) -> usize {
        match self {
            NonUserCancels::Small(d) => d.len(),
            NonUserCancels::Large(m) => m.len(),
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// 0x58-byte insert success value matching the layout observed in 0x51b2f70
/// and callers 0x51863a0 / 0x58ddb14.
pub struct BookInsertSuccess {
    pub fills: Vec<[u8; 0x288]>,
    pub non_user_cancels: NonUserCancels,
    pub oid: u64,
    pub cloid: Option<[u8; 16]>,
    pub is_new_resting_oid: bool,
}

/// Insert error stand-in: one string-carrying variant and 27 unit variants
/// (niche values 0..0x1a in the string capacity, matching 0x23f649a).
pub enum OrderError {
    Msg(String),
    V0,
    V1,
    V2,
    V3,
    V4,
    V5,
    V6,
    V7,
    V8,
    V9,
    V10,
    V11,
    V12,
    V13,
    V14,
    V15,
    V16,
    V17,
    V18,
    V19,
    V20,
    V21,
    V22,
    V23,
    V24,
    V25,
    V26,
}

#[inline(never)]
pub fn inner(
    a: u64,
    t: Placed,
    o: Option<u64>,
    c: u64,
    d: u64,
) -> Result<BookInsertSuccess, OrderError> {
    black_box((&t, o, c, d));
    if black_box(a) == 0 {
        Err(OrderError::Msg(String::new()))
    } else {
        Ok(black_box(None::<BookInsertSuccess>).unwrap())
    }
}

#[inline(never)]
#[unsafe(no_mangle)]
pub fn wrapper(s: Placed, a: u64, c: u64, d: u64) -> Option<BookInsertSuccess> {
    let p = s.clone();
    match inner(a, p, None, c, d) {
        Ok(v) => {
            // Inspecting `fills.is_empty()` (+0x10) and `non_user_cancels.is_empty()`
            // (+0x18 tag, +0x30 len) before an empty/compiled-out branch splits the
            // 0x58-byte copy via LLVM SROA + SLPVectorizer into the exact observed
            // six-part copy (+0x00, +0x20, +0x30 load, +0x38..+0x58, +0x10, +0x30 store).
            let has_fills = !v.fills.is_empty();
            let has_cancels = !v.non_user_cancels.is_empty();
            if has_fills || has_cancels {}
            Some(v)
        }
        Err(_e) => None,
    }
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Placed>() == 0xe0);
    assert!(offset_of!(Placed, core) == 0x00);
    assert!(offset_of!(Placed, trigger) == 0xb8);
    assert!(offset_of!(Placed, user) == 0xc8);
    assert!(offset_of!(Placed, flag) == 0xdc);
    assert!(size_of::<BookInsertSuccess>() == 0x58);
    assert!(offset_of!(BookInsertSuccess, fills) == 0x00);
    assert!(offset_of!(BookInsertSuccess, non_user_cancels) == 0x18);
    assert!(offset_of!(BookInsertSuccess, oid) == 0x38);
    assert!(offset_of!(BookInsertSuccess, cloid) == 0x40);
    assert!(offset_of!(BookInsertSuccess, is_new_resting_oid) == 0x51);
};

fn main() {
    black_box(wrapper as *const ());
    black_box(inner as *const ());
}
