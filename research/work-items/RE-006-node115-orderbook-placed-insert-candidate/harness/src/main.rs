//! Stand-in reconstruction of node 115 0x5187640 / 0x5187ac0: clone a placed resting order and hand the
//! clone to the book insert (0x590da50 / 0x5905cf0 in node 115; inner here is a stub), returning the
//! insert result as an Option. Types are stand-ins with the layout read from the target (see README.md).
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use core::num::NonZeroU64;
use std::hint::black_box;
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Side { Bid, Ask }

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Tpsl { Tp, Sl }

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum OrderDescription {
    Limit, Market, TakeProfitMarket, TakeProfitLimit, StopMarket, StopLimit,
    CloseForVaultWithdrawal, SpotDustConversion, BoleLiquidation,
    TwapSlice(u64), TrailingStopMarket,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Oid(pub u64);

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Head { A(u64), B(&'static u64) }

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Px(pub NonZeroU64);

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub [u8; 20]);

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time(pub u64);

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SubBuilder { pub builder: User, pub share: u64 }
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderBuilderInfo { pub fee_rate: u64, pub sub_builders: Vec<SubBuilder>, pub builder: User }
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Relationships { pub children: Vec<Oid>, pub parent: Option<Oid>, pub sibling: Option<Oid> }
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

pub struct R { pub a: Vec<[u8; 0x288]>, pub q: Q, pub t: [u64; 4] }
pub enum Q { D(std::collections::VecDeque<(u64, u64, u64, Vec<u64>)>), M(std::collections::BTreeMap<u64, Vec<u64>>) }


#[inline(never)]
pub fn inner(a: u64, t: Placed, o: Option<u64>, c: u64, d: u64) -> Result<R, E> {
    black_box((&t, o, c, d));
    if black_box(a) == 0 { Err(E::A(String::new())) } else { Ok(core::hint::black_box(None::<R>).unwrap()) }
}

#[inline(never)]
#[unsafe(no_mangle)]
pub fn wrapper(s: Placed, a: u64, c: u64, d: u64) -> Option<R> {
    let p = s.clone();
    conv(inner(a, p, None, c, d))
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Placed>() == 0xe0);
    assert!(offset_of!(Placed, user) == 0xc8);
    assert!(offset_of!(Placed, flag) == 0xdc);
    assert!(size_of::<R>() == 0x58);
};

fn main() {
    black_box(wrapper as *const ());
    black_box(inner as *const ());
}

impl Clone for Placed {
    fn clone(&self) -> Self { Placed { trigger: self.trigger.clone(), core: self.core.clone(), user: self.user.clone(), flag: self.flag.clone() } }
}

/// Result conversion kept out of the MIR inliner (no inline attribute); LLVM inlines it later.
pub fn conv(r: Result<R, E>) -> Option<R> { r.ok() }

/// Insert error stand-in: one string-carrying variant and 27 unit variants (niche values 0..0x1a in the
/// string capacity), the shape node 115 0x23f649a drops as Option<E> (None = 0x800000000000001b).
pub enum E { A(String), V0, V1, V2, V3, V4, V5, V6, V7, V8, V9, V10, V11, V12, V13, V14, V15, V16, V17, V18, V19, V20, V21, V22, V23, V24, V25, V26 }
