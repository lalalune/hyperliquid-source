//! RE-010 #3924, Linux x86-64 node 115. Central HIP-3 deploy adapter.
//! Names are local. The action layout adapts the MIT #3912 action-trait probe.
//! The gate and reply layout adapt RE-010-node115-class-gated-wrappers.
#![allow(dead_code, improper_ctypes)]
use std::collections::{BTreeMap, VecDeque};

#[cfg(not(fixtures))]
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type User = [u8; 20];
type Reply = Result<Resp, Error>;
#[repr(u8)]
pub enum Resp {
    Other([u128; 7]),
    Done = 0xe,
}
#[repr(u16)]
pub enum Error {
    Other([u128; 6]),
    Class = 0x185,
    Last = 0x1a1,
}
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, PartialOrd)]
pub enum Class {
    A,
    B,
    C,
    D,
    E,
}
#[repr(C)]
pub struct State {
    head: [u64; 0x7b8 / 8],
    portfolio: bool,
    unified: bool,
}
#[repr(C)]
pub struct Account {
    head: [u32; 15],
    class: Class,
}
// Call boundaries. Tests only supply local, deterministic implementations.
// raw_error is the nonzero-alignment path through the same allocation error
// helper that Vec::clone and String::clone reach on a failed allocation.
#[cfg(not(fixtures))]
unsafe extern "Rust" {
    safe fn raw_error(layout: std::alloc::Layout) -> !;
    safe fn account_lookup(s: &State, u: User) -> &Account;
    safe fn handle_deploy(s: &mut State, u: &User, v: Action) -> Reply;
}
#[inline(never)]
fn account(s: &State, u: User) -> &Account {
    account_lookup(s, u)
}
#[inline(never)]
fn dispatch(s: &mut State, u: &User, v: Action) -> Reply {
    handle_deploy(s, u, v)
}
#[inline(always)]
fn gate(s: &State, u: User) -> Result<(), Error> {
    let c = account(s, u).class;
    let enabled = if c == Class::E {
        s.portfolio
    } else {
        s.unified || c < Class::D
    };
    if enabled {
        Ok(())
    } else {
        Err(Error::Class)
    }
}
#[cfg_attr(fixtures, derive(Debug, PartialEq, Eq))]
#[derive(Clone)]
pub enum MarginMode {
    Normal,
    NoCross,
    StrictIsolated,
}
#[cfg_attr(fixtures, derive(Debug, PartialEq, Eq))]
#[derive(Clone)]
pub enum Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
// The in-memory map uses a ring or BTreeMap.
type Prices = Record<Map<String, String>>;
#[cfg_attr(fixtures, derive(Debug, PartialEq, Eq))]
#[derive(Clone)]
pub struct Schema<T = Text> {
    full_name: Record<T>,
    collateral_token: Input<u64>,
    oracle_updater: Option<User>,
    is_star: bool,
}
#[cfg_attr(fixtures, derive(Debug, PartialEq, Eq))]
#[derive(Clone)]
pub struct Register<M> {
    coin: Text,
    sz_decimals: u8,
    oracle_px: Price,
    margin_table_id: u32,
    mode: M,
}
#[cfg_attr(fixtures, derive(Debug, PartialEq, Eq))]
#[derive(Clone)]
pub struct Fee {
    scale: Text,
    growth_mode: bool,
}
#[cfg_attr(fixtures, derive(Debug, PartialEq, Eq))]
#[derive(Clone)]
pub enum StarVariant {
    ModifyApproval,
    ModifyBackstopLiquidatorApproval,
    SetReduceOnly,
    Cancel,
    CancelAll,
    Order,
    SendAsset,
    SetOracle,
}
#[cfg_attr(fixtures, derive(Debug, PartialEq, Eq))]
#[derive(Clone)]
pub enum Delegate {
    RegisterAsset,
    SetOracle,
    InsertMarginTable,
    SetFeeRecipient,
    HaltTrading,
    SetMarginTableIds,
    SetOpenInterestCaps,
    SetFundingMultipliers,
    SetMarginModes,
    SetDeployerFees,
    SetFundingInterestRates,
    DisableDex,
    SetPerpAnnotation,
    MigrateDexQuoteToken,
    SetFundingClamps,
    Star(StarVariant),
}
#[cfg_attr(fixtures, derive(Debug, PartialEq, Eq))]
#[derive(Clone)]
pub struct Sub {
    meta: (bool, Delegate),
    addr: User,
}
#[cfg_attr(fixtures, derive(Debug, PartialEq, Eq))]
#[derive(Clone)]
pub struct Tier {
    lower: u64,
    leverage: u8,
}
#[cfg_attr(fixtures, derive(Debug, PartialEq, Eq))]
#[derive(Clone)]
pub struct Cancel {
    a: u32,
    o: u64,
}
#[cfg_attr(fixtures, derive(Debug, PartialEq, Eq))]
#[derive(Clone)]
pub struct CancelAction {
    cancels: Vec<Cancel>,
    f: bool,
}
// Copy-width groups observed at 0x23224f0, including the untouched final pad.
// RE-010-node115-hip3-vec-clone established the matching row specialization.
#[repr(C)]
#[cfg_attr(fixtures, derive(Debug, PartialEq, Eq))]
#[derive(Clone)]
pub struct Order {
    prefix: [u64; 2],
    words: (u32, u32, u32, u32),
    index: u32,
    block: ([u8; 16], u8),
    tail: (u8, u8),
}
#[cfg_attr(fixtures, derive(Debug, PartialEq, Eq))]
#[derive(Clone)]
pub enum Grouping {
    Na,
    Normal,
    Position,
    Rate(u32),
}
#[cfg_attr(fixtures, derive(Debug, PartialEq, Eq))]
#[derive(Clone)]
pub struct SubBuilder {
    b: User,
    s: u64,
}
#[cfg_attr(fixtures, derive(Debug, PartialEq, Eq))]
#[derive(Clone)]
pub struct Builder {
    b: User,
    f: u64,
    s: Vec<SubBuilder>,
}
#[cfg_attr(fixtures, derive(Debug, PartialEq, Eq))]
#[derive(Clone)]
pub struct OrderAction {
    orders: Vec<Order>,
    grouping: Grouping,
    builder: Option<Builder>,
}
#[cfg_attr(fixtures, derive(Debug, PartialEq, Eq))]
#[derive(Clone)]
pub enum Proxy {
    ModifyApproval(bool),
    ModifyBackstopLiquidatorApproval(bool),
    SetReduceOnly(bool),
    Cancel(CancelAction),
    CancelAll {
        assets: Option<Vec<u32>>,
    },
    Order(OrderAction),
    SendAsset {
        destination: User,
        amount: Input<String>,
    },
}
#[cfg_attr(fixtures, derive(Debug, PartialEq, Eq))]
#[derive(Clone)]
pub enum Star {
    Proxy(User, Proxy),
    SetOracle { oracle_pxs: Prices },
}
#[cfg_attr(fixtures, derive(Debug, PartialEq, Eq))]
#[derive(Clone)]
pub enum Action {
    RegisterAsset {
        max_gas: Option<u64>,
        asset_request: Register<bool>,
        dex: Text,
        schema: Option<Schema<String>>,
    },
    RegisterAsset2 {
        max_gas: Option<u64>,
        asset_request: Register<MarginMode>,
        dex: Text,
        schema: Option<Schema<String>>,
    },
    SetOracle {
        dex: Text,
        oracle_pxs: Prices,
        mark_pxs: Record<Vec<Prices>>,
        external_perp_pxs: Prices,
    },
    HaltTrading {
        coin: Text,
        is_halted: bool,
    },
    InsertMarginTable {
        dex: Text,
        margin_table: (Text, Tiers),
    },
    SetFeeRecipient {
        dex: Text,
        fee_recipient: User,
    },
    SetMarginTableIds(Map<String, u32>),
    SetOpenInterestCaps(Map<String, u64>),
    SetFundingMultipliers(Prices),
    SetFundingInterestRates(Prices),
    SetFundingClamps(Prices),
    SetSubDeployers {
        dex: Text,
        sub_deployers: Rows<Sub>,
    },
    SetMarginModes(Map<String, MarginMode>),
    SetDeployerFees(Map<String, Fee>),
    DisableDex(Text),
    SetPerpAnnotation {
        coin: Text,
        category: Text,
        description: Text,
        display_name: Input<Option<String>>,
        keywords: List<String>,
    },
    MigrateDexQuoteToken {
        dex: Text,
        new_dex: Text,
        schema: Schema<FullName>,
    },
    Star {
        dex: Text,
        operation: Star,
    },
}
#[inline(never)]
#[no_mangle]
pub fn deploy(v: &Action, u: &User, s: &mut State) -> Reply {
    gate(s, *u)?;
    dispatch(s, u, v.clone())
}
#[cfg(not(fixtures))]
fn main() {
    std::hint::black_box((deploy as *const (), margin as *const ()));
}
// Keep the margin tuple comparison callable even without the fixture main.
// This reachability also avoids an extra four bytes of trailing CFA padding.
#[no_mangle]
#[inline(never)]
pub fn margin(t: &(Text, Tiers)) -> (Text, Tiers) {
    t.clone()
}
#[cfg(fixtures)]
include!("fixtures.rs");

#[cfg_attr(fixtures, derive(Debug, PartialEq, Eq))]
pub struct Text(String);
impl Clone for Text {
    #[inline(always)]
    fn clone(&self) -> Self {
        Self(self.0[..self.0.len()].to_owned())
    }
}

// Use the valid full-slice bound for the 22-byte records.
#[cfg_attr(fixtures, derive(Debug, PartialEq, Eq))]
pub struct Rows<T>(Vec<T>);
impl<T: Clone> Clone for Rows<T> {
    #[inline(always)]
    fn clone(&self) -> Self {
        let _ = &self.0[..self.0.len()];
        Self(self.0.clone())
    }
}

#[cfg_attr(fixtures, derive(Debug, PartialEq, Eq))]
#[derive(Clone)]
pub struct Input<T>(T);
#[cfg_attr(fixtures, derive(Debug, PartialEq, Eq))]
#[derive(Clone)]
pub struct List<T>(Vec<T>);
#[cfg_attr(fixtures, derive(Debug, PartialEq, Eq))]
#[derive(Clone)]
pub struct Record<T>(Input<T>);

mod full {
    #[cfg_attr(fixtures, derive(Debug, PartialEq, Eq))]
    pub struct FullName(pub String);
    impl Clone for FullName {
        fn clone(&self) -> Self {
            Self(self.0[..self.0.len()].to_owned())
        }
    }
}
use full::*;

#[cfg_attr(fixtures, derive(Debug, PartialEq, Eq))]
pub struct Price(String);
impl Clone for Price {
    #[inline]
    fn clone(&self) -> Self {
        let v = &self.0[..self.0.len()];
        let mut out = String::with_capacity(v.len());
        out.push_str(v);
        Self(out)
    }
}

// An ordinary Vec::clone is retained as the comparison control. Its code
// uses a byte endpoint for both tests in the tier loop instead of counting
// down the second one. The normal path uses the source allocation layout.
#[cfg_attr(fixtures, derive(Debug, PartialEq, Eq))]
pub struct Tiers(Vec<Tier>);
#[cfg(counter)]
impl Clone for Tiers {
    #[inline(always)]
    fn clone(&self) -> Self {
        let _ = &self.0[..self.0.len()];
        Self(self.0.clone())
    }
}

#[cfg(not(counter))]
impl Clone for Tiers {
    #[inline]
    fn clone(&self) -> Self {
        use std::alloc::{alloc, Layout};
        let rows = self.0.as_slice();
        let len = rows.len();
        if len == 0 {
            return Self(Vec::new());
        }
        let layout = Layout::for_value(rows);
        // SAFETY: the nonempty slice has a valid nonzero Layout. Tier is
        // 16 bytes with alignment 8. Both allocations use the global allocator.
        let ptr = unsafe { alloc(layout) };
        if ptr.is_null() {
            raw_error(layout);
        }
        // SAFETY: ptr is a fresh allocation for precisely len Tier values.
        // The initial length is zero, so none of its bytes are read yet.
        let mut v = unsafe { Vec::from_raw_parts(ptr.cast::<Tier>(), 0, len) };
        let slots = v.spare_capacity_mut();
        for (i, x) in rows.iter().enumerate().take(slots.len()) {
            slots[i].write(x.clone());
        }
        // SAFETY: capacity and source length are both len. Every slot
        // was initialized exactly once. Tier contains only scalar fields.
        unsafe { v.set_len(len) };
        Self(v)
    }
}

const _: () = {
    use std::mem::{align_of, offset_of};
    assert!(size_of::<Action>() == 160 && align_of::<Action>() == 8);
    assert!(size_of::<Reply>() == 128 && align_of::<Reply>() == 16);
    assert!(offset_of!(State, portfolio) == 0x7b8 && offset_of!(State, unified) == 0x7b9);
    assert!(offset_of!(Account, class) == 0x3c);
    assert!(size_of::<Sub>() == 22 && offset_of!(Sub, addr) == 2);
    assert!(size_of::<Tier>() == 16 && align_of::<Tier>() == 8 && offset_of!(Tier, leverage) == 8);
    assert!(
        size_of::<Order>() == 56 && offset_of!(Order, block) == 36 && offset_of!(Order, tail) == 53
    );
    assert!(size_of::<Proxy>() == 88 && size_of::<Star>() == 112 && size_of::<Prices>() == 32);
};
