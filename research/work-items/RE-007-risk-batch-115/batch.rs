// SPDX-License-Identifier: MIT
//! Linux x86-64 #115 oracle batch probe, 0x38bb870..0x38bbd6c.
//! Adapts the MIT RE-007-risk-oracle-batch probe. Only the observed fields
//! of the receiver and request are modeled. Never link to the captured node.

#[cfg(any(test, nominal_set))]
use std::collections::BTreeSet;
use std::collections::{BTreeMap, VecDeque};
use std::mem::{offset_of, size_of};

#[derive(Debug, PartialOrd, Ord, PartialEq, Eq, Copy, Clone)]
pub enum Special {
    UsdtUsdcPx,
    NativePx,
}

#[derive(Debug, PartialOrd, Ord, PartialEq, Eq, Copy, Clone)]
pub enum OracleKind {
    Spot,
    Mark,
    ExternalPerp,
}

#[derive(Debug, PartialOrd, Ord, PartialEq, Eq, Copy, Clone)]
pub enum Key {
    Special(Special),
    Perp(usize, OracleKind),
}

pub enum Map<K, V> {
    Small(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Slot {
    price: u64,
    daily: u64,
    stamp: [u32; 3],
}

#[repr(C)]
pub struct Oracle {
    prices: Vec<[Slot; 3]>,
    reference: [u64; 35],
    overrides: Map<usize, u64>,
}

pub struct Meta {
    _opaque: [u64; 12],
}
pub type Inputs = [Vec<(usize, u64)>; 3];

// The returned ordered keys have zero-sized payloads. Compile both public
// collection spellings to check what the caller's bytes actually constrain.
#[cfg(nominal_set)]
pub type Held = BTreeSet<Key>;
#[cfg(not(nominal_set))]
pub type Held = BTreeMap<Key, ()>;

// Use Option for the staged key and metadata so the scratch request starts
// fully initialized. Both are always present at evaluation. The only optional
// quantity observed here is the signed product at +0.
#[repr(C)]
#[derive(Default)]
pub struct Request<'a> {
    product: Option<i64>,
    key: Option<Key>,
    prior: u64,
    meta: Option<&'a Meta>,
    incoming: u64,
    stamp: [u32; 3],
    flag: u8,
}

// Reconstruct the diagnostic argument as a typed object. These file and
// coordinate values come from #115 .data.rel.ro and its string referent.
#[repr(C)]
pub struct Site {
    file: &'static str,
    line: u32,
    column: u32,
}

const ALERT_SITE: Site = Site {
    file: "l1/src/clearinghouse/oracle/oracle.rs",
    line: 335,
    column: 25,
};

const _: () = {
    assert!(size_of::<Slot>() == 32 && size_of::<Inputs>() == 72);
    assert!(offset_of!(Oracle, reference) == 24);
    assert!(offset_of!(Oracle, overrides) == 0x130);
    assert!(size_of::<Held>() == 24 && size_of::<Site>() == 24);
    assert!(size_of::<Request>() == 72);
    assert!(offset_of!(Request, product) == 0);
    assert!(offset_of!(Request, key) == 16);
    assert!(offset_of!(Request, prior) == 32);
    assert!(offset_of!(Request, meta) == 40);
    assert!(offset_of!(Request, incoming) == 48);
    assert!(offset_of!(Request, stamp) == 56);
    assert!(offset_of!(Request, flag) == 68);
};

mod stream {
    use super::{Inputs, OracleKind};

    pub fn inputs(rows: &Inputs) -> impl Iterator<Item = (OracleKind, usize, u64)> + '_ {
        use OracleKind::*;
        [Spot, Mark, ExternalPerp]
            .into_iter()
            .zip(rows)
            .flat_map(|(kind, prices)| prices.iter().map(move |&(idx, px)| (kind, idx, px)))
    }
}

#[cfg(not(test))]
extern "Rust" {
    fn external_evaluate(state: &mut [u64; 35], request: &Request) -> Option<(bool, u8)>;
    fn alert(code: u8, site: &Site);
}

// The direct call is an ABI boundary. No implementation of the policy
// evaluator is inferred from the call alone.
#[inline(never)]
unsafe fn evaluate(state: &mut [u64; 35], request: &Request) -> Option<(bool, u8)> {
    unsafe { external_evaluate(state, request) }
}

#[inline]
fn scaled_mark(mark: u64, i: usize, scale: &[i64]) -> Option<i64> {
    i64::try_from(mark).ok()?.checked_mul(*scale.get(i)?)
}

/// # Safety
/// Requires matching Rust ABI implementations of the two external functions.
/// Only the test implementation supplies and executes these calls.
#[no_mangle]
pub unsafe fn batch(
    o: &mut Oracle,
    now: &[u32; 3],
    flag: u8,
    rows: &Inputs,
    meta: &Meta,
    scale: Vec<i64>,
) -> Held {
    let mut set = Held::new();
    let mut code = 12;
    for (kind, idx, px) in stream::inputs(rows) {
        if kind == OracleKind::Mark
            && match &o.overrides {
                Map::Small(v) => v.binary_search_by(|(k, _)| k.cmp(&idx)).is_ok(),
                Map::Tree(m) => m.contains_key(&idx),
            }
        {
            continue;
        }
        let i = idx % 10000;
        let Some(row) = o.prices.get(i) else { continue };
        let prior = match kind as usize {
            0 => row[0].price,
            2 => row[2].price,
            _ => row[1].price,
        };
        let scaled = scaled_mark(row[1].price, i, &scale);
        let response = {
            let mut out = Request {
                stamp: *now,
                flag,
                ..Request::default()
            };
            out.key = Some(Key::Perp(idx, kind));
            out.incoming = px;
            out.prior = prior;
            out.product = scaled;
            out.meta = Some(meta);
            unsafe { evaluate(&mut o.reference, &out) }
        };
        let Some((active, status)) = response else {
            continue;
        };
        if active {
            #[cfg(nominal_set)]
            set.insert(Key::Perp(idx, kind));
            #[cfg(not(nominal_set))]
            set.insert(Key::Perp(idx, kind), ());
        }
        if status != 12 {
            code = status;
        }
    }
    if code != 12 {
        unsafe { alert(code, &ALERT_SITE) };
    }
    set
}

#[cfg(not(test))]
fn main() {
    // Retain the vacant entry as an independently callable function so its
    // returned entry is materialized even though this caller ignores it.
    #[cfg(not(nominal_set))]
    std::hint::black_box(
        std::collections::btree_map::VacantEntry::<Key, ()>::insert_entry as *const (),
    );
    std::hint::black_box(batch as *const ());
    std::hint::black_box(evaluate as *const ());
}

#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(test)]
mod controls;
#[cfg(test)]
use controls::{alert, external_evaluate};
