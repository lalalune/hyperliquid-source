//! Check of a new raw EVM transaction against the transactions that are pending for the same sender.
#![allow(dead_code)]
use chrono::NaiveDateTime;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box as b;
use std::mem::{MaybeUninit, offset_of, size_of};
use std::sync::OnceLock;

type Address = [u8; 20];
type Hash = [u8; 32];

/// Sorted map of the node: a ring while it is small, a tree afterwards.
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

/// The parts of one signed transaction kind that the check reads: `tip` is empty for kinds without a priority fee.
#[repr(C)]
pub struct Body<const P: usize, const T: usize, const Q: usize, const R: usize> {
    prefix: [u64; P],
    fee: u128,
    tip: [u128; T],
    middle: [u64; Q],
    nonce: u64,
    suffix: [u64; R],
    hash: OnceLock<Hash>,
}
pub enum Tx {
    Legacy(Body<6, 0, 4, 14>),
    Access(Body<8, 0, 1, 17>),
    Dynamic(Body<8, 1, 1, 17>),
    Blob(Body<8, 1, 3, 19>),
    Auth(Body<8, 1, 1, 19>),
}
macro_rules! field {
    ($tx:expr, $name:ident) => {
        match $tx {
            Tx::Legacy(x) => x.$name,
            Tx::Access(x) => x.$name,
            Tx::Dynamic(x) => x.$name,
            Tx::Blob(x) => x.$name,
            Tx::Auth(x) => x.$name,
        }
    };
}
impl Tx {
    fn tip(&self) -> Option<u128> {
        match self {
            Tx::Legacy(_) | Tx::Access(_) => None,
            Tx::Dynamic(x) => Some(x.tip[0]),
            Tx::Blob(x) => Some(x.tip[0]),
            Tx::Auth(x) => Some(x.tip[0]),
        }
    }
    /// Stand-in for the cached transaction hash (0x3ef3bd0); only its call is part of the comparison.
    #[inline(never)]
    fn hash(&self) -> &Hash {
        let cell = match self {
            Tx::Legacy(x) => &x.hash,
            Tx::Access(x) => &x.hash,
            Tx::Dynamic(x) => &x.hash,
            Tx::Blob(x) => &x.hash,
            Tx::Auth(x) => &x.hash,
        };
        cell.get().expect("transaction hash")
    }
    /// A replacement has to pay 10% more on both fees. A missing or zero priority fee on either side is not compared.
    fn underpriced(&self, new: &Tx) -> bool {
        let Some(fee) = field!(self, fee).checked_mul(110) else { return true };
        let least = fee / 100;
        if field!(new, fee) < least {
            return true;
        }
        let old_tip = self.tip().unwrap_or_default();
        let new_tip = new.tip().unwrap_or_default();
        if old_tip != 0 && new_tip != 0 && !enough(old_tip, new_tip) {
            return true;
        }
        false
    }
}
fn enough(old: u128, new: u128) -> bool {
    old.checked_mul(110).is_some_and(|v| new >= v / 100)
}

#[repr(C)]
pub struct Pending(NaiveDateTime, Tx);
pub type Map = L1Map<Address, Vec<Pending>>;

#[inline(never)]
fn position(rows: &VecDeque<(Address, Vec<Pending>)>, key: &Address) -> Result<usize, usize> {
    rows.binary_search_by(|(k, _)| k.cmp(key))
}

/// The action reply of the node, reduced to its tag and the code of a rejection.
#[repr(C, align(16))]
pub struct Reply {
    tag: u8,
    extra: [MaybeUninit<u8>; 15],
    code: MaybeUninit<u64>,
    rest: [MaybeUninit<u8>; 72],
}
fn rejected(code: u64) -> Reply {
    Reply { tag: 3, extra: [MaybeUninit::uninit(); 15], code: MaybeUninit::new(code), rest: [MaybeUninit::uninit(); 72] }
}
fn accepted() -> Reply {
    Reply { tag: 37, extra: [MaybeUninit::uninit(); 15], code: MaybeUninit::uninit(), rest: [MaybeUninit::uninit(); 72] }
}

/// A pending transaction counts for one day.
fn expired(then: &NaiveDateTime, now: &NaiveDateTime) -> bool {
    !(support::add_seconds(&{ *then }, 86400.) > *now)
}

#[inline(never)]
pub fn check_pending(map: &Map, now: &NaiveDateTime, sender: &Address, tx: &Tx) -> Reply {
    let pending = match map {
        L1Map::Small(rows) => position(rows, sender).ok().and_then(|i| rows.get(i)).map(|row| &row.1),
        L1Map::Large(tree) => tree.get(sender),
    };
    let Some(pending) = pending else { return accepted() };
    for Pending(then, other) in pending {
        if expired(then, now) {
            continue;
        }
        if other.hash() == tx.hash() {
            return rejected(38);
        }
        if field!(other, nonce) == field!(tx, nonce) && other.underpriced(tx) {
            return rejected(42);
        }
    }
    accepted()
}

const _: () = {
    assert!(size_of::<Reply>() == 96 && offset_of!(Reply, code) == 16);
    assert!(size_of::<Tx>() == 336 && size_of::<Pending>() == 352 && offset_of!(Pending, 1) == 16);
};

fn main() {
    b(check_pending as *const ());
}
