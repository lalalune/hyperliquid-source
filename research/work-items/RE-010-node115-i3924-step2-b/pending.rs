#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use chrono::NaiveDateTime as Time;
use std::collections::VecDeque;
use std::sync::OnceLock;
type Address = [u8; 20];
type Id = [u8; 32];

#[repr(C)]
// Field projection only. The prefix and suffix words carry no meaning here.
pub struct Body<const P: usize, const T: usize, const Q: usize, const R: usize> {
    prefix: [u64; P],
    fee: u128,
    tip: [u128; T],
    mid: [u64; Q],
    nonce: u64,
    suffix: [u64; R],
    id: OnceLock<Id>,
}
pub enum Tx {
    Legacy(Body<6, 0, 4, 14>),
    Access(Body<8, 0, 1, 17>),
    Dynamic(Body<8, 1, 1, 17>),
    Blob(Body<8, 1, 3, 19>),
    Auth(Body<8, 1, 1, 19>),
}
macro_rules! select {
    ($t:expr, $field:ident) => {
        match $t {
            Tx::Legacy(x) => x.$field,
            Tx::Access(x) => x.$field,
            Tx::Dynamic(x) => x.$field,
            Tx::Blob(x) => x.$field,
            Tx::Auth(x) => x.$field,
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
    #[inline(never)]
    // Only initialized cache cells are admitted to this probe.
    fn identity(&self) -> &Id {
        let cell = match self {
            Tx::Legacy(x) => &x.id,
            Tx::Access(x) => &x.id,
            Tx::Dynamic(x) => &x.id,
            Tx::Blob(x) => &x.id,
            Tx::Auth(x) => &x.id,
        };
        cell.get().expect("precomputed identifier")
    }
}
#[repr(C)]
pub struct Item(Time, Tx);
pub type Map = l1_map::L1Map<Address, Vec<Item>>;
#[inline(never)]
// The adjacent comparison at 0x4210e00 also calls this operation out of line.
fn position(rows: &VecDeque<(Address, Vec<Item>)>, key: &Address) -> Result<usize, usize> {
    rows.binary_search_by(|(k, _)| k.cmp(key))
}
#[repr(C, align(16))]
// Only offset 0 and the error word at +16 are defined.
pub struct Verdict {
    tag: u8,
    extra: [std::mem::MaybeUninit<u8>; 15],
    code: std::mem::MaybeUninit<u64>,
    rest: [std::mem::MaybeUninit<u8>; 72],
}
fn error(code: u64) -> Verdict {
    Verdict {
        tag: 3,
        extra: [std::mem::MaybeUninit::uninit(); 15],
        code: std::mem::MaybeUninit::new(code),
        rest: [std::mem::MaybeUninit::uninit(); 72],
    }
}
fn success() -> Verdict {
    Verdict {
        tag: 37,
        extra: [std::mem::MaybeUninit::uninit(); 15],
        code: std::mem::MaybeUninit::uninit(),
        rest: [std::mem::MaybeUninit::uninit(); 72],
    }
}
fn enough(old: u128, new: u128) -> bool {
    old.checked_mul(110).is_some_and(|v| new >= v / 100)
}
#[unsafe(no_mangle)]
pub fn check(map: &Map, now: &Time, owner: &Address, tx: &Tx) -> Verdict {
    let batch = match map {
        l1_map::L1Map::Small(rows) => position(rows, owner)
            .ok()
            .and_then(|i| rows.get(i))
            .map(|row| &row.1),
        l1_map::L1Map::Large(tree) => tree.get(owner),
    };
    if let Some(items) = batch {
        for Item(then, other) in items {
            if !(support::add_seconds(&{ *then }, 86400.) > *now) {
                continue;
            }
            if other.identity() == tx.identity() {
                return error(38);
            }
            if select!(other, nonce) == select!(tx, nonce) {
                // Reading both prices before checking overflow is a codegen control.
                #[cfg(eager)]
                if !enough(select!(other, fee), select!(tx, fee)) {
                    return error(42);
                }
                #[cfg(not(eager))]
                {
                    let Some(x) = select!(other, fee).checked_mul(110) else {
                        return error(42);
                    };
                    let min = x / 100;
                    if select!(tx, fee) < min {
                        return error(42);
                    }
                }
                let a = other.tip().unwrap_or_default();
                let b = tx.tip().unwrap_or_default();
                if a != 0 && b != 0 && !enough(a, b) {
                    return error(42);
                }
            }
        }
    }
    success()
}
const _: () = {
    assert!(size_of::<Verdict>() == 96);
    assert!(std::mem::offset_of!(Verdict, code) == 16);
    assert!(std::mem::offset_of!(Item, 1) == 16);
    assert!(size_of::<Tx>() == 336);
    assert!(size_of::<Item>() == 352);
};
#[cfg(exercise)]
include!("cases.rs");
