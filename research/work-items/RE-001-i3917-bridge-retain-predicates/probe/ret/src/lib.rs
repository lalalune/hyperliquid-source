//! RE-001 #3917 probe (MIT): the hybrid map L1Map and the retain calls whose VecDeque and BTreeMap arms are
//! compared with #115. Type, field and function names are inferred; only layouts and code are evidence.
use chrono::NaiveDateTime;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub type Address = [u8; 20];

/// 32 bytes: a VecDeque, or a BTreeMap in the capacity niche.
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    fn shrink(&mut self) {
        if let L1Map::Large(m) = self && m.len() < 32 {
            *self = L1Map::Small(std::mem::take(m).into_iter().collect());
        }
    }
    pub fn retain<F: FnMut(&K, &mut V) -> bool>(&mut self, mut f: F) {
        match self {
            L1Map::Small(v) => {
                v.retain_mut(|(k, t)| f(k, t));
                self.shrink();
            }
            L1Map::Large(m) => {
                m.retain(f);
                self.shrink();
            }
        }
    }
}

/// Process arguments, read once. The callers keep only the initialisation check. The static is private to a
/// module of the crate that holds the closures: from another crate it would be reached through the GOT, and
/// with the check written inside the closure the deque fields are not kept in registers.
mod args {
    unsafe extern "Rust" {
        fn init_args() -> [u64; 3];
    }
    static ARGS: std::sync::LazyLock<[u64; 3]> = std::sync::LazyLock::new(|| unsafe { init_args() });
    pub fn touch() {
        std::sync::LazyLock::force(&ARGS);
    }
}

pub struct Inner {
    pub name: String,
    pub rest: [u64; 24],
}

/// 88-byte value whose drop glue stays out of line.
pub struct Row88 {
    pub by_id: BTreeMap<u64, String>,
    pub list: Vec<u64>,
    pub inner: L1Map<u64, Inner>,
    pub n: u64,
}

#[unsafe(no_mangle)]
pub fn drop_listed_rows(m: &mut L1Map<Address, Row88>, set: &BTreeSet<Address>) {
    m.retain(|k, _| !set.contains(k));
}

#[unsafe(no_mangle)]
pub fn keep_listed_users(m: &mut L1Map<Address, [u64; 4]>, set: &BTreeSet<Address>) {
    m.retain(|k, _| set.contains(k));
}

#[unsafe(no_mangle)]
pub fn drop_listed_users(m: &mut L1Map<Address, [u64; 4]>, set: &BTreeSet<Address>) {
    m.retain(|k, _| !set.contains(k));
}

#[repr(C)]
pub struct Counter {
    pub amount: u64,
    pub open: u32,
    pub other: u64,
}

#[unsafe(no_mangle)]
pub fn reset_amounts(m: &mut L1Map<[u64; 3], Counter>) {
    m.retain(|_, v| {
        v.amount = 0;
        v.open != 0
    });
}

/// BTreeSet::insert, kept as one out-of-line call.
#[inline(never)]
fn insert(s: &mut BTreeSet<Address>, k: Address) -> bool {
    s.insert(k)
}

#[unsafe(no_mangle)]
pub fn expire_into_set(m: &mut L1Map<Address, NaiveDateTime>, cutoff: &NaiveDateTime, gone: &mut BTreeSet<Address>) {
    m.retain(|k, t| {
        let user = *k;
        if *t < *cutoff {
            insert(gone, user);
            false
        } else {
            true
        }
    });
}

#[unsafe(no_mangle)]
pub fn drop_listed_ids(m: &mut L1Map<u64, [u64; 2]>, set: &BTreeSet<u64>) {
    m.retain(|k, _| !set.contains(k));
}

/// Stand-in body for 0x448b970: only its signature is evidence.
#[inline(never)]
fn is_default(v: &[u64; 8], user: Address, asset: u64, ctx: &u64) -> bool {
    v[2] == 0 && v[6] == 0 && user[0] as u64 == asset && *ctx == v[1]
}

#[unsafe(no_mangle)]
pub fn drop_default_entries(m: &mut L1Map<u64, [u64; 8]>, user: &Address, ctx: &u64) {
    m.retain(|k, v| !is_default(v, *user, *k, ctx));
}

#[unsafe(no_mangle)]
pub fn drop_listed_by_value(m: &mut L1Map<Address, [u64; 2]>, set: &BTreeSet<Address>) {
    let keep = |user: Address| !set.contains(&user);
    m.retain(|k, _| keep(*k));
}

#[unsafe(no_mangle)]
pub fn expire_at(m: &mut L1Map<Address, NaiveDateTime>, cutoff: &NaiveDateTime) {
    m.retain(|_, t| {
        if *cutoff >= *t {
            args::touch();
            false
        } else {
            true
        }
    });
}

#[unsafe(no_mangle)]
pub fn expire_after_300s(m: &mut L1Map<Address, NaiveDateTime>, now: &NaiveDateTime) {
    m.retain(|_, t| {
        if *now >= support::add_seconds(t, 300.0) {
            args::touch();
            false
        } else {
            true
        }
    });
}
