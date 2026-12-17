#![forbid(unsafe_code)]
#![allow(dead_code)]

mod common;

use common::{L1Map, MAX_ACTION_COLLECTION_LEN, Outcome};
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

/// 48-byte entry value with an `Option<String>` niche field at `+0x10` (56-byte `(u64, VOptStr)`).
#[repr(C)]
pub struct VOptStr {
    pub a: u64,
    pub b: u64,
    pub label: Option<String>,
    pub c: u64,
}

#[inline(never)]
pub fn guard_set_u64(m: BTreeSet<u64>) -> Outcome<BTreeSet<u64>> {
    if m.len() > MAX_ACTION_COLLECTION_LEN {
        Outcome::TooManyElements
    } else {
        Outcome::Ok(m)
    }
}

#[inline(never)]
pub fn guard_vec_u64(v: Vec<u64>) -> Outcome<Vec<u64>> {
    if v.len() > MAX_ACTION_COLLECTION_LEN {
        Outcome::TooManyElements
    } else {
        Outcome::Ok(v)
    }
}

#[inline(never)]
pub fn guard_l1_str_u64(m: L1Map<String, u64>) -> Outcome<L1Map<String, u64>> {
    if m.len() > MAX_ACTION_COLLECTION_LEN {
        Outcome::TooManyElements
    } else {
        Outcome::Ok(m)
    }
}

#[inline(never)]
pub fn guard_l1_str_pair(m: L1Map<String, (u64, u64)>) -> Outcome<L1Map<String, (u64, u64)>> {
    if m.len() > MAX_ACTION_COLLECTION_LEN {
        Outcome::TooManyElements
    } else {
        Outcome::Ok(m)
    }
}

#[inline(never)]
pub fn guard_l1_addr20_u8(m: L1Map<[u8; 20], u8>) -> Outcome<L1Map<[u8; 20], u8>> {
    if m.len() > MAX_ACTION_COLLECTION_LEN {
        Outcome::TooManyElements
    } else {
        Outcome::Ok(m)
    }
}

#[inline(never)]
pub fn guard_l1_hash32_u8(m: L1Map<[u8; 32], u8>) -> Outcome<L1Map<[u8; 32], u8>> {
    if m.len() > MAX_ACTION_COLLECTION_LEN {
        Outcome::TooManyElements
    } else {
        Outcome::Ok(m)
    }
}

#[inline(never)]
pub fn guard_l1_u64_optstr(m: L1Map<u64, VOptStr>) -> Outcome<L1Map<u64, VOptStr>> {
    if m.len() > MAX_ACTION_COLLECTION_LEN {
        Outcome::TooManyElements
    } else {
        Outcome::Ok(m)
    }
}

/// Second callers keeping `BTreeMap` / `BTreeSet` `Dying::next` out-of-line under ThinLTO.
#[inline(never)]
pub fn peer_bt_into<K, V>(m: BTreeMap<K, V>) -> Option<(K, V)> {
    m.into_iter().next()
}

#[inline(never)]
pub fn peer_set_into<K>(m: BTreeSet<K>) -> Option<K> {
    m.into_iter().next()
}

fn main() {
    black_box(guard_set_u64 as fn(BTreeSet<u64>) -> Outcome<BTreeSet<u64>>);
    black_box(peer_set_into::<u64> as fn(BTreeSet<u64>) -> Option<u64>);

    black_box(guard_vec_u64 as fn(Vec<u64>) -> Outcome<Vec<u64>>);

    black_box(guard_l1_str_u64 as fn(L1Map<String, u64>) -> Outcome<L1Map<String, u64>>);
    black_box(peer_bt_into::<String, u64> as fn(BTreeMap<String, u64>) -> Option<(String, u64)>);

    black_box(
        guard_l1_str_pair as fn(L1Map<String, (u64, u64)>) -> Outcome<L1Map<String, (u64, u64)>>,
    );
    black_box(
        peer_bt_into::<String, (u64, u64)>
            as fn(BTreeMap<String, (u64, u64)>) -> Option<(String, (u64, u64))>,
    );

    black_box(guard_l1_addr20_u8 as fn(L1Map<[u8; 20], u8>) -> Outcome<L1Map<[u8; 20], u8>>);
    black_box(
        peer_bt_into::<[u8; 20], u8> as fn(BTreeMap<[u8; 20], u8>) -> Option<([u8; 20], u8)>,
    );

    black_box(guard_l1_hash32_u8 as fn(L1Map<[u8; 32], u8>) -> Outcome<L1Map<[u8; 32], u8>>);
    black_box(
        peer_bt_into::<[u8; 32], u8> as fn(BTreeMap<[u8; 32], u8>) -> Option<([u8; 32], u8)>,
    );

    black_box(guard_l1_u64_optstr as fn(L1Map<u64, VOptStr>) -> Outcome<L1Map<u64, VOptStr>>);
    black_box(peer_bt_into::<u64, VOptStr> as fn(BTreeMap<u64, VOptStr>) -> Option<(u64, VOptStr)>);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::mem::{align_of, size_of};

    #[test]
    fn layouts_match_node115_expectations() {
        assert_eq!(size_of::<L1Map<String, u64>>(), 32);
        assert_eq!(size_of::<Outcome<L1Map<String, u64>>>(), 40);
        assert_eq!(size_of::<Outcome<Vec<u64>>>(), 32);
        assert_eq!(size_of::<Outcome<BTreeSet<u64>>>(), 32);
        assert_eq!(size_of::<([u8; 20], u8)>(), 21);
        assert_eq!(align_of::<([u8; 20], u8)>(), 1);
        assert_eq!(size_of::<([u8; 32], u8)>(), 33);
        assert_eq!(align_of::<([u8; 32], u8)>(), 1);
        assert_eq!(size_of::<VOptStr>(), 48);
        assert_eq!(size_of::<(u64, VOptStr)>(), 56);
    }

    #[test]
    fn boundary_10000_accepts_and_10001_rejects_and_drops() {
        assert!(matches!(
            guard_vec_u64(vec![0; MAX_ACTION_COLLECTION_LEN]),
            Outcome::Ok(v) if v.len() == MAX_ACTION_COLLECTION_LEN
        ));
        assert!(matches!(
            guard_vec_u64(vec![0; MAX_ACTION_COLLECTION_LEN + 1]),
            Outcome::TooManyElements
        ));

        let ok_set: BTreeSet<u64> = (0..MAX_ACTION_COLLECTION_LEN as u64).collect();
        assert!(matches!(guard_set_u64(ok_set), Outcome::Ok(s) if s.len() == MAX_ACTION_COLLECTION_LEN));
        let bad_set: BTreeSet<u64> = (0..=MAX_ACTION_COLLECTION_LEN as u64).collect();
        assert!(matches!(guard_set_u64(bad_set), Outcome::TooManyElements));

        let mut vd = VecDeque::with_capacity(MAX_ACTION_COLLECTION_LEN + 1);
        for i in 0..MAX_ACTION_COLLECTION_LEN {
            vd.push_back((format!("k{i}"), i as u64));
        }
        assert!(matches!(
            guard_l1_str_u64(L1Map::Small(vd)),
            Outcome::Ok(m) if m.len() == MAX_ACTION_COLLECTION_LEN
        ));

        let mut bt = BTreeMap::new();
        for i in 0..=MAX_ACTION_COLLECTION_LEN {
            bt.insert(format!("k{i}"), i as u64);
        }
        assert!(matches!(
            guard_l1_str_u64(L1Map::Large(bt)),
            Outcome::TooManyElements
        ));

        let mut ov = VecDeque::new();
        for i in 0..=MAX_ACTION_COLLECTION_LEN as u64 {
            ov.push_back((
                i,
                VOptStr {
                    a: i,
                    b: i + 1,
                    label: if i % 2 == 0 { Some(format!("s{i}")) } else { None },
                    c: i + 2,
                },
            ));
        }
        assert!(matches!(
            guard_l1_u64_optstr(L1Map::Small(ov)),
            Outcome::TooManyElements
        ));
    }
}
