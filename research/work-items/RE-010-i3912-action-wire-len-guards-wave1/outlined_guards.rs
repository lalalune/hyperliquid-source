#![forbid(unsafe_code)]
#![allow(dead_code)]

mod common;

use common::{L1Map, MAX_ACTION_COLLECTION_LEN, Outcome};
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

/// Non-trivial drop payloads matching the three outlined-drop entry strides:
/// `(u64, BigDrop40)` = 48 B, `(u64, BigDrop48)` = 56 B, `(u64, BigDrop64)` = 72 B.
pub struct BigDrop40(pub u64, pub u64, pub Vec<String>);
pub struct BigDrop48(pub u64, pub u64, pub u64, pub Vec<String>);
pub struct BigDrop64(pub u64, pub u64, pub u64, pub u64, pub u64, pub Vec<String>);

#[inline(never)]
pub fn guard_l1_drop48(m: L1Map<u64, BigDrop40>) -> Outcome<L1Map<u64, BigDrop40>> {
    if m.len() > MAX_ACTION_COLLECTION_LEN {
        Outcome::TooManyElements
    } else {
        Outcome::Ok(m)
    }
}

#[inline(never)]
pub fn guard_l1_drop56(m: L1Map<u64, BigDrop48>) -> Outcome<L1Map<u64, BigDrop48>> {
    if m.len() > MAX_ACTION_COLLECTION_LEN {
        Outcome::TooManyElements
    } else {
        Outcome::Ok(m)
    }
}

#[inline(never)]
pub fn guard_l1_drop72(m: L1Map<u64, BigDrop64>) -> Outcome<L1Map<u64, BigDrop64>> {
    if m.len() > MAX_ACTION_COLLECTION_LEN {
        Outcome::TooManyElements
    } else {
        Outcome::Ok(m)
    }
}

/// Peer drop sites keeping `drop_in_place::<BTreeMap>` and `<VecDeque as Drop>::drop` out-of-line
/// while inlining `RawVec` deallocation in the same CGU (`nounwind`, zero landing pad).
#[inline(never)]
pub fn peer_drop_bt<K, V>(m: BTreeMap<K, V>) {
    drop(m);
}

#[inline(never)]
pub fn peer_drop_vd<K, V>(m: VecDeque<(K, V)>) {
    drop(m);
}

fn main() {
    black_box(guard_l1_drop48 as fn(L1Map<u64, BigDrop40>) -> Outcome<L1Map<u64, BigDrop40>>);
    black_box(peer_drop_bt::<u64, BigDrop40> as fn(BTreeMap<u64, BigDrop40>));
    black_box(peer_drop_vd::<u64, BigDrop40> as fn(VecDeque<(u64, BigDrop40)>));

    black_box(guard_l1_drop56 as fn(L1Map<u64, BigDrop48>) -> Outcome<L1Map<u64, BigDrop48>>);
    black_box(peer_drop_bt::<u64, BigDrop48> as fn(BTreeMap<u64, BigDrop48>));
    black_box(peer_drop_vd::<u64, BigDrop48> as fn(VecDeque<(u64, BigDrop48)>));

    black_box(guard_l1_drop72 as fn(L1Map<u64, BigDrop64>) -> Outcome<L1Map<u64, BigDrop64>>);
    black_box(peer_drop_bt::<u64, BigDrop64> as fn(BTreeMap<u64, BigDrop64>));
    black_box(peer_drop_vd::<u64, BigDrop64> as fn(VecDeque<(u64, BigDrop64)>));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::size_of;

    #[test]
    fn outlined_drop_strides_and_boundary_behavior() {
        assert_eq!(size_of::<(u64, BigDrop40)>(), 48);
        assert_eq!(size_of::<(u64, BigDrop48)>(), 56);
        assert_eq!(size_of::<(u64, BigDrop64)>(), 72);

        let mut vd = VecDeque::new();
        for i in 0..=MAX_ACTION_COLLECTION_LEN as u64 {
            vd.push_back((i, BigDrop40(i, i, vec![format!("v{i}")])));
        }
        assert!(matches!(
            guard_l1_drop48(L1Map::Small(vd)),
            Outcome::TooManyElements
        ));

        let mut bt = BTreeMap::new();
        for i in 0..=MAX_ACTION_COLLECTION_LEN as u64 {
            bt.insert(i, BigDrop64(i, i, i, i, i, vec![]));
        }
        assert!(matches!(
            guard_l1_drop72(L1Map::Large(bt)),
            Outcome::TooManyElements
        ));
    }
}
