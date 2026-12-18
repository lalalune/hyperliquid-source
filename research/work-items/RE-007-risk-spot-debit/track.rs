#![allow(dead_code)]
#[path = "map.rs"]
mod l1;
use l1::L1Map;
use std::collections::BTreeSet;
type Tracker = L1Map<[u8; 20], BTreeSet<u64>>;
#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
fn track(m: &mut Tracker, user: [u8; 20], token: u64) {
    m.entry(user).or_default().insert(token);
}

#[allow(unsafe_op_in_unsafe_fn)]
mod split;

#[test]
fn record_once_and_promote_on_miss() {
    assert_eq!(std::mem::size_of::<Tracker>(), 32);
    let mut m = Tracker::new();
    for u in (0..64).rev() {
        track(&mut m, [u; 20], u64::MAX);
    }
    for t in 0..50 {
        track(&mut m, [1; 20], t);
        track(&mut m, [1; 20], t);
    }
    assert!(!m.is_large());
    let mut tail = [1; 20];
    tail[19] = 0;
    track(&mut m, tail, 0);
    assert!(m.is_large());
    assert_eq!(m.len(), 65);
    assert_eq!(m.get(&tail).unwrap().len(), 1);
    assert_eq!(m.get(&[1; 20]).unwrap().len(), 51);
    for u in 0..64 {
        assert!(m.get(&[u; 20]).unwrap().contains(&u64::MAX));
    }
}
#[test]
fn demotion_boundary() {
    for n in [31, 32] {
        let mut m = Tracker::Large((0..n).map(|u| ([u; 20], BTreeSet::from([1]))).collect());
        track(&mut m, [0; 20], 2);
        assert_eq!(m.is_large(), n == 32);
        assert_eq!(m.get(&[0; 20]).unwrap(), &BTreeSet::from([1, 2]));
    }
}
