#[path = "../../../src/node115-raw-history-retention/internal_storage.rs"]
mod internal_storage;
use internal_storage::*;
use std::collections::BTreeMap;
fn put(b: &mut [u8], at: usize, n: u64) {
    b[at..at + 8].copy_from_slice(&n.to_le_bytes());
}
fn get(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}
fn n(b: &Image) -> usize {
    u16::from_le_bytes(b[450..452].try_into().unwrap()) as usize
}
fn digest(k: u64) -> [u8; 32] {
    std::array::from_fn(|j| k.rotate_left(j as u32).wrapping_add(j as u64) as u8)
}
fn fixture(len: usize, base: u64) -> (Image, BTreeMap<u64, Child>) {
    let mut a = [0xa7; 552];
    a[450..452].copy_from_slice(&(len as u16).to_le_bytes());
    let mut c = BTreeMap::new();
    for j in 0..len {
        let k = base + 4 * j as u64 + 2;
        put(&mut a, 360 + 8 * j, k);
        a[32 * j..32 * j + 32].copy_from_slice(&digest(k));
    }
    for j in 0..=len {
        let id = 100 + j as u64;
        put(&mut a, 456 + 8 * j, id);
        let mut b = [0x5b; 456];
        put(&mut b, 352, 10);
        b[448..450].copy_from_slice(&(j as u16).to_le_bytes());
        c.insert(id, b);
    }
    c.insert(999, [0xcc; 456]);
    (a, c)
}
fn check(
    a: &Image,
    id: u64,
    keys: &[u64],
    edges: &[u64],
    c: &BTreeMap<u64, Child>,
    old: &BTreeMap<u64, Child>,
) {
    assert_eq!(n(a), keys.len());
    assert_eq!(edges.len(), keys.len() + 1);
    for (j, &k) in keys.iter().enumerate() {
        assert_eq!(get(a, 360 + 8 * j), k);
        assert_eq!(&a[32 * j..32 * j + 32], &digest(k));
    }
    for (j, &e) in edges.iter().enumerate() {
        assert_eq!(get(a, 456 + 8 * j), e);
        let b = &c[&e];
        assert_eq!(get(b, 352), id);
        assert_eq!(
            u16::from_le_bytes(b[448..450].try_into().unwrap()),
            j as u16
        );
        assert_eq!(&b[..352], &old[&e][..352]);
        assert_eq!(&b[360..448], &old[&e][360..448]);
        assert_eq!(&b[450..], &old[&e][450..]);
    }
}
#[test]
fn all_positions_payloads_and_backlinks() {
    let mut cases = 0;
    for base in [0, 1 << 63, u64::MAX - 48] {
        for len in 0..=11 {
            for pos in 0..=len {
                let (mut a, mut c) = fixture(len, base);
                let before = a;
                let old = c.clone();
                let k = base + 4 * pos as u64;
                let result =
                    insert_separator(&mut a, 10, 20, pos, k, digest(k), 999, &mut c).unwrap();
                let mut keys: Vec<_> = (0..len).map(|j| base + 4 * j as u64 + 2).collect();
                keys.insert(pos, k);
                let mut edges: Vec<_> = (0..=len).map(|j| 100 + j as u64).collect();
                edges.insert(pos + 1, 999);
                if let Some(p) = result {
                    // Independent rank table derived from the target's four branches.
                    let promoted_rank = [5, 5, 5, 5, 5, 6, 5, 6, 6, 6, 6, 6][pos];
                    assert_eq!(p.key, keys[promoted_rank]);
                    assert_eq!(p.digest, digest(p.key));
                    check(
                        &a,
                        10,
                        &keys[..promoted_rank],
                        &edges[..promoted_rank + 1],
                        &c,
                        &old,
                    );
                    check(
                        &p.right,
                        20,
                        &keys[promoted_rank + 1..],
                        &edges[promoted_rank + 1..],
                        &c,
                        &old,
                    );
                    assert_eq!(get(&p.right, 352), 0);
                } else {
                    check(&a, 10, &keys, &edges, &c, &old);
                }
                assert_eq!(&a[32 * n(&a)..352], &before[32 * n(&a)..352]);
                assert_eq!(&a[360 + 8 * n(&a)..448], &before[360 + 8 * n(&a)..448]);
                assert_eq!(
                    &a[456 + 8 * (n(&a) + 1)..],
                    &before[456 + 8 * (n(&a) + 1)..]
                );
                assert_eq!(&a[352..360], &before[352..360]);
                assert_eq!(&a[448..450], &before[448..450]);
                assert_eq!(&a[452..456], &before[452..456]);
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 234);
}
#[test]
fn invalid_inputs_leave_all_storage_unchanged() {
    for fault in 0..8 {
        let (mut a, mut c) = fixture(10, 0);
        let mut pos = 4;
        let mut key = 16;
        let mut right = 20;
        match fault {
            0 => a[450..452].copy_from_slice(&12u16.to_le_bytes()),
            1 => put(&mut a, 368, 2),
            2 => pos = 11,
            3 => key = 18,
            4 => {
                c.remove(&103);
            }
            5 => put(&mut a, 456, 101),
            6 => right = 10,
            _ => put(&mut a, 456, 0),
        }
        let old = a;
        let oc = c.clone();
        assert!(insert_separator(&mut a, 10, right, pos, key, digest(key), 999, &mut c).is_err());
        assert_eq!(a, old);
        assert_eq!(c, oc);
    }
}
