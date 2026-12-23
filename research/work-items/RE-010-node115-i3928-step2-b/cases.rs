// SPDX-License-Identifier: MIT
// Included as a child of the historical entry probe for system-allocator tests only.
use super::{
    Entry, Key, L1Map, Value,
    keys::{OracleKind, Special},
    lookup,
};
use std::{
    collections::{BTreeMap, VecDeque},
    mem::{offset_of, size_of},
};

type Row = (Key, Value);

fn key(i: usize) -> Key {
    match i {
        0 => Key::Special(Special::UsdtUsdcPx),
        1 => Key::Special(Special::NativePx),
        _ => Key::Perp(
            i / 3,
            match i % 3 {
                0 => OracleKind::Spot,
                1 => OracleKind::Mark,
                _ => OracleKind::ExternalPerp,
            },
        ),
    }
}

fn nested(i: usize) -> Value {
    let count = [0, 1, 7, 11, 12, 65, 129][i % 7];
    let mut m = L1Map::new();
    for j in (0..count).rev() {
        m.insert([j as u8; 20], [i as u64, j as u64, u64::MAX]);
    }
    // Move the head off zero while preserving a strictly ordered compact row.
    if let L1Map::Small(ref mut q) = m {
        if count == 7 {
            let mut ring = VecDeque::with_capacity(8);
            for j in 0..4 {
                ring.push_back(([j; 20], [0; 3]));
            }
            ring.drain(..3);
            ring.append(q);
            ring.pop_front();
            assert!(!ring.as_slices().1.is_empty());
            *q = ring;
        }
    }
    Value(m, [i as u64, u64::MAX - i as u64, count])
}

// Keep the address of every live payload as an integer. No pointer is dereferenced
// after the call. A deep clone would preserve words but change these addresses.
fn snapshot(v: &Value) -> ([u64; 3], Vec<usize>) {
    let [i, inv, n] = v.1;
    assert_eq!(i, !inv);
    assert_eq!(v.0.len() as u64, n);
    assert_eq!(v.0.is_large(), n > 64);
    let mut addresses = Vec::new();
    for j in 0..n {
        let p = v.0.get(&[j as u8; 20]).unwrap();
        assert_eq!(*p, [i, j, u64::MAX]);
        addresses.push(std::ptr::from_ref(p) as usize);
    }
    (v.1, addresses)
}

#[test]
fn record_offsets() {
    assert_eq!(
        (size_of::<Key>(), size_of::<Value>(), size_of::<Row>()),
        (16, 56, 72)
    );
    assert_eq!(
        (offset_of!(Row, 0), offset_of!(Row, 1), offset_of!(Value, 0)),
        (0, 16, 0)
    );
    assert_eq!(size_of::<([u8; 20], [u64; 3])>(), 48);
}

#[test]
fn tree_to_ring_moves_and_preserves_nested_allocations() {
    for n in [0usize, 1, 2, 7, 11, 12, 18, 29, 30, 31, 32, 33, 64, 65] {
        // Even-numbered keys only. Odd gaps exercise the vacant path.
        for probe in [0, 1, n, (2 * n).saturating_sub(2usize), 2 * n + 1] {
            let mut tree = BTreeMap::new();
            for i in (0..n).rev() {
                tree.insert(key(2 * i), nested(i));
            }
            let expected: Vec<_> = (0..n).map(|i| snapshot(&tree[&key(2 * i)])).collect();
            let mut map = L1Map::Large(tree);
            let occupied = probe % 2 == 0 && probe / 2 < n;
            match lookup(&mut map, key(probe)) {
                Entry::Occupied(e) => {
                    assert!(occupied);
                    assert_eq!(snapshot(e.get()), expected[probe / 2]);
                }
                Entry::Vacant(_) => assert!(!occupied),
            }
            assert_eq!(map.len(), n);
            assert_eq!(map.is_large(), n >= 32);
            if let L1Map::Small(ref q) = map {
                assert_eq!(q.capacity(), n);
                assert_eq!(q.as_slices().1.len(), 0);
                for (i, (k, v)) in q.iter().enumerate() {
                    assert!(*k == key(2 * i));
                    assert_eq!(snapshot(v), expected[i]);
                }
            }
            for (i, before) in expected.iter().enumerate() {
                assert_eq!(&snapshot(map.get(&key(2 * i)).unwrap()), before);
            }
        }
    }
}

#[test]
fn vacant_at_31_then_wrapped_ring_promotion() {
    let mut map = L1Map::Large((0..31).map(|i| (key(i), nested(i))).collect());
    lookup(&mut map, key(31)).or_insert_with(|| nested(31));
    assert!(!map.is_large());
    for i in 32..64 {
        map.insert(key(i), nested(i));
    }
    let L1Map::Small(q) = &mut map else {
        panic!("premature promotion")
    };
    // Rotate the physical head while keeping all 64 entries sorted.
    let mut wrapped = VecDeque::with_capacity(64);
    wrapped.append(q);
    for i in 64..73 {
        wrapped.pop_front();
        wrapped.push_back((key(i), nested(i)));
    }
    assert!(!wrapped.as_slices().1.is_empty());
    *q = wrapped;
    let expected: Vec<_> = q.iter().map(|(_, v)| snapshot(v)).collect();
    lookup(&mut map, key(64)).or_insert_with(|| panic!("hit at 64"));
    assert!(!map.is_large());
    lookup(&mut map, key(0)).or_insert_with(|| nested(0));
    assert!(map.is_large());
    assert_eq!(map.len(), 65);
    for (i, before) in expected.iter().enumerate() {
        assert_eq!(&snapshot(map.get(&key(i + 9)).unwrap()), before);
    }
}
