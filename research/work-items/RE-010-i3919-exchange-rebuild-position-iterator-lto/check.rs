// MIT. Owned Rust only: no captured instructions or native-layout emulation.
extern crate construction;
extern crate positions;
use construction::{construct, Store};
use positions::{Positions, Slot};
use std::collections::{BTreeMap, VecDeque};
fn keys(n: usize) -> Vec<u64> {
    (0..n)
        .map(|i| match i {
            0 => 0,
            x if x + 1 == n => u64::MAX,
            x if x >= n / 2 => (1u64 << 63) + x as u64,
            x => x as u64,
        })
        .collect()
}
fn walk(mut iter: Positions<'_>, expected: &[u64]) {
    for (i, &key) in expected.iter().enumerate() {
        let (actual, value) = iter.next().expect("missing pair");
        assert_eq!(*actual, key);
        assert_eq!(value[0], key);
        assert_eq!(value[1], i as u64);
        value[7] = key ^ 0x55aa;
    }
    for _ in 0..3 {
        assert!(iter.next().is_none());
    }
}
// Only initialized words established by construction.o are read. In particular,
// an empty tree's absent-root height and compact iterator tail are never read.
fn word<T>(value: &T, n: usize) -> usize {
    assert!((n + 1) * 8 <= std::mem::size_of::<T>());
    unsafe { (value as *const T).cast::<usize>().add(n).read() }
}
fn check_construct(store: &mut Store, expected: &[u64]) {
    assert_eq!(std::mem::size_of::<Store>(), 32);
    assert_eq!(std::mem::size_of::<Positions<'_>>(), 72);
    let tag = word(store, 0);
    let pointer = word(store, 1);
    let tree = matches!(store, Store::Tree(_));
    let count = expected.len();
    let mut expected_words = Vec::new();
    if tree {
        assert_eq!(tag, 1usize << 63);
        let present = usize::from(pointer != 0);
        expected_words.extend([
            (0, present),
            (1, 0),
            (2, pointer),
            (4, present),
            (5, 0),
            (6, pointer),
            (8, count),
        ]);
        if pointer != 0 {
            let height = word(store, 2);
            assert_eq!(word(store, 3), count);
            expected_words.extend([(3, height), (7, height)]);
        }
    } else {
        let head = word(store, 2);
        assert_eq!(word(store, 3), count);
        let (head, end, second) = if count == 0 {
            (0, 0, 0)
        } else {
            let h = if head >= tag { head - tag } else { head };
            let first = count.min(tag - h);
            (h, h + first, count - first)
        };
        expected_words.extend([
            (0, 2),
            (1, pointer + head * 72),
            (2, pointer + end * 72),
            (3, pointer),
            (4, pointer + second * 72),
        ]);
    }
    let iter = construct(store);
    for (offset, expected) in expected_words {
        assert_eq!(word(&iter, offset), expected, "constructor word {offset}");
    }
    walk(iter, expected);
}
fn main() {
    check_construct(&mut Store::Compact(VecDeque::new()), &[]);
    let mut rings = 0;
    let mut wrapped = 0;
    for n in 0..=64 {
        let expected = keys(n);
        for head in 0..128 {
            let mut ring: VecDeque<(u64, Slot)> = VecDeque::with_capacity(128);
            for _ in 0..128 {
                ring.push_back((0, [0; 8]));
            }
            for _ in 0..head {
                let row = ring.pop_front().unwrap();
                ring.push_back(row);
            }
            ring.truncate(n);
            for (i, row) in ring.iter_mut().enumerate() {
                row.0 = expected[i];
                row.1[0] = expected[i];
                row.1[1] = i as u64;
            }
            wrapped += usize::from(!ring.as_slices().1.is_empty());
            let mut store = Store::Compact(ring);
            check_construct(&mut store, &expected);
            let Store::Compact(ring) = store else {
                unreachable!()
            };
            assert!(ring.iter().all(|(k, v)| v[7] == *k ^ 0x55aa));
            rings += 1;
        }
    }
    // Separate insertion orders change real alloc BTree shapes without guessing their ABI.
    let mut trees = 0;
    for n in [0, 1, 2, 10, 11, 12, 64, 65, 71, 143, 1727, 4096] {
        let expected = keys(n);
        for mode in 0..3 {
            let mut order: Vec<usize> = (0..n).collect();
            if mode == 1 {
                order.reverse();
            }
            if mode == 2 {
                order.sort_by_key(|&i| (i as u64).wrapping_mul(0x9e3779b97f4a7c15));
            }
            let mut tree = BTreeMap::new();
            for i in order {
                let mut value = [0; 8];
                value[0] = expected[i];
                value[1] = i as u64;
                tree.insert(expected[i], value);
            }
            let mut store = Store::Tree(tree);
            check_construct(&mut store, &expected);
            let Store::Tree(tree) = store else {
                unreachable!()
            };
            assert!(tree.iter().all(|(k, v)| v[7] == *k ^ 0x55aa));
            trees += 1;
        }
    }
    assert!(wrapped > 0);
    println!("owned controls: {rings} deque shapes ({wrapped} wrapped), {trees} trees; unsigned extremes, mutation and repeated exhaustion passed");
}
