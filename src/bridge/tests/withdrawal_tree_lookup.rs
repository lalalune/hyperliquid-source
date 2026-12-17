use bridge::state::{
    WithdrawalRows,
    WithdrawalSelectionStop::{self, *},
    WithdrawalSide::{self, *},
};
use bridge::BridgeRequestKey;
use std::collections::BTreeMap;

type Images = BTreeMap<u64, Vec<u8>>;
const TREE: u64 = 1 << 63;
const HIT: [Option<u64>; 4] = [Some(1), Some(0), None, Some(0)];
const MISS: [Option<u64>; 4] = [Some(0), None, None, None];

fn put(dst: &mut [u8], i: usize, x: u64) {
    dst[i..i + 8].copy_from_slice(&x.to_le_bytes());
}

fn encoded(side: WithdrawalSide, n: u64) -> [u8; 32] {
    let mut k = [0; 32];
    match side {
        At80 => {
            put(&mut k, 0, n);
            k[27] = 5;
            k[28..].fill(0xaa);
        }
        AtB8 => k[24..].copy_from_slice(&n.to_be_bytes()),
    }
    k
}

fn node(side: WithdrawalSide, keys: &[u64], children: &[u64]) -> Vec<u8> {
    let mut buf = vec![0; if children.is_empty() { 0x430 } else { 0x490 }];
    buf[0x42a] = keys.len() as u8;
    for (i, n) in keys.iter().enumerate() {
        let offset = 0x2c0 + 32 * i;
        buf[offset..offset + 32].copy_from_slice(&encoded(side, *n));
    }
    for (i, child) in children.iter().enumerate() {
        put(&mut buf, 0x430 + i * 8, *child);
    }
    buf
}

fn lookup(
    side: WithdrawalSide,
    n: u64,
    root: u64,
    height: u64,
    images: &Images,
) -> Result<[Option<u64>; 4], WithdrawalSelectionStop> {
    let key = BridgeRequestKey {
        address: [3; 20],
        word: 7,
    };
    let mut row = [0; 72];
    let (offset, desc) = if side == At80 { (8, 40) } else { (33, 0) };
    row[offset..offset + 32].copy_from_slice(&encoded(side, n));
    if side == At80 {
        row[36..40].fill(0xbb);
    }
    put(&mut row, desc, TREE);
    put(&mut row, desc + 8, root);
    put(&mut row, desc + 16, height);
    let mut rows = WithdrawalRows::from_sorted(side, 2, 1, vec![(key.clone(), row)]).unwrap();
    let result = rows.take_tree_result(&key, images);
    assert_eq!(rows.entries().count(), 0);
    assert_eq!(rows.take_tree_result(&key, images), Ok(MISS));
    result
}

#[test]
fn separator_hits_and_both_sides_of_every_edge() {
    for side in [At80, AtB8] {
        let mut images = Images::from([(1, node(side, &[255, 257], &[2, 3, 4]))]);
        assert_eq!(lookup(side, 255, 1, 1, &images), Ok(HIT));
        assert_eq!(lookup(side, 257, 1, 1, &images), Ok(HIT));
        for (id, word) in [(2, 1), (3, 256), (4, u64::MAX)] {
            images.insert(id, node(side, &[word], &[]));
        }
        for n in [0, 1, 2, 254, 255, 256, 257, 258, 1 << 63, u64::MAX] {
            let expected = if [1, 255, 256, 257, u64::MAX].contains(&n) {
                HIT
            } else {
                MISS
            };
            assert_eq!(lookup(side, n, 1, 1, &images), Ok(expected));
        }
        // The 64-byte value at index one belongs to the internal hit.
        let root = images.get_mut(&1).unwrap();
        put(root, 64 + 32, TREE);
        put(root, 64 + 40, 10);
        put(root, 64 + 56, 1);
        assert_eq!(lookup(side, 257, 1, 1, &images), Err(NoVoter));
        assert_eq!(lookup(side, 255, 1, 1, &images), Ok(HIT));
        put(images.get_mut(&1).unwrap(), 64 + 40, 0);
        assert_eq!(lookup(side, 257, 1, 1, &images), Ok(HIT));
        let leaf = images.get_mut(&3).unwrap();
        put(leaf, 32, 1);
        put(leaf, 40, 8);
        put(leaf, 56, 1);
        assert_eq!(lookup(side, 256, 1, 1, &images), Err(Nonempty));
    }
}

#[test]
fn last_child_and_address_precedence() {
    for side in [At80, AtB8] {
        let keys: Vec<_> = (1..=11).collect();
        let mut root = node(side, &keys, &[2; 12]);
        put(&mut root, 0x430 + 11 * 8, 3);
        let images = Images::from([
            (1, root),
            (3, node(side, &[15], &[4, 5])),
            (5, node(side, &[16], &[])),
        ]);
        assert_eq!(lookup(side, 16, 1, 2, &images), Ok(HIT));
        assert_eq!(lookup(side, 11, 1, 2, &images), Ok(HIT));
    }
    let mut root = node(At80, &[u64::MAX], &[2, 3]);
    root[0x2c0 + 27] = 4;
    let images = Images::from([(1, root), (3, node(At80, &[0], &[]))]);
    assert_eq!(lookup(At80, 0, 1, 1, &images), Ok(HIT));
}

#[test]
fn null_empty_and_corrupt_paths() {
    for side in [At80, AtB8] {
        let mut images = Images::new();
        assert_eq!(lookup(side, 1, 0, u64::MAX, &images), Ok(MISS));
        assert_eq!(lookup(side, 1, 1, 0, &images), Err(InvalidStorage));
        images.insert(1, node(side, &[], &[]));
        assert_eq!(lookup(side, 1, 1, 0, &images), Ok(MISS));
        assert_eq!(lookup(side, 1, 1, 1, &images), Err(InvalidStorage));
        images.insert(1, node(side, &[], &[1]));
        assert_eq!(lookup(side, 1, 1, u64::MAX, &images), Err(InvalidStorage));
        images.get_mut(&1).unwrap()[0x42b] = 1;
        assert_eq!(lookup(side, 1, 1, 0, &images), Err(InvalidStorage));
        images.insert(1, vec![0; 0x42a]);
        assert_eq!(lookup(side, 1, 1, 0, &images), Err(InvalidStorage));
    }
}

#[test]
fn all_eleven_value_offsets() {
    for side in [At80, AtB8] {
        let keys: Vec<_> = (0..11).map(|i| 256 * i + 1).collect();
        let mut leaf = node(side, &keys, &[]);
        for i in 0..11 {
            let start = 64 * i + 32;
            put(&mut leaf, start, if i % 3 == 1 { 1 } else { TREE });
            put(&mut leaf, start + 8, 8);
            put(&mut leaf, start + 24, if i % 3 == 0 { 0 } else { 1 });
        }
        let images = Images::from([(1, leaf)]);
        for n in 0..=2816 {
            let actual = lookup(side, n, 1, 0, &images);
            let expected = match keys.iter().position(|&k| k == n) {
                None => Ok(MISS),
                Some(i) => match i % 3 {
                    0 => Ok(HIT),
                    1 => Err(Nonempty),
                    _ => Err(NoVoter),
                },
            };
            assert_eq!(actual, expected);
            if actual != Ok(MISS) {
                println!("slot {side:?} {n} {actual:?}");
            }
        }
    }
}
