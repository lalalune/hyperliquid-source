use node115_execution_order::{signer_lookup::*, Key};
use std::collections::{BTreeMap, BTreeSet};

fn key(n: u32) -> Key {
    let mut out = [0; 20];
    out[16..].copy_from_slice(&n.to_be_bytes());
    out
}
fn row(k: Key, mapped: Key) -> [u8; 112] {
    let mut out = [0xa5; 112];
    out[..20].copy_from_slice(&k);
    out[0x54..0x68].copy_from_slice(&mapped);
    out
}
#[test]
fn long_dispatch_boundaries_with_wrap_collision_and_single_lookup() {
    let entries: Vec<_> = (0..257).map(|i| (key(i), key((256 - i) / 3))).collect();
    let lookup: BTreeMap<_, _> = entries.iter().copied().collect();
    // Independent oracle: ordered-set insertion after a single table lookup.
    for head in [0, 1, 128, 256] {
        let mut rows = vec![[0; 112]; 257];
        for (i, &(k, v)) in entries.iter().enumerate() {
            rows[(i + head) % 257] = row(k, v);
        }
        let map = SignerMap::Ring {
            rows: &rows,
            head,
            length: rows.len(),
        };
        for n in [
            0, 1, 2, 19, 20, 21, 22, 63, 64, 65, 203, 204, 205, 256, 257, 409, 410, 799, 800, 801,
            4096,
        ] {
            let input: Vec<_> = (0..n).map(|i| key(((i * 193 + 17) % 311) as u32)).collect();
            let expected: Vec<_> = input
                .iter()
                .map(|k| *lookup.get(k).unwrap_or(k))
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            assert_eq!(
                history_signers(&input, &map).unwrap(),
                expected,
                "n={n} head={head}"
            );
            if n <= 20 {
                assert_eq!(short_history_signers(&input, &map).unwrap(), expected);
            } else {
                assert_eq!(
                    short_history_signers(&input, &map),
                    Err(LookupError::LongSortRequired)
                );
            }
        }
    }
}
#[test]
fn all_twenty_bytes_affect_order_and_equality() {
    let map = SignerMap::Ring {
        rows: &[],
        head: usize::MAX,
        length: 0,
    };
    let mut input = vec![[0; 20], [255; 20]];
    for pos in 0..20 {
        for value in [1, 127, 128, 254] {
            let mut k = [0; 20];
            k[pos] = value;
            input.push(k);
            input.push(k);
        }
    }
    input.reverse();
    let expected: Vec<_> = input
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    assert_eq!(history_signers(&input, &map).unwrap(), expected);
    assert_eq!(
        history_signers(&[[7; 20]; 1024], &map).unwrap(),
        vec![[7; 20]]
    );
}
fn node(k: u32, v: u32) -> Vec<u8> {
    let mut b = vec![0; 0x4c0];
    b[0x4ae..0x4b0].copy_from_slice(&1u16.to_le_bytes());
    b[0x3d0..0x3e4].copy_from_slice(&key(k));
    b[0x44..0x58].copy_from_slice(&key(v));
    b
}
#[test]
fn internal_separator_and_both_children_match_flat_map() {
    let mut root = node(20, 3);
    root[0x4b0..0x4b8].copy_from_slice(&2u64.to_le_bytes());
    root[0x4b8..0x4c0].copy_from_slice(&3u64.to_le_bytes());
    let left = node(10, 3);
    let right = node(30, 1);
    let nodes = BTreeMap::from([
        (1, root.as_slice()),
        (2, left.as_slice()),
        (3, right.as_slice()),
    ]);
    let tree = SignerMap::Tree {
        nodes: &nodes,
        root: 1,
        height: 1,
    };
    let rows = [
        row(key(10), key(3)),
        row(key(20), key(3)),
        row(key(30), key(1)),
    ];
    let ring = SignerMap::Ring {
        rows: &rows,
        head: 0,
        length: 3,
    };
    let input: Vec<_> = (0..500).map(|i| key((i * 17 % 41) as u32)).collect();
    assert_eq!(
        history_signers(&input, &tree),
        history_signers(&input, &ring)
    );
    let expected: Vec<_> = input
        .iter()
        .map(|k| match *k {
            k if k == key(10) || k == key(20) => key(3),
            k if k == key(30) => key(1),
            k => k,
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    assert_eq!(history_signers(&input, &tree).unwrap(), expected);
}
#[test]
fn long_inputs_propagate_fixture_corruption_without_partial_success() {
    let input = vec![key(9); 21];
    for (rows, head, length) in [
        (vec![], 0, 1),
        (vec![row(key(9), key(3))], 1, 1),
        (vec![row(key(9), key(3))], 0, 2),
    ] {
        assert_eq!(
            history_signers(
                &input,
                &SignerMap::Ring {
                    rows: &rows,
                    head,
                    length
                }
            ),
            Err(LookupError::InvalidRing)
        );
    }
    let empty = BTreeMap::new();
    assert_eq!(
        history_signers(
            &input,
            &SignerMap::Tree {
                nodes: &empty,
                root: 1,
                height: 0
            }
        ),
        Err(LookupError::MissingNode(1))
    );
    for kind in 0..3 {
        let mut b = node(10, 3);
        match kind {
            0 => b.truncate(0x4ae),
            1 => b[0x4ae..0x4b0].copy_from_slice(&12u16.to_le_bytes()),
            _ => b[0x4b0..0x4b8].copy_from_slice(&1u64.to_le_bytes()),
        }
        let nodes = BTreeMap::from([(1, b.as_slice())]);
        assert_eq!(
            history_signers(
                &input,
                &SignerMap::Tree {
                    nodes: &nodes,
                    root: 1,
                    height: 1
                }
            ),
            Err(LookupError::InvalidNode)
        );
    }
    // Valid early lookup followed by a missing child must not publish a prefix.
    let mut root = node(10, 3);
    root[0x4b8..0x4c0].copy_from_slice(&2u64.to_le_bytes());
    let nodes = BTreeMap::from([(1, root.as_slice())]);
    let mut mixed = vec![key(10); 20];
    mixed.push(key(11));
    assert_eq!(
        history_signers(
            &mixed,
            &SignerMap::Tree {
                nodes: &nodes,
                root: 1,
                height: 1
            }
        ),
        Err(LookupError::MissingNode(2))
    );
}
