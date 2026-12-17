use node115_execution_order::{signer_lookup::*, Key};
use std::collections::BTreeMap;
fn key(n: u16) -> Key {
    let mut k = [0; 20];
    k[18..].copy_from_slice(&n.to_be_bytes());
    k
}
fn row(k: Key, mapped: Key) -> [u8; 112] {
    let mut r = [0xa5; 112];
    r[..20].copy_from_slice(&k);
    r[0x54..0x68].copy_from_slice(&mapped);
    r
}
fn node(keys: &[Key], mapped: &[Key], children: &[u64]) -> Vec<u8> {
    let mut b = vec![0xa5; 0x4b0 + children.len() * 8];
    b[0x4ae..0x4b0].copy_from_slice(&(keys.len() as u16).to_le_bytes());
    for (s, (k, m)) in keys.iter().zip(mapped).enumerate() {
        b[0x3d0 + 20 * s..0x3e4 + 20 * s].copy_from_slice(k);
        b[0x44 + 88 * s..0x58 + 88 * s].copy_from_slice(m);
    }
    for (s, c) in children.iter().enumerate() {
        b[0x4b0 + 8 * s..0x4b8 + 8 * s].copy_from_slice(&c.to_le_bytes());
    }
    b
}
#[test]
fn every_ring_wrap_and_binary_search_boundary() {
    for cap in 1..=24 {
        for head in 0..cap {
            for len in 0..=cap {
                let mut rows = vec![row(key(600), key(601)); cap];
                for j in 0..len {
                    rows[(head + j) % cap] = row(key(2 * j as u16 + 2), key(400 - j as u16));
                }
                let map = SignerMap::Ring {
                    rows: &rows,
                    head,
                    length: len,
                };
                for n in 0..=2 * len + 2 {
                    let expected = if n >= 2 && n % 2 == 0 && n <= 2 * len {
                        key(401 - n as u16 / 2)
                    } else {
                        key(n as u16)
                    };
                    assert_eq!(resolve_signer_key(key(n as u16), &map), Ok(expected));
                }
            }
        }
    }
}
// Recursive fixture construction records an independent oracle, including
// internal separators and every child edge.
fn build(
    nodes: &mut BTreeMap<u64, Vec<u8>>,
    oracle: &mut BTreeMap<Key, Key>,
    depth: usize,
    width: usize,
    next: &mut u16,
) -> u64 {
    let id = nodes.len() as u64 + 1;
    nodes.insert(id, vec![]);
    let mut children = vec![];
    let mut keys = vec![];
    let mut mapped = vec![];
    for s in 0..=width {
        if depth > 0 {
            children.push(build(nodes, oracle, depth - 1, width, next));
        }
        if s < width {
            *next += 2;
            let k = key(*next);
            let m = key(60000 - *next);
            keys.push(k);
            mapped.push(m);
            oracle.insert(k, m);
        }
    }
    nodes.insert(id, node(&keys, &mapped, &children));
    id
}
#[test]
fn trees_hit_internal_separators_all_edges_and_leaf_slots() {
    for depth in 0..=3 {
        for width in 1..=3 {
            let mut storage = BTreeMap::new();
            let mut oracle = BTreeMap::new();
            let mut max = 0;
            let root = build(&mut storage, &mut oracle, depth, width, &mut max);
            let nodes = storage.iter().map(|(id, b)| (*id, b.as_slice())).collect();
            let map = SignerMap::Tree {
                nodes: &nodes,
                root,
                height: depth,
            };
            for n in 0..=max + 2 {
                assert_eq!(
                    resolve_signer_key(key(n), &map),
                    Ok(*oracle.get(&key(n)).unwrap_or(&key(n)))
                );
            }
        }
    }
    let keys: Vec<_> = (0..11).map(key).collect();
    let mapped: Vec<_> = (100..111).map(key).collect();
    let b = node(&keys, &mapped, &[]);
    let nodes = BTreeMap::from([(1, b.as_slice())]);
    for (k, m) in keys.into_iter().zip(mapped) {
        assert_eq!(
            resolve_signer_key(
                k,
                &SignerMap::Tree {
                    nodes: &nodes,
                    root: 1,
                    height: 0
                }
            ),
            Ok(m)
        );
    }
}
#[test]
fn remap_once_then_sort_and_coalesce() {
    let rows = [
        row(key(1), key(3)),
        row(key(2), key(3)),
        row(key(3), key(4)),
    ];
    let map = SignerMap::Ring {
        rows: &rows,
        head: 0,
        length: 3,
    };
    assert_eq!(
        short_history_signers(&[key(2), key(9), key(1), key(3)], &map),
        Ok(vec![key(3), key(4), key(9)])
    );
    assert_eq!(short_history_signers(&[key(1); 20], &map), Ok(vec![key(3)]));
    assert_eq!(
        short_history_signers(&[key(1); 21], &map),
        Err(LookupError::LongSortRequired)
    );
}
#[test]
fn all_twenty_key_and_mapping_bytes_and_unrelated_data() {
    for byte in 0..20 {
        let k = [0x40; 20];
        let mut m = [0; 20];
        m[byte] = 0xff;
        let original = row(k, m);
        for offset in 0..112 {
            let mut r = original;
            if !(0..20).contains(&offset) && !(0x54..0x68).contains(&offset) {
                r[offset] ^= 0xff;
            }
            let rows = [r];
            let map = SignerMap::Ring {
                rows: &rows,
                head: 0,
                length: 1,
            };
            assert_eq!(resolve_signer_key(k, &map), Ok(m));
            let mut miss = k;
            miss[byte] += 1;
            assert_eq!(resolve_signer_key(miss, &map), Ok(miss));
        }
    }
}
#[test]
fn empty_and_malformed_fixture_controls() {
    assert_eq!(
        resolve_signer_key(
            key(1),
            &SignerMap::Ring {
                rows: &[],
                head: usize::MAX,
                length: 0
            }
        ),
        Ok(key(1))
    );
    assert_eq!(
        resolve_signer_key(
            key(1),
            &SignerMap::Ring {
                rows: &[],
                head: 0,
                length: 1
            }
        ),
        Err(LookupError::InvalidRing)
    );
    let rows = [row(key(1), key(2))];
    for (head, length) in [(1, 1), (2, 1), (0, 2)] {
        assert_eq!(
            resolve_signer_key(
                key(1),
                &SignerMap::Ring {
                    rows: &rows,
                    head,
                    length
                }
            ),
            Err(LookupError::InvalidRing)
        );
    }
    let nodes = BTreeMap::new();
    assert_eq!(
        resolve_signer_key(
            key(1),
            &SignerMap::Tree {
                nodes: &nodes,
                root: 0,
                height: usize::MAX
            }
        ),
        Ok(key(1))
    );
    assert_eq!(
        resolve_signer_key(
            key(1),
            &SignerMap::Tree {
                nodes: &nodes,
                root: 7,
                height: 0
            }
        ),
        Err(LookupError::MissingNode(7))
    );
    let cycle = node(&[], &[], &[1]);
    let nodes = BTreeMap::from([(1, cycle.as_slice())]);
    assert_eq!(
        resolve_signer_key(
            key(1),
            &SignerMap::Tree {
                nodes: &nodes,
                root: 1,
                height: 2
            }
        ),
        Err(LookupError::InvalidNode)
    );
    let short = [0; 20];
    let nodes = BTreeMap::from([(1, short.as_slice())]);
    assert_eq!(
        resolve_signer_key(
            key(1),
            &SignerMap::Tree {
                nodes: &nodes,
                root: 1,
                height: 0
            }
        ),
        Err(LookupError::InvalidNode)
    );
}

#[test]
fn tree_twentieth_byte_and_truncation_controls() {
    for byte in 0..20 {
        let k = [0x40; 20];
        let mut m = [0; 20];
        m[byte] = 0xfe;
        let b = node(&[k], &[m], &[]);
        let nodes = BTreeMap::from([(1, b.as_slice())]);
        let map = SignerMap::Tree {
            nodes: &nodes,
            root: 1,
            height: 0,
        };
        assert_eq!(resolve_signer_key(k, &map), Ok(m));
        for delta in [0x3f, 0x41] {
            let mut miss = k;
            miss[byte] = delta;
            assert_eq!(resolve_signer_key(miss, &map), Ok(miss));
        }
    }
    let mut bad = node(&[], &[], &[]);
    bad[0x4ae..0x4b0].copy_from_slice(&12u16.to_le_bytes());
    let nodes = BTreeMap::from([(1, bad.as_slice())]);
    assert_eq!(
        resolve_signer_key(
            key(1),
            &SignerMap::Tree {
                nodes: &nodes,
                root: 1,
                height: 0
            }
        ),
        Err(LookupError::InvalidNode)
    );
    let b = node(&[key(2)], &[key(3)], &[]);
    let nodes = BTreeMap::from([(1, b.as_slice())]);
    assert_eq!(
        resolve_signer_key(
            key(1),
            &SignerMap::Tree {
                nodes: &nodes,
                root: 1,
                height: 1
            }
        ),
        Err(LookupError::InvalidNode)
    );
    // A separator hit does not require reading children.
    assert_eq!(
        resolve_signer_key(
            key(2),
            &SignerMap::Tree {
                nodes: &nodes,
                root: 1,
                height: 1
            }
        ),
        Ok(key(3))
    );
}
#[test]
fn physical_representations_feed_the_existing_row_comparison() {
    use node115_execution_order::{compare_64, Row64};
    use std::cmp::Ordering;
    let rows = [row(key(1), key(8)), row(key(3), key(7))];
    let b = node(&[key(1), key(3)], &[key(8), key(7)], &[]);
    let nodes = BTreeMap::from([(1, b.as_slice())]);
    let ring = SignerMap::Ring {
        rows: &rows,
        head: 0,
        length: 2,
    };
    let tree = SignerMap::Tree {
        nodes: &nodes,
        root: 1,
        height: 0,
    };
    let keys = [key(1), key(3), key(9)];
    let a = short_history_signers(&keys, &ring).unwrap();
    let b = short_history_signers(&keys, &tree).unwrap();
    let left = Row64 {
        word: 1,
        map: &[],
        keys: &a,
    };
    let right = Row64 {
        word: 1,
        map: &[],
        keys: &b,
    };
    assert_eq!(compare_64(left, right), Ordering::Equal);
    // Changing a hit changes the member sequence, even with no map entries.
    let rows = [row(key(1), key(6)), row(key(3), key(7))];
    let c = short_history_signers(
        &keys,
        &SignerMap::Ring {
            rows: &rows,
            head: 0,
            length: 2,
        },
    )
    .unwrap();
    assert_eq!(
        compare_64(
            left,
            Row64 {
                word: 1,
                map: &[],
                keys: &c
            }
        ),
        Ordering::Greater
    );
}
