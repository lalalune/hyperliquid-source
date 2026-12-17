#[path = "native_preflight.rs"]
mod native;
use native::{inspect, Bounds, Decision};
use std::cell::Cell;

fn key(n: u64) -> [u8; 20] {
    let mut k = [0x79; 20];
    k[12..].copy_from_slice(&n.to_be_bytes());
    k
}
fn put(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}
fn header(fields: [u64; 4]) -> [u8; 32] {
    let mut b = [0; 32];
    for (i, v) in fields.into_iter().enumerate() {
        put(&mut b, i * 8, v);
    }
    b
}
fn value(blocking: bool, n: u64) -> Vec<u8> {
    let mut v = vec![0xab; if blocking { 40 } else { 88 }];
    if blocking {
        put(&mut v, 32, if n % 3 == 0 { 0 } else { 1 << (n % 64) });
    } else {
        v[60..80].copy_from_slice(&key(n + 10000));
    }
    v
}
fn expected(n: u64) -> Decision {
    if n % 3 != 0 {
        Decision::Blocked
    } else {
        Decision::Ready {
            related_key: key(n + 10000),
        }
    }
}
fn ring(block: bool, keys: &[u64], cap: usize, head: usize, address: u64) -> ([u8; 32], Vec<u8>) {
    let stride = if block { 64 } else { 112 };
    let mut rows = vec![0xcd; cap * stride];
    for (i, n) in keys.iter().enumerate() {
        let s = (head + i) % cap * stride;
        rows[s..s + 20].copy_from_slice(&key(*n));
        let v = value(block, *n);
        rows[s + 24..s + 24 + v.len()].copy_from_slice(&v);
    }
    (
        header([cap as u64, address, head as u64, keys.len() as u64]),
        rows,
    )
}
#[test]
fn all_ring_heads_and_lengths() {
    let mut count = 0;
    for cap in 0..=19 {
        for len in 0..=cap {
            for h in 0..cap.max(1) {
                let keys: Vec<u64> = (0..len).map(|i| 2 * i as u64 + 2).collect();
                let (b, br) = ring(true, &keys, cap, h, 1);
                let (v, vr) = ring(false, &keys, cap, h, 2);
                for q in 0..=len as u64 * 2 + 3 {
                    let want = if keys.contains(&q) {
                        expected(q)
                    } else {
                        Decision::MissingValidator
                    };
                    assert_eq!(
                        inspect(&b, &v, &key(q), |p| match p {
                            1 => Some(br.as_slice()),
                            2 => Some(vr.as_slice()),
                            _ => None,
                        }),
                        Ok(want)
                    );
                    let ready = if keys.contains(&q) {
                        Decision::Ready {
                            related_key: key(q + 10000),
                        }
                    } else {
                        Decision::MissingValidator
                    };
                    assert_eq!(
                        inspect(&[0; 32], &v, &key(q), |p| {
                            assert_eq!(p, 2);
                            Some(vr.as_slice())
                        }),
                        Ok(ready)
                    );
                    count += 2;
                }
            }
        }
    }
    println!("ring oracle comparisons: {count}");
}

struct Tree {
    nodes: Vec<Vec<u8>>,
    keys: Vec<u64>,
    header: [u8; 32],
}
fn tree(block: bool, width: usize, height: usize, base: u64) -> Tree {
    fn build(t: &mut Tree, block: bool, w: usize, h: usize, base: u64, next: &mut u64) -> u64 {
        let (ko, co, eo, sz) = if block {
            (0x1c0, 0x29e, 0x2a0, 40)
        } else {
            (0x3d0, 0x4ae, 0x4b0, 88)
        };
        let id = t.nodes.len();
        t.nodes.push(vec![]);
        let mut node = vec![0xcd; eo + if h == 0 { 0 } else { 8 * (w + 1) }];
        node[co..co + 2].copy_from_slice(&(w as u16).to_le_bytes());
        for i in 0..=w {
            if h != 0 {
                let child = build(t, block, w, h - 1, base, next);
                put(&mut node, eo + 8 * i, child);
            }
            if i == w {
                break;
            }
            let n = *next;
            *next += 2;
            t.keys.push(n);
            node[ko + 20 * i..ko + 20 * (i + 1)].copy_from_slice(&key(n));
            node[8 + sz * i..8 + sz * (i + 1)].copy_from_slice(&value(block, n));
        }
        t.nodes[id] = node;
        base + id as u64
    }
    let mut t = Tree {
        nodes: vec![],
        keys: vec![],
        header: [0; 32],
    };
    let mut next = 2;
    let root = build(&mut t, block, width, height, base, &mut next);
    t.header = header([1 << 63, root, height as u64, t.keys.len() as u64]);
    t
}
#[test]
fn trees_and_mixed_storage() {
    let mut count = 0;
    for (w, h) in [
        (0, 0),
        (1, 0),
        (11, 0),
        (1, 1),
        (2, 1),
        (11, 1),
        (2, 2),
        (11, 2),
        (2, 3),
    ] {
        let b = tree(true, w, h, 100);
        let v = tree(false, w, h, 100000);
        assert_eq!(b.keys, v.keys);
        let (brh, br) = ring(true, &b.keys, b.keys.len() + 3, 2, 1);
        let (vrh, vr) = ring(false, &v.keys, v.keys.len() + 3, 2, 2);
        for q in 0..=b.keys.last().copied().unwrap_or(0) + 2 {
            for mixed in 0..3 {
                let bh = if mixed == 1 { &brh } else { &b.header };
                let vh = if mixed == 2 { &vrh } else { &v.header };
                let want = if b.keys.contains(&q) {
                    expected(q)
                } else {
                    Decision::MissingValidator
                };
                assert_eq!(
                    inspect(bh, vh, &key(q), |p| match p {
                        1 => Some(br.as_slice()),
                        2 => Some(vr.as_slice()),
                        100..=99999 => b.nodes.get((p - 100) as usize).map(Vec::as_slice),
                        100000.. => v.nodes.get((p - 100000) as usize).map(Vec::as_slice),
                        _ => None,
                    }),
                    Ok(want)
                );
                let ready = if v.keys.contains(&q) {
                    Decision::Ready {
                        related_key: key(q + 10000),
                    }
                } else {
                    Decision::MissingValidator
                };
                assert_eq!(
                    inspect(&[0; 32], vh, &key(q), |p| match p {
                        2 => Some(vr.as_slice()),
                        100000.. => v.nodes.get((p - 100000) as usize).map(Vec::as_slice),
                        _ => panic!("unexpected blocking-map access"),
                    }),
                    Ok(ready)
                );
                count += 2;
            }
        }
    }
    println!("tree/mixed oracle comparisons: {count}");
}
#[test]
fn precedence_bounds_tail_keys_and_single_wrap() {
    let empty = [0; 32];
    let (b, mut br) = ring(true, &[2], 1, 0, 1);
    let touches = Cell::new(0);
    assert_eq!(
        inspect(&b, &header([1, 2, 0, 1]), &key(2), |p| {
            assert_eq!(p, 1);
            touches.set(touches.get() + 1);
            Some(&br)
        }),
        Ok(Decision::Blocked)
    );
    assert_eq!(touches.get(), 1);
    put(&mut br, 56, 0);
    assert_eq!(
        inspect(&b, &empty, &key(2), |_| Some(&br)),
        Ok(Decision::MissingValidator)
    );
    let (v, vr) = ring(false, &[2], 1, 0, 2);
    assert_eq!(
        inspect(&b, &v, &key(2), |p| Some(if p == 1 { &br } else { &vr })),
        Ok(Decision::Ready {
            related_key: key(10002)
        })
    );
    for byte in [0, 15, 16, 19] {
        let mut q = key(2);
        q[byte] ^= 1;
        assert_eq!(
            inspect(&b, &v, &q, |p| Some(if p == 1 { &br } else { &vr })),
            Ok(Decision::MissingValidator)
        );
    }
    assert_eq!(inspect(&b, &v, &key(2), |_| None), Err(Bounds));
    assert_eq!(inspect(&b, &v, &key(2), |_| Some(&br[..63])), Err(Bounds));
    assert_eq!(
        inspect(&header([1, 1, 0, 2]), &empty, &key(2), |_| Some(&br)),
        Err(Bounds)
    );
    assert_eq!(
        inspect(
            &header([1 << 63, 0, u64::MAX, u64::MAX]),
            &empty,
            &key(2),
            |_| panic!()
        ),
        Ok(Decision::MissingValidator)
    );
    let mut t = tree(true, 1, 1, 100);
    t.nodes[0].truncate(0x2a0);
    assert_eq!(
        inspect(&t.header, &empty, &key(1), |p| t
            .nodes
            .get((p - 100) as usize)
            .map(Vec::as_slice)),
        Err(Bounds)
    );
    t.nodes[0][0x29e] = 12;
    assert_eq!(
        inspect(&t.header, &empty, &key(1), |p| t
            .nodes
            .get((p - 100) as usize)
            .map(Vec::as_slice)),
        Err(Bounds)
    );
    // Search normalizes once; caller selection uses the original head once.
    let (mut h, rows) = ring(true, &[2, 4, 6], 3, 2, 1);
    put(&mut h, 16, 5);
    assert_eq!(
        inspect(&h, &empty, &key(2), |_| Some(&rows)),
        Ok(Decision::Blocked)
    );
    assert_eq!(inspect(&h, &empty, &key(4), |_| Some(&rows)), Err(Bounds));
    assert_eq!(
        inspect(&h, &empty, &key(5), |_| Some(&rows)),
        Ok(Decision::MissingValidator)
    );
}
#[test]
fn duplicate_ring_selection_is_not_arbitrary() {
    let (h, mut rows) = ring(true, &[6, 6, 6], 3, 2, 1);
    // Wrapped physical-zero equality wins: block only that row.
    for r in rows.chunks_exact_mut(64) {
        put(r, 56, 0);
    }
    put(&mut rows, 56, 9);
    assert_eq!(
        inspect(&h, &[0; 32], &key(6), |_| Some(&rows)),
        Ok(Decision::Blocked)
    );
    let (h, mut rows) = ring(true, &[6, 6, 6], 3, 0, 1);
    put(&mut rows, 2 * 64 + 56, 7);
    assert_eq!(
        inspect(&h, &[0; 32], &key(6), |_| Some(&rows)),
        Ok(Decision::Blocked)
    );
}
