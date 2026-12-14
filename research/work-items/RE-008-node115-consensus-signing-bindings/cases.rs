#![forbid(unsafe_code)]
#[path = "write.rs"]
mod enc;
use enc::*;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const A: [u8; 20] = [0x11; 20];
const B: [u8; 20] = [0x22; 20];

fn output(start: Vec<u8>) -> EncVec {
    Buffer {
        header: [0; 2],
        writer: VecWriter { buf: start },
    }
}

fn counter(n: usize) -> EncSize {
    Buffer {
        header: [0; 2],
        writer: SizeWriter { bytes_written: n },
    }
}

fn check_fixture(case: &str, buf: &EncVec) {
    let rows = include_str!("../RE-008-node115-consensus-signing/fixtures.tsv");
    let row = rows
        .lines()
        .find(|s| s.split('\t').next() == Some(case))
        .unwrap();
    let got: String = buf.writer.buf.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(got, row.split('\t').nth(1).unwrap(), "{case}");
}

#[test]
fn peer_and_signature() {
    let mut out = output(vec![4]);
    write_peer(
        &Peer {
            value: u64::MAX,
            first: Addr20(A),
            second: Addr20(B),
            code: 65536,
        },
        &mut out,
    )
    .unwrap();
    check_fixture("peer", &out);
    let mut limbs = output(vec![]);
    write_signature(
        &SignatureView {
            r: [0, 250, 251, 65535],
            s: [65536, u32::MAX as u64, 1 << 32, u64::MAX],
            recovery: &1,
        },
        &mut limbs,
    )
    .unwrap();
    assert_eq!(
        limbs.writer.buf,
        [
            0, 250, 251, 251, 0, 251, 255, 255, 252, 0, 0, 1, 0, 252, 255, 255, 255, 255, 253, 0,
            0, 0, 0, 1, 0, 0, 0, 253, 255, 255, 255, 255, 255, 255, 255, 255, 1,
        ]
    );
}

fn values(ring: bool, a: u64, b: u64) -> Values {
    if ring {
        let mut v = VecDeque::with_capacity(2);
        v.push_back((B, 0));
        v.push_back((A, a));
        v.pop_front();
        v.push_back((B, b));
        assert!(!v.as_slices().1.is_empty());
        Values::Ring(v)
    } else {
        Values::Tree(BTreeMap::from([(B, b), (A, a)]))
    }
}

fn status(name: &str, snapshot: Option<Snapshot>) {
    let s = Status {
        snapshot,
        w: 251,
        k: u32::MAX,
        pair: SignedPair(i64::MIN, 1 << 32),
        a: Addr20(A),
    };
    let mut out = output(vec![3]);
    write_status(&s, &mut out).unwrap();
    check_fixture(name, &out);
    let mut n = counter(1);
    count(&s, &mut n).unwrap();
    assert_eq!(n.writer.bytes_written, out.writer.buf.len());
}

#[test]
fn all_optional_fields_and_wrapped_deques() {
    status("absent", None);
    status(
        "empty",
        Some(Snapshot {
            inner: SnapshotInner {
                optional_pair: None,
                optional_set: None,
            },
            map: Values::Tree(BTreeMap::new()),
        }),
    );
    for ring in [false, true] {
        for pair in 0..=1 {
            for set in 0..=1 {
                status(
                    &format!("status{pair}{set}"),
                    Some(Snapshot {
                        inner: SnapshotInner {
                            optional_pair: (pair == 1).then(|| Pair {
                                map: values(!ring, 250, 65536),
                                set: BTreeSet::from([B, A]),
                            }),
                            optional_set: (set == 1).then(|| BTreeSet::from([B])),
                        },
                        map: values(ring, 251, u64::MAX),
                    }),
                );
            }
        }
    }
}

#[test]
fn multiple_tree_levels_sorted_and_counted() {
    let mut map = BTreeMap::new();
    let mut set = BTreeSet::new();
    for i in (0u8..=250).rev() {
        map.insert([i; 20], i as u64);
        set.insert([i; 20]);
    }
    let mut out = output(vec![]);
    let mut n = counter(0);
    write_tree(&map, &mut out).unwrap();
    count_tree(&map, &mut n).unwrap();
    write_set(&set, &mut out).unwrap();
    count_set(&set, &mut n).unwrap();
    let mut expected = vec![251, 251, 0];
    for i in 0u8..=250 {
        expected.extend([i; 21]);
    }
    expected.extend([251, 251, 0]);
    for i in 0u8..=250 {
        expected.extend([i; 20]);
    }
    assert_eq!(out.writer.buf, expected);
    assert_eq!(n.writer.bytes_written, expected.len());
}

#[test]
#[should_panic(expected = "attempt to add with overflow")]
fn checked_size_overflow() {
    count_ring(&VecDeque::new(), &mut counter(usize::MAX)).unwrap();
}
