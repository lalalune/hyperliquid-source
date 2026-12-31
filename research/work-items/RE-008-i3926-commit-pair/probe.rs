// SPDX-License-Identifier: MIT
// Layouts adapted from RE-010-i11390-state-part-clones/harness/src/main.rs.
// All fields of the 72-byte proof are opaque. Nothing signs or verifies messages.
#![allow(dead_code)]
#[cfg(not(test))]
mod allocator;
use std::collections::{BTreeMap, VecDeque};
#[cfg(not(test))]
use std::hint::black_box;
use std::num::NonZeroI32;
use std::sync::Arc;
/// Two-form map: a ring of rows, or a tree.
#[derive(Clone)]
enum Store<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
#[derive(Clone)]
pub struct Map<K, V> {
    store: Store<K, V>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub [u8; 20]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hash(pub [u8; 32]);
/// 12 bytes with a nonzero first word, as chrono's `NaiveDateTime`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time {
    date: NonZeroI32,
    secs: u32,
    nanos: u32,
}
#[derive(Clone, Copy)]
pub struct Signature {
    r: [u64; 4],
    s: [u64; 4],
    v: u8,
}
/// Generic, so its clone is not reduced to a plain copy before monomorphization.
#[derive(Clone)]
pub struct Digest<T>(T);
#[derive(Clone)]
pub struct Qc {
    a: u64,
    b: u64,
    round: u64,
    d: u64,
    e: u64,
    hash: Digest<[u8; 32]>,
    signatures: Map<User, Signature>,
}
#[derive(Clone)]
pub struct Tc {
    round: u64,
    qc: Qc,
    timeouts: Map<User, (u64, Signature)>,
}
#[derive(Clone)]
pub struct Timeout {
    tc: Tc,
    qc: Option<Qc>,
}
#[derive(Clone)]
pub enum Justification {
    Quorum(Qc),
    Timeout(Timeout),
}
#[derive(Clone)]
pub struct Block {
    proposer: User,
    parents: Vec<Hash>,
    time: Time,
    justification: Justification,
}
#[derive(Clone)]
pub struct Signed {
    proof: Signature,
    block: Block,
}
pub struct Commit {
    current: Signed,
    successor: Option<(Signed, Qc)>,
}
use rows::{Item, Txs};
#[inline]
fn round(b: &Signed) -> u64 {
    match &b.block.justification {
        Justification::Quorum(q) => q.round,
        Justification::Timeout(t) => t.tc.round,
    }
}
#[inline(never)]
pub fn assemble(b: &Signed, next: &Signed, q: &Qc, txs: Txs) -> (Arc<Commit>, Arc<Txs>) {
    let successor = (round(next).saturating_add(1) == round(b).saturating_add(2))
        .then(|| (next.clone(), q.clone()));
    let txs = Arc::new(txs);
    let block = Arc::new(Commit {
        current: b.clone(),
        successor,
    });
    (block, txs)
}
const _: () = {
    assert!(size_of::<Signed>() == 376);
    assert!(size_of::<Qc>() == 104);
    assert!(size_of::<Commit>() == 856);
    assert!(size_of::<Item>() == 40);
};
#[cfg(not(test))]
fn main() {
    black_box(assemble as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blob() -> Signature {
        Signature {
            r: [7; 4],
            s: [8; 4],
            v: 9,
        }
    }
    fn empty<K, V>() -> Map<K, V> {
        Map {
            store: Store::Large(BTreeMap::new()),
        }
    }
    fn certificate(round: u64, ring: bool) -> Qc {
        let mut signatures = empty();
        if ring {
            signatures.store = Store::Small([(User([8; 20]), blob())].into());
        } else if let Store::Large(m) = &mut signatures.store {
            m.insert(User([8; 20]), blob());
        }
        Qc {
            a: 10,
            b: 20,
            round,
            d: 30,
            e: 40,
            hash: Digest([3; 32]),
            signatures,
        }
    }
    fn signed(round: u64, timeout: bool, marker: u8) -> Signed {
        let justification = if timeout {
            Justification::Timeout(Timeout {
                tc: Tc {
                    round,
                    qc: certificate(3, false),
                    timeouts: empty(),
                },
                qc: None,
            })
        } else {
            Justification::Quorum(certificate(round, false))
        };
        Signed {
            block: Block {
                proposer: User([marker; 20]),
                parents: vec![Hash([marker; 32])],
                time: Time {
                    date: NonZeroI32::new(1).unwrap(),
                    secs: 0,
                    nanos: 0,
                },
                justification,
            },
            proof: blob(),
        }
    }
    #[test]
    fn fields() {
        use std::mem::{offset_of, size_of};
        assert_eq!(offset_of!(Signed, block), 0);
        assert_eq!(offset_of!(Signed, proof), 304);
        assert_eq!(offset_of!(Block, justification), 24);
        assert_eq!(offset_of!(Qc, round), 48);
        assert_eq!(offset_of!(Tc, round), 136);
        assert_eq!(offset_of!(Commit, successor), 376);
        assert_eq!(size_of::<Item>(), 40);
        assert_eq!(offset_of!(Item, data), 32);
    }
    #[test]
    fn ordinary_and_saturated() {
        let m = u64::MAX;
        let mut accepted = 0;
        for (a, b, keep) in [
            (0, 0, false),
            (0, 1, true),
            (4, 5, true),
            (4, 6, false),
            (5, 4, false),
            (m - 3, m - 2, true),
            (m - 3, m - 1, false),
            (m - 2, m - 1, true),
            (m - 2, m, true),
            (m - 1, m, true),
            (m, m - 1, true),
            (m, m, true),
            (m, 0, false),
        ] {
            for mask in 0..8 {
                let first = signed(a, mask & 1 != 0, 17);
                let second = signed(b, mask & 2 != 0, 34);
                let qc = certificate(7, mask & 4 != 0);
                let (c, txs) = assemble(&first, &second, &qc, Vec::new());
                assert_eq!(round(&c.current), a);
                assert!(txs.is_empty());
                assert_eq!(c.successor.is_some(), keep);
                if let Some((row, q)) = &c.successor {
                    assert_eq!(round(row), b);
                    assert_eq!(row.block.proposer.0, [34; 20]);
                    assert_eq!(q.round, 7);
                    accepted += 1;
                }
            }
        }
        assert_eq!(accepted, 64);
    }

    #[test]
    fn owned_records_and_moved_vector() {
        let item = Arc::new(vec![7, 8, 9]);
        let txs = vec![
            Item {
                key: [1; 4],
                data: item.clone(),
            },
            Item {
                key: [2; 4],
                data: item.clone(),
            },
        ];
        let ptr = txs.as_ptr();
        let mut first = signed(1, false, 12);
        let mut child = signed(2, true, 14);
        let mut qc = certificate(11, false);
        let (result, owned) = assemble(&first, &child, &qc, txs);
        assert_eq!(owned.as_ptr(), ptr);
        assert_eq!(Arc::strong_count(&result), 1);
        assert_eq!(Arc::strong_count(&owned), 1);
        assert_eq!(Arc::strong_count(&item), 3);
        first.block.parents.clear();
        child.block.parents.clear();
        if let Store::Large(m) = &mut qc.signatures.store {
            m.clear();
        }
        let (next, q) = result.successor.as_ref().unwrap();
        assert_eq!(result.current.block.parents[0].0, [12; 32]);
        assert_eq!(next.block.parents[0].0, [14; 32]);
        assert!(matches!(&q.signatures.store,Store::Large(t) if t.len()==1));
        drop(owned);
        assert_eq!(Arc::strong_count(&item), 1);
    }
}
