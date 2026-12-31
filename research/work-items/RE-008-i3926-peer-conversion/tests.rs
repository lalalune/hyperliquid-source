// SPDX-License-Identifier: MIT
//! Reuse the original net-utils cases with concrete block layouts.
use super::*;
use std::{collections::BTreeMap, num::NonZeroI32, path::PathBuf, sync::Weak};

include!("cases.rs");

fn map<K, V>() -> Map<K, V> {
    Map {
        store: Store::Large(BTreeMap::new()),
    }
}
fn qc(round: u64, id: Hash) -> Qc {
    Qc {
        a: 0,
        b: 0,
        round,
        d: 0,
        e: 0,
        hash: Digest(id),
        signatures: map(),
    }
}
fn signed(index: usize, spec: &Spec) -> Signed {
    let (round_a, round) = match spec.rounds {
        (Some(a), Some(r)) => (a, r),
        _ if spec.variant == b'a' => (spec.round, 0),
        _ => (0, spec.round),
    };
    let link = h(spec.link);
    let justification = match spec.variant {
        b'a' => Justification::Quorum(qc(round_a, link)),
        b'b' => Justification::Timeout(Timeout {
            tc: Tc {
                round,
                qc: qc(round_a, link),
                timeouts: map(),
            },
            qc: None,
        }),
        b'd' => Justification::Timeout(Timeout {
            tc: Tc {
                round,
                qc: qc(round_a, [13; 32]),
                timeouts: map(),
            },
            qc: Some(qc(4, link)),
        }),
        _ => panic!("unexpected variant"),
    };
    let parents = spec
        .hashes
        .as_ref()
        .unwrap_or(&spec.txs)
        .iter()
        .map(|t| keccak256(t))
        .collect();
    Signed {
        proof: Signature {
            r: [0; 4],
            s: [0; 4],
            v: 0,
        },
        block: Block {
            proposer: User([spec.hash; 20]),
            parents,
            justification,
            time: Time {
                date: NonZeroI32::new(1).unwrap(),
                secs: index as u32,
                nanos: 0,
            },
        },
    }
}
#[test]
fn layout_and_selectors() {
    use std::mem::{offset_of, size_of};
    type Output = VerifiedPayload<Signed, Vec<u8>>;
    assert_eq!(offset_of!(Signed, block), 0);
    assert_eq!(offset_of!(Block, parents), 0);
    assert_eq!(offset_of!(Block, justification), 24);
    assert_eq!(offset_of!(Entry, 1), 376);
    assert_eq!(offset_of!(Output, payload), 0);
    assert_eq!(offset_of!(Output, txs), 376);
    assert_eq!(offset_of!(Output, hash), 400);
    assert_eq!(size_of::<(Hash, Arc<Vec<u8>>)>(), 40);
    for (tag, offset) in [(b'a', 104), (b'b', 96), (b'd', 240)] {
        let p = signed(0, &b(1, 2, 7).v(tag));
        assert_eq!(
            p.link() as *const Hash as usize - &p as *const Signed as usize,
            offset
        );
        assert_eq!(p.round(), 7);
    }
}
#[test]
fn typed_cases() {
    let text = std::fs::read_to_string(PathBuf::from(env!("VECTORS"))).unwrap();
    let cases = cases();
    let rows: Vec<_> = text.lines().skip(1).collect();
    assert_eq!(rows.len(), 26);
    let mut checked = 0;
    for ((name, specs, want, floor), row) in cases.iter().zip(rows.iter()) {
        let mut expected: Vec<_> = row.split('\t').map(str::to_owned).collect();
        assert_eq!(*name, expected[0]);
        expected.remove(7); // scripted drop sequence belongs to interpreter
        if specs.iter().any(Option::is_none) {
            assert!(matches!(*name, "none_first" | "none_second"));
            continue;
        }
        assert_eq!(run(name, specs, *want, *floor), expected, "case {name}");
        checked += 1;
    }
    assert_eq!(checked, 24);
}

// Adapted from src/net-utils/src/tcp/peer_response/replay_115.rs.
fn run(name: &str, specs: &[Option<Spec>], want: u8, floor: u64) -> Vec<String> {
    let mut keep = vec![];
    let mut arcs: Vec<(usize, usize, Weak<Vec<u8>>)> = vec![];
    let mut entries = vec![];
    for (index, spec) in specs.iter().enumerate() {
        let spec = spec.as_ref().unwrap();
        let payload = signed(index, spec);
        let mut txs = vec![];
        for (k, bytes) in spec.txs.iter().enumerate() {
            let tx = Arc::new(bytes.clone());
            arcs.push((index, k, Arc::downgrade(&tx)));
            if spec.shared {
                keep.push(tx.clone());
            }
            txs.push(tx);
        }
        entries.push((payload, txs));
    }
    CALLS.with(|n| n.set(0));
    let out = convert(
        entries,
        &Request {
            want: h(want),
            floor,
        },
    );
    let calls = CALLS.with(|n| n.get());
    let label = |tx: &Arc<Vec<u8>>| {
        let (i, k, _) = arcs
            .iter()
            .find(|(_, _, w)| w.as_ptr() == Arc::as_ptr(tx))
            .expect("known transaction");
        format!("arc{i}.{k}")
    };
    let strong = arcs
        .iter()
        .map(|(_, _, w)| w.strong_count().to_string())
        .collect::<Vec<_>>()
        .join(",");
    let row = match &out {
        None => vec![
            name.into(),
            "none".into(),
            String::new(),
            String::new(),
            String::new(),
            calls.to_string(),
            String::new(),
            strong,
        ],
        Some(items) => {
            for item in items {
                assert_eq!(
                    item.hash,
                    h(specs[item.payload.block.time.secs as usize]
                        .as_ref()
                        .unwrap()
                        .hash)
                );
                assert!(item
                    .txs
                    .iter()
                    .all(|(hash, tx)| keccak256(tx.as_ref()) == *hash));
            }
            let sources: Vec<String> = items
                .iter()
                .map(|e| e.payload.block.time.secs.to_string())
                .collect();
            let mut shown = sources
                .iter()
                .take(6)
                .cloned()
                .collect::<Vec<_>>()
                .join(",");
            if sources.len() > 6 {
                shown += &format!("..{}", sources.last().unwrap());
            }
            let pairs = items
                .iter()
                .take(3)
                .filter(|e| !e.txs.is_empty())
                .map(|e| {
                    e.txs
                        .iter()
                        .map(|(_, tx)| label(tx))
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .collect::<Vec<_>>()
                .join(";");
            vec![
                name.into(),
                "some".into(),
                items.len().to_string(),
                items.capacity().to_string(),
                shown,
                calls.to_string(),
                pairs,
                strong,
            ]
        }
    };
    drop(keep);
    row
}
