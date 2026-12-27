use super::*;
use std::convert::TryInto;
fn empty<K, V>() -> Map<K, V> {
    Map {
        store: Store::Large(BTreeMap::new()),
    }
}
fn signed(i: u32, quorum: bool, q: u64, t: u64) -> Signed {
    let qc = Qc {
        a: 0,
        b: 0,
        round: q,
        d: 0,
        e: 0,
        hash: Digest([0; 32]),
        signatures: empty(),
    };
    let justification = if quorum {
        Justification::Quorum(qc)
    } else {
        Justification::Timeout(Timeout {
            tc: Tc {
                round: t,
                qc,
                timeouts: empty(),
            },
            qc: None,
        })
    };
    Signed {
        proof: Signature {
            r: [0; 4],
            s: [0; 4],
            v: 0,
        },
        block: Block {
            proposer: User([0; 20]),
            parents: vec![[i as u8; 32]; 3],
            time: Time {
                date: NonZeroI32::new(1).unwrap(),
                secs: i,
                nanos: 0,
            },
            justification,
        },
    }
}
fn take<const N: usize>(bytes: &mut &[u8]) -> [u8; N] {
    let (first, rest) = bytes.split_at(N);
    *bytes = rest;
    first.try_into().unwrap()
}
fn byte(bytes: &mut &[u8]) -> u8 {
    take::<1>(bytes)[0]
}
fn read_state(data: &mut &[u8]) -> (State, usize) {
    let floor = u64::from_le_bytes(take(data));
    let tree = byte(data) != 0;
    let length = u16::from_le_bytes(take(data)) as usize;
    let head = byte(data) as usize;
    let capacity = byte(data) as usize;
    let n = byte(data) as usize;
    let mut rows = (0..length).map(|_| (take::<32>(data), signed(0, true, 0, 0)));
    let store = if tree {
        Store::Large(rows.collect())
    } else {
        let mut ring = VecDeque::with_capacity(capacity);
        for _ in 0..head {
            ring.push_back(([0; 32], signed(0, true, 0, 0)));
        }
        ring.extend(rows.by_ref().take(capacity - head));
        for _ in 0..head {
            ring.pop_front();
        }
        ring.extend(rows);
        assert_eq!(ring.len(), length);
        if head + length > capacity {
            assert_eq!(ring.as_slices().0.len(), capacity - head);
        }
        Store::Small(ring)
    };
    (
        State {
            prefix: [0; 65],
            other: [0; 20],
            floor,
            known: Map { store },
        },
        n,
    )
}

#[test]
fn replay() {
    let input = std::fs::read(std::env::var_os("BATCH_CASES").unwrap()).unwrap();
    let mut data = &input[..];
    let mut count = 0;
    let mut kept = 0;
    let mut passed = 0;
    while !data.is_empty() {
        let (state, n) = read_state(&mut data);
        let mut records = Vec::with_capacity(n);
        let mut context = [255; 6];
        let mut expected = vec![];
        let mut extra = vec![];
        let mut weak = vec![];
        let mut calls = vec![];
        for i in 0..n {
            let hash = take::<32>(&mut data);
            let quorum = byte(&mut data) != 0;
            let q = u64::from_le_bytes(take(&mut data));
            let t = u64::from_le_bytes(take(&mut data));
            let payload = signed(i as u32, quorum, q, t);
            context[i] = byte(&mut data);
            if context[i] != 255 {
                calls.push(i);
            }
            let emit = byte(&mut data);
            let size = byte(&mut data);
            let mut txs = Vec::new();
            for k in 0..size {
                let item = Arc::new(vec![i as u8, k]);
                let before = byte(&mut data);
                if before == 2 {
                    extra.push(item.clone());
                }
                assert_eq!(
                    Arc::strong_count(&item),
                    usize::from(before),
                    "case {count} i={i} k={k} at {}",
                    input.len() - data.len() - 1
                );
                weak.push((Arc::downgrade(&item), byte(&mut data)));
                txs.push(([k; 32], item));
            }
            if emit != 0 {
                expected.push((
                    i,
                    hash,
                    emit == 2,
                    size,
                    txs.as_ptr(),
                    if quorum { q } else { t },
                ));
            }
            records.push(Incoming { payload, txs, hash });
        }
        let ptr = records.as_ptr();
        CALLED.with(|v| v.borrow_mut().clear());
        let out = batch(records, &state, &context);
        assert_eq!(ptr.cast::<Accepted>(), out.as_ptr(), "in-place {count}");
        assert_eq!(out.len(), expected.len(), "output count {count}");
        CALLED.with(|v| assert_eq!(*v.borrow(), calls, "callback order {count}"));
        for (actual, (i, id, has_block, size, rows, number)) in out.iter().zip(expected) {
            assert_eq!(actual.hash, id);
            assert_eq!(actual.payload.is_some(), has_block);
            assert_eq!(actual.txs.len(), size as usize);
            assert_eq!(actual.txs.as_ptr(), rows);
            for (j, (key, bytes)) in actual.txs.iter().enumerate() {
                assert_eq!(*key, [j as u8; 32]);
                assert_eq!(**bytes, [i as u8, j as u8]);
            }
            if let Some(b) = &actual.payload {
                assert_eq!(round(b), number);
                assert_eq!(b.block.time.secs as usize, i);
                passed += 1;
            } else {
                kept += 1;
            }
        }
        for (w, n) in &weak {
            assert_eq!(w.strong_count(), usize::from(*n));
        }
        drop(out);
        drop(extra);
        assert!(weak.iter().all(|(w, _)| w.strong_count() == 0));
        count += 1;
    }
    assert_eq!((count, kept, passed), (6812, 7554, 176));
}

#[test]
fn known_precedes_floor_and_unknown_checks_it() {
    let mut known = BTreeMap::new();
    known.insert([1; 32], signed(0, true, 0, 0));
    let state = State {
        prefix: [0; 65],
        other: [0; 20],
        floor: 9,
        known: Map {
            store: Store::Large(known),
        },
    };
    let input = vec![
        Incoming {
            payload: signed(0, true, 1, 11),
            txs: vec![],
            hash: [1; 32],
        },
        Incoming {
            payload: signed(1, true, 7, 100),
            txs: vec![],
            hash: [2; 32],
        },
        Incoming {
            payload: signed(2, false, 0, 8),
            txs: vec![],
            hash: [3; 32],
        },
    ];
    CALLED.with(|v| v.borrow_mut().clear());
    let out = batch(input, &state, &[255, 255, 0, 255, 255, 255]);
    assert_eq!(out.len(), 2);
    assert_eq!(out[0].hash, [1; 32]);
    assert!(out[0].payload.is_none());
    assert_eq!(out[1].hash, [3; 32]);
    assert_eq!(round(out[1].payload.as_ref().unwrap()), 8);
    CALLED.with(|v| assert_eq!(*v.borrow(), [2]));
}

#[test]
fn maximum_round_does_not_wrap() {
    let state = State {
        prefix: [0; 65],
        other: [0; 20],
        floor: u64::MAX,
        known: empty(),
    };
    let input = vec![Incoming {
        payload: signed(0, true, u64::MAX, 0),
        txs: vec![],
        hash: [0; 32],
    }];
    let out = batch(input, &state, &[0; 6]);
    assert_eq!(out.len(), 1);
    assert_eq!(round(out[0].payload.as_ref().unwrap()), u64::MAX);
}
