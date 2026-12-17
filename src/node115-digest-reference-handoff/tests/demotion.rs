use node115_digest_reference_handoff::timer::*;
use std::{cell::Cell, collections::BTreeMap};

const STOP: u64 = 0x8000_0000_0000_0001;

fn tree(n: usize, stop: usize) -> BTreeMap<u64, [u64; 9]> {
    (0..n)
        .rev()
        .map(|i| {
            let mut row = core::array::from_fn(|j| (10 * i + j) as u64);
            row[8] = STOP;
            if i == stop {
                row[0] = STOP;
            } else if i % 2 == 0 {
                row[0] = STOP - 1;
            } else {
                row[0] = STOP + 1;
            }
            (i as u64, row)
        })
        .collect()
}

fn check(side: VoteHistory, rows: BTreeMap<u64, [u64; 9]>) {
    match side {
        VoteHistory::Tree(t) => {
            assert!(rows.len() >= 32);
            assert_eq!(t, rows);
        }
        VoteHistory::Flat(r) => {
            assert!(rows.len() <= 31);
            assert_eq!(r.capacity(), rows.len());
            let mut expected: Vec<_> = rows.into_iter().map(|(k, v)| HistoryRow(k, v)).collect();
            if let Some(end) = expected.iter().position(|r| r.1[0] == STOP) {
                expected.truncate(end);
            }
            assert_eq!(r.as_slices(), (expected.as_slice(), [].as_slice()));
        }
    }
}

#[test]
fn two_independent_descriptors() {
    let mut cases = 0;
    for a in [0, 1, 11, 12, 30, 31, 32, 33, 64] {
        for b in [0, 1, 11, 12, 30, 31, 32, 33, 64] {
            for stop in 0..=a + b {
                let all = tree(a + b, stop);
                let mut left = VoteHistory::Tree(all.clone());
                let right = left.split_off(a as u64);
                check(left, all.range(..a as u64).map(|(&k, &v)| (k, v)).collect());
                check(
                    right,
                    all.range(a as u64..).map(|(&k, &v)| (k, v)).collect(),
                );
                cases += 1;
            }
        }
    }
    println!("{cases} split cases");
}

#[test]
fn recheck_changes_representation_then_splits_flat() {
    let mut history = VoteHistory::Tree(tree(65, 65));
    let mut producer = PendingProducer {
        pending: PendingStorage::Tree(Default::default()),
        watermark: 50090,
        match_word: 0xff00,
    };
    let calls = Cell::new(0);
    let batch = [
        (50033u64, 0u64),
        (50034, STOP + 1),
        (50037, STOP - 1),
        (50040, STOP),
        (50091, 0),
    ]
    .map(|(key, tag)| {
        let mut row = [0xff; 104];
        row[..8].copy_from_slice(&key.to_le_bytes());
        row[8..16].copy_from_slice(&tag.to_le_bytes());
        row
    });
    assert_eq!(
        producer.apply_history_rows(&mut history, 50034, Clock(20, 1, 0), &batch, || calls
            .set(calls.get() + 1)),
        Some(3)
    );
    assert_eq!(
        (producer.watermark, producer.match_word, calls.get()),
        (50090, 1, 3)
    );
    check(history, tree(65, 65).into_iter().skip(37).collect());
    let PendingStorage::Ring { len, .. } = producer.pending else {
        panic!()
    };
    assert_eq!(len, 3);
}
