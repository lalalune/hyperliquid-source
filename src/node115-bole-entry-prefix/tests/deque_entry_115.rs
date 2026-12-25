#[path = "../deque_entry.rs"]
mod deque_entry;
use deque_entry::{advance, search, Row, Step};
use node115_bole_entry_prefix::{Frontier, Inputs, LookupLane};
use std::collections::VecDeque;

fn input(primary: u64) -> Inputs<'static> {
    Inputs {
        primary,
        primary_len: 16,
        indices: &[0, 2, 99],
        occupied: &[7, 0, 0],
        header: 5,
        map_len: 0,
        auxiliary: 123,
        float_bits: 0x7ff8_0000_0000_0055,
    }
}

// Rotate a full allocation before writing distinct payloads in logical order.
fn ring(keys: &[u64], head: usize) -> VecDeque<Row> {
    let mut rows = VecDeque::with_capacity(keys.len());
    rows.resize_with(keys.len(), || Row {
        key: 0,
        value: [0; 22],
    });
    for _ in 0..head {
        let first = rows.pop_front().unwrap();
        rows.push_back(first);
    }
    for (i, (row, key)) in rows.iter_mut().zip(keys).enumerate() {
        row.key = *key;
        row.value[2] = 900 + i as u64;
    }
    assert_eq!(rows.as_slices().1.len(), head);
    rows
}

#[test]
fn every_split_and_gap() {
    let keys = [1, 3, 6, 9, 15];
    for head in 0..5 {
        let rows = ring(&keys, head);
        for primary in 1..16 {
            let index = keys.iter().position(|&k| k == primary);
            let insertion = keys.iter().filter(|&&k| k < primary).count();
            assert_eq!(search(&rows, &primary), index.ok_or(insertion));
            for start in [0, u64::MAX - 1, u64::MAX] {
                let mut counter = start;
                let expected = index.map_or(Step::Stop(Frontier::Returned2), |i| Step::Prepare {
                    primary,
                    secondary: 2,
                    auxiliary: 123,
                    float_bits: input(primary).float_bits,
                    previous_counter: start,
                    row_word: 900 + i as u64,
                });
                assert_eq!(advance(input(primary), &rows, &mut counter), Some(expected));
                assert_eq!(
                    counter,
                    if index.is_some() && start != u64::MAX {
                        start + 1
                    } else {
                        start
                    }
                );
            }
        }
    }
}

#[test]
fn split_equality_uses_first_wrapped_row() {
    // 0x4556456 returns with RDX = capacity - head, bypassing both loops.
    let keys = [1, 3, 3, 3, 8];
    let rows = ring(&keys, 3);
    assert_eq!(search(&rows, &3), Ok(2));
    assert_eq!(search(&ring(&keys, 0), &3), Ok(3));
    let mut counter = 7;
    assert!(matches!(
        advance(input(3), &rows, &mut counter),
        Some(Step::Prepare { row_word: 902, .. })
    ));
    assert_eq!(counter, 8);
}

#[test]
fn no_store_before_hit() {
    let mut counter = 17;
    assert_eq!(
        advance(input(1), &VecDeque::new(), &mut counter),
        Some(Step::Stop(Frontier::Returned2))
    );
    let rows = ring(&[1, 2, 3, 4, 5], 0);
    let mut i = input(1);
    i.indices = &[99, 2];
    assert_eq!(
        advance(i, &rows, &mut counter),
        Some(Step::Stop(Frontier::SecondaryGuard {
            index: 99,
            length: 3
        }))
    );
    let mut i = input(1);
    i.header = 1 << 63;
    i.map_len = 1;
    assert!(matches!(
        advance(i, &rows, &mut counter),
        Some(Step::Stop(Frontier::Lookup {
            lane: LookupLane::A,
            ..
        }))
    ));
    let mut i = input(1);
    i.primary_len = 17;
    assert_eq!(advance(i, &rows, &mut counter), None);
    assert_eq!(counter, 17);
}
