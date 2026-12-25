// SPDX-License-Identifier: MIT
use super::*;
use book::{Leverage, Position, EVENTS};
use rows::AssetMap;
use std::collections::VecDeque;
use std::mem::{offset_of, size_of};
use std::panic::{catch_unwind, AssertUnwindSafe};

type Input = (u64, Position);

fn position(key: u64, size: i64, mode: u32) -> Input {
    (
        key,
        Position {
            leverage: Leverage {
                mode,
                by: 1.try_into().unwrap(),
                raw_usd: -1,
            },
            size,
            words: [u64::MAX; 5],
        },
    )
}

fn marks(values: &[u64]) -> Vec<Row> {
    values
        .iter()
        .map(|&mark| Row {
            before: [u64::MAX; 4],
            mark,
            after: [u64::MAX; 7],
        })
        .collect()
}

fn both(input: &[Input]) -> [Positions; 2] {
    [
        Positions(AssetMap::Flat(input.to_vec().into())),
        Positions(AssetMap::Tree(input.iter().copied().rev().collect())),
    ]
}

#[test]
fn layout() {
    assert_eq!(size_of::<Input>(), 72);
    assert_eq!(offset_of!(Input, 1) + offset_of!(Position, leverage), 8);
    assert_eq!(offset_of!(Input, 1) + offset_of!(Position, size), 24);
    assert_eq!(size_of::<rows::PositionIter<'_>>(), 72);
    assert_eq!((size_of::<Row>(), offset_of!(Row, mark)), (96, 32));
    assert_eq!(size_of::<Entry>(), 32);
    assert_eq!(
        [
            offset_of!(Entry, 0),
            offset_of!(Entry, 1),
            offset_of!(Entry, 2),
            offset_of!(Entry, 3)
        ],
        [0, 8, 16, 24]
    );
}

#[test]
fn skipped_rows_never_index_and_zero_total_never_debits() {
    let skipped = [
        position(9, 3, 1),
        position(17, 1, 2),
        position(u64::MAX, 0, 0),
    ];
    for p in both(&[]).into_iter().chain(both(&skipped)) {
        let mut cash = Ntl(12);
        let rows = gather(&p, &vec![], &1, &3, &7, &mut cash);
        assert_eq!((rows.len(), rows.capacity(), cash), (0, 0, Ntl(12)));
    }
    for p in both(&[position(0, -3, 0), position(10_000, 4, 0)]) {
        let mut cash = Ntl(-7);
        assert!(gather(&p, &marks(&[2]), &0, &1, &100, &mut cash).is_empty());
        assert_eq!(cash, Ntl(-7));
    }
}

#[test]
fn selected_words_and_unsigned_remainder() {
    // The first two outputs are the prior flat collector's two-row fixture.
    let mut oracle = marks(&[10, 20]);
    oracle.resize_with(1616, || Row {
        before: [0; 4],
        mark: u64::MAX,
        after: [0; 7],
    });
    oracle[1615].mark = 0;
    let entries = [
        position(999, 10, 1),
        position(10_000, 3, 0),
        position(10_001, -2, 0),
        position(19_999, 0, 0),
        position(29_999, 17, 2),
        position(u64::MAX, -5, 0),
    ];
    for p in both(&entries) {
        let mut cash = Ntl(1000);
        let rows = gather(&p, &oracle, &100, &u64::MAX, &100, &mut cash);
        assert_eq!(
            rows,
            [
                (10_000, 3, Ntl(0), Ntl(30)),
                (10_001, -2, Ntl(80), Ntl(-40)),
                (u64::MAX, -5, Ntl(0), Ntl(0))
            ]
        );
        assert_eq!((cash, rows.capacity()), (Ntl(930), 4));
    }
}

#[test]
fn every_ring_split_and_deep_tree() {
    let check = |p: Positions, count: usize| {
        let mut cash = Ntl(1);
        let rows = gather(&p, &marks(&[2]), &3, &0, &-5, &mut cash);
        assert_eq!(rows.len(), count);
        assert_eq!(cash, Ntl(1 + 3 * count as i64));
        for (i, row) in rows.iter().enumerate() {
            assert_eq!(*row, (i as u64 * 10_000, 1, Ntl(-5), Ntl(2)));
        }
    };
    let all: Vec<_> = (0..1500).map(|i| position(i * 10_000, 1, 0)).collect();
    for n in [1, 4, 5, 64, 65] {
        for split in 1..=n {
            let mut ring = VecDeque::from(all[..n].to_vec());
            ring.rotate_right(split);
            for (dst, src) in ring.iter_mut().zip(&all) {
                *dst = *src;
            }
            assert_eq!(ring.as_slices().0.len(), split);
            check(Positions(AssetMap::Flat(ring)), n);
        }
    }
    check(
        Positions(AssetMap::Tree(all.iter().copied().rev().collect())),
        all.len(),
    );
}

#[test]
fn divide_before_scale_and_round_to_binary64() {
    let px = (1u64 << 53) + 1;
    let converted = f64::from_bits(0x4352_aaaa_aaaa_aaaa) as i64;
    assert_ne!(converted, (7.0 * px as f64 / 3.0) as i64);
    for p in both(&[position(0, 1, 0), position(10_000, 1, 0)]) {
        let mut cash = Ntl(0);
        let rows = gather(&p, &marks(&[px]), &3, &17, &7, &mut cash);
        for (k, _, delta, product) in rows {
            assert!(k == 0 || k == 10_000);
            assert_eq!(
                (delta, product),
                (Ntl(converted - px as i64), Ntl(px as i64))
            );
        }
        assert_eq!(cash, Ntl(-2 * converted));
    }
}

#[test]
fn returning_saturation_sink_in_both_passes() {
    for (sz, scale, start, delta, end, events) in [
        (i64::MIN, 1, 0, i64::MAX, i64::MIN, 3),
        (2, i64::MIN, 0, i64::MIN, i64::MAX, 4),
        (1, 1, i64::MIN, 0, i64::MIN, 2),
        (-1, 1, 2, 2, 0, 0),
    ] {
        for p in both(&[position(0, sz, 0), position(10_000, sz, 0)]) {
            EVENTS.set(0);
            let mut cash = Ntl(start);
            let rows = gather(&p, &marks(&[1]), &1, &0, &scale, &mut cash);
            assert_eq!(
                rows,
                [
                    (0, sz, Ntl(delta), Ntl(sz)),
                    (10_000, sz, Ntl(delta), Ntl(sz))
                ]
            );
            assert_eq!((cash, EVENTS.get()), (Ntl(end), events));
        }
    }
}

#[test]
fn invalid_oracle_before_zero_total_and_after_debits() {
    // The same bounds and unwrap branches in the first call and in the copied iterator.
    for (px, message) in [
        (None, "index out of bounds"),
        (Some(1 << 63), "Option::unwrap"),
        (Some(i64::MAX as u64), "Option::unwrap"),
    ] {
        let mut oracle = marks(&[2]);
        if let Some(px) = px {
            oracle.extend(marks(&[px]));
        }
        for prior in [0, 1, 5] {
            let mut input: Vec<_> = (0..prior).map(|i| position(i * 10_000, 1, 0)).collect();
            input.push(position(prior * 10_000 + 1, 2, 0));
            for p in both(&input) {
                let mut cash = Ntl(50);
                let total = u64::from(prior != 0);
                let error = catch_unwind(AssertUnwindSafe(|| {
                    gather(&p, &oracle, &total, &0, &1, &mut cash)
                }))
                .unwrap_err();
                let text = error
                    .downcast_ref::<String>()
                    .map(String::as_str)
                    .or_else(|| error.downcast_ref::<&str>().copied())
                    .unwrap();
                assert!(text.contains(message), "{text}");
                assert_eq!(cash, Ntl(50 - 2 * prior as i64));
            }
        }
    }
}
