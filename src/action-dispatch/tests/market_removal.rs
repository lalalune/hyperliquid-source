use action_dispatch::accounts::{
    cancellation_calls::{MarketCall, OrderIndex},
    cancellation_inputs::{Additional, Orders, Payload},
    markets::Visit,
    scheduled::Destination,
};
use std::collections::VecDeque;

fn row(id: u8) -> ([u8; 20], Orders) {
    (
        [id; 20],
        Orders {
            opaque: [id as u64; 4],
            additional: Additional::Tree(Default::default()),
            indices: Default::default(),
        },
    )
}

#[test]
fn demotion_uses_post_remove_length_even_on_miss() {
    for n in [0, 1, 30, 31, 32, 33, 64] {
        for key in [0, n / 2, n, 255] {
            let mut index = OrderIndex::Tree((0..n).map(row).collect());
            let removed = index.remove(&[key; 20]);
            assert_eq!(
                removed.map(|v| v.opaque[0]),
                (key < n).then_some(key as u64)
            );
            let keys: Vec<_> = (0..n).filter(|&x| x != key).collect();
            assert_eq!(matches!(index, OrderIndex::Deque(_)), keys.len() < 32);
            for i in 0..n {
                assert_eq!(
                    index.get(&[i; 20]).map(|v| v.opaque[0]),
                    (i != key).then_some(i as u64)
                );
            }
            if let OrderIndex::Deque(rows) = index {
                assert_eq!(rows.iter().map(|x| x.0[0]).collect::<Vec<_>>(), keys);
            }
        }
    }
}

#[test]
fn both_directions_and_ties_on_split_rows() {
    assert_eq!(std::mem::size_of::<([u8; 20], Orders)>(), 112);
    assert_eq!(std::mem::offset_of!(([u8; 20], Orders), 1), 24);
    for head in 0..16 {
        for key in 0..=15 {
            let mut rows = VecDeque::with_capacity(16);
            rows.extend((0..16).map(row));
            for _ in 0..head {
                rows.pop_front();
                rows.push_back(row(0));
            }
            rows.pop_back();
            for (i, v) in rows.iter_mut().enumerate() {
                *v = row(i as u8);
            }
            let mut index = OrderIndex::Deque(rows);
            assert_eq!(index.remove(&[key; 20]).is_some(), key < 15);
            let OrderIndex::Deque(rows) = index else {
                panic!()
            };
            let start = (head + usize::from(key <= 7)) % 16;
            assert_eq!(rows.as_slices().0.len(), rows.len().min(16 - start));
            assert!(rows
                .iter()
                .map(|v| v.1.opaque[0])
                .eq((0..15).filter(|&i| i != key as u64)));
        }
    }
}

#[test]
fn initial_miss_skips_but_empty_hit_removes() {
    let mut book = [OrderIndex::Tree([row(1)].into())];
    let dest = Destination::Spot;
    for v in [Visit::Triggers(None, [1; 20]), Visit::Market(0, [2; 20], 1)] {
        dest.cancel_market_orders(v, &mut book, &[], |_, _| panic!(), |_, _| panic!());
        assert!(matches!(book[0], OrderIndex::Tree(_)));
    }
    let mut cleaned = false;
    dest.cancel_market_orders(
        Visit::Market(0, [1; 20], 1),
        &mut book,
        &[],
        |_, _| panic!(),
        |d, v| {
            assert_eq!(d, dest);
            assert_eq!(v.opaque[0], 1);
            cleaned = true;
        },
    );
    assert!(cleaned && book[0].get(&[1; 20]).is_none());
}

#[test]
fn handlers_can_remove_or_replace_before_cleanup() {
    for dest in [Destination::Spot, Destination::Perpetual(4)] {
        for replace in [false, true] {
            let (user, mut orders) = row(1);
            orders.additional = Additional::Tree(
                [9, 2]
                    .map(|id| (id, Payload::Inline(Default::default(), 0)))
                    .into(),
            );
            let mut book = [
                OrderIndex::Tree([row(1)].into()),
                OrderIndex::Tree([(user, orders)].into()),
            ];
            let mut seen = vec![];
            let mut cleaned = None;
            dest.cancel_market_orders(
                Visit::Market(1, user, 255),
                &mut book,
                &[],
                |call, index| {
                    let MarketCall::Cancel {
                        book,
                        market,
                        user: u,
                        id,
                        reason,
                    } = call
                    else {
                        panic!()
                    };
                    assert_eq!((book, market, u, reason), (dest, 1, user, 255));
                    seen.push(id);
                    if id == 2 {
                        let OrderIndex::Tree(tree) = index else {
                            panic!()
                        };
                        tree.remove(&user);
                        if replace {
                            tree.insert(user, row(7).1);
                        }
                    }
                },
                |d, v| cleaned = Some((d, v.opaque[0])),
            );
            assert_eq!(seen, [2, 9]);
            assert_eq!(cleaned, replace.then_some((dest, 7)));
            assert!(book[0].get(&user).is_some());
            assert!(matches!(&book[1],OrderIndex::Deque(rows) if rows.is_empty()));
        }
    }
}
