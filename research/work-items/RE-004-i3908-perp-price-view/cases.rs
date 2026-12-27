// SPDX-License-Identifier: MIT
//! A fixture records the two validated inputs and supplies known marks
//! in place of the separate 0x4479c90 producer.
use super::*;
use std::cell::RefCell;
use std::mem::{offset_of, size_of};
type Values = Vec<(usize, u64)>;
#[derive(Default)]
struct Boundary {
    given_marks: Values,
    observed: Vec<(Values, Values)>,
}
thread_local! {
    static BOUNDARY: RefCell<Boundary> = RefCell::default();
}
const TIME: Time = [3, 5, 7];
const TAG: [u8; 21] = [41; 21];
const BOOKS: Books = [29; 512];
pub(super) fn marks(
    c: &Context,
    time: &Time,
    tag: &[u8; 21],
    spot: &Prices,
    ext: &Prices,
    books: &Books,
) -> Prices {
    assert_eq!((*time, *tag, *books), (TIME, TAG, BOOKS));
    let values = |m: &Prices| -> Values {
        let keys = (0..c.markets.len()).filter_map(|i| c.dex.checked_mul(10_000)?.checked_add(i));
        keys.filter_map(|k| Some((k, m.get(&k)?.get()))).collect()
    };
    BOUNDARY.with_borrow_mut(|state| {
        state.observed.push((values(spot), values(ext)));
        state
            .given_marks
            .iter()
            .map(|&(k, v)| (k, Px::new(v).unwrap()))
            .collect()
    })
}
fn context(dex: usize, n: usize, suppressed: &[usize]) -> Context {
    Context {
        markets: (0..n)
            .map(|_| Market {
                prefix: [0; 0x1d],
                size_decimals: 6,
                suffix: [0; 2],
            })
            .collect(),
        other: [0; 0x50 - 24],
        dex,
        other2: [0; 0x4c8 - 0x58],
        suppressed: suppressed.iter().copied().collect(),
    }
}
fn run(
    c: &Context,
    spot: Input,
    ext: Input,
    marks: Values,
    source: Source,
) -> (Output, (Values, Values)) {
    BOUNDARY.replace(Boundary {
        given_marks: marks,
        observed: Vec::new(),
    });
    let out = view(&TIME, &TAG, spot, ext, source, c, &BOOKS);
    assert_eq!(out.source, source);
    let [inputs] = BOUNDARY.take().observed.try_into().unwrap();
    (out, inputs)
}
fn empty() -> Input {
    Map::from_rows(vec![])
}
fn px(asset: u64, multiplier: i64) -> Price {
    Price { asset, multiplier }
}
#[test]
fn layout() {
    assert_eq!(size_of::<Market>(), 0x20);
    assert_eq!(offset_of!(Market, size_decimals), 0x1d);
    assert_eq!(offset_of!(Context, dex), 0x50);
    assert_eq!(offset_of!(Context, suppressed), 0x4c8);
    assert_eq!(size_of::<Time>(), 12);
    assert_eq!(size_of::<Input>(), 32);
    assert_eq!(size_of::<Prices>(), 32);
    assert_eq!(size_of::<Rows<usize, Raw>>(), 72);
    assert_eq!(size_of::<(usize, Raw)>(), 24);
    assert_eq!(size_of::<Price>(), 16);
    assert_eq!(offset_of!(Output, source), 0x48);
    assert_eq!(offset_of!(Output, messages), 0x50);
    assert_eq!(size_of::<Output>(), 0x68);
}
#[test]
fn validations_precede_lookup_suppression_exempts_only_missing() {
    let mut c = context(1, 4, &[10001, 10003]);
    c.markets[1].size_decimals = 5;
    let spot = Map::from_rows(vec![
        (10003, [0, 0, 0, 0]),
        (10001, [0, 0, 17, 0]),
        (10000, [1 << 16, 0, 25, 0]),
    ]);
    let ext = Map::from_rows(vec![
        (10000, [0, 0, 0, 0]),
        (10001, [1 << 31, 0, 1, 0]),
        (10002, [1 << 16, 0, 35, 0]),
    ]);
    let (out, inputs) = run(&c, spot, ext, vec![(10003, 6)], Source::Reference);
    assert_eq!(inputs, (vec![(10000, 2), (10001, 170)], vec![(10002, 4)]));
    assert_eq!(
        out.lists,
        [
            vec![px(10000, 2), px(10001, 170)],
            vec![px(10003, 6)],
            vec![px(10002, 4)]
        ]
    );
    assert_eq!(
        out.messages,
        [
            "Invalid oracle price asset=110003 error=Error converting float to price",
            "Invalid external perp price asset=110000 error=Error converting float to price",
            "Invalid external perp price asset=110001 error=Error converting float to price",
            "Missing price, keeping old reference price asset=110000 oracle_kind=Mark",
            "Missing price, keeping old reference price asset=110002 oracle_kind=Spot",
            "Missing price, keeping old reference price asset=110002 oracle_kind=Mark",
        ]
    );
}
#[test]
fn full_keys_and_warning_sentinel() {
    for (dex, wire) in [(0, 0), (9989, 99990000), (9990, u32::MAX)] {
        let (out, _) = run(
            &context(dex, 1, &[]),
            empty(),
            empty(),
            vec![],
            Source::Oracle,
        );
        assert!(out.lists.iter().all(Vec::is_empty));
        assert_eq!(
            out.messages,
            ["Spot", "Mark"].map(|k| format!(
                "Missing price, keeping old oracle price asset={wire} oracle_kind={k}"
            ))
        );
    }
}
#[test]
fn wrapped_deque_and_tree_both_feed_validators() {
    let mut r = VecDeque::with_capacity(4);
    for i in 0..4 {
        r.push_back((i, [0, 0, i as u32 + 1, 0]));
    }
    r.pop_front();
    r.push_back((4, [0, 0, 5, 0]));
    assert!(!r.as_slices().1.is_empty());
    let (out, inputs) = run(
        &context(0, 5, &[0]),
        Map::Ring(r),
        empty(),
        vec![],
        Source::Oracle,
    );
    assert_eq!(inputs.0, vec![(1, 2), (2, 3), (3, 4), (4, 5)]);
    assert_eq!(out.messages.len(), 4);
    for n in [64usize, 65] {
        let input = || {
            Map::from_rows(
                (0..n)
                    .rev()
                    .map(|i| (i, [0, 0, (i + 1) as u32, 0]))
                    .collect(),
            )
        };
        assert_eq!(matches!(input(), Map::Tree(_)), n > 64);
        let (out, (s, e)) = run(
            &context(0, n, &[]),
            input(),
            input(),
            (0..n).map(|k| (k, (k + 1) as u64)).collect(),
            Source::Oracle,
        );
        assert_eq!(s, e);
        assert_eq!(s.len(), n);
        for list in out.lists {
            assert_eq!(
                list,
                (0..n)
                    .map(|k| px(k as u64, k as i64 + 1))
                    .collect::<Vec<_>>()
            );
        }
        assert!(out.messages.is_empty());
    }
}
#[test]
fn checked_keys_for_nonempty_range_only() {
    let invoke = |dex, n| {
        run(
            &context(dex, n, &[]),
            empty(),
            empty(),
            vec![],
            Source::Oracle,
        )
    };
    assert!(invoke(usize::MAX, 0).0.messages.is_empty());
    assert!(std::panic::catch_unwind(|| invoke(usize::MAX, 1)).is_err());
    let max = usize::MAX / 10_000;
    let count = usize::MAX % 10_000 + 1;
    assert_eq!(invoke(max, count).0.messages.len(), 2 * count);
    assert!(std::panic::catch_unwind(|| invoke(max, count + 1)).is_err());
}
#[test]
fn rejects_wrong_dex_and_out_of_range_market() {
    for k in [0, 10001] {
        let bad = Map::from_rows(vec![(k, [0, 0, 1, 0])]);
        assert!(
            std::panic::catch_unwind(|| run(
                &context(1, 1, &[]),
                bad,
                empty(),
                vec![],
                Source::Oracle
            ))
            .is_err()
        );
    }
}
