// SPDX-License-Identifier: MIT
//! Synthetic evaluator replies isolate the caller. The test code never
//! executes target bytes or makes a real notification.
use super::*;
use std::cell::RefCell;
use OracleKind::*;

type Sample = (usize, OracleKind, u64, u64, Option<i64>);
static META: Meta = Meta { _opaque: [17; 12] };
const STAMP: [u32; 3] = [0x1111, 0x2222, 0x3333];

thread_local! {
    static SEEN: RefCell<Vec<Sample>> = const {RefCell::new(Vec::new())};
    static ALERTS: RefCell<Vec<u8>> = const {RefCell::new(Vec::new())};
}

pub(super) unsafe fn external_evaluate(state: &mut [u64; 35], r: &Request) -> Option<(bool, u8)> {
    let Some(Key::Perp(idx, kind)) = r.key else {
        panic!("bad key")
    };
    assert!(std::ptr::eq(r.meta.unwrap(), &META));
    assert_eq!((r.stamp, r.flag), (STAMP, 5));
    state[0] += 1;
    SEEN.with_borrow_mut(|v| v.push((idx, kind, r.prior, r.incoming, r.product)));
    match r.incoming {
        0 => None,
        1 => Some((false, 12)),
        2 => Some((true, 8)),
        // Synthetic status exercises DL independently of AL. This does
        // not assert the real evaluator emits status 7.
        4 => Some((false, 7)),
        5 => panic!("synthetic evaluator unwind"),
        _ => Some((true, 12)),
    }
}

pub(super) unsafe fn alert(code: u8, site: &Site) {
    assert_eq!(site.file, "l1/src/clearinghouse/oracle/oracle.rs");
    assert_eq!((site.line, site.column), (335, 25));
    ALERTS.with_borrow_mut(|v| v.push(code));
}

fn oracle(row: [u64; 3], overrides: Map<usize, u64>) -> Oracle {
    Oracle {
        prices: vec![row.map(|price| Slot {
            price,
            ..Slot::default()
        })],
        reference: [0; 35],
        overrides,
    }
}

fn run(o: &mut Oracle, rows: Inputs, scale: Vec<i64>) -> BTreeSet<Key> {
    // The functions above supply both ABI boundaries.
    let held = unsafe { batch(o, &STAMP, 5, &rows, &META, scale) };
    #[cfg(not(nominal_set))]
    let held = held.into_keys().collect();
    held
}

#[test]
fn signed_conversion_precedes_scale_and_overflow() {
    let max = i64::MAX as u64;
    for (price, multiplier, expected) in [
        (0, i64::MIN, Some(0)),
        (1, i64::MIN, Some(i64::MIN)),
        (2, i64::MIN, None),
        (max, 1, Some(i64::MAX)),
        (max, -1, Some(-i64::MAX)),
        (max, 2, None),
        (max + 1, 0, None),
        (u64::MAX, -1, None),
    ] {
        assert_eq!(scaled_mark(price, 0, &[multiplier]), expected);
    }
    assert_eq!(scaled_mark(1, 1, &[4]), None);
}

#[test]
fn overrides_use_full_indices_but_only_for_mark() {
    // One ring split over both physical runs, plus a multi-level B-tree.
    let keys: Vec<_> = (1..=16).map(|i| (i * 10000, 0u64)).collect();
    let mut ring = VecDeque::with_capacity(16);
    ring.extend([(0, 0); 8]);
    ring.extend(keys[..8].iter().copied());
    ring.drain(..8);
    ring.extend(keys[8..].iter().copied());
    assert!(!ring.as_slices().1.is_empty());
    for map in [Map::Small(ring), Map::Tree(keys.into_iter().collect())] {
        let mut o = oracle([11, 21, 31], map);
        let rows = [
            vec![(9999, 1), (10000, 2), (10000, 3)],
            vec![(10000, 2), (160000, 2), (0, 1), (170000, 3)],
            vec![(10000, 0), (0, 3)],
        ];
        let result = run(&mut o, rows, vec![-3]);
        assert_eq!(
            result,
            BTreeSet::from([
                Key::Perp(10000, Spot),
                Key::Perp(0, ExternalPerp),
                Key::Perp(170000, Mark)
            ])
        );
        assert_eq!(
            SEEN.take(),
            [
                (10000, Spot, 11, 2, Some(-63)),
                (10000, Spot, 11, 3, Some(-63)),
                (0, Mark, 21, 1, Some(-63)),
                (170000, Mark, 21, 3, Some(-63)),
                (10000, ExternalPerp, 31, 0, Some(-63)),
                (0, ExternalPerp, 31, 3, Some(-63))
            ]
        );
        assert_eq!(o.reference[0], 6);
        assert_eq!(ALERTS.take(), [8]);
    }
}

#[test]
fn no_product_still_evaluates_and_zero_prior_is_valid() {
    for (mark, scale, expected) in [
        (u64::MAX, vec![0], None),
        (1 << 62, vec![2], None),
        (4, vec![], None),
        (0, vec![i64::MIN], Some(0)),
    ] {
        let mut o = oracle([0, mark, 0], Map::Tree(BTreeMap::new()));
        let result = run(&mut o, [vec![(0, 1)], vec![], vec![(0, 3)]], scale);
        assert_eq!(result, BTreeSet::from([Key::Perp(0, ExternalPerp)]));
        assert_eq!(
            SEEN.take(),
            [(0, Spot, 0, 1, expected), (0, ExternalPerp, 0, 3, expected)]
        );
        assert!(ALERTS.take().is_empty());
    }
}

#[test]
fn max_unsigned_index_and_last_status() {
    let mut o = oracle([11, 12, 13], Map::Small(VecDeque::new()));
    // 2^64-1 has local remainder 1615. The two vectors have separate limits.
    o.prices.resize(1616, [Slot::default(); 3]);
    o.prices[1615][1].price = 17;
    o.prices[1615][2].price = 19;
    let rows = [
        vec![(0, 2), (0, 4)],
        vec![(usize::MAX, 0)],
        vec![(usize::MAX, 3)],
    ];
    let result = run(&mut o, rows, vec![5; 1615]);
    assert_eq!(
        result,
        BTreeSet::from([Key::Perp(0, Spot), Key::Perp(usize::MAX, ExternalPerp)])
    );
    assert_eq!(
        SEEN.take(),
        [
            (0, Spot, 11, 2, Some(60)),
            (0, Spot, 11, 4, Some(60)),
            (usize::MAX, Mark, 17, 0, None),
            (usize::MAX, ExternalPerp, 19, 3, None)
        ]
    );
    assert_eq!(ALERTS.take(), [7]);
}

#[test]
fn empty_inputs_and_order_across_tree_splits() {
    let mut o = oracle([0, 2, 3], Map::Tree(BTreeMap::new()));
    let empty = run(&mut o, Default::default(), vec![]);
    assert!(empty.is_empty() && SEEN.take().is_empty() && ALERTS.take().is_empty());
    let rows = std::array::from_fn(|_| (0..32).rev().map(|i| (i * 10000, 3)).collect());
    let result = run(&mut o, rows, vec![1]);
    let expected: Vec<_> = (0..32)
        .flat_map(|i| [Spot, Mark, ExternalPerp].map(|k| Key::Perp(10000 * i, k)))
        .collect();
    assert_eq!(result.into_iter().collect::<Vec<_>>(), expected);
    assert_eq!(SEEN.take().len(), 96);
    assert!(ALERTS.take().is_empty());
}

#[test]
fn evaluator_unwind_skips_notification() {
    let mut o = oracle([0, 2, 3], Map::Tree(BTreeMap::new()));
    let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run(&mut o, [vec![(0, 2), (0, 5)], vec![], vec![]], vec![1]);
    }));
    assert!(unwind.is_err());
    assert_eq!(SEEN.take().len(), 2);
    assert!(ALERTS.take().is_empty());
}
