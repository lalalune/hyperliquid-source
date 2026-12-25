// Run on the independently built Rust model only.
fn boundaries() {
    use std::mem::{offset_of, size_of};
    assert_eq!(size_of::<(usize, Position)>(), 72);
    assert_eq!(size_of::<Book>(), 72);
    assert_eq!(offset_of!(Book, count), 32);
    assert_eq!(offset_of!(Position, opaque), 24);
    assert_eq!(offset_of!(Position, funding), 32);
    assert_eq!(offset_of!(Position, extra), 48);
    assert_eq!(offset_of!(Context, notify), 24);
    assert_eq!(offset_of!(PerpMeta, pdi), 80);
    assert_eq!(size_of::<Args>(), 32);
    assert_eq!(offset_of!(Args, price), 0);
    assert_eq!(offset_of!(Args, delta), 8);
    assert_eq!(offset_of!(Args, floor), 16);
    assert_eq!(offset_of!(Args, cap), 24);

    let mut meta = state();
    meta.pdi = 1;
    let mut book = empty();
    let mut totals = L1Map::new();
    let mut cash = 77;
    let mut ctx = Context {
        key: [0; 20],
        notify: None,
    };
    let mut apply = |book: &mut Book,
                     totals: &mut L1Map<usize, SignedSz>,
                     cash: &mut i64,
                     meta: &PerpMeta,
                     asset,
                     price,
                     delta| {
        let args = Args {
            price: &price,
            delta: &delta,
            floor: &0,
            cap: &1,
        };
        catch_unwind(AssertUnwindSafe(|| {
            store(book, asset, meta, Some(totals), &mut ctx, cash, &args)
        }))
        .is_ok()
    };
    // Bad market and out-of-range index both stop before insertion.
    for asset in [0, 9_999, 10_001, 20_000, usize::MAX] {
        assert!(!apply(
            &mut book,
            &mut totals,
            &mut cash,
            &meta,
            asset,
            1,
            2
        ));
        assert!(book.positions.is_empty() && totals.is_empty());
        assert_eq!((book.count, cash), (0, 77));
    }
    // Force a wrapped VecDeque. Both the insertion index and then the occupied
    // key below lie after the physical wrap. The values are logically sorted.
    let mut rows = std::collections::VecDeque::with_capacity(8);
    for key in 9_991..9_998 {
        rows.push_back((key, initial(10_000, &meta)));
    }
    rows.drain(..5);
    for key in [9_998, 9_999, 10_001, 10_002] {
        rows.push_back((key, initial(10_000, &meta)));
    }
    assert!(!rows.as_slices().1.is_empty());
    book.positions = L1Map::Small(rows);
    assert!(apply(
        &mut book,
        &mut totals,
        &mut cash,
        &meta,
        10_000,
        2,
        3
    ));
    assert_eq!(
        (book.count, cash, totals.get(&10_000).unwrap().0),
        (1, 71, 3)
    );
    assert_eq!(book.positions.len(), 7);
    let L1Map::Small(rows) = &book.positions else {
        panic!("unexpected promotion")
    };
    assert!(rows.as_slices().1.iter().any(|(key, _)| *key == 10_000));
    assert_eq!(book.positions.get(&9_999).unwrap().size, 0);
    assert_eq!(book.positions.get(&10_001).unwrap().size, 0);

    // A hit bypasses a now-empty universe. Rejecting the price preserves all
    // occupied state. Accepting the close changes just that row and totals.
    meta.universe.clear();
    assert!(!apply(
        &mut book,
        &mut totals,
        &mut cash,
        &meta,
        10_000,
        u64::MAX,
        -3
    ));
    assert_eq!(book.positions.get(&10_000).unwrap().size, 3);
    assert_eq!(
        (book.count, cash, totals.get(&10_000).unwrap().0),
        (1, 71, 3)
    );
    assert!(apply(
        &mut book,
        &mut totals,
        &mut cash,
        &meta,
        10_000,
        2,
        -3
    ));
    assert_eq!(
        (book.count, cash, totals.get(&10_000).unwrap().0),
        (0, 77, 0)
    );

    // A failing absolute-value conversion in the aggregate comes after the
    // position, balance and count commits. price = 1 keeps the product valid.
    cash = i64::MIN;
    assert!(!apply(
        &mut book,
        &mut totals,
        &mut cash,
        &meta,
        10_000,
        1,
        i64::MIN
    ));
    assert_eq!(book.positions.get(&10_000).unwrap().size, i64::MIN);
    assert_eq!(
        (book.count, cash, totals.get(&10_000).unwrap().0),
        (1, 0, 0)
    );
}
