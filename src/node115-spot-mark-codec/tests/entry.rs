use node115_spot_mark_codec::{DurationEntries::*, PriceKey::*, SpotMarkKind::*};

#[test]
fn promotion_requires_a_miss_and_preserves_values() {
    let mut entries = Flat(Default::default());
    for i in (0..64).rev() {
        let v = entries.get_or_insert_duration(Pair(i, Mark));
        assert_eq!(
            (v.err_duration, v.first_err_time, v.last_err_time),
            (10., None, None)
        );
        v.err_duration = i as f64;
    }
    entries
        .get_or_insert_duration(Pair(42, Mark))
        .first_err_time = Some("old");
    assert!(matches!(entries, Flat(_)));
    entries.get_or_insert_duration(Pair(42, Spot)).last_err_time = Some("new");
    assert!(matches!(entries, Tree(_)));
    assert_eq!(
        entries.remove(Pair(42, Spot)).unwrap().last_err_time,
        Some("new")
    );
    for i in 0..64 {
        let v = entries.remove(Pair(i, Mark)).unwrap();
        assert_eq!(v.err_duration, i as f64);
        assert_eq!(v.first_err_time, (i == 42).then_some("old"));
    }
}

#[test]
fn small_tree_converts_before_insertion() {
    let mut entries = Flat(Default::default());
    for i in 0..31 {
        entries.get_or_insert_duration(Pair(i, ExternalPerp));
    }
    let Flat(rows) = entries else { unreachable!() };
    let mut entries = Tree(rows.into_iter().collect());
    entries.get_or_insert_duration(NativePx);
    assert!(matches!(entries, Flat(rows) if rows.len() == 32 && rows[0].0 == NativePx));
}
