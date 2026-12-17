use node115_spot_mark_codec::{
    DurationEntries::*, DurationField::*, PriceErrorDuration, PriceKey::*, SpotMarkKind::*,
};

#[test]
fn shrink_then_reset_both_scalar_keys() {
    let value = PriceErrorDuration {
        err_duration: 10.,
        first_err_time: Some("t"),
        last_err_time: None,
    };
    let mut entries = Tree(
        (0..31)
            .map(|i| (Pair(i, Mark), value))
            .chain([(UsdtUsdcPx, value), (NativePx, value)])
            .collect(),
    );
    assert_eq!(entries.remove(UsdtUsdcPx), Some(value));
    assert!(matches!(entries, Tree(_)));
    assert_eq!(entries.remove(UsdtUsdcPx), None);
    assert!(matches!(entries, Tree(_)));
    assert_eq!(entries.remove(NativePx), Some(value));
    assert!(matches!(entries, Flat(_)));
    for i in (0..31).rev() {
        assert_eq!(entries.remove(Pair(i, Spot)), None);
        assert_eq!(entries.remove(Pair(i, Mark)), Some(value));
    }
    let mut bytes = vec![];
    assert_eq!(entries.append_field(&mut bytes, Pxdg, true), Ok(false));
    assert_eq!(entries.append_field(&mut bytes, Mpcg, false), Ok(true));
    assert_eq!(bytes, [0x90]);
}

#[test]
fn short_tree_miss_still_converts() {
    let mut entries = Tree(Default::default());
    assert_eq!(entries.remove(NativePx), None);
    assert!(matches!(entries, Flat(rows) if rows.is_empty()));
}
