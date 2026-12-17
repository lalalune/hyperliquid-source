use node115_spot_mark_codec::{DurationField::*, PriceErrorDuration, PriceKey::*, SpotMarkKind::*};
use std::collections::BTreeMap;

#[test]
fn tree_keeps_values_with_keys_across_splits() {
    let mut map = BTreeMap::new();
    let mut out = vec![7];
    assert_eq!(Pxdg.append_tree(&mut out, &map, true), Ok(false));
    assert_eq!(Mpcg.append_tree(&mut out, &map, true), Ok(true));
    assert_eq!(out, b"\x07\xa4mpcg\x90");
    let ordered: Vec<_> = [UsdtUsdcPx, NativePx]
        .into_iter()
        .chain(
            [0, 1, 1 << 63, u64::MAX]
                .into_iter()
                .flat_map(|n| [Spot, Mark, ExternalPerp].map(move |k| Pair(n, k))),
        )
        .enumerate()
        .map(|(i, k)| {
            (
                k,
                PriceErrorDuration {
                    err_duration: i as f64,
                    first_err_time: Some("t"),
                    last_err_time: None,
                },
            )
        })
        .collect();
    map.extend(ordered.iter().rev().copied());
    for field in [Pxdg, Mpcg] {
        for named in [false, true] {
            let mut expected = out.clone();
            field
                .append_ring(&mut expected, &ordered, 0, ordered.len(), named)
                .unwrap();
            assert_eq!(field.append_tree(&mut out, &map, named), Ok(true));
            assert_eq!(out, expected);
        }
    }
}
