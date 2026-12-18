use crate::prices::PerpMeta;
#[inline(never)]
pub fn collect(first: &Map, second: &Map, third: &Map, meta: &PerpMeta) -> Vec<[Option<Price>; 3]> {
    meta.assets()
        .map(move |asset| {
            prices(View {
                first,
                asset: &asset,
                second,
                third,
            })
        })
        .collect()
}

#[test]
fn three_maps_by_dex() {
    use crate::prices::PerpRow;
    let mut meta = PerpMeta {
        rows: vec![],
        words: [0; 7],
        dex: 3,
    };
    let a = Map::Small(VecDeque::from([(30001, [1; 4])]));
    let b = Map::Large(BTreeMap::from([(30000, [2; 4])]));
    let c = Map::Large(BTreeMap::from([(1, [3; 4]), (30001, [4; 4])]));
    assert!(collect(&a, &b, &c, &meta).is_empty());
    meta.rows = (0..3)
        .map(|_| PerpRow {
            words: [0; 3],
            bytes: [0; 5],
            size_decimals: 0,
            pad: [0; 2],
        })
        .collect();
    assert_eq!(
        collect(&a, &b, &c, &meta),
        [
            [None, Some([2; 4]), None],
            [Some([1; 4]), None, Some([4; 4])],
            [None; 3],
        ]
    );
    meta.dex = u64::MAX;
    assert!(std::panic::catch_unwind(|| collect(&a, &b, &c, &meta)).is_err());
    meta.rows.clear();
    assert!(collect(&a, &b, &c, &meta).is_empty());
}
