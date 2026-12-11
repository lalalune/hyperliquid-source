use std::collections::BTreeMap;

use node115_assets::perp_categories::{PerpCategoriesInput, UnresolvedCategoryTie, project};
use node115_assets::{Pdi, PerpAsset, PerpAssetMeta, PerpMeta};

fn metadata(pdi: u64, names: &[&str]) -> PerpMeta {
    PerpMeta::new(
        Pdi(pdi),
        names
            .iter()
            .map(|name| PerpAssetMeta {
                name: (*name).into(),
                sz_decimals: 3,
                max_leverage: 10,
            })
            .collect(),
    )
}

#[test]
fn resolves_and_sorts_categories_across_dexs() {
    // Public /info documentation example, with DEX registry order and asset
    // index order deliberately different from wire name order.
    let first_dex = metadata(3, &["nq:TEST2", "nq:TEST1", "nq:TEST"]);
    let second_dex = metadata(5, &["birb:PENGU", "birb:UNANNOTATED"]);
    let first_annotations = BTreeMap::from([
        (PerpAsset(30_000), "ai".to_owned()),
        (PerpAsset(30_001), "all".to_owned()),
        (PerpAsset(30_002), "preipo".to_owned()),
    ]);
    let second_annotations = BTreeMap::from([(PerpAsset(50_000), "test_cat".to_owned())]);
    let rows = project(&[
        PerpCategoriesInput {
            metadata: &first_dex,
            annotations: &first_annotations,
        },
        PerpCategoriesInput {
            metadata: &second_dex,
            annotations: &second_annotations,
        },
    ])
    .unwrap();
    assert_eq!(
        rows,
        [
            ("birb:PENGU", "test_cat"),
            ("nq:TEST", "preipo"),
            ("nq:TEST1", "all"),
            ("nq:TEST2", "ai"),
        ],
    );
}

#[test]
fn last_equal_name_survives_the_small_sort_and_unresolved_names_are_empty() {
    let first_dex = metadata(0, &["Z", "A", "Z"]);
    let first_annotations = BTreeMap::from([
        (PerpAsset(0), "earlier".to_owned()),
        (PerpAsset(1), String::new()),
        (PerpAsset(2), "later".to_owned()),
        (PerpAsset(4), "outside universe".to_owned()),
        (PerpAsset(10_000), "wrong PDI".to_owned()),
    ]);
    let rows = project(&[PerpCategoriesInput {
        metadata: &first_dex,
        annotations: &first_annotations,
    }])
    .unwrap();
    assert_eq!(rows, [("", "wrong PDI"), ("A", ""), ("Z", "later")],);
}

#[test]
fn independently_projects_each_unresolved_asset_to_an_empty_name() {
    let dex = metadata(0, &["MATCH", ""]);
    for id in [1, 4, 10_000] {
        let annotations = BTreeMap::from([(PerpAsset(id), "category".to_owned())]);
        let rows = project(&[PerpCategoriesInput {
            metadata: &dex,
            annotations: &annotations,
        }])
        .unwrap();
        assert_eq!(rows, [("", "category")], "asset {id}");
    }
}

#[test]
fn supplies_an_empty_projection_and_bounds_large_sort_ties() {
    assert!(project(&[]).unwrap().is_empty());
    let names = (0..20).map(|i| format!("P{i:02}")).collect::<Vec<_>>();
    let names: Vec<_> = names.iter().map(String::as_str).collect();
    let first_dex = metadata(0, &names);
    let first_annotations = (0..20)
        .map(|index| (PerpAsset(index), "original".to_owned()))
        .collect();
    let second_dex = metadata(1, &["P00", "P20"]);
    let mut second_annotations = BTreeMap::from([(PerpAsset(10_001), "original".to_owned())]);
    let rows = project(&[
        PerpCategoriesInput {
            metadata: &first_dex,
            annotations: &first_annotations,
        },
        PerpCategoriesInput {
            metadata: &second_dex,
            annotations: &second_annotations,
        },
    ])
    .unwrap();
    assert_eq!(rows.len(), 21);
    assert_eq!(rows.last(), Some(&("P20", "original")));

    second_annotations.insert(PerpAsset(10_000), "different category".to_owned());
    let rows = project(&[
        PerpCategoriesInput {
            metadata: &first_dex,
            annotations: &first_annotations,
        },
        PerpCategoriesInput {
            metadata: &second_dex,
            annotations: &second_annotations,
        },
    ]);
    assert_eq!(rows, Err(UnresolvedCategoryTie { name: "P00" }));
}
