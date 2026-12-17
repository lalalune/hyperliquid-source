use node115_assets::{
    Pdi, PerpAsset, PerpAssetMeta, PerpMeta, Px, Side,
    perp_notional::{MarginTables, NotionalError::*, PriceRoute, TierRows},
    quantity_source::SPECIAL,
};
use std::collections::BTreeMap;

#[test]
fn selector_trigger_exposure_and_limit_precedence() {
    let meta = PerpMeta::new(
        Pdi(1),
        vec![PerpAssetMeta {
            name: "X".into(),
            sz_decimals: 2,
            max_leverage: 25,
        }],
    );
    let asset = PerpAsset(10000);
    let check = |selector, px: u64, size: u64, trigger: Option<u64>, id, oracle, owner| {
        let grid = meta
            .grid_quantities(
                asset,
                px * 10000,
                size * 1000000,
                trigger.map(|v| v * 10000),
            )
            .unwrap();
        meta.check_order_prices(
            asset,
            grid,
            Px(oracle),
            PriceRoute {
                owner,
                plain_selector: selector,
                market_trigger: Some(Side::Bid),
            },
            &MarginTables {
                ids: &[id],
                custom: &BTreeMap::from([(50, TierRows::Ring([(3, 10), (0, 25)].into()))]),
            },
        )
    };
    let plain = [0; 20];
    assert_eq!(
        check(4, 100001, 0, None, 51, 1, plain),
        Err(InvalidSelector(4))
    );
    assert_eq!(
        check(4, 100001, 0, Some(100001), 51, 1, plain),
        Err(InvalidTrigger)
    );
    assert_eq!(
        check(4, 100001, 0, Some(100000), 51, 1, plain),
        Err(InvalidLimit)
    );
    assert_eq!(
        check(1, 100001, 2, None, 51, u64::MAX, plain),
        Err(ExcessExposure)
    );
    assert_eq!(
        check(1, 100001, 2, None, 51, 1, plain),
        Err(MissingTable(51))
    );
    assert_eq!(
        check(1, 100001, 5000000, None, 0, 1, plain),
        Err(TierLimit(500000.))
    );
    assert_eq!(
        check(0, 100001, 5000000, None, 0, 1, plain),
        Err(InvalidLimit)
    );
    assert_eq!(check(1, 100000, 20000000, None, 50, 1, plain), Ok(()));
    assert_eq!(
        check(3, 100000, 20000001, None, 50, 1, plain),
        Err(TierLimit(2000000.))
    );
    assert_eq!(check(3, 100000, 20000001, None, 50, 1, SPECIAL[0]), Ok(()));
    assert_eq!(
        check(4, 1, 50000000, Some(100000), 0, 1, plain),
        Err(TierLimit(5000000.))
    );
}

#[test]
fn truncated_id_column_only_matters_when_tier_is_read() {
    let meta = PerpMeta::new(
        Pdi(4),
        vec![PerpAssetMeta {
            name: "X".into(),
            sz_decimals: 0,
            max_leverage: 25,
        }],
    );
    let asset = PerpAsset(40000);
    let route = PriceRoute {
        owner: [0; 20],
        plain_selector: 1,
        market_trigger: None,
    };
    let tables = MarginTables {
        ids: &[],
        custom: &BTreeMap::new(),
    };
    let check = |id, size| {
        let grid = meta.grid_quantities(asset, 100, size, None).unwrap();
        meta.check_order_prices(id, grid, Px(1), route, &tables)
    };
    assert_eq!(check(asset, 0), Ok(()));
    assert_eq!(check(asset, 100_000_000), Err(MissingTableId(asset)));
    assert!(matches!(
        check(PerpAsset(30000), 0),
        Err(Metadata(node115_assets::MetaError::PdiMismatch { .. }))
    ));
    assert!(matches!(
        check(PerpAsset(40001), 0),
        Err(Metadata(node115_assets::MetaError::PerpOutOfBounds { .. }))
    ));
}
