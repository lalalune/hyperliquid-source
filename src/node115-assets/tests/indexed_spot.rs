use node115_assets::{meta::FixedTickIndex, *};

#[test]
fn pair_before_lookup_before_decimal_validation() {
    // Hash(1,2,1) has tag 50 and starts at bucket 31 in a 32-bucket table.
    let mut ctrl = [255; 48];
    ctrl[31] = 50;
    let mut buckets = [0; 32];
    buckets[31] = 2;
    let table = FixedTickIndex {
        entries: &[[0, 0, 0], [0, 1, 0]],
        buckets: &buckets,
        controls: &ctrl,
        seeds: [1, 2],
    };
    let meta = SpotMeta::new(
        vec![SpotPairMeta {
            base: Token(1),
            quote: Token(7),
        }],
        vec![],
    );
    let price = |pair, table: &FixedTickIndex<'_>| {
        meta.indexed_relative_price(SpotAsset(pair), Px(1000), 0., true, table)
    };
    assert_eq!(
        price(1, &table),
        Err(MetaError::SpotPairOutOfBounds { pair: 1, len: 1 })
    );
    assert_eq!(
        price(0, &table),
        Err(MetaError::TickEntryOutOfBounds { index: 2, len: 2 })
    );
    let miss = FixedTickIndex {
        entries: &[],
        ..table
    };
    assert_eq!(
        price(0, &miss),
        Err(MetaError::SpotTokenOutOfBounds { token: 7, len: 0 })
    );
    let mut valid = buckets;
    valid[31] = 1;
    let hit = FixedTickIndex {
        buckets: &valid,
        ..table
    };
    assert_eq!(price(0, &hit), Ok(Px(2000)));
    assert_eq!(
        meta.indexed_price_divisor(SpotAsset(0), Px(1), &hit),
        Ok(1000)
    );
}
