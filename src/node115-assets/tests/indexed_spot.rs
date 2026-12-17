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

#[test]
fn eighth_group_matches_before_empty_exit_and_later_bad_bucket() {
    // #115 0x3ed2180. Hash(1,2,0) starts groups at 17,33,65,113,49,1,97,81.
    // The matching lanes are visited in bit order before the empty mask.
    let mut controls = [128; 144];
    controls[81] = 117;
    controls[82] = 255;
    controls[95] = 117;
    controls[96] = 117;
    let mut buckets = [0; 128];
    buckets[95] = 1;
    buckets[96] = 2;
    let meta = SpotMeta::new(
        vec![SpotPairMeta {
            base: Token(0),
            quote: Token(1),
        }],
        vec![
            SpotTokenMeta {
                sz_decimals: 8,
                wei_decimals: 2,
            };
            2
        ],
    );
    let price = |buckets: &[usize]| {
        let table = FixedTickIndex {
            entries: &[[0, 1, 0], [0, 0, 0]],
            buckets,
            controls: &controls,
            seeds: [1, 2],
        };
        meta.indexed_relative_price(SpotAsset(0), Px(1000), 0., true, &table)
    };
    assert_eq!(price(&buckets), Ok(Px(2000)));
    buckets[95] = 0;
    assert_eq!(
        price(&buckets),
        Err(MetaError::TickEntryOutOfBounds { index: 2, len: 2 })
    );
    buckets[96] = 0;
    assert_eq!(
        price(&buckets),
        Err(MetaError::SpotDecimalUnderflow {
            quote_wei_decimals: 2,
            base_sz_decimals: 8,
        })
    );
}
