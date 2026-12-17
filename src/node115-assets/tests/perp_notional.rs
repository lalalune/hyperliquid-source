use node115_assets::{
    Ntl, Pdi, PerpAsset, PerpAssetMeta, PerpMeta, Px, Side, Sz,
    perp_notional::{NotionalError, NotionalInputs},
};

#[test]
fn trigger_alignment_precedes_zero_size_and_bid_raises_only_effective_price() {
    let meta = PerpMeta::new(
        Pdi(0),
        vec![PerpAssetMeta {
            name: "X".into(),
            sz_decimals: 2,
            max_leverage: 1,
        }],
    );
    let id = PerpAsset(0);
    let inputs = |lots: u64, trigger: u64| {
        let q = meta
            .grid_quantities(id, 10_000, lots * 1_000_000, Some(trigger * 10_000))
            .unwrap();
        meta.notional_inputs(id, q, Px(100), Some(Side::Bid))
    };
    assert_eq!(inputs(0, 100_001), Err(NotionalError::InvalidTrigger));
    assert_eq!(inputs(0, 100_000), Ok(None));
    assert_eq!(
        inputs(2, 100_000),
        Ok(Some(NotionalInputs {
            worst: Px(100_000),
            effective: Px(110_000),
            lots: Sz(2)
        }))
    );
}

#[test]
fn only_first_product_short_circuits_the_lookup() {
    let mut inputs = NotionalInputs {
        worst: Px(u64::MAX),
        effective: Px(u64::MAX),
        lots: Sz(2),
    };
    assert_eq!(
        inputs.check(|| panic!()),
        Err(NotionalError::ExcessExposure)
    );
    inputs.worst = Px(1);
    let mut calls = 0;
    assert_eq!(
        inputs.check(|| {
            calls += 1;
            Ntl(1_250_000)
        }),
        Err(NotionalError::TierLimit(1.25))
    );
    assert_eq!(calls, 1);
}
