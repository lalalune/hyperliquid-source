use node115_assets::{
    MetaError, Pdi, PerpAsset, PerpAssetMeta, PerpMeta, Px, Sz,
    perp_grid::{GridError, GridQuantities},
};

#[test]
fn wire_conversion_preserves_rejection_order() {
    let meta = PerpMeta::new(
        Pdi(1),
        vec![PerpAssetMeta {
            name: "X".into(),
            sz_decimals: 3,
            max_leverage: 1,
        }],
    );
    let id = PerpAsset(10_000);
    let convert = |p, s, t| meta.grid_quantities(id, p, s, t);
    assert_eq!(convert(0, 1, Some(0)), Err(GridError::InvalidPrice));
    assert_eq!(convert(100_000, 1, Some(0)), Err(GridError::InvalidSize));
    assert_eq!(convert(100_000, 0, Some(1)), Err(GridError::InvalidPrice));
    assert_eq!(
        convert(200_000, 0, Some(300_000)),
        Ok(GridQuantities {
            limit: Px(2),
            lots: Sz(0),
            trigger: Some(Px(3))
        })
    );
    assert_eq!(convert(200_000, 100_000, None).unwrap().trigger, None);
    assert!(matches!(
        meta.price_from_wire(PerpAsset(0), 0),
        Err(GridError::Metadata(MetaError::PdiMismatch { .. }))
    ));
}
