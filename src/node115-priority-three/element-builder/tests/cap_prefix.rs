use node115_element_builder::{CAP_LIMIT, CapRejection, ReservePatch};

#[test]
fn aggregate_borrow_preempts_user_caps_but_not_aggregate_supply() {
    let mut patch = ReservePatch {
        borrow_mint_cap: Some(CAP_LIMIT),
        supply_mint_cap: Some(CAP_LIMIT - 1),
        supply_user_mint_cap: Some(u64::MAX),
        ..Default::default()
    };
    assert_eq!(patch.check_caps(), Err(CapRejection::TagWithOne));
    patch.supply_mint_cap = Some(CAP_LIMIT);
    assert_eq!(patch.check_caps(), Err(CapRejection::TagOnly));
    patch.supply_mint_cap = None;
    patch.borrow_mint_cap = None;
    let mut out = [0xa5; 16];
    patch.check_caps().unwrap_err().write_prefix(&mut out);
    assert_eq!(&out[..8], &340_u64.to_le_bytes());
    assert_eq!(&out[8..], &[0xa5; 8]);
}
