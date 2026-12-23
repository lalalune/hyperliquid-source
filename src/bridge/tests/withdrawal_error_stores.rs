use bridge::state::lookup_fresh_withdrawal;
use bridge::WithdrawalMutationState;

#[test]
fn error_stores() {
    let state = WithdrawalMutationState {
        aggregate: 0,
        requests: Default::default(),
    };
    for (amount, tag) in [
        (0x0ccc_cccc_cccc_cccc_u64, 0x2b_u16),
        (0xfedc_ba98_7654_3210, 0x9b),
        (0x0ccc_cccc_cccc_cccb, 0x1a2),
        (0, 0x2b),
        (1, 0x9b),
    ] {
        let mut input = [0; 88];
        input[40..48].copy_from_slice(&amount.to_le_bytes());
        let mut helper = std::array::from_fn(|i| i as u8);
        helper[..2].copy_from_slice(&tag.to_le_bytes());
        let error = lookup_fresh_withdrawal(&state, &input, || {
            assert!(amount < 922_337_203_685_477_580);
            helper
        })
        .unwrap_err();
        for seed in [0x80, 0x40] {
            let mut output = std::array::from_fn(|i| seed ^ i as u8);
            let mut expected = output;
            if amount >= 922_337_203_685_477_580 {
                expected[..2].copy_from_slice(&[0x54, 1]);
                expected[8..16].copy_from_slice(&amount.to_le_bytes());
            } else if tag == 0x1a2 {
                expected[..2].copy_from_slice(&[0x94, 0]);
            } else {
                expected = helper;
            }
            error.write_result(&mut output);
            assert_eq!(output, expected);
            println!("image {output:02x?}");
        }
    }
}
