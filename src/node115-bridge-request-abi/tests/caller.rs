use node115_bridge_request_abi::{encode_withdrawal_from_caller, WithdrawalRejection};

#[test]
fn first_excluded_value_returns_original_word() {
    for word in [0x0ccc_cccc_cccc_cccc_u64, 1 << 63, u64::MAX] {
        let mut input = [0xff; 128];
        input[..8].copy_from_slice(&word.to_le_bytes());
        assert_eq!(
            encode_withdrawal_from_caller(&input),
            Err(WithdrawalRejection {
                tag: 0x154,
                scalar0: word
            })
        );
    }
}

#[test]
fn last_included_value_and_unrestricted_second_word() {
    let mut input = [0xff; 128];
    input[..8].copy_from_slice(&0x0ccc_cccc_cccc_cccb_u64.to_le_bytes());
    let encoded = encode_withdrawal_from_caller(&input).unwrap();
    assert_eq!(&encoded[120..128], &[12, 204, 204, 204, 204, 204, 204, 203]);
    assert_eq!(&encoded[152..160], &[255; 8]);
    input[16..88].fill(0);
    assert_eq!(encode_withdrawal_from_caller(&input), Ok(encoded));
}
