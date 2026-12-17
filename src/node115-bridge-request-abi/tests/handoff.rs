use node115_bridge_request_abi::{prepare_withdrawal, WITHDRAWAL_LIMIT};

#[test]
fn reject_before_reply_or_membership() {
    let mut output = [0xef; 112];
    let mut input = [0; 128];
    input[..8].copy_from_slice(&WITHDRAWAL_LIMIT.to_le_bytes());
    assert!(prepare_withdrawal(
        &input,
        &[0; 20],
        &[0; 21],
        || panic!(),
        |_| panic!(),
        &mut output
    )
    .is_none());
    assert_eq!(&output[..2], &[0x54, 1]);
    assert_eq!(&output[8..16], &input[..8]);
    input[7] = 0;
    assert!(prepare_withdrawal(
        &input,
        &[0; 20],
        &[0; 21],
        || [7; 112],
        |_| panic!(),
        &mut output
    )
    .is_none());
    assert_eq!(output, [7; 112]);
}

#[test]
fn miss_only_sets_tag() {
    let mut output = [0x55; 112];
    let mut reply = [0; 112];
    reply[..2].copy_from_slice(&[0xa2, 1]);
    let input = core::array::from_fn(|i| i as u8);
    assert!(prepare_withdrawal(
        &input,
        &[0; 20],
        &[0; 21],
        || reply,
        |keys| {
            assert_eq!(keys.outer.address, input[88..108]);
            assert_eq!(keys.nested.address, input[108..128]);
            false
        },
        &mut output
    )
    .is_none());
    assert_eq!(&output[..2], &[0x94, 0]);
    assert_eq!(&output[2..], &[0x55; 110]);
}
