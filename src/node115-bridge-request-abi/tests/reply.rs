use node115_bridge_request_abi::withdrawal_reply;

#[test]
fn early_writes_preserve_unrelated_bytes() {
    let mut first = [0x77; 21];
    first[0] = 1;
    let mut output = [0xcc; 112];
    let mut expected = output;
    expected[..2].copy_from_slice(&[126, 0]);
    expected[8..16].fill(0x77);
    assert_eq!(
        withdrawal_reply(&[0; 20], &first, || panic!(), &mut output),
        None
    );
    assert_eq!(output, expected);
    first[0] = 0;
    expected[..2].copy_from_slice(&[46, 1]);
    assert_eq!(
        withdrawal_reply(&[0; 20], &first, || panic!(), &mut output),
        None
    );
    assert_eq!(output, expected);
}

#[test]
fn require_full_tag_before_extracting_payload() {
    let mut reply = core::array::from_fn(|i| i as u8);
    reply[0] = 0xa2;
    reply[1] = 0;
    let mut output = [0; 112];
    assert_eq!(
        withdrawal_reply(&[0; 20], &[0; 21], || reply, &mut output),
        None
    );
    assert_eq!(output, reply);
    reply[1] = 1;
    assert_eq!(
        withdrawal_reply(&[0; 20], &[0; 21], || reply, &mut output),
        Some(core::array::from_fn(|i| i as u8 + 2))
    );
    assert_eq!(output[1], 0);
}
