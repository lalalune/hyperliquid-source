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

#[test]
fn threshold_crosses_on_promotion_then_late_replacement_skips_checks() {
    use node115_bridge_request_abi::{SelectionUpdate, WithdrawalStore};
    let mut out = [0x99; 112];
    let mut input = [0; 128];
    input[16] = 77;
    let mut reply = [0xff; 112];
    reply[..2].copy_from_slice(&[0xa2, 1]);
    let mut request =
        prepare_withdrawal(&input, &[0; 20], &[0; 21], || reply, |_| true, &mut out).unwrap();
    let mut store = WithdrawalStore::Ring((0..64).map(|k| ([k; 32], [0; 9])).collect());
    let mut selected = None;
    assert_eq!(
        request.apply_paired(
            &mut selected,
            &mut store,
            |_| true,
            |s| matches!(s, WithdrawalStore::Tree(t) if t.len() == 65),
            &mut out,
        ),
        Some(SelectionUpdate::Selected)
    );
    assert_eq!(selected, Some(request.keys.nested));
    assert_eq!(&out[..2], &[0xa2, 1]);
    assert_eq!(&out[2..], &[0x99; 110]);
    request.auxiliary[0] = 88;
    assert_eq!(
        request.apply_paired(&mut selected, &mut store, |_| true, |_| panic!(), &mut out),
        Some(SelectionUpdate::Updated)
    );
    let WithdrawalStore::Tree(tree) = &store else {
        panic!()
    };
    assert_eq!(tree[&[0xff; 32]][0], 88);
    request.tagged[0] = 0;
    let before = out;
    assert_eq!(
        request.apply_paired(&mut selected, &mut store, |_| true, |_| panic!(), &mut out),
        None
    );
    assert_eq!(out, before);
}
