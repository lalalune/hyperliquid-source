use node115_bridge_request_abi::{prepare_withdrawal, SlotProbe, WithdrawalInputs};

fn request() -> WithdrawalInputs {
    let mut reply = [0; 112];
    reply[..2].copy_from_slice(&[0xa2, 1]);
    reply[33] = 0x80;
    prepare_withdrawal(
        &core::array::from_fn(|i| i as u8),
        &[0; 20],
        &[0; 21],
        || reply,
        |_| true,
        &mut [0; 112],
    )
    .unwrap()
}

#[test]
fn tree_snapshot_guards_and_tail() {
    let mut input = request();
    let mut node = [0; 0x484];
    node[0x482] = 1;
    assert_eq!(input.probe_tree_node(&mut node), Some(SlotProbe::Vacant(1)));
    node[31] = 0x80;
    node[0x1af] = 99;
    let mut previous = [0; 72];
    previous[71] = 99;
    assert_eq!(
        input.probe_tree_node(&mut node),
        Some(SlotProbe::Replaced { index: 0, previous })
    );
    assert_eq!(node[0x1af], 87);
    assert_eq!(input.probe_tree_node(&mut node[..0x483]), None);
    input.tagged[0] = 2;
    assert_eq!(input.probe_tree_node(&mut node), None);
    input.tagged[0] = 1;
    node[0x482] = 12;
    let original = node;
    assert_eq!(input.probe_tree_node(&mut node), None);
    assert_eq!(node, original);
}
