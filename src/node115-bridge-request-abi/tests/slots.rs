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

#[test]
fn ring_miss_hit_and_tag_guard() {
    let mut input = request();
    let mut rows = std::collections::VecDeque::new();
    assert_eq!(input.probe_ring(&mut rows), Some(SlotProbe::Vacant(0)));
    rows.push_front(([0; 32], [0; 9]));
    rows.push_back((input.tagged[1..].try_into().unwrap(), [u64::MAX; 9]));
    assert_eq!(
        input.probe_ring(&mut rows),
        Some(SlotProbe::Replaced {
            index: 1,
            previous: [255; 72]
        })
    );
    assert_eq!(rows[1].1[8].to_le_bytes(), [80, 81, 82, 83, 84, 85, 86, 87]);
    let old = rows.clone();
    input.tagged[32] = 127;
    assert_eq!(input.probe_ring(&mut rows), Some(SlotProbe::Vacant(1)));
    input.tagged[0] = 0;
    assert_eq!(input.probe_ring(&mut rows), None);
    assert_eq!(rows, old);
}

#[test]
fn conversion_is_only_for_misses() {
    use node115_bridge_request_abi::RingUpdate;
    let mut input = request();
    input.tagged[1..].fill(0);
    let mut rows = std::collections::VecDeque::new();
    for i in (0..64).rev() {
        input.tagged[1] = i;
        assert_eq!(input.update_ring(&mut rows), Some(RingUpdate::Inserted(0)));
    }
    let snapshot = rows.clone();
    input.tagged[1] = 64;
    assert_eq!(
        input.update_ring(&mut rows),
        Some(RingUpdate::NeedsConversion)
    );
    input.tagged[0] = 2;
    assert_eq!(input.update_ring(&mut rows), None);
    assert_eq!(rows, snapshot);
    input.tagged[0] = 1;
    input.tagged[1] = 31;
    let previous = input.auxiliary;
    input.auxiliary.fill(255);
    assert_eq!(
        input.update_ring(&mut rows),
        Some(RingUpdate::Replaced {
            index: 31,
            previous
        })
    );
    assert_eq!(rows[31].1, [u64::MAX; 9]);
}

#[test]
fn full_ring_growth_preserves_target_split() {
    use node115_bridge_request_abi::RingUpdate;
    use std::collections::VecDeque;
    let mut input = request();
    input.tagged[1..].fill(0);
    // Full eight-row rings with high segment longer, tied and shorter.
    // Append avoids an additional head change after the growth operation.
    for (head, split) in [(3, 9), (4, 4), (5, 3)] {
        let mut rows = VecDeque::with_capacity(8);
        for _ in 0..head {
            rows.push_back(([0; 32], [0; 9]));
            rows.pop_front();
        }
        for i in 0..8 {
            rows.push_back(([i; 32], [0; 9]));
        }
        input.tagged[1] = 8;
        assert_eq!(input.update_ring(&mut rows), Some(RingUpdate::Inserted(8)));
        assert_eq!(rows.capacity(), 16);
        assert_eq!(rows.as_slices().0.len(), split);
        assert!(rows.iter().enumerate().all(|(i, row)| row.0[0] == i as u8));
    }
}

#[test]
fn update_return_preserves_unwritten_bytes() {
    use node115_bridge_request_abi::RingUpdate;
    let mut out = [0xa5; 80];
    assert!(!RingUpdate::NeedsConversion.write_return(&mut out));
    assert_eq!(out, [0xa5; 80]);
    assert!(RingUpdate::Inserted(17).write_return(&mut out));
    assert_eq!(out[..8], [0; 8]);
    assert_eq!(out[8..], [0xa5; 72]);
    let previous = core::array::from_fn(|i| i as u8);
    assert!(RingUpdate::Replaced {
        index: 17,
        previous
    }
    .write_return(&mut out));
    assert_eq!(out[..8], 1u64.to_le_bytes());
    assert_eq!(out[8..], previous);
}

#[test]
fn conversion_order_and_tag_guard() {
    use node115_bridge_request_abi::WithdrawalStore::{Ring, Tree};
    let mut input = request();
    let mut out = [0xaa; 80];
    let mut store = Tree((0..31).map(|j| ([j; 32], [1; 9])).collect());
    input.tagged[0] = 2;
    assert!(!input.update_store(&mut store, &mut out));
    assert!(matches!(store, Tree(_)));
    assert_eq!(out, [0xaa; 80]);
    input.tagged[0] = 1;
    input.tagged[1..].fill(31);
    assert!(input.update_store(&mut store, &mut out));
    assert!(matches!(&store,Ring(r) if r.len()==32));
    for j in 32..64 {
        input.tagged[1..].fill(j);
        assert!(input.update_store(&mut store, &mut out));
    }
    assert!(input.update_store(&mut store, &mut out));
    assert!(matches!(&store,Ring(r) if r.len()==64));
    assert_eq!(out[8..], input.auxiliary);
    input.tagged[1..].fill(64);
    assert!(input.update_store(&mut store, &mut out));
    assert!(matches!(&store,Tree(t) if t.len()==65));
    assert_eq!(out[..8], [0; 8]);
}
