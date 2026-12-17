use node115_abci::abci_hash::{
    ReductionNode, ReductionRow, compute_reduction_node_root, compute_reduction_tree_root,
    encode_reduction_node,
};

#[test]
fn root_leaf_is_hashed_as_a_messagepack_string() {
    let digest = core::array::from_fn(|i| [0x00, 0x0f, 0x80, 0xff][i % 4]);
    let node = ReductionNode::Leaf(digest);
    let preimage = encode_reduction_node(&node).unwrap();
    assert_eq!(&preimage[..4], b"\xd9\x420x");
    assert_eq!(&preimage[4..], b"000f80ff".repeat(8));
    assert_eq!(
        compute_reduction_node_root(&node).unwrap(),
        [
            0x2d, 0x73, 0xd6, 0xe9, 0xda, 0x94, 0x73, 0x82, 0xfd, 0xa7, 0xc6, 0x62, 0x87, 0x9f,
            0xfe, 0xcc, 0xc7, 0x12, 0xdf, 0x63, 0xb, 0xeb, 0xe6, 0xed, 0xdb, 0x6d, 0xd0, 0x4c,
            0xdd, 0xb3, 0xc1, 0x79
        ],
    );
    assert_ne!(compute_reduction_node_root(&node).unwrap(), digest);
}

#[test]
fn nested_root_uses_the_existing_reduction_tree_contract() {
    let rows = vec![ReductionRow {
        index: 3,
        value: ReductionNode::Leaf([0xab; 32]),
    }];
    let expected = compute_reduction_tree_root(&rows).unwrap();
    assert_eq!(
        compute_reduction_node_root(&ReductionNode::Nested(rows)).unwrap(),
        expected
    );
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn recursive_row_matches_both_node115_drop_loops() {
    use std::mem::{offset_of, size_of};

    // 0x2312020 and 0x5b26420 both test the discriminant at +8,
    // use the vector at +16 and advance to the next row at +48.
    assert_eq!(offset_of!(ReductionRow, index), 0);
    assert_eq!(offset_of!(ReductionRow, value), 8);
    assert_eq!(size_of::<ReductionNode>(), 40);
    assert_eq!(size_of::<ReductionRow>(), 48);
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn direct_pair_writer_finds_payloads_at_native_offsets() {
    let rows = [
        ReductionRow {
            index: 127,
            value: ReductionNode::Leaf([0xab; 32]),
        },
        ReductionRow {
            index: 128,
            value: ReductionNode::Nested(Vec::new()),
        },
    ];
    let ReductionNode::Leaf(bytes) = &rows[0].value else {
        unreachable!()
    };
    let ReductionNode::Nested(children) = &rows[1].value else {
        unreachable!()
    };
    assert_eq!(
        std::ptr::from_ref(bytes).addr() - std::ptr::from_ref(&rows[0]).addr(),
        9
    );
    assert_eq!(
        std::ptr::from_ref(children).addr() - std::ptr::from_ref(&rows[1]).addr(),
        16
    );

    let mut expected = b"\x92\x92\x7f\xd9\x420x".to_vec();
    expected.extend_from_slice(&b"ab".repeat(32));
    expected.extend_from_slice(b"\x92\xcc\x80\x90");
    let tree = ReductionNode::Nested(rows.into());
    assert_eq!(encode_reduction_node(&tree).unwrap(), expected);
}
