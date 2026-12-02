use node115_abci::abci_hash::{encode_reduction_node, qword_ring::reduce_qword_ring};

#[test]
fn physical_ring_matches_complete_sparse_subtree_before_at_and_after_flush() {
    let cases =
        include_str!("../../../research/work-items/RE-009-node115-ring-root-subtree/oracle.tsv");
    for line in cases.lines() {
        let mut fields = line.split_whitespace();
        let capacity: usize = fields.next().unwrap().parse().unwrap();
        let start = fields.next().unwrap().parse().unwrap();
        let count = fields.next().unwrap().parse().unwrap();
        let reference = fields.next().unwrap();
        let backing: Vec<_> = (0..capacity)
            .map(|i| {
                (i as u64)
                    .wrapping_mul(0x102030405060709)
                    .wrapping_add(0x1020304050607080)
            })
            .collect();
        let result = reduce_qword_ring(&backing, start, count).unwrap();
        let bytes = encode_reduction_node(&result).unwrap();
        let expected: Vec<_> = (0..reference.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&reference[i..i + 2], 16).unwrap())
            .collect();
        assert_eq!(
            bytes, expected,
            "capacity={capacity} start={start} count={count}"
        );
    }
}

#[test]
fn validates_the_two_contiguous_ranges_and_ignores_unused_storage() {
    assert!(reduce_qword_ring(&[], 0, 1).is_none());
    assert!(reduce_qword_ring(&[1, 2], 4, 1).is_none());
    assert!(reduce_qword_ring(&[1, 2], 0, 3).is_none());
    assert_eq!(
        reduce_qword_ring(&[1, 2, 7], 0, 2),
        reduce_qword_ring(&[1, 2, 9], 0, 2)
    );
    assert_ne!(
        reduce_qword_ring(&[1, 2, 7], 0, 2),
        reduce_qword_ring(&[2, 1, 7], 0, 2)
    );
}
