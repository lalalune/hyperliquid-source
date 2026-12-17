use node115_digest_vote_admission::{Voter, support::replace_flat_hit};

#[test]
fn wrapped_hit_preserves_other_rows_key_and_alignment_gap() {
    for (stride, key_len, voter) in [
        (96, 20, Voter::Key20([1; 20])),
        (104, 32, Voter::Key32([1; 32])),
    ] {
        let mut rows = vec![9; stride * 3];
        rows[..key_len].fill(1);
        let mut expected = rows.clone();
        let incoming = std::array::from_fn(|i| i as u8);
        expected[stride - 72..stride].copy_from_slice(&incoming);
        assert_eq!(
            replace_flat_hit(&mut rows, 2, 2, 1, voter, incoming),
            Some([9; 72])
        );
        assert_eq!(rows, expected);
        for (head, len, rank) in [(2, 2, 2), (3, 1, 0), (0, 4, 0), (2, 2, 0), (0, 0, 0)] {
            assert_eq!(
                replace_flat_hit(&mut rows, head, len, rank, voter, [0; 72]),
                None
            );
        }
        rows[key_len - 1] ^= 1;
        expected[key_len - 1] ^= 1;
        assert_eq!(replace_flat_hit(&mut rows, 2, 2, 1, voter, [0; 72]), None);
        assert_eq!(
            replace_flat_hit(&mut rows[1..], 0, 1, 0, voter, [0; 72]),
            None
        );
        assert_eq!(rows, expected);
    }
}
