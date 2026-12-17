//! Target-grounded and adversarial tests for node #115 priority-three normal-path
//! projection (FDEs 0x1839480..0x1839913, 0x2fbf570..0x2fbfa03, 0x48117a0..0x4811c33;
//! target SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

use node115_priority_three::{Projection, node115_priority_probe, project};

#[test]
fn all_256_bytes_match_ieee754_binary64_bits() {
    for b in 0u8..=255 {
        let expected_bits = (b as f64).to_bits();
        let p = project([b, b, b], 0x1000, 0).expect("qualified input must succeed");
        assert_eq!(p.next_cursor, 0x1003);
        assert_eq!(p.next_count, 3);
        assert_eq!(p.control_words, [0, 0]);
        assert_eq!(p.value_bits, [expected_bits, expected_bits, expected_bits]);
        assert_eq!(p.marker, 0);
    }
}

#[test]
fn distinct_lanes_preserve_order_and_power_of_two_edges() {
    let triples: [[u8; 3]; 7] = [
        [0, 1, 255],
        [255, 128, 0],
        [1, 2, 3],
        [3, 4, 7],
        [63, 64, 65],
        [127, 128, 129],
        [253, 254, 255],
    ];
    for triple in triples {
        let p = project(triple, 0x2001, 42).expect("qualified triple");
        assert_eq!(
            p,
            Projection {
                next_cursor: 0x2004,
                next_count: 45,
                control_words: [0, 0],
                value_bits: [
                    (triple[0] as f64).to_bits(),
                    (triple[1] as f64).to_bits(),
                    (triple[2] as f64).to_bits(),
                ],
                marker: 0,
            }
        );
    }
}

#[test]
fn cursor_and_count_boundaries_and_overflow_refusal() {
    // Null cursor refused
    assert_eq!(project([0, 0, 0], 0, 0), None);
    assert_eq!(project([1, 2, 3], 0, 10), None);

    // Minimum valid cursor and unaligned coordinates
    for cursor in [1u64, 2, 3, 7, 0x1001, 0x1002, 0x1003] {
        let p = project([5, 10, 15], cursor, 0).expect("valid cursor");
        assert_eq!(p.next_cursor, cursor + 3);
        assert_eq!(p.next_count, 3);
    }

    // Exact upper boundaries (u64::MAX - 3) succeed
    let at_max = project([1, 127, 255], u64::MAX - 3, u64::MAX - 3)
        .expect("MAX - 3 must be accepted");
    assert_eq!(at_max.next_cursor, u64::MAX);
    assert_eq!(at_max.next_count, u64::MAX);

    // Overflowing cursor refused
    for bad_cursor in [u64::MAX - 2, u64::MAX - 1, u64::MAX] {
        assert_eq!(project([1, 2, 3], bad_cursor, 0), None);
    }

    // Overflowing count refused
    for bad_count in [u64::MAX - 2, u64::MAX - 1, u64::MAX] {
        assert_eq!(project([1, 2, 3], 16, bad_count), None);
    }
}

#[test]
fn probe_c_abi_writes_exact_nine_words_on_qualified_input() {
    let mut out = [0xDEAD_BEEF_CAFE_BABEu64; 9];
    unsafe {
        node115_priority_probe(out.as_mut_ptr(), 0x4005, u64::MAX - 3, 0, 42, 255);
    }
    assert_eq!(out[0], 1);
    assert_eq!(out[1], 0x4008);
    assert_eq!(out[2], u64::MAX);
    assert_eq!(out[3], 0);
    assert_eq!(out[4], 0);
    assert_eq!(out[5], (0.0f64).to_bits());
    assert_eq!(out[6], (42.0f64).to_bits());
    assert_eq!(out[7], (255.0f64).to_bits());
    assert_eq!(out[8], 0);
}

#[test]
fn probe_c_abi_refusal_sets_word0_zero_and_leaves_tail_untouched() {
    let cases = [
        (0u64, 0u64),
        (u64::MAX - 2, 0u64),
        (u64::MAX, 0u64),
        (0x1000, u64::MAX - 2),
        (0x1000, u64::MAX),
    ];
    for (cursor, count) in cases {
        let canary = 0xA5A5_5A5A_1234_5678u64;
        let mut out = [canary; 9];
        unsafe {
            node115_priority_probe(out.as_mut_ptr(), cursor, count, 9, 8, 7);
        }
        assert_eq!(out[0], 0);
        for word in &out[1..] {
            assert_eq!(*word, canary, "refusal must not overwrite tail words");
        }
    }
}
