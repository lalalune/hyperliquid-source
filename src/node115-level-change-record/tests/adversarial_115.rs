use node115_level_change_record::{replacement, selected_consumer_payload, Input, Route};

fn base_input(old_size: u64, new_size: u64) -> Input {
    Input {
        old_size,
        new_size,
        object_b0: 0x0123_4567_89ab_cdef,
        caller_word: 0xfedc_ba98_7654_3210,
        object_f0: 0xdead_beef_cafe_babe,
        identity_f8: core::array::from_fn(|i| (i as u8).wrapping_mul(11).wrapping_add(3)),
        byte_d2: 0x7a,
    }
}

#[test]
fn equal_sizes_short_circuit_for_extreme_values_and_both_routes() {
    for route in [Route::Spot, Route::Perpetual] {
        for size in [0u64, 1, 10_000, i64::MAX as u64, u64::MAX] {
            assert_eq!(replacement(base_input(size, size), route), None);
        }
    }
}

#[test]
fn route_record_widths_match_node115_event_strides() {
    assert_eq!(Route::Spot.record_width(), 712);
    assert_eq!(Route::Perpetual.record_width(), 696);
}

#[test]
fn prefix_layout_and_opaque_tail_match_exact_offsets() {
    let input = base_input(0, u64::MAX);
    let rec = replacement(input, Route::Spot).expect("distinct sizes");
    assert_eq!(rec.route, Route::Spot);
    let read_u64 = |off: usize| -> u64 {
        let bytes: [u8; 8] = core::array::from_fn(|i| rec.prefix[off + i].expect("initialized"));
        u64::from_le_bytes(bytes)
    };
    assert_eq!(read_u64(0), 2);
    assert_eq!(read_u64(8), 2);
    assert_eq!(read_u64(16), 0);
    assert_eq!(read_u64(24), u64::MAX);
    assert_eq!(read_u64(32), input.object_b0);
    assert_eq!(read_u64(40), input.caller_word);
    assert_eq!(read_u64(48), input.object_f0);
    for (i, &b) in input.identity_f8.iter().enumerate() {
        assert_eq!(rec.prefix[56 + i], Some(b));
    }
    assert_eq!(rec.prefix[76], Some(0x7a));
    assert_eq!(&rec.prefix[77..80], &[None, None, None]);
}

#[test]
fn consumer_payload_slices_bytes_8_through_80_and_distinguishes_direction() {
    let inc = replacement(base_input(10, 25), Route::Perpetual).unwrap();
    let dec = replacement(base_input(25, 10), Route::Perpetual).unwrap();
    let p_inc = selected_consumer_payload(&inc);
    let p_dec = selected_consumer_payload(&dec);
    assert_ne!(p_inc, p_dec);
    assert_eq!(p_inc[..], inc.prefix[8..80]);
    assert_eq!(p_inc[68], Some(0x7a));
    assert_eq!(&p_inc[69..72], &[None, None, None]);
}
