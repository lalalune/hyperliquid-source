use node115_u64_reader_state::{Error, decode_u64_bytes32};

#[test]
fn scalar_errors_precede_second_charge_and_charge_precedes_short_tail() {
    assert_eq!(decode_u64_bytes32(&[], Some(7)), Err(Error::Limit));
    assert_eq!(
        decode_u64_bytes32(&[253, 1], Some(8)),
        Err(Error::UnexpectedEnd { additional: 7 })
    );
    assert_eq!(decode_u64_bytes32(&[1], Some(39)), Err(Error::Limit));
    for available in 0..32 {
        assert_eq!(
            decode_u64_bytes32(&[1; 32][..=available], Some(40)),
            Err(Error::UnexpectedEnd {
                additional: 32 - available as u64
            })
        );
    }
}

#[test]
fn wire_width_changes_consumption_at_fixed_limit() {
    let block = core::array::from_fn(|i| i as u8);
    for scalar in [&[1][..], &[253, 1, 0, 0, 0, 0, 0, 0, 0]] {
        let input = [scalar, &block, &[255]].concat();
        assert_eq!(decode_u64_bytes32(&input, Some(39)), Err(Error::Limit));
        assert_eq!(
            decode_u64_bytes32(&input, Some(40)),
            Ok((1, block, scalar.len() + 32))
        );
    }
}
