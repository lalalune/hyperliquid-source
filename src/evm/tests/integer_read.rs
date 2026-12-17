use evm::system::{decode_integer_read, IntegerReadError::*, IntegerReadInput::*};

#[test]
fn width_and_tail_depend_on_callback() {
    let mut data = [0xff; 65];
    data[..24].fill(0);
    assert_eq!(decode_integer_read(0x812, &data), Some(Ok(Value(u64::MAX))));
    assert_eq!(decode_integer_read(0x808, &data), Some(Err(NonCanonical)));
    data[24..28].fill(0);
    assert_eq!(decode_integer_read(0x808, &data), Some(Ok(Index(u32::MAX))));
    assert_eq!(decode_integer_read(0x809, &data), None);
    assert_eq!(decode_integer_read(0x1808, &data), None);
}

#[test]
fn tuple_length_precedes_padding() {
    let mut data = [0xff; 64];
    assert_eq!(
        decode_integer_read(0x801, &data[..63]),
        Some(Err(Truncated))
    );
    assert_eq!(decode_integer_read(0x811, &data), Some(Err(NonCanonical)));
    data[..12].fill(0);
    data[32..56].fill(0);
    data[56] = 1;
    assert_eq!(
        decode_integer_read(0x801, &data),
        Some(Ok(AddressAndValue([255; 20], 0x01ff_ffff_ffff_ffff)))
    );
}
