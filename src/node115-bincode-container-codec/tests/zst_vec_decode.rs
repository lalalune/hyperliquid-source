use bincode_fork::{
    decode_vec_with, Configuration, DecodeError, DecoderImpl, ElementDecoder, SliceReader,
};

fn decode_unit(
    _: &mut DecoderImpl<SliceReader<'_>, Configuration>,
) -> Result<(), DecodeError> {
    Ok(())
}

#[test]
fn decode_vec_with_zero_sized_element_does_not_divide_by_zero() {
    let mut d = DecoderImpl {
        reader: SliceReader { slice: &[0] },
        config: Configuration { limit: Some(64) },
        bytes_read: 0,
    };
    let v = decode_vec_with(&mut d, decode_unit as ElementDecoder<_, _>).unwrap();
    assert!(v.is_empty());
    assert_eq!(d.bytes_read, 8);

    let mut d = DecoderImpl {
        reader: SliceReader { slice: &[3] },
        config: Configuration { limit: Some(64) },
        bytes_read: 0,
    };
    let v = decode_vec_with(&mut d, decode_unit as ElementDecoder<_, _>).unwrap();
    assert_eq!(v, vec![(), (), ()]);
    assert_eq!(d.bytes_read, 8);
}
