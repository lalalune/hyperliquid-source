impl<T: Decode> Decode for Vec<T> {
    #[inline(never)]
    fn decode<D: Decoder>(decoder: &mut D) -> Result<Self, DecodeError> {
        decode_vec_with_inline(decoder, T::decode)
    }
}
#[inline(always)]
fn decode_vec_with_inline<T, D: Decoder>(
    decoder: &mut D,
    f: fn(&mut D) -> Result<T, DecodeError>,
) -> Result<Vec<T>, DecodeError> {
    let len = decode_slice_len(decoder)?;
    decoder.claim_container_read::<T>(len)?;
    let elem_size = core::mem::size_of::<T>();
    let cap = if elem_size == 0 {
        0
    } else {
        len.min(MAX_PREALLOCATION_SIZE / elem_size)
    };
    let mut vec = Vec::with_capacity(cap);
    for _ in 0..len {
        decoder.unclaim_bytes_read(elem_size);
        vec.push(f(decoder)?);
    }
    Ok(vec)
}
