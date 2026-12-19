pub const MAX_PREALLOCATION_SIZE: usize = 1024 * 1024;

#[inline(never)]
pub fn read_vec<D: Decoder, T>(
    decoder: &mut D,
    decode_elem: fn(&mut D) -> Result<T, DecodeError>,
) -> Result<Vec<T>, DecodeError> {
    let len = decoder.length()?;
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
        vec.push(decode_elem(decoder)?);
    }
    Ok(vec)
}
