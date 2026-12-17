// Outlined metered array helper for the trailing newtype.
#[inline(never)]
pub fn read_last<D: Decoder>(decoder: &mut D) -> Result<[u8; 32], DecodeError> {
    decoder.claim_bytes_read(32)?;
    let mut out = [0u8; 32];
    decoder.reader().read(&mut out)?;
    Ok(out)
}
