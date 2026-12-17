// The returned String owns the storage. The descriptor in the comparison
// output is an observation only, valid until the owner reallocates or drops.
fn dispatch_lookup_error(output: &mut [u8; 128], error: LookupError) -> Option<String> {
    let mut scratch = [0; 112];
    let (tag, payload) = match error {
        LookupError::ReservedZero(_) | LookupError::Reserve(_) => unreachable!(),
        LookupError::TooLong => (0x158u16, None),
        LookupError::UnknownDex => (0x156, None),
        LookupError::MissingCoin(name) => {
            scratch[8..16].copy_from_slice(&name.capacity().to_le_bytes());
            scratch[16..24].copy_from_slice(&name.as_ptr().addr().to_le_bytes());
            scratch[24..32].copy_from_slice(&name.len().to_le_bytes());
            (0x68, Some(name))
        }
    };
    scratch[..2].copy_from_slice(&tag.to_le_bytes());
    dispatch_error(output, &scratch);
    payload
}
