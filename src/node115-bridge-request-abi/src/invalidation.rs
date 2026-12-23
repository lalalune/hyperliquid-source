//! Tag seven of the #115 request dispatcher at 0x4526640.
//! Only initialized detached images are accepted. No native pointer access.

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    OtherTag,
    /// The target calls the allocation error handler with alignment zero
    /// and the truncated byte count at 0x45266a1.
    CloneOverflow(u64),
    MissingMessages,
    ShortOutput,
}

/// Project a 40-byte request prefix onto the bytes passed to the first
/// hash update. The resolver receives an opaque address and byte count.
/// It may return a longer backing slice. Capacity and padding are ignored.
/// An empty vector never invokes it. Errors leave the output unchanged.
///
/// The caller provides space for the complete ABI tuple. Missing storage
/// and short output are snapshot errors, not native reply variants.
pub fn encode<'a>(
    request: &[u8; 40],
    resolve: impl FnOnce(u64, usize) -> Option<&'a [u8]>,
    output: &mut [u8],
) -> Result<usize, Error> {
    if request[0] != 7 {
        return Err(Error::OtherTag);
    }
    let word = |at| u64::from_le_bytes(request[at..at + 8].try_into().unwrap());
    let count = word(32);
    if count > (i64::MAX as u64) / 32 {
        return Err(Error::CloneOverflow(count << 5));
    }
    let bytes = usize::try_from(count * 32).map_err(|_| Error::ShortOutput)?;
    let messages = if bytes == 0 {
        &[][..]
    } else {
        resolve(word(24), bytes)
            .and_then(|data| data.get(..bytes))
            .ok_or(Error::MissingMessages)?
    };
    let size = 192usize.checked_add(bytes).ok_or(Error::ShortOutput)?;
    let out = output.get_mut(..size).ok_or(Error::ShortOutput)?;
    out[..192].fill(0);
    out[31] = 96;
    out[63] = 160;
    out[88..96].copy_from_slice(&word(8).to_be_bytes());
    let label = b"invalidateWithdrawals";
    out[127] = label.len() as u8;
    out[128..128 + label.len()].copy_from_slice(label);
    out[184..192].copy_from_slice(&count.to_be_bytes());
    out[192..].copy_from_slice(messages);
    Ok(size)
}
