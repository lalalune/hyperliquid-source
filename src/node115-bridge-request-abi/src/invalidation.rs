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

/// Detached allocation events for the post-clone conversion at 0x3da7c40.
/// Addresses are opaque. Implementations record initialized bytes only.
pub trait TokenStorage {
    fn reserve(&mut self, bytes: u64) -> Option<u64>;
    fn write(&mut self, address: u64, bytes: &[u8]);
    fn release(&mut self, address: u64, bytes: u64);
}

#[derive(Debug, PartialEq, Eq)]
pub enum TokenError {
    CapacityOverflow,
    Allocation { alignment: u64, bytes: u64 },
    MissingMessages,
}

/// Convert a detached (capacity, address, length) vector of 32-byte messages
/// into the array token used by tag seven. The caller supplies the initialized
/// message bytes separately. Stops at allocation error entry, before unwinding.
/// Use a fresh snapshot per attempt as partial writes can survive failure.
pub fn array_token(
    source: &[u8; 24],
    messages: &[[u8; 32]],
    storage: &mut impl TokenStorage,
    output: &mut [u8; 40],
) -> Result<(), TokenError> {
    let word = |at| u64::from_le_bytes(source[at..at + 8].try_into().unwrap());
    let count = word(16);
    if count > i64::MAX as u64 / 40 {
        return Err(TokenError::CapacityOverflow);
    }
    let base = if count == 0 {
        8
    } else {
        storage.reserve(40 * count).ok_or(TokenError::Allocation {
            alignment: 8,
            bytes: 40 * count,
        })?
    };
    let inputs = messages
        .get(..count as usize)
        .ok_or(TokenError::MissingMessages)?;
    for (index, message) in inputs.iter().enumerate() {
        let ptr = storage.reserve(32).ok_or(TokenError::Allocation {
            alignment: 1,
            bytes: 32,
        })?;
        storage.write(ptr, message);
        let slot = base.wrapping_add(index as u64 * 40);
        storage.write(slot, &[1]);
        storage.write(slot.wrapping_add(8), &32u64.to_le_bytes());
        storage.write(slot.wrapping_add(16), &ptr.to_le_bytes());
        storage.write(slot.wrapping_add(24), &32u64.to_le_bytes());
    }
    if word(0) != 0 {
        storage.release(word(8), word(0) << 5);
    }
    output[0] = 8;
    output[8..16].copy_from_slice(&count.to_le_bytes());
    output[16..24].copy_from_slice(&base.to_le_bytes());
    output[24..32].copy_from_slice(&count.to_le_bytes());
    Ok(())
}
