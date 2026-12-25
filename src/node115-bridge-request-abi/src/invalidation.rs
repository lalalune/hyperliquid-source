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
    convert(source, messages, storage, output, |_, _| {})
}

/// Access to the initialized portion of a detached token allocation.
/// The storage must return the pointer last written at the supplied address.
pub trait CleanupStorage: TokenStorage {
    fn publish_length(&mut self, initialized: u64);
    fn read_pointer(&self, address: u64) -> u64;
}

/// Like array_token, with an injected unwind at allocation error entry.
/// Models the cleanup pads only when the handler unwinds. The returned
/// error represents the exception leaving the conversion. Snapshot errors
/// still stop immediately and never enter a native landing pad.
pub fn array_token_with_unwind(
    source: &[u8; 24],
    messages: &[[u8; 32]],
    storage: &mut impl CleanupStorage,
    output: &mut [u8; 40],
) -> Result<(), TokenError> {
    let word = |at| u64::from_le_bytes(source[at..at + 8].try_into().unwrap());
    convert(source, messages, storage, output, |arena, partial| {
        if let Some((_, initialized)) = partial {
            arena.publish_length(initialized);
        }
        if word(0) != 0 {
            arena.release(word(8), word(0) << 5);
        }
        if let Some((base, initialized)) = partial {
            for index in 0..initialized {
                let pointer = arena.read_pointer(base.wrapping_add(index * 40 + 16));
                arena.release(pointer, 32);
            }
            arena.release(base, word(16) * 40);
        }
    })
}

fn convert<S: TokenStorage>(
    source: &[u8; 24],
    messages: &[[u8; 32]],
    storage: &mut S,
    output: &mut [u8; 40],
    on_error: impl FnOnce(&mut S, Option<(u64, u64)>),
) -> Result<(), TokenError> {
    let word = |at| u64::from_le_bytes(source[at..at + 8].try_into().unwrap());
    let count = word(16);
    if count > i64::MAX as u64 / 40 {
        on_error(storage, None);
        return Err(TokenError::CapacityOverflow);
    }
    let base = if count == 0 {
        8
    } else {
        match storage.reserve(40 * count) {
            Some(base) => base,
            None => {
                on_error(storage, None);
                return Err(TokenError::Allocation {
                    alignment: 8,
                    bytes: 40 * count,
                });
            }
        }
    };
    let inputs = messages
        .get(..count as usize)
        .ok_or(TokenError::MissingMessages)?;
    for (index, message) in inputs.iter().enumerate() {
        let Some(ptr) = storage.reserve(32) else {
            on_error(storage, Some((base, index as u64)));
            return Err(TokenError::Allocation {
                alignment: 1,
                bytes: 32,
            });
        };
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

/// Detached slice passed to the ABI encoder at 0x44e6cfd.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncoderInput {
    pub address: u64,
    pub count: u64,
}

/// Build the three owning tokens from the 56-byte tuple at 0x44e6c40.
/// The caller supplies the label and message vector headers, followed by
/// the scalar. Only initialized fields are written. Stop at encoder entry
/// or the first error, before any outer cleanup. Use fresh storage on error.
pub fn encoder_input(
    tuple: &[u8; 56],
    messages: &[[u8; 32]],
    storage: &mut impl TokenStorage,
) -> Result<EncoderInput, TokenError> {
    let base = storage.reserve(120).ok_or(TokenError::Allocation {
        alignment: 8,
        bytes: 120,
    })?;
    let mut array = [0; 40];
    array_token(
        tuple[24..48].try_into().unwrap(),
        messages,
        storage,
        &mut array,
    )?;

    Ok(store_input(tuple, storage, base, &array))
}

/// As encoder_input, assuming the allocation error handler unwinds.
/// Before the first reservation succeeds the tuple owns both vectors.
/// During conversion the inner cleanup already consumes the messages.
/// Missing snapshot bytes stop the model immediately.
pub fn encoder_input_with_unwind(
    tuple: &[u8; 56],
    messages: &[[u8; 32]],
    storage: &mut impl CleanupStorage,
) -> Result<EncoderInput, TokenError> {
    let word = |at| u64::from_le_bytes(tuple[at..at + 8].try_into().unwrap());
    let release_label = |arena: &mut dyn TokenStorage| {
        if word(0) != 0 {
            arena.release(word(8), word(0));
        }
    };
    let Some(base) = storage.reserve(120) else {
        release_label(storage);
        if word(24) != 0 {
            storage.release(word(32), word(24) << 5);
        }
        return Err(TokenError::Allocation {
            alignment: 8,
            bytes: 120,
        });
    };
    let mut array = [0; 40];
    let source = tuple[24..48].try_into().unwrap();
    if let Err(err) = array_token_with_unwind(source, messages, storage, &mut array) {
        if err != TokenError::MissingMessages {
            release_label(storage);
            storage.release(base, 120);
        }
        return Err(err);
    }
    Ok(store_input(tuple, storage, base, &array))
}

fn store_input(
    tuple: &[u8; 56],
    storage: &mut impl TokenStorage,
    base: u64,
    array: &[u8; 40],
) -> EncoderInput {
    storage.write(base, &[6]);
    storage.write(base.wrapping_add(8), &tuple[..24]);
    storage.write(base.wrapping_add(40), &array[..1]);
    storage.write(base.wrapping_add(48), &array[8..32]);
    storage.write(base.wrapping_add(80), &[4]);
    storage.write(base.wrapping_add(88), &tuple[48..]);
    storage.write(base.wrapping_add(96), &[0; 24]);
    EncoderInput {
        address: base,
        count: 3,
    }
}

/// Run a detached encoder over the tag-seven slice, then release its owners
/// in the order observed after 0x44e6cfd. The encoder borrows the tokens
/// and must return a result independent of their storage. Only normal
/// returns are modeled. Errors during construction stop at error entry.
pub fn with_encoder_input<S: CleanupStorage, T>(
    tuple: &[u8; 56],
    messages: &[[u8; 32]],
    storage: &mut S,
    encoder: impl FnOnce(EncoderInput, &S) -> T,
) -> Result<T, TokenError> {
    let input = encoder_input(tuple, messages, storage)?;
    let result = encoder(input, storage);
    let word = |at| u64::from_le_bytes(tuple[at..at + 8].try_into().unwrap());
    if word(0) != 0 {
        storage.release(word(8), word(0));
    }
    let count = word(40);
    if count != 0 {
        // The conversion reserved exactly count slots and 32 bytes per payload.
        let array = storage.read_pointer(input.address.wrapping_add(56));
        for index in 0..count {
            let payload = storage.read_pointer(array.wrapping_add(40 * index + 16));
            storage.release(payload, 32);
        }
        storage.release(array, count * 40);
    }
    storage.release(input.address, 120);
    Ok(result)
}

/// Call that propagated an exception to the tag-seven owner. A failing
/// destructor owns its own cleanup, so the caller continues at its successor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncoderUnwind {
    Encode,
    DropLabel,
    DropMessages,
    DropScalar,
}

/// Resume outer cleanup for a live three-token slice from encoder_input.
/// The snapshot must reflect any earlier drops. Model only the remaining
/// owners through _Unwind_Resume, assuming no second exception.
pub fn unwind_encoder_input(
    input: EncoderInput,
    site: EncoderUnwind,
    storage: &mut impl CleanupStorage,
) {
    let base = input.address;
    if site == EncoderUnwind::Encode {
        let capacity = storage.read_pointer(base.wrapping_add(8));
        if capacity != 0 {
            let label = storage.read_pointer(base.wrapping_add(16));
            storage.release(label, capacity);
        }
    }
    if matches!(site, EncoderUnwind::Encode | EncoderUnwind::DropLabel) {
        let capacity = storage.read_pointer(base.wrapping_add(48));
        let array = storage.read_pointer(base.wrapping_add(56));
        let length = storage.read_pointer(base.wrapping_add(64));
        for index in 0..length {
            let slot = array.wrapping_add(index * 40);
            let size = storage.read_pointer(slot.wrapping_add(8));
            if size != 0 {
                let payload = storage.read_pointer(slot.wrapping_add(16));
                storage.release(payload, size);
            }
        }
        if capacity != 0 {
            storage.release(array, capacity * 40);
        }
    }
    // The scalar owns no allocation.
    storage.release(base, 120);
}

/// Propagation points inside the tag-seven encoder (ELF VA 0x169e350).
/// Only the word writer leaves a word buffer owned by this frame.
/// Flattening takes ownership before the call at 0x169e49d.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutUnwind {
    Sizing,
    Writing { words: u64, capacity: u32 },
    Flattening,
    DroppingArray,
}

/// Resume cleanup of the normalized [dynamic label, array, scalar] layout.
/// The caller supplies the detached allocation addresses and array capacity
/// in 32-byte records from a valid snapshot. Array children are borrowed
/// static words. The label and scalar have no allocation in this frame.
pub fn unwind_layout(
    layouts: u64,
    children: u64,
    capacity: u64,
    stage: LayoutUnwind,
    mut release: impl FnMut(u64, u64),
) {
    if let LayoutUnwind::Writing { words, capacity } = stage {
        if capacity != 0 {
            release(words, u64::from(capacity) * 32);
        }
    }
    // The drop landing pad starts at the scalar after the in-flight array.
    if stage != LayoutUnwind::DroppingArray && capacity != 0 {
        release(children, capacity * 32);
    }
    release(layouts, 3 * 32);
}

/// Failed conversion at 0x169c216 in one tag-seven normalization frame.
/// An array element is a borrowed word. Only a completed array in the
/// outer frame owns another allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Normalizing {
    Label,
    Array,
    Element { index: u64, count: u64 },
    Scalar { children: u64, count: u64 },
}

/// Replay one 0x169c28f landing pad on a valid detached frame. The caller
/// supplies the allocation base of that frame. Report each initialized
/// descriptor before its descendants, then release by capacity. For nested
/// failures the enclosing frame separately resumes at Normalizing::Array.
pub fn unwind_normalization(
    base: u64,
    failed: Normalizing,
    mut visit: impl FnMut(u64),
    mut release: impl FnMut(u64, u64),
) {
    use Normalizing::*;
    let (initialized, capacity) = match failed {
        Label => (0, 3),
        Array => (1, 3),
        Element { index, count } => (index, count),
        Scalar { .. } => (2, 3),
    };
    for i in 0..initialized {
        visit(base + 32 * i);
    }
    if let Scalar { children, count } = failed {
        for i in 0..count {
            visit(children + 32 * i);
        }
        if count != 0 {
            release(children, 32 * count);
        }
    }
    release(base, 32 * capacity);
}
