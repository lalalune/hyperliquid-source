//! Static projection of the lookup at 0x1692d0f through 0x1692da0.
//! Addresses are little-endian words in an offline image. No native pointers
//! are dereferenced. The selected object may lie outside the image.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageError {
    Unmapped,
    OverlappingFields,
    UnsortedKeys,
    NullLink,
    AddressOverflow,
    VisitLimit,
}

fn field<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N], ImageError> {
    bytes
        .get(offset..)
        .and_then(|rest| rest.first_chunk())
        .copied()
        .ok_or(ImageError::Unmapped)
}

fn word(bytes: &[u8], offset: usize) -> Result<u64, ImageError> {
    Ok(u64::from_le_bytes(field(bytes, offset)?))
}

/// Resolve the first argument to the call at 0x1692e02. A null root or
/// height borrow routes to the shared failure arm, represented by None.
/// The caller supplies the hub bytes separately from the node address range.
/// A visit budget bounds malformed cyclic inputs even with a forged height.
pub fn checkpoint_object(
    hub: &[u8],
    base: u64,
    image: &[u8],
    query: u32,
    visit_limit: usize,
) -> Result<Option<u64>, ImageError> {
    use ImageError::*;

    let mut address = word(hub, 0x18)?;
    if address == 0 {
        return Ok(None);
    }
    let mut height = word(hub, 0x20)?;
    let byte = query as u8;
    for _ in 0..visit_limit {
        let offset = address.checked_sub(base).ok_or(Unmapped)?;
        let offset = usize::try_from(offset).map_err(|_| Unmapped)?;
        let node = image.get(offset..).ok_or(Unmapped)?;
        let count = u16::from_le_bytes(field(node, 0x62)?) as usize;
        // The twelfth eight-byte slot would overlap the count at 0x62.
        if 8 + count * 8 > 0x62 {
            return Err(OverlappingFields);
        }
        let keys = node.get(0x64..0x64 + count).ok_or(Unmapped)?;
        if keys.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(UnsortedKeys);
        }
        let index = keys.partition_point(|&key| key < byte);
        if keys.get(index) == Some(&byte) {
            let object = word(node, 8 + index * 8)?;
            if object == 0 {
                return Err(NullLink);
            }
            return object.checked_add(0x10).map(Some).ok_or(AddressOverflow);
        }
        let Some(next) = height.checked_sub(1) else {
            return Ok(None);
        };
        height = next;
        address = word(node, 0x70 + index * 8)?;
        if address == 0 {
            return Err(NullLink);
        }
    }
    Err(VisitLimit)
}
