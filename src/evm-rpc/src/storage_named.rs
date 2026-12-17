//! Named storage arguments from #115 visitor 0x1f4f020..0x1f4fd1e.
//! This projects already decoded JSON fields; value decoders and native error
//! formatting remain separate. Both block aliases share presence, even for null.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldError {
    DuplicateAddress,
    DuplicateIndex,
    DuplicateBlock,
    MissingAddress,
    MissingIndex,
}

/// Select the required address and index and the optional block in map order.
/// Unknown fields are ignored after JSON decoding. This does not reproduce the
/// native interleaving of value parsing with field scanning on malformed values.
pub fn storage_named_fields<T>(fields: &[(String, T)]) -> Result<(&T, &T, Option<&T>), FieldError> {
    let mut address = None;
    let mut index = None;
    let mut block = None;
    for (name, value) in fields {
        let (slot, duplicate) = match name.as_str() {
            "address" => (&mut address, FieldError::DuplicateAddress),
            "index" => (&mut index, FieldError::DuplicateIndex),
            "blockId" | "block_id" => (&mut block, FieldError::DuplicateBlock),
            _ => continue,
        };
        if slot.replace(value).is_some() {
            return Err(duplicate);
        }
    }
    Ok((
        address.ok_or(FieldError::MissingAddress)?,
        index.ok_or(FieldError::MissingIndex)?,
        block,
    ))
}
