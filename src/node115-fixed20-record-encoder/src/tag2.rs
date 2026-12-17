use node115_fixed20_record_encoder::{Record, count, write};
use std::collections::TryReserveError;

/// Selected parent arm at 0x5823db0, assuming a stable tag-2 descriptor.
/// Both passes read its payload pointer. Only the initial allocation can
/// fail for this bounded record, whose complete size is 25..=57 bytes.
pub fn encode_tag2(record: &Record) -> Result<Vec<u8>, TryReserveError> {
    let mut size = 1;
    count(record, &mut size).expect("fixed20 and four words fit in u64");
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(size as usize)?;
    bytes.push(2);
    write(record, &mut bytes).expect("the counted allocation covers every field");
    debug_assert_eq!(bytes.len(), size as usize);
    Ok(bytes)
}
