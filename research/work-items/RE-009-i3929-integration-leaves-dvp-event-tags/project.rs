// MIT. Independent projection of the #115 dvp event child, not a checkpoint parser.
#![forbid(unsafe_code)]
pub const NAMES: [&str; 6] = ["Deposit", "InvalidatedWithdrawal", "RequestedWithdrawal",
    "FinalizedWithdrawal", "FinalizedValidatorSetUpdate", "RequestedValidatorSetUpdateEvent"];
/// Root path [8,2,0,1,2,0]. None means no event was visited, not an empty leaf.
pub fn named_events(names: &[&str]) -> Result<Option<Vec<u8>>, &'static str> {
    if names.is_empty() { return Ok(None); }
    let mut bytes = Vec::new();
    for name in names {
        let tag = NAMES.iter().position(|n| n == name).ok_or("unknown event")?;
        bytes.extend_from_slice(&(tag as u64).to_le_bytes());
    }
    Ok(Some(bytes))
}
/// Valid materialized deque only. These header/enum rejections protect this
/// projection; the native visitor does not validate arbitrary corrupt storage.
pub fn ring(records: &[[u8; 80]], head: usize, count: usize) -> Result<Option<Vec<u8>>, &'static str> {
    let cap = records.len();
    if count > cap || (cap == 0 && head != 0) || (cap != 0 && head >= cap) {
        return Err("invalid ring");
    }
    if count == 0 { return Ok(None); }
    let suffix = count.min(cap - head);
    let mut out = Vec::new();
    for row in records[head..head+suffix].iter().chain(records[..count-suffix].iter()) {
        // Tuple payload +0x10, EthEventId::e +0x38.
        let tag = row[0x48];
        if tag >= 6 { return Err("invalid event"); }
        out.extend_from_slice(&u64::from(tag).to_le_bytes());
    }
    Ok(Some(out))
}
