//! Chain handoff inside the two observed JSON Locus visitors.
use super::ChainName;

/// Validate the required map prefix in declaration order at end of input.
/// The five flags are successful ctx, cls, scl, ftr and ust reads, in
/// locus_field order. Supply the slot populated by read_chain_field.
/// Later fields and the outer diagnostic position remain caller-owned.
pub fn map_chain_prefix(
    preceding: [bool; 5],
    slot: Option<ChainName>,
    pdl_present: bool,
) -> Result<ChainName, &'static str> {
    for (present, message) in preceding.into_iter().zip([
        "missing field `ctx`",
        "missing field `cls`",
        "missing field `scl`",
        "missing field `ftr`",
        "missing field `ust`",
    ]) {
        if !present {
            return Err(message);
        }
    }
    let name = slot.ok_or("missing field `chn`")?;
    if !pdl_present {
        return Err("missing field `pdl`");
    }
    Ok(name)
}

/// Project only the chain byte into successful Locus result storage.
/// Call after the remaining fields also succeed, before outer delimiter checks.
pub fn store_chain(result: &mut [u8; 0xba0], name: ChainName) {
    result[0xb9a] = name.tag();
}
