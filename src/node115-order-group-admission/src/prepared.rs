//! Post-conversion admission at 0x59319e8. Descriptor words are inert LE
//! snapshots. No native addresses are dereferenced or allocations transferred.
use super::{admit, PreparedRow, ProjectionError};

/// State-dependent helper results for this batch. The caller supplies only
/// valid snapshots. Error words from helpers must differ from 0x1a2.
pub trait Checks {
    fn shares(&mut self) -> Result<(), u16>;
    fn owner_exists(&mut self) -> bool;
    fn approval(&mut self, builder: &[u8; 20]) -> Option<u64>;
    fn collect_costs(&mut self, rows: &[PreparedRow]) -> Result<(), u16>;
    fn requirement(&mut self, bid: u32) -> Result<u64, u16>;
    fn balance(&mut self) -> u64;
}

fn word(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes[..8].try_into().unwrap())
}

const SUCCESS: u16 = 0x1a2;

fn authorize(
    tail: &[u8],
    rows: &[PreparedRow],
    mode: u32,
    bid: u32,
    checks: &mut impl Checks,
) -> Result<(), u16> {
    if mode == 3 && bid > 100_000_000 {
        return Err(0xb6);
    }
    if rows.is_empty() {
        return Err(0x6e);
    }
    // NEG on the second capacity overflows only for the absent sentinel.
    if word(tail) != 1 << 63 {
        let fee = word(&tail[24..]);
        if fee > 100 {
            return Err(0x13a);
        }
        checks.shares()?;
        if !checks.owner_exists() {
            return Err(0x139);
        }
        if fee != 0
            && checks
                .approval(tail[32..52].try_into().unwrap())
                .unwrap_or(0)
                < fee
        {
            return Err(0x139);
        }
    }
    if mode == 3 && bid != 0 {
        checks.collect_costs(rows)?;
        if checks.requirement(bid)? > checks.balance() {
            return Err(0xb8);
        }
    }
    Ok(())
}

/// After initial admission and conversion, replace the first input vector
/// with its prepared descriptor. Capacity and pointer are opaque fixture words.
/// On success write only the defined stores to the caller's result image.
/// For a rejection only the status is projected. Native inactive payload
/// bytes are unspecified here. Premise errors leave the image untouched.
pub fn finish(
    input: &[u8; 88],
    prepared_capacity: u64,
    prepared_pointer: u64,
    rows: &[PreparedRow],
    checks: &mut impl Checks,
    output: &mut [u8; 112],
) -> Result<u16, ProjectionError> {
    let mode = u32::from_le_bytes(input[80..84].try_into().unwrap());
    let bid = u32::from_le_bytes(input[84..].try_into().unwrap());
    if mode > 3 {
        return Err(ProjectionError::UnsupportedMode);
    }
    let status = match authorize(&input[24..], rows, mode, bid, checks) {
        Err(status) => status,
        Ok(()) => admit(mode, rows)?,
    };
    if status == SUCCESS {
        output[8..16].copy_from_slice(&prepared_capacity.to_le_bytes());
        output[16..24].copy_from_slice(&prepared_pointer.to_le_bytes());
        output[24..32].copy_from_slice(&(rows.len() as u64).to_le_bytes());
        output[32..96].copy_from_slice(&input[24..]);
    }
    output[..2].copy_from_slice(&status.to_le_bytes());
    Ok(status)
}
