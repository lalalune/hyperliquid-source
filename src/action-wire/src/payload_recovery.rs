//! Multisig payload recovery at 0x36c3180 and 0x3703e90 on node #115.
//! The standalone outer action has a separate dispatch at 0x36c2050.

/// Index in the 92-entry action table. Only these variants invoke the
/// typed check before falling back to the L1 payload signer.
pub const fn has_typed_payload_check(index: usize) -> bool {
    matches!(
        index,
        1 | 11
            | 29
            | 34
            | 40
            | 48
            | 49
            | 50
            | 51
            | 53
            | 54
            | 61
            | 62
            | 63
            | 69
            | 73
            | 75
            | 76
            | 77
            | 85
    )
}

/// Resolve a successful optional check. The fallback runs only when the
/// check supplied no address. A zero address is still a present address.
#[inline]
pub fn payload_signer<C, E>(
    signer: Option<[u8; 20]>,
    context: C,
    recover_l1: impl FnOnce(C) -> Result<[u8; 20], E>,
) -> Result<[u8; 20], E> {
    match signer {
        Some(address) => Ok(address),
        None => recover_l1(context),
    }
}
