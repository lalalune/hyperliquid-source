//! Registration preflight at #115 0x3c48b8a..0x3c48c4c.
//! Independent safe projection: valid optional full-name storage, its byte
//! length, the fee share, and a lazy resolver result. No native ABI claim.
#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreflightError { FullNameLength, FeeShare, ExistingPerp }

impl PreflightError {
    pub fn message(self) -> &'static str {
        match self {
            Self::FullNameLength => "token full name must be between 1 and 50 characters long",
            Self::FeeShare => "deployer trading fee share cannot be more than 100%",
            Self::ExistingPerp => "cannot use name of existing perp asset",
        }
    }
}

/// `Some` corresponds to the nonzero word at input+0x38; length is input+0x40.
/// Native code counts bytes despite the diagnostic saying "characters".
/// The resolver is called only after both scalar gates pass. Its u16 result
/// tag is tested exactly against 0x1a2; all other outcomes continue policy.
#[inline(never)]
pub fn validate_preflight(
    full_name_len: Option<u64>,
    fee_share_e5: u64,
    resolve_name: impl FnOnce() -> u16,
) -> Result<(), PreflightError> {
    if let Some(len) = full_name_len {
        if !(1..=50).contains(&len) { return Err(PreflightError::FullNameLength); }
    }
    if fee_share_e5 > 100_000 { return Err(PreflightError::FeeShare); }
    if resolve_name() == 0x1a2 { return Err(PreflightError::ExistingPerp); }
    Ok(())
}
