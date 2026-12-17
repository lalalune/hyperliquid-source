//! Signed field at #115 0x2706cf2, using the existing no_std scalar reader.
use node115_signed_scalar::{Cursor, DecodeError};

/// Failures at the signed field of the aggregate reader at 0x2706b60.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClaimError {
    LimitExceeded,
    Scalar(DecodeError),
}

/// Read the little-endian field at call site 0x2706cf2.
/// A configured limit charges eight units before looking at the marker.
/// Only arithmetic overflow prevents a configured charge from being stored.
pub fn read_claimed_i64(
    cursor: &mut Cursor<'_>,
    claimed: &mut u64,
    limit: Option<u64>,
) -> Result<i64, ClaimError> {
    if let Some(limit) = limit {
        *claimed = claimed.checked_add(8).ok_or(ClaimError::LimitExceeded)?;
        if *claimed > limit {
            return Err(ClaimError::LimitExceeded);
        }
    }
    cursor.read_signed(0).map_err(ClaimError::Scalar)
}
