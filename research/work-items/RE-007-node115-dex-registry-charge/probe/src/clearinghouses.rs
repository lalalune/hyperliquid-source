//! First clearinghouse projection. The unwrap location is part of the ABI
//! evidence for this caller. The verifier remaps the module's source path.
use support::{Ch, L1Error};

// Keep the two drop targets distinct. This parameter only affects an unused
// owning variant and does not identify the original type at either site.
type AccessError = L1Error<Vec<String>>;

#[inline]
fn main_clearinghouse_mut(chs: &mut [Ch]) -> Result<&mut Ch, AccessError> {
    chs.first_mut().ok_or(AccessError::NoCh)
}

/// The target panics with error 0x156 for an empty slice.
#[inline]
pub fn first(chs: &mut [Ch]) -> &mut Ch {
    main_clearinghouse_mut(chs).unwrap()
}
