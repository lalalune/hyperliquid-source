//! Outcome lookup: only the boundary of 0x3c087b0 is modelled. Public, so it is called through the GOT.
use std::hint::black_box;

#[derive(Clone, Copy)]
pub enum OutcomeSide { Yes, No }
/// One-byte error, stored where the outcome would be.
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum LookupError { NoSide = 2, NoOutcome = 4 }
#[repr(C)]
pub struct Outcomes(pub [u64; 9]);

impl Outcomes {
    /// The outcome and the side whose token this is.
    #[inline(never)]
    pub fn side_of(&self, token: usize) -> Result<Option<(usize, OutcomeSide)>, LookupError> {
        black_box((self as *const Self as usize, token));
        black_box(Ok(None))
    }
}
