// Projection of the check at 0x36945b0. Both maps use the pre-existing leg probe.
use reserve::{equity, Equity, Error, Record};
impl From<MathError> for Error {
    #[inline(always)]
    fn from(e: MathError) -> Self {
        match e {
            MathError::ZeroInput => Self::Zero,
            MathError::Overflow => Self::Overflow,
            MathError::DivisionByZero => Self::Division,
        }
    }
}
#[inline(never)]
pub fn check_delta(
    after: &L1Map<u64, Position>,
    before: &L1Map<u64, Position>,
    previous: u64,
    token: u64,
    borrow: bool,
    decrease: bool,
    reserve: &Record,
) -> Result<(), Error> {
    let index = reserve[11 + 4 * !borrow as usize];
    let old = leg_wei(before, token, borrow, index)?.unwrap_or_default();
    let new = leg_wei(after, token, borrow, index)?.unwrap_or_default();
    if !(if decrease { old >= new } else { old <= new }) {
        return Err(Error::Insolvent);
    }
    let current = match equity(reserve) {
        Equity::Value(amount) => amount,
        Equity::Failed(e) => return Err(e),
    };
    if previous > current {
        return Err(Error::Insolvent);
    }
    Ok(())
}
