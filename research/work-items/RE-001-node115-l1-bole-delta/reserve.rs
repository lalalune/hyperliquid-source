// Reserve prefix and reporter contract from RE-010-node115-exchange-utilization.
// Other anchors the range of error tags. It has no inferred meaning.

#[repr(u8)]
pub enum Error {
    Other = 0,
    Zero = 2,
    Overflow = 3,
    Division = 6,
    Minimum = 7,
    Insolvent = 16,
}

#[repr(u8)]
pub enum Equity {
    Value(u64),
    Failed(Error),
}

// The first 16 words include both sides' totals and indices.
pub type Record = [u64; 16];

#[inline(never)]
pub fn equity(r: &Record) -> Equity {
    fn add(x: u64, y: u64) -> u64 {
        x.checked_add(y).unwrap_or_else(|| {
            report::report(0);
            x.saturating_add(y)
        })
    }
    #[inline(always)]
    fn pair(r: &Record) -> Result<(u64, u64), MathError> {
        let debt = mul_div(r[8], r[11], SCALE, true);
        let supply = mul_div(r[12], r[15], SCALE, false);
        Ok((debt?, supply?))
    }
    #[inline(always)]
    fn inner(r: &Record) -> Result<u64, Error> {
        let (d, s) = pair(r)?;
        let surplus = add(r[3], d)
            .checked_sub(add(r[5], s))
            .ok_or(Error::Insolvent)?;
        Ok(add(add(r[4], r[5]), surplus))
    }
    match inner(r) {
        Ok(n) => Equity::Value(n),
        Err(e) => Equity::Failed(e),
    }
}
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
