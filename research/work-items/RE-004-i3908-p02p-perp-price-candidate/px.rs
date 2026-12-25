//! Price in scaled units, kept in a crate of its own: the constructor scales, rejects zero and wraps.
use rust_decimal::Decimal;
use std::num::NonZeroU64;
use units::{scale, Failure};

#[derive(Clone, Copy)]
pub struct Px(NonZeroU64);

impl Px {
    pub fn get(self) -> u64 {
        self.0.get()
    }

    pub fn from_decimal(value: Decimal, places: u8) -> Result<Px, Failure> {
        let units = scale(&value, 2, places).map_err(|_| Failure::Invalid)?;
        if units == 0 {
            return Err(Failure::Invalid);
        }
        Ok(Px(NonZeroU64::new(units).ok_or(Failure::Invalid)?))
    }
}
