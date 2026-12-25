//! Post-lookup portion of the 0x9e admission path (node #115, 0x54cdb2a).
use super::Counts;
use std::num::NonZeroU64;

/// The observed 16-bit key passed to the temporary map insertion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum Scalar {
    UsdtUsdcPx = 0,
    NativePx = 0x100,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ScaledUpdates {
    pub usdt_usdc_px: Option<NonZeroU64>,
    pub native_px: Option<NonZeroU64>,
}

impl Counts {
    /// Start after the prior 0x1a2 gate. The parser supplies the decimal for
    /// the indicated descriptor and length, or its non-success result word.
    /// The scaler receives that decimal, rounding mode and decimal digits.
    /// Ok indicates passage of the four count checks, before later execution.
    pub fn admit<D>(
        self,
        mut parse: impl FnMut(Scalar, u64) -> Result<D, u16>,
        mut scale: impl FnMut(D, u8, u8) -> Result<u64, u16>,
    ) -> Result<ScaledUpdates, u16> {
        let mut convert = |lane, len| -> Result<NonZeroU64, u16> {
            if len > 100 {
                return Err(0x158);
            }
            let decimal = parse(lane, len)?;
            scale(decimal, 2, 6)
                .ok()
                .and_then(NonZeroU64::new)
                .ok_or(0xad)
        };
        let usdt_usdc_px = self
            .usdt_usdc_px
            .map(|len| convert(Scalar::UsdtUsdcPx, len))
            .transpose()?;
        let native_px = self
            .native_px
            .map(|len| convert(Scalar::NativePx, len))
            .transpose()?;
        if self.oracle_pxs > 10_000 || self.external_perp_pxs > 10_000 {
            return Err(0x158);
        }
        Ok(ScaledUpdates {
            usdt_usdc_px,
            native_px,
        })
    }
}
