//! Four-limb decimal conversion at node 115 VA 0x434f910.

/// Returns the native optional amount. The input is four little-endian u64
/// limbs. Division writes the quotient back even if narrowing then refuses it.
/// Multiplication works on a copy, including on success.
pub fn scale_amount(input: &mut [u64; 4], exponent: i8) -> Option<u64> {
    let factor = 10_u64.checked_pow(u32::from(exponent.unsigned_abs()))?;
    let scaled = if exponent < 0 {
        let mut product = *input;
        let mut carry = 0_u128;
        for limb in &mut product {
            let wide = u128::from(*limb) * u128::from(factor) + carry;
            *limb = wide as u64;
            carry = wide >> 64;
        }
        if carry != 0 {
            return None;
        }
        product
    } else {
        let mut remainder = 0_u128;
        for limb in input.iter_mut().rev() {
            let dividend = (remainder << 64) | u128::from(*limb);
            *limb = (dividend / u128::from(factor)) as u64;
            remainder = dividend % u128::from(factor);
        }
        *input
    };
    let [amount, 0, 0, 0] = scaled else {
        return None;
    };
    (amount < 0x0ccc_cccc_cccc_cccc).then_some(amount)
}

/// Active fields of the record passed at 0x2c738a0, 0x54882d5 and 0x548b415.
/// The intervening word is forwarded bitwise, independent of the multiplier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScaledRow {
    pub amount: u64,
    pub forwarded: u64,
    pub adjusted: u64,
    pub flag: u8,
}

/// One in-bounds metadata row. Supply the result of 0x4345480 as an
/// optional four-limb value. The native scaler receives a scratch copy.
/// None resumes iteration without publishing a record.
pub fn scale_row(
    metadata: &[u8; 0x158],
    decoded: Option<[u64; 4]>,
    multiplier: f64,
    forwarded: u64,
    flag: u8,
) -> Option<ScaledRow> {
    if metadata[0x12c] != 1 {
        return None;
    }
    let mut scratch = decoded?;
    let amount = scale_amount(&mut scratch, metadata[0x141] as i8)?;
    if multiplier <= 1.01 {
        // Convert before multiplying. The saturating cast maps negative
        // products and 0 * -infinity to zero. Positive overflow is
        // unreachable given the scaler bound and multiplier gate.
        let adjusted = (amount as f64 * multiplier) as u64;
        Some(ScaledRow {
            amount,
            forwarded,
            adjusted,
            flag,
        })
    } else {
        None
    }
}

impl ScaledRow {
    /// Credit the adjusted quantity after row publication. A zero flag
    /// skips entry resolution entirely. The overflow hook models the call
    /// through 0x64e4ea8 before the saturated write, even for an already
    /// full slot. Returns whether the caller enters post-credit processing.
    pub fn credit<'a>(
        self,
        resolve: impl FnOnce() -> &'a mut u64,
        on_overflow: impl FnOnce(),
    ) -> bool {
        if self.flag == 0 {
            return false;
        }
        let slot = resolve();
        *slot = slot.checked_add(self.adjusted).unwrap_or_else(|| {
            on_overflow();
            u64::MAX
        });
        true
    }
}
