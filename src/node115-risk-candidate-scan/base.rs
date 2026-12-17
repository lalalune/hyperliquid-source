//! Normal-return arithmetic between the resolved helper calls and row scan.

use super::{add, Overflow};

/// High bit set on the result from 0x38b54b0, before the second addition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NegativeAdjustment;

/// Form the scan's signed base from the result of 0x3beb700, incoming R8
/// and the earlier result of 0x38b54b0. Overflow diagnostics must return.
/// Even an empty row array takes this path.
pub fn scan_base(
    helper_result: i64,
    incoming_r8: i64,
    adjustment: i64,
) -> Result<i64, NegativeAdjustment> {
    scan_base_with_overflow(helper_result, incoming_r8, adjustment, |_| {})
}

/// Like [scan_base], preserving the first overflow call even when a
/// negative adjustment prevents the second addition.
pub fn scan_base_with_overflow(
    helper_result: i64,
    incoming_r8: i64,
    adjustment: i64,
    mut report: impl FnMut(Overflow),
) -> Result<i64, NegativeAdjustment> {
    let subtotal = add(helper_result, incoming_r8, Overflow::Incoming, &mut report);
    if adjustment < 0 {
        return Err(NegativeAdjustment);
    }
    Ok(add(subtotal, adjustment, Overflow::Adjustment, &mut report))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saturation_precedes_adjustment() {
        assert_eq!(scan_base(i64::MIN, -1, 1), Ok(i64::MIN + 1));
        assert_eq!(scan_base(i64::MAX, 1, -1), Err(NegativeAdjustment));
        assert_eq!(scan_base(1, 0, i64::MAX), Ok(i64::MAX));
        assert_eq!(scan_base(1, -2, 0), Ok(-1));
    }
}
