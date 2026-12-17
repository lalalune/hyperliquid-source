//! Amount and last included tier for the adjustment call at #115 0x2f065ed.
use node115_risk_candidate_scan::Row;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MarginAdjustment {
    pub tier: usize,
    pub amount: i64,
    /// True when the diagnostic at 0x38b55b8 must return to reach the scan.
    pub borrowed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarginStop {
    NoTier,
    ZeroScale,
    Unordered,
}

/// Use the collector's live rows in ascending unsigned key order. Incoming R9
/// supplies the magnitude. The same signed word is subtracted later in scan.
/// Invalid order is a local snapshot error. The other stops represent native
/// exceptional boundaries, without predicting the diagnostic's effects.
pub fn position_margin(rows: &[Row], held: i64) -> Result<MarginAdjustment, MarginStop> {
    if rows.windows(2).any(|pair| pair[0].lower >= pair[1].lower) {
        return Err(MarginStop::Unordered);
    }
    let magnitude = held.unsigned_abs();
    let tier = rows
        .partition_point(|row| row.lower <= magnitude)
        .checked_sub(1)
        .ok_or(MarginStop::NoTier)?;
    let row = rows[tier];
    let quotient = magnitude
        .checked_div(2 * u64::from(row.byte_18))
        .ok_or(MarginStop::ZeroScale)?;
    // The helper subtracts an unsigned word even though scan checks its sign.
    let deduction = row.word_10 as u64;
    Ok(MarginAdjustment {
        tier,
        // Even abs(i64::MIN) is divided by at least two.
        amount: quotient.saturating_sub(deduction) as i64,
        borrowed: quotient < deduction,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_unsigned_key_and_deduction() {
        let first = Row {
            lower: 0,
            upper: 1 << 63,
            tag: 1,
            word_10: 0,
            byte_18: 0,
        };
        let mut rows = [
            first,
            Row {
                lower: 1 << 63,
                upper: 0,
                tag: 0,
                word_10: 1 << 62,
                byte_18: 1,
            },
        ];
        assert_eq!(position_margin(&rows, i64::MAX), Err(MarginStop::ZeroScale));
        assert_eq!(
            position_margin(&rows, i64::MIN),
            Ok(MarginAdjustment {
                tier: 1,
                amount: 0,
                borrowed: false
            })
        );
        rows[1].word_10 = -1;
        assert!(position_margin(&rows, i64::MIN).unwrap().borrowed);
        rows.reverse();
        assert_eq!(position_margin(&rows, 0), Err(MarginStop::Unordered));
        assert_eq!(position_margin(&[], 0), Err(MarginStop::NoTier));
    }
}
