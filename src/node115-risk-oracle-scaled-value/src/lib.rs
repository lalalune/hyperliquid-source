//! Node #115 risk projection after asset resolution, before cap insertion.
//! See RE-007-node115-risk-oracle-scaled-value/tree-cap-callers.
#![forbid(unsafe_code)]

#[path = "../main.rs"]
mod oracle;
pub use oracle::{scaled_value, AssetRow, SmallMap, ValueBook};

#[derive(Debug, PartialEq, Eq)]
pub enum CapError {
    OutOfRange,
    TooLow,
    BelowHalfOrInvalid,
}

/// Validate a present cap. An absent cap bypasses this check in the caller.
/// Assumes the usual nearest-even integer-to-double conversion.
pub fn validate_cap(book: &ValueBook, asset: u64, cap: u64) -> Result<(), CapError> {
    if cap >= 0x0ccc_cccc_cccc_cccc {
        return Err(CapError::OutOfRange);
    }
    if cap < 1_000_000 {
        return Err(CapError::TooLow);
    }
    let current = scaled_value(book, asset).ok_or(CapError::BelowHalfOrInvalid)?;
    // The half of a converted i64 is finite and within [-2^62, 2^62].
    // Conversion before halving can round away low bits above 2^53.
    let minimum = (current as f64 * 0.5) as i64;
    if (cap as i64) < minimum {
        return Err(CapError::BelowHalfOrInvalid);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_precede_row_access() {
        let book = ValueBook {
            head: [0; 0xf0],
            values: SmallMap::Large(Default::default()),
            mid: [0; 0x38],
            rows: vec![],
        };
        assert_eq!(validate_cap(&book, 1, 999_999), Err(CapError::TooLow));
        assert_eq!(validate_cap(&book, 1, u64::MAX), Err(CapError::OutOfRange));
    }
}
