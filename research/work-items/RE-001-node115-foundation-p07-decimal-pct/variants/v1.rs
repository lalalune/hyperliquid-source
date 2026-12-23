    fn scale(d: rust_decimal::Decimal) -> Result<u64, Error> {
        d.checked_mul(rust_decimal::Decimal::new(1000, 0)).filter(|m| m.fract().is_zero()).and_then(|m| m.to_u64()).filter(|n| *n < i64::MAX as u64).ok_or_else(|| Error::E172)
    }
