    fn scale(d: rust_decimal::Decimal) -> Result<u64, Error> {
        let m = match d.checked_mul(rust_decimal::Decimal::new(1000, 0)) { Some(m) => m, None => return Err(Error::E172) };
        if !m.fract().is_zero() { return Err(Error::E172); }
        m.to_u64().filter(|n| *n < i64::MAX as u64).ok_or_else(|| Error::E172)
    }
