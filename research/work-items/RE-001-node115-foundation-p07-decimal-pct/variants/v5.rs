    fn scale(d: rust_decimal::Decimal) -> Result<u64, Error> {
        let Some(m) = d.checked_mul(rust_decimal::Decimal::new(1000, 0)) else { return Err(Error::E172) };
        if !m.fract().is_zero() { return Err(Error::E172); }
        match m.to_u64() { Some(n) if n < i64::MAX as u64 => Ok(n), _ => Err(Error::E172) }
    }
