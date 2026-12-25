    fn scale(d: rust_decimal::Decimal) -> Result<u64, Error> {
        let m = d.checked_mul(rust_decimal::Decimal::new(1000, 0)).ok_or_else(|| Error::E172)?;
        if !m.fract().is_zero() { return Err(Error::E172); }
        let n = m.to_u64().ok_or_else(|| Error::E172)?;
        if n >= i64::MAX as u64 { return Err(Error::E172); }
        Ok(n)
    }
