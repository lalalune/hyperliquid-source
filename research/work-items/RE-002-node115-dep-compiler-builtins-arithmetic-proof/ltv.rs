#![no_std]
#[cfg(not(test))]
extern "Rust" {
    fn parse(text: &&str) -> Option<u64>;
}
const ONE: u64 = 100_000_000_000_000;
#[no_mangle]
pub unsafe fn ltv(text: &&str) -> Result<Option<u64>, u8> {
    let Some(n) = fraction(text) else {
        return Err(4);
    };
    if n == 0 {
        return Ok(None);
    }
    if n > ONE || (n as f64 / ONE as f64) < 0.2 {
        return Err(4);
    }
    let r = if n >= ONE / 2 {
        (n + ONE) / 2
    } else {
        (n as u128 * (2 * ONE) as u128 / (ONE + n) as u128) as u64
    };
    if (r as f64 / ONE as f64) >= 0.2 {
        Ok(Some(n))
    } else {
        Err(4)
    }
}
#[inline(never)]
unsafe fn fraction(t: &&str) -> Option<u64> {
    #[cfg(test)]
    use tests::scaled as parse;
    parse(t)
}

// Test only the compiled caller. Decimal parsing remains outside this window.
#[cfg(test)]
mod tests {

    pub(super) fn scaled(input: &&str) -> Option<u64> {
        input.parse().ok()
    }

    #[test]
    fn scaled_boundaries() {
        use super::{ltv, ONE};
        for (input, expected) in [
            ("bad", Err(4)),
            ("0", Ok(None)),
            ("1", Err(4)),
            ("19999999999999", Err(4)),
            ("20000000000000", Ok(Some(ONE / 5))),
            ("49999999999999", Ok(Some(ONE / 2 - 1))),
            ("50000000000000", Ok(Some(ONE / 2))),
            ("100000000000000", Ok(Some(ONE))),
            ("100000000000001", Err(4)),
        ] {
            assert_eq!(unsafe { ltv(&input) }, expected);
        }
    }
}
