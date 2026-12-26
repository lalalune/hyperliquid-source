#![allow(dead_code)]
pub mod bole;
pub mod qtys;

#[inline(never)]
pub fn keep() {
    bole::anchor();
}

#[cfg(test)]
mod tests {
    use crate::bole::attempts::times;
    use crate::qtys::impl_wei::Plus;
    use base::{MathError, Units};

    #[test]
    fn a_factor_outside_its_range_is_refused() {
        for bad in [-0.01, 1.02, f64::NAN, f64::INFINITY] {
            assert!(times(Units(100), bad) == Err(MathError::ZeroInput));
        }
        assert!(times(Units(1000), 0.99) == Ok(Units(990)));
        assert!(times(Units(1000), 0.9) == Ok(Units(900)));
        assert!(times(Units(u64::MAX), 1.01) == Ok(Units(u64::MAX)));
    }
    #[test]
    fn addition_saturates() {
        assert!(Units(2).plus(Units(3)) == Units(5));
        assert!(Units(u64::MAX).plus(Units(3)) == Units(u64::MAX));
    }
}
