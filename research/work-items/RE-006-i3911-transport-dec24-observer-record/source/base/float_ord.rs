//! Total order key of a float: sign bit set for non-negative values, all bits inverted otherwise.
use std::cmp::Ordering;
#[derive(Clone, Copy)]
pub struct FloatOrd(pub f64);
impl FloatOrd {
    #[inline]
    fn convert(self) -> u64 {
        let u = self.0.to_bits();
        let bit = 1 << 63;
        if u & bit == 0 { u | bit } else { !u }
    }
}
impl PartialEq for FloatOrd { #[inline] fn eq(&self, o: &Self) -> bool { self.convert() == o.convert() } }
impl Eq for FloatOrd {}
impl PartialOrd for FloatOrd { #[inline] fn partial_cmp(&self, o: &Self) -> Option<Ordering> { self.convert().partial_cmp(&o.convert()) } }
impl Ord for FloatOrd { #[inline] fn cmp(&self, o: &Self) -> Ordering { self.convert().cmp(&o.convert()) } }
