//! Numbers.
pub fn seconds(value: f64) -> f64 {
    let finite = if value.to_bits() < f64::INFINITY.to_bits() { value } else { 0.0 };
    if value >= f64::INFINITY { u64::MAX as f64 } else { finite }
}
