pub mod l1_map;
pub use l1_map::L1Map;
/// Limit v to [lo, hi]. NaN and the infinities give zero.
pub fn finite_clamp(v: f64, lo: f64, hi: f64) -> f64 {
    if !v.is_finite() {
        0.0
    } else if v < lo || v > hi {
        v.clamp(lo, hi)
    } else {
        v
    }
}
