//! Stand-in for the threshold scale 0x15474d0. It has its own codegen unit, so
//! the constructor cannot assume that the call never unwinds.
#[inline(never)]
pub fn factor() -> f64 {
    std::hint::black_box(1.0)
}
