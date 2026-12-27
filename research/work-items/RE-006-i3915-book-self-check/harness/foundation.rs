//! MIT. Upstream crate with the overflow hook, stand-in for 0x4524e40.
#[inline(never)]
pub fn overflow_event(kind: u64, at: &'static std::panic::Location<'static>) {
    std::hint::black_box((kind, at));
}
