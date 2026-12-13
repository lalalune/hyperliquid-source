//! Signature and source location argument only. Never linked or executed.
#![forbid(unsafe_code)]
#[inline(never)]
#[track_caller]
pub fn report(flag: u64) {
    std::hint::black_box(flag);
}
