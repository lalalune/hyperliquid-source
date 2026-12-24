//! Stand-in for the no-argument call through slot 0x64e0b20 on the panic path. Its body is not modelled.
#![forbid(unsafe_code)]
#[inline(never)]
pub fn argument_summary() {
    std::hint::black_box(std::env::args().count());
}
