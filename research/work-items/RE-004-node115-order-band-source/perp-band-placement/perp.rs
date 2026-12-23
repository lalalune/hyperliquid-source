#![no_std]
unsafe extern "Rust" {
    fn exempt(key: &[u8; 20]) -> bool;
}
#[repr(C)]
pub struct Output {
    status: u16,
    percent: f64,
}
#[unsafe(no_mangle)]
pub fn perp_gate<'a>(
    output: &'a mut Output,
    _: usize,
    _: usize,
    key: &[u8; 20],
    a: u64,
    b: u64,
    p: f64,
) -> &'a mut Output {
    if unsafe { exempt(key) } {
        output.status = 0x1a2;
        return output;
    }
    let r = a as f64 / b as f64 - 1.;
    if p > r.abs() || (p < 1. && r > 0. && 1. / (1. - p) - 1. >= r) {
        output.status = 0x1a2;
    } else {
        let percent = p * 100.;
        output.status = 0x63;
        output.percent = percent;
    }
    output
}
