//! Placeholders for the out-of-line event commit (`0x241a3c0` / `0x593be40`) and `0x46aae30`.
use hl_re006_ob_ext::Event2c8;
#[inline(never)]
pub(crate) fn commit_m(v: Vec<Event2c8>, ex: &crate::ex::M) {
    std::hint::black_box((v.len(), ex.depth));
}
#[inline(never)]
pub(crate) fn commit_l(v: Vec<Event2c8>, ex: &crate::ex::L) {
    std::hint::black_box((v.len(), ex.depth));
}
#[inline(never)]
pub(crate) fn describe(k: u32, asset: usize, m: &u64) -> u32 {
    k ^ asset as u32 ^ *m as u32
}
#[inline(never)]
pub(crate) fn commit_m2(v: Vec<Event2c8>, ex: &crate::ex::M2) {
    std::hint::black_box((v.len(), ex.depth, 2));
}
