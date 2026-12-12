#![forbid(unsafe_code)]
pub mod vdq;

pub fn run_all(_n: usize) {
    vdq::vd::<[u8; 20]>();
    vdq::vd::<[u16; 10]>();
    vdq::vd::<[u32; 5]>();
    vdq::vd::<[u8; 32]>();
    vdq::vd::<[u16; 16]>();
    vdq::vd::<[u32; 8]>();
    vdq::vd::<[u8; 48]>();
    vdq::vd::<[u16; 24]>();
    vdq::vd::<[u32; 12]>();
    vdq::vd::<[u8; 56]>();
    vdq::vd::<[u16; 28]>();
    vdq::vd::<[u32; 14]>();
}
