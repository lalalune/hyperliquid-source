use node115_base::l1_map::L1Map;
use std::hint::black_box;
#[repr(C)]
pub struct Meta {
    pub pad: [u64; 0x51],
    pub prices: L1Map<u64, u64>,
}
impl Meta {
    #[inline(never)]
    pub fn usdc_wei_per_base_sz(&self, token: u64) -> u64 {
        let t = black_box(token);
        if t > 1000 { panic!("bad") }
        black_box(self.pad[t as usize % 0x51])
    }
}
