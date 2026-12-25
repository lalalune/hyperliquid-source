use mt::Meta;
use std::hint::black_box;
pub trait Price {
    fn price(&self, token: u64) -> u64;
}
impl Price for Meta {
    #[inline(never)]
    fn price(&self, token: u64) -> u64 {
        match self.prices.get(&token) {
            Some(&price) => price,
            None => self.usdc_wei_per_base_sz(token),
        }
    }
}
fn main() {
    let m = Meta { pad: [0; 0x51], prices: Default::default() };
    let n = std::env::args().count() as u64;
    let f: fn(&Meta, u64) -> u64 = <Meta as Price>::price;
    std::process::exit(black_box(f)(&m, n) as i32);
}
