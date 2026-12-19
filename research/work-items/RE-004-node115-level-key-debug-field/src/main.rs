//! MIT. Debug of the orderbook LevelKey of node #115 (caller 0x241e7a0); its field formats through <i64 as Display>.
use std::hint::black_box;
use std::num::NonZeroI64;

#[derive(Debug)]
pub struct LevelKey(pub NonZeroI64);

fn main() {
    let k = black_box(LevelKey(NonZeroI64::new(black_box(3)).unwrap()));
    println!("{:?}", &k);
    let r = &k;
    println!("{:?}", black_box(&r));
}
