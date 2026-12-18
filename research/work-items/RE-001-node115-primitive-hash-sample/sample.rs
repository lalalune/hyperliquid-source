use primitive_types::{H160, H256};
use rand::{
    distributions::{Distribution, Standard},
    rngs::OsRng,
};
fn main() {
    std::hint::black_box(<Standard as Distribution<H160>>::sample::<OsRng> as *const ());
    std::hint::black_box(<Standard as Distribution<H256>>::sample::<OsRng> as *const ());
}
