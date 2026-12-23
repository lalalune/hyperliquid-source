use fam_a_decode::book::{PerpMarket, SpotMarket, TwapState};
use serde::Deserialize;
fn read<'a, T: Deserialize<'a>>(b: &'a [u8]) {
    let mut d = rmp_serde::Deserializer::from_read_ref(b).with_binary();
    let _ = std::hint::black_box(T::deserialize(&mut d));
}
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let b = a[1].as_bytes();
    fam_a_decode::exercise_all(b);
    read::<TwapState<SpotMarket>>(b);
    read::<TwapState<PerpMarket>>(b);
}
