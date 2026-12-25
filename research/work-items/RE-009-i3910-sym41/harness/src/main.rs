// Preserve rmp-serde readers for all widths, with both human-readable branches live.
use rmp_serde::decode::{Deserializer, Error, ReadRefReader};
use ruint::Uint;
use serde::Deserialize;
use std::hint::black_box;

type Input<'de> = Deserializer<ReadRefReader<'de, [u8]>>;

#[inline(never)]
fn visit<const B: usize, const L: usize>(d: &mut Input<'_>) -> Result<Uint<B, L>, Error> {
    Uint::deserialize(d)
}

fn main() {
    black_box(visit::<64, 1> as *const ());
    black_box(visit::<128, 2> as *const ());
    black_box(visit::<256, 4> as *const ());
}
