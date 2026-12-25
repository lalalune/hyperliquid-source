// Preserve rmp-serde readers for all widths, with both human-readable branches live.
use rmp_serde::decode::{Deserializer, Error, ReadRefReader};
use ruint::Uint;
use serde::Deserialize;

type Input<'de> = Deserializer<ReadRefReader<'de, [u8]>>;

#[inline(never)]
pub fn visit<const B: usize, const L: usize>(d: &mut Input<'_>) -> Result<Uint<B, L>, Error> {
    Uint::deserialize(d)
}

#[inline(never)]
pub fn account64(d:&mut Input<'_>)->Result<Uint<64,1>,Error> { visit::<64,1>(d) }
#[inline(never)]
pub fn account128(d:&mut Input<'_>)->Result<Uint<128,2>,Error> { visit::<128,2>(d) }
#[inline(never)]
pub fn account256(d:&mut Input<'_>)->Result<Uint<256,4>,Error> { visit::<256,4>(d) }
