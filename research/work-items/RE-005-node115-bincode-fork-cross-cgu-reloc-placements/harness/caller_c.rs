#![forbid(unsafe_code)]
use bincode_fork::*;
fn main() {
    let f1: fn(&[u64; 4], &mut EncoderImpl<SizeWriter, Configuration>) -> Result<(), EncodeError> = <[u64; 4] as Encode>::encode;
    let f2: fn(&mut SizeWriter, Endian, u64) -> Result<(), EncodeError> = varint_encode_u64;
    let _ = std::hint::black_box((f1 as usize, f2 as usize));
}
