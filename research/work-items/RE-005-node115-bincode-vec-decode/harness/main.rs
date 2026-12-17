//! Identity harness: instantiates the container decoders of
//! `src/node115-bincode-container-codec` the way #115 links them (ThinLTO,
//! overflow checks, jemalloc as the global allocator). It is never run.
#![forbid(unsafe_code)]
use bincode_fork::*;
use elems::*;
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

type D = DecoderImpl<SliceReader<'static>, Configuration>;
type V<T> = fn(&mut D, ElementDecoder<T, SliceReader<'static>>) -> Result<Vec<T>, DecodeError>;

fn main() {
    black_box(decode_vec_with as V<Bytes32> as usize);
    black_box(decode_vec_with as V<Words3> as usize);
    black_box(decode_vec_with as V<Words4> as usize);
    black_box(decode_vec_with as V<Words9> as usize);
    black_box(decode_vec_with as V<Words12> as usize);
    black_box(decode_vec_with as V<Words13> as usize);
    black_box(<u8 as Decode>::decode::<SliceReader<'static>> as fn(&mut D) -> Result<u8, DecodeError> as usize);
    black_box(encode_u8_array::<20, EncoderImpl<VecWriter, Configuration>> as fn(&[u8; 20], &mut EncoderImpl<VecWriter, Configuration>) -> Result<(), EncodeError> as usize);
}
