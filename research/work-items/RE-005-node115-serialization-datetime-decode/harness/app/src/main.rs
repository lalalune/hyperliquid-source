#![forbid(unsafe_code)]
//! RE-005 node #115 0x4ece880 (579 B): <chrono::DateTime<Utc> as bincode_fork::Decode>::decode. MIT.
//! The impl lives in harness/bincode_fork (the trait crate). chrono is the repository copy of 0.4.38.
//! varint_decode_i64 is an out-of-line stand-in for the registered 0x5659e00; it is also referenced from main
//! so that its byte-order argument stays a run-time argument, as at the node call site (xor edx, edx).
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use bincode_fork::*;

pub mod time {
    use bincode_fork::*;
    #[inline(never)]
    pub fn decode_time<D: Decoder>(d: &mut D) -> Result<chrono::DateTime<chrono::Utc>, DecodeError> {
        chrono::DateTime::<chrono::Utc>::decode(d)
    }
}

type Dec = DecoderImpl<SliceReader<'static>, Configuration>;

fn main() {
    std::hint::black_box(bincode_fork::varint_decode_i64::<SliceReader<'static>> as fn(&mut SliceReader<'static>, Endianness) -> _);
    std::hint::black_box(time::decode_time::<Dec> as fn(&mut Dec) -> _);
}
