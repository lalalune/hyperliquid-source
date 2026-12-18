#![forbid(unsafe_code)]
use bincode_fork::*;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub mod time {
    use bincode_fork::*;

    #[inline(never)]
    pub fn decode_time<D: Decoder>(d: &mut D) -> Result<chrono::DateTime<chrono::Utc>, DecodeError> {
        chrono::DateTime::<chrono::Utc>::decode(d)
    }
}

type Dec = DecoderImpl<SliceReader<'static>, Configuration>;

fn main() {
    std::hint::black_box(u32::decode::<Dec> as *const ());
    std::hint::black_box(bincode_fork::slow_paths());
    std::hint::black_box(varint_decode_i64::<SliceReader<'static>> as fn(&mut SliceReader<'static>, Endian) -> _);
    std::hint::black_box(time::decode_time::<Dec> as fn(&mut Dec) -> _);
}
