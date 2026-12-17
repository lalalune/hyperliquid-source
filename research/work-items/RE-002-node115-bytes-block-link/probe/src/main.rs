use bytes::{BufMut, BytesMut};
use std::hint::black_box;
use tokio_util::codec::{Decoder, LengthDelimitedCodec};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let mut parser = black_box(LengthDelimitedCodec::new());
    let mut input = black_box(BytesMut::with_capacity(128));
    let split = black_box(BytesMut::split_off);
    let mut suffix = split(&mut input, black_box(0));
    let put = black_box(<BytesMut as BufMut>::put_slice);
    put(&mut suffix, black_box(b"test"));
    let frozen = black_box(suffix.freeze());
    let _ = black_box(format!("{:?}", black_box(&frozen)));
    let _ = black_box(black_box(bytes::Bytes::split_to)(&mut frozen.clone(), black_box(0)));
    let _ = black_box(black_box(bytes::Bytes::split_off)(&mut frozen.clone(), black_box(0)));
    let _ = black_box(frozen.clone().try_into_mut());
    let _ = black_box(Vec::<u8>::from(frozen));
    let decode = black_box(LengthDelimitedCodec::decode);
    let _ = black_box(decode(&mut parser, &mut input));
}
