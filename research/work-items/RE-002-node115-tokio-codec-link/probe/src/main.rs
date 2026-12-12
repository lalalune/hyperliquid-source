use bytes::BytesMut;
use std::hint::black_box;
use tokio_util::codec::{Decoder, LengthDelimitedCodec};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let mut parser = black_box(LengthDelimitedCodec::new());
    let mut input = black_box(BytesMut::with_capacity(128));
    let decode = black_box(LengthDelimitedCodec::decode);
    let _ = black_box(decode(&mut parser, &mut input));
}
