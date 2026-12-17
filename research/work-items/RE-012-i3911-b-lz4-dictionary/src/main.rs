//! Keep concrete frame, client and queue write futures. Never poll them.
use net_utils::tcp::{
    asynchronous::Stream,
    client::{Client, Outbound},
};
use std::{
    future::Future,
    hint::black_box,
    time::{Duration, Instant},
};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Roots = (*const (), *const ());

fn roots<F: Future>(_: &F) -> Roots {
    (
        F::poll as *const (),
        std::ptr::drop_in_place::<F> as *const (),
    )
}

fn frame(stream: &mut Stream, bytes: &[u8], wait: Option<Duration>) -> Roots {
    roots(&stream.write_frame(bytes, wait))
}

fn write(client: &mut Client, bytes: &[u8], seconds: f64) -> Roots {
    roots(&client.write(bytes, seconds))
}

fn queue(worker: &mut Outbound, time: Instant, bytes: &[u8]) -> Roots {
    roots(&worker.send(time, bytes))
}

fn main() {
    black_box([frame as *const (), write as *const (), queue as *const ()]);
}

#[test]
#[ignore = "rebuild.sh generates the length-prefixed cases offline"]
fn compare_blocks() {
    fn take<'a>(input: &mut &'a [u8]) -> &'a [u8] {
        let len = u32::from_le_bytes(input[..4].try_into().unwrap()) as usize;
        let (block, rest) = input[4..].split_at(len);
        *input = rest;
        block
    }
    let bytes = std::fs::read(std::env::var_os("BLOCK_CASES").unwrap()).unwrap();
    let mut cases = &bytes[..];
    for index in 0..182 {
        let input = take(&mut cases);
        let reference = take(&mut cases);
        let encoded = net_utils::compress_prepend_size(input).unwrap();
        assert_eq!(encoded, reference, "encoder case {index}");
        let limit = input.len() as u64;
        let decode = net_utils::decompress_size_prepended;
        assert_eq!(
            decode(reference, limit).unwrap(),
            input,
            "decoder case {index}"
        );
        if limit > 0 {
            assert!(decode(reference, limit - 1).is_err());
        }
    }
    assert!(cases.is_empty());
}
