//! Reading one frame: a header, then a body, each as awaited work that this module does not show.
use crate::limit::{Behind, Plain, Stream};
use crate::parts::{Lead, Work, make};
use std::future::Future;
use std::hint::black_box;

pub struct Head(Vec<u8>, u64);
type ReadHead = Work<{ 0x1b0 / 8 - 9 }, 50, u64, u64>;
type ReadBody = Behind<2, Work<{ 0x168 / 8 - 9 }, 51, u64, u64>>;
/// Other owners of the two waits, so that they stay calls.
#[inline(never)]
pub fn waits() {
    black_box(std::ptr::drop_in_place::<ReadHead> as *const ());
    black_box(std::ptr::drop_in_place::<Work<{ 0x168 / 8 - 9 }, 51, u64, u64>> as *const ());
}
/// A header under a time limit, then a body under a time limit.
pub fn read(
    stream: &mut Stream,
    kind: Lead,
    limit: [u64; 6],
    size: u64,
) -> impl Future<Output = Option<Vec<u8>>> {
    async move {
        black_box((&stream, &kind));
        let kind: u64 = make::<_, ReadHead>((&limit, size)).await;
        let wait: u64 = make::<_, Plain<4>>(kind).await;
        let head: Head = make(wait);
        make::<_, ()>(());
        let first: u64 = make(&stream);
        let last: u64 = make(&limit);
        let mut body: Vec<u8> = make(head);
        let done: u64 = make::<_, ReadBody>((&stream, &mut body, &limit)).await;
        make::<_, ()>((done, &first, &last));
        Some(body)
    }
}
