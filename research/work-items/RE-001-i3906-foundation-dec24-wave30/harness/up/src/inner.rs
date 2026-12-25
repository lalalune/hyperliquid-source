//! Stand-in for the inner future (dropped by 0x5a41000 in the node): only its size, 0x428, and a drop that is too large to be
//! inlined matter. MIT.
use crate::timer::{handle, Handle};
use std::{any::Any, future::Future, pin::Pin, task::{Context, Poll}};

pub struct Parts([u64; 42], Vec<String>, Handle, Box<dyn Any>, Vec<Vec<u64>>, Handle, String, Vec<String>, Vec<Vec<String>>, Box<dyn Any>);
#[inline(never)]
fn parts(x: u64) -> Parts {
    let s = || x.to_string();
    Parts([x; 42], vec![s()], handle(x), Box::new(x), vec![vec![x]], handle(x + 1), s(), vec![s()], vec![vec![s()]], Box::new(x))
}
struct Tick(u64, u64);
impl Future for Tick {
    type Output = ();
    #[inline(never)]
    fn poll(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        self.0 += 1;
        if self.0 > 7 { Poll::Ready(()) } else { Poll::Pending }
    }
}
async fn run(p: Parts) -> u64 {
    let Parts(a, b, c, d, e, f, g, h, i, j) = p;
    Tick(a[0], 1).await;
    std::hint::black_box((&a, &b, &c, &d, &e, &f, &g, &h, &i, &j));
    a[1]
}
pub fn request(x: u64) -> impl Future<Output = u64> {
    run(parts(x))
}
const fn size<A, F: Future>(_: &fn(A) -> F) -> usize {
    size_of::<F>()
}
const _: () = assert!(size(&(run as fn(Parts) -> _)) == 0x428);
