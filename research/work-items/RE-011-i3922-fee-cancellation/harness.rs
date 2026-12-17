#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Layout and ownership model for the outer fee-history future only.
use std::{
    future::Future,
    hint::black_box,
    pin::Pin,
    task::{Context, Poll},
};
macro_rules! opaque {
    () => {{ let mut a = [0u64; 8]; opaque!(@ a 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40); }};
    (@ $a:ident $($n:literal)*) => { $(
        $a[$n % 8] = black_box($a[($n * 3) % 8] ^ $n);
        if black_box($a[$n % 8] == $n) { black_box(&mut $a); }
    )* };
}
struct Server;
enum Tag {
    Latest,
    Number(u64),
}
#[cfg(not(narrow))]
type Percentile = f64;
#[cfg(narrow)]
type Percentile = f32;
// The nested computation owns the percentile vector before its first poll.
// Unmeasured fields and cleanup work keep its destructor out of line.
struct History<T> {
    selector: Tag,
    rewards: Option<Vec<T>>,
    state: [u64; 79],
    active: bool,
}
impl<T> Drop for History<T> {
    fn drop(&mut self) {
        opaque!();
        if black_box(false) {
            panic!()
        }
        black_box(self);
    }
}
impl Future for History<Percentile> {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        black_box((self, cx));
        black_box(Poll::Pending)
    }
}
impl Server {
    async fn fees(&self, count: u64, selector: Tag, rewards: Option<Vec<Percentile>>, ext: &u64) {
        if black_box((self, count, ext, false)).3 {
            return;
        }
        let mode = black_box(false);
        let context = black_box(self);
        History {
            selector,
            rewards,
            state: [0; 79],
            active: false,
        }
        .await;
        black_box((context, mode));
    }
}
pub fn entry() {
    let handler = Server.fees(1, Tag::Latest, black_box(None), &0);
    drop(black_box(
        Box::pin(handler) as Pin<Box<dyn Future<Output = ()>>>
    ))
}
