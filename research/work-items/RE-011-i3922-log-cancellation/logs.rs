#![forbid(unsafe_code)]
//! Opaque layout model for cancellation of an eth_getLogs handler.
//! Only the outer future's destructor is compared.
#![allow(dead_code)]

use std::{
    future::Future,
    hint::black_box,
    pin::Pin,
    task::{Context, Poll},
};

struct Server;
struct Store([u64; 14], &'static u64);

// The request poll copies 400 bytes before the server and extension pointers.
// The leading bool models a niche. Its field identity is unknown.
#[repr(C)]
struct Filter(bool, [u64; 49]);
#[cfg(not(short_scan))]
const SCAN_WORDS: usize = 174;
#[cfg(short_scan)]
const SCAN_WORDS: usize = 173;
struct Scan([u64; SCAN_WORDS], bool);

macro_rules! opaque_cleanup {
    ($ty:ident) => {
        impl Drop for $ty {
            #[inline(never)]
            fn drop(&mut self) {
                if black_box(false) {
                    panic!("cleanup");
                }
                black_box(self);
            }
        }
    };
}

opaque_cleanup!(Store);
opaque_cleanup!(Filter);
opaque_cleanup!(Scan);

impl Future for Scan {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        black_box((self, cx));
        black_box(Poll::Pending)
    }
}

impl Store {
    fn scan(&self, filter: Filter) -> Scan {
        black_box((self, filter));
        black_box(Scan([0; SCAN_WORDS], false))
    }
}

impl Server {
    async fn logs(&self, filter: Filter, extensions: &u64) {
        if black_box((self, extensions, false)).2 {
            return;
        }
        let store = black_box(Store([0; 14], &1));
        store.scan(filter).await
    }
}

fn main() {
    let handler = Server.logs(black_box(Filter(false, [0; 49])), &0);
    drop(black_box(
        Box::pin(handler) as Pin<Box<dyn Future<Output = ()>>>
    ));
}
