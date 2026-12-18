//! Layout probe for node #115 ELF VA 0x5a57c90. The concrete node types are unknown.
//! This source deliberately remains a negative control: three non-relocation bytes differ.
#![forbid(unsafe_code)]
use std::hint::black_box;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(not(feature = "u8_capture"))]
type Capture = [u64; 9];
#[cfg(feature = "u8_capture")]
type Capture = [u8; 72];

#[cfg(not(feature = "u8_capture"))]
fn capture_word(x: u64) -> u64 { x }
#[cfg(feature = "u8_capture")]
fn capture_word(x: u8) -> u64 { x as u64 }

#[repr(C)]
struct Local {
    q: [u64; 2],
    v: Vec<u8>,
    r: [u64; 2],
}

/// A non-constant poll result keeps post-await locals live without a runtime dependency.
struct Yield(bool);
impl std::future::Future for Yield {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        if black_box(self.0) {
            self.0 = false;
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    }
}
fn opaque_yield() -> Yield { Yield(true) }

#[inline(never)]
async fn first() {
    let a = Arc::new(1u64);
    let b = Arc::new(2u64);
    let c = Arc::new(3u64);
    let d = Arc::new(4u64);
    let pad = [1u8; 0x1b8];
    opaque_yield().await;
    black_box((&a, &b, &c, &d, &pad));
}

#[inline(never)]
async fn second() {
    let a = Arc::new(1u64);
    let b = Arc::new(2u64);
    let c = Arc::new(3u64);
    let d = Arc::new(4u64);
    let pad = [2u8; 0x188];
    opaque_yield().await;
    black_box((&a, &b, &c, &d, &pad));
}

#[cfg(not(feature = "async_fn"))]
#[inline(never)]
pub fn outer(p: Capture) -> impl std::future::Future<Output = ()> {
    async move {
        black_box(&p);
        first().await;
        opaque_yield().await;
        #[cfg(not(feature = "simple_vec"))]
        let v = Local {
            q: [capture_word(p[0]) + 11, capture_word(p[1]) + 12],
            v: vec![7u8; 9],
            r: [capture_word(p[2]) + 13, capture_word(p[3]) + 14],
        };
        #[cfg(feature = "simple_vec")]
        let v = vec![7u8; 9];
        black_box(&v);
        second().await;
        black_box(v);
    }
}

#[cfg(feature = "async_fn")]
#[inline(never)]
pub async fn outer(p: Capture) {
    black_box(&p);
    first().await;
    opaque_yield().await;
    let v = Local {
        q: [capture_word(p[0]) + 11, capture_word(p[1]) + 12],
        v: vec![7u8; 9],
        r: [capture_word(p[2]) + 13, capture_word(p[3]) + 14],
    };
    black_box(&v);
    second().await;
    black_box(v);
}

#[cfg(not(feature = "u8_capture"))]
fn capture() -> Capture { [0; 9] }
#[cfg(feature = "u8_capture")]
fn capture() -> Capture { [0; 72] }

fn main() {
    let f = outer(capture());
    black_box(std::mem::size_of_val(&f));
    // Trait-object destruction forces a standalone drop_in_place body. It is not polled here.
    let b: Box<dyn std::future::Future<Output = ()>> = Box::new(f);
    drop(black_box(b));
}
