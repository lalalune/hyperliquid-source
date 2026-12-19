//! RE-002 #11389 (project-authored, MIT): tokio 1.53.1 `tokio::task::spawn` probes for node #115.
//! h::<N> returns an `async move` block that captures (A, D, [u64; N]), moves A and D into locals and awaits once: 8N + 0x38 bytes, align 8.
//! A coroutine exposes no niche, so the spawn closure keeps the task id reference first, and its
//! drop glue switches on the state tag. Each size is a layout-equivalent representative of a node
//! future, chosen from the memcpy length in the node body.
use core::future::Future;
use core::hint::black_box;
use core::pin::Pin;
use core::task::{Context, Poll};

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub struct D(pub u64);
impl Drop for D {
    #[inline(never)]
    fn drop(&mut self) {
        let p = black_box(self);
        if p.0 == 7 { panic!("probe"); }
    }
}

/// Pending once, then ready.
pub struct Y(bool);
impl Future for Y {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 { return Poll::Ready(()); }
        self.0 = true;
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

/// Two-variant enum with out-of-line drop: Option<A> uses tag value 2.
pub enum A { X(u64), Z(u64) }
impl Drop for A {
    #[inline(never)]
    fn drop(&mut self) {
        let p = black_box(self);
        if let A::Z(7) = p { panic!("probe"); }
    }
}

pub fn h<const N: usize>(a: A, b: D, pad: [u64; N]) -> impl Future<Output = ()> + Send + 'static {
    async move {
        let a2 = Some(a);
        let b2 = b;
        Y(false).await;
        black_box(&pad);
        black_box((&a2, &b2));
    }
}

macro_rules! spawn_h {
    ($n:expr; $($k:literal),*) => { $( drop(tokio::spawn(h::<$k>(A::X($n), D($n), [$n; $k]))); )* };
}

fn main() {
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(1).build().unwrap();
    let n = black_box(std::env::args().count() as u64);
    let _guard = rt.enter();
    // future sizes 0x50, 0x78, 0x98, 0xc0, 0xe8, 0x288 (h::<N> is 8N + 0x38 bytes)
    spawn_h!(n; 3, 8, 12, 17, 22, 74);
}
