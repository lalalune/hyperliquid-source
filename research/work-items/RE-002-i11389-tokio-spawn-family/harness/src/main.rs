//! RE-002 #11389 (project-authored, MIT): tokio 1.53.1 `tokio::task::spawn` probes for node #115.
//! F<N> = repr(C) (D, [u64; N]) is 8N + 8 bytes, align 8; its only drop work is the out-of-line D::drop at offset 0.
//! Each size is a layout-equivalent representative of a node future, chosen from the memcpy length in the node body.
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

#[repr(C)]
pub struct F<const N: usize>(pub D, pub [u64; N]);
impl<const N: usize> Future for F<N> {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        black_box(&self.1);
        Poll::Ready(())
    }
}

/// G<N>: three fields with drop glue (two D and a Vec), so drop_in_place::<G<N>> has cleanup paths.
#[repr(C)]
pub struct G<const N: usize>(pub D, pub D, pub Vec<u64>, pub [u64; N]);
impl<const N: usize> Future for G<N> {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        black_box(&self.3);
        Poll::Ready(())
    }
}

macro_rules! spawn_g {
    ($n:expr; $($k:literal),*) => { $( drop(tokio::spawn(G::<$k>(D($n), D($n), Vec::with_capacity($n as usize), [$n; $k]))); )* };
}

macro_rules! spawn_all {
    ($n:expr; $($k:literal),*) => { $( drop(tokio::spawn(F::<$k>(D($n), [$n; $k]))); )* };
}

fn main() {
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(1).build().unwrap();
    let n = black_box(std::env::args().count() as u64);
    let _guard = rt.enter();
    // future sizes 0x78, 0x98, 0xc0, 0xe8, 0x1f8, 0x288
    spawn_all!(n; 14, 18, 23, 28, 62, 80);
    // G sizes 0x98, 0xc0, 0xe8, 0x1f8, 0x288 (G<N> is 8N + 0x28 bytes)
    spawn_g!(n; 14, 19, 24, 58, 76);
}
