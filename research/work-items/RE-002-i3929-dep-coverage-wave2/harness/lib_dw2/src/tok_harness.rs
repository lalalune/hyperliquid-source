#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types, unused_imports, unused_variables)]
use core::future::Future;
use core::hint::black_box;
use core::pin::Pin;
use core::task::{Context, Poll};

#[repr(C, align(8))]
#[derive(Clone)]
pub struct OC<const N: usize>([u64; N]);

#[repr(C, align(8))]
pub struct OD<const N: usize>(Vec<u8>, [u64; N]);

pub trait Mk {
    fn mk() -> Self;
}
impl Mk for () { fn mk() -> Self {} }
impl Mk for u64 { fn mk() -> Self { 0 } }
impl Mk for String { fn mk() -> Self { String::new() } }
impl Mk for Result<(), String> { fn mk() -> Self { Ok(()) } }

// Pattern 1: Exact-size [u64; N] Drop Future (matches w14 tokio::Harness family)
#[repr(C, align(8))]
struct DropFut64<const N: usize, O> {
    pad: [u64; N],
    out: Option<O>,
}
impl<const N: usize, O> Unpin for DropFut64<N, O> {}
impl<const N: usize, O> Drop for DropFut64<N, O> {
    fn drop(&mut self) {
        let mut acc = N as u64;
        for &x in &self.pad {
            acc = acc.wrapping_mul(31).wrapping_add(x);
        }
        for i in 0..8u64 {
            acc = acc.rotate_left(7) ^ i;
        }
        black_box(acc);
        if black_box(acc) == 0xdead_beef_cafe_babe {
            black_box(&mut self.out);
        }
    }
}
impl<const N: usize, O: Unpin> Future for DropFut64<N, O> {
    type Output = O;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<O> {
        let mut acc = 0u64;
        for &x in &self.pad {
            acc ^= x;
        }
        if black_box(acc) == 1 {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        Poll::Ready(self.out.take().unwrap())
    }
}

// Pattern 2: Byte-granularity Drop & NoDrop Futures (matches w15 tokio::Harness + current_thread family)
struct DropFutB<const N: usize, O> {
    buf: [u8; N],
    out: Option<O>,
}
impl<const N: usize, O> Drop for DropFutB<N, O> {
    fn drop(&mut self) {
        black_box(&mut self.buf);
    }
}
impl<const N: usize, O: Unpin + Mk> Future for DropFutB<N, O> {
    type Output = O;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<O> {
        let this = self.get_mut();
        black_box(&mut this.buf);
        black_box(cx);
        match this.out.take() {
            Some(v) => Poll::Ready(v),
            None => Poll::Pending,
        }
    }
}

struct NoDropFutB<const N: usize, O> {
    buf: [u8; N],
    out: Option<O>,
}
impl<const N: usize, O: Unpin + Mk> Future for NoDropFutB<N, O> {
    type Output = O;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<O> {
        let this = self.get_mut();
        black_box(&mut this.buf);
        black_box(cx);
        match this.out.take() {
            Some(v) => Poll::Ready(v),
            None => Poll::Pending,
        }
    }
}

// Pattern 3: async move futures with captured state (matches w13 tokio::Harness/raw/Cell family)
#[inline(never)]
fn spawn_mt_copy<const K: usize, O: Send + 'static>(rt: &tokio::runtime::Runtime, out: O) {
    let pad = black_box([0u64; K]);
    let h = rt.spawn(async move {
        let mut acc = 0u64;
        for x in pad {
            acc ^= x;
        }
        tokio::task::yield_now().await;
        black_box(acc);
        out
    });
    let _ = black_box(rt.block_on(h));
}

#[inline(never)]
fn spawn_mt_drop<const K: usize, O: Send + 'static>(rt: &tokio::runtime::Runtime, out: O) {
    let pad = black_box((Vec::<u8>::new(), [0u64; K]));
    let h = rt.spawn(async move {
        let mut acc = pad.0.len() as u64;
        for x in pad.1 {
            acc ^= x;
        }
        tokio::task::yield_now().await;
        black_box(acc);
        out
    });
    let _ = black_box(rt.block_on(h));
}

#[inline(never)]
fn sp_d64<const N: usize, O: Send + Unpin + 'static>(rt: &tokio::runtime::Runtime, o: O) {
    let h = rt.spawn(DropFut64::<N, O> { pad: [0u64; N], out: Some(o) });
    let _ = black_box(rt.block_on(h));
}

#[inline(never)]
fn sp_db<const N: usize, O: Send + Unpin + Mk + 'static>(rt: &tokio::runtime::Runtime) {
    let h = rt.spawn(DropFutB::<N, O> { buf: [0u8; N], out: Some(O::mk()) });
    black_box(h.abort_handle());
    let _ = black_box(rt.block_on(h));
}

#[inline(never)]
fn sp_ndb<const N: usize, O: Send + Unpin + Mk + 'static>(rt: &tokio::runtime::Runtime) {
    let h = rt.spawn(NoDropFutB::<N, O> { buf: [0u8; N], out: Some(O::mk()) });
    black_box(h.abort_handle());
    let _ = black_box(rt.block_on(h));
}


#[inline(never)]
fn spawn_ambient_copy<const K: usize, O: Send + 'static>(rt: &tokio::runtime::Runtime, out: O) {
    rt.block_on(async move {
        let pad = black_box([0u64; K]);
        let h = tokio::spawn(async move {
            let mut acc = 0u64;
            for x in pad { acc ^= x; }
            tokio::task::yield_now().await;
            black_box(acc);
            out
        });
        let _ = black_box(h.await);
    });
}

#[inline(never)]
fn spawn_ambient_drop<const K: usize, O: Send + 'static>(rt: &tokio::runtime::Runtime, out: O) {
    rt.block_on(async move {
        let pad = black_box((Vec::<u8>::new(), [0u64; K]));
        let h = tokio::spawn(async move {
            let mut acc = pad.0.len() as u64;
            for x in pad.1 { acc ^= x; }
            tokio::task::yield_now().await;
            black_box(acc);
            out
        });
        let _ = black_box(h.await);
    });
}

pub fn run_tokio() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .build()
        .unwrap();

    // Pattern 3 (w13 winning async move shapes)
    spawn_mt_copy::<2, Result<String, String>>(&rt, Ok(String::new()));
    spawn_mt_copy::<4, Result<(), Box<dyn std::error::Error + Send + Sync>>>(&rt, Ok(()));
    spawn_mt_copy::<6, bool>(&rt, false);
    spawn_mt_copy::<6, Result<String, String>>(&rt, Ok(String::new()));
    spawn_mt_copy::<10, bool>(&rt, false);
    spawn_mt_copy::<16, Result<String, String>>(&rt, Ok(String::new()));
    spawn_mt_drop::<3, ()>(&rt, ());
    spawn_mt_drop::<7, ()>(&rt, ());

    // Pattern 1 (w14 winning DropFut64 shapes)
    sp_d64::<2, OD<1>>(&rt, OD(Vec::new(), [0; 1]));
    sp_d64::<4, u64>(&rt, 0u64);
    sp_d64::<8, u64>(&rt, 0u64);
    sp_d64::<24, OC<4>>(&rt, OC([0; 4]));
    sp_d64::<24, OD<2>>(&rt, OD(Vec::new(), [0; 2]));
    sp_d64::<28, ()>(&rt, ());
    sp_d64::<80, ()>(&rt, ());

    // Pattern 2 (w15 winning DropFutB / NoDropFutB shapes)

    // Ambient tokio::spawn (Handle::current) + current_thread scheduler
    spawn_ambient_copy::<2, Result<String, String>>(&rt, Ok(String::new()));
    spawn_ambient_copy::<4, Result<(), Box<dyn std::error::Error + Send + Sync>>>(&rt, Ok(()));
    spawn_ambient_copy::<6, bool>(&rt, false);
    spawn_ambient_copy::<6, Result<String, String>>(&rt, Ok(String::new()));
    spawn_ambient_copy::<10, bool>(&rt, false);
    spawn_ambient_copy::<16, Result<String, String>>(&rt, Ok(String::new()));
    spawn_ambient_drop::<3, ()>(&rt, ());
    spawn_ambient_drop::<7, ()>(&rt, ());

    let ct = tokio::runtime::Builder::new_current_thread().build().unwrap();
    sp_db::<80, ()>(&ct);
    sp_db::<336, ()>(&ct);
    sp_db::<496, ()>(&ct);
    sp_db::<4056, ()>(&ct);

    for_each_b(&rt);
}

fn for_each_b(rt: &tokio::runtime::Runtime) {
    sp_db::<16, ()>(rt);
    sp_db::<16, u64>(rt);
    sp_db::<16, String>(rt);
    sp_db::<16, Result<(), String>>(rt);
    sp_db::<24, ()>(rt);
    sp_db::<24, u64>(rt);
    sp_db::<24, String>(rt);
    sp_db::<24, Result<(), String>>(rt);
    sp_db::<32, ()>(rt);
    sp_db::<32, u64>(rt);
    sp_db::<32, String>(rt);
    sp_db::<32, Result<(), String>>(rt);
    sp_db::<40, ()>(rt);
    sp_db::<40, u64>(rt);
    sp_db::<40, String>(rt);
    sp_db::<40, Result<(), String>>(rt);
    sp_db::<48, ()>(rt);
    sp_db::<48, u64>(rt);
    sp_db::<48, String>(rt);
    sp_db::<48, Result<(), String>>(rt);
    sp_db::<56, ()>(rt);
    sp_db::<56, u64>(rt);
    sp_db::<56, String>(rt);
    sp_db::<56, Result<(), String>>(rt);
    sp_db::<64, ()>(rt);
    sp_db::<64, u64>(rt);
    sp_db::<64, String>(rt);
    sp_db::<64, Result<(), String>>(rt);
    sp_db::<72, ()>(rt);
    sp_db::<72, u64>(rt);
    sp_db::<72, String>(rt);
    sp_db::<72, Result<(), String>>(rt);
    sp_db::<80, ()>(rt);
    sp_db::<80, u64>(rt);
    sp_db::<80, String>(rt);
    sp_db::<80, Result<(), String>>(rt);
    sp_db::<96, ()>(rt);
    sp_db::<96, u64>(rt);
    sp_db::<96, String>(rt);
    sp_db::<96, Result<(), String>>(rt);
    sp_db::<104, ()>(rt);
    sp_db::<104, u64>(rt);
    sp_db::<104, String>(rt);
    sp_db::<104, Result<(), String>>(rt);
    sp_db::<112, ()>(rt);
    sp_db::<112, u64>(rt);
    sp_db::<112, String>(rt);
    sp_db::<112, Result<(), String>>(rt);
    sp_db::<120, ()>(rt);
    sp_db::<120, u64>(rt);
    sp_db::<120, String>(rt);
    sp_db::<120, Result<(), String>>(rt);
    sp_db::<128, ()>(rt);
    sp_db::<128, u64>(rt);
    sp_db::<128, String>(rt);
    sp_db::<128, Result<(), String>>(rt);
    sp_db::<136, ()>(rt);
    sp_db::<136, u64>(rt);
    sp_db::<136, String>(rt);
    sp_db::<136, Result<(), String>>(rt);
    sp_db::<144, ()>(rt);
    sp_db::<144, u64>(rt);
    sp_db::<144, String>(rt);
    sp_db::<144, Result<(), String>>(rt);
    sp_db::<152, ()>(rt);
    sp_db::<152, u64>(rt);
    sp_db::<152, String>(rt);
    sp_db::<152, Result<(), String>>(rt);
    sp_db::<168, ()>(rt);
    sp_db::<168, u64>(rt);
    sp_db::<168, String>(rt);
    sp_db::<168, Result<(), String>>(rt);
    sp_db::<176, ()>(rt);
    sp_db::<176, u64>(rt);
    sp_db::<176, String>(rt);
    sp_db::<176, Result<(), String>>(rt);
    sp_db::<184, ()>(rt);
    sp_db::<184, u64>(rt);
    sp_db::<184, String>(rt);
    sp_db::<184, Result<(), String>>(rt);
    sp_db::<200, ()>(rt);
    sp_db::<200, u64>(rt);
    sp_db::<200, String>(rt);
    sp_db::<200, Result<(), String>>(rt);
    sp_db::<216, ()>(rt);
    sp_db::<216, u64>(rt);
    sp_db::<216, String>(rt);
    sp_db::<216, Result<(), String>>(rt);
    sp_db::<240, ()>(rt);
    sp_db::<240, u64>(rt);
    sp_db::<240, String>(rt);
    sp_db::<240, Result<(), String>>(rt);
    sp_db::<248, ()>(rt);
    sp_db::<248, u64>(rt);
    sp_db::<248, String>(rt);
    sp_db::<248, Result<(), String>>(rt);
    sp_db::<256, ()>(rt);
    sp_db::<256, u64>(rt);
    sp_db::<256, String>(rt);
    sp_db::<256, Result<(), String>>(rt);
    sp_db::<328, ()>(rt);
    sp_db::<328, u64>(rt);
    sp_db::<328, String>(rt);
    sp_db::<328, Result<(), String>>(rt);
    sp_db::<336, ()>(rt);
    sp_db::<336, u64>(rt);
    sp_db::<336, String>(rt);
    sp_db::<336, Result<(), String>>(rt);
    sp_db::<360, ()>(rt);
    sp_db::<360, u64>(rt);
    sp_db::<360, String>(rt);
    sp_db::<360, Result<(), String>>(rt);
    sp_db::<384, ()>(rt);
    sp_db::<384, u64>(rt);
    sp_db::<384, String>(rt);
    sp_db::<384, Result<(), String>>(rt);
    sp_db::<392, ()>(rt);
    sp_db::<392, u64>(rt);
    sp_db::<392, String>(rt);
    sp_db::<392, Result<(), String>>(rt);
    sp_db::<408, ()>(rt);
    sp_db::<408, u64>(rt);
    sp_db::<408, String>(rt);
    sp_db::<408, Result<(), String>>(rt);
    sp_db::<488, ()>(rt);
    sp_db::<488, u64>(rt);
    sp_db::<488, String>(rt);
    sp_db::<488, Result<(), String>>(rt);
    sp_db::<496, ()>(rt);
    sp_db::<496, u64>(rt);
    sp_db::<496, String>(rt);
    sp_db::<496, Result<(), String>>(rt);
    sp_db::<512, ()>(rt);
    sp_db::<512, u64>(rt);
    sp_db::<512, String>(rt);
    sp_db::<512, Result<(), String>>(rt);
    sp_db::<520, ()>(rt);
    sp_db::<520, u64>(rt);
    sp_db::<520, String>(rt);
    sp_db::<520, Result<(), String>>(rt);
    sp_db::<608, ()>(rt);
    sp_db::<608, u64>(rt);
    sp_db::<608, String>(rt);
    sp_db::<608, Result<(), String>>(rt);
    sp_db::<656, ()>(rt);
    sp_db::<656, u64>(rt);
    sp_db::<656, String>(rt);
    sp_db::<656, Result<(), String>>(rt);
    sp_db::<664, ()>(rt);
    sp_db::<664, u64>(rt);
    sp_db::<664, String>(rt);
    sp_db::<664, Result<(), String>>(rt);
    sp_db::<864, ()>(rt);
    sp_db::<864, u64>(rt);
    sp_db::<864, String>(rt);
    sp_db::<864, Result<(), String>>(rt);
    sp_db::<944, ()>(rt);
    sp_db::<944, u64>(rt);
    sp_db::<944, String>(rt);
    sp_db::<944, Result<(), String>>(rt);
    sp_db::<1016, ()>(rt);
    sp_db::<1016, u64>(rt);
    sp_db::<1016, String>(rt);
    sp_db::<1016, Result<(), String>>(rt);
    sp_db::<1200, ()>(rt);
    sp_db::<1200, u64>(rt);
    sp_db::<1200, String>(rt);
    sp_db::<1200, Result<(), String>>(rt);
    sp_db::<1792, ()>(rt);
    sp_db::<1792, u64>(rt);
    sp_db::<1792, String>(rt);
    sp_db::<1792, Result<(), String>>(rt);
    sp_db::<2352, ()>(rt);
    sp_db::<2352, u64>(rt);
    sp_db::<2352, String>(rt);
    sp_db::<2352, Result<(), String>>(rt);
    sp_db::<3344, ()>(rt);
    sp_db::<3344, u64>(rt);
    sp_db::<3344, String>(rt);
    sp_db::<3344, Result<(), String>>(rt);
    sp_db::<4048, ()>(rt);
    sp_db::<4048, u64>(rt);
    sp_db::<4048, String>(rt);
    sp_db::<4048, Result<(), String>>(rt);
    sp_db::<4056, ()>(rt);
    sp_db::<4056, u64>(rt);
    sp_db::<4056, String>(rt);
    sp_db::<4056, Result<(), String>>(rt);
    sp_db::<4608, ()>(rt);
    sp_db::<4608, u64>(rt);
    sp_db::<4608, String>(rt);
    sp_db::<4608, Result<(), String>>(rt);
    sp_db::<5304, ()>(rt);
    sp_db::<5304, u64>(rt);
    sp_db::<5304, String>(rt);
    sp_db::<5304, Result<(), String>>(rt);
    sp_db::<12264, ()>(rt);
    sp_db::<12264, u64>(rt);
    sp_db::<12264, String>(rt);
    sp_db::<12264, Result<(), String>>(rt);
    sp_db::<12272, ()>(rt);
    sp_db::<12272, u64>(rt);
    sp_db::<12272, String>(rt);
    sp_db::<12272, Result<(), String>>(rt);
    sp_ndb::<16, ()>(rt);
    sp_ndb::<16, u64>(rt);
    sp_ndb::<32, ()>(rt);
    sp_ndb::<32, u64>(rt);
    sp_ndb::<64, ()>(rt);
    sp_ndb::<64, u64>(rt);
    sp_ndb::<128, ()>(rt);
    sp_ndb::<128, u64>(rt);
    sp_ndb::<256, ()>(rt);
    sp_ndb::<256, u64>(rt);
    sp_ndb::<384, ()>(rt);
    sp_ndb::<384, u64>(rt);
    sp_ndb::<496, ()>(rt);
    sp_ndb::<496, u64>(rt);
    sp_ndb::<4056, ()>(rt);
    sp_ndb::<4056, u64>(rt);
}
