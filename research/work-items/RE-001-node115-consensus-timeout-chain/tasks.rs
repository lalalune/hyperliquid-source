//! RE-001 #3929. Compile-only layout probe. MIT.
//! The reader constructors are abstract Rust boundaries. Never link or run.
#![allow(dead_code)]
use shared::Ref;
use std::{
    future::Future,
    hint::black_box,
    mem::ManuallyDrop,
    pin::Pin,
    task::{Context, Poll},
};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
struct Stream(char, [u64; 18]);
impl Drop for Stream {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(black_box(self).1[0] != 42);
    }
}
#[cfg(may_unwind)]
use named::Remote;
#[cfg(not(may_unwind))]
use std::sync::atomic::{AtomicUsize, Ordering, fence};
#[cfg(not(may_unwind))]
#[repr(transparent)]
struct Remote(std::ptr::NonNull<AtomicUsize>);
#[cfg(not(may_unwind))]
unsafe extern "C" {
    fn release_peer(remote: &mut Remote);
}
#[cfg(not(may_unwind))]
impl Drop for Remote {
    #[inline(always)]
    fn drop(&mut self) {
        if unsafe { self.0.as_ref() }.fetch_sub(1, Ordering::Release) == 1 {
            fence(Ordering::Acquire);
            unsafe { release_peer(self) };
        }
    }
}
struct Clear<'a>(&'a mut u8);
impl Drop for Clear<'_> {
    fn drop(&mut self) {
        *self.0 = 0;
    }
}
struct Timer<const N: usize>([u64; N]);
impl<const N: usize> Drop for Timer<N> {
    #[inline(always)]
    fn drop(&mut self) {
        stop(self)
    }
}
#[inline(never)]
fn stop<const N: usize>(t: &mut Timer<N>) {
    assert!(black_box(t).0[0] != N as u64)
}
type Head = Timer<63>;
type Body = Timer<56>;
struct Buffer<'a>(&'a mut ManuallyDrop<Vec<u8>>);
impl Drop for Buffer<'_> {
    fn drop(&mut self) {
        unsafe { ManuallyDrop::drop(self.0) }
    }
}
#[repr(C)]
struct Payload(
    [u64; 2],
    ManuallyDrop<Vec<u8>>,
    [u64; 2],
    ManuallyDrop<Body>,
);
#[repr(C)]
union Phase {
    header: ManuallyDrop<Head>,
    payload: ManuallyDrop<Payload>,
}
#[repr(C)]
struct Reader<const ID: usize> {
    meta: [u64; 15],
    state: u8,
    flag: u8,
    data: Phase,
    pad: u8,
    outer: u8,
}
impl<const ID: usize> Drop for Reader<ID> {
    #[inline(always)]
    fn drop(&mut self) {
        // A suspended header owns only its timer. A suspended payload
        // owns its buffer and timer. No union access in other states.
        unsafe {
            if self.outer != 3 {
                return;
            }
            match self.state {
                3 => ManuallyDrop::drop(&mut self.data.header),
                n if n == if cfg!(wrong) { 4 } else { 5 } => {
                    let _flag = Clear(&mut self.flag);
                    let p = &mut *self.data.payload;
                    let _v = Buffer(&mut p.1);
                    ManuallyDrop::drop(&mut p.3);
                }
                _ => (),
            }
        }
    }
}
impl<const ID: usize> Future for Reader<ID> {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _: &mut Context) -> Poll<()> {
        Poll::Pending
    }
}
#[repr(C)]
struct Links(Ref<4>, Ref<5>);
#[cfg(loaded)]
type Rows = Vec<messages::Loaded>;
#[cfg(not(loaded))]
struct Rows(Vec<[u64; 50]>);
#[cfg(not(loaded))]
impl Drop for Rows {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(black_box(self).0.len() != 9);
    }
}
#[repr(C)]
struct Reply {
    more: [u64; 2],
    buffer: ManuallyDrop<Vec<u8>>,
    gap: [u64; 5],
    timer: ManuallyDrop<Timer<93>>,
    inner: u8,
    #[cfg(short)]
    tail: [u8; 15],
    #[cfg(not(short))]
    tail: [u8; 23],
    outer: u8,
}
impl Drop for Reply {
    #[inline(always)]
    fn drop(&mut self) {
        if self.outer == 3 {
            let _g = Buffer(&mut self.buffer);
            if self.inner == 3 {
                unsafe { ManuallyDrop::drop(&mut self.timer) }
            }
        }
    }
}
impl Future for Reply {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _: &mut Context) -> Poll<()> {
        Poll::Pending
    }
}
unsafe extern "Rust" {
    fn receive(s: &Stream) -> Reader<0>;
    fn send(s: &Stream, rows: &Option<Rows>) -> Reply;
    fn rows() -> Option<Rows>;
}
fn retain<T: Future>(t: T, cx: &mut Context) {
    black_box(std::ptr::drop_in_place::<T> as *const ());
    let mut t = std::pin::pin!(t);
    let _ = t.as_mut().poll(cx);
}
fn work(
    writer: Ref<6>,
    s: Stream,
    pair: Links,
    peer: Remote,
    key: [std::num::NonZeroU64; 4],
    more: [u64; 10],
) -> impl Future<Output = ()> {
    async move {
        black_box((&key, &writer));
        let name = black_box(String::new());
        unsafe { receive(&s) }.await;
        black_box((&key, &writer));
        let meta = black_box([1u64; 5]);
        let rows = unsafe { rows() };
        unsafe { send(&s, &rows) }.await;
        if black_box(true) {
            black_box(rows);
        }
        black_box(&meta);
        black_box((&writer, &s, &pair, &peer, &key, &more, &name));
    }
}
pub struct Pair(
    pub tokio::sync::OwnedSemaphorePermit,
    pub tokio::sync::OwnedSemaphorePermit,
);

async fn report<T: Future>(work: T, addr: usize, tag: u64, seconds: f64, id: u64, flag: bool) {
    let local = black_box([addr as u64, tag, seconds.to_bits(), id]);
    let pending = tokio::time::timeout(std::time::Duration::from_secs_f64(seconds), work);
    black_box(pending.await).ok();
    black_box((local, flag));
}
type Peer = (&'static u64, [u64; 3]);
async fn limit<T: Future>(peer: &Peer, tag: u64, work: T, seconds: f64) {
    report(work, peer as *const Peer as usize, tag, seconds, 0, false).await;
}
#[unsafe(no_mangle)]
fn connect(
    peer: Peer,

    state: Ref<6>,
    permits: Pair,
    writer: Ref<6>,
    s: Stream,
    pair: Links,
    remote: Remote,
    key: [std::num::NonZeroU64; 4],
    more: [u64; 10],
    cx: &mut std::task::Context,
) {
    let work = work(writer, s, pair, remote, key, more);
    fn size<T>(_: &T) {
        const {
            let len = if cfg!(short) { 0x4d8 } else { 0x4e0 };
            assert!(size_of::<T>() == len);
            assert!(size_of::<tokio::time::Timeout<T>>() == len + 0x70);
        }
    }
    size(&work);
    retain(
        async move {
            limit(&peer, 20, work, 5.0).await;
            black_box((&state, &permits));
        },
        cx,
    );
}
