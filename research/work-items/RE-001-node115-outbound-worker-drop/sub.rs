//! RE-001 #3929. Projection of suspended task cleanup. MIT. Never link or execute.
#![allow(dead_code)]
#[cfg(not(typed))]
use shared::Ref;
use std::{hint::black_box, mem::ManuallyDrop};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(u32)]
enum Tag {
    A,
    B,
}
#[repr(C)]
struct Stream(Tag, [u64; 18]);
impl Drop for Stream {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(black_box(self).1[0] != 9);
    }
}
#[repr(C)]
struct Client(Option<Stream>, String, [u64; 13]);
#[cfg(typed)]
type Receiver = tokio::sync::mpsc::Receiver<(std::sync::Arc<Vec<u8>>, std::time::Instant)>;
#[cfg(not(typed))]
struct Receiver(Ref<3>);
#[cfg(not(typed))]
impl Drop for Receiver {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(black_box(self).0.1[0] != 7);
    }
}
struct Deadline<const N: usize>([u64; N]);
impl<const N: usize> Drop for Deadline<N> {
    #[inline(always)]
    fn drop(&mut self) {
        cancel(self)
    }
}
#[inline(never)]
fn cancel<const N: usize>(t: &mut Deadline<N>) {
    assert!(black_box(t).0[0] != N as u64)
}
impl<const N: usize> Future for Deadline<N> {
    type Output = ();
    fn poll(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context) -> std::task::Poll<()> {
        std::task::Poll::Pending
    }
}
#[repr(C)]
struct Send {
    prefix: [u64; 9],
    buf: ManuallyDrop<Vec<u8>>,
    timer: ManuallyDrop<Deadline<340>>,
    pad: u8,
    inner: u8,
    extra: [u8; 6],
    outer: u8,
}
struct Clear<'a>(&'a mut ManuallyDrop<Vec<u8>>);
impl Drop for Clear<'_> {
    fn drop(&mut self) {
        unsafe { ManuallyDrop::drop(self.0) }
    }
}
impl Drop for Send {
    #[inline(always)]
    fn drop(&mut self) {
        // A live buffer and write deadline require both suspended tags.
        if self.outer == 3 && self.inner == if cfg!(wrong) { 4 } else { 3 } {
            let _clear = Clear(&mut self.buf);
            unsafe { ManuallyDrop::drop(&mut self.timer) }
        }
    }
}
impl Future for Send {
    type Output = ();
    fn poll(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context) -> std::task::Poll<()> {
        std::task::Poll::Pending
    }
}
#[repr(C)]
struct Connect([u64; 2], Deadline<130>);
impl Future for Connect {
    type Output = ();
    fn poll(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context) -> std::task::Poll<()> {
        std::task::Poll::Pending
    }
}
use std::sync::atomic::{AtomicUsize, Ordering};
#[repr(transparent)]
struct Item(&'static AtomicUsize);
// The no-unwind convention models the observed absence of a
// landing pad for the final release. This is not a source ABI claim.
#[cfg(may_unwind)]
unsafe extern "C-unwind" {
    fn release_payload(i: &mut Item);
}
#[cfg(not(may_unwind))]
unsafe extern "C" {
    fn release_payload(i: &mut Item);
}
impl Drop for Item {
    #[inline(always)]
    fn drop(&mut self) {
        if self.0.fetch_sub(1, Ordering::Release) == 1 {
            std::sync::atomic::fence(Ordering::Acquire);
            unsafe { release_payload(self) }
        }
    }
}
unsafe extern "Rust" {
    fn client(name: String) -> Client;
    fn receive(r: &Receiver) -> Item;
    fn connect(c: &Client) -> Connect;
    fn send(c: &Client, item: &Item) -> Send;
}
async fn run(
    name: String,
    meta: [std::num::NonZeroU64; 4],
    r: Receiver,
    more: [u64; 4],
    flag: bool,
) {
    let mut r = r;
    let c = unsafe { client(name) };
    black_box((meta, more));
    std::future::pending::<()>().await;
    let item = unsafe { receive(&r) };
    let state = black_box([0u64; 12]);
    unsafe { connect(&c) }.await;
    unsafe { send(&c, &item) }.await;
    black_box((&mut r, &c, &item, &state, &flag));
}
#[unsafe(no_mangle)]
fn project(s: String, r: Receiver, cx: &mut std::task::Context) {
    fn retain<T: Future>(t: T, cx: &mut std::task::Context) {
        black_box(std::ptr::drop_in_place::<T> as *const ());
        let mut t = std::pin::pin!(t);
        let _ = t.as_mut().poll(cx);
    }
    retain(run(s, [std::num::NonZeroU64::MIN; 4], r, [0; 4], false), cx);
}
