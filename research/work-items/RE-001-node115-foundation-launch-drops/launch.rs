//! RE-001 #3906. Compile-only layout witnesses for the two named launch vtables.
//! Extern Rust declarations represent opaque calls with the indicated reference
//! contract. There are no definitions or executable entry points for this probe.
#![allow(dead_code)]
use std::future::Future;
use std::num::NonZeroU64;

struct Head([u64; 4]);
struct Links(NonZeroU64, [u64; 9]);
struct Tail(NonZeroU64, [u64; 46]);
unsafe extern "Rust" {
    fn drop_head(t: &mut Head);
    fn drop_links(t: &mut Links);
    fn drop_tail(t: &mut Tail);
}
impl Drop for Head {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { drop_head(self) }
    }
}
impl Drop for Links {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { drop_links(self) }
    }
}
impl Drop for Tail {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { drop_tail(self) }
    }
}
// The receiver launch has a trivial await state and three owning captures.
fn task(head: Head, tail: Tail, flag: bool, links: Links) -> impl Future<Output = ()> {
    async move {
        std::hint::black_box((&head, &tail, flag, &links));
        let local = 0u64;
        Wait([0; 6]).await;
        std::hint::black_box(local);
    }
}
#[unsafe(no_mangle)]
fn release(head: Head, tail: Tail, flag: bool, links: Links) -> *const () {
    let job = std::mem::ManuallyDrop::new(task(head, tail, flag, links));
    glue(&*job)
}
struct Wait([u64; 6]);
impl Future for Wait {
    type Output = ();
    fn poll(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<()> {
        std::hint::black_box(self);
        std::task::Poll::Pending
    }
}
struct Channel(NonZeroU64, [u64; 4]);
struct Entry([u64; 12]);
unsafe extern "Rust" {
    fn release_entry(t: &mut Entry);
    fn release_channel(t: &mut Channel);
    fn wait() -> Timer;
}
impl Drop for Entry {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { release_entry(self) }
    }
}
impl Drop for Channel {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { release_channel(self) }
    }
}
// Both handle variants have the same counter layout but distinct finalizers.
enum Handle {
    A(Shared<u32>),
    B(Shared<u16>),
}
#[repr(C)]
struct Timer([u64; 5], Handle, Entry);
impl Future for Timer {
    type Output = ();
    fn poll(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<()> {
        std::hint::black_box(self);
        std::task::Poll::Pending
    }
}
#[unsafe(no_mangle)]
fn updater(mode: u8, capture: Channel, handle: Shared<u64>) -> *const () {
    let job = std::mem::ManuallyDrop::new(async move {
        std::hint::black_box((&handle, mode, &capture));
        async { async { unsafe { wait() }.await }.await }.await;
    });
    glue(&*job)
}
// Model the visible fast path only. Finalization belongs to the external helper.
use std::sync::atomic::{AtomicUsize, Ordering, fence};
#[repr(transparent)]
struct Shared<T>(&'static AtomicUsize, std::marker::PhantomData<T>)
where
    T: Finalize;
trait Finalize: Sized {
    fn last(s: &mut Shared<Self>);
}
unsafe extern "Rust" {
    fn slow_a(s: &mut Shared<u32>);
    fn slow_b(s: &mut Shared<u16>);
    fn slow_capture(s: &mut Shared<u64>);
}
impl Finalize for u32 {
    fn last(s: &mut Shared<Self>) {
        unsafe { slow_a(s) }
    }
}
impl Finalize for u16 {
    fn last(s: &mut Shared<Self>) {
        unsafe { slow_b(s) }
    }
}
impl Finalize for u64 {
    fn last(s: &mut Shared<Self>) {
        unsafe { slow_capture(s) }
    }
}
impl<T: Finalize> Drop for Shared<T> {
    #[inline]
    fn drop(&mut self) {
        if self.0.fetch_sub(1, Ordering::Release) == 1 {
            fence(Ordering::Acquire);
            T::last(self);
        }
    }
}
fn glue<T>(_: &T) -> *const () {
    std::ptr::drop_in_place::<T> as *const ()
}
