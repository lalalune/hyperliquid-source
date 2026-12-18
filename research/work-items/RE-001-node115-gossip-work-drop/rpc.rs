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
struct Clear<'a>(&'a mut u8);
impl Drop for Clear<'_> {
    fn drop(&mut self) {
        *self.0 = 0;
    }
}
struct Opaque<const N: usize>([u64; N]);
impl<const N: usize> Drop for Opaque<N> {
    #[inline(always)]
    fn drop(&mut self) {
        release(self)
    }
}
#[inline(never)]
fn release<const N: usize>(t: &mut Opaque<N>) {
    assert!(black_box(t).0[0] != N as u64)
}
type Head = Opaque<63>;
type Body = Opaque<56>;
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
struct Reader {
    meta: [u64; 15],
    state: u8,
    flag: u8,
    data: Phase,
    pad: u8,
    outer: u8,
}
impl Drop for Reader {
    #[inline(always)]
    fn drop(&mut self) {
        // A suspended header owns only its deadline. A suspended payload
        // owns its buffer and deadline. No union access in other states.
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
impl Future for Reader {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _: &mut Context) -> Poll<()> {
        Poll::Pending
    }
}

use channels::Port;
#[cfg(not(swap))]
#[repr(C)]
struct Handles(Port<1>, Port<2>, Ref<6>, Port<3>);
#[cfg(swap)]
#[repr(C)]
struct Handles(Port<2>, Port<1>, Ref<6>, Port<3>);
type Response = Opaque<6>;
#[repr(C)]
struct Reply {
    more: [u64; 2],
    buffer: ManuallyDrop<Vec<u8>>,
    gap: [u64; 5],
    write: ManuallyDrop<Opaque<93>>,
    inner: u8,
    tail: [u8; 23],
    outer: u8,
}
impl Drop for Reply {
    #[inline(always)]
    fn drop(&mut self) {
        if self.outer == 3 {
            let _g = Buffer(&mut self.buffer);
            if self.inner == if cfg!(write_state) { 4 } else { 3 } {
                unsafe { ManuallyDrop::drop(&mut self.write) }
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
    fn receive(s: &Stream) -> Reader;
    fn send(s: &Stream, buf: &Vec<u8>) -> Reply;
    fn response() -> Response;
}
fn retain<T: Future>(t: T, cx: &mut Context) {
    const {
        assert!(size_of::<T>() == 0x568);
    }
    black_box(std::ptr::drop_in_place::<T> as *const ());
    let mut t = std::pin::pin!(t);
    let _ = t.as_mut().poll(cx);
}

async fn work(handles: Handles, s: Stream) {
    let info = black_box([1u64; 3]);
    let name = String::new();
    let tag = black_box(1u64);
    unsafe { receive(&s) }.await;
    let response = unsafe { response() };
    let meta = black_box([0u64; 3]);
    let buf = black_box(Vec::<u8>::new());
    unsafe { send(&s, &buf) }.await;
    #[cfg(not(borrow_only))]
    if black_box(true) {
        black_box(buf);
    }
    black_box((&response, &meta, &tag, &name, &info, &s, &handles));
}
#[unsafe(no_mangle)]
fn start(handles: Handles, s: Stream, cx: &mut Context) {
    retain(work(handles, s), cx)
}
