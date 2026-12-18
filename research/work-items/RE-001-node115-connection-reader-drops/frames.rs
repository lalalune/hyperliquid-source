//! RE-001 #3929. Compile-only layout probe. MIT.
//! The reader constructors are abstract Rust boundaries. Never link or run.
#![allow(dead_code)]
use shared::Ref;
use std::{
    cell::UnsafeCell,
    future::Future,
    hint::black_box,
    mem::ManuallyDrop,
    pin::Pin,
    task::{Context, Poll},
};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
pub struct Stream(char, [u64; 16], Box<dyn Send>);
impl Drop for Stream {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(black_box(self.1[0]) != 42);
    }
}
struct Value<const N: usize, const ID: usize>(Box<dyn Send>, [u64; N]);
impl<const N: usize, const ID: usize> Drop for Value<N, ID> {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(black_box(self.1[0]) != ID as u64);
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
type Head = Timer<61>;
type Body = Timer<54>;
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
    desc: String,
    meta: [u64; 9],
    state: u8,
    flag: u8,
    data: Phase,
}
impl<const ID: usize> Drop for Reader<ID> {
    #[inline(always)]
    fn drop(&mut self) {
        // A suspended header owns only its timer. A suspended payload
        // owns its buffer and timer. No union access in other states.
        unsafe {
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
struct Handles(Ref<8>, Ref<9>, Ref<9>);
#[repr(C)]
struct Config([u64; 4], Handles, [u64; 3]);
#[repr(C)]
struct Info(String, Ref<2>, Handles, [u64; 5]);
#[cfg(not(swap))]
type Peer = (Ref<1>, [u64; 2]);
#[cfg(swap)]
type Peer = (Ref<7>, [u64; 2]);
#[cfg(not(swap))]
type Map = Ref<7>;
#[cfg(swap)]
type Map = Ref<1>;
fn retain<T: Future>(t: T, cx: &mut Context) {
    black_box(std::ptr::drop_in_place::<T> as *const ());
    let mut t = std::pin::pin!(t);
    let _ = t.as_mut().poll(cx);
}
unsafe extern "Rust" {
    fn read_external(stream: &Stream) -> Reader<0>;
    fn read_network(stream: &Stream) -> Reader<1>;
}
#[unsafe(no_mangle)]
fn external(
    stream: Stream,
    config: UnsafeCell<Config>,
    sender: UnsafeCell<Value<3, 3>>,
    peer: UnsafeCell<Peer>,
    local: UnsafeCell<Map>,
    port: u16,
    flag: bool,
    ip: std::net::IpAddr,
    cx: &mut Context,
) {
    retain(
        async move {
            unsafe { read_external(&stream) }.await;
            black_box((&stream, &config, &sender, &peer, &local, port, flag, ip));
        },
        cx,
    )
}
#[unsafe(no_mangle)]
fn network(
    stream: Stream,
    config: UnsafeCell<Info>,
    sender: UnsafeCell<Value<3, 4>>,
    peer: UnsafeCell<Peer>,
    local: UnsafeCell<Map>,
    port: u16,
    flag: bool,
    ip: std::net::IpAddr,
    cx: &mut Context,
) {
    retain(
        async move {
            unsafe { read_network(&stream) }.await;
            black_box((&stream, &config, &sender, &peer, &local, port, flag, ip));
        },
        cx,
    )
}
