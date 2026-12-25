//! Layout model of two accept futures (0x2a9e0f0, 0x2a9fca0), the lock record they share (0x5a8ec60) and a channel task
//! (0x5a3ede0). Offsets, drop order and which callees can unwind are observed; every type and field name here is ours.
//! The program only keeps the functions; it is never run. MIT.
#![allow(dead_code)]
use std::collections::HashMap;
use std::hint::black_box;
use std::marker::PhantomData;
use std::mem::forget;
use std::ptr::{drop_in_place, NonNull};
use std::sync::atomic::{fence, AtomicUsize, Ordering};
use std::sync::Arc;

#[global_allocator]
static ALLOC: base::Jemalloc = base::Jemalloc;

extern "C-unwind" {
    fn ext_drop(p: *mut u8);
    fn registration_drop(p: *mut u8);
}
extern "C" {
    fn close(fd: i32) -> i32;
}

// Opaque payloads whose drop is an out-of-line call in #115. The tag keeps the bodies distinct.
macro_rules! opaque { ($($t:ident $f:ident $words:expr, $tag:expr;)*) => {$(
    #[inline(never)] fn $f(p: *mut u8) { black_box($tag as usize); unsafe { ext_drop(p) } }
    #[repr(C)] pub struct $t([u64; $words]);
    impl Drop for $t { #[inline(always)] fn drop(&mut self) { $f(self as *mut Self as *mut u8) } }
)*} }
opaque! {
    Observer drop_5a39fb0 0x2a8 / 8, 1; Writer drop_5a4d200 1, 2; Accept drop_2a9dcd0 0x34, 3; ConnA drop_2ac7770 5, 4;
    ConnB drop_2a94d30 5, 5; Request drop_2ab1370 15, 6; Tail drop_2a96c30 5, 7; IoRegistration drop_2abbe70 3, 8;
    Receiver drop_5a406d0 1, 9; Sender drop_5a55620 5, 10; Timer drop_5a52490 12, 11; PollEvented drop_26eace0 3, 12;
    PairOutOfLine drop_2a9fc30 2, 13;
}

// Reference-counted handles whose slow release is an imported function. Two of them never unwind in #115: their calls
// have no call-site entry.
#[repr(transparent)]
pub struct Shared<S: Slow>(NonNull<AtomicUsize>, PhantomData<S>);
pub trait Slow {
    unsafe fn slow(handle: *mut u8);
}
impl<S: Slow> Drop for Shared<S> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            if (*self.0.as_ptr()).fetch_sub(1, Ordering::Release) == 1 {
                fence(Ordering::Acquire);
                S::slow(self as *mut Self as *mut u8)
            }
        }
    }
}
macro_rules! slow { ($abi:literal: $($t:ident $f:ident;)*) => {$(
    extern $abi { fn $f(handle: *mut u8); }
    pub struct $t;
    impl Slow for $t { #[inline(always)] unsafe fn slow(handle: *mut u8) { $f(handle) } }
)*} }
slow! { "C-unwind": StateA slow_5a8c9f0; StateB slow_5a8ec60; Peers slow_5a8e3c0; Payload slow_5a8e230; Rejections slow_5a8c110;
    Greeting slow_5a8b8e0; CurrentThread slow_5ce86d0; MultiThread slow_5ce8da0; }
slow! { "C": Counter slow_5a8c0f0; Buffer slow_5a8e7c0; }

// Field of type T at byte offset O of the owner. Locals of this type drop in reverse declaration order.
struct At<T, const O: usize>(*mut u8, PhantomData<T>);
impl<T, const O: usize> Drop for At<T, O> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { drop_in_place(self.0.add(O) as *mut T) }
    }
}
#[inline(always)]
fn at<T, const O: usize>(p: *mut u8) -> At<T, O> {
    At(p, PhantomData)
}
// The same through the field's own address: its glue is out of line on the unwind paths.
struct Field<T>(*mut T);
impl<T> Drop for Field<T> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { drop_in_place(self.0) }
    }
}

// tokio::net::TcpStream: PollEvented::drop, the descriptor (-1 is None), then the registration.
#[repr(C)]
pub struct Stream([u64; 4]);
struct Descriptor(i32);
impl Drop for Descriptor {
    #[inline(always)]
    fn drop(&mut self) {
        if self.0 != -1 {
            unsafe { close(self.0) };
        }
    }
}
impl Drop for Stream {
    #[inline(always)]
    fn drop(&mut self) {
        let p = self as *mut Self as *mut u8;
        let _registration: At<IoRegistration, 0> = at(p);
        let _descriptor: At<Descriptor, 0x18> = at(p);
        let _evented: At<PollEvented, 0> = at(p);
    }
}

type Pair = Option<(Shared<Peers>, Shared<Payload>)>;

/// Accept future: state byte at +0x33a, 0 before the first poll, 3 while it waits.
#[inline(always)]
unsafe fn accept_future<A: Slow, C>(p: *mut u8) {
    match *p.add(0x33a) {
        3 => {
            let tail: At<Tail, 0xa0> = at(p);
            let stream = Field(p as *mut Stream);
            let request: At<Request, 0x28> = at(p);
            {
                let _connection: At<C, 0xe8> = at(p);
                let _accept: At<Accept, 0x198> = at(p);
            }
            forget((request, stream, tail));
            let _tail: At<Tail, 0xa0> = at(p);
            let _stream = Field(p as *mut Stream);
            let _request: At<Request, 0x28> = at(p);
        }
        0 => {
            let _tail: At<Tail, 0xa0> = at(p);
            let _stream = Field(p as *mut Stream);
            let _request: At<Request, 0x28> = at(p);
            let _rejections: At<Shared<Rejections>, 0xd0> = at(p);
            let unwound: At<PairOutOfLine, 0xd8> = at(p);
            drop_in_place(p.add(0xc8) as *mut Shared<A>);
            forget(unwound);
            drop_in_place(p.add(0xd8) as *mut Pair);
        }
        _ => {}
    }
}
#[inline(never)]
#[no_mangle]
pub unsafe fn drop_2a9e0f0(p: *mut u8) {
    accept_future::<StateA, ConnA>(p)
}
#[inline(never)]
#[no_mangle]
pub unsafe fn drop_2a9fca0(p: *mut u8) {
    accept_future::<StateB, ConnB>(p)
}

// 0x108-byte optional record: None is 1_000_000_000 in the nanosecond field at +0x100.
type Table = HashMap<[u64; 3], [u64; 3]>;
#[repr(C)]
pub struct Record([u64; 0x108 / 8]);
impl Drop for Record {
    #[inline(always)]
    fn drop(&mut self) {
        let p = self as *mut Self as *mut u8;
        if unsafe { *(p.add(0x100) as *const u32) } == 1_000_000_000 {
            return;
        }
        let _writer: At<Writer, 8> = at(p);
        let _table: At<Table, 0xb8> = at(p);
    }
}
struct LockRegistration([u64; 5]);
impl Drop for LockRegistration {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { registration_drop(self as *mut Self as *mut u8) }
    }
}
// Optional handle and byte buffer: None is 1 << 63 in the buffer capacity.
struct Named(*mut u8);
struct NamedView {
    _handle: At<Shared<Greeting>, 0x6d0>,
    _name: At<String, 0x6b0>,
}
impl Drop for Named {
    #[inline(always)]
    fn drop(&mut self) {
        if unsafe { *(self.0.add(0x6b0) as *const u64) } != 1 << 63 {
            let _view = NamedView { _handle: at(self.0), _name: at(self.0) };
        }
    }
}
struct LockView {
    _named: Named,
    _name: At<String, 0x10>,
    _registration: At<LockRegistration, 0x130>,
    _a: At<Observer, 0x158>,
    _b: At<Observer, 0x400>,
    _record: Field<Record>,
}
#[repr(C)]
pub struct Lock([u64; 0x6e0 / 8]);
impl Drop for Lock {
    #[inline(always)]
    fn drop(&mut self) {
        let p = self as *mut Self as *mut u8;
        let record = Field(unsafe { p.add(0x28) } as *mut Record);
        let _view = LockView { _named: Named(p), _name: at(p), _registration: at(p), _a: at(p), _b: at(p), _record: record };
    }
}

#[repr(C)]
pub struct Counted(Receiver, Shared<Counter>);
#[repr(C)]
pub enum Driver {
    CurrentThread(Shared<CurrentThread>),
    MultiThread(Shared<MultiThread>),
}
#[repr(C)]
pub struct Sleep(Driver, Timer);
struct ClearFlag(*mut u8);
impl Drop for ClearFlag {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { *self.0 = 0 }
    }
}
/// Channel task: state byte at +0x61, 0 before the first poll, 3 while it receives, 4 while it sleeps with a buffer.
#[inline(never)]
#[no_mangle]
pub unsafe fn drop_5a3ede0(p: *mut u8) {
    let state = *p.add(0x61);
    match state {
        0 => {
            let _sender: At<Sender, 0x38> = at(p);
            let _receiver = Field(p as *mut Counted);
        }
        3 | 4 => {
            if state == 4 {
                let sender: At<Sender, 0x38> = at(p);
                let receiver = Field(p as *mut Counted);
                {
                    let _flag = ClearFlag(p.add(0x60));
                    let _buffer: At<Shared<Buffer>, 0x68> = at(p);
                    let waiting = *p.add(0x100) == 3 && *p.add(0xf8) == 3;
                    let _sleep = waiting.then(|| at::<Sleep, 0x88>(p));
                }
                forget((receiver, sender));
            }
            let _sender: At<Sender, 0x38> = at(p);
            let _receiver = Field(p as *mut Counted);
        }
        _ => {}
    }
}

// Other users of the stream and counter glue, which keep it out of line on the unwind paths.
#[inline(never)]
unsafe fn drop_stream(p: *mut Stream) {
    drop_in_place(p)
}
#[inline(never)]
unsafe fn drop_counted(p: *mut Counted) {
    drop_in_place(p)
}

fn main() {
    black_box((drop_2a9e0f0 as *const (), drop_2a9fca0 as *const (), drop_5a3ede0 as *const ()));
    black_box((drop_in_place::<Arc<Lock>> as *const (), drop_stream as *const (), drop_counted as *const ()));
}
