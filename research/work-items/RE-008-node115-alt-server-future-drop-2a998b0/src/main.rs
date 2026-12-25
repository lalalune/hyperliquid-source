//! Layout model of the future dropped by 0x2a998b0: three TCP streams, seven shared handles or records, and, while it
//! waits, a semaphore permit and three equal inner futures. Offsets, drop order and landing pads are observed; every type
//! and field name here is ours. The program only keeps the functions; it is never run. MIT.
#![allow(dead_code)]
use std::hint::black_box;
use std::marker::PhantomData;
use std::mem::forget;
use std::ptr::{drop_in_place, NonNull};
use std::sync::atomic::{fence, AtomicUsize, Ordering};

extern "C-unwind" {
    fn ext_drop(p: *mut u8);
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
    IoRegistration drop_2abbe70 3, 1; PollEvented drop_26eace0 3, 2; Inner drop_2a93410 0x1c0 / 8, 3; Permit drop_2a97cd0 1, 4;
    Record80 drop_2ac1fb0 3, 5; Record98 drop_2ac03f0 5, 6; RecordC8 drop_2ac1ea0 5, 7;
    // Glue that #115 calls out of line on the unwind paths and inlines on the normal one.
    StreamOut drop_2abac90 4, 8; PermitOut drop_2ab9110 2, 9; LocksOut drop_2ab5540 2, 10;
}

// Reference-counted handles whose slow release is an imported function.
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
macro_rules! slow { ($($t:ident $f:ident;)*) => {$(
    extern "C-unwind" { fn $f(handle: *mut u8); }
    pub struct $t;
    impl Slow for $t { #[inline(always)] unsafe fn slow(handle: *mut u8) { $f(handle) } }
)*} }
slow! { Semaphore slow_5ce88c0; Handle78 slow_5a8ddb0; HandleC0 slow_5a8ca60; LockF0 slow_5a8e800; LockF8 slow_5a8e320;
    Rejections slow_5a8c110; Handle108 slow_5a8df90; }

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
#[repr(C)]
pub struct Locks(Shared<LockF0>, Shared<LockF8>);
#[repr(C)]
pub struct OwnedPermit(Shared<Semaphore>, Permit);
// One value: its own cleanup ends in its own panic_in_cleanup block, as in #115.
#[repr(C)]
pub struct Joined(Inner, Inner, Inner);

// The fields both live states own, as guards that drop from +0 up.
macro_rules! owned { ($p:ident: $($n:ident)*) => {
    owned!(@ $p $($n)*; Shared<Rejections>, 0x100; LocksOut, 0xf0; RecordC8, 0xc8; Shared<HandleC0>, 0xc0; Record98, 0x98;
           Record80, 0x80; Shared<Handle78>, 0x78; StreamOut, 0x50; StreamOut, 0x28; StreamOut, 0);
}; (@ $p:ident $($n:ident)*; $($t:ty, $o:literal);*) => { $(let $n: At<$t, $o> = at($p);)* } }

// Expanded in place in both arms: as a function, even an always-inlined one, it gives other landing pads.
macro_rules! drop_owned { ($p:ident) => {{
    owned!($p: rejections locks c8 c0 r98 r80 h78 stream3 stream2 stream1);
    forget(stream1);
    drop_in_place($p as *mut Stream);
    forget(stream2);
    drop_in_place($p.add(0x28) as *mut Stream);
    forget(stream3);
    drop_in_place($p.add(0x50) as *mut Stream);
    drop(h78);
    drop(r80);
    drop(r98);
    drop(c0);
    drop(c8);
    forget(locks);
    drop_in_place($p.add(0xf0) as *mut Locks);
    drop(rejections);
}} }

/// State byte at +0x998: 0 before the first poll, 3 while the inner futures wait.
#[inline(never)]
#[no_mangle]
pub unsafe fn drop_2a998b0(p: *mut u8) {
    match *p.add(0x998) {
        3 => {
            owned!(p: rejections locks c8 c0 r98 r80 h78 stream3 stream2 stream1);
            {
                let _handle: At<Shared<Handle108>, 0x108> = at(p);
                let permit: At<PermitOut, 0x110> = at(p);
                drop(at::<Joined, 0x430>(p));
                forget(permit);
                drop_in_place(p.add(0x110) as *mut OwnedPermit);
            }
            forget((stream1, stream2, stream3, h78, r80, r98, c0, c8, locks, rejections));
            drop_owned!(p);
        }
        0 => drop_owned!(p),
        _ => {}
    }
}

fn main() {
    black_box(drop_2a998b0 as *const ());
}
