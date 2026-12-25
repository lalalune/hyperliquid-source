#![forbid(unsafe_code)]
//! The lock and blocking wrappers of transport as #115 has them: one generic function each. The lock scope, the captured
//! types and the reply values are stand-ins with the sizes and the call shape of #115. Nothing here is run.
use std::hint::black_box;
use tokio::task::block_in_place;

#[inline(never)]
pub fn maybe_block_in_place<T, W: FnOnce() -> T>(work: W, mode: u32) -> T {
    if mode == 0 { work() } else { block_in_place(move || work()) }
}

#[inline(never)]
pub fn dispatch<A, R: Reply>(lock: &PadLock, arg: A, caller: &[u64; 2], mode: u32) -> R {
    maybe_block_in_place(
        move || {
            let inner = &lock.inner;
            let arg = arg;
            let site = Site::Caller(*caller);
            let site_ref = &site;
            worker_scope(inner, move || { black_box((lock, arg, site_ref)); R::reply() }, false)
        },
        mode,
    )
}

#[inline(never)]
pub fn dispatch_owned<R: Reply>(lock: &PadLock, payload: Payload, caller: &[u64; 2], mode: u32) -> R {
    maybe_block_in_place(
        move || {
            let inner = &lock.inner;
            let payload = payload;
            let site = Site::Caller(*caller);
            let site_ref = &site;
            worker_scope(inner, move || { black_box((lock, payload, site_ref)); R::reply() }, false)
        },
        mode,
    )
}

pub trait Reply {
    fn reply() -> Self;
}
impl Reply for [u64; 7] {
    fn reply() -> Self { [0; 7] }
}
impl Reply for u32 {
    fn reply() -> Self { black_box(0) }
}

#[repr(C)]
pub struct PadLock {
    pub _pad: [u8; 0x130],
    pub inner: [u64; 4],
}
#[derive(Clone, Copy)]
pub enum Site {
    Caller([u64; 2]),
    Named(&'static str),
}
#[derive(Clone, Copy)]
pub struct Arg24<'a>(pub &'a u64, pub u64, pub u64);

/// The capture of 0x4e47900: nested vectors whose items have a destructor that can unwind.
pub struct Payload(pub Vec<Vec<Item>>, pub [u64; 8]);
pub struct Item(pub [u64; 14]);
impl Drop for Item {
    #[inline(never)]
    fn drop(&mut self) { assert!(black_box(self.0[0]) != u64::MAX); }
}

#[track_caller]
#[inline(never)]
pub fn worker_scope<R, F: FnOnce() -> R>(inner: &[u64; 4], run: F, allow_rayon: bool) -> R {
    if black_box(false) {
        panic!("{:?} {:?} {:?}", inner, allow_rayon, std::panic::Location::caller());
    }
    black_box(run())
}

// More users of block_in_place: with too few of them LLVM inlines Tokio's with_scheduler, which #115 calls.
macro_rules! user {
    ($name:ident, $n:literal) => {
        pub mod $name {
            use super::*;
            #[inline(never)]
            pub fn more(v: [&u64; 3], mode: u32) -> [u64; $n] { maybe_block_in_place(move || sum(v), mode) }
            #[inline(never)]
            fn sum(v: [&u64; 3]) -> [u64; $n] { black_box([*v[0] + *v[1] + *v[2]; $n]) }
        }
    };
}
user!(user1, 8);
user!(user2, 9);
user!(user3, 10);
#[cfg(owned)]
user!(user4, 11);
#[cfg(owned)]
user!(user5, 12);
#[cfg(owned)]
user!(user6, 13);

#[inline(never)]
pub fn retain() {
    #[cfg(not(owned))]
    {
        black_box(dispatch::<&u64, [u64; 7]> as fn(_, _, _, _) -> _);
        black_box(dispatch::<&u64, u32> as fn(_, _, _, _) -> _);
        black_box(dispatch::<Arg24, [u64; 7]> as fn(_, _, _, _) -> _);
    }
    #[cfg(owned)]
    {
        black_box(dispatch_owned::<[u64; 7]> as fn(_, _, _, _) -> _);
        black_box([user4::more as *const (), user5::more as *const (), user6::more as *const ()]);
    }
    black_box([user1::more as *const (), user2::more as *const (), user3::more as *const ()]);
}
