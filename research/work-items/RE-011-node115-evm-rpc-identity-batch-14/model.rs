#![forbid(unsafe_code)]
//! Boundary model of the blocking eth_estimateGas / eth_call jobs.
#![allow(dead_code)]
use std::{hint::black_box, sync::atomic::{fence, AtomicU8, AtomicUsize, Ordering}};
macro_rules! opaque {
    () => {{ let mut a = [0u64; 8]; opaque!(@ a 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40); }};
    (@ $a:ident $($n:literal)*) => { $(
        $a[$n % 8] = black_box($a[($n * 3) % 8] ^ $n);
        if black_box($a[$n % 8] == $n) { black_box(&mut $a); }
    )* };
}
/// Reference-counted handle with the standard counts and data offset. Its slow
/// path is an exported function of this crate, as #115 reaches it through the GOT.
#[repr(C)]
pub struct Counted<T: 'static> { strong: AtomicUsize, weak: AtomicUsize, data: T }
macro_rules! handle {
    ($name:ident, $data:ty) => {
        pub struct $name(&'static Counted<$data>);
        impl std::ops::Deref for $name {
            type Target = $data;
            #[inline(always)]
            fn deref(&self) -> &$data { &self.0.data }
        }
        impl $name {
            #[inline(never)]
            pub fn drop_slow(&mut self) { fence(Ordering::Acquire); if black_box(false) { panic!() } black_box(self); }
        }
        impl Drop for $name {
            #[inline(always)]
            fn drop(&mut self) {
                if self.0.strong.fetch_sub(1, Ordering::Release) != 1 { return; }
                self.drop_slow();
            }
        }
    };
}
handle!(PoolRef, Pool);
handle!(ServerRef, Server);
#[repr(C)]
pub struct Pool(AtomicU8, [u64; 4]);
impl Drop for Pool { fn drop(&mut self) { opaque!(); if black_box(false) { panic!() } } }
#[cold]
#[inline(never)]
fn slow(lock: &AtomicU8, timeout: Option<std::time::Duration>) -> bool {
    black_box((lock, timeout));
    if black_box(false) { panic!() }
    black_box(true)
}
fn release<T>(sem: &Pool, count: usize, guard: &T) {
    black_box(release::<T> as fn(&Pool, usize, &T));
    opaque!();
    if black_box(false) { panic!() }
    black_box((sem, count, guard));
}
#[repr(C)]
pub struct Permit(PoolRef, u32, f64);
impl Drop for Permit {
    #[inline(always)]
    fn drop(&mut self) {
        let sem = &*self.0;
        let n = self.1 as usize;
        if n != 0 {
            if sem.0.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed).is_err() {
                std::hint::cold_path();
                slow(&sem.0, None);
            }
            release(sem, n, &sem.0)
        }
    }
}
/// Request and overrides: 0x210 bytes; the 16-byte option tag is the niche.
pub struct Inputs<const CALL: bool>(Option<u128>, [u128; 31]);
impl<const CALL: bool> Drop for Inputs<CALL> {
    fn drop(&mut self) { opaque!(); if black_box(false) { panic!() } black_box((self, CALL)); }
}
#[repr(C)]
pub struct Server { head: [u64; 38], pub lock: Lock, tail: [u64; 8] }
impl Drop for Server { fn drop(&mut self) { opaque!(); if black_box(false) { panic!() } } }
pub struct Lock([u64; 5]);
/// Label passed to the simulation, tag 0 = static name. A second two-word variant keeps the tag explicit.
pub enum Label { Name(&'static str), Other(u64, u64) }
/// Profiled read section: out of line, by-reference closure, caller location.
impl Lock {
    #[track_caller]
    pub fn read<R, F: FnOnce(&u64) -> R>(&self, f: F, label: u32) -> R {
        black_box(Self::read::<R, F> as fn(&Self, F, u32) -> R);
        opaque!();
        black_box((std::panic::Location::caller(), label));
        f(&self.0[0])
    }
}
/// Error half: tags 0..=0x24, so `Ok` is 0x25.
macro_rules! errors { ($($n:ident)*) => { #[repr(u8)] pub enum Fail { First([u128; 5]) = 0, $($n),* } } }
errors!(B1 B2 B3 B4 B5 B6 B7 B8 B9 B10 B11 B12 B13 B14 B15 B16 B17 B18 B19 B20 B21 B22 B23 B24 B25 B26 B27 B28 B29 B30 B31 B32 B33 B34 B35 B36);
pub struct Error<T = ()>(pub Fail, std::marker::PhantomData<T>);
impl<T> Drop for Error<T> {
    fn drop(&mut self) { opaque!(); if black_box(false) { panic!() } black_box(self); }
}
pub type Gas = Result<[u64; 4], Error>;
#[inline(never)]
fn simulate<const CALL: bool, R>(inputs: Inputs<CALL>, permit: &Permit, label: &Label, server: &Server, state: &u64) -> R {
    black_box((inputs, permit, label, server, state));
    black_box(None::<R>).unwrap()
}
pub fn job<const CALL: bool, R: Send + 'static>(inputs: Inputs<CALL>, name: &'static str, server: ServerRef, permit: Permit) -> impl FnOnce() -> R + Send + 'static {
    move || {
        let result = {
            let (server, permit) = (server.counted(), &permit);
            let run = move |label: &Label, server: &Server, state: &u64| simulate::<CALL, R>(inputs, permit, label, server, state);
            let value = name;
            let server = server.data();
            let label = Label::Name(value);
            let label = &label;
            server.lock.read(move |state| { let s = server; run(label, s, state) }, 0)
        };
        drop(permit);
        result
    }
}

impl ServerRef { #[inline(always)] fn counted(&self) -> &'static Counted<Server> { self.0 } }
impl<T> Counted<T> { #[inline(always)] fn data(&self) -> &T { &self.data } }
/// eth_call result: 0xa0 bytes; the first word is a capacity, whose niches 0..=2 are the other variants.
pub enum Kind { Done(std::mem::ManuallyDrop<Vec<u64>>, [u64; 17]), A([u64; 5]), B(u64), C }
pub struct Outcome<T = ()>(pub Kind, std::marker::PhantomData<T>);
impl<T> Drop for Outcome<T> { fn drop(&mut self) { opaque!(); if black_box(false) { panic!() } black_box(self); } }
