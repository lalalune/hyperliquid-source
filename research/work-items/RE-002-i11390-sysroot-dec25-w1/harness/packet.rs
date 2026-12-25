//! `<std::thread::Packet<T> as Drop>::drop` for two thread results. Compiled only, never run.
//! Decoded is a layout stand-in; the other thread never returns, so its T is uninhabited.
#![allow(dead_code)]
use std::convert::Infallible;
use std::hint::black_box;
use std::mem::size_of;
use std::sync::Arc;
use std::thread;
#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;
extern "C" { fn ext(p: *mut u8); }

macro_rules! tag { ($($v:ident)*) => { #[derive(Clone, Copy)] #[repr(u8)] pub enum Tag { $($v),* } } }
tag!(T0 T1 T2 T3 T4 T5 T6 T7 T8 T9 T10 T11 T12 T13 T14 T15 T16
    T17 T18 T19 T20 T21 T22 T23 T24 T25 T26 T27 T28 T29 T30 T31 T32 T33
    T34 T35 T36 T37 T38 T39 T40 T41 T42 T43 T44 T45 T46 T47 T48 T49 T50
    T51 T52 T53 T54 T55 T56 T57 T58 T59 T60 T61 T62 T63 T64 T65 T66 T67);
#[repr(C)] pub struct Node { kind: Tag, rest: [u64; 8] }
impl Drop for Node { #[inline(never)] fn drop(&mut self) { unsafe { ext(self.rest.as_mut_ptr().cast()) } } }
pub struct Boxed(usize);
impl Drop for Boxed { #[inline(never)] fn drop(&mut self) { unsafe { ext(self.0 as *mut u8) } } }
/// The tag byte 0x44 at +0 selects the pointer at +8, every other value the error.
pub enum Failure { Node(Node), Boxed(Boxed) }
#[repr(C)] pub struct Decoded { failure: Failure, text: Vec<u8> }
const _: () = assert!(size_of::<Failure>() == 0x48 && size_of::<Decoded>() == 0x60);

#[inline(never)]
fn decode(n: u64) -> Decoded {
    let failure = if n == 9 { Failure::Boxed(Boxed(n as usize)) } else { Failure::Node(Node { kind: Tag::T3, rest: [n; 8] }) };
    black_box(Decoded { failure, text: vec![n as u8; n as usize] })
}
#[inline(never)]
fn forever(n: u64) -> Infallible { loop { black_box(n); thread::park(); } }

// Only for codegen-unit layout. Each module boxes an io::Error, which puts the address of its drop glue in a vtable.
// The filler types enlarge the unit of Arc::drop_slow, so that std::thread::lifecycle is merged with these modules.
macro_rules! errors { ($($m:ident)*) => {
    $(mod $m { #[inline(never)] pub fn make(n: u64) -> Box<dyn std::error::Error + Send + Sync> {
        let mut t = 0u64;
        for i in 0..n { t ^= std::hint::black_box(i); }
        std::io::Error::from_raw_os_error(t as i32).into()
    } })*
    #[inline(never)] fn errors(n: u64) { $(black_box($m::make(n));)* }
} }
errors!(m0 m1 m2 m3 m4 m5 m6 m7 m8 m9 m10 m11);
macro_rules! filler { ($($t:ident $n:literal),*) => {
    $(pub struct $t([Vec<[u8; $n]>; 6], [Option<Box<[u16; $n]>>; 6]);)*
    #[inline(never)] fn filler() { $(black_box(Arc::new($t([const { Vec::new() }; 6], [const { None }; 6])).clone());)* }
} }
filler!(P0 3, P1 5, P2 7, P3 9, P4 11, P5 13, P6 15, P7 17, P8 19, P9 21);

fn main() {
    let n = black_box(3u64);
    filler();
    errors(n);
    let a = thread::spawn(move || decode(n));
    let b = thread::spawn(move || forever(n));
    black_box(a.join().is_ok());
    black_box(b.join().is_ok());
}
