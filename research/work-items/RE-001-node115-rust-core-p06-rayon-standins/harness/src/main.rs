//! MIT. Layout stand-ins for five #115 functions of the rust-core-p06 part list (see ../README.md):
//! rayon StackJob drops for join_context::call_b with an Option<enum { String, String }> result, the drop of
//! Option<Vec<E>> with 0x160-byte rows, and <[T; 2] as Debug>::fmt for 32-byte T.
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub enum I2 { A(String), B(String) }
pub type T1 = Option<I2>;
#[inline(never)]
fn mk(x: u64) -> T1 { if x == 1 { Some(I2::A(black_box(String::new()))) } else if x == 2 { Some(I2::B(String::from("b"))) } else { None } }
#[inline(never)]
pub fn j(x: u64) -> (T1, T1) { rayon::join(|| mk(x), || mk(x + 1)) }
#[repr(C)] pub struct TS { a: String, b: Vec<u8>, c: Option<String>, d: Vec<u64>, e: String, f: [u64; 27] }
#[repr(C)] pub struct E { k: [u64; 2], t: TS }
const _: () = assert!(std::mem::size_of::<TS>() == 0x150);
#[used] static K1: unsafe fn(*mut Option<Vec<E>>) = std::ptr::drop_in_place::<Option<Vec<E>>>;
#[used] static K2: unsafe fn(*mut TS) = std::ptr::drop_in_place::<TS>;
#[used] static K3: unsafe fn(*mut Vec<TS>) = std::ptr::drop_in_place::<Vec<TS>>;
#[derive(Debug)] pub struct W32(pub [u64; 4]);
#[used] static K4: fn(&[W32; 2], &mut std::fmt::Formatter) -> std::fmt::Result = <[W32; 2] as std::fmt::Debug>::fmt;
fn main() {
    let (a, b) = j(black_box(3));
    black_box((&a, &b));
}
