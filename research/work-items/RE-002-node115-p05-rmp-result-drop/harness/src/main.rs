#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::hint::black_box as bb;
#[repr(C)]
pub struct Elem { pub a: [u64; 5], pub b: Option<bytes::Bytes>, pub c: [u64; 15] }
#[inline(never)]
pub fn sink(x: Result<Vec<Elem>, rmp_serde::decode::Error>) { drop(bb(x)) }
#[inline(never)]
pub fn sink2(x: Result<Vec<Elem>, rmp_serde::decode::Error>) -> usize { match &x { Ok(v) => v.len(), Err(_) => 0 } }
pub static IOD: unsafe fn(*mut std::io::Error) = std::ptr::drop_in_place::<std::io::Error>;
#[inline(never)]
pub fn mkvec() -> Vec<Elem> { unsafe { Vec::from_raw_parts(bb(std::ptr::NonNull::<Elem>::dangling().as_ptr()), bb(0), bb(0)) } }
use std::collections::VecDeque;
#[repr(C)]
pub struct E { pub a: [u64; 2], pub v: Vec<[u64; 12]> }
#[inline(never)]
pub fn sink3(x: Result<VecDeque<E>, rmp_serde::decode::Error>) { drop(bb(x)) }
#[inline(never)]
pub fn sink4(x: Result<VecDeque<E>, rmp_serde::decode::Error>) -> usize { match &x { Ok(v) => v.len(), Err(_) => 0 } }
#[inline(never)]
pub fn mkdeque() -> VecDeque<E> { VecDeque::from(unsafe { Vec::from_raw_parts(bb(std::ptr::NonNull::<E>::dangling().as_ptr()), bb(0), bb(0)) }) }
fn main() {
    let r: Result<VecDeque<E>, rmp_serde::decode::Error> = if bb(true) { Ok(mkdeque()) } else { Err(rmp_serde::decode::Error::Uncategorized(String::from("y"))) };
    sink3(r);
    let e: Result<VecDeque<E>, rmp_serde::decode::Error> = rmp_serde::from_slice::<u8>(bb(&[2u8][..])).map(|_| mkdeque());
    println!("{}", sink4(e));
    let r: Result<Vec<Elem>, rmp_serde::decode::Error> = if bb(true) { Ok(mkvec()) } else { Err(rmp_serde::decode::Error::Uncategorized(String::from("x"))) };
    sink(r);
    let e: Result<Vec<Elem>, rmp_serde::decode::Error> = rmp_serde::from_slice::<u8>(bb(&[1u8][..])).map(|_| Vec::new());
    println!("{}", sink2(e)); let mut er = std::io::Error::other("x"); unsafe { bb(IOD)(&mut er); } std::mem::forget(er);
}
