#![allow(dead_code)]
use std::hint::black_box;
use std::mem::ManuallyDrop;

#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
pub struct P72(String, [u64; 6]);

/// Stand-in with the niche use of OptStrVec72 (five unit variants in the String capacity niche).
pub enum O72 {
    Some(P72),
    U1,
    U2,
    U3,
    U4,
    U5,
}

/// Leaf whose drop is opaque, standing in for drop_in_place::<OptStrVec72> (0x5a50710).
pub struct Leaf72(ManuallyDrop<O72>);
impl Drop for Leaf72 {
    #[inline]
    fn drop(&mut self) {
        n115_5a50710(self)
    }
}

#[inline(never)]
fn n115_5a50710(p: &mut Leaf72) {
    black_box(p);
}

#[inline(never)]
fn make() -> Leaf72 {
    Leaf72(ManuallyDrop::new(O72::U1))
}

pub fn run(pool: &rayon_core::ThreadPool) -> Leaf72 {
    pool.install(make)
}

fn main() {
    black_box(run as fn(_) -> _);
}
