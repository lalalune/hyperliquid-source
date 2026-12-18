//! Only model the ownership and row strides seen at the query unwind sites.
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

pub struct Auction {
    #[cfg(not(wrong_stride))]
    pub first: Vec<[u8; 5]>,
    #[cfg(wrong_stride)]
    pub first: Vec<[u8; 9]>,
    pub second: Vec<[u64; 7]>,
}

#[repr(C)]
pub struct Market {
    pub name: String,
    #[cfg(not(wrong_stride))]
    pub data: [u64; 4],
    #[cfg(wrong_stride)]
    pub data: [u64; 5],
}

#[repr(C)]
pub struct Token {
    pub name: String,
    pub full: Option<String>,
    pub other: Option<String>,
    pub data: [u64; 12],
}

pub struct Spot {
    pub markets: Vec<Market>,
    pub tokens: Vec<Token>,
}

fn retain<T>() {
    black_box(std::ptr::drop_in_place::<T> as unsafe fn(*mut T));
}

fn main() {
    retain::<Spot>();
    retain::<Option<Auction>>();
}
