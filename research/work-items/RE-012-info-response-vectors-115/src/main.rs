//! MIT. Compile-only models for node #115 Info API result cleanup.
use std::ptr::drop_in_place;

mod allocator {
    #[global_allocator]
    static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
}

#[repr(C)]
pub struct Market(String, [u64; 4]);
#[repr(C)]
pub struct Token(String, Option<String>, Option<String>, [u64; 12]);
#[repr(C)]
pub struct SpotMeta(Vec<Market>, Vec<Token>);
#[repr(C)]
pub struct Leading(String, [u64; 3]);
#[repr(C)]
pub struct Agent([u64; 2], String, [u64; 3]);
#[repr(C)]
pub struct Timed<T>([u64; 2], T);
#[repr(C)]
pub struct Status(Option<Vec<String>>);
#[repr(C)]
pub struct Deployment([u64; 7], Vec<Row>);
#[repr(C)]
pub struct Row([u64; 2], Fields, [u64; 3]);
#[repr(C)]
pub struct First(String, u64);
pub struct Fields(
    pub First,
    pub Option<String>,
    pub Vec<u64>,
    pub String,
    pub Vec<[u64; 4]>,
    pub Vec<[u64; 2]>,
    pub Vec<[u8; 20]>,
);
fn retain<T>() {
    std::hint::black_box(drop_in_place::<T> as unsafe fn(*mut T));
}
fn main() {
    retain::<SpotMeta>();
    retain::<Timed<Vec<Leading>>>();
    retain::<Timed<Vec<Agent>>>();
    retain::<Status>();
    retain::<Deployment>();
    retain::<Timed<Deployment>>();
    retain::<Timed<Status>>();
    retain::<Vec<Agent>>();
    retain::<Vec<Leading>>();
    retain::<Vec<Row>>();
    retain::<Row>();
}

// Check the fields consumed by the machine code. The opaque parts do
// not imply particular scalar types or a total response length.
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Market>() == 56 && size_of::<Token>() == 168);
    assert!(offset_of!(Token, 1) == 24 && offset_of!(Token, 2) == 48);
    assert!(size_of::<Leading>() == 48 && size_of::<Agent>() == 64);
    assert!(offset_of!(Agent, 1) == 16 && offset_of!(Timed<Status>, 1) == 16);
    assert!(offset_of!(Deployment, 1) == 56 && offset_of!(Timed<Deployment>, 1) == 16);
    assert!(size_of::<Row>() == 216 && offset_of!(Row, 1) == 16);
    // Rust layout puts the optional buffer after the five following
    // vectors in memory. Destruction still follows declaration order.
    assert!(offset_of!(Fields, 0) == 0 && offset_of!(Fields, 1) == 152);
    assert!(offset_of!(Fields, 2) == 32 && offset_of!(Fields, 3) == 56);
    assert!(offset_of!(Fields, 4) == 80 && offset_of!(Fields, 5) == 104);
    assert!(offset_of!(Fields, 6) == 128);
};
