//! Boundaries and layouts of the spot deployer check: jemalloc, the metadata and the validator query. MIT.
use std::hint::black_box;
unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
/// jemalloc entry points as in the node. Only declared: the comparison build is not linked.
pub struct Jemalloc;
unsafe impl std::alloc::GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
        if layout.align() <= 16 && layout.align() <= layout.size() {
            unsafe { _rjem_malloc(layout.size()) }
        } else {
            unsafe { _rjem_mallocx(layout.size(), layout.align().trailing_zeros() as i32) }
        }
    }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: std::alloc::Layout) {
        unsafe { _rjem_sdallocx(ptr, layout.size(), 0) }
    }
}

pub type User = [u8; 20];
/// Not `#[inline]` and with a call, so that it is only inlined at link time.
pub fn zero() -> User {
    Default::default()
}

#[repr(C)]
pub struct Token {
    pub pre: [u64; 40],
    pub tail: [u8; 2],
    pub deployer: Option<User>,
    pub end: u8,
}
#[repr(C)]
pub struct Spot {
    pub base: usize,
    pub quote: usize,
    pub rest: [u64; 2],
}
#[repr(C)]
pub struct Meta {
    pub spots: Vec<Spot>,
    pub tokens: Vec<Token>,
}

pub struct Staking(pub u64);
/// Boundary for 0x36c8430.
#[inline(never)]
pub fn is_active_validator(s: &Staking, user: &User) -> bool {
    black_box(user);
    black_box(s.0) != 0
}
