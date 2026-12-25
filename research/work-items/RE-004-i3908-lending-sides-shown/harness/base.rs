//! jemalloc as in the node and the metadata layout. MIT.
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

/// Row of 0x158 bytes; only the decimals at +0x49 are read.
#[repr(C)]
pub struct Token {
    pub pre: [u64; 9],
    pub sz_decimals: u8,
    pub decimals: u8,
    pub rest: [u8; 270],
}
#[repr(C)]
pub struct Meta {
    pub spots: Vec<[u64; 4]>,
    pub tokens: Vec<Token>,
}
