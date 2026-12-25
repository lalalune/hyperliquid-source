//! Boundaries of the harness: allocator, error envelope, decimal parser and scaler.
unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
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

#[path = "err.rs"]
pub mod err;
use err::L1Err;
use std::hint::black_box;

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Decimal(pub [u32; 4]);

#[repr(C)]
pub struct Asset {
    pub pre: [u8; 29],
    pub sz_decimals: u8,
    pub rest: [u8; 2],
}

#[repr(C)]
pub struct Meta {
    pub assets: Vec<Asset>,
    pub pad: [u64; 7],
    pub dex: usize,
}

pub enum DecErr {
    Msg(String),
    A,
    B,
    C,
    D,
    E,
}

unsafe extern "Rust" {
    fn exact(s: &str) -> Result<Decimal, DecErr>;
    fn base2(bits: &[u32; 3], e: u32, pos: bool, a: bool, b: bool) -> Option<Decimal>;
    fn text_f64(s: &str) -> Result<f64, u8>;
}

/// Exact decimal text, otherwise through `f64`. ThinLTO reads this body to learn that the result slot does not escape.
pub fn parse(s: &str) -> Result<Decimal, L1Err> {
    match unsafe { exact(s) } {
        Ok(d) => Ok(d),
        Err(_e) => {
            let v = unsafe { text_f64(s) }.map_err(|_| L1Err::PxB0)?;
            from_f64(v).ok_or(L1Err::PxB0)
        }
    }
}

#[inline]
fn from_f64(v: f64) -> Option<Decimal> {
    if !v.is_finite() {
        return None;
    }
    let raw = v.to_bits();
    let pos = (raw >> 63) == 0;
    let be = ((raw >> 52) & 0x7ff) as i32;
    let m = raw & 0xfffffffffffff;
    if be == 0 && m == 0 {
        return Some(Decimal([0; 4]));
    }
    let mut e2 = be - 1023;
    let mut bits = [m as u32, (m >> 32) as u32, 0u32];
    if be > 0 {
        bits[1] |= 0x100000;
    } else {
        e2 += 1;
    }
    e2 -= 52;
    unsafe { base2(&bits, e2 as u32, pos, true, true) }
}

/// Boundary: the node's scaler, only its signature is modelled.
#[inline(never)]
pub fn scale(d: &Decimal, mode: u32, digits: u8) -> Result<u64, L1Err> {
    black_box((d, mode, digits));
    black_box(Ok(0))
}
