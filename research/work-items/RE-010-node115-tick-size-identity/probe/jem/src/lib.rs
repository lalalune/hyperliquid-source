extern "C" {
    fn malloc(size: usize) -> *mut u8;
    fn free(p: *mut u8);
}
#[no_mangle]
#[inline(never)]
pub unsafe extern "C" fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8 { std::hint::black_box(flags); malloc(size) }
#[no_mangle]
#[inline(never)]
pub unsafe extern "C" fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32) { std::hint::black_box((size, flags)); free(p) }
pub fn touch(v: &mut Vec<(Option<u64>, u64)>, x: u64) { v.push((None, x)) }
