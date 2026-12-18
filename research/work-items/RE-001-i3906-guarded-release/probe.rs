extern "C" {
    fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32);
}
const EMPTY: usize = 1 << 63;
const A: usize = EMPTY + 1;
const B: usize = EMPTY + 2;
#[no_mangle]
pub unsafe fn release(cap: usize, p: *mut u8) {
    if matches!(cap, A | B) {
        return;
    }
    if cap & !EMPTY != 0 {
        _rjem_sdallocx(p, cap, 0)
    }
}
