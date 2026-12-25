#[repr(C)]
pub struct Row {
    head: usize,
    cap: isize,
    data: *mut u8,
    len: usize,
    writer: [usize; 20],
}
extern "C" {
    fn _rjem_sdallocx(p: *mut u8, n: usize, flags: i32);
}
extern "Rust" {
    fn flush(p: *mut [usize; 20]);
}
/// # Safety
/// Consume once. Active rows require a live writer and either zero capacity
/// or a byte allocation of the stated positive capacity from this heap.
#[no_mangle]
pub unsafe fn cleanup(row: &mut Row) {
    let c = row.cap;
    if c > isize::MIN + 1 {
        std::hint::cold_path();
        if c != 0 {
            _rjem_sdallocx(row.data, c as usize, 0)
        }
        finish(&mut row.writer)
    }
}
#[inline(never)]
unsafe fn finish(p: *mut [usize; 20]) {
    flush(p)
}
