#![no_std]
unsafe extern "C-unwind" {
    fn release_elements(p: *mut usize);
    fn release_state(p: *mut usize);
}
unsafe extern "C" {
    fn free_block(p: *mut u8, size: usize, mode: usize);
}
#[inline(never)]
unsafe fn elements(p: *mut usize) {
    release_elements(p)
}
#[inline(never)]
unsafe fn state(p: *mut usize) {
    release_state(p)
}
struct State(*mut usize);
impl Drop for State {
    fn drop(&mut self) {
        unsafe {
            if *self.0.cast::<u32>() != 3 {
                state(self.0)
            }
        }
    }
}
struct Storage(*mut usize);
impl Drop for Storage {
    fn drop(&mut self) {
        unsafe {
            let capacity = *self.0;
            if capacity != 0 {
                free_block(*self.0.add(1) as *mut u8, capacity.wrapping_mul(8), 0)
            }
        }
    }
}
#[no_mangle]
pub unsafe fn discard(p: *mut usize) {
    let _state = State(p);
    let buf = p.add(8);
    let _storage = Storage(buf);
    elements(buf);
}
