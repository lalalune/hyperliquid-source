// MIT. Independently authored machine-layout model; helper contracts are external.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Header { pub capacity: usize, pub pointer: usize, pub length: usize }
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Four(pub [usize; 4]);
unsafe extern "C-unwind" {
    fn large_sort(p: usize, n: usize, context: *mut *mut u8);
    fn dedup(h: *mut Header);
    fn tree(out: *mut usize, input: *mut Four);
    fn shrink(h: *mut Four, minimum: usize);
}
unsafe extern "C" { fn small_sort(p: usize, n: usize, start: usize, context: *mut *mut u8); fn drop_input(h: *mut Header); fn drop_deque(h: *mut Four); }
struct InputGuard(*mut Header);
impl Drop for InputGuard { fn drop(&mut self) { unsafe { drop_input(self.0) } } }
struct DequeGuard(Four);
impl Drop for DequeGuard { fn drop(&mut self) { unsafe { drop_deque(&mut self.0) } } }
#[no_mangle]
pub unsafe extern "C-unwind" fn choose_representation(out: *mut Four, input: *mut Header) {
    let guard = InputGuard(input);
    let mut marker = 0u8;
    let mut context = &mut marker as *mut u8;
    let n = (*input).length;
    if n >= 2 {
        if n < 21 { small_sort((*input).pointer, n, 1, &mut context); }
        else { large_sort((*input).pointer, n, &mut context); }
    }
    dedup(input);
    let h = *input;
    std::mem::forget(guard);
    if h.length > 64 {
        let mut iter = Four([h.pointer, h.pointer, h.capacity, h.pointer.wrapping_add(h.length.wrapping_mul(48))]);
        tree((*out).0.as_mut_ptr().add(1), &mut iter);
        (*out).0[0] = 1usize << 63;
    } else {
        let mut deque = DequeGuard(Four([h.capacity, h.pointer, 0, h.length]));
        shrink(&mut deque.0, 0);
        out.write(deque.0);
        std::mem::forget(deque);
    }
}
