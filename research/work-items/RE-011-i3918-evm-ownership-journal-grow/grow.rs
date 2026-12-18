// SPDX-License-Identifier: MIT
// Independently authored from the node #115 wrapper's ABI and instructions.
#[repr(C)]
pub struct Journal { pub capacity: usize, pub pointer: usize, pub length: usize }
#[repr(C)]
pub struct Outcome { pub tag: u32, pub padding: u32, pub first: usize, pub second: usize }
unsafe extern "C" {
    fn finish_grow(out: *mut Outcome, old_capacity: usize, old_pointer: usize,
                   capacity: usize, alignment: usize, stride: usize);
    #[cold]
    fn grow_error(first: usize, second: usize) -> !;
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn journal_grow(journal: *mut Journal) {
    unsafe {
        let capacity = (*journal).capacity.wrapping_mul(2).max(4);
        let mut result = core::mem::MaybeUninit::<Outcome>::uninit();
        finish_grow(result.as_mut_ptr(), (*journal).capacity, (*journal).pointer,
                    capacity, 8, 88);
        let result = result.as_ptr();
        if (*result).tag == 1 { grow_error((*result).first, (*result).second); }
        (*journal).pointer = (*result).first;
        (*journal).capacity = capacity;
    }
}
