//! Compile-only collector specialized for iterators with a trusted length.

/// # Safety
/// The caller must ensure that for_each visits exactly len() items on
/// normal completion and at most len() items if an exception is raised.
/// ExactSizeIterator alone does not establish this invariant.
#[inline(never)]
pub unsafe fn gather<T: Copy, I: ExactSizeIterator<Item = T>>(it: I) -> Vec<T> {
    let n = it.len();
    let mut v: Vec<T> = Vec::with_capacity(n);
    let p = v.as_mut_ptr();
    let mut j = 0;
    it.for_each(|t| {
        // SAFETY: j is strictly below n and each slot is written once.
        unsafe {
            p.add(j).write(t);
            j = j.unchecked_add(1);
        }
    });
    // SAFETY: all n slots have been initialized. If iteration unwinds,
    // the vector frees the allocation and T: Copy needs no destructor.
    unsafe { v.set_len(n) }
    v
}
