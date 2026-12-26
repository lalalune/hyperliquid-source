//! Compile-only model separating the first accepted item from the extension loop.
/// # Safety
/// Implementors must fully initialize one output item before returning.
pub unsafe trait Store: Sized {
    /// # Safety
    /// dst must be writable, aligned and non-overlapping with the source.
    unsafe fn store(&self, dst: *mut Self);
}
#[inline(never)]
pub fn gather<T: Copy + Store, I: Iterator<Item = T>>(mut it: I) -> Vec<T> {
    let mut out = match it.next() {
        None => return Vec::new(),
        Some(x) => {
            let n = std::cmp::max(4, it.size_hint().0.saturating_add(1));
            let mut out = Vec::with_capacity(n);
            // SAFETY: the fresh allocation has room for at least four items.
            // The Store contract guarantees initialization before set_len.
            unsafe {
                x.store(out.as_mut_ptr());
                out.set_len(1)
            }
            out
        }
    };
    let mut later = it;
    while let Some(ref x) = later.next() {
        let n = out.len();
        if n == out.capacity() {
            out.reserve(1)
        }
        // SAFETY: reserve ensures space for the next item and checks
        // length overflow when full. The local Copy item is disjoint.
        unsafe {
            std::ptr::copy_nonoverlapping(x, out.as_mut_ptr().add(n), 1);
            out.set_len(n.wrapping_add(1))
        }
    }
    out
}
