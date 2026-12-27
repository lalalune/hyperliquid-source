//! A collector model with separate first insertion and extension phases.
//! Compile as an rlib. No node code is linked.
#[inline(never)]
pub fn gather<T: Copy, I: Iterator<Item = T>>(mut it: I) -> Vec<T> {
    let mut out = match it.next() {
        None => return Vec::new(),
        Some(x) => {
            let n = std::cmp::max(4, it.size_hint().0.saturating_add(1));
            let mut out = Vec::with_capacity(n);
            // SAFETY: n >= 4 and the local Copy value does not alias this new allocation.
            // The first slot is initialized before the length becomes one.
            unsafe {
                std::ptr::copy_nonoverlapping(&x, out.as_mut_ptr(), 1);
                out.set_len(1)
            }
            out
        }
    };
    let mut later = it;
    while let Some(x) = later.next() {
        let n = out.len();
        if n == out.capacity() {
            out.reserve(1)
        }
        // SAFETY: reserve has ensured room for one element, including a length
        // overflow check if the vector was full. x is local and Copy. Commit
        // the length only after initializing the next slot.
        unsafe {
            std::ptr::copy_nonoverlapping(&x, out.as_mut_ptr().add(n), 1);
            out.set_len(n.wrapping_add(1))
        }
    }
    out
}
