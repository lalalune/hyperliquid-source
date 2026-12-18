//! Element loop of a vector whose element has out-of-line drop glue (`<Vec<T> as Drop>::drop`).
//! rebuild.py replaces KEY with a layout stand-in and compiles each element type as its own crate.
//! With four or more codegen units the loop stays a function of its own, as it does in node #115.
unsafe extern "Rust" {
    fn opaque(p: *mut u64);
}

/// Opaque element: `N` words whose drop is a call that may unwind.
pub struct O<const N: usize>([u64; N]);
impl<const N: usize> Drop for O<N> {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { opaque(self.0.as_mut_ptr()) }
    }
}

/// `A` words, then `X`, then `Z` words.
#[repr(C)]
pub struct P<const A: usize, X, const Z: usize>([u64; A], X, [u64; Z]);

type K = KEY;

#[inline(never)]
pub fn rows(x: Vec<K>) -> usize {
    let l = x.len();
    drop(x);
    l
}

fn main() {
    std::hint::black_box(rows as fn(_) -> _);
}
