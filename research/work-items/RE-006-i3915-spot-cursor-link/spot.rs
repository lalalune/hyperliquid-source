//! RE-006. A spot refetch with an empty journal and a bounds failure path.
#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    unsafe extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32);
    }
    struct Jem;
    #[global_allocator]
    static ALLOC: Jem = Jem;
    // Same alignment policy as RE-006-node115-orderbook-fde-rebuild.
    fn flags(l: Layout) -> i32 {
        if l.align() <= 16 && l.align() <= l.size() {
            0
        } else {
            l.align().trailing_zeros() as i32
        }
    }
    // SAFETY: static archive only. Requires the matching prefixed jemalloc
    // ABI at final link. Tests use the platform allocator instead.
    unsafe impl GlobalAlloc for Jem {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if flags(layout) == 0 {
                unsafe { _rjem_malloc(layout.size()) }
            } else {
                unsafe { _rjem_mallocx(layout.size(), flags(layout)) }
            }
        }
        unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
            unsafe {
                _rjem_sdallocx(p, layout.size(), flags(layout));
            }
        }
    }
}
// The drop boundary is observed. Its implementation is outside the model.
#[repr(C)]
pub struct Event([u64; 89]);
impl Drop for Event {
    #[inline(never)]
    fn drop(&mut self) {
        #[cfg(not(test))]
        {
            unsafe extern "Rust" {
                fn release(event: &mut Event);
            }
            // SAFETY: static object only. A link would require the Rust
            // drop implementation for a valid and exclusive event.
            unsafe { release(self) }
        }
    }
}

#[repr(C)]
pub struct Book([u64; 36]);

#[repr(C)]
pub struct State<const N: usize> {
    opaque: [u8; N],
    books: Vec<Book>,
}
pub struct Cursor<'a, const N: usize> {
    pub journal: Vec<Event>,
    pub book: &'a Book,
    pub state: &'a State<N>,
}

#[inline(always)]
fn lookup<const N: usize>(key: usize, state: &State<N>) -> Cursor<'_, N> {
    let scratch = Vec::<Event>::new();
    let book = state.books.get(key).unwrap();
    drop(scratch);
    Cursor {
        journal: Vec::new(),
        book,
        state,
    }
}
#[unsafe(no_mangle)]
pub fn large(key: usize, state: &State<0x4648>) -> Cursor<'_, 0x4648> {
    lookup(key, state)
}
#[unsafe(no_mangle)]
pub fn medium(key: usize, state: &State<0x3ad8>) -> Cursor<'_, 0x3ad8> {
    lookup(key, state)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn boundaries<const N: usize>(fetch: fn(usize, &State<N>) -> Cursor<'_, N>) {
        assert_eq!(size_of::<Event>(), 712);
        assert_eq!(align_of::<Event>(), 8);
        assert_eq!(size_of::<Book>(), 288);
        assert_eq!(std::mem::offset_of!(State<N>, books), N);
        let mut state = State {
            opaque: [0; N],
            books: Vec::new(),
        };
        assert!(std::panic::catch_unwind(|| fetch(0, &state)).is_err());
        state.books = vec![Book([11; 36]), Book([33; 36])];
        for i in 0..2 {
            let c = fetch(i, &state);
            assert_eq!(c.journal.capacity(), 0);
            assert_eq!(c.journal.len(), 0);
            assert!(std::ptr::eq(c.book, &state.books[i]));
            assert!(std::ptr::eq(c.state, &state));
        }
        for i in [state.books.len(), usize::MAX] {
            assert!(std::panic::catch_unwind(|| fetch(i, &state)).is_err());
        }
    }

    #[test]
    fn larger_exchange() {
        boundaries(large);
    }
    #[test]
    fn smaller_exchange() {
        boundaries(medium);
    }
}
