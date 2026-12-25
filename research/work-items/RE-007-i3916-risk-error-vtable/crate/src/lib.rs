// SPDX-License-Identifier: MIT
// RE-007 #3916: the Result::unwrap Debug vtable of the shared 112-byte Error, read by risk code at 0x3d4e560.
// Error layout and drop come from RE-001-i3925-vaults-error-drop, with the observed 16-byte alignment added.
mod galloc {
    #[global_allocator]
    static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
}

include!("tags.rs");

impl std::fmt::Display for Error {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("error")
    }
}

// Observed slot body 0x46ef6d0: formats &self with the <&Error as Display> forwarder.
impl std::fmt::Debug for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self}")
    }
}

#[no_mangle]
pub fn io_drop() -> unsafe fn(*mut std::io::Error) {
    std::ptr::drop_in_place
}

// Result::unwrap on Err passes &Error as &dyn Debug: rustc emits [drop_in_place::<Error>, 112, 16, <Error as Debug>::fmt].
#[no_mangle]
#[inline(never)]
pub fn unwrap_error(r: Result<u64, Error>) -> u64 {
    r.unwrap()
}

#[test]
fn observed_layout() {
    assert_eq!((std::mem::size_of::<Error>(), std::mem::align_of::<Error>()), (112, 16));
}
