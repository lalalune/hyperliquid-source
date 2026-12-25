// Appended to the compile-only history-iterators layout by check.py.
#[no_mangle]
pub fn advance(i: &mut IntoIter<[u64; 4], Nested>) -> Option<([u64; 4], Nested)> {
    i.next()
}

#[no_mangle]
pub fn destructor() -> unsafe fn(*mut IntoIter<[u64; 4], Nested>) {
    core::ptr::drop_in_place
}
