// SPDX-License-Identifier: MIT
mod galloc {
    #[global_allocator]
    static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
}

include!("tags.rs");

#[no_mangle]
pub fn error_drop() -> unsafe fn(*mut Error) {
    std::ptr::drop_in_place
}

#[cfg(not(feature = "control"))]
#[no_mangle]
pub fn variant_drop() -> unsafe fn(*mut V34) {
    std::ptr::drop_in_place
}

#[test]
fn residual() {
    use std::mem::{discriminant, size_of};
    assert_eq!(size_of::<Error>(), 112);
    assert_eq!(size_of::<Option<Error>>(), 112);
    assert_ne!(discriminant(&Error::E250), discriminant(&Error::E261(String::new(), vec![])));
    let mut slot = Some(Error::E250);
    drop(slot.replace(Error::E261("spot".into(), vec![[3, 7]])));
    drop(slot.take());
    assert!(slot.is_none());
}
