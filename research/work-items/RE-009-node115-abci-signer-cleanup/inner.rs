// RE-009 #3923. Make the nested payload's destructor independently addressable.
#[no_mangle]
pub fn inner_drop() -> unsafe fn(*mut Inner) {
    std::ptr::drop_in_place
}

const _: () = assert!(std::mem::size_of::<Error>() == 112);
