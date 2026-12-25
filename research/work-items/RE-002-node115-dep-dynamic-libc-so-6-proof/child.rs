// Independent codegen probe. The pointer must designate a live, owned Child.
use std::process::Child;

#[no_mangle]
pub unsafe fn child(value: *mut Child) {
    std::ptr::drop_in_place(value)
}
