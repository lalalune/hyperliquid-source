// SPDX-License-Identifier: MIT
//! ThinLTO archive consumer. No executable is built or loaded.
include!("allocator.rs");

#[no_mangle]
pub extern "C" fn preparation() -> *const () {
    resolver::prepare as *const ()
}
