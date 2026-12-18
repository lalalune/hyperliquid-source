// MIT. Independently authored instantiation; standard-library code retains
// Rust's MIT/Apache-2.0 licensing. This is a comparison probe, not identity.
#![crate_type = "lib"]
#[no_mangle]
pub fn history_member_sort(keys: &mut [[u8; 20]]) {
    keys.sort();
}
