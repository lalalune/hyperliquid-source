// MIT. Retain promotion for ThinLTO without constructing a live collection.
#[no_mangle]
pub fn retain_promotion() -> *const () {
    rows::promote as *const ()
}
