#[path = "../RE-001-node115-l1map-sampler/jem.rs"]
mod jem;
use std::{collections::BTreeMap, ffi::c_void, ptr::NonNull};
unsafe extern "C" {
    fn rocksdb_column_family_handle_destroy(handle: *mut c_void);
}
struct Family(NonNull<c_void>);
impl Drop for Family {
    fn drop(&mut self) {
        unsafe { rocksdb_column_family_handle_destroy(self.0.as_ptr()) }
    }
}
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<BTreeMap<String, Family>> as *const ());
}
