// MIT. A public, representation-only type, with an owner in this crate.
// The release and caller probe share std's Arc drop_slow instantiation.
use std::sync::Arc;
#[repr(C)]
pub struct Registration {
    pub name: String,
    pub group: &'static str,
    pub released: bool,
}
#[repr(C)]
pub struct Directory {
    pub path: String,
    pub registration: Registration,
}
const _: () = assert!(std::mem::size_of::<Directory>() == 72);

#[inline(never)]
pub fn release(dir: Arc<Directory>) {
    drop(dir)
}
