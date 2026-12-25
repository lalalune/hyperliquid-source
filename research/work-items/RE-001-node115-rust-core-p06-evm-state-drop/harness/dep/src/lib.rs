use std::{collections::BTreeMap, sync::Arc};
// Only the pointer and potentially unwinding drop matter to the hub.
pub struct Database(pub [u64; 6]);
impl Drop for Database {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { release(self) }
    }
}
unsafe extern "Rust" {
    fn release(db: &mut Database);
}
#[repr(C)]
pub struct Hub {
    pub directory: String,
    pub dbs: BTreeMap<u8, Arc<Database>>,
}
#[inline(never)]
pub fn drop_hub(h: Arc<Hub>) {
    drop(h)
}
#[inline(never)]
pub fn drop_dbs(h: BTreeMap<u8, Arc<Database>>) {
    drop(h)
}

mod defs {
    #[unsafe(no_mangle)]
    pub fn flush(w: *mut u8) {
        if std::hint::black_box(w).is_null() {
            panic!("null release");
        }
    }
    #[unsafe(no_mangle)]
    pub fn release(w: *mut u8) {
        if std::hint::black_box(w).is_null() {
            panic!("null release");
        }
    }
    #[unsafe(no_mangle)]
    pub fn release_context(w: *mut u8) {
        if std::hint::black_box(w).is_null() {
            panic!("null release");
        }
    }
    #[unsafe(no_mangle)]
    pub fn release_body(w: *mut u8) {
        if std::hint::black_box(w).is_null() {
            panic!("null release");
        }
    }
}
