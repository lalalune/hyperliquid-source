//! Drop glue probe for node 115 shape 90f0d04f83 (5 copies, 190 B each). Project-authored, MIT.
//! db_router::Table is named by the existing window 0x3d545e0; the holder of three tables is
//! not named in the binary, so Tables3 is a layout-equivalent representative.
use std::sync::Arc;
pub use up::PersistentShardKvStore;

#[derive(Clone, Copy)]
pub enum DbKind {
    A,
    B,
    C,
}

pub struct Table {
    pub prefix: Vec<u8>,
    pub db: Arc<PersistentShardKvStore>,
    pub kind: DbKind,
}

pub struct Tables3 {
    pub a: Table,
    pub b: Table,
    pub c: Table,
}

#[inline(never)]
pub fn keep<T>() {
    std::hint::black_box(core::ptr::drop_in_place::<T> as unsafe fn(*mut T));
}

#[no_mangle]
pub fn keep_all() {
    keep::<Tables3>();
}
