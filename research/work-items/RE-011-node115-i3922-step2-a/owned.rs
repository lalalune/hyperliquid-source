// MIT. Opaque handle across a crate boundary, with observable ownership.
use std::sync::Arc;

pub struct Database(pub u64);

impl Drop for Database {
    #[inline(never)]
    fn drop(&mut self) {
        // Retain a potentially unwinding destructor in the caller.
        if std::hint::black_box(false) {
            panic!("database drop");
        }
    }
}

pub fn database() -> Arc<Database> {
    Arc::new(Database(0))
}

pub fn release(db: Arc<Database>) {
    drop(db);
}
