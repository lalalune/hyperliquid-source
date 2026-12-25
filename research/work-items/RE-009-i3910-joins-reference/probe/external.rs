//! Opaque Arc payload to retain a separate drop_slow in the reader.
use std::sync::Arc;

pub struct Database([u64; 64]);
impl Drop for Database {
    #[inline(never)]
    fn drop(&mut self) {
        std::hint::black_box(&self.0);
    }
}

#[inline(never)]
pub fn hold(x: Arc<Database>) {
    drop(x);
}
