#![allow(dead_code)]
use std::sync::Arc;
pub struct Data([u64; 91]);
impl Drop for Data {
    #[inline(never)]
    fn drop(&mut self) {
        if std::hint::black_box(self.0[0]) == 0 {
            panic!()
        }
    }
}
pub struct Limit(u64);
pub fn release(d: Arc<Data>, l: Arc<Limit>) {
    drop((d, l))
}
