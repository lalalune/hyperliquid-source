#![forbid(unsafe_code)]
use std::hint::black_box;
use std::sync::Arc;

pub struct ExtDropA(pub [u8; 8]);
impl Drop for ExtDropA {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) { panic!("unwind"); }
        black_box(&mut self.0);
    }
}

pub struct ExtDropB(pub [u8; 8]);
impl Drop for ExtDropB {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) { panic!("unwind"); }
        black_box(&mut self.0);
    }
}

pub fn touch_arcs() {
    let a = black_box(Arc::new(ExtDropA([0; 8])));
    let b = black_box(Arc::new(ExtDropB([0; 8])));
    drop(a);
    drop(b);
}
