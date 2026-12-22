use std::hint::black_box;
use std::sync::Arc;
use up::*;

pub enum Env {
    A(Arc<P1>, Option<Arc<P2>>),
    B(Arc<P3>),
}

pub fn keep<T>() {
    black_box(core::ptr::drop_in_place::<T> as unsafe fn(*mut T));
}

#[no_mangle]
pub fn keep_all() {
    keep::<Env>();
}
