use std::sync::Arc;
pub struct A(pub [u64; 2]);
pub struct B(pub [u64; 3]);
pub struct C(pub [u64; 4]);
#[inline(never)]
pub fn keep(a: Arc<A>, b: Arc<B>, c: Arc<C>) -> usize {
    let n = Arc::strong_count(&a) + Arc::strong_count(&b) + Arc::strong_count(&c);
    drop(a);
    drop(b);
    drop(c);
    n
}
