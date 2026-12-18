use std::sync::Arc;
pub struct Shared(pub Box<dyn Send + Sync>);
pub fn release(s: Arc<Shared>) {
    drop(s);
}
pub struct Cell<const N: usize>(pub Box<dyn Send + Sync>, pub [u64; N]);
pub type Ref<const N: usize> = Arc<Cell<N>>;
pub fn free(
    a: Ref<1>,
    b: Ref<2>,
    c: Ref<3>,
    d: Ref<4>,
    e: Ref<5>,
    f: Ref<6>,
    g: Ref<7>,
    h: Ref<8>,
    i: Ref<9>,
) {
    drop((a, b, c, d, e, f, g, h, i))
}
