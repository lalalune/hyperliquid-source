// Only the lock offset and a potentially unwinding destructor are modeled.
#[repr(C)]
pub struct Network {
    pub head: [u64; 38],
    pub lock: [u64; 8],
    pub owned: Vec<Box<dyn Send + Sync>>,
}
#[inline(never)]
pub fn release(a: Arc<Network>, c: Bytes) {
    std::hint::black_box((&a, &c));
}
