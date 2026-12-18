// Opaque Arc payload with a possibly unwinding destructor. Its type is unknown.
#[repr(C)]
pub struct Network {
    pub head: [u64; 38],
    pub lock: [u64; 8],
    pub owned: Vec<Box<dyn Send + Sync>>,
}
#[inline(never)]
pub fn release_network(a: Arc<Network>, c: Bytes) {
    black_box((&a, &c));
}
