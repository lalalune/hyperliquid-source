pub struct Lock(pub std::sync::Mutex<u64>);
#[repr(C)]
pub struct Ctx {
    pub pad: [u64; 38],
    pub lock: Lock,
    pub v: Vec<u64>,
}
pub fn release(c: std::sync::Arc<Ctx>) {
    drop(c);
}
pub struct A(pub u64);
pub struct B(pub u32);
pub fn rel_a(x: std::sync::Arc<A>) {
    drop(x);
}
pub fn rel_b(x: std::sync::Arc<B>) {
    drop(x);
}
