//! Second crate of the Arc::drop_slow probe (project-authored, MIT). The inner Arc payload lives here and this crate
//! instantiates its own Arc<Inner>::drop_slow, so the probe calls that drop_slow through the GOT as node 115 does.
pub struct Inner(pub Box<dyn core::any::Any + Send + Sync>);
pub fn mk() -> std::sync::Arc<Inner> {
    std::sync::Arc::new(Inner(Box::new(1u8)))
}
pub fn hold(a: std::sync::Arc<Inner>) -> usize {
    let n = std::sync::Arc::strong_count(&a);
    drop(a);
    n
}
/// Item types of the client-cache rows (stand-ins, after RE-012-node115-client-cache-map).
pub struct Block(pub [u64; 4]);
pub struct Commits(pub [u64; 2]);
pub fn hold2(a: std::sync::Arc<Block>, b: std::sync::Arc<Commits>) -> usize {
    let n = std::sync::Arc::strong_count(&a) + std::sync::Arc::strong_count(&b);
    drop(a);
    drop(b);
    n
}
