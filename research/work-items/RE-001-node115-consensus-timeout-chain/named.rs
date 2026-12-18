//! MIT. Separate crate for the peer slow-path comparison.
#[repr(C)]
pub struct Name(pub String, pub [u64; 2]);
pub type Remote = std::sync::Arc<Name>;
pub fn consume(x: Remote) {
    drop(x)
}
