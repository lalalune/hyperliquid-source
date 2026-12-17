// Also instantiate the shared Arc release in an upstream crate.
#![forbid(unsafe_code)]
pub fn release(owner: std::sync::Arc<String>) {
    drop(owner);
}
