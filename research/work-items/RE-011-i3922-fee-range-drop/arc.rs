use std::sync::Arc;
pub struct Handle(pub u64);
pub fn release(handle: Arc<Handle>) {
    drop(handle)
}
