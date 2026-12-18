use std::sync::Arc;
pub struct Shared(pub Box<dyn Send>);
pub fn release(s: Arc<Shared>) {
    drop(s);
}
