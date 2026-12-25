use std::sync::Arc;
pub fn consume(x: Arc<Vec<u8>>) {
    drop(x)
}
