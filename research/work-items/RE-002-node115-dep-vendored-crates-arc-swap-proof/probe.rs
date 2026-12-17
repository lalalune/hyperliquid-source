use arc_swap::{ArcSwap, Guard};
use std::sync::Arc;
#[no_mangle]
pub fn read_config(slot: &ArcSwap<String>) -> Guard<Arc<String>> {
    slot.load()
}
