//! Callback without an effect: the node keeps its address and never shows its type.
#[no_mangle]
pub fn zero() -> bool {
    false
}
