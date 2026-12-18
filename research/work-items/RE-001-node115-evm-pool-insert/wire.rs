use alt_evm_decode::{TxEip4844Wire, TxEip7702Wire};

#[unsafe(no_mangle)]
pub fn discard_4844() -> unsafe fn(*mut TxEip4844Wire) {
    std::ptr::drop_in_place
}
#[unsafe(no_mangle)]
pub fn discard_7702() -> unsafe fn(*mut TxEip7702Wire) {
    std::ptr::drop_in_place
}
