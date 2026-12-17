#![no_std]
#[path = "../../../src/node115-validator-unregister/tree_history.rs"]
mod tree_history;
/// Monomorphize the actual snapshot reader with synthetic ordinal addresses.
#[no_mangle]
pub fn recover_history_key(
    header: &[u8; 32],
    nodes: &[&[u8]],
) -> Result<u64, tree_history::InvalidHistory> {
    tree_history::last_key(header, |address| {
        usize::try_from(address)
            .ok()?
            .checked_sub(1)
            .and_then(|index| nodes.get(index).copied())
    })
}
