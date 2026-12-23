use alloy_consensus::{Signed, TxEip4844, TxEip7702};
#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

#[unsafe(no_mangle)]
pub fn clear_4844(rows: &mut Vec<Signed<TxEip4844>>) {
    rows.clear()
}
#[unsafe(no_mangle)]
pub fn clear_7702(rows: &mut Vec<Signed<TxEip7702>>) {
    rows.clear()
}
#[unsafe(no_mangle)]
pub fn clear_plain(rows: &mut Vec<TxEip4844>) {
    rows.clear()
}
#[unsafe(no_mangle)]
pub fn release_4844(row: Signed<TxEip4844>) {
    drop(row)
}
#[unsafe(no_mangle)]
pub fn release_7702(row: Signed<TxEip7702>) {
    drop(row)
}
#[unsafe(no_mangle)]
pub fn drop_fn_4844() -> unsafe fn(*mut Signed<TxEip4844>) {
    core::ptr::drop_in_place::<Signed<TxEip4844>>
}
