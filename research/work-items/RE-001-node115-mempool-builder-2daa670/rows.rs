extern crate small_map;
#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use alt_evm_decode::{state::Time, TransactionSigned};
use alt_evm_primitives::Address;
type Pending = Vec<(Time, TransactionSigned)>;
const _: () = assert!(size_of::<(Time, TransactionSigned)>() == 352);
const _: () = assert!(size_of::<(Address, Pending)>() == 48);
pub fn pending(rows: Vec<(Address, Pending)>) -> Option<small_map::SmallMap<Address, Pending>> {
    small_map::build(rows)
}
pub fn drop_row(row: (Address, Pending)) {
    drop(row)
}
pub fn drop_rows(rows: Vec<(Address, Pending)>) {
    drop(rows)
}
pub fn drop_txs(txs: Pending) {
    drop(txs)
}
pub fn drop_map(m: small_map::SmallMap<Address, Pending>) {
    drop(m)
}
pub fn drop_tx(tx: TransactionSigned) {
    drop(tx)
}
pub fn drop_vec(v: Vec<TransactionSigned>) {
    drop(v)
}
pub fn drop_tx_queue(v: std::collections::VecDeque<TransactionSigned>) {
    drop(v)
}
