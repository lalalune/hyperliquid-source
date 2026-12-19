pub use alt_evm_decode::TransactionSigned as Tx;
use chrono::NaiveDateTime as Time;
use std::cmp::Reverse;
#[inline]
pub fn nonce(tx: &Tx) -> u64 {
    match tx {
        Tx::Legacy(v) => v.tx.nonce,
        Tx::Eip2930(v) => v.tx.nonce,
        Tx::Eip1559(v) => v.tx.nonce,
        Tx::Eip4844(v) => v.tx.nonce,
        Tx::Eip7702(v) => v.tx.nonce,
    }
}
#[inline]
pub fn fee(tx: &Tx) -> u128 {
    match tx {
        Tx::Legacy(v) => v.tx.gas_price,
        Tx::Eip2930(v) => v.tx.gas_price,
        Tx::Eip1559(v) => v.tx.max_fee_per_gas,
        Tx::Eip4844(v) => v.tx.max_fee_per_gas,
        Tx::Eip7702(v) => v.tx.max_fee_per_gas,
    }
}
#[repr(C)]
pub struct Item(pub Time, pub Tx);
#[inline]
pub fn order(items: &mut [Item]) {
    items.sort_by_key(|i| Reverse(nonce(&i.1)));
}
pub fn reorder(items: &mut [Item]) {
    order(items)
}
