// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
use alt_evm_decode::{
    state::{L1Map, Time},
    TransactionSigned,
};
use alt_evm_primitives::Address;
macro_rules! consumers {
    ($name:ident, $key:ty, $value:ty) => {
        pub mod $name {
            use super::*;
            pub type Row = ($key, $value);

            pub fn append(rows: &mut Vec<Row>, row: Row) {
                rows.push(row)
            }

            pub fn collect(rows: Vec<Row>) -> Option<L1Map<$key, $value>> {
                L1Map::from_unique_rows(rows)
            }
        }
    };
}
pub type Txs = Vec<(Time, TransactionSigned)>;
consumers!(mempool, Address, Txs);
