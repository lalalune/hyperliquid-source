//! Row types and external Vec specializations from the MIT slot-scan-match
//! and checkpoint-scans probes. See ../RE-009-i3910-checkpoint-scans/NOTICES.
use alloy_primitives::{Address, U256};
#[path = "../RE-009-i3910-slot-scan-match/rowerror.rs"]
pub mod rowerror;
use rowerror::Error;

pub struct Holder(pub ManuallyDrop<Error>);
impl Drop for Holder {
    fn drop(&mut self) {
        // SAFETY: only an initialized error is placed in Holder. The exclusive
        // wrapper owns it. ManuallyDrop prevents a second implicit release.
        unsafe { release_error(&mut *self.0) }
    }
}

use rowerror::release_error;
use std::mem::ManuallyDrop;
pub struct SlotKey {
    pub slot: U256,
    pub address: Address,
}

pub type Row = (SlotKey, Result<U256, Holder>);
pub fn append(rows: &mut Vec<Row>, item: Row) {
    rows.push(item)
}
pub fn append_slot(v: &mut Vec<(SlotKey, U256)>, x: (SlotKey, U256)) {
    v.push(x)
}
mod account {
    use revm_bytecode::primitives::{B256, KECCAK_EMPTY, U256};
    use serde::Deserialize;
    #[derive(Debug, Deserialize, PartialEq, Eq)]
    pub struct Account {
        #[serde(rename = "b", alias = "balance", default)]
        pub balance: U256,
        #[serde(rename = "n", alias = "nonce", default)]
        pub nonce: u64,
        #[serde(rename = "c", alias = "code_hash", default = "empty_code")]
        pub code_hash: B256,
    }

    fn empty_code() -> B256 {
        KECCAK_EMPTY
    }

    use revm_bytecode::primitives::Address;
    pub fn append_account(v: &mut Vec<(Address, Account)>, x: (Address, Account)) {
        v.push(x)
    }
}
pub use account::*;
mod contract {
    use revm_bytecode::{
        primitives::{Bytes, B256},
        Bytecode,
    };
    use serde::Deserialize;

    pub struct StoredCode(pub Bytecode);
    impl<'de> Deserialize<'de> for StoredCode {
        #[inline(never)]
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            let raw = Bytes::deserialize(d)?;
            Bytecode::new_raw_checked(raw)
                .map(Self)
                .map_err(serde::de::Error::custom)
        }
    }
    pub fn append_contract(v: &mut Vec<(B256, StoredCode)>, x: (B256, StoredCode)) {
        v.push(x)
    }
}
pub use contract::*;
