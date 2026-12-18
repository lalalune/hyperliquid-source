pub mod rowerror {
    #![allow(dead_code, private_interfaces)]

    pub struct Report(std::ptr::NonNull<Header>);
    struct Header(&'static unsafe fn(*mut Header));
    impl Drop for Report {
        fn drop(&mut self) {
            unsafe { (*self.0.as_ref().0)(self.0.as_ptr()) }
        }
    }
    #[repr(u64)]
    pub enum Error {
        Plain0,
        Plain1,
        Dynamic(Report),
        Owned3(Vec<i8>),
        Owned4(Vec<u8>),
    }

    #[inline(never)]
    pub(super) unsafe fn release_error(e: *mut Error) {
        std::ptr::drop_in_place(e)
    }
}

#[cfg(account)]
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
    pub fn append(v: &mut Vec<(Address, Account)>, x: (Address, Account)) {
        v.push(x)
    }
}
#[cfg(account)]
pub use account::*;
#[cfg(slot)]
mod slot {
    use revm_bytecode::primitives::{Address, U256};
    pub struct SlotKey {
        pub slot: U256,
        pub address: Address,
    }
    pub fn append(v: &mut Vec<(SlotKey, U256)>, item: (SlotKey, U256)) {
        v.push(item)
    }
}
#[cfg(slot)]
pub use slot::*;
#[cfg(contract)]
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
    pub fn append(v: &mut Vec<(B256, StoredCode)>, x: (B256, StoredCode)) {
        v.push(x)
    }
}
#[cfg(contract)]
pub use contract::*;
