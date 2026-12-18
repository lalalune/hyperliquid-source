//! A public DatabaseRef adapter with an independently compiled block provider.
use revm_database_interface::{
    primitives::{Address, B256, StorageKey, StorageValue, U256},
    state::{AccountInfo,Bytecode},
    DatabaseRef, EmptyDB,
};
use std::collections::BTreeMap;
use std::convert::Infallible;

pub struct Provider(pub BTreeMap<U256,B256>);

impl DatabaseRef for Provider {
    type Error = Infallible;

    #[inline]
    fn basic_ref(&self, address: Address) -> Result<Option<AccountInfo>, Self::Error> {
        EmptyDB::default().basic_ref(address)
    }
    #[inline]
    fn code_by_hash_ref(&self, hash: B256) -> Result<Bytecode, Self::Error> {
        EmptyDB::default().code_by_hash_ref(hash)
    }
    #[inline]
    fn storage_ref(&self, address: Address, key: StorageKey) -> Result<StorageValue, Self::Error> {
        EmptyDB::default().storage_ref(address,key)
    }
    fn block_hash_ref(&self, number: u64) -> Result<B256, Self::Error> {
        if let Some(h) = self.0.get(&U256::from(number)) {
            Ok(*h)
        } else {
            EmptyDB::default().block_hash_ref(number)
        }
    }
}
