// SPDX-License-Identifier: MIT
// #115 read-only database layout for the revm journal's storage loader.
use engine::{State, Word};
use revm_context_interface::{
    Database,
    context::StateLoad,
    journaled_state::{JournalLoadError, account::JournaledAccount},
    primitives::{Address, B256, U256},
    state::{AccountInfo, Bytecode, EvmStorageSlot},
};
use std::convert::Infallible;

pub struct EvmDb<'a>(pub &'a State);

// Only storage runs in this probe. No implementation claims for the other methods.
unsafe extern "Rust" {
    fn basic_at(state: &State, address: Address) -> Option<AccountInfo>;
    fn code_at(state: &State, hash: B256) -> Bytecode;
    fn block_at(state: &State, number: u64) -> B256;
}

impl Database for EvmDb<'_> {
    type Error = Infallible;
    fn basic(&mut self, address: Address) -> Result<Option<AccountInfo>, Self::Error> {
        Ok(unsafe { basic_at(self.0, address) })
    }
    fn code_by_hash(&mut self, hash: B256) -> Result<Bytecode, Self::Error> {
        Ok(unsafe { code_at(self.0, hash) })
    }
    fn block_hash(&mut self, number: u64) -> Result<B256, Self::Error> {
        Ok(unsafe { block_at(self.0, number) })
    }
    #[inline]
    fn storage(&mut self, address: Address, key: U256) -> Result<U256, Self::Error> {
        if engine::account(&self.0.1, &address.0.0).is_none() {
            return Ok(U256::ZERO);
        }
        let value =
            engine::slot(&self.0.2, &address.0.0, &Word(key.into_limbs())).unwrap_or_default();
        Ok(U256::from_limbs(value.0))
    }
}

#[unsafe(no_mangle)]
pub fn load<'a>(
    journal: &'a mut JournaledAccount<'_, EvmDb<'_>>,
    key: U256,
    skip: bool,
) -> Result<StateLoad<&'a mut EvmStorageSlot>, JournalLoadError<Infallible>> {
    journal.sload_concrete_error(key, skip)
}

pub mod keys {
    use super::*;
    use revm_context_interface::primitives::{HashSet, map::DefaultHashBuilder};
    use std::hash::BuildHasher;
    #[unsafe(no_mangle)]
    pub fn digest() -> fn(&DefaultHashBuilder, &'static U256) -> u64 {
        DefaultHashBuilder::hash_one::<&U256>
    }
    #[unsafe(no_mangle)]
    pub fn warm(keys: &mut HashSet<U256>, key: U256) -> bool {
        keys.insert(key)
    }
}

pub mod probes {
    use super::*;
    use revm_context_interface::primitives::{AddressMap, HashSet};
    #[unsafe(no_mangle)]
    pub fn is_warm(map: &AddressMap<HashSet<U256>>, who: Address, key: U256) -> bool {
        map.get(&who).is_some_and(|set| set.contains(&key))
    }
}

pub mod accounts {
    use super::*;
    use revm_context_interface::state::EvmState;
    #[unsafe(no_mangle)]
    pub fn touch(accounts: &mut EvmState, address: Address) {
        accounts.entry(address).or_default().mark_touch();
    }
}
