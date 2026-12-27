#![forbid(unsafe_code)]

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, Hash, Hasher};
use std::num::NonZeroU32;
use std::sync::atomic::AtomicU64;

pub static SHARED_SEED: [u64; 6] = [
    0x2d35_8dcc_aa6c_78a5,
    0x8bb8_4b93_962e_acc9,
    0x4b33_a62e_d433_d4a3,
    0x4d5a_2da5_1de1_aa47,
    0xa076_1d64_78bd_642f,
    0xe703_7ed1_a0b4_28db,
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct U256(pub [u64; 4]);

impl Hash for U256 {
    #[inline(always)]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_u64(self.0[0]);
        state.write_u64(self.0[1]);
        state.write_u64(self.0[2]);
        state.write_u64(self.0[3]);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Address(pub [u8; 20]);

impl Hash for Address {
    #[inline(always)]
    fn hash<H: Hasher>(&self, state: &mut H) {
        let b = &self.0;
        let (c0, rest) = b.split_first_chunk::<8>().unwrap();
        let (c1, rest) = rest.split_first_chunk::<8>().unwrap();
        let (c2, _) = rest.split_first_chunk::<4>().unwrap();
        state.write_usize(usize::from_ne_bytes(*c0));
        state.write_usize(usize::from_ne_bytes(*c1));
        state.write_u32(u32::from_ne_bytes(*c2));
    }
}

#[inline(always)]
pub fn folded_multiply(x: u64, y: u64) -> u64 {
    let full = (x as u128).wrapping_mul(y as u128);
    (full as u64) ^ ((full >> 64) as u64)
}

#[derive(Clone)]
pub struct FoldHasher {
    pub accumulator: u64,
    pub sponge: u128,
    pub sponge_len: u8,
    pub seeds: &'static [u64; 6],
}

impl FoldHasher {
    #[inline(always)]
    fn write_num<T: Into<u128>>(&mut self, x: T) {
        let bits = 8 * core::mem::size_of::<T>();
        if self.sponge_len as usize + bits > 128 {
            let lo = self.sponge as u64;
            let hi = (self.sponge >> 64) as u64;
            self.accumulator = folded_multiply(lo ^ self.accumulator, hi ^ self.seeds[0]);
            self.sponge = x.into();
            self.sponge_len = bits as u8;
        } else {
            self.sponge |= x.into() << self.sponge_len;
            self.sponge_len += bits as u8;
        }
    }
}

impl Hasher for FoldHasher {
    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.write_num(b);
        }
    }
    #[inline(always)]
    fn write_u32(&mut self, i: u32) {
        self.write_num(i);
    }
    #[inline(always)]
    fn write_u64(&mut self, i: u64) {
        self.write_num(i);
    }
    #[inline(always)]
    fn write_usize(&mut self, i: usize) {
        self.write_num(i as u64);
    }
    #[inline(always)]
    fn finish(&self) -> u64 {
        if self.sponge_len > 0 {
            let lo = self.sponge as u64;
            let hi = (self.sponge >> 64) as u64;
            folded_multiply(lo ^ self.accumulator, hi ^ self.seeds[0])
        } else {
            self.accumulator
        }
    }
}

#[derive(Clone, Default)]
pub struct FoldState {
    pub per_hasher_seed: u64,
}

impl BuildHasher for FoldState {
    type Hasher = FoldHasher;
    #[inline(always)]
    fn build_hasher(&self) -> FoldHasher {
        FoldHasher {
            accumulator: self.per_hasher_seed,
            sponge: 0,
            sponge_len: 0,
            seeds: &SHARED_SEED,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NonMaxU32(pub NonZeroU32);

impl NonMaxU32 {
    #[inline]
    pub const fn new(value: u32) -> Option<Self> {
        match NonZeroU32::new(value ^ u32::MAX) {
            Some(nz) => Some(Self(nz)),
            None => None,
        }
    }

    #[inline]
    pub const fn get(self) -> u32 {
        self.0.get() ^ u32::MAX
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccountId(pub NonMaxU32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransactionId(pub NonMaxU32);

impl TransactionId {
    #[inline]
    pub const fn new(id: u32) -> Option<Self> {
        match NonMaxU32::new(id) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    #[inline]
    pub const fn get(self) -> usize {
        self.0.get() as usize
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvmStorageSlot {
    pub original_value: U256,
    pub present_value: U256,
    pub transaction_id: TransactionId,
    pub is_cold: bool,
}

impl EvmStorageSlot {
    pub const fn new(original: U256, transaction_id: TransactionId) -> Self {
        Self {
            original_value: original,
            present_value: original,
            transaction_id,
            is_cold: false,
        }
    }

    #[inline]
    pub const fn is_cold_transaction_id(&self, transaction_id: TransactionId) -> bool {
        self.transaction_id.get() != transaction_id.get() || self.is_cold
    }

    #[inline]
    pub const fn mark_warm_with_transaction_id(&mut self, transaction_id: TransactionId) -> bool {
        if self.is_cold_transaction_id(transaction_id) {
            self.original_value = self.present_value;
            self.transaction_id = transaction_id;
            self.is_cold = false;
            true
        } else {
            self.transaction_id = transaction_id;
            self.is_cold = false;
            false
        }
    }
}

pub struct AccountInfo {
    pub balance: U256,
    pub nonce: u64,
    pub code_hash: [u8; 32],
    pub account_id: Option<AccountId>,
    pub code_pad: [u64; 1],
}

pub struct Account {
    pub storage: HashMap<U256, EvmStorageSlot, FoldState>,
    pub info: AccountInfo,
    pub tx_id: TransactionId,
    pub status: u8,
    pub orig: Option<Box<[u8; 8]>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JournalEntry {
    AccountWarmed { address: Address },
    AccountDestroyed { had_balance: U256, address: Address, target: Address, s: u8 },
    AccountTouched { address: Address },
    BalanceChange { old_balance: U256, address: Address },
    BalanceTransfer { balance: U256, from: Address, to: Address },
    NonceChange { address: Address, previous_nonce: u64 },
    NonceBump { address: Address },
    AccountCreated { address: Address, is_created_globally: bool },
    StorageChanged { key: U256, had_value: U256, address: Address },
    StorageWarmed { key: U256, address: Address },
    TransientStorageChange { key: U256, had_value: U256, address: Address },
    CodeChange { address: Address },
}

#[derive(Debug, PartialEq, Eq)]
pub struct StateLoad<T> {
    pub data: T,
    pub is_cold: bool,
}

impl<T> StateLoad<T> {
    #[inline]
    pub const fn new(data: T, is_cold: bool) -> Self {
        Self { data, is_cold }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum JournalLoadError<E> {
    DBError(E),
    ColdLoadSkipped,
}

impl<E> From<E> for JournalLoadError<E> {
    #[inline]
    fn from(e: E) -> Self {
        Self::DBError(e)
    }
}

pub trait JournalEntryTr {
    fn storage_warmed(address: Address, key: U256) -> Self;
}

impl JournalEntryTr for JournalEntry {
    fn storage_warmed(address: Address, key: U256) -> Self {
        JournalEntry::StorageWarmed { address, key }
    }
}

pub trait Database {
    type Error;
    fn storage(&mut self, address: Address, index: U256) -> Result<U256, Self::Error>;
    #[inline]
    fn storage_by_account_id(
        &mut self,
        address: Address,
        account_id: AccountId,
        storage_key: U256,
    ) -> Result<U256, Self::Error> {
        let _ = account_id;
        self.storage(address, storage_key)
    }
}

pub struct JournaledAccount<'a, DB, S, ENTRY: JournalEntryTr = JournalEntry> {
    pub address: Address,
    pub account: &'a mut Account,
    pub journal_entries: &'a mut Vec<ENTRY>,
    pub access_list: &'a HashMap<Address, HashSet<U256, S>, FoldState>,
    pub transaction_id: TransactionId,
    pub db: &'a mut DB,
}

impl<'a, DB: Database, S: BuildHasher, ENTRY: JournalEntryTr> JournaledAccount<'a, DB, S, ENTRY> {
    #[inline(never)]
    pub fn sload_concrete_error(
        &mut self,
        key: U256,
        skip_cold_load: bool,
    ) -> Result<StateLoad<&mut EvmStorageSlot>, JournalLoadError<DB::Error>> {
        let is_newly_created = (self.account.status & 1) != 0;
        let (slot, is_cold) = match self.account.storage.entry(key) {
            Entry::Occupied(occ) => {
                let slot = occ.into_mut();
                let is_cold = if slot.is_cold_transaction_id(self.transaction_id) {
                    let is_cold = self
                        .access_list
                        .get(&self.address)
                        .and_then(|v| v.get(&key))
                        .is_none();

                    if is_cold && skip_cold_load {
                        return Err(JournalLoadError::ColdLoadSkipped);
                    }
                    slot.mark_warm_with_transaction_id(self.transaction_id);
                    is_cold
                } else {
                    slot.transaction_id = self.transaction_id;
                    slot.is_cold = false;
                    false
                };
                (slot, is_cold)
            }
            Entry::Vacant(vac) => {
                let is_cold = self
                    .access_list
                    .get(&self.address)
                    .and_then(|v| v.get(&key))
                    .is_none();

                if is_cold && skip_cold_load {
                    return Err(JournalLoadError::ColdLoadSkipped);
                }
                let value = if is_newly_created {
                    U256([0; 4])
                } else if let Some(account_id) = self.account.info.account_id {
                    self.db
                        .storage_by_account_id(self.address, account_id, key)?
                } else {
                    self.db.storage(self.address, key)?
                };

                let slot = vac.insert(EvmStorageSlot::new(value, self.transaction_id));
                (slot, is_cold)
            }
        };

        if is_cold {
            self.journal_entries
                .push(ENTRY::storage_warmed(self.address, key));
        }

        Ok(StateLoad::new(slot, is_cold))
    }
}

#[inline(never)]
pub fn up_push_journal(v: &mut Vec<JournalEntry>, e: JournalEntry) {
    v.push(e);
}

#[inline(never)]
pub fn up_insert_slot(m: &mut HashMap<U256, EvmStorageSlot, FoldState>, k: U256, v: EvmStorageSlot) {
    m.insert(k, v);
}

pub static DUMMY_TOUCH: AtomicU64 = AtomicU64::new(0);
