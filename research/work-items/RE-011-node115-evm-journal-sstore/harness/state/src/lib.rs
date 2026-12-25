//! Journal types of the node's EVM, with only the layout that `0x4326080` shows.
//! Names follow revm; nothing here is copied from it.
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Address(pub [u8; 20]);
/// 256-bit word as four little-endian limbs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Word(pub [u64; 4]);

pub struct Slot {
    pub original: Word,
    pub present: Word,
    pub transaction: u32,
    pub cold: bool,
}

pub const TOUCHED: u8 = 4;

/// Only `status` (+0x8c) is read by the compared body. The place of `slots` is an assumption.
#[repr(C)]
pub struct Account {
    pub slots: HashMap<Word, Slot>,
    pub unread_30: [u64; 11],
    pub unread_88: u32,
    pub status: u8,
}

/// 0x58-byte journal entry. Tags 2 (`Touched`) and 8 (`Storage`) are observed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    WarmedAccount { address: Address },
    Destroyed { address: Address, target: Address, had: Word, kind: u8 },
    Touched { address: Address },
    Balance { address: Address, old: Word },
    Transfer { from: Address, to: Address, amount: Word },
    Nonce { address: Address, old: u64 },
    NonceBump { address: Address },
    Created { address: Address, global: bool },
    Storage { address: Address, key: Word, previous: Word },
    WarmedSlot { address: Address, key: Word },
    Transient { address: Address, key: Word, previous: Word },
    Code { address: Address },
}

pub struct Loaded<T> {
    pub data: T,
    pub cold: bool,
}
pub struct Stored {
    pub original: Word,
    pub present: Word,
    pub new: Word,
}

/// Error of the journal: the database cannot fail.
pub enum LoadError {
    Skipped,
    #[allow(dead_code)]
    Database(std::convert::Infallible),
}
/// Error of the EVM host. `Skipped` is tag 0.
#[derive(Debug, PartialEq, Eq)]
pub enum HostError {
    Skipped,
    Database,
}
impl From<LoadError> for HostError {
    #[inline]
    fn from(error: LoadError) -> Self {
        match error {
            LoadError::Skipped => Self::Skipped,
            LoadError::Database(never) => match never {},
        }
    }
}

pub trait Source {
    fn read(&mut self, address: &Address, key: &Word) -> Word;
}

/// One account together with the journal parts that a storage access needs.
pub struct Handle<'a, D> {
    pub account: &'a mut Account,
    pub entries: &'a mut Vec<Entry>,
    pub loads: &'a mut u64,
    pub db: &'a mut D,
    pub transaction: u32,
    pub address: Address,
}

#[inline(never)]
fn find_slot<'a>(account: &'a mut Account, key: &Word) -> Option<&'a mut Slot> {
    account.slots.get_mut(key)
}
#[inline(never)]
fn insert_slot(account: &mut Account, key: &Word, value: Word, transaction: u32) {
    let slot = Slot { original: value, present: value, transaction, cold: false };
    account.slots.insert(*key, slot);
}

impl<D: Source> Handle<'_, D> {
    #[inline]
    fn touch(&mut self) {
        if self.account.status & TOUCHED == 0 {
            self.account.status |= TOUCHED;
            self.entries.push(Entry::Touched { address: self.address });
        }
    }

    /// Stand-in for `0x433bcf0`: its signature is used, its body is not compared.
    #[inline(never)]
    pub fn load(&mut self, key: Word, skip_cold: bool) -> Result<Loaded<&mut Slot>, LoadError> {
        let transaction = self.transaction;
        let cold = match find_slot(self.account, &key) {
            Some(slot) => slot.cold || slot.transaction != transaction,
            None => true,
        };
        if cold {
            if skip_cold {
                return Err(LoadError::Skipped);
            }
            if find_slot(self.account, &key).is_none() {
                *self.loads += 1;
                let value = self.db.read(&self.address, &key);
                insert_slot(self.account, &key, value, transaction);
            }
            self.entries.push(Entry::WarmedSlot { address: self.address, key });
        }
        match find_slot(self.account, &key) {
            Some(slot) => {
                slot.transaction = transaction;
                slot.cold = false;
                Ok(Loaded { data: slot, cold })
            }
            None => Err(LoadError::Skipped),
        }
    }

    #[inline]
    pub fn store(&mut self, key: Word, new: Word, skip_cold: bool) -> Result<Loaded<Stored>, LoadError> {
        self.touch();
        let slot = self.load(key, skip_cold)?;
        let (slot, cold) = (slot.data, slot.cold);
        let done = Stored { original: slot.original, present: slot.present, new };
        if slot.present != new {
            let previous = slot.present;
            slot.present = new;
            self.entries.push(Entry::Storage { address: self.address, key, previous });
        }
        Ok(Loaded { data: done, cold })
    }
}
