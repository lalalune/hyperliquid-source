//! `0x4326080`: store one storage word through the EVM journal.
use journal_state::{Account, Address, Entry, Handle, HostError, LoadError, Loaded, Source, Stored, Word};
use std::collections::HashMap;

/// Database stand-in: every missing word is derived from the key.
pub struct Db(pub u64);
impl Source for Db {
    #[inline(never)]
    fn read(&mut self, address: &Address, key: &Word) -> Word {
        Word([self.0 ^ key.0[0], key.0[1], u64::from(address.0[7]), 0])
    }
}

/// Offsets in comments are from the start of `Journal`.
#[repr(C)]
pub struct Inner {
    pub unread_270: [u64; 3],
    pub entries: Vec<Entry>, // +0x288
    pub unread_2a0: [u64; 8],
    pub loads: u64, // +0x2e0, use not known
    pub unread_2e8: [u64; 10],
    pub state: HashMap<Address, Account>, // +0x338
    pub unread_368: [u64; 5],
    pub transaction: u32, // +0x390
}
#[repr(C)]
pub struct Journal {
    pub unread_000: [u64; 0x4e],
    pub inner: Inner,
    pub db: Db, // +0x398
}

/// Stand-in for `0x3ed7e80`: its signature is used, its body is not compared.
/// `black_box` keeps the caller from knowing what happens to the address, as if the
/// lookup were compiled elsewhere; the caller then passes a copy.
#[inline(never)]
fn find<'a>(state: &'a mut HashMap<Address, Account>, address: &Address) -> Option<&'a mut Account> {
    state.get_mut(std::hint::black_box(address))
}

impl Inner {
    #[inline]
    fn account<'a>(&'a mut self, db: &'a mut Db, address: Address) -> Option<Handle<'a, Db>> {
        let account = find(&mut self.state, &address)?;
        Some(Handle {
            account,
            entries: &mut self.entries,
            loads: &mut self.loads,
            db,
            transaction: self.transaction,
            address,
        })
    }

    #[inline]
    fn store(
        &mut self,
        db: &mut Db,
        address: Address,
        key: Word,
        new: Word,
        skip_cold: bool,
    ) -> Result<Loaded<Stored>, LoadError> {
        let Some(mut account) = self.account(db, address) else {
            return Err(LoadError::Skipped);
        };
        account.store(key, new, skip_cold)
    }
}

impl Journal {
    /// The compared body.
    #[inline(never)]
    fn sstore(
        &mut self,
        address: Address,
        key: Word,
        new: Word,
        skip_cold: bool,
    ) -> Result<Loaded<Stored>, HostError> {
        self.inner
            .store(&mut self.db, address, key, new, skip_cold)
            .map_err(HostError::from)
    }
}

/// Two callers, as in the node, where `0x4331150` calls the body at two places.
#[inline(never)]
pub fn sstore_checked(
    journal: &mut Journal,
    address: Address,
    key: Word,
    new: Word,
    skip_cold: bool,
    plain: bool,
) -> Result<(Stored, bool), HostError> {
    let done = if plain {
        journal.sstore(address, key, new, false)
    } else {
        journal.sstore(address, key, new, skip_cold)
    }?;
    Ok((done.data, done.cold))
}
