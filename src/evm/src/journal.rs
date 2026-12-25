//! Transaction-scoped journaled state over an [`EvmDatabase`] (the role `revm::JournaledState`
//! plays in node #115). Every mutation is undoable so that failed sub-frames roll back
//! exactly, and [`Journal::finish`] reduces the surviving writes to a [`StateChanges`] set.

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use crate::db_adapter::{AccountChange, AccountInfo, EvmDatabase, StateChanges, KECCAK_EMPTY};
use crate::u256::U256;
use crate::{keccak256, Address, B256};

/// An emitted EVM log.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Log {
    pub address: Address,
    pub topics: Vec<B256>,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug)]
struct AccState {
    info: AccountInfo,
    /// State in the database at transaction start; `None` if the account did not exist.
    orig: Option<AccountInfo>,
    touched: bool,
    created: bool,
    selfdestructed: bool,
    storage_cleared: bool,
}

#[derive(Clone, Copy, Debug)]
struct Slot {
    original: U256,
    present: U256,
}

enum Undo {
    AccountLoaded(Address),
    Account(Address, AccState),
    SlotLoaded(Address, U256),
    Slot(Address, U256, Slot),
    Transient(Address, U256, U256),
    WarmAddress(Address),
    WarmSlot(Address, U256),
    Log,
    Refund(i64),
}

/// Why a value transfer did not happen.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransferError {
    InsufficientBalance,
    BalanceOverflow,
}

/// SSTORE operands for gas/refund computation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SstoreOperands {
    pub original: U256,
    pub present: U256,
    pub new: U256,
    pub was_cold: bool,
}

pub struct Journal<'db, D: EvmDatabase + ?Sized> {
    db: &'db D,
    accounts: BTreeMap<Address, AccState>,
    storage: BTreeMap<(Address, U256), Slot>,
    transient: BTreeMap<(Address, U256), U256>,
    warm_addresses: BTreeSet<Address>,
    warm_slots: BTreeSet<(Address, U256)>,
    code: BTreeMap<B256, Rc<Vec<u8>>>,
    logs: Vec<Log>,
    refund: i64,
    undo: Vec<Undo>,
}

impl<'db, D: EvmDatabase + ?Sized> Journal<'db, D> {
    pub fn new(db: &'db D) -> Self {
        Self {
            db,
            accounts: BTreeMap::new(),
            storage: BTreeMap::new(),
            transient: BTreeMap::new(),
            warm_addresses: BTreeSet::new(),
            warm_slots: BTreeSet::new(),
            code: BTreeMap::new(),
            logs: Vec::new(),
            refund: 0,
            undo: Vec::new(),
        }
    }

    pub fn db(&self) -> &D {
        self.db
    }

    // ---- checkpoints -------------------------------------------------------------------

    pub fn checkpoint(&self) -> usize {
        self.undo.len()
    }

    pub fn revert(&mut self, checkpoint: usize) {
        while self.undo.len() > checkpoint {
            match self.undo.pop().expect("len checked") {
                Undo::AccountLoaded(a) => {
                    self.accounts.remove(&a);
                }
                Undo::Account(a, s) => {
                    self.accounts.insert(a, s);
                }
                Undo::SlotLoaded(a, k) => {
                    self.storage.remove(&(a, k));
                }
                Undo::Slot(a, k, s) => {
                    self.storage.insert((a, k), s);
                }
                Undo::Transient(a, k, v) => {
                    if v.is_zero() {
                        self.transient.remove(&(a, k));
                    } else {
                        self.transient.insert((a, k), v);
                    }
                }
                Undo::WarmAddress(a) => {
                    self.warm_addresses.remove(&a);
                }
                Undo::WarmSlot(a, k) => {
                    self.warm_slots.remove(&(a, k));
                }
                Undo::Log => {
                    self.logs.pop();
                }
                Undo::Refund(r) => self.refund = r,
            }
        }
    }

    // ---- accounts ----------------------------------------------------------------------

    fn load(&mut self, addr: &Address) -> &mut AccState {
        if !self.accounts.contains_key(addr) {
            let orig = self.db.basic(addr);
            let info = orig.clone().unwrap_or_else(AccountInfo::empty);
            self.accounts.insert(
                *addr,
                AccState {
                    info,
                    orig,
                    touched: false,
                    created: false,
                    selfdestructed: false,
                    storage_cleared: false,
                },
            );
            self.undo.push(Undo::AccountLoaded(*addr));
        }
        self.accounts.get_mut(addr).expect("inserted")
    }

    /// Snapshot the account before mutating it.
    fn modify(&mut self, addr: &Address) -> &mut AccState {
        self.load(addr);
        let prev = self.accounts.get(addr).expect("loaded").clone();
        self.undo.push(Undo::Account(*addr, prev));
        self.accounts.get_mut(addr).expect("loaded")
    }

    pub fn info(&mut self, addr: &Address) -> AccountInfo {
        self.load(addr).info.clone()
    }

    pub fn balance(&mut self, addr: &Address) -> U256 {
        self.load(addr).info.balance
    }

    pub fn nonce(&mut self, addr: &Address) -> u64 {
        self.load(addr).info.nonce
    }

    pub fn code_hash(&mut self, addr: &Address) -> B256 {
        self.load(addr).info.code_hash
    }

    /// EIP-161 "dead": non-existent or empty (zero nonce, zero balance, no code).
    pub fn is_empty(&mut self, addr: &Address) -> bool {
        let a = self.load(addr);
        a.info.is_empty()
    }

    pub fn touch(&mut self, addr: &Address) {
        if !self.load(addr).touched {
            self.modify(addr).touched = true;
        }
    }

    pub fn code(&mut self, addr: &Address) -> Rc<Vec<u8>> {
        let hash = self.load(addr).info.code_hash;
        self.code_by_hash(&hash)
    }

    pub fn code_by_hash(&mut self, hash: &B256) -> Rc<Vec<u8>> {
        if *hash == KECCAK_EMPTY {
            return Rc::new(Vec::new());
        }
        if let Some(c) = self.code.get(hash) {
            return Rc::clone(c);
        }
        let c = Rc::new(self.db.code_by_hash(hash));
        self.code.insert(*hash, Rc::clone(&c));
        c
    }

    pub fn set_balance(&mut self, addr: &Address, balance: U256) {
        self.modify(addr).info.balance = balance;
    }

    pub fn add_balance(&mut self, addr: &Address, amount: U256) -> Result<(), TransferError> {
        let cur = self.balance(addr);
        let new = cur.checked_add(amount).ok_or(TransferError::BalanceOverflow)?;
        self.modify(addr).info.balance = new;
        Ok(())
    }

    pub fn sub_balance(&mut self, addr: &Address, amount: U256) -> Result<(), TransferError> {
        let cur = self.balance(addr);
        let new = cur.checked_sub(amount).ok_or(TransferError::InsufficientBalance)?;
        self.modify(addr).info.balance = new;
        Ok(())
    }

    /// Move `value` and touch both accounts; a zero-value transfer touches only `to`.
    pub fn transfer(
        &mut self,
        from: &Address,
        to: &Address,
        value: U256,
    ) -> Result<(), TransferError> {
        if value.is_zero() {
            self.touch(to);
            return Ok(());
        }
        if self.balance(from) < value {
            return Err(TransferError::InsufficientBalance);
        }
        if from != to && self.balance(to).checked_add(value).is_none() {
            return Err(TransferError::BalanceOverflow);
        }
        self.sub_balance(from, value)?;
        self.add_balance(to, value)?;
        self.modify(from).touched = true;
        self.modify(to).touched = true;
        Ok(())
    }

    /// Increment the nonce, returning the previous value; `None` on `u64::MAX` overflow.
    pub fn bump_nonce(&mut self, addr: &Address) -> Option<u64> {
        let cur = self.nonce(addr);
        let new = cur.checked_add(1)?;
        self.modify(addr).info.nonce = new;
        Some(cur)
    }

    /// Mark `addr` as created in this transaction (EIP-6780 bookkeeping): storage reset,
    /// nonce `1`, balance preserved, no code yet.
    pub fn create_account(&mut self, addr: &Address) {
        let had_slots: Vec<(Address, U256)> =
            self.storage.range((*addr, U256::ZERO)..=(*addr, U256::MAX)).map(|(k, _)| *k).collect();
        for key in had_slots {
            let prev = self.storage[&key];
            self.undo.push(Undo::Slot(key.0, key.1, prev));
            self.storage.insert(key, Slot { original: U256::ZERO, present: U256::ZERO });
        }
        let a = self.modify(addr);
        a.created = true;
        a.touched = true;
        a.storage_cleared = true;
        a.info.nonce = 1;
        a.info.code_hash = KECCAK_EMPTY;
    }

    pub fn was_created(&mut self, addr: &Address) -> bool {
        self.load(addr).created
    }

    pub fn set_code(&mut self, addr: &Address, code: Vec<u8>) {
        let hash = if code.is_empty() { KECCAK_EMPTY } else { keccak256(&code) };
        if !code.is_empty() {
            self.code.insert(hash, Rc::new(code));
        }
        self.modify(addr).info.code_hash = hash;
    }

    /// EIP-6780 `SELFDESTRUCT`: move the whole balance; delete only when created in this
    /// transaction. Returns the transferred value.
    pub fn selfdestruct(&mut self, addr: &Address, beneficiary: &Address) -> U256 {
        self.selfdestruct_with_eip6780(addr, beneficiary, true)
    }

    /// `SELFDESTRUCT` parameterized by whether EIP-6780 (Cancun+) restricts account deletion
    /// to contracts created in the current transaction.
    pub fn selfdestruct_with_eip6780(
        &mut self,
        addr: &Address,
        beneficiary: &Address,
        eip6780: bool,
    ) -> U256 {
        let value = self.balance(addr);
        self.touch(beneficiary);
        if addr != beneficiary {
            self.modify(addr).info.balance = U256::ZERO;
            let b = self.balance(beneficiary);
            self.modify(beneficiary).info.balance = b.wrapping_add(value);
        }
        if !eip6780 || self.load(addr).created {
            let a = self.modify(addr);
            a.selfdestructed = true;
            // Balance sent to self by a destructed contract is burnt.
            a.info.balance = U256::ZERO;
        }
        value
    }

    // ---- access list -------------------------------------------------------------------

    /// Mark warm; returns `true` if the address was cold.
    pub fn warm_address(&mut self, addr: &Address) -> bool {
        let cold = self.warm_addresses.insert(*addr);
        if cold {
            self.undo.push(Undo::WarmAddress(*addr));
        }
        cold
    }

    pub fn is_warm_address(&self, addr: &Address) -> bool {
        self.warm_addresses.contains(addr)
    }

    pub fn warm_slot(&mut self, addr: &Address, key: &U256) -> bool {
        let cold = self.warm_slots.insert((*addr, *key));
        if cold {
            self.undo.push(Undo::WarmSlot(*addr, *key));
        }
        cold
    }

    // ---- storage -----------------------------------------------------------------------

    fn load_slot(&mut self, addr: &Address, key: &U256) -> Slot {
        if let Some(s) = self.storage.get(&(*addr, *key)) {
            return *s;
        }
        let cleared = self.load(addr).storage_cleared;
        let v = if cleared { U256::ZERO } else { self.db.storage(addr, key) };
        let s = Slot { original: v, present: v };
        self.storage.insert((*addr, *key), s);
        self.undo.push(Undo::SlotLoaded(*addr, *key));
        s
    }

    pub fn sload(&mut self, addr: &Address, key: &U256) -> U256 {
        self.load_slot(addr, key).present
    }

    /// Write a slot and report the operands needed for EIP-2200/2929/3529 accounting.
    /// The caller is responsible for warming (`was_cold` is the warm-set result).
    pub fn sstore(&mut self, addr: &Address, key: &U256, new: U256) -> SstoreOperands {
        let was_cold = self.warm_slot(addr, key);
        let slot = self.load_slot(addr, key);
        if slot.present != new {
            self.undo.push(Undo::Slot(*addr, *key, slot));
            self.storage.insert((*addr, *key), Slot { original: slot.original, present: new });
        }
        SstoreOperands { original: slot.original, present: slot.present, new, was_cold }
    }

    pub fn tload(&self, addr: &Address, key: &U256) -> U256 {
        self.transient.get(&(*addr, *key)).copied().unwrap_or(U256::ZERO)
    }

    pub fn tstore(&mut self, addr: &Address, key: &U256, value: U256) {
        let prev = self.tload(addr, key);
        self.undo.push(Undo::Transient(*addr, *key, prev));
        if value.is_zero() {
            self.transient.remove(&(*addr, *key));
        } else {
            self.transient.insert((*addr, *key), value);
        }
    }

    // ---- logs & refunds ----------------------------------------------------------------

    pub fn log(&mut self, log: Log) {
        self.logs.push(log);
        self.undo.push(Undo::Log);
    }

    pub fn add_refund(&mut self, delta: i64) {
        self.undo.push(Undo::Refund(self.refund));
        self.refund += delta;
    }

    pub fn refund(&self) -> i64 {
        self.refund
    }

    // ---- finalisation ------------------------------------------------------------------

    /// Reduce the journal to the net transition plus the surviving logs.
    pub fn finish(self) -> (StateChanges, Vec<Log>) {
        let Journal { accounts, storage, code, logs, .. } = self;
        let mut out = Vec::new();
        for (addr, acc) in &accounts {
            let delete = acc.selfdestructed || (acc.touched && acc.info.is_empty());
            if delete {
                // Also without a record: 0x38c2a40 looks for slots under the address all the same.
                out.push(AccountChange {
                    address: *addr,
                    info: None,
                    clear_storage: true,
                    storage: Vec::new(),
                    new_code: None,
                });
                continue;
            }
            let slots: Vec<(U256, U256)> = storage
                .range((*addr, U256::ZERO)..=(*addr, U256::MAX))
                .filter(|(_, s)| acc.storage_cleared || s.present != s.original)
                .map(|((_, k), s)| (*k, s.present))
                .collect();
            if acc.orig.is_none() && !acc.created && acc.info.is_empty() && slots.is_empty() {
                continue; // merely read: a non-existent account stays non-existent
            }
            let info_changed = acc.orig.as_ref() != Some(&acc.info);
            if !info_changed && slots.is_empty() && !acc.storage_cleared {
                continue;
            }
            let new_code = if acc.info.code_hash != KECCAK_EMPTY
                && acc.orig.as_ref().map(|o| o.code_hash) != Some(acc.info.code_hash)
            {
                code.get(&acc.info.code_hash).map(|c| c.as_ref().clone())
            } else {
                None
            };
            out.push(AccountChange {
                address: *addr,
                info: Some(acc.info.clone()),
                clear_storage: acc.storage_cleared,
                storage: slots,
                new_code,
            });
        }
        (StateChanges { accounts: out }, logs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db_adapter::EvmDatabaseCommit;
    use crate::fork_state::EvmStateAdapter;

    fn a(b: u8) -> Address {
        [b; 20]
    }

    fn funded(addr: Address, bal: u64) -> EvmStateAdapter {
        let mut st = EvmStateAdapter::new();
        st.set_account(
            addr,
            crate::fork_state::EvmAccountRecord { nonce: 0, balance: bal as u128, code_hash: [0; 32] },
        );
        st
    }

    #[test]
    fn revert_restores_balances_slots_logs_and_warmth() {
        let st = funded(a(1), 100);
        let mut j = Journal::new(&st);
        let cp = j.checkpoint();
        j.transfer(&a(1), &a(2), U256::from_u64(40)).unwrap();
        j.sstore(&a(1), &U256::ONE, U256::from_u64(5));
        j.tstore(&a(1), &U256::ONE, U256::from_u64(6));
        j.log(Log { address: a(1), topics: vec![], data: vec![1] });
        j.add_refund(10);
        assert!(j.warm_address(&a(9)));
        j.revert(cp);
        assert_eq!(j.balance(&a(1)), U256::from_u64(100));
        assert_eq!(j.balance(&a(2)), U256::ZERO);
        assert_eq!(j.sload(&a(1), &U256::ONE), U256::ZERO);
        assert_eq!(j.tload(&a(1), &U256::ONE), U256::ZERO);
        assert_eq!(j.refund(), 0);
        assert!(!j.is_warm_address(&a(9)));
        let (changes, logs) = j.finish();
        assert!(logs.is_empty());
        assert!(changes.accounts.is_empty());
    }

    #[test]
    fn insufficient_transfer_changes_nothing() {
        let st = funded(a(1), 10);
        let mut j = Journal::new(&st);
        assert_eq!(
            j.transfer(&a(1), &a(2), U256::from_u64(11)),
            Err(TransferError::InsufficientBalance)
        );
        assert_eq!(j.balance(&a(1)), U256::from_u64(10));
    }

    #[test]
    fn touched_ghosts_are_not_created_and_lose_their_slots() {
        let mut st = EvmStateAdapter::new();
        st.sstore(a(7), U256::ONE.to_be_bytes(), U256::from_u64(3).to_be_bytes());
        let mut j = Journal::new(&st);
        j.balance(&a(6));
        j.touch(&a(7));
        let (changes, _) = j.finish();
        assert_eq!(changes.accounts.len(), 1, "an account that is only read does not change");
        st.commit(changes).unwrap();
        assert!(st.account(&a(7)).is_none());
        assert_eq!(st.storage_peek(&a(7), &U256::ONE.to_be_bytes()), [0; 32]);
        assert_eq!(st.lt_hashes(), EvmStateAdapter::new().lt_hashes());
    }

    #[test]
    fn sstore_tracks_original_across_writes() {
        let mut st = funded(a(1), 0);
        st.sstore(a(1), U256::ONE.to_be_bytes(), U256::from_u64(3).to_be_bytes());
        let mut j = Journal::new(&st);
        let op = j.sstore(&a(1), &U256::ONE, U256::from_u64(4));
        assert_eq!((op.original, op.present, op.was_cold), (U256::from_u64(3), U256::from_u64(3), true));
        let op = j.sstore(&a(1), &U256::ONE, U256::from_u64(5));
        assert_eq!((op.original, op.present, op.was_cold), (U256::from_u64(3), U256::from_u64(4), false));
        // Writing the original back yields no net change.
        j.sstore(&a(1), &U256::ONE, U256::from_u64(3));
        let (changes, _) = j.finish();
        assert!(changes.accounts.is_empty());
    }

    #[test]
    fn created_account_clears_storage_and_selfdestruct_deletes_it() {
        let mut st = funded(a(1), 50);
        st.sstore(a(1), U256::ONE.to_be_bytes(), U256::from_u64(3).to_be_bytes());
        let mut j = Journal::new(&st);
        j.create_account(&a(1));
        assert_eq!(j.sload(&a(1), &U256::ONE), U256::ZERO);
        let moved = j.selfdestruct(&a(1), &a(2));
        assert_eq!(moved, U256::from_u64(50));
        let (changes, _) = j.finish();
        let gone = changes.accounts.iter().find(|c| c.address == a(1)).unwrap();
        assert!(gone.info.is_none() && gone.clear_storage);
        let ben = changes.accounts.iter().find(|c| c.address == a(2)).unwrap();
        assert_eq!(ben.info.as_ref().unwrap().balance, U256::from_u64(50));
    }

    #[test]
    fn selfdestruct_of_preexisting_account_only_moves_balance() {
        let mut st = funded(a(1), 50);
        st.set_account(
            a(1),
            crate::fork_state::EvmAccountRecord { nonce: 3, balance: 50, code_hash: [0; 32] },
        );
        let mut j = Journal::new(&st);
        j.selfdestruct(&a(1), &a(2));
        let (changes, _) = j.finish();
        let src = changes.accounts.iter().find(|c| c.address == a(1)).unwrap();
        // Only the balance moves; the account (nonce 3) survives.
        let info = src.info.as_ref().unwrap();
        assert_eq!((info.balance, info.nonce), (U256::ZERO, 3));
        assert!(!src.clear_storage);
    }
}
