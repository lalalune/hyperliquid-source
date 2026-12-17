//! Complete journaled SSTORE path of node #115, including cold loads, the
//! database adapters behind them and the undo of the journal entries it writes.
//!
//! Two native monomorphizations share the handler, store and loader logic and
//! differ only in the database reached on a storage miss:
//!
//! * eth_call driver `0x2962aa0` -> opcode table `0x6441210` -> handler
//!   `0x2994990` -> host store `0x2977910` -> loader `0x4e33680` (relocation
//!   `0x64e6d90`) -> cache database `0x5441fe0` ([`CacheDb`]) -> state reads
//!   `0x43c8f80` / `0x43c89a0` ([`state_basic`], [`state_storage`]).
//! * driver `0x29a1290` -> opcode table `0x6441f00` -> handler `0x2994490` ->
//!   host store `0x2977cd0` -> loader `0x433bcf0` (relocation `0x64e6d98`),
//!   which inlines the same folding state read ([`StateDb`]).
//!
//! The SLOAD handlers in slot `0x54` of the same tables, `0x2993ff0` and
//! `0x2993bd0` ([`sload`]), call the same two loaders.
//!
//! Journal undo follows the per-entry dispatcher `0x5be3400` (jump table
//! `0x942248`, tags 2, 8 and 9) reached from the checkpoint revert `0x29710e0`.
//! The twin handlers and the twin stores are instruction-identical apart from
//! the store and loader they call. Names are inferred roles; the evidence
//! packet `research/work-items/RE-011-node115-sstore-journaled-db` lists the
//! bytes. No captured code is executed.
#![forbid(unsafe_code)]
use std::collections::{BTreeMap, BTreeSet};

pub type Address = [u8; 20];
/// Native little-limb-order u256 (the projection used by `node115-sstore-warm`).
pub type Word = [u64; 4];
const ZERO: Word = [0; 4];

/// `keccak256("")`, the 32-byte literal at `0x4585a0` that `0x5be5c20` stores
/// as the code hash of a not-existing cache account.
pub const KECCAK_EMPTY: [u8; 32] = [
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0,
    0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
];

/// The result arms of the state reads `0x3d48970` (account) and `0x3d48700`
/// (storage): tag 0 absent, tag 1 found and tag 2 error, whose error payload
/// the adapters drop.
///
/// Raw tags above 2 are outside this projection. For them the compiled
/// predicates disagree: `0x43c89a0` and the inline read of `0x433bcf0` treat a
/// nonzero account tag as found and an odd storage tag as found, while
/// `0x43c8f80` treats every account tag except 1 and 2 as absent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Read<T> {
    Absent,
    Found(T),
    Failed,
}

/// The two 32-byte words and the u64 that `0x43c8f80` copies; the field names
/// are inferred and the following code fields are written as zero.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccountInfo {
    pub balance: Word,
    pub code_hash: [u8; 32],
    pub nonce: u64,
}

impl AccountInfo {
    /// Account written by `0x5be5c20` when `0x43c8f80` finds no account.
    pub fn not_existing() -> Self {
        Self {
            balance: ZERO,
            code_hash: KECCAK_EMPTY,
            nonce: 0,
        }
    }
}

/// Raw HyperEVM state reads (`0x3d48970`, and `0x3d48700` with the storage
/// descriptor at database `+0x1230`). Their key and value encodings belong to
/// the storage-read packet and are outside this module.
pub trait StateReader {
    fn read_account(&mut self, address: &Address) -> Read<AccountInfo>;
    fn read_storage(&mut self, address: &Address, key: &Word) -> Read<Word>;
}

/// `0x43c89a0` (relocation `0x64e7060`), also inlined in `0x433bcf0`: an
/// account error or absence yields zero without a storage read; a storage
/// error or absence yields zero. Errors are destroyed, never returned.
pub fn state_storage<R: StateReader + ?Sized>(
    reader: &mut R,
    address: &Address,
    key: &Word,
) -> Word {
    match reader.read_account(address) {
        Read::Found(_) => match reader.read_storage(address, key) {
            Read::Found(value) => value,
            Read::Absent | Read::Failed => ZERO,
        },
        Read::Absent | Read::Failed => ZERO,
    }
}

/// `0x43c8f80` (relocation `0x64e6460`): an account error is folded into `None`.
pub fn state_basic<R: StateReader + ?Sized>(
    reader: &mut R,
    address: &Address,
) -> Option<AccountInfo> {
    match reader.read_account(address) {
        Read::Found(info) => Some(info),
        Read::Absent | Read::Failed => None,
    }
}

/// The value source a loader calls on a storage miss. Both native sources are
/// infallible: database errors are already folded into zero.
pub trait StorageDatabase {
    fn storage(&mut self, address: &Address, key: &Word) -> Word;
}

/// The direct folding state database inlined by loader `0x433bcf0`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct StateDb<R>(pub R);

impl<R: StateReader> StorageDatabase for StateDb<R> {
    fn storage(&mut self, address: &Address, key: &Word) -> Word {
        state_storage(&mut self.0, address, key)
    }
}

/// Cache-account state byte at cache account `+0x80`. `0x5be5c20` writes 0 and
/// `0x5be5980` writes 3; `0x5441fe0` tests only bit 0 (labels are inferred).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum CacheAccountState {
    NotExisting = 0,
    Touched = 1,
    StorageCleared = 2,
    Loaded = 3,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CacheAccount {
    pub info: AccountInfo,
    pub state: CacheAccountState,
    pub storage: BTreeMap<Word, Word>,
}

/// The eth_call cache database whose storage read is `0x5441fe0`: an account
/// map at `+0x18` (0xa0-byte buckets) over a state reader at `+0x90`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CacheDb<R> {
    pub accounts: BTreeMap<Address, CacheAccount>,
    pub reader: R,
}

impl<R: StateReader> StorageDatabase for CacheDb<R> {
    fn storage(&mut self, address: &Address, key: &Word) -> Word {
        if let Some(account) = self.accounts.get_mut(address) {
            if let Some(value) = account.storage.get(key) {
                return *value;
            }
            // Bit 0 clear (states 0 and 2): zero, no read and no insertion.
            if account.state as u8 & 1 == 0 {
                return ZERO;
            }
            let value = state_storage(&mut self.reader, address, key);
            account.storage.insert(*key, value);
            return value;
        }
        let (account, value) = match state_basic(&mut self.reader, address) {
            Some(info) => {
                let value = state_storage(&mut self.reader, address, key);
                let account = CacheAccount {
                    info,
                    state: CacheAccountState::Loaded,
                    storage: BTreeMap::from([(*key, value)]),
                };
                (account, value)
            }
            None => {
                let account = CacheAccount {
                    info: AccountInfo::not_existing(),
                    state: CacheAccountState::NotExisting,
                    storage: BTreeMap::new(),
                };
                (account, ZERO)
            }
        };
        self.accounts.insert(*address, account);
        value
    }
}

/// A storage slot: bucket `+0x20` original, `+0x40` present, `+0x60` transaction
/// id, `+0x64` cold byte (nonzero is cold).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Slot {
    pub original: Word,
    pub present: Word,
    pub transaction_id: u32,
    pub cold: u8,
}

/// Journaled account: status byte `+0x8c` (bit 0x01 created, 0x04 touched) and
/// its storage table.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Account {
    pub status: u8,
    pub storage: BTreeMap<Word, Slot>,
}

/// Journal entries written on this path (0x58-byte native records).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Entry {
    AccountTouched {
        address: Address,
    },
    StorageChanged {
        address: Address,
        key: Word,
        had_value: Word,
    },
    StorageWarmed {
        address: Address,
        key: Word,
    },
}

impl Entry {
    pub fn tag(&self) -> u8 {
        match self {
            Entry::AccountTouched { .. } => 2,
            Entry::StorageChanged { .. } => 8,
            Entry::StorageWarmed { .. } => 9,
        }
    }
}

/// Access-list warm set at host `+0x2e0`: address to warm storage keys.
pub type AccessList = BTreeMap<Address, BTreeSet<Word>>;

/// The host fields this path reads or writes. The journaled state starts at
/// host `+0x270`: journal `+0x288`, account map `+0x338`, transaction id `+0x390`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Host {
    pub accounts: BTreeMap<Address, Account>,
    pub journal: Vec<Entry>,
    pub access_list: AccessList,
    pub transaction_id: u32,
    /// Host byte `+0x265`.
    pub reserve_enabled: bool,
}

/// Loader return byte `dl`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Load {
    Warm = 0,
    Cold = 1,
    Skipped = 2,
}

/// The loader argument block {account, journal, access list, database,
/// transaction id, address}.
pub struct LoadArgs<'a, D: ?Sized> {
    pub account: &'a mut Account,
    pub journal: &'a mut Vec<Entry>,
    pub access_list: &'a AccessList,
    pub database: &'a mut D,
    pub transaction_id: u32,
    pub address: Address,
}

fn listed(access_list: &AccessList, address: &Address, key: &Word) -> bool {
    access_list
        .get(address)
        .is_some_and(|keys| keys.contains(key))
}

/// Loaders `0x4e33680` / `0x433bcf0`: warm fast path, access-list check, skip,
/// original refresh, created-account zero, database read and journal tag 9.
pub fn load<D: StorageDatabase + ?Sized>(args: LoadArgs<'_, D>, key: &Word, skip: bool) -> Load {
    let LoadArgs {
        account,
        journal,
        access_list,
        database,
        transaction_id,
        address,
    } = args;
    let created = account.status & 1 != 0;
    let cold = match account.storage.get_mut(key) {
        Some(slot) => {
            if slot.transaction_id == transaction_id && slot.cold == 0 {
                return Load::Warm;
            }
            let cold = !listed(access_list, &address, key);
            if cold && skip {
                return Load::Skipped;
            }
            // Every slow-path hit refreshes the original value.
            slot.original = slot.present;
            slot.transaction_id = transaction_id;
            slot.cold = 0;
            cold
        }
        None => {
            let cold = !listed(access_list, &address, key);
            if cold && skip {
                return Load::Skipped;
            }
            let value = if created {
                ZERO
            } else {
                database.storage(&address, key)
            };
            account.storage.insert(
                *key,
                Slot {
                    original: value,
                    present: value,
                    transaction_id,
                    cold: 0,
                },
            );
            cold
        }
    };
    if cold {
        journal.push(Entry::StorageWarmed { address, key: *key });
        Load::Cold
    } else {
        Load::Warm
    }
}

/// The 0x61-byte host store result: original, present before the store, new
/// value and cold flag, or failure (`+0x60` = 2). `kind_bit` is bit 0 of the
/// failed block's first byte; both native stores write it as 0.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StoreResult {
    Failed {
        kind_bit: bool,
    },
    Stored {
        original: Word,
        present: Word,
        new: Word,
        cold: bool,
    },
}

/// Host stores `0x2977910` / `0x2977cd0`. A missing account fails without any
/// write. Otherwise the account is touched (tag 2, once) before the load, a
/// skipped cold load fails after that touch, and a changed value is written
/// with tag 8 carrying the previous present value.
pub fn store<D: StorageDatabase + ?Sized>(
    host: &mut Host,
    database: &mut D,
    address: &Address,
    key: &Word,
    new: &Word,
    skip: bool,
) -> StoreResult {
    let Host {
        accounts,
        journal,
        access_list,
        transaction_id,
        ..
    } = host;
    let Some(account) = accounts.get_mut(address) else {
        return StoreResult::Failed { kind_bit: false };
    };
    if account.status & 4 == 0 {
        account.status |= 4;
        journal.push(Entry::AccountTouched { address: *address });
    }
    let loaded = load(
        LoadArgs {
            account: &mut *account,
            journal: &mut *journal,
            access_list,
            database,
            transaction_id: *transaction_id,
            address: *address,
        },
        key,
        skip,
    );
    if loaded == Load::Skipped {
        return StoreResult::Failed { kind_bit: false };
    }
    let slot = account
        .storage
        .get_mut(key)
        .expect("a non-skipped load leaves the slot resident");
    let (original, present) = (slot.original, slot.present);
    if present != *new {
        slot.present = *new;
        journal.push(Entry::StorageChanged {
            address: *address,
            key: *key,
            had_value: present,
        });
    }
    StoreResult::Stored {
        original,
        present,
        new: *new,
        cold: loaded == Load::Cold,
    }
}

/// Gas-parameter table fields at host `+0x250` read by this path (field
/// offsets, not fork names).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GasTable {
    pub fixed: u64,           // +0x98
    pub set: u64,             // +0xa0
    pub reset: u64,           // +0xa8
    pub clear_refund: i64,    // +0xb0
    pub sentry: u64,          // +0xc0
    pub cold_gate: u64,       // +0xc8
    pub cold_surcharge: u64,  // +0xd0
    pub restore_zero: i64,    // +0x138
    pub restore_nonzero: i64, // +0x140
    pub host_reserve: u64,    // +0x150
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Interpreter {
    /// Interpreter `+0x78`, passed to the store.
    pub address: Address,
    /// Top word is the key, followed by the new value.
    pub stack: Vec<Word>,
    pub is_static: bool,
    pub spec: u8,
    pub gas_remaining: u64,
    pub reserve: u64,
    pub host_spent: i64,
    pub refund: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Status {
    Success = 0,
    OutOfGas = 0x20,
    Sentry = 0x25,
    Static = 0x28,
    StackUnderflow = 0x2c,
    /// Before spec 7: a failed SSTORE store, or an SLOAD with no account entry
    /// or a skipped load.
    StoreFailed = 0x36,
}

/// Native overflow panics, as owned categories (not panic strings or unwinding).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fault {
    CostOverflow,
    RefundNegation,
    RefundDeltaAddition,
    RefundAccumulation,
}

/// `0x299f910`: before spec 6 the set/reset price ignores the cold flag; from
/// spec 6 a cold surcharge plus set/reset for a clean change.
fn cost(
    p: &GasTable,
    modern: bool,
    original: &Word,
    present: &Word,
    new: &Word,
    cold: bool,
) -> Result<u64, Fault> {
    if !modern {
        return Ok(if *present == ZERO && *new != ZERO {
            p.set
        } else {
            p.reset
        });
    }
    let base = if cold { p.cold_surcharge } else { 0 };
    if new == present || original != present {
        return Ok(base);
    }
    let price = if *original == ZERO { p.set } else { p.reset };
    base.checked_add(price).ok_or(Fault::CostOverflow)
}

/// `0x299f680`.
fn refund_delta(
    p: &GasTable,
    modern: bool,
    original: &Word,
    present: &Word,
    new: &Word,
) -> Result<i64, Fault> {
    if !modern {
        return Ok(if *present != ZERO && *new == ZERO {
            p.clear_refund
        } else {
            0
        });
    }
    if new == present {
        return Ok(0);
    }
    if original == present && *new == ZERO {
        return Ok(p.clear_refund);
    }
    let mut delta = 0i64;
    if *original != ZERO {
        if *present == ZERO {
            delta = p.clear_refund.checked_neg().ok_or(Fault::RefundNegation)?;
        } else if *new == ZERO {
            delta = p.clear_refund;
        }
    }
    if original == new {
        let restore = if *original == ZERO {
            p.restore_zero
        } else {
            p.restore_nonzero
        };
        delta = delta
            .checked_add(restore)
            .ok_or(Fault::RefundDeltaAddition)?;
    }
    Ok(delta)
}

/// SSTORE handlers `0x2994990` / `0x2994490` with the host store supplied as
/// `store(key, new, skip)`. Host writes made by the store are never undone
/// here: later gas, reserve and refund failures keep them.
pub fn execute_with<F>(
    i: &mut Interpreter,
    p: &GasTable,
    reserve_enabled: bool,
    store: F,
) -> Result<Status, Fault>
where
    F: FnOnce(&Word, &Word, bool) -> StoreResult,
{
    if i.is_static {
        return Ok(Status::Static);
    }
    if i.stack.len() < 2 {
        return Ok(Status::StackUnderflow);
    }
    let key = i.stack.pop().expect("checked two words");
    let value = i.stack.pop().expect("checked two words");
    if i.spec > 5 && i.gas_remaining <= p.sentry {
        return Ok(Status::Sentry);
    }
    let Some(after_fixed) = i.gas_remaining.checked_sub(p.fixed) else {
        return Ok(Status::OutOfGas);
    };
    i.gas_remaining = after_fixed;
    let skip = i.spec > 6 && i.gas_remaining < p.cold_gate;
    let (original, present, new, cold) = match store(&key, &value, skip) {
        StoreResult::Stored {
            original,
            present,
            new,
            cold,
        } => (original, present, new, cold),
        // From spec 7 a clear kind bit (what both native stores write) is out of gas.
        StoreResult::Failed { kind_bit } => {
            return Ok(if i.spec > 6 && !kind_bit {
                Status::OutOfGas
            } else {
                Status::StoreFailed
            });
        }
    };
    let modern = i.spec >= 6;
    let charge = cost(p, modern, &original, &present, &new, cold)?;
    let Some(after_cost) = i.gas_remaining.checked_sub(charge) else {
        return Ok(Status::OutOfGas);
    };
    i.gas_remaining = after_cost;
    if reserve_enabled && new != present {
        let amount = p.host_reserve;
        let mut reserve = i.reserve;
        let mut spent = i.host_spent;
        if original == present && original == ZERO {
            if reserve >= amount {
                reserve -= amount;
            } else {
                let Some(remaining) = i.gas_remaining.checked_sub(amount - reserve) else {
                    return Ok(Status::OutOfGas);
                };
                i.gas_remaining = remaining;
                reserve = 0;
            }
            spent = spent.saturating_add(amount as i64);
            i.reserve = reserve;
            i.host_spent = spent;
        }
        if original == new && original == ZERO && amount != 0 {
            i.host_spent = spent.saturating_sub(amount as i64);
            i.reserve = reserve.saturating_add(amount);
        }
    }
    let delta = refund_delta(p, modern, &original, &present, &new)?;
    i.refund = i
        .refund
        .checked_add(delta)
        .ok_or(Fault::RefundAccumulation)?;
    Ok(Status::Success)
}

/// The complete SSTORE path: handler, host store, loader and database.
pub fn execute<D: StorageDatabase + ?Sized>(
    i: &mut Interpreter,
    host: &mut Host,
    database: &mut D,
    p: &GasTable,
) -> Result<Status, Fault> {
    let address = i.address;
    let reserve_enabled = host.reserve_enabled;
    execute_with(i, p, reserve_enabled, |key, new, skip| {
        store(host, database, &address, key, new, skip)
    })
}

/// SLOAD handlers `0x2993ff0` (table `0x6441210`, loader slot `0x64e6d90`) and
/// `0x2993bd0` (table `0x6441f00`, loader slot `0x64e6d98`), byte twins apart
/// from four RIP displacements. `load(key, skip)` is the host side: `None` when
/// the account map at host `+0x338` has no entry for the interpreter address,
/// else the loader byte and the slot's present value (`rax + 0x20`). The top
/// stack word is replaced in place and only on success. From spec 7 the skip
/// flag is `gas < +0xc8` and a cold load is charged `+0xc8`; before spec 7
/// nothing is charged here and failures are `0x36` instead of `0x20`.
pub fn sload_with<F>(i: &mut Interpreter, p: &GasTable, load: F) -> Status
where
    F: FnOnce(&Word, bool) -> Option<(Load, Word)>,
{
    let Some(&key) = i.stack.last() else {
        return Status::StackUnderflow;
    };
    let modern = i.spec > 6;
    let failed = if modern {
        Status::OutOfGas
    } else {
        Status::StoreFailed
    };
    let skip = modern && i.gas_remaining < p.cold_gate;
    let Some((loaded, value)) = load(&key, skip) else {
        return failed;
    };
    if loaded == Load::Skipped {
        return failed;
    }
    if modern && loaded == Load::Cold {
        // Cannot fail with the native loaders (a cold slot below the price is
        // skipped), but the handler checks it.
        let Some(rest) = i.gas_remaining.checked_sub(p.cold_gate) else {
            return Status::OutOfGas;
        };
        i.gas_remaining = rest;
    }
    *i.stack.last_mut().expect("checked one word") = value;
    Status::Success
}

/// The complete SLOAD path: handler, account lookup, loader and database.
pub fn sload<D: StorageDatabase + ?Sized>(
    i: &mut Interpreter,
    host: &mut Host,
    database: &mut D,
    p: &GasTable,
) -> Status {
    let address = i.address;
    sload_with(i, p, |key, skip| {
        let Host {
            accounts,
            journal,
            access_list,
            transaction_id,
            ..
        } = host;
        let account = accounts.get_mut(&address)?;
        let loaded = load(
            LoadArgs {
                account: &mut *account,
                journal,
                access_list,
                database,
                transaction_id: *transaction_id,
                address,
            },
            key,
            skip,
        );
        let value = account.storage.get(key).map_or(ZERO, |slot| slot.present);
        Some((loaded, value))
    })
}

/// Address `0x...03`, exempt from touch undo when the flag is set.
pub const PRECOMPILE3: Address = {
    let mut a = [0u8; 20];
    a[19] = 3;
    a
};

/// Native panics of the undo arms (`entry.rs` lines 326, 395/398 and 408/411).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RevertFault {
    MissingAccount,
    MissingSlot,
}

/// Undo one entry like `0x5be3400` arms `0x5be358e` (tag 2), `0x5be3915`
/// (tag 8) and `0x5be3536` (tag 9). `flag` is the revert's `spec >= 3` byte.
pub fn revert_entry(
    accounts: &mut BTreeMap<Address, Account>,
    entry: &Entry,
    flag: bool,
) -> Result<(), RevertFault> {
    match entry {
        Entry::AccountTouched { address } => {
            if flag && *address == PRECOMPILE3 {
                return Ok(());
            }
            let account = accounts
                .get_mut(address)
                .ok_or(RevertFault::MissingAccount)?;
            account.status &= !4;
        }
        Entry::StorageChanged {
            address,
            key,
            had_value,
        } => {
            let account = accounts
                .get_mut(address)
                .ok_or(RevertFault::MissingAccount)?;
            let slot = account
                .storage
                .get_mut(key)
                .ok_or(RevertFault::MissingSlot)?;
            slot.present = *had_value;
        }
        Entry::StorageWarmed { address, key } => {
            let account = accounts
                .get_mut(address)
                .ok_or(RevertFault::MissingAccount)?;
            let slot = account
                .storage
                .get_mut(key)
                .ok_or(RevertFault::MissingSlot)?;
            slot.cold = 1;
        }
    }
    Ok(())
}

/// The journal part of checkpoint revert `0x29710e0`: the journal length is
/// set to the checkpoint before the loop (`0x2971159`), then the removed
/// entries are undone newest first with flag `spec >= 3` (`0x29711ab`).
/// Depth, logs and the watermark are outside this module. Where the native
/// arm panics, this returns the fault after the cut and the newer undos.
pub fn revert_to(host: &mut Host, checkpoint: usize, spec: u8) -> Result<(), RevertFault> {
    if checkpoint >= host.journal.len() {
        return Ok(());
    }
    let removed = host.journal.split_off(checkpoint);
    for entry in removed.iter().rev() {
        revert_entry(&mut host.accounts, entry, spec >= 3)?;
    }
    Ok(())
}
