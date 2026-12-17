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
//! Both drivers copy their table into a block that also holds one static price
//! per opcode, chosen by spec byte ([`static_gas`]), and their dispatch loops
//! (`0x22d9070`, and `0x29a3390` inline in the second driver) subtract that
//! price before calling the handler ([`step`], [`dispatch`],
//! [`dispatch_timed`], [`sload_step`], [`sstore_step`]).
//!
//! Journal undo follows the per-entry dispatcher `0x5be3400` (jump table
//! `0x942248`: tags 2, 8 and 9 of this path and the account tags 0, 1, 3, 4,
//! 5, 6, 7 and 11) reached from the checkpoint revert `0x29710e0`.
//! The twin handlers and the twin stores are instruction-identical apart from
//! the store and loader they call. Names are inferred roles; the evidence
//! packet `research/work-items/RE-011-node115-sstore-journaled-db` lists the
//! bytes. No captured code is executed.
#![forbid(unsafe_code)]
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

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
/// The projection is complete. The reads store only these tags: immediates at
/// `0x3d48a44`, `0x3d48a60`, `0x3d48a69`, `0x3d48a98`, `0x3d487e9` and
/// `0x3d487f2`, and at `0x3d487c3` the storage decoder's tag 0 or 1 plus one.
/// An error carries sub-tag 3 (backend message, `0x3d48a50`, `0x3d487d9`) or 4
/// (decode message, `0x3d48491`, `0x3d482cd`), so the adapters' boxed-drop arms
/// for sub-tag 2 are unreachable from these reads. `tests/state_reads.rs`
/// replays both reads and decoders executed over backend and codec results
/// outside those callees' own domains. The adapters' predicates differ only
/// on raw tags no read writes: `0x43c89a0` and `0x433bcf0` take a nonzero
/// account tag and an odd storage tag as found, `0x43c8f80` compares the full
/// word with 2 and then the low dword with 1. The code read `0x3d48830`
/// ([`CodeReader`]) projects onto the same arms from its own tags 3, 4 and 5.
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

/// Raw HyperEVM code read `0x3d48830`, with the code reader at state database
/// `+0x928` (between the account reader `+0x20` and the storage reader
/// `+0x1230`), keyed by code hash.
///
/// Its native result is not laid out like the account and storage reads'. The
/// database error is stored inline: tag 3 (backend message, `0x3d488fa`) and
/// tag 4 (decode message, decoder `0x3d4862d`) are the error sub-tags of the
/// other two reads, and success is tag 5 with the code in word `+8`
/// (`0x3d488ec`), null for an absent value (`0x3d48913`). No other tag is
/// stored, so [`Read::Found`] is a non-null tag 5, [`Read::Absent`] a null
/// tag 5 (also a decoded null object) and [`Read::Failed`] tags 3 and 4.
pub trait CodeReader {
    fn read_code(&mut self, code_hash: &[u8; 32]) -> Read<Arc<Vec<u8>>>;
}

/// `0x43c8ec0` (relocation `0x64e6458`): found code is returned as read, without
/// a count change; absent code or an error yields a new reference to the
/// default code, the static at `0x64fdfc0` (GOT `0x64e6c78`, whose initializer
/// `0x435059c` runs here only when its state dword is nonzero). Errors are
/// destroyed, never returned.
pub fn code_by_hash<R: CodeReader + ?Sized>(
    reader: &mut R,
    code_hash: &[u8; 32],
    default: impl FnOnce() -> Arc<Vec<u8>>,
) -> Arc<Vec<u8>> {
    match reader.read_code(code_hash) {
        Read::Found(code) => code,
        Read::Absent | Read::Failed => default(),
    }
}

/// Twin code-object preparations `0x433c5d0` / `0x433c700` (database
/// `[rsi] + 0x928`): an account with code keeps it. Otherwise the code field
/// becomes the default code for the hash [`KECCAK_EMPTY`] (compared at
/// `0x433c617` / `0x433c747`, without a read) and [`code_by_hash`] (inlined)
/// for any other hash.
pub fn prepare_code<R: CodeReader + ?Sized>(
    account: &mut Account,
    reader: &mut R,
    default: impl FnOnce() -> Arc<Vec<u8>>,
) {
    if account.code.is_some() {
        return;
    }
    account.code = Some(if account.code_hash == KECCAK_EMPTY {
        default()
    } else {
        code_by_hash(reader, &account.code_hash, default)
    });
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

/// Journaled account, the value half of a 0xa8-byte map bucket (bucket
/// `+0x18`): storage table `+0x00`, balance `+0x28` (little-endian limbs),
/// code hash `+0x48`, nonce `+0x68`, code `+0x70` and status byte `+0x8c`. Status
/// bits written by the undo arms: 0x04 (touched, cleared by tag 2), 0x10 (set by
/// tag 0), 0x02 and 0x40 (cleared by tag 1), 0x80 and 0x01 (cleared by tag 7);
/// the bit names are inferred.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Account {
    pub status: u8,
    pub storage: BTreeMap<Word, Slot>,
    pub balance: Word,
    pub nonce: u64,
    pub code_hash: [u8; 32],
    /// A counted reference, null when absent; only its presence and count are
    /// modeled. Releasing the last reference calls `0x5bde820` (GOT
    /// `0x64e4fa8`) natively.
    pub code: Option<Arc<Vec<u8>>>,
}

/// Journal entries (0x58-byte native records, tag byte `+0x00`; jump table
/// `0x942248` of `0x5be3400`). The SSTORE path writes tags 2, 8 and 9. Tag 10
/// (transient storage) is outside this module. Variant names are inferred;
/// record offsets are given per variant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Entry {
    /// Tag 0, address `+0x01`.
    AccountWarmed {
        address: Address,
    },
    /// Tag 1: mode byte `+0x01`, address `+0x02`, target `+0x16`, amount `+0x30`.
    AccountDestroyed {
        mode: u8,
        address: Address,
        target: Address,
        had_balance: Word,
    },
    AccountTouched {
        address: Address,
    },
    /// Tag 3: address `+0x01`, previous balance `+0x18`.
    BalanceChange {
        address: Address,
        old_balance: Word,
    },
    /// Tag 4: from `+0x01`, to `+0x15`, amount `+0x30`.
    BalanceTransfer {
        from: Address,
        to: Address,
        balance: Word,
    },
    /// Tag 5: address `+0x01`, previous nonce `+0x18`.
    NonceChange {
        address: Address,
        previous_nonce: u64,
    },
    /// Tag 6, address `+0x01`.
    NonceBump {
        address: Address,
    },
    /// Tag 7: address `+0x01`, flag byte `+0x15` (a bool).
    AccountCreated {
        address: Address,
        globally: bool,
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
    /// Tag 11, address `+0x01`.
    CodeChange {
        address: Address,
    },
    /// Tag 12 stops checkpoint traversal before the dispatcher is called.
    ReplayStop,
}

impl Entry {
    pub fn tag(&self) -> u8 {
        match self {
            Entry::AccountWarmed { .. } => 0,
            Entry::AccountDestroyed { .. } => 1,
            Entry::AccountTouched { .. } => 2,
            Entry::BalanceChange { .. } => 3,
            Entry::BalanceTransfer { .. } => 4,
            Entry::NonceChange { .. } => 5,
            Entry::NonceBump { .. } => 6,
            Entry::AccountCreated { .. } => 7,
            Entry::StorageChanged { .. } => 8,
            Entry::StorageWarmed { .. } => 9,
            Entry::CodeChange { .. } => 11,
            Entry::ReplayStop => 12,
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

/// Raw out-of-gas status byte.
pub const OUT_OF_GAS: u8 = 0x20;

/// Static prices that both drivers write at instruction-table `+0x800` (one
/// u16 per opcode, after the 256 handler pointers) for spec bytes from 7 up:
/// rodata runs `0x601a48` (opcodes 0x00..=0x30), `0x601aac` (0x32..=0x39),
/// `0x601ac8` (0x40..=0x4f) and `0x601af2` (0x55..=0xf0) and the builder
/// immediates. [`static_gas`] overrides the ten spec-dependent opcodes.
const STATIC_GAS: [u16; 256] = [
    0, 3, 5, 3, 5, 5, 5, 5, 8, 8, 10, 5, 0, 0, 0, 0, // 0x00
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 5, 0, // 0x10
    30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0x20
    2, 100, 2, 2, 2, 3, 2, 3, 2, 3, 2, 100, 100, 2, 3, 100, // 0x30
    20, 2, 2, 2, 2, 2, 2, 5, 2, 3, 2, 2, 0, 0, 0, 0, // 0x40
    2, 3, 3, 3, 100, 0, 8, 10, 2, 2, 2, 1, 100, 100, 3, 2, // 0x50
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, // 0x60
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, // 0x70
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, // 0x80
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, // 0x90
    375, 375, 375, 375, 375, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0xa0
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0xb0
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0xc0
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0xd0
    0, 0, 0, 0, 0, 0, 3, 3, 3, 0, 0, 0, 0, 0, 0, 0, // 0xe0
    0, 100, 100, 0, 100, 0, 0, 0, 0, 0, 100, 0, 0, 0, 0, 5000, // 0xf0
];

/// Static price of `opcode` charged by the dispatch loop before its handler
/// runs. The table builders (driver A `0x2962aa0` at `0x2962f18`, driver B
/// `0x29a1290` at `0x29a14a1`) pick four price sets from the driver's spec
/// byte (below 2, 2..=5, 6, from 7); `spec` is that byte, which driver A's
/// frame initializer `0x29837a0` copies into interpreter `+0x1a9`. SLOAD
/// (0x54) costs 50, 200, 800 or 100 here and SSTORE (0x55) 0: its whole
/// price is charged by its handler.
pub fn static_gas(spec: u8, opcode: u8) -> u16 {
    let set = match spec {
        0 | 1 => 0,
        2..=5 => 1,
        6 => 2,
        _ => 3,
    };
    match opcode {
        0x31 => [20, 400, 700, 100][set],
        0x3b | 0x3c => [20, 700, 700, 100][set],
        0x3f => [400, 400, 700, 100][set],
        0x54 => [50, 200, 800, 100][set],
        0xf1 | 0xf2 | 0xf4 | 0xfa => [40, 700, 700, 100][set],
        0xff => [0, 5000, 5000, 5000][set],
        _ => STATIC_GAS[usize::from(opcode)],
    }
}

/// Halt routine `0x432cd90` (GOT `0x64e4e40`), which both loops call with a
/// nonzero status when no action is pending (`+0x110` is 0x38): out of gas
/// (0x20) also sets the gas word `+0x188` to zero before the gas block is
/// copied into the frame result.
pub fn halt(i: &mut Interpreter, status: u8) -> u8 {
    if status == OUT_OF_GAS {
        i.gas_remaining = 0;
    }
    status
}

/// One dispatch iteration for a fetched opcode (loop A `0x22d90e9..0x22d9106`,
/// loop B `0x29a33a4..0x29a33bf`): the static price is subtracted from the gas
/// word before the handler is called; a borrow halts with 0x20 without calling
/// it (the native `sub` stores the wrapped word, which the halt then zeroes).
/// A nonzero handler status halts; 0 continues. Handlers that set an action
/// themselves are outside this model.
pub fn step<H>(i: &mut Interpreter, opcode: u8, handler: H) -> u8
where
    H: FnOnce(&mut Interpreter) -> u8,
{
    let price = u64::from(static_gas(i.spec, opcode));
    let Some(rest) = i.gas_remaining.checked_sub(price) else {
        return halt(i, OUT_OF_GAS);
    };
    i.gas_remaining = rest;
    match handler(i) {
        0 => 0,
        status => halt(i, status),
    }
}

/// Dispatch loop B, inline in driver `0x29a1290` at `0x29a3390`: fetch the byte
/// at the pc, advance it, and [`step`] until a nonzero status. The native loop
/// has no bound check, so `code` must hold every opcode it reaches.
pub fn dispatch<H>(i: &mut Interpreter, code: &[u8], pc: &mut usize, mut handler: H) -> u8
where
    H: FnMut(&mut Interpreter, u8) -> u8,
{
    loop {
        let opcode = code[*pc];
        *pc += 1;
        let status = step(i, opcode, |i| handler(i, opcode));
        if status != 0 {
            return status;
        }
    }
}

/// Step counter `+0x18` and timeout flag `+0x20` of loop A's state block.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Timer {
    pub counter: u64,
    pub expired: bool,
}

/// Dispatch loop A `0x22d9070` (eth_call). Before every fetch the counter is
/// incremented; when its low ten bits are zero and the flag is clear, the
/// deadline is read first (`clock`, the `clock_gettime` path
/// `0x22d9147..0x22d9242`; that path is taken from the disassembly and is not
/// in the executed vectors). A set flag halts with 0x20 without a fetch. The
/// log hook `0x5adf700` that follows LOG0..LOG4 (opcodes 0xa0..=0xa4) and
/// handlers that clear the running flag `+0x149` are outside this model.
pub fn dispatch_timed<H, C>(
    i: &mut Interpreter,
    code: &[u8],
    pc: &mut usize,
    timer: &mut Timer,
    mut clock: C,
    mut handler: H,
) -> u8
where
    H: FnMut(&mut Interpreter, u8) -> u8,
    C: FnMut() -> bool,
{
    loop {
        if timer.counter & 0x3ff == 0 && !timer.expired {
            timer.expired = clock();
        }
        timer.counter = timer.counter.wrapping_add(1);
        if timer.expired {
            return halt(i, OUT_OF_GAS);
        }
        let opcode = code[*pc];
        *pc += 1;
        let status = step(i, opcode, |i| handler(i, opcode));
        if status != 0 {
            return status;
        }
    }
}

/// SLOAD as dispatched: static price for opcode 0x54, then [`sload`].
pub fn sload_step<D: StorageDatabase + ?Sized>(
    i: &mut Interpreter,
    host: &mut Host,
    database: &mut D,
    p: &GasTable,
) -> u8 {
    step(i, 0x54, |i| sload(i, host, database, p) as u8)
}

/// SSTORE as dispatched: static price for opcode 0x55 (always 0), then
/// [`execute`]. A native overflow panic is returned as the fault.
pub fn sstore_step<D: StorageDatabase + ?Sized>(
    i: &mut Interpreter,
    host: &mut Host,
    database: &mut D,
    p: &GasTable,
) -> Result<u8, Fault> {
    let mut fault = None;
    let status = step(i, 0x55, |i| match execute(i, host, database, p) {
        Ok(status) => status as u8,
        Err(f) => {
            fault = Some(f);
            0
        }
    });
    fault.map_or(Ok(status), Err)
}

/// Address `0x...03`, exempt from touch undo when the flag is set.
pub const PRECOMPILE3: Address = {
    let mut a = [0u8; 20];
    a[19] = 3;
    a
};

/// Native panics of the undo arms (`entry.rs` Locations): the account looked up
/// first (or only), the second account of tags 1 and 4, or the storage slot of
/// tags 8 and 9.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RevertFault {
    MissingAccount,
    MissingTarget,
    MissingSlot,
}

/// 256-bit wrapping add or subtract over little-endian limbs (`add`/`adc` and
/// `sub`/`sbb` chains whose final carry is discarded).
fn wrapping(a: &Word, b: &Word, subtract: bool) -> Word {
    let mut out = ZERO;
    let mut carry = false;
    for k in 0..4 {
        let (x, c1) = if subtract {
            a[k].overflowing_sub(b[k])
        } else {
            a[k].overflowing_add(b[k])
        };
        let (y, c2) = if subtract {
            x.overflowing_sub(u64::from(carry))
        } else {
            x.overflowing_add(u64::from(carry))
        };
        out[k] = y;
        carry = c1 || c2;
    }
    out
}

/// Undo one entry like the arms of `0x5be3400` (jump table `0x942248`):
/// tag 0 `0x5be3427`, 1 `0x5be365e`, 2 `0x5be358e`, 3 `0x5be35dc`, 4 `0x5be34be`,
/// 5 `0x5be36bf`, 6 `0x5be36f1`, 7 `0x5be361d`, 8 `0x5be3915`, 9 `0x5be3536` and
/// 11 `0x5be3458`. `flag` is the revert's `spec >= 3` byte (read by tag 2 only).
/// Every lookup of a missing account or slot panics natively; tags 1 and 4 have
/// already written the first account when the second lookup fails, and this
/// returns the fault with that write kept.
pub fn revert_entry(
    accounts: &mut BTreeMap<Address, Account>,
    entry: &Entry,
    flag: bool,
) -> Result<(), RevertFault> {
    fn first<'a>(
        accounts: &'a mut BTreeMap<Address, Account>,
        address: &Address,
    ) -> Result<&'a mut Account, RevertFault> {
        accounts.get_mut(address).ok_or(RevertFault::MissingAccount)
    }
    match entry {
        // A traversal marker has no standalone account effect.
        Entry::ReplayStop => return Ok(()),
        Entry::AccountWarmed { address } => first(accounts, address)?.status |= 0x10,
        Entry::AccountDestroyed {
            mode,
            address,
            target,
            had_balance,
        } => {
            let account = first(accounts, address)?;
            match mode {
                0 => account.status &= 0xbd,
                1 => account.status &= 0xbf,
                _ => {}
            }
            account.balance = wrapping(&account.balance, had_balance, false);
            // Only this arm skips the second lookup for one address (`0x5be39b9`).
            if target != address {
                let target = accounts.get_mut(target).ok_or(RevertFault::MissingTarget)?;
                target.balance = wrapping(&target.balance, had_balance, true);
            }
        }
        Entry::BalanceChange {
            address,
            old_balance,
        } => first(accounts, address)?.balance = *old_balance,
        Entry::BalanceTransfer { from, to, balance } => {
            let account = first(accounts, from)?;
            account.balance = wrapping(&account.balance, balance, false);
            let to = accounts.get_mut(to).ok_or(RevertFault::MissingTarget)?;
            to.balance = wrapping(&to.balance, balance, true);
        }
        Entry::NonceChange {
            address,
            previous_nonce,
        } => first(accounts, address)?.nonce = *previous_nonce,
        Entry::NonceBump { address } => {
            let account = first(accounts, address)?;
            account.nonce = account.nonce.saturating_sub(1);
        }
        Entry::AccountCreated { address, globally } => {
            let account = first(accounts, address)?;
            account.status &= !(0x80 | u8::from(*globally));
            account.nonce = 0;
        }
        Entry::CodeChange { address } => {
            let account = first(accounts, address)?;
            account.code_hash = KECCAK_EMPTY;
            account.code = None;
        }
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
/// See [revert_checkpoint] for depth, logs and the watermark. Where the native
/// arm panics, this returns the fault after the cut, the newer undos and any
/// first-account write of a failing tag 1 or 4 arm.
pub fn revert_to(host: &mut Host, checkpoint: usize, spec: u8) -> Result<(), RevertFault> {
    if checkpoint >= host.journal.len() {
        return Ok(());
    }
    let removed = host.journal.split_off(checkpoint);
    for entry in removed.iter().rev() {
        if matches!(entry, Entry::ReplayStop) {
            break;
        }
        revert_entry(&mut host.accounts, entry, spec >= 3)?;
    }
    Ok(())
}

/// Three words at +0, +8 and +0x10 of argument two to 0x29710e0.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Checkpoint {
    pub logs: usize,
    pub journal: usize,
    pub watermark: u64,
}

/// Non-journal state of the frame. Log contents and native drop glue are opaque.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FrameState<L> {
    pub logs: Vec<L>,
    pub depth: u64,
    pub watermark: u64,
}

/// Revert the frame even when the journal needs no undo. The three updates
/// precede the first call through 0x64e6d68 and survive a modeled undo fault.
pub fn revert_checkpoint<L>(
    host: &mut Host,
    frame: &mut FrameState<L>,
    checkpoint: Checkpoint,
    spec: u8,
) -> Result<(), RevertFault> {
    frame.depth = frame.depth.saturating_sub(1);
    frame.logs.truncate(checkpoint.logs);
    frame.watermark = frame.watermark.min(checkpoint.watermark);
    revert_to(host, checkpoint.journal, spec)
}
