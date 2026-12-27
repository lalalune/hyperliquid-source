//! Node #115 HyperEVM `revm` hardfork schedule, dual-block execution environment,
//! `EvmDb` 3-keyspace (`0x1a`/`0x1b`/`0x1c`) state adapter, and 21-address read
//! precompile dispatch boundary.
//!
//! Target ELF: `artifacts/node/115/hl-node`
//! SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
//!
//! Binary-backed anchors:
//! - `0x433dc40..0x433e79c` (`2,908 B`): dual-block gas limits (`3,000,000` / `30,000,000`),
//!   `revm::SpecId` hardfork table (`0x45a5af`: `"ParisCancunPragueOsakaAmsterdam"`),
//!   the `SpecId` byte of the context (`+0x148`, 11 = Cancun on every chain), Osaka EIP-7825 max tx gas cap
//!   `Some(0x1000000)` (`16,777,216` at `0x433e0e1..0x433e0ed`), and base-fee floor
//!   `100_000_000` wei (`0.1 gwei` at `0x433e599` / `0x433e5d0`).
//! - `0x38c2690..0x38c2a3e` (`942 B`): `EvmDb` loader reading `/lt_hashes.json` (`0x44f3cb`)
//!   and opening the 3 keyspace prefixes `0x1a` (`Ea` accounts), `0x1b` (`Ec` contracts),
//!   and `0x1c` (`Es` storage).
//! - `0x38bf120..0x38c044c` (`4,908 B`): `CoreWriter` v1 jump table `0x79e340` (`1..=17`,
//!   with action ID `14` targeting error exit `0x38c0323`).

use std::collections::{BTreeMap, BTreeSet};

use crate::db_adapter::KECCAK_EMPTY;
use crate::lt_hash::{EvmDbKeyspace, EvmLtHashes};
use crate::precompiles::{
    is_scaled_precompile_active, read_precompile_fixed_output_len, read_precompile_preflight_gas,
    read_precompile_total_gas, ReadPrecompileOutput, READ_PRECOMPILE_SUFFIXES,
};
use crate::system::{
    decode_integer_read, EvmBlockKind, IntegerReadInput, BIG_BLOCK_GAS_LIMIT,
    HYPER_EVM_SYSTEM_CONTRACTS, SMALL_BLOCK_GAS_LIMIT,
};

/// EIP-7825 Osaka per-transaction gas cap (`0x1000000` = `16,777,216` = `2^24`),
/// observed at `0x433e0e1..0x433e0ed` in node #115.
pub const OSAKA_TX_GAS_LIMIT_CAP: u64 = 0x0100_0000;

/// Minimum HyperEVM base fee floor (`100_000_000` wei = `0.1 gwei` = `0x5f5e100`),
/// observed at `0x433e599` and `0x433e5d0..0x433e5db`.
pub const MIN_BASE_FEE_WEI: u64 = 0x05f5_e100;

/// Dual-block fee state byte offsets observed at `0x433e583..0x433e58d`.
pub const SMALL_BLOCK_FEE_STATE_OFFSET: usize = 0x1ec8;
pub const BIG_BLOCK_FEE_STATE_OFFSET: usize = 0x2278;

/// `EvmDb` RocksDB keyspace selector bytes opened at `0x38c2842`, `0x38c2874`, `0x38c28a6`.
pub const EVM_DB_ACCOUNTS_SELECTOR: u8 = 0x1a;
pub const EVM_DB_CONTRACTS_SELECTOR: u8 = 0x1b;
pub const EVM_DB_STORAGE_SELECTOR: u8 = 0x1c;

/// Checkpoint lattice-hash filename opened at `0x38c2718` (`.rodata` `0x44f3cb`).
pub const LT_HASHES_FILENAME: &str = "/lt_hashes.json";

/// Concatenated hardfork names observed in `.rodata` at `0x45a5af..0x45a5ce`.
pub const HYPER_EVM_HARDFORK_NAMES: [&str; 5] = [
    "Paris",
    "Cancun",
    "Prague",
    "Osaka",
    "Amsterdam",
];

/// `CoreWriter` v1 jump table (`0x79e340`) target VAs for action IDs `1..=17`.
/// Action ID `14` targets the rejection/error exit `0x38c0323`.
pub const CORE_WRITER_JUMP_TABLE_TARGETS: [(u32, u64); 17] = [
    (1, 0x38bf533),
    (2, 0x38bfa48),
    (3, 0x38bf889),
    (4, 0x38bfcac),
    (5, 0x38bfcc8),
    (6, 0x38bf93f),
    (7, 0x38bfad7),
    (8, 0x38bfb17),
    (9, 0x38bfdb6),
    (10, 0x38bfd20),
    (11, 0x38bf6da),
    (12, 0x38bf9c8),
    (13, 0x38bf745),
    (14, 0x38c0323),
    (15, 0x38bf665),
    (16, 0x38bfb6d),
    (17, 0x38bfc35),
];

/// Forks of the interpreter, with the numbers of `revm::SpecId`. #115 stores the byte at `+0x148` of the
/// context that `0x433dc40` builds.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(u8)]
pub enum HyperEvmSpecId {
    Paris = 9,
    Cancun = 11,
    Prague = 12,
    Osaka = 13,
    Amsterdam = 14,
}

impl HyperEvmSpecId {
    /// The fork #115 runs. `0x433dc40` gives byte 11 for all four chains, both lanes and every tested
    /// block number and time, from 0 to the year 2096 (`RE-011-i3918-transaction-execution`).
    pub const NODE_115: Self = Self::Cancun;

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Paris => "Paris",
            Self::Cancun => "Cancun",
            Self::Prague => "Prague",
            Self::Osaka => "Osaka",
            Self::Amsterdam => "Amsterdam",
        }
    }

    /// Shanghai and Cancun rules.
    pub const fn has_cancun_features(self) -> bool {
        (self as u8) >= (Self::Cancun as u8)
    }

    /// `0x433e0e1..0x433e0ed`, reached when the chain has an "Osaka" entry whose time has come: Osaka+ EIP-7825 per-transaction gas cap `Some(16_777_216)`.
    pub const fn tx_gas_limit_cap(self) -> Option<u64> {
        if (self as u8) >= (Self::Osaka as u8) {
            Some(OSAKA_TX_GAS_LIMIT_CAP)
        } else {
            None
        }
    }
}

/// Exact base-fee floor clamp recovered from `0x433e5d0..0x433e5db`:
/// `cmp $0x5f5e101, %rax; mov $0x5f5e100, %ecx; cmovae %rax, %rcx`.
#[inline]
pub const fn clamp_base_fee_wei(raw_base_fee: u64) -> u64 {
    if raw_base_fee >= MIN_BASE_FEE_WEI + 1 {
        raw_base_fee
    } else {
        MIN_BASE_FEE_WEI
    }
}

/// Transaction admission error against a node #115 `HyperEvmBlockEnv`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TxAdmissionError {
    ZeroGasLimit,
    ExceedsBlockGasLimit { gas_limit: u64, block_gas_limit: u64 },
    ExceedsOsakaTxGasCap { gas_limit: u64, tx_gas_cap: u64 },
    GasPriceBelowBaseFee { max_fee_wei: u64, base_fee_wei: u64 },
}

/// Validated node #115 HyperEVM block execution environment (`0x433dc40..0x433e79c`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HyperEvmBlockEnv {
    pub block_number: u64,
    pub timestamp: u64,
    pub kind: EvmBlockKind,
    pub block_gas_limit: u64,
    pub base_fee_wei: u64,
    pub spec_id: HyperEvmSpecId,
    pub tx_gas_limit_cap: Option<u64>,
    pub scaled_precompiles_active: bool,
}

impl HyperEvmBlockEnv {
    pub fn build(
        block_number: u64,
        timestamp: u64,
        kind: EvmBlockKind,
        raw_base_fee_wei: u64,
        spec_id: HyperEvmSpecId,
        scaled_flag_tag: u32,
        scaled_counter: u64,
        scaled_threshold: u64,
    ) -> Self {
        let block_gas_limit = match kind {
            EvmBlockKind::Small => SMALL_BLOCK_GAS_LIMIT,
            EvmBlockKind::Big => BIG_BLOCK_GAS_LIMIT,
        };
        Self {
            block_number,
            timestamp,
            kind,
            block_gas_limit,
            base_fee_wei: clamp_base_fee_wei(raw_base_fee_wei),
            spec_id,
            tx_gas_limit_cap: spec_id.tx_gas_limit_cap(),
            scaled_precompiles_active: is_scaled_precompile_active(
                scaled_flag_tag,
                scaled_counter,
                scaled_threshold,
            )
            .unwrap_or(false),
        }
    }

    /// Admit a transaction's gas limit and max fee against node #115 block/fork bounds.
    pub fn admit_tx(&self, gas_limit: u64, max_fee_wei: u64) -> Result<(), TxAdmissionError> {
        if gas_limit == 0 {
            return Err(TxAdmissionError::ZeroGasLimit);
        }
        if let Some(cap) = self.tx_gas_limit_cap {
            if gas_limit > cap {
                return Err(TxAdmissionError::ExceedsOsakaTxGasCap {
                    gas_limit,
                    tx_gas_cap: cap,
                });
            }
        }
        if gas_limit > self.block_gas_limit {
            return Err(TxAdmissionError::ExceedsBlockGasLimit {
                gas_limit,
                block_gas_limit: self.block_gas_limit,
            });
        }
        if max_fee_wei < self.base_fee_wei {
            return Err(TxAdmissionError::GasPriceBelowBaseFee {
                max_fee_wei,
                base_fee_wei: self.base_fee_wei,
            });
        }
        Ok(())
    }
}

/// Account record persisted under `EvmDbKeyspace::Accounts` (`0x1a` / `"Ea"`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EvmAccountRecord {
    pub nonce: u64,
    pub balance: u128,
    pub code_hash: [u8; 32],
}

/// Snapshot of `EvmStateAdapter` used for transaction/subcall rollback boundaries.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvmStateCheckpoint {
    accounts: BTreeMap<[u8; 20], EvmAccountRecord>,
    contracts: BTreeMap<[u8; 32], Vec<u8>>,
    storage: BTreeMap<([u8; 20], [u8; 32]), [u8; 32]>,
    transient: BTreeMap<([u8; 20], [u8; 32]), [u8; 32]>,
    warm_slots: BTreeSet<([u8; 20], [u8; 32])>,
    block_hashes: BTreeMap<u64, [u8; 32]>,
    lt_hashes: EvmLtHashes,
}

/// The bytes of an account that its hash takes (`0x3c29090`): address, balance, nonce, code hash.
fn account_element(addr: &[u8; 20], rec: &EvmAccountRecord) -> [u8; 92] {
    let mut out = [0; 92];
    out[..20].copy_from_slice(addr);
    out[36..52].copy_from_slice(&rec.balance.to_be_bytes());
    out[52..60].copy_from_slice(&rec.nonce.to_be_bytes());
    out[60..].copy_from_slice(if rec.code_hash == [0; 32] { &KECCAK_EMPTY } else { &rec.code_hash });
    out
}

/// Those of a slot (`0x3c29370`): address, slot, value.
fn slot_element((addr, slot): &([u8; 20], [u8; 32]), value: &[u8; 32]) -> [u8; 84] {
    let mut out = [0; 84];
    out[..20].copy_from_slice(addr);
    out[20..52].copy_from_slice(slot);
    out[52..].copy_from_slice(value);
    out
}

/// Three-keyspace (`Ea`/`Ec`/`Es`) HyperEVM state adapter ready for `evm-rpc` and `hl-node`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct EvmStateAdapter {
    accounts: BTreeMap<[u8; 20], EvmAccountRecord>,
    contracts: BTreeMap<[u8; 32], Vec<u8>>,
    storage: BTreeMap<([u8; 20], [u8; 32]), [u8; 32]>,
    transient: BTreeMap<([u8; 20], [u8; 32]), [u8; 32]>,
    warm_slots: BTreeSet<([u8; 20], [u8; 32])>,
    block_hashes: BTreeMap<u64, [u8; 32]>,
    /// The hashes of all accounts, codes and slots, kept up to date by every change as `0x38c3240` does.
    lt_hashes: EvmLtHashes,
}

impl EvmStateAdapter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Install the 3 node #115 HyperEVM system contracts (`CoreWriter`, `HypeSystem`, `WHype`)
    /// with their authenticated code SHA-256 digests (`0x434bda0`).
    pub fn install_system_contract_markers(&mut self) {
        for spec in HYPER_EVM_SYSTEM_CONTRACTS {
            let mut code_hash = [0u8; 32];
            for (idx, chunk) in spec.bytecode_sha256_hex.as_bytes().chunks_exact(2).enumerate() {
                let hi = hex_nibble(chunk[0]).unwrap_or(0);
                let lo = hex_nibble(chunk[1]).unwrap_or(0);
                code_hash[idx] = (hi << 4) | lo;
            }
            self.set_account(spec.address, EvmAccountRecord { nonce: 0, balance: 0, code_hash });
        }
    }

    pub fn account(&self, addr: &[u8; 20]) -> Option<&EvmAccountRecord> {
        self.accounts.get(addr)
    }

    pub fn set_account(&mut self, addr: [u8; 20], rec: EvmAccountRecord) {
        let old = self.accounts.insert(addr, rec).map(|old| account_element(&addr, &old));
        let new = account_element(&addr, &rec);
        self.lt_hashes.accounts_hash.replace(old.as_ref().map(|old| &old[..]), Some(&new));
    }

    pub fn lt_hashes(&self) -> &EvmLtHashes {
        &self.lt_hashes
    }

    fn put_slot(&mut self, key: ([u8; 20], [u8; 32]), value: [u8; 32]) {
        let set = value != [0; 32];
        let old = if set { self.storage.insert(key, value) } else { self.storage.remove(&key) };
        let (old, new) = (old.map(|old| slot_element(&key, &old)), slot_element(&key, &value));
        self.lt_hashes.storage_hash.replace(old.as_ref().map(|old| &old[..]), set.then_some(&new[..]));
    }

    /// Accounts, code and nonzero storage in key order: the state that outlives
    /// a transaction.
    pub fn accounts(&self) -> impl Iterator<Item = (&[u8; 20], &EvmAccountRecord)> {
        self.accounts.iter()
    }

    pub fn contracts(&self) -> impl Iterator<Item = (&[u8; 32], &Vec<u8>)> {
        self.contracts.iter()
    }

    pub fn storage(&self) -> impl Iterator<Item = (&([u8; 20], [u8; 32]), &[u8; 32])> {
        self.storage.iter()
    }

    /// Add code without assigning it to an account.
    pub fn insert_code(&mut self, code_hash: [u8; 32], bytecode: Vec<u8>) {
        if !self.contracts.contains_key(&code_hash) {
            self.store_contract_code(code_hash, bytecode);
        }
    }

    /// The system installer can replace stale code under the expected key.
    /// Account commits check for an existing row first (0x38c2a40).
    pub(crate) fn store_contract_code(&mut self, code_hash: [u8; 32], bytecode: Vec<u8>) {
        let old = self.contracts.get(&code_hash);
        if old == Some(&bytecode) {
            return;
        }
        // 0x3c28a90 and 0x3c29210 use the key followed by the original bytes.
        let element = |code: &[u8]| [&code_hash[..], code].concat();
        let previous = old.map(|code| element(code));
        self.lt_hashes.contracts_hash.replace(previous.as_deref(), Some(&element(&bytecode)));
        self.contracts.insert(code_hash, bytecode);
    }

    pub fn code_by_hash(&self, code_hash: &[u8; 32]) -> Option<&[u8]> {
        self.contracts.get(code_hash).map(Vec::as_slice)
    }

    pub fn code_at(&self, addr: &[u8; 20]) -> Option<&[u8]> {
        let acct = self.accounts.get(addr)?;
        self.contracts.get(&acct.code_hash).map(Vec::as_slice)
    }

    pub fn set_contract(&mut self, addr: [u8; 20], code_hash: [u8; 32], bytecode: Vec<u8>) {
        self.insert_code(code_hash, bytecode);
        let account = self.accounts.get(&addr).copied().unwrap_or_default();
        self.set_account(addr, EvmAccountRecord { code_hash, ..account });
    }

    /// Read persistent storage slot, returning `(value, was_warm)`.
    pub fn sload(&mut self, addr: [u8; 20], slot: [u8; 32]) -> ([u8; 32], bool) {
        let key = (addr, slot);
        let was_warm = !self.warm_slots.insert(key);
        let val = self.storage.get(&key).copied().unwrap_or([0u8; 32]);
        (val, was_warm)
    }

    /// Pure read of persistent storage slot (for `eth_getStorageAt` without mutating warm set).
    pub fn storage_peek(&self, addr: &[u8; 20], slot: &[u8; 32]) -> [u8; 32] {
        self.storage.get(&(*addr, *slot)).copied().unwrap_or([0u8; 32])
    }

    /// Write persistent storage slot (zero value deletes entry from sparse storage map).
    pub fn sstore(&mut self, addr: [u8; 20], slot: [u8; 32], value: [u8; 32]) {
        let key = (addr, slot);
        self.warm_slots.insert(key);
        self.put_slot(key, value);
    }

    pub fn tload(&self, addr: &[u8; 20], slot: &[u8; 32]) -> [u8; 32] {
        self.transient
            .get(&(*addr, *slot))
            .copied()
            .unwrap_or([0u8; 32])
    }

    pub fn tstore(&mut self, addr: [u8; 20], slot: [u8; 32], value: [u8; 32]) {
        let key = (addr, slot);
        if value == [0u8; 32] {
            self.transient.remove(&key);
        } else {
            self.transient.insert(key, value);
        }
    }

    /// Clear transaction-scoped transient storage & warm slot set at tx boundary.
    pub fn end_transaction(&mut self) {
        self.transient.clear();
        self.warm_slots.clear();
    }

    pub fn checkpoint(&self) -> EvmStateCheckpoint {
        EvmStateCheckpoint {
            accounts: self.accounts.clone(),
            contracts: self.contracts.clone(),
            storage: self.storage.clone(),
            transient: self.transient.clone(),
            warm_slots: self.warm_slots.clone(),
            block_hashes: self.block_hashes.clone(),
            lt_hashes: self.lt_hashes.clone(),
        }
    }

    pub fn rollback(&mut self, cp: EvmStateCheckpoint) {
        self.accounts = cp.accounts;
        self.contracts = cp.contracts;
        self.storage = cp.storage;
        self.transient = cp.transient;
        self.warm_slots = cp.warm_slots;
        self.block_hashes = cp.block_hashes;
        self.lt_hashes = cp.lt_hashes;
    }

    /// Encode a canonical node #115 `EvmDb` key for any of the 3 keyspaces (`Ea`/`Ec`/`Es`).
    pub fn encode_db_key(keyspace: EvmDbKeyspace, suffix: &[u8]) -> Option<Vec<u8>> {
        if suffix.len() != keyspace.required_suffix_len() {
            return None;
        }
        let mut out = Vec::with_capacity(2 + suffix.len());
        out.extend_from_slice(keyspace.prefix());
        out.extend_from_slice(suffix);
        Some(out)
    }

    /// Encode an `Es` storage key (`"Es"` + 20-byte address + 32-byte reversed-limb slot).
    pub fn encode_storage_db_key(addr: &[u8; 20], slot_be: &[u8; 32]) -> [u8; 54] {
        let mut out = [0u8; 54];
        out[0..2].copy_from_slice(EvmDbKeyspace::Storage.prefix());
        out[2..22].copy_from_slice(addr);
        // Reversed 8-byte limb order matching node115-storage-key-builder
        for limb in 0..4 {
            let src_off = (3 - limb) * 8;
            let dst_off = 22 + limb * 8;
            out[dst_off..dst_off + 8].copy_from_slice(&slot_be[src_off..src_off + 8]);
        }
        out
    }

    /// Delete an account together with all of its storage slots.
    pub fn remove_account_and_storage(&mut self, addr: &[u8; 20]) {
        if let Some(old) = self.accounts.remove(addr) {
            self.lt_hashes.accounts_hash.replace(Some(&account_element(addr, &old)), None);
        }
        self.clear_account_storage(addr);
    }

    /// Delete every persistent storage slot of `addr`.
    pub fn clear_account_storage(&mut self, addr: &[u8; 20]) {
        let keys: Vec<_> = self
            .storage
            .range((*addr, [0u8; 32])..=(*addr, [0xffu8; 32]))
            .map(|(k, _)| *k)
            .collect();
        for k in keys {
            self.put_slot(k, [0; 32]);
        }
    }

    /// Record the hash of a completed block for `BLOCKHASH`. Kept are this block and the 256
    /// before it, as #115 does (`0x29a96b7`, split at the number less 256 by `0x29a9729`).
    pub fn record_block_hash(&mut self, number: u64, hash: [u8; 32]) {
        self.block_hashes.insert(number, hash);
        let newest = *self.block_hashes.keys().next_back().unwrap_or(&number);
        self.block_hashes
            .retain(|&n, _| newest.saturating_sub(n) <= crate::db_adapter::BLOCK_HASH_WINDOW);
    }

    /// Recorded hash of block `number`, or `None` when unknown or pruned.
    pub fn recorded_block_hash(&self, number: u64) -> Option<[u8; 32]> {
        self.block_hashes.get(&number).copied()
    }

    pub fn account_count(&self) -> usize {
        self.accounts.len()
    }

    pub fn contract_count(&self) -> usize {
        self.contracts.len()
    }

    pub fn storage_count(&self) -> usize {
        self.storage.len()
    }
}

/// Callback interface backing the 21 node #115 HyperEVM read precompiles (`0x0800..=0x0814`).
pub trait ReadPrecompileProvider {
    fn query_read_precompile(
        &self,
        suffix: u16,
        raw_input: &[u8],
        decoded_integer: Option<IntegerReadInput>,
    ) -> Result<Vec<u8>, String>;
}

/// Execute any of the 21 HyperEVM read precompiles (`0x0800..=0x0814`) with exact node #115
/// gas preflight (`input.len() <= 2000`, `1000 + 33 * in_len <= gas_limit`), integer ABI
/// validation (including inline position tuples), fixed-output-length verification, and phase-2 total gas
/// (`1000 + 33 * (in_len + out_len) <= gas_limit`).
pub fn dispatch_read_precompile(
    suffix: u16,
    input: &[u8],
    gas_limit: u64,
    provider: &(impl ReadPrecompileProvider + ?Sized),
) -> ReadPrecompileOutput {
    if !READ_PRECOMPILE_SUFFIXES.contains(&suffix) {
        return ReadPrecompileOutput::Error(format!("unknown read precompile 0x{suffix:04x}"));
    }
    let Some(preflight) = read_precompile_preflight_gas(input.len()) else {
        return ReadPrecompileOutput::OutOfGas;
    };
    if gas_limit < preflight {
        return ReadPrecompileOutput::OutOfGas;
    }
    // Inline tuple decoders run after input gas and before state access.
    use crate::address_reads::{decode_address, decode_margin_input};
    let valid = match suffix {
        0x0802 => crate::address_reads::decode_vault_input(input).is_some(),
        0x0803..=0x0805 | 0x0810 => decode_address(input).is_some(),
        0x080f => decode_margin_input(input).is_some(),
        _ => true,
    };
    if !valid {
        return ReadPrecompileOutput::Error("Invalid input".into());
    }
    let decoded_integer = match decode_integer_read(suffix, input) {
        Some(Ok(v)) => Some(v),
        // All fourteen integer callbacks collapse non-success decoder tags
        // to the same 13-byte error before consulting provider state.
        Some(Err(_)) => return ReadPrecompileOutput::Error("Invalid input".into()),
        None => None,
    };

    let bytes = match provider.query_read_precompile(suffix, input, decoded_integer) {
        Ok(b) => b,
        Err(msg) => return ReadPrecompileOutput::Error(msg),
    };

    if let Some(expected_len) = read_precompile_fixed_output_len(suffix) {
        if bytes.len() != expected_len {
            return ReadPrecompileOutput::UnexpectedError(format!(
                "read precompile 0x{suffix:04x} returned {} bytes, expected {expected_len}",
                bytes.len()
            ));
        }
    }

    let Some(total_gas) = read_precompile_total_gas(input.len(), bytes.len()) else {
        return ReadPrecompileOutput::OutOfGas;
    };
    if gas_limit < total_gas {
        return ReadPrecompileOutput::OutOfGas;
    }

    ReadPrecompileOutput::Ok {
        gas_used: total_gas,
        bytes,
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_block_hash_near_u64_max_retains_window_without_overflow() {
        let mut st = EvmStateAdapter::default();
        st.record_block_hash(u64::MAX - 257, [0x11; 32]);
        st.record_block_hash(u64::MAX - 256, [0x22; 32]);
        st.record_block_hash(u64::MAX, [0x33; 32]);

        assert_eq!(st.recorded_block_hash(u64::MAX - 257), None);
        assert_eq!(st.recorded_block_hash(u64::MAX - 256), Some([0x22; 32]));
        assert_eq!(st.recorded_block_hash(u64::MAX), Some([0x33; 32]));
    }

    #[test]
    fn rollback_restores_recorded_block_hashes() {
        let mut st = EvmStateAdapter::default();
        st.record_block_hash(10, [0xaa; 32]);
        let cp = st.checkpoint();
        // Recording a far newer block prunes block 10 from the window.
        st.record_block_hash(300, [0xbb; 32]);
        assert_eq!(st.recorded_block_hash(10), None);
        assert_eq!(st.recorded_block_hash(300), Some([0xbb; 32]));

        st.rollback(cp);
        assert_eq!(st.recorded_block_hash(10), Some([0xaa; 32]));
        assert_eq!(st.recorded_block_hash(300), None);
    }
}
