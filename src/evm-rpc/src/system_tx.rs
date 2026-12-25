//! Node #115 HyperEVM system transaction builder (`evm_rpc/src/evm_store.rs:627:32`, `0x232dff0`)
//! and JSON-RPC projection (`0x255bc60` -> `0x22e0590` -> `0x299df00` -> `0x22d9da0`).
//!
//! Target: Linux x86-64 node #115
//! (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
//!
//! Grounded directly in `#115` machine code:
//! - Builder FDE `0x232dff0..0x232e7c5` (2,005 B), called by `block_system_txs` (`0x2a0b970` at
//!   `0x2a0bdc8`), location `0x642dc60` (`evm_rpc/src/evm_store.rs:627:32`), label `0x5eb259`
//!   (`"system_txs_by_block"`).
//! - Unconditionally ensures the block header's lazy `OnceCell<B256>` hash (`[block+0x300] == 2`,
//!   else calls `0x43ccd70`) and reads `block_hash` (`+0x309..+0x329`) and `block_number` (`+0x220`)
//!   before checking whether the input `Vec<SystemTxWire>` is empty (`0x232e00d..0x232e09f`).
//! - Iterates 288-byte (`0x120`) rows with 0-based `tx_index` (`r13`), stopping early if a row's
//!   first 16 bytes exactly equal `(5, 0)` (`.rodata` `0x4507f0`, `0x232e113..0x232e12c`).
//! - Zeroes a 65-byte `(r=0, s=0, odd_y_parity=false)` signature (`0x232e1c8..0x232e1eb`) and calls
//!   `0x176d6c0` (via `0x64e22b8`) to build `EthereumTxEnvelope<TxEip4844>` and hash the
//!   zero-signed transaction (`0x14326a0` / `0x29886c0` / `0x2988bb0` / `0x2987e90` / `0x29890a0`,
//!   read back via `0x22da790` at `0x232e3e3`).
//! - Resolves `from` (`0x232e1f7..0x232e3e0` + `0x29ba3d0` -> `0x2a35640`) with strict precedence:
//!   1. Explicit row `from` when `row[+0x108] & 1 != 0` (`0x232e2bc`, `0x232e380`, `0x232e386`).
//!   2. Otherwise, if `tx.to()` is `None` (`TxKind::Create`), `[0x00; 20]` (`0x232e3a8`).
//!   3. Otherwise, if `tx.input().is_empty()`, `[0x22; 20]` (`0x232e2e6..0x232e2f7`, `0x232e3bc`,
//!      `.rodata` `0x450f20` + imm32 `0x22222222`) without consulting the spot token registry.
//!   4. Otherwise, scans `SpotMeta.token_infos` (`0x2a35751..0x2a3580c` / `0x2a358cd..0x2a35ae3`):
//!      the first token with `evm_contract == Some(to)` returns `[0x22; 20]` when
//!      `native_token == Some(token_index)`, else `[0x20, 0x00*11, token_index.to_be_bytes()]`;
//!      no matching token returns `[0x00; 20]`.
//! - Stages `TransactionInfo` with `base_fee = None` (`0x232e456`) and `block_timestamp = None`
//!   (`0x232e462`) for `0x16ef450` (`from_transaction`), so `effective_gas_price` is always the
//!   transaction's fee cap (`gas_price` for Legacy/EIP-2930, `max_fee_per_gas` for
//!   EIP-1559/EIP-4844/EIP-7702) and `blockTimestamp` is always omitted from JSON.
//! - Serializes each 560-byte (`0x230`) RPC transaction via `0x255bc60` -> `0x22e0590` ->
//!   `0x299df00` -> `0x22d9da0`: Legacy (`0x0`) and EIP-2930 (`0x1`) emit `gasPrice` inside the
//!   inner tx and suppress the trailing outer `gasPrice`; EIP-1559 (`0x2`), EIP-4844 (`0x3`), and
//!   EIP-7702 (`0x4`) emit the trailing outer `"gasPrice"` after `"from"`.

use std::marker::PhantomData;

use evm::{keccak256, HYPE_SYSTEM_ADDRESS, U256};

use crate::block_query::{StoredBlock, SystemTransactions};

/// Profiled lock context label anchored at `.rodata` `0x5eb259` (`evm_rpc/src/evm_store.rs:627:32`).
pub const SYSTEM_TXS_BY_BLOCK_LABEL: &str = "system_txs_by_block";

/// Leading byte of every non-native ERC-20 system address (`0x2a35ac6: mov bl, 0x20`).
pub const ERC20_SYSTEM_ADDRESS_PREFIX: u8 = 0x20;

/// Exact 16-byte early-stop sentinel checked at `0x232e113..0x232e12c` (`.rodata` `0x4507f0`).
pub const SYSTEM_TX_STOP_SENTINEL: [u64; 2] = [5, 0];

/// Solidity `transfer(address,uint256)` 4-byte selector used by HyperEVM ERC-20 system transfers.
pub const ERC20_TRANSFER_SELECTOR: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];

/// Derive the 20-byte ERC-20 system sender address for a non-native spot token index
/// (`0x2a35ab2..0x2a35ac8`, `0x2a35cab..0x2a35cc0`): `0x20 || 0x00*11 || token_index.to_be_bytes()`.
#[must_use]
pub const fn erc20_system_address(token_index: u64) -> [u8; 20] {
    let idx = token_index.to_be_bytes();
    [
        ERC20_SYSTEM_ADDRESS_PREFIX,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        idx[0],
        idx[1],
        idx[2],
        idx[3],
        idx[4],
        idx[5],
        idx[6],
        idx[7],
    ]
}

/// Encode ABI calldata for `transfer(address,uint256)` (68 bytes).
#[must_use]
pub fn encode_erc20_transfer_calldata(recipient: [u8; 20], amount: U256) -> Vec<u8> {
    let mut out = Vec::with_capacity(68);
    out.extend_from_slice(&ERC20_TRANSFER_SELECTOR);
    out.extend_from_slice(&[0u8; 12]);
    out.extend_from_slice(&recipient);
    out.extend_from_slice(&amount.to_be_bytes());
    out
}

/// Spot token metadata table consulted by `#115` `0x2a35640` (via `0x29ba3d0`) when deriving the
/// sender of a system transaction with `from: None`, `to: Some(contract)`, and non-empty `input`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SpotTokenRegistry {
    /// Indexed by `token_index` (`SpotMeta.token_infos`, stride `0x158`, `evm_contract` at `+0x12c`).
    pub token_evm_contracts: Vec<Option<[u8; 20]>>,
    /// Native HYPE spot token index (`SpotMeta + 0x80` tag / `+0x88` value).
    pub native_token: Option<u64>,
}

impl SpotTokenRegistry {
    /// Resolve `contract` to its `#115` system sender address (`0x2a35751..0x2a3580c` /
    /// `0x2a358cd..0x2a35ae3`):
    /// - Linearly scans `token_evm_contracts` from index 0; first exact 20-byte match wins.
    /// - If matched at `idx` and `native_token == Some(idx)`, returns `HYPE_SYSTEM_ADDRESS` (`0x22..22`).
    /// - If matched at `idx` otherwise, returns `erc20_system_address(idx)` (`0x20 || 0x00*11 || idx_be`).
    /// - If unmatched, returns `[0u8; 20]`.
    #[must_use]
    pub fn resolve_contract_sender(&self, contract: &[u8; 20]) -> [u8; 20] {
        for (idx, maybe_contract) in self.token_evm_contracts.iter().enumerate() {
            if maybe_contract.as_ref() == Some(contract) {
                let token_index = idx as u64;
                if self.native_token == Some(token_index) {
                    return HYPE_SYSTEM_ADDRESS;
                }
                return erc20_system_address(token_index);
            }
        }
        [0u8; 20]
    }
}

/// EIP-2930 / EIP-1559 / EIP-4844 / EIP-7702 access-list entry (`0x30`-byte stride in `#115`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccessListItem {
    pub address: [u8; 20],
    pub storage_keys: Vec<[u8; 32]>,
}

/// EIP-7702 signed authorization wire entry (`0x80`-byte stride in `#115` `0x176ed40`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedAuthorizationWire {
    pub chain_id: U256,
    pub address: [u8; 20],
    pub nonce: u64,
    pub y_parity: u8,
    pub r: U256,
    pub s: U256,
}

/// Legacy transaction wire payload (`TransactionWire` tag 0, `#115` `0x176d75f`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TxLegacyWire {
    pub chain_id: Option<u64>,
    pub nonce: u64,
    pub gas_price: u128,
    pub gas_limit: u64,
    pub to: Option<[u8; 20]>,
    pub value: U256,
    pub input: Vec<u8>,
}

/// EIP-2930 transaction wire payload (`TransactionWire` tag 1, `#115` `0x176e3df`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TxEip2930Wire {
    pub chain_id: u64,
    pub nonce: u64,
    pub gas_price: u128,
    pub gas_limit: u64,
    pub to: Option<[u8; 20]>,
    pub value: U256,
    pub access_list: Vec<AccessListItem>,
    pub input: Vec<u8>,
}

/// EIP-1559 transaction wire payload (`TransactionWire` tag 2, `#115` `0x176de02`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TxEip1559Wire {
    pub chain_id: u64,
    pub nonce: u64,
    pub gas_limit: u64,
    pub max_fee_per_gas: u128,
    pub max_priority_fee_per_gas: u128,
    pub to: Option<[u8; 20]>,
    pub value: U256,
    pub access_list: Vec<AccessListItem>,
    pub input: Vec<u8>,
}

/// EIP-4844 transaction wire payload (`TransactionWire` tag 3, `#115` `0x176e0dd`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TxEip4844Wire {
    pub chain_id: u64,
    pub nonce: u64,
    pub gas_limit: u64,
    pub max_fee_per_gas: u128,
    pub max_priority_fee_per_gas: u128,
    pub to: [u8; 20],
    pub value: U256,
    pub access_list: Vec<AccessListItem>,
    pub blob_versioned_hashes: Vec<[u8; 32]>,
    pub max_fee_per_blob_gas: u128,
    pub input: Vec<u8>,
}

/// EIP-7702 transaction wire payload (`TransactionWire` tag 4, `#115` `0x176da19`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TxEip7702Wire {
    pub chain_id: u64,
    pub nonce: u64,
    pub gas_limit: u64,
    pub max_fee_per_gas: u128,
    pub max_priority_fee_per_gas: u128,
    pub to: [u8; 20],
    pub value: U256,
    pub access_list: Vec<AccessListItem>,
    pub authorization_list: Vec<SignedAuthorizationWire>,
    pub input: Vec<u8>,
}

/// Stored 5-variant unsigned transaction enum inside `SystemTxWire` (`0xe0` bytes in `#115`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TransactionWire {
    Legacy(TxLegacyWire),
    Eip2930(TxEip2930Wire),
    Eip1559(TxEip1559Wire),
    Eip4844(TxEip4844Wire),
    Eip7702(TxEip7702Wire),
}

impl TransactionWire {
    /// EIP-2718 transaction type byte (`0..=4`).
    #[must_use]
    pub const fn tx_type(&self) -> u8 {
        match self {
            Self::Legacy(_) => 0,
            Self::Eip2930(_) => 1,
            Self::Eip1559(_) => 2,
            Self::Eip4844(_) => 3,
            Self::Eip7702(_) => 4,
        }
    }

    /// Destination address (`None` for contract creation; always `Some` on EIP-4844 and EIP-7702).
    #[must_use]
    pub const fn to(&self) -> Option<[u8; 20]> {
        match self {
            Self::Legacy(tx) => tx.to,
            Self::Eip2930(tx) => tx.to,
            Self::Eip1559(tx) => tx.to,
            Self::Eip4844(tx) => Some(tx.to),
            Self::Eip7702(tx) => Some(tx.to),
        }
    }

    /// Calldata bytes (`+0x20` on Legacy, `+0x30` on typed variants inside `TransactionWire`).
    #[must_use]
    pub fn input(&self) -> &[u8] {
        match self {
            Self::Legacy(tx) => &tx.input,
            Self::Eip2930(tx) => &tx.input,
            Self::Eip1559(tx) => &tx.input,
            Self::Eip4844(tx) => &tx.input,
            Self::Eip7702(tx) => &tx.input,
        }
    }

    /// Effective gas price when `TransactionInfo.base_fee` is `None` (`0x16ef47f..0x16ef54e`):
    /// `gas_price` for Legacy/EIP-2930, `max_fee_per_gas` for EIP-1559/EIP-4844/EIP-7702.
    #[must_use]
    pub const fn fee_cap(&self) -> u128 {
        match self {
            Self::Legacy(tx) => tx.gas_price,
            Self::Eip2930(tx) => tx.gas_price,
            Self::Eip1559(tx) => tx.max_fee_per_gas,
            Self::Eip4844(tx) => tx.max_fee_per_gas,
            Self::Eip7702(tx) => tx.max_fee_per_gas,
        }
    }
}

/// Stored archive `SystemTxWire` record (`0x120` = 288 bytes in `#115`: `tx` at `+0x00`,
/// optional `receipt` at `+0xe0`, optional `from` at `+0x108..+0x11d`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SystemTxWire {
    pub tx: TransactionWire,
    /// Optional explicit sender. On `#115`, presence is tested with `row[+0x108] & 1 != 0`
    /// (`0x232e2bc`, `0x232e380`); use [`SystemTxWire::from_raw_flag`] for raw byte parity.
    pub from: Option<[u8; 20]>,
}

impl SystemTxWire {
    /// Interpret a raw `row[+0x108]` presence byte using `#115`'s exact `test bpl, 1` mask
    /// (`0x232e2bc` / `0x232e380`): odd bytes select `Some(addr)`, even bytes select `None`.
    #[must_use]
    pub const fn from_raw_flag(flag: u8, addr: [u8; 20]) -> Option<[u8; 20]> {
        if flag & 1 != 0 {
            Some(addr)
        } else {
            None
        }
    }

    /// Construct a native HYPE system transfer (Legacy, `gas_price = 0`, empty `input`, `from = None`).
    #[must_use]
    pub fn native_hype_transfer(
        chain_id: Option<u64>,
        nonce: u64,
        gas_limit: u64,
        recipient: [u8; 20],
        wei: U256,
    ) -> Self {
        Self {
            tx: TransactionWire::Legacy(TxLegacyWire {
                chain_id,
                nonce,
                gas_price: 0,
                gas_limit,
                to: Some(recipient),
                value: wei,
                input: Vec::new(),
            }),
            from: None,
        }
    }

    /// Construct an ERC-20 `transfer(address,uint256)` system transaction (Legacy, `gas_price = 0`,
    /// `value = 0`, `to = Some(token_contract)`, 68-byte ABI calldata, `from = None`).
    #[must_use]
    pub fn erc20_transfer(
        chain_id: Option<u64>,
        nonce: u64,
        gas_limit: u64,
        token_contract: [u8; 20],
        recipient: [u8; 20],
        amount: U256,
    ) -> Self {
        Self {
            tx: TransactionWire::Legacy(TxLegacyWire {
                chain_id,
                nonce,
                gas_price: 0,
                gas_limit,
                to: Some(token_contract),
                value: U256::ZERO,
                input: encode_erc20_transfer_calldata(recipient, amount),
            }),
            from: None,
        }
    }
}

/// Element of the stored system-transaction sequence consumed by `#115` `0x232dff0`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SystemTxRow {
    /// Valid stored `SystemTxWire` record (discriminants `0..=4`).
    Tx(Box<SystemTxWire>),
    /// Exact 16-byte `(5, 0)` loop-termination sentinel checked at `0x232e113..0x232e12c`
    /// (`.rodata` `0x4507f0`). Ends projection immediately, returning only the preceding prefix.
    StopSentinel,
}

impl From<SystemTxWire> for SystemTxRow {
    fn from(tx: SystemTxWire) -> Self {
        Self::Tx(Box::new(tx))
    }
}

/// Projected `#115` RPC system transaction (`0x230`-byte `alloy_rpc_types_eth::Transaction`
/// emitted by `0x232dff0` -> `0x16ef450` and serialized by `0x255bc60` -> `0x22e0590` ->
/// `0x299df00` -> `0x22d9da0`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RpcSystemTransaction {
    pub tx: TransactionWire,
    pub hash: [u8; 32],
    pub block_hash: [u8; 32],
    pub block_number: u64,
    pub transaction_index: u64,
    pub from: [u8; 20],
    /// Effective gas price computed by `0x16ef450` with `base_fee = None` (equals `tx.fee_cap()`).
    pub effective_gas_price: u128,
}

/// Resolve the 20-byte `from` address of a system transaction row exactly as `#115`
/// `0x232e1f7..0x232e3e0` + `0x29ba3d0` -> `0x2a35640` does.
#[must_use]
pub fn resolve_system_tx_sender(row: &SystemTxWire, registry: &SpotTokenRegistry) -> [u8; 20] {
    if let Some(explicit_from) = row.from {
        return explicit_from;
    }
    let Some(to) = row.tx.to() else {
        return [0u8; 20];
    };
    if row.tx.input().is_empty() {
        return HYPE_SYSTEM_ADDRESS;
    }
    registry.resolve_contract_sender(&to)
}

/// EIP-155 / pre-EIP-155 legacy `v` for the all-zero signature `(r=0, s=0, odd_y_parity=false)`
/// synthesized by `#115` `0x232e1c8..0x232e1eb` (`0x14324dc..0x143252c`).
#[must_use]
pub const fn legacy_zero_sig_v(chain_id: Option<u64>) -> u128 {
    legacy_v(chain_id, false)
}

/// The `v` of a legacy transaction: 27 or 28, or by EIP-155 with a chain id.
const fn legacy_v(chain_id: Option<u64>, y_parity: bool) -> u128 {
    y_parity as u128
        + match chain_id {
            Some(cid) => (cid as u128) * 2 + 35,
            None => 27,
        }
}

/// The signature behind a transaction. The default is the all-zero one of system transactions.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TxSignature {
    pub y_parity: bool,
    pub r: U256,
    pub s: U256,
}

/// Compute the EIP-2718 / Legacy RLP-encoded bytes of `tx` with the all-zero signature
/// `(r=0, s=0, odd_y_parity=false)` that `#115` `0x232dff0` passes to `0x176d6c0`.
#[must_use]
pub fn system_tx_rlp_signed_zero(tx: &TransactionWire) -> Vec<u8> {
    signed_tx_encoding(tx, &TxSignature::default())
}

/// The EIP-2718 / Legacy RLP-encoded bytes of a signed transaction (`0x3ef37d0`), whose
/// Keccak-256 is the transaction hash and which are a leaf of the transactions trie.
#[must_use]
pub fn signed_tx_encoding(tx: &TransactionWire, signature: &TxSignature) -> Vec<u8> {
    match tx {
        TransactionWire::Legacy(t) => {
            let mut payload = Vec::new();
            rlp_encode_u64(&mut payload, t.nonce);
            rlp_encode_u128(&mut payload, t.gas_price);
            rlp_encode_u64(&mut payload, t.gas_limit);
            rlp_encode_tx_kind(&mut payload, t.to);
            rlp_encode_u256(&mut payload, t.value);
            rlp_encode_bytes(&mut payload, &t.input);
            rlp_encode_u128(&mut payload, legacy_v(t.chain_id, signature.y_parity));
            rlp_encode_u256(&mut payload, signature.r);
            rlp_encode_u256(&mut payload, signature.s);
            rlp_wrap_list(&payload)
        }
        TransactionWire::Eip2930(t) => {
            let mut payload = Vec::new();
            rlp_encode_u64(&mut payload, t.chain_id);
            rlp_encode_u64(&mut payload, t.nonce);
            rlp_encode_u128(&mut payload, t.gas_price);
            rlp_encode_u64(&mut payload, t.gas_limit);
            rlp_encode_tx_kind(&mut payload, t.to);
            rlp_encode_u256(&mut payload, t.value);
            rlp_encode_bytes(&mut payload, &t.input);
            rlp_encode_access_list(&mut payload, &t.access_list);
            rlp_encode_u8(&mut payload, u8::from(signature.y_parity));
            rlp_encode_u256(&mut payload, signature.r);
            rlp_encode_u256(&mut payload, signature.s);
            wrap_typed_envelope(0x01, &payload)
        }
        TransactionWire::Eip1559(t) => {
            let mut payload = Vec::new();
            rlp_encode_u64(&mut payload, t.chain_id);
            rlp_encode_u64(&mut payload, t.nonce);
            rlp_encode_u128(&mut payload, t.max_priority_fee_per_gas);
            rlp_encode_u128(&mut payload, t.max_fee_per_gas);
            rlp_encode_u64(&mut payload, t.gas_limit);
            rlp_encode_tx_kind(&mut payload, t.to);
            rlp_encode_u256(&mut payload, t.value);
            rlp_encode_bytes(&mut payload, &t.input);
            rlp_encode_access_list(&mut payload, &t.access_list);
            rlp_encode_u8(&mut payload, u8::from(signature.y_parity));
            rlp_encode_u256(&mut payload, signature.r);
            rlp_encode_u256(&mut payload, signature.s);
            wrap_typed_envelope(0x02, &payload)
        }
        TransactionWire::Eip4844(t) => {
            let mut payload = Vec::new();
            rlp_encode_u64(&mut payload, t.chain_id);
            rlp_encode_u64(&mut payload, t.nonce);
            rlp_encode_u128(&mut payload, t.max_priority_fee_per_gas);
            rlp_encode_u128(&mut payload, t.max_fee_per_gas);
            rlp_encode_u64(&mut payload, t.gas_limit);
            rlp_encode_bytes(&mut payload, &t.to);
            rlp_encode_u256(&mut payload, t.value);
            rlp_encode_bytes(&mut payload, &t.input);
            rlp_encode_access_list(&mut payload, &t.access_list);
            rlp_encode_u128(&mut payload, t.max_fee_per_blob_gas);
            rlp_encode_hash_list(&mut payload, &t.blob_versioned_hashes);
            rlp_encode_u8(&mut payload, u8::from(signature.y_parity));
            rlp_encode_u256(&mut payload, signature.r);
            rlp_encode_u256(&mut payload, signature.s);
            wrap_typed_envelope(0x03, &payload)
        }
        TransactionWire::Eip7702(t) => {
            let mut payload = Vec::new();
            rlp_encode_u64(&mut payload, t.chain_id);
            rlp_encode_u64(&mut payload, t.nonce);
            rlp_encode_u128(&mut payload, t.max_priority_fee_per_gas);
            rlp_encode_u128(&mut payload, t.max_fee_per_gas);
            rlp_encode_u64(&mut payload, t.gas_limit);
            rlp_encode_bytes(&mut payload, &t.to);
            rlp_encode_u256(&mut payload, t.value);
            rlp_encode_bytes(&mut payload, &t.input);
            rlp_encode_access_list(&mut payload, &t.access_list);
            rlp_encode_auth_list(&mut payload, &t.authorization_list);
            rlp_encode_u8(&mut payload, u8::from(signature.y_parity));
            rlp_encode_u256(&mut payload, signature.r);
            rlp_encode_u256(&mut payload, signature.s);
            wrap_typed_envelope(0x04, &payload)
        }
    }
}

/// Compute the 32-byte transaction hash that `#115` `0x176d6c0` computes (and `0x22da790` reads)
/// for a zero-signed system transaction.
#[must_use]
pub fn system_tx_hash(tx: &TransactionWire) -> [u8; 32] {
    keccak256(&system_tx_rlp_signed_zero(tx))
}

/// Reconstruct `#115` `0x232dff0` with an already-initialized block header hash.
#[must_use]
pub fn build_system_transactions(
    block_number: u64,
    block_hash: [u8; 32],
    rows: &[SystemTxRow],
    registry: &SpotTokenRegistry,
) -> Vec<RpcSystemTransaction> {
    build_system_transactions_lazy_hash(
        block_number,
        Some(block_hash),
        || block_hash,
        rows,
        registry,
    )
}

/// Reconstruct `#115` `0x232dff0` including the unconditional lazy `OnceCell<B256>` block hash
/// initialization at `0x232e00d..0x232e023` (`0x43ccd70`), which runs even when `rows` is empty.
#[must_use]
pub fn build_system_transactions_lazy_hash<F>(
    block_number: u64,
    cached_block_hash: Option<[u8; 32]>,
    compute_block_hash: F,
    rows: &[SystemTxRow],
    registry: &SpotTokenRegistry,
) -> Vec<RpcSystemTransaction>
where
    F: FnOnce() -> [u8; 32],
{
    let block_hash = cached_block_hash.unwrap_or_else(compute_block_hash);
    if rows.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (index, entry) in rows.iter().enumerate() {
        let SystemTxRow::Tx(row) = entry else {
            // Exact 16-byte (5, 0) sentinel at 0x232e113..0x232e12c breaks out of the loop.
            break;
        };
        let from = resolve_system_tx_sender(row, registry);
        let hash = system_tx_hash(&row.tx);
        let effective_gas_price = row.tx.fee_cap();
        out.push(RpcSystemTransaction {
            tx: row.tx.clone(),
            hash,
            block_hash,
            block_number,
            transaction_index: index as u64,
            from,
            effective_gas_price,
        });
    }
    out
}

/// Block header fields consumed by `#115` `0x232dff0`: `block_number` (`+0x220`) and
/// block hash (`+0x309..+0x329`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SystemTxBlockHeader {
    pub number: u64,
    pub hash: [u8; 32],
}

/// Bridge connecting `crate::block_query::system` (`evm_store.rs:342`, `0x2a0b970`) to the
/// `#115` `0x232dff0` builder (`evm_store.rs:627:32`) via [`SpotTokenRegistry`].
#[derive(Debug)]
pub struct SystemTxBuilderClient<'a, E = std::convert::Infallible> {
    pub registry: &'a SpotTokenRegistry,
    _error: PhantomData<fn() -> E>,
}

impl<'a, E> SystemTxBuilderClient<'a, E> {
    #[must_use]
    pub const fn new(registry: &'a SpotTokenRegistry) -> Self {
        Self {
            registry,
            _error: PhantomData,
        }
    }
}

impl<B, E> SystemTransactions<B> for SystemTxBuilderClient<'_, E>
where
    B: StoredBlock<Core = SystemTxBlockHeader, Receipts = Vec<SystemTxRow>>,
{
    type Output = Vec<RpcSystemTransaction>;
    type Error = E;

    fn system_transactions(
        &self,
        core: SystemTxBlockHeader,
        rows: Vec<SystemTxRow>,
    ) -> Self::Output {
        build_system_transactions(core.number, core.hash, &rows, self.registry)
    }
}

/// Serialize one projected system transaction into the exact JSON emitted by `#115`
/// `0x22e0590` -> `0x299df00` -> `0x22d9da0`.
#[must_use]
pub fn format_rpc_system_transaction_json(tx: &RpcSystemTransaction) -> String {
    format_rpc_transaction_json(tx, &TxSignature::default(), None)
}

/// The same writer for a transaction of a block, which has a signature and shows the time of
/// its block last (`0x299df00`).
#[must_use]
pub fn format_rpc_transaction_json(
    tx: &RpcSystemTransaction,
    signature: &TxSignature,
    block_timestamp: Option<u64>,
) -> String {
    let mut out = String::with_capacity(512);
    out.push('{');
    match &tx.tx {
        TransactionWire::Legacy(t) => {
            out.push_str(r#""type":"0x0""#);
            if let Some(cid) = t.chain_id {
                push_hex_u64_field(&mut out, "chainId", cid);
            }
            push_hex_u64_field(&mut out, "nonce", t.nonce);
            push_hex_u128_field(&mut out, "gasPrice", t.gas_price);
            push_hex_u64_field(&mut out, "gas", t.gas_limit);
            push_to_field(&mut out, t.to);
            push_hex_u256_field(&mut out, "value", t.value);
            push_bytes_field(&mut out, "input", &t.input);
            push_hex_u256_field(&mut out, "r", signature.r);
            push_hex_u256_field(&mut out, "s", signature.s);
            push_hex_u128_field(&mut out, "v", legacy_v(t.chain_id, signature.y_parity));
        }
        TransactionWire::Eip2930(t) => {
            out.push_str(r#""type":"0x1""#);
            push_hex_u64_field(&mut out, "chainId", t.chain_id);
            push_hex_u64_field(&mut out, "nonce", t.nonce);
            push_hex_u128_field(&mut out, "gasPrice", t.gas_price);
            push_hex_u64_field(&mut out, "gas", t.gas_limit);
            push_to_field(&mut out, t.to);
            push_hex_u256_field(&mut out, "value", t.value);
            push_access_list_field(&mut out, &t.access_list);
            push_bytes_field(&mut out, "input", &t.input);
        }
        TransactionWire::Eip1559(t) => {
            out.push_str(r#""type":"0x2""#);
            push_hex_u64_field(&mut out, "chainId", t.chain_id);
            push_hex_u64_field(&mut out, "nonce", t.nonce);
            push_hex_u64_field(&mut out, "gas", t.gas_limit);
            push_hex_u128_field(&mut out, "maxFeePerGas", t.max_fee_per_gas);
            push_hex_u128_field(&mut out, "maxPriorityFeePerGas", t.max_priority_fee_per_gas);
            push_to_field(&mut out, t.to);
            push_hex_u256_field(&mut out, "value", t.value);
            push_access_list_field(&mut out, &t.access_list);
            push_bytes_field(&mut out, "input", &t.input);
        }
        TransactionWire::Eip4844(t) => {
            out.push_str(r#""type":"0x3""#);
            push_hex_u64_field(&mut out, "chainId", t.chain_id);
            push_hex_u64_field(&mut out, "nonce", t.nonce);
            push_hex_u64_field(&mut out, "gas", t.gas_limit);
            push_hex_u128_field(&mut out, "maxFeePerGas", t.max_fee_per_gas);
            push_hex_u128_field(&mut out, "maxPriorityFeePerGas", t.max_priority_fee_per_gas);
            push_to_field(&mut out, Some(t.to));
            push_hex_u256_field(&mut out, "value", t.value);
            push_access_list_field(&mut out, &t.access_list);
            push_blob_hashes_field(&mut out, &t.blob_versioned_hashes);
            push_hex_u128_field(&mut out, "maxFeePerBlobGas", t.max_fee_per_blob_gas);
            push_bytes_field(&mut out, "input", &t.input);
        }
        TransactionWire::Eip7702(t) => {
            out.push_str(r#""type":"0x4""#);
            push_hex_u64_field(&mut out, "chainId", t.chain_id);
            push_hex_u64_field(&mut out, "nonce", t.nonce);
            push_hex_u64_field(&mut out, "gas", t.gas_limit);
            push_hex_u128_field(&mut out, "maxFeePerGas", t.max_fee_per_gas);
            push_hex_u128_field(&mut out, "maxPriorityFeePerGas", t.max_priority_fee_per_gas);
            push_to_field(&mut out, Some(t.to));
            push_hex_u256_field(&mut out, "value", t.value);
            push_access_list_field(&mut out, &t.access_list);
            push_auth_list_field(&mut out, &t.authorization_list);
            push_bytes_field(&mut out, "input", &t.input);
        }
    }

    if tx.tx.tx_type() != 0 {
        push_hex_u256_field(&mut out, "r", signature.r);
        push_hex_u256_field(&mut out, "s", signature.s);
        push_hex_u64_field(&mut out, "yParity", u64::from(signature.y_parity));
        push_hex_u64_field(&mut out, "v", u64::from(signature.y_parity));
    }

    push_bytes_field(&mut out, "hash", &tx.hash);
    push_bytes_field(&mut out, "blockHash", &tx.block_hash);
    push_hex_u64_field(&mut out, "blockNumber", tx.block_number);
    push_hex_u64_field(&mut out, "transactionIndex", tx.transaction_index);
    push_bytes_field(&mut out, "from", &tx.from);

    // 0x22e06e4..0x22e0728 suppresses outer gasPrice for Legacy (3) and EIP-2930 (4),
    // and emits it after "from" for EIP-1559 (5), EIP-4844 (2), and EIP-7702 (7).
    if matches!(
        tx.tx,
        TransactionWire::Eip1559(_) | TransactionWire::Eip4844(_) | TransactionWire::Eip7702(_)
    ) {
        push_hex_u128_field(&mut out, "gasPrice", tx.effective_gas_price);
    }
    if let Some(timestamp) = block_timestamp {
        push_hex_u64_field(&mut out, "blockTimestamp", timestamp);
    }

    out.push('}');
    out
}

/// Serialize a slice of projected system transactions into the exact JSON array emitted by
/// `#115` `0x255bc60` for `eth_getSystemTxsByBlock{Number,Hash}`.
#[must_use]
pub fn format_rpc_system_transactions_json(txs: &[RpcSystemTransaction]) -> String {
    let mut out = String::with_capacity(2 + txs.len() * 384);
    out.push('[');
    for (i, tx) in txs.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format_rpc_system_transaction_json(tx));
    }
    out.push(']');
    out
}

// ---------------------------------------------------------------------------
// Pure-Rust RLP encoding helpers (no external crates, #![forbid(unsafe_code)])
// ---------------------------------------------------------------------------

pub(crate) fn rlp_encode_length(out: &mut Vec<u8>, len: usize, offset: u8) {
    if len < 56 {
        out.push(offset + len as u8);
    } else {
        let len_be = (len as u64).to_be_bytes();
        let first = len_be.iter().position(|&b| b != 0).unwrap_or(7);
        let slice = &len_be[first..];
        out.push(offset + 55 + slice.len() as u8);
        out.extend_from_slice(slice);
    }
}

pub(crate) fn rlp_encode_bytes(out: &mut Vec<u8>, data: &[u8]) {
    if data.len() == 1 && data[0] < 0x80 {
        out.push(data[0]);
    } else {
        rlp_encode_length(out, data.len(), 0x80);
        out.extend_from_slice(data);
    }
}

fn rlp_encode_be_int(out: &mut Vec<u8>, be: &[u8]) {
    match be.iter().position(|&b| b != 0) {
        None => out.push(0x80),
        Some(first) => rlp_encode_bytes(out, &be[first..]),
    }
}

pub(crate) fn rlp_encode_u8(out: &mut Vec<u8>, value: u8) {
    if value == 0 {
        out.push(0x80);
    } else {
        rlp_encode_bytes(out, &[value]);
    }
}

pub(crate) fn rlp_encode_u64(out: &mut Vec<u8>, value: u64) {
    rlp_encode_be_int(out, &value.to_be_bytes());
}

fn rlp_encode_u128(out: &mut Vec<u8>, value: u128) {
    rlp_encode_be_int(out, &value.to_be_bytes());
}

fn rlp_encode_u256(out: &mut Vec<u8>, value: U256) {
    rlp_encode_be_int(out, &value.to_be_bytes());
}

fn rlp_encode_tx_kind(out: &mut Vec<u8>, to: Option<[u8; 20]>) {
    match to {
        Some(addr) => rlp_encode_bytes(out, &addr),
        None => out.push(0x80),
    }
}

pub(crate) fn rlp_wrap_list(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 9);
    rlp_encode_length(&mut out, payload.len(), 0xc0);
    out.extend_from_slice(payload);
    out
}

fn wrap_typed_envelope(tx_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 10);
    out.push(tx_type);
    rlp_encode_length(&mut out, payload.len(), 0xc0);
    out.extend_from_slice(payload);
    out
}

fn rlp_encode_hash_list(out: &mut Vec<u8>, hashes: &[[u8; 32]]) {
    let mut payload = Vec::with_capacity(hashes.len() * 33);
    for h in hashes {
        rlp_encode_bytes(&mut payload, h);
    }
    rlp_encode_length(out, payload.len(), 0xc0);
    out.extend_from_slice(&payload);
}

fn rlp_encode_access_list(out: &mut Vec<u8>, items: &[AccessListItem]) {
    let mut payload = Vec::new();
    for item in items {
        let mut entry = Vec::new();
        rlp_encode_bytes(&mut entry, &item.address);
        rlp_encode_hash_list(&mut entry, &item.storage_keys);
        rlp_encode_length(&mut payload, entry.len(), 0xc0);
        payload.extend_from_slice(&entry);
    }
    rlp_encode_length(out, payload.len(), 0xc0);
    out.extend_from_slice(&payload);
}

fn rlp_encode_auth_list(out: &mut Vec<u8>, auths: &[SignedAuthorizationWire]) {
    let mut payload = Vec::new();
    for auth in auths {
        let mut entry = Vec::new();
        rlp_encode_u256(&mut entry, auth.chain_id);
        rlp_encode_bytes(&mut entry, &auth.address);
        rlp_encode_u64(&mut entry, auth.nonce);
        rlp_encode_u8(&mut entry, auth.y_parity);
        rlp_encode_u256(&mut entry, auth.r);
        rlp_encode_u256(&mut entry, auth.s);
        rlp_encode_length(&mut payload, entry.len(), 0xc0);
        payload.extend_from_slice(&entry);
    }
    rlp_encode_length(out, payload.len(), 0xc0);
    out.extend_from_slice(&payload);
}

// ---------------------------------------------------------------------------
// Lowercase hex & JSON helpers matching #115 0x29fcce0 / 0x25b65a0 / 0x2595d80
// ---------------------------------------------------------------------------

const HEX: &[u8; 16] = b"0123456789abcdef";

fn push_hex_bytes(out: &mut String, bytes: &[u8]) {
    out.push_str("0x");
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
}

fn push_hex_u256(out: &mut String, value: U256) {
    let be = value.to_be_bytes();
    let Some(first) = be.iter().position(|&b| b != 0) else {
        out.push_str("0x0");
        return;
    };
    out.push_str("0x");
    let first_byte = be[first];
    if first_byte >= 0x10 {
        out.push(HEX[(first_byte >> 4) as usize] as char);
    }
    out.push(HEX[(first_byte & 0x0f) as usize] as char);
    for &b in &be[first + 1..] {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
}

fn push_hex_u64_field(out: &mut String, key: &str, value: u64) {
    use core::fmt::Write as _;
    let _ = write!(out, r#","{key}":"{value:#x}""#);
}

fn push_hex_u128_field(out: &mut String, key: &str, value: u128) {
    use core::fmt::Write as _;
    let _ = write!(out, r#","{key}":"{value:#x}""#);
}

fn push_hex_u256_field(out: &mut String, key: &str, value: U256) {
    out.push_str(r#",""#);
    out.push_str(key);
    out.push_str(r#"":""#);
    push_hex_u256(out, value);
    out.push('"');
}

fn push_bytes_field(out: &mut String, key: &str, bytes: &[u8]) {
    out.push_str(r#",""#);
    out.push_str(key);
    out.push_str(r#"":""#);
    push_hex_bytes(out, bytes);
    out.push('"');
}

fn push_to_field(out: &mut String, to: Option<[u8; 20]>) {
    match to {
        Some(addr) => push_bytes_field(out, "to", &addr),
        None => out.push_str(r#","to":null"#),
    }
}

fn push_access_list_field(out: &mut String, items: &[AccessListItem]) {
    out.push_str(r#","accessList":["#);
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(r#"{"address":""#);
        push_hex_bytes(out, &item.address);
        out.push_str(r#"","storageKeys":["#);
        for (j, key) in item.storage_keys.iter().enumerate() {
            if j > 0 {
                out.push(',');
            }
            out.push('"');
            push_hex_bytes(out, key);
            out.push('"');
        }
        out.push_str("]}");
    }
    out.push(']');
}

fn push_blob_hashes_field(out: &mut String, hashes: &[[u8; 32]]) {
    out.push_str(r#","blobVersionedHashes":["#);
    for (i, h) in hashes.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('"');
        push_hex_bytes(out, h);
        out.push('"');
    }
    out.push(']');
}

fn push_auth_list_field(out: &mut String, auths: &[SignedAuthorizationWire]) {
    use core::fmt::Write as _;
    out.push_str(r#","authorizationList":["#);
    for (i, auth) in auths.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(r#"{"chainId":""#);
        push_hex_u256(out, auth.chain_id);
        out.push_str(r#"","address":""#);
        push_hex_bytes(out, &auth.address);
        let _ = write!(
            out,
            r#"","nonce":"{:#x}","yParity":"{:#x}","r":""#,
            auth.nonce, auth.y_parity
        );
        push_hex_u256(out, auth.r);
        out.push_str(r#"","s":""#);
        push_hex_u256(out, auth.s);
        out.push_str(r#""}"#);
    }
    out.push(']');
}
