//! Local `eth_call` and `eth_estimateGas` execution through the `src/evm`
//! interpreter over `NodeEngine`'s read-only EVM state.
//!
//! Node #115 anchors:
//! - Parameter shape and 30,000,000 gas cap (`RE-011-eth-call-path-115` `0x2a09b53`,
//!   `RE-011-i3922-eth-call-visitor` `[0x1f82690, 0x1f83eaf)`): up to 4 parameters
//!   for `eth_call` (`request`, `block_id`, `state_overrides`, `block_overrides`),
//!   up to 3 for `eth_estimateGas`; duplicate fields rejected (`0x1e28583`);
//!   absent/`null` or `> 30_000_000` gas normalized to `30_000_000`
//!   (`evm::BIG_BLOCK_GAS_LIMIT`); caller balance allowance cap when gas is omitted
//!   and fee price is nonzero (`0x2a2fd10`).
//! - The block argument is decoded and then ignored, and the block environment is that of the
//!   next big block with the `eth_call` block overrides applied (`0x433dc40`, `0x2a098b0`,
//!   `RE-012-i11361-simulation-context`).
//! - The state overrides are applied to that state before anything reads it (`0x2a2ffe0`,
//!   `RE-012-i11361-state-overrides`).
//! - Mode-13 intrinsic gas (`evm::gas::{compute_mode13_gas, admit_mode13_gas}`). The EIP-7623 calldata
//!   floor starts with Prague, and #115 runs Cancun (`RE-011-i3918-transaction-execution`).
//! - The HyperEVM read precompiles read the state of the node (`engine::read_precompiles`,
//!   `RE-012-i11361-simulation-reads`). A simulation that needs one without an answer here ends
//!   with an error instead of a wrong result.
//! - Execution runs against an ephemeral `evm::journal::Journal` over `&NodeEngine`
//!   and is never committed back to persistent state.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt;
use std::rc::Rc;

use evm::block_receipts::ResultGas;
use evm::db_adapter::{AccountInfo, EvmDatabase, KECCAK_EMPTY};
use evm::fork_state::HyperEvmSpecId;
use evm::gas::{Mode13GasAdmission, Mode13GasInput, admit_mode13_gas, compute_mode13_gas};
use evm::interpreter::{
    BlockContext, CallInputs, CallKind, CreateInputs, CreateScheme, ExecContext, ExitKind, Fatal,
    Halt, MAX_INITCODE_SIZE, Machine,
};
use evm::journal::Journal;
use evm::result_hex::format_result_bytes;
use evm::system::BIG_BLOCK_GAS_LIMIT;
use evm::{
    AccessListItem, Address, B256, HyperEvmPrecompiles, TxKind, U256, keccak256,
};
use evm_rpc::gas_price::gas_price_quote;
use evm_rpc::parse_block_id_text;
use node115_base::address_text::parse_address20;
use serde::de::{self, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;

use crate::engine::read_precompiles::ReadPrecompiles;
use crate::engine::{NodeEngine, format_hex_20, parse_hex_32};

use super::block_overrides::{BlockOverrides, Fixed, Quantity, Quantity64};
use super::gas_search::{self, Trial};
use super::rpc_params::{self, RpcError};
use super::state_overrides::{OverrideError, StateOverlay, StateOverrides};

/// `#115` `eth_call` / `eth_estimateGas` upper gas cap (`0x2a09b53` = `30_000_000`).
const CALL_GAS_CAP: u64 = BIG_BLOCK_GAS_LIMIT;

/// Gas limit of the first run for a call without data to an account without code (`0x2a078e5`).
const TRANSFER_GAS: u64 = 21_000;

/// Read-only `EvmDatabase` view over `&NodeEngine`.
///
/// Mirrors `NodeEngine::evm_code` and `NodeEngine::evm_storage_slot` by overlaying
/// any `evm_kvs` `code:` / `stor:` entries on top of `NodeEngine::evm_state()`.
struct EngineEvmDb<'a> {
    engine: &'a NodeEngine,
    /// Cache of `evm_kvs` `code:` bytecodes keyed by `keccak256(code)`, populated
    /// lazily whenever `basic(address)` observes an `evm_kvs` code override.
    kv_codes: RefCell<BTreeMap<B256, Vec<u8>>>,
    /// Block hashes given by the block overrides; #115 puts them in the database cache.
    block_hashes: BTreeMap<u64, B256>,
    overlay: StateOverlay,
}

impl<'a> EngineEvmDb<'a> {
    fn new(engine: &'a NodeEngine) -> Self {
        Self {
            engine,
            kv_codes: RefCell::new(BTreeMap::new()),
            block_hashes: BTreeMap::new(),
            overlay: StateOverlay::default(),
        }
    }

    fn kv_code(&self, address: &Address) -> Option<&'a [u8]> {
        let mut key = [0u8; 25];
        key[..5].copy_from_slice(b"code:");
        key[5..].copy_from_slice(address);
        self.engine.evm_kv_get(&key)
    }
}

impl EvmDatabase for EngineEvmDb<'_> {
    fn basic(&self, address: &Address) -> Option<AccountInfo> {
        if let Some(account) = self.overlay.accounts.get(address) {
            return Some(account.info.clone());
        }
        let base = EvmDatabase::basic(self.engine.evm_state(), address);
        let Some(kv_bytes) = self.kv_code(address) else {
            return base;
        };
        let code_hash = if kv_bytes.is_empty() {
            KECCAK_EMPTY
        } else {
            let hash = keccak256(kv_bytes);
            self.kv_codes
                .borrow_mut()
                .entry(hash)
                .or_insert_with(|| kv_bytes.to_vec());
            hash
        };
        match base {
            Some(mut info) => {
                info.code_hash = code_hash;
                Some(info)
            }
            None if code_hash == KECCAK_EMPTY => None,
            None => Some(AccountInfo { balance: U256::ZERO, nonce: 0, code_hash }),
        }
    }

    fn code_by_hash(&self, code_hash: &B256) -> Vec<u8> {
        if *code_hash == KECCAK_EMPTY || *code_hash == [0u8; 32] {
            return Vec::new();
        }
        if let Some(code) = self.overlay.codes.get(code_hash) {
            return code.clone();
        }
        if let Some(code) = self.kv_codes.borrow().get(code_hash) {
            return code.clone();
        }
        EvmDatabase::code_by_hash(self.engine.evm_state(), code_hash)
    }

    fn storage(&self, address: &Address, slot: &U256) -> U256 {
        let account = self.overlay.accounts.get(address);
        if let Some(value) = account.and_then(|account| account.slot(slot)) {
            return value;
        }
        let bytes = self
            .engine
            .evm_storage_slot(*address, slot.to_be_bytes())
            .unwrap_or([0u8; 32]);
        U256::from_be_bytes(bytes)
    }

    fn block_hash(&self, number: u64) -> B256 {
        if let Some(hash) = self.block_hashes.get(&number) {
            return *hash;
        }
        EvmDatabase::block_hash(self.engine.evm_state(), number)
    }
}

/// Typed `TransactionRequest` fields accepted by `eth_call` and `eth_estimateGas`.
/// Direct struct deserialization rejects duplicate fields (`#115` `0x1e28583`).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawCallRequest {
    from: Option<String>,
    to: Option<String>,
    gas: Option<String>,
    gas_price: Option<String>,
    max_fee_per_gas: Option<String>,
    max_priority_fee_per_gas: Option<String>,
    value: Option<String>,
    data: Option<String>,
    input: Option<String>,
    nonce: Option<String>,
    chain_id: Option<String>,
    #[serde(rename = "type")]
    tx_type: Option<String>,
    access_list: Option<Vec<RawAccessListItem>>,
    authorization_list: Option<Vec<RawAuthorizationItem>>,
}

/// One EIP-7702 authorization as #115 reads it (`0x1e24f80`): `yParity` or `v` gives the parity,
/// the other fields are required and unknown fields are skipped.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawAuthorizationItem {
    chain_id: Quantity,
    address: Fixed<20>,
    nonce: Quantity64,
    y_parity: Option<Quantity>,
    v: Option<Quantity>,
    r: Quantity,
    s: Quantity,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawAccessListItem {
    address: String,
    #[serde(default)]
    storage_keys: Vec<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawBlockParam {
    Tag(String),
    Object(RawBlockObject),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawBlockObject {
    block_number: Option<String>,
    block_hash: Option<String>,
    require_canonical: Option<bool>,
}

struct RawSimFields {
    request: RawCallRequest,
    block_id: Option<RawBlockParam>,
    state_overrides: Option<StateOverrides>,
    block_overrides: Option<BlockOverrides>,
}

enum RawSimParams {
    EmptySeq,
    Present(Box<RawSimFields>),
}

struct SimParamsSeed<const MAX_ARGS: usize>;

impl<'de, const MAX_ARGS: usize> de::DeserializeSeed<'de> for SimParamsSeed<MAX_ARGS> {
    type Value = RawSimParams;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct ParamsVisitor<const MAX_ARGS: usize>;

        impl<'de, const MAX_ARGS: usize> Visitor<'de> for ParamsVisitor<MAX_ARGS> {
            type Value = RawSimParams;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("positional array or named parameter object")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let Some(first) = seq.next_element::<Option<RawCallRequest>>()? else {
                    return Ok(RawSimParams::EmptySeq);
                };
                let request = first.ok_or_else(|| de::Error::custom("null request"))?;
                let block_id = seq.next_element::<Option<RawBlockParam>>()?.flatten();
                let state_overrides = seq.next_element::<Option<StateOverrides>>()?.flatten();
                let block_overrides = if MAX_ARGS >= 4 {
                    seq.next_element::<Option<BlockOverrides>>()?.flatten()
                } else {
                    None
                };
                if seq.next_element::<IgnoredAny>()?.is_some() {
                    return Err(de::Error::custom("too many parameters"));
                }
                Ok(RawSimParams::Present(Box::new(RawSimFields {
                    request,
                    block_id,
                    state_overrides,
                    block_overrides,
                })))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut request: Option<RawCallRequest> = None;
                let mut block_id: Option<Option<RawBlockParam>> = None;
                let mut state_overrides: Option<Option<StateOverrides>> = None;
                let mut block_overrides: Option<Option<BlockOverrides>> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "request" => {
                            if request.is_some() {
                                return Err(de::Error::duplicate_field("request"));
                            }
                            request = Some(map.next_value()?);
                        }
                        "block_id" | "blockId" => {
                            if block_id.is_some() {
                                return Err(de::Error::duplicate_field("block_id"));
                            }
                            block_id = Some(map.next_value()?);
                        }
                        "state_overrides" | "stateOverrides" if MAX_ARGS >= 4 => {
                            if state_overrides.is_some() {
                                return Err(de::Error::duplicate_field("state_overrides"));
                            }
                            state_overrides = Some(map.next_value()?);
                        }
                        "state_override" | "stateOverride" if MAX_ARGS < 4 => {
                            if state_overrides.is_some() {
                                return Err(de::Error::duplicate_field("state_override"));
                            }
                            state_overrides = Some(map.next_value()?);
                        }
                        "block_overrides" | "blockOverrides" if MAX_ARGS >= 4 => {
                            if block_overrides.is_some() {
                                return Err(de::Error::duplicate_field("block_overrides"));
                            }
                            block_overrides = Some(map.next_value()?);
                        }
                        _ => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                let request = request.ok_or_else(|| de::Error::missing_field("request"))?;
                Ok(RawSimParams::Present(Box::new(RawSimFields {
                    request,
                    block_id: block_id.flatten(),
                    state_overrides: state_overrides.flatten(),
                    block_overrides: block_overrides.flatten(),
                })))
            }
        }

        deserializer.deserialize_any(ParamsVisitor::<MAX_ARGS>)
    }
}

/// Validated, parsed simulation request ready for `src/evm` execution.
pub(super) struct ParsedSimulation {
    method: &'static str,
    caller: Address,
    kind: TxKind,
    requested_gas: Option<u64>,
    max_fee_per_gas: Option<U256>,
    max_priority_fee_per_gas: Option<U256>,
    explicit_gas_price: Option<U256>,
    value: U256,
    data: Vec<u8>,
    chain_id: Option<u64>,
    access_list: Vec<AccessListItem>,
    auth_items: u64,
    block_overrides: BlockOverrides,
    state_overrides: StateOverrides,
}

pub(super) fn parse_call_params(raw: Option<&[u8]>) -> Result<ParsedSimulation, RpcError> {
    parse_sim_params::<4>("eth_call", raw)
}

pub(super) fn parse_estimate_params(raw: Option<&[u8]>) -> Result<ParsedSimulation, RpcError> {
    parse_sim_params::<3>("eth_estimateGas", raw)
}

fn parse_sim_params<const MAX_ARGS: usize>(
    method: &'static str,
    raw: Option<&[u8]>,
) -> Result<ParsedSimulation, RpcError> {
    let raw = raw.ok_or(RpcError::MissingParams)?;
    let mut de = serde_json::Deserializer::from_slice(raw);
    let parsed = de::DeserializeSeed::deserialize(SimParamsSeed::<MAX_ARGS>, &mut de)
        .map_err(|_| RpcError::InvalidParams)?;
    de.end().map_err(|_| RpcError::InvalidParams)?;

    let RawSimParams::Present(fields) = parsed else {
        return Err(RpcError::MissingParams);
    };
    let RawSimFields { request, block_id, state_overrides, block_overrides } = *fields;

    let caller = match request.from {
        Some(text) => parse_address20(&text).map_err(|_| RpcError::InvalidParams)?,
        None => [0u8; 20],
    };
    let kind = match request.to {
        Some(text) => TxKind::Call(parse_address20(&text).map_err(|_| RpcError::InvalidParams)?),
        None => TxKind::Create,
    };
    let requested_gas = request.gas.as_deref().map(parse_hex_u64).transpose()?;
    let explicit_gas_price = request.gas_price.as_deref().map(parse_hex_u256).transpose()?;
    let max_fee_per_gas = request.max_fee_per_gas.as_deref().map(parse_hex_u256).transpose()?;
    let max_priority_fee_per_gas = request
        .max_priority_fee_per_gas
        .as_deref()
        .map(parse_hex_u256)
        .transpose()?;

    if explicit_gas_price.is_some()
        && (max_fee_per_gas.is_some() || max_priority_fee_per_gas.is_some())
    {
        return Err(RpcError::InvalidParams);
    }
    if let (Some(max_fee), Some(tip)) = (max_fee_per_gas, max_priority_fee_per_gas)
        && tip > max_fee
    {
        return Err(RpcError::InvalidParams);
    }

    let value = match request.value.as_deref() {
        Some(text) => parse_hex_u256(text)?,
        None => U256::ZERO,
    };
    let data = match (request.data.as_deref(), request.input.as_deref()) {
        (Some(d), Some(i)) => {
            let d_bytes = parse_hex_bytes(d)?;
            let i_bytes = parse_hex_bytes(i)?;
            if d_bytes != i_bytes {
                return Err(RpcError::InvalidParams);
            }
            d_bytes
        }
        (Some(d), None) => parse_hex_bytes(d)?,
        (None, Some(i)) => parse_hex_bytes(i)?,
        (None, None) => Vec::new(),
    };
    if let Some(nonce) = request.nonce.as_deref() {
        let _ = parse_hex_u64(nonce)?;
    }
    let chain_id = request.chain_id.as_deref().map(parse_hex_u64).transpose()?;
    if let Some(tx_type) = request.tx_type.as_deref() {
        let ty = parse_hex_u64(tx_type)?;
        if ty > u64::from(u8::MAX) {
            return Err(RpcError::InvalidParams);
        }
    }

    let mut access_list = Vec::new();
    if let Some(items) = request.access_list {
        for item in items {
            let address = parse_address20(&item.address).map_err(|_| RpcError::InvalidParams)?;
            let mut slots = Vec::with_capacity(item.storage_keys.len());
            for key in &item.storage_keys {
                let slot = parse_exact_hash32(key)?;
                slots.push(slot);
            }
            access_list.push(AccessListItem { address, slots });
        }
    }

    let mut auth_items = 0u64;
    if let Some(items) = request.authorization_list {
        for item in &items {
            // Only the number of entries counts here: `src/evm` does not follow a delegation.
            let _ = (&item.chain_id, &item.address, &item.nonce, &item.r, &item.s);
            let parities = [&item.y_parity, &item.v];
            // The parity is an 8-bit quantity; a value above 1 only fails the later recovery.
            if parities.iter().all(|parity| parity.is_none())
                || parities.into_iter().flatten().any(|Quantity(parity)| *parity > U256::from_u64(0xff))
            {
                return Err(RpcError::InvalidParams);
            }
        }
        auth_items = items.len() as u64;
    }

    // #115 decodes the block argument and then never reads it: every simulation runs on the
    // current state (0x2a2a0e0, 0x2a225c0; RE-012-i11361-simulation-context).
    match block_id {
        None => {}
        Some(RawBlockParam::Tag(text)) => {
            parse_block_id_text(&text).map_err(|_| RpcError::InvalidParams)?;
        }
        Some(RawBlockParam::Object(obj)) => {
            match (obj.block_number, obj.block_hash, obj.require_canonical) {
                (Some(text), None, None) => {
                    rpc_params::block_number(&text)?;
                }
                (None, Some(hash_text), _) => {
                    parse_exact_hash32(&hash_text)?;
                }
                _ => return Err(RpcError::InvalidParams),
            }
        }
    }

    Ok(ParsedSimulation {
        method,
        caller,
        kind,
        requested_gas,
        max_fee_per_gas,
        max_priority_fee_per_gas,
        explicit_gas_price,
        value,
        data,
        chain_id,
        access_list,
        auth_items,
        block_overrides: block_overrides.unwrap_or_default(),
        state_overrides: state_overrides.unwrap_or_default(),
    })
}

fn parse_hex_u64(text: &str) -> Result<u64, RpcError> {
    let digits = text.strip_prefix("0x").ok_or(RpcError::InvalidParams)?;
    if digits.is_empty() || digits.len() > 16 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RpcError::InvalidParams);
    }
    u64::from_str_radix(digits, 16).map_err(|_| RpcError::InvalidParams)
}

fn parse_hex_u256(text: &str) -> Result<U256, RpcError> {
    let digits = text.strip_prefix("0x").ok_or(RpcError::InvalidParams)?;
    if digits.is_empty() || digits.len() > 64 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RpcError::InvalidParams);
    }
    let padded = format!("{digits:0>64}");
    let bytes = parse_hex_32(&padded).ok_or(RpcError::InvalidParams)?;
    Ok(U256::from_be_bytes(bytes))
}

fn parse_exact_hash32(text: &str) -> Result<B256, RpcError> {
    let digits = text.strip_prefix("0x").ok_or(RpcError::InvalidParams)?;
    if digits.len() != 64 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RpcError::InvalidParams);
    }
    parse_hex_32(digits).ok_or(RpcError::InvalidParams)
}

fn parse_hex_bytes(text: &str) -> Result<Vec<u8>, RpcError> {
    let digits = text.strip_prefix("0x").ok_or(RpcError::InvalidParams)?;
    if !digits.len().is_multiple_of(2) || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RpcError::InvalidParams);
    }
    let mut out = Vec::with_capacity(digits.len() / 2);
    for chunk in digits.as_bytes().chunks_exact(2) {
        let hi = hex_nibble(chunk[0]).ok_or(RpcError::InvalidParams)?;
        let lo = hex_nibble(chunk[1]).ok_or(RpcError::InvalidParams)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

struct PreparedExecution<'a> {
    db: EngineEvmDb<'a>,
    read_provider: ReadPrecompiles<'a>,
    ctx: ExecContext,
    breakdown: evm::Mode13GasBreakdown,
    gas_cap: u64,
    effective_price: U256,
    max_fee: U256,
    /// Gas limit of the simulated block.
    block_gas: u64,
}

impl ParsedSimulation {
    fn prepare<'a>(
        &self,
        engine: &'a NodeEngine,
        chain_id: u64,
    ) -> Result<PreparedExecution<'a>, RpcError> {
        if let Some(req_chain_id) = self.chain_id
            && req_chain_id != chain_id
        {
            return Err(RpcError::InvalidParams);
        }
        let mut db = EngineEvmDb::new(engine);
        db.overlay = self.state_overrides.apply(&db).map_err(|error| match error {
            OverrideError::Invalid(text) => RpcError::InvalidOverride(text),
            OverrideError::Delegation => RpcError::Unavailable(self.method),
        })?;

        let is_create = self.kind == TxKind::Create;
        if is_create && self.data.len() > MAX_INITCODE_SIZE {
            return Err(RpcError::Rejected("max initcode size exceeded".to_string()));
        }

        let mut gas_input = Mode13GasInput::from_calldata(&self.data, is_create);
        gas_input.access_addresses = self.access_list.len() as u64;
        gas_input.access_slots = self.access_list.iter().map(|i| i.slots.len() as u64).sum();
        gas_input.auth_items = self.auth_items;
        let breakdown = compute_mode13_gas(gas_input)
            .ok_or_else(|| RpcError::Execution("intrinsic gas overflow".to_string()))?;

        // #115 `0x433dc40`, called with flag 1 by both adapters (0x2a099d6, 0x2a0715e): the
        // environment is that of the next big block, whatever the caller asked for.
        let next_fee = gas_price_quote(engine.latest_evm_parent_gas(true))
            .ok_or_else(|| RpcError::Execution("base fee overflow".into()))?;
        let mut block = BlockContext {
            number: engine.evm_head().saturating_add(1),
            timestamp: engine.exchange_time_ms() / 1_000,
            coinbase: [0u8; 20],
            gas_limit: BIG_BLOCK_GAS_LIMIT,
            base_fee: U256::from_u64(next_fee),
            prevrandao: [0u8; 32],
            chain_id,
            blob_base_fee: U256::ONE,
            spec: HyperEvmSpecId::NODE_115,
        };
        db.block_hashes =
            self.block_overrides.apply(&mut block).ok_or(RpcError::Unavailable(self.method))?;
        let (base_fee, block_gas) = (block.base_fee, block.gas_limit);
        let (max_fee, effective_price) = if let Some(price) = self.explicit_gas_price {
            (price, price)
        } else if let Some(max_fee) = self.max_fee_per_gas {
            let tip = self.max_priority_fee_per_gas.unwrap_or(U256::ZERO);
            let eff = core::cmp::min(max_fee, base_fee.checked_add(tip).unwrap_or(U256::MAX));
            (max_fee, eff)
        } else if let Some(tip) = self.max_priority_fee_per_gas {
            let eff = base_fee.checked_add(tip).unwrap_or(U256::MAX);
            (eff, eff)
        } else {
            (U256::ZERO, U256::ZERO)
        };

        let caller_balance = db
            .basic(&self.caller)
            .map(|info| info.balance)
            .unwrap_or(U256::ZERO);

        // #115 `0x2a09b53`: normalize omitted or >30M gas to `30_000_000`.
        // #115 `0x2a0a59e` vs `0x2a076fd..0x2a078c3`:
        // - `eth_call` gates `0x2a2fd10` (caller balance allowance) on `gas == None`,
        //   rejecting explicit `gas` when `caller_balance < gas * max_fee + value`.
        // - `eth_estimateGas` applies `0x2a2fd10` whenever `max_fee > 0` and caps
        //   `hi = min(requested_gas.min(30_000_000), allowance)`.
        let gas_cap = if self.method == "eth_estimateGas" {
            let cap = self.requested_gas.unwrap_or(CALL_GAS_CAP).min(CALL_GAS_CAP);
            if !max_fee.is_zero() {
                let remaining = caller_balance
                    .checked_sub(self.value)
                    .ok_or_else(|| insufficient_funds(caller_balance, self.value))?;
                let (allowance, _) = remaining.div_rem(max_fee);
                cap.min(allowance.to_u64().unwrap_or(u64::MAX))
            } else {
                cap
            }
        } else {
            match self.requested_gas {
                Some(gas) => gas.min(CALL_GAS_CAP),
                None => {
                    if !max_fee.is_zero() {
                        let remaining = caller_balance
                            .checked_sub(self.value)
                            .ok_or_else(|| insufficient_funds(caller_balance, self.value))?;
                        let (allowance, _) = remaining.div_rem(max_fee);
                        allowance.to_u64().unwrap_or(u64::MAX).min(CALL_GAS_CAP)
                    } else {
                        CALL_GAS_CAP
                    }
                }
            }
        };

        let ctx = ExecContext { block, origin: self.caller, gas_price: effective_price };

        Ok(PreparedExecution {
            db,
            read_provider: ReadPrecompiles::new(engine),
            ctx,
            breakdown,
            gas_cap,
            effective_price,
            max_fee,
            block_gas,
        })
    }

    fn simulate(
        &self,
        prep: &PreparedExecution<'_>,
        gas_limit: u64,
    ) -> Result<SimResult, RpcError> {
        let no_floor = prep.ctx.block.spec < HyperEvmSpecId::Prague;
        match admit_mode13_gas(prep.breakdown, gas_limit, no_floor) {
            Mode13GasAdmission::Admitted => {}
            Mode13GasAdmission::InitialExceedsLimit | Mode13GasAdmission::FloorExceedsLimit => {
                return Ok(SimResult::IntrinsicGasTooLow);
            }
        }

        let mut journal = Journal::new(&prep.db);
        // The executor wants the whole gas limit at the highest price and the value up front.
        let want = U256::from_u64(gas_limit)
            .checked_mul(prep.max_fee)
            .and_then(|fee| fee.checked_add(self.value))
            .unwrap_or(U256::MAX);
        let have = journal.balance(&self.caller);
        let upfront_charge = U256::from_u64(gas_limit).wrapping_mul(prep.effective_price);
        if have < want || journal.sub_balance(&self.caller, upfront_charge).is_err() {
            return Err(insufficient_funds(have, want));
        }

        let mut precompiles = HyperEvmPrecompiles {
            spec: prep.ctx.block.spec,
            read_provider: Some(&prep.read_provider),
        };
        journal.warm_address(&self.caller);
        journal.warm_address(&prep.ctx.block.coinbase);
        for addr in precompiles.warm_addresses() {
            journal.warm_address(&addr);
        }
        for item in &self.access_list {
            journal.warm_address(&item.address);
            for slot in &item.slots {
                journal.warm_slot(&item.address, &U256::from_be_bytes(*slot));
            }
        }

        let exec_gas = gas_limit - prep.breakdown.initial;
        let mut machine = Machine::new(journal, &prep.ctx, &mut precompiles);
        let outcome = match self.kind {
            TxKind::Call(to) => {
                machine.journal.bump_nonce(&self.caller);
                machine.journal.warm_address(&to);
                machine.call(CallInputs {
                    kind: CallKind::Call,
                    caller: self.caller,
                    target: to,
                    code_address: to,
                    value: self.value,
                    transfers_value: true,
                    input: Rc::new(self.data.clone()),
                    gas: exec_gas,
                    is_static: false,
                    depth: 0,
                })
            }
            TxKind::Create => machine.create(CreateInputs {
                caller: self.caller,
                value: self.value,
                init_code: self.data.clone(),
                gas: exec_gas,
                scheme: CreateScheme::Create,
                depth: 0,
            }),
        };

        let outcome = match outcome {
            Ok(outcome) => outcome,
            Err(Fatal::UnimplementedPrecompile(addr)) => {
                return Err(RpcError::Execution(format!(
                    "unimplemented precompile {}",
                    format_hex_20(&addr)
                )));
            }
        };

        if prep.read_provider.missing() {
            return Err(RpcError::Unavailable(self.method));
        }

        // As the block executor accounts it: EIP-3529 refund cap and, from Prague on, EIP-7623 floor.
        let spent = gas_limit - outcome.gas_left;
        let gas = ResultGas {
            spent,
            state_spent: 0,
            refunded: (machine.journal.refund().max(0) as u64).min(spent / 5),
            floor: if no_floor { 0 } else { prep.breakdown.floor },
        };

        // For contract creation (`to: null`), `Machine::create` stores deployed bytecode
        // in the journal and leaves `outcome.output` empty; return the deployed bytecode.
        let output = match outcome.created {
            Some(addr) if outcome.kind == ExitKind::Success => {
                (*machine.journal.code(&addr)).clone()
            }
            _ => outcome.output,
        };
        // Ephemeral journal is dropped without committing.
        Ok(SimResult::Outcome { exit: outcome.kind, output, gas })
    }
}

enum SimResult {
    IntrinsicGasTooLow,
    Outcome { exit: ExitKind, output: Vec<u8>, gas: ResultGas },
}

/// Run `eth_call` through `src/evm` without mutating `engine`.
pub(super) fn execute_eth_call(
    parsed: &ParsedSimulation,
    engine: &NodeEngine,
    chain_id: u64,
) -> Result<String, RpcError> {
    let prep = parsed.prepare(engine, chain_id)?;
    match parsed.simulate(&prep, prep.gas_cap)? {
        SimResult::IntrinsicGasTooLow => Err(RpcError::Execution("intrinsic gas too low".into())),
        SimResult::Outcome { exit: ExitKind::Success, output, .. } => {
            Ok(format!("\"{}\"", format_result_bytes(&output)))
        }
        // 0x2a2ac62..0x2a2ac84: the gas that a halt reports is the gas used.
        SimResult::Outcome { exit, output, gas } => Err(failure(exit, output, gas.used())),
    }
}

/// Run `eth_estimateGas` as #115 does (`0x2a07040`, `RE-012-i11361-estimate-gas-search`): a plain
/// transfer is tried at 21,000 gas, then the transaction runs at the highest limit, and
/// `gas_search` narrows the interval. `engine` is not changed.
pub(super) fn execute_eth_estimate_gas(
    parsed: &ParsedSimulation,
    engine: &NodeEngine,
    chain_id: u64,
) -> Result<String, RpcError> {
    let prep = parsed.prepare(engine, chain_id)?;
    let highest = prep.gas_cap;

    // The request's own gas limit does not bound this run (0x2a078e5), and its error is dropped.
    let plain_transfer = parsed.data.is_empty()
        && matches!(parsed.kind, TxKind::Call(to) if prep.db.basic(&to).is_none_or(
            |info| info.code_hash == KECCAK_EMPTY || info.code_hash == [0u8; 32]));
    if plain_transfer
        && let Ok(SimResult::Outcome { exit: ExitKind::Success, .. }) =
            parsed.simulate(&prep, TRANSFER_GAS)
    {
        return Ok(format!("\"0x{TRANSFER_GAS:x}\""));
    }

    let first = match parsed.simulate(&prep, highest)? {
        SimResult::Outcome { exit: ExitKind::Success, gas, .. } => gas,
        // 0x2a083f1..0x2a08409
        SimResult::IntrinsicGasTooLow => {
            return Err(RpcError::Execution(format!("gas required exceeds allowance ({highest})")));
        }
        // 0x2a0800a: with a gas limit or a price in the request, #115 runs a reverted transaction
        // once more at the block gas limit (0x2a05ac0) to see whether the limit was the cause.
        SimResult::Outcome { exit: ExitKind::Revert, .. }
            if parsed.requested_gas.is_some() || parsed.explicit_gas_price.is_some() =>
        {
            return Err(match parsed.simulate(&prep, prep.block_gas)? {
                SimResult::Outcome { exit: ExitKind::Success, .. } => out_of_gas(highest),
                SimResult::Outcome { exit, output, .. } => failure(exit, output, highest),
                SimResult::IntrinsicGasTooLow => RpcError::Execution("intrinsic gas too low".into()),
            });
        }
        SimResult::Outcome { exit, output, .. } => return Err(failure(exit, output, highest)),
    };
    let estimate = gas_search::search(
        highest,
        first,
        || RpcError::Execution("intrinsic gas too low".into()),
        |limit| {
            Ok(match parsed.simulate(&prep, limit)? {
                SimResult::IntrinsicGasTooLow => Trial::BelowIntrinsic,
                SimResult::Outcome { exit: ExitKind::Success, gas, .. } => Trial::Success(gas),
                SimResult::Outcome { gas, .. } => Trial::Failure(gas),
            })
        },
    )?;
    Ok(format!("\"0x{estimate:x}\""))
}

/// The error of a transaction that did not succeed; `gas` is the figure an out-of-gas text gives.
fn failure(exit: ExitKind, output: Vec<u8>, gas: u64) -> RpcError {
    match exit {
        ExitKind::Halt(halt) => RpcError::Rejected(halt_message(halt, gas)),
        ExitKind::Revert | ExitKind::Success => {
            RpcError::ExecutionReverted {
                message: action_wire::error_display::revert_message(&output),
                data: output,
            }
        }
    }
}

fn out_of_gas(gas: u64) -> RpcError {
    RpcError::Rejected(halt_message(Halt::OutOfGas, gas))
}

fn insufficient_funds(have: U256, want: U256) -> RpcError {
    RpcError::Rejected(format!(
        "insufficient funds for gas * price + value: have {} want {}",
        decimal(have),
        decimal(want)
    ))
}

fn decimal(mut value: U256) -> String {
    let mut digits = Vec::new();
    loop {
        let (rest, digit) = value.div_rem(U256::from_u64(10));
        digits.push(b'0' + digit.to_u64().unwrap_or(0) as u8);
        value = rest;
        if value.is_zero() {
            break;
        }
    }
    digits.iter().rev().map(|digit| char::from(*digit)).collect()
}

/// #115's text of a halt: the kind of out of gas (`RE-012-i11361-out-of-gas-kinds`) or the halt's
/// name (`0x5bd8880`, `RE-012-i11361-simulation-errors`), with the reason of a precompile
/// (`RE-012-i11361-precompile-failure-texts`).
fn halt_message(halt: Halt, gas: u64) -> String {
    let name = match halt {
        Halt::OutOfGas => return format!("out of gas: gas required exceeds: {gas}"),
        Halt::MemoryOutOfGas => return format!("out of gas: gas exhausted during memory expansion: {gas}"),
        Halt::PrecompileOutOfGas => {
            return format!("out of gas: gas exhausted during precompiled contract execution: {gas}");
        }
        Halt::InvalidOperand => return format!("out of gas: invalid operand to an opcode: {gas}"),
        Halt::InvalidOpcode(0xfe) => "InvalidFEOpcode",
        Halt::InvalidOpcode(_) => "OpcodeNotFound",
        Halt::StackUnderflow => "StackUnderflow",
        Halt::StackOverflow => "StackOverflow",
        Halt::InvalidJump => "InvalidJump",
        Halt::WriteProtection => "StateChangeDuringStaticCall",
        Halt::OutOfOffset => "OutOfOffset",
        Halt::CallTooDeep => "CallTooDeep",
        Halt::InsufficientBalance => "OutOfFunds",
        Halt::CreateCollision => "CreateCollision",
        Halt::CreateContractSizeLimit => "CreateContractSizeLimit",
        Halt::CreateInitCodeSizeLimit => "CreateInitCodeSizeLimit",
        Halt::CreateContractStartingWithEF => "CreateContractStartingWithEF",
        Halt::NonceOverflow => return "nonce has max value".to_string(),
        Halt::PrecompileFailure(None) => "PrecompileError",
        Halt::PrecompileFailure(Some(error)) => {
            return format!("EVM error: PrecompileErrorWithContext({:?})", error.text());
        }
    };
    format!("EVM error: {name}")
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;

    const HALTS: &str =
        include_str!("../../../../research/work-items/RE-012-i11361-simulation-errors/halt-vectors.tsv");
    const REVERTS: &str =
        include_str!("../../../../research/work-items/RE-012-i11361-simulation-errors/revert-vectors.tsv");

    fn error(error: &RpcError) -> Value {
        serde_json::from_str::<Value>(&error.response("1")).unwrap()["error"].clone()
    }

    #[test]
    fn halts_answer_as_115_does() {
        let halts = [
            (0, Halt::OutOfGas),
            (1, Halt::InvalidOpcode(0x0c)),
            (2, Halt::InvalidOpcode(0xfe)),
            (3, Halt::InvalidJump),
            (5, Halt::StackUnderflow),
            (6, Halt::StackOverflow),
            (7, Halt::OutOfOffset),
            (8, Halt::CreateCollision),
            (9, Halt::PrecompileFailure(None)),
            (11, Halt::NonceOverflow),
            (12, Halt::CreateContractSizeLimit),
            (13, Halt::CreateContractStartingWithEF),
            (14, Halt::CreateInitCodeSizeLimit),
            (16, Halt::WriteProtection),
            (18, Halt::InsufficientBalance),
            (19, Halt::CallTooDeep),
        ];
        for (reason, halt) in halts {
            let row: Vec<&str> = HALTS
                .lines()
                .map(|line| line.split('\t').collect::<Vec<_>>())
                .find(|row| row[0] == reason.to_string() && row[1] == "0")
                .unwrap();
            let got = error(&failure(ExitKind::Halt(halt), vec![], 43_000));
            assert_eq!(got["code"].to_string(), row[2], "{halt:?}");
            assert_eq!(got["message"], row[3].replace("{gas}", "43000"), "{halt:?}");
            assert!(got.get("data").is_none());
        }
    }

    #[test]
    fn reverts_answer_as_115_does() {
        let mut count = 0;
        for line in REVERTS.lines().skip(1) {
            let row: Vec<&str> = line.split('\t').collect();
            let output = evm_rpc::decode_raw_tx_hex(format!("0x{}", row[0].trim_matches('-')).as_bytes()).unwrap();
            let got = error(&failure(ExitKind::Revert, output, 0));
            assert_eq!(got["code"].to_string(), row[1]);
            assert_eq!(got["message"], serde_json::from_str::<Value>(row[2]).unwrap(), "{line}");
            assert_eq!(got.get("data").map_or("-".into(), Value::to_string), row[3]);
            count += 1;
        }
        assert_eq!(count, 34);
    }

    #[test]
    fn authorization_list_counts_toward_intrinsic_gas() {
        // One EIP-7702 authorization adds 25_000 intrinsic gas
        // (`evm::gas` mode-13 schedule), as the evm-rpc handler counts it.
        // Dropping the field estimates a plain 21_000 transfer for a
        // transaction whose intrinsic gas is 46_000.
        let to = format!("0x{}", "22".repeat(20));
        let raw = format!(
            r#"[{{"to":"{to}","authorizationList":[{{"chainId":"0x3e7","address":"{to}","nonce":"0x0","yParity":"0x0","r":"0x1","s":"0x1"}}]}}]"#
        );
        let parsed = parse_estimate_params(Some(raw.as_bytes())).ok().expect("estimate params parse");
        assert_eq!(parsed.auth_items, 1);
        let mut input = Mode13GasInput::from_calldata(&parsed.data, false);
        input.auth_items = parsed.auth_items;
        assert_eq!(compute_mode13_gas(input).unwrap().initial, 46_000);
    }

    #[test]
    fn malformed_authorization_list_is_invalid_params() {
        let to = format!("0x{}", "22".repeat(20));
        for auth in [
            "[123]".to_string(),
            "[null]".to_string(),
            format!(r#"[{{"chainId":"0x3e7","address":"{to}"}}]"#),
            format!(r#"[{{"chainId":"0x3e7","address":"0xzz","nonce":"0x0","yParity":"0x0","r":"0x1","s":"0x1"}}]"#),
            format!(r#"[{{"chainId":"0x3e7","address":"{to}","nonce":"0x0","yParity":"0x100","r":"0x1","s":"0x1"}}]"#),
            format!(r#"[{{"chainId":"0x3e7","address":"{to}","nonce":"0x0","r":"0x1","s":"0x1"}}]"#),
        ] {
            let raw = format!(r#"[{{"to":"{to}","authorizationList":{auth}}}]"#);
            assert!(parse_estimate_params(Some(raw.as_bytes())).is_err(), "{auth}");
        }
        // #115 also takes `v`, an unknown field, JSON integers and a 256-bit chain id.
        for auth in [
            format!(r#"[{{"chainId":"0x10000000000000000","address":"{to}","nonce":0,"v":"0x1b","r":1,"s":1}}]"#),
            format!(r#"[{{"chainId":999,"address":"{to}","nonce":"0x0","yParity":"0x2","r":"0x1","s":"0x1","x":0}}]"#),
        ] {
            let raw = format!(r#"[{{"to":"{to}","authorizationList":{auth}}}]"#);
            let parsed = parse_estimate_params(Some(raw.as_bytes())).ok().expect("authorization is read");
            assert_eq!(parsed.auth_items, 1, "{auth}");
        }
    }

    #[test]
    fn insufficient_funds_gives_both_amounts() {
        let mut want = [0u8; 32]; // 2^192 + 2^127 + 5
        (want[7], want[16], want[31]) = (1, 0x80, 5);
        let want = U256::from_be_bytes(want);
        assert_eq!(
            error(&insufficient_funds(U256::ZERO, want))["message"],
            "insufficient funds for gas * price + value: have 0 want 6277101735386680764005930606668135647834042748179918618629"
        );
    }
}
