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
//! - Mode-13 intrinsic gas and EIP-7623 calldata floor (`evm::gas::{compute_mode13_gas,
//!   admit_mode13_gas}`).
//! - Standard + HyperEVM read precompiles (`evm::HyperEvmPrecompiles`): supports
//!   `0x02` (SHA-256), `0x04` (Identity), and `0x0809` (`L1BlockNumber`); any other
//!   unimplemented precompile fails explicitly instead of silently returning `0x`.
//! - Execution runs against an ephemeral `evm::journal::Journal` over `&NodeEngine`
//!   and is never committed back to persistent state.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt;
use std::rc::Rc;

use evm::db_adapter::{AccountInfo, EvmDatabase, KECCAK_EMPTY};
use evm::fork_state::HyperEvmSpecId;
use evm::gas::{Mode13GasAdmission, Mode13GasInput, admit_mode13_gas, compute_mode13_gas};
use evm::interpreter::{
    BlockContext, CallInputs, CallKind, CreateInputs, CreateScheme, ExecContext, ExitKind, Fatal,
    Halt, MAX_INITCODE_SIZE, Machine,
};
use evm::journal::Journal;
use evm::result_hex::format_result_bytes;
use evm::system::{BIG_BLOCK_GAS_LIMIT, IntegerReadInput};
use evm::{
    AccessListItem, Address, B256, HyperEvmPrecompiles, MIN_BASE_FEE_WEI, ReadPrecompileProvider,
    TxKind, U256, keccak256,
};
use evm_rpc::{BlockIdText, parse_block_id_text};
use node115_base::address_text::parse_address20;
use serde::de::{self, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use serde_json::Value;

use crate::engine::{NodeEngine, format_hex_20, parse_hex_32};

use super::rpc_params::{self, RpcError};

/// `#115` `eth_call` / `eth_estimateGas` upper gas cap (`0x2a09b53` = `30_000_000`).
const CALL_GAS_CAP: u64 = BIG_BLOCK_GAS_LIMIT;

/// ABI selector for `Error(string)`: `keccak256("Error(string)")[..4]`.
const ERROR_STRING_SELECTOR: [u8; 4] = [0x08, 0xc3, 0x79, 0xa0];

/// Read-only `EvmDatabase` view over `&NodeEngine`.
///
/// Mirrors `NodeEngine::evm_code` and `NodeEngine::evm_storage_slot` by overlaying
/// any `evm_kvs` `code:` / `stor:` entries on top of `NodeEngine::evm_state()`.
struct EngineEvmDb<'a> {
    engine: &'a NodeEngine,
    /// Cache of `evm_kvs` `code:` bytecodes keyed by `keccak256(code)`, populated
    /// lazily whenever `basic(address)` observes an `evm_kvs` code override.
    kv_codes: RefCell<BTreeMap<B256, Vec<u8>>>,
}

impl<'a> EngineEvmDb<'a> {
    fn new(engine: &'a NodeEngine) -> Self {
        Self { engine, kv_codes: RefCell::new(BTreeMap::new()) }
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
        if let Some(code) = self.kv_codes.borrow().get(code_hash) {
            return code.clone();
        }
        EvmDatabase::code_by_hash(self.engine.evm_state(), code_hash)
    }

    fn storage(&self, address: &Address, slot: &U256) -> U256 {
        let bytes = self
            .engine
            .evm_storage_slot(*address, slot.to_be_bytes())
            .unwrap_or([0u8; 32]);
        U256::from_be_bytes(bytes)
    }

    fn block_hash(&self, number: u64) -> B256 {
        if let Some(block) = self.engine.evm_block_at(number) {
            return block.hash;
        }
        let recorded = EvmDatabase::block_hash(self.engine.evm_state(), number);
        if recorded != [0u8; 32] {
            recorded
        } else {
            self.engine.block_digest_at_height(number).unwrap_or([0u8; 32])
        }
    }
}

/// Read-precompile provider answering `0x0809` (`L1BlockNumber`) from `NodeEngine`.
struct EngineReadProvider {
    l1_block: u64,
}

impl ReadPrecompileProvider for EngineReadProvider {
    fn query_read_precompile(
        &self,
        suffix: u16,
        _raw_input: &[u8],
        _decoded_integer: Option<IntegerReadInput>,
    ) -> Result<Vec<u8>, String> {
        if suffix == 0x0809 {
            let mut out = vec![0u8; 32];
            out[24..32].copy_from_slice(&self.l1_block.to_be_bytes());
            Ok(out)
        } else {
            Err(format!("read precompile 0x{suffix:04x} is not available"))
        }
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
    state_overrides: Option<Value>,
    block_overrides: Option<Value>,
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
                let state_overrides = seq.next_element::<Option<Value>>()?.flatten();
                let block_overrides = if MAX_ARGS >= 4 {
                    seq.next_element::<Option<Value>>()?.flatten()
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
                let mut state_overrides: Option<Option<Value>> = None;
                let mut block_overrides: Option<Option<Value>> = None;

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

/// Validated block selector for a simulation call.
enum BlockTarget {
    Latest,
    Height(u64),
    Hash(B256),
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
    block: BlockTarget,
    has_overrides: bool,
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

    let block = match block_id {
        None => BlockTarget::Latest,
        Some(RawBlockParam::Tag(text)) => match parse_block_id_text(&text) {
            Ok(BlockIdText::Hash(hash)) => BlockTarget::Hash(hash),
            Ok(BlockIdText::Number(selector)) => match selector.raw_mode {
                3 => BlockTarget::Height(0),
                _ => match selector.number {
                    None => BlockTarget::Latest,
                    Some(height) => BlockTarget::Height(height),
                },
            },
            Err(_) => return Err(RpcError::InvalidParams),
        },
        Some(RawBlockParam::Object(obj)) => {
            match (obj.block_number, obj.block_hash, obj.require_canonical) {
                (Some(text), None, None) => match rpc_params::block_number(&text)? {
                    None => BlockTarget::Latest,
                    Some(height) => BlockTarget::Height(height),
                },
                (None, Some(hash_text), _) => BlockTarget::Hash(parse_exact_hash32(&hash_text)?),
                _ => return Err(RpcError::InvalidParams),
            }
        }
    };

    let has_state_overrides = validate_override_object(state_overrides.as_ref())?;
    let has_block_overrides = validate_override_object(block_overrides.as_ref())?;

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
        block,
        has_overrides: has_state_overrides || has_block_overrides,
    })
}

fn validate_override_object(value: Option<&Value>) -> Result<bool, RpcError> {
    match value {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Object(map)) => Ok(!map.is_empty()),
        Some(_) => Err(RpcError::InvalidParams),
    }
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
    read_provider: EngineReadProvider,
    ctx: ExecContext,
    breakdown: evm::Mode13GasBreakdown,
    gas_cap: u64,
    effective_price: U256,
    max_fee: U256,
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
        if self.has_overrides {
            return Err(RpcError::Unavailable(self.method));
        }

        // Only current tip state is held.
        match self.block {
            BlockTarget::Latest => {}
            BlockTarget::Height(height) if height == engine.latest_height() => {}
            BlockTarget::Hash(hash) if engine.matches_tip_block_hash(hash) => {}
            BlockTarget::Height(_) | BlockTarget::Hash(_) => {
                return Err(RpcError::Unavailable(self.method));
            }
        }

        let is_create = self.kind == TxKind::Create;
        if is_create && self.data.len() > MAX_INITCODE_SIZE {
            return Err(RpcError::Execution("max initcode size exceeded".to_string()));
        }

        let mut gas_input = Mode13GasInput::from_calldata(&self.data, is_create);
        gas_input.access_addresses = self.access_list.len() as u64;
        gas_input.access_slots = self.access_list.iter().map(|i| i.slots.len() as u64).sum();
        let breakdown = compute_mode13_gas(gas_input)
            .ok_or_else(|| RpcError::Execution("intrinsic gas overflow".to_string()))?;

        let tip_block = engine.evm_block_at(engine.latest_height());
        let base_fee = U256::from_u64(
            tip_block.map_or(MIN_BASE_FEE_WEI, |block| block.base_fee_per_gas),
        );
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

        let db = EngineEvmDb::new(engine);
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
                let remaining = caller_balance.checked_sub(self.value).ok_or_else(|| {
                    RpcError::Execution("insufficient funds for gas * price + value".into())
                })?;
                let (allowance, _) = remaining.div_rem(max_fee);
                cap.min(allowance.to_u64().unwrap_or(u64::MAX))
            } else {
                cap
            }
        } else {
            match self.requested_gas {
                Some(gas) => {
                    let capped = gas.min(CALL_GAS_CAP);
                    if !max_fee.is_zero() {
                        let upfront = U256::from_u64(capped)
                            .checked_mul(max_fee)
                            .and_then(|fee| fee.checked_add(self.value))
                            .ok_or_else(|| {
                                RpcError::Execution(
                                    "insufficient funds for gas * price + value".into(),
                                )
                            })?;
                        if caller_balance < upfront {
                            return Err(RpcError::Execution(
                                "insufficient funds for gas * price + value".into(),
                            ));
                        }
                    }
                    capped
                }
                None => {
                    if !max_fee.is_zero() {
                        let remaining = caller_balance.checked_sub(self.value).ok_or_else(|| {
                            RpcError::Execution("insufficient funds for gas * price + value".into())
                        })?;
                        let (allowance, _) = remaining.div_rem(max_fee);
                        allowance.to_u64().unwrap_or(u64::MAX).min(CALL_GAS_CAP)
                    } else {
                        CALL_GAS_CAP
                    }
                }
            }
        };

        let ctx = ExecContext {
            block: BlockContext {
                number: engine.latest_height(),
                timestamp: tip_block
                    .map_or_else(|| engine.exchange_time_ms() / 1_000, |block| block.timestamp),
                coinbase: [0u8; 20],
                gas_limit: tip_block
                    .map_or_else(|| engine.evm_block_gas_limit(), |block| block.gas_limit),
                base_fee,
                prevrandao: [0u8; 32],
                chain_id,
                blob_base_fee: U256::ONE,
                spec: HyperEvmSpecId::Prague,
            },
            origin: self.caller,
            gas_price: effective_price,
        };

        Ok(PreparedExecution {
            db,
            read_provider: EngineReadProvider { l1_block: engine.latest_height() },
            ctx,
            breakdown,
            gas_cap,
            effective_price,
            max_fee,
        })
    }

    fn simulate(
        &self,
        prep: &PreparedExecution<'_>,
        gas_limit: u64,
    ) -> Result<SimResult, RpcError> {
        match admit_mode13_gas(prep.breakdown, gas_limit, false) {
            Mode13GasAdmission::Admitted => {}
            Mode13GasAdmission::InitialExceedsLimit | Mode13GasAdmission::FloorExceedsLimit => {
                return Ok(SimResult::IntrinsicGasTooLow);
            }
        }

        let mut journal = Journal::new(&prep.db);
        if !prep.max_fee.is_zero() {
            let upfront_max = U256::from_u64(gas_limit)
                .checked_mul(prep.max_fee)
                .and_then(|fee| fee.checked_add(self.value));
            let Some(upfront_max) = upfront_max else {
                return Ok(SimResult::Outcome {
                    exit: ExitKind::Halt(Halt::InsufficientBalance),
                    output: Vec::new(),
                });
            };
            if journal.balance(&self.caller) < upfront_max {
                return Ok(SimResult::Outcome {
                    exit: ExitKind::Halt(Halt::InsufficientBalance),
                    output: Vec::new(),
                });
            }
            let upfront_charge = U256::from_u64(gas_limit).wrapping_mul(prep.effective_price);
            if journal.sub_balance(&self.caller, upfront_charge).is_err() {
                return Ok(SimResult::Outcome {
                    exit: ExitKind::Halt(Halt::InsufficientBalance),
                    output: Vec::new(),
                });
            }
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

        // For contract creation (`to: null`), `Machine::create` stores deployed bytecode
        // in the journal and leaves `outcome.output` empty; return the deployed bytecode.
        let output = match outcome.created {
            Some(addr) if outcome.kind == ExitKind::Success => {
                (*machine.journal.code(&addr)).clone()
            }
            _ => outcome.output,
        };
        // Ephemeral journal is dropped without committing.
        Ok(SimResult::Outcome { exit: outcome.kind, output })
    }
}

enum SimResult {
    IntrinsicGasTooLow,
    Outcome { exit: ExitKind, output: Vec<u8> },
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
        SimResult::Outcome { exit: ExitKind::Revert, output, .. } => {
            Err(RpcError::ExecutionReverted { message: revert_message(&output), data: output })
        }
        SimResult::Outcome { exit: ExitKind::Halt(halt), .. } => {
            Err(RpcError::Execution(halt_message(halt)))
        }
    }
}

/// Run `eth_estimateGas` through `src/evm` via exact binary search over `[lo, hi]`,
/// ensuring EIP-2200 stipends, EIP-150 63/64ths forwarding, EIP-3529 pre-refund gas,
/// and EIP-7623 calldata floor are all satisfied without mutating `engine`.
pub(super) fn execute_eth_estimate_gas(
    parsed: &ParsedSimulation,
    engine: &NodeEngine,
    chain_id: u64,
) -> Result<String, RpcError> {
    let prep = parsed.prepare(engine, chain_id)?;
    let mut lo = prep.breakdown.initial.max(prep.breakdown.floor);
    let mut hi = prep.gas_cap;

    if hi < lo {
        return Err(RpcError::Execution(format!("gas required exceeds allowance ({hi})")));
    }

    match parsed.simulate(&prep, hi)? {
        SimResult::IntrinsicGasTooLow => {
            return Err(RpcError::Execution(format!("gas required exceeds allowance ({hi})")));
        }
        SimResult::Outcome { exit: ExitKind::Success, .. } => {}
        SimResult::Outcome { exit: ExitKind::Revert, output, .. } => {
            return Err(RpcError::ExecutionReverted {
                message: revert_message(&output),
                data: output,
            });
        }
        SimResult::Outcome { exit: ExitKind::Halt(Halt::OutOfGas), .. } => {
            return Err(RpcError::Execution(format!("gas required exceeds allowance ({hi})")));
        }
        SimResult::Outcome { exit: ExitKind::Halt(halt), .. } => {
            return Err(RpcError::Execution(halt_message(halt)));
        }
    }

    if lo < hi {
        if matches!(
            parsed.simulate(&prep, lo)?,
            SimResult::Outcome { exit: ExitKind::Success, .. }
        ) {
            return Ok(format!("\"0x{lo:x}\""));
        }
        // Invariant: `lo` fails and `hi` succeeds; converges in <= 25 steps for 30M cap.
        while lo + 1 < hi {
            let mid = lo + (hi - lo) / 2;
            match parsed.simulate(&prep, mid)? {
                SimResult::Outcome { exit: ExitKind::Success, .. } => hi = mid,
                SimResult::IntrinsicGasTooLow | SimResult::Outcome { .. } => lo = mid,
            }
        }
    }

    Ok(format!("\"0x{hi:x}\""))
}

/// Format an EVM `REVERT` message, decoding standard ABI `Error(string)` when valid UTF-8.
fn revert_message(output: &[u8]) -> String {
    if let Some(reason) = decode_abi_error_string(output)
        && !reason.is_empty()
    {
        return format!("execution reverted: {reason}");
    }
    "execution reverted".to_string()
}

fn decode_abi_error_string(output: &[u8]) -> Option<&str> {
    if output.len() < 4 + 32 || output[..4] != ERROR_STRING_SELECTOR {
        return None;
    }
    let body = &output[4..];
    let offset = U256::from_be_bytes(body[..32].try_into().ok()?)
        .to_u64()
        .and_then(|v| usize::try_from(v).ok())?;
    let len_end = offset.checked_add(32)?;
    if len_end > body.len() {
        return None;
    }
    let str_len = U256::from_be_bytes(body[offset..len_end].try_into().ok()?)
        .to_u64()
        .and_then(|v| usize::try_from(v).ok())?;
    let str_end = len_end.checked_add(str_len)?;
    if str_end > body.len() {
        return None;
    }
    std::str::from_utf8(&body[len_end..str_end]).ok()
}

fn halt_message(halt: Halt) -> String {
    match halt {
        Halt::OutOfGas => "out of gas".to_string(),
        Halt::InvalidOpcode(op) => format!("invalid opcode: 0x{op:02x}"),
        Halt::StackUnderflow => "stack underflow".to_string(),
        Halt::StackOverflow => "stack overflow".to_string(),
        Halt::InvalidJump => "invalid jump destination".to_string(),
        Halt::WriteProtection => "write protection".to_string(),
        Halt::OutOfOffset => "out of offset".to_string(),
        Halt::CallTooDeep => "call depth exceeded".to_string(),
        Halt::InsufficientBalance => "insufficient funds for transfer".to_string(),
        Halt::CreateCollision => "create collision".to_string(),
        Halt::CreateContractSizeLimit => "max code size exceeded".to_string(),
        Halt::CreateInitCodeSizeLimit => "max initcode size exceeded".to_string(),
        Halt::CreateContractStartingWithEF => "invalid EF bytecode".to_string(),
        Halt::NonceOverflow => "nonce overflow".to_string(),
        Halt::PrecompileFailure => "precompile error".to_string(),
    }
}
