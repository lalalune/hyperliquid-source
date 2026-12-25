//! Local `eth_call` and `eth_estimateGas` execution through the `src/evm`
//! interpreter over `NodeEngine`'s read-only EVM state.
//!
//! Node #115 anchors:
//! - The parameters are read by `call_params` (`RE-012-i11361-evm-simulation-params`). An absent gas
//!   limit or one above 30,000,000 becomes 30,000,000 (`0x2a09b53`, `evm::BIG_BLOCK_GAS_LIMIT`);
//!   without one and with a price, the balance of the caller limits it (`0x2a2fd10`).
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
//! - A blob transaction runs with its hashes and pays for them; no simulation runs longer than the
//!   time limit (`0x2962aa0`, `RE-012-i11361-simulation-run`).
//! - Execution runs against an ephemeral `evm::journal::Journal` over `&NodeEngine`
//!   and is never committed back to persistent state.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::{Duration, Instant};

use evm::block_receipts::ResultGas;
use evm::db_adapter::{AccountInfo, EvmDatabase, KECCAK_EMPTY};
use evm::fork_state::HyperEvmSpecId;
use evm::gas::{Mode13GasAdmission, Mode13GasInput, admit_mode13_gas, compute_mode13_gas};
use evm::interpreter::{
    BlockContext, CallInputs, CallKind, CreateInputs, CreateScheme, ExecContext, ExitKind, Fatal,
    Halt, MAX_INITCODE_SIZE, Machine, TimeLimit,
};
use evm::journal::Journal;
use evm::result_hex::format_result_bytes;
use evm::system::BIG_BLOCK_GAS_LIMIT;
use evm::{
    AccessListItem, Address, B256, HyperEvmPrecompiles, TxKind, U256, keccak256,
};
use evm_rpc::gas_price::gas_price_quote;

use crate::engine::read_precompiles::ReadPrecompiles;
use crate::engine::{NodeEngine, format_hex_20};

use super::block_overrides::BlockOverrides;
use super::call_params::{self, Simulation};
use super::gas_search::{self, Trial};
use super::rpc_params::RpcError;
use super::state_overrides::{OverrideError, StateOverlay, StateOverrides};
use super::state_params::Quantity;

/// `#115` `eth_call` / `eth_estimateGas` upper gas cap (`0x2a09b53` = `30_000_000`).
const CALL_GAS_CAP: u64 = BIG_BLOCK_GAS_LIMIT;

/// Gas limit of the first run for a call without data to an account without code (`0x2a078e5`).
const TRANSFER_GAS: u64 = 21_000;

/// Gas of one blob, and the most blobs that a transaction can have (EIP-4844).
const BLOB_GAS: u128 = 131_072;
const MAX_BLOBS: usize = 6;

/// `expensive_call_time_limit` of #115 without a configuration file
/// (`RE-001-node115-foundation-tracker-load-or-default`). The runs of an estimate share it.
const TIME_LIMIT: Duration = Duration::from_millis(150);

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

/// The fee fields of a request.
struct Fees {
    gas_price: Option<U256>,
    max_fee: Option<U256>,
    tip: Option<U256>,
    max_blob_fee: Option<U256>,
}

/// A request ready to run.
pub(super) struct ParsedSimulation {
    method: &'static str,
    caller: Address,
    kind: TxKind,
    requested_gas: Option<u64>,
    fees: Fees,
    value: U256,
    data: Vec<u8>,
    /// `data` and `input` are given and differ.
    two_data: bool,
    chain_id: Option<u64>,
    access_list: Vec<AccessListItem>,
    blob_hashes: Option<Vec<B256>>,
    has_authorizations: bool,
    block_overrides: BlockOverrides,
    state_overrides: StateOverrides,
}

pub(super) fn parse_call_params(raw: Option<&[u8]>) -> Result<ParsedSimulation, RpcError> {
    call_params::call(raw).map(|simulation| ParsedSimulation::new("eth_call", simulation))
}

pub(super) fn parse_estimate_params(raw: Option<&[u8]>) -> Result<ParsedSimulation, RpcError> {
    call_params::estimate(raw).map(|simulation| ParsedSimulation::new("eth_estimateGas", simulation))
}

struct PreparedExecution<'a> {
    db: EngineEvmDb<'a>,
    read_provider: ReadPrecompiles<'a>,
    ctx: ExecContext,
    breakdown: evm::Mode13GasBreakdown,
    gas_cap: u64,
    /// Gas limit of the simulated block.
    block_gas: u64,
}

impl Fees {
    /// The price that the transaction gets (`ensure_fees` in `0x2a04660`). Without any fee it is
    /// zero, and a cap of zero without a tip skips the comparison with the base fee.
    fn price(&self, base_fee: U256, blob_hashes: Option<usize>) -> Result<U256, RpcError> {
        let no_hashes = || Err(RpcError::Rejected("blob transaction missing blob hashes".into()));
        if blob_hashes == Some(0) {
            return no_hashes();
        }
        if self.max_fee.is_none() && self.tip.is_none() && self.max_blob_fee.is_none() {
            return Ok(self.gas_price.unwrap_or(U256::ZERO));
        }
        if self.gas_price.is_some() {
            let text = "both gasPrice and (maxFeePerGas or maxPriorityFeePerGas) specified";
            return Err(RpcError::Invalid(text.into()));
        }
        let tip = self.tip.unwrap_or(U256::ZERO);
        // Neither has more than 128 bits, and nor has the price in the transaction.
        let wanted = base_fee.wrapping_add(tip).min(U256::from_u128(u128::MAX));
        let price = match self.max_fee {
            Some(cap) if cap < base_fee && !(cap.is_zero() && tip.is_zero()) => {
                return Err(RpcError::Execution("max fee per gas less than block base fee".into()));
            }
            Some(cap) if cap < tip => {
                return Err(RpcError::Rejected("max priority fee per gas higher than max fee per gas".into()));
            }
            Some(cap) => cap.min(wanted),
            None => wanted,
        };
        if self.max_blob_fee.is_some() && blob_hashes.is_none() {
            return no_hashes();
        }
        Ok(price)
    }
}

impl ParsedSimulation {
    fn new(method: &'static str, simulation: Simulation) -> Self {
        let Simulation { request, state_overrides, block_overrides, .. } = simulation;
        let fee = |fee: Option<Quantity<16>>| fee.map(|fee| fee.0);
        let (input, data) = (request.input.input, request.input.data);
        let access_list = request.access_list.unwrap_or_default().into_iter().map(|item| AccessListItem {
            address: item.address.0,
            slots: item.storage_keys.into_iter().map(|key| key.0).collect(),
        });
        Self {
            method,
            caller: request.from.map_or([0; 20], |from| from.0),
            kind: request.to.map_or(TxKind::Create, |to| TxKind::Call(to.0)),
            requested_gas: request.gas.map(|gas| gas.get()),
            fees: Fees {
                gas_price: fee(request.gas_price),
                max_fee: fee(request.max_fee_per_gas),
                tip: fee(request.max_priority_fee_per_gas),
                max_blob_fee: fee(request.max_fee_per_blob_gas),
            },
            value: request.value.map_or(U256::ZERO, |value| value.0),
            two_data: matches!((&input, &data), (Some(input), Some(data)) if input.0 != data.0),
            data: input.or(data).map(|data| data.0).unwrap_or_default(),
            chain_id: request.chain_id.map(|id| id.get()),
            access_list: access_list.collect(),
            blob_hashes: request.blob_versioned_hashes.map(|hashes| hashes.into_iter().map(|hash| hash.0).collect()),
            has_authorizations: request.authorization_list.is_some(),
            block_overrides,
            state_overrides,
        }
    }

    /// What the executor checks before it reads the state (`0x2b92c10`). The adapters switch the
    /// comparisons with the base fee and with the gas limit of the block off.
    fn check(&self, block: &BlockContext) -> Result<(), RpcError> {
        let rejected = |text: &str| Err(RpcError::Rejected(text.into()));
        if self.chain_id.is_some_and(|id| id != block.chain_id) {
            return Err(RpcError::Execution("invalid chain ID".into()));
        }
        // Set-code transactions start with Prague. An empty list is one too.
        if self.has_authorizations {
            return rejected("transaction type not supported");
        }
        if let Some(hashes) = &self.blob_hashes {
            if self.fees.max_blob_fee.is_some_and(|fee| fee < block.blob_base_fee) {
                return rejected("max fee per blob gas less than block blob gas fee");
            }
            if hashes.iter().any(|hash| hash[0] != 1) {
                return rejected("blob hash version mismatch");
            }
            if hashes.len() > MAX_BLOBS {
                return rejected(&format!("blob transaction exceeds max blobs per block; got {}", hashes.len()));
            }
        }
        if self.kind == TxKind::Create && self.data.len() > MAX_INITCODE_SIZE {
            return rejected("max initcode size exceeded");
        }
        Ok(())
    }

    fn prepare<'a>(
        &self,
        engine: &'a NodeEngine,
        chain_id: u64,
    ) -> Result<PreparedExecution<'a>, RpcError> {
        let start = Instant::now();
        let mut db = EngineEvmDb::new(engine);
        db.overlay = self.state_overrides.apply(&db).map_err(|error| match error {
            OverrideError::Invalid(text) => RpcError::Invalid(text),
            OverrideError::Delegation => RpcError::Unavailable(self.method),
        })?;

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
        let block_gas = block.gas_limit;
        let price = self.fees.price(block.base_fee, self.blob_hashes.as_ref().map(Vec::len))?;
        if self.two_data {
            let text = r#"both "data" and "input" are set and not equal. Please use "input" to pass transaction call data"#;
            return Err(RpcError::Invalid(text.into()));
        }

        // An absent gas limit or one above 30,000,000 becomes 30,000,000 (0x2a09b53). With a price,
        // the balance also limits it (0x2a2fd10): in eth_call only an absent one (0x2a0a59e), in
        // eth_estimateGas any (0x2a076fd..0x2a078c3).
        let mut gas_cap = self.requested_gas.unwrap_or(CALL_GAS_CAP).min(CALL_GAS_CAP);
        if !price.is_zero() && (self.requested_gas.is_none() || self.method == "eth_estimateGas") {
            let balance = db.basic(&self.caller).map_or(U256::ZERO, |info| info.balance);
            let left = balance.checked_sub(self.value).ok_or_else(|| insufficient_funds(balance, self.value))?;
            gas_cap = gas_cap.min(left.div_rem(price).0.to_u64().unwrap_or(u64::MAX));
        }
        self.check(&block)?;

        let mut gas_input = Mode13GasInput::from_calldata(&self.data, self.kind == TxKind::Create);
        gas_input.access_addresses = self.access_list.len() as u64;
        gas_input.access_slots = self.access_list.iter().map(|i| i.slots.len() as u64).sum();
        let breakdown = compute_mode13_gas(gas_input)
            .ok_or_else(|| RpcError::Execution("intrinsic gas overflow".to_string()))?;

        let ctx = ExecContext {
            block,
            origin: self.caller,
            gas_price: price,
            blob_hashes: self.blob_hashes.clone().unwrap_or_default(),
            time_limit: Some(TimeLimit { start, limit: TIME_LIMIT }),
        };

        Ok(PreparedExecution {
            db,
            read_provider: ReadPrecompiles::new(engine),
            ctx,
            breakdown,
            gas_cap,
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
        // The executor wants the price of the whole gas limit, which has 128 bits, the value, and the
        // most that the blobs may cost. It takes what they do cost.
        let blob_gas = BLOB_GAS * prep.ctx.blob_hashes.len() as u128;
        let blob_fee = |price: U256| U256::from_u128(price.to_u128().unwrap_or(u128::MAX).saturating_mul(blob_gas));
        let blob_base_fee = prep.ctx.block.blob_base_fee;
        let blob_cap = blob_fee(self.fees.max_blob_fee.unwrap_or(blob_base_fee));
        let fee = prep.ctx.gas_price.to_u128().and_then(|price| price.checked_mul(gas_limit.into())).map(U256::from_u128);
        let Some((fee, want)) = fee.and_then(|fee| Some((fee, fee.checked_add(self.value)?.checked_add(blob_cap)?))) else {
            return Err(RpcError::Rejected("gas uint64 overflow".into()));
        };
        let have = journal.balance(&self.caller);
        if have < want || journal.sub_balance(&self.caller, fee.wrapping_add(blob_fee(blob_base_fee))).is_err() {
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
            Err(Fatal::TimeLimit(limit)) => {
                return Err(RpcError::Execution(format!("execution aborted (timeout = {limit:?})")));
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
            if parsed.requested_gas.is_some() || parsed.fees.gas_price.is_some() =>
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

    /// The texts are those of `RE-012-i11361-simulation-run/observations.txt`.
    #[test]
    fn a_simulation_ends_at_the_time_limit() {
        let dir = std::env::temp_dir().join(format!("hl-simulation-time-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let engine = NodeEngine::open_or_restore(global_constants::ChainName::Local, &dir).unwrap();
        let request = br#"[{"to":"0x00000000000000000000000000000000000000b2"},null,
            {"0x00000000000000000000000000000000000000b2":{"code":"0x5b600056"}}]"#;
        let parsed = parse_call_params(Some(request)).unwrap();
        let mut prep = parsed.prepare(&engine, 996).unwrap();
        assert_eq!(prep.ctx.time_limit.unwrap().limit, Duration::from_millis(150));
        for (limit, text) in [(0, "0ns"), (1, "1µs"), (2_100, "2.1ms"), (150_000, "150ms")] {
            let limit = Duration::from_micros(limit);
            prep.ctx.time_limit = Some(TimeLimit { start: Instant::now() - limit, limit });
            let Err(refused) = parsed.simulate(&prep, 50_000) else { panic!("no limit of {text}") };
            assert_eq!(error(&refused)["code"], -32000);
            assert_eq!(error(&refused)["message"], format!("execution aborted (timeout = {text})"));
        }
        // With time left the loop ends without gas.
        prep.ctx.time_limit = Some(TimeLimit { start: Instant::now(), limit: Duration::from_secs(3_600) });
        let result = parsed.simulate(&prep, 50_000).unwrap();
        assert!(matches!(result, SimResult::Outcome { exit: ExitKind::Halt(Halt::OutOfGas), .. }));
        let _ = std::fs::remove_dir_all(&dir);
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
