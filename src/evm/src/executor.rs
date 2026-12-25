//! HyperEVM transaction and block executor: the state transition behind
//! `build_small_evm_block_and_apply_l1_effects` (`0x2c71eb0`, label `0x60ea04`) and
//! `build_big_evm_block_and_apply_l1_effects` (`0x2c71eb0`, label `0x60ea2e`).
//!
//! Binary-backed (node #115, see `RE-011-node115-evm-dual-block-and-core-writer`):
//! - lane selection, block gas limit (`3,000,000` / `30,000,000`), bucket-guard pairs;
//! - Osaka EIP-7825 transaction gas cap, `100_000_000` wei base-fee floor and
//!   admission through [`HyperEvmBlockEnv::admit_tx`] (`0x433dc40`);
//! - mode-13 intrinsic gas and EIP-7623 floor (`0x5be2560`, `0x2b93030`);
//! - the 21 read precompiles (`0x0800..=0x0814`) through [`dispatch_read_precompile`];
//! - the builders' per-transaction log scan (`crate::block_log_scan`): only successful
//!   transactions, every log to the deposit filter `0x42100c0` first and, only when it records
//!   nothing, to the CoreWriter parser `0x38bf120`, both with the transaction hash as context;
//!   refused logs push nothing; all deposits are applied before any CoreWriter action
//!   (`0x2c71250`);
//! - the receipt row's gas (`crate::block_receipts`): `max(spent - refunded, floor)`, cumulative
//!   and per-address totals saturating at `u64::MAX` (`0x29a812c..0x29a84a9`).
//!
//! Authored from the public EVM specification, not transcribed, and compared with whole transactions
//! that #115's own code ran (`0x433e7a0`, `RE-011-i3918-transaction-execution`): validation, base-fee
//! burn, the tip to the zero address, refunds (EIP-3529), sender checks (EIP-3607/2681), the opcode
//! schedule in [`crate::interpreter`] and the state left behind. #115 runs Cancun, so it refuses
//! EIP-7702 transactions and has no calldata floor. All 18 Ethereum
//! standard precompiles — classic `0x01` (`ecrecover`), `0x02` (SHA-256), `0x03` (RIPEMD-160),
//! `0x04` (Identity), `0x05` (MODEXP — EIP-2565 pre-Osaka, EIP-7823+EIP-7883 on Osaka+ and
//! when scaled), `0x06` (BN254 `ecAdd`), `0x07` (BN254 `ecMul`), `0x08` (BN254 `ecPairing`),
//! `0x09` (BLAKE2F, EIP-152), Cancun+ `0x0a` (`KZG_POINT_EVALUATION`, EIP-4844), Prague+
//! BLS12-381 `0x0b..=0x11` (EIP-2537 G1/G2 add, G1/G2 MSM, pairing check, and Fp/Fp2
//! map-to-curve), and Osaka+ `0x0100` (`P256VERIFY`, EIP-7951) — plus all 7/7 node #115
//! scaled-precompile dispatch entries (`0x2a6ab64..0x2a6b6e6`, `0x46a0eb0`) are implemented
//! inline.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use crate::blake2f::run_blake2f;
use crate::block_log_scan::{core_writer_element, ExecutionStatus, ScannedLogs};
use crate::block_nonces::{EvmPool, EvmPools, IncludedNonces, PooledNonce};
use crate::block_receipts::ResultGas;
use crate::block_select::{select_block, Executed, SelectableTx};
use crate::bls12_381::{
    run_bls12_g1_add, run_bls12_g1_msm, run_bls12_g2_add, run_bls12_g2_msm,
    run_bls12_map_fp2_to_g2, run_bls12_map_fp_to_g1, run_bls12_pairing_check,
    run_kzg_point_evaluation,
};
use crate::bn254::{run_bn254_add, run_bn254_mul};
use crate::bn254_pairing::run_bn254_pairing;
use crate::core_writer_gate::CoreWriterUserState;
use crate::db_adapter::{CommitError, EvmDatabaseCommit, StateChanges, KECCAK_EMPTY};
use crate::deposit_filter::{deposit_record, DepositRecord};
use crate::ecrecover::run_ecrecover;
use crate::fork_state::{
    dispatch_read_precompile, EvmStateAdapter, HyperEvmBlockEnv, HyperEvmSpecId,
    ReadPrecompileProvider, TxAdmissionError,
};
use crate::gas::{admit_mode13_gas, compute_mode13_gas, Mode13GasAdmission, Mode13GasInput};
use crate::interpreter::{
    BlockContext, CallInputs, CallKind, CreateInputs, CreateScheme, ExecContext, ExitKind, Fatal,
    Machine, PrecompileResult, Precompiles, MAX_INITCODE_SIZE,
};
use crate::journal::{Journal, Log};
use crate::modexp::{run_modexp, run_modexp_osaka};
use crate::p256::{run_p256verify, P256VERIFY_ADDRESS};
use crate::precompiles::{
    read_precompile_address, scaled_precompile_divisor, ReadPrecompileOutput,
    READ_PRECOMPILE_SUFFIXES,
};
use crate::ripemd160::run_ripemd160;
use crate::sha256::sha256;
use crate::system::EvmBlockKind;
use crate::system_transactions::{SystemInputs, SystemOutput, SystemRun};
use crate::u256::U256;
use crate::{keccak256, Address, B256};

/// `keccak256("RawAction(address,bytes)")` (`.rodata` `0x7a0b19`).
pub fn raw_action_topic() -> B256 {
    keccak256(crate::system::CORE_WRITER_RAW_ACTION_EVENT.as_bytes())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TxKind {
    Call(Address),
    Create,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccessListItem {
    pub address: Address,
    pub slots: Vec<B256>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Transaction {
    pub caller: Address,
    pub kind: TxKind,
    pub nonce: u64,
    pub value: U256,
    pub data: Vec<u8>,
    pub gas_limit: u64,
    pub max_fee_per_gas: U256,
    pub max_priority_fee_per_gas: U256,
    pub access_list: Vec<AccessListItem>,
    /// The transaction hash (`0x22da790` in `0x29a6b90`), the context of every deposit and CoreWriter
    /// element the transaction's logs produce. The executor neither encodes nor signs transactions, so
    /// the caller supplies it; [`Transaction::legacy`] sets zero.
    pub hash: B256,
    /// The rest of the signed transaction. Execution reads only the chain ID.
    pub envelope: Option<TxEnvelope>,
}

/// What the encoding of a signed transaction holds besides the fields of [`Transaction`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TxEnvelope {
    /// 0 legacy, 1 EIP-2930, 2 EIP-1559.
    pub tx_type: u8,
    /// A legacy transaction may have none.
    pub chain_id: Option<u64>,
    pub y_parity: bool,
    pub r: U256,
    pub s: U256,
}

impl Transaction {
    /// Legacy/EIP-2930 style transaction: one `gas_price` caps and sets the fee.
    pub fn legacy(
        caller: Address,
        kind: TxKind,
        nonce: u64,
        value: U256,
        data: Vec<u8>,
        gas_limit: u64,
        gas_price: U256,
    ) -> Self {
        Self {
            caller,
            kind,
            nonce,
            value,
            data,
            gas_limit,
            max_fee_per_gas: gas_price,
            max_priority_fee_per_gas: gas_price,
            access_list: Vec::new(),
            hash: [0; 32],
            envelope: None,
        }
    }
}

/// Values of the block context that `0x433dc40` sets beside [`HyperEvmBlockEnv`]. The default is what #115
/// uses on mainnet.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecutorConfig {
    /// Local 996, Sandbox 997, Testnet 998, Mainnet 999.
    pub chain_id: u64,
    /// `COINBASE` opcode value (EIP-3651 warms it); the zero address in #115.
    pub coinbase: Address,
    /// Credit `(effective_price - base_fee) * gas_used` to `coinbase`, as #115 does; otherwise the tip
    /// disappears.
    pub credit_priority_fee: bool,
    pub prevrandao: B256,
    pub blob_base_fee: U256,
    /// Skip EIP-3607. Only some system transactions do (byte `+0x143` of the context, `0x4344040`).
    pub sender_may_have_code: bool,
}

impl Default for ExecutorConfig {
    fn default() -> Self {
        Self {
            chain_id: 999,
            coinbase: [0u8; 20],
            credit_priority_fee: true,
            prevrandao: [0u8; 32],
            blob_base_fee: U256::ONE,
            sender_may_have_code: false,
        }
    }
}

/// Why a transaction cannot be included. Rejection leaves state untouched.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TxRejection {
    Admission(TxAdmissionError),
    /// Mode-13 intrinsic (`3`) or EIP-7623 floor (`4`) exceeds the gas limit.
    IntrinsicGas(Mode13GasAdmission),
    IntrinsicGasOverflow,
    /// `gas_limit` exceeds what is left in the block.
    BlockGasExhausted { gas_limit: u64, remaining: u64 },
    PriorityFeeAboveMaxFee,
    /// The signed chain ID is not the block's. A legacy transaction without one is accepted.
    InvalidChainId { tx: u64, chain: u64 },
    NonceTooLow { tx: u64, state: u64 },
    NonceTooHigh { tx: u64, state: u64 },
    /// EIP-2681: nonce `u64::MAX` cannot be incremented.
    NonceMax,
    /// EIP-3607.
    SenderHasCode,
    InsufficientFunds,
    /// EIP-3860.
    InitCodeTooLarge(usize),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecError {
    Rejected(TxRejection),
    Fatal(Fatal),
    Commit(CommitError),
}

impl From<TxRejection> for ExecError {
    fn from(r: TxRejection) -> Self {
        ExecError::Rejected(r)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Receipt {
    pub exit: ExitKind,
    pub gas_used: u64,
    pub cumulative_gas_used: u64,
    /// Gas refund applied (after the EIP-3529 cap).
    pub gas_refunded: u64,
    pub logs: Vec<Log>,
    pub output: Vec<u8>,
    pub contract_address: Option<Address>,
}

impl Receipt {
    pub fn success(&self) -> bool {
        self.exit == ExitKind::Success
    }
}

/// An effect on the L1 (Core) side requested by an included EVM transaction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum L1Effect {
    /// The record the deposit filter `0x42100c0` writes: a nonzero native `Received` to `0x2222..22`
    /// (HYPE token, ten decimals dropped) or an ERC-20 `Transfer` from a token-map contract to its
    /// system address. `record.context` is the transaction hash.
    Deposit { tx_index: usize, record: DepositRecord },
    /// A CoreWriter `RawAction` the parser `0x38bf120` pushes (frame, payload, value and user checks
    /// passed). `context` is the transaction hash.
    CoreWriterAction {
        tx_index: usize,
        context: B256,
        user: Address,
        version: u8,
        action_id: u32,
        payload: Vec<u8>,
    },
}

/// Receiver of L1 effects (the Core engine), and the `Exchange` state the builders read while they
/// scan logs. The defaults describe a receiver without that state: no HYPE token, an empty token map
/// (so no deposit is recorded) and no CoreWriter user checks.
pub trait L1EffectSink {
    fn apply(&mut self, effect: &L1Effect);

    /// The HYPE token the builder passes to `0x42100c0` (`rcx`, an `Option<u64>`).
    fn hype_token(&self) -> Option<u64> {
        None
    }

    /// The token-map row of an emitting contract: `(token, exponent)` (`+0x18`, `+0x20` of the row).
    fn deposit_token(&self, _contract: &Address) -> Option<(u64, i8)> {
        None
    }

    /// The `multi_sig_tracker`, `locus.ust` and `locus.vlt` lookups of the CoreWriter user checks
    /// (`0x38c01c4..0x38c0245`); `None` skips them.
    fn core_writer_users(&self) -> Option<&dyn CoreWriterUserState> {
        None
    }
}

impl L1EffectSink for Vec<L1Effect> {
    fn apply(&mut self, effect: &L1Effect) {
        self.push(effect.clone());
    }
}

/// Scan the logs of included transaction `tx_index` as the #115 builders do
/// (`0x29a84a9..0x29a85f8`) and return its `(deposits, CoreWriter actions)`. A reverted or halted
/// transaction yields nothing.
pub fn extract_l1_effects(
    tx_index: usize,
    tx_hash: &B256,
    status: ExecutionStatus,
    logs: &[Log],
    is_disabled: &dyn Fn(u8, u32) -> bool,
    exchange: &dyn L1EffectSink,
) -> (Vec<L1Effect>, Vec<L1Effect>) {
    let mut scanned = ScannedLogs::default();
    scanned.scan_transaction(
        tx_hash,
        status,
        logs,
        |log, ctx| deposit_record(log, |a| exchange.deposit_token(a), exchange.hype_token(), ctx),
        |log, ctx| core_writer_element(log, ctx, is_disabled, exchange.core_writer_users()),
    );
    let deposits = scanned
        .deposits
        .into_iter()
        .map(|record| L1Effect::Deposit { tx_index, record })
        .collect();
    let actions = scanned
        .actions
        .into_iter()
        .map(|e| L1Effect::CoreWriterAction {
            tx_index,
            context: e.context,
            user: e.user,
            version: e.version,
            action_id: e.action_id,
            payload: e.payload,
        })
        .collect();
    (deposits, actions)
}

// ---- precompile set --------------------------------------------------------------------

/// Standard + HyperEVM read precompile routing for one block.
pub struct HyperEvmPrecompiles<'p> {
    pub spec: HyperEvmSpecId,
    pub read_provider: Option<&'p dyn ReadPrecompileProvider>,
}

impl<'p> HyperEvmPrecompiles<'p> {
    fn max_standard_precompile(&self) -> u8 {
        if self.spec >= HyperEvmSpecId::Prague {
            0x11
        } else if self.spec.has_cancun_features() {
            0x0a
        } else {
            0x09
        }
    }

    fn standard_last_byte(&self, a: &Address) -> Option<u8> {
        if a[..19] != [0u8; 19] {
            return None;
        }
        (1..=self.max_standard_precompile())
            .contains(&a[19])
            .then_some(a[19])
    }

    /// EIP-7951 `P256VERIFY` (`0x0100`) activates on Osaka and Amsterdam
    /// (`#115` `0x5c18c60..0x5c1a09d`, LUTs `0x7a1784` & `0x606f1f`).
    fn has_p256verify(&self) -> bool {
        self.spec >= HyperEvmSpecId::Osaka
    }

    fn is_p256verify(&self, a: &Address) -> bool {
        self.has_p256verify() && *a == P256VERIFY_ADDRESS
    }

    fn read_suffix(&self, a: &Address) -> Option<u16> {
        self.read_provider?;
        READ_PRECOMPILE_SUFFIXES.iter().copied().find(|s| read_precompile_address(*s) == *a)
    }

    /// Every precompile address that EIP-2929 pre-warms.
    pub fn warm_addresses(&self) -> Vec<Address> {
        let mut v = Vec::new();
        for b in 1..=self.max_standard_precompile() {
            let mut a = [0u8; 20];
            a[19] = b;
            v.push(a);
        }
        if self.has_p256verify() {
            v.push(P256VERIFY_ADDRESS);
        }
        if self.read_provider.is_some() {
            v.extend(READ_PRECOMPILE_SUFFIXES.iter().map(|s| read_precompile_address(*s)));
        }
        v
    }
    /// Wrap this precompile router with node #115's scaled-precompile dispatch
    /// gate (`0x2a6ab64..0x2a6b6e6`, `0x46a0eb0`).
    pub fn with_scaled(self, scaled_active: bool) -> ScaledHyperEvmPrecompiles<'p> {
        ScaledHyperEvmPrecompiles { inner: self, scaled_active }
    }
}

impl Precompiles for HyperEvmPrecompiles<'_> {
    fn is_precompile(&self, a: &Address) -> bool {
        self.standard_last_byte(a).is_some()
            || self.is_p256verify(a)
            || self.read_suffix(a).is_some()
    }

    fn run(
        &mut self,
        a: &Address,
        input: &[u8],
        gas_limit: u64,
    ) -> Result<PrecompileResult, Fatal> {
        if let Some(suffix) = self.read_suffix(a) {
            let provider = self.read_provider.expect("read_suffix requires a provider");
            return Ok(match dispatch_read_precompile(suffix, input, gas_limit, provider) {
                ReadPrecompileOutput::Ok { gas_used, bytes } => {
                    PrecompileResult::Ok { gas_used, output: bytes }
                }
                ReadPrecompileOutput::OutOfGas => PrecompileResult::OutOfGas,
                ReadPrecompileOutput::Error(_) | ReadPrecompileOutput::UnexpectedError(_) => {
                    PrecompileResult::Failed(None)
                }
            });
        }
        // P256VERIFY (`0x0100`, EIP-7951): fixed 6900 gas on Osaka+ (`#115` `0x5c1ede0`, `0x5c1eae0`).
        if self.is_p256verify(a) {
            return Ok(run_p256verify(input, gas_limit));
        }
        let words = (input.len() as u64).div_ceil(32);
        match self.standard_last_byte(a) {
            // ecrecover: fixed 3000 gas (`#115` `0x5c3b530`, `0x5bed5e0`, `0x5c1e640`).
            Some(0x01) => Ok(run_ecrecover(input, gas_limit)),
            // SHA-256: 60 + 12 per word.
            Some(0x02) => {
                let gas = words.checked_mul(12).and_then(|v| v.checked_add(60));
                Ok(match gas {
                    Some(g) if g <= gas_limit => {
                        PrecompileResult::Ok { gas_used: g, output: sha256(input).to_vec() }
                    }
                    _ => PrecompileResult::OutOfGas,
                })
            }
            // RIPEMD-160: 600 + 120 per word (`#115` `0x5c3b150`, `0x5bed950`).
            Some(0x03) => Ok(run_ripemd160(input, gas_limit)),
            // Identity: 15 + 3 per word.
            Some(0x04) => {
                let gas = words.checked_mul(3).and_then(|v| v.checked_add(15));
                Ok(match gas {
                    Some(g) if g <= gas_limit => {
                        PrecompileResult::Ok { gas_used: g, output: input.to_vec() }
                    }
                    _ => PrecompileResult::OutOfGas,
                })
            }
            // MODEXP: EIP-2565 (`#115` `0x5c09890`) before Osaka; EIP-7823+7883 (`0x5c0b080`) on Osaka+.
            Some(0x05) => Ok(run_modexp(self.spec, input, gas_limit)),
            // BN254 ecAdd: 150 gas Istanbul (`#115` `0x46e8790 -> 0x5c15e20 -> 0x5beb3d0`).
            Some(0x06) => Ok(run_bn254_add(input, gas_limit)),
            // BN254 ecMul: 6000 gas Istanbul (`#115` `0x46e7fe0 -> 0x5c16080 -> 0x5beb600`).
            Some(0x07) => Ok(run_bn254_mul(input, gas_limit)),
            // BN254 ecPairing: 45_000 + 34_000 * k gas Istanbul (`#115` `0x46e87a0 -> 0x5c162b0 -> 0x5bec910`).
            Some(0x08) => Ok(run_bn254_pairing(input, gas_limit)),
            // BLAKE2F: EIP-152 (`#115` `0x5c16650`, `0x5c38870`).
            Some(0x09) => Ok(run_blake2f(input, gas_limit)),
            // KZG Point Evaluation (Cancun+, EIP-4844, `#115` `0x5c3ae10`, `0x5bebb30`, 50_000 gas).
            Some(0x0a) => Ok(run_kzg_point_evaluation(input, gas_limit)),
            // BLS12-381 (Prague+, EIP-2537, unscaled): G1/G2 add, G1/G2 MSM, pairing, map-to-curve.
            // `0x0b` G1Add (`#115` `0x5c0fc70 -> 0x5c0fd10 -> 0x5c1b5e0`, 375 gas).
            Some(0x0b) => Ok(run_bls12_g1_add(input, gas_limit)),
            // `0x0c` G1MSM (`#115` `0x5c100b0 -> 0x5c10150 -> 0x5c1b980`, table `0x942e9e`).
            Some(0x0c) => Ok(run_bls12_g1_msm(input, gas_limit)),
            // `0x0d` G2Add (`#115` `0x5c10670 -> 0x5c10710 -> 0x5c1c200`, 600 gas).
            Some(0x0d) => Ok(run_bls12_g2_add(input, gas_limit)),
            // `0x0e` G2MSM (`#115` `0x5c10b80 -> 0x5c10c20 -> 0x5c1c5d0`, table `0x942f9e`).
            Some(0x0e) => Ok(run_bls12_g2_msm(input, gas_limit)),
            // `0x0f` Pairing Check (`#115` `0x5c1afd0 -> 0x5c1b070 -> 0x5c1d370`, 37_700 + 32_600 * k).
            Some(0x0f) => Ok(run_bls12_pairing_check(input, gas_limit)),
            // `0x10` MapFpToG1 (`#115` `0x5c0f770 -> 0x5c0f4a0 -> 0x5c1cea0`, 5500 gas).
            Some(0x10) => Ok(run_bls12_map_fp_to_g1(input, gas_limit)),
            // `0x11` MapFp2ToG2 (`#115` `0x5c0fbd0 -> 0x5c0f810 -> 0x5c1d0c0`, 23800 gas).
            Some(0x11) => Ok(run_bls12_map_fp2_to_g2(input, gas_limit)),
            _ => Err(Fatal::UnimplementedPrecompile(*a)),
        }
    }
}

/// Node #115 precompile router combining [`HyperEvmPrecompiles`] with the
/// scaled-precompile dispatch gate (`0x2a6ab64..0x2a6b6e6`, `0x46a0eb0`).
///
/// When `scaled_active` is `true`, calls to addresses in [`crate::SCALED_PRECOMPILES`]
/// divide `gas_limit` by the table divisor before invoking the inner callback (`0x5c3b530`
/// `ecrecover` div `5`; `0x5c0b080` Osaka MODEXP, `0x46e8790` BN254 `ecAdd`, `0x46e7fe0`
/// BN254 `ecMul`, `0x46e87a0` BN254 `ecPairing`, `0x5c16650` BLAKE2F all div `10`; `0x5c3afb0`
/// KZG point evaluation div `40`) and scale the returned `gas_used` back by saturating
/// multiplication. All 7/7 scaled precompiles in `0x46a0eb0` are dispatched inline.
pub struct ScaledHyperEvmPrecompiles<'p> {
    pub inner: HyperEvmPrecompiles<'p>,
    pub scaled_active: bool,
}

impl ScaledHyperEvmPrecompiles<'_> {
    /// Every precompile address that EIP-2929 pre-warms.
    pub fn warm_addresses(&self) -> Vec<Address> {
        self.inner.warm_addresses()
    }
}

impl Precompiles for ScaledHyperEvmPrecompiles<'_> {
    fn is_precompile(&self, a: &Address) -> bool {
        self.inner.is_precompile(a)
    }

    fn run(
        &mut self,
        a: &Address,
        input: &[u8],
        gas_limit: u64,
    ) -> Result<PrecompileResult, Fatal> {
        if self.scaled_active && self.inner.standard_last_byte(a).is_some() {
            if let Some(divisor) = scaled_precompile_divisor(a) {
                let scaled_limit = gas_limit / divisor;
                let inner_res = match a[19] {
                    // 0x46a0eb0 -> 0x6492f48 (0x6492f30 + 0x18) -> 0x5c3b530 (ecrecover, div 5).
                    0x01 => run_ecrecover(input, scaled_limit),
                    // 0x46a0eb0 -> 0x6492f70 (0x6492f58 + 0x18) -> 0x5c0b080 (Osaka MODEXP, div 10).
                    0x05 => run_modexp_osaka(input, scaled_limit),
                    // 0x46a0eb0 -> 0x6492f98 (0x6492f80 + 0x18) -> 0x46e8790 -> 0x5c15e20 (BN254 ecAdd, div 10).
                    0x06 => run_bn254_add(input, scaled_limit),
                    // 0x46a0eb0 -> 0x6492fc0 (0x6492fa8 + 0x18) -> 0x46e7fe0 -> 0x5c16080 (BN254 ecMul, div 10).
                    0x07 => run_bn254_mul(input, scaled_limit),
                    // 0x46a0eb0 -> 0x6492fe8 (0x6492fd0 + 0x18) -> 0x46e87a0 -> 0x5c162b0 (BN254 ecPairing, div 10).
                    0x08 => run_bn254_pairing(input, scaled_limit),
                    // 0x46a0eb0 -> 0x6493010 (0x6492ff8 + 0x18) -> 0x5c16650 (BLAKE2F, div 10).
                    0x09 => run_blake2f(input, scaled_limit),
                    // 0x46a0eb0 -> 0x6493038 (0x6493020 + 0x18) -> 0x5c3afb0 (KZG point evaluation, div 40).
                    0x0a => run_kzg_point_evaluation(input, scaled_limit),
                    _ => return Err(Fatal::UnimplementedPrecompile(*a)),
                };
                return Ok(match inner_res {
                    PrecompileResult::Ok { gas_used, output } => PrecompileResult::Ok {
                        gas_used: gas_used.saturating_mul(divisor),
                        output,
                    },
                    // This route leaves the reason out (0x2a6b15d).
                    PrecompileResult::Failed(_) => PrecompileResult::Failed(None),
                    PrecompileResult::OutOfGas => PrecompileResult::OutOfGas,
                });
            }
        }
        self.inner.run(a, input, gas_limit)
    }
}

// ---- block executor --------------------------------------------------------------------

/// Output of one built EVM block.
#[derive(Clone, Debug, PartialEq)]
pub struct BlockOutput {
    pub kind: EvmBlockKind,
    pub builder_label: &'static str,
    pub guard_pair: (f64, f64),
    pub block_gas_limit: u64,
    pub gas_used: u64,
    /// Gas used per transaction sender, each total saturating (`0x2db27d0` / `0x24221d0`).
    pub gas_by_address: BTreeMap<Address, u64>,
    /// Sender -> nonce of its last accepted transaction (`0x2dc89a0`); the other lane's pool is pruned
    /// with it (`crate::block_nonces`).
    pub nonce_by_sender: IncludedNonces,
    /// `(index into the input transactions, receipt)` for every included transaction.
    pub receipts: Vec<(usize, Receipt)>,
    pub rejected: Vec<(usize, TxRejection)>,
    /// Every deposit of the block, then every CoreWriter action (`0x2c71250`).
    pub l1_effects: Vec<L1Effect>,
    /// The system transactions, which ran before all others. Their gas and logs are not in the block's header.
    pub system: SystemOutput,
}

pub struct BlockExecutor<'s> {
    state: &'s mut EvmStateAdapter,
    env: HyperEvmBlockEnv,
    cfg: ExecutorConfig,
    gas_used: u64,
    gas_by_address: BTreeMap<Address, u64>,
}

impl<'s> BlockExecutor<'s> {
    pub fn new(state: &'s mut EvmStateAdapter, env: HyperEvmBlockEnv, cfg: ExecutorConfig) -> Self {
        Self { state, env, cfg, gas_used: 0, gas_by_address: BTreeMap::new() }
    }

    pub fn gas_used(&self) -> u64 {
        self.gas_used
    }

    /// Gas used per sender so far, each total saturating at `u64::MAX`.
    pub fn gas_by_address(&self) -> &BTreeMap<Address, u64> {
        &self.gas_by_address
    }

    pub fn env(&self) -> &HyperEvmBlockEnv {
        &self.env
    }

    /// Execute one transaction against the state, committing it on success.
    pub fn transact(
        &mut self,
        tx: &Transaction,
        precompiles: &mut dyn Precompiles,
        warm_precompiles: &[Address],
    ) -> Result<Receipt, ExecError> {
        let (receipt, changes) = self.execute(tx, precompiles, warm_precompiles)?;
        self.state.commit(changes).map_err(ExecError::Commit)?;
        // 0x29a8178..0x29a8201: both sums saturate.
        self.gas_used = receipt.cumulative_gas_used;
        let total = self.gas_by_address.entry(tx.caller).or_insert(0);
        *total = total.saturating_add(receipt.gas_used);
        Ok(receipt)
    }

    /// Run one transaction and return what it would change.
    pub(crate) fn execute(
        &self,
        tx: &Transaction,
        precompiles: &mut dyn Precompiles,
        warm_precompiles: &[Address],
    ) -> Result<(Receipt, StateChanges), ExecError> {
        let env = self.env;
        let spec = env.spec_id;
        let is_create = tx.kind == TxKind::Create;

        // 1. Chain ID, block/fork admission (0x433dc40) and remaining block gas.
        if let Some(id) = tx.envelope.and_then(|e| e.chain_id).filter(|id| *id != self.cfg.chain_id) {
            return Err(TxRejection::InvalidChainId { tx: id, chain: self.cfg.chain_id }.into());
        }
        let max_fee_u64 = tx.max_fee_per_gas.to_u64().unwrap_or(u64::MAX);
        env.admit_tx(tx.gas_limit, max_fee_u64).map_err(TxRejection::Admission)?;
        let remaining = env.block_gas_limit.saturating_sub(self.gas_used);
        if tx.gas_limit > remaining {
            return Err(TxRejection::BlockGasExhausted { gas_limit: tx.gas_limit, remaining }.into());
        }
        if tx.max_priority_fee_per_gas > tx.max_fee_per_gas {
            return Err(TxRejection::PriorityFeeAboveMaxFee.into());
        }
        if is_create && spec.has_cancun_features() && tx.data.len() > MAX_INITCODE_SIZE {
            return Err(TxRejection::InitCodeTooLarge(tx.data.len()).into());
        }

        // 2. Mode-13 intrinsic gas with EIP-7623 floor from Prague on (0x5be2560, 0x2b93030).
        let mut gas_input = Mode13GasInput::from_calldata(&tx.data, is_create);
        gas_input.access_addresses = tx.access_list.len() as u64;
        gas_input.access_slots = tx.access_list.iter().map(|i| i.slots.len() as u64).sum();
        let mut breakdown =
            compute_mode13_gas(gas_input).ok_or(TxRejection::IntrinsicGasOverflow)?;
        if is_create && !spec.has_cancun_features() {
            // EIP-3860 initcode word gas (2 gas/word) activates with Shanghai/Cancun, not Paris.
            let initcode_words = (tx.data.len() as u64).div_ceil(32);
            breakdown.initial -= initcode_words * 2;
        }
        match admit_mode13_gas(breakdown, tx.gas_limit, spec < HyperEvmSpecId::Prague) {
            Mode13GasAdmission::Admitted => {}
            other => return Err(TxRejection::IntrinsicGas(other).into()),
        }

        // 3. Effective gas price (EIP-1559) and upfront funds.
        let base_fee = U256::from_u64(env.base_fee_wei);
        let effective_price = core::cmp::min(
            tx.max_fee_per_gas,
            base_fee.checked_add(tx.max_priority_fee_per_gas).unwrap_or(U256::MAX),
        );
        let gas_limit_w = U256::from_u64(tx.gas_limit);
        let upfront_max = gas_limit_w
            .checked_mul(tx.max_fee_per_gas)
            .and_then(|v| v.checked_add(tx.value))
            .ok_or(TxRejection::InsufficientFunds)?;
        let upfront_charge = gas_limit_w.wrapping_mul(effective_price);

        let ctx = ExecContext {
            block: BlockContext {
                number: env.block_number,
                timestamp: env.timestamp,
                coinbase: self.cfg.coinbase,
                gas_limit: env.block_gas_limit,
                base_fee,
                prevrandao: self.cfg.prevrandao,
                chain_id: self.cfg.chain_id,
                blob_base_fee: self.cfg.blob_base_fee,
                spec,
            },
            origin: tx.caller,
            gas_price: effective_price,
            blob_hashes: Vec::new(),
            time_limit: None,
        };

        let (changes, receipt_parts) = {
            let mut journal = Journal::new(&*self.state);
            let sender = journal.info(&tx.caller);
            if sender.code_hash != KECCAK_EMPTY && !self.cfg.sender_may_have_code {
                return Err(TxRejection::SenderHasCode.into());
            }
            if sender.nonce == u64::MAX {
                return Err(TxRejection::NonceMax.into());
            }
            if tx.nonce < sender.nonce {
                return Err(TxRejection::NonceTooLow { tx: tx.nonce, state: sender.nonce }.into());
            }
            if tx.nonce > sender.nonce {
                return Err(TxRejection::NonceTooHigh { tx: tx.nonce, state: sender.nonce }.into());
            }
            if sender.balance < upfront_max {
                return Err(TxRejection::InsufficientFunds.into());
            }

            journal.sub_balance(&tx.caller, upfront_charge).expect("balance checked");
            journal.warm_address(&tx.caller);
            if spec.has_cancun_features() {
                journal.warm_address(&ctx.block.coinbase); // EIP-3651
            }
            for a in warm_precompiles {
                journal.warm_address(a);
            }
            for item in &tx.access_list {
                journal.warm_address(&item.address);
                for slot in &item.slots {
                    journal.warm_slot(&item.address, &U256::from_be_bytes(*slot));
                }
            }

            let gas = tx.gas_limit - breakdown.initial;
            let mut machine = Machine::new(journal, &ctx, precompiles);
            let outcome = match tx.kind {
                TxKind::Call(to) => {
                    machine.journal.bump_nonce(&tx.caller);
                    machine.journal.warm_address(&to);
                    machine
                        .call(CallInputs {
                            kind: CallKind::Call,
                            caller: tx.caller,
                            target: to,
                            code_address: to,
                            value: tx.value,
                            transfers_value: true,
                            input: Rc::new(tx.data.clone()),
                            gas,
                            is_static: false,
                            depth: 0,
                        })
                        .map_err(ExecError::Fatal)?
                }
                TxKind::Create => machine
                    .create(CreateInputs {
                        caller: tx.caller,
                        value: tx.value,
                        init_code: tx.data.clone(),
                        gas,
                        scheme: CreateScheme::Create,
                        depth: 0,
                    })
                    .map_err(ExecError::Fatal)?,
            };

            // Refund (EIP-3529: at most gas_used / 5) and EIP-7623 floor.
            let gas_before_refund = tx.gas_limit - outcome.gas_left;
            let refund = (machine.journal.refund().max(0) as u64).min(gas_before_refund / 5);
            let result_gas = ResultGas {
                spent: gas_before_refund,
                state_spent: 0,
                refunded: refund,
                floor: if spec >= HyperEvmSpecId::Prague { breakdown.floor } else { 0 },
            };
            // Admission (`admit_mode13_gas`) keeps the floor within the gas limit.
            let gas_used = result_gas.used();
            debug_assert!(gas_used <= tx.gas_limit);
            let reimburse = U256::from_u64(tx.gas_limit - gas_used).wrapping_mul(effective_price);
            let _ = machine.journal.add_balance(&tx.caller, reimburse);
            if self.cfg.credit_priority_fee {
                let tip = effective_price.wrapping_sub(base_fee);
                let reward = U256::from_u64(gas_used).wrapping_mul(tip);
                let _ = machine.journal.add_balance(&self.cfg.coinbase, reward);
                machine.journal.touch(&self.cfg.coinbase);
            }
            let (changes, logs) = machine.journal.finish();
            (changes, (outcome, gas_used, refund, logs))
        };

        let (outcome, gas_used, refund, logs) = receipt_parts;
        let receipt = Receipt {
            exit: outcome.kind,
            gas_used,
            cumulative_gas_used: self.gas_used.saturating_add(gas_used),
            gas_refunded: refund,
            logs,
            output: outcome.output,
            contract_address: outcome.created,
        };
        Ok((receipt, changes))
    }
}

/// Build one HyperEVM block of the given lane from candidate transactions and extract its L1
/// effects (`build_small_evm_block_and_apply_l1_effects` /
/// `build_big_evm_block_and_apply_l1_effects`).
///
/// Transactions that fail admission are dropped from the block and reported in
/// [`BlockOutput::rejected`]. A [`Fatal`] condition (unimplemented precompile) or a commit
/// failure aborts the whole block and restores the state exactly as it was.
pub fn build_evm_block_and_apply_l1_effects(
    state: &mut EvmStateAdapter,
    env: HyperEvmBlockEnv,
    cfg: ExecutorConfig,
    txs: &[Transaction],
    read_provider: Option<&dyn ReadPrecompileProvider>,
    is_core_writer_action_disabled: &dyn Fn(u8, u32) -> bool,
    sink: &mut dyn L1EffectSink,
) -> Result<BlockOutput, ExecError> {
    build_block_with(state, env, cfg, read_provider, is_core_writer_action_disabled, sink, |block| {
        for (i, tx) in txs.iter().enumerate() {
            block.run(i, tx);
            if block.failure.is_some() {
                break;
            }
        }
    })
}

/// Build the next block of a lane from the two transaction pools, as `0x29a6b90` does: run the system transactions,
/// take the lane's pool, run the transactions that [`select_block`] picks, put back what has to wait and prune the other
/// lane's pool.
///
/// Returns the output and the transactions that ran, in order; the indices in the output refer to them. If the
/// block fails, state and pools are as before.
#[allow(clippy::too_many_arguments)]
pub fn build_evm_block_from_pools(
    state: &mut EvmStateAdapter,
    env: HyperEvmBlockEnv,
    cfg: ExecutorConfig,
    system: &SystemInputs,
    pools: &mut EvmPools<Transaction>,
    read_provider: Option<&dyn ReadPrecompileProvider>,
    is_core_writer_action_disabled: &dyn Fn(u8, u32) -> bool,
    sink: &mut dyn L1EffectSink,
) -> Result<(BlockOutput, Vec<Transaction>), ExecError> {
    let kind = env.kind;
    let taken = pools.pool_mut(kind).clone();
    let mut ran = Vec::new();
    let mut leftovers = EvmPool::default();
    let output =
        build_block_with(state, env, cfg, read_provider, is_core_writer_action_disabled, sink, |block| {
            block.run_system(system);
            let block = RefCell::new(block);
            leftovers = select_block(
                taken,
                env.base_fee_wei,
                env.block_gas_limit,
                |sender| block.borrow().exec.state.account(sender).map_or(0, |account| account.nonce),
                |_, tx| {
                    let gas = block.borrow_mut().run(ran.len(), tx);
                    ran.push(tx.clone());
                    gas.map_or(Executed::Err, |gas| Executed::Ok { gas })
                },
            )
            .leftovers;
        })?;
    *pools.pool_mut(kind) = leftovers;
    pools.prune_after_block(kind, &output.nonce_by_sender);
    Ok((output, ran))
}

impl PooledNonce for Transaction {
    fn nonce(&self) -> u64 {
        self.nonce
    }
}

impl SelectableTx for Transaction {
    fn gas_limit(&self) -> u64 {
        self.gas_limit
    }

    fn fee_cap(&self) -> u128 {
        self.max_fee_per_gas.to_u128().unwrap_or(u128::MAX)
    }

    /// Types 0 and 1 have the gas price here, which does not cap the tip.
    fn priority_cap(&self) -> Option<u128> {
        Some(self.max_priority_fee_per_gas.to_u128().unwrap_or(u128::MAX))
    }
}

/// A block in progress: the executor and what the builder collects from each transaction.
struct BlockBuild<'a> {
    exec: BlockExecutor<'a>,
    precompiles: ScaledHyperEvmPrecompiles<'a>,
    warm: Vec<Address>,
    is_core_writer_action_disabled: &'a dyn Fn(u8, u32) -> bool,
    exchange: &'a dyn L1EffectSink,
    receipts: Vec<(usize, Receipt)>,
    rejected: Vec<(usize, TxRejection)>,
    deposits: Vec<L1Effect>,
    actions: Vec<L1Effect>,
    nonce_by_sender: IncludedNonces,
    failure: Option<ExecError>,
    system: SystemOutput,
}

impl BlockBuild<'_> {
    /// `0x29a6bf3`: before the transactions of the pools. None of the logs reaches the L1.
    fn run_system(&mut self, inputs: &SystemInputs) {
        let (env, cfg) = (self.exec.env, self.exec.cfg.clone());
        let run = SystemRun::new(self.exec.state, env, cfg, &mut self.precompiles, &self.warm);
        match run.run(inputs) {
            Ok(out) => self.system = out,
            Err(e) => self.failure = Some(e),
        }
    }

    /// Runs one transaction and returns its gas, or `None` if it is not in the block. Does nothing after a failure.
    fn run(&mut self, i: usize, tx: &Transaction) -> Option<u64> {
        if self.failure.is_some() {
            return None;
        }
        match self.exec.transact(tx, &mut self.precompiles, &self.warm) {
            Ok(receipt) => {
                // 0x29a80a1..0x29a8127: every accepted transaction, before its receipt row.
                self.nonce_by_sender.record(tx.caller, tx.nonce);
                let (d, a) = extract_l1_effects(
                    i,
                    &tx.hash,
                    ExecutionStatus::from(&receipt.exit),
                    &receipt.logs,
                    self.is_core_writer_action_disabled,
                    self.exchange,
                );
                self.deposits.extend(d);
                self.actions.extend(a);
                let gas = receipt.gas_used;
                self.receipts.push((i, receipt));
                return Some(gas);
            }
            Err(ExecError::Rejected(r)) => self.rejected.push((i, r)),
            Err(e) => self.failure = Some(e),
        }
        None
    }
}

fn build_block_with(
    state: &mut EvmStateAdapter,
    env: HyperEvmBlockEnv,
    cfg: ExecutorConfig,
    read_provider: Option<&dyn ReadPrecompileProvider>,
    is_core_writer_action_disabled: &dyn Fn(u8, u32) -> bool,
    sink: &mut dyn L1EffectSink,
    drive: impl FnOnce(&mut BlockBuild<'_>),
) -> Result<BlockOutput, ExecError> {
    let kind = env.kind;
    let snapshot = state.checkpoint();
    let precompiles = HyperEvmPrecompiles { spec: env.spec_id, read_provider }
        .with_scaled(env.scaled_precompiles_active);
    let mut block = BlockBuild {
        warm: precompiles.warm_addresses(),
        exec: BlockExecutor::new(state, env, cfg),
        precompiles,
        is_core_writer_action_disabled,
        exchange: &*sink,
        receipts: Vec::new(),
        rejected: Vec::new(),
        deposits: Vec::new(),
        actions: Vec::new(),
        nonce_by_sender: IncludedNonces::new(),
        failure: None,
        system: SystemOutput::default(),
    };
    drive(&mut block);
    let BlockBuild { exec, receipts, rejected, deposits, actions, nonce_by_sender, failure, system, .. } = block;
    let gas_used = exec.gas_used();
    let gas_by_address = exec.gas_by_address().clone();
    if let Some(e) = failure {
        state.rollback(snapshot);
        return Err(e);
    }
    state.end_transaction();
    let mut effects = deposits;
    effects.extend(actions);
    for e in &effects {
        sink.apply(e);
    }
    Ok(BlockOutput {
        kind,
        builder_label: kind.builder_label(),
        guard_pair: kind.guard_pair(),
        block_gas_limit: kind.gas_limit(),
        gas_used,
        gas_by_address,
        nonce_by_sender,
        receipts,
        rejected,
        l1_effects: effects,
        system,
    })
}

/// Execute a small HyperEVM block (`3_000_000` gas limit, guard `(0.03, 0.07)`,
/// node #115 `0x2c71eb0 -> 0x2c72050`, label `build_small_evm_block_and_apply_l1_effects`)
/// and apply its extracted L1 effects to `sink`.
#[allow(clippy::too_many_arguments)]
pub fn build_small_evm_block_and_apply_l1_effects(
    state: &mut EvmStateAdapter,
    block_number: u64,
    timestamp: u64,
    raw_base_fee_wei: u64,
    spec_id: HyperEvmSpecId,
    cfg: ExecutorConfig,
    txs: &[Transaction],
    read_provider: Option<&dyn ReadPrecompileProvider>,
    is_core_writer_action_disabled: &dyn Fn(u8, u32) -> bool,
    sink: &mut dyn L1EffectSink,
) -> Result<BlockOutput, ExecError> {
    let env = HyperEvmBlockEnv::build(
        block_number,
        timestamp,
        EvmBlockKind::Small,
        raw_base_fee_wei,
        spec_id,
        0,
        block_number,
        0,
    );
    build_evm_block_and_apply_l1_effects(
        state,
        env,
        cfg,
        txs,
        read_provider,
        is_core_writer_action_disabled,
        sink,
    )
}

/// Execute a big HyperEVM block (`30_000_000` gas limit, guard `(0.05, 0.05)`,
/// node #115 `0x2c71eb0 -> 0x2c72560`, label `build_big_evm_block_and_apply_l1_effects`)
/// and apply its extracted L1 effects to `sink`.
#[allow(clippy::too_many_arguments)]
pub fn build_big_evm_block_and_apply_l1_effects(
    state: &mut EvmStateAdapter,
    block_number: u64,
    timestamp: u64,
    raw_base_fee_wei: u64,
    spec_id: HyperEvmSpecId,
    cfg: ExecutorConfig,
    txs: &[Transaction],
    read_provider: Option<&dyn ReadPrecompileProvider>,
    is_core_writer_action_disabled: &dyn Fn(u8, u32) -> bool,
    sink: &mut dyn L1EffectSink,
) -> Result<BlockOutput, ExecError> {
    let env = HyperEvmBlockEnv::build(
        block_number,
        timestamp,
        EvmBlockKind::Big,
        raw_base_fee_wei,
        spec_id,
        0,
        block_number,
        0,
    );
    build_evm_block_and_apply_l1_effects(
        state,
        env,
        cfg,
        txs,
        read_provider,
        is_core_writer_action_disabled,
        sink,
    )
}
