//! The system transactions of a block: `0x434bda0..0x434cfe6`, which the builder `0x29a6b90` calls before the first
//! transaction of the pools. It moves what left the L1 since the last block, and 90% of an aligned quote token into
//! its reserve.
//!
//! Compared with whole blocks that #115's own code built (`RE-011-i3918-system-transactions`).

use std::collections::BTreeMap;

use crate::executor::{
    BlockExecutor, ExecError, ExecutorConfig, HyperEvmPrecompiles, Receipt, Transaction, TxEnvelope, TxKind,
};
use crate::fork_state::{HyperEvmBlockEnv, HyperEvmSpecId, OSAKA_TX_GAS_LIMIT_CAP};
use crate::interpreter::Precompiles;
use crate::system::{EvmBlockKind, HYPE_SYSTEM_ADDRESS};
use crate::u256::U256;
use crate::{Address, EvmStateAdapter, B256};

/// Gas limit of a native transfer.
pub const NATIVE_TRANSFER_GAS: u64 = 30_000;
/// Gas limit of an ERC-20 transfer without data.
pub const ERC20_TRANSFER_GAS: u64 = 200_000;
/// A transfer below this many wei is not recorded when it fails.
pub const MIN_FAILED_WEI: u64 = 1_000_000_000;

/// `balanceOf(address)`.
const BALANCE_OF: [u8; 4] = [0x70, 0xa0, 0x82, 0x31];
/// `transfer(address,uint256)`.
const TRANSFER: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];
/// `coreReceiveWithData(address,bytes32,uint32,uint256,uint64,bytes)`.
const CORE_RECEIVE_WITH_DATA: [u8; 4] = [0x6d, 0xdd, 0xe3, 0x5e];
/// The system address of token 0, the only one whose failed transfers are recorded.
const TOKEN_0_SYSTEM_ADDRESS: Address = {
    let mut address = [0; 20];
    address[0] = 0x20;
    address
};

/// A row of `l1_to_evm_native_token_queue`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeTransfer {
    pub wei: U256,
    pub user: Address,
}

/// `send_to_evm_data` of a queued ERC-20 transfer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransferData {
    pub data: Vec<u8>,
    pub recipient: B256,
    pub gas_limit: u64,
    pub nonce: u64,
    pub chain: u32,
}

/// A row of `l1_to_evm_erc20_queue`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Erc20Transfer {
    pub wei: U256,
    pub token: u64,
    pub data: Option<TransferData>,
    pub system_address: Address,
    pub contract: Address,
    pub user: Address,
}

/// What the builder reads of a row of `ta2` in the spot metadata, with the token's `evm_contract`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AlignedToken {
    /// `tea`, which keeps the reserve.
    pub reserve: Address,
    /// `erc`, the ERC-20 contract of the aligned token.
    pub erc20: Address,
    /// `token_infos[token].evm_contract`.
    pub evm_contract: Option<Address>,
}

/// What the L1 left for the next block.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SystemInputs {
    pub native: Vec<NativeTransfer>,
    pub erc20: Vec<Erc20Transfer>,
    /// By token index.
    pub aligned: BTreeMap<u64, AlignedToken>,
}

/// One system transaction. A refused one is kept without a receipt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SystemTransaction {
    pub tx: Transaction,
    /// The cumulative gas counts the system transactions only.
    pub receipt: Option<Receipt>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SystemOutput {
    pub transactions: Vec<SystemTransaction>,
    /// The rows that the builder appends to `ft`.
    pub failed: Vec<Erc20Transfer>,
}

fn address_word(address: &Address) -> B256 {
    let mut word = [0; 32];
    word[12..].copy_from_slice(address);
    word
}

pub(crate) fn call_data(selector: [u8; 4], words: &[B256]) -> Vec<u8> {
    let mut out = selector.to_vec();
    out.extend(words.iter().flatten());
    out
}

/// `0x432bb90`.
fn transfer(to: &Address, amount: U256) -> Vec<u8> {
    call_data(TRANSFER, &[address_word(to), amount.to_be_bytes()])
}

/// `0x38c0510`.
fn core_receive_with_data(row: &Erc20Transfer, d: &TransferData) -> Vec<u8> {
    let number = |v: u64| U256::from_u64(v).to_be_bytes();
    let mut out = call_data(
        CORE_RECEIVE_WITH_DATA,
        &[
            address_word(&row.user),
            d.recipient,
            number(d.chain.into()),
            row.wei.to_be_bytes(),
            number(d.nonce),
            number(6 * 32),
            number(d.data.len() as u64),
        ],
    );
    out.extend(&d.data);
    out.resize(out.len() + d.data.len().wrapping_neg() % 32, 0);
    out
}

/// The system transactions of one block in progress.
pub(crate) struct SystemRun<'a> {
    state: &'a mut EvmStateAdapter,
    env: HyperEvmBlockEnv,
    cfg: ExecutorConfig,
    precompiles: &'a mut dyn Precompiles,
    warm: &'a [Address],
    cumulative_gas: u64,
    out: SystemOutput,
}

impl<'a> SystemRun<'a> {
    /// The block's environment without its base fee: a system transaction pays nothing.
    pub(crate) fn new(
        state: &'a mut EvmStateAdapter,
        env: HyperEvmBlockEnv,
        cfg: ExecutorConfig,
        precompiles: &'a mut dyn Precompiles,
        warm: &'a [Address],
    ) -> Self {
        let env = HyperEvmBlockEnv { base_fee_wei: 0, ..env };
        Self { state, env, cfg, precompiles, warm, cumulative_gas: 0, out: SystemOutput::default() }
    }

    /// `0x434bda0` after the installation of the system contracts.
    pub(crate) fn run(mut self, inputs: &SystemInputs) -> Result<SystemOutput, ExecError> {
        for token in inputs.aligned.values() {
            self.fill_reserve(token)?;
        }
        for row in &inputs.native {
            self.transact(HYPE_SYSTEM_ADDRESS, row.user, row.wei, Vec::new(), NATIVE_TRANSFER_GAS, true)?;
        }
        for row in &inputs.erc20 {
            if let Some(token) = inputs.aligned.get(&row.token) {
                let amount = balance_of(self.state, &token.erc20, &token.reserve)?.map(|balance| balance.min(row.wei));
                if let Some(amount) = amount.filter(|amount| !amount.is_zero()) {
                    self.transfer_aligned(token, token.reserve, &row.contract, amount)?;
                }
            }
            let (input, gas) = match &row.data {
                Some(data) => (core_receive_with_data(row, data), data.gas_limit),
                None => (transfer(&row.user, row.wei), ERC20_TRANSFER_GAS),
            };
            let success = self.transact(row.system_address, row.contract, U256::ZERO, input, gas, false)?;
            // The token index is not looked at.
            if !success && row.system_address == TOKEN_0_SYSTEM_ADDRESS && row.wei >= U256::from_u64(MIN_FAILED_WEI) {
                self.out.failed.push(row.clone());
            }
        }
        Ok(self.out)
    }

    /// Bring the reserve to 90% of what it and the token's EVM contract hold (`0x4353990`). Nothing happens when a
    /// balance cannot be read or 90 times the sum does not fit.
    fn fill_reserve(&mut self, token: &AlignedToken) -> Result<(), ExecError> {
        let Some(contract) = token.evm_contract else { return Ok(()) };
        let Some(outside) = balance_of(self.state, &token.erc20, &contract)? else { return Ok(()) };
        let Some(reserve) = balance_of(self.state, &token.erc20, &token.reserve)? else { return Ok(()) };
        let scaled = outside.checked_add(reserve).and_then(|sum| sum.checked_mul(U256::from_u64(90)));
        let Some(scaled) = scaled else { return Ok(()) };
        let target = scaled.div_rem(U256::from_u64(100)).0;
        if target > reserve {
            self.transfer_aligned(token, contract, &token.reserve, target.wrapping_sub(reserve))
        } else if target < reserve {
            self.transfer_aligned(token, token.reserve, &contract, reserve.wrapping_sub(target))
        } else {
            Ok(())
        }
    }

    /// Both holders are contracts, so the sender may have code.
    fn transfer_aligned(
        &mut self,
        token: &AlignedToken,
        from: Address,
        to: &Address,
        amount: U256,
    ) -> Result<(), ExecError> {
        self.transact(from, token.erc20, U256::ZERO, transfer(to, amount), ERC20_TRANSFER_GAS, true).map(drop)
    }

    /// `0x4344040`: a legacy transaction with gas price 0 and the sender's nonce. Returns whether it succeeded.
    fn transact(
        &mut self,
        from: Address,
        to: Address,
        value: U256,
        input: Vec<u8>,
        gas_limit: u64,
        sender_may_have_code: bool,
    ) -> Result<bool, ExecError> {
        let nonce = self.state.account(&from).map_or(0, |account| account.nonce);
        let mut tx = Transaction::legacy(from, TxKind::Call(to), nonce, value, input, gas_limit, U256::ZERO);
        let (r, s) = (U256::ZERO, U256::ZERO);
        tx.envelope = Some(TxEnvelope { tx_type: 0, chain_id: Some(self.cfg.chain_id), y_parity: false, r, s });
        let cfg = ExecutorConfig { sender_may_have_code, ..self.cfg.clone() };
        let receipt = match BlockExecutor::new(self.state, self.env, cfg).transact(&tx, self.precompiles, self.warm) {
            Ok(mut receipt) => {
                self.cumulative_gas = self.cumulative_gas.saturating_add(receipt.gas_used);
                receipt.cumulative_gas_used = self.cumulative_gas;
                Some(receipt)
            }
            Err(ExecError::Rejected(_)) => None,
            Err(e) => return Err(e),
        };
        let success = receipt.as_ref().is_some_and(Receipt::success);
        self.out.transactions.push(SystemTransaction { tx, receipt });
        Ok(success)
    }
}

/// `0x4345480`: `balanceOf(who)`.
pub(crate) fn balance_of(state: &mut EvmStateAdapter, erc20: &Address, who: &Address) -> Result<Option<U256>, ExecError> {
    let output = view(state, erc20, call_data(BALANCE_OF, &[address_word(who)]))?;
    Ok(output.and_then(|output| output.get(..32).map(U256::from_be_slice)))
}

/// The output of a successful call by the zero address. The context is not the block's but the default of revm:
/// Osaka, chain 1, block 0 at time 1 without a gas limit, and no read precompiles. What the call writes is dropped.
pub(crate) fn view(state: &mut EvmStateAdapter, to: &Address, input: Vec<u8>) -> Result<Option<Vec<u8>>, ExecError> {
    let spec = HyperEvmSpecId::Osaka;
    let env = HyperEvmBlockEnv {
        block_number: 0,
        timestamp: 1,
        kind: EvmBlockKind::Small,
        block_gas_limit: u64::MAX,
        base_fee_wei: 0,
        spec_id: spec,
        tx_gas_limit_cap: spec.tx_gas_limit_cap(),
        scaled_precompiles_active: false,
    };
    let (caller, to) = ([0; 20], TxKind::Call(*to));
    let tx = Transaction::legacy(caller, to, 0, U256::ZERO, input, OSAKA_TX_GAS_LIMIT_CAP, U256::ZERO);
    let mut precompiles = HyperEvmPrecompiles { spec, read_provider: None };
    let warm = precompiles.warm_addresses();
    let cfg = ExecutorConfig { chain_id: 1, ..ExecutorConfig::default() };
    match BlockExecutor::new(state, env, cfg).execute(&tx, &mut precompiles, &warm) {
        Ok((receipt, _)) => Ok(receipt.success().then_some(receipt.output)),
        Err(ExecError::Rejected(_)) => Ok(None),
        Err(e) => Err(e),
    }
}
