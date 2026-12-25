//! The raw EVM transaction action: admission, checks and submission to a pending pool.
use crate::error::{EthApiError, Response, RpcInvalidTransactionError, RpcPoolError, Status};
use crate::ext::{self, Evm, Pool, PoolUpdate, Staking, Time, UserMap};
use alloy_consensus::transaction::{Recovered, Transaction};
use alloy_consensus::{EthereumTxEnvelope, TxEip4844, TxType};
use alloy_primitives::{Address, U256};

pub type Tx = Recovered<EthereumTxEnvelope<TxEip4844>>;

/// Field access to the two state layouts of the node.
pub trait State {
    fn enabled(&self) -> bool;
    fn network(&self) -> u8;
    fn time(&self) -> &Time;
    fn staking(&self) -> &Staking;
    fn evm(&self) -> &Evm;
    fn users(&self) -> &UserMap;
    fn users_mut(&mut self) -> &mut UserMap;
    fn is_residual(&self, user: Address) -> bool;
    fn update(&self) -> PoolUpdate<'_>;
}

pub struct RawTx {
    pub data: Vec<u8>,
}

const MAX_TX_BYTES: usize = 256_000;
const MAX_INPUT_BYTES: usize = 0x20000;
const MAX_CODE_BYTES: usize = 0xc000;
const SMALL_GAS_LIMIT: u64 = 3_000_000;
const BIG_GAS_LIMIT: u64 = 30_000_000;
const MIN_FEE: u128 = 100_000_000;
const MAX_PENDING: u64 = 8;

fn uses_big_blocks(users: &UserMap, user: Address) -> bool {
    ext::user_get(users, &user).is_some_and(|x| x.big_blocks)
}

fn invalid(e: RpcInvalidTransactionError) -> EthApiError {
    EthApiError::InvalidTransaction(e)
}

fn pool(e: RpcPoolError) -> EthApiError {
    EthApiError::PoolError(e)
}

/// Counts the transaction and stores its time on the user's entry.
fn touch<S: State>(ex: &mut S, user: Address) {
    let entry = ext::or_default(ext::user_entry(ex.users_mut(), user));
    entry.count = entry.count.saturating_add(1);
    entry.time = *ex.time();
}

/// Saturating addition with a separate overflow test, as in the node.
fn sum(a: u64, b: u64) -> u64 {
    let (sum, overflow) = a.overflowing_add(b);
    if overflow {
        a.saturating_add(b)
    } else {
        sum
    }
}

/// The checks before the pool, in the node's order.
fn validate<S: State>(ex: &S, tx: &Tx) -> Result<(), EthApiError> {
    if matches!(tx.tx_type(), TxType::Eip4844 | TxType::Eip7702) {
        return Err(invalid(RpcInvalidTransactionError::TxTypeNotSupported));
    }
    let signer = tx.signer();
    let key = tx.signer();
    let size = tx.input().len();
    if size > MAX_INPUT_BYTES {
        return Err(pool(RpcPoolError::OversizedData { size, limit: MAX_INPUT_BYTES }));
    }
    if tx.is_create() && size > MAX_CODE_BYTES {
        return Err(pool(RpcPoolError::ExceedsMaxInitCodeSize));
    }
    let limit = if uses_big_blocks(ex.users(), key) { BIG_GAS_LIMIT } else { SMALL_GAS_LIMIT };
    let gas_limit = tx.gas_limit();
    if gas_limit > limit {
        return Err(pool(RpcPoolError::ExceedsGasLimit));
    }
    if tx.max_fee_per_gas() < MIN_FEE {
        return Err(pool(RpcPoolError::Underpriced));
    }
    if let Some(tip) = tx.max_priority_fee_per_gas() {
        if tx.max_fee_per_gas() < tip {
            return Err(invalid(RpcInvalidTransactionError::TipAboveFeeCap));
        }
    }
    let spec = ext::chain_spec(ex.network());
    if let Some(id) = tx.chain_id() {
        if id != spec.chain_id {
            return Err(invalid(RpcInvalidTransactionError::InvalidChainId));
        }
    }
    let addresses = access::addresses(tx);
    let items = access::items(tx);
    let mut keys = 0;
    for item in items {
        keys = sum(keys, item.storage_keys.len() as u64);
    }
    // The address count is tested again after the loop; the order of two zeroed registers depends on it.
    let (addresses, keys) = match addresses {
        Some(addresses) => (addresses, keys),
        None => (0, 0),
    };
    let gas = ext::calculate_initial_tx_gas(ext::SpecId::V11, tx.input(), tx.is_create(), addresses, keys, 0);
    if gas_limit < sum(gas.initial, gas.state) || gas_limit < gas.floor {
        return Err(invalid(RpcInvalidTransactionError::GasTooLow));
    }
    let account = ext::account_info(ex.evm(), &signer);
    let tx_nonce = tx.nonce();
    if tx_nonce < account.nonce {
        return Err(invalid(RpcInvalidTransactionError::NonceTooLow { tx: tx_nonce, state: account.nonce }));
    }
    if tx_nonce >= account.nonce.saturating_add(MAX_PENDING) {
        return Err(invalid(RpcInvalidTransactionError::NonceTooHigh));
    }
    let cost = saturating_add(ext::mul(U256::from(tx.max_fee_per_gas()), U256::from(gas_limit)), tx.value());
    if account.balance < cost {
        return Err(invalid(RpcInvalidTransactionError::InsufficientFunds { cost, balance: account.balance }));
    }
    Ok(())
}

fn check(evm: &Evm, big_blocks: bool, time: Time, user: &Address, tx: &Tx) -> Result<(), EthApiError> {
    let user = *user;
    let pool = if big_blocks { &evm.big } else { &evm.small };
    ext::check_pending(pool, time, user, tx)
}

pub fn evm_raw_tx<S: State>(action: &RawTx, user: &Address, ex: &mut S) -> Response {
    if !ex.enabled() {
        return Response::Err(Status::C146);
    }
    if !ext::chain_config(ex.network()).deployers.contains(unsafe { &*(user as *const Address as *const ext::Key) })
        && !ext::is_active_validator(ex.staking(), user)
    {
        return Response::Err(Status::C348);
    }
    if action.data.len() > MAX_TX_BYTES {
        return Response::Err(Status::C343);
    }
    let tx: Tx = match ext::recover_raw_transaction(&action.data).map_err(Status::C352).map(|tx| tx) {
        Ok(tx) => tx,
        Err(e) => return Response::Err(e),
    };
    let signer = tx.signer();
    if ex.is_residual(tx.signer()) {
        return Response::Err(Status::C348);
    }
    touch(ex, signer);
    if let Err(e) = validate(ex, &tx).map_err(Status::C352) {
        return Response::Err(e);
    }
    let big_blocks = uses_big_blocks(ex.users(), signer);
    if let Err(e) = check(ex.evm(), big_blocks, *ex.time(), &signer, &tx).map_err(Status::C352) {
        return Response::Err(e);
    }
    if let Err(e) = ext::submit(ex.evm(), big_blocks, tx, &ex.update()) {
        return Response::Err(e);
    }
    Response::Default
}

#[inline(never)]
pub fn overflowing_add(a: U256, b: U256) -> (U256, bool) {
    a.overflowing_add(b)
}
#[inline(always)]
pub fn saturating_add(a: U256, b: U256) -> U256 {
    match overflowing_add(a, b) {
        (sum, false) => sum,
        _ => U256::MAX,
    }
}

/// Access list readers. They are in their own codegen unit, so ThinLTO inlines them late.
mod access {
    use super::{Transaction, Tx};
    use alloy_eips::eip2930::AccessListItem;

    pub fn addresses(tx: &Tx) -> Option<u64> {
        tx.access_list().map(|list| list.len() as u64)
    }
    pub fn items(tx: &Tx) -> &[AccessListItem] {
        tx.access_list().map_or(&[], |list| &list.0[..])
    }
}
