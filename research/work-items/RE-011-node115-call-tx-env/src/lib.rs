//! MIT. Compile-only probe: transaction environment of a simulated call in node #115.
//!
//! The conversion is the published `TryIntoTxEnv` of alloy-evm. Only `tx_env` is compared.
use alloy_eips::eip7594::BlobTransactionSidecarVariant as Sidecar;
use alloy_evm::{rpc::TryIntoTxEnv, EvmEnv};
use alloy_rpc_types_eth::TransactionRequest;
use evmdb::Store;
use revm::{
    context::{
        either::Either,
        transaction::{RecoveredAuthorization, SignedAuthorization},
        TxEnv,
    },
    primitives::{Address, U256},
};
use revm_database::{CacheDB, Database};
use rpc_errors::EthApiError;

type Cache<'a> = CacheDB<&'a Store>;

/// Fills in a missing nonce from the sender's account, then converts the request.
#[inline(never)]
fn tx_env(env: &EvmEnv, mut request: TransactionRequest, db: &mut Cache) -> Result<TxEnv, EthApiError> {
    if request.nonce.is_none() {
        let nonce = db
            .basic(request.from.unwrap_or_default())
            .ok()
            .flatten()
            .map(|a| a.nonce)
            .unwrap_or_default();
        request.nonce = Some(nonce);
    }
    Ok(request.try_into_tx_env(env)?)
}

// The other users of the same generic helpers and types only set which helpers stay out of line.
// They are a build device and say nothing about the node's source.

#[inline(never)]
pub fn first(env: &EvmEnv, r: TransactionRequest, db: &mut Cache) -> u64 {
    match tx_env(env, r, db) {
        Ok(t) => t.gas_limit,
        Err(_) => 1,
    }
}
#[inline(never)]
pub fn second(env: &EvmEnv, r: TransactionRequest, db: &mut Cache) -> Result<Box<TxEnv>, EthApiError> {
    let t = tx_env(env, r, db)?;
    Ok(Box::new(t))
}
#[inline(never)]
pub fn balance(db: &mut Cache, a: Address) -> U256 {
    db.basic(a).ok().flatten().map(|x| x.balance).unwrap_or_default()
}
#[inline(never)]
pub fn nonce(db: &mut Cache, a: Address) -> u64 {
    db.basic(a).ok().flatten().map(|x| x.nonce).unwrap_or_default()
}
#[inline(never)]
pub fn authorizations(v: Vec<SignedAuthorization>) -> Vec<Either<SignedAuthorization, RecoveredAuthorization>> {
    v.into_iter().map(Either::Left).collect()
}
#[inline(never)]
pub fn hold_one(r: TransactionRequest, f: fn(&TransactionRequest)) {
    f(&r);
}
#[inline(never)]
pub fn hold_two(r: TransactionRequest, s: TransactionRequest, f: fn(&TransactionRequest)) {
    f(&r);
    f(&s);
}
#[inline(never)]
pub fn hold_maybe(r: Option<TransactionRequest>, f: fn(&Option<TransactionRequest>)) {
    f(&r);
}
#[inline(never)]
pub fn hold_sidecar(v: Sidecar, f: fn(&Sidecar)) {
    f(&v);
}
#[inline(never)]
pub fn parse(s: &str) -> Option<TransactionRequest> {
    serde_json::from_str(s).ok()
}
