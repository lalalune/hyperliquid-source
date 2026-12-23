//! Probe for the alloy-evm 0.37.1 conversions from alloy-consensus transactions to the revm TxEnv.
//! Compiled for static comparison with node #115 only; it is never run.
use alloy_consensus::{TxEip1559, TxEip2930, TxEip4844, TxEip7702, TxLegacy};
use alloy_evm::FromRecoveredTx;
use alloy_primitives::Address;
use revm::context::TxEnv;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
pub fn legacy(tx: &TxLegacy, caller: Address) -> TxEnv {
    TxEnv::from_recovered_tx(tx, caller)
}

#[inline(never)]
pub fn eip2930(tx: &TxEip2930, caller: Address) -> TxEnv {
    TxEnv::from_recovered_tx(tx, caller)
}

#[inline(never)]
pub fn eip1559(tx: &TxEip1559, caller: Address) -> TxEnv {
    TxEnv::from_recovered_tx(tx, caller)
}

#[inline(never)]
pub fn eip4844(tx: &TxEip4844, caller: Address) -> TxEnv {
    TxEnv::from_recovered_tx(tx, caller)
}

#[inline(never)]
pub fn eip7702(tx: &TxEip7702, caller: Address) -> TxEnv {
    TxEnv::from_recovered_tx(tx, caller)
}

fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    std::hint::black_box((
        legacy as usize,
        eip2930 as usize,
        eip1559 as usize,
        eip4844 as usize,
        eip7702 as usize,
        arguments,
    ));
}
