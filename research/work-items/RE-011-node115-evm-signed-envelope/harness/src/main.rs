// MIT. Node #115 0x3ef3d40: the unmodified alloy-consensus 2.1.1 conversion of a signed typed transaction into its
// envelope. Compiled and compared, never run: every `_rjem_*` symbol stays undefined.
mod jem_shim;

use alloy_consensus::{EthereumTxEnvelope, EthereumTypedTransaction, Signed, TxEip4844};
use std::hint::black_box;

#[global_allocator]
static GLOBAL: jem_shim::Jemalloc = jem_shim::Jemalloc;

type Typed = EthereumTypedTransaction<TxEip4844>;

fn main() {
    black_box(<EthereumTxEnvelope<TxEip4844> as From<Signed<Typed>>>::from as *const ());
}
