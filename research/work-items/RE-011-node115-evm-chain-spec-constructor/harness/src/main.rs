// MIT. Node #115 0x4345010: the HyperEVM chain specification for one network byte.
// Compiled and compared, never run: the `_rjem_*` and `chainspec_*` symbols stay undefined.
mod jem_shim;

use model::types::*;
use std::hint::black_box;
use std::sync::Arc;

#[global_allocator]
static GLOBAL: jem_shim::Jemalloc = jem_shim::Jemalloc;

trait Cancun {
    fn cancun_activated(self) -> Self;
}
impl Cancun for ChainSpecBuilder {
    fn cancun_activated(mut self) -> Self {
        self = self.shanghai_activated();
        self.hardforks.insert(EthereumHardfork::Cancun, ForkCondition::Timestamp(0));
        self
    }
}

/// A second fork insert, so that LLVM does not fold the fork argument of `insert` away. Not compared.
#[inline(never)]
fn prague_activated(builder: ChainSpecBuilder) -> ChainSpecBuilder {
    let mut builder = builder.cancun_activated();
    builder.hardforks.insert(EthereumHardfork::Prague, ForkCondition::Timestamp(0));
    builder
}

#[inline(never)]
fn hyper_chain_spec(n: u8) -> Arc<ChainSpec> {
    Arc::new(
        ChainSpecBuilder::default().chain(Chain::from_id(989 + n as u64)).genesis(Genesis { gas_limit: 15_000_000, ..Default::default() }).cancun_activated().build(),
    )
}

fn main() {
    black_box(hyper_chain_spec as fn(u8) -> Arc<ChainSpec>);
    black_box(prague_activated as fn(ChainSpecBuilder) -> ChainSpecBuilder);
}
