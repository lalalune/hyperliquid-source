//! Probe binary for node #115 0x4345010: the HyperEVM chain-spec constructor. Independent MIT
//! model; names are ours. It is compiled, never executed.
use ext as _;
use model::types::*;
use std::sync::Arc;

/// reth's ChainSpecBuilder::cancun_activated, written in the probe crate (see README).
trait CancunActivated {
    fn cancun_activated(self) -> Self;
}
impl CancunActivated for ChainSpecBuilder {
    fn cancun_activated(mut self) -> Self {
        self = self.shanghai_activated();
        self.hardforks.insert(EthereumHardfork::Cancun, ForkCondition::Timestamp(0));
        self
    }
}

/// Company caller: a second fork insert keeps ChainHardforks::insert's fork argument (see README).
#[inline(never)]
pub fn prague_activated(mut builder: ChainSpecBuilder) -> ChainSpecBuilder {
    builder = builder.cancun_activated();
    builder.hardforks.insert(EthereumHardfork::Prague, ForkCondition::Timestamp(0));
    builder
}

/// Chain spec for HyperEVM network n (the four callers pass 7..=10: chain ids 996..=999).
#[inline(never)]
pub fn hyper_chain_spec(n: u8) -> Arc<ChainSpec> {
    let chain = Chain::from_id(989 + n as u64);
    let genesis = Genesis { gas_limit: 15_000_000, ..Default::default() };
    Arc::new(ChainSpecBuilder::default().chain(chain).genesis(genesis).cancun_activated().build())
}

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(hyper_chain_spec as fn(u8) -> Arc<ChainSpec>);
    std::hint::black_box(prague_activated as fn(ChainSpecBuilder) -> ChainSpecBuilder);
}
