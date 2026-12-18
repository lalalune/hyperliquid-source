//! EVM hardfork activation checks compared with node 115 0x4523b40..0x45244bd (eight 301 B bodies).
//! alloy-hardforks default EthereumHardforks methods over a chain spec whose forks live in a
//! BTreeMap of optional fork conditions. Static analysis only; the binary is never run. MIT.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use alloy_hardforks::{EthereumHardfork, EthereumHardforks, ForkCondition, Hardfork};
use std::collections::BTreeMap;
use std::hint::black_box;

/// Only the map offset (0x738 from the second pointer hop) is observed; the padding stands in for the rest.
#[repr(C)]
pub struct Spec { pub pad: [u64; 0xe7], pub forks: BTreeMap<&'static str, Option<ForkCondition>> }
pub struct Node<'a> { pub spec: &'a Box<Spec> }
impl EthereumHardforks for Node<'_> {
    fn ethereum_fork_activation(&self, fork: EthereumHardfork) -> ForkCondition {
        self.spec.forks.get(fork.name()).copied().flatten().unwrap_or_default()
    }
}

type Check = fn(&Node<'static>, u64) -> bool;

fn main() {
    let mut forks = BTreeMap::new();
    forks.insert("Byzantium", Some(ForkCondition::Block(1)));
    let spec: &'static Box<Spec> = Box::leak(Box::new(Box::new(Spec { pad: [0; 0xe7], forks })));
    let n = Node { spec };
    let checks: [Check; 8] = [
        <Node<'static> as EthereumHardforks>::is_berlin_active_at_block,
        <Node<'static> as EthereumHardforks>::is_london_active_at_block,
        <Node<'static> as EthereumHardforks>::is_istanbul_active_at_block,
        <Node<'static> as EthereumHardforks>::is_byzantium_active_at_block,
        <Node<'static> as EthereumHardforks>::is_homestead_active_at_block,
        <Node<'static> as EthereumHardforks>::is_petersburg_active_at_block,
        <Node<'static> as EthereumHardforks>::is_spurious_dragon_active_at_block,
        <Node<'static> as EthereumHardforks>::is_tangerine_whistle_active_at_block,
    ];
    for c in checks { black_box(black_box(c)(&n, black_box(5))); }
}
