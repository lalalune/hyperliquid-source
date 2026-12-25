// SPDX-License-Identifier: MIT
use reth_chainspec::{ChainSpecBuilder, EthereumHardfork, ForkCondition, Genesis, U256};

fn main() {
    use ForkCondition::*;
    let ttd = |activation_block_number, fork_block| TTD {
        activation_block_number,
        fork_block,
        total_difficulty: U256::from_u64(42),
    };
    let conditions = [
        None, Some(Never), Some(Timestamp(0)), Some(Block(0)), Some(Block(1)),
        Some(Block(u64::MAX)), Some(ttd(0, None)), Some(ttd(1, None)),
        Some(ttd(0, Some(1))), Some(ttd(1, Some(0))),
    ];
    let max = u64::MAX as u128;
    for condition in conditions {
        for fee in [None, Some(0), Some(17), Some(max), Some(max+1), Some(max+43), Some(u128::MAX)] {
            let genesis = Genesis { base_fee_per_gas: fee.map(|n| n as _), ..Genesis::default() };
            let mut b = ChainSpecBuilder::new().chain(999).genesis(genesis);
            if let Some(c) = condition {
                b = b.with_fork(EthereumHardfork::London, c);
            }
            let spec = b.build();
            println!("{:?} {:?}", spec.genesis.base_fee_per_gas, spec.genesis_header.header.base_fee_per_gas);
        }
    }
}
