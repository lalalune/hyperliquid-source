// MIT. Node #115 0x41f9d50 (`next_block_base_fee`) and 0x47354f0 (spec id by timestamp and block).
#[cfg(not(feature = "run"))]
mod jem_shim;
mod spec;
mod types;

use spec::spec_by_timestamp_and_block_number;
use std::hint::black_box;
use std::sync::Arc;
use types::*;

#[cfg(not(feature = "run"))]
#[global_allocator]
static GLOBAL: jem_shim::Jemalloc = jem_shim::Jemalloc;

// Other users of a boxed fork keep its drop glue out of line, as in the node.
#[inline(never)]
fn drop_fork(fork: Box<dyn Hardfork>, n: &mut u64) {
    *n += 1;
    drop(fork);
    *n += 1;
}
#[inline(never)]
fn name_and_drop(fork: Box<dyn Hardfork>, n: &mut u64) {
    *n += 7;
    let len = fork.name().len() as u64;
    drop(fork);
    *n += len;
}

#[cfg(feature = "run")]
fn check() {
    use fee::BaseFeeParams;
    use EthereumHardfork::*;
    let mut spec = ChainSpec::default();
    let blocks = [Homestead, Tangerine, SpuriousDragon, Byzantium, Petersburg, Istanbul, Berlin, London];
    for (i, fork) in blocks.iter().enumerate() {
        spec.hardforks.map.insert(fork.name(), ForkCondition::Block(10 * (i as u64 + 1)));
    }
    let paris = ForkCondition::TTD { activation_block_number: 90, fork_block: None, total_difficulty: U256::default() };
    spec.hardforks.map.insert(Paris.name(), paris);
    for (i, fork) in [Shanghai, Cancun, Prague, Osaka, Amsterdam].iter().enumerate() {
        spec.hardforks.map.insert(fork.name(), ForkCondition::Timestamp(100 + 10 * i as u64));
    }
    let empty = Arc::new(ChainSpec::default());
    let query = spec_by_timestamp_and_block_number::<&Arc<ChainSpec>>;
    let params = |d, e| BaseFeeParams { max_change_denominator: d, elasticity_multiplier: e };
    let row = |fork: EthereumHardfork, d, e| (Box::new(fork) as Box<dyn Hardfork>, params(d, e));
    let mut parent = Header { gas_used: 25_000_000, gas_limit: 30_000_000, ..Default::default() };
    let kinds = [
        BaseFeeParamsKind::Constant(params(50, 3)),
        BaseFeeParamsKind::Variable(ForkBaseFeeParams(vec![])),
        BaseFeeParamsKind::Variable(ForkBaseFeeParams(vec![row(Cancun, 10, 3), row(Osaka, 250, 6)])),
    ];
    for (i, kind) in kinds.into_iter().enumerate() {
        spec.base_fee_params = kind;
        for timestamp in [0, 109, 110, 129, 130] {
            for fee in [None, Some(1_000_000_000)] {
                parent.base_fee_per_gas = fee;
                println!("fee {i} {timestamp} {fee:?} {:?}", spec.next_block_base_fee(&parent, timestamp));
            }
        }
    }
    let spec = Arc::new(spec);
    for timestamp in (89..=150).step_by(10).chain((90..=150).step_by(10)) {
        for block in (0..=100).step_by(10).chain((9..=99).step_by(10)) {
            let (a, b) = (query(&&spec, timestamp, block) as u8, query(&&empty, timestamp, block) as u8);
            println!("spec {timestamp} {block} {a} {b}");
        }
    }
}

fn main() {
    black_box(<ChainSpec as EthChainSpec>::next_block_base_fee as *const ());
    black_box(spec_by_timestamp_and_block_number::<&Arc<ChainSpec>> as *const ());
    black_box(drop_fork as *const ());
    black_box(name_and_drop as *const ());
    #[cfg(feature = "run")]
    check();
}
