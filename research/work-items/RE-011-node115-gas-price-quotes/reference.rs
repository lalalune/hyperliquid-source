use alloy_eips::eip1559::BaseFeeParams;
use evm_rpc::gas_price::{gas_price_quote, ParentGas};

fn main() {
    let params = BaseFeeParams::ethereum();
    let mut cases = 0;
    for limit in 2..=129 {
        for used in 0..=limit {
            for fee in [0, 1, 90_000_000, 100_000_000, 100_000_001, 1_000_000_000, 1 << 54] {
                let reference = params.next_block_base_fee(used, limit, fee).max(100_000_000);
                let parent = ParentGas { gas_used: used, gas_limit: limit, base_fee_per_gas: fee };
                assert_eq!(gas_price_quote(Some(parent)), Some(reference));
                cases += 1;
            }
        }
    }
    println!("{cases} Alloy EIP-1559 parent header comparisons passed");
}
