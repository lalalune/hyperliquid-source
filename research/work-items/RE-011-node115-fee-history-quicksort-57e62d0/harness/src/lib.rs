#![forbid(unsafe_code)]

/// Transaction `(gas_used, effective_priority_fee_per_gas)` row sorted in
/// `evm_rpc` (`reth_rpc_helpers_copied.rs` / `fee_history`) before computing
/// gas-weighted reward percentiles.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct TxGasAndReward {
    pub gas_used: u64,
    pub reward: u128,
}

/// Sorts block transaction reward entries by ascending `u128` effective
/// priority fee per gas via `slice::sort_unstable_by_key`, instantiating
/// `core::slice::sort::unstable::quicksort::quicksort` for node #115
/// `0x57e62d0..0x57e6749` (1,145 B, NO-LSDA).
pub fn sort_fee_history_rewards(rows: &mut [TxGasAndReward]) {
    rows.sort_unstable_by_key(|tx| tx.reward);
}

/// Companion stable `u64` sort instantiating `core::slice::sort::shared::smallsort`
/// in a separate CGU from `unstable::{ipnsort, heapsort, quicksort}`, matching
/// node #115's CGU visibility where `heapsort` (`0x57e61a0`) shares a CGU with
/// `quicksort` (`0x57e62d0`) while `small_sort_general` (`0x53e4790`) and
/// `median3_rec` (`0x4e64640`) live in distinct CGUs.
pub fn sort_u64_stable(values: &mut [u64]) {
    values.sort();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorts_small_and_large_fee_history_slices() {
        let mut small = [
            TxGasAndReward { gas_used: 21_000, reward: 500 },
            TxGasAndReward { gas_used: 42_000, reward: 100 },
            TxGasAndReward { gas_used: 63_000, reward: 300 },
        ];
        sort_fee_history_rewards(&mut small);
        assert_eq!(small.map(|x| x.reward), [100, 300, 500]);

        let mut large: Vec<TxGasAndReward> = (0u64..128)
            .map(|i| TxGasAndReward {
                gas_used: 21_000 + i * 1_000,
                reward: ((127 - i) as u128) * 1_000_000_000u128 + ((i % 7) as u128),
            })
            .collect();
        sort_fee_history_rewards(&mut large);
        assert!(large.windows(2).all(|w| w[0].reward <= w[1].reward));
    }

    #[test]
    fn handles_empty_duplicates_and_u128_extremes() {
        let mut empty: Vec<TxGasAndReward> = Vec::new();
        sort_fee_history_rewards(&mut empty);
        assert!(empty.is_empty());

        let mut extreme = vec![
            TxGasAndReward { gas_used: 1, reward: u128::MAX },
            TxGasAndReward { gas_used: 2, reward: 0 },
            TxGasAndReward { gas_used: 3, reward: 1u128 << 64 },
            TxGasAndReward { gas_used: 4, reward: (1u128 << 64) - 1 },
            TxGasAndReward { gas_used: 5, reward: 1u128 << 64 },
        ];
        sort_fee_history_rewards(&mut extreme);
        let rewards: Vec<u128> = extreme.iter().map(|x| x.reward).collect();
        assert_eq!(rewards, vec![0, (1u128 << 64) - 1, 1u128 << 64, 1u128 << 64, u128::MAX]);
    }

    #[test]
    fn companion_stable_u64_sort_works() {
        let mut vals = vec![9u64, 1, 5, 3, 5, 0, u64::MAX];
        sort_u64_stable(&mut vals);
        assert_eq!(vals, vec![0, 1, 3, 5, 5, 9, u64::MAX]);
    }
}
