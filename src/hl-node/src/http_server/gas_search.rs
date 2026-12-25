//! The gas search of `eth_estimateGas` in #115 (`0x2a07040`), without the transaction itself.
//!
//! The result is not the smallest gas limit that works: the search stops once the interval is
//! narrower than 1.5% of its upper end and returns that upper end. Every run of the adapter over
//! the model transactions of `RE-012-i11361-estimate-gas-search` gives the limits tried here.

use evm::block_receipts::ResultGas;

/// Below this ratio of the interval to its upper end the search stops (`0x4596b0`).
const TOLERANCE: f64 = 0.015;
/// Gas that a call with a value gives its callee on top (`0x2a081c8`).
const CALL_STIPEND: u64 = 2_300;

/// One run at some gas limit.
pub(super) enum Trial {
    Success(ResultGas),
    /// Revert or halt.
    Failure(ResultGas),
    /// The limit is under the intrinsic gas; the transaction does not run.
    BelowIntrinsic,
}

/// Find the reply for a transaction that succeeded at gas limit `highest` with gas `first`.
pub(super) fn search<E>(
    mut highest: u64,
    first: ResultGas,
    below_intrinsic: impl Fn() -> E,
    mut run: impl FnMut(u64) -> Result<Trial, E>,
) -> Result<u64, E> {
    // A refund that the floor swallows is not added back.
    let refund = if first.spent.saturating_sub(first.refunded) < first.floor { 0 } else { first.refunded };
    let mut gas_used = first.used();
    let mut lowest = gas_used.saturating_sub(1);

    // Gas used, refund and stipend, scaled by 64/63 for the gas a call holds back.
    let optimistic =
        gas_used.saturating_add(refund).saturating_add(CALL_STIPEND).saturating_mul(64) / 63;
    if optimistic < highest {
        let gas = match run(optimistic)? {
            Trial::Success(gas) => {
                highest = optimistic;
                gas
            }
            Trial::Failure(gas) => {
                lowest = optimistic;
                gas
            }
            Trial::BelowIntrinsic => return Err(below_intrinsic()),
        };
        gas_used = gas.used();
    }

    let half = |lowest: u64, highest: u64| (lowest & highest) + ((lowest ^ highest) >> 1);
    let mut middle = gas_used.saturating_mul(3).min(half(lowest, highest));
    while highest.saturating_sub(lowest) > 1 {
        if ((highest - lowest) as f64) / (highest as f64) < TOLERANCE {
            break;
        }
        match run(middle)? {
            Trial::Success(_) => highest = middle,
            Trial::Failure(_) | Trial::BelowIntrinsic => lowest = middle,
        }
        middle = half(lowest, highest);
    }
    Ok(highest)
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTORS: &str = include_str!(
        "../../../../research/work-items/RE-012-i11361-estimate-gas-search/vectors.tsv"
    );

    #[test]
    fn tried_limits_and_results_match_115() {
        let mut searches = 0;
        for line in VECTORS.lines().skip(1) {
            let row: Vec<&str> = line.split('\t').collect();
            let number = |n: usize| row[n].parse::<u64>().unwrap();
            let (needed, floor) = (number(0), number(3));
            let gas = ResultGas { spent: number(1), refunded: number(2), floor, ..Default::default() };
            let tried: Vec<u64> = row[6].split(' ').filter_map(|limit| limit.parse().ok()).collect();
            if tried[0] < needed {
                assert!(row[7].starts_with("error"), "{line}");
                continue;
            }
            let mut limits = vec![tried[0]];
            let got = search(tried[0], gas, || (), |limit| {
                limits.push(limit);
                Ok(if limit >= needed {
                    Trial::Success(gas)
                } else {
                    Trial::Failure(ResultGas { spent: limit, floor, ..Default::default() })
                })
            });
            assert_eq!(got, Ok(number(7)), "{line}");
            assert_eq!(limits, tried, "{line}");
            searches += 1;
        }
        assert!(searches >= 25, "{searches}");
    }

    #[test]
    fn a_limit_under_the_intrinsic_gas_raises_the_lower_bound() {
        let gas = ResultGas { spent: 25_000, floor: 21_000, ..Default::default() };
        let run = |limit| Ok(if limit >= 9_000_000 { Trial::Success(gas) } else { Trial::BelowIntrinsic });
        assert_eq!(search(30_000_000, gas, || "too low", run), Err("too low"));
    }
}
