//! `select_weighted_rewards` against node #115 reward-window vectors
//! (`RE-011-node115-fee-history-reward-emulation`, interpreted target code).
use evm_rpc::{select_weighted_rewards, RewardRow};

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-011-node115-fee-history-reward-emulation/vectors.tsv"
);

fn hex_list<T>(field: &str, parse: impl Fn(&str) -> T) -> Vec<T> {
    if field.is_empty() {
        Vec::new()
    } else {
        field.split(',').map(parse).collect()
    }
}

#[test]
fn selection_matches_native_rows_total_and_rewards() {
    let mut checked = 0;
    for line in VECTORS.lines().filter(|line| !line.starts_with('#')) {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 9, "{line}");
        if f[5] != "ok" {
            continue;
        }
        let cumulative = hex_list(f[3], |v| u64::from_str_radix(v, 16).unwrap());
        // The native total is the last receipt's cumulative gas (0x2a20e1b), zero without receipts.
        let total = cumulative.last().copied().unwrap_or(0);
        assert_eq!(
            u64::from_str_radix(f[6], 16).unwrap(),
            (total as f64).to_bits(),
            "{}",
            f[0]
        );
        let percentiles = hex_list(f[4], |v| {
            f64::from_bits(u64::from_str_radix(v, 16).unwrap())
        });
        let rows = hex_list(f[7], |entry| {
            let (reward, gas) = entry.split_once(':').unwrap();
            RewardRow {
                effective_priority_fee: u128::from_str_radix(reward, 16).unwrap(),
                gas_used: u64::from_str_radix(gas, 16).unwrap(),
            }
        });
        let native = hex_list(f[8], |v| u128::from_str_radix(v, 16).unwrap());
        assert_eq!(
            select_weighted_rewards(&rows, total, &percentiles).unwrap(),
            native,
            "{}",
            f[0]
        );
        checked += 1;
    }
    assert_eq!(checked, 472);
}
