//! Per-block fee-history entries, the next-block tail and the blob fee helper against
//! node #115 vectors interpreted from target code
//! (`research/work-items/RE-011-node115-fee-history-block-entries`).
use evm_rpc::fee_history_block::{
    block_fee_entry, block_reward_percentiles, calc_next_block_base_fee, fake_exponential,
    next_block_excess_blob_gas, next_block_fees, BaseFeeParams, CumulativeGasUnderflow,
    HeaderFeeFields, NextBlockFees, RewardTxFields, TailPanic, CANCUN_TARGET_BLOB_GAS_PER_BLOCK,
};

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-011-node115-fee-history-block-entries/vectors.tsv"
);
const REWARD_VECTORS: &str = include_str!(
    "../../../research/work-items/RE-011-node115-fee-history-reward-emulation/vectors.tsv"
);

fn list(field: &str) -> Vec<&str> {
    if field.is_empty() {
        Vec::new()
    } else {
        field.split(',').collect()
    }
}

/// The composed reward path against all 508 interpreted reward-window cases (raw inputs).
#[test]
fn block_rewards_match_the_reward_window_vectors() {
    let (mut returned, mut failed) = (0, 0);
    for line in REWARD_VECTORS.lines().filter(|line| !line.starts_with('#')) {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 9, "{line}");
        let tx: Vec<RewardTxFields> = if f[2].is_empty() {
            Vec::new()
        } else {
            f[2].split(';')
                .map(|row| {
                    let v: Vec<u128> = row.split(':').map(hex128).collect();
                    RewardTxFields {
                        prefix: v[0],
                        zero_cap: v[1],
                        other_cap: v[2],
                        priority_cap: v[3],
                    }
                })
                .collect()
        };
        let cumulative: Vec<u64> = list(f[3]).into_iter().map(hex64).collect();
        let percentiles: Vec<f64> = list(f[4])
            .into_iter()
            .map(|bits| f64::from_bits(hex64(bits)))
            .collect();
        let model = block_reward_percentiles(&tx, &cumulative, hex64(f[1]), &percentiles);
        if f[5] == "ok" {
            let native: Vec<u128> = list(f[8]).into_iter().map(hex128).collect();
            assert_eq!(model, Ok(native), "{}", f[0]);
            returned += 1;
        } else {
            let index = f[5].rsplit(':').next().unwrap().parse().unwrap();
            assert!(
                f[5].starts_with("panic:panic-sub-overflow:23558a4:34:28:"),
                "{}",
                f[0]
            );
            assert_eq!(model, Err(CumulativeGasUnderflow { index }), "{}", f[0]);
            failed += 1;
        }
    }
    assert_eq!((returned, failed), (472, 36));
}

fn rows(kind: &str) -> Vec<Vec<&'static str>> {
    VECTORS
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .filter(|fields| fields[0] == kind)
        .collect()
}

fn hex64(field: &str) -> u64 {
    u64::from_str_radix(field, 16).unwrap()
}

fn hex128(field: &str) -> u128 {
    u128::from_str_radix(field, 16).unwrap()
}

fn option(field: &str) -> Option<u64> {
    (field != "-").then(|| hex64(field))
}

fn header(fields: &[&str]) -> HeaderFeeFields {
    HeaderFeeFields {
        base_fee_per_gas: option(fields[2]),
        gas_used: hex64(fields[3]),
        gas_limit: hex64(fields[4]),
        blob_gas_used: option(fields[5]),
        excess_blob_gas: option(fields[6]),
    }
}

/// Native ratio bits against a model value; NaN payloads are not compared (both serialize as null).
fn same_ratio(native_bits: &str, model: f64) -> bool {
    let native = f64::from_bits(hex64(native_bits));
    if native.is_nan() {
        model.is_nan()
    } else {
        native.to_bits() == model.to_bits()
    }
}

fn tail_outcome(fields: &[&str]) -> Result<NextBlockFees, TailPanic> {
    let outcome = fields[9];
    if outcome == "ok" {
        return Ok(NextBlockFees {
            base_fee_per_gas: hex128(fields[10]),
            base_fee_per_blob_gas: hex128(fields[11]),
        });
    }
    let location = outcome.splitn(4, ':').nth(3).unwrap();
    Err(match location {
        "z_vendor/alloy-eips/src/eip1559/helpers.rs:125:13" => TailPanic::NextBaseFeeAddOverflow,
        "z_vendor/alloy-eips/src/eip1559/helpers.rs:130:27"
        | "z_vendor/alloy-eips/src/eip1559/helpers.rs:139:23" => TailPanic::NextBaseFeeMulOverflow,
        "z_vendor/alloy-eips/src/eip7840.rs:138:36" => TailPanic::NextExcessAddOverflow,
        other => panic!("unexpected native panic {other}"),
    })
}

fn params(fields: &[&str]) -> BaseFeeParams {
    BaseFeeParams {
        max_change_denominator: hex128(fields[7]),
        elasticity_multiplier: hex128(fields[8]),
    }
}

#[test]
fn body_entries_match_every_native_vector() {
    let body = rows("body");
    assert_eq!(body.len(), 266);
    let mut nonfinite = 0;
    for fields in &body {
        let entry = block_fee_entry(&header(fields));
        assert_eq!(entry.base_fee_per_gas, hex128(fields[7]), "{}", fields[1]);
        assert!(same_ratio(fields[8], entry.gas_used_ratio), "{}", fields[1]);
        assert_eq!(
            entry.base_fee_per_blob_gas,
            hex128(fields[9]),
            "{}",
            fields[1]
        );
        assert!(
            same_ratio(fields[10], entry.blob_gas_used_ratio),
            "{}",
            fields[1]
        );
        nonfinite += usize::from(!entry.gas_used_ratio.is_finite());
    }
    // Zero gas limits reach NaN (0/0) and infinity (x/0) without a zero check.
    assert!(nonfinite >= 2, "{nonfinite}");
}

#[test]
fn tail_entries_match_every_native_vector() {
    let tail = rows("tail");
    assert_eq!(tail.len(), 225);
    let mut panics = 0;
    for fields in &tail {
        let expected = tail_outcome(fields);
        panics += usize::from(expected.is_err());
        assert_eq!(
            next_block_fees(&header(fields), params(fields)),
            expected,
            "{}",
            fields[1]
        );
    }
    assert!(panics >= 3, "{panics}");
}

#[test]
fn helper_matches_every_native_vector() {
    let helper = rows("helper");
    assert_eq!(helper.len(), 119);
    let mut wide = 0;
    for fields in &helper {
        let numerator = hex128(fields[3]);
        wide += usize::from(numerator > u128::from(u64::MAX));
        // The target ignores the numerator's high qword outside its zero test; callers zero it.
        let model = fake_exponential(hex128(fields[2]), numerator as u64, hex128(fields[4]));
        let native = (fields[5] == "ok").then(|| hex128(fields[6]));
        if native.is_none() {
            assert_eq!(
                fields[5],
                "panic:panic:14268d6:z_vendor/alloy-eips/src/eip4844/mod.rs:491:5"
            );
        }
        assert_eq!(model, native, "{}", fields[1]);
    }
    assert!(wide >= 20, "{wide}");
}

/// Each near-miss model must be rejected by at least one native vector.
#[test]
fn near_miss_models_are_rejected() {
    let body = rows("body");
    // The handler before this change returned 0.0 for a zero gas limit.
    assert!(body.iter().any(|fields| {
        let h = header(fields);
        let guarded = if h.gas_limit == 0 {
            0.0
        } else {
            h.gas_used as f64 / h.gas_limit as f64
        };
        !same_ratio(fields[8], guarded)
    }));
    // Blob ratio over the target (393216) instead of the maximum blob gas.
    assert!(body.iter().any(|fields| {
        let h = header(fields);
        !same_ratio(
            fields[10],
            h.blob_gas_used.map_or(0.0, |used| used as f64 / 393_216.0),
        )
    }));

    let helper = rows("helper");
    // A u128 series with checked steps that saturates on any u128 overflow.
    let narrow = |factor: u128, numerator: u64, denominator: u128| -> Option<u128> {
        let numerator = u128::from(numerator);
        if denominator == 0 {
            return None;
        }
        let (mut index, mut output) = (1u128, 0u128);
        let Some(mut accum) = factor.checked_mul(denominator) else {
            return Some(u128::MAX);
        };
        while accum > 0 {
            let Some(sum) = output.checked_add(accum) else {
                return Some(u128::MAX);
            };
            output = sum;
            let Some(product) = accum.checked_mul(numerator) else {
                return Some(u128::MAX);
            };
            let Some(divisor) = denominator.checked_mul(index) else {
                return Some(u128::MAX);
            };
            accum = product / divisor;
            index += 1;
        }
        Some(output / denominator)
    };
    assert!(helper.iter().any(|fields| {
        let native = (fields[5] == "ok").then(|| hex128(fields[6]));
        narrow(
            hex128(fields[2]),
            hex128(fields[3]) as u64,
            hex128(fields[4]),
        ) != native
    }));

    let tail = rows("tail");
    // Next excess without the base-fee requirement.
    assert!(tail.iter().any(|fields| {
        let h = header(fields);
        let loose = match (h.excess_blob_gas, h.blob_gas_used) {
            (Some(excess), Some(used)) => excess
                .checked_add(used)
                .map(|next| Some(next.saturating_sub(CANCUN_TARGET_BLOB_GAS_PER_BLOCK))),
            _ => Some(None),
        };
        tail_outcome(fields).is_ok() && loose != next_block_excess_blob_gas(&h).ok()
    }));
    // Truncating the elasticity multiplier to u64 before dividing.
    assert!(tail.iter().any(|fields| {
        let h = header(fields);
        let p = params(fields);
        let Some(base) = h.base_fee_per_gas else {
            return false;
        };
        let truncated = p.elasticity_multiplier as u64;
        let Ok(expected) = tail_outcome(fields) else {
            return false;
        };
        let model = if truncated == 0 || p.max_change_denominator == 0 {
            Some(u128::from(base))
        } else {
            calc_next_block_base_fee(
                h.gas_used,
                h.gas_limit,
                base,
                BaseFeeParams {
                    elasticity_multiplier: u128::from(truncated),
                    ..p
                },
            )
            .ok()
            .map(u128::from)
        };
        model != Some(expected.base_fee_per_gas)
    }));
}
