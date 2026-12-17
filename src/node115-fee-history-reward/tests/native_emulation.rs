//! Node #115 vectors from interpreting the fee-history reward window
//! `0x2a20d80..0x2a210d0` with `tools/x86_115.py` (packet
//! `RE-011-node115-fee-history-reward-emulation`). The target is never run.
use node115_fee_history_reward::{
    block_rewards, build_reward_rows, select_ordered, BlockRewardError, CumulativeUnderflow,
    RewardRow, TxFields,
};

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-011-node115-fee-history-reward-emulation/vectors.tsv"
);

enum Outcome {
    Ok {
        total_bits: u64,
        rows: Vec<RewardRow>,
        rewards: Vec<u128>,
    },
    Underflow(usize),
}

struct Case {
    name: String,
    base: u64,
    tx: Vec<TxFields>,
    cumulative: Vec<u64>,
    percentiles: Vec<f64>,
    outcome: Outcome,
}

fn hex_list<T>(field: &str, parse: impl Fn(&str) -> T) -> Vec<T> {
    if field.is_empty() {
        Vec::new()
    } else {
        field.split(',').map(parse).collect()
    }
}

fn u128_hex(text: &str) -> u128 {
    u128::from_str_radix(text, 16).unwrap()
}

fn u64_hex(text: &str) -> u64 {
    u64::from_str_radix(text, 16).unwrap()
}

fn cases() -> Vec<Case> {
    let mut out = Vec::new();
    for line in VECTORS.lines().filter(|line| !line.starts_with('#')) {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 9, "{line}");
        let tx = if f[2].is_empty() {
            Vec::new()
        } else {
            f[2].split(';')
                .map(|row| {
                    let v: Vec<u128> = row.split(':').map(u128_hex).collect();
                    TxFields {
                        prefix: v[0],
                        zero_cap: v[1],
                        other_cap: v[2],
                        priority_cap: v[3],
                    }
                })
                .collect()
        };
        let outcome = if let Some(rest) = f[5].strip_prefix("panic:") {
            let parts: Vec<&str> = rest.split(':').collect();
            // label, call site, Location line and column, native loop index (r14).
            assert_eq!(
                parts[..4],
                ["panic-sub-overflow", "23558a4", "34", "28"],
                "{line}"
            );
            Outcome::Underflow(parts[4].parse().unwrap())
        } else {
            assert_eq!(f[5], "ok");
            Outcome::Ok {
                total_bits: u64_hex(f[6]),
                rows: hex_list(f[7], |entry| {
                    let (reward, gas) = entry.split_once(':').unwrap();
                    RewardRow {
                        reward: u128_hex(reward),
                        gas: u64_hex(gas),
                    }
                }),
                rewards: hex_list(f[8], u128_hex),
            }
        };
        out.push(Case {
            name: f[0].to_string(),
            base: u64_hex(f[1]),
            tx,
            cumulative: hex_list(f[3], u64_hex),
            percentiles: hex_list(f[4], |bits| f64::from_bits(u64_hex(bits))),
            outcome,
        });
    }
    out
}

fn total(case: &Case) -> u64 {
    case.cumulative.last().copied().unwrap_or(0)
}

#[test]
fn vectors_cover_both_outcomes_and_sort_paths() {
    let cases = cases();
    assert_eq!(cases.len(), 508);
    let underflows = cases
        .iter()
        .filter(|c| matches!(c.outcome, Outcome::Underflow(_)))
        .count();
    assert_eq!(underflows, 36);
    let large = cases
        .iter()
        .filter(|c| matches!(&c.outcome, Outcome::Ok { rows, .. } if rows.len() > 20))
        .count();
    assert!(large >= 40, "{large}");
}

#[test]
fn construction_matches_native_rows_and_underflow_index() {
    for case in cases() {
        let built = build_reward_rows(&case.tx, &case.cumulative, case.base);
        match &case.outcome {
            Outcome::Underflow(index) => {
                assert_eq!(
                    built,
                    Err(CumulativeUnderflow { index: *index }),
                    "{}",
                    case.name
                )
            }
            Outcome::Ok { rows, .. } => {
                let mut ours = built.unwrap();
                let mut native = rows.clone();
                assert!(
                    native.windows(2).all(|w| w[0].reward <= w[1].reward),
                    "{}",
                    case.name
                );
                ours.sort_by_key(|r| (r.reward, r.gas));
                native.sort_by_key(|r| (r.reward, r.gas));
                assert_eq!(ours, native, "{}", case.name);
            }
        }
    }
}

#[test]
fn native_total_is_last_receipt_cumulative() {
    for case in cases() {
        if let Outcome::Ok { total_bits, .. } = case.outcome {
            assert_eq!(
                f64::from_bits(total_bits).to_bits(),
                (total(&case) as f64).to_bits(),
                "{}",
                case.name
            );
        }
    }
}

#[test]
fn selection_matches_native_order() {
    for case in cases() {
        if let Outcome::Ok { rows, rewards, .. } = &case.outcome {
            assert_eq!(
                select_ordered(rows, &case.percentiles, total(&case)).unwrap(),
                *rewards,
                "{}",
                case.name
            );
        }
    }
}

#[test]
fn composed_block_rewards_match_native() {
    for case in cases() {
        let ours = block_rewards(&case.tx, &case.cumulative, case.base, &case.percentiles);
        match &case.outcome {
            Outcome::Ok { rewards, .. } => assert_eq!(ours.as_ref(), Ok(rewards), "{}", case.name),
            Outcome::Underflow(index) => assert_eq!(
                ours,
                Err(BlockRewardError::CumulativeUnderflow(CumulativeUnderflow {
                    index: *index
                })),
                "{}",
                case.name
            ),
        }
    }
}

#[test]
fn reward_tie_order_does_not_change_selection() {
    let mut permuted = 0;
    for case in cases() {
        let Outcome::Ok { rows, rewards, .. } = &case.outcome else {
            continue;
        };
        // Reverse every run of equal rewards, then use a stable order of the built rows.
        let mut reversed = rows.clone();
        let mut start = 0;
        while start < reversed.len() {
            let end = start
                + reversed[start..]
                    .iter()
                    .take_while(|r| r.reward == reversed[start].reward)
                    .count();
            reversed[start..end].reverse();
            start = end;
        }
        let mut stable = build_reward_rows(&case.tx, &case.cumulative, case.base).unwrap();
        stable.sort_by_key(|r| r.reward);
        for order in [&reversed, &stable] {
            if order != rows {
                permuted += 1;
            }
            assert_eq!(
                select_ordered(order, &case.percentiles, total(&case)).unwrap(),
                *rewards,
                "{}",
                case.name
            );
        }
    }
    assert!(permuted > 50, "{permuted}");
}

/// One alternative model per knob; the default must equal the native vectors.
#[derive(Clone, Copy, Default)]
struct Variant {
    advance_on_equal: bool,
    prefix_limit_three: bool,
    total_from_zipped_prefix: bool,
    divide_before_multiply: bool,
    nan_saturates: bool,
    restart_each_percentile: bool,
    wrapping_fee: bool,
}

fn variant(case: &Case, v: Variant) -> Option<Vec<u128>> {
    let pairs = case.tx.len().min(case.cumulative.len());
    let mut rows = Vec::new();
    let mut previous = 0u64;
    for (item, &current) in case.tx.iter().zip(&case.cumulative) {
        let cap = if item.prefix == 0 {
            item.zero_cap
        } else {
            item.other_cap
        };
        let difference = if v.wrapping_fee {
            cap.wrapping_sub(u128::from(case.base))
        } else {
            cap.saturating_sub(u128::from(case.base))
        };
        let limit = if v.prefix_limit_three { 3 } else { 2 };
        let reward = if item.prefix < limit {
            difference
        } else {
            difference.min(item.priority_cap)
        };
        rows.push((reward, current.checked_sub(previous)?));
        previous = current;
    }
    rows.sort_by_key(|row| row.0);
    let total = if v.total_from_zipped_prefix {
        if pairs == 0 {
            0
        } else {
            case.cumulative[pairs - 1]
        }
    } else {
        total(case)
    } as f64;
    let mut out = Vec::new();
    let (mut cursor, mut acc) = (0usize, rows.first().map_or(0, |r| r.1));
    for &p in &case.percentiles {
        if rows.is_empty() {
            out.push(0);
            continue;
        }
        if v.restart_each_percentile {
            cursor = 0;
            acc = rows[0].1;
        }
        let x = if v.divide_before_multiply {
            p / 100.0 * total
        } else {
            p * total / 100.0
        };
        let threshold = if v.nan_saturates && x.is_nan() {
            u64::MAX
        } else {
            x as u64
        };
        while (acc < threshold || (v.advance_on_equal && acc == threshold))
            && cursor < rows.len() - 1
        {
            cursor += 1;
            acc = acc.checked_add(rows[cursor].1)?;
        }
        out.push(rows[cursor].0);
    }
    Some(out)
}

#[test]
fn vectors_reject_near_miss_models() {
    let cases = cases();
    let native = |case: &Case| match &case.outcome {
        Outcome::Ok { rewards, .. } => Some(rewards.clone()),
        Outcome::Underflow(_) => None,
    };
    for case in &cases {
        assert_eq!(
            variant(case, Variant::default()),
            native(case),
            "{}",
            case.name
        );
    }
    let mutants = [
        (
            "advance_on_equal",
            Variant {
                advance_on_equal: true,
                ..Variant::default()
            },
        ),
        (
            "prefix_limit_three",
            Variant {
                prefix_limit_three: true,
                ..Variant::default()
            },
        ),
        (
            "total_from_zipped_prefix",
            Variant {
                total_from_zipped_prefix: true,
                ..Variant::default()
            },
        ),
        (
            "divide_before_multiply",
            Variant {
                divide_before_multiply: true,
                ..Variant::default()
            },
        ),
        (
            "nan_saturates",
            Variant {
                nan_saturates: true,
                ..Variant::default()
            },
        ),
        (
            "restart_each_percentile",
            Variant {
                restart_each_percentile: true,
                ..Variant::default()
            },
        ),
        (
            "wrapping_fee",
            Variant {
                wrapping_fee: true,
                ..Variant::default()
            },
        ),
    ];
    for (name, mutant) in mutants {
        let rejected = cases
            .iter()
            .filter(|case| variant(case, mutant) != native(case))
            .count();
        assert!(rejected > 0, "{name} is not rejected by any native vector");
    }
}
