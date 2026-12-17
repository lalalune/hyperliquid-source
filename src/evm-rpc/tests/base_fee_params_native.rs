//! The chain-spec base-fee parameter lookup against node #115 vectors interpreted from target
//! code (`research/work-items/RE-011-node115-fee-history-base-fee-params`).
use std::collections::BTreeMap;

use evm_rpc::fee_history_block::{BaseFeeParams, BaseFeeParamsKind, ForkCondition};
use evm_rpc::InMemoryEvmRpcBackend;
use global_constants::ChainName;

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-011-node115-fee-history-base-fee-params/vectors.tsv"
);

type Forks = BTreeMap<String, ForkCondition>;

struct Case {
    name: &'static str,
    timestamp: u64,
    kind: BaseFeeParamsKind,
    forks: Forks,
    native: BaseFeeParams,
}

fn hex64(field: &str) -> u64 {
    u64::from_str_radix(field, 16).unwrap()
}

fn hex128(field: &str) -> u128 {
    u128::from_str_radix(field, 16).unwrap()
}

fn params(den: &str, ela: &str) -> BaseFeeParams {
    BaseFeeParams {
        max_change_denominator: hex128(den),
        elasticity_multiplier: hex128(ela),
    }
}

fn condition(text: &str) -> ForkCondition {
    let (kind, value) = match text.split_once(':') {
        Some((kind, value)) => (kind, Some(hex64(value))),
        None => (text, None),
    };
    match kind {
        "timestamp" => ForkCondition::Timestamp(value.unwrap()),
        "block" => ForkCondition::Block(value.unwrap()),
        "ttd-none" => ForkCondition::Ttd { fork_block: None },
        "ttd-some" => ForkCondition::Ttd { fork_block: value },
        "never" => ForkCondition::Never,
        other => panic!("condition {other}"),
    }
}

fn rows(kind: &str) -> impl Iterator<Item = Vec<&'static str>> + '_ {
    VECTORS
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .filter(move |fields| fields[0] == kind)
}

fn cases(kind: &str) -> Vec<Case> {
    rows(kind)
        .map(|f| {
            assert_eq!((f.len(), f[8]), (11, "ok"), "{}", f[1]);
            let spec = match f[4] {
                "constant" => {
                    let (den, ela) = f[5].split_once(':').unwrap();
                    BaseFeeParamsKind::Constant(params(den, ela))
                }
                "variable" => BaseFeeParamsKind::Variable(
                    f[5].split(';')
                        .filter(|entry| !entry.is_empty())
                        .map(|entry| {
                            let v: Vec<&str> = entry.split(':').collect();
                            (v[0].to_string(), params(v[1], v[2]))
                        })
                        .collect(),
                ),
                // The lookup ran on the ChainSpecBuilder::build output (decoded below).
                "build-output" => BaseFeeParamsKind::HYPEREVM,
                other => panic!("spec {other}"),
            };
            let forks = f[6]
                .split(';')
                .filter(|item| !item.is_empty())
                .map(|item| {
                    let (name, text) = item.split_once('=').unwrap();
                    (name.to_string(), condition(text))
                })
                .collect();
            Case {
                name: f[1],
                timestamp: hex64(f[3]),
                kind: spec,
                forks,
                native: params(f[9], f[10]),
            }
        })
        .collect()
}

#[test]
fn lookup_matches_every_native_vector() {
    let mut count = 0;
    for kind in ["lookup", "probe"] {
        for case in cases(kind) {
            let model = case.kind.at_timestamp(&case.forks, case.timestamp);
            assert_eq!(model, case.native, "{}", case.name);
            count += 1;
        }
    }
    assert_eq!(count, 272);
}

#[test]
fn every_chain_uses_the_built_constant_kind() {
    // `build` rows: bytes +0x6e0..+0x710 of the ChainSpecBuilder::build output under two fills.
    let mut builds = 0;
    for fields in rows("build") {
        let bytes: Vec<u8> = (0..fields[2].len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&fields[2][at..at + 2], 16).unwrap())
            .collect();
        let word = |at: usize| u128::from_le_bytes(bytes[at..at + 16].try_into().unwrap());
        assert_eq!(
            u32::from_le_bytes(bytes[..4].try_into().unwrap()),
            0,
            "constant tag"
        );
        let built = BaseFeeParamsKind::Constant(BaseFeeParams {
            max_change_denominator: word(0x10),
            elasticity_multiplier: word(0x20),
        });
        assert_eq!(built, BaseFeeParamsKind::HYPEREVM);
        builds += 1;
    }
    assert_eq!(builds, 2);
    // `hyperevm` rows: the lookup on that output through each of the four cells.
    let hyperevm = cases("hyperevm");
    assert_eq!(hyperevm.len(), 12);
    for case in &hyperevm {
        assert_eq!(
            BaseFeeParamsKind::HYPEREVM.at_timestamp(&case.forks, case.timestamp),
            case.native,
            "{}",
            case.name
        );
    }
    for chain in [
        ChainName::Local,
        ChainName::Sandbox,
        ChainName::Testnet,
        ChainName::Mainnet,
    ] {
        let backend = InMemoryEvmRpcBackend::new(chain);
        assert_eq!(backend.base_fee_params, BaseFeeParamsKind::HYPEREVM);
    }
}

type Near = fn(&[(String, BaseFeeParams)], &Forks, u64) -> BaseFeeParams;

fn active(forks: &Forks, name: &str, timestamp: u64, strict: bool, block: bool) -> bool {
    match forks.get(name) {
        Some(ForkCondition::Timestamp(at)) => timestamp > *at || (!strict && timestamp == *at),
        Some(ForkCondition::Block(_)) => block,
        _ => false,
    }
}

fn pick<'a>(
    mut found: impl Iterator<Item = &'a (String, BaseFeeParams)>,
    entries: &'a [(String, BaseFeeParams)],
    first: bool,
) -> BaseFeeParams {
    found
        .next()
        .or_else(|| if first { entries.first() } else { None })
        .map_or(BaseFeeParams::FALLBACK, |(_, params)| *params)
}

#[test]
fn near_miss_lookups_are_rejected() {
    let near: [(&str, Near); 4] = [
        ("forward search", |e, f, t| {
            pick(
                e.iter().filter(|(n, _)| active(f, n, t, false, false)),
                e,
                true,
            )
        }),
        ("strict activation", |e, f, t| {
            pick(
                e.iter().rev().filter(|(n, _)| active(f, n, t, true, false)),
                e,
                true,
            )
        }),
        ("no first-entry fallback", |e, f, t| {
            pick(
                e.iter()
                    .rev()
                    .filter(|(n, _)| active(f, n, t, false, false)),
                e,
                false,
            )
        }),
        ("block conditions active", |e, f, t| {
            pick(
                e.iter().rev().filter(|(n, _)| active(f, n, t, false, true)),
                e,
                true,
            )
        }),
    ];
    let cases = cases("lookup");
    for (label, model) in near {
        let rejected = cases.iter().find(|case| match &case.kind {
            BaseFeeParamsKind::Variable(entries) => {
                model(entries, &case.forks, case.timestamp) != case.native
            }
            BaseFeeParamsKind::Constant(_) => false,
        });
        assert!(rejected.is_some(), "{label} matches every vector");
    }
}
