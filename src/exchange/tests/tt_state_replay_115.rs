//! Compare TT status, common fields and every keyed record with the #115 interpreter.
use action_dispatch::reference_oracle::ReferenceKey;
use action_wire::user::{
    nested::global::{GlobalVote, ScalarKey, Setting, TtMode, UpperTt},
    ContainerMode,
};
use clearinghouse::oracle_compute::{ConfigOverride, PriceConfig};
use dex_registry::{registry::Pdi, schema::DexMetadata};
use exchange::{
    global_actions::GlobalActionError,
    orchestrator::{Exchange, PerpDexClearinghouse},
};
use node115_assets::PerpAssetMeta;

const TABLE: &str =
    include_str!("../../../research/work-items/RE-010-i3912-tt-state-replay-115/states.tsv");

fn parse(spec: &str) -> Setting<'_> {
    let parts: Vec<_> = spec.split(':').collect();
    let [n, r, k, c, m] = parts[..] else {
        panic!("{spec}")
    };
    let flag = |text| match text {
        "-" => None,
        "0" => Some(false),
        "1" => Some(true),
        _ => panic!("{spec}"),
    };
    Setting {
        m: match m {
            "-" => None,
            "0" => Some(TtMode::E),
            "1" => Some(TtMode::A),
            "2" => Some(TtMode::D),
            _ => panic!("{spec}"),
        },
        n: (n != "-").then(|| n.parse().unwrap()),
        r: (r != "-").then_some(r),
        k: flag(k),
        c: flag(c),
    }
}

fn entries(text: &str) -> impl Iterator<Item = (&str, Setting<'_>)> {
    text.split(',').filter(|v| *v != "-").map(|v| {
        let (key, spec) = v.split_once('=').unwrap();
        (key, parse(spec))
    })
}

fn seeded() -> Exchange {
    let mut ex = Exchange::new();
    let mut house = PerpDexClearinghouse::default();
    for name in ["A", "B", "C", &"π".repeat(50)] {
        house.perp_meta.universe.push(PerpAssetMeta {
            name: name.into(),
            sz_decimals: 1,
            max_leverage: 10,
        });
    }
    for key in [ReferenceKey::Native, ReferenceKey::Mark(1)] {
        house.prices.reference.overrides.insert(
            key,
            ConfigOverride {
                word: Some(11),
                value: Some(0.75),
                byte_a: 0,
                byte_b: 1,
                mode: 2,
            },
        );
    }
    ex.dex_registry
        .register_main(
            DexMetadata::Main {
                asset_to_recent_oi: vec![],
                override_max_oi_per_second: vec![],
                reset_recent_oi_bucket_guard: Default::default(),
                assets_at_open_interest_cap: Default::default(),
            },
            house,
        )
        .unwrap();
    ex
}

fn key_name(key: ReferenceKey) -> String {
    match key {
        ReferenceKey::UsdtUsdc => "0".into(),
        ReferenceKey::Native => "1".into(),
        ReferenceKey::Spot(i) => format!("0.{i}"),
        ReferenceKey::Mark(i) => format!("1.{i}"),
        ReferenceKey::ExternalPerp(i) => format!("2.{i}"),
    }
}

#[test]
fn tt_in_both_container_modes_matches_native_state_and_status() {
    let base = PriceConfig {
        word: 44,
        value: 0.25,
        mode: 2,
        byte_a: 0,
        byte_b: 1,
    };
    let mut checked = 0;
    for line in TABLE.lines().skip(1) {
        let parts: Vec<_> = line.split('\t').collect();
        let [d, o, s, status, detail, common, overrides] = parts[..] else {
            panic!("{line}")
        };
        let vote = GlobalVote::TT(UpperTt {
            d: parse(d),
            o: entries(o).collect(),
            s: entries(s)
                .map(|(key, setting)| {
                    (
                        match key {
                            "0" => ScalarKey::UsdtUsdcPx,
                            "1" => ScalarKey::NativePx,
                            _ => panic!("{key}"),
                        },
                        setting,
                    )
                })
                .collect(),
        });
        for mode in [ContainerMode::Array, ContainerMode::Map] {
            let mut ex = seeded();
            let encoded = vote.encode(mode).unwrap();
            let parsed = GlobalVote::decode(&encoded).unwrap();
            let (tag, word) = match ex.apply_global(0, &parsed, |_| unreachable!()) {
                Ok(()) => (0x1a2, None),
                Err(GlobalActionError::Rejected { status, detail }) => (status, detail),
                other => panic!("{other:?}"),
            };
            assert_eq!(tag, u16::from_str_radix(status, 16).unwrap(), "{line}");
            assert_eq!(
                word,
                (detail != "-").then(|| detail.parse().unwrap()),
                "{line}"
            );
            let state = &ex
                .dex_registry
                .get(Pdi::MAIN)
                .unwrap()
                .clearinghouse
                .prices
                .reference;
            let config = state.common.merge(&base);
            assert_eq!(
                format!(
                    "{}:{:016x}:{}:{}:{}",
                    config.word,
                    config.value.to_bits(),
                    config.byte_a,
                    config.byte_b,
                    config.mode
                ),
                common,
                "{line}"
            );
            let mut rows = vec![];
            for (&key, v) in &state.overrides {
                let n = v.word.map_or("-".into(), |n| n.to_string());
                let r = v
                    .value
                    .map_or("-".into(), |r| format!("{:016x}", r.to_bits()));
                rows.push(format!(
                    "{}={n}:{r}:{}:{}:{}",
                    key_name(key),
                    v.byte_a,
                    v.byte_b,
                    v.mode
                ));
            }
            rows.sort_by(|a, b| {
                a.split_once('=')
                    .unwrap()
                    .0
                    .cmp(b.split_once('=').unwrap().0)
            });
            let joined = if rows.is_empty() {
                "-".to_string()
            } else {
                rows.join(",")
            };
            assert_eq!(joined, overrides, "{line}");
            checked += 1;
        }
    }
    assert_eq!(checked, 60);
}
