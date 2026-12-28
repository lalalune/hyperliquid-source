//! The table comes from three #115 vote executors interpreted on synthetic names.
use action_wire::user::{nested::global::GlobalVote, ContainerMode};
use dex_registry::{registry::Pdi, schema::DexMetadata};
use exchange::{
    global_actions::GlobalActionError,
    orchestrator::{Exchange, PerpDexClearinghouse},
};
use node115_assets::{PerpAsset, PerpAssetMeta};
use std::collections::BTreeSet;

const VOTES: &str =
    include_str!("../../../research/work-items/RE-010-i3912-global-hl-only-perps-115/oracle.tsv");

fn keys(text: &str) -> BTreeSet<PerpAsset> {
    text.split(',')
        .filter(|s| *s != "-")
        .map(|id| PerpAsset(id.parse().unwrap()))
        .collect()
}

#[test]
fn named_market_votes_match_all_three_executors() {
    let limit = "π".repeat(50);
    let long = format!("{limit}a");
    let mut count = 0;
    for line in VOTES.lines().skip(1) {
        let fields: Vec<_> = line.split('\t').collect();
        let [before, changes, status, _, after] = fields[..] else {
            panic!("{line}")
        };
        let mut main = PerpDexClearinghouse {
            hl_only_perps: keys(before),
            ..Default::default()
        };
        for name in ('A'..='P').map(|c| c.to_string()).chain([limit.clone()]) {
            main.perp_meta.universe.push(PerpAssetMeta {
                name,
                sz_decimals: 1,
                max_leverage: 10,
            });
        }
        let mut ex = Exchange::new();
        ex.dex_registry
            .register_main(
                DexMetadata::Main {
                    asset_to_recent_oi: vec![],
                    override_max_oi_per_second: vec![],
                    reset_recent_oi_bucket_guard: Default::default(),
                    assets_at_open_interest_cap: Default::default(),
                },
                main,
            )
            .unwrap();
        let mut rows = vec![];
        for row in changes.split(',').filter(|row| *row != "-") {
            let (key, n) = row[1..].split_once('*').unwrap_or((&row[1..], "1"));
            let name = match key {
                "100b" => limit.as_str(),
                "101b" => long.as_str(),
                other => other,
            };
            rows.extend(std::iter::repeat_n(
                (name, row.starts_with('+')),
                n.parse().unwrap(),
            ));
        }
        let vote = GlobalVote::n(rows);
        assert_eq!(vote.selector().index(), 12);
        let mode = if count % 2 == 0 {
            ContainerMode::Map
        } else {
            ContainerMode::Array
        };
        let encoded = vote.encode(mode).unwrap();
        let decoded = GlobalVote::decode(&encoded).unwrap();
        let result = ex.apply_global(0, &decoded, |_| unreachable!());
        let actual = match result {
            Ok(()) => 0x1a2,
            Err(GlobalActionError::Rejected {
                status,
                detail: None,
            }) => status,
            other => panic!("{line}: {other:?}"),
        };
        assert_eq!(actual, u16::from_str_radix(status, 16).unwrap(), "{line}");
        let main = &ex.dex_registry.get(Pdi::MAIN).unwrap().clearinghouse;
        assert_eq!(main.hl_only_perps, keys(after), "{line}");
        count += 1;
    }
    assert_eq!(count, 29);
}
