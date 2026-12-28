//! Each row was interpreted on three #115 global executors with both maps populated.
use action_wire::user::{nested::global::GlobalVote, ContainerMode};
use dex_registry::{registry::Pdi, schema::DexMetadata};
use exchange::{
    global_actions::GlobalActionError,
    orchestrator::{Exchange, PerpDexClearinghouse},
};
use node115_assets::{PerpAsset, PerpAssetMeta, Px};
use std::collections::BTreeMap;

const TABLE: &str =
    include_str!("../../../research/work-items/RE-010-i3912-vote-oracle-maps-115/maps.tsv");

fn prices(values: &str) -> BTreeMap<PerpAsset, Px> {
    values
        .split(',')
        .filter(|pair| *pair != "-")
        .map(|pair| {
            let (key, value) = pair.split_once('=').unwrap();
            (
                PerpAsset(key.parse().unwrap()),
                Px::new_nonzero(value.parse().unwrap()).unwrap(),
            )
        })
        .collect()
}

fn seeded() -> Exchange {
    let mut ex = Exchange::new();
    let mut house = PerpDexClearinghouse::default();
    for (name, sz_decimals) in [("A", 0), ("B", 2), ("C", 6), (&"π".repeat(50), 4)] {
        house.perp_meta.universe.push(PerpAssetMeta {
            name: name.into(),
            sz_decimals,
            max_leverage: 10,
        });
    }
    house.prices.pmpo = prices("0=42,2=33");
    house.prices.pmep = prices("0=43,2=34");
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

// Artificial repeated entries probe the selected handler after body admission.
fn changes(text: &str) -> Vec<(&str, Option<&str>)> {
    if let Some(("Z=-", count)) = text.split_once('*') {
        let mut rows = vec![("A", None); count.parse().unwrap()];
        rows[0].0 = "Z";
        return rows;
    }
    text.split(',')
        .filter(|row| *row != "-")
        .map(|row| {
            let (name, value) = row.split_once('=').unwrap();
            (name, (value != "-").then_some(value))
        })
        .collect()
}

#[test]
fn both_votes_preserve_the_other_map_and_commit_only_after_validation() {
    let mut checked = 0;
    for line in TABLE.lines().skip(1) {
        let fields: Vec<_> = line.split('\t').collect();
        let [word, spec, status, pmpo, pmep] = fields[..] else {
            panic!("{line}")
        };
        let vote = match word {
            "122" => GlobalVote::iii(changes(spec)),
            "129" => GlobalVote::ppp(changes(spec)),
            _ => panic!("{word}"),
        };
        for mode in [ContainerMode::Array, ContainerMode::Map] {
            let mut ex = seeded();
            let encoded = vote.encode(mode).unwrap();
            let parsed = GlobalVote::decode(&encoded).unwrap();
            let tag = match ex.apply_global(0, &parsed, |_| unreachable!()) {
                Ok(()) => 0x1a2,
                Err(GlobalActionError::Rejected { status, .. }) => status,
                other => panic!("{other:?} {line}"),
            };
            assert_eq!(format!("{tag:#x}"), status, "{line}");
            let got = &ex.dex_registry.get(Pdi::MAIN).unwrap().clearinghouse.prices;
            assert_eq!(got.pmpo, prices(pmpo), "{line}");
            assert_eq!(got.pmep, prices(pmep), "{line}");
            checked += 1;
        }
    }
    assert_eq!(checked, 196);
}

#[test]
fn ggg_uses_the_first_direct_pair_in_token_order_and_stages_all_changes() {
    use node115_assets::{SpotAsset, SpotPairMeta, SpotTokenMeta, Token};
    let table =
        include_str!("../../../research/work-items/RE-010-i3912-vote-oracle-links-115/links.tsv");
    let tokens = ["USD", "X", "Y2", "NOPAIR", "SPEC", "OUT", "X"];
    let mut checked = 0;
    for line in table.lines().skip(1) {
        let fields: Vec<_> = line.split('\t').collect();
        let [spec, status, psro] = fields[..] else {
            panic!("{line}")
        };
        let vote = GlobalVote::ggg(changes(spec));
        for mode in [ContainerMode::Array, ContainerMode::Map] {
            let mut ex = seeded();
            ex.spot_meta.tokens = vec![
                SpotTokenMeta {
                    sz_decimals: 0,
                    wei_decimals: 0
                };
                tokens.len()
            ];
            ex.spot_meta.universe = [(1, 0), (2, 0), (1, 2), (1, 0), (4, 0), (5, 0)]
                .into_iter()
                .map(|(base, quote)| SpotPairMeta {
                    base: Token(base),
                    quote: Token(quote),
                })
                .collect();
            for (i, pairs) in [(1, vec![2, 3, 0]), (2, vec![1]), (4, vec![4]), (5, vec![5])] {
                ex.spot_orders
                    .token_pairs
                    .insert(Token(i), pairs.into_iter().map(SpotAsset).collect());
            }
            ex.spot_orders.classified.insert(Token(4));
            ex.spot_orders.token_outcomes.insert(Token(5), 17);
            ex.dex_registry
                .get_mut(Pdi::MAIN)
                .unwrap()
                .clearinghouse
                .prices
                .psro =
                BTreeMap::from([(PerpAsset(0), SpotAsset(1)), (PerpAsset(2), SpotAsset(0))]);
            let encoded = vote.encode(mode).unwrap();
            let parsed = GlobalVote::decode(&encoded).unwrap();
            let tag = match ex.apply_global(0, &parsed, |i| tokens[i].as_bytes()) {
                Ok(()) => 0x1a2,
                Err(GlobalActionError::Rejected { status, .. }) => status,
                other => panic!("{other:?} {line}"),
            };
            assert_eq!(format!("{tag:#x}"), status, "{line}");
            let got = &ex.dex_registry.get(Pdi::MAIN).unwrap().clearinghouse.prices;
            let expected = psro
                .split(',')
                .filter(|s| *s != "-")
                .map(|s| {
                    let (asset, pair) = s.split_once('=').unwrap();
                    (
                        PerpAsset(asset.parse().unwrap()),
                        SpotAsset(pair.parse().unwrap()),
                    )
                })
                .collect::<BTreeMap<_, _>>();
            assert_eq!(got.psro, expected, "{line}");
            assert_eq!(got.pmpo, prices("0=42,2=33"));
            assert_eq!(got.pmep, prices("0=43,2=34"));
            checked += 1;
        }
    }
    assert_eq!(checked, 96);
}
