//! Replays `oracle.tsv` of RE-010-i3919-cap-markets-vote: each row is one vote `l` that
//! tools/x86_115.py ran through the three #115 handlers `0x28cd7a0`, `0x538cd30` and `0x5397b50`.

use action_wire::user::nested::global::GlobalVote;
use dex_registry::registry::Pdi;
use exchange::{
    global_actions::{markets_at_cap, GlobalActionError},
    global_vote::listed_addresses,
    orchestrator::{Exchange, PerpDexClearinghouse},
};
use node115_assets::{PerpAsset, PerpAssetMeta, PerpMeta};
use node115_staking::{EpochSnapshot, SnapshotStore, ValidatorEntry};
use std::collections::BTreeSet;

const ORACLE: &str = include_str!("../../../research/work-items/RE-010-i3919-cap-markets-vote/oracle.tsv");

/// `1,2,7` or `first..last/step`.
fn list(cell: &str) -> Vec<u32> {
    let number = |text: &str| text.parse::<u32>().unwrap();
    match cell.split_once("..") {
        _ if cell == "-" => vec![],
        None => cell.split(',').map(number).collect(),
        Some((first, rest)) => {
            let (last, step) = rest.split_once('/').unwrap();
            (number(first)..=number(last)).step_by(number(step) as usize).collect()
        }
    }
}

fn set(cell: &str) -> BTreeSet<PerpAsset> {
    list(cell).into_iter().map(|asset| PerpAsset(asset.into())).collect()
}

/// Main with this many markets.
fn exchange(count: u32) -> Exchange {
    let mut ex = Exchange::new();
    let meta = |n: u32| PerpAssetMeta { name: n.to_string(), sz_decimals: 2, max_leverage: 10 };
    let house = PerpDexClearinghouse {
        perp_meta: PerpMeta::new(node115_assets::Pdi(0), (0..count).map(meta).collect()),
        ..Default::default()
    };
    let main = dex_registry::schema::DexMetadata::Main {
        asset_to_recent_oi: vec![],
        override_max_oi_per_second: vec![],
        reset_recent_oi_bucket_guard: Default::default(),
        assets_at_open_interest_cap: Default::default(),
    };
    ex.dex_registry.register_main(main, house).unwrap();
    ex
}

fn at_cap(ex: &mut Exchange) -> &mut BTreeSet<PerpAsset> {
    &mut ex.dex_registry.get_mut(Pdi(0)).unwrap().clearinghouse.order_caps.at_cap
}

#[test]
fn a_vote_replaces_the_set_as_115_does() {
    let (mut rows, mut accepted, mut whole) = (0, 0, 0);
    for line in ORACLE.lines().skip(1) {
        let cells: Vec<&str> = line.split('\t').collect();
        let [dexes, pairs, before, vote, status, detail, after] = cells[..] else { panic!("{line}") };
        let (dexes, pairs, vote) = (list(dexes), pairs.parse::<u32>().unwrap(), list(vote));
        let answer = |result: Result<(), GlobalActionError>| match result {
            Ok(()) => (0x1a2, None),
            Err(GlobalActionError::Rejected { status, detail }) => (status, detail),
            Err(other) => panic!("{line}: {other:?}"),
        };
        let mut stored = set(before);
        let count = |dex| dexes.get(usize::try_from(dex).unwrap()).map(|&n| n as usize);
        let voted = markets_at_cap(&vote, count, |asset| (10_000..10_000 + pairs).contains(&asset));
        let got = answer(voted.map(|markets| stored = markets));
        assert_eq!(format!("{:x}", got.0), status, "{line}");
        assert_eq!(got.1, detail.parse().ok(), "{line}");
        assert_eq!(stored, set(after), "{line}");
        rows += 1;
        accepted += u32::from(got.0 == 0x1a2);
        // The same through the exchange, which has no spot pair and one DEX here.
        if dexes.len() == 1 && status != "174" {
            let mut ex = exchange(dexes[0]);
            *at_cap(&mut ex) = set(before);
            let reversed = vote.into_iter().rev().collect();
            let result = ex.apply_global(0, &GlobalVote::l(reversed), |_| panic!("unexpected name lookup"));
            assert_eq!((answer(result), &*at_cap(&mut ex)), (got, &set(after)), "{line}");
            whole += 1;
        }
    }
    assert_eq!((rows, accepted, whole), (58, 16, 33));
}

/// Stake alone decides, and the order on the wire does not matter.
#[test]
fn votes_for_the_same_set_count_together() {
    let mut store = SnapshotStore::new(1);
    let entry = |n| ValidatorEntry { key: [n; 32], signer: [n; 20], stake: 1, hot_address: [0; 20] };
    store.insert_snapshot(EpochSnapshot { epoch: 1, entries: vec![entry(1), entry(2), entry(3)] });
    let mut ex = exchange(3);
    let vote = |ex: &mut Exchange, caller, assets: &[u32]| {
        ex.vote_global_action(0, &store, caller, &GlobalVote::l(assets.to_vec()), |_| panic!())
    };
    assert_eq!(vote(&mut ex, listed_addresses(0)[0], &[2, 0]), Ok(false));
    assert_eq!(vote(&mut ex, [1; 20], &[2, 0]), Ok(false));
    assert_eq!(vote(&mut ex, [2; 20], &[0, 2, 2]), Ok(false));
    assert_eq!(vote(&mut ex, [3; 20], &[2]), Ok(false));
    assert!(at_cap(&mut ex).is_empty());
    assert_eq!(vote(&mut ex, [3; 20], &[0, 2]), Ok(true));
    assert_eq!(*at_cap(&mut ex), set("0,2"));
    assert!(ex.global_votes.is_empty());
}
