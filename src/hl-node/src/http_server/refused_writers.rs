//! `/info` replies about #115 state that only actions this engine refuses can write, and
//! the requests that #115 itself refuses. Evidence:
//! `research/work-items/RE-012-i11361-refused-writer-replies` and, for the borrow-lend
//! reserves, `research/work-items/RE-012-i11361-empty-reserve-replies`.
//!
//! | #115 state | written by |
//! | --- | --- |
//! | account class (usage row +0x3c) | `0x2c767d0`, from the five abstraction actions |
//! | exchange +0x7b8, +0x7b9 | `0x28cd7a0`, from a global vote |
//! | borrow-lend reserves (+0x6c8) | `0x36a1330`, from a global vote |
//!
//! A block with one of these actions is refused, so each store stays as it was created. The
//! replies about perp annotations (+0x4638) are here too; `setPerpAnnotation` writes them. The
//! token annotations (token row +0x80) are not refused: `0x2c543a0`, from `spotDeploy`, runs in
//! blocks. `outcomeMeta` is here although `validatorL1Vote` changes its store in blocks: its reply
//! does not follow them yet.

use std::collections::BTreeMap;

use action_dispatch::spot_classes::token_class;
use global_constants::ChainName;
use info_api::handler::{InfoStateSnapshot, dex_name_refused, perp_coin_refused};
use info_api::save_l4_snapshots::name_is_accepted;
use info_api::response::extended::{
    AssetAnnotationSnapshot, BorrowLendHealth, BorrowLendUserStateSnapshot, FIRST_CUSTOM_MARGIN_TABLE_ID,
    OutcomeMetaSnapshot, all_borrow_lend_reserve_states_json, annotation_opt_json,
    aqav2_interest_history_json, gossip_priority_auction_status_json, outcome_meta_json,
    perp_categories_json, perp_concise_annotations_json, settled_outcome_json, settled_question_json,
    token_concise_annotations_json, user_star_state_json, votes_json,
};

use super::deployed_dexs;
use crate::info_request::InfoRequest;
use crate::perp_deploy::Deployment;
use crate::perp_ledger::PerpLedger;
use crate::sub_accounts::{ABSTRACTIONS, abstraction};

/// Whether #115 answers `request` with status 500 and the body `null`: a DEX name that
/// `0x446af70` does not find (the name of Main is empty, the others are in `deployment`), a custom
/// margin table that the DEX does not have, a coin that `0x297bfa0` (`perpAnnotation`) or the
/// `activeAssetData` query `0x2b7ca30` does not resolve, or a token without a borrow-lend
/// reserve (`0x2a40cc0`; no reserve exists here).
pub(super) fn refused(
    request: &InfoRequest,
    chain: ChainName,
    perps: &PerpLedger,
    deployment: Option<&Deployment>,
) -> bool {
    let dexs = deployed_dexs::names(deployment);
    let coin_refused = |coin: &str| {
        let mut snapshot = InfoStateSnapshot::new(chain, 0, 0);
        snapshot.perp_dexs = [vec![String::new()], dexs.clone()].concat();
        snapshot.perp_dex_coins = deployed_dexs::coins(deployment);
        snapshot.perp_universe = super::main_perp_meta_snapshot(perps).universe;
        perp_coin_refused(&snapshot, coin)
    };
    match request {
        // Peer admission precedes the path bound (0x29739f3) on both
        // snapshot variants. See RE-012-i11361-pair23-B-api-dispatch.
        InfoRequest::FileSnapshot { out_path, .. } => !name_is_accepted(out_path),
        InfoRequest::Meta { dex }
        | InfoRequest::ClearinghouseState { dex, .. }
        // The cap query reaches the same lookup at 0x2a4eb83 and 0x2a4ed10.
        | InfoRequest::PerpsAtOpenInterestCap { dex }
        | InfoRequest::PerpDexLimits { dex }
        | InfoRequest::PerpDexStatus { dex }
        | InfoRequest::SubAccounts { dex, .. } => dex_name_refused(&dexs, dex),
        // Only the order collector bypasses lookup for ALL_DEXS (0x2b7c502).
        // See research/work-items/RE-012-i11361-dex-refusals.
        InfoRequest::OpenOrders { dex, .. } | InfoRequest::FrontendOpenOrders { dex, .. } => {
            dex != "ALL_DEXS" && dex_name_refused(&dexs, dex)
        }
        InfoRequest::MarginTable { dex, id } => {
            dex_name_refused(&dexs, dex)
                || if dex.is_empty() {
                    *id >= FIRST_CUSTOM_MARGIN_TABLE_ID && !perps.margin_tables.contains_key(id)
                } else {
                    let slot = deployment.and_then(|deployment| deployment.dex(dex));
                    slot.is_some_and(|slot| deployed_dexs::margin_table(slot, *id).is_none())
                }
        }
        InfoRequest::PerpAnnotation { coin } => coin_refused(coin),
        // Arm 12 splits `dex:coin`, looks the DEX up and resolves the coin
        // (`0x2b7ca30`, coin lookup `0x421a8b0` as in `perpAnnotation`), so an
        // unknown or over-long coin reaches the same error join: 500 `null`,
        // not an error object. With no markets loaded the arm stays on the
        // state-not-loaded reply, as before.
        InfoRequest::ActiveAssetData { coin, .. } if !perps.markets.is_empty() => coin_refused(coin),
        InfoRequest::BorrowLendReserveState { .. }
        | InfoRequest::OutcomeDeployerLimits { .. } => true,
        _ => false,
    }
}

/// The annotations of the tokens without an outcome class: `0x2a40320` answers `null` for the
/// others and `0x294cb00` skips them (RE-015-i3921-token-annotation-115).
fn token_annotations(deployment: Option<&Deployment>) -> BTreeMap<u64, AssetAnnotationSnapshot> {
    let Some(market) = deployment.and_then(|deployment| deployment.spot_market.as_ref()) else {
        return BTreeMap::new();
    };
    let outcome = |token| {
        token_class(token, &market.outcome_fixed, |t| market.outcome_links.get(t).copied(), |_| true).is_classified()
    };
    let rows = market.records.iter().flat_map(|records| &records.annotations);
    rows.filter(|&(&token, _)| !outcome(token))
        .map(|(&token, row)| {
            let row = AssetAnnotationSnapshot {
                category: row.category.clone(),
                description: row.description.clone(),
                display_name: row.display_name.clone(),
                keywords: row.keywords.clone(),
            };
            (token as u64, row)
        })
        .collect()
}

/// The reply of a request that `refused` accepts, from the stores as they were created. The
/// perp and token annotations come from `deployment`.
pub(super) fn json(request: &InfoRequest, deployment: Option<&Deployment>) -> Option<String> {
    let annotations = || deployed_dexs::annotations(deployment);
    Some(match request {
        // `0x2a50320` -> `0x2ede720`. Every account has class 0 and both flags are clear.
        InfoRequest::UserAbstraction { .. } => {
            format!("\"{}\"", ABSTRACTIONS[usize::from(abstraction(0, 0, 0))])
        }
        // `0x2a430d0` -> `0x2ef7ac0`. Class 0 is an absent Option<bool>.
        InfoRequest::UserDexAbstraction { .. } => "null".to_owned(),
        // `0x297bfa0`, `0x2cf9fd0` and `0x2cfa1e0` over one annotation store.
        InfoRequest::PerpAnnotation { coin } => annotation_opt_json(annotations().get(coin)),
        InfoRequest::PerpCategories => {
            perp_categories_json(annotations().iter().map(|(coin, a)| (coin.as_str(), a.category.as_str())))
        }
        InfoRequest::PerpConciseAnnotations => {
            perp_concise_annotations_json(annotations().iter().map(|(coin, a)| (coin.as_str(), a)))
        }
        // `0x2a40320` (never an error, whatever the token) and `0x2cfa3f0`.
        InfoRequest::TokenAnnotation { token } => annotation_opt_json(token_annotations(deployment).get(token)),
        InfoRequest::TokenConciseAnnotations => {
            token_concise_annotations_json(token_annotations(deployment).iter().map(|(&token, row)| (token, row)))
        }
        // `0x2a3c600`, and `0x2a47db0` for a user without a position: healthy, no factor.
        InfoRequest::AllBorrowLendReserveStates => all_borrow_lend_reserve_states_json([]),
        InfoRequest::BorrowLendUserState { .. } => {
            BorrowLendUserStateSnapshot { health: Some(BorrowLendHealth::Healthy), ..Default::default() }.to_json()
        }
        // `0x2a57250` -> `0x2f003b0`. Only VoteGlobalAction (`0x28cd7a0`, `0x538cd30`, `0x5397b50`)
        // writes Exchange +0x38e0 / +0x4450. See RE-012-i11361-oi-cap-and-auction-replies.
        InfoRequest::GossipPriorityAuctionStatus => gossip_priority_auction_status_json(None),
        // `0x2a37270` -> `0x2efbad0`. Only ValidatorL1VoteAction::ModifyAqav2 (`0x55c1110`,
        // `0x55c1580`) inserts into Exchange +0x398. See RE-012-i11361-oi-cap-and-auction-replies.
        InfoRequest::Aqav2InterestHistory { .. } => aqav2_interest_history_json(None),
        // `0x2a52620`/`0x297bcb0` -> `0x2ef4da0`, `0x2a3a2c0` -> `0x2ef7df0`, and
        // `0x2a53be0`/`0x2f19330` -> `0x2f00880`. Only settlements and Star actions populate these
        // stores, and a block that needs one is refused. See RE-012-i11361-outcome-and-star-replies.
        InfoRequest::SettledOutcome { .. } => settled_outcome_json(None),
        InfoRequest::SettledQuestion { .. } => settled_question_json(None),
        InfoRequest::UserStarState { .. } => user_star_state_json(&[]),
        // `0x2a3b6a0` -> `0x2efcaa0` (`Exchange + 0x1a28` governance map).
        // See RE-012-i11361-votes-auctions-and-outcome-meta, also for the next.
        InfoRequest::Votes { .. } => votes_json(&[]),
        // `0x2a389f0`/`0x2b91db0` -> `0x2efecb0`/`0x2f16a00`, the reply of an untouched
        // `OutcomeTracker` (`fs = +0.0` omitted). Votes that register outcomes or change a description
        // do change the tracker in blocks (`l1_votes::outcomes`), and this reply is then wrong: a known
        // limit, see RE-012-i11361-live-vote-and-halt-replies.
        InfoRequest::OutcomeMeta => outcome_meta_json(&OutcomeMetaSnapshot::default()),
        _ => return None,
    })
}

#[test]
fn dex_replies_match_the_node_115_handler() {
    use crate::{engine::NodeEngine, info_request, perp_ledger::PerpMarket, trades::Trading};
    use std::net::Ipv4Addr;
    use std::sync::{Arc, RwLock};

    const VECTORS: &str =
        include_str!("../../../../research/work-items/RE-012-i11361-dex-refusals/vectors.tsv");
    let dir = std::env::temp_dir().join(format!("hl-dex-replies-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let engine = Arc::new(RwLock::new(NodeEngine::inspect(ChainName::Local, &dir).unwrap()));
    std::fs::remove_dir(dir).unwrap();
    let summaries = super::VaultSummaries::default();
    let ask = |json: &str| {
        let request = info_request::read(Some("application/json"), json.as_bytes()).unwrap();
        let (status, _, body) =
            super::handle_info_request(&request, Ipv4Addr::LOCALHOST.into(), &engine, &summaries);
        (status, body)
    };

    // Missing local state is distinct from #115 refusing a name.
    for kind in ["perpDexStatus", "perpDexLimits"] {
        let main = ask(&format!(r#"{{"type":"{kind}","dex":""}}"#));
        assert_eq!(main.0, 500);
        assert_ne!(main.1, "null");
        let unknown = ask(&format!(r#"{{"type":"{kind}","dex":"ABC"}}"#));
        assert_eq!(unknown, (500, "null".to_owned()));
    }
    {
        let mut engine = engine.write().unwrap();
        let mut perps = engine.perps_mut();
        // A market called ABC does not register a DEX of that name.
        perps.markets.push(PerpMarket {
            name: "ABC".into(),
            sz_decimals: 2,
            margin_table: 5,
            oracle_px: 10_000,
            mark_px: 10_000,
        });
        perps.trading = Some(Trading::sample()); // Main aggregate -122
    }
    let root = engine.read().unwrap().compute_state_root().unwrap();
    let mut replies = 0;
    for row in VECTORS.lines().skip(1) {
        let cells: Vec<_> = row.split('\t').collect();
        assert_eq!(ask(cells[0]), (cells[6].parse().unwrap(), cells[7].to_owned()), "{row}");
        replies += 1;
    }
    assert_eq!(replies, 40);
    assert_eq!(engine.read().unwrap().compute_state_root().unwrap(), root);
}
