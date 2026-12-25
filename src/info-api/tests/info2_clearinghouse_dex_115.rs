//! `clearinghouseState` / `subAccounts` answer from the account in the DEX that
//! their `dex` field names, absent/empty being the main one. #115 `0x2b91f90`
//! takes the clearinghouse of that DEX and computes the positions, both margin
//! summaries, the maintenance margin and `withdrawable` from it.
use std::net::{IpAddr, Ipv4Addr};
use global_constants::ChainName;
use info_api::handler::{InfoApiServer, InfoStateSnapshot, PerpClearinghouseSummary};
use info_api::position::PositionValues;
use info_api::response::extended::{
    clearinghouse_state_json, ActiveLeverage, AssetPositionSnapshot, ClearinghouseStateReply,
    MarginSummaryReply, SubAccountEntry,
};
use info_api::response::spot::SpotStateReply;

const USER_HEX: &str = "0x1111111111111111111111111111111111111111";
fn pos(coin: &str) -> AssetPositionSnapshot {
    AssetPositionSnapshot {
        coin: coin.into(),
        values: PositionValues { signed_size: 1.0, position_value: 1.0, unrealized_pnl: 0.0, entry_price: Some(1.0) },
        leverage: ActiveLeverage::Cross { value: 3 },
        return_on_equity: 0.0, liquidation_price: None, margin_used: 0.0,
        max_leverage: 20, funding_all_time: 0.0, funding_since_open: 0.0, funding_since_change: 0.0,
    }
}
/// A reply whose totals all name `value`.
fn state(value: &str, positions: &[&str]) -> ClearinghouseStateReply {
    let summary = |kind: &str| MarginSummaryReply {
        account_value: format!("{value}-{kind}-value"),
        total_ntl_pos: format!("{value}-{kind}-ntl"),
        total_raw_usd: format!("{value}-{kind}-raw"),
        total_margin_used: format!("{value}-{kind}-used"),
    };
    ClearinghouseStateReply {
        margin_summary: summary("all"),
        cross_margin_summary: summary("cross"),
        cross_maintenance_margin_used: format!("{value}-maintenance"),
        withdrawable: format!("{value}-withdrawable"),
        asset_positions: positions.iter().map(|coin| pos(coin)).collect(),
        time: 1,
    }
}
fn server() -> InfoApiServer {
    let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
    snap.perp_dexs = vec![String::new(), "abc".to_string(), "xyz".to_string()];
    let main = state("main", &["BTC", "abc:FOO"]);
    snap.clearinghouse_states.insert([0x11; 20], PerpClearinghouseSummary {
        margin_summary: main.margin_summary.clone(),
        cross_margin_summary: main.cross_margin_summary.clone(),
        cross_maintenance_margin_used: main.cross_maintenance_margin_used.clone(),
        withdrawable: main.withdrawable.clone(),
        time: main.time,
    });
    snap.asset_positions.insert([0x11; 20], main.asset_positions.clone());
    let abc = state("abc", &["abc:FOO"]);
    snap.dex_clearinghouse_states
        .insert("abc".into(), [([0x11; 20], abc.clone()), ([0x22; 20], abc)].into());
    snap.sub_accounts.insert([0x11; 20], vec![SubAccountEntry {
        name: "sub".into(), sub_account_user: [0x22; 20], master: [0x11; 20],
        clearinghouse_state: main,
        spot_state: SpotStateReply::default(),
    }]);
    InfoApiServer::new(snap)
}
fn post(kind: &str, dex: Option<&str>) -> String {
    let dex = dex.map_or_else(String::new, |d| format!(r#","dex":"{d}""#));
    let body = format!(r#"{{"type":"{kind}","user":"{USER_HEX}"{dex}}}"#);
    let out = server().handle_post(IpAddr::V4(Ipv4Addr::LOCALHOST), body.as_bytes(), 0.001);
    assert_eq!(out.status, 200, "{kind} {dex}: {}", out.body);
    out.body
}
#[test]
fn dex_selects_positions() {
    for kind in ["clearinghouseState", "subAccounts"] {
        for dex in [None, Some("")] {
            let b = post(kind, dex);
            assert!(b.contains(r#""coin":"BTC""#), "{kind}: {b}");
            assert!(!b.contains("abc:FOO"), "{kind}: {b}");
        }
        let b = post(kind, Some("abc"));
        assert!(b.contains(r#""coin":"abc:FOO""#), "{kind}: {b}");
        assert!(!b.contains(r#""coin":"BTC""#), "{kind}: {b}");
    }
}

#[test]
fn dex_selects_every_total() {
    let empty = PerpClearinghouseSummary::empty(1);
    let empty = ClearinghouseStateReply {
        margin_summary: empty.margin_summary,
        cross_margin_summary: empty.cross_margin_summary,
        cross_maintenance_margin_used: empty.cross_maintenance_margin_used,
        withdrawable: empty.withdrawable,
        asset_positions: Vec::new(),
        time: 1,
    };
    for (dex, want) in [
        (None, state("main", &["BTC"])),
        (Some(""), state("main", &["BTC"])),
        (Some("abc"), state("abc", &["abc:FOO"])),
        // A registered DEX where the user has no account.
        (Some("xyz"), empty),
    ] {
        let want = clearinghouse_state_json(&want);
        assert_eq!(post("clearinghouseState", dex), want, "{dex:?}");
        let rows = post("subAccounts", dex);
        assert!(rows.contains(&format!(r#""clearinghouseState":{want},"spotState""#)), "{dex:?}: {rows}");
    }
}
