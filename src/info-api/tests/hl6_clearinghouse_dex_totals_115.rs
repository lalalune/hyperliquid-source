//! `clearinghouseState` / `subAccounts` DEX-filter `assetPositions`, so the
//! position-derived totals (`totalNtlPos`, `totalMarginUsed`, and their
//! cross counterparts) must aggregate only the listed DEX's rows, not
//! every DEX's.
use std::net::{IpAddr, Ipv4Addr};

use global_constants::ChainName;
use info_api::handler::{InfoApiServer, InfoStateSnapshot, PerpClearinghouseSummary};
use info_api::position::PositionValues;
use info_api::response::extended::{
    ActiveLeverage, AssetPositionSnapshot, ClearinghouseStateReply, MarginSummaryReply,
    SubAccountEntry,
};
use info_api::response::spot::SpotStateReply;

const USER_HEX: &str = "0x1111111111111111111111111111111111111111";

fn pos(coin: &str, value: f64, margin: f64, cross: bool) -> AssetPositionSnapshot {
    AssetPositionSnapshot {
        coin: coin.into(),
        values: PositionValues {
            signed_size: 1.0,
            position_value: value,
            unrealized_pnl: 0.0,
            entry_price: Some(1.0),
        },
        leverage: if cross {
            ActiveLeverage::Cross { value: 3 }
        } else {
            ActiveLeverage::Isolated {
                value: 2,
                raw_usd: "0.0".into(),
            }
        },
        return_on_equity: 0.0,
        liquidation_price: None,
        margin_used: margin,
        max_leverage: 20,
        funding_all_time: 0.0,
        funding_since_open: 0.0,
        funding_since_change: 0.0,
    }
}

fn positions() -> Vec<AssetPositionSnapshot> {
    vec![
        pos("BTC", 100.0, 10.0, true),
        pos("abc:FOO", 50.0, 25.0, false),
        pos("abc:BAR", 20.0, 5.0, true),
    ]
}

fn summary(ntl: &str, margin: &str) -> MarginSummaryReply {
    MarginSummaryReply {
        account_value: "1000.0".into(),
        total_ntl_pos: ntl.into(),
        total_raw_usd: "1000.0".into(),
        total_margin_used: margin.into(),
    }
}

fn server() -> InfoApiServer {
    let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
    snap.perp_dexs = vec![String::new(), "abc".to_string()];
    snap.clearinghouse_states.insert(
        [0x11; 20],
        PerpClearinghouseSummary {
            margin_summary: summary("170.0", "40.0"),
            cross_margin_summary: summary("120.0", "15.0"),
            cross_maintenance_margin_used: "0.0".into(),
            withdrawable: "1000.0".into(),
            time: 1,
        },
    );
    snap.asset_positions.insert([0x11; 20], positions());
    snap.sub_accounts.insert(
        [0x11; 20],
        vec![SubAccountEntry {
            name: "sub".into(),
            sub_account_user: [0x22; 20],
            master: [0x11; 20],
            clearinghouse_state: ClearinghouseStateReply {
                margin_summary: summary("170.0", "40.0"),
                cross_margin_summary: summary("120.0", "15.0"),
                asset_positions: positions(),
                ..Default::default()
            },
            spot_state: SpotStateReply::default(),
        }],
    );
    InfoApiServer::new(snap)
}

fn post(kind: &str, dex: &str) -> String {
    let body = format!(r#"{{"type":"{kind}","user":"{USER_HEX}","dex":"{dex}"}}"#);
    let out = server().handle_post(IpAddr::V4(Ipv4Addr::LOCALHOST), body.as_bytes(), 0.001);
    assert_eq!(out.status, 200, "{kind} {dex}: {}", out.body);
    out.body
}

#[test]
fn dex_totals_aggregate_only_listed_positions() {
    for kind in ["clearinghouseState", "subAccounts"] {
        // Main DEX lists only BTC (cross, 100 / 10).
        let b = post(kind, "");
        assert!(b.contains(r#""totalNtlPos":"100.0""#), "{kind} main: {b}");
        assert!(b.contains(r#""totalMarginUsed":"10.0""#), "{kind} main: {b}");
        assert!(!b.contains(r#""totalNtlPos":"170.0""#), "{kind} main: {b}");
        assert!(!b.contains(r#""totalNtlPos":"120.0""#), "{kind} main: {b}");
        // Named DEX lists abc:FOO (isolated 50 / 25) + abc:BAR (cross 20 / 5):
        // margin totals 70 / 30, cross totals 20 / 5.
        let b = post(kind, "abc");
        assert!(b.contains(r#""totalNtlPos":"70.0""#), "{kind} abc: {b}");
        assert!(b.contains(r#""totalMarginUsed":"30.0""#), "{kind} abc: {b}");
        assert!(b.contains(r#""totalNtlPos":"20.0""#), "{kind} abc: {b}");
        assert!(b.contains(r#""totalMarginUsed":"5.0""#), "{kind} abc: {b}");
        assert!(!b.contains(r#""totalNtlPos":"170.0""#), "{kind} abc: {b}");
    }
}
