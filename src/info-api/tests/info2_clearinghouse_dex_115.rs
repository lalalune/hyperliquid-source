//! `clearinghouseState` / `subAccounts` select positions by their `dex`
//! field, as `openOrders` does: absent/empty is the main DEX, a
//! registered name keeps only its `dex:COIN` rows. Both arms used to
//! validate `dex` and then list every position.
use std::net::{IpAddr, Ipv4Addr};
use global_constants::ChainName;
use info_api::handler::{InfoApiServer, InfoStateSnapshot, PerpClearinghouseSummary};
use info_api::position::PositionValues;
use info_api::response::extended::{
    ActiveLeverage, AssetPositionSnapshot, ClearinghouseStateReply, SubAccountEntry,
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
fn server() -> InfoApiServer {
    let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
    snap.perp_dexs = vec![String::new(), "abc".to_string()];
    snap.clearinghouse_states.insert([0x11; 20], PerpClearinghouseSummary::empty(1));
    snap.asset_positions.insert([0x11; 20], vec![pos("BTC"), pos("abc:FOO")]);
    snap.sub_accounts.insert([0x11; 20], vec![SubAccountEntry {
        name: "sub".into(), sub_account_user: [0x22; 20], master: [0x11; 20],
        clearinghouse_state: ClearinghouseStateReply {
            asset_positions: vec![pos("BTC"), pos("abc:FOO")], ..Default::default()
        },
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
