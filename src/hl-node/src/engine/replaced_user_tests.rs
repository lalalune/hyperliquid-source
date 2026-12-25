use super::{NodeEngine, format_hex_20};
use crate::http_server::{HttpServerConfig, LocalHttpServer, http_post};
use crate::leverage::Choice;
use crate::perp_ledger::PerpMarket;
use crate::trades::{Held, Trading};
use clearinghouse::spot_clearinghouse::{SpotBalance, SpotTokenSpec};
use exchange::action_dispatch::vault::Vault;
use global_constants::ChainName;
use node115_assets::Side;
use node115_assets::qtys::{NoopOverflowSink, Px, Sz};
use node115_orderbook::matching::{InsertOrderRequest, UnboundedRiskOracle};
use node115_orderbook::tif_name_codec::Tif;
use std::sync::{Arc, RwLock};

/// `webData2` and `webData3` read the state of a random user in place of the zero user and of the
/// one at `0x7c93a9`, so what these two hold does not show: `replaced_user.tsv` of
/// RE-015-i3921-web-data-state-115.
#[test]
fn web_data_does_not_show_what_the_replaced_users_hold() {
    const SPECIAL: [u8; 20] = [
        0x4f, 0xae, 0xc9, 0x3f, 0xf9, 0x8a, 0xb5, 0x8b, 0xac, 0xb9, 0x3d, 0xda, 0x55, 0x0b, 0xcb, 0x82, 0x94, 0xe5,
        0x90, 0xee,
    ];
    const HOLDERS: [[u8; 20]; 3] = [[0; 20], SPECIAL, [0x42; 20]];
    let dir = std::env::temp_dir().join(format!("hl-replaced-user-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    engine.ledgers.spot.tokens.push(SpotTokenSpec { name: "USDC".into(), sz_decimals: 2, wei_decimals: 8 });
    let mut trading = Trading::sample();
    for (i, user) in HOLDERS.into_iter().enumerate() {
        let balance = SpotBalance { total: 700_000_000, hold: 0, entry_ntl: 0 };
        engine.ledgers.spot.user_states.insert(user, [(0, balance)].into());
        engine.ledgers.spot.spot_dusting_opted_out_users.insert(user);
        engine.ledgers.vaults.insert_row(Vault {
            address: [0x60 + i as u8; 20],
            leader: user,
            name: "mine".into(),
            ..Default::default()
        });
        trading.hold(user, 0, Held { size: 100, entry_value: 1_000_000, ..Held::default() });
        let perps = &mut engine.ledgers.perps;
        perps.balances.insert(user, 50_000_000);
        perps.leverages.insert((user, 0), Choice { is_cross: true, leverage: 5, margin_table: 5 });
        let bid = InsertOrderRequest {
            oid: 50 + i as u64,
            user,
            side: Side::Bid,
            limit_px: Px(9_000),
            sz: Sz(100),
            tif: Tif::Gtc,
            reduce_only: false,
            timestamp: 1,
            cloid: None,
            builder: None,
        };
        let (risk, sink) = (&mut UnboundedRiskOracle::default(), &mut NoopOverflowSink);
        engine.books_mut().insert_order(0, bid, risk, sink).unwrap();
    }
    let perps = &mut engine.ledgers.perps;
    let name = "ABC".into();
    perps.markets.push(PerpMarket { name, sz_decimals: 2, margin_table: 5, oracle_px: 10_000, mark_px: 10_000 });
    perps.trading = Some(trading);

    let config = HttpServerConfig { bind_addr: ([127, 0, 0, 1], 0).into(), serve_info: true, serve_evm_rpc: false };
    let server = LocalHttpServer::start(Arc::new(RwLock::new(engine)), config).unwrap();
    let ask = |name: &str, user: &[u8; 20]| {
        let user = format_hex_20(user);
        let body = format!(r#"{{"type":"{name}","user":"{user}"}}"#);
        let reply = http_post(server.local_addr(), "/info", &body).unwrap();
        assert_eq!(reply.status_code, 200, "{body}: {}", reply.body);
        // The reply names the user of the request once, also when another one is read.
        let named = format!(r#""user":"{user}""#);
        if name.starts_with("webData") {
            assert_eq!(reply.body.matches(&named).count(), 1, "{}", reply.body);
        }
        reply.body.replace(&named, r#""user":"-""#)
    };
    for (name, shown) in [
        ("webData2", &[r#""szi":"1.0""#, r#""oid":52"#, r#""spotState""#, r#""name":"mine""#, r#""optOutOfSpotDusting""#][..]),
        ("webData3", &[r#""name":"mine""#, r#""optOutOfSpotDusting""#]),
    ] {
        let holder = ask(name, &HOLDERS[2]);
        for part in shown {
            assert!(holder.contains(part), "{name} without {part}: {holder}");
        }
        let nobody = ask(name, &[0x77; 20]);
        assert_ne!(holder, nobody);
        for user in &HOLDERS[..2] {
            assert_eq!(ask(name, user), nobody, "{name}");
        }
    }
    // The requests of the single parts look up the user as it is.
    for user in &HOLDERS {
        assert!(ask("clearinghouseState", user).contains(r#""szi":"1.0""#));
        assert!(ask("spotClearinghouseState", user).contains(r#""total":"7.0""#));
        assert!(ask("frontendOpenOrders", user).contains(r#""coin":"ABC""#));
    }
    server.stop();
    std::fs::remove_dir_all(dir).unwrap();
}
