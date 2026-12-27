use super::{NodeEngine, format_hex_20};
use crate::http_server::{HttpServerConfig, LocalHttpServer, http_post};
use crate::ledgers::put;
use crate::perp_ledger::PerpMarket;
use crate::trades::{Held, Trading};
use crate::user_vaults::Vaults;
use clearinghouse::spot_clearinghouse::{SpotBalance, SpotTokenSpec};
use global_constants::ChainName;
use std::sync::{Arc, RwLock};

#[test]
fn restored_user_vault_equities_apply_follower_weight_and_lockup() {
    let dir = std::env::temp_dir().join(format!("hl-vault-equities-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let open = || NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    let mut engine = open();
    // Use the local vault decoder. Basis, deposit and the unrelated timestamp
    // are deliberately different from all expected answers.
    let row = |id: u8, member: u8, weight: f64, day: i32, lock: u32| {
        let mut stamp = [0; 12];
        let date = l1_shared::daycount_date::node115_date_from_ce_days(day);
        stamp[..4].copy_from_slice(&date.to_le_bytes());
        stamp[4..8].copy_from_slice(&86_399u32.to_le_bytes());
        stamp[8..].copy_from_slice(&987_654_321u32.to_le_bytes());
        let entry = (weight.to_bits(), (789u64, (-27i64, ([5u8; 12], stamp))));
        let followers = vec![([member; 20], entry)];
        let meta = ([0xafu8; 20], ("test".to_owned(), String::new()));
        let terms = (None::<(i32, (u32, u32))>, (0u64, lock));
        let flags = (id == 0xc7, (false, true));
        ([id; 20], (meta, (terms, (flags, followers))))
    };
    let epoch = 719_163;
    let rows = vec![
        row(0xc7, 1, 1.0, 95_745_399, 3), // closed, max calendar date
        row(0x21, 1, 0.75, epoch, 0),     // less than one micro-unit
        row(0x22, 1, 1.0, epoch, 0),      // negative balance
        row(0x23, 2, 0.5, epoch - 1, 0),  // before the epoch
        row(0x10, 1, 0.25, epoch, 3),     // crosses midnight
        row(0x24, 3, 1.0, i32::MAX, 0),   // invalid date
    ];
    let mut data = Vec::new();
    put(&mut data, (rows, None::<(i32, (u32, u32))>));
    engine.ledgers.vaults = Vaults::decode(&mut data.as_slice()).unwrap();
    let spot = &mut engine.ledgers.spot;
    for name in ["USDC", "OTHER"] {
        spot.tokens.push(SpotTokenSpec {
            name: name.to_owned(),
            sz_decimals: 2,
            wei_decimals: 8,
        });
    }
    // Only token zero's first word participates. Drop the remainder before
    // multiplying the share, then truncate the projection to whole micro-USD.
    let balances = spot.user_states.entry([0x10; 20]).or_default();
    balances.insert(
        0,
        SpotBalance {
            total: 1_099,
            hold: 990,
            entry_ntl: 0,
        },
    );
    balances.insert(
        1,
        SpotBalance {
            total: 90_000_000,
            hold: 0,
            entry_ntl: 500,
        },
    );
    let perps = &mut engine.ledgers.perps;
    perps.markets.push(PerpMarket {
        name: "ABC".into(),
        sz_decimals: 2,
        margin_table: 5,
        oracle_px: 10_000,
        mark_px: 10_000,
    });
    perps.trading = Some(Trading::sample());
    for (id, cash) in [
        (0xc7, 1_000_000),
        (0x10, 8_765_433),
        (0x21, 1),
        (0x22, -42),
        (0x23, 2),
        (0x24, 1),
    ] {
        perps.balances.insert([id; 20], cash);
    }
    engine.refresh_state_root();
    let root = engine.abci_state_root();
    engine.persist_checkpoint().unwrap();
    drop(engine);

    let engine = Arc::new(RwLock::new(open()));
    assert_eq!(engine.read().unwrap().abci_state_root(), root);
    let config = HttpServerConfig {
        bind_addr: ([127, 0, 0, 1], 0).into(),
        serve_info: true,
        serve_evm_rpc: false,
    };
    let server = LocalHttpServer::start(Arc::clone(&engine), config).unwrap();
    let ask = |id| {
        let user = format_hex_20(&[id; 20]);
        let body = format!(r#"{{"type":"userVaultEquities","user":"{user}"}}"#);
        http_post(server.local_addr(), "/info", &body).unwrap()
    };
    let first = ask(1);
    assert_eq!(first.status_code, 200, "{}", first.body);
    assert_eq!(
        first.body,
        format!(
            concat!(
                r#"[{{"vaultAddress":"0x{}","equity":"2.19136","lockedUntilTimestamp":86402987}},"#,
                r#"{{"vaultAddress":"0x{}","equity":"1.0","lockedUntilTimestamp":8210266876799999}}]"#,
            ),
            "10".repeat(20),
            "c7".repeat(20)
        )
    );
    assert_eq!(
        ask(2).body,
        format!(
            r#"[{{"vaultAddress":"0x{}","equity":"0.000001","lockedUntilTimestamp":0}}]"#,
            "23".repeat(20)
        )
    );
    for id in [0, 0xaf] {
        let absent = ask(id);
        assert_eq!(absent.status_code, 200);
        assert_eq!(absent.body, "[]");
    }
    assert_eq!(ask(3).status_code, 500);
    assert_eq!(engine.read().unwrap().compute_state_root().unwrap(), root);

    // `0x2b80e80` adds the deposits at the price 1.5 of USDC, and lists the open vaults of a
    // leader (RE-015-i3921-web-data-state-115).
    let web = |name: &str, id| {
        let user = format_hex_20(&[id; 20]);
        let reply = http_post(server.local_addr(), "/info", &format!(r#"{{"type":"{name}","user":"{user}"}}"#));
        let reply = reply.unwrap();
        assert_eq!(reply.status_code, 200, "{name}: {}", reply.body);
        reply.body
    };
    let led = [0x10, 0x21, 0x22, 0x23, 0x24_u8]
        .map(|id| format!(r#"{{"address":"{}","name":"test"}}"#, format_hex_20(&[id; 20])))
        .join(",");
    assert!(web("webData2", 1).contains(r#""leadingVaults":[],"totalVaultEquity":"4.78704","#));
    assert!(web("webData2", 0xaf).contains(&format!(r#""leadingVaults":[{led}],"totalVaultEquity":"0.0","#)));
    assert!(web("webData3", 1).ends_with(r#""perpDexStates":[{"totalVaultEquity":"4.78704"}]}"#));
    let expected = format!(r#""perpDexStates":[{{"totalVaultEquity":"0.0","leadingVaults":[{led}]}}]}}"#);
    assert!(web("webData3", 0xaf).ends_with(&expected));

    // One long lot at a 10,000 mark adds 0.01 USD for the sole
    // depositor of c7. The quote price used by webData is 1.5.
    {
        let mut state = engine.write().unwrap();
        let mut perps = state.perps_mut();
        let choice = crate::leverage::Choice { leverage: 5, is_cross: true, margin_table: 5 };
        perps.leverages.insert(([0xc7; 20], 0), choice);
        perps.trading.as_mut().unwrap().hold([0xc7; 20], 0, Held { size: 1, ..Held::default() });
    }
    assert_eq!(ask(1).body, first.body.replace(r#""equity":"1.0""#, r#""equity":"1.01""#));
    assert!(web("webData2", 1).contains(r#""totalVaultEquity":"4.80204""#));
    assert!(web("webData3", 1).contains(r#""totalVaultEquity":"4.80204""#));
    engine.write().unwrap().perps_mut().leverages.remove(&([0xc7; 20], 0));

    // A position without leverage must not produce a partial array.
    assert_eq!(ask(1).status_code, 500);
    assert_eq!(ask(2).status_code, 200);
    engine
        .write()
        .unwrap()
        .perps_mut()
        .balances
        .remove(&[0x23; 20]);
    assert_eq!(ask(2).status_code, 500);
    engine
        .write()
        .unwrap()
        .perps_mut()
        .balances
        .insert([0x23; 20], 2);
    engine.write().unwrap().perps_mut().trading = None;
    assert_eq!(ask(2).status_code, 500);
    engine.write().unwrap().perps_mut().markets.clear();
    assert_eq!(ask(0).status_code, 500);
    server.stop();
    drop(engine);
    std::fs::remove_dir_all(dir).unwrap();
}
