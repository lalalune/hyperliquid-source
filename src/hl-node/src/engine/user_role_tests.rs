use super::{NodeEngine, UserRole};
use crate::agents::Agents;
use crate::perp_ledger::PerpMarket;
use crate::http_server::{HttpServerConfig, LocalHttpServer, http_post};
use crate::ledgers::put;
use crate::sub_accounts::SubAccounts;
use crate::user_vaults::Vaults;
use global_constants::ChainName;
use std::sync::{Arc, RwLock};

#[test]
fn restored_user_roles_resolve_agents_then_vaults_then_sub_accounts() {
    let dir = std::env::temp_dir().join(format!("hl-user-roles-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let open = || NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    let mut engine = open();
    engine.ledgers.agents = Agents::sample();
    engine.ledgers.vaults = Vaults::sample();
    // Two synthetic overlaps distinguish the three precedence edges.
    engine
        .ledgers
        .vaults
        .insert([92; 20], [19; 20], "agent", false);
    let child = |id| ([id; 20], (format!("child-{id}"), 150u64));
    let mut data = Vec::new();
    put(
        &mut data,
        vec![
            ([0x0bu8; 20], vec![child(151u8), child(149), child(92)]),
            ([0xe9u8; 20], vec![child(153), child(157)]),
        ],
    );
    engine.ledgers.sub_accounts = SubAccounts::decode(&mut data.as_slice()).unwrap();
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
    let ask = |id: u8| {
        let address = format!("{id:02x}").repeat(20);
        let body = format!(r#"{{"type":"userRole","user":"0x{address}"}}"#);
        http_post(server.local_addr(), "/info", &body).unwrap()
    };
    let expect = |id, json: &str| {
        let reply = ask(id);
        assert_eq!(reply.status_code, 200, "key {id}: {}", reply.body);
        assert_eq!(reply.body, json, "key {id}");
    };

    // Key 92 is also present in both lower-priority maps.
    expect(
        92,
        &format!(
            r#"{{"role":"agent","data":{{"user":"0x{}"}}}}"#,
            "58".repeat(20)
        ),
    );
    // Vault 157 is closed and also appears as a sub-account.
    for id in [155, 157] {
        expect(id, r#"{"role":"vault"}"#);
    }
    for (id, master) in [(151, "0b"), (149, "0b"), (153, "e9")] {
        expect(
            id,
            &format!(
                r#"{{"role":"subAccount","data":{{"master":"0x{}"}}}}"#,
                master.repeat(20)
            ),
        );
    }
    // Leaders, depositors and owners do not inherit their counterpart's role.
    for id in [156, 158, 159, 0x0b, 0xe9, 0] {
        assert_eq!(ask(id).status_code, 500, "key {id}");
    }
    assert_eq!(engine.read().unwrap().compute_state_root().unwrap(), root);
    server.stop();
    drop(engine);
    std::fs::remove_dir_all(dir).unwrap();
}

/// Whoever this node knows from something without a recorded row is neither a user nor missing.
#[test]
fn an_address_without_a_known_row_is_missing_only_if_nothing_names_it() {
    let dir = std::env::temp_dir().join(format!("hl-user-rows-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    let role = |engine: &NodeEngine, id: u8| engine.user_role(&[id; 20]);
    // No state yet.
    assert_eq!(role(&engine, 1), None);
    engine.ledgers.perps.markets.push(PerpMarket {
        name: "ABC".into(),
        sz_decimals: 2,
        margin_table: 5,
        oracle_px: 10_000,
        mark_px: 10_000,
    });
    assert_eq!(role(&engine, 1), Some(UserRole::Missing));
    let ledgers = &mut engine.ledgers;
    ledgers.perps.balances.insert([1; 20], 0);
    ledgers.spot.user_states.insert([2; 20], Default::default());
    ledgers.withdrawals.user_balances.insert([3; 20], 1);
    ledgers.collected_builder_fees.insert([4; 20], 1);
    ledgers.l1_validators.members.insert([5; 20]);
    for id in [1, 2, 3, 4, 5, 0x22, 0xff] {
        assert_eq!(role(&engine, id), None, "{id}");
    }
    // A row settles it: a move of 0 cents, or the mark of an unpaid account.
    engine.ledgers.claims.values.insert([1; 20], 0);
    engine.ledgers.l1_validators.unpaid.insert([2; 20]);
    for id in [1, 2] {
        assert_eq!(role(&engine, id), Some(UserRole::User), "{id}");
    }
    assert_eq!(role(&engine, 6), Some(UserRole::Missing));
    // A file from before moves of 0 cents were recorded.
    engine.ledgers.coverage.rows = false;
    assert_eq!(role(&engine, 6), None);
    assert_eq!(role(&engine, 1), Some(UserRole::User));
    drop(engine);
    std::fs::remove_dir_all(dir).unwrap();
}
