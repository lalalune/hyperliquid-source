use super::NodeEngine;
use crate::agents::Agents;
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
