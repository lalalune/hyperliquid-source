use super::{NodeEngine, format_hex_20};
use crate::http_server::{HttpServerConfig, LocalHttpServer, http_post};
use crate::user_vaults::Vaults;
use global_constants::ChainName;
use std::sync::{Arc, RwLock};

#[test]
fn restored_leading_vaults_filter_by_leader_and_closed_flag_in_key_order() {
    let dir = std::env::temp_dir().join(format!("hl-leading-vaults-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let open = || NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    let mut engine = open();
    let leader = [156; 20];
    let vaults = &mut engine.ledgers.vaults;
    *vaults = Vaults::sample();
    // The sample includes open vault 155, depositor 159 and closed vault 157.
    vaults.lead([157; 20], leader);
    vaults.insert([0xff; 20], leader, "", false);
    vaults.insert([0x0b; 20], leader, "A\n\"雪\u{0008}\\", false);
    // Keep a common 19-byte prefix to distinguish the final byte of the key.
    let mut next = [0x0b; 20];
    next[19] = 0xce;
    vaults.insert(next, leader, "before name", false);
    // Every leader byte matters, including the last four after the SIMD prefix.
    for index in 0..20 {
        let mut near = leader;
        near[index] ^= 1;
        vaults.insert([index as u8 + 31; 20], near, "other", false);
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
    let ask = |key| {
        let address = format_hex_20(&key);
        let body = format!(r#"{{"type":"leadingVaults","user":"{address}"}}"#);
        let reply = http_post(server.local_addr(), "/info", &body).unwrap();
        assert_eq!(reply.status_code, 200, "{address}: {}", reply.body);
        reply.body
    };
    let expected = format!(
        concat!(
            r#"[{{"address":"0x{}","name":"A\n\"雪\b\\"}},"#,
            r#"{{"address":"0x{}ce","name":"before name"}},"#,
            r#"{{"address":"0x{}","name":"name"}},"#,
            r#"{{"address":"0x{}","name":""}}]"#,
        ),
        "0b".repeat(20),
        "0b".repeat(19),
        "9b".repeat(20),
        "ff".repeat(20),
    );
    assert_eq!(ask(leader), expected);
    let mut near = leader;
    near[19] ^= 1;
    assert_eq!(
        ask(near),
        format!(r#"[{{"address":"0x{}","name":"other"}}]"#, "32".repeat(20))
    );
    for id in [0, 155, 158, 159] {
        assert_eq!(ask([id; 20]), "[]");
    }
    assert_eq!(engine.read().unwrap().compute_state_root().unwrap(), root);
    server.stop();
    drop(engine);
    std::fs::remove_dir_all(dir).unwrap();
}
