//! 13 `/evm` methods that read the current state, over loopback HTTP, against the whole replies of
//! node #115 in `RE-012-i11361-evm-state-replies`.

use evm::{EvmAccountRecord, ExecutorConfig, HyperEvmSpecId, keccak256};
use evm_rpc::gas_price::ParentGas;

use super::*;

const VECTORS: &str =
    include_str!("../../../../research/work-items/RE-012-i11361-evm-state-replies/vectors.json");

const CONTRACT: [u8; 20] = [0xa1; 20];
const FULL: [u8; 20] = [0xc3; 20];
const POOR: [u8; 20] = [0xa4; 20];
/// Without an EVM account, but with an action nonce on L1, big blocks and a storage slot.
const NONE: [u8; 20] = [0xb2; 20];

fn word(value: u16) -> [u8; 32] {
    let mut word = [0; 32];
    word[30..].copy_from_slice(&value.to_be_bytes());
    word
}

/// The state `loaded` of the packet.
fn load(engine: &mut NodeEngine) {
    let none = keccak256(&[]);
    {
        let mut state = engine.evm_state_mut();
        let code = vec![0x60, 0x01, 0x60, 0x0a];
        let code_hash = keccak256(&code);
        state.set_contract(CONTRACT, code_hash, code);
        for (address, nonce, balance, code_hash) in [
            (CONTRACT, 7, 10u128.pow(20) + 5, code_hash),
            (FULL, u64::MAX, u128::MAX, none),
            (POOR, 0, 1, none),
        ] {
            state.set_account(address, EvmAccountRecord { nonce, balance, code_hash });
        }
    }
    for (address, slot, value) in
        [(CONTRACT, word(1), word(0xabcd)), (CONTRACT, [0xff; 32], [0xff; 32]), (NONE, word(1), word(0xee))]
    {
        engine.set_evm_storage_slot(address, slot, value).unwrap();
    }
    for (user, nonce) in [(CONTRACT, 70), (NONE, 3)] {
        engine.record_user_nonce(user, nonce);
    }
    engine.settings_mut().big_block_users.insert(NONE);
    let spec = HyperEvmSpecId::Prague;
    let config = ExecutorConfig::default;
    let sink = &mut Vec::new();
    engine
        .build_small_evm_block_and_apply_l1_effects(1, 400_000_000, spec, config(), &[], None, &|_, _| false, sink)
        .unwrap();
    engine
        .build_big_evm_block_and_apply_l1_effects(2, 700_000_000, spec, config(), &[], None, &|_, _| false, sink)
        .unwrap();
    let parent = |base_fee_per_gas, gas_limit| Some(ParentGas { base_fee_per_gas, gas_limit, gas_used: 0 });
    assert_eq!(engine.latest_evm_parent_gas(false), parent(400_000_000, 3_000_000));
    assert_eq!(engine.latest_evm_parent_gas(true), parent(700_000_000, 30_000_000));
}

#[test]
fn the_state_reads_reply_as_node115_does() {
    let vectors: Vec<(String, String, Option<String>, String)> = serde_json::from_str(VECTORS).unwrap();
    let mut asked = 0;
    let mut wrong = Vec::new();
    for (name, chain) in [
        ("Local", ChainName::Local),
        ("Sandbox", ChainName::Sandbox),
        ("Testnet", ChainName::Testnet),
        ("Mainnet", ChainName::Mainnet),
        ("loaded", ChainName::Local),
    ] {
        let dir = std::env::temp_dir().join(format!("hl-evm-state-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut engine = NodeEngine::open_or_restore(chain, &dir).unwrap();
        if name == "loaded" {
            load(&mut engine);
        }
        let config = HttpServerConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            serve_info: false,
            serve_evm_rpc: true,
        };
        let server = LocalHttpServer::start(Arc::new(RwLock::new(engine)), config).unwrap();
        for (_, method, params, expected) in vectors.iter().filter(|row| row.0 == name) {
            let params = params.as_ref().map(|params| format!(r#","params":{params}"#)).unwrap_or_default();
            let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}"{params}}}"#);
            let reply = http_post(server.local_addr(), "/evm", &body).unwrap();
            asked += 1;
            if (reply.status_code, &reply.body) != (200, expected) {
                wrong.push(format!("{name}: {body}\n  #115    {expected}\n  hl-node {}", reply.body));
            }
        }
        server.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }
    assert_eq!(asked, vectors.len());
    assert!(wrong.is_empty(), "{} of {asked}:\n{}", wrong.len(), wrong.join("\n"));
}
